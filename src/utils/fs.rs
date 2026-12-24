//! Bounded file / stdin readers.
//!
//! Plain `std::fs::read_to_string` and `io::stdin().read_to_string` slurp
//! input with no upper bound — pointing them at `/dev/zero`, a runaway
//! pipe, or a multi-GB list silently exhausts memory. These helpers cap
//! the read at a caller-chosen byte budget and refuse non-regular files
//! up front, so the auto-detect / target-list / config paths can't be
//! turned into a DoS by misclassified input.

use std::io::Read;
use std::path::{Path, PathBuf};

/// Compare file paths, including aliases and a final component that may not
/// exist until the caller creates the file.
pub(crate) fn paths_refer_to_same_file(left: &Path, right: &Path) -> bool {
    if left == right {
        return true;
    }
    if let (Some(left), Some(right)) = (resolve_file_path(left), resolve_file_path(right))
        && left == right
    {
        return true;
    }
    // same-file opens both paths, so check for regular files before checking
    // the identity of hard links.
    left.is_file() && right.is_file() && same_file::is_same_file(left, right).unwrap_or(false)
}

/// Resolve a path even when its final file does not exist yet. Follow a leaf
/// symlink in that case so aliases to the same future file can be compared.
fn resolve_file_path(path: &Path) -> Option<PathBuf> {
    let mut path = path.to_path_buf();
    for _ in 0..40 {
        match path.canonicalize() {
            Ok(resolved) => return Some(resolved),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        match path.read_link() {
            Ok(target) => path = parent.join(target),
            Err(_) => return Some(parent.canonicalize().ok()?.join(path.file_name()?)),
        }
    }
    None
}

/// Default hard cap for bounded file/stdin reads: 256 MiB. Generous enough
/// for legitimate target lists, wordlists, and custom-payload files, while
/// cutting `/dev/zero`, runaway pipes, and gigabyte misclassified blobs to a
/// fast, clear error instead of OOM-ing the process. Shared by the
/// target-list, mining-wordlist, and custom-payload read paths so the limit
/// has a single source of truth. See [`read_bounded`] / [`read_stdin_bounded`].
pub(crate) const MAX_FILE_READ_BYTES: u64 = 256 << 20;

/// The `io::ErrorKind` every cap-exceeded failure in this module reports.
///
/// The bounded readers fold three unrelated failures into one `io::Error` —
/// the byte cap fired, the path is not a readable regular file, or the bytes
/// are not UTF-8 — and callers that map an error onto a wire error code (the
/// scan input path reports `INPUT_TOO_LARGE`) had no way to tell them apart,
/// so a permission error or a UTF-16 target list was reported to the operator
/// as "too large". Tagging only the cap failures with a distinct kind lets
/// [`is_over_cap`] answer that question without matching on message text.
const OVER_CAP_KIND: std::io::ErrorKind = std::io::ErrorKind::FileTooLarge;

/// Whether `e` came from one of this module's byte caps rather than from a
/// missing/unreadable path or non-UTF-8 content. See [`OVER_CAP_KIND`].
pub(crate) fn is_over_cap(e: &std::io::Error) -> bool {
    e.kind() == OVER_CAP_KIND
}

/// Read a UTF-8 file with a hard byte cap. Refuses non-regular files
/// (a symlink that resolves to a regular file is fine, since
/// `metadata()` follows symlinks). Returns `Err` when the cap is hit
/// or the file isn't readable as UTF-8.
///
/// `label` is the kind of file being read ("target list", "config
/// file", …). It appears verbatim in the error message so users see
/// which limit they tripped without parsing the source.
pub fn read_bounded(path: &Path, max_bytes: u64, label: &str) -> std::io::Result<String> {
    decode_utf8(read_bounded_bytes(path, max_bytes, label)?)
}

/// Read a regular file with a hard byte cap when the caller validates records
/// individually.
pub(crate) fn read_bounded_bytes(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> std::io::Result<Vec<u8>> {
    let md = std::fs::metadata(path)?;
    if !md.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    // metadata() reports a real size for regular files; reject early
    // when it's already over the cap so we don't even open the handle.
    if md.len() > max_bytes {
        return Err(std::io::Error::new(
            OVER_CAP_KIND,
            format!(
                "{} too large: {} bytes (cap {})",
                label,
                md.len(),
                max_bytes
            ),
        ));
    }
    read_bytes(std::fs::File::open(path)?, max_bytes, label)
}

/// Read up to `max_bytes` from the start of `path` for cheap content sniffing,
/// returning a lossy-UTF-8 string. Unlike [`read_bounded`], an oversized file
/// is *truncated* to the prefix rather than rejected, so auto-detection can
/// classify a (possibly huge) input from its first few KiB without slurping it
/// in full — the committed input mode reads the whole file afterwards. Refuses
/// non-regular files. The text may end on a U+FFFD replacement if the cut falls
/// mid-multibyte-char, which is harmless for the ASCII markers callers sniff.
pub(crate) fn read_prefix_lossy(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    let md = std::fs::metadata(path)?;
    if !md.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    let mut f = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    // `take` bounds the read even for a pseudo-file that streams forever.
    f.by_ref().take(max_bytes).read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Read STDIN into a String with a hard byte cap. Same intent as
/// `read_bounded` but for the streaming side — `cat /dev/zero | dalfox`
/// would otherwise OOM the process.
pub(crate) fn read_stdin_bounded(max_bytes: u64, label: &str) -> std::io::Result<String> {
    read_bounded_utf8(std::io::stdin().lock(), max_bytes, label)
}

/// [`read_stdin_bounded`] for a caller that decodes the bytes itself.
pub(crate) fn read_stdin_bytes(max_bytes: u64, label: &str) -> std::io::Result<Vec<u8>> {
    read_bytes(std::io::stdin().lock(), max_bytes, label)
}

fn read_bounded_utf8(reader: impl Read, max_bytes: u64, label: &str) -> std::io::Result<String> {
    decode_utf8(read_bytes(reader, max_bytes, label)?)
}

fn read_bytes(reader: impl Read, max_bytes: u64, label: &str) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    check_byte_limit(&bytes, max_bytes, label)?;
    Ok(bytes)
}

fn check_byte_limit(bytes: &[u8], max_bytes: u64, label: &str) -> std::io::Result<()> {
    if bytes.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            OVER_CAP_KIND,
            format!("{label} exceeded {max_bytes}-byte cap during read"),
        ));
    }
    Ok(())
}

fn decode_utf8(bytes: Vec<u8>) -> std::io::Result<String> {
    String::from_utf8(bytes).map_err(|err| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("read failed (or non-UTF8): {err}"),
        )
    })
}

/// Outcome of [`read_stdin_bounded_within`].
#[derive(Debug)]
pub(crate) enum StdinRead {
    /// stdin answered within the grace window — it either delivered bytes or
    /// hit an immediate EOF. The payload is the whole stream, read to EOF.
    Data(String),
    /// The grace window elapsed with stdin silent: an open pipe nobody is
    /// writing to. Nothing was consumed that the caller could have used.
    Idle,
}

/// [`read_stdin_bounded`] with a bound on how long we wait for the *first*
/// byte.
///
/// `is_terminal()` cannot tell a pipe that is about to deliver a URL list
/// apart from one a parent process left open and idle (CI harnesses, job
/// runners, wrappers) — both are simply "not a TTY". Blocking on the latter
/// hangs the whole run (#1239). Waiting a short grace window for the first
/// byte separates them: a real producer (`cat urls.txt | dalfox …`) has bytes
/// buffered in the pipe long before we look, while an idle pipe stays silent
/// and the caller can carry on without it.
///
/// Only the first byte is time-bounded. Once the stream starts talking we are
/// committed and read it to EOF like [`read_stdin_bounded`] would, so a large
/// or slowly-written list is never silently truncated.
///
/// The read runs on a detached thread that outlives a timeout — a blocking
/// `read()` on a pipe cannot be cancelled portably. Once the caller has given
/// up, the thread stops at its next completed read and drops what it had, so
/// a pipe that goes quiet and later floods can't grow a buffer nobody will
/// ever look at. Until then it is parked in `read()`, holding one chunk, and
/// is reaped at process exit.
pub(crate) fn read_stdin_bounded_within(
    max_bytes: u64,
    label: &str,
    grace: std::time::Duration,
) -> std::io::Result<StdinRead> {
    read_bounded_within(std::io::stdin(), max_bytes, label, grace)
}

/// Reader-generic core of [`read_stdin_bounded_within`], so the timing
/// behaviour can be tested without hijacking the process's real stdin.
fn read_bounded_within<R: Read + Send + 'static>(
    reader: R,
    max_bytes: u64,
    label: &str,
    grace: std::time::Duration,
) -> std::io::Result<StdinRead> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, mpsc};

    let label = label.to_string();
    // `first_byte` fires as soon as the stream commits to an answer (a byte,
    // EOF, or an error); `done` carries the fully-read result afterwards.
    let (first_byte_tx, first_byte_rx) = mpsc::channel::<()>();
    let (done_tx, done_rx) = mpsc::channel::<std::io::Result<String>>();
    // Set when the grace window expires: the caller is no longer interested,
    // so the reader should stop rather than buffer a stream nobody will read.
    let abandoned = Arc::new(AtomicBool::new(false));
    let reader_abandoned = Arc::clone(&abandoned);

    std::thread::spawn(move || {
        // `take(max + 1)` bounds the read itself, so a stream that never ends
        // stops one byte past the cap and is rejected below.
        let mut reader = reader.take(max_bytes.saturating_add(1));
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = vec![0u8; 64 * 1024];
        let mut announced = false;
        let read_result = loop {
            // Checked between reads (a blocking `read()` can't be woken): the
            // caller timed out, so drop the buffer and stop draining stdin.
            if reader_abandoned.load(Ordering::Relaxed) {
                return;
            }
            match reader.read(&mut chunk) {
                Ok(0) => break Ok(()),
                Ok(n) => {
                    if !announced {
                        announced = true;
                        let _ = first_byte_tx.send(());
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                // A signal interrupted the read; the stream is still fine.
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => break Err(e),
            }
        };
        // Empty stream or an error on the very first read: still an answer, so
        // release the waiter rather than letting it time out as "idle".
        if !announced {
            let _ = first_byte_tx.send(());
        }
        let result = read_result
            .and_then(|()| check_byte_limit(&buf, max_bytes, &label))
            .and_then(|()| decode_utf8(buf));
        let _ = done_tx.send(result);
    });

    match first_byte_rx.recv_timeout(grace) {
        // The stream answered — now wait for all of it.
        Ok(()) => done_rx
            .recv()
            .unwrap_or_else(|_| Err(std::io::Error::other("stdin reader ended without a result")))
            .map(StdinRead::Data),
        // Timeout: an open pipe with nothing in it. Disconnected: the reader
        // thread died without answering. Neither yields usable input, and
        // neither is worth failing the run over — just tell the reader to
        // stand down.
        Err(_) => {
            abandoned.store(true, Ordering::Relaxed);
            Ok(StdinRead::Idle)
        }
    }
}

#[cfg(test)]
mod tests;
