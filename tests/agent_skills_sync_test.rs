//! Check the references in both Dalfox skill entry points and the digest used
//! by clients that discover the report-review skill on the docs site.

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

fn repo_path(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)
}

const SOURCE: &str = "skills/dalfox/SKILL.md";
const PUBLISHED: &str = "docs/static/.well-known/agent-skills/dalfox/SKILL.md";
const INDEX: &str = "docs/static/.well-known/agent-skills/index.json";

/// Read a repo file with line endings normalized to LF.
///
/// The digest in `index.json` is taken over the file *as served*, which is LF.
/// A Windows checkout can materialize CRLF (`.gitattributes` now pins these
/// three paths, but a pre-existing clone or a zip download still can), and
/// hashing those bytes would fail against a digest that is perfectly correct.
/// Normalizing here keeps the test about drift rather than about checkout
/// settings.
fn read_lf(rel: &str) -> Vec<u8> {
    let raw = std::fs::read(repo_path(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"));
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\r' && raw.get(i + 1) == Some(&b'\n') {
            i += 1;
            continue;
        }
        out.push(raw[i]);
        i += 1;
    }
    out
}

#[test]
fn skill_references_exist_next_to_each_entry_point() {
    let reference = regex::Regex::new(r"\breferences/[a-zA-Z0-9/_-]+\.md\b").unwrap();
    for entry_point in [SOURCE, PUBLISHED] {
        let text = std::fs::read_to_string(repo_path(entry_point)).unwrap();
        let directory = repo_path(entry_point);
        let directory = directory.parent().unwrap();
        let references: Vec<_> = reference.find_iter(&text).collect();
        assert!(
            !references.is_empty(),
            "{entry_point} should link to its reference material"
        );
        for path in references {
            assert!(
                directory.join(path.as_str()).is_file(),
                "{entry_point} references missing file {}",
                path.as_str()
            );
        }
    }
}

#[test]
fn index_digest_matches_the_published_skill() {
    let published = read_lf(PUBLISHED);
    let mut hasher = Sha256::new();
    hasher.update(&published);
    let actual = format!("sha256:{}", hex::encode(hasher.finalize()));

    let index: serde_json::Value = serde_json::from_slice(
        &std::fs::read(repo_path(INDEX)).expect("read the agent-skills index"),
    )
    .expect("index.json must be valid JSON");

    let entry = index["skills"]
        .as_array()
        .expect("index.json must carry a `skills` array")
        .iter()
        .find(|s| s["name"] == "dalfox")
        .expect("index.json must list the dalfox skill");
    assert_eq!(
        entry["url"].as_str(),
        PUBLISHED.strip_prefix("docs/static"),
        "index.json must point to the published Dalfox skill"
    );
    let recorded = entry["digest"]
        .as_str()
        .expect("the dalfox entry must carry a digest");

    assert_eq!(
        recorded, actual,
        "the digest in {INDEX} is stale — discovery clients that verify it will \
         reject the published skill. Recompute with:\n    \
         shasum -a 256 {PUBLISHED}"
    );
}
