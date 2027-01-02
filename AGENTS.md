# AGENTS.md

## Purpose

This file is the working guide for coding agents in this repository.
The goal is to make safe, accurate changes to the current Rust v3 Dalfox codebase.

Scope:
- `src/` runtime logic (CLI, scanning engine, server API, MCP)
- `tests/` validation
- config/default behavior consistency
- `skills/dalfox/` — agent skill bundle (SKILL.md + references/) that must stay aligned with AGENTS.md invariants and code behavior

---

## Project Snapshot (Verified from code)

- Language: Rust (`edition = "2024"`)
- Runtime: `tokio`
- CLI: `clap`
- HTTP: `reqwest`
- Server/API: `axum`
- MCP: `rmcp`
- AST/DOM analysis: `oxc_*` crates

Primary modules:
- `src/main.rs`: CLI entrypoint, global flags, config load/init, subcommand dispatch
- `src/cmd/scan/`: scan command, split into focused submodules — `mod.rs` (`run_scan` orchestrator + `ScanArgs`-independent glue), `args.rs` (`ScanArgs` + default/cap constants + value parsers), `validation.rs`, `preflight.rs`, `moved.rs` (a target that redirects to the same page elsewhere), `input.rs` (target resolution), `analysis.rs` (preflight/param loop), `scan_loop.rs` (scanning loop), `output.rs` (dry-run/only-discovery/result rendering), `poc.rs` (its `html` submodule: `--poc-type html`), `retest.rs` (`--retest`), `postprocess.rs`, `logging.rs`
- `src/cmd/mod.rs`: shared `error_codes` constants (used by CLI + server + MCP)
- `src/cmd/analyze.rs`: `dalfox analyze`, the DOM-XSS analyzer run on files on disk (no requests). It shares the per-script walk with the scan (`ast_integration::walk_document_scripts`) and renders through `src/cmd/scan/file_report.rs`
- `src/engine_options.rs`: `EngineOptions`, the subset of `ScanArgs` the engine (`scanning`, `parameter_analysis`) reads. Built with `EngineOptions::from(&ScanArgs)` where a caller enters the engine (once per run in the scan loop and the job runner); the engine takes no other options type
- `src/config.rs`: config schema + precedence (`apply_to_scan_args_if_default`)
- `src/scanning/`: reflection/DOM checks, AST integration, payload execution pipeline, result models. `mod.rs` keeps the scan-worker orchestration (`ScanWorkerCtx` + phases + `run_scanning`); helper clusters are sibling files — `payload_families.rs`, `waf_strategy.rs`, `request_render.rs`, `ast_dom_phase.rs`, `param_jobs.rs`, `progress.rs`, `stored_pages.rs` (finds the page that shows a stored value under `--sxss`), `tag_probe.rs` (asks a filter which elements it lets through), `shape_proof.rs` (ends a phase after one payload of every shape), `block_learner.rs` (asks which words a WAF or the application refuses), `repeats.rs` (leaves out payloads like those already sent), `dead_end.rs` (handlers that cannot fire in the tag a value is in), `length_watch.rs` (length limits that the probe was too short for), `composed.rs` (payloads of the parts that a filter takes), `rewrite.rs` (writes a payload so that the filter itself makes it one that runs), `waf_search.rs` (looks for a spelling that a WAF does not know), `sheets.rs` (sends the samples of a proof many at a time), `lone_ways.rs` (asks with harmless values what a page does with each way out of a value's place), `outcome.rs` (why a parameter has no finding), `written_string.rs` (runs the scripts of a page over a value that the server wrote into a string; its `page.rs` tells what they do with a harmless one, `trial.rs` which spelling of a payload the page would run, `shims.rs` stands in for libraries), `page_files.rs` (reads the script files of a page and writes them into it for `written_string.rs`), `framework_code.rs` (payloads for the expressions of a framework), `evidence_scan.rs` (tells from the bytes whether an HTML parse can show evidence). Output serialization is one `format_<fmt>.rs` per format under `src/scanning/result/`.
- `src/parameter_analysis/`: discovery + mining + parameter filtering. `discovery/` is one file per discovery surface (query/header/path/cookie/form/fragment); `copies.rs` judges every copy of the probe on a page, `length_limit.rs` measures how much of a value a server takes; `mining/` is one file per probe strategy (`probe_*.rs`) plus `collapse.rs` and the cross-module `context_detect.rs` (`detect_injection_context` family)
- `src/payload/`: canonical payloads, dynamic payload generation, remote providers
- `src/encoding/`: payload encoding pipeline (`apply_encoders_to_payloads`) + pre-encoding detection
- `src/target_parser/`: URL/file/raw-HTTP target normalization. `detect.rs` tells what an input holds (`document_kind`); `src/cmd/scan/input.rs` asks it for every argument, file and stream by itself, never for a run as a whole, and what it does not know is a target list. `parse_target` refuses what names no host (`{`, `/path`, `*.x`), or a misread document becomes requests to hosts such as `paths`
- `src/waf/`: WAF fingerprinting + bypass strategies. `bypass/` splits into `types.rs`, `strategy.rs`, and per-family mutators in `mutate.rs`
- `src/utils/`: shared helpers (banner, color, logging; `json.rs` names the fields of a JSON body by their path)
- `src/server/`: async scan API server, split into focused submodules — `mod.rs` (router + `ServerArgs`), `types.rs` (`ScanOptions` + request/response bodies), `handlers.rs` (route handlers), `job_runner.rs` (`run_scan_job`), `auth.rs` (API key), `cors.rs`, `response.rs` (JSON/JSONP rendering), `serve.rs` (accept loop: connection timeouts + connection cap), `util.rs` (option validation + logging)
- `src/job/`: shared job model — `JobStatus` enum, `Job` record, progress counters, retention/cap purging, and bounds helpers (`effective_rate_limit`, `effective_scan_timeout`) used by server + MCP. `runtime.rs` holds `JobRuntime`, the tokio runtime each job and preflight runs on
- `src/mcp/`: MCP stdio tool server — `mod.rs` keeps the `#[tool_router]` impl with the six tool handlers (`scan_with_dalfox`, `get_results_dalfox`, `list_scans_dalfox`, `cancel_scan_dalfox`, `delete_scan_dalfox`, `preflight_dalfox`); `params.rs` holds the `*Params` input structs + serde defaults, `outputs.rs` the published `outputSchema` mirror types, `job_runtime.rs` / `pagination.rs` the helpers

Outside `src/`, distribution recipes live under `packaging/` (`aur/`, `chocolatey/`, `docker/`).
Two stay at the root because their tool only looks there: `flake.nix` + `flake.lock` (a flake
must sit at the repo root) and `snap/snapcraft.yaml` (snapcraft finds its project file only
inside the directory it packs).

Top-level commands:
- `scan`
- `analyze`
- `server`
- `payload`
- `mcp`
- `completion` (writes a `clap_complete` shell script to stdout; `bash`, `zsh`, `fish`, `powershell`, `elvish`)
- hidden compatibility commands: `url`, `file`, `pipe`
- hidden packaging helper: `man` (renders the roff man page to stdout)

Both `man` and `completion` are dispatched immediately after parsing, before the
banner/config machinery writes anything, so stdout stays a pure artifact.

Behavioral default:
- No subcommand => defaults to `scan` in `src/main.rs`.
- Banner is suppressed automatically for `mcp` and for every `--format` other than `plain` (`format_is_machine`: `json`, `jsonl`, `sarif`, `toml`, `markdown`) so stdout stays parseable.

CLI exit codes (`ScanOutcome` in `src/cmd/scan/mod.rs`):
- `0` Clean — scan finished, no findings
- `1` Findings — scan finished, one or more findings
- `2` Error — input/configuration/runtime error

---

## Non-Negotiable Invariants

1. Keep CLI/default constants centralized.
- Source of truth: `src/cmd/scan/args.rs` (re-exported from `src/cmd/scan/mod.rs`)
- Examples: `DEFAULT_TIMEOUT_SECS`, `DEFAULT_WORKERS`, `DEFAULT_ENCODERS`, `DEFAULT_METHOD`, `DEFAULT_DELAY_MS`, `DEFAULT_MAX_CONCURRENT_TARGETS`, `DEFAULT_MAX_TARGETS_PER_HOST`, `DEFAULT_WAF_MIN_CONFIDENCE`
- CLI sanity caps also live here: `CLI_MAX_TIMEOUT_SECS`, `CLI_MAX_DELAY_MS`, `CLI_MAX_WORKERS`
- If a default changes, align all call sites that compare against defaults.

2. Preserve config precedence semantics.
- Config application for scan path uses `Config::apply_to_scan_args_if_default`.
- CLI should win over config.
- Newly created config files use mode `0600` on Unix because they can hold cookies,
  headers, proxy credentials, and OAST tokens; existing permissions stay as configured.
- When adding fields, update both:
  - struct fields in `ScanConfig`
  - mapping in `apply_to_scan_args_if_default`

3. Preserve output contract.
- Output formats currently include: `plain`, `json`, `jsonl`, `markdown`, `sarif`, `toml`.
- Keep serialization behavior in `src/scanning/result/` (one `format_<fmt>.rs` per output format) aligned with output routing in `src/cmd/scan/output.rs`.
- `include_request` and `include_response` flags must remain opt-in. `--include-all` is a convenience that sets both (resolved in `src/main.rs` before `run_scan`).
- JSON/JSONL envelope `meta` includes `target_summary` (per-target status/findings/error_code).
- `target_summary[].params` (REST and MCP: `params` of a finished job) says per parameter why there is no finding (`src/scanning/outcome.rs`). It is read from answers the scan gets anyway and sends nothing. A phase that ends early, or a new kind of answer, has to reach `Tally`; what was not tested to its end stays `incomplete`, and `blocked` is never `conclusive`, as nobody knows what is behind a WAF. A payload shown on an error page was refused, unless a harmless value gets that status too, and an answer whose body is not read (JSON, a redirect) says so by `all_there`, never by a guess. `[]` means that no response showed a value, so only a scan that got to its end may say it.
- All findings include `type_description` alongside the single-letter `type` code.
- `--dry-run` outputs a preflight summary instead of scan results.
- `--retest` calls a saved finding `not_found` only when its request was tested to the end; anything less is `not_tested` with a reason, and exits `2`. A new way for a scan to end early must reach `Retest::judge`.
- `--tier-model` defaults to `legacy`. The opt-in `confidence` view maps high→V/High and low→R/Info before dedup/filtering on CLI, REST and MCP; preserve detection method and informational severity. In that view, `a` selects AST method in both PoC and limit filters. CSP grading uses the evidence response (retrieval response for stored XSS) without changing producer tiers. Direct header/cookie reflections grade low; this delivery rule exempts stored XSS, OOB, AST and informational findings.
- POC output type (`--poc-type`): `plain`, `curl`, `httpie`, `html`, `http-request`.

4. Respect concurrency boundaries.
- Scan pipeline uses worker and semaphore limits (`workers`, `max_concurrent_targets`, `max_targets_per_host`).
- Reflection scanning is capped at `MAX_DISCOVERED_PARAMS` (512) per target in the CLI, server, and MCP paths. If the cap drops parameters, surface `TRUNCATED_PARAM_CAP`; CLI targets remain incomplete and retryable through `--state-file`.
- Do not introduce unbounded async fan-out.

5. Keep server and MCP behavior non-breaking.
- Server jobs are in-memory, async, and status-based (`queued/running/done/error/cancelled`).
- MCP is stdio/JSON-RPC; avoid stdout noise in MCP mode (banner/log behavior matters).
- The MCP `dalfox://scans` resource caps both the row count and serialized array size. Its `pagination` reports how much of the index fit.
- A second shutdown signal interrupts the REST server's HTTP and scan-worker drains.
- MCP stdio shutdown cancels queued/running scans and preflights before draining responses. Stdio I/O failures and expired stdout deadlines shut down the session with an error. Optional progress notifications must not delay cancellation or wait deadlines.
- Both server and MCP support real cancellation via `AtomicBool` flags checked in scan loops.
- REST result polls and MCP scan status report `settled` separately from terminal status and keep a nonzero polling interval until the worker releases its lease.
- Both include progress tracking (params_total/tested, requests_sent, findings_so_far).
- Every server/MCP job and preflight runs on its own `JobRuntime`: a local, built and dropped inside `spawn_blocking`, never kept in a `thread_local!` (deadlocks Windows). While it lives, `Target::build_client` returns HTTP clients private to it. A pooled connection is driven by the runtime that opened it, so never share a client between jobs. A scan starts with 1 to 4 worker threads, from the core count and the number of live job runtimes; a preflight has one.
- Use shared error codes from `cmd::error_codes` for application-level errors.
- A daemon outlives its log reader: outside `src/cmd/` nothing calls `println!`/`eprintln!` directly (guarded by `job_reachable_modules_never_print_directly`). Use `cprintln!`/`ceprintln!`, which go through `utils::term::emit`: in daemon mode that is a bounded queue to a writer thread, so a closed or stalled stdout/stderr neither panics nor blocks a job.

6. Remote resource initialization is process-cached.
- Remote payload/wordlist fetches use OnceLock cache.
- New behavior should remain idempotent in-process.

---

## Architecture Notes for Changes

### Scanning pipeline (high-level)

1. Parse/normalize targets (`target_parser`)
2. Optional preflight content-type/CSP check
3. Parameter discovery + mining (`parameter_analysis`)
4. Reflection + DOM + AST-assisted checks (`scanning`)
5. Result aggregation
6. Format-specific output rendering

### Forms and session state

- Every phase that judges an injected response sends through
  `url_inject::send_injection`. It submits the parameter's whole form
  (`Param::form_fields`), renews its anti-CSRF token (`Param::form`), and attaches the cookies the
  target set. A phase that builds and sends on its own gets the server's
  "invalid token" page and reads it as clean. Discovery probes carrying the
  operator's body go through `parameter_analysis::send_with_body` for the same
  reason.
- A `CookieJar` belongs to one parameter (`separate_sessions`), never to the
  target. With a shared one, a payload stored in the session through one
  parameter was reported as verified on parameters that reflect nothing.
- A token is reused only when the page shows the same one after a submission the
  server took (`FormContext::token_lasts`): one whose marker came back, or
  the operator's own body. Every parameter of the form inherits that, unless the
  marker came back in the field it was sent in: that may be a refusal, and counts
  for that parameter alone. Do not infer it from a payload, which may fail
  validation and leave a single-use token unspent, nor from two answers looking
  alike.
- A form that logs out is never submitted (`discovery::logs_out`), nor is a button
  that does (`discovery::is_left_out`). A new place that submits forms has to ask
  both, and take `SeenForms` to fold repeated ones: forms with the same fields may
  do different things by a hidden value.
- A `GET` form replaces the page's query, so its request is another one than the
  page's with the same parameter. Before the active probe only equal requests are
  folded into one `Param`, after it those that came back alike
  (`discovery::fold_alike`) on a page without another place or script
  (`copies::page_traits`): only the pages of a scanned parameter are read for
  DOM XSS.
- The operator's cookies make everything sent to a host one visitor, and loading
  a page may void the token a form is about to submit. So every request that is
  not a form submission goes through `session::send_aside`, or holds
  `TargetSession::stand_aside` while it is sent.
- A repeat of a submission (`--retries`) needs a token of its own:
  `FormContext::attempt` repeats it, not `send_with_retry`.
- Kept cookies go out only with a form or operator body that has a token, and
  with every request under `--sxss` / `--follow-redirects`. Other scans stay
  cookie-less: a PHP-style session lock would serialize them. The operator's
  cookies and a payload in a cookie win.
- Never write a renewed token to `Target::data`: `state_key()` and the
  `--state-file` hash read it. Send `Target::request_body()` instead.
- `stored_pages::locate` loads links with the operator's cookies. A new source of
  links goes through `Scope::page`, which keeps to the target's origin and URL
  scope and leaves out links that act when loaded (logout, delete).
- Under `--sxss` the store probe reads every page and notes which show the value
  and how (`stored_pages::Probed`). An answer that repeats it does not end the wait
  for a page that the operator or the search named. A page without the harmless
  value may still show a payload, so it is read for the first ones
  (`stored_pages::is_silent`). An escaped echo ends a phase early only when all that
  shows the value escapes it (`stored_pages::is_escaped_everywhere`).
- Futures on this path that rarely run are boxed. Inlining them overflowed the
  worker stack in debug builds.

### Sending less, parsing less

- A phase may stop early only on evidence that no other payload would do better.
  `Param::plain_only` (`src/parameter_analysis/plain_value.rs`): every character a
  payload needs was refused on its own. `Param::sealed` plus `ShapeProof`:
  the active probe got out of no copy on the page, and one payload of every shape
  came back whole and inert in each of them.
- `Param::ways_out` (`copies.rs`) is the syntax that ends the place of each copy: a
  payload without any of it is not sent. `None` means that a payload may do without:
  code, a template literal, an address, a copy that the segmenter cannot place. A new
  context has to answer `None` until it is known. A JavaScript response is no page
  (`ProbeResponse::is_page`): only the quote of a string counts there. A script with data
  (JSON-LD, a template) is a raw text element like `<title>`.
- Another page may answer the probe than a plain value: an error page shows the value in a
  place of its own. So `ways_out` always holds the ways of both (`Param::plain_ways_out`).
  An address takes a scheme although a path stands before the value: `urljoin()` puts it there.
- When the bulk probe is refused or cut, the page of a harmless value is what the
  others are compared with (`Sealed::without_probe`).
- A payload longer than `LengthLimit` is sent only if its call survives the cut. The
  limit is read off a plain value, so an answer that only looks cut (a word taken out at
  the end) must not set one.
- `repeats.rs`, `dead_end.rs` and `length_watch.rs` never touch what the operator asked for:
  they are off under `--deep-scan`, for custom and remote payloads. `repeats.rs` waits for
  64 payloads, is off behind an active WAF, and what it left out is sent after all if the
  bypass strategy starts late.
- The questions that a phase asks (`tag_probe.rs`, `composed.rs`, `block_learner.rs`,
  `rewrite.rs`) change the list behind the index that is being sent. Elements come first:
  what refuses every tag would teach the word learner nothing.
- `rewrite.rs` asks once per parameter, only after payloads without a finding and only about
  a parameter that was probed. A page without a filter must not cost a request more for it.
  What it finds is proven by the payload as the filter leaves it, never by the one that was
  sent: `oonclick=nclick=` has no handler that anyone knows. One without the class marker is
  compared with the page of a harmless value, which may have a `print()` of its own.
- A marker hides the edge of a word from a filter for `\bonclick=`. So what arrived between
  two is sent once more without them. A letter next to a marker makes one word with it.
- A copy that arrived whole and does not run stands where it does nothing. If another copy
  lost some of the payload, that one tells what the filter does.
- If a filter refuses every tag that has a `>` behind it, the rewriter starts without one
  (`Draft::unclosed`). If one looks at the first or the last sign of a value only, what ran
  between markers does not run alone, and is sent with a letter on each side
  (`Draft::padded`).
- A step of the rewriter needs a payload that shows what the filter does with its signs: a
  link with one `>` tells nothing of a filter that changes the first one only.
- If `rewrite.rs` ends with every question answered and nothing that runs, `repeats.rs`
  becomes strict: one payload with a mark is enough, and a phase has a budget for new ones.
  That costs findings wherever the rewriter was wrong. So an answer that was not understood
  (`End::Unknown`) must not do that, nor a page whose copies of the value differ
  (`copies_differ`), and the elements are asked for before the list is sorted.
- `waf_search.rs` starts when nothing of a rewritten payload came back (`End::Refused`), and
  not with `--waf-bypass off`. A question is a frame with a harmless word in it, a call alone,
  or both. What was in a value that passed is not what the others were refused for, and the
  model spreads the blame for a refusal over the rest.
- All that the search may ask for has to be proven when it comes back
  (`every_payload_that_can_be_asked_for_is_proven`). Check a new frame or call in a browser,
  and teach the evidence code first if it does not know it.
- While no frame passes, each kind (`Style`) is asked for in turn, and what leads out of the
  place is asked for alone once (`drop_closers`). The first payload that passes and does not run
  tells what is of no use in the tag that has the value (`drop_dead`), and whether each quote
  gets a `\` (`keep_to_one_quote`).
- After a search `repeats.rs` is strict behind a WAF too, with a smaller budget
  (`BUDGET_AFTER_SEARCH`). That holds only for a search that was refused: one that ends as its
  payloads came back and did not run (`IN_VAIN`) had the wrong place, and settles nothing.
- Behind an active WAF a `ShapeProof` is tried only if the probe saw the page change a way out
  (`changes_a_way_out`): elsewhere its samples cost more than they save. A WAF refuses the
  samples that are encoded, so a proof with refusals asks once whether the server decodes a
  harmless value, and if so, whether an encoded way out gets out (`decodes_behind_filter`). A
  cookie is always decoded once, which alone is no reason to give up a proof.
- Harmless markup that is refused as a whole may be so for one name in it: it is asked for in
  halves (`shape_proof::in_halves`). A half without a tag tells nothing where a tag is needed.
- A parameter that the operator only named gets its place from the probe (`Param::find_place`).
  Of several places, a style sheet and the comment of a script are the last choice.
- The page of a refusal has a number or a time on it. `copies::page_hash` leaves words with
  digits out, but for those with a marker.
- A payload that the page shows still encoded is no reflection (`is_shown_encoded`). One that
  forms no tag of its own (`<` and a zero-width space) proves nothing by a marker on an element
  of the page (`PayloadCode::is_no_markup`). An address needs its scheme as it is:
  `javascript%3A` is a relative one. A copy in a value without quotes may take the script behind
  it into that value (`swallows_its_script`).
- The probe asks for characters in groups (`probe_groups`), and for each of a group from
  which nothing came back. Keep the order in a group: `;(` is no call for a filter. `</` and
  `-></` stand together, as they lead out of a `<title>` and a comment only so. A quote that
  is refused is asked for as a pair (`pair_of`): a page may refuse an odd number only.
- A filter may look for words, encodings or lengths, not characters. So
  `shapes_of` names what a filter can tell apart; a new kind of payload in the
  catalog needs a shape there, or it is never sent to an escaping parameter.
- One harmless copy says nothing about the others: count them
  (`whole_copies` against `Sealed::copies`).
- That a page escaped some payloads says little of the others: it may escape a value only
  for a digit, a word or a pair of quotes. So `lone_ways.rs` sends each way out that the
  samples take with nothing around it but letters (`<x`, `"`), and the plainest one of every
  place (`all_ways`). If all are harmless, the page escapes them for something that every
  payload has, and the samples may go into sheets. If one gets through, the filter looks at
  something else (`ShapeProof::is_conditional`): the samples are sent one by one and may find
  something, but prove nothing. What has a way out that is refused is refused as well.
- A question has the way out as a payload has it: `-->` alone leads nowhere, two quotes are
  not one twice, and `<<x` is for a filter that changes the first sign only (`<></title>` where a `>` is
  needed too). A payload with
  something that the letters cannot stand for has none (`ways_in` gives `None`).
- An allow list may take an element that no payload has. So closed tags that a list is likely
  to hold are asked for as well (`lone_ways::LISTED`), one of them with its end tag, as a
  filter for XML refuses the others. If one of them gets through and `<x` does not, the
  elements are asked for before more samples (`has_list_of_elements`). Under a length limit
  that is done with short values (`shape_proof::short_markup`): the limit may count the
  escaped text.
- The elements are asked for many at a time, and a value that is refused is split in halves
  (`none_gets_through`). One that passes only without attributes (`<b>`) is no way to run
  code: `composed.rs` asks once whether any attribute passes (`takes_plain_tags_only`).
- An element that a list lets through may still lose every handler. What `Param::allowed_tag`
  found goes on to the tag probe and to `composed.rs`, after a few payloads of its own.
- Harmless markup is judged tag by tag, by where each tag stands (`markup_came_back_whole`,
  `copies::Shown::Value`). The rules for a probe with every sign are too strict for a value
  that is known: a `-->` leads out only of a comment, and a quote only of its own string.
- An answer without either bound of a harmless question is the page of a refusal, whatever
  its status. Its hash is kept, and the same page is no harmless answer to a payload
  (`ParamScanState::unless_refused`).
- What was known of the elements in the first phase is not asked again in the second
  (`shape_proof::Answered`). If some payloads are refused, an element counts as answered only
  if it was asked for on its own.
- A page may show more copies of a value than it did of the probe. A way out of one that the
  probe did not show is no harmless one (`Outside::counts_all`).
- A sheet (`sheets.rs`) is judged as a whole, so a filter that changes the value for one
  thing in it hides what it does to the rest. A payload goes into one only if its ways out
  are known to be harmless, or if another was sent on its own that has no sign or word that
  it has not, is no longer, and leads out of the same places (`Traits`). A new thing that a
  filter may look at belongs there.
- A page may turn a quote only if it is alone (`escaped_alone`), or a raw `<` in one copy and
  not in another. The spellings that a server decodes are asked for in both cases, but not
  where the value begins an address: a scheme needs no `<`.
- An error page may show the value that was refused. That is no answer to a question
  (`Rewriter::page_that_takes`, `Prober::send`).
- Judge a payload as the filter gets it (`block_learner::as_it_arrives`): a query keeps the
  `%XX` of a payload, so the filter sees it decoded.
- A page may refuse the probe with an error page that shows the value in another, safe
  place (`own_page` in the active probe), or with one that is the same for every value
  (`Outside::is_refusal`). Then the page of a plain value counts. An error page that lets
  the value out is judged as it is.
- A raw `<` got further than the probe only where a `<` leads out (`stays_in_place`).
- A sample that has something of which a harmless value showed that it is refused needs no
  answer of its own (`ShapeProof::note_explained`), but some others have to have one.
- Fullwidth payloads are left out only if every copy shows the sign as it was sent
  (`Param::keeps_fullwidth`).
- The samples of a `ShapeProof` are sent before the rest of the catalog, so they
  never count toward a budget or a streak (`ShapeProof::is_extra`), and a sample
  that got further than the probe ends the proof (`got_further`).
- Under `--sxss` the pages that show the value judge a sample, never the answer to
  the submission (`stored_harmless`), and one that another parameter may have left
  there is the last choice (`ShapeProof::plan`).
- An answer that has not all of a payload tells nothing of the element in it: a word may
  have emptied the value. So a proof with such answers asks for the elements in harmless
  values before it ends the phase (`ShapeProof::removed`, `harmless_markup`). If one of
  these is emptied too, each element is asked for on its own (`Settled::Unclear`).
- What proves that a payload runs is read from the payload as the filter leaves it: one
  in `NESTED` has its code behind the tag that is taken out (`PayloadCode::of`).
- The word learner reads one answer for all copies. A copy that lost only the sentinel has
  a filter of its own, and then nothing is learned. A tag refused with a `>` behind it is
  refused only so (`RefusedToken::closed`). One made-up handler stands for all of them
  (`ANY_HANDLER`), but not for those with a longer name.
- `live_code.rs` says which events fire where. Check a new rule in a browser first: in an
  SVG tree an HTML element is none, an empty address loads nothing, and no browser runs
  `javascript:` in an `<embed>` or an `<object>`.
- `is_escaped_echo` is a way in to the DOM evidence as well as to the budgets. If it
  says no to a context that is live although it is escaped, as in a `srcdoc`,
  `verify_dom_response` must look for that context itself.
- `evidence_scan::can_hold_evidence` may say yes for nothing, but never no for a
  body that `classify_dom_evidence` would find evidence in. Its matrix test
  compares the two; extend it with any new kind of evidence.
- A reflection is judged by where every copy of it stands
  (`reflection_inert_at_every_occurrence`). A copy the gate cannot place keeps
  the finding.
- If two unlike payloads get the same page without the value, that page is a refusal
  (`unless_same_for_others`), and a question for attributes needs the plain tag in it to tell
  a refusal of the attribute from one of the tag.
- Lists that judge the whole value say nothing to a question with many tags. So the elements
  that stand in lists alone (`<img>`, `<iframe>` in `LISTED`) are asked for one by one. More of
  them cost a request each on every page that escapes.
- A spelling that the server decodes is taken only if every copy decodes it, unless the quote
  of an attribute is enough (`spelling_probe.rs`). A NUL in front is tried only if `<` is refused.
- The rewriter learns from the copy with the fewest changes that tells it something. A sign that
  was changed once and stays as it is elsewhere in the same copy is no refusal of the value
  (`Draft::is_refused`). It is asked for the end of one raw text element at a time: another one
  on the page gets a run of its own, and so does an end that `lone_ways.rs` finds
  (`ParamScanState::other_end`).
- If `\` comes back escaped, a `\"` ends no string (`copies::with_escaped_slash`).
- On a page that shows what other requests sent (`TargetSession::shows_others`), a payload that
  runs may be of another parameter. `is_of_another` sends it once more with a marker, or a
  number in its call, that only this one has. A harmless value in its place proves nothing.
  Do not blank out more of that second page than the markers of the others: a history often
  stands in the same tag or script as the value. The rewriter puts marks of its own around
  each question there (`rewrite::marks`), or it learns from the answers to earlier ones.
- Items of a JSON list that the page shows alike are one parameter (`discovery::fold_items`).
  Only what the probes saw may fold them, never the name alone, and only after the active
  probe: a harmless marker looks the same in an item that is escaped and in one that is not.
- A string of a script that holds the markup that was sent is followed to a sink by
  `written_string.rs`, whatever escapes the server wrote it with. It runs the scripts over
  what is known. A value that went through something that the scripts do not define, or an
  operation it does not know in full, has to come out `Unclear`, never `Harmless`: that ends
  a `ShapeProof`. The page chooses what its scripts cost, so every loop takes a `step`.
  The value is known by the place in the script where the server wrote it, not by its text:
  a script may have the same text elsewhere.
  A built-in function that it knows gets a line in `TRUE` of its tests: an expression that
  was seen to be true in a browser or in Node.
  Code behind an `if (…) return` with an unknown condition, or in a branch that may not be
  taken, changes a value only maybe (`may_leave`, `note_change_in`), and what something
  unknown got may have changed (`was_lent`): a new way to change or read an object asks both.
- `src/scanning/written_string/page.rs` runs the scripts over the harmless value that a parameter was found
  with (`Param::script_uses`): do they go to it, run it, or write it as HTML? It is only asked
  what is known for sure, so a condition that nobody knows (`was_vetted`) gives no use. Each
  kind of use costs one request, sent before the catalog if nothing got out (`run_script_phase`).
  The answer has to show the payload in the sink (`Trial::runs`). If the page itself has
  the `javascript:`, the value is code, not an address.
- Which spelling to send is found out without a request: `trial.rs` puts each one into the page
  at hand, escaped as a server may do it, and runs the scripts over it. Only one that would run
  there is sent, at most `MAX_SENT` of them. A new `Way` belongs in there, not in the catalog.
- `shims.rs` has scripts that stand in for Vue, Alpine, Knockout, React, template and Markdown
  libraries, Lodash, and dialogs that take HTML. An option or a section that one of them does not
  know has to give `$any(…)`, not the value: `sanitize: true` and `{{#if off}}` were false
  findings. They are good for a use, which a payload has to prove. The strict mode and the
  proof of data must never see them (`asks_for_uses`). Check a new one in a browser first.
- `page_files.rs` reads script files only for a value that a script may get at
  (`may_have_value`): same origin, in the scope, no library by its name, and each once per site
  (`TargetSession::files`). Whoever fetches one for something else hands it over
  (`PageFiles::note`). What looks at the scripts of an answer takes the page with its files
  (`with_files`, `Echo::with_files`). A proof that a value is data tries the page alone first:
  not all of a library in a file is understood.
- A file has the place of its tag, and that of a `defer` or `async` one is the end of the page.
  A script finds no element that stands behind it (`Reads::running`), so an inlined file must
  not move.
  What follows an `await` or a `then` runs when all of the page is there.
- A file that is known may hide what the page does by itself, a library of the site for example. So
  a payload is tried on the page alone first, as a proof of data is.
- Files are asked for at the pace of the payloads (`--delay`, `--waf-evasion`, `req_budget`), and
  known by `key_of`: an address may have the time of the answer in it. A stored value is shown by
  another page, so its `Echo` gets no files. All scans of a site share them, also those of other
  jobs of the server: waiting for a file, or for who reads one, has to end when the scan does.
- Only the last `MAX_FILES` of a page are read, whichever parameter asks: the code of a page loads
  behind its libraries.
- Each script gets a fair share of what is left (`with_share`), or a large bundle leaves none for
  the code that has the value. How one ends (it throws, returns, or is cut off) is nothing to the
  next one: `enter` resets that. One that cannot be read is left out alone, but for the strict mode.
- A real page has 300 KiB and a lot of code that is not known. So a limit counts what the
  interpreter reads, not the size of the page, and an unknown value is no sign of the parameter:
  only one that shows the marker is (`is_shown_by`, `note_asked`). Spellings are tried only if a
  script looks at the value. Check a change on pages of real sites, not only on small ones.
- Getters, `Object.defineProperty` and `Map` are known when uses are looked for, not in the strict
  mode: copying an object there does not read them.
- A string of a handler that `is_data` proves to be of no use gets ways out like any other place
  (`ways_out_of_handlers`). Its quotes are counted in the decoded page, as `&quot;` ends it too
  (`Outside::in_handlers`).
- What waits for the page to be ready runs before the first handler (`run_what_is_ready`).
  Markup in a `<template>` or a parsed document runs once its nodes get onto the page, not the
  element that holds them.
- If every copy of a value is in a string of the code of an attribute (`Param::in_code_string`),
  only what may end that string is worth many requests (`may_end_string`). A few of the others
  are kept, as the function that gets the string may do something with it. A template literal is
  no such string.
- A frame with `sandbox` and without `allow-scripts` runs nothing (`live_code::is_shut_frame`).
- A `data:` address of a script needs a policy that allows it (`policy_blocks_data_scripts`), a
  string run as code or a compiling framework needs `unsafe-eval` (`Use::needs_eval`).
- `framework_code.rs` does the same for attributes and texts that a framework compiles. A
  payload is sent only if the framework of the page is known to run it there; check a new one
  in a browser with the version it is meant for.
  A string that nothing gets out of may still be an address or HTML for it (`:href="q"`,
  `:srcdoc`, `x-init="$el.innerHTML = q"`): `sink_of` follows it over one name. The template of
  Vue does not see `location`, and the parser makes `:innerhtml` of `:innerHTML`.
- A payload that stays in a string of an attribute (`onclick="go('…')"`, `x-data="{q:'…'}"`) is
  data only if that is proven (`src/scanning/check_reflection/attribute_data.rs`). For a handler,
  `do_nothing` runs the scripts of the page over it in the strict mode of `page.rs`. All that is not
  known keeps the finding: a function of an external script, a value that is left in a global or
  on an element, one without quotes around the attribute, and more than `MAX_ATTRIBUTES` of them.
  Only the snippets of trackers are left out (`is_tracker`). A name that the strict mode lets pass
  (`COUNTERS`) must not write its argument anywhere.
  An element that the page does not have may be any: another script puts it there. For the code of
  a framework only patterns are known (`PageFacts`), so a variable that an attribute hands to a
  function (`hands_on`) is no data, nor is anything on a page with directives of its own.
- Each handler of a page gets a payload for the quote of its own string (`observed.rs`). A server
  that escapes `'` and not `\` needs `\'` in front.
- A backtick of the probe opens no template literal for the copies behind it
  (`copies::interpolates`). Counted as one, a page with the value twice was never sealed.
- What only may run (a condition that the page does not tell, a policy without `unsafe-eval`) is
  kept in `ParamScanState::weak` and reported only if the phases find nothing better.
- `utils::http::runs_no_script`: a download and a sandboxed page are no evidence.
- `kept_value.rs` takes a value apart (JSON, the query of an address, the name of a file) only
  if the page shows that part.
- A page may show what another request sent, as the last `Referer`. So the probes of one
  marker prove nothing if the plain page shows it too: each parameter is then asked with a
  value of its own (`discovery::keep_what_shows_itself`).
- A string in a script is data unless a sink of the page gets its variable
  (`PageSinks`) and can do something with the value (`Harm`): text without a tag
  does nothing in `innerHTML`, a tag does although the server wrote `\u003c`
  (`is_in_written_string`).

### Targets that moved

- `src/cmd/scan/moved.rs` goes on at the address of a redirect only if that page gets the values of
  the parameters, is on the same site and in the scope, is no login and does not act when it is
  loaded (`acts_when_loaded`). If more than the slash, the scheme or `www.` changed, `ask` sends a
  harmless value first: a redirect for the own value of the target only is a page of its own. If
  the start of the address is the value itself (`?next=`), the redirect is the finding and is not
  followed. Every hop has to pass, or the scan stays where it was.
- Reports and `--state-file` keep the key of the target as it was given (`Target::state_key`,
  `own_key`). `target_summary[].redirect` has the address. A new place that fetches the page of a
  target has to come after `Moves::follow`. What the operator gave stays in the session
  (`TargetSession::origin`): the state file and the session check read it from there.

### AST summary safety

- Every oxc parse goes through `guarded_parse` or `guarded_parse_up_to`: oxc
  recurses without a limit, and some inputs cost it exponential time. The scan
  before the parse (`src/scanning/ast_dom_analysis/parse_depth.rs`) reads tokens
  the way oxc does and refuses what it cannot follow. It skips strings, so code
  inside one is parsed only if `may_parse_within` allows it. After an oxc upgrade run its
  tests; a new path in the parser can make it count too little.
- A script read once per target may have 4 MiB (`MAX_BUNDLE_SOURCE_BYTES`), one
  read once per response 512 KiB (`MAX_ANALYZE_SOURCE_BYTES`). One that is not
  read to its end is counted in `AstSkips`; otherwise it looks clean.
- Selector-helper suppressions require stable callable/constructor bindings and
  read-only callee/argument evaluation; argument writes run before the helper body.
- General declaration-collision resolution is bounded to direct transfers.
  Unsupported collisions retain existing conservative flow facts: replacing them
  with empty summaries can drop real parameter-to-sink findings. Preserve outer
  summaries intact and keep the declaration cache bounded.
- Webpack export resolution has its own scope gate; general declaration changes
  must preserve its ordinary-walk isolation.

### Where to edit by feature

- New scan flag:
  - `src/cmd/scan/args.rs`: add the field to `ScanArgs` **and** its default to
    `impl Default for ScanArgs`. Construction sites use `..Default::default()`,
    so these two edits are all the plumbing there is — do not re-add
    exhaustive field lists at call sites. `scanargs_default_matches_clap_defaults`
    fails if the `Default` entry disagrees with the `default_value` you declared.
  - its help is one short line that names every accepted value (tests in
    `src/main.rs`); details go to `docs/content/reference/cli.md`
  - behavior in `src/cmd/scan/mod.rs` (`run_scan`)
  - If `scanning/` or `parameter_analysis/` reads it: add the field to
    `EngineOptions` in `src/engine_options.rs` and to its `From<&ScanArgs>`
    impl (the impl names every field, so a missing one does not compile).
    Engine code takes `&EngineOptions`, never `&ScanArgs`.
  - `src/config.rs` (`ScanConfig`, template, precedence mapping)
  - If relevant: `src/server/types.rs` `ScanOptions` (plus its mapping into
    `ScanArgs` in `src/server/job_runner.rs`)
  - If relevant: `src/mcp/mod.rs` tool args parsing
  - Note: `--state-file`'s config hash covers `ScanArgs` as a whole (a denylist
    over its `Debug` repr, `cmd::scan::state_file::config_hash`), so any new
    field changes the hash and resets existing state files on upgrade. That is
    the safe direction — never add a field to the neutralized list unless it
    genuinely cannot change what a completed target was tested with.

- New payload primitive:
  - `src/payload/xss_javascript.rs` (canonical source)
  - Derived payload logic in `xss_html.rs` / `xss_event.rs`
  - verify generation path in `src/scanning/xss_common.rs`

- New encoder:
  - `src/encoding/mod.rs`
  - encoder policy application path (`apply_encoders_to_payloads`)
  - path PoC encoder logic in `src/cmd/scan/poc.rs` (`GLOBAL_ENCODERS` usage)
  - CLI help/docs and tests

- New output format:
  - conversion in `src/scanning/result/` (add a `format_<fmt>.rs`; the model + shared helpers live in `src/scanning/result/mod.rs`)
  - dispatch branch in `src/cmd/scan/output.rs`
  - integration tests under `tests/integration/`

- Server API behavior:
  - `src/server/` — routes in `mod.rs`, handlers in `handlers.rs`, auth in
    `auth.rs`, CORS in `cors.rs`, JSONP rendering in `response.rs`, scan-option
    mapping in `types.rs` + `job_runner.rs`
  - keep callback validation strict for JSONP
  - Endpoints (axum path syntax `{id}`):
    - `POST /scan` — submit a scan
    - `GET /scan` — submit via query params (JSONP-friendly)
    - `GET /scan/{id}` — status + results
    - `DELETE /scan/{id}` — cancel
    - `GET /scans` — list jobs
    - `GET /result/{id}` — alias of `GET /scan/{id}`
    - `POST /preflight` — parameter discovery only
    - `GET /health` — health check

- MCP tool behavior:
  - `src/mcp/mod.rs`
  - keep tool inputs minimal and deterministic
  - Tools: `scan_with_dalfox`, `get_results_dalfox`, `list_scans_dalfox`, `cancel_scan_dalfox`, `delete_scan_dalfox`, `preflight_dalfox`
  - `cancel_*` flips the cancellation flag (job ends in `cancelled`); `delete_*` removes the job record entirely.

- New error code:
  - Add the constant to `src/cmd/mod.rs` `error_codes` module (the source of
    truth), and add an assertion to the wire-contract test
    `error_code_constants_have_stable_string_values` in the same file — the
    string values are part of the JSON contract.
  - Use the constant in all three interfaces (CLI, server, MCP) — never a bare
    string literal.
  - `skills/dalfox/references/results.md` carries a curated "common ones" list
    that points back to `src/cmd/mod.rs` as the canonical list; add the new code
    there only if consumers will commonly surface it, not mechanically for every code.
  - Existing codes: `NO_TARGETS`, `NO_FILE`, `INVALID_INPUT_TYPE`, `PARSE_ERROR`, `FILE_READ_ERROR`, `STDIN_ERROR`, `STDIN_NOT_PIPED`, `INPUT_TOO_LARGE`, `CONNECTION_FAILED`, `DNS_RESOLUTION_FAILED`, `TLS_HANDSHAKE_FAILED`, `REQUEST_TIMEOUT`, `CONTENT_TYPE_MISMATCH`, `TRUNCATED_PER_HOST_CAP`, `TRUNCATED_PARAM_CAP`, `SUBMISSION_REJECTED`, `INJECT_MARKER_NOT_FOUND`, `SESSION_LOST`, `INTERNAL_ERROR`, `SCAN_TIMEOUT`, `SERVER_SHUTDOWN`

---

## Testing Expectations

Fast local loop:
- `cargo test`

Broader validation:
- `cargo test -- --include-ignored`
- `cargo test -- --nocapture`

Where a module's own tests live:
- Inline `#[cfg(test)] mod tests { … }` while the block is small — a module you
  can read end to end costs nothing to navigate.
- Once the block passes **roughly 200 lines**, move it out to a sibling file and
  leave `#[cfg(test)] mod tests;` behind. Rust 2018 resolves that to
  `<module>/tests.rs` *next to* `<module>.rs`, so no directory move and no
  `mod.rs` rename is needed: `src/scanning/check_reflection.rs` +
  `src/scanning/check_reflection/tests.rs` is the shape.
- Keep the module name (`tests`, `arg_parser_tests`, …) and the file name in
  step, so `cargo test <module>::` keeps addressing the same set. A file gets
  its module's name; splitting does not rename tests.
- The threshold is a judgement call, not a lint. It exists so a reader knows
  which convention a file follows before opening it, not to be enforced to the
  line.

Targeted suites:
- unit + module-level tests in `src/**` (`#[cfg(test)]`, inline or
  `<module>/tests.rs` per the rule above)
- crate-level unit tests: `tests/unit/` (encoding, target_parser, utils)
- integration tests: `tests/integration/` (markdown/sarif output, scanner pipeline)
- functional mock-server tests: `tests/functional/` (driven by `tests/functional/mock_cases/`)
- e2e smoke: `tests/e2e/cli_smoke_test.rs`, `tests/e2e/config_path_smoke_test.rs`
- standalone harnesses: `tests/remote_payload_builder_test.rs`, `tests/remote_wordlist_builder_test.rs`, `tests/request_count_probe.rs`, `tests/scan_run_paths_test.rs`

Common tasks (Ruto 0.2.0+ and Bash)
- `ruto test` (alias `ruto t`) — `bash scripts/test-regular.sh` (regular CI tests)
- `ruto test -- all` — `cargo test -- --include-ignored`
- `ruto build -- debug` — debug build
- `ruto build` (alias `ruto b`) — release build
- `ruto fix` (alias `ruto f`) — format and apply Clippy suggestions
- `ruto harness -- [gate]` — run all gates or one gate (see `scripts/README.md`)
- `ruto version -- check` / `ruto version -- update` — keep version in lockstep across `Cargo.toml`, `Cargo.lock`, snap, AUR and the docs (`flake.nix` reads it from `Cargo.toml`, so it is not in the list)
- `ruto docs -- serve` — serve the docs site locally via hwaro
- `ruto docs -- deps` — install docs tooling (hwaro) on macOS
- `ruto nix -- update` — update the Nix flake lockfile (the flake pins its own Rust toolchain, so a stale lock breaks `nix build`)
- `ruto nix -- check` / `ruto nix -- build` — evaluate every flake output, or build the package the way `nix build github:hahwul/dalfox` does

When behavior changes, add or update tests near the touched module plus one higher-level test when the change crosses module boundaries.

---

## Change Safety Checklist

Before finishing a change, verify:

1. CLI/config consistency
- New or changed scan option is reflected in `ScanArgs`, config mapping, and default path.

2. Output compatibility
- Existing formats still render and parse as expected.

3. Concurrency stability
- No new unbounded tasks or shared-state races.

4. Request/response privacy controls
- Detailed request/response output only appears when explicitly requested.

5. Tests
- Relevant tests pass locally for touched area.

---

## Practical Agent Rules

- Prefer minimal, localized edits over broad refactors.
- Keep public behavior stable unless change explicitly requires a breaking shift.
- Reuse existing helpers (encoding/payload/target parsing) before adding new abstractions.
- Avoid `unwrap()` in runtime paths where user input or network I/O is involved.
- Keep logs user-readable in CLI mode and protocol-safe in MCP mode.
- The `skills/dalfox/` bundle (SKILL.md + references/*.md) is published for agent consumers and must be updated when CLI flags, MCP tool schemas, error codes, or core invariants change.

If code and docs diverge, treat code as source of truth and update docs in the same change.
