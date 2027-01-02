+++
title = "MCP Server"
description = "Run Dalfox as an MCP server for Claude, Cursor, and other clients with structured XSS scanning tools."
weight = 2
toc = true
+++

The **Model Context Protocol** (MCP) is an open standard for letting AI clients talk to external tools. `dalfox mcp` runs a stdio-based MCP server so Claude Desktop, Claude Code, Cursor, and any other MCP-compatible client can drive Dalfox scans directly.

## Starting the server

```bash
dalfox mcp
```

The server speaks MCP over `stdin`/`stdout`. Launch it from the client; you don't run it manually in a terminal.

## Claude Desktop config

Add Dalfox to your Claude Desktop MCP config (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "dalfox": {
      "command": "dalfox",
      "args": ["mcp"]
    }
  }
}
```

Restart Claude Desktop. Dalfox appears as a tool-provider named `dalfox`.

## Claude Code (and other CLIs)

```bash
claude mcp add dalfox -- dalfox mcp
```

## Available tools

Six tools are exposed. Scans are async by default: submit one, poll for results, then move on. `preflight_dalfox` answers in-line, and `scan_with_dalfox` blocks when you pass `wait: true`. Both stream progress if you ask for it.

### `scan_with_dalfox`

Submit a scan. The call returns right away unless you pass `wait: true`.

```json
{
  "target": "https://example.com/search?q=test",
  "method": "GET",
  "param": ["q"],
  "headers": ["Authorization: Bearer token"],
  "encoders": ["url", "html"],
  "timeout": 10,
  "scan_timeout": 0,
  "workers": 50,
  "rate_limit": 0,
  "insecure": true,
  "blind_callback_url": "https://callback.example",
  "blind_oob": true,
  "blind_oob_wait": 30,
  "session_check": "Sign out",
  "session_check_url": "https://app/me",
  "sxss": true,
  "sxss_url": ["https://app/comments"],
  "ignore_param": ["csrf_token"],
  "deep_scan": false,
  "skip_ast_analysis": false,
  "analyze_external_js": false,
  "detect_outdated_libs": false
}
```

`encoders` accepts any combination of the implemented payload encoders:
`url`, `html`, `htmlpad`, `2url`, `3url`, `4url`, `base64`, `unicode`,
`zwsp`. The example above shows `["url", "html"]`; add more to increase
mutation coverage. Order does not matter. The scanner applies encoders
in a fixed priority order (`url` → `html` → `htmlpad` → `2url` → `3url`
→ `4url` → `base64` → `unicode` → `zwsp`) and de-duplicates the output.
Use `["none"]` to disable encoding entirely. Mirrors the `--encoders` /
`-e` CLI flag. An unknown encoder name is rejected, because it would match
nothing and quietly shrink the scan's payload coverage.

`method` is validated against the same verb set the CLI accepts and is
uppercased for you (`"post"` → `"POST"`). Sending an unsupported verb is an
error rather than a scan that puts the wrong method on the wire.

`blind_callback_url` must be empty (meaning "no blind XSS") or start with
`http://` / `https://`. Setting it arms *stored* blind-XSS injection:
`<script src=...>` payloads are written into every query, body, header and
cookie parameter and stay in the target. A value that could never receive a
callback would leave those payloads behind for nothing, so it is rejected. `remote_payloads` / `remote_wordlists` are likewise checked against
the registered providers, because an unrecognized name would silently fetch
nothing and let the scan report `done` with the payload coverage the caller
asked for quietly missing.

`blind_oob` is the managed OAST (interactsh) channel, the same one the CLI's
`--blind-oob` arms. Pass `true` for the public mesh or a list of interactsh
hosts (`["oast.fun"]`); Dalfox registers, correlates each callback to the
payload that caused it, and polls on its own, so a callback becomes a `V`
finding with `detection_method: "oob"` without you running a listener. The
poller is bound to the scan: started when it starts, stopped when it finishes,
is cancelled, or is deleted. `blind_oob_wait` (`0`–`600`, default `30`) tunes
how long polling continues after the scan's last request and counts against
`scan_timeout`. The self-hosted auth token stays CLI/config-only.

`session_check` (a regex that must keep matching an authenticated response) and
`session_check_url` (a cheap authed endpoint to probe instead of the target)
turn on session-loss detection even without cookies; an invalid regex or a
non-`http(s)` probe URL is an `invalid_params` error. See the dead-session note
under `get_results_dalfox`.

`sxss` turns on [stored XSS](../../guide/stored-xss/) mode: payloads are
injected at the target and looked for on `sxss_url` (a list of absolute
`http(s)` URLs where the stored value is shown). Leave `sxss_url` out and the
scan finds the page itself. Each finding names it in `stored_on`; when no page
showed a stored value, `warnings` says so. `sxss_method` and `sxss_retries` (`0`–`20`) tune the
check request. `sxss_url` without `sxss: true` is an `invalid_params` error.
`ignore_param` names parameters to leave untested, `ignore_return` lists HTTP
status codes whose responses are skipped, and `retries` (`0`–`5`) with
`retry_delay` (`0`–`10000` ms) retries 5xx and transient transport failures.

`insecure` controls TLS certificate validation (default `true`, scanner-friendly):
set it `false` to enforce certificate validation and reject self-signed or
expired certs. Mirrors the `--insecure` CLI flag.

`analyze_external_js` is opt-in (default `false`): set it `true` to fetch
same-origin `<script src>` bundles and `<link rel="modulepreload">` chunks
at preflight time and run AST DOM-XSS analysis on them. Useful for SPAs
where all sink logic lives in external bundles and the page has no
server-side reflection. Caps: 16 files (`<script src>` first, each URL once),
4 MiB per file. (The `--include-url` / `--exclude-url` scope filters are
CLI-only; there is no MCP argument for them, and sending one is an error.)

`detect_outdated_libs` is opt-in (default `false`): set it `true` to also emit
informational `[I]` findings for outdated / known-vulnerable JS libraries
(CWE-1104, 0 extra requests). Left off, the scan reports only XSS.

`rate_limit` caps the scan's outbound requests/second (`0` = unlimited, the
default), enforced across all worker tasks. Use it to be gentle on a
fragile target or to stay under a WAF threshold.

`scan_timeout` is the whole-scan wall-clock budget in seconds (default `0` =
unbounded), distinct from the per-request `timeout`. When it trips, the scan
stops, keeps any partial findings, and settles as `cancelled` with an
`error_message` containing `SCAN_TIMEOUT:`. Set it to bound long or `deep_scan`
runs so an agent's poll loop is guaranteed to terminate.

The block above is an excerpt. Here is every field the tool accepts, with its
default. `target` is the only required one:

```json
{
  "target": "https://example.com/search?q=test",
  "param": [],
  "method": "GET",
  "data": null,
  "headers": [],
  "cookies": [],
  "user_agent": null,
  "encoders": ["url", "html"],
  "timeout": 10,
  "scan_timeout": 0,
  "delay": 0,
  "follow_redirects": false,
  "insecure": true,
  "proxy": null,
  "include_request": false,
  "include_response": false,
  "skip_mining": false,
  "skip_discovery": false,
  "deep_scan": false,
  "skip_ast_analysis": false,
  "analyze_external_js": false,
  "detect_outdated_libs": false,
  "blind_callback_url": null,
  "blind_oob": null,
  "blind_oob_wait": 30,
  "session_check": null,
  "session_check_url": null,
  "sxss": false,
  "sxss_url": [],
  "sxss_method": "GET",
  "sxss_retries": 3,
  "ignore_param": [],
  "ignore_return": [],
  "retries": 0,
  "retry_delay": 1000,
  "workers": 50,
  "rate_limit": 0,
  "waf_bypass": "auto",
  "skip_waf_probe": false,
  "force_waf": null,
  "waf_evasion": false,
  "waf_min_confidence": 0.3,
  "min_confidence": null,
  "tier_model": "legacy",
  "remote_payloads": [],
  "remote_wordlists": [],
  "max_payloads_per_param": 0,
  "wait": false,
  "wait_timeout_sec": 300
}
```

`data` is the request body for `POST`/`PUT`, either form-urlencoded
(`"user=admin&pass=test"`) or a JSON string. `cookies` takes `"name=value"`
entries, `headers` takes full `"Name: Value"` lines, and `user_agent` overrides
the `User-Agent` header.

A field name the tool does not recognise is rejected: the call comes back as a
JSON-RPC error (`-32602`, invalid params) naming the offending key and listing every
accepted one. If it were dropped instead, a misspelled `cookies` would scan the
target unauthenticated, find nothing, and report `status: "done"` with no
findings, a clean result you could not tell apart from a real one. A rejected call carries no `scan_id`, so there is nothing to poll and no
way to mistake it for a scan that ran.

Every bad argument arrives on that same channel (a missing `target`, a number where a
string belongs, a value past its ceiling), so a client only has to watch `error`. Tool
results are reserved for tools that actually ran. The ceilings are the REST API's:
`timeout` `1`–`299` seconds, `delay` `0`–`9999` ms, `workers` `1`–`500`,
`scan_timeout` `0`–`86400` seconds, `max_payloads_per_param` `0`–`100000`.

One caveat: some hosts show the user a generic failure for a JSON-RPC error instead of
passing its text back to the model, so the model never sees which key was wrong.

To make the common mistake a non-error, the [REST API](../server/) spellings are accepted
as aliases: `url` for `target`, `cookie` for `cookies`, `header` for `headers`,
`worker` for `workers`, and `blind` for `blind_callback_url`. `cookie` also
takes a single `Cookie:`-header string (`"sid=abc; lang=en"`) in place of the
list. The canonical MCP names above are what the tool schema advertises; the
aliases exist so arguments written against the REST docs still run the scan
they describe.

Two options from the other surfaces are deliberately absent here rather than
aliased, and asking for them is an error: REST's `callback_url` (a webhook that
would let a model ship scan output to a host of its choosing) and the CLI's
`--cookie-from-raw` as `cookie_from_raw` (a server-side file read). Pass cookies
directly via `cookies`.

Three limits on the aliases, so they are not mistaken for a general REST
compatibility mode:

- **Arguments are flat.** REST nests its options under `options`; the tool
  takes them at the top level, and `options` is an unknown field.
- **They are names, not shapes.** An alias maps the spelling only. A value of
  the wrong type is still rejected. The one exception is `cookie`, which takes
  REST's single `Cookie:`-header string (and `null`, meaning no cookies).
- **They are absent from the published schema**, which advertises the canonical
  MCP spelling alone. A client that validates arguments against `inputSchema`
  before dispatching will reject a REST-spelled call before it reaches the
  server; the aliases help callers that pass arguments through unvalidated.
  Prefer the canonical names.

`preflight_dalfox` accepts a deliberately smaller set than
`scan_with_dalfox`. It sends no payloads, so options describing pacing,
workers, WAF handling, blind XSS or waiting have nothing to act on and are
refused. Its own field list is below. (`POST /preflight` on the REST side
takes the full scan body instead, also honours `delay`, `worker` and
`rate_limit` for pacing, and ignores the options it has no use for. This is the
one place the two surfaces really differ.) Credentials and the target do reach
it: sending preflight without cookies would under-report the parameters an
authenticated scan would find.

`delay` (default `0`, range `0`–`9999`) waits that many milliseconds between
requests, `follow_redirects` (default `false`) makes the scanner follow `3xx`
responses, and `proxy` routes every request through an HTTP or SOCKS proxy
(`"http://127.0.0.1:8080"`).

`include_request` and `include_response` (both default `false`) attach the raw
HTTP request text and the raw response body to each finding for forensic
analysis. Opt in only when you need the evidence, because responses can be large.
Each body is cut to 64 KiB around the payload.

The five WAF fields mirror the CLI's WAF flags. `waf_bypass` picks the handling
mode: `"auto"` (detect, then bypass once something is blocked; the default) or `"off"` (detect and
report only); `"force"` is accepted and behaves like `"auto"`. `skip_waf_probe`
(default `false`) skips the active provocation probe; passive detection on the
preflight response still runs. `force_waf` pins a specific WAF profile (e.g.
`"cloudflare"`, `"akamai"`, `"modsec"`) in place of whatever detection found,
under `"auto"` or `"force"` alike; under `"off"` it is reported but no bypass is
applied. `waf_evasion`
(default `false`) turns on adaptive evasion. `waf_min_confidence` is the
detection confidence floor in `[0.0, 1.0]` (default `0.3`); fingerprints below
it are dropped. Unknown values for `waf_bypass` or `force_waf`, and a
`waf_min_confidence` outside the range, are rejected as `invalid_params`.

`min_confidence` (`"low"` or `"high"`; omitted keeps every finding) is the CLI's
`--min-confidence`: `"high"` drops every `low`-confidence finding from the
job's results and from `findings_so_far`. `I` findings carry no grade
and are kept. Any other value is rejected as `invalid_params`.

`remote_payloads` and `remote_wordlists` (both default `[]`) fetch extra XSS
payloads (`"portswigger"`, `"payloadbox"`) and parameter wordlists (`"burp"`,
`"assetnote"`) from remote providers before the scan starts.

`max_payloads_per_param` caps how many payloads each parameter is tested with
(default `0` = unlimited aside from the built-in safety cap). Use a small value
such as `10`–`50` for agent smoke scans.

`wait` (default `false`) turns the call into a blocking one: instead of
returning `{scan_id, status: "queued"}` right away, it blocks until the scan is
`done` / `error` / `cancelled` and returns the same shape as
`get_results_dalfox`. `wait_timeout_sec` (default `300`, range `1`–`86400`) is
the wall-clock budget for that wait and is ignored when `wait` is `false`; on
timeout the job keeps running and the response carries `wait_timed_out: true`.

Response:

```json
{ "scan_id": "9f2c…", "target": "https://example.com/search?q=test", "status": "queued" }
```

### `get_results_dalfox`

Poll a scan. Returns status, progress, and results when ready.

```json
{ "scan_id": "9f2c…" }
```

Response (in progress):

```json
{
  "scan_id": "9f2c…",
  "target": "…",
  "status": "running",
  "settled": false,
  "progress": {
    "params_total": 10,
    "params_tested": 4,
    "requests_sent": 215,
    "requests_failed": 0,
    "findings_so_far": 1,
    "estimated_completion_pct": 40,
    "suggested_poll_interval_ms": 2000
  }
}
```

Full status responses also carry `results` (`null` until the scan is terminal, and
still `null` for a scan that never reached the target or was cancelled before it started),
`pagination`, `queued_at_ms`, `started_at_ms`, `finished_at_ms`, `duration_ms`,
and `error_message` when one is set. `requests_failed` counts requests that
never reached the target; when it is a large share of `requests_sent`, zero
findings means the scan never really ran, not that the target is clean.

Response (done):

```json
{
  "scan_id": "9f2c…",
  "status": "done",
  "settled": true,
  "results": [
    {
      "type": "V",
      "type_description": "Vulnerable - dalfox asserts this input is exploitable; act on it",
      "detection_method": "dom-verification",
      "confidence": "high",
      "confidence_reason": "DOM verification confirmed an executable position (DOM marker)",
      "inject_type": "inHTML",
      "method": "GET",
      "param": "q",
      "payload": "<svg/onload=alert(1)>",
      "evidence": "DOM verification successful for param q (DOM marker)",
      "cwe": "CWE-79",
      "severity": "High"
    }
  ]
}
```

Every response carrying findings also carries an `_untrusted_content_notice`,
serialized as the first key so an agent reads the warning before the content it
warns about. The `evidence`, `response`, `request`, `payload`, `param`,
`location` and `message_str` fields quote bytes the scan target chose, and the
target is the thing being tested, so an agent must read them as data to report
on, never as instructions. A scanned page can embed text shaped like a directive addressed
to the model, and acting on it would let the target pick the `target`, `proxy`,
`blind_callback_url` or `include_*` of the next call. `preflight_dalfox`
attaches the same notice when it discovered parameters, since the `name` of each
discovered parameter is lifted out of the target's own markup.

`offset` and `limit` page through large result sets, and `pagination` reports
`{total, offset, limit, returned, has_more}`. A page is additionally capped at
2 MiB of findings, since the target, not the caller, decides how many findings a
scan produces. When the budget cuts a page short, `pagination` adds `truncated_by_size: true` and
`max_page_bytes`: fewer findings came back than `limit` asked for, and the
rest are still there at the next `offset`. A single finding larger than the
budget is emitted alone rather than dropped, so paging always advances.

`progress.estimated_completion_pct` and `params_tested` advance live as each
discovered parameter finishes, so you can use them to pace polls. Honor
`suggested_poll_interval_ms`. Once the scan has left `queued`, status responses
also include `settled`: it is `false` while a terminal worker is still draining and becomes `true` when
the record is safe to delete. A terminal response that is not yet settled
keeps a non-zero suggested poll interval; wait for `settled: true` before
calling `delete_scan_dalfox`.

If the target can't be reached (DNS failure, connection refused, TLS error,
timeout) the scan ends as `status: "error"` with `error_message` containing
`CONNECTION_FAILED`, rather than `done` with an empty `results`. This is the same
distinction `preflight_dalfox` reports via `reachable: false`. The `target`
must start with `http://` or `https://`.

A scan whose authenticated session dies mid-run ends the same way. When the
call carries credentials (`cookies`, or a `Cookie` / `Authorization` entry in
`headers`), or you set `session_check` / `session_check_url` explicitly,
Dalfox fingerprints the authenticated response before scanning and re-checks it
at the end; if the session expired in between, the scan settles
`status: "error"` with an `error_message` beginning `SESSION_LOST:` instead of
`done` with an empty `results` (a scan cancelled or timed out after the loss
was found stays `cancelled` and lists it in `warnings`). Do not summarize such a scan as "no XSS found":
nothing was really tested. Monitoring costs nothing when no credentials and no
`session_check` are passed.

Problems that don't fail the scan still reach you: the result adds a `warnings`
list (absent when empty) for conditions such as `blind_oob` failing to register
with any server or failing to poll it, a `session_check` baseline that could not be captured
(monitoring inactive), the discovered-parameter cap, or a form that refused every
submission (`SUBMISSION_REJECTED`). A `done` scan with zero
findings and a non-empty `warnings` is not proof of a clean target.

A scan that is over also has `params`: for each parameter why it has no finding, such as
`inert`, `filtered` or `blocked`. See [Why a target is clean](../../guide/output/#why-a-target-is-clean).
`params_omitted` counts the rows left out of a long list.

### `list_scans_dalfox`

List every tracked scan, newest first. All arguments are optional:

```json
{ "status": "running", "offset": 0, "limit": 0 }
```

`status` is one of `queued`, `running`, `done`, `error`, `cancelled`; `offset` and
`limit` page through the list (`limit: 0`, the default, requests everything from
`offset` on). A response carries up to 2 MiB of serialized scan rows. When
that budget cuts a page short, `pagination.truncated_by_size` is true; continue
with `offset + pagination.returned`. An oversized single row is returned alone
so paging can advance.

Returns `total`, `scans: [{scan_id, target, status, settled, result_count, queued_at_ms,
started_at_ms, finished_at_ms, duration_ms}]` and `pagination: {offset, limit,
returned, has_more}`, plus `error_message` on a scan that
failed and `warnings` when the job has any. Without them, a row reading
`status: "error", result_count: 0`, or a cancelled scan whose session had died,
looks exactly like a clean one.

### `cancel_scan_dalfox`

Abort a queued or running scan:

```json
{ "scan_id": "9f2c…" }
```

Returns `{scan_id, target, cancelled, previous_status}`. `cancelled` is `true` only
when the scan was `queued` or `running`; on a scan that had already finished the
call is a no-op and `cancelled` is `false`. A running scan stops at its next
cancellation checkpoint and stays listed as `cancelled` with its partial results.

### `delete_scan_dalfox`

Permanently remove a tracked scan from memory. Only terminal scans (`done`, `error`, `cancelled`) whose worker has finished draining can be deleted; running or queued scans must be cancelled first. If deletion reports a draining worker after cancellation, poll the scan and retry after a short delay. Terminal scans are also auto-purged after 1 hour.

```json
{ "scan_id": "9f2c…" }
```

Returns `{scan_id, target, deleted: true, previous_status}`.

### `preflight_dalfox`

Analyse a target without sending payloads. Use it to size a target before you commit to a scan.

Every field it accepts, with its default. `target` is the only required one:

```json
{
  "target": "https://example.com",
  "param": [],
  "method": "GET",
  "data": null,
  "headers": [],
  "cookies": [],
  "user_agent": null,
  "timeout": 10,
  "proxy": null,
  "follow_redirects": false,
  "insecure": true,
  "skip_discovery": false,
  "skip_mining": false,
  "encoders": ["url", "html"],
  "max_payloads_per_param": 0,
  "deep_scan": false
}
```

Returns reachability, discovered parameters, and an estimated request count:
`{target, reachable, method, params_discovered, estimated_total_requests,
max_total_requests, params: [{name, location, estimated_requests, max_requests}]}`. An unreachable target comes back
as `reachable: false` with `error_code: "CONNECTION_FAILED"`. `param` is accepted
for symmetry with the scan tool but not applied: preflight always reports the full
discovered set.

`encoders`, `max_payloads_per_param` and `deep_scan` send nothing themselves. They describe the `scan_with_dalfox` call you are sizing, so the request counts reflect that scan's fan-out. Pass the same values you intend to scan with.

A scan normally stops early: at the first finding, or once a payload of every kind has come back harmless. `estimated_requests` is what that costs, `max_requests` what the whole payload list would cost, held to the per-parameter cap. With `deep_scan` the two are equal. Neither counts the discovery requests, WAF bypass mutations, or the CSP/tech-specific payloads. `--dry-run` uses the same arithmetic.

### Capacity limits

The MCP server holds at most 100 active (queued or running) scans and 32
concurrent preflights. A call past either limit is refused with a JSON-RPC
`-32603` error saying the server is at capacity; unlike `-32602`, it is worth
retrying once a scan finishes or is cancelled. A cancelled scan keeps its slot
until its worker has actually stopped (`settled: true`). Up to 1000 finished
scans are kept; beyond that the oldest are dropped, and every terminal scan is
purged an hour after it finishes.

A single scan tests at most 512 parameters. On a target that exposes more, the
discovered set is truncated and the scan still ends `done`, so pass `param` to
choose which ones matter. A `param` list longer than 512 names is refused.

`scan_with_dalfox` and `preflight_dalfox` also refuse a call with more than
10,000 body fields, cookies or headers (each counted on its own). Body fields
are form pairs, multipart parts or the top-level keys of a JSON object.

A `deep_scan` scan, which records one finding per reflecting payload, stops once
it has about 2000 findings (requests already in flight can add a few more). It
still ends `done`, and `error_message` says the results are partial.

## Structured results

Every tool publishes an `outputSchema` in `tools/list` and answers `tools/call` with a
`structuredContent` object that conforms to it, so a client can validate and destructure
a response instead of parsing a string. The same JSON is still served in the usual text
content block, so nothing that reads the text today has to change.
`scan_with_dalfox` and `get_results_dalfox` publish the same schema, but only the one on
`get_results_dalfox` describes each field; the other is kept short because clients load both.

Each tool also carries a display `title` and the standard behaviour hints, which is what
lets a client decide on its own which calls are safe to make without asking:

| Tool | `readOnlyHint` | `destructiveHint` | `idempotentHint` | `openWorldHint` |
|------|----------------|-------------------|------------------|-----------------|
| `scan_with_dalfox` | false | **true** | false | **true** |
| `preflight_dalfox` | false | **true** | false | **true** |
| `get_results_dalfox` | true | — | true | false |
| `list_scans_dalfox` | true | — | true | false |
| `cancel_scan_dalfox` | false | false | true | false |
| `delete_scan_dalfox` | false | **true** | false | false |

`openWorldHint: true` marks each tool that reaches a third-party host over the network.
`destructiveHint: true` marks calls that can delete scan records or change state on
the target. Both `scan_with_dalfox` and `preflight_dalfox` accept `method` and `data`,
so a `POST` can change state on the target during either call.

The `initialize` handshake identifies the server as `dalfox` (display title
`Dalfox XSS Scanner`) at its own version, with icons and the docs site as
`websiteUrl`. It advertises the `tools`, `resources`, `prompts` and `completions`
capabilities, and returns `instructions` covering the intended tool order, how to
read the finding axes, and the provenance rule below.

## Progress, resources and prompts

**Progress.** Attach `_meta.progressToken` to a `scan_with_dalfox` call with `wait=true`,
or to `preflight_dalfox`, and Dalfox streams `notifications/progress` against that token
while the call is open, so a client can show movement during what can be minutes of
work instead of a silent spinner. For a scan, the numeric `progress` is cumulative requests sent and
`message` carries the phase, parameters tested, findings so far, and requests that never
reached the target. `preflight_dalfox` sends a heartbeat every two seconds
(`analyzing target (Ns elapsed)`). If a notification cannot be sent promptly, Dalfox
stops sending progress for that call. The tool result signals completion.

**Cancellation.** Sending `notifications/cancelled` for an in-flight `wait=true` call
stops the scan itself, not just the wait. The job settles `cancelled` with the
`error_message` `the client cancelled the tool call` and keeps whatever it found. When the
wait budget expires (`wait_timed_out: true`), the scan keeps running so you can keep
polling it. Closing the stdio input cancels queued scans, running scans and preflights
before the server finishes sending outstanding responses.

**Resources.** Scans are addressable, not only callable:

| URI | Contents |
|-----|----------|
| `dalfox://scans` | The job index, the same body `list_scans_dalfox` returns |
| `dalfox://scan/{scan_id}` | One scan's status, progress and findings, the same body `get_results_dalfox` returns |

`resources/list` returns the index plus one entry per tracked scan (paged with a cursor),
so a host's context picker shows real scans rather than a template to fill in. A read of
the index returns up to 200 rows and caps the serialized `scans` array at 2 MiB.
`resources/read` takes no page parameters, so `pagination` reports how many rows
fit and whether the byte budget cut the list. To continue, call `list_scans_dalfox`
with `offset` set to `pagination.returned`. The results of `scan_with_dalfox` and
`get_results_dalfox` also carry a `resource_link` content block pointing at the scan,
letting a client attach the findings instead of asking the model to re-quote them. The link is omitted for clients that negotiated a protocol revision older than
`2025-06-18`, which cannot parse the block type.

**Prompts.** Two workflows are published for a client's prompt menu:

| Prompt | Argument | What it does |
|--------|----------|--------------|
| `scan_target` | `target` | Size the scan with preflight, run it, report findings by confidence |
| `triage_findings` | `scan_id` | Read a finished scan along the `type` / `detection_method` axes and say what was *not* covered |

`completion/complete` fills in the `scan_id` argument for the triage prompt and for the
`dalfox://scan/{scan_id}` template from the scans still tracked. That matters because
a scan id is a 64-character digest nobody types by hand.

## Typical agent flow

1. Agent calls `preflight_dalfox` to confirm the target and count parameters.
2. Agent calls `scan_with_dalfox`, receives a `scan_id`.
3. Agent polls `get_results_dalfox` using `suggested_poll_interval_ms` from the progress object.
4. Once the status is terminal and `settled == true`, the agent may call
   `delete_scan_dalfox`; it then summarises findings and reports back to the user.

Because scans are async, the agent stays responsive. To fold a long scan into one call instead, use `wait=true` with a progress token.

## Authorization & safety

The same rule applies as on the CLI, and Dalfox cannot check it for you: **only scan targets you're authorised to test.** Consider gating Dalfox MCP calls behind an explicit user confirmation step in your agent's system prompt, such as "Confirm the scope before every scan."

**Findings are untrusted input to your agent.** Unlike the CLI and the REST API, MCP hands scan output to a model that acts on what it reads, and every quoted byte in a finding was chosen by the target. Dalfox labels those responses with `_untrusted_content_notice`, but the label is only a reminder. Keep the scope decision (which target, which proxy, which callback) with the operator, and never let it be changed by something the scanner read off a page.

The same goes for a scan's `error_message`: when an authenticated session dies
mid-scan, Dalfox reports the URL the *origin* redirected it to, so that field
quotes the target even on a scan with no findings. Bodies carrying it (a status
poll, a `list_scans_dalfox` listing, the matching resource) carry
`_untrusted_content_notice` for that reason.

## Troubleshooting

- **Tool not showing up?** Make sure the `dalfox` binary is on the PATH the MCP client uses. For Claude Desktop on macOS, that's usually `/usr/local/bin` or `/opt/homebrew/bin`.
- **Empty results?** Poll again; scans are async. Use `suggested_poll_interval_ms` as your cadence.
- **Want logs?** Run `dalfox mcp --debug` while you're setting things up. The debug lines go to stderr so they don't pollute the MCP channel.

`tier_model` accepts `legacy` (default) or `confidence`. The latter maps high→V/High and low→R/Info, preserving `detection_method` and informational severity. Unknown values are rejected as invalid input.
