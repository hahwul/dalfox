+++
title = "REST API Server"
description = "Run Dalfox as a REST API server with asynchronous scan jobs, polling, cancellation, CORS, JSONP, webhooks, and API-key auth."
weight = 1
toc = true
+++

`dalfox server` starts a long-lived HTTP service that queues and runs scans asynchronously. You submit a scan, get back a `scan_id`, and poll or cancel it however you like.

## Starting the server

```bash
dalfox server
# listens on http://127.0.0.1:6664 by default
```

Common options:

```bash
export DALFOX_API_KEY="$(openssl rand -hex 16)"
dalfox server \
  --port 6664 \
  --host 0.0.0.0 \
  --log-file /var/log/dalfox.log
```

`--log-file` records every submitted target URL, which often carries the
credential that made the target worth scanning. On Unix a new log file is
created with mode `0600`. An existing file keeps the permissions it already
has, and the server warns at startup if group or other can read it. Adjust your
log shipper's uid rather than widening the file. If the log file can't be
opened, the server exits with an error instead of starting.

### Authentication

If `--api-key` is set (or `DALFOX_API_KEY` is exported), every request must include:

```
X-API-KEY: <key>
```

`Authorization: Bearer <key>` carries the same key, for clients and gateways
that only speak the standard header. When a request sends both, `X-API-KEY` is
the one checked.

If you don't set an API key, the server accepts unauthenticated requests; bind to `127.0.0.1` in that case. The server warns at startup when it is bound to a non-loopback address with no API key.

Nothing throttles or locks out a wrong key, so its length is the only thing
standing between an attacker who can reach the port and a valid key. Use at
least 24 random characters. The server warns at startup for anything shorter:

```bash
export DALFOX_API_KEY="$(openssl rand -hex 16)"
```

### Browser requests

Binding to `127.0.0.1` keeps the network out, but it does not keep *browsers*
out: a web page you happen to visit can make your own browser call a loopback
API. That matters here more than for most services: `GET /scan` starts a scan
from query parameters alone, and `callback_url` POSTs the findings anywhere. An
attacker never needs to read a response to get the results.

The server therefore refuses requests that a browser identifies as cross-site:

- an `Origin` header that isn't in `--allowed-origins`, or
- a `Sec-Fetch-Site` value other than `same-origin` or `none`, such as
  `cross-site` or `same-site` (browsers attach this header to every subresource
  load, including `<img>` and `<script>`).

Both are answered with `403`. Non-browser clients (curl, the CLI, agents, your
CI job) send neither header and are unaffected.

Without an API key, `GET /scan` also refuses a browser that opens the URL
directly, typed or bookmarked, because a site can redirect an ordinary link
there and the browser still reports it as typed. Start the scan with curl or
`POST /scan` instead. Opening the read-only routes in a browser still works.
The same applies to a web UI you serve from the same address over plain HTTP on
a LAN, where browsers don't say which site a request came from: let it use
`POST /scan`, and list its origin in `--allowed-origins`.

The `Host` header is checked the same way, which is what blocks DNS rebinding
(a hostname the attacker controls, re-resolved to your machine, which the
browser then treats as same-origin). `localhost`, the `--host` you bound to and
IP literals are accepted, except `0.0.0.0`, `[::]` and IPv4-mapped IPv6
addresses. Any other hostname must be listed:

```bash
# only needed when a proxy forwards a public hostname to dalfox
dalfox server --allowed-hosts "dalfox.internal,scan.corp.example"
```

To let a real web UI call the API, name its origin. That is the supported way
through the gate:

```bash
dalfox server --allowed-origins "https://app.example.com"
```

### CORS

```bash
dalfox server \
  --allowed-origins "https://app.example.com,https://admin.example.com" \
  --cors-allow-methods "GET,POST,OPTIONS,DELETE" \
  --cors-allow-headers "Content-Type,X-API-KEY,Authorization"
```

`*` on its own allows every origin (see below); a `*` inside an entry is a
wildcard (`https://*.example.com`). Regex is supported via `regex:^https://.*\.example\.com$`.

No CORS headers are sent at all unless `--allowed-origins` is set. When it is,
`--cors-allow-methods` defaults to `GET,POST,OPTIONS,PUT,PATCH,DELETE` and
`--cors-allow-headers` to `Content-Type,X-API-KEY,Authorization`.

Both forms are matched against the whole `Origin`, so a pattern never accepts a
longer host that happens to contain it: `regex:https://app\.example\.com` does
not match `https://app.example.com.evil.com`. Writing the anchors yourself is
fine but redundant. The flip side is that a pattern has to cover the port when
the origins it describes carry one (`regex:https://app\.example\.com(:8443)?`).
Exact entries are compared case-insensitively. A regex that doesn't compile is
dropped with a startup warning, so the origin it described gets `403`.

`--allowed-origins '*'` means every origin is allowed, which switches the
cross-site gate off the same way `--jsonp` does. The server warns at startup
when either is combined with no API key.

### JSONP

For browser clients that can't set custom headers:

```bash
dalfox server --jsonp --callback-param-name callback
# then GET /scan?target=...&callback=myFunction
```

JSONP is delivered to `<script src>` loads, which carry no `Origin` to check, so
enabling it switches off the cross-site gate described above. Any site can then
launch scans through this API and read the results. Pair it with
`--api-key`, or prefer CORS (`--allowed-origins`), which keeps the gate on. The
server prints a startup warning when `--jsonp` is enabled without an API key.

With `--jsonp` on, every endpoint honours the callback parameter: the body is
wrapped as `name(json);` and served as `application/javascript`. The callback
name can have up to 64 characters. Each dot-separated component starts with a
letter, `_` or `$` and can contain ASCII letters, digits, `_` and `$`. An invalid
name yields plain JSON.

## Endpoints

| Method | Path | What it does |
|--------|------|--------------|
| `POST` | `/scan` | Submit a new scan (JSON body) |
| `GET` | `/scan?target=...` | Submit a new scan (query string) |
| `GET` | `/scan/{id}` | Get scan status and results |
| `DELETE` | `/scan/{id}` | Cancel a queued or running scan |
| `GET` | `/scans` | List all scans (optional `?status=`) |
| `GET` | `/result/{id}` | Alias for `/scan/{id}` |
| `POST` | `/preflight` | Discover parameters without sending payloads |
| `GET` | `/health` | Server info + capability list |

Every response from these endpoints, success or failure, is the same
`{code, msg, data}` envelope served as `application/json`. On an error `code`
repeats the HTTP status, `msg` says what went wrong, and `data` is absent. The
handler-generated statuses you will see are `400` (invalid body or option),
`401` (missing or wrong API key), `403` (cross-site or
untrusted `Host`, see [Browser requests](#browser-requests)), `404` (unknown scan
id), `409` (purge of a scan that is still active or draining), `413` (body over
`--max-body-bytes`), `415` (body without a JSON `Content-Type`), `500` (a
preflight that failed inside the server), `503` (at capacity, with a
`Retry-After` header, exposed to allowed origins) and `504` (a
preflight that outlived its `scan_timeout` or the server's `--scan-timeout`). The exceptions are a CORS
preflight (`OPTIONS`), which answers `204` with no body (or a bare `403` when the
browser gate refuses it), and a path or method not in the table, which gets a
bare `404` / `405`. Every envelope also carries `Cache-Control: no-store` and
`X-Content-Type-Options: nosniff`.

### Submit a scan

```bash
curl -X POST http://127.0.0.1:6664/scan \
  -H "X-API-KEY: $DALFOX_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "target": "https://target.app?q=test",
    "options": {
      "worker": 50,
      "timeout": 10,
      "encoders": ["url", "html"],
      "blind": "https://callback.interact.sh"
    }
  }'
```

The scan target field is `target`, the same name the MCP `scan_with_dalfox` tool and the response use. `url` is accepted as an alias, both in the JSON body and as `?url=` in the `GET /scan` query string. The target must start with `http://` or `https://`; anything else is a `400`.

Options go under `options`. An unknown key, at the top level or inside
`options`, is rejected with `400` instead of being ignored, so a flat body such
as `{"target": ..., "worker": 5}` fails loudly rather than scanning with every
option dropped.

Response:

```json
{
  "code": 200,
  "msg": "ok",
  "data": {
    "scan_id": "9f2c…",
    "target": "https://target.app?q=test",
    "limits": { "rate_limit": 0, "scan_timeout": 0 }
  }
}
```

`limits` is what the scan runs with once the server's `--rate-limit` and
`--scan-timeout` caps are applied (`0` = unlimited), so a request that asked for
more than the server allows can see what it got.

### Poll status

```bash
curl -H "X-API-KEY: $DALFOX_API_KEY" http://127.0.0.1:6664/scan/9f2c…
```

Response (while running):

```json
{
  "code": 200,
  "msg": "ok",
  "data": {
    "target": "https://target.app?q=test",
    "status": "running",
    "settled": false,
    "progress": {
      "params_total": 12,
      "params_tested": 5,
      "requests_sent": 234,
      "requests_failed": 0,
      "findings_so_far": 1,
      "estimated_completion_pct": 41,
      "suggested_poll_interval_ms": 2000
    },
    "queued_at_ms": 1758700000000,
    "started_at_ms": 1758700000120,
    "finished_at_ms": null,
    "duration_ms": 8450
  }
}
```

- `results` comes with a `pagination` object: `{total, offset, limit,
  returned, has_more}`. `?offset=` and `?limit=` page through the findings
  (`limit=0`, the default, returns everything from `offset` on). One response
  carries at most 16 MiB of findings; when that cuts a page short,
  `pagination` adds `truncated_by_size: true` and `max_page_bytes`, and
  `has_more` is `true`. Read `has_more` and continue from
  `offset + returned` until it is `false`: findings with `include_response`
  from a `deep_scan` reach that size.
- `results` appears once the scan's worker has saved the findings of a
  `done` scan, or the partial findings of an `error` / `cancelled` one. To read
  the findings so far while a scan is still running, add `?partial=1`: the
  response then carries `results` and `"partial": true` until the worker
  settles. The list is provisional: when the scan ends it drops an `R` finding
  that a `V` on the same parameter already proves, so the settled list can be
  shorter. Each poll applies the current confidence filter and deduplication
  before rendering the requested page. A scan
  that never reached the target, or was cancelled before it started, has no
  `results` at all. A scan cancelled while running reports `cancelled` at once
  but only gains `results` when the worker drains, which can take a few seconds.
- `settled` becomes `true` once the scan is terminal and its worker has
  finished. Results can be available while the worker finishes sending a webhook.
- `error_message` is added when a scan failed, ran out of its `scan_timeout`,
  or was cancelled by a server shutdown (`SERVER_SHUTDOWN:`).
- `progress` is absent while the scan is still `queued`.
- `requests_failed` counts requests that never reached the target (connect,
  TLS, timeout). When it is a large share of `requests_sent`, the scan did not
  really run: read zero findings as "not scanned", not "clean".
- `suggested_poll_interval_ms` drops from `3000` to `2000` past 10% and to
  `1000` past 80%. It stays at `1000` while a terminal scan's worker is
  finishing and becomes `0` once `settled` is `true`.

### List scans

```bash
curl -H "X-API-KEY: $DALFOX_API_KEY" 'http://127.0.0.1:6664/scans?status=running'
```

`status` is one of `queued`, `running`, `done`, `error`, `cancelled`, in any
case (anything else is a `400`). `offset` and `limit` page through the list (`limit=0`, the
default, requests everything from `offset` on). A response carries up to 16 MiB
of serialized scan rows. When the budget cuts a page short,
`pagination.truncated_by_size` is true; continue with `offset + pagination.returned`.
An oversized single row is returned alone so paging can advance. Scans come back newest first:

```json
{
  "code": 200,
  "msg": "ok",
  "data": {
    "total": 1,
    "scans": [
      {
        "scan_id": "9f2c…",
        "target": "https://target.app?q=test",
        "status": "running",
        "result_count": 0,
        "queued_at_ms": 1758700000000,
        "started_at_ms": 1758700000120,
        "finished_at_ms": null,
        "duration_ms": 8450
      }
    ],
    "pagination": { "offset": 0, "limit": 0, "returned": 1, "has_more": false }
  }
}
```

A row also carries `error_message` whenever the scan has one (a failure, a
`scan_timeout` expiry, a capped `deep_scan`), so a failed scan can't be
mistaken for a clean one with `result_count: 0`. It carries `warnings` too when
the job has any (absent otherwise), so a cancelled scan whose session had already
died still shows its `SESSION_LOST:` line in the list.

### Cancel a scan

```bash
curl -X DELETE -H "X-API-KEY: $DALFOX_API_KEY" http://127.0.0.1:6664/scan/9f2c…
```

The response data is `{scan_id, target, cancelled, previous_status}`.
`cancelled` is `true` only when the scan was `queued` or `running`; on a scan
that had already finished the call is a no-op and `cancelled` is `false`. A
cancelled scan stays listed with whatever partial results it gathered.

To remove a terminal record, append `?purge=1`; the data is then
`{scan_id, target, deleted: true, previous_status}`, and a scan that is still
`queued` or `running` is refused with `409`. So is a cancelled scan whose worker
is still draining: purging it would drop its concurrency slot while the worker
runs. Retry once it settles; a worker wedged past the 5-minute drain grace
becomes purgeable.

### Preflight (no attack)

```bash
curl -X POST http://127.0.0.1:6664/preflight \
  -H "X-API-KEY: $DALFOX_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"target":"https://target.app"}'
```

Use it to see what a scan would cover before you start one.

The body is the same `{target, options}` shape as `POST /scan`. The data comes
back as `{target, reachable, method, params_discovered, estimated_total_requests,
max_total_requests, params: [{name, location, estimated_requests, max_requests}]}`. An unreachable target returns
`reachable: false` with `error_code: "CONNECTION_FAILED"` and no parameters.
Preflight is not silent on the wire: discovery and mining send real requests,
paced by the request's `delay`, `worker` and `rate_limit` (and capped by the
server's `--rate-limit`). It is bounded by the request's `scan_timeout` and the
server's `--scan-timeout`, and answers `504` when that runs out. At most 32
preflights run at once; beyond that the server answers `503`.

A scan normally stops early: at the first finding, or once a payload of every kind has come back harmless. `estimated_requests` is what that costs, `max_requests` what the whole payload list would cost, held to the per-parameter cap. With `deep_scan` the two are equal. Neither counts the discovery requests, WAF bypass mutations, or the CSP/tech-specific payloads.

Preflight reports the full discovered set: `param` and `ignore_param` are not
applied to it. `sxss` is, because a stored-XSS scan tests inputs that ordinary
discovery drops for not reflecting.

### Health

```bash
curl http://127.0.0.1:6664/health
```

Returns `status: "ok"`, `version`, `auth_required`, `scans`, and `endpoints` (the supported endpoints, each as `{method, path, description}`). Good for uptime checks. It needs no API key, but the browser gate in [Browser requests](#browser-requests) still applies.

`scans` is `{active, max_concurrent}`: how many scans hold a slot right now
against `--max-concurrent-scans` (`0` = no cap), so a client can check for room
before it submits. It is `null` for a caller that did not send the API key.

## ScanOptions reference (request body)

```jsonc
{
  "target": "https://target.app",
  "options": {
    "worker": 50,
    "delay": 0,
    "timeout": 10,
    "rate_limit": 0,
    "scan_timeout": 0,
    "blind": "https://callback.interact.sh",
    "method": "POST",
    "data": "user=test",
    "header": ["Authorization: Bearer token"],
    "cookie": "session=abc123; lang=en",
    "user_agent": "Custom",
    "encoders": ["url", "html"],
    "remote_payloads": ["portswigger"],
    "remote_wordlists": ["burp"],
    "include_request": false,
    "include_response": false,
    "callback_url": "https://your-webhook.example/dalfox",
    "param": ["q", "id:query"],
    "proxy": "http://127.0.0.1:8080",
    "insecure": true,
    "follow_redirects": false,
    "skip_mining": false,
    "skip_discovery": false,
    "deep_scan": false,
    "skip_ast_analysis": false,
    "analyze_external_js": false,
    "detect_outdated_libs": false,
    "waf_bypass": "auto",
    "skip_waf_probe": false,
    "force_waf": "cloudflare",
    "waf_evasion": false,
    "waf_min_confidence": 0.3,
    "max_payloads_per_param": 0,
    "min_confidence": "high",
    "tier_model": "legacy",
    "blind_oob": true,
    "blind_oob_wait": 30,
    "session_check": "Sign out",
    "session_check_url": "https://app/me",
    "sxss": true,
    "sxss_url": ["https://app/comments"],
    "sxss_method": "GET",
    "sxss_retries": 3,
    "ignore_param": ["csrf_token"],
    "ignore_return": [302, 404],
    "retries": 0,
    "retry_delay": 1000
  }
}
```

Fields mirror the CLI flags. See the [CLI reference](../../reference/cli/) for meaning and defaults.
`cookie` is a single `Cookie:` header value; a list of `name=value` strings is
also accepted and joined with `; `. The [MCP](../mcp/) spellings are accepted
as aliases, so an argument dict written for `scan_with_dalfox` works here too:
`cookies` for `cookie`, `headers` for `header`, `workers` for `worker`, and
`blind_callback_url` for `blind`.

Numeric options are range-checked and an out-of-range value is a `400`:
`timeout` `1`–`299` seconds, `delay` `0`–`9999` ms, `worker` `1`–`500`,
`scan_timeout` `0`–`86400` seconds, `max_payloads_per_param` `0`–`100000`,
`sxss_retries` `0`–`20`, `retries` `0`–`5`, `retry_delay` `0`–`10000` ms. The two
retry caps are lower than the CLI's: a retry backoff does not stop for a cancel,
so every retry is time a cancelled scan keeps sending.

`detect_outdated_libs` is opt-in (default `false`): set it `true` to also report
outdated / known-vulnerable JS libraries as informational `[I]` findings
(CWE-1104, 0 extra requests). The same key works as a `GET /scan` query parameter.
`insecure` defaults to `true` (TLS certificate verification is skipped, matching
the CLI scanner default); send `"insecure": false` (or `?insecure=false` on
`GET /scan`) to enforce certificate validation.

`proxy` and `callback_url` are validated at submission, and an unusable value
is a `400`. `callback_url` must be `http://` or `https://` (empty means no
webhook).

`analyze_external_js` is opt-in (default `false`): set it `true` to fetch
same-origin `<script src>` bundles and `<link rel="modulepreload">` chunks
at preflight time and AST-analyze them for DOM XSS. Useful for SPAs whose
sink logic lives entirely in external bundles. Off by default because it costs extra requests.

`rate_limit` caps the scan's outbound requests/second (`0` = unlimited, the
default), enforced across all worker tasks. The server-wide `--rate-limit` flag
is an upper bound: a request may ask for a lower rate but cannot exceed or
disable it.

`max_payloads_per_param` caps how many payloads each discovered parameter is
tested with (default `0` = no explicit cap, the built-in payload safety cap
still applies). Use a small value (e.g. `10`–`50`) for smoke scans. Mirrors the
MCP scan tool's field of the same name.

The five WAF fields mirror the CLI's WAF flags and are all optional. Omit them
and the scanner defaults apply. `waf_bypass` selects the handling mode:
`"auto"` (detect, then bypass once something is blocked; the default) or `"off"` (detect and report
only); `"force"` is accepted and behaves like `"auto"`. `skip_waf_probe`
(default `false`) skips the active provocation probe; passive detection on the
preflight response still runs. `force_waf` pins a specific WAF profile (e.g.
`"cloudflare"`) in place of whatever detection found, under `"auto"` or
`"force"` alike; under `"off"` it is reported but no bypass is applied. `waf_evasion` (default `false`)
enables adaptive evasion. `waf_min_confidence` is the detection confidence floor
in `[0.0, 1.0]` (default `0.3`); fingerprints below it are discarded.
`min_confidence` (`"low"` or `"high"`; omitted keeps every finding) is the CLI's
`--min-confidence`: `"high"` drops every `low`-confidence finding from the job's
results. `I` findings carry no grade and are kept. `GET /scan` takes it as a
query parameter.

`method`, `encoders`, `remote_payloads`, `remote_wordlists`, `waf_bypass`,
`force_waf` and `min_confidence` are checked against the same values the CLI
accepts, and an unknown value is a `400`. `method` is uppercased for you
(`"post"` → `"POST"`). Each `header` entry must be in `Name: value` form, and a
`header`, `user_agent` or `cookie` value that can't be sent as an HTTP header
(a control character, for example) is also a `400`.

`blind` must be empty (meaning "no blind XSS") or an absolute `http://` /
`https://` URL; anything else is a `400`. Setting it arms *stored* blind-XSS
injection: `<script src=...>` payloads are written into every query, body,
header and cookie parameter and stay in the target.

`blind_oob` is the managed OAST (interactsh) channel, the server/MCP equivalent
of the CLI's `--blind-oob`: pass `true` for the public mesh or a list of up to
8 server hosts (`["oast.fun","oast.me"]`). Dalfox registers, polls, and
correlates each callback to the payload that caused it, so you don't run a
listener yourself. A callback becomes a `V` finding with
`detection_method: "oob"`. The poller is bound to the job: it is
started when the scan starts and stopped when it ends, is cancelled, or is
deleted, and it counts against the job caps. `blind_oob_wait` (`0`–`600`,
default `30`) is how long to keep polling after the scan's last request; it
counts against `scan_timeout`. On `GET /scan`, `?blind_oob=true` or
`?blind_oob=oast.fun,oast.me` select the same thing. The self-hosted auth token
(`--blind-oob-secret`) stays CLI/config-only.

`session_check` (a regex that must keep matching an authenticated response) and
`session_check_url` (a cheap authed endpoint to probe instead of the target)
turn on session-loss detection even without cookies (see the dead-session note
further down). A regex that does not compile or a non-`http(s)` probe URL is a
`400`.

`sxss` turns on [stored XSS](../../guide/stored-xss/) mode: payloads are
injected at the target and looked for on `sxss_url` (a list of absolute
`http(s)` URLs). Leave `sxss_url` out and the scan finds the page itself. Each
finding names it in `stored_on`; when no page showed a stored value, `warnings`
says so.
`sxss_method` (default `GET`) is the method of that check request and
`sxss_retries` (default `3`) how often it is repeated for a store that shows up
late. `sxss_url` without `sxss: true` is a `400`, because the URL would never be
read.

`ignore_param` lists parameter names to leave untested (a CSRF token, say), and
`ignore_return` lists HTTP status codes (`100`–`599`) whose responses are
skipped. `retries` (default `0`) retries a request that failed with a 5xx or a
transient transport error, waiting `retry_delay` ms (default `1000`, doubling
per attempt) in between; a `429` is retried regardless.

`scan_timeout` is the whole-scan wall-clock budget in seconds (default `0` =
unbounded), distinct from the per-request `timeout`. When the budget is reached
the scan stops, keeps whatever partial findings it gathered, and settles as
`cancelled` with an `error_message` containing `SCAN_TIMEOUT:` (so you can tell
a timeout apart from a client-issued cancel). The server-wide `--scan-timeout`
flag caps every submitted scan the same way `--rate-limit` does.

### GET /scan query parameters

`HEAD /scan` returns `405 Method Not Allowed`. Use `HEAD /health` for a
liveness check without submitting a scan.

`GET /scan` takes the same option names as query parameters, `url` for
`target` included; the MCP aliases (`workers`, `headers`, `cookies`,
`blind_callback_url`) are not read here. As in the JSON body, an unknown query
parameter is a `400`; the JSONP callback parameter and jQuery's `_` cache-buster
are the two exceptions. List options
(`encoders`, `param`, `remote_payloads`, `remote_wordlists`, `ignore_param`,
`ignore_return`) are comma-separated. `sxss_url` is the exception: a comma is
legal inside a URL, so the query takes one URL whole (use `POST` for several). `header` packs several headers into one value and is split
only at a comma that starts a new `Name:`, so a comma inside a value such as
`Accept: text/html,application/xhtml+xml` survives. Booleans read `1`, `true`,
`yes` or `on` (any case) as true and anything else as false. A number that is
present but unparseable is a `400`. `method` defaults to `GET` and `encoders`
to `url,html`.

### Completion webhook

HTTPS webhooks always verify the recipient's certificate, including when the
scan uses `insecure=true`.

When `callback_url` is set, the server POSTs one JSON body to it when the scan
ends, whichever way it ends (including a scan cancelled before it started). For
a scan cancelled mid-run the POST goes out once the worker has drained, not at
the moment of the `DELETE`:

```json
{
  "scan_id": "9f2c…",
  "status": "done",
  "target": "https://target.app?q=test",
  "url": "https://target.app?q=test",
  "results": [],
  "pagination": { "total": 0, "offset": 0, "limit": 0, "returned": 0, "has_more": false },
  "error_message": null,
  "queued_at_ms": 1758700000000,
  "started_at_ms": 1758700000120,
  "finished_at_ms": 1758700008570,
  "duration_ms": 8450
}
```

`status` is `done`, `error` or `cancelled`, the same value `GET /scan/{id}`
reports. `error_message` is that endpoint's `error_message` too: `null` for a
clean finish or a plain cancel, otherwise the reason (target unreachable, a
`scan_timeout` expiry, lost session, worker panic, server shutdown). A `warnings` list is added
when the job has one, exactly as `GET /scan/{id}` reports it. The four timing
fields are that endpoint's too. `results` is the first page that endpoint
serves, under the same 16 MiB budget: when `pagination.has_more` is `true`,
fetch the rest from `GET /scan/{id}?offset=`. `url` repeats `target` for subscribers written
against the older body. The POST goes through the
scan's own proxy, always verifies the receiver's TLS certificate (`insecure`
covers only the target), times out after 10 seconds, and is not retried.

### Server flags worth setting

- `--rate-limit <rps>`: cap every scan's outbound request rate (protects
  targets). `0` or unset means unlimited.
- `--scan-timeout <secs>`: hard wall-clock budget per scan (`0` or unset means
  unbounded). Bounds long or `deep_scan` jobs so one target can't pin a worker
  indefinitely. Also bounds `POST /preflight`, which answers `504` on expiry.
- `--max-concurrent-scans <n>`: reject new submissions with `503` once `n`
  scans are queued/running (default `100`, `0` = unlimited). Bounds memory and
  the blocking pool against a flood of submissions. A cancelled scan keeps its
  slot until its worker has actually stopped (at most five minutes), so a
  cancel does not free capacity instantly.
- `--max-body-bytes <n>`: request-body cap for `POST /scan` and `/preflight`
  (default `1048576` = 1 MiB). An oversized body is refused with `413` before
  the handler parses it.
- Connections have fixed limits, with no flag. Each gets 60 seconds to send a
  request head (so an idle keep-alive connection is closed after 60 seconds),
  60 seconds to send its whole body, and is dropped when it stops reading a
  response for 60 seconds. A request the server is still working on, such as a
  long `/preflight`, is not affected. Open connections are capped at half the
  process's open-file limit (128 where the limit cannot be read); past the cap
  new ones wait. A client that pools connections should expect idle ones to be
  closed and retry on a fresh one.
- Log lines go to stdout through a bounded queue, so a log reader that exits
  or stops reading never stops the server; lines are dropped while it is not
  keeping up. `--log-file` is written directly and keeps every line.
- `--max-retained-scans <n>`: cap on finished scans kept in memory (default
  `1000`, `0` = unlimited). `--max-concurrent-scans` only counts active scans,
  so without this a flood of quick scans holds every result (response bodies
  included, when `include_response` was set) until the retention TTL.
  Once the cap is hit the oldest finished scans are dropped; queued and running
  scans are never dropped.
- `--retention-secs <secs>`: how long a finished scan stays readable (default
  `3600`). Expired scans are swept at most once a minute, on the next request,
  so this is not a precise deadline. `0` turns the TTL off, leaving
  `--max-retained-scans` as the only bound; with both at `0` nothing is ever
  dropped, and the server warns at startup.
- `--allowed-hosts <names>`: extra hostnames accepted in the request `Host`
  header, on top of the bind host, `localhost`, and any IP literal. Needed when
  a reverse proxy forwards a public hostname; see
  [Browser requests](#browser-requests).

## Job lifecycle

```
queued → running → done
                 ↘ error
                 ↘ cancelled
queued → cancelled
```

Terminal states (`done`, `error`, `cancelled`) are sticky. A queued scan can be
cancelled before it starts. Jobs live in memory only: a finished scan is kept
for one hour by default (`--retention-secs`), or until `--max-retained-scans`
evicts it, and nothing survives a
restart. On `SIGINT`/`SIGTERM` the server stops accepting connections, waits up
to 10 seconds for HTTP responses already in flight, and cancels every scan still
queued or running. New scan submissions, new preflights, and interrupted
preflights receive `503` during shutdown. The server then gives the cancelled
scans up to 30 seconds to stop, so each fires its
completion webhook with `status: "cancelled"`, its partial results, and an
`error_message` beginning `SERVER_SHUTDOWN:`. A scan that has not stopped by
then dies with the process, as does every scan when a supervisor kills the
server sooner (`docker stop` allows 10 seconds by default; raise it with `-t`).
A second signal skips the wait and exits at once.

A single scan tests at most 512 parameters. On a target that exposes more, the
discovered set is truncated and the scan still ends `done`, with a
`discovered params capped to 512 (dropped N)` entry in `warnings` and in the
server log. Split such a target with `param` if every parameter matters. If only
fields of a large JSON body were left out, the entry reads
`N fields of the JSON body are left out`. A
`param` list longer than 512 names is refused with `400`.

`/scan` and `/preflight` also refuse a request with more than 10,000 body
fields, cookies or headers (each counted on its own) with `400`. Body fields are
form pairs, multipart parts or the top-level keys of a JSON object.

A `deep_scan` scan, which records one finding per reflecting payload, stops once
it has about 2000 findings (requests already in flight can add a few more). It
still ends `done`, and `error_message` says the results are partial.

A target that can't be connected to (DNS failure, connection refused, TLS
error, timeout) ends as `error` with an `error_message` of
`target unreachable: connection failed (CONNECTION_FAILED)`. It does not end
`done` with zero findings, so you can tell "scanned, nothing found" apart from
"never reached the host." Use `POST /preflight` first if you want to check
reachability without launching a scan.

The same rule covers a dead session. When the scan request carries credentials
(a `cookie`, or a `Cookie` / `Authorization` entry in `header`), or you set
`session_check` / `session_check_url`, Dalfox fingerprints the authenticated
response before scanning and re-checks it when the scan ends.
If the session expired in between (every later request answered by a login page,
nothing reflecting), the scan ends as `error` with an `error_message` beginning
`SESSION_LOST:` and the signal that fired, rather than `done` with zero
findings. Partial results stay attached. A scan cancelled or stopped by
`scan_timeout` after the loss was found stays `cancelled` and lists the
`SESSION_LOST:` line in `warnings`. For a scan with no credentials and no
`session_check` the monitoring is off and costs nothing.

Softer problems that don't fail the scan still reach you: `GET /scan/{id}` adds
a `warnings` list (absent when empty) for conditions such as `blind_oob` failing
to register with any server or failing to poll it, a `session_check` baseline that could not be
captured (monitoring inactive), or the discovered-parameter cap. A `done` scan
with zero findings and a non-empty `warnings` is not proof of a clean target.

Once a scan is over, `params` says for each parameter why it has no finding, such as
`inert`, `filtered` or `blocked`. See [Why a target is clean](../../guide/output/#why-a-target-is-clean).
`params_omitted` counts the rows left out of a long list.

## Running under systemd

```ini
# /etc/systemd/system/dalfox.service
[Unit]
Description=Dalfox scanner service
After=network.target

[Service]
ExecStart=/usr/local/bin/dalfox server --port 6664 --host 127.0.0.1 --log-file /var/log/dalfox/dalfox.log
EnvironmentFile=/etc/dalfox/server.env
LogsDirectory=dalfox
LogsDirectoryMode=0700
NoNewPrivileges=true
Restart=on-failure
User=dalfox

[Install]
WantedBy=multi-user.target
```

Keep the API key in a file only root can read. Every local user can read an
`Environment=` value in the unit with `systemctl show`.

```bash
sudo useradd --system --shell /usr/sbin/nologin dalfox
sudo install -d -m 0700 /etc/dalfox
printf 'DALFOX_API_KEY=%s\n' "$(openssl rand -hex 16)" | sudo install -m 0600 /dev/stdin /etc/dalfox/server.env
sudo systemctl enable --now dalfox
```

## Security notes

- **Bind to localhost** unless you need remote access. That keeps the network
  out, but it is not a security boundary on its own: a web page you visit can
  reach a loopback API through your own browser. The cross-site and `Host` gate
  in [Browser requests](#browser-requests) is what blocks that.
- **Always set `--api-key`** on a remote bind.
- **Keep the API key out of logs.** Dalfox does not log it, but reverse proxies might.
- **Put it behind TLS** (nginx, Caddy, Traefik) if you expose it over a network.
- **`callback_url` and the scan target are server-side requests.** Dalfox is a
  URL scanner: it dials whatever target you submit, and on completion it POSTs
  the result JSON to `callback_url`. Only `http(s)` schemes are dialed, but the
  host is not filtered: loopback, link-local (e.g. cloud metadata at
  `169.254.169.254`), and private addresses are all reachable. On an
  unauthenticated bind this is a server-side request forgery and exfiltration
  primitive for anyone who can submit a scan, so set `--api-key` and restrict
  egress when exposing the API to untrusted callers.
- **`--jsonp` makes `GET` endpoints readable cross-origin** via `<script>`,
  which the CORS allow-list doesn't cover. A script load also carries no
  `Origin` to check, so it switches off the cross-site gate too. Enable it only
  when you intend that, and pair it with `--api-key`.
- **Bound scan runtime with `--scan-timeout`.** The per-request `timeout` only
  caps a single HTTP request; a scan with many parameters and payloads (or
  `deep_scan`) can still run for a long time. Set `--scan-timeout <secs>` so
  every submitted scan has a hard wall-clock budget and a single slow target
  can't tie up a worker indefinitely.

`tier_model` accepts `legacy` (default) or `confidence`. The latter maps high→V/High and low→R/Info, preserving `detection_method` and informational severity. Unknown values are rejected as invalid input.
