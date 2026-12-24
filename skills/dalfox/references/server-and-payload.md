# Server Mode & Payload Subcommand

## dalfox server

Runs an async HTTP API (axum) that exposes the same scanning engine.

### Key Flags

| Flag | Default | Purpose |
|------|---------|---------|
| `-p, --port` | 6664 | Listen port |
| `-H, --host` | 127.0.0.1 | Bind address (use 0.0.0.0 carefully) |
| `--api-key` | (none) | Key every request must send, as `X-API-KEY` or `Authorization: Bearer` (or `DALFOX_API_KEY` env) |
| `--log-file` | (none) | Plain-text log file (no ANSI). Created `0600` on Unix; an existing file keeps its mode and is warned about if group/other-readable |
| `--rate-limit` | 0 (unlimited) | Server-wide ceiling on each scan's req/sec; a request's `rate_limit` may go lower, never higher or off |
| `--scan-timeout` | 0 (unbounded) | Server-wide ceiling on each scan's wall-clock seconds; also bounds `POST /preflight` (`504`) |
| `--max-concurrent-scans` | 100 | Active (queued + running) cap; past it `POST`/`GET /scan` → `503` with `Retry-After`. `0` = no cap |
| `--max-retained-scans` | 1000 | Finished jobs kept in memory; oldest evicted first. `0` = no cap |
| `--retention-secs` | 3600 | Seconds a finished job stays readable (swept at most once a minute). `0` = no TTL |
| `--max-body-bytes` | 1048576 | Request-body limit for `POST /scan` and `/preflight` (`413` past it) |
| `--allowed-hosts` | (none) | Extra `Host` header names accepted (DNS-rebinding gate). Set it behind a reverse proxy that forwards a public hostname |
| `--allowed-origins` | (none) | Comma-separated. Supports `*`, exact origins (case-insensitive), `regex:<pattern>`. Patterns match the whole `Origin` (anchored), so a longer host that merely contains one is refused — and a pattern must cover the port. `*` switches the cross-site gate off, like `--jsonp` |
| `--jsonp` | false | Enable JSONP (wraps responses in callback function) |
| `--callback-param-name` | `callback` | JSONP callback query parameter |
| `--cors-allow-methods` | GET,POST,... | |
| `--cors-allow-headers` | Content-Type,X-API-KEY,... | |

### Endpoints (axum paths)

- `POST /scan` — submit scan. Body is `{"target": "https://…", "options": {…}}`; a flat option dict is an unknown field → `400`
- `GET /scan` — submit via query params (JSONP friendly). Without an API key, a browser opening the URL gets `403`; use curl or `POST /scan`
- `GET /scan/{id}` — status + results; `?partial=1` adds the findings so far (`"partial": true`) while the scan is still running. `results` comes with `pagination` `{total, offset, limit, returned, has_more}`; page with `?offset=&limit=`. A response carries at most 16 MiB of findings (`truncated_by_size`), so read `has_more` and continue from `offset + returned`
- `DELETE /scan/{id}` — cancel
- After cancellation, poll `GET /scan/{id}` until `settled: true`. A scan can report `cancelled` while its worker is still saving partial results. Follow `progress.suggested_poll_interval_ms` while the worker finishes.
- `GET /scans` — list jobs (supports `?status=running`)
- `GET /result/{id}` — alias of `/scan/{id}`
- `POST /preflight` — discovery only. During server shutdown, new and interrupted preflights receive `503`.
- `GET /health` — liveness; with the API key also `scans: {active, max_concurrent}` (room before a `503`)
- `HEAD /health` — liveness without a response body. `HEAD /scan` returns `405`.

Jobs are in-memory only. On `SIGINT`/`SIGTERM` the server refuses new scans (`503`), cancels active ones and waits up to 30s for them, so each still fires its webhook (`status: "cancelled"`, partial results, `error_message` starting `SERVER_SHUTDOWN:`). A second signal exits at once. Same `queued / running / done / error / cancelled` lifecycle as MCP.

### `options` keys (POST body / GET query)

Same names and validation as MCP `scan_with_dalfox` (see `mcp.md`), with these differences:

| REST key | MCP name (accepted here as an alias) | Note |
|----------|--------------------------------------|------|
| `cookie` | `cookies` | One `Cookie` header string (`"sid=a; lang=en"`) or a list |
| `header` | `headers` | List; on `GET /scan` one `header=` value, split into headers |
| `worker` | `workers` | |
| `blind` | `blind_callback_url` | |
| `callback_url` | — (refused on MCP) | Receives the result by POST. HTTPS always verifies the recipient's certificate. |

No `wait` / `wait_timeout_sec` — poll `GET /scan/{id}`. List values on `GET /scan` are comma-separated (`?param=q,id&encoders=url,html`). `POST /preflight` takes the same `{"target", "options"}` body.

```bash
curl -s -X POST http://127.0.0.1:6664/scan -H 'Content-Type: application/json' -H "X-API-KEY: $KEY" \
  -d '{"target":"https://target/?q=1","options":{"param":["q"],"skip_mining":true,"max_payloads_per_param":20}}'
```

Blind OOB and session-loss detection reach parity with the CLI here: the `options` body (and `GET /scan` query) accept `blind_oob` (`true` / server list — `?blind_oob=true` or `?blind_oob=oast.fun,oast.me`), `blind_oob_wait`, `session_check`, and `session_check_url`. The OOB poller is started and stopped with the job (cancel/delete stop it; it counts against the job caps). A job whose authenticated session dies mid-scan settles `status: "error"` with `error_message` starting `SESSION_LOST:` rather than a false `done` (cancelled/timed out after the loss: stays `cancelled`, `SESSION_LOST:` goes to `warnings`). `--blind-oob-secret` (self-hosted auth) stays CLI/config-only; `--state-file` resume is CLI-only by design (jobs are in-memory). `GET /scan/{id}` adds a `warnings` list (absent when empty) for non-fatal conditions — OOB registration or polling failed, session monitoring inactive, params capped — so a `done` with zero findings is never silently read as clean.

`POST`/`GET /scan` require an `http(s)` `target` (`url` is a legacy alias; other schemes → `400`, like `/preflight`). Unknown keys in the body, in `options`, or in the `GET /scan` query → `400`. The submit reply is `{scan_id, target, limits: {rate_limit, scan_timeout}}`, where `limits` is what the scan runs with after the server-wide caps (`0` = unlimited). An unreachable target ends as `error` (message contains `CONNECTION_FAILED`), not `done` with zero findings. `GET /scan` numeric query params (`worker`/`delay`/`timeout`/`rate_limit`/`scan_timeout`/`max_payloads_per_param`) that are present but unparseable → `400` rather than silently using the default. `progress.params_tested` advances live during the scan.

Body errors: over `--max-body-bytes` → `413`, no JSON `Content-Type` → `415`, malformed JSON or schema errors → `400`, as is a `param` list naming more than 512 parameters or a request with more than 10,000 body fields, cookies or headers (each counted on its own). Each connection gets 60s for a request head (idle keep-alive included), 60s for the whole body, and is dropped after 60s of not reading a response; open connections are capped at half the process's open-file limit. `POST /preflight` is bounded by `--scan-timeout` (`504` on expiry). `DELETE /scan/{id}?purge=1` is `409` while a cancelled scan's worker is still draining. The completion webhook body carries `target` (`url` repeats it for older subscribers), `results` as the first page `GET /scan/{id}` serves plus the same `pagination` (fetch the rest there when `has_more`), the job timing (`queued_at_ms`, `started_at_ms`, `finished_at_ms`, `duration_ms`), `error_message` (null unless the scan errored, timed out, lost its session or was cancelled by a server shutdown) and, when non-empty, the same `warnings` list.

**Webhook/SSRF**: `callback_url` (and the scan target itself) are dialed server-side with no host filtering — loopback/link-local/private hosts are reachable. Set `--api-key` and restrict egress on untrusted binds. `--jsonp` exposes the API cross-origin (bypasses the CORS allow-list); enable deliberately.

**Authentication**: when `--api-key` is set, every endpoint requires it in `X-API-KEY` (or `Authorization: Bearer <key>`) except `GET /health` and the `OPTIONS` CORS preflights — a browser attaches no key to a preflight. Reads (`GET /scan/{id}`, `/scans`) are included. `/health` and the preflights stay key-free but are still subject to the cross-site/`Host` gate. There is no per-caller identity: any caller holding the key can read or cancel any scan. Nothing rate-limits a wrong key, so use at least 24 random characters (the server warns below that).

**JSONP**: with `--jsonp`, every endpoint wraps its response when the callback query parameter is present (in practice a browser `<script>` can only issue GETs). The callback name is 1–64 characters. Each dot-separated component starts with `[A-Za-z_$]` and continues with `[A-Za-z0-9_$]`. An invalid name yields plain JSON. Every response with a body carries `X-Content-Type-Options: nosniff` and `Cache-Control: no-store` (the bodyless `OPTIONS` 204s do not).

Use the server when:
- You want a long-lived scan service for a team / pipeline
- You need JSONP because the caller is a browser
- You prefer REST over stdio MCP

Prefer MCP tools when you are an agent that can speak JSON-RPC over stdio.

## dalfox payload <selector> [--json]

Pass `--json` to emit the selected payloads as a JSON array instead of one item per line.

Lightweight enumeration / remote fetch command. No scanning.

Supported selectors:

| Selector | What it does |
|----------|--------------|
| (no arg) | Prints usage + per-selector payload counts (`--json`: `{selectors, counts}`) |
| `javascript` | Canonical JS execution payloads for JS-string / script contexts |
| `event-handlers` | All common DOM event handler attribute names (`onclick`, `onload`, `onerror`, ...) |
| `useful-tags` | HTML tags frequently useful for XSS (`script`, `img`, `svg`, `iframe`, `object`, ...) |
| `special-chars` | Special characters + encoded variants for context probing / breakout (`<`, `>`, `"`, `&lt;`, `%3C`, ...) |
| `functions` | Confirmable sinks with filter-surviving variants (`alert(1)`, `window['alert'](1)`, `setTimeout('alert(1)')`, ...) |
| `awesome-alert` | Polished alert PoCs for clean screenshots (`alert(document.domain)`, `alert(document.cookie)`, ...) |
| `dom-clobbering` | DOM clobbering vectors |
| `mxss` | Mutation-XSS / sanitizer-bypass payloads |
| `blind` | Blind-XSS skeletons (`{}` = your OOB callback URL; change it to `{callback}` before feeding them to `--custom-blind-xss-payload`) |
| `payloadbox` | Fetches current remote XSS payloads from PayloadBox provider (requires network) |
| `portswigger` | Fetches current remote XSS payloads from PortSwigger cheat sheet |
| `uri-scheme` | Scheme-based payloads (`javascript:`, `data:text/html,...`, base64 variants, etc.) |
| `all` | Every local selector above, each under a `# name` header (no network fetch) |

These are primarily diagnostic / research helpers. The real payload selection and mutation logic lives inside the scanning engine.

Example:
```bash
dalfox payload event-handlers | head -20
dalfox payload portswigger > portswigger.txt
```

You can feed custom lists back into scans with `--custom-payload` or `--custom-blind-xss-payload` (every blind line must contain `{callback}`; lines without it are skipped with a warning).
