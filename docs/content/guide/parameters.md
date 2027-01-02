+++
title = "Parameters & Discovery"
description = "Learn how Dalfox discovers, mines, filters, and tests query, body, header, cookie, path, fragment, GraphQL, and XML parameters."
weight = 2
toc = true
+++

Finding XSS starts with finding the right parameter. Dalfox finds parameters in several stages. You rarely need to know all of them, but it helps when you tune a scan.

## The pipeline, briefly

1. **Discovery:** Probe the inputs the request already carries: query values (and query parameter *names*), headers, cookies, path segments, and the fields of forms found on the page. URL-fragment keys are listed too (and can be named with `-p`), but a fragment never reaches the server, so the scan never fuzzes them. When the path ends in a script such as `/list.php`, one more segment is tried after it (`/list.php/…`), because pages often write `PHP_SELF` into a form.
2. **Mining:** Probe the body parameters of `-d` (form, JSON, GraphQL variables, XML, multipart), then look for names the request doesn't carry: a dictionary wordlist, the `id`/`name` of `<input>` elements in the response, and the query keys its scripts reference (`?q=` in a URL string, `.get('q')` on `URLSearchParams`): inline scripts always, and the same-origin bundles too when `--analyze-external-js` fetches them (that pass is part of AST analysis, so `--skip-ast-analysis` turns bundle names off as well). Links to the page itself give names too, also when they are commented out, and so do variables and keys that an inline script sets to a string (`{"tab":"home"}`, up to 64). Names that may act when they are sent (`logout`, `delete`) are left out of these two, and both are skipped on a page that shows any parameter.
3. **Active probing:** Probe each parameter to learn which special characters survive, how long a value may be, and what ends the place that the value lands in. Servers that URL-decode more than once are detected here too.
4. **Payload generation:** Build context-aware payload sets (HTML, JS, attribute, CSS). Payloads that cannot work are left out: longer than the limit, or without the character that ends the place of the value. `--deep-scan` and custom payloads are sent in full. Before a parameter's payloads go out, a fast probe sends one sandwich-marker request (plus a numeric-only fallback for filters that strip letters). If nothing reflects, the heavy payload loops are skipped for that parameter unless `--deep-scan` is set. When active probing already saw the marker come back, the fast probe reuses that answer instead of sending its own request.
5. **Reflection check:** Send the payload, then see whether it comes back. If the first 15 payloads leave no trace in HTML text, Dalfox asks which elements the filter lets through (up to about 30 requests) and builds payloads from those. If they come back only without a handler, it tries other ways to write one (up to about 30 requests). If a filter breaks every payload in the same way, Dalfox sends one payload between two markers, compares it with what the page shows, and rewrites it until the filter itself produces one that runs (`oonload=nload=` for a filter that removes `onload=`). A phase ends early once one payload of every kind came back harmless.
6. **DOM verification:** Parse the response and confirm the payload reached an executable position. AST-based DOM-XSS analysis runs once over the landing page itself, then once per parameter on the fast-probe response (or on the first reflection response when the fast probe was skipped).

## Targeting specific parameters

Tell Dalfox exactly which parameters to test:

```bash
dalfox scan https://target.app/api \
  -p q \
  -p id:query \
  -p auth:header \
  -p token:cookie
```

Locations: `query`, `body`, `json`, `multipart`, `cookie`, `header`, `graphql`, `xml`. Prefer `name:location` when the injection point is not the query string. `graphql` and `xml` are discovered automatically from the request body (see [GraphQL and XML body injection](#graphql-and-xml-body-injection)); a hint filters an already-discovered one but cannot synthesize a fresh body from a bare name. `path` and `fragment` work the same way, as filters only: path segments are named by position (`-p path_segment_0:path`). A nested JSON field is named by its path: `-p user.name:json`, or `-p items.0.title:json` for a list. Up to 512 nested fields are looked at. Of the items of a list that the page shows in the same way, one is scanned; with `--sxss`, the first 8 of a list are. `-p` and `--deep-scan` take all of them.

Without a location hint (`-p q` only):

1. If discovery/mining already found a param with that name, it is kept (filter).
2. Otherwise Dalfox creates it: location is inferred from the request (URL query → body → cookies → headers), defaulting to `query`.

That means recipes like `-p q --skip-discovery --skip-mining` still test `q` instead of silently scanning nothing.

## Mining with wordlists

Even if a parameter isn't in the URL, Dalfox can try common names:

```bash
# Local wordlist
dalfox scan https://target.app -W ./params.txt

# Remote wordlists (cached after first fetch)
dalfox scan https://target.app --remote-wordlists burp,assetnote
```

Only one list is used per scan. When `--remote-wordlists` loads, it wins and `-W` is ignored; `-W` is the fallback if the remote fetch fails. Mined names are tested as query parameters.

Dictionary and DOM candidates are tested in buckets of up to 96 names per request (kept under an ~8 KiB request line), not one request per name. A name whose canary reflects is identified from that one response. When a bucket changes the response without reflecting anything, Dalfox compares it with a same-size control request and splits the bucket to find the name behind the change. Only those ambiguous buckets cost extra requests, so a large wordlist stays cheap.

On a page whose body differs between identical requests (a rotating widget, a timestamp), only a status-code change counts as such a response change. A multi-name bucket that fails, or that the server rejects for its size (a query-length limit), is split and retried rather than dropped.

A name that is answered with 403, 406, or 429 when the plain page is not, and whose canary does not reflect, was refused by a WAF or rate limiter. It is not reported as a parameter; the other names in its bucket are still tested. If requests without any name are refused too, and still are after a few seconds, mining stops and says how many names were not tested.

With no `-W` or remote wordlist, Dalfox uses its built-in list: XSS-oriented names plus a broader set taken from gori's Param Miner wordlist (API, authentication, pagination, feature flags, media, and operational names).

### Auto-collapse

Some pages echo every parameter you send (a search page that prints the whole query, for example). On those, every wordlist name would reflect and the scan would test each one. Dalfox handles this in two ways:

- **Sentinel pre-probe:** Before the wordlist runs, Dalfox tests three made-up parameter names that no real app uses. If all three reflect, the page echoes anything, and one synthetic `any` query parameter takes the place of the wordlist. This costs at most 3 requests and only runs when the wordlist has more than 15 entries.
- **EWMA collapse:** After the buckets are done, Dalfox looks at the rolling reflection ratio. If it is 85% or higher after at least 15 candidate names and 5 reflections, Dalfox runs the sentinel check (for lists too small to have run it up front). If the sentinels reflect, the mined query parameters are folded into the same `any` parameter. If they don't, every reflected name is kept, so a selective page never loses coverage.

A page can echo every name and still use some of them. A canonical link that contains the whole query is a common case. So before the names are folded, Dalfox sends them in buckets next to made-up names. A name whose value shows up in more places than a made-up one, or in a field of its own, stays a parameter next to `any`. This takes one request per bucket of up to 96 names.

## Forms, CSRF tokens and cookies

Dalfox [submits a form whole](#forms-on-the-page). If a `POST` form has a hidden anti-CSRF token (`csrf_token`, `authenticity_token`, `__RequestVerificationToken`, `_wpnonce`, or a hidden value that looks generated), Dalfox loads the page again before each submission to get a fresh one, and sends the submissions of that form one at a time. It stops doing so once the page still shows the same token after an accepted submission, or when the field belongs to a framework whose tokens last for the session (Django, Rails, ASP.NET). Until then each submission costs one extra `GET`, so forms with single-use tokens scan slower.

If the server later refuses a reused token, Dalfox gets a new one and sends that payload again. Submissions carry the `Referer` and `Origin` of the page, unless you set your own.

The same applies to a body you pass with `-d` or a raw request, when one of its field names contains `csrf`, `xsrf`, `token` or `nonce`. Dalfox looks for the form on the page in the request's `Referer` header, then on the target URL itself:

```bash
dalfox scan https://target.app/profile/save -X POST \
  -d 'csrf_token=old&name=a' -H 'Referer: https://target.app/profile/edit'
```

If neither page has a form with that field, the body is sent as you wrote it.

When a form has a token, cookies the target sets are sent back with it, so a token tied to a session works without a login. Other requests carry them only under `--sxss` or `-F`, where the value may show up on a later page of the same session. Many servers handle one request per session at a time, so sending cookies everywhere would slow the scan down. Each parameter gets a session of its own, so a value the server keeps in the session of one is not reported on another. A cookie you pass with `--cookies` or `-H` is never replaced. It makes all requests the same visitor, so targets on one host that share it also take turns while one of them submits a form with a token.

When a form or body answers every harmless submission with `401`, `403` or `419`, its parameters were not tested. (A `401` or `403` from a form with a password field is not counted: that is how a login form answers a wrong password.) Dalfox warns and reports the target as `incomplete` with `SUBMISSION_REJECTED`. The usual fix is to pass a logged-in session with `--cookies`.

Tokens in a `<meta>` tag or sent as a header (`X-CSRF-Token`) are not refreshed.

## Pruning the noise

Ignore specific parameters:

```bash
dalfox scan https://target.app --ignore-param csrf --ignore-param __RequestVerificationToken
```

Scope by URL pattern:

```bash
dalfox scan urls.txt \
  --include-url '^https://api\.target\.app/' \
  --exclude-url '/static/|/health'
```

Out-of-scope domain list:

```bash
dalfox scan urls.txt --out-of-scope-file scope-block.txt
# or inline, with wildcards (repeat the flag; one pattern per flag)
dalfox scan urls.txt --out-of-scope '*.google.com' --out-of-scope '*.cdn.cloudflare.net'
```

`--out-of-scope` does not split on commas: `'*.google.com,*.cdn.cloudflare.net'` is read as one pattern and matches nothing.

## Only discover, don't attack

Both modes run the same discovery, mining, and active-probing requests and stop before the scan stage, so none of the scan's XSS payloads are sent. They differ in what they print.

Dry-run prints the attack plan: target count, the parameters found per target, and the number of payload requests a scan normally sends, with the cost of the whole payload list next to it. WAF bypass variants are in neither. Discovery requests, which dry-run sends itself, come on top. It also skips the WAF provocation probe (one request carrying a `<script>` payload), which `--only-discovery` still sends unless `--skip-waf-probe` is set, so use dry-run when no attack-shaped request may be sent at all.

```bash
dalfox scan https://target.app --dry-run
```

Discovery-only prints one line per discovered parameter (URL, name, location):

```bash
dalfox scan https://target.app --only-discovery
```

Both help with scoping and CI pre-checks.

## Skipping stages

To move faster or work around a fragile target, skip parts of the pipeline:

| Flag | Skips |
|------|-------|
| `--skip-discovery` | Entire discovery stage (query, header, cookie, path, form, fragment) |
| `--skip-mining` | All wordlist/DOM mining |
| `--skip-mining-dict` | Dictionary mining only |
| `--skip-mining-dom` | Mining parameter names from the page (`<input>` `id`/`name`, query keys in its scripts) only |
| `--skip-reflection-header` | The built-in common-header sweep. Headers you pass with `-H` are still probed |
| `--skip-reflection-cookie` | Probing the cookies the request carries |
| `--skip-reflection-path` | Path-segment reflection checks |

Reflections injected through headers or cookies grade `low` because a link or form cannot deliver them; stored XSS (`--sxss`) keeps its existing grade.

What you name explicitly survives these flags. Body parameters from `-d` are probed even under `--skip-mining`, and a `-p name:header` or `-p name:cookie` is probed even under the matching `--skip-reflection-*` flag. The payload-side skips (`--skip-xss-scanning`, `--skip-ast-analysis`, `--skip-waf-probe`) are listed in the [CLI reference](../../reference/cli/).

> `--skip-mining-dom` only stops Dalfox from collecting parameter *names* from the response HTML. It does not turn off DOM-XSS detection. The static analysis of inline `<script>` blocks (which emits the `[A]` AST-detected findings, source→sink flows such as `location.hash` → `innerHTML`) is a separate pass controlled by [`--skip-ast-analysis`](../payloads/#skipping-payload-stages). To filter those findings out of the output instead, use `--only-poc v,r`. See [Detection Model](../detection-model/) for how the two subsystems differ and what each evidence tier proves.

## Injection markers

When you already know the injection point, mark it with `--inject-marker`:

```bash
dalfox scan https://target.app/api \
  --inject-marker FUZZ \
  -d '{"filter":"FUZZ"}'
```

With a marker set, discovery, mining, and active probing are skipped. Every query value, form-body value, multipart field (when the body is raw multipart, as in an imported raw HTTP request), JSON string value (nested ones included, up to 512 of them), header value, and cookie value that contains `FUZZ` becomes a parameter, and each payload replaces that whole value. A marker anywhere else (a path segment, for example) is not picked up. A target where the marker lands in none of those positions is not requested at all: it is reported `skipped` with `INJECT_MARKER_NOT_FOUND`, and the run exits `2` if no target was scanned.

You can also target a query parameter or a header directly:

```bash
# Query parameter
dalfox scan 'https://example.com/?q=FUZZ&page=1' --inject-marker FUZZ

# Header
dalfox scan https://example.com -H 'X-Search: FUZZ' --inject-marker FUZZ
```

## Auto pre-encoding

Some endpoints don't accept a payload as raw text. They expect it wrapped in some structural encoding (base64, JSON, JWT, and so on). During query discovery, when the plain marker does not come back for a parameter, Dalfox tries the wrapped forms below and keeps the wrapping whose marker is reflected. Payloads for that parameter then go through the same wrapping. There's nothing to configure. This applies to query parameters.

Single-step encodings are found by sending the marker already encoded:

| Detected | Encodes payload as |
|----------|-------------------|
| `base64` | `BASE64(payload)` |
| `2base64` | `BASE64(BASE64(payload))` |

Other spellings of `<` are found later, by active probing. It tries them on query parameters whose `<` does not come back raw and on path parameters whose `<` is removed or refused, and keeps a spelling only when the server returns it as a raw `<`:

| Spelling | Finds servers that |
|----------|--------------------|
| `2url`, `3url`, `4url` | URL-decode the value more than once |
| fullwidth `＜` | normalize Unicode (NFKC) after the filter |
| entity `&lt;` | decode HTML entities after the filter |
| `%00` before the value (query only) | stop checking at a NUL byte |

A parameter where none of them works usually costs one extra request, or up to five when the server refuses requests that contain `<`.

Composable pipelines are inferred from the parameter's existing value. When it decodes as a structured wrapper, Dalfox probes every leaf string field as its own virtual sub-parameter and keeps the leaves whose marker is reflected:

| Wrapper shape | Pipeline |
|---------------|----------|
| Base64-of-JSON `?qs=eyJ…` | `JsonField(/leaf) → Base64` |
| Base64URL-of-JSON | `JsonField(/leaf) → Base64Url` |
| Bare URL-encoded JSON `?blob=%7B…%7D` | `JsonField(/leaf)` |
| JWT/JWS `?token=h.p.s` | `JsonField(/leaf) → Base64Url → JwtAssemble` |

Each leaf becomes its own parameter with a bracket-style name. A payload at the `move_url` field of `qs` shows up as `qs[move_url]`, and an array element appears as `qs[items][0]`. The wire-level substitution still targets the original parent param (`qs`), so the request looks normal to the server.

For JWTs the original header and signature segments are preserved verbatim. The signature won't match the modified payload, so this only works on endpoints that don't verify the token. An endpoint that checks the signature returns no findings, which is expected.

If your target uses a wrapping that Dalfox doesn't auto-detect, `--inject-marker` (see above) can still pin the injection point, but the payload is then sent as is, without the wrapping.

## GraphQL and XML body injection

When the request body (`-d`, or a captured `raw-http` / `har` request) is a GraphQL or XML document, Dalfox treats its inner values as injection points instead of testing the raw body as one opaque blob.

**GraphQL** (a JSON body; detection goes by the body's shape, not its content type): a body that carries both a GraphQL operation (a `query`/`mutation` field whose value starts with `query`/`mutation`/`subscription` or the anonymous `{ … }` shorthand) **and** a `variables` object has every string leaf inside `variables` probed, and each one that reflects becomes its own `graphql` parameter (named `variables.<path>`). Each payload rebuilds the whole request with the operation and the other variables unchanged, so the server always receives a valid GraphQL request.

```bash
dalfox scan https://target.app/graphql \
  -X POST \
  -H 'Content-Type: application/json' \
  -d '{"query":"query($q:String!){ search(term:$q){ id } }","variables":{"q":"seed"}}'
# → variables.q is injected as a `graphql` parameter
```

A plain REST endpoint that only has a field named `query` (a search box, `{"query":"laptop"}`) is not treated as GraphQL. Both the `variables` object and an operation-shaped value are required, so ordinary JSON bodies stay on the normal `json` path.

**XML / SOAP** (a `Content-Type` of `text/xml`, `application/xml`, or any `+xml` type such as `application/soap+xml`, or a body that starts with an `<?xml …?>` prolog): each element text node and attribute value is probed, and each one that reflects becomes an `xml` parameter. The payload is spliced in place. Every other byte of the document (namespaces, sibling elements, the SOAP envelope) stays as it was, and the request keeps its XML content type.

```bash
dalfox scan https://target.app/soap \
  -X POST \
  -H 'Content-Type: application/soap+xml' \
  -d '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><search><term>seed</term></search></soap:Body></soap:Envelope>'
# → the <term> text node is injected as an `xml` parameter
```

As with every reflected finding, a value only grades `[V]` when the response is a document a browser would render as markup (see [Detection Model](../detection-model/#what-the-response-content-type-allows)). A GraphQL API that answers with `application/json`, or an XML service that echoes an escaped value, is reported as inert. The real risk is an admin view, report, or error page that renders the reflected value as markup.

## Reflection probe shape

Every discovery and mining probe sends a sandwich marker (`OPEN + INNER + CLOSE`) instead of a single token. A probe counts as reflected whenever `INNER` comes back, whatever happened to the ends:

| What came back | Likely cause |
|----------------|--------------|
| `OPEN+INNER+CLOSE` | Plain reflection |
| `OPEN+INNER` | A filter stripped the end of the value |
| `INNER+CLOSE` | A filter stripped the start of the value |
| `INNER` only | A regex extracted part of the value, or both ends were stripped |

In each case discovery records the parameter and the scan goes on. A single-token check would only catch the first row and miss endpoints that strip a prefix or suffix. The marker tokens are generated randomly each time Dalfox starts (`dlx`/`dlxmid`/`xld` plus 8 hex characters), so an accidental match in a page is very unlikely.

### Forms on the page

A handler often looks at the other fields first: its submit button, a hidden `action` field, a required e-mail address. Dalfox sends each field of a form together with the rest of the form, as a browser would, during discovery and with every payload: hidden values, the selected option, ticked checkboxes, the text of a `<textarea>`, and the first submit button only. An empty field that is marked `required` gets a sample value, and a `required` checkbox is ticked. If nothing comes back, or only in the fields of the form shown again, and other fields are still empty or unticked, Dalfox tries once more with all of them filled in. It does neither in a form with a password field, which could open an account. Under `--sxss` it always fills everything in.

A page often has the same form many times, one per product or comment. Dalfox tests one of them, unless a hidden field says that they do different things (`action=set_name`, `action=set_bio`); then it tests up to four.

A `GET` form replaces the query of the page: from `/list?q=1&page=2`, the search box leads to `/list?q=…` without `page`. Dalfox probes the parameter both ways, and scans the form's way as well if the value comes back differently there, or the page has a script that the other one lacks.

This submits the forms it finds. Use `--skip-discovery` or `--exclude-url` where that must not happen. A form that logs out is never submitted: Dalfox goes by `logout`, `logoff`, `signout` and the like in its address, in a hidden field or on its button. A form that signs out a visitor or a loan, with a text field for the name, is submitted. If the form has another button as well, it is submitted with that one.

### Values the server checks

Some pages reflect a value only if it looks right: it has to start with a number, begin with `http`, or be an e-mail address. A marker alone fails that check. When the page shows the value of a query or form-body parameter but no probe came back, Dalfox sends the marker again with the original value on both sides, then keeps only the side the check needs. Payloads for that parameter carry the same value:

| Original request | Payloads are sent as |
|------------------|----------------------|
| `?id=12` | `12<payload>` or `<payload>12` |
| `?next=https://example.com/` | `https://example.com/<payload>` |
| `?mail=me@example.com` | `"<payload>"@example.com` |
| `?id=12`, checked line by line (`/^\d+$/` in Ruby) | `12`, a line feed, `<payload>` |
| `id=12` in a form body, checked line by line | `<payload>`, CR LF, `12` |

A value with parts is taken apart. If the page shows one of the parts, the payload replaces only that one:

| Original request | Payloads are sent as |
|------------------|----------------------|
| form field `data={"id":7,"name":"ann"}` | `{"id":7,"name":"<payload>"}` |
| cookie `prefs={"theme":"dark"}` | `{"theme":"<payload>"}` |
| `?u=https://example.com/x?name=ann` | `https://example.com/x?name=<payload>` |
| `/user/ann.html` | `/user/<payload>.html` |

So scan a URL with a real value in it. An empty parameter gets a sample value only when its name says what belongs there (`mail`, `url`, `link`), or the `type` of its form field does. A value the server refuses or cuts because of its length is found with a shorter marker, and the shortest payloads go first. The check costs up to four requests for each such parameter, and `--skip-discovery` turns it off.

### Values shown more than once

A page often repeats a value: in `<title>`, in a script, in the search box. Each copy may be escaped differently. Dalfox reads every copy of the active probe and builds its payloads for one that a payload can break out of, instead of for the first one.

## What makes a finding "verified"

| Result | How it's confirmed |
|--------|--------------------|
| **V** (Vulnerable) | Dalfox parses the response DOM and finds the payload in a position that would execute. This is a static parse of a real response, not browser execution; see [Detection Model](../detection-model/). The `evidence` field tags the path that proved it: DOM marker (CSS selector hit), executable URL (`javascript:`/`data:` in a dangerous attribute), HTML structural (an injected element with an `on*` handler whose value is a sink call), JS-context AST (a sink call inside `<script>` that the parsed AST shows is covered by the payload's byte range), or inline-handler breakout (the payload closed the JS string inside an existing `on*` attribute). |
| **A** (AST-detected) | Static JavaScript analysis traced a user-controlled source to a dangerous sink (e.g., `innerHTML = location.hash`). |
| **R** (Reflected) | Payload text appeared in the response body, but no DOM evidence yet. Still worth investigating manually. |

`V` and `A` are the signals. `R` is a hint.

## Safe contexts

A reflection whose every occurrence sits inside `<textarea>`, `<title>`, `<noscript>`, `<xmp>`, or `<plaintext>` is not reported: content there renders as text, so it would only produce false positives. The parameter is still scanned, so a payload that closes the element first (`</textarea><svg onload=…>`) can still be found.

The same gate drops a few other inert shapes: a reflection that only lands inside `<script>` where the parsed JavaScript shows it produces no sink call, an echo the server escaped (percent- or entity-encoded) outside a URL-valued attribute, and a `javascript:` / `data:` payload that never lands at the start of a URL-valued attribute. Responses a browser would not render as markup (JSON, `text/plain`, …) are gated separately, by [content type](../detection-model/#what-the-response-content-type-allows).

## Next

- See how payloads are built in [Payloads &amp; Encoding](../payloads/).
- Dealing with a WAF? Jump to [WAF Bypass](../waf-bypass/).
