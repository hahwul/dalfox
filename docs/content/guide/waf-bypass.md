+++
title = "WAF Bypass"
description = "Configure Dalfox WAF detection, bypass strategies, evasion encoders, rate limits, and confidence thresholds."
weight = 4
toc = true
+++

Most real targets sit behind a WAF. Dalfox fingerprints the WAF and, once it blocks something, automatically applies an evasion strategy: extra encoders and payload mutations tuned to that specific WAF's rules.

## How it works

1. Dalfox matches the preflight response's headers and body against its fingerprint rules (no extra request), then sends one provocation probe: the target's own request with `dalfox_waf_probe=<script>alert(1)</script>` appended to the query. `--dry-run` never sends this probe.
2. If a known WAF signature shows up (headers like `cf-ray`, body markers like "Attention required!"), Dalfox notes the WAF and its confidence. A probe answered with 403/406/429/503 and no recognisable signature is recorded as an unknown WAF, unless the plain preflight request already got that same status (an auth wall or maintenance page) or the 429 carries `Retry-After` (plain rate limiting).
3. If the probe came back like the landing page, the WAF is present but has not blocked anything. Dalfox reports it and scans as it would without a WAF until a payload is blocked: 403/406/429/503, a dropped connection, a known block page, or another non-2xx status that a harmless value in the same parameter does not get.
4. Once something is blocked, by the probe or during the scan, the scanner adds the WAF's extra encoders to your encoder list and the WAF's mutation list to the payload generator, and starts the per-WAF pacing. Payloads already sent get their variants too. Parameters that finished before the first block are not scanned again.
5. Mutations are capped at 4 variants per base payload to keep the request count in check.
6. When a parameter answers a harmless value but refuses 10 payloads, Dalfox sends up to 24 more requests that each carry one piece of the remaining payloads (`<svg`, `onerror=`, `alert`) in harmless text. A piece that is refused twice, with harmless text of the same length accepted in between, is refused wherever it appears, so payloads containing it are left out.
7. While a WAF is blocking, payloads in an encoding that the server sends back undecoded (full-width letters, character references, extra URL-encoding) are left out after eight of them came back unchanged. Encodings the server was seen to decode stay in.
8. If a parameter answers a harmless value and refuses every payload tried so far, Dalfox looks for a spelling the filter does not know. It combines ways to open a tag or leave a string with ways to write the call, also sends each half on its own, and uses every answer to pick the combination most likely to pass. The search takes at most 100 requests for each place the value lands in and ends with the first payload that is proven to run. If none passes, only a few of the remaining payloads are sent. This also works for a filter that Dalfox has not recognised as a WAF, such as one that answers 200 with a block page.

Dalfox still sends every 50th payload it would leave out, and every one that contains something it has not sent before. If the WAF accepts one, the piece is dropped and the payloads left out because of it are sent. If harmless text is refused too, the target is limiting or banning the scan, and nothing is left out. `--deep-scan`, `--sxss`, `--only-custom-payload`, and `--waf-bypass off` always send everything, and do not start the search in step 8.

Bypass is on from the first request when Dalfox cannot tell whether the WAF blocks (the probe was skipped or failed, or the landing page looks like a block page itself), and with `--force-waf`, `--waf-evasion`, `--deep-scan`, or `--sxss`.

This is all on by default. You only touch flags if you want to disable or steer it.

## Supported WAFs

- Cloudflare
- AWS WAF
- Akamai
- Imperva / Incapsula
- ModSecurity
- OWASP CRS
- Sucuri
- F5 BIG-IP
- Barracuda
- FortiWeb
- Azure WAF
- Google Cloud Armor
- Fastly
- Wordfence
- Citrix NetScaler
- Wallarm
- NAXSI
- SafeLine
- DDoS-Guard
- Reblaze

Wallarm, NAXSI, SafeLine, DDoS-Guard, and Reblaze are fingerprinted but have no dedicated strategy; like unrecognised WAFs, they get a generic fallback strategy.

Dalfox reports Alibaba Cloud WAF as `AlibabaCloud` in the CLI's
`meta.target_summary[].waf.detected` when the same preflight response has
HTTP 405, the default block-page message, and a reference to `errors.aliyun.com`.
This report uses the existing response and adds no requests. Custom block
pages can go undetected. The observation is for reporting only.

## Tuning the behaviour

### Auto (default)

```bash
dalfox scan https://target.app
# equivalent to:
dalfox scan https://target.app --waf-bypass auto
```

### Force a specific WAF

Replace whatever fingerprinting found with a chosen WAF (confidence `1.0`) and apply its strategy:

```bash
dalfox scan https://target.app \
  --waf-bypass force \
  --force-waf cloudflare
```

Handy when the WAF masks its headers or sits behind a CDN. `--force-waf` is what selects the WAF; it takes effect under `auto` too, and `--waf-bypass force` without it behaves like `auto`. The provocation probe is still sent unless you add `--skip-waf-probe`.

Accepted names (case-insensitive): `cloudflare`/`cf`, `aws`/`awswaf`/`aws-waf`, `akamai`, `imperva`/`incapsula`, `modsecurity`/`modsec`, `owasp-crs`/`owaspcrs`/`crs`, `sucuri`, `f5`/`bigip`/`f5-bigip`, `barracuda`, `fortiweb`/`forti`, `azure`/`azurewaf`/`azure-waf`, `cloudarmor`/`cloud-armor`/`gcp`, `fastly`, `wordfence`, `citrix`/`netscaler`, `wallarm`, `naxsi`, `safeline`/`safe-line`/`chaitin`, `ddos-guard`/`ddosguard`, `reblaze`. Any other value is rejected.

### Disable WAF logic

```bash
dalfox scan https://target.app --waf-bypass off
```

No extra encoders, no mutations, no per-WAF pacing, and no provocation probe. Only your configured payloads are sent. Passive detection still runs on the preflight response, so a detected WAF is still reported in `target_summary`.

### Skip the probe

```bash
dalfox scan https://target.app --skip-waf-probe
```

Still uses passive detection on the preflight response's headers and body, but sends no provocation request. Use when the target is flaky and you don't want to burn rate limit on a probe. Without the probe's answer, a detected WAF gets bypass from the first request, which sends more payloads.

### Evasion throttle

`--waf-evasion` turns on adaptive timing. It randomizes the inter-request interval (jitter) so the cadence can't be fingerprinted, and escalates a cooldown pause whenever it sees a cluster of blocked responses (403/406/429/503). The jitter applies whether or not a WAF was detected: with no `--delay` and no WAF pacing hint, each pause lands between 75 and 225 ms. The flag also sends each parameter's payloads one at a time instead of concurrently. The per-WAF pacing hint (for example 100 ms per request for Cloudflare, or 1.5 s when the WAF was inferred only from a 429/503 probe response) is applied automatically once bypass is on, even without the flag.

```bash
dalfox scan https://target.app --waf-evasion
```

For a hard ceiling on the request rate (independent of WAF detection and shared across all workers and targets), combine it with `--rate-limit` (requests/second). This is the right knob when scanning behind a shared IP or against an edge WAF with a global threshold, since `--delay` only spaces a single worker:

```bash
# At most 15 requests/second across the whole scan, with adaptive evasion
dalfox scan https://target.app --rate-limit 15 --waf-evasion
```

Transient failures (5xx, timeouts, connection resets) can be retried with `--retries` / `--retry-delay`; HTTP 429 is always retried with `Retry-After` honored.

### Filter weak fingerprints

Each fingerprint carries a confidence score (0.0–1.0). Generic markers like `Request blocked` (0.3) or `Server: Google Frontend` (0.15) sometimes false-positive on benign origins. Use `--waf-min-confidence` to discard anything below the threshold:

```bash
# Keep only confident matches (drops 0.3/0.15 noise)
dalfox scan https://target.app --waf-min-confidence 0.7
```

Default is `0.3` (suppresses weak/generic matches like `Server: Google Frontend`). A match equal to the threshold is kept, so `Request blocked` (0.3) passes the default. Pass `--waf-min-confidence 0.0` to keep every match, or raise it when you suspect noisy passive detection is steering Dalfox into the wrong evasion strategy.

## Mutation tactics

Different WAFs fall to different tricks. A small sample:

| Mutation | Example | Works against |
|----------|---------|---------------|
| **HTML comment split** | `<scr<!---->ipt>` | Signature regex |
| **Backtick call** | `` alert`1` `` | `alert(` regex |
| **Constructor chain** | `[].constructor.constructor('alert(1)')()` | Heavy keyword blocks |
| **Unicode JS escape** | `\u0061lert(1)` | JS-token filters |
| **Slash separator** | `<svg/onload=alert(1) class=x>` | CRS 941160 |
| **SVG animate** | `<svg><animate onbegin=alert(1) attributeName=x>` | CRS 941110 |
| **HTML entity parens** | `alert&#40;1&#41;` | CRS 941370 |
| **Exotic whitespace** | form feed (U+000C) | CRS 941320 |
| **Case alternation** | `<ScRiPt>` | Case-sensitive rules |
| **zwsp insertion** (encoder) | U+200B after `<` `>` `"` `'` `(` `)` `/` `;` | Lexer-based detection |
| **Keyword entity encode** | `onerror=&#97;lert(1)` | `alert`/handler keyword regex (attribute-decoded) |
| **Multi-slash** | `<img/src="x"/onerror="alert(1)"/class=x>` | Regexes anchored on `\s` between later attributes |
| **Scheme break** | `href=java&#9;script:alert(1)` | Literal `javascript:` scheme regex (URL-parser strips the TAB) |
| **Entity scheme** | `href=&#106;avascript:alert(1)` | Literal `javascript:` scheme regex (attribute-decoded) |

Slash separators are emitted only where the HTML tokenizer will still begin a new attribute; a slash after an unquoted value is part of that value, so Dalfox preserves the whitespace there. Keyword entity encoding, scheme break, and entity scheme rely on the HTML tokenizer decoding character references inside attribute values before the URL parser or event-handler JS compiler sees them. Dalfox applies those entity mutations only in attribute, event-handler, and `javascript:`-URL positions, and skips them for bare body text and `<script>`/`<style>` payloads, where no entity decoding happens.

Dalfox does not split JavaScript identifiers with comments (`al/**/ert`). JavaScript treats the comment as a token boundary, so that form cannot call `alert`; the scanner skips the wasted variant.

You don't configure these directly; they're selected automatically per WAF. To inspect what's happening, run with `--debug`.

## Inspection-window overflow

Some WAFs (e.g. AWS WAF-style configs) only inspect the first N bytes of a parameter value. A vector at the start of the value trips a block, but the same vector reflects untouched once it's pushed past the inspected window.

During active probing, when a parameter's special-character probe comes back fully blocked, Dalfox re-tries it behind a long benign filler prefix. If the characters now reflect, it concludes the value sits behind a size-limited inspection window and prepends that filler to every payload for the parameter, so the real vector lands past the window. The reported PoC URL includes the filler, so it reproduces as is. There is nothing to configure.

## Combining with encoders

The WAF's extra encoders are added on top of your `--encoders` list:

```bash
dalfox scan https://target.app -e url,base64
# Cloudflare blocks something → extra encoders: unicode, 4url, zwsp
# Effective: url, base64, then unicode, 4url, zwsp on top
```

The extra encoders run over the list your own encoders already produced, so the url-encoded and base64 variants get `unicode` / `4url` / `zwsp` forms too. Duplicates are dropped. Structural mutations are sent as-is: Dalfox does not run a mutated payload through the WAF's encoders, so those two kinds of variant add up rather than multiply.

## Rate limiting & backoff

Dalfox tracks consecutive blocked responses (403/406/429/503) per parameter. From the third block in a row onward, every 429 or 503 makes it back off with an exponential sleep (2 s, doubling, capped at 30 s) to avoid permanent blocks. A 403 or 406 is treated as a block on that one payload, so Dalfox moves straight on to the next payload; the same cooldown applies to those only under `--waf-evasion`. You can help it along with `--delay` (per-request ms) and smaller `--workers` for fragile targets. Any `--delay` above 0 also makes each parameter send its payloads one at a time.

```bash
dalfox scan https://target.app --delay 500 --workers 10
```

## Debugging

Turn on the debug stream to see fingerprint decisions and the active strategy:

```bash
dalfox scan --debug https://target.app 2>&1 | grep -i waf
```

Lines starting with `WAF learning` list the refused pieces and how many payloads were left out for each parameter. The JSON output has the total in `target_summary[].waf.bypass.requests_skipped`.

## Next

- [Stored XSS](../stored-xss/) covers the inject-here-verify-there pattern, which often interacts with WAFs.
- [Output &amp; Reports](../output/) for integrating findings into your pipeline.
