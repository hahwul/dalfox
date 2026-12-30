//! Response serialization, the shared `{code,msg,data}` envelope, and JSONP
//! wrapping. `make_api_response` is the single exit point every handler uses
//! so CORS headers and JSONP behave identically across endpoints.

use super::*;
use axum::http::HeaderValue;

// Validate JSONP callback name to prevent XSS via callback parameter.
// Rules:
// - 1..=64 length
// - Dot-separated components start with [A-Za-z_$] and continue with [A-Za-z0-9_$]
pub(crate) fn validate_jsonp_callback(cb: &str) -> Option<String> {
    let cb = cb.trim();
    if cb.is_empty() || cb.len() > 64 {
        return None;
    }
    cb.split('.')
        .all(|part| {
            let mut bytes = part.bytes();
            bytes
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || matches!(b, b'_' | b'$'))
                && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$'))
        })
        .then(|| cb.to_string())
}

/// Build the final HTTP response body, applying JSONP wrapping when a valid callback is present.
/// Returns `(content_type_override, body_string)`.  When `jsonp_cb` is `Some`, the body is
/// wrapped as `callback(json);` and the content-type is set to `application/javascript`.
fn build_response_body(mut json: String, jsonp_cb: Option<&str>) -> (Option<&'static str>, String) {
    match jsonp_cb {
        Some(cb) => {
            // serde_json leaves U+2028 (LINE SEPARATOR) and U+2029 (PARAGRAPH
            // SEPARATOR) as raw bytes. They're valid inside JSON strings, but in
            // a JSONP body served as application/javascript they are string-
            // literal line terminators on pre-ES2019 engines — an attacker-
            // influenced finding field (target URL, payload, evidence) carrying
            // one would break the wrapped `callback(...)` into a syntax error or
            // split its string literal. Escape them so the JS stays valid
            // regardless of finding content.
            let separators = json.matches(['\u{2028}', '\u{2029}']).count();
            let body = if separators == 0 {
                // Reuse the serialized page instead of holding extra full-size
                // copies just to add a small callback prefix and suffix.
                let prefix = format!("{cb}(");
                json.reserve_exact(prefix.len() + 2);
                json.insert_str(0, &prefix);
                json.push_str(");");
                json
            } else {
                // Each three-byte separator becomes a six-byte escape. Reserve
                // once and copy unchanged spans directly into the final body.
                let mut body = String::with_capacity(json.len() + cb.len() + 3 + separators * 3);
                body.push_str(cb);
                body.push('(');
                let mut start = 0;
                for (index, separator) in json.match_indices(['\u{2028}', '\u{2029}']) {
                    body.push_str(&json[start..index]);
                    body.push_str(if separator == "\u{2028}" {
                        "\\u2028"
                    } else {
                        "\\u2029"
                    });
                    start = index + separator.len();
                }
                body.push_str(&json[start..]);
                body.push_str(");");
                body
            };
            (Some("application/javascript; charset=utf-8"), body)
        }
        None => (None, json),
    }
}

/// Convenience: build a complete axum response tuple with CORS + optional JSONP.
pub(crate) fn make_api_response<T: Serialize>(
    state: &AppState,
    req_headers: &HeaderMap,
    params: &std::collections::HashMap<String, String>,
    status: StatusCode,
    resp: &T,
) -> ApiReply {
    let mut cors = build_cors_headers(state, req_headers);
    // JSONP only when enabled and the named query param is a valid callback.
    let cb = (state.jsonp_enabled)
        .then(|| params.get(&state.callback_param_name))
        .flatten()
        .and_then(|s| validate_jsonp_callback(s));
    let (status, json) = match serde_json::to_string(resp) {
        Ok(json) => (status, json),
        Err(_) => {
            // Serializer errors can contain private data. Keep the fallback
            // independent of serialization and use the usual header/JSONP path.
            log(state, "ERR", "failed to serialize HTTP response");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                r#"{"code":500,"msg":"internal server error"}"#.to_owned(),
            )
        }
    };
    let (ct, body) = build_response_body(json, cb.as_deref());
    // Always set an explicit Content-Type so the body is never served as
    // axum's `String` default of `text/plain; charset=utf-8`:
    // `application/json` for the normal path, `application/javascript` for
    // JSONP (chosen by `build_response_body`).
    let content_type = ct.unwrap_or("application/json; charset=utf-8");
    cors.insert("Content-Type", HeaderValue::from_static(content_type));
    set_response_security_headers(&mut cors);
    (status, cors, body)
}

fn set_response_security_headers(headers: &mut HeaderMap) {
    // Forbid MIME sniffing on every API response. The body reflects
    // attacker-influenced input (target URLs, payload/evidence strings, error
    // messages); `nosniff` stops a browser from re-interpreting a JSON or
    // JSONP body as HTML and executing it, closing a content-type-confusion
    // XSS path regardless of how a client loads the response.
    headers.insert(
        "X-Content-Type-Options",
        HeaderValue::from_static("nosniff"),
    );
    // Every response with a body is per-caller and sensitive: `GET /scan/{id}`
    // and `/scans` return findings — including full request/response bodies
    // when the submitter asked for them — and all of it is gated on a header
    // (`X-API-KEY`) that no cache keys on. Without an explicit directive a
    // shared cache or a reverse proxy may store a 200 under heuristic freshness
    // and replay it to a caller who never presented the key, and the browser
    // disk cache keeps a JSONP result around for whoever reads the profile
    // next. `no-store` is the only directive that keeps it out of both.
    headers.insert("Cache-Control", HeaderValue::from_static("no-store"));
}

/// Routing and extractor rejections can bypass the API response builder.
pub(crate) async fn protect_router_errors(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let mut response = next.run(request).await;
    if response.status().is_client_error() || response.status().is_server_error() {
        set_response_security_headers(response.headers_mut());
    }
    response
}

pub(crate) type ApiReply = (StatusCode, HeaderMap, String);

/// The request context every API response is built from: CORS keys on
/// `headers`, JSONP on `params`.
pub(crate) struct Reply<'a> {
    pub(crate) state: &'a AppState,
    headers: &'a HeaderMap,
    params: &'a std::collections::HashMap<String, String>,
}

impl<'a> Reply<'a> {
    pub(crate) fn new(
        state: &'a AppState,
        headers: &'a HeaderMap,
        params: &'a std::collections::HashMap<String, String>,
    ) -> Self {
        Self {
            state,
            headers,
            params,
        }
    }

    /// `{code: 200, msg: "ok", data}` success envelope.
    pub(crate) fn ok<T: Serialize>(&self, data: T) -> ApiReply {
        let resp = ApiResponse {
            code: 200,
            msg: "ok".to_string(),
            data: Some(data),
        };
        make_api_response(self.state, self.headers, self.params, StatusCode::OK, &resp)
    }

    /// `{code, msg}` error envelope whose `code` mirrors the HTTP status.
    pub(crate) fn err(&self, status: StatusCode, msg: impl Into<String>) -> ApiReply {
        let resp = ApiResponse::<serde_json::Value> {
            code: status.as_u16() as i32,
            msg: msg.into(),
            data: None,
        };
        make_api_response(self.state, self.headers, self.params, status, &resp)
    }

    /// A 503 for a full server, with `Retry-After` so a client backs off for a
    /// stated time instead of guessing. The value is a floor, not a promise:
    /// nothing knows when a scan slot frees.
    pub(crate) fn busy(&self, msg: impl Into<String>) -> ApiReply {
        let mut reply = self.err(StatusCode::SERVICE_UNAVAILABLE, msg);
        reply.1.insert("Retry-After", HeaderValue::from_static("5"));
        // Not a CORS-safelisted response header: without this a web UI let in
        // by `--allowed-origins` reads `null` for it.
        if reply.1.contains_key("Access-Control-Allow-Origin") {
            reply.1.insert(
                "Access-Control-Expose-Headers",
                HeaderValue::from_static("Retry-After"),
            );
        }
        reply
    }

    /// Log a refused request under `route` and answer with its envelope.
    pub(crate) fn deny(&self, denied: &Denied, route: &str) -> ApiReply {
        log(self.state, "AUTH", &denied.log_message(route));
        let resp = denied.api_response();
        let mut reply = make_api_response(
            self.state,
            self.headers,
            self.params,
            denied.status(),
            &resp,
        );
        if matches!(denied, Denied::Unauthorized) {
            reply.1.insert(
                axum::http::header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer"),
            );
        }
        reply
    }

    /// Preamble of every API-key route: the full authorization gate, then the
    /// throttled retention purge. `Some` is the refusal (logged under `route`)
    /// to return as-is.
    pub(crate) async fn authorize(&self, route: &str) -> Option<ApiReply> {
        if let Err(denied) = authorize_request(self.state, self.headers) {
            return Some(self.deny(&denied, route));
        }
        purge_expired_jobs(self.state).await;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::build_response_body;

    #[test]
    fn jsonp_escaping_preserves_the_wire_bytes() {
        for (value, expected) in [
            ("plain ASCII", r#"callback("plain ASCII");"#),
            ("\u{2028}", r#"callback("\u2028");"#),
            ("\u{2029}", r#"callback("\u2029");"#),
            (
                "前\u{2028}\u{2029}🙂\\u2028",
                r#"callback("前\u2028\u2029🙂\\u2028");"#,
            ),
        ] {
            let json = serde_json::to_string(value).unwrap();
            let (content_type, body) = build_response_body(json, Some("callback"));
            assert_eq!(content_type, Some("application/javascript; charset=utf-8"));
            assert_eq!(body, expected);
        }
    }

    #[test]
    fn jsonp_reuses_the_page_allocation_when_no_escaping_is_needed() {
        let mut json = String::with_capacity(64 * 1024 + 64);
        json.push('"');
        json.extend(std::iter::repeat_n('x', 64 * 1024));
        json.push('"');
        let page_allocation = json.as_ptr();

        let (_, body) = build_response_body(json, Some("callback"));

        assert_eq!(body.as_ptr(), page_allocation);
        assert!(body.starts_with("callback(") && body.ends_with(");"));
        assert_eq!(body.len(), 64 * 1024 + 2 + "callback();".len());
    }
}
