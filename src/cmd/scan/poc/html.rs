//! `--poc-type html`: a page that makes a browser trigger the finding.
//!
//! A reflected finding becomes a redirect or a form that submits itself; a DOM
//! finding whose source is not in the URL (`window.name`, `postMessage`,
//! `document.referrer`) becomes the page that sets it. The output is one line,
//! to be saved as an `.html` file and opened. What no other page can make a
//! browser send (a header, a cookie, a JSON body) falls back to curl.

use super::{poc_wire_value, recorded_multipart, recorded_wire_body, render_curl_poc};
use crate::parameter_analysis::form_context::is_token_field;
use crate::scanning::result::Result as Finding;
use crate::target_parser::MultipartPart;
use std::fmt::Write as _;

const FORM_TYPE: &str = "application/x-www-form-urlencoded";

/// `text` in an HTML attribute quoted with `"`, on one line.
fn attribute(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c if c.is_control() => {
                let _ = write!(out, "&#{};", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// `text` as a string literal in a `<script>`: nothing in it can close the
/// element or the line.
fn script_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    for ch in serde_json::Value::from(text).to_string().chars() {
        match ch {
            '<' | '>' | '&' | '\u{2028}' | '\u{2029}' | '\u{7f}'..='\u{9f}' => {
                let _ = write!(out, "\\u{:04x}", u32::from(ch));
            }
            c => out.push(c),
        }
    }
    out
}

fn page(body: &str) -> String {
    format!("<!doctype html><meta charset=\"utf-8\">{body}\n")
}

fn opens(url: &str) -> String {
    page(&format!("<script>location={}</script>", script_string(url)))
}

/// Why another page cannot trigger the finding, and the command that can.
fn curl_instead(reason: &str, result: &Finding, attack_url: &str) -> String {
    format!(
        "<!-- {reason}; curl equivalent: -->\n{}",
        render_curl_poc(result, attack_url)
    )
}

pub(super) fn render(result: &Finding, attack_url: &str) -> String {
    if !attack_url.starts_with("http://")
        && !attack_url.starts_with("https://")
        && !attack_url.starts_with("file://")
    {
        // `location=` and a form action would run any other scheme here.
        return format!("{attack_url}\n");
    }
    if result.poc_url_complete
        && let Some(page) = dom_source_page(result, attack_url)
    {
        return page;
    }
    match result.location.as_str() {
        "Header" if result.cookie_param => {
            return curl_instead("no other page can set this cookie", result, attack_url);
        }
        "Header" => {
            return curl_instead("no other page can set this header", result, attack_url);
        }
        "JsonBody" | "GraphqlBody" | "XmlBody" => {
            return curl_instead(
                "no other page can send this content type without the server's CORS permission",
                result,
                attack_url,
            );
        }
        _ => {}
    }
    match result.method.to_ascii_uppercase().as_str() {
        "GET" | "HEAD" if !matches!(result.location.as_str(), "Body" | "MultipartBody") => {
            opens(attack_url)
        }
        "POST" => match form_parts(result) {
            Some((enctype, parts)) => form(result, attack_url, enctype, &parts),
            None => curl_instead("a form cannot send this body", result, attack_url),
        },
        _ => curl_instead("a form cannot send this method", result, attack_url),
    }
}

/// The page that sets a DOM source an URL does not carry. `None` when the link
/// alone is enough.
fn dom_source_page(result: &Finding, attack_url: &str) -> Option<String> {
    let source = result.param.as_str();
    let in_url = |payload: &str| {
        // `+` is a space in a query and itself in a fragment.
        [attack_url.to_string(), attack_url.replace('+', " ")]
            .iter()
            .any(|url| urlencoding::decode(url).is_ok_and(|url| url.contains(payload)))
    };
    if in_url(&result.payload) {
        return None;
    }
    let url = script_string(attack_url);
    let payload = script_string(&result.payload);
    // A browser clears `name` on a cross-site redirect, but not the name a new
    // window is opened under. Opening one takes a click.
    Some(match source {
        "window.name" | "name" | "self.name" => {
            page(&click(&format!("window.open({url},{payload})")))
        }
        "event.data" | "e.data" => page(&click(&format!(
            // The opened page has to be listening: try once a second.
            "const w=window.open({url});for(let i=1;i<6;i++)\
             setTimeout(()=>w.postMessage({payload},\"*\"),i*1000)"
        ))),
        "document.referrer" => page(&format!(
            "<meta name=\"referrer\" content=\"unsafe-url\">\
             <script>history.replaceState(null,\"\",\"?\"+{payload});location={url}</script>\
             <!-- serve this page over HTTP: a page opened from a file sends no referrer -->"
        )),
        // A URL source whose payload the link holds in another form.
        _ if ["location", "document.URL", "documentURI", "baseURI"]
            .iter()
            .any(|part| source.contains(part)) =>
        {
            return None;
        }
        _ if result.message_str.contains("[manual POC: ") => format!(
            "<!-- no other page can set this source; see \"manual POC\" below -->\n{attack_url}\n"
        ),
        _ => return None,
    })
}

/// `script` names `window.open` in full: in a handler, `open` is
/// `document.open`.
fn click(script: &str) -> String {
    format!("<button onclick={}>open</button>", attribute(script))
}

/// The form fields of a POST finding, and the `enctype` that sends them.
fn form_parts(result: &Finding) -> Option<(&'static str, Vec<MultipartPart>)> {
    let field = |name: String, value: String| MultipartPart {
        name,
        value,
        filename: None,
        content_type: None,
    };
    let own = || {
        vec![field(
            result.param.clone(),
            poc_wire_value(result).to_string(),
        )]
    };
    match result.location.as_str() {
        "MultipartBody" => Some((
            "multipart/form-data",
            recorded_multipart(result).map_or_else(own, |(_, _, parts)| parts),
        )),
        "Body" => match recorded_wire_body(result) {
            Some((content_type, body)) => content_type.starts_with(FORM_TYPE).then(|| {
                let fields = url::form_urlencoded::parse(body.as_bytes())
                    .map(|(name, value)| field(name.into_owned(), value.into_owned()))
                    .collect();
                (FORM_TYPE, fields)
            }),
            None => Some((FORM_TYPE, own())),
        },
        // The payload is in the URL; the body, if any, goes along.
        _ => {
            let body = super::request_content_type_and_body(result.request.as_deref())
                .filter(|(_, body)| !body.is_empty());
            match body {
                None => Some((FORM_TYPE, Vec::new())),
                Some((content_type, body)) => content_type.starts_with(FORM_TYPE).then(|| {
                    let fields = url::form_urlencoded::parse(body.as_bytes())
                        .map(|(name, value)| field(name.into_owned(), value.into_owned()))
                        .collect();
                    (FORM_TYPE, fields)
                }),
            }
        }
    }
}

/// A form that submits itself.
fn form(result: &Finding, action: &str, enctype: &str, parts: &[MultipartPart]) -> String {
    let mut html = format!("<form method=\"POST\" action={}", attribute(action));
    if enctype != FORM_TYPE {
        let _ = write!(html, " enctype=\"{enctype}\"");
    }
    html.push('>');
    let mut files = String::new();
    let mut token = false;
    for (index, part) in parts.iter().enumerate() {
        let name = attribute(&part.name);
        match &part.filename {
            Some(filename) => {
                let _ = write!(html, "<input type=\"file\" name={name}>");
                let _ = write!(
                    files,
                    "d=new DataTransfer();d.items.add(new File([{}],{},{{type:{}}}));\
                     f[{index}].files=d.files;",
                    script_string(&part.value),
                    script_string(filename),
                    script_string(part.content_type.as_deref().unwrap_or_default()),
                );
            }
            None => {
                token |= part.name != result.param && is_token_field(&part.name, &part.value);
                let _ = write!(
                    html,
                    "<input type=\"hidden\" name={name} value={}>",
                    attribute(&part.value)
                );
            }
        }
    }
    html.push_str("</form>");
    // Not `f.submit()`: a field named `submit` takes that name over.
    let _ = write!(
        html,
        "<script>const f=document.forms[0];let d;{files}\
         HTMLFormElement.prototype.submit.call(f)</script>"
    );
    if token {
        html.push_str(
            "<!-- the anti-CSRF token is from the scan's session: put in one the target user has -->",
        );
    }
    page(&html)
}

#[cfg(test)]
mod tests {
    use super::super::generate_poc;
    use super::*;
    use crate::scanning::result::FindingType;

    const PAYLOAD: &str = "\"><img src=x onerror='alert(1)'>";

    fn finding(method: &str, location: &str, url: &str, request: Option<&str>) -> Finding {
        let mut result = Finding::builder(FindingType::Verified)
            .method(method)
            .data(url)
            .param("q")
            .payload(PAYLOAD)
            .build();
        result.location = location.to_string();
        result.request = request.map(str::to_string);
        result
    }

    fn html(result: &Finding) -> String {
        let page = generate_poc(result, "html");
        assert_eq!(page.matches('\n').count(), 1, "one line: {page}");
        page.trim_end().to_string()
    }

    #[test]
    fn a_link_finding_is_a_redirect_that_quotes_the_url() {
        let result = finding(
            "GET",
            "Query",
            "https://a.test/?q=</script>\u{2028}\"\\",
            None,
        );
        assert_eq!(
            html(&result),
            "<!doctype html><meta charset=\"utf-8\"><script>location=\
             \"https://a.test/?q=\\u003c/script\\u003e\\u2028\\\"\\\\\"</script>"
        );
    }

    #[test]
    fn a_body_finding_is_a_form_with_every_field() {
        let request = "POST /s HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n\
                       submit=1&q=%22%3E%3Cimg&note=a%0Ab+c&csrf_token=abc123";
        let result = finding("POST", "Body", "https://a.test/s?a=1&b=2", Some(request));
        assert_eq!(
            html(&result),
            "<!doctype html><meta charset=\"utf-8\">\
             <form method=\"POST\" action=\"https://a.test/s?a=1&amp;b=2\">\
             <input type=\"hidden\" name=\"submit\" value=\"1\">\
             <input type=\"hidden\" name=\"q\" value=\"&quot;&gt;&lt;img\">\
             <input type=\"hidden\" name=\"note\" value=\"a&#10;b c\">\
             <input type=\"hidden\" name=\"csrf_token\" value=\"abc123\"></form>\
             <script>const f=document.forms[0];let d;\
             HTMLFormElement.prototype.submit.call(f)</script>\
             <!-- the anti-CSRF token is from the scan's session: put in one the target user has -->"
        );

        // No recorded request: the parameter alone.
        let page = html(&finding("POST", "Body", "https://a.test/s", None));
        assert!(
            page.contains("name=\"q\" value=\"&quot;&gt;&lt;img src=x"),
            "{page}"
        );
        assert!(!page.contains("<!-- "), "{page}");
    }

    #[test]
    fn a_multipart_finding_keeps_its_file() {
        let request = "POST /u HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=B\r\n\r\n\
                       --B\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nhi\r\n\
                       --B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"<b>.svg\"\r\n\
                       Content-Type: image/svg+xml\r\n\r\n<svg/>\r\n--B--\r\n";
        let page = html(&finding(
            "POST",
            "MultipartBody",
            "https://a.test/u",
            Some(request),
        ));
        for part in [
            " enctype=\"multipart/form-data\"",
            "name=\"q\" value=\"hi\"",
            "<input type=\"file\" name=\"f\">",
            "new File([\"\\u003csvg/\\u003e\"],\"\\u003cb\\u003e.svg\",{type:\"image/svg+xml\"})",
            "f[1].files=d.files",
        ] {
            assert!(page.contains(part), "{part} missing in {page}");
        }
    }

    #[test]
    fn a_post_to_a_url_that_holds_the_payload_is_a_form() {
        let page = html(&finding("POST", "Query", "https://a.test/?q=x", None));
        assert!(
            page.contains("action=\"https://a.test/?q=x\"></form>"),
            "{page}"
        );
    }

    /// The payload is in the URL, but the server wants the body as well.
    #[test]
    fn a_post_with_the_payload_in_the_url_keeps_its_body() {
        let request = |kind: &str, body: &str| {
            format!("POST /?q=x HTTP/1.1\r\nContent-Type: {kind}\r\n\r\n{body}")
        };
        let form = request("application/x-www-form-urlencoded", "id=7&go=a+b");
        let page = html(&finding(
            "POST",
            "Query",
            "https://a.test/?q=x",
            Some(&form),
        ));
        assert!(
            page.contains(
                "action=\"https://a.test/?q=x\">\
                 <input type=\"hidden\" name=\"id\" value=\"7\">\
                 <input type=\"hidden\" name=\"go\" value=\"a b\"></form>"
            ),
            "{page}"
        );
        let json = request("application/json", "{\"id\":7}");
        let result = finding("POST", "Query", "https://a.test/?q=x", Some(&json));
        let page = generate_poc(&result, "html");
        assert!(
            page.starts_with("<!-- a form cannot send this body"),
            "{page}"
        );
    }

    #[test]
    fn what_no_page_can_send_falls_back_to_curl() {
        let mut cookie = finding("GET", "Header", "https://a.test/", None);
        cookie.cookie_param = true;
        for result in [
            cookie,
            finding("GET", "Header", "https://a.test/", None),
            finding("POST", "JsonBody", "https://a.test/", None),
            finding("PUT", "Body", "https://a.test/", None),
            finding("DELETE", "Query", "https://a.test/?q=x", None),
        ] {
            let page = generate_poc(&result, "html");
            assert!(page.starts_with("<!-- "), "{page}");
            assert!(page.contains("curl equivalent: -->\ncurl -X "), "{page}");
        }
    }

    /// A DOM finding of `source`, on a link that does not carry the payload.
    fn dom_finding(source: &str) -> Finding {
        let mut result = finding("GET", "", "https://a.test/p", None);
        result.param = source.to_string();
        result.poc_url_complete = true;
        result
    }

    #[test]
    fn a_dom_source_outside_the_url_is_set_by_the_page() {
        let payload = "&quot;\\&quot;\\u003e\\u003cimg src=x onerror='alert(1)'\\u003e&quot;";
        let page = html(&dom_finding("window.name"));
        assert!(
            page.contains(&format!(
                "<button onclick=\"window.open(&quot;https://a.test/p&quot;,{payload})\">open</button>"
            )),
            "{page}"
        );
        let page = html(&dom_finding("event.data"));
        assert!(
            page.contains(&format!("w.postMessage({payload},&quot;*&quot;)")),
            "{page}"
        );
        let page = html(&dom_finding("document.referrer"));
        assert!(page.contains("content=\"unsafe-url\""), "{page}");
        assert!(page.contains("<!-- serve this page over HTTP"), "{page}");

        let mut storage = dom_finding("localStorage.getItem(x)");
        storage.message_str = "DOM-based XSS [manual POC: localStorage.setItem(…)]".into();
        assert!(
            generate_poc(&storage, "html").ends_with("below -->\nhttps://a.test/p\n"),
            "{storage:?}"
        );

        // The page seeds the source from its own link: opening it is enough.
        let mut seeded = dom_finding("window.name");
        seeded.data =
            "https://a.test/p?seed=%22%3E%3Cimg+src%3Dx+onerror%3D%27alert%281%29%27%3E".into();
        assert!(html(&seeded).contains("<script>location="));
    }

    /// `location=` would run any other scheme on the page the PoC is saved in.
    #[test]
    fn only_web_and_file_urls_are_opened() {
        let result = finding("GET", "Query", "javascript:alert(1)?", None);
        assert_eq!(generate_poc(&result, "html"), "javascript:alert(1)?\n");
    }
}
