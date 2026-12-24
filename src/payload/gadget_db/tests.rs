use super::*;

fn urls(source: &str) -> Vec<&'static str> {
    gadgets_allowed_by(source).map(|g| g.url).collect()
}

#[test]
fn every_gadget_calls_a_sink_and_is_allowed_by_its_own_host() {
    for gadget in GADGETS {
        let url = url::Url::parse(&format!("https://{}", gadget.url)).unwrap();
        let host = url.host_str().unwrap();
        for source in [host.to_string(), format!("https://{host}"), url.to_string()] {
            let source = source.split('?').next().unwrap();
            assert!(urls(source).contains(&gadget.url), "{source}");
        }
        let payload = gadget.payload();
        assert!(payload.contains("=alert") || payload.contains(".alert(1)"));
        assert!(payload.contains(crate::scanning::markers::class_marker()));
        assert!(!payload.contains(['"', '\'', '{']), "{payload}");
    }
}

#[test]
fn a_source_allows_what_a_browser_loads_from_it() {
    let search = "www.google.com/complete/search?client=chrome&q=xss&callback=alert";
    let recaptcha = "www.google.com/recaptcha/about/js/main.min.js";
    let both = vec![search, recaptcha];
    for (source, expected) in [
        ("www.google.com", both.clone()),
        ("HTTPS://WWW.GOOGLE.COM", both.clone()),
        ("http://www.google.com", both.clone()),
        ("https://www.google.com:443", both.clone()),
        ("www.google.com:*", both.clone()),
        ("https://www.google.com/", both),
        // A path that ends with `/` allows what is below it, any other only itself.
        ("https://www.google.com/recaptcha/", vec![recaptcha]),
        ("https://www.google.com/recaptcha", vec![]),
        ("https://www.google.com/complete/search", vec![search]),
        ("https://www.google.com:8443", vec![]),
        ("google.com", vec![]),
        ("notwww.google.com", vec![]),
        ("www.google.com.attacker.test", vec![]),
        ("wss://www.google.com", vec![]),
        ("https://code.jquery.com", vec![]),
        ("filesystem:", vec![]),
        ("", vec![]),
    ] {
        assert_eq!(urls(source), expected, "{source}");
    }
}

#[test]
fn a_wildcard_allows_subdomains_but_not_the_domain() {
    let google = urls("https://*.google.com");
    assert!(google.contains(&"accounts.google.com/o/oauth2/revoke?callback=alert"));
    assert!(google.iter().all(|url| url.contains(".google.com/")));
    assert!(urls("*.unpkg.com").is_empty());
    assert!(!urls("*.cloudflare.com").is_empty());
    for all in ["*", "https:", "HTTP:", "https://*"] {
        assert_eq!(urls(all).len(), GADGETS.len(), "{all}");
    }
}
