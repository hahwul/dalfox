//! Centralized CSS selector cache.
//!
//! Selectors used across multiple scanning/analysis modules are defined here
//! once and shared via `OnceLock` so they are parsed exactly once per process.

use scraper::Selector;
use std::sync::OnceLock;

pub(crate) fn universal() -> &'static Selector {
    static SEL: OnceLock<Selector> = OnceLock::new();
    SEL.get_or_init(|| Selector::parse("*").expect("valid CSS universal selector"))
}

pub(crate) fn script() -> &'static Selector {
    static SEL: OnceLock<Selector> = OnceLock::new();
    SEL.get_or_init(|| Selector::parse("script").expect("valid CSS script selector"))
}

pub(crate) fn link_with_rel_and_href() -> &'static Selector {
    static SEL: OnceLock<Selector> = OnceLock::new();
    SEL.get_or_init(|| Selector::parse("link[rel][href]").expect("valid CSS link selector"))
}

pub(crate) fn base_with_href() -> &'static Selector {
    static SEL: OnceLock<Selector> = OnceLock::new();
    SEL.get_or_init(|| Selector::parse("base[href]").expect("valid base href selector"))
}

/// Everything that leads to another page without a form.
pub(crate) fn links() -> &'static Selector {
    static SEL: OnceLock<Selector> = OnceLock::new();
    SEL.get_or_init(|| {
        Selector::parse(
            "a[href], area[href], iframe[src], frame[src], meta[http-equiv=refresh i][content]",
        )
        .expect("valid CSS links selector")
    })
}

pub(crate) fn style() -> &'static Selector {
    static SEL: OnceLock<Selector> = OnceLock::new();
    SEL.get_or_init(|| Selector::parse("style").expect("valid CSS style selector"))
}

pub(crate) fn input_with_id_or_name() -> &'static Selector {
    static SEL: OnceLock<Selector> = OnceLock::new();
    SEL.get_or_init(|| Selector::parse("input[id], input[name]").expect("valid CSS input selector"))
}

pub(crate) fn form() -> &'static Selector {
    static SEL: OnceLock<Selector> = OnceLock::new();
    SEL.get_or_init(|| Selector::parse("form").expect("valid CSS form selector"))
}

/// Elements whose `src` / `href` does something other than what the same
/// property does on a script or an anchor, when they carry an `id`.
pub(crate) fn media_frame_link_with_id() -> &'static Selector {
    static SEL: OnceLock<Selector> = OnceLock::new();
    SEL.get_or_init(|| {
        Selector::parse(
            "img[id], video[id], audio[id], source[id], track[id], iframe[id], frame[id], link[id]",
        )
        .expect("valid CSS media/frame/link selector")
    })
}

pub(crate) fn form_button() -> &'static Selector {
    static SEL: OnceLock<Selector> = OnceLock::new();
    SEL.get_or_init(|| Selector::parse("input, button").expect("valid CSS button selector"))
}

pub(crate) fn input_textarea_select() -> &'static Selector {
    static SEL: OnceLock<Selector> = OnceLock::new();
    // `button[name]` is part of the HTML form-submitter set per the
    // spec — login forms commonly carry `<button name="action"
    // value="login">` and dalfox used to miss the `action` param
    // entirely because the selector stopped at input/textarea/select.
    SEL.get_or_init(|| {
        Selector::parse("input, textarea, select, button[name]")
            .expect("valid CSS form-controls selector")
    })
}

pub(crate) fn option() -> &'static Selector {
    static SEL: OnceLock<Selector> = OnceLock::new();
    SEL.get_or_init(|| Selector::parse("option").expect("valid CSS option selector"))
}

pub(crate) fn meta_csp() -> &'static Selector {
    static SEL: OnceLock<Selector> = OnceLock::new();
    SEL.get_or_init(|| {
        Selector::parse("meta[http-equiv][content]").expect("valid CSS meta CSP selector")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use scraper::Html;

    /// Each call to a selector accessor must return the SAME static
    /// reference — that's the contract the OnceLock cache provides and
    /// what makes the rest of the scanner cheap to call in hot loops.
    #[test]
    fn selectors_are_cached_across_calls() {
        let a = universal() as *const Selector;
        let b = universal() as *const Selector;
        assert_eq!(a, b);

        let a = script() as *const Selector;
        let b = script() as *const Selector;
        assert_eq!(a, b);
    }

    #[test]
    fn universal_matches_any_element() {
        let doc = Html::parse_fragment("<div><span>x</span></div>");
        let count = doc.select(universal()).count();
        assert!(count >= 2, "universal selector must match all elements");
    }

    #[test]
    fn script_and_style_match_their_tags() {
        let doc = Html::parse_document(
            "<html><head><style>a{}</style></head><body><script>1</script></body></html>",
        );
        assert_eq!(doc.select(script()).count(), 1);
        assert_eq!(doc.select(style()).count(), 1);
    }

    #[test]
    fn input_with_id_or_name_matches_either_attribute() {
        let doc = Html::parse_fragment(
            "<input id=\"a\"><input name=\"b\"><input><input id=\"c\" name=\"d\">",
        );
        // 3 inputs have id or name; the bare <input> does not.
        assert_eq!(doc.select(input_with_id_or_name()).count(), 3);
    }

    #[test]
    fn input_textarea_select_matches_all_three_form_controls() {
        let doc =
            Html::parse_fragment("<form><input><textarea></textarea><select></select></form>");
        assert_eq!(doc.select(input_textarea_select()).count(), 3);
        assert_eq!(doc.select(form()).count(), 1);
    }

    #[test]
    fn meta_csp_requires_both_http_equiv_and_content() {
        let doc = Html::parse_fragment(
            r#"<meta http-equiv="Content-Security-Policy" content="default-src 'self'">
               <meta http-equiv="X-UA-Compatible">
               <meta name="viewport" content="width=device-width">"#,
        );
        // Only the first meta has both http-equiv and content.
        assert_eq!(doc.select(meta_csp()).count(), 1);
    }
}
