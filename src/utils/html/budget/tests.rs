use super::*;

fn nodes(html: &Html) -> usize {
    html.tree.values().len()
}

fn depth(html: &Html) -> usize {
    html.tree
        .nodes()
        .map(|n| n.ancestors().count())
        .max()
        .unwrap_or(0)
}

/// Same tree as the parser gives without budgets, as document and fragment.
fn assert_same_tree(html: &str) {
    assert!(
        parse_document(html) == Html::parse_document(html),
        "document differs: {html:?}"
    );
    assert!(
        parse_fragment(html) == Html::parse_fragment(html),
        "fragment differs: {html:?}"
    );
}

#[test]
fn ordinary_and_broken_markup_gives_the_unbudgeted_tree() {
    for html in [
        "",
        "<",
        "text only",
        "a < b &am<b>x</b> &lt<i>y",
        "<!DOCTYPE html><html><head><title>a<b</title></head><body class=x id='y'>z</body></html>",
        "<p><b a><p><i b>x</b>y</i><table><tr><td><font>q</table>r",
        "<script>if (a<b) { '</scr<ipt>' } </script ><img src=x onerror=alert(1)>",
        "<textarea><a b c></textarea x y><svg><style><g/></style></svg><math><mi><b>",
        "<svg><![CDATA[ a<b ]]></svg><!-- x <b> -- y --!><? pi <x> ?><plaintext><a b>",
        "<a b=\"<c d='e'>\" f=<g h=i/j k = 'l<m' n>o</a p=\"<\">\r\n\0é<é>",
        "<select><option>a<option>b<optgroup><option>c</select><template><b>x</template>",
        "\u{feff}<b>bom</b>",
        "\u{feff}\u{feff}<b>\u{feff}x</b><\u{feff}svg onload=x><a <\u{feff}b>",
        "<div a=1 a=2 A=3>",
    ] {
        assert_same_tree(html);
    }
}

/// A small xorshift: the point is odd token boundaries, not randomness.
fn next(seed: &mut u64) -> usize {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    (*seed >> 33) as usize
}

#[test]
fn random_token_soup_gives_the_unbudgeted_tree() {
    const PIECES: &[&str] = &[
        "<",
        "</",
        ">",
        "/>",
        "=",
        "\"",
        "'",
        " ",
        "\n",
        "&",
        "&amp",
        "&lt;",
        "<!--",
        "-->",
        "<!",
        "<?",
        "<![CDATA[",
        "]]>",
        "x",
        "é",
        "\0",
        // Not a lone mark: html5ever also drops one after `</script>`, where a
        // browser and this driver keep it.
        "<\u{feff}",
        "<b",
        "<b>",
        "</b>",
        "<p>",
        "<li>",
        "<section>",
        "<table>",
        "<td>",
        "</table>",
        "<script>",
        "</script>",
        "</scr",
        "<title>",
        "</title",
        "<style",
        "<svg>",
        "</svg>",
        "<math>",
        "<annotation-xml>",
        "<select>",
        "<option>",
        "<template>",
        "</template>",
        "<textarea>",
        "<frameset>",
        "<a href=",
        "</body>",
        "<br>",
    ];
    let mut seed = 0x9e37_79b9_7f4a_7c15;
    for _ in 0..4_000 {
        let len = 1 + next(&mut seed) % 40;
        let html: String = (0..len)
            .map(|_| PIECES[next(&mut seed) % PIECES.len()])
            .collect();
        assert_same_tree(&html);
    }
}

/// The lexer's count for each tag must match what the tokenizer reports: an
/// undercount is a way around the comparison budget.
#[test]
fn attribute_counts_follow_the_tokenizer() {
    let count = |html: &str| {
        let mut lexer = TagLexer::default();
        lexer.restart();
        lexer.scan(&html.as_bytes()[1..], None);
        lexer.attributes
    };
    for (tag, attributes) in [
        ("<a>", 0),
        ("<a b>", 1),
        ("<a b c=d e='f g' h=\"i j\"k/l>", 6),
        ("<a b = c d>", 2),
        ("<a b=\"x\"\"y\">", 2),
        // Only the first quote after a single `=` opens a value.
        ("<a b==\" c d>", 3),
        ("<a b=c=\" d>", 2),
        ("<a \"b c\">", 2),
        ("<a =b>", 1),
        ("</a b c>", 2),
        ("<a b=>c d", 1),
        ("<!-- a b c", 0),
        ("< a b", 0),
    ] {
        assert_eq!(count(tag), attributes, "{tag}");
    }
}

#[test]
fn reopened_formatting_elements_stay_within_the_size_budget() {
    let html: String = (0..4_000).map(|i| format!("<p><b a{i}>")).collect();
    let tree = parse_document(&html);
    let limit = BASE_TREE_SIZE + 2 * html.len();
    assert!(nodes(&tree) > 10_000, "the start of the page is still read");
    assert!(nodes(&tree) < limit + MAX_TREE_DEPTH, "{}", nodes(&tree));

    // Attributes are copied along with each element, so they count too.
    let attributes: String = (0..500).map(|i| format!(" a{i}")).collect();
    let html = format!(
        "{}{}",
        format!("<b{attributes}>").repeat(3),
        "<p>x".repeat(9_000)
    );
    let tree = parse_document(&format!("<p>{html}"));
    assert!(nodes(&tree) < 5_000, "{}", nodes(&tree));
}

#[test]
fn real_depth_is_bounded_where_the_estimator_reads_a_flat_page() {
    for unit in [
        "<li><section>",
        "<dd><section>",
        "<option><div>",
        "<option><b>",
        "<rt><div>",
        "<li><li><blockquote>",
    ] {
        let html = unit.repeat(20_000);
        assert_eq!(super::super::bound_html_nesting(&html).len(), html.len());
        let deepest = depth(&parse_document(&html));
        assert!(
            deepest <= MAX_TREE_DEPTH + 2 * DEPTH_SAMPLE_INTERVAL,
            "{unit}: {deepest}"
        );
    }
}

#[test]
fn attribute_floods_are_cut_wherever_the_tokenizer_sees_a_tag() {
    let flood: String = (0..60_000).map(|i| format!(" a{i}")).collect();
    for prefix in [
        "<div",
        "</div",
        "<div x==\"",
        "<div y='<'",
        "</><div",
        "<!--><div",
        // Text the estimator skips but the tokenizer reads as markup.
        "<frameset><style><a",
        "<svg><style><a",
        "<math><annotation-xml><style><a",
        // The end tag of a raw-text element, with a half-written one before.
        "<script></scr</script",
        "<script></scr</script x='<'",
        "<title>a<b</title",
        "&am<a",
    ] {
        let tree = parse_document(&format!("<i>first</i>{prefix}{flood}><u>last</u>"));
        let has = |name: &str| {
            tree.tree
                .values()
                .any(|n| n.as_element().is_some_and(|e| e.name() == name))
        };
        assert!(has("i") || prefix.contains("frameset"), "{prefix}");
        assert!(!has("u"), "{prefix}: the flood was parsed");
    }
}

#[test]
fn long_text_that_only_looks_like_attributes_is_not_cut() {
    let words: String = (0..60_000).map(|i| format!(" w{i}")).collect();
    for (open, close) in [
        ("<script>a <b", "</script>"),
        ("<!-- <a", "-->"),
        ("<div data-page=\"<a", "\">"),
        ("<textarea><a", "</textarea>"),
        ("<p>a < b", "</p>"),
    ] {
        let html = format!("{open}{words}{close}<u>last</u>");
        assert!(
            parse_document(&html) == Html::parse_document(&html),
            "{open}: cut"
        );
    }
}

#[test]
fn many_tags_at_the_depth_limit_run_out_of_steps() {
    // Each `<b>` is compared with the 500 already open.
    let html = format!(
        "{}{}",
        (0..500).map(|i| format!("<b a={i}>")).collect::<String>(),
        "<b></b>".repeat(200_000)
    );
    let tree = parse_document(&html);
    assert!(nodes(&tree) < 100_000, "{}", nodes(&tree));
}
