//! html5ever driven one `<` at a time, with its cost counted as it goes.
//!
//! The nesting estimator in the parent module reads the markup without
//! building a tree, so it cannot see three costs a hostile page controls:
//!
//! - **Nodes.** Every formatting element still open is created again in each
//!   new `<p>`: `<p><b a1><p><b a2>…` made 8 million nodes from 47 KiB.
//! - **Attributes.** The tokenizer compares each attribute name with all the
//!   earlier ones of its tag, so one tag with 300 000 attributes costs 45
//!   billion comparisons.
//! - **Depth the estimator misses.** `<li><section><li><section>…` nests in
//!   the tree but reads as a flat list to it.
//!
//! All three are counted here from what the parser actually does, never from
//! elapsed time, so a page gives the same tree on every machine. A document
//! over budget keeps the tree built so far, like one cut by the estimator.

use std::cell::{Cell, RefCell};

use html5ever::tendril::StrTendril;
use html5ever::tokenizer::{
    BufferQueue, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};
use html5ever::tree_builder::{ElementFlags, TreeBuilder, TreeBuilderOpts, TreeSink};
use html5ever::{LocalName, QualName, TokenizerResult, local_name, ns};
use scraper::{Html, HtmlTreeSink};

/// Deepest tree built. Above [`super::MAX_HTML_NESTING_DEPTH`] on purpose:
/// this is the real depth, and sloppy pages that leave `<font>`s open for the
/// parser to re-create reach several hundred levels.
const MAX_TREE_DEPTH: usize = 2048;

/// Nodes plus attributes a small document may produce. Longer ones get two
/// more per input byte (a node or attribute takes at least two bytes to
/// write), up to [`MAX_TREE_SIZE`].
const BASE_TREE_SIZE: usize = 200_000;
/// No page under the response body cap reaches this: it would need a tag or
/// attribute every five bytes for all 16 MiB.
const MAX_TREE_SIZE: usize = 3_000_000;

/// Attribute-name comparisons for the whole document. One tag alone reaches
/// it at about 14 000 attributes.
const MAX_ATTRIBUTE_COMPARISONS: usize = 100_000_000;

/// Steps over the open-elements stack for the whole document, estimated as
/// depth per tag. 16 MiB of ordinary markup stays well under half of it.
const MAX_STACK_STEPS: usize = 400_000_000;
/// Stack walks one tag can cause: scope checks, implied end tags, the
/// adoption agency.
const STACK_WALKS_PER_TAG: usize = 4;
/// Cost of comparing a new formatting element with one already open (both
/// attribute lists are cloned and sorted), in stack steps per attribute.
const FORMATTING_COMPARISON_STEPS: usize = 32;

/// How many elements may be created between two measurements of the depth.
const DEPTH_SAMPLE_INTERVAL: usize = 64;

/// Elements the parser re-creates and compares with each other.
const FORMATTING_ELEMENTS: &[&str] = &[
    "a", "b", "big", "code", "em", "font", "i", "nobr", "s", "small", "strike", "strong", "tt", "u",
];

type Handle = <HtmlTreeSink as TreeSink>::Handle;

pub(super) fn parse_document(html: &str) -> Html {
    let sink = HtmlTreeSink::new(Html::new_document());
    let tree = TreeBuilder::new(sink, TreeBuilderOpts::default());
    drive(tree, TokenizerOpts::default(), html)
}

/// As `scraper::Html::parse_fragment`: the content of a `<body>`.
pub(super) fn parse_fragment(html: &str) -> Html {
    let sink = HtmlTreeSink::new(Html::new_fragment());
    let body = sink.create_element(
        QualName::new(None, ns!(html), local_name!("body")),
        Vec::new(),
        ElementFlags::default(),
    );
    let tree = TreeBuilder::new_for_fragment(sink, body, None, TreeBuilderOpts::default());
    let opts = TokenizerOpts {
        initial_state: Some(tree.tokenizer_state_for_context_elem(false)),
        ..TokenizerOpts::default()
    };
    drive(tree, opts, html)
}

fn drive(tree: TreeBuilder<Handle, HtmlTreeSink>, opts: TokenizerOpts, html: &str) -> Html {
    let sink = CountingSink {
        tree,
        progressed: Cell::new(false),
        tag: Cell::new(None),
        raw_text: RefCell::new(None),
    };
    // The tokenizer drops a byte order mark at the start of every piece, which
    // would read `<\u{feff}svg` as `<svg`. Only one at the start of the page goes.
    let opts = TokenizerOpts {
        discard_bom: false,
        ..opts
    };
    let html = html.strip_prefix('\u{feff}').unwrap_or(html);
    let tokenizer = Tokenizer::new(sink, opts);
    let whole = StrTendril::from(html);
    let input = BufferQueue::default();
    let mut lexer = TagLexer::default();
    let mut budget = Budget::new(html.len());

    // Each piece ends just after a `<`. The tokenizer flushes whatever text it
    // was holding when it reads that byte, so "a token came out of this piece"
    // means exactly "the next piece starts right after the `<` of a new tag,
    // comment or bare `<`" rather than inside an unfinished one.
    let mut pos = 0;
    while pos < html.len() {
        let end = html[pos..].find('<').map_or(html.len(), |at| pos + at + 1);
        let sink = &tokenizer.sink;
        if pos > 0 {
            lexer.scan(&html.as_bytes()[pos..end], sink.raw_text.borrow().as_ref());
        }
        // Before feeding: the comparisons happen inside the tokenizer.
        if lexer.comparisons > MAX_ATTRIBUTE_COMPARISONS {
            crate::dbg_log!("html attributes exceed the parse budget at byte {pos}");
            break;
        }
        sink.progressed.set(false);
        input.push_back(whole.subtendril(pos as u32, (end - pos) as u32));
        while !matches!(tokenizer.feed(&input), TokenizerResult::Done) {}
        let tag = sink.tag.take();
        debug_assert!(tag.is_none_or(|tag| tag.attributes <= lexer.attributes));
        if pos == 0 || sink.progressed.get() {
            lexer.restart();
        }
        pos = end;
        if budget.charge(&sink.tree.sink.0.borrow(), tag) {
            crate::dbg_log!("html tree exceeds the parse budget at byte {pos}");
            break;
        }
    }
    tokenizer.end();
    tokenizer.sink.tree.sink.finish()
}

/// What the budget needs to know about a tag token.
#[derive(Clone, Copy)]
struct TagCost {
    /// Set for a formatting start tag.
    formatting: bool,
    attributes: usize,
}

/// Passes every token on to the tree builder and notes what it was.
struct CountingSink {
    tree: TreeBuilder<Handle, HtmlTreeSink>,
    /// A token other than a parse error came out since the last reset.
    progressed: Cell<bool>,
    tag: Cell<Option<TagCost>>,
    /// The element whose raw text the tokenizer is reading.
    raw_text: RefCell<Option<LocalName>>,
}

impl TokenSink for CountingSink {
    type Handle = Handle;

    fn process_token(&self, token: Token, line: u64) -> TokenSinkResult<Handle> {
        let mut started = None;
        match &token {
            Token::ParseError(_) => {}
            Token::TagToken(tag) => {
                self.progressed.set(true);
                self.raw_text.take();
                let start = tag.kind == TagKind::StartTag;
                self.tag.set(Some(TagCost {
                    formatting: start && FORMATTING_ELEMENTS.contains(&&*tag.name),
                    attributes: tag.attrs.len(),
                }));
                started = start.then(|| tag.name.clone());
            }
            _ => self.progressed.set(true),
        }
        let result = self.tree.process_token(token, line);
        if matches!(
            result,
            TokenSinkResult::RawData(_) | TokenSinkResult::Plaintext
        ) {
            self.raw_text.replace(started);
        }
        result
    }

    fn end(&self) {
        self.tree.end();
    }

    fn adjusted_current_node_present_but_not_in_html_namespace(&self) -> bool {
        self.tree
            .adjusted_current_node_present_but_not_in_html_namespace()
    }
}

/// What the tree has cost so far.
struct Budget {
    max_size: usize,
    size: usize,
    steps: usize,
    nodes_seen: usize,
    until_sample: usize,
    depth: usize,
    formatting_depth: usize,
}

impl Budget {
    fn new(input_len: usize) -> Self {
        Self {
            max_size: input_len
                .saturating_mul(2)
                .saturating_add(BASE_TREE_SIZE)
                .min(MAX_TREE_SIZE),
            size: 0,
            steps: 0,
            nodes_seen: 0,
            until_sample: 0,
            depth: 1,
            formatting_depth: 0,
        }
    }

    /// Account for the nodes created since the last call and for `tag`.
    /// `true` once the document is over budget.
    fn charge(&mut self, html: &Html, tag: Option<TagCost>) -> bool {
        let total = html.tree.values().len();
        let created = total - self.nodes_seen;
        self.nodes_seen = total;
        self.size += created;
        let mut newest = None;
        for node in html.tree.nodes().rev().take(created) {
            if let Some(element) = node.value().as_element() {
                self.size += element.attrs.len();
                self.until_sample = self.until_sample.saturating_sub(1);
                newest = newest.or(Some(node));
            }
        }
        if self.until_sample == 0
            && let Some(node) = newest
        {
            self.until_sample = DEPTH_SAMPLE_INTERVAL;
            self.depth = 1;
            self.formatting_depth = 0;
            for ancestor in node.ancestors() {
                self.depth += 1;
                self.formatting_depth += usize::from(
                    ancestor
                        .value()
                        .as_element()
                        .is_some_and(|e| FORMATTING_ELEMENTS.contains(&e.name())),
                );
            }
        }
        if let Some(tag) = tag {
            self.steps += STACK_WALKS_PER_TAG * self.depth;
            if tag.formatting {
                self.steps +=
                    FORMATTING_COMPARISON_STEPS * self.formatting_depth * (1 + tag.attributes);
            }
        }
        self.depth > MAX_TREE_DEPTH || self.size > self.max_size || self.steps > MAX_STACK_STEPS
    }
}

/// Where the tokenizer is inside a tag. Mirrors its states one for one.
#[derive(Clone, Copy, Default)]
enum Lex {
    /// Text, a comment, or anything else that has no attributes.
    #[default]
    Outside,
    /// Right after a `<`.
    Open,
    TagName,
    BeforeName,
    Name,
    AfterName,
    BeforeValue,
    Quoted(u8),
    Unquoted,
    AfterQuoted,
}

/// Counts the attributes of the tag being read, without waiting for the
/// tokenizer to finish it.
#[derive(Default)]
struct TagLexer {
    state: Lex,
    attributes: usize,
    comparisons: usize,
}

impl TagLexer {
    fn restart(&mut self) {
        self.state = Lex::Open;
        self.attributes = 0;
    }

    fn start_attribute(&mut self) -> Lex {
        self.comparisons += self.attributes;
        self.attributes += 1;
        Lex::Name
    }

    /// Read one piece of input. `raw_text` names the open `<script>`-like
    /// element, inside which only its own end tag is a tag.
    fn scan(&mut self, piece: &[u8], raw_text: Option<&LocalName>) {
        let mut i = 0;
        if matches!(self.state, Lex::Open) {
            let name = usize::from(piece.first() == Some(&b'/'));
            self.state = match raw_text {
                Some(element) => {
                    let end = name + element.len();
                    let closes = name == 1
                        && piece
                            .get(1..end)
                            .is_some_and(|n| n.eq_ignore_ascii_case(element.as_bytes()))
                        && piece
                            .get(end)
                            .is_some_and(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'>'));
                    if closes { Lex::TagName } else { Lex::Outside }
                }
                None if piece.get(name).is_some_and(u8::is_ascii_alphabetic) => Lex::TagName,
                // `</>` vanishes without a token, so nothing else would tell
                // that the next `<` opens something new.
                None if piece.starts_with(b"/>") => Lex::Open,
                None => Lex::Outside,
            };
            i = name;
        }
        while let Some(&b) = piece.get(i) {
            let space = b.is_ascii_whitespace();
            self.state = match self.state {
                Lex::Outside | Lex::Open => return,
                Lex::Quoted(quote) => {
                    match piece[i..].iter().position(|&c| c == quote) {
                        Some(at) => i += at,
                        None => return,
                    }
                    Lex::AfterQuoted
                }
                Lex::BeforeValue if space => Lex::BeforeValue,
                Lex::BeforeValue if matches!(b, b'"' | b'\'') => Lex::Quoted(b),
                _ if b == b'>' => Lex::Outside,
                Lex::BeforeValue => Lex::Unquoted,
                Lex::AfterName if space => Lex::AfterName,
                Lex::Name if space => Lex::AfterName,
                _ if space => Lex::BeforeName,
                Lex::Unquoted => Lex::Unquoted,
                Lex::Name | Lex::AfterName if b == b'=' => Lex::BeforeValue,
                _ if b == b'/' => Lex::BeforeName,
                Lex::TagName => Lex::TagName,
                Lex::Name => Lex::Name,
                Lex::BeforeName | Lex::AfterName | Lex::AfterQuoted => self.start_attribute(),
            };
            i += 1;
        }
    }
}

#[cfg(test)]
mod tests;
