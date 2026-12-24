//! How deep the parser recurses into a script, read off its tokens.
//!
//! oxc parses by recursive descent and has no depth limit, so the depth of a
//! page's script decides how much stack it commits. Counting brackets in the
//! raw text does not bound that: `((((…'))))'…` hides the closers in a string.
//! This reads the tokens the way oxc does (strings, templates, comments,
//! regular expressions) and adds up what keeps a parser frame open: brackets,
//! prefix operators, and the right-recursive forms (`a=b=…`, `a=>b=>…`,
//! `a?b:c?d:…`, `if(a)if(b)…`, `a:b:…`).
//!
//! The answer has to hold for a script written to break it, so anything the
//! scan cannot place for certain is refused rather than guessed, such as a `/`
//! that could divide or open a regular expression. So are the TypeScript and
//! JSX forms, which are errors in a script but which oxc parses first: a
//! kilobyte of nested casts keeps it busy for days. Of 3,488 valid scripts
//! from 135 sites it refuses none.

use std::borrow::Cow;

/// What parsing a script costs.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct Cost {
    /// The most parser levels held open at once, which is its stack.
    pub levels: usize,
    /// Bytes read, which bounds its time and memory. To tell `(a=b)` from
    /// `(a=b)=>c`, oxc reads the inside as parameters first, and again if it
    /// was not: the middle of `(a=(a=(a=…` is read once per level, and no
    /// memory is given back in between.
    pub bytes_read: usize,
}

/// How a script can be parsed, and what that costs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Reading {
    /// Of the dearer one, if both apply.
    pub cost: Cost,
    /// As a module too, and not only as a classic script.
    pub as_module: bool,
}

/// Why [`read`] gives none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refusal {
    /// Over one of the limits.
    TooDeep,
    /// Not valid JavaScript, at this byte.
    Invalid(usize),
    /// Maybe valid, but not read with certainty, at this byte.
    Unclear(usize),
}

/// What it costs to parse `source`, as a module and as a classic script (the
/// analyzer tries both), or why that is not known or over `limit`.
pub(super) fn read(source: &str, limit: Cost) -> Result<Reading, Refusal> {
    let mut scan = Scan::new(source, limit, false);
    let module = scan.run();
    // `<!--` and `-->` start a comment in a script and are operators in a
    // module: everything after one may read differently, and only the script
    // may make sense (`a(); <!-- don't`).
    if !scan.html_comment {
        return module.map(|cost| Reading {
            cost,
            as_module: true,
        });
    }
    let script = Scan::new(source, limit, true).run()?;
    let cost = module.map_or(script, |module| Cost {
        levels: module.levels.max(script.levels),
        bytes_read: module.bytes_read.max(script.bytes_read),
    });
    Ok(Reading {
        cost,
        as_module: module.is_ok(),
    })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Open {
    /// The script itself, a block, a body, or an object.
    Brace,
    /// The body of a class.
    Class,
    Paren,
    /// The parentheses of `if`, `for`, `while`, `with`, `switch`, `catch`.
    Head,
    Bracket,
    /// `${` in a template.
    Template,
}

/// One open bracket and the recursion inside it that no bracket marks.
struct Frame {
    open: Open,
    /// Statements that contain the current one: `if(a)`, `else`, `a:`.
    statements: usize,
    /// Expressions that contain the current operand: `!`, `a=`, `a=>`, `a?`.
    expressions: usize,
    /// `?` still waiting for its `:`.
    ternaries: usize,
    /// Classes whose body has not started: more than one for `class A
    /// extends class {} {}`.
    classes: usize,
    /// The last of those has read its `extends`.
    extends: bool,
    /// A `function` that starts a statement, before its body.
    declaration: bool,
    /// What the closing bracket leaves behind.
    closed: Prev,
    /// The inside may be read twice, see [`Cost::bytes_read`].
    reread: bool,
}

/// What the previous token was, as far as reading the next one needs it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Prev {
    /// An operand is expected: `/` opens a regular expression.
    Operator,
    /// An operand just ended: `/` divides.
    Operand,
    /// `}`, of a statement or of an expression.
    Brace,
    /// `}` that certainly ended a statement or a class member.
    BlockEnd,
    /// The next `(` is a [`Open::Head`].
    HeadWord,
    /// The `)` of such a head, `else`, `do`, `try`: a statement follows.
    Body,
    /// `break`, `continue`, `debugger`: a line break ends the statement.
    Jump,
    /// `.` and `?.`: the next word is a name, whatever it spells.
    Dot,
    /// `var`, `function`: a name or a pattern follows.
    Declares,
    Class,
    /// A word whose role depends on what follows (`async`, `get`, `yield`).
    Word,
}

struct Scan<'a> {
    source: &'a str,
    bytes: &'a [u8],
    at: usize,
    limit: Cost,
    /// Read as a classic script, where `<!--` always starts a comment.
    script: bool,
    html_comment: bool,
    frames: Vec<Frame>,
    /// Every frame's own level plus what it holds open, summed.
    levels: usize,
    /// How many of the frames are [`Frame::reread`].
    rereads: usize,
    cost: Cost,
    prev: Prev,
    /// The previous token was a word, and not one right after a comma: it is
    /// a label if a `:` follows.
    label: bool,
    after_comma: bool,
    after_semicolon: bool,
    /// A line break since the previous token.
    newline: bool,
    /// Between `import`/`export` and the end of its names, where `a as b` is
    /// a renaming and not a TypeScript cast.
    names: bool,
}

impl<'a> Scan<'a> {
    fn new(source: &'a str, limit: Cost, script: bool) -> Self {
        Self {
            source,
            bytes: source.as_bytes(),
            at: 0,
            limit,
            script,
            html_comment: false,
            frames: Vec::new(),
            levels: 0,
            rereads: 0,
            cost: Cost::default(),
            prev: Prev::Operator,
            label: false,
            after_comma: false,
            // A script starts where a statement does.
            after_semicolon: true,
            newline: true,
            names: false,
        }
    }

    fn run(&mut self) -> Result<Cost, Refusal> {
        if self.source.starts_with("#!") {
            self.skip_line();
        }
        self.push(Open::Brace, Prev::Brace)?;
        loop {
            let start = self.at;
            self.skip_trivia()?;
            let next = self.peek(0);
            if let Some(byte) = next {
                self.token(byte)?;
            }
            self.cost.bytes_read += (1 + self.rereads) * (self.at - start);
            if self.cost.bytes_read > self.limit.bytes_read {
                return Err(Refusal::TooDeep);
            }
            if next.is_none() {
                break;
            }
        }
        if self.frames.len() != 1 {
            return self.invalid();
        }
        Ok(self.cost)
    }

    fn peek(&self, ahead: usize) -> Option<u8> {
        self.bytes.get(self.at + ahead).copied()
    }

    fn invalid<T>(&self) -> Result<T, Refusal> {
        Err(Refusal::Invalid(self.at))
    }

    fn unclear<T>(&self) -> Result<T, Refusal> {
        Err(Refusal::Unclear(self.at))
    }

    fn char(&self) -> Option<char> {
        self.source[self.at..].chars().next()
    }

    // ---- depth ----

    fn frame(&mut self) -> &mut Frame {
        self.frames.last_mut().expect("the script's own frame")
    }

    fn grow(&mut self) -> Result<(), Refusal> {
        self.levels += 1;
        self.cost.levels = self.cost.levels.max(self.levels);
        if self.levels > self.limit.levels {
            return Err(Refusal::TooDeep);
        }
        Ok(())
    }

    fn push(&mut self, open: Open, closed: Prev) -> Result<(), Refusal> {
        self.frames.push(Frame {
            open,
            statements: 0,
            expressions: 0,
            ternaries: 0,
            classes: 0,
            extends: false,
            declaration: false,
            closed,
            reread: false,
        });
        self.grow()
    }

    fn pop(&mut self, matches: impl Fn(Open) -> bool) -> Result<Frame, Refusal> {
        // The script's own frame never closes.
        if self.frames.len() < 2 || !matches(self.frame().open) {
            return self.invalid();
        }
        let Some(frame) = self.frames.pop() else {
            return self.invalid();
        };
        self.levels -= 1 + frame.statements + frame.expressions;
        self.rereads -= usize::from(frame.reread);
        Ok(frame)
    }

    fn nest_statement(&mut self) -> Result<(), Refusal> {
        self.frame().statements += 1;
        self.grow()
    }

    fn nest_expression(&mut self) -> Result<(), Refusal> {
        self.frame().expressions += 1;
        self.grow()
    }

    /// The parser is back at the bracket's own list: a comma was read.
    fn end_expression(&mut self) {
        let frame = self.frame();
        frame.ternaries = 0;
        let closed = std::mem::take(&mut frame.expressions);
        self.levels -= closed;
    }

    /// A statement ended. `if(a)b;` ends with it unless `else` follows, and
    /// `do a;` waits for its `while`.
    fn end_statement(&mut self, continued: bool) {
        self.end_expression();
        self.names = false;
        let frame = self.frame();
        frame.classes = 0;
        frame.declaration = false;
        if !continued {
            let closed = std::mem::take(&mut frame.statements);
            self.levels -= closed;
        }
    }

    // ---- tokens ----

    fn skip_line(&mut self) {
        while let Some(c) = self.char() {
            if is_line_break(c) {
                break;
            }
            self.at += c.len_utf8();
        }
    }

    fn skip_trivia(&mut self) -> Result<(), Refusal> {
        while let Some(byte) = self.peek(0) {
            let rest = &self.bytes[self.at..];
            match byte {
                b' ' | b'\t' | 0x0b | 0x0c => self.at += 1,
                b'\n' | b'\r' => {
                    self.newline = true;
                    self.at += 1;
                }
                b'/' if rest.starts_with(b"//") => self.skip_line(),
                b'/' if rest.starts_with(b"/*") => {
                    let Some(length) = self.source[self.at + 2..].find("*/") else {
                        return self.invalid();
                    };
                    let end = self.at + 2 + length;
                    self.newline |= self.source[self.at..end].contains(is_line_break);
                    self.at = end + 2;
                }
                b'<' if rest.starts_with(b"<!--") => {
                    self.html_comment = true;
                    if !self.script && !self.newline {
                        return Ok(());
                    }
                    self.skip_line();
                }
                b'-' if rest.starts_with(b"-->") && self.newline => {
                    self.html_comment = true;
                    if !self.script {
                        return Ok(());
                    }
                    self.skip_line();
                }
                0x80.. => match self.char() {
                    Some(c) if is_line_break(c) => {
                        self.newline = true;
                        self.at += c.len_utf8();
                    }
                    Some(c) if is_space(c) => self.at += c.len_utf8(),
                    _ => return Ok(()),
                },
                _ => return Ok(()),
            }
        }
        Ok(())
    }

    fn token(&mut self, byte: u8) -> Result<(), Refusal> {
        let newline = std::mem::take(&mut self.newline);
        let label = std::mem::take(&mut self.label);
        let after_comma = std::mem::take(&mut self.after_comma);
        let after_semicolon = std::mem::take(&mut self.after_semicolon);

        let c = if byte.is_ascii() {
            byte as char
        } else {
            self.char().unwrap_or_default()
        };
        if is_word_start(c) || c == '\\' {
            return self.word(newline, after_comma, after_semicolon);
        }
        if after_semicolon || (self.prev == Prev::BlockEnd && !matches!(byte, b')' | b']' | b'}')) {
            self.end_statement(false);
        }
        let in_names = matches!(byte, b',' | b'}' | b'*' | b'"' | b'\'')
            || (byte == b'{' && self.prev != Prev::Brace);
        self.names &= in_names;
        if self.frame().classes > 0 {
            if self.prev == Prev::Class && byte != b'{' {
                // `{class: a}`, `class() {}`: a name.
                self.frame().classes -= 1;
                self.frame().extends = true;
            } else if matches!(byte, b',' | b';' | b'<' | b'=' | b'?' | b':') {
                // oxc reads on after `class A extends B, …` and `extends B<…`.
                return self.invalid();
            }
        }
        match byte {
            b'0'..=b'9' => self.number(newline),
            b'.' if self.peek(1).is_some_and(|b| b.is_ascii_digit()) => self.number(newline),
            b'"' | b'\'' => {
                self.begin_operand(newline)?;
                // `from "b"` ends the names; `{"a b" as c}` is one of them.
                self.names &= self.frames.len() == 2;
                self.string(byte)
            }
            b'`' => {
                self.at += 1;
                self.template()
            }
            b'#' => {
                self.begin_operand(newline)?;
                self.at += 1;
                if !self.char().is_some_and(is_word_start) {
                    return self.invalid();
                }
                self.skip_word();
                self.prev = Prev::Operand;
                Ok(())
            }
            b'(' => {
                if self.prev == Prev::HeadWord {
                    return self.open(Open::Head, Prev::Body);
                }
                let reread = self.prev != Prev::Operand && self.may_open_parameters();
                self.open(Open::Paren, Prev::Operand)?;
                self.frame().reread = reread;
                self.rereads += usize::from(reread);
                Ok(())
            }
            b'[' => self.open(Open::Bracket, Prev::Operand),
            b'{' => self.brace(),
            b')' => self.close(|open| matches!(open, Open::Paren | Open::Head)),
            b']' => self.close(|open| open == Open::Bracket),
            b'}' => self.close(|open| matches!(open, Open::Brace | Open::Class | Open::Template)),
            b',' => {
                self.end_expression();
                self.frame().declaration = false;
                self.after_comma = true;
                self.operator(1)
            }
            b';' => {
                self.after_semicolon = true;
                self.operator(1)
            }
            b':' => {
                if self.frame().ternaries > 0 {
                    self.frame().ternaries -= 1;
                    self.nest_expression()?;
                } else if self.frame().open != Open::Brace {
                    // `[a: T]` in a class body starts an index signature.
                    return self.invalid();
                } else if label {
                    self.nest_statement()?;
                }
                self.frame().declaration = false;
                self.operator(1)
            }
            b'?' => self.question(),
            b'.' => {
                if self.bytes[self.at..].starts_with(b"...") {
                    return self.operator(3);
                }
                self.prev = Prev::Dot;
                self.at += 1;
                Ok(())
            }
            b'/' => self.slash(),
            b'!' | b'~' => {
                if byte == b'!' && self.peek(1) == Some(b'=') {
                    return self.operator(2 + usize::from(self.peek(2) == Some(b'=')));
                }
                // Cannot go on with an operand, so the statement before ended.
                if self.prev == Prev::Brace || (newline && self.prev == Prev::Operand) {
                    self.end_statement(false);
                }
                self.nest_expression()?;
                self.operator(1)
            }
            b'+' | b'-' => self.sign(byte, newline),
            b'=' => match (self.peek(1), self.peek(2)) {
                (Some(b'='), Some(b'=')) => self.operator(3),
                (Some(b'='), _) => self.operator(2),
                (next, _) => {
                    self.nest_expression()?;
                    self.operator(1 + usize::from(next == Some(b'>')))
                }
            },
            b'<' => {
                match self.prev {
                    Prev::Operand => self.binary(byte),
                    // Where an operand is due, oxc tries JSX before giving up.
                    Prev::Operator | Prev::Body | Prev::BlockEnd => self.invalid(),
                    _ => self.unclear(),
                }
            }
            b'*' | b'%' | b'&' | b'|' | b'^' | b'>' => self.binary(byte),
            // `@decorator`, `\u0061`, and what is no JavaScript at all.
            _ => self.invalid(),
        }
    }

    fn operator(&mut self, length: usize) -> Result<(), Refusal> {
        self.at += length;
        self.prev = Prev::Operator;
        Ok(())
    }

    fn open(&mut self, open: Open, closed: Prev) -> Result<(), Refusal> {
        self.push(open, closed)?;
        self.operator(1)
    }

    /// Whether oxc tries the `(` here as an arrow function's parameters:
    /// before `[`, `{`, `...`, and a name with `,`, `=` or `)` after it.
    fn may_open_parameters(&self) -> bool {
        let rest = self.source[self.at + 1..].trim_ascii_start();
        let next = rest.trim_start_matches(|c: char| c.is_ascii() && is_word_part(c));
        if next.len() == rest.len() {
            // Not `)`, a number, or an operator. A comment may hide the rest.
            return rest.starts_with(['[', '{', '.', '/', '\\'])
                || rest.bytes().next().is_some_and(|b| !b.is_ascii());
        }
        let next = next.trim_ascii_start();
        match next.as_bytes() {
            [b'=', b'=' | b'>', ..] => false,
            [b',' | b'=' | b')' | b'/' | b'\\' | 0x80.., ..] => true,
            _ => false,
        }
    }

    fn close(&mut self, matches: impl Fn(Open) -> bool) -> Result<(), Refusal> {
        let frame = self.pop(matches)?;
        self.at += 1;
        if frame.open == Open::Template {
            return self.template();
        }
        let outer = self.frame();
        // In a class, a `}` outside a field's value ends a member.
        let member = outer.open == Open::Class && outer.expressions == 0;
        self.prev = match frame.closed {
            Prev::Brace if member => Prev::BlockEnd,
            closed => closed,
        };
        Ok(())
    }

    fn brace(&mut self) -> Result<(), Refusal> {
        let prev = self.prev;
        let frame = self.frame();
        if frame.classes > 0 {
            // An object in the place of the class to extend is left alone.
            if prev == Prev::Operator {
                return self.unclear();
            }
            frame.classes -= 1;
            frame.extends = true;
            return self.open(Open::Class, Prev::Brace);
        }
        let declared = std::mem::take(&mut frame.declaration) && prev == Prev::Operand;
        let block = declared || matches!(prev, Prev::Body | Prev::HeadWord);
        self.open(
            Open::Brace,
            if block { Prev::BlockEnd } else { Prev::Brace },
        )
    }

    /// `*`, `**`, `&&=`, `>>>`: the assignments and `**` nest to the right.
    fn binary(&mut self, byte: u8) -> Result<(), Refusal> {
        let mut run = 1;
        while run < 3 && self.peek(run) == Some(byte) && !matches!(byte, b'%' | b'^') {
            run += 1;
        }
        let assigns = self.peek(run) == Some(b'=');
        let compares = matches!(byte, b'<' | b'>') && run == 1;
        if byte == b'<' && run == 3 {
            return self.invalid(); // `<<` and then a `<` that opens JSX
        }
        if (assigns && !compares) || (byte == b'*' && run == 2) {
            self.nest_expression()?;
        }
        self.operator(run + usize::from(assigns))
    }

    fn sign(&mut self, byte: u8, newline: bool) -> Result<(), Refusal> {
        let after_operand = self.prev == Prev::Operand;
        if self.peek(1) == Some(byte) {
            self.at += 2;
            if after_operand && !newline {
                return Ok(()); // `a++`: still an operand
            }
            self.nest_expression()?;
            self.prev = Prev::Word;
            return Ok(());
        }
        let assigns = self.peek(1) == Some(b'=');
        if assigns || !after_operand {
            self.nest_expression()?;
        }
        self.operator(1 + usize::from(assigns))
    }

    fn question(&mut self) -> Result<(), Refusal> {
        match (self.peek(1), self.peek(2)) {
            (Some(b'.'), after) if !after.is_some_and(|b| b.is_ascii_digit()) => {
                self.prev = Prev::Dot;
                self.at += 2;
                Ok(())
            }
            (Some(b'?'), Some(b'=')) => {
                self.nest_expression()?;
                self.operator(3)
            }
            (Some(b'?'), _) => self.operator(2),
            _ => {
                self.frame().ternaries += 1;
                self.nest_expression()?;
                self.operator(1)
            }
        }
    }

    fn slash(&mut self) -> Result<(), Refusal> {
        match self.prev {
            Prev::Operand => {
                let assigns = self.peek(1) == Some(b'=');
                if assigns {
                    self.nest_expression()?;
                }
                self.operator(1 + usize::from(assigns))
            }
            Prev::Operator | Prev::Body | Prev::BlockEnd => self.regular_expression(),
            _ => self.unclear(),
        }
    }

    /// A word, number or string follows. After an operand it can only start
    /// the next statement, and only on the next line.
    fn begin_operand(&mut self, newline: bool) -> Result<(), Refusal> {
        match self.prev {
            Prev::Operand | Prev::Jump if newline => self.end_statement(false),
            Prev::Operand if !self.names => return self.invalid(),
            Prev::Brace | Prev::BlockEnd => self.end_statement(false),
            _ => {}
        }
        Ok(())
    }

    fn word(
        &mut self,
        newline: bool,
        after_comma: bool,
        after_semicolon: bool,
    ) -> Result<(), Refusal> {
        let word = self.read_word()?;
        let word = word.as_ref();
        let prev = std::mem::replace(&mut self.prev, Prev::Operand);
        // After the names' braces only `from` belongs to them.
        self.names &= prev != Prev::Brace || word == "from";
        if prev == Prev::Dot || (self.names && self.frames.len() == 2) {
            return Ok(());
        }
        self.label = !after_comma;

        // Words that may follow an operand on its line.
        let joins = match word {
            "in" | "instanceof" | "of" => true,
            // Anywhere else it is a name: `{extends: a}`.
            "extends" => self.frame().classes > 0,
            "with" => !newline && prev == Prev::Operand,
            _ => false,
        };
        // Words that go on with the statement around the one that just ended.
        let continues = matches!(word, "else" | "while" | "catch" | "finally");
        if after_semicolon {
            self.end_statement(continues);
        } else if !joins {
            // TypeScript that oxc parses before reporting it.
            let typed = match word {
                "as" | "satisfies" => !newline,
                "implements" => true,
                _ => false,
            };
            let named = matches!(
                prev,
                Prev::Operator | Prev::Declares | Prev::Body | Prev::BlockEnd
            ) || (prev == Prev::Class && word != "implements");
            if typed && prev == Prev::Operand {
                return self.invalid();
            }
            if typed && !named {
                return self.unclear();
            }
            match prev {
                Prev::Operand | Prev::Jump if newline => self.end_statement(continues),
                Prev::Operand if !self.names => return self.invalid(),
                Prev::Brace if !self.names => self.end_statement(continues),
                Prev::BlockEnd => self.end_statement(continues),
                _ => {}
            }
        }

        self.prev = match word {
            "if" | "for" | "while" => {
                self.nest_statement()?;
                Prev::HeadWord
            }
            "switch" | "catch" => Prev::HeadWord,
            // `import a from "b" with {type: "json"}`
            "with" if joins => Prev::Word,
            "with" => {
                self.nest_statement()?;
                Prev::HeadWord
            }
            "await" if prev == Prev::HeadWord => Prev::HeadWord,
            "else" | "do" => {
                self.nest_statement()?;
                Prev::Body
            }
            "try" | "finally" => Prev::Body,
            "case" => {
                self.end_statement(false);
                Prev::Operator
            }
            // `if(a)export default b` is an error oxc reads on from.
            "default" if prev == Prev::Word => Prev::Word,
            "default" => {
                self.end_statement(false);
                Prev::Word
            }
            "typeof" | "void" | "delete" | "new" => {
                self.nest_expression()?;
                Prev::Operator
            }
            "return" | "throw" | "in" | "instanceof" => Prev::Operator,
            "of" if matches!(prev, Prev::Operand | Prev::Brace | Prev::Word) => Prev::Word,
            "extends" if joins => {
                if std::mem::replace(&mut self.frame().extends, true) {
                    return self.invalid();
                }
                self.nest_expression()?;
                Prev::Operator
            }
            "function" => {
                if self.frame().classes > 0 {
                    return self.unclear();
                }
                self.nest_expression()?;
                // `;` also stands in `for(;function(){};)`, an expression.
                self.frame().declaration = self.frame().open == Open::Brace
                    && (after_semicolon
                        || matches!(prev, Prev::Body | Prev::BlockEnd)
                        || (newline && prev == Prev::Operand));
                Prev::Declares
            }
            "class" => {
                if self.frame().classes > 0 && prev != Prev::Operator {
                    return self.invalid();
                }
                self.nest_expression()?;
                self.frame().classes += 1;
                self.frame().extends = false;
                Prev::Class
            }
            "var" | "const" | "let" => Prev::Declares,
            "await" | "yield" => {
                self.nest_expression()?;
                Prev::Word
            }
            "break" | "continue" | "debugger" => Prev::Jump,
            "async" | "get" | "set" | "static" | "accessor" | "using" | "import" | "export"
            | "enum" => Prev::Word,
            _ => Prev::Operand,
        };
        self.names = match word {
            "import" | "export" => self.frames.len() == 1,
            // `export default a`, `export class A`: a declaration, no names.
            _ => self.names && self.prev == Prev::Operand,
        };
        Ok(())
    }

    /// The word here, with `caf\u00e9` read as `café`: oxc takes
    /// `typ\u0065of` for the keyword too.
    fn read_word(&mut self) -> Result<Cow<'a, str>, Refusal> {
        let start = self.at;
        self.skip_word();
        let mut word = Cow::Borrowed(&self.source[start..self.at]);
        while self.peek(0) == Some(b'\\') {
            let rest = &self.source[self.at..];
            let (digits, length) = match rest.strip_prefix("\\u{") {
                Some(braced) => {
                    let digits = braced.split('}').next().unwrap_or_default();
                    (digits, digits.len() + 4)
                }
                None => (rest.get(2..6).unwrap_or_default(), 6),
            };
            let escaped = Some(digits)
                .filter(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()))
                .and_then(|digits| u32::from_str_radix(digits, 16).ok())
                .and_then(char::from_u32);
            let Some(c) = escaped.filter(|c| is_word_part(*c)) else {
                return self.invalid();
            };
            if !rest.starts_with("\\u") || length > rest.len() {
                return self.invalid();
            }
            self.at += length;
            let start = self.at;
            self.skip_word();
            let word = word.to_mut();
            word.push(c);
            word.push_str(&self.source[start..self.at]);
        }
        Ok(word)
    }

    fn skip_word(&mut self) {
        while let Some(byte) = self.peek(0) {
            if byte.is_ascii() {
                if !is_word_part(byte as char) {
                    break;
                }
                self.at += 1;
                continue;
            }
            match self.char() {
                Some(c) if is_word_part(c) => self.at += c.len_utf8(),
                _ => break,
            }
        }
    }

    fn number(&mut self, newline: bool) -> Result<(), Refusal> {
        self.begin_operand(newline)?;
        let digits = |scan: &mut Self| {
            while scan
                .peek(0)
                .is_some_and(|b| b.is_ascii_digit() || b == b'_')
            {
                scan.at += 1;
            }
        };
        let radix = self.peek(0) == Some(b'0')
            && matches!(self.peek(1), Some(b'x' | b'X' | b'o' | b'O' | b'b' | b'B'));
        if radix {
            self.at += 2;
            while self
                .peek(0)
                .is_some_and(|b| b.is_ascii_hexdigit() || b == b'_')
            {
                self.at += 1;
            }
        } else {
            digits(self);
            if self.peek(0) == Some(b'.') {
                self.at += 1;
                digits(self);
            }
            if matches!(self.peek(0), Some(b'e' | b'E')) {
                self.at += 1;
                if matches!(self.peek(0), Some(b'+' | b'-')) {
                    self.at += 1;
                }
                digits(self);
            }
        }
        if self.peek(0) == Some(b'n') {
            self.at += 1;
        }
        // `3in x` and `1.toFixed` are errors.
        if self.peek(0) == Some(b'\\') || self.char().is_some_and(is_word_part) {
            return self.invalid();
        }
        self.prev = Prev::Operand;
        Ok(())
    }

    fn string(&mut self, quote: u8) -> Result<(), Refusal> {
        self.at += 1;
        while let Some(byte) = self.peek(0) {
            match byte {
                b'\\' => self.skip_escape(),
                b'\n' | b'\r' => return self.invalid(),
                _ if byte == quote => {
                    self.at += 1;
                    self.prev = Prev::Operand;
                    return Ok(());
                }
                _ => self.at += 1,
            }
        }
        self.invalid()
    }

    fn skip_escape(&mut self) {
        // The escaped character may be the line break CR LF.
        let crlf = self.peek(1) == Some(b'\r') && self.peek(2) == Some(b'\n');
        self.at = (self.at + if crlf { 3 } else { 2 }).min(self.bytes.len());
    }

    /// Template text, from after `` ` `` or `}` to the closing `` ` `` or `${`.
    fn template(&mut self) -> Result<(), Refusal> {
        while let Some(byte) = self.peek(0) {
            match byte {
                b'\\' => self.skip_escape(),
                b'`' => {
                    self.at += 1;
                    self.prev = Prev::Operand;
                    return Ok(());
                }
                b'$' if self.peek(1) == Some(b'{') => {
                    self.at += 1;
                    return self.open(Open::Template, Prev::Operand);
                }
                _ => self.at += 1,
            }
        }
        self.invalid()
    }

    fn regular_expression(&mut self) -> Result<(), Refusal> {
        self.at += 1;
        let mut class = false;
        while let Some(c) = self.char() {
            if is_line_break(c) {
                break;
            }
            self.at += c.len_utf8();
            match c {
                '\\' => match self.char() {
                    Some(escaped) if !is_line_break(escaped) => self.at += escaped.len_utf8(),
                    _ => break,
                },
                '[' => class = true,
                ']' => class = false,
                '/' if !class => {
                    self.skip_word(); // flags
                    self.prev = Prev::Operand;
                    return Ok(());
                }
                _ => {}
            }
        }
        self.invalid()
    }
}

fn is_line_break(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

/// What oxc skips as white space, which is more than JavaScript allows.
fn is_space(c: char) -> bool {
    matches!(
        c,
        '\u{85}' | '\u{a0}' | '\u{feff}' | '\u{1680}' | '\u{2000}'
            ..='\u{200b}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
    )
}

/// Non-ASCII that is no space passes for a letter: where it is not one, oxc
/// stops with an error.
fn is_word_start(c: char) -> bool {
    c.is_ascii_alphabetic()
        || matches!(c, '_' | '$')
        || (!c.is_ascii() && !is_space(c) && !is_line_break(c) && c != char::REPLACEMENT_CHARACTER)
}

fn is_word_part(c: char) -> bool {
    is_word_start(c) || c.is_ascii_digit()
}

#[cfg(test)]
mod tests;
