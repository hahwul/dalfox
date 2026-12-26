//! What the functions of the language, the browser and jQuery do with a value.

use super::props::Json;
use super::*;

/// How often one text or list is gone through with a function.
const MAX_CALLS: usize = 256;
/// The tag of a node that is text.
const TEXT_NODE: &str = "#text";

impl<'a> Run<'a, '_> {
    /// `object.key(args)`.
    pub(super) fn call_method(
        &mut self,
        object: Value,
        key: &str,
        args: Vec<Value>,
        span: Span,
    ) -> Value {
        if !self.step() {
            return Value::Unknown(true);
        }
        let own = match &object {
            Value::Object(id) => self.find_prop(*id, key),
            Value::Global => Some(self.global(key)),
            Value::Native(path) => self.natives.get(&format!("{path}.{key}")).cloned(),
            _ => None,
        };
        match own {
            Some(Value::Native(path)) => return self.call_native(&path, &args, span),
            Some(function @ Value::Object(_)) => return self.call(function, object, args),
            Some(_) => return self.unknown_call(&object, &args),
            None => {}
        }
        match &object {
            Value::Text(text) => {
                let text = Rc::clone(text);
                self.text_method(&text, key, &args)
            }
            Value::Wrapped(id) => self.wrapped_method(*id, key, args, span),
            Value::Object(id) => {
                let id = *id;
                match &self.objects[id].kind {
                    Kind::List(_) => self.list_method(id, key, args),
                    Kind::Element { .. } => self.element_method(id, key, args, span),
                    Kind::Pattern(pattern, flags) => {
                        let (pattern, flags) = (Rc::clone(pattern), Rc::clone(flags));
                        let goes_on = flags.contains(['g', 'y']) && matches!(key, "exec" | "test");
                        match goes_on {
                            true => self.next_match(id, (&pattern, &flags), key, &args),
                            false => self.pattern_method(&pattern, &flags, key, &args),
                        }
                    }
                    Kind::Promise(value) => {
                        let value = value.clone();
                        self.promise_method(value, key, args)
                    }
                    Kind::Function(_) | Kind::Bound(..) | Kind::Settles(_) => {
                        self.function_method(object, key, args)
                    }
                    _ => self.unknown_method(&object, key, &args, span),
                }
            }
            Value::Native(path) => {
                let path = format!("{path}.{key}");
                self.call_native(&path, &args, span)
            }
            Value::Number(_) | Value::Bool(_) => match key {
                "toString" => self.as_text(&object),
                _ => Value::Unknown(false),
            },
            _ => self.unknown_method(&object, key, &args, span),
        }
    }

    /// A method of something that is not known: its name may say that it is a sink.
    fn unknown_method(&mut self, object: &Value, key: &str, args: &[Value], span: Span) -> Value {
        match (key, args) {
            ("insertAdjacentHTML", [_, value, ..]) => {
                self.sink("insertAdjacentHTML", value, span);
                return Value::Nothing;
            }
            ("setHTMLUnsafe", [value, ..]) => {
                self.sink("setHTMLUnsafe", value, span);
                return Value::Nothing;
            }
            ("createContextualFragment", [value, ..]) => {
                self.sink("createContextualFragment", value, span);
                return Value::Unknown(false);
            }
            ("html", [value, ..]) => {
                // `this.$el`, or something of the page that has a method of this name.
                let is_jquery = match object {
                    Value::Native(path) => path.rsplit('.').next().unwrap_or("").starts_with('$'),
                    _ => false,
                };
                match is_jquery {
                    true => self.sink("jQuery.html", value, span),
                    false => self.is_unclear |= self.carries(value),
                }
                return object.clone();
            }
            ("parseFromString" | "createHTMLDocument", _) => {
                // Any part of it may have the value.
                return match self.any_carries(args) {
                    true => Value::Unknown(true),
                    false => Value::Object(self.element("", true)),
                };
            }
            // Text for an element, markup for jQuery.
            ("append" | "prepend" | "before" | "after" | "replaceWith", _) => {
                self.is_unclear |= self.any_carries(args);
                return object.clone();
            }
            _ => {}
        }
        self.unknown_call(object, args)
    }

    /// A function that the scripts do not define, by its path.
    pub(super) fn call_native(&mut self, path: &str, args: &[Value], span: Span) -> Value {
        if !self.step() {
            return Value::Unknown(true);
        }
        let first = args.first().cloned().unwrap_or(Value::Nothing);
        let carries = self.any_carries(args);
        match path {
            "document.getElementById" => {
                let id = self.known_text(&first);
                return self.page_element(id.map(|id| format!("#{id}")), None);
            }
            "document.querySelector" => {
                let selector = self.known_text(&first);
                return self.page_element(selector.map(|selector| selector.to_string()), None);
            }
            "document.querySelectorAll"
            | "document.getElementsByClassName"
            | "document.getElementsByTagName"
            | "document.getElementsByName" => {
                let name = self.known_text(&first);
                let tag = name.clone().filter(|_| path.ends_with("TagName"));
                let selector = name.map(|name| format!("{path} {name}"));
                let tag = tag.as_ref().map_or("", |tag| tag.as_str());
                let found = self.page_element(selector, Some(tag));
                return self.list(vec![found]);
            }
            "document.createElement" => {
                let tag = self.known_text(&first);
                let tag = tag.as_ref().map_or("", |tag| tag.as_str());
                return Value::Object(self.element(tag, false));
            }
            "document.createDocumentFragment" => {
                return Value::Object(self.element("", false));
            }
            "document.createTextNode" | "document.createComment" => {
                let is_text = path.ends_with("TextNode");
                let node = self.element(if is_text { TEXT_NODE } else { "" }, false);
                let text = self.as_text(&first);
                self.objects[node].props.insert("textContent".into(), text);
                return Value::Object(node);
            }
            "document.write" | "document.writeln" => {
                self.write_document(args, span);
                return Value::Nothing;
            }
            "eval"
            | "setTimeout"
            | "setInterval"
            | "setImmediate"
            | "requestAnimationFrame"
            | "requestIdleCallback"
            | "queueMicrotask" => {
                match &first {
                    Value::Object(id) if self.is_callable(*id) => {
                        self.later(first, Value::Global, path != "setInterval");
                    }
                    Value::Nothing | Value::Null | Value::Number(_) | Value::Bool(_) => {}
                    // Code in a string may do anything with what the scripts have.
                    _ => self.is_unclear = true,
                }
                return Value::Unknown(false);
            }
            "$" | "jQuery" => return self.wrap(args, span),
            "$.each" => return self.each_of(args, false),
            "$.map" => return self.each_of(args, true),
            "$.trim" => return self.call_method(first, "trim", Vec::new(), span),
            "$.extend" | "Object.assign" => {
                // `$.extend(true, to, from)`
                let args = match first {
                    Value::Bool(_) => &args[1..],
                    _ => args,
                };
                let Some((Value::Object(to), others)) = args.split_first() else {
                    return Value::Unknown(carries);
                };
                for from in others {
                    self.copy_props(*to, from);
                }
                return Value::Object(*to);
            }
            "Object.keys" | "Object.values" | "Object.entries" => {
                return self.parts(&path["Object.".len()..], &first);
            }
            "Object.freeze" | "Object.seal" | "Array.from" | "structuredClone"
                if args.len() == 1 =>
            {
                return match self.items(&first) {
                    Ok(items) if path == "Array.from" => self.list(items),
                    _ => first,
                };
            }
            "Object.create" => {
                let made = self.object(Kind::Plain);
                if let Value::Object(proto) = first {
                    self.objects[made].proto = Some(proto);
                }
                return Value::Object(made);
            }
            "Array" | "Array.of" => return self.list(args.to_vec()),
            "Array.isArray" => {
                let Value::Object(id) = first else {
                    return Value::Unknown(false);
                };
                return Value::Bool(matches!(self.objects[id].kind, Kind::List(_)));
            }
            "Promise.resolve" => {
                let value = self.awaited(first);
                return Value::Object(self.object(Kind::Promise(value)));
            }
            "Promise.all" | "Promise.allSettled" => {
                let value = match self.items(&first) {
                    Ok(items) => {
                        let items = items.into_iter().map(|item| self.awaited(item)).collect();
                        self.list(items)
                    }
                    Err(carries) => Value::Unknown(carries),
                };
                return Value::Object(self.object(Kind::Promise(value)));
            }
            "String" => return self.as_text(&first),
            "String.raw" => return Value::Unknown(carries),
            "Number" => {
                let number = self.number_of(&first);
                return number.map_or(Value::Unknown(false), Value::Number);
            }
            "parseInt" | "parseFloat" => {
                let Some(text) = self.known_text(&first) else {
                    return Value::Unknown(false);
                };
                let text = text.trim();
                let is_part = |c: char| c.is_ascii_digit() || matches!(c, '.' | '-' | '+');
                let number = &text[..text.find(|c| !is_part(c)).unwrap_or(text.len())];
                return match number.parse::<f64>() {
                    Ok(number) if path == "parseInt" => Value::Number(number.trunc()),
                    Ok(number) => Value::Number(number),
                    Err(_) if number.is_empty() => Value::Number(f64::NAN),
                    Err(_) => Value::Unknown(false),
                };
            }
            "Boolean" => {
                let is_true = self.is_true(&first);
                return is_true.map_or(Value::Unknown(false), Value::Bool);
            }
            "encodeURIComponent" | "encodeURI" | "escape" => {
                // The first one escapes more, but no sign that markup takes.
                const KEPT: &[u8] = b"-_.!~*'();,/?:@&=+$#";
                let Some(text) = self.known_text(&first) else {
                    return Value::Unknown(false);
                };
                let kept = if path == "encodeURI" {
                    KEPT
                } else {
                    &KEPT[..9]
                };
                let mut out = String::with_capacity(text.len());
                for &byte in text.as_bytes() {
                    match byte.is_ascii_alphanumeric() || kept.contains(&byte) {
                        true => out.push(char::from(byte)),
                        false => out.push_str(&format!("%{byte:02X}")),
                    }
                }
                return self.text(out);
            }
            "decodeURIComponent" | "decodeURI" | "unescape" => {
                let Some(text) = self.known_text(&first) else {
                    return Value::Unknown(carries);
                };
                return match urlencoding::decode(&text) {
                    Ok(text) => self.text(text.into_owned()),
                    Err(_) => Value::Unknown(true),
                };
            }
            "JSON.parse" => {
                let Some(text) = self.known_text(&first) else {
                    return Value::Unknown(carries);
                };
                return match serde_json::from_str(&text) {
                    Ok(json) => self.read_json(json),
                    Err(_) => {
                        self.has_thrown = true;
                        Value::Nothing
                    }
                };
            }
            "JSON.stringify" => {
                let mut json = String::new();
                return match (&first, args.get(1)) {
                    (Value::Nothing, _) => Value::Nothing,
                    // The second one may change what is written.
                    (_, None | Some(Value::Nothing | Value::Null))
                        if self.write_json(&first, 16, &mut json).is_some() =>
                    {
                        self.text(json)
                    }
                    _ => Value::Unknown(carries),
                };
            }
            "isNaN" | "Number.isNaN" => {
                // The second one takes nothing else for a number.
                let is_other = path != "isNaN" && !matches!(first, Value::Number(_));
                return match self.number_of(&first) {
                    Some(number) => Value::Bool(number.is_nan() && !is_other),
                    None => Value::Unknown(false),
                };
            }
            "alert" | "confirm" | "prompt" | "btoa" | "isFinite" | "clearTimeout" => {
                return Value::Unknown(false);
            }
            _ => {}
        }
        if ["console.", "Math.", "Date."]
            .iter()
            .any(|own| path.starts_with(own))
        {
            return Value::Unknown(false);
        }
        let (object, key) = path.rsplit_once('.').unwrap_or(("", path));
        if object.is_empty() {
            return self.unknown_call(&Value::Nothing, args);
        }
        self.unknown_method(&Value::Native(object.into()), key, args, span)
    }

    /// `new path(args)`.
    pub(super) fn construct_native(&mut self, path: &str, args: Vec<Value>, span: Span) -> Value {
        let first = args.first().cloned().unwrap_or(Value::Nothing);
        match path {
            "Option" | "Text" | "Comment" | "Image" | "DocumentFragment" => {
                let node = self.element(if path == "Text" { TEXT_NODE } else { "" }, false);
                let text = self.as_text(&first);
                self.objects[node].props.insert("textContent".into(), text);
                Value::Object(node)
            }
            "RegExp" => {
                let pattern = match &first {
                    Value::Object(id) => match &self.objects[*id].kind {
                        Kind::Pattern(pattern, _) => Some(Rc::clone(pattern)),
                        _ => None,
                    },
                    first => self.known_text(first).map(|text| text.as_str().into()),
                };
                let flags = match args.get(1) {
                    Some(flags) => self.known_text(flags),
                    None => Some(Rc::default()),
                };
                match pattern.zip(flags) {
                    Some((pattern, flags)) => {
                        let flags = flags.as_str().into();
                        Value::Object(self.object(Kind::Pattern(pattern, flags)))
                    }
                    None => Value::Unknown(false),
                }
            }
            "Promise" => {
                let promise = self.object(Kind::Promise(Value::Unknown(false)));
                let settles = Value::Object(self.object(Kind::Settles(promise)));
                let args = vec![settles, Value::Unknown(false)];
                self.call(first, Value::Nothing, args);
                Value::Object(promise)
            }
            "Array" if args.len() != 1 => self.list(args),
            "Set" => match self.items(&first) {
                Ok(items) => self.list(items),
                Err(carries) => Value::Unknown(carries),
            },
            "Object" => Value::Object(self.object(Kind::Plain)),
            "Function" => {
                self.is_unclear |= self.any_carries(&args);
                Value::Unknown(false)
            }
            "Date" | "Error" | "TypeError" | "WeakMap" | "Event" => Value::Unknown(false),
            _ => {
                let _ = span;
                self.unknown_call(&Value::Nothing, &args)
            }
        }
    }

    /// The element that the page has for `selector`, the same for each time it is asked for.
    fn page_element(&mut self, selector: Option<String>, tag: Option<&str>) -> Value {
        let Some(selector) = selector else {
            return Value::Object(self.element("", false));
        };
        if let Some(id) = self.elements.get(&selector) {
            return Value::Object(*id);
        }
        let tag = tag.map(str::to_string);
        let tag = tag.or_else(|| self.tag_of(&selector)).unwrap_or_default();
        let id = self.element(&tag, false);
        self.elements.insert(selector, id);
        Value::Object(id)
    }

    /// The tag of what `selector` finds, if the selector or the page says it.
    fn tag_of(&mut self, selector: &str) -> Option<String> {
        static TAG: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
            let tag = r#"(?i)<([a-z][a-z0-9-]*)\s(?:[^<>]*?\s)?id\s*=\s*["']?([^"'\s<>]+)"#;
            regex::Regex::new(tag).expect("static regex")
        });
        let last = selector.rsplit([' ', '>', '+', '~']).next()?;
        let is_name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_');
        if selector.contains(',') {
            return None;
        }
        if let Some(id) = last.strip_prefix('#') {
            let id = &id[..id.find(|c| !is_name(c)).unwrap_or(id.len())];
            let page = self.page;
            let tags = self.tags.get_or_insert_with(|| {
                let found = TAG.captures_iter(page);
                let pair = found.map(|tag| (tag[2].to_string(), tag[1].to_string()));
                pair.collect()
            });
            return tags.get(id).cloned();
        }
        let name = &last[..last.find(|c| !is_name(c)).unwrap_or(last.len())];
        (!name.is_empty()).then(|| name.to_string())
    }

    /// `document.write(args)`. The browser reads one after the other as one text.
    fn write_document(&mut self, args: &[Value], span: Span) {
        let value = self.join(args, "");
        let is_new = self.carries(&value);
        self.note_read(self.document.len());
        let Value::Text(text) = value else {
            self.document.push(HOLE);
            return self.sink("document.write", &value, span);
        };
        let whole = format!("{}{text}", self.document);
        match self.unsure > 0 {
            true => self.has_forked = true,
            false => self.document.push_str(&text),
        }
        self.text += text.len();
        if is_new || self.has_marker(&whole) {
            self.sink("document.write", &Value::Text(Rc::new(whole)), span);
        }
    }

    fn read_json(&mut self, json: Json) -> Value {
        self.steps += 1;
        match json {
            Json::Null => Value::Null,
            Json::Bool(is_true) => Value::Bool(is_true),
            Json::Number(number) => Value::Number(number),
            Json::Text(text) => self.text(text),
            Json::List(items) => {
                let items = items.into_iter().map(|item| self.read_json(item)).collect();
                self.list(items)
            }
            Json::Object(props) => {
                let id = self.object(Kind::Plain);
                for (key, value) in props {
                    let value = self.read_json(value);
                    self.objects[id].props.insert(key.as_str().into(), value);
                }
                Value::Object(id)
            }
        }
    }

    /// Writes `value` to `out` as JSON. `None` if there is something in it that is not known.
    fn write_json(&mut self, value: &Value, depth: usize, out: &mut String) -> Option<()> {
        if !self.step() || out.len() > MAX_TEXT {
            return None;
        }
        match value {
            Value::Text(text) => out.push_str(&serde_json::to_string(text.as_str()).ok()?),
            Value::Number(number) if !number.is_finite() => out.push_str("null"),
            Value::Number(_) | Value::Bool(_) => drop(self.write(value, out)),
            Value::Nothing | Value::Null => out.push_str("null"),
            Value::Object(id) if depth > 0 => match &self.objects[*id].kind {
                Kind::List(items) => {
                    self.steps += items.len();
                    let items = items.clone();
                    out.push('[');
                    for (at, item) in items.iter().enumerate() {
                        out.push_str(if at > 0 { "," } else { "" });
                        self.write_json(item, depth - 1, out)?;
                    }
                    out.push(']');
                }
                Kind::Plain if !self.objects[*id].props.contains_key("toJSON") => {
                    let mut between = '{';
                    for (key, value) in self.objects[*id].props.in_order() {
                        let is_left_out = match &value {
                            Value::Object(id) => self.is_callable(*id),
                            value => matches!(value, Value::Nothing),
                        };
                        if !is_left_out {
                            out.push(between);
                            out.push_str(&serde_json::to_string(&*key).ok()?);
                            out.push(':');
                            self.write_json(&value, depth - 1, out)?;
                            between = ',';
                        }
                    }
                    out.push_str(if between == '{' { "{}" } else { "}" });
                }
                _ => return None,
            },
            _ => return None,
        }
        Some(())
    }

    /// `Object.keys`, `values` or `entries` of `object`.
    fn parts(&mut self, what: &str, object: &Value) -> Value {
        let keys = match self.keys(object) {
            Ok(keys) => keys,
            Err(carries) => return Value::Unknown(carries && what != "keys"),
        };
        let mut parts = Vec::with_capacity(keys.len());
        for key in keys {
            let Value::Text(name) = &key else { continue };
            let value = self.get(object, name);
            parts.push(match what {
                "keys" => key,
                "values" => value,
                _ => self.list(vec![key, value]),
            });
        }
        self.list(parts)
    }

    fn promise_method(&mut self, value: Value, key: &str, args: Vec<Value>) -> Value {
        let then = |function| Callback {
            function,
            this: Value::Nothing,
            is_once: true,
        };
        let result = match (key, args.into_iter().next()) {
            ("then", Some(callback)) => self.call_later(then(callback), vec![value]),
            ("finally", Some(callback)) => {
                self.call_later(then(callback), Vec::new());
                value
            }
            _ => value,
        };
        let result = self.awaited(result);
        Value::Object(self.object(Kind::Promise(result)))
    }

    fn function_method(&mut self, function: Value, key: &str, args: Vec<Value>) -> Value {
        let mut args = args.into_iter();
        let this = args.next().unwrap_or(Value::Nothing);
        match key {
            "call" => self.call(function, this, args.collect()),
            "apply" => {
                let list = args.next().unwrap_or(Value::Nothing);
                let args = match self.items(&list) {
                    Ok(items) => items,
                    Err(carries) => vec![Value::Unknown(carries)],
                };
                self.call(function, this, args)
            }
            "bind" => Value::Object(self.object(Kind::Bound(function, this, args.collect()))),
            _ => Value::Unknown(false),
        }
    }

    // Texts.

    fn text_method(&mut self, text: &Rc<String>, key: &str, args: &[Value]) -> Value {
        self.note_read(text.len());
        let is_known = !text.contains(HOLE);
        let first = args.first().cloned();
        let count = |at: usize| match args.get(at) {
            Some(Value::Number(number)) => Some(*number),
            _ => None,
        };
        let carries = self.has_marker(text) || self.any_carries(args);
        match key {
            "toString" | "valueOf" | "normalize" | "toWellFormed" => Value::Text(Rc::clone(text)),
            "trim" => self.text(text.trim()),
            "trimStart" | "trimLeft" => self.text(text.trim_start()),
            "trimEnd" | "trimRight" => self.text(text.trim_end()),
            "toLowerCase" | "toLocaleLowerCase" => self.text(text.to_lowercase()),
            "toUpperCase" | "toLocaleUpperCase" => self.text(text.to_uppercase()),
            "concat" => {
                let mut all = vec![Value::Text(Rc::clone(text))];
                all.extend(args.iter().cloned());
                self.join(&all, "")
            }
            "replace" | "replaceAll" => self.replace(text, key == "replaceAll", args),
            "split" => self.split(text, first),
            "substring" | "slice" | "substr" => {
                let length = text.chars().count() as f64;
                let start = count(0).or(first.is_none().then_some(0.0));
                let end = match args.get(1) {
                    None | Some(Value::Nothing) => Some(length),
                    Some(_) => count(1),
                };
                let (Some(mut start), Some(mut end), true) = (start, end, is_known) else {
                    return Value::Unknown(carries);
                };
                if key != "substring" && start < 0.0 {
                    start += length;
                }
                if key == "substr" && args.len() > 1 {
                    end += start.max(0.0);
                } else if key == "slice" && end < 0.0 {
                    end += length;
                }
                if key == "substring" && start > end {
                    std::mem::swap(&mut start, &mut end);
                }
                let (start, end) = (start.max(0.0) as usize, end.max(0.0) as usize);
                let part = text.chars().skip(start).take(end.saturating_sub(start));
                let part: String = part.collect();
                self.text(part)
            }
            "charAt" | "at" => match count(0).or(first.is_none().then_some(0.0)) {
                Some(at) if at >= 0.0 && is_known => {
                    let found = text.chars().nth(at as usize);
                    let found: String = found.into_iter().collect();
                    self.text(found)
                }
                _ => Value::Unknown(false),
            },
            "indexOf" | "lastIndexOf" | "includes" | "startsWith" | "endsWith" => {
                let wanted = first.and_then(|first| self.known_text(&first));
                let Some(wanted) = wanted.filter(|_| is_known && args.len() == 1) else {
                    return Value::Unknown(false);
                };
                let wanted = wanted.as_str();
                let index = |at: Option<usize>| {
                    Value::Number(at.map_or(-1.0, |at| text[..at].chars().count() as f64))
                };
                match key {
                    "indexOf" => index(text.find(wanted)),
                    "lastIndexOf" => index(text.rfind(wanted)),
                    "includes" => Value::Bool(text.contains(wanted)),
                    "startsWith" => Value::Bool(text.starts_with(wanted)),
                    _ => Value::Bool(text.ends_with(wanted)),
                }
            }
            "match" | "search" => match first.as_ref().and_then(|p| self.pattern_of(p)) {
                Some((pattern, flags)) => {
                    let method = match key {
                        "match" if flags.contains('g') => "match",
                        "match" => "exec",
                        _ => "test",
                    };
                    let text = Value::Text(Rc::clone(text));
                    let found = self.pattern_method(&pattern, &flags, method, &[text]);
                    if key == "match" {
                        found
                    } else {
                        Value::Unknown(false)
                    }
                }
                None => Value::Unknown(carries),
            },
            "charCodeAt" | "codePointAt" => {
                let at = count(0).or(first.is_none().then_some(0.0));
                let found = at.and_then(|at| text.chars().nth(at.max(0.0) as usize));
                let code = found.filter(|_| is_known).map(|c| f64::from(c as u32));
                code.map_or(Value::Unknown(false), Value::Number)
            }
            "localeCompare" => Value::Unknown(false),
            "repeat" | "padStart" | "padEnd" => Value::Unknown(carries),
            _ => self.unknown_call(&Value::Text(Rc::clone(text)), args),
        }
    }

    fn split(&mut self, text: &str, by: Option<Value>) -> Value {
        let limit = MAX_STEPS;
        let parts: Vec<String> = match &by {
            None => vec![text.to_string()],
            Some(by) => match self.pattern_of(by) {
                Some((pattern, flags)) => {
                    let regex = self.regex(&pattern, &flags);
                    let Some(regex) = regex.filter(|_| self.text_for_pattern(text).is_some())
                    else {
                        return Value::Unknown(self.has_marker(text));
                    };
                    let parts = regex.split(text).take(limit);
                    parts.map(str::to_string).collect()
                }
                None => match self.known_text(by) {
                    Some(by) if by.is_empty() => {
                        text.chars().take(limit).map(String::from).collect()
                    }
                    Some(by) => {
                        let parts = text.split(by.as_str()).take(limit);
                        parts.map(str::to_string).collect()
                    }
                    None => return Value::Unknown(self.has_marker(text)),
                },
            },
        };
        self.steps += parts.len();
        if !self.step() {
            return Value::Unknown(true);
        }
        let parts = parts.into_iter().map(|part| self.text(part)).collect();
        self.list(parts)
    }

    fn pattern_of(&self, value: &Value) -> Option<(Rc<str>, Rc<str>)> {
        let Value::Object(id) = value else {
            return None;
        };
        match &self.objects[*id].kind {
            Kind::Pattern(pattern, flags) => Some((Rc::clone(pattern), Rc::clone(flags))),
            _ => None,
        }
    }

    /// `text` for a pattern, if that takes no longer than a page may ask for.
    fn text_for_pattern<'t>(&self, text: &'t str) -> Option<&'t str> {
        const MAX_LEN: usize = 64 << 10;
        // Every character may be looked at for many places in the pattern.
        self.note_read(text.len().saturating_mul(32));
        (text.len() <= MAX_LEN && self.read.get() <= MAX_READ).then_some(text)
    }

    /// The pattern of a script for the `regex` crate. `None` if it has what that does not know.
    fn regex(&mut self, pattern: &Rc<str>, flags: &Rc<str>) -> Option<regex::Regex> {
        const MAX_LEN: usize = 1024;
        const MAX_SIZE: usize = 1 << 16;
        let key = (Rc::clone(pattern), Rc::clone(flags));
        if let Some(known) = self.patterns.get(&key) {
            return known.clone();
        }
        // To build one takes about as long as so many steps.
        self.steps += 1000;
        let made = (pattern.len() <= MAX_LEN).then(|| {
            regex::RegexBuilder::new(&translated(pattern))
                .case_insensitive(flags.contains('i'))
                .multi_line(flags.contains('m'))
                .dot_matches_new_line(flags.contains('s'))
                .size_limit(MAX_SIZE)
                .dfa_size_limit(4 * MAX_SIZE)
                .build()
                .ok()
        });
        let made = made.flatten();
        self.patterns.insert(key, made.clone());
        made
    }

    fn pattern_method(
        &mut self,
        pattern: &Rc<str>,
        flags: &Rc<str>,
        key: &str,
        args: &[Value],
    ) -> Value {
        let carries = self.any_carries(args);
        let text = args.first().and_then(|text| self.known_text(text));
        self.note_read(text.as_ref().map_or(0, |text| text.len()));
        let regex = self.regex(pattern, flags);
        let text = text.filter(|text| self.text_for_pattern(text).is_some());
        let (Some(text), Some(regex)) = (text, regex) else {
            return Value::Unknown(carries && key != "test");
        };
        match key {
            "test" => Value::Bool(regex.is_match(&text)),
            "match" => {
                let found: Vec<_> = regex.find_iter(&text).take(MAX_CALLS + 1).collect();
                if found.is_empty() {
                    return Value::Null;
                }
                self.is_unclear |= found.len() > MAX_CALLS;
                let found = found.iter().map(|m| self.text(m.as_str())).collect();
                self.list(found)
            }
            "exec" => match regex.captures(&text) {
                Some(found) => {
                    let start = found.get(0).map_or(0, |whole| whole.start());
                    let start = text[..start].chars().count() as f64;
                    let groups = self.groups(&found);
                    let id = self.object(Kind::List(groups));
                    let index = Value::Number(start);
                    self.objects[id].props.insert("index".into(), index);
                    Value::Object(id)
                }
                None => Value::Null,
            },
            _ => Value::Unknown(carries),
        }
    }

    /// `exec` or `test` of a pattern that goes on behind the last match.
    fn next_match(
        &mut self,
        id: Id,
        (pattern, flags): (&Rc<str>, &Rc<str>),
        key: &str,
        args: &[Value],
    ) -> Value {
        let text = args.first().and_then(|text| self.known_text(text));
        let start = match self.objects[id].props.get("lastIndex") {
            Some(Value::Number(at)) => *at as usize,
            None => 0,
            Some(_) => return Value::Unknown(self.any_carries(args)),
        };
        let Some(text) = text else {
            return Value::Unknown(self.any_carries(args) && key != "test");
        };
        self.note_read(text.len());
        let mut rest = text.char_indices().map(|(at, _)| at).chain([text.len()]);
        let rest = rest
            .nth(start)
            .map(|at| Value::Text(Rc::new(text[at..].to_string())));
        self.text += text.len();
        // What stands before it is out of sight, which matters for `^` and `\b`.
        self.has_forked |= start > 0 && pattern.contains(['^', '\\']);
        let found = match rest {
            Some(rest) => self.pattern_method(pattern, flags, "exec", &[rest]),
            None => Value::Null,
        };
        let behind = match &found {
            Value::Object(list) => {
                let at = match self.objects[*list].props.get("index") {
                    Some(Value::Number(at)) => *at,
                    _ => 0.0,
                };
                let len = match &self.objects[*list].kind {
                    Kind::List(items) => match items.first() {
                        Some(Value::Text(whole)) => whole.chars().count(),
                        _ => 0,
                    },
                    _ => 0,
                };
                start as f64 + at + len as f64
            }
            _ => 0.0,
        };
        let behind = Value::Number(behind);
        self.objects[id].props.insert("lastIndex".into(), behind);
        match (&found, key) {
            (Value::Unknown(_), "test") => Value::Unknown(false),
            (_, "test") => Value::Bool(matches!(found, Value::Object(_))),
            _ => found,
        }
    }

    fn groups(&mut self, found: &regex::Captures) -> Vec<Value> {
        let groups = found.iter().map(|group| match group {
            Some(group) => self.text(group.as_str()),
            None => Value::Nothing,
        });
        groups.collect()
    }

    fn replace(&mut self, text: &Rc<String>, is_all: bool, args: &[Value]) -> Value {
        let carries = self.has_marker(text) || self.any_carries(args);
        let [pattern, by, ..] = args else {
            return Value::Text(Rc::clone(text));
        };
        let regex = match self.pattern_of(pattern) {
            Some((pattern, flags)) => {
                let is_all = flags.contains('g');
                self.regex(&pattern, &flags).map(|regex| (regex, is_all))
            }
            None => {
                let wanted = self.known_text(pattern);
                let regex = wanted.and_then(|text| regex::Regex::new(&regex::escape(&text)).ok());
                regex.map(|regex| (regex, is_all))
            }
        };
        let regex = regex.filter(|_| self.text_for_pattern(text).is_some());
        let Some((regex, is_all)) = regex else {
            return Value::Unknown(carries);
        };
        let limit = if is_all { usize::MAX } else { 1 };
        let is_callback = matches!(by, Value::Object(id) if self.is_callable(*id));
        let by_text = match by {
            _ if is_callback => Value::Nothing,
            by => self.as_text(by),
        };
        let mut out = String::new();
        let mut is_open = matches!(by_text, Value::Unknown(true));
        let mut last = 0;
        let marked = self.marker_in(text);
        for (at, found) in regex.captures_iter(text).take(limit).enumerate() {
            let Some(whole) = found.get(0) else { break };
            if !self.step() || out.len() > MAX_TEXT || (is_callback && at >= MAX_CALLS) {
                return Value::Unknown(true);
            }
            out.push_str(&text[last..whole.start()]);
            last = whole.end();
            // What becomes of the value is not told by its marker then.
            let is_part = |marker: &std::ops::Range<usize>| {
                let (from, to) = (whole.start(), whole.end());
                from < marker.end && marker.start < to && (marker.start < from || to < marker.end)
            };
            self.is_unclear |= marked.as_ref().is_some_and(is_part);
            match &by_text {
                Value::Text(by) if !by.contains('$') => out.push_str(by),
                Value::Text(by) => expand(by, &found, text, &mut out),
                _ if is_callback => {
                    let mut args = self.groups(&found);
                    args.push(Value::Number(whole.start() as f64));
                    args.push(Value::Text(Rc::clone(text)));
                    let part = self.call(by.clone(), Value::Nothing, args);
                    is_open |= self.write(&part, &mut out);
                }
                _ => out.push(HOLE),
            }
        }
        out.push_str(&text[last..]);
        self.written(out, is_open)
    }

    // Lists.

    fn list_method(&mut self, id: Id, key: &str, args: Vec<Value>) -> Value {
        let Kind::List(items) = &self.objects[id].kind else {
            return Value::Unknown(true);
        };
        let items = items.clone();
        self.steps += items.len();
        let list = Value::Object(id);
        let first = args.first().cloned().unwrap_or(Value::Nothing);
        match key {
            "join" => {
                let between = match args.first() {
                    Some(between) => self.known_text(between),
                    None => Some(Rc::new(",".to_string())),
                };
                match between {
                    Some(between) => self.join(&items, &between),
                    None => Value::Unknown(self.any_carries(&items)),
                }
            }
            "map" | "forEach" | "filter" | "find" | "some" | "every" | "flatMap" => {
                self.for_each_item(items, key, first, list)
            }
            "reduce" => {
                let mut items = items.into_iter();
                let mut result = match args.get(1) {
                    Some(start) => start.clone(),
                    None => items.next().unwrap_or(Value::Nothing),
                };
                for (at, item) in items.enumerate() {
                    if self.is_done() {
                        break;
                    }
                    let args = vec![result, item, Value::Number(at as f64)];
                    result = self.call(first.clone(), Value::Nothing, args);
                }
                result
            }
            "push" | "unshift" | "pop" | "shift" => {
                if self.floor.is_some_and(|floor| id < floor.objects) {
                    self.has_forked |= self.floor.is_some_and(|floor| !floor.is_once);
                    self.has_forked |= self.any_carries(&args);
                }
                let Kind::List(items) = &mut self.objects[id].kind else {
                    return Value::Unknown(true);
                };
                match key {
                    "push" => items.extend(args),
                    "unshift" => drop(items.splice(0..0, args)),
                    "pop" => return items.pop().unwrap_or(Value::Nothing),
                    _ if items.is_empty() => return Value::Nothing,
                    _ => return items.remove(0),
                }
                Value::Unknown(false)
            }
            "concat" => {
                let mut all = items;
                for arg in args {
                    match self.items(&arg) {
                        Ok(more) if matches!(arg, Value::Object(_)) => all.extend(more),
                        _ => all.push(arg),
                    }
                }
                self.list(all)
            }
            "slice" => match (args.first(), args.get(1)) {
                (None, _) => self.list(items),
                (Some(Value::Number(start)), None) if *start >= 0.0 => {
                    self.list(items.into_iter().skip(*start as usize).collect())
                }
                (Some(Value::Number(start)), Some(Value::Number(end)))
                    if *start >= 0.0 && *end >= 0.0 =>
                {
                    let count = (*end as usize).saturating_sub(*start as usize);
                    let part = items.into_iter().skip(*start as usize).take(count);
                    self.list(part.collect())
                }
                _ => Value::Unknown(self.any_carries(&items)),
            },
            "at" => match first {
                Value::Number(at) if at >= 0.0 => {
                    items.get(at as usize).cloned().unwrap_or(Value::Nothing)
                }
                _ => items.last().cloned().unwrap_or(Value::Nothing),
            },
            "reverse" => {
                let turned = items.into_iter().rev().collect();
                self.objects[id].kind = Kind::List(turned);
                list
            }
            "values" => list,
            "sort" => {
                // In another order.
                self.has_forked = true;
                list
            }
            "fill" if args.len() == 1 => {
                let filled = vec![first; items.len()];
                self.objects[id].kind = Kind::List(filled);
                list
            }
            "flat" if args.is_empty() => {
                let mut all = Vec::new();
                for item in items {
                    match self.items(&item) {
                        Ok(more) if matches!(item, Value::Object(_)) => all.extend(more),
                        _ => all.push(item),
                    }
                }
                self.list(all)
            }
            // They change the list.
            "splice" | "copyWithin" | "fill" => {
                self.is_unclear |= self.any_carries(&items) || self.any_carries(&args);
                self.has_forked = true;
                Value::Unknown(self.any_carries(&items))
            }
            "keys" | "entries" => self.parts(key, &list),
            "toString" => self.join(&items, ","),
            "includes" | "indexOf" | "has" => {
                let is_same = items.iter().map(|item| self.equals(item, &first, true));
                let is_same: Vec<_> = is_same.collect();
                match is_same.iter().position(|is| *is != Some(false)) {
                    None if key == "indexOf" => Value::Number(-1.0),
                    None => Value::Bool(false),
                    Some(at) if is_same[at].is_none() => Value::Unknown(false),
                    Some(at) if key == "indexOf" => Value::Number(at as f64),
                    Some(_) => Value::Bool(true),
                }
            }
            _ => self.unknown_call(&list, &args),
        }
    }

    fn for_each_item(
        &mut self,
        items: Vec<Value>,
        key: &str,
        callback: Value,
        list: Value,
    ) -> Value {
        let mut kept = Vec::new();
        let mut is_known = true;
        for (at, item) in items.into_iter().enumerate() {
            if self.is_done() {
                return Value::Unknown(true);
            }
            let args = vec![item.clone(), Value::Number(at as f64), list.clone()];
            let result = self.call(callback.clone(), Value::Nothing, args);
            match key {
                "map" => kept.push(result),
                "flatMap" => match self.items(&result) {
                    Ok(items) if matches!(result, Value::Object(_)) => kept.extend(items),
                    _ => kept.push(result),
                },
                "forEach" => {}
                _ => match self.is_true(&result) {
                    Some(false) if key == "every" => return Value::Bool(false),
                    Some(true) if key == "every" => {}
                    Some(true) if key == "some" => return Value::Bool(true),
                    Some(true) => kept.push(item),
                    Some(false) => {}
                    None => {
                        is_known = false;
                        kept.push(item);
                    }
                },
            }
            if key == "find" && !kept.is_empty() {
                break;
            }
        }
        match key {
            "forEach" => Value::Nothing,
            "find" => kept.into_iter().next().unwrap_or(Value::Nothing),
            "some" | "every" if !is_known => Value::Unknown(false),
            "some" => Value::Bool(false),
            "every" => Value::Bool(true),
            _ => self.list(kept),
        }
    }

    // Elements.

    fn element_method(&mut self, id: Id, key: &str, args: Vec<Value>, span: Span) -> Value {
        let Kind::Element { is_inert, .. } = self.objects[id].kind else {
            return Value::Unknown(true);
        };
        let element = Value::Object(id);
        /// What takes nodes, which may have been made of the value.
        const ADD_NODES: &[&str] = &[
            "appendChild",
            "insertBefore",
            "replaceChild",
            "append",
            "prepend",
            "before",
            "after",
            "replaceWith",
            "replaceChildren",
        ];
        let is_open = |arg: &Value| matches!(arg, Value::Unknown(true));
        if ADD_NODES.contains(&key) {
            self.is_unclear |= args.iter().any(is_open);
            // A string is added as text.
            self.judged += 1;
            if matches!(key, "appendChild" | "append") {
                self.add_text(id, &args);
            } else {
                self.objects[id].props.remove("textContent");
            }
        }
        match (key, args.as_slice()) {
            ("insertAdjacentHTML", [_, value, ..]) | ("setHTMLUnsafe", [value, ..]) => {
                let value = value.clone();
                self.set_markup(id, "innerHTML", &value, span);
                Value::Nothing
            }
            ("setAttribute", [name, value, ..]) => {
                let (name, value) = (self.known_text(name), value.clone());
                let name = name.as_ref().map_or("", |name| name.as_str());
                if name.eq_ignore_ascii_case("srcdoc") {
                    self.set_markup(id, "srcdoc", &value, span);
                } else if name.to_ascii_lowercase().starts_with("on") {
                    self.is_unclear |= self.carries(&value);
                } else {
                    let key = format!("@{name}").into();
                    self.objects[id].props.insert(key, value);
                }
                Value::Nothing
            }
            ("getAttribute", [name, ..]) => {
                let name = name.clone();
                match self.known_text(&name) {
                    Some(name) => {
                        let value = self.find_prop(id, &format!("@{name}"));
                        value.unwrap_or(Value::Unknown(false))
                    }
                    None => Value::Unknown(self.carries(&element)),
                }
            }
            ("addEventListener" | "attachEvent", [event, callback, ..]) => {
                let (event, callback) = (event.clone(), callback.clone());
                let is_once = self.is_once(&event);
                self.later(callback, element, is_once);
                Value::Nothing
            }
            ("querySelector" | "closest" | "getElementById", _) => {
                Value::Object(self.element("", is_inert))
            }
            ("querySelectorAll" | "getElementsByTagName" | "getElementsByClassName", _) => {
                let found = Value::Object(self.element("", is_inert));
                self.list(vec![found])
            }
            ("cloneNode", _) => element,
            ("appendChild" | "insertBefore" | "replaceChild" | "removeChild", [child, ..]) => {
                child.clone()
            }
            // They add a string as text.
            ("append" | "prepend" | "before" | "after" | "replaceWith" | "replaceChildren", _)
            | ("remove" | "focus" | "click" | "removeAttribute" | "hasAttribute", _) => {
                Value::Nothing
            }
            _ => self.unknown_call(&Value::Nothing, &args),
        }
    }

    /// `nodes` are added to what is in the element `id`.
    fn add_text(&mut self, id: Id, nodes: &[Value]) {
        let mut text = match self.objects[id].props.get("textContent") {
            Some(Value::Text(text)) => Some(text.to_string()),
            None if self.elements.values().all(|page| *page != id) => Some(String::new()),
            _ => None,
        };
        let mut carries = false;
        for node in nodes {
            carries |= self.carries(node);
            let added = match node {
                Value::Text(added) => Some(Rc::clone(added)),
                Value::Object(node) => match &self.objects[*node].kind {
                    Kind::Element { tag, .. } if tag == TEXT_NODE => {
                        match self.objects[*node].props.get("textContent") {
                            Some(Value::Text(added)) => Some(Rc::clone(added)),
                            _ => None,
                        }
                    }
                    _ => None,
                },
                _ => None,
            };
            text = text.zip(added).map(|(text, added)| text + &added);
        }
        let text = match text {
            Some(text) => self.text(text),
            None => Value::Unknown(carries),
        };
        // An element in it is looked at when it is written.
        match text {
            Value::Unknown(_) => self.objects[id].props.remove("textContent"),
            text => self.objects[id].props.insert("textContent".into(), text),
        }
        if carries && !self.objects[id].props.contains_key("textContent") {
            let inside = Value::Unknown(true);
            self.objects[id].props.insert("innerText".into(), inside);
        }
    }

    /// Whether `event` comes only one time.
    fn is_once(&mut self, event: &Value) -> bool {
        const ONCE: &[&str] = &["DOMContentLoaded", "load", "onload"];
        let event = self.known_text(event);
        event.is_some_and(|event| ONCE.contains(&event.as_str()))
    }

    /// `$(args)`.
    fn wrap(&mut self, args: &[Value], span: Span) -> Value {
        let id = match args.first() {
            Some(Value::Object(id)) if self.is_callable(*id) => {
                self.later(Value::Object(*id), Value::Native("document".into()), true);
                return Value::Unknown(false);
            }
            Some(Value::Object(id) | Value::Wrapped(id))
                if matches!(self.objects[*id].kind, Kind::Element { .. }) =>
            {
                *id
            }
            Some(Value::Text(text)) if text.trim_start().starts_with('<') => {
                self.sink("jQuery.html", &args[0], span);
                self.element("", false)
            }
            Some(Value::Text(text)) => {
                let selector = text.to_string();
                match self.page_element(Some(selector), None) {
                    Value::Object(id) => id,
                    _ => self.element("", false),
                }
            }
            Some(Value::Unknown(true)) => {
                self.is_unclear = true;
                self.element("", false)
            }
            _ => self.element("", false),
        };
        // `$("<div>", {html: …})`
        if let Some(Value::Object(with)) = args.get(1)
            && matches!(self.objects[*with].kind, Kind::Plain)
        {
            for (key, value) in self.objects[*with].props.in_order() {
                self.wrapped_method(id, &key, vec![value], span);
            }
        }
        Value::Wrapped(id)
    }

    fn wrapped_method(&mut self, id: Id, key: &str, args: Vec<Value>, span: Span) -> Value {
        let element = Value::Wrapped(id);
        // The one that stands for `.val()` has a name of its own.
        let prop = match key {
            "text" => "textContent".to_string(),
            "val" => "value".to_string(),
            _ => String::new(),
        };
        match (key, args.as_slice()) {
            ("html", []) => self.get_of(id, "innerHTML"),
            ("html", [value, ..]) => {
                let value = value.clone();
                if !matches!(&value, Value::Object(id) if self.is_callable(*id)) {
                    self.sink("jQuery.html", &value, span);
                    self.set_markup(id, "innerHTML", &value, span);
                }
                element
            }
            (
                "append" | "prepend" | "before" | "after" | "replaceWith" | "wrap" | "wrapAll"
                | "wrapInner",
                _,
            ) => {
                // What it holds is not kept.
                self.objects[id].props.remove("textContent");
                for value in &args {
                    // A list is taken apart, not joined.
                    let parts = match self.items(value) {
                        Ok(items) if matches!(value, Value::Object(_)) => items,
                        _ => vec![value.clone()],
                    };
                    for part in &parts {
                        self.sink("jQuery.html", part, span);
                    }
                }
                element
            }
            ("text" | "val", []) => self.get_of(id, &prop),
            ("text" | "val", [value, ..]) => {
                let value = value.clone();
                self.set_of(id, &prop, value, span);
                element
            }
            ("attr" | "prop" | "data", [Value::Object(props)]) => {
                for (name, value) in self.objects[*props].props.in_order() {
                    let name = self.text(&*name);
                    self.wrapped_method(id, key, vec![name, value], span);
                }
                element
            }
            ("attr" | "prop" | "data", [name, value @ ..]) => {
                let (name, value) = (name.clone(), value.first().cloned());
                let name = self.known_text(&name).map(|name| name.to_string());
                let name = name.unwrap_or_default();
                let place: Rc<str> = format!("@{name}").into();
                match value {
                    Some(value) if name == "srcdoc" => {
                        self.set_markup(id, "srcdoc", &value, span);
                        element
                    }
                    Some(value) => {
                        self.objects[id].props.insert(place, value);
                        element
                    }
                    None => self.find_prop(id, &place).unwrap_or(Value::Unknown(false)),
                }
            }
            ("each", [callback, ..]) => {
                let args = vec![Value::Number(0.0), Value::Object(id)];
                self.call(callback.clone(), Value::Object(id), args);
                element
            }
            ("get", _) => Value::Object(id),
            ("length" | "index" | "width" | "height" | "is" | "hasClass", _) => {
                Value::Unknown(false)
            }
            (
                "find" | "children" | "parent" | "parents" | "closest" | "next" | "prev"
                | "siblings" | "contents" | "clone",
                _,
            ) => Value::Wrapped(self.element("", false)),
            // What is at the address becomes markup.
            ("load", _) => {
                self.is_unclear |= self.any_carries(&args);
                element
            }
            // An event, or something that shows, hides or moves it.
            _ => {
                let is_once = matches!(key, "ready" | "load");
                for arg in &args {
                    if matches!(arg, Value::Object(id) if self.is_callable(*id)) {
                        self.later(arg.clone(), Value::Object(id), is_once);
                    } else {
                        // A plugin may make anything of its options.
                        self.is_unclear |= self.carries(arg);
                    }
                }
                element
            }
        }
    }

    /// `$.each(list, f)` and `$.map(list, f)`, which have their arguments the other way
    /// round.
    fn each_of(&mut self, args: &[Value], is_map: bool) -> Value {
        let [list, callback, ..] = args else {
            return Value::Nothing;
        };
        let keys = match self.keys(list) {
            Ok(keys) => keys,
            Err(_) => return self.unknown_call(&Value::Nothing, args),
        };
        let mut results = Vec::new();
        for key in keys {
            let Value::Text(name) = &key else { continue };
            let item = self.get(list, name);
            let args = match is_map {
                true => vec![item.clone(), key],
                false => vec![key, item.clone()],
            };
            results.push(self.call(callback.clone(), item, args));
            if self.is_done() {
                break;
            }
        }
        match is_map {
            true => self.list(results),
            false => list.clone(),
        }
    }
}

/// A pattern of a script with what the `regex` crate writes another way.
fn translated(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len());
    let mut chars = pattern.chars().peekable();
    let mut is_in_class = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                // These have no meaning of their own in a script.
                Some(
                    c @ ('/' | '<' | '>' | '"' | '\'' | '`' | '=' | '!' | ':' | ',' | '@' | ' '),
                ) => {
                    out.push(c);
                }
                // Only ASCII for a script.
                Some('w') if is_in_class => out.push_str("0-9A-Za-z_"),
                Some('w') => out.push_str("[0-9A-Za-z_]"),
                Some('W') => out.push_str("[^0-9A-Za-z_]"),
                Some('d') if is_in_class => out.push_str("0-9"),
                Some('d') => out.push_str("[0-9]"),
                Some('D') => out.push_str("[^0-9]"),
                Some(c @ ('b' | 'B')) if !is_in_class => {
                    out.push_str("(?-u:\\");
                    out.extend([c, ')']);
                }
                Some(c) => out.extend(['\\', c]),
                None => {}
            },
            '[' if is_in_class => out.push_str("\\["),
            '[' => {
                is_in_class = true;
                out.push('[');
                if chars.next_if_eq(&'^').is_some() {
                    out.push('^');
                    // `[^]` is any character.
                    if chars.next_if_eq(&']').is_some() {
                        out.pop();
                        out.push_str("\\s\\S]");
                        is_in_class = false;
                    }
                }
            }
            ']' => {
                is_in_class = false;
                out.push(']');
            }
            '&' | '~' | '-' if is_in_class && chars.peek() == Some(&c) => {
                out.extend(['\\', c]);
            }
            '{' if !is_in_class && !chars.peek().is_some_and(char::is_ascii_digit) => {
                out.push_str("\\{");
            }
            c => out.push(c),
        }
    }
    out
}

/// The text `by` that stands for the match `found` in `text`, with its `$1` and `$&`.
fn expand(by: &str, found: &regex::Captures, text: &str, out: &mut String) {
    fn group<'t>(group: Option<regex::Match<'t>>) -> &'t str {
        group.map_or("", |group| group.as_str())
    }
    let whole = found.get(0).map_or(0..0, |whole| whole.range());
    let mut rest = by;
    while let Some(at) = rest.find('$') {
        out.push_str(&rest[..at]);
        rest = &rest[at + 1..];
        let sign = rest.chars().next().unwrap_or_default();
        let digit = sign.to_digit(10).map(|digit| digit as usize);
        let name = rest.strip_prefix('<').and_then(|name| name.split_once('>'));
        let (stands_for, len) = match (sign, digit, name) {
            ('$', ..) => ("$", 1),
            ('&', ..) => (&text[whole.clone()], 1),
            ('`', ..) => (&text[..whole.start], 1),
            ('\'', ..) => (&text[whole.end..], 1),
            (_, Some(at @ 1..), _) if at < found.len() => (group(found.get(at)), 1),
            (_, _, Some((name, _))) if found.name(name).is_some() => {
                (group(found.name(name)), name.len() + 2)
            }
            _ => ("$", 0),
        };
        out.push_str(stands_for);
        rest = &rest[len..];
    }
    out.push_str(rest);
}
