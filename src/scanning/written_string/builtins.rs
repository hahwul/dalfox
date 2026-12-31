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
        let is_about =
            self.reads.is_some() && (self.is_told_by(&object, key) || self.any_carries(&args));
        let value = self.answer_of(object, key, args, span);
        self.about(value, |_| is_about)
    }

    fn answer_of(&mut self, object: Value, key: &str, args: Vec<Value>, span: Span) -> Value {
        if !self.step() {
            return Value::Unknown(true);
        }
        let own = match &object {
            Value::Object(id) => self.find_prop(*id, key),
            Value::Global => Some(self.global(key)),
            Value::Native(path) => self.natives.get(&format!("{path}.{key}")).cloned(),
            _ => None,
        };
        let own = match own.as_ref().and_then(|value| self.getter_of(value)) {
            Some(getter) => Some(self.call(getter, object.clone(), Vec::new())),
            None => own,
        };
        match own {
            Some(Value::Native(path)) => {
                if let Value::Object(id) = object {
                    self.objects[id].was_lent = true;
                }
                return self.call_native(&path, &args, span);
            }
            Some(function @ Value::Object(_)) => return self.call(function, object, args),
            Some(_) => return self.unknown_call(&object, &args),
            None => {}
        }
        // `new FormData(form).get("q")`
        if let (Value::Object(id), "get", Some(Value::Text(name))) = (&object, key, args.first())
            && let Some(Value::Object(form)) = self.find_prop(*id, "@form")
        {
            let field = self.field_of(form, name);
            return field.map_or(Value::Null, |field| self.get(&field, "value"));
        }
        if key == "hasOwnProperty"
            && let Some(answer) = self.has_own(&object, args.first())
        {
            return answer;
        }
        if let Value::Object(id) = object
            && let Some(answer) = self.map_method(id, key, &args)
        {
            return answer;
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
            // `eval.call(null, code)`
            Value::Native(path)
                if self.asks_for_uses()
                    && matches!(key, "call" | "apply")
                    && matches!(&**path, "eval" | "setTimeout" | "setInterval" | "open") =>
            {
                let path = path.to_string();
                let args = match (key, args.get(1)) {
                    ("apply", Some(list)) => self.items(list).unwrap_or_default(),
                    ("apply", None) => Vec::new(),
                    _ => args.get(1..).unwrap_or_default().to_vec(),
                };
                self.call_native(&path, &args, span)
            }
            Value::Native(path) => {
                if let Some(method) = path.strip_prefix("Array.prototype.")
                    && matches!(key, "call" | "apply")
                    && let Some(Value::Object(list)) = args.first()
                    && matches!(self.objects[*list].kind, Kind::List(_))
                    && let Some(args) = match (key, args.get(1)) {
                        ("call", _) => Some(args[1..].to_vec()),
                        (_, None) => Some(Vec::new()),
                        (_, Some(all)) => self.items(all).ok(),
                    }
                {
                    let method = method.to_string();
                    return self.list_method(*list, &method, args);
                }
                let path = format!("{path}.{key}");
                self.call_native(&path, &args, span)
            }
            Value::Number(_) | Value::Bool(_) => match key {
                "toString" if is_decimal(args.first()) => self.as_text(&object),
                _ => Value::Unknown(false),
            },
            _ => self.unknown_method(&object, key, &args, span),
        }
    }

    /// What reads a property with `function`. It is not known what that gives if a payload is
    /// followed or data has to be proven.
    pub(super) fn getter(&mut self, function: Value) -> Value {
        match self.asks_for_uses() {
            true => Value::Object(self.object(Kind::Getter(function))),
            false => Value::Unknown(true),
        }
    }

    pub(super) fn has_getter(&self, object: Id, key: &str) -> bool {
        let own = self.objects[object].props.get(key);
        own.is_some_and(|value| self.getter_of(value).is_some())
    }

    /// `object.hasOwnProperty(key)`
    fn has_own(&mut self, object: &Value, key: Option<&Value>) -> Option<Value> {
        let Value::Object(id) = object else {
            return None;
        };
        let key = self.known_text(key?)?;
        let object = &self.objects[*id];
        let has = match (&object.kind, object.props.get(&key)) {
            _ if object.was_lent => return None,
            // It may have been set.
            (_, Some(Value::Unknown(_))) => return None,
            (Kind::Plain, own) => own.is_some(),
            (Kind::List(_), _) if *key == "length" => true,
            (Kind::List(items), _) => key.parse().is_ok_and(|at: usize| at < items.len()),
            _ => return None,
        };
        Some(Value::Bool(has))
    }

    /// `Object.defineProperty(object, key, with)`
    fn define(&mut self, object: Id, key: &str, with: &Value) {
        let Value::Object(with) = with else { return };
        let props = &self.objects[*with].props;
        let value = match (props.get("value"), props.get("get")) {
            (Some(value), _) => value.clone(),
            (None, Some(getter)) => {
                let getter = getter.clone();
                self.getter(getter)
            }
            (None, None) => return,
        };
        self.objects[object].props.insert(key.into(), value);
    }

    /// The keys and the values of `new Map()`, if `id` is one.
    pub(super) fn parts_of_map(&self, id: Id) -> Option<[(Id, &Vec<Value>); 2]> {
        let Kind::Map(parts) = self.objects[id].kind else {
            return None;
        };
        let [Some(keys), Some(values)] = parts.map(|list| match &self.objects[list].kind {
            Kind::List(items) => Some((list, items)),
            _ => None,
        }) else {
            return None;
        };
        Some([keys, values])
    }

    /// `[key, value]` for each that a map has.
    pub(super) fn pairs_of_map(&mut self, id: Id) -> Option<Vec<Value>> {
        let [(_, keys), (_, values)] = self.parts_of_map(id)?;
        let pairs: Vec<Vec<Value>> = keys
            .iter()
            .zip(values)
            .map(|(key, value)| vec![key.clone(), value.clone()])
            .collect();
        self.steps += pairs.len();
        Some(pairs.into_iter().map(|pair| self.list(pair)).collect())
    }

    /// A method of `new Map()`, if `id` is one.
    fn map_method(&mut self, id: Id, key: &str, args: &[Value]) -> Option<Value> {
        let first = args.first().cloned().unwrap_or(Value::Nothing);
        let [(keys, all), (values, held)] = self.parts_of_map(id)?;
        let at = (all.iter()).position(|key| self.equals(key, &first, true) == Some(true));
        let found = at.and_then(|at| held.get(at)).cloned();
        let change = |run: &mut Self, change: &dyn Fn(&mut Vec<Value>, usize)| {
            for (part, list) in [keys, values].into_iter().enumerate() {
                if let Kind::List(items) = &mut run.objects[list].kind {
                    change(items, part);
                }
            }
        };
        Some(match key {
            "get" => found.unwrap_or(Value::Nothing),
            "has" => Value::Bool(found.is_some()),
            "set" => {
                let new = [first, args.get(1).cloned().unwrap_or(Value::Nothing)];
                change(self, &|items, part| match at {
                    Some(at) => items[at] = new[part].clone(),
                    None => items.push(new[part].clone()),
                });
                Value::Object(id)
            }
            "delete" => {
                if let Some(at) = at {
                    change(self, &|items, _| drop(items.remove(at)));
                }
                Value::Bool(found.is_some())
            }
            "clear" => {
                change(self, &|items, _| items.clear());
                Value::Nothing
            }
            "forEach" => {
                for pair in self.pairs_of_map(id)? {
                    if self.is_done() {
                        break;
                    }
                    let args = self.items(&pair).unwrap_or_default();
                    let args = args.into_iter().rev().collect();
                    self.call(first.clone(), Value::Nothing, args);
                }
                Value::Nothing
            }
            "values" => Value::Object(values),
            "keys" => Value::Object(keys),
            "entries" => {
                let pairs = self.pairs_of_map(id)?;
                self.list(pairs)
            }
            _ => return None,
        })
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
            // XML has no elements of HTML.
            ("parseFromString", [value, Value::Text(kind), ..])
                if self.asks_for_uses() && kind.eq_ignore_ascii_case("text/html") =>
            {
                let document = self.element("body", true);
                self.set_markup(document, "innerHTML", value, span);
                return Value::Object(document);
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
                if self.asks_for_uses() {
                    self.note_place(args);
                }
                return object.clone();
            }
            _ => {}
        }
        self.unknown_call(object, args)
    }

    /// A function that the scripts do not define, by its path.
    pub(super) fn call_native(&mut self, path: &str, args: &[Value], span: Span) -> Value {
        self.note_asked(args);
        let value = self.answer_of_native(path, args, span);
        self.about(value, |run| run.any_carries(args))
    }

    fn answer_of_native(&mut self, path: &str, args: &[Value], span: Span) -> Value {
        if !self.step() {
            return Value::Unknown(true);
        }
        let first = args.first().cloned().unwrap_or(Value::Nothing);
        let carries = self.any_carries(args);
        self.note_native_use(path, args);
        if path.starts_with("$sink_") {
            return Value::Nothing;
        }
        match path {
            "$.parseHTML" | "document.importNode" | "document.adoptNode"
                if self.asks_for_uses() =>
            {
                return first;
            }
            "URL.canParse" if self.asks_for_uses() && args.len() == 1 => {
                return match self.known_text(&first) {
                    Some(text) => Value::Bool(url::Url::parse(&text).is_ok()),
                    None => Value::Unknown(carries),
                };
            }
            "customElements.define" if self.asks_for_uses() => {
                let class = args.get(1).cloned().unwrap_or(Value::Nothing);
                self.upgrade(&first, &class);
                return Value::Nothing;
            }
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
                if let Some(found) = self.page_elements(selector.as_deref())
                    && !(found.is_empty() && self.is_strict())
                {
                    return self.list(found);
                }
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
                        let rounds = self.rounds_of(path, *id);
                        let call = match args.get(2..) {
                            // `setTimeout(go, 100, next)`
                            Some(rest @ [_, ..]) if path.starts_with("set") => {
                                let kind = Kind::Bound(first.clone(), Value::Global, rest.to_vec());
                                Value::Object(self.object(kind))
                            }
                            _ => first.clone(),
                        };
                        for _ in 0..rounds {
                            self.later(call.clone(), Value::Global, path != "setInterval");
                        }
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
                if self.asks_for_uses() && self.is_element(*to) {
                    for from in others {
                        self.set_all(&args[0], from, span);
                    }
                    return Value::Object(*to);
                }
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
            "Object.hasOwn" | "Object.prototype.hasOwnProperty.call" => {
                if let Some(answer) = self.has_own(&first, args.get(1)) {
                    return answer;
                }
            }
            "Object.defineProperty" if self.asks_for_uses() => {
                if let (Value::Object(object), [_, key, with, ..]) = (&first, args)
                    && let Some(key) = self.known_text(key)
                {
                    self.define(*object, &key, with);
                    return first;
                }
            }
            "Object.defineProperties" if self.asks_for_uses() => {
                if let (Value::Object(object), Some(Value::Object(all))) = (&first, args.get(1)) {
                    for (key, with) in self.objects[*all].props.in_order() {
                        self.define(*object, &key, &with);
                    }
                    return first;
                }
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
                return match first {
                    Value::Object(id) => {
                        Value::Bool(matches!(self.objects[id].kind, Kind::List(_)))
                    }
                    Value::Unknown(_) | Value::Native(_) => Value::Unknown(false),
                    _ => Value::Bool(false),
                };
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
                let text = self.known_text(&first);
                let Some(text) = text.filter(|_| is_decimal(args.get(1))) else {
                    return Value::Unknown(false);
                };
                let text = text.trim();
                let is_part = |c: char| c.is_ascii_digit() || matches!(c, '.' | '-' | '+');
                let number = &text[..text.find(|c| !is_part(c)).unwrap_or(text.len())];
                let rest = &text[number.len()..];
                let goes_on = match path {
                    "parseInt" => number.ends_with('0') && rest.starts_with(['x', 'X']),
                    _ => {
                        let power = rest.strip_prefix(['e', 'E']);
                        rest.starts_with('I')
                            || power.is_some_and(|power| power.starts_with(is_part))
                    }
                };
                return match number.parse::<f64>() {
                    // `0x1f`, `1e5`
                    _ if goes_on => Value::Unknown(false),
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
                let text = self.known_text(&first);
                // It writes other signs in a way of its own.
                let text = text.filter(|text| path != "escape" || text.is_ascii());
                let Some(text) = text else {
                    return Value::Unknown(false);
                };
                let kept: &[u8] = match path {
                    "encodeURI" => b"-_.!~*'();,/?:@&=+$#",
                    "escape" => b"@*_+-./",
                    _ => b"-_.!~*'()",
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
                    // `%u003c`, and one byte for a sign.
                    Ok(out) if path == "unescape" && (text.contains("%u") || !out.is_ascii()) => {
                        Value::Unknown(true)
                    }
                    Ok(out) => self.text(out.into_owned()),
                    Err(_) => Value::Unknown(true),
                };
            }
            "atob" if self.asks_for_uses() => {
                let text = self.known_text(&first);
                let bytes = text.and_then(|text| crate::encoding::base64_decoded(&text));
                return match bytes {
                    // One byte for a sign.
                    Some(bytes) if bytes.is_ascii() => {
                        self.text(String::from_utf8_lossy(&bytes).into_owned())
                    }
                    Some(_) => Value::Unknown(true),
                    None => {
                        self.has_thrown = true;
                        Value::Nothing
                    }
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
                let gap = match args.get(2) {
                    None | Some(Value::Nothing | Value::Null) => Some(String::new()),
                    Some(Value::Number(count)) => Some(" ".repeat(count.clamp(0.0, 10.0) as usize)),
                    Some(Value::Text(gap)) => Some(gap.chars().take(10).collect()),
                    _ => None,
                };
                // The second one may change what is written.
                let is_whole = matches!(args.get(1), None | Some(Value::Nothing | Value::Null));
                let mut json = String::new();
                return match (&first, gap.filter(|_| is_whole)) {
                    (Value::Nothing, _) => Value::Nothing,
                    (_, Some(gap)) if self.write_json(&first, &gap, 0, &mut json).is_some() => {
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
        /// Services that count what is done on the page, and what leaves it as it is.
        const COUNTERS: &[&str] = &[
            "gtag",
            "ga",
            "fbq",
            "_gaq.push",
            "_paq.push",
            "dataLayer.push",
            "history.pushState",
            "history.replaceState",
            "navigator.sendBeacon",
            "navigator.clipboard.writeText",
            "fetch",
            "open",
        ];
        if COUNTERS.contains(&path) {
            // The page may ask for the state later.
            let is_asked_for = |page: &str| page.contains(".state") || page.contains("popstate");
            if path.starts_with("history.") && self.carries(&first) && is_asked_for(self.page) {
                self.has_leaked = true;
            }
            return Value::Unknown(false);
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
        let is_about = self.reads.is_some() && self.any_carries(&args);
        self.note_asked(&args);
        let value = self.made_by_native(path, args, span);
        self.about(value, |_| is_about)
    }

    fn made_by_native(&mut self, path: &str, args: Vec<Value>, span: Span) -> Value {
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
            "Map" | "WeakMap" if self.asks_for_uses() => {
                let (mut keys, mut values) = (Vec::new(), Vec::new());
                for pair in self.items(&first).unwrap_or_default() {
                    if let Ok([key, value]) =
                        <[Value; 2]>::try_from(self.items(&pair).unwrap_or_default())
                    {
                        keys.push(key);
                        values.push(value);
                    }
                }
                let parts = [keys, values].map(|items| self.object(Kind::List(items)));
                Value::Object(self.object(Kind::Map(parts)))
            }
            "FormData" if self.asks_for_uses() => {
                let data = self.object(Kind::Plain);
                self.objects[data].props.insert("@form".into(), first);
                Value::Object(data)
            }
            "URL" if self.asks_for_uses() => match self.address_of(&first) {
                Some(address) => address,
                None => self.unknown_call(&Value::Nothing, &args),
            },
            "Function" => {
                if let Some(function) = self.function_of(&args) {
                    return function;
                }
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

    /// `new URL(value)` for one with a scheme of its own.
    fn address_of(&mut self, value: &Value) -> Option<Value> {
        let text = self.known_text(value)?;
        let url = url::Url::parse(&text).ok()?;
        let made = self.object(Kind::Plain);
        let part = |sign: &str, part: Option<&str>| match part {
            Some(part) if !part.is_empty() => format!("{sign}{part}"),
            _ => String::new(),
        };
        let port = url.port().map(|port| port.to_string());
        let parts = [
            ("href", url.to_string()),
            ("protocol", format!("{}:", url.scheme())),
            ("origin", url.origin().ascii_serialization()),
            (
                "host",
                part("", url.host_str()) + &part(":", port.as_deref()),
            ),
            ("hostname", part("", url.host_str())),
            ("port", part("", port.as_deref())),
            ("pathname", url.path().to_string()),
            ("search", part("?", url.query())),
            ("hash", part("#", url.fragment())),
        ];
        for (name, text) in parts {
            let text = self.text(text);
            self.objects[made].props.insert(name.into(), text);
        }
        let href = self.text(url.to_string());
        let write = Kind::Bound(Value::Native("String".into()), Value::Nothing, vec![href]);
        let write = Value::Object(self.object(write));
        for name in ["toString", "toJSON"] {
            self.objects[made].props.insert(name.into(), write.clone());
        }
        let params = Value::Unknown(true);
        self.objects[made]
            .props
            .insert("searchParams".into(), params);
        Some(Value::Object(made))
    }

    /// `customElements.define(name, class)`: each of them on the page becomes one.
    fn upgrade(&mut self, name: &Value, class: &Value) {
        let (Some(name), Value::Object(class)) = (self.known_text(name), class) else {
            return;
        };
        let Kind::Class(..) = self.objects[*class].kind else {
            return;
        };
        // Those behind the script become one as the parser gets to them.
        self.with_all_of_page(|run| run.upgrade_all(&name, *class));
    }

    fn upgrade_all(&mut self, name: &str, class: Id) {
        let proto = self.get_of(class, "prototype");
        let found = self.page_elements(Some(name)).unwrap_or_default();
        for element in found {
            let (Value::Object(id), Value::Object(proto)) = (&element, &proto) else {
                continue;
            };
            if !self.step() {
                return;
            }
            self.objects[*id].proto = Some(*proto);
            self.construct_class(class, *id, Vec::new());
            if let Some(connected) = self.find_prop(*id, "connectedCallback") {
                self.call(connected, element.clone(), Vec::new());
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
        if let Some(found) = self.page_elements(Some(&selector)) {
            match found.into_iter().next() {
                Some(found) => return found,
                // Another script may have put one there.
                None if self.is_strict() => {}
                None => return Value::Null,
            }
        }
        let tag = tag.map(str::to_string);
        let tag = tag.or_else(|| self.tag_of(&selector)).unwrap_or_default();
        let id = self.element(&tag, false);
        self.elements.insert(selector, id);
        Value::Object(id)
    }

    /// The tag of what `selector` finds, if the selector or the page says it.
    pub(super) fn tag_of(&mut self, selector: &str) -> Option<String> {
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

    /// Writes `value` to `out` as JSON, with `gap` in front of a line for each of the `depth`
    /// lists and objects around it. `None` if there is something in it that is not known.
    fn write_json(
        &mut self,
        value: &Value,
        gap: &str,
        depth: usize,
        out: &mut String,
    ) -> Option<()> {
        const MAX_DEPTH: usize = 16;
        if !self.step() || out.len() > MAX_TEXT || depth > MAX_DEPTH {
            return None;
        }
        if let Value::Object(id) = value {
            self.note_look(*id);
        }
        let line = |depth: usize| match gap {
            "" => String::new(),
            gap => format!("\n{}", gap.repeat(depth)),
        };
        let (signs, parts) = match value {
            Value::Text(text) => {
                out.push_str(&serde_json::to_string(text.as_str()).ok()?);
                return Some(());
            }
            Value::Number(number) if number.is_finite() => {
                out.push_str(&written_number(*number));
                return Some(());
            }
            Value::Bool(is_true) => {
                out.push_str(&is_true.to_string());
                return Some(());
            }
            Value::Nothing | Value::Null | Value::Number(_) => {
                out.push_str("null");
                return Some(());
            }
            Value::Object(id) => match &self.objects[*id].kind {
                Kind::List(items) => {
                    let items = items.iter().map(|item| (None, item.clone()));
                    (['[', ']'], items.collect::<Vec<_>>())
                }
                Kind::Plain if !self.objects[*id].props.contains_key("toJSON") => {
                    let mut props = self.objects[*id].props.in_order();
                    props.retain(|(_, value)| match value {
                        Value::Object(id) => !self.is_callable(*id),
                        value => !matches!(value, Value::Nothing),
                    });
                    let props = props.into_iter().map(|(key, value)| (Some(key), value));
                    (['{', '}'], props.collect())
                }
                // Nothing of it is written.
                Kind::Map(_) => (['{', '}'], Vec::new()),
                _ => return None,
            },
            _ => return None,
        };
        self.steps += parts.len();
        out.push(signs[0]);
        for (at, (key, value)) in parts.iter().enumerate() {
            out.push_str(if at > 0 { "," } else { "" });
            out.push_str(&line(depth + 1));
            if let Some(key) = key {
                out.push_str(&serde_json::to_string(&**key).ok()?);
                out.push_str(if gap.is_empty() { ":" } else { ": " });
            }
            self.write_json(value, gap, depth + 1, out)?;
        }
        if !parts.is_empty() {
            out.push_str(&line(depth));
        }
        out.push(signs[1]);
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
            is_sure: true,
        };
        // The parser gets on before it runs.
        let result = self.with_all_of_page(|run| match (key, args.into_iter().next()) {
            ("then", Some(callback)) => run.call_later(then(callback), vec![value]),
            ("finally", Some(callback)) => {
                run.call_later(then(callback), Vec::new());
                value
            }
            _ => value,
        });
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
            Some(Value::Number(number)) => Some(number.trunc()),
            _ => None,
        };
        let carries = self.has_marker(text) || self.any_carries(args);
        if !key.starts_with("trim") && !matches!(key, "concat" | "toString") {
            self.note_asked(args.iter().chain([&Value::Text(Rc::clone(text))]));
        }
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
            "split" => self.split(text, first, args.get(1)),
            "substring" | "slice" | "substr" => {
                let length = length_of(text) as f64;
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
                match (byte_at(text, start), byte_at(text, end.max(start))) {
                    (Some(start), Some(end)) => self.text(&text[start..end]),
                    _ => Value::Unknown(carries),
                }
            }
            "charAt" | "at" => match count(0).or(first.is_none().then_some(0.0)) {
                Some(at) if at >= 0.0 && is_known => match sign_at(text, at as usize) {
                    Some(Some(found)) => self.text(found),
                    Some(None) if key == "at" => Value::Nothing,
                    Some(None) => self.text(""),
                    None => Value::Unknown(false),
                },
                _ => Value::Unknown(false),
            },
            "indexOf" | "lastIndexOf" | "includes" | "startsWith" | "endsWith" => {
                let wanted = first.and_then(|first| self.known_text(&first));
                let from = match args.len() {
                    1 => Some(0),
                    2 if !matches!(key, "lastIndexOf" | "endsWith") => {
                        count(1).and_then(|from| byte_at(text, from.max(0.0) as usize))
                    }
                    _ => None,
                };
                let (Some(wanted), Some(from), true) = (wanted, from, is_known) else {
                    return Value::Unknown(false);
                };
                let wanted = wanted.as_str();
                let index = |at: Option<usize>| {
                    Value::Number(at.map_or(-1.0, |at| length_of(&text[..at]) as f64))
                };
                match key {
                    "indexOf" => index(text[from..].find(wanted).map(|at| from + at)),
                    "lastIndexOf" => index(text.rfind(wanted)),
                    "includes" => Value::Bool(text[from..].contains(wanted)),
                    "startsWith" => Value::Bool(text[from..].starts_with(wanted)),
                    _ => Value::Bool(text.ends_with(wanted)),
                }
            }
            "match" | "search" => match first.as_ref().and_then(|p| self.pattern_of(p)) {
                Some((pattern, flags)) => {
                    let method = match key {
                        "match" if flags.contains('g') => "match",
                        _ => "exec",
                    };
                    let text = Value::Text(Rc::clone(text));
                    let found = self.pattern_method(&pattern, &flags, method, &[text]);
                    match found {
                        found if key == "match" => found,
                        Value::Null => Value::Number(-1.0),
                        Value::Object(_) => self.get(&found, "index"),
                        _ => Value::Unknown(false),
                    }
                }
                None => Value::Unknown(carries),
            },
            "charCodeAt" | "codePointAt" => {
                let at = count(0).or(first.is_none().then_some(0.0));
                match at.map(|at| (at >= 0.0, sign_at(text, at as usize))) {
                    Some((true, Some(Some(found)))) if is_known => {
                        Value::Number(f64::from(found as u32))
                    }
                    Some((false, _) | (_, Some(None))) if is_known && key == "charCodeAt" => {
                        Value::Number(f64::NAN)
                    }
                    _ => Value::Unknown(false),
                }
            }
            "localeCompare" => Value::Unknown(false),
            "repeat" | "padStart" | "padEnd" => Value::Unknown(carries),
            _ => self.unknown_call(&Value::Text(Rc::clone(text)), args),
        }
    }

    fn split(&mut self, text: &str, by: Option<Value>, limit: Option<&Value>) -> Value {
        let limit = match limit {
            None | Some(Value::Nothing) => MAX_STEPS,
            Some(Value::Number(limit)) if *limit >= 0.0 => MAX_STEPS.min(*limit as usize),
            Some(_) => return Value::Unknown(self.has_marker(text)),
        };
        let parts: Vec<String> = match &by {
            None => vec![text.to_string()].into_iter().take(limit).collect(),
            Some(by) => match self.pattern_of(by) {
                Some((pattern, flags)) => {
                    let regex = self.regex(&pattern, &flags, text);
                    // What its groups found would stand in the list as well.
                    let Some(regex) = regex.filter(|regex| regex.captures_len() == 1) else {
                        return Value::Unknown(self.has_marker(text));
                    };
                    parts_between(&regex, text, limit)
                }
                None => match self.known_text(by) {
                    Some(by) if by.is_empty() && has_wide(text) => {
                        return Value::Unknown(self.has_marker(text));
                    }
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

    /// The pattern of a script for the `regex` crate. `None` if it has what that does not know,
    /// or if it may do something else with `text`.
    fn regex(&mut self, pattern: &Rc<str>, flags: &Rc<str>, text: &str) -> Option<regex::Regex> {
        self.text_for_pattern(text)?;
        let regex = self.built(pattern, flags)?;
        // Without the flag `u`, a script reads a wide sign as two.
        let is_split = has_wide(text) && !flags.contains(['u', 'v']);
        let takes_any = [".", "[^", "\\W", "\\S", "\\D"];
        let takes_half = has_wide(pattern) || takes_any.iter().any(|any| pattern.contains(any));
        (!is_split || !(takes_half || regex.is_match(""))).then_some(regex)
    }

    fn built(&mut self, pattern: &Rc<str>, flags: &Rc<str>) -> Option<regex::Regex> {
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
        self.note_asked(args);
        let text = args.first().and_then(|text| self.known_text(text));
        self.note_read(text.as_ref().map_or(0, |text| text.len()));
        let regex = text
            .as_ref()
            .and_then(|text| self.regex(pattern, flags, text));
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
                let empty = found.iter().filter(|m| m.is_empty()).count();
                if found.len() > MAX_CALLS || (empty > 0 && empty < found.len()) {
                    // A browser finds an empty one behind each of the others.
                    return Value::Unknown(carries);
                }
                let found = found.iter().map(|m| self.text(m.as_str())).collect();
                self.list(found)
            }
            "exec" => match regex.captures(&text) {
                Some(found) => {
                    let start = found.get(0).map_or(0, |whole| whole.start());
                    let start = length_of(&text[..start]) as f64;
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
        let Some(at) = byte_at(&text, start) else {
            return Value::Unknown(self.any_carries(args) && key != "test");
        };
        let is_within = start <= length_of(&text);
        let rest = is_within.then(|| Value::Text(Rc::new(text[at..].to_string())));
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
                    Some(Value::Number(at)) => start as f64 + *at,
                    _ => 0.0,
                };
                let index = Value::Number(at);
                self.objects[*list].props.insert("index".into(), index);
                let len = match &self.objects[*list].kind {
                    Kind::List(items) => match items.first() {
                        Some(Value::Text(whole)) => length_of(whole),
                        _ => 0,
                    },
                    _ => 0,
                };
                at + len as f64
            }
            _ => 0.0,
        };
        self.note_change_in(id);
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
            return Value::Unknown(carries);
        };
        let regex = match self.pattern_of(pattern) {
            Some((pattern, flags)) => {
                let is_all = flags.contains('g');
                self.regex(&pattern, &flags, text)
                    .map(|regex| (regex, is_all))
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
        let (mut has_empty, mut has_other) = (false, false);
        for (at, found) in regex.captures_iter(text).take(limit).enumerate() {
            let Some(whole) = found.get(0) else { break };
            if !self.step() || out.len() > MAX_TEXT || (is_callback && at >= MAX_CALLS) {
                return Value::Unknown(true);
            }
            has_empty |= whole.is_empty();
            has_other |= !whole.is_empty();
            if has_empty && has_other {
                // A browser finds an empty one behind each of the others.
                return Value::Unknown(carries);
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
                    let at = length_of(&text[..whole.start()]);
                    args.push(Value::Number(at as f64));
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
        let is_open = self.is_open_to_others(id);
        let adds = matches!(key, "push" | "unshift");
        if adds && self.is_for_tracker(id) {
            return Value::Unknown(false);
        }
        self.has_leaked |= is_open && self.any_carries(&args);
        if !is_open {
            self.note_look(id);
        }
        let Kind::List(items) = &self.objects[id].kind else {
            return Value::Unknown(true);
        };
        let mut items = items.clone();
        self.steps += items.len();
        if is_open && !adds {
            // There may be more in it.
            items.push(Value::Unknown(false));
        }
        let list = Value::Object(id);
        let first = args.first().cloned().unwrap_or(Value::Nothing);
        match key {
            "join" => {
                let between = match first {
                    Value::Nothing => Some(Rc::new(",".to_string())),
                    between => self.known_text(&between),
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
                self.note_change_in(id);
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
                Value::Number(at) => {
                    let at = if at < 0.0 {
                        at + items.len() as f64
                    } else {
                        at
                    };
                    let item = items.get(at as usize).filter(|_| at >= 0.0);
                    item.cloned().unwrap_or(Value::Nothing)
                }
                _ => Value::Unknown(self.any_carries(&items)),
            },
            "reverse" => {
                self.note_change_in(id);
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
                self.note_change_in(id);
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
        let (mut is_known, mut is_about) = (true, false);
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
                        is_about |= matches!(result, Value::Unknown(true));
                        kept.push(item);
                    }
                },
            }
            if key == "find" && !kept.is_empty() {
                break;
            }
        }
        if is_about && self.reads.is_some() {
            return Value::Unknown(true);
        }
        match key {
            "forEach" => Value::Nothing,
            "find" => {
                self.has_forked |= !is_known;
                kept.into_iter().next().unwrap_or(Value::Nothing)
            }
            "some" | "every" if !is_known => Value::Unknown(false),
            "some" => Value::Bool(false),
            "every" => Value::Bool(true),
            _ => {
                self.has_forked |= !is_known;
                self.list(kept)
            }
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
        if ADD_NODES.contains(&key) || key == "insertAdjacentElement" {
            self.note_place(&args);
        } else if matches!(key, "click" | "submit" | "requestSubmit" | "dispatchEvent") {
            self.note_place(std::slice::from_ref(&element));
        }
        if key == "click"
            && let Some(code) = self.objects[id].props.get("@onclick").cloned()
        {
            self.note_use(super::page::Kind::Code(None), "onclick", &code);
        }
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
                } else if name
                    .get(..2)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("on"))
                {
                    self.is_unclear |= self.carries(&value);
                    if name.eq_ignore_ascii_case("onclick") {
                        let props = &mut self.objects[id].props;
                        props.insert("@onclick".into(), value);
                    }
                } else {
                    self.set_of(id, &format!("@{name}"), value, span);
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
                let document = Value::Native("document".into());
                // It gets jQuery itself.
                let own = vec![Value::Native("$".into())];
                let call = Kind::Bound(Value::Object(*id), document.clone(), own);
                let call = Value::Object(self.object(call));
                self.later(call, document, true);
                return Value::Unknown(false);
            }
            // `$(location)`, `$(window)`
            Some(Value::Native(path)) if self.asks_for_uses() && path.ends_with("location") => {
                let id = self.element("", false);
                let place = Value::Native("location".into());
                self.objects[id].props.insert("@of".into(), place);
                id
            }
            Some(Value::Global) if self.asks_for_uses() => {
                let id = self.element("", false);
                self.objects[id].props.insert("@of".into(), Value::Global);
                id
            }
            Some(Value::Object(id) | Value::Wrapped(id))
                if matches!(self.objects[*id].kind, Kind::Element { .. }) =>
            {
                *id
            }
            Some(Value::Text(text)) if text.trim_start().starts_with('<') => {
                let tag = text.trim_start()[1..].to_string();
                let is_name = |c: char| c.is_ascii_alphanumeric() || c == '-';
                let tag = &tag[..tag.find(|c| !is_name(c)).unwrap_or(tag.len())];
                self.sink("jQuery.html", &args[0], span);
                let tag = if self.asks_for_uses() { tag } else { "" };
                self.element(tag, false)
            }
            // `$(value)` makes elements of another one.
            Some(value @ Value::Text(text))
                if self.reads.is_some() && self.starts_with_value(text) =>
            {
                self.sink("jQuery.html", value, span);
                self.element("", false)
            }
            Some(Value::Text(text)) => {
                let selector = text.to_string();
                match self.page_element(Some(selector), None) {
                    Value::Object(id) => id,
                    _ => self.absent_element(),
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

    /// What a method of jQuery takes for `value`: a function is called for each element.
    fn made_for(&mut self, element: &Value, value: Value) -> Value {
        match &value {
            Value::Object(id) if self.is_callable(*id) => {
                let args = vec![Value::Number(0.0), Value::Unknown(self.carries(element))];
                self.call(value.clone(), element.clone(), args)
            }
            _ => value,
        }
    }

    fn wrapped_method(&mut self, id: Id, key: &str, args: Vec<Value>, span: Span) -> Value {
        let element = Value::Wrapped(id);
        if self.is_absent(id) {
            return match args.is_empty() || matches!(key, "attr" | "prop" | "data") {
                true => Value::Nothing,
                false => element,
            };
        }
        // The one that stands for `.val()` has a name of its own.
        let prop = match key {
            "text" => "textContent".to_string(),
            "val" => "value".to_string(),
            _ => String::new(),
        };
        match (key, args.as_slice()) {
            ("html", []) => self.get_of(id, "innerHTML"),
            ("html", [value, ..]) => {
                let value = self.made_for(&element, value.clone());
                self.sink("jQuery.html", &value, span);
                self.set_markup(id, "innerHTML", &value, span);
                element
            }
            (
                "append" | "prepend" | "before" | "after" | "replaceWith" | "wrap" | "wrapAll"
                | "wrapInner",
                _,
            ) => {
                // What it holds is not kept.
                self.objects[id].props.remove("textContent");
                self.note_place(&args);
                for value in args {
                    let value = &self.made_for(&element, value);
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
                let place = format!("@{name}");
                match value {
                    Some(value) if name == "srcdoc" => {
                        let value = self.made_for(&element, value);
                        self.set_markup(id, "srcdoc", &value, span);
                        element
                    }
                    Some(value) if key == "prop" && matches!(&*name, "innerHTML" | "outerHTML") => {
                        let value = self.made_for(&element, value);
                        self.set_markup(id, &name, &value, span);
                        element
                    }
                    Some(value) if self.sets_place(id, &name, &value) => element,
                    Some(value) => {
                        let value = match key {
                            "data" => value,
                            _ => self.made_for(&element, value),
                        };
                        let is_handler = key != "data" && name.starts_with("on");
                        self.is_unclear |= is_handler && self.carries(&value);
                        self.set_of(id, &place, value, span);
                        element
                    }
                    None => self.find_prop(id, &place).unwrap_or(Value::Unknown(false)),
                }
            }
            ("each", [callback, ..]) => {
                for (at, id) in self.group_of(id).into_iter().enumerate() {
                    let args = vec![Value::Number(at as f64), Value::Object(id)];
                    self.call(callback.clone(), Value::Object(id), args);
                }
                element
            }
            // `$(document).on("click", ".more", …)`
            ("on", [_, Value::Text(selector), callback, ..]) if self.reads.is_some() => {
                let (selector, callback) = (selector.to_string(), callback.clone());
                if let Value::Object(id) = self.page_element(Some(selector), None) {
                    for id in self.group_of(id) {
                        self.later(callback.clone(), Value::Object(id), false);
                    }
                }
                element
            }
            ("eq" | "last" | "filter" | "not" | "slice" | "end" | "nextAll" | "prevAll", _)
                if self.reads.is_some() =>
            {
                Value::Wrapped(self.element("", false))
            }
            ("get", _) => Value::Object(id),
            ("length" | "index" | "width" | "height" | "is" | "hasClass", _) => {
                Value::Unknown(false)
            }
            ("find" | "children", [Value::Text(selector)]) if self.asks_for_uses() => {
                let selector = selector.to_string();
                match self.page_element(Some(selector), None) {
                    Value::Object(id) => Value::Wrapped(id),
                    _ => Value::Wrapped(self.element("", false)),
                }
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
            // `$(".tip").tooltip({html: true, sanitize: false})`
            ("tooltip" | "popover", [Value::Object(with), ..]) if self.asks_for_uses() => {
                let is = |run: &Self, name: &str, wanted: bool| {
                    let value = run.find_prop(*with, name);
                    value.is_some_and(|value| run.is_true(&value) == Some(wanted))
                };
                if is(self, "html", true) && is(self, "sanitize", false) {
                    for id in self.group_of(id) {
                        for name in ["@title", "@data-content", "@data-bs-content"] {
                            if let Some(shown) = self.find_prop(id, name) {
                                self.sink("jQuery.html", &shown, span);
                            }
                        }
                    }
                }
                element
            }
            // An event, or something that shows, hides or moves it.
            _ => {
                let is_once = matches!(key, "ready" | "load");
                if matches!(
                    key,
                    "appendTo" | "prependTo" | "insertBefore" | "insertAfter"
                ) || matches!(key, "click" | "submit" | "trigger")
                {
                    self.note_place(std::slice::from_ref(&element));
                }
                for arg in &args {
                    if matches!(arg, Value::Object(id) if self.is_callable(*id)) {
                        for id in self.group_of(id) {
                            self.later(arg.clone(), Value::Object(id), is_once);
                        }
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

/// Whether `text` has a sign that a script counts as two, as an emoji.
fn has_wide(text: &str) -> bool {
    text.bytes().any(|byte| byte >= 0xf0)
}

/// The `length` of `text`.
pub(super) fn length_of(text: &str) -> usize {
    text.chars().map(char::len_utf16).sum()
}

/// Where in `text` its place `at` is for a script, or its end. `None` in the middle of a sign.
fn byte_at(text: &str, at: usize) -> Option<usize> {
    let mut left = at;
    for (byte, sign) in text.char_indices() {
        if left == 0 {
            return Some(byte);
        }
        left = left.checked_sub(sign.len_utf16())?;
    }
    Some(text.len())
}

/// `text[at]`, or `Some(None)` behind its end. `None` if that is one half of a sign.
pub(super) fn sign_at(text: &str, at: usize) -> Option<Option<char>> {
    let found = text[byte_at(text, at)?..].chars().next();
    match found.map(char::len_utf16) {
        Some(2) => None,
        _ => Some(found),
    }
}

/// Whether a number is written or read with the base `base`, if it has one, as everywhere.
fn is_decimal(base: Option<&Value>) -> bool {
    match base {
        None | Some(Value::Nothing) => true,
        Some(Value::Number(base)) => *base == 10.0,
        Some(_) => false,
    }
}

/// `number` as a script writes it.
pub(super) fn written_number(number: f64) -> String {
    match number.abs() {
        size if size == f64::INFINITY => {
            ["Infinity", "-Infinity"][usize::from(number < 0.0)].into()
        }
        // There is no `-0`.
        0.0 => "0".into(),
        1e21.. => format!("{number:e}").replace('e', "e+"),
        size if size < 1e-6 => format!("{number:e}"),
        _ => number.to_string(),
    }
}

/// What stands between the matches of `regex` in `text`, `limit` parts at most.
fn parts_between(regex: &regex::Regex, text: &str, limit: usize) -> Vec<String> {
    let mut parts = Vec::new();
    let mut from = 0;
    if text.is_empty() && regex.is_match(text) {
        return parts;
    }
    for found in regex.find_iter(text) {
        // An empty one takes nothing off the ends.
        if found.end() == from || found.start() == text.len() {
            continue;
        }
        if parts.len() >= limit {
            break;
        }
        parts.push(text[from..found.start()].to_string());
        from = found.end();
    }
    if parts.len() < limit {
        parts.push(text[from..].to_string());
    }
    parts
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
