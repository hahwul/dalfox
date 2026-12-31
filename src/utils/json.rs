//! The fields of a JSON body, each named by the path that leads to it: `q`, `user.name`,
//! `items.0.title`.

use serde_json::Value;
use std::collections::BTreeSet;
use std::hash::{Hash, Hasher};

/// How many fields below the top level are looked at. An imported document may have any
/// number, and each costs a request.
pub(crate) const MAX_NESTED_FIELDS: usize = crate::parameter_analysis::MAX_DISCOVERED_PARAMS;

/// The longest path that is a name. A long key stands in the path of each field below it.
const MAX_PATH: usize = 512;

/// The object or array that the request body `data` is.
pub(crate) fn parse(data: &str) -> Option<Value> {
    let starts = data.trim_start().starts_with(['{', '[']);
    starts.then(|| serde_json::from_str(data).ok()).flatten()
}

/// What stands in `body`, with the names that [`field_mut`] takes: the keys of the top level,
/// whatever they have, and the texts, numbers and the like below them. The second value is
/// how many of those were too many to be looked at.
pub(crate) fn fields(body: &Value) -> (Vec<(String, &Value)>, usize) {
    fields_with(body, |_| true)
}

/// [`fields`] with a value that is `wanted`. The others do not count.
pub(crate) fn fields_with<F: Fn(&Value) -> bool>(
    body: &Value,
    wanted: F,
) -> (Vec<(String, &Value)>, usize) {
    let mut nested = Nested {
        body,
        wanted,
        found: Vec::new(),
        left_out: 0,
    };
    let mut found: Vec<(String, &Value)> = Vec::new();
    match body {
        Value::Object(map) => {
            for (key, value) in map {
                if (nested.wanted)(value) {
                    found.push((key.clone(), value));
                }
                nested.add_leaves(value, Some(key));
            }
        }
        _ => nested.add_leaves(body, None),
    }
    found.extend(nested.found);
    (found, nested.left_out)
}

/// The leaves below the top level of `body`.
struct Nested<'a, F> {
    body: &'a Value,
    wanted: F,
    found: Vec<(String, &'a Value)>,
    left_out: usize,
}

impl<'a, F: Fn(&Value) -> bool> Nested<'a, F> {
    /// The leaves below the array or object `parent`, which `path` leads to.
    fn add_leaves(&mut self, parent: &'a Value, path: Option<&str>) {
        let mut add = |key: &str, value: &'a Value| {
            let is_parent = matches!(value, Value::Object(_) | Value::Array(_));
            if !is_parent && !(self.wanted)(value) {
                return;
            }
            let length = path.map_or(0, |path| path.len() + 1) + key.len();
            if self.found.len() >= MAX_NESTED_FIELDS || length > MAX_PATH {
                self.left_out += self.count(value);
                return;
            }
            let path = match path {
                None => key.to_string(),
                Some(path) => format!("{path}.{key}"),
            };
            if is_parent {
                self.add_leaves(value, Some(&path));
            } else if field(self.body, &path).is_some_and(|found| std::ptr::eq(found, value)) {
                self.found.push((path, value));
            } else {
                crate::dbg_log!("JSON field {path}: not tested, another key has that name");
            }
        };
        match parent {
            Value::Object(map) => map.iter().for_each(|(key, value)| add(key, value)),
            Value::Array(items) => {
                let items = items.iter().enumerate();
                items.for_each(|(at, value)| add(&at.to_string(), value));
            }
            _ => {}
        }
    }

    /// How many leaves `value` is or has.
    fn count(&self, value: &Value) -> usize {
        match value {
            Value::Object(map) => map.values().map(|value| self.count(value)).sum(),
            Value::Array(items) => items.iter().map(|value| self.count(value)).sum(),
            _ => usize::from((self.wanted)(value)),
        }
    }
}

/// The names of all fields of `body`, for bodies that are to be compared by them. The items of
/// an array have one name, so that it makes no difference how many there are.
pub(crate) fn shape(body: &Value) -> BTreeSet<String> {
    fn add(value: &Value, path: &str, names: &mut BTreeSet<String>) {
        let below = |key: &str| {
            let path = format!("{path}.{key}");
            if path.len() <= MAX_PATH {
                return path;
            }
            let mut hasher = std::hash::DefaultHasher::new();
            path.hash(&mut hasher);
            format!("#{:x}", hasher.finish())
        };
        match value {
            Value::Object(map) if !map.is_empty() => {
                map.iter()
                    .for_each(|(key, value)| add(value, &below(key), names));
            }
            Value::Array(items) if !items.is_empty() => {
                let path = below("[]");
                items.iter().for_each(|value| add(value, &path, names));
            }
            _ => {
                names.insert(path.to_string());
            }
        }
    }
    let mut names = BTreeSet::new();
    add(body, "", &mut names);
    names
}

/// The value that `name` leads to in `body`.
fn field<'a>(body: &'a Value, name: &str) -> Option<&'a Value> {
    path_to(body, name)?
        .iter()
        .try_fold(body, |at, step| match at {
            Value::Object(map) => map.get(step),
            Value::Array(items) => items.get(step.parse::<usize>().ok()?),
            _ => None,
        })
}

/// The value that `name` leads to. A key may have a `.` of its own, and one that is `name`
/// goes before a path.
pub(crate) fn field_mut<'a>(body: &'a mut Value, name: &str) -> Option<&'a mut Value> {
    let path = path_to(body, name)?;
    let mut at = body;
    for step in path {
        at = match at {
            Value::Object(map) => map.get_mut(&step)?,
            Value::Array(items) => items.get_mut(step.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(at)
}

/// Whether `name` leads to a value in `body`.
pub(crate) fn has_field(body: &Value, name: &str) -> bool {
    path_to(body, name).is_some()
}

/// `name` with a `[]` for each index, if it leads to an item of an array in `body`: what it
/// has in common with those of the other items.
pub(crate) fn name_in_all_items(body: &Value, name: &str) -> Option<String> {
    let mut at = Some(body);
    let mut is_in_array = false;
    let path = path_to(body, name)?;
    let keys = path.iter().map(|key| match at {
        Some(Value::Array(items)) => {
            is_in_array = true;
            at = key.parse::<usize>().ok().and_then(|key| items.get(key));
            "[]"
        }
        _ => {
            at = at.and_then(|value| value.get(key));
            key.as_str()
        }
    });
    let mut common = String::with_capacity(name.len());
    for (index, key) in keys.enumerate() {
        if index > 0 {
            common.push('.');
        }
        common.push_str(key);
    }
    is_in_array.then_some(common)
}

/// The keys on the way from `parent` to what `name` leads to.
fn path_to(parent: &Value, name: &str) -> Option<Vec<String>> {
    let has = |key: &str| match parent {
        Value::Object(map) => map.get(key),
        // `007` and `+7` are no index.
        Value::Array(items) => {
            if key.starts_with('+') || (key.len() > 1 && key.starts_with('0')) {
                return None;
            }
            items.get(key.parse::<usize>().ok()?)
        }
        _ => None,
    };
    if has(name).is_some() {
        return Some(vec![name.to_string()]);
    }
    name.match_indices('.').find_map(|(dot, _)| {
        let (key, rest) = (&name[..dot], &name[dot + 1..]);
        let mut path = path_to(has(key)?, rest)?;
        path.insert(0, key.to_string());
        Some(path)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn every_field_is_found_under_the_name_that_leads_to_it() {
        let mut body = json!({
            "q": "a",
            "user": {"name": "b", "age": 3, "none": null, "tags": ["c", {"id": true}], "empty": {}},
        });
        let whole = body.clone();
        let (found, left_out) = fields(&whole);
        let names: Vec<&str> = found.iter().map(|(name, _)| name.as_str()).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        assert_eq!(
            sorted,
            [
                "q",
                "user",
                "user.age",
                "user.name",
                "user.none",
                "user.tags.0",
                "user.tags.1.id"
            ]
        );
        assert_eq!(left_out, 0);
        for (name, value) in &found {
            assert_eq!(
                field_mut(&mut body, name).as_deref(),
                Some(*value),
                "{name}"
            );
        }
        *field_mut(&mut body, "user.tags.1.id").unwrap() = json!("x");
        assert_eq!(body["user"]["tags"][1]["id"], "x");
    }

    #[test]
    fn a_body_may_be_an_array() {
        let body = json!([{"q": "a"}, "b", ["c"]]);
        let (found, _) = fields(&body);
        let names: Vec<&str> = found.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["0.q", "1", "2.0"]);
        assert!(has_field(&body, "2.0"));
        assert!(!has_field(&body, "3"));
        assert!(!has_field(&body, "+1"));
        assert!(!has_field(&json!("text"), "0"));
    }

    #[test]
    fn a_key_with_a_dot_goes_before_a_path() {
        let mut body = json!({"a.b": "key", "a": {"b": "path", "c.d": {"e": "both"}}});
        assert_eq!(field_mut(&mut body, "a.b").unwrap(), "key");
        assert_eq!(field_mut(&mut body, "a.c.d.e").unwrap(), "both");
        for name in ["a.c", "a.", ".a", "", "a.b.c"] {
            assert!(!has_field(&body, name), "{name}");
        }
    }

    #[test]
    fn a_name_leads_to_the_field_that_has_it() {
        let body = json!({"a.b": "key", "a": {"b": "path", "c": 1}, "": {"x": "empty"}});
        let (found, left_out) = fields(&body);
        for (name, value) in &found {
            assert!(std::ptr::eq(field(&body, name).unwrap(), *value), "{name}");
        }
        let mut names: Vec<&str> = found.iter().map(|(name, _)| name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, ["", ".x", "a", "a.b", "a.c"]);
        // The one behind the path has no name, however many are looked at.
        assert_eq!(left_out, 0);
    }

    #[test]
    fn bodies_have_the_same_shape_if_their_fields_have_the_same_names() {
        let same = |a: Value, b: Value| shape(&a) == shape(&b);
        assert!(same(json!({"a": ["x"]}), json!({"a": ["y", "z"]})));
        assert!(same(json!([{"a": 1}]), json!([{"a": 2}, {"a": 3}])));
        assert!(!same(json!([{"a": 1}]), json!([{"a": 2}, {"b": 3}])));
        // An object may have numbers for keys.
        assert!(!same(json!({"f": {"1": "x"}}), json!({"f": {"2": "x"}})));
        assert!(!same(json!({"f": {"0": "x"}}), json!({"f": ["x"]})));
        // One field more, behind all that are tested.
        let with = |count: usize| {
            let fields = (0..count).map(|at| (format!("k{at}"), json!("x")));
            json!({"f": Value::Object(fields.collect())})
        };
        let many = 2 * MAX_NESTED_FIELDS;
        assert!(!same(with(many), with(many + 1)));
        let long = |end: &str| json!({"a".repeat(MAX_PATH): {end: "x"}});
        assert!(!same(long("b"), long("c")));
    }

    #[test]
    fn a_field_of_an_item_has_one_name_for_all_items() {
        let body = json!({"a": [{"b": 1}, {"b": [2, 3]}], "c": {"0": "x"}, "d.0": "y"});
        let name = |name: &str| name_in_all_items(&body, name);
        assert_eq!(name("a.0.b").as_deref(), Some("a.[].b"));
        assert_eq!(name("a.1.b.1").as_deref(), Some("a.[].b.[]"));
        assert_eq!(name("c.0"), None);
        assert_eq!(name("d.0"), None);
        assert_eq!(name("a.7.b"), None);
        assert_eq!(name_in_all_items(&json!(["x"]), "0").as_deref(), Some("[]"));
    }

    #[test]
    fn a_large_document_is_not_read_to_its_end() {
        let body = json!({"items": vec!["a"; MAX_NESTED_FIELDS + 7]});
        let (found, left_out) = fields(&body);
        assert_eq!((found.len(), left_out), (MAX_NESTED_FIELDS + 1, 7));
        // One long key would be in all names.
        let body = json!({"a".repeat(MAX_PATH): vec!["a"; 40_000], "b": ["c"]});
        let (found, left_out) = fields(&body);
        assert_eq!((found.len(), left_out), (3, 40_000));
    }

    #[test]
    fn a_wanted_value_is_found_behind_many_others() {
        let mut items = vec!["a"; 2 * MAX_NESTED_FIELDS];
        items.push("FUZZ");
        let body = json!({"items": items, "top": "FUZZ", "other": "b"});
        let (found, left_out) = fields_with(&body, |value| value == "FUZZ");
        let mut names: Vec<&str> = found.iter().map(|(name, _)| name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [format!("items.{}", 2 * MAX_NESTED_FIELDS).as_str(), "top"]
        );
        assert_eq!(left_out, 0);
    }
}
