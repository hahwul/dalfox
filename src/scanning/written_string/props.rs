//! What an object has, in the order in which a script goes through it.

use super::Value;
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use std::collections::BTreeMap;
use std::fmt;
use std::rc::Rc;

/// The place of the first name that is no number.
const FIRST_NAME: u64 = 1 << 32;

/// The properties of an object. Numbers come first, then the names as they were set.
#[derive(Clone)]
pub(super) struct Props {
    by_name: BTreeMap<Rc<str>, (u64, Value)>,
    next: u64,
}

impl Props {
    pub(super) const fn new() -> Self {
        Self {
            by_name: BTreeMap::new(),
            next: FIRST_NAME,
        }
    }

    pub(super) fn len(&self) -> usize {
        self.by_name.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }

    pub(super) fn contains_key(&self, name: &str) -> bool {
        self.by_name.contains_key(name)
    }

    pub(super) fn get(&self, name: &str) -> Option<&Value> {
        self.by_name.get(name).map(|(_, value)| value)
    }

    /// One that is there already keeps its place.
    pub(super) fn insert(&mut self, name: Rc<str>, value: Value) {
        let place = match name.parse::<u32>() {
            Ok(number) if number < u32::MAX && number.to_string() == *name => number.into(),
            _ => self.next,
        };
        self.next += 1;
        let entry = self.by_name.entry(name).or_insert((place, Value::Nothing));
        entry.1 = value;
    }

    pub(super) fn remove(&mut self, name: &str) {
        self.by_name.remove(name);
    }

    pub(super) fn retain(&mut self, is_kept: impl Fn(&str) -> bool) {
        self.by_name.retain(|name, _| is_kept(name));
    }

    /// The values, in no order that means anything.
    pub(super) fn values(&self) -> impl Iterator<Item = &Value> {
        self.by_name.values().map(|(_, value)| value)
    }

    pub(super) fn in_order(&self) -> Vec<(Rc<str>, Value)> {
        let mut all: Vec<_> = self.by_name.iter().collect();
        all.sort_unstable_by_key(|(_, (place, _))| *place);
        let all = all.into_iter();
        all.map(|(name, (_, value))| (Rc::clone(name), value.clone()))
            .collect()
    }
}

/// What is in a JSON text. The one of `serde_json` sorts the names.
pub(super) enum Json {
    Null,
    Bool(bool),
    Number(f64),
    Text(String),
    List(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        from.deserialize_any(JsonVisitor)
    }
}

struct JsonVisitor;

impl<'de> Visitor<'de> for JsonVisitor {
    type Value = Json;

    fn expecting(&self, to: &mut fmt::Formatter) -> fmt::Result {
        to.write_str("JSON")
    }

    fn visit_unit<E>(self) -> Result<Json, E> {
        Ok(Json::Null)
    }

    fn visit_bool<E>(self, is_true: bool) -> Result<Json, E> {
        Ok(Json::Bool(is_true))
    }

    fn visit_u64<E>(self, number: u64) -> Result<Json, E> {
        Ok(Json::Number(number as f64))
    }

    fn visit_i64<E>(self, number: i64) -> Result<Json, E> {
        Ok(Json::Number(number as f64))
    }

    fn visit_f64<E>(self, number: f64) -> Result<Json, E> {
        Ok(Json::Number(number))
    }

    fn visit_str<E>(self, text: &str) -> Result<Json, E> {
        Ok(Json::Text(text.to_string()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Json, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = list.next_element()? {
            items.push(item);
        }
        Ok(Json::List(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Json, A::Error> {
        let mut props = Vec::new();
        while let Some(prop) = map.next_entry()? {
            props.push(prop);
        }
        Ok(Json::Object(props))
    }
}
