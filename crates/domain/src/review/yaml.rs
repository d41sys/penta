//! YAML read into a value of a bounded size: an alias repeats what it names, so a small file can
//! stand for more than the memory holds.

use std::cell::Cell;
use std::fmt;

use serde::Deserializer;
use serde::de::{DeserializeSeed, Error, MapAccess, SeqAccess, Visitor};
use serde_yaml_ng::{Mapping, Value};

/// What the values may take, in bytes, counted roughly.
const MAX_BYTES: usize = 32 * 1024 * 1024;
const NODE_BYTES: usize = 64;

/// The value of a YAML text, unless it is no YAML or too large.
pub(super) fn read(text: &str) -> Option<Value> {
    let left = Cell::new(MAX_BYTES);
    Bounded(&left)
        .deserialize(serde_yaml_ng::Deserializer::from_str(text))
        .ok()
}

#[derive(Clone, Copy)]
struct Bounded<'a>(&'a Cell<usize>);

impl Bounded<'_> {
    fn take<E: Error>(self, text: usize) -> Result<(), E> {
        let left = self.0.get().checked_sub(NODE_BYTES + text);
        self.0.set(left.ok_or_else(|| E::custom("too large"))?);
        Ok(())
    }
}

impl<'de> DeserializeSeed<'de> for Bounded<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, from: D) -> Result<Value, D::Error> {
        from.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Bounded<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a YAML value")
    }

    fn visit_bool<E: Error>(self, v: bool) -> Result<Value, E> {
        self.take(0).map(|()| Value::Bool(v))
    }

    fn visit_i64<E: Error>(self, v: i64) -> Result<Value, E> {
        self.take(0).map(|()| Value::Number(v.into()))
    }

    fn visit_u64<E: Error>(self, v: u64) -> Result<Value, E> {
        self.take(0).map(|()| Value::Number(v.into()))
    }

    fn visit_f64<E: Error>(self, v: f64) -> Result<Value, E> {
        self.take(0).map(|()| Value::Number(v.into()))
    }

    fn visit_str<E: Error>(self, v: &str) -> Result<Value, E> {
        self.take(v.len()).map(|()| Value::String(v.to_string()))
    }

    fn visit_unit<E: Error>(self) -> Result<Value, E> {
        self.take(0).map(|()| Value::Null)
    }

    fn visit_none<E: Error>(self) -> Result<Value, E> {
        self.visit_unit()
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut from: A) -> Result<Value, A::Error> {
        self.take(0)?;
        let mut out = Vec::new();
        while let Some(item) = from.next_element_seed(self)? {
            out.push(item);
        }
        Ok(Value::Sequence(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut from: A) -> Result<Value, A::Error> {
        self.take(0)?;
        let mut out = Mapping::new();
        while let Some(key) = from.next_key_seed(self)? {
            let value = from.next_value_seed(self)?;
            // GitHub refuses a key written twice; reading one of them would hide the other.
            if out.insert(key, value).is_some() {
                return Err(A::Error::custom("a key is there twice"));
            }
        }
        Ok(Value::Mapping(out))
    }
}
