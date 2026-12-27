//! HTTP headers as they crossed the wire: every line, in order, repeats kept.
//!
//! Serialized as a JSON array of `[name, value]` pairs. Workspaces written before this type
//! stored a JSON object (one value per name, repeated `Set-Cookie` values joined by `\n`); that
//! form still parses, one pair per value.

use std::fmt;

use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::ser::SerializeSeq;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Headers whose whole value is a credential.
pub const CREDENTIAL_HEADERS: [&str; 9] = [
    "cookie",
    "set-cookie",
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api-key",
    "apikey",
    "x-auth-token",
    "x-access-token",
];

/// Whether the value of the header `name` is a credential, whatever it looks like.
#[must_use]
pub fn is_credential_header(name: &str) -> bool {
    CREDENTIAL_HEADERS
        .iter()
        .any(|known| name.eq_ignore_ascii_case(known))
}

/// Whether `value` is a number, a flag or a short word rather than something generated.
#[must_use]
pub fn is_ordinary_value(value: &str) -> bool {
    let value = value.trim();
    value.len() < 8
        || value.parse::<f64>().is_ok()
        || matches!(value, "true" | "false")
        || (value.len() <= 16
            && value
                .chars()
                .all(|c| c.is_alphabetic() || matches!(c, '-' | '_')))
}

/// Whether `name` is that of an anti-forgery token. Such a value has to be read and sent back
/// for a form to be tested, so it is not treated as a secret.
#[must_use]
pub fn is_csrf_name(name: &str) -> bool {
    let whole: String = name
        .trim()
        .chars()
        .filter(|c| !matches!(c, '-' | '_' | '.'))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    [
        "csrf",
        "xsrf",
        "antiforgery",
        "requestverificationtoken",
        "authenticitytoken",
        "wpnonce",
    ]
    .iter()
    .any(|word| whole.contains(word))
        // Laravel's form field.
        || name == "_token"
}

/// Ordered header lines. Name lookups ignore ASCII case; names keep the case they arrived in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeaderList(Vec<(String, String)>);

impl HeaderList {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a line after the existing ones, even when the name is already present.
    pub fn push(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.0.push((name.into(), value.into()));
    }

    /// The first value for `name`.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Every value for `name`, in wire order.
    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.0
            .iter()
            .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Every value for `name` joined with `", "` as one field value (RFC 9110 §5.3), or `None`
    /// when absent. For list headers such as `Content-Encoding` split across lines.
    #[must_use]
    pub fn get_joined(&self, name: &str) -> Option<String> {
        let mut values = self.get_all(name);
        let first = values.next()?;
        Some(values.fold(first.to_string(), |mut acc, v| {
            acc.push_str(", ");
            acc.push_str(v);
            acc
        }))
    }

    pub fn contains(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// Removes every line named `name`; returns how many went.
    pub fn remove(&mut self, name: &str) -> usize {
        let before = self.0.len();
        self.0.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
        before - self.0.len()
    }

    /// Leaves exactly one `name` line holding `value`: the first existing line keeps its place
    /// (and its name's case), later repeats go; appended when absent.
    pub fn set(&mut self, name: &str, value: impl Into<String>) {
        let value = value.into();
        match self
            .0
            .iter()
            .position(|(n, _)| n.eq_ignore_ascii_case(name))
        {
            Some(first) => {
                self.0[first].1 = value;
                let mut index = 0;
                self.0.retain(|(n, _)| {
                    let keep = index <= first || !n.eq_ignore_ascii_case(name);
                    index += 1;
                    keep
                });
            }
            None => self.push(name, value),
        }
    }

    /// Keeps only the lines `keep(name, value)` accepts, in order.
    pub fn retain(&mut self, mut keep: impl FnMut(&str, &str) -> bool) {
        self.0.retain(|(n, v)| keep(n, v));
    }

    pub fn iter(&self) -> <&Self as IntoIterator>::IntoIter {
        self.into_iter()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The stored form: a JSON array of `[name, value]` pairs.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "[]".to_string())
    }

    /// Parses the stored form, or the legacy one-value-per-name object.
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }
}

impl<N: Into<String>, V: Into<String>> FromIterator<(N, V)> for HeaderList {
    fn from_iter<I: IntoIterator<Item = (N, V)>>(iter: I) -> Self {
        Self(
            iter.into_iter()
                .map(|(n, v)| (n.into(), v.into()))
                .collect(),
        )
    }
}

impl IntoIterator for HeaderList {
    type Item = (String, String);
    type IntoIter = std::vec::IntoIter<(String, String)>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'a> IntoIterator for &'a HeaderList {
    type Item = (&'a str, &'a str);
    type IntoIter = std::iter::Map<
        std::slice::Iter<'a, (String, String)>,
        fn(&'a (String, String)) -> (&'a str, &'a str),
    >;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter().map(|(n, v)| (n.as_str(), v.as_str()))
    }
}

impl Serialize for HeaderList {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for (name, value) in &self.0 {
            seq.serialize_element(&(name, value))?;
        }
        seq.end()
    }
}

impl<'de> Deserialize<'de> for HeaderList {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(HeaderListVisitor)
    }
}

struct HeaderListVisitor;

impl<'de> Visitor<'de> for HeaderListVisitor {
    type Value = HeaderList;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("an array of [name, value] pairs, or an object of name to value")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<HeaderList, A::Error> {
        let mut list = HeaderList::new();
        while let Some((name, value)) = seq.next_element::<(String, String)>()? {
            list.push(name, value);
        }
        Ok(list)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<HeaderList, A::Error> {
        let mut list = HeaderList::new();
        while let Some((name, value)) = map.next_entry::<String, String>()? {
            if name.eq_ignore_ascii_case("set-cookie") {
                for line in value.split('\n') {
                    list.push(name.clone(), line);
                }
            } else {
                list.push(name, value);
            }
        }
        Ok(list)
    }

    fn visit_unit<E: de::Error>(self) -> Result<HeaderList, E> {
        Ok(HeaderList::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_order_case_and_repeats_through_the_stored_form() -> serde_json::Result<()> {
        let mut list = HeaderList::new();
        list.push("Host", "a.test");
        list.push("Vary", "Origin");
        list.push("vary", "Accept-Encoding");
        let back = HeaderList::from_json(&list.to_json())?;
        assert_eq!(back, list);
        assert_eq!(
            back.get_all("VARY").collect::<Vec<_>>(),
            ["Origin", "Accept-Encoding"]
        );
        assert_eq!(
            list.to_json(),
            r#"[["Host","a.test"],["Vary","Origin"],["vary","Accept-Encoding"]]"#
        );
        Ok(())
    }

    #[test]
    fn reads_the_legacy_object_form_one_line_per_cookie() -> serde_json::Result<()> {
        let list =
            HeaderList::from_json(r#"{"content-type":"text/html","set-cookie":"a=1\nb=2"}"#)?;
        assert_eq!(list.get("Content-Type"), Some("text/html"));
        assert_eq!(
            list.get_all("set-cookie").collect::<Vec<_>>(),
            ["a=1", "b=2"]
        );
        assert_eq!(list.len(), 3);
        Ok(())
    }

    #[test]
    fn set_replaces_the_first_line_in_place_and_drops_repeats() {
        let mut list: HeaderList = [
            ("A", "1"),
            ("Content-Length", "9"),
            ("B", "2"),
            ("content-length", "7"),
        ]
        .into_iter()
        .collect();
        list.set("content-length", "4");
        assert_eq!(
            list.iter().collect::<Vec<_>>(),
            [("A", "1"), ("Content-Length", "4"), ("B", "2")]
        );
        list.set("X-New", "y");
        assert_eq!(list.iter().next_back(), Some(("X-New", "y")));
        assert_eq!(list.remove("a"), 1);
    }
}
