//! The one reading of a request body. What a request can do is computed from the [`Reading`]
//! alone, so nothing can be called clean by one parser and mean something else to another.
//!
//! Servers read bodies far more loosely than any parser here, so this does not try to read
//! every way of writing a deletion. A body that claims or looks like JSON, a form, multipart
//! or GraphQL has to be that, strictly; anything else in it is [`Reading::Unclear`], which
//! asks as a deletion does. An opaque body of an ordinary type stays a write.

use std::collections::BTreeSet;

use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

use crate::effect::{
    Effect, OVERRIDE_FIELDS, field_effect, graphql_strings_end, is_override_field,
};

/// Everything a body says.
pub(crate) enum Reading {
    Empty,
    /// The document, or each line of a line-per-value body.
    Json(Vec<Tree>),
    Form(Vec<Field>),
    Multipart(Vec<Field>),
    Graphql(String),
    /// Bytes that are none of the above and name no override or mutation.
    Opaque,
    /// Why it could not be read.
    Unclear(&'static str),
}

/// A field of a form or a part of a multipart body.
pub(crate) struct Field {
    pub(crate) name: String,
    pub(crate) value: Content,
}

pub(crate) enum Content {
    Text(String),
    Json(Tree),
    /// Bytes of a file or of a media type.
    File,
}

/// A JSON value with every entry of every object kept.
pub(crate) enum Tree {
    /// A boolean, number or null.
    Scalar,
    Text(String),
    List(Vec<Tree>),
    Map(Vec<(String, Tree)>),
}

type Read<T> = Result<T, &'static str>;

const BOM: &[u8] = b"\xef\xbb\xbf";

/// Strict: each key once, numbers in range, strings that are text, nesting a parser follows.
impl<'de> Deserialize<'de> for Tree {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(TreeVisitor)
    }
}

struct TreeVisitor;

impl<'de> Visitor<'de> for TreeVisitor {
    type Value = Tree;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JSON with each key once")
    }

    fn visit_bool<E>(self, _: bool) -> Result<Tree, E> {
        Ok(Tree::Scalar)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Tree, E> {
        Ok(Tree::Scalar)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Tree, E> {
        Ok(Tree::Scalar)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Tree, E> {
        Ok(Tree::Scalar)
    }

    fn visit_str<E>(self, text: &str) -> Result<Tree, E> {
        Ok(Tree::Text(text.to_string()))
    }

    fn visit_string<E>(self, text: String) -> Result<Tree, E> {
        Ok(Tree::Text(text))
    }

    fn visit_unit<E>(self) -> Result<Tree, E> {
        Ok(Tree::Scalar)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Tree, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element()? {
            items.push(item);
        }
        Ok(Tree::List(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Tree, A::Error> {
        let mut seen = BTreeSet::new();
        let mut entries = Vec::new();
        while let Some((key, value)) = map.next_entry::<String, Tree>()? {
            if !seen.insert(key.clone()) {
                return Err(serde::de::Error::custom("a key is given twice"));
            }
            entries.push((key, value));
        }
        Ok(Tree::Map(entries))
    }
}

fn json(body: &[u8]) -> Read<Tree> {
    if body.starts_with(BOM) {
        return Err("it starts with a byte order mark");
    }
    serde_json::from_slice(body).map_err(|_| "it is not plain JSON")
}

/// One value per line.
fn json_lines(body: &[u8]) -> Read<Vec<Tree>> {
    body.split(|b| *b == b'\n')
        .map(<[u8]>::trim_ascii)
        .filter(|line| !line.is_empty())
        .map(json)
        .collect()
}

fn looks_json(body: &[u8]) -> bool {
    matches!(
        body.strip_prefix(BOM)
            .unwrap_or(body)
            .trim_ascii_start()
            .first(),
        Some(b'{' | b'[')
    )
}

/// A media type whose bytes no server reads as fields.
fn is_media(essence: &str) -> bool {
    ["image/", "audio/", "video/", "font/"]
        .iter()
        .any(|media| essence.starts_with(media))
}

fn essence(content_type: &str) -> String {
    content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
}

/// Some servers cut a type at a space or a comma and read what is left.
fn is_junk_type(essence: &str) -> bool {
    essence.contains([' ', '\t', ','])
}

/// Whether `name` is `word` to a server that pays no heed to case.
pub(crate) fn is_name(name: &str, word: &str) -> bool {
    name.trim().eq_ignore_ascii_case(word)
}

/// A field of a form or of a URL's query: the operations of a GraphQL upload are JSON.
pub(crate) fn field(name: String, value: String) -> Read<Field> {
    let value = if is_name(&name, "operations") && looks_json(value.as_bytes()) {
        Content::Json(json(value.as_bytes())?)
    } else {
        Content::Text(value)
    };
    Ok(Field { name, value })
}

/// The text of a percent-encoded name or value, or `None` when it does not decode cleanly.
fn percent_decoded(text: &str) -> Option<String> {
    let mut bytes = text.bytes();
    let mut out = Vec::with_capacity(text.len());
    while let Some(b) = bytes.next() {
        out.push(match b {
            b'+' => b' ',
            b'%' => {
                let mut digit = || char::from(bytes.next()?).to_digit(16);
                u8::try_from(digit()? * 16 + digit()?).ok()?
            }
            b => b,
        });
    }
    String::from_utf8(out).ok().filter(|s| !s.contains('\0'))
}

/// Why the field `name` of a form leaves the method in doubt: an override field spelled so
/// that only some parsers read it as one, or given again, when parsers differ on which value
/// counts. `seen` keeps whether one was given. Any other name may repeat, as checkboxes do.
fn doubtful_override(name: &str, seen: &mut bool) -> Read<()> {
    if !is_override_field(name) {
        return Ok(());
    }
    if !OVERRIDE_FIELDS.contains(&name) {
        return Err("it spells a method override oddly");
    }
    if std::mem::replace(seen, true) {
        return Err("it names a method override twice");
    }
    Ok(())
}

/// Whether `piece`, read as a pair of its own, is an override or asks for a change.
fn says_more(piece: &str) -> bool {
    let (name, value) = piece.split_once('=').unwrap_or((piece, ""));
    let (Some(name), Some(value)) = (percent_decoded(name), percent_decoded(value)) else {
        return true;
    };
    is_override_field(&name)
        || field(name, value)
            .and_then(|field| field_effect(&field))
            .map_or(true, |effect| effect > Effect::Read)
}

fn form(body: &[u8]) -> Read<Vec<Field>> {
    const ODD: &str = "it is not a well formed form";
    let text = std::str::from_utf8(body).map_err(|_| ODD)?;
    if text.chars().any(char::is_control) {
        return Err(ODD);
    }
    let mut overridden = false;
    let mut fields = Vec::new();
    for pair in text.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let (Some(name), Some(value)) = (percent_decoded(name), percent_decoded(value)) else {
            return Err("it holds a broken percent escape");
        };
        // Some servers split on `;` too.
        if pair.contains(';') && pair.split(';').any(says_more) {
            return Err("a `;` hides another field in it");
        }
        doubtful_override(&name, &mut overridden)?;
        fields.push(field(name, value)?);
    }
    Ok(fields)
}

/// `name="…"; filename="…"` after `form-data`: the two, or why they cannot be read.
fn disposition(value: &str) -> Result<(&str, Option<&str>), &'static str> {
    const ODD: &str = "a part's disposition is not plain";
    let mut rest = value
        .split_at_checked("form-data".len())
        .filter(|(kind, _)| kind.eq_ignore_ascii_case("form-data"))
        .map(|(_, rest)| rest)
        .ok_or(ODD)?;
    let (mut name, mut file) = (None, None);
    while !rest.trim().is_empty() {
        let param = rest.trim_start().strip_prefix(';').ok_or(ODD)?.trim_start();
        let (key, quoted) = param.split_once("=\"").ok_or(ODD)?;
        let (text, after) = quoted.split_once('"').ok_or(ODD)?;
        let slot = if key.eq_ignore_ascii_case("name") {
            if text.contains(['%', '\\']) {
                return Err(ODD);
            }
            &mut name
        } else if key.eq_ignore_ascii_case("filename") {
            if text.contains('\\') {
                return Err(ODD);
            }
            &mut file
        } else {
            return Err(ODD);
        };
        if slot.replace(text).is_some() {
            return Err(ODD);
        }
        rest = after;
    }
    Ok((name.ok_or(ODD)?, file))
}

/// Where `needle` first is in `hay`.
fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Whether a line of `content` starts as a boundary does.
fn holds_dashed_line(content: &[u8]) -> bool {
    content.starts_with(b"--")
        || content
            .windows(3)
            .any(|w| matches!(w, [b'\r' | b'\n', b'-', b'-']))
}

fn multipart(body: &[u8], boundary: Option<&str>) -> Read<Vec<Field>> {
    const ODD: &str = "it is not well formed multipart";
    let body = body.trim_ascii_start();
    // Without a declared type, the boundary the body opens with.
    let opening = body
        .split(|b| *b == b'\r')
        .next()
        .and_then(|line| line.strip_prefix(b"--"))
        .and_then(|b| std::str::from_utf8(b).ok())
        .filter(|b| is_token(b));
    let boundary = boundary.or(opening).ok_or(ODD)?;
    let dashed = format!("--{boundary}");
    let mut rest = body.strip_prefix(dashed.as_bytes()).ok_or(ODD)?;
    let delimiter = format!("\r\n{dashed}");
    let mut overridden = false;
    let mut fields = Vec::new();
    loop {
        if let Some(epilogue) = rest.strip_prefix(b"--") {
            return if epilogue.trim_ascii().is_empty() {
                Ok(fields)
            } else {
                Err("text follows its last boundary")
            };
        }
        let part = rest.strip_prefix(b"\r\n").ok_or(ODD)?;
        let length = find(part, delimiter.as_bytes()).ok_or(ODD)?;
        let (part, after) = part.split_at(length);
        rest = &after[delimiter.len()..];
        // A lenient server splits at a delimiter after a bare line feed too.
        if find(part, dashed.as_bytes()).is_some() {
            return Err(ODD);
        }
        let head_end = find(part, b"\r\n\r\n").ok_or(ODD)?;
        let head = std::str::from_utf8(&part[..head_end]).map_err(|_| ODD)?;
        let content = &part[head_end + 4..];
        let (mut named, mut kind) = (None, None);
        for line in head.split("\r\n") {
            let (header, value) = line.split_once(':').ok_or(ODD)?;
            if line.contains(['\r', '\n']) || header.trim() != header {
                return Err(ODD);
            }
            let value = value.trim();
            if header.eq_ignore_ascii_case("content-disposition") {
                if named.replace(disposition(value)?).is_some() {
                    return Err(ODD);
                }
            } else if header.eq_ignore_ascii_case("content-type") {
                if kind.replace(essence(value)).is_some() {
                    return Err(ODD);
                }
            } else if header.eq_ignore_ascii_case("content-transfer-encoding") {
                if !["binary", "7bit", "8bit"]
                    .iter()
                    .any(|plain| value.eq_ignore_ascii_case(plain))
                {
                    return Err("a part is encoded");
                }
            } else if !header.eq_ignore_ascii_case("content-length") {
                return Err(ODD);
            }
        }
        let (name, file) = named.ok_or(ODD)?;
        doubtful_override(name, &mut overridden)?;
        let kind = kind.unwrap_or_default();
        if is_junk_type(&kind) {
            return Err("a part's content type is not one type");
        }
        if kind.starts_with("multipart/") {
            return Err("a part holds parts of its own");
        }
        let ordinary_file = file.is_some()
            && (is_media(&kind)
                || matches!(
                    kind.as_str(),
                    "application/octet-stream"
                        | "application/pdf"
                        | "application/zip"
                        | "application/gzip"
                ));
        if !ordinary_file && holds_dashed_line(content) {
            return Err("a part holds what may be read as more parts");
        }
        // The operations of a GraphQL upload, and whatever says or looks like JSON.
        let value = if is_name(name, "operations")
            || is_name(name, "map")
            || kind.contains("json")
            || looks_json(content)
        {
            Content::Json(json(content)?)
        } else if file.is_some() || is_media(&kind) {
            Content::File
        } else {
            Content::Text(String::from_utf8(content.to_vec()).map_err(|_| ODD)?)
        };
        fields.push(Field {
            name: name.to_string(),
            value,
        });
    }
}

/// A parameter value that every parser reads alike.
fn is_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"'()+_-.=".contains(&b))
}

/// The boundary of a declared multipart type: one, plain, and nothing beside it but a
/// character set. Parsers disagree about anything more.
fn boundary(content_type: &str) -> Read<&str> {
    const ODD: &str = "its boundary is not plain";
    let mut boundary = None;
    for param in content_type.split(';').skip(1).map(str::trim) {
        if param.is_empty() {
            continue;
        }
        let (key, value) = param.split_once('=').ok_or(ODD)?;
        if key.eq_ignore_ascii_case("boundary") {
            let value = value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .unwrap_or(value);
            if !is_token(value) || boundary.replace(value).is_some() {
                return Err(ODD);
            }
        } else if !key.eq_ignore_ascii_case("charset") || !is_token(value.trim_matches('"')) {
            return Err(ODD);
        }
    }
    boundary.ok_or(ODD)
}

/// Whether an opaque body names a method override or a GraphQL mutation.
fn names_more_than_a_write(body: &[u8]) -> bool {
    let text = String::from_utf8_lossy(body).to_ascii_lowercase();
    text.contains("method-override")
        || text
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|word| matches!(word, "_method" | "_httpmethod" | "mutation"))
}

/// A parameter of a `Content-Type`, without quotes.
fn parameter<'a>(content_type: &'a str, name: &str) -> Option<&'a str> {
    content_type.split(';').skip(1).find_map(|param| {
        let (key, value) = param.split_once('=')?;
        key.trim()
            .eq_ignore_ascii_case(name)
            .then(|| value.trim().trim_matches('"'))
    })
}

/// The reading of `body`, sent with `headers`.
pub(crate) fn read(headers: &[(&str, &str)], body: &[u8]) -> Reading {
    reading(headers, body).unwrap_or_else(Reading::Unclear)
}

fn reading(headers: &[(&str, &str)], body: &[u8]) -> Read<Reading> {
    if body.is_empty() {
        return Ok(Reading::Empty);
    }
    let values = |name: &'static str| {
        headers
            .iter()
            .filter(move |(header, _)| header.trim().eq_ignore_ascii_case(name))
            .map(|(_, value)| value.trim())
    };
    if values("content-encoding").any(|v| !v.is_empty() && !v.eq_ignore_ascii_case("identity")) {
        return Err("it is compressed");
    }
    let mut types = values("content-type");
    let content_type = types.next().unwrap_or_default();
    if types.any(|other| !other.eq_ignore_ascii_case(content_type)) {
        return Err("it has two content types");
    }
    let essence = essence(content_type);
    if is_junk_type(&essence) {
        return Err("its content type is not one type");
    }
    let json_like = looks_json(body);
    let start = body.strip_prefix(BOM).unwrap_or(body).trim_ascii_start();
    let multipart_like = start.starts_with(b"--")
        && find(&start.to_ascii_lowercase(), b"content-disposition").is_some();
    let form_like = body.contains(&b'=')
        && !body
            .iter()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace());
    // A media type is taken at its word only for bytes that look like nothing else.
    if is_media(&essence) && !(json_like || multipart_like || form_like) {
        return Ok(Reading::Opaque);
    }
    if parameter(content_type, "charset").is_some_and(|charset| {
        !["utf-8", "utf8", "us-ascii"]
            .iter()
            .any(|known| charset.eq_ignore_ascii_case(known))
    }) {
        return Err("its character set is not UTF-8");
    }
    if body.starts_with(b"\xfe\xff") || body.starts_with(b"\xff\xfe") {
        return Err("it is UTF-16");
    }
    if essence == "application/graphql" {
        // A JSON envelope under this type is read as the server that unwraps it does.
        if let Ok(document) = json(body) {
            return Ok(Reading::Json(vec![document]));
        }
        return match std::str::from_utf8(body) {
            Ok(document) if !body.starts_with(BOM) && graphql_strings_end(document) => {
                Ok(Reading::Graphql(document.to_string()))
            }
            _ => Err("it is not a whole GraphQL document"),
        };
    }
    if essence.contains("ndjson") || essence.contains("jsonl") {
        return json_lines(body).map(Reading::Json);
    }
    let declared_form = essence == "application/x-www-form-urlencoded";
    let declared_multipart = essence.starts_with("multipart/");
    if (declared_form && (json_like || multipart_like)) || (declared_multipart && json_like) {
        return Err("its type and its content disagree");
    }
    if declared_multipart {
        return multipart(body, Some(boundary(content_type)?)).map(Reading::Multipart);
    }
    if declared_form {
        return form(body).map(Reading::Form);
    }
    if essence.contains("json") || json_like {
        return json(body).map(|document| Reading::Json(vec![document]));
    }
    if multipart_like {
        return multipart(body, None).map(Reading::Multipart);
    }
    if form_like && (matches!(essence.as_str(), "" | "text/plain") || is_media(&essence)) {
        return form(body).map(Reading::Form);
    }
    if names_more_than_a_write(body) {
        return Err("it names a method override or a mutation");
    }
    Ok(Reading::Opaque)
}
