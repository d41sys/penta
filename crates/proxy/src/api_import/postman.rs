//! Postman collections, v2.0 and v2.1. Scripts are never run, files a body names are never
//! read, and a `{{variable}}` without a value stays as written so that the request is listed
//! and not sent.

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::BTreeMap;

use base64::Engine as _;
use serde_json::{Value, json};

use ring::rand::{SecureRandom as _, SystemRandom};

use super::{BaseRule, ImportNote, Parsed, SpecKind, Written, rebased};
use crate::active::after_scheme;

const MAX_FOLDER_DEPTH: usize = 32;
/// Bytes of one field once its variables are filled in.
const MAX_FIELD_BYTES: usize = 64 * 1024;
/// Bytes of every request together: variables that repeat cannot grow past this.
const MAX_TOTAL_BYTES: usize = 8 * 1024 * 1024;
/// Bytes read to fill in variables, a value counted each time it is used. Bounds the time an
/// import takes, and what it holds before [`MAX_TOTAL_BYTES`] is checked.
const MAX_READ_BYTES: usize = 32 * 1024 * 1024;
/// Bytes a part of a multipart body takes besides its name and value.
const PART_FRAME_BYTES: usize = 100;
/// Variables a variable's value may go through.
const MAX_VARIABLE_DEPTH: usize = 5;

type Variables = BTreeMap<String, String>;

/// A folder's own variables before those around it, which are not copied into it.
struct Scope<'a> {
    own: Variables,
    outer: Option<&'a Scope<'a>>,
}

impl Scope<'_> {
    fn get(&self, name: &str) -> Option<&String> {
        self.own
            .get(name)
            .or_else(|| self.outer.and_then(|outer| outer.get(name)))
    }
}

pub(super) fn is_collection(doc: &Value) -> bool {
    let info = &doc["info"];
    info["schema"]
        .as_str()
        .is_some_and(|schema| schema.contains("/collection/v2"))
        || info.is_object() && doc["item"].is_array() && doc.get("paths").is_none()
}

fn string_of(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

fn enabled(entry: &Value) -> bool {
    entry["disabled"].as_bool() != Some(true)
}

fn add_variables(vars: &mut Variables, list: &Value) {
    for entry in list.as_array().into_iter().flatten().filter(|e| enabled(e)) {
        let name = entry["key"].as_str().or_else(|| entry["id"].as_str());
        if let (Some(name), value) = (name, &entry["value"])
            && !value.is_null()
            && !string_of(value).is_empty()
        {
            vars.insert(name.to_string(), string_of(value));
        }
    }
}

/// Where the path of an address starts, and the character it starts with.
#[derive(Clone, Copy)]
struct PathStart {
    at: usize,
    delimiter: char,
}

/// The address of a request.
struct Address {
    url: String,
    /// With `{name}` for each variable in its path, when there are any: a value there may be a
    /// token, as in `/bot{{token}}/send`. The server is what its variables make it, and of a
    /// path in the server variable's own value only plain words are said.
    named: Option<String>,
    /// The `:name` segments of the path that have no value.
    missing: Vec<String>,
}

/// `name` as a parameter of a path, on its own segment or in one.
fn named(name: &str) -> String {
    format!("{{{}}}", name.replace(['/', '?', '#', '{', '}'], "_"))
}

/// Whether a segment of a path is a word of a route, such as `api` or `v2.1`, and no token.
fn is_route_word(segment: &str) -> bool {
    let version = segment.strip_prefix('v').unwrap_or(segment);
    segment.len() <= 20
        && (segment
            .bytes()
            .all(|b| b.is_ascii_lowercase() || matches!(b, b'-' | b'_' | b'.'))
            || version.len() <= 4 && version.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
}

/// Add `text`, a part of the value of the variable `name`, to `out`: where it reaches into the
/// path, the name stands for each segment that is no word of a route.
fn push_value(out: &mut String, text: &str, path: PathStart, name: &str) {
    let (server, rest) = match path.at.checked_sub(out.len()) {
        Some(at) => text.split_at_checked(at).unwrap_or((text, "")),
        None => ("", text),
    };
    out.push_str(server);
    let (rest, query) = rest.split_at(rest.find(['?', '#']).unwrap_or(rest.len()));
    for (index, segment) in rest.split('/').enumerate() {
        if out.len() > MAX_FIELD_BYTES {
            return;
        }
        if index > 0 {
            out.push('/');
        }
        if is_route_word(segment) {
            out.push_str(segment);
        } else {
            out.push_str(&named(name));
        }
    }
    out.push_str(query);
}

struct Build<'a> {
    base: Option<&'a str>,
    rule: BaseRule,
    out: Parsed,
    bytes: usize,
    read: Cell<usize>,
    scripts: usize,
    files: usize,
    bad_urls: usize,
    bad_headers: usize,
    too_deep: usize,
    unknown_auth: BTreeMap<String, usize>,
}

impl Build<'_> {
    /// Count `bytes` as read.
    fn charge(&self, bytes: usize) -> Result<(), String> {
        self.read.set(self.read.get().saturating_add(bytes));
        if self.read.get() > MAX_READ_BYTES {
            return Err(format!(
                "filling in the variables of the collection takes more than {MAX_READ_BYTES} bytes"
            ));
        }
        Ok(())
    }

    /// `text` with the variables that have a value filled in.
    fn fill(&self, text: &str, vars: &Scope<'_>) -> Result<String, String> {
        let mut out = String::new();
        self.fill_into(&mut out, text, vars, 0, None)?;
        Ok(out)
    }

    fn fill_into(
        &self,
        out: &mut String,
        text: &str,
        vars: &Scope<'_>,
        depth: usize,
        path: Option<(PathStart, Option<&str>)>,
    ) -> Result<(), String> {
        let push = |out: &mut String, text: &str| match path {
            Some((path, Some(name))) => push_value(out, text, path, name),
            _ => out.push_str(text),
        };
        self.charge(text.len())?;
        let mut rest = text;
        while let Some(open) = rest.find("{{") {
            let Some(length) = rest[open + 2..].find("}}") else {
                break;
            };
            let end = open + 2 + length + 2;
            push(out, &rest[..open]);
            let name = rest[open + 2..end - 2].trim();
            match vars.get(name) {
                Some(value) if path.is_some_and(|(path, _)| out.len() >= path.at) => {
                    if let Some((path, _)) = path.filter(|(path, _)| out.len() == path.at) {
                        out.push(path.delimiter);
                    }
                    out.push_str(&named(name));
                    // What follows a value with a query is query too.
                    let mut whole = String::new();
                    self.fill_into(&mut whole, value, vars, depth + 1, None)?;
                    if whole.contains(['?', '#']) {
                        out.push('?');
                    }
                }
                Some(value) if depth < MAX_VARIABLE_DEPTH => {
                    let path = path.map(|(path, _)| (path, Some(name)));
                    self.fill_into(out, value, vars, depth + 1, path)?;
                }
                _ => out.push_str(&rest[open..end]),
            }
            rest = &rest[end..];
            if out.len() > MAX_FIELD_BYTES {
                break;
            }
        }
        push(out, rest);
        if out.len() > MAX_FIELD_BYTES {
            return Err(format!(
                "a value of the collection is longer than {MAX_FIELD_BYTES} bytes"
            ));
        }
        Ok(())
    }

    fn items(
        &mut self,
        items: &Value,
        folder: &str,
        vars: &Scope<'_>,
        auth: &Value,
        depth: usize,
    ) -> Result<(), String> {
        for item in items.as_array().into_iter().flatten() {
            self.scripts += item["event"].as_array().map_or(0, Vec::len);
            let name = item["name"].as_str().unwrap_or_default();
            // Clipped here: every item below holds it again.
            let path = || match folder {
                "" => super::clipped(name),
                _ => super::clipped(&format!("{folder}/{name}")),
            };
            let auth = if item["auth"].is_object() {
                &item["auth"]
            } else {
                auth
            };
            if item["item"].is_array() {
                if depth >= MAX_FOLDER_DEPTH {
                    self.too_deep += 1;
                    continue;
                }
                let mut scope = Scope {
                    own: Variables::new(),
                    outer: Some(vars),
                };
                add_variables(&mut scope.own, &item["variable"]);
                self.items(&item["item"], &path(), &scope, auth, depth + 1)?;
            } else if !item["request"].is_null() {
                self.request(&item["request"], path(), vars, auth)?;
            }
        }
        Ok(())
    }

    fn request(
        &mut self,
        request: &Value,
        summary: String,
        vars: &Scope<'_>,
        inherited: &Value,
    ) -> Result<(), String> {
        if self.out.endpoints.len() >= super::MAX_IMPORTED_ENDPOINTS {
            self.out.cut += 1;
            return Ok(());
        }
        let method = request["method"]
            .as_str()
            .unwrap_or("GET")
            .trim()
            .to_ascii_uppercase();
        if method.is_empty()
            || method.len() > 32
            || !method.bytes().all(|b| b.is_ascii_uppercase() || b == b'-')
        {
            self.bad_urls += 1;
            return Ok(());
        }
        let url = if request.is_string() {
            request
        } else {
            &request["url"]
        };
        let Address {
            mut url,
            named,
            missing: unresolved,
        } = self.url(url, vars)?;
        let mut headers = self.headers(&request["header"], vars)?;
        let (body, content_type) = self.body(&request["body"], vars)?;
        if let Some(content_type) = content_type {
            // A multipart body is only read by the boundary it was written with.
            if content_type.starts_with("multipart/") {
                headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-type"));
            }
            if !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            {
                headers.push(("Content-Type".into(), content_type));
            }
        }
        let auth = if request["auth"].is_object() {
            &request["auth"]
        } else {
            inherited
        };
        self.auth(auth, vars, &mut headers, &mut url)?;

        let force = match self.rule {
            BaseRule::Assumed => false,
            BaseRule::Given => super::names_no_server(&url),
            BaseRule::Forced => true,
        };
        let mut named = named.map(|named| rebased(&named, self.base, force));
        url = rebased(&url, self.base, force);
        if !url.contains("{{") {
            let Some(usable) = super::usable_url(&url) else {
                self.bad_urls += 1;
                return Ok(());
            };
            url = usable;
            named = named.map(|named| match after_scheme(&named) {
                Some(_) => named,
                None => format!("http://{named}"),
            });
        }
        self.bytes += url.len()
            + named.as_ref().map_or(0, String::len)
            + body.len()
            + headers
                .iter()
                .map(|(k, v)| k.len() + v.len())
                .sum::<usize>();
        if self.bytes > MAX_TOTAL_BYTES {
            return Err(format!(
                "the requests of the collection are more than {MAX_TOTAL_BYTES} bytes together"
            ));
        }
        let written = Written {
            method,
            path: super::path_of(&url),
            url,
            named,
            summary,
            headers,
            sample_body: body,
            unresolved,
            variables: true,
        };
        self.out.endpoints.push(written.seal());
        Ok(())
    }

    /// The address of a request, with its variables filled in.
    fn url(&self, url: &Value, vars: &Scope<'_>) -> Result<Address, String> {
        let mut missing = Vec::new();
        let text = match url.as_str().or_else(|| url["raw"].as_str()) {
            Some(raw) => raw.to_string(),
            None => {
                let joined = |value: &Value, with: &str| match value {
                    Value::Array(parts) => parts
                        .iter()
                        .map(|part| string_of(part.get("value").unwrap_or(part)))
                        .collect::<Vec<_>>()
                        .join(with),
                    other => string_of(other),
                };
                let mut text = String::new();
                if let Some(protocol) = url["protocol"].as_str() {
                    text.push_str(protocol);
                    text.push_str("://");
                }
                text.push_str(&joined(&url["host"], "."));
                if let Some(port) = url["port"].as_str() {
                    text.push(':');
                    text.push_str(port);
                }
                let path = joined(&url["path"], "/");
                if !path.is_empty() {
                    text.push('/');
                    text.push_str(path.trim_start_matches('/'));
                }
                let query: Vec<String> = url["query"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|q| enabled(q))
                    .map(|q| match q["value"].is_null() {
                        true => string_of(&q["key"]),
                        false => format!("{}={}", string_of(&q["key"]), string_of(&q["value"])),
                    })
                    .collect();
                if !query.is_empty() {
                    text.push('?');
                    text.push_str(&query.join("&"));
                }
                text
            }
        };
        let written = text.trim();
        let text = self.fill(written, vars)?;
        // The same address, but for what a variable puts after its server.
        let after = after_scheme(&text).unwrap_or(0);
        let start = text[after..]
            .char_indices()
            .find(|(_, c)| matches!(c, '/' | '?' | '#'))
            .map(|(at, delimiter)| PathStart {
                at: after + at,
                delimiter,
            });
        let mut said = String::new();
        self.fill_into(&mut said, written, vars, 0, start.map(|at| (at, None)))?;
        said.truncate(said.find(['?', '#']).unwrap_or(said.len()));
        // `:name` segments take their values from the address's own list.
        let cut = text.find(['?', '#']).unwrap_or(text.len());
        let (path, rest) = text.split_at(cut);
        let mut values = Variables::new();
        add_variables(&mut values, &url["variable"]);
        let mut segments = Vec::new();
        let mut filled = false;
        for (index, segment) in path.split('/').enumerate() {
            match segment
                .strip_prefix(':')
                .filter(|n| index > 0 && !n.is_empty())
            {
                Some(name) => match values.get(name) {
                    Some(value) => {
                        filled = true;
                        segments.push(self.fill(value, vars)?);
                    }
                    None => {
                        missing.push(format!(":{name}"));
                        segments.push(segment.to_string());
                    }
                },
                None => segments.push(segment.to_string()),
            }
        }
        if filled {
            let segments = said.split('/').enumerate().map(|(index, segment)| {
                let name = segment.strip_prefix(':').filter(|_| index > 0);
                match name.filter(|name| values.contains_key(*name)) {
                    Some(name) => Cow::Owned(named(name)),
                    None => Cow::Borrowed(segment),
                }
            });
            said = segments.collect::<Vec<_>>().join("/");
        }
        Ok(Address {
            named: (filled || said != path).then_some(said),
            url: format!("{}{rest}", segments.join("/")),
            missing,
        })
    }

    fn header(&mut self, headers: &mut Vec<(String, String)>, name: String, value: String) {
        if name.is_empty() || name.contains([':', '\r', '\n', ' ']) || value.contains(['\r', '\n'])
        {
            self.bad_headers += 1;
        } else {
            headers.push((name, value));
        }
    }

    fn headers(&mut self, list: &Value, vars: &Scope<'_>) -> Result<Vec<(String, String)>, String> {
        let mut headers = Vec::new();
        match list {
            // v2.0 may write them as one block of text.
            Value::String(block) => {
                for line in block.lines() {
                    if let Some((name, value)) = line.split_once(':')
                        && !name.trim_start().starts_with("//")
                    {
                        let value = self.fill(value.trim(), vars)?;
                        self.header(&mut headers, name.trim().to_string(), value);
                    }
                }
            }
            _ => {
                for entry in list.as_array().into_iter().flatten().filter(|e| enabled(e)) {
                    let name = self.fill(entry["key"].as_str().unwrap_or_default(), vars)?;
                    let value = self.fill(&string_of(&entry["value"]), vars)?;
                    self.header(&mut headers, name, value);
                }
            }
        }
        Ok(headers)
    }

    /// The body as text, and the content type its mode gives it.
    fn body(&mut self, body: &Value, vars: &Scope<'_>) -> Result<(String, Option<String>), String> {
        if body["disabled"].as_bool() == Some(true) {
            return Ok((String::new(), None));
        }
        let none = (String::new(), None);
        Ok(match body["mode"].as_str() {
            Some("raw") => {
                let text = self.fill(body["raw"].as_str().unwrap_or_default(), vars)?;
                if text.is_empty() {
                    return Ok(none);
                }
                let content_type = match body["options"]["raw"]["language"].as_str() {
                    Some("json") => "application/json",
                    Some("xml") => "application/xml",
                    _ if text.trim_start().starts_with(['{', '[']) => "application/json",
                    _ => "text/plain",
                };
                (text, Some(content_type.to_string()))
            }
            Some("urlencoded") => {
                let mut pairs = Vec::new();
                for entry in body["urlencoded"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|e| enabled(e))
                {
                    let name = self.fill(entry["key"].as_str().unwrap_or_default(), vars)?;
                    let value = self.fill(&string_of(&entry["value"]), vars)?;
                    pairs.push(format!("{}={}", form_encoded(&name), form_encoded(&value)));
                }
                (
                    pairs.join("&"),
                    Some("application/x-www-form-urlencoded".to_string()),
                )
            }
            Some("formdata") => {
                let mut parts = Vec::new();
                for entry in body["formdata"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|e| enabled(e))
                {
                    if entry["type"].as_str() == Some("file") {
                        self.files += 1;
                        continue;
                    }
                    self.charge(PART_FRAME_BYTES)?;
                    let name = self
                        .fill(entry["key"].as_str().unwrap_or_default(), vars)?
                        .replace('"', "%22")
                        .replace('\r', "%0D")
                        .replace('\n', "%0A");
                    parts.push((name, self.fill(&string_of(&entry["value"]), vars)?));
                }
                // Random, so that no value of the file can hold it.
                let mut random = [0_u8; 16];
                SystemRandom::new()
                    .fill(&mut random)
                    .map_err(|_| "no random bytes for a multipart boundary".to_string())?;
                let boundary = format!("----PentaForm{}", hex::encode(random));
                let mut text = String::new();
                for (name, value) in &parts {
                    text.push_str(&format!(
                        "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
                    ));
                }
                text.push_str(&format!("--{boundary}--\r\n"));
                (
                    text,
                    Some(format!("multipart/form-data; boundary={boundary}")),
                )
            }
            Some("graphql") => {
                let query =
                    self.fill(body["graphql"]["query"].as_str().unwrap_or_default(), vars)?;
                let written = self.fill(
                    body["graphql"]["variables"].as_str().unwrap_or_default(),
                    vars,
                )?;
                // What does not parse yet, an unfilled variable say, goes as written.
                let variables = serde_json::from_str::<Value>(&written).unwrap_or_else(|_| {
                    match written.trim() {
                        "" => Value::Null,
                        _ => Value::String(written.clone()),
                    }
                });
                (
                    json!({ "query": query, "variables": variables }).to_string(),
                    Some("application/json".to_string()),
                )
            }
            Some("file") => {
                self.files += 1;
                none
            }
            _ => none,
        })
    }

    fn auth(
        &mut self,
        auth: &Value,
        vars: &Scope<'_>,
        headers: &mut Vec<(String, String)>,
        url: &mut String,
    ) -> Result<(), String> {
        let Some(kind) = auth["type"].as_str() else {
            return Ok(());
        };
        // v2.1 writes a list of key and value, v2.0 an object.
        let field = |name: &str| -> Result<String, String> {
            Ok(match &auth[kind] {
                Value::Array(list) => {
                    // Read again for every request that inherits it.
                    self.charge(list.len())?;
                    list.iter()
                        .find(|e| e["key"].as_str() == Some(name))
                        .map(|e| string_of(&e["value"]))
                        .unwrap_or_default()
                }
                object => string_of(&object[name]),
            })
        };
        let filled = |name: &str| self.fill(&field(name)?, vars);
        let authorization = match kind {
            "noauth" => return Ok(()),
            "bearer" => format!("Bearer {}", filled("token")?),
            "oauth2" if !field("accessToken")?.is_empty() => {
                format!("Bearer {}", filled("accessToken")?)
            }
            "basic" => {
                let pair = format!("{}:{}", filled("username")?, filled("password")?);
                if pair.contains("{{") {
                    // Encoded, the variable would no longer be seen.
                    format!("Basic {pair}")
                } else {
                    let encoded = base64::engine::general_purpose::STANDARD.encode(pair);
                    format!("Basic {encoded}")
                }
            }
            "apikey" => {
                let (key, value) = (filled("key")?, filled("value")?);
                if filled("in")? == "query" {
                    let separator = if url.contains('?') { '&' } else { '?' };
                    let fragment = url.find('#').map(|at| url.split_off(at));
                    url.push(separator);
                    url.push_str(&format!(
                        "{}={}",
                        query_encoded(&key),
                        query_encoded(&value)
                    ));
                    url.push_str(fragment.as_deref().unwrap_or_default());
                } else {
                    self.header(headers, key, value);
                }
                return Ok(());
            }
            other => {
                *self.unknown_auth.entry(super::clipped(other)).or_default() += 1;
                return Ok(());
            }
        };
        if !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        {
            self.header(headers, "Authorization".into(), authorization);
        }
        Ok(())
    }
}

/// Percent-encoded as a form writes it, with `{{name}}` left to be seen.
fn form_encoded(text: &str) -> String {
    url::form_urlencoded::byte_serialize(text.as_bytes())
        .collect::<String>()
        .replace("%7B%7B", "{{")
        .replace("%7D%7D", "}}")
}

fn query_encoded(text: &str) -> String {
    form_encoded(text)
}

pub(super) fn parse(doc: &Value, base: Option<&str>, rule: BaseRule) -> Result<Parsed, String> {
    let mut vars = Scope {
        own: Variables::new(),
        outer: None,
    };
    add_variables(&mut vars.own, &doc["variable"]);
    let mut build = Build {
        base,
        rule,
        out: Parsed::new(SpecKind::Postman),
        bytes: 0,
        read: Cell::new(0),
        scripts: doc["event"].as_array().map_or(0, Vec::len),
        files: 0,
        bad_urls: 0,
        bad_headers: 0,
        too_deep: 0,
        unknown_auth: BTreeMap::new(),
    };
    build.items(&doc["item"], "", &vars, &doc["auth"], 0)?;
    let mut notes = Vec::new();
    for (count, note) in [
        (
            build.scripts,
            ImportNote::ScriptsNotRun {
                count: build.scripts,
            },
        ),
        (build.files, ImportNote::FilesNotRead { count: build.files }),
        (
            build.bad_urls,
            ImportNote::RequestsLeftOut {
                count: build.bad_urls,
            },
        ),
        (
            build.bad_headers,
            ImportNote::HeadersLeftOut {
                count: build.bad_headers,
            },
        ),
        (
            build.too_deep,
            ImportNote::FoldersLeftOut {
                count: build.too_deep,
            },
        ),
    ] {
        if count > 0 {
            notes.push(note);
        }
    }
    let kinds = build.unknown_auth.len();
    notes.extend(
        build
            .unknown_auth
            .into_iter()
            .take(super::MAX_BAD_LINES_NAMED)
            .map(|(name, count)| ImportNote::UnknownAuth { name, count }),
    );
    if kinds > super::MAX_BAD_LINES_NAMED {
        notes.push(ImportNote::MoreNotes {
            count: kinds - super::MAX_BAD_LINES_NAMED,
        });
    }
    build.out.notes = notes;
    Ok(build.out)
}
