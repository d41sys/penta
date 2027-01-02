//! What makes two requests the same endpoint: scheme, host, port, method, path template and,
//! for GraphQL and JSON-RPC, the operation. Parameter names are shown and never compared.
//!
//! What re-keying under later rules can do: rules that fold more can be applied by linking old
//! subjects to new ones. Rules that fold less cannot: `first_path` is not kept for a folded
//! path and tries are never moved. Base exchanges give such a path back only while History has
//! them, and the old tries stay on the merged subject. Links to routes are followed one hop, so
//! whoever links a route onward must resolve the chain.

use std::borrow::Cow;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::path_fold::{Segment, render_path};
use crate::store::{TrafficRecord, TrafficScheme};
use crate::text_enum::text_enum;

/// The version of [`EndpointKey::canonical`], stored with each subject beside its parts. See the
/// module's note on what re-keying can do.
pub const KEY_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    #[must_use]
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }

    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        if text.eq_ignore_ascii_case("http") || text.eq_ignore_ascii_case("ws") {
            Some(Self::Http)
        } else if text.eq_ignore_ascii_case("https") || text.eq_ignore_ascii_case("wss") {
            Some(Self::Https)
        } else {
            None
        }
    }
}

/// The server an endpoint is on, the host in lower case and without a last dot.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Server {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
}

impl Server {
    /// The server of an `http` or `https` URL.
    #[must_use]
    pub fn of(url: &str) -> Option<Self> {
        let url = Url::parse(url).ok()?;
        let scheme = Scheme::parse(url.scheme())?;
        let host = url.host_str()?.trim_end_matches('.').to_ascii_lowercase();
        (!host.is_empty()).then(|| Self {
            scheme,
            host,
            port: url.port().unwrap_or_else(|| scheme.default_port()),
        })
    }

    /// The server of an exchange by the columns History keeps of it: the one notion of which
    /// server an exchange is with.
    pub(crate) fn of_stored(scheme: &str, host: &str) -> Option<Self> {
        Self::of(&format!("{}://{host}", stored_scheme(scheme, host)))
    }

    /// `host`, with the port when it is not the scheme's own.
    #[must_use]
    pub fn authority(&self) -> Cow<'_, str> {
        if self.port == self.scheme.default_port() {
            Cow::Borrowed(&self.host)
        } else {
            Cow::Owned(format!("{}:{}", self.host, self.port))
        }
    }
}

impl std::fmt::Display for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}://{}", self.scheme.as_str(), self.authority())
    }
}

/// Which operation of a GraphQL or JSON-RPC endpoint. A client's own name for it is no part.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Operation(String);

/// Longest operation key kept as it is; a longer one is kept as its hash.
const MAX_OPERATION_BYTES: usize = 200;

impl Operation {
    /// A GraphQL operation: its type and the set of its root fields.
    #[must_use]
    pub fn graphql<'a>(kind: &str, root_fields: impl IntoIterator<Item = &'a str>) -> Self {
        let mut fields: Vec<&str> = root_fields.into_iter().collect();
        fields.sort_unstable();
        fields.dedup();
        Self::bounded(format!("{kind}:{}", fields.join(",")))
    }

    /// A persisted query sent without its document.
    #[must_use]
    pub fn persisted(sha256: &str) -> Self {
        Self::bounded(format!("persisted:{}", sha256.to_ascii_lowercase()))
    }

    /// The `method` of a JSON-RPC request; `None` when it does not read as a method name.
    #[must_use]
    pub fn json_rpc(method: &str) -> Option<Self> {
        (!method.is_empty()
            && method.len() <= 128
            && method
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'-')))
        .then(|| Self(format!("rpc:{method}")))
    }

    fn bounded(key: String) -> Self {
        if key.len() <= MAX_OPERATION_BYTES {
            Self(key)
        } else {
            Self(format!("blake3:{}", blake3::hash(key.as_bytes()).to_hex()))
        }
    }

    pub(crate) fn from_stored(key: String) -> Self {
        Self(key)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

text_enum! {
    /// Where a declared route came from.
    SourceKind {
        OpenApi = "openapi",
        GraphqlSchema = "graphql",
        SourceCode = "source_code",
        Postman = "postman",
        Wsdl = "wsdl",
        UrlList = "url_list",
    }
}

/// The document a route without a server came from. Such a route is joined with nothing until a
/// person ties it to a server.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RouteSource {
    pub kind: SourceKind,
    /// A digest of the document: the same file read twice declares the same routes.
    pub document: String,
}

text_enum! {
    /// How a path template is known.
    RouteRule {
        /// A specification or source code names the route.
        Declared = "declared",
        /// Folded from requests: only numbers, UUIDs and token shapes are parameters.
        Inferred = "inferred",
    }
}

/// What a subject is found by: a hash of its kind and canonical key, the same in every
/// workspace.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubjectId(pub(crate) String);

impl SubjectId {
    #[must_use]
    pub fn of(kind: &str, canonical_key: &str) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(kind.as_bytes());
        hasher.update(&[0]);
        hasher.update(canonical_key.as_bytes());
        Self(hasher.finalize().to_hex()[..32].to_string())
    }

    #[must_use]
    pub fn from_stored(id: String) -> Self {
        Self(id)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for SubjectId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl serde::Serialize for SubjectId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

/// One operation on a server. Two are equal when their canonical keys are.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointKey {
    pub(crate) server: Option<Server>,
    pub(crate) method: String,
    /// As shown: `/users/{userId}`.
    pub(crate) template: String,
    /// As compared: `/users/{}`.
    pub(crate) shape: String,
    pub(crate) operation: Option<Operation>,
    /// Not written out: the endpoint of a request has none.
    #[serde(skip)]
    pub(crate) source: Option<RouteSource>,
    /// The path as it was first sent, kept to work keys out again, and only when nothing of it
    /// was folded or cut. Never compared.
    pub(crate) first_path: Option<String>,
}

impl PartialEq for EndpointKey {
    fn eq(&self, other: &Self) -> bool {
        self.server == other.server
            && self.method == other.method
            && self.shape == other.shape
            && self.operation == other.operation
            && self.source == other.source
    }
}

impl Eq for EndpointKey {}

impl EndpointKey {
    /// The endpoint a request to `url` with `method`, as sent on the wire, is for. `None` when
    /// `url` is not an `http` or `https` URL.
    #[must_use]
    pub fn observed(method: &str, url: &str) -> Option<Self> {
        let server = Server::of(url)?;
        let rest = url.split_once("://")?.1;
        let path = rest.find('/').map_or("/", |at| &rest[at..]);
        // Matrix parameters such as `;jsessionid=` are a session's, never the endpoint's.
        let segments: Vec<Segment> = path_segments(path)
            .map(|raw| Segment::classify(&normalize_segment(without_matrix(raw))))
            .collect();
        let unfolded = path.split(['?', '#']).next().unwrap_or_default();
        let first_path = (!unfolded.contains(';')
            && segments.iter().all(|segment| segment.literal().is_some()))
        .then(|| unfolded.to_string());
        let shape = join(
            segments
                .iter()
                .map(|segment| segment.literal().unwrap_or("{}")),
        );
        Some(Self {
            server: Some(server),
            method: method.trim().to_ascii_uppercase(),
            template: render_path(&segments).template,
            shape,
            operation: None,
            source: None,
            first_path,
        })
    }

    /// The endpoint of a recorded exchange, without its operation.
    #[must_use]
    pub fn of_record(record: &TrafficRecord) -> Option<Self> {
        let scheme = match record.scheme {
            TrafficScheme::Http => "http",
            TrafficScheme::Https => "https",
            TrafficScheme::Unknown => "",
        };
        Self::of_stored(&record.method, scheme, &record.host, &record.path)
    }

    /// The endpoint of an exchange by the columns History keeps of it.
    pub(crate) fn of_stored(method: &str, scheme: &str, host: &str, path: &str) -> Option<Self> {
        let slash = if path.starts_with('/') { "" } else { "/" };
        let scheme = stored_scheme(scheme, host);
        Self::observed(method, &format!("{scheme}://{host}{slash}{path}"))
    }

    /// The route `path` that a specification or source code declares, with `{name}`, `:name`,
    /// `<name>`, `[name]` or `*` for its parameters. `path` includes the server's base path. A
    /// server that was filled in because the document named none is no server: give `None`.
    #[must_use]
    pub fn declared(method: &str, server: Option<Server>, path: &str, source: RouteSource) -> Self {
        let parts: Vec<(Cow<'_, str>, Cow<'_, str>)> =
            path_segments(path).map(declared_segment).collect();
        Self {
            method: method.trim().to_ascii_uppercase(),
            template: join(parts.iter().map(|(shown, _)| shown.as_ref())),
            shape: join(parts.iter().map(|(_, shape)| shape.as_ref())),
            operation: None,
            source: server.is_none().then_some(source),
            server,
            first_path: None,
        }
    }

    #[must_use]
    pub fn with_operation(mut self, operation: Option<Operation>) -> Self {
        self.operation = operation;
        self
    }

    #[must_use]
    pub fn server(&self) -> Option<&Server> {
        self.server.as_ref()
    }

    #[must_use]
    pub fn method(&self) -> &str {
        &self.method
    }

    #[must_use]
    pub fn template(&self) -> &str {
        &self.template
    }

    #[must_use]
    pub fn operation(&self) -> Option<&Operation> {
        self.operation.as_ref()
    }

    #[must_use]
    pub fn source(&self) -> Option<&RouteSource> {
        self.source.as_ref()
    }

    /// The key as text. Fields are separated by a line break, which none of them holds.
    #[must_use]
    pub fn canonical(&self) -> String {
        let mut key = match &self.server {
            Some(server) => server.to_string(),
            None => String::new(),
        };
        let _ = write!(
            key,
            "\n{}\n{}\n{}",
            self.method,
            self.shape,
            self.operation.as_ref().map_or("", Operation::as_str)
        );
        if let Some(source) = &self.source {
            let _ = write!(key, "\n{}\n{}", source.kind, source.document);
        }
        key
    }

    #[must_use]
    pub fn id(&self) -> SubjectId {
        SubjectId::of("endpoint", &self.canonical())
    }

    /// Whether the declared route `self` stands for `concrete` too: the same server, method and
    /// operation, and each of its segments the same text or a parameter. `me`, `self` and
    /// `current` are never taken for a parameter's value.
    #[must_use]
    pub fn covers(&self, concrete: &Self) -> bool {
        if self.server.is_none()
            || self.server != concrete.server
            || self.method != concrete.method
            || self.operation != concrete.operation
            || self.shape == concrete.shape
        {
            return false;
        }
        let (mut route, mut seen) = (self.shape.split('/'), concrete.shape.split('/'));
        loop {
            match (route.next(), seen.next()) {
                (None, None) => return true,
                (Some(route), Some(seen)) if segment_covers(route, seen) => {}
                _ => return false,
            }
        }
    }

    /// Compare two routes that cover the same request: fixed text wins over a parameter, from
    /// the left.
    #[must_use]
    pub fn specificity(&self) -> Vec<u8> {
        self.shape
            .split('/')
            .map(|segment| match segment {
                "{}" => 0,
                partial if partial.contains("{}") => 1,
                _ => 2,
            })
            .collect()
    }
}

/// `GET https://a.test/users/{id}  query:user`, as a person reads an endpoint.
impl std::fmt::Display for EndpointKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ", self.method)?;
        match &self.server {
            Some(server) => write!(f, "{server}")?,
            None => f.write_str("(no server named)")?,
        }
        f.write_str(&self.template)?;
        match &self.operation {
            Some(operation) => write!(f, "  {}", operation.as_str()),
            None => Ok(()),
        }
    }
}

fn segment_covers(route: &str, seen: &str) -> bool {
    if route == seen {
        return true;
    }
    if seen.is_empty()
        || ["me", "self", "current"]
            .iter()
            .any(|alias| seen.eq_ignore_ascii_case(alias))
    {
        return false;
    }
    match route.split_once("{}") {
        Some(("", "")) => true,
        Some((before, after)) => {
            seen.len() > before.len() + after.len()
                && seen.starts_with(before)
                && seen.ends_with(after)
        }
        None => false,
    }
}

/// The scheme of a recorded exchange, which may have none.
fn stored_scheme<'a>(scheme: &'a str, host: &str) -> &'a str {
    match scheme {
        "http" | "https" => scheme,
        _ if host.ends_with(":443") => "https",
        _ => "http",
    }
}

/// `segment` without its matrix parameters. A template expression such as `{;id}` is not one.
fn without_matrix(segment: &str) -> &str {
    if segment.starts_with('{') {
        return segment;
    }
    segment.split(';').next().unwrap_or_default()
}

/// The segments of a path without its query, empty ones kept: `/a`, `/a/` and `//a` are three.
fn path_segments(path: &str) -> impl Iterator<Item = &str> {
    let path = path.split(['?', '#']).next().unwrap_or_default();
    path.strip_prefix('/').unwrap_or(path).split('/')
}

fn join<'a>(segments: impl Iterator<Item = &'a str>) -> String {
    let mut path = String::new();
    for segment in segments {
        path.push('/');
        path.push_str(segment);
    }
    path
}

/// A declared segment as shown and as compared.
fn declared_segment(raw: &str) -> (Cow<'_, str>, Cow<'_, str>) {
    let whole = |name: &str| (Cow::Owned(format!("{{{name}}}")), Cow::Borrowed("{}"));
    if let Some(name) = raw.strip_prefix(':') {
        return whole(name);
    }
    for (open, close) in [('<', '>'), ('[', ']')] {
        if let Some(name) = raw.strip_prefix(open).and_then(|r| r.strip_suffix(close)) {
            return whole(name);
        }
    }
    if raw.starts_with('*') {
        return (Cow::Borrowed(raw), Cow::Borrowed("{}"));
    }
    let raw = without_matrix(raw);
    if !raw.contains('{') {
        let literal = normalize_segment(raw);
        return (literal.clone(), literal);
    }
    let mut shape = String::new();
    let mut rest = raw;
    while let Some((before, after)) = rest.split_once('{') {
        let Some((_, after)) = after.split_once('}') else {
            break;
        };
        shape.push_str(&normalize_segment(before));
        shape.push_str("{}");
        rest = after;
    }
    shape.push_str(&normalize_segment(rest));
    (Cow::Borrowed(raw), Cow::Owned(shape))
}

/// One spelling for a segment: unreserved characters decoded, every other escape with upper-case
/// hex, so `%2F` stays an escape, and what may not stand in a path escaped.
fn normalize_segment(raw: &str) -> Cow<'_, str> {
    let plain = |b: u8| b > 0x20 && b < 0x7f && !b"%\"<>\\^`{|}".contains(&b);
    if raw.bytes().all(plain) {
        return Cow::Borrowed(raw);
    }
    let hex = |b: u8| char::from(b).to_digit(16);
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        let escaped = (byte == b'%')
            .then(|| Some(hex(*bytes.get(at + 1)?)? * 16 + hex(*bytes.get(at + 2)?)?))
            .flatten()
            .and_then(|value| u8::try_from(value).ok());
        if let Some(value) = escaped {
            at += 3;
            if value.is_ascii_alphanumeric() || matches!(value, b'-' | b'.' | b'_' | b'~') {
                out.push(char::from(value));
            } else {
                let _ = write!(out, "%{value:02X}");
            }
            continue;
        }
        at += 1;
        if plain(byte) || byte == b'%' {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(method: &str, url: &str) -> Option<EndpointKey> {
        EndpointKey::observed(method, url)
    }

    fn spec(server: Option<&str>, path: &str, document: &str) -> EndpointKey {
        let source = RouteSource {
            kind: SourceKind::OpenApi,
            document: document.into(),
        };
        EndpointKey::declared("GET", server.and_then(Server::of), path, source)
    }

    const A: &str = "https://a.test";

    #[test]
    fn pairs_that_are_one_endpoint() {
        let same = [
            ("https://a.test/users/7", "https://A.test.:443/users/8?x=1"),
            ("http://a.test/x", "http://a.test:80/x"),
            ("https://a.test/%c3%a9", "https://a.test/%C3%A9"),
            ("https://a.test/é", "https://a.test/%c3%a9"),
            ("https://a.test/%61dmin/%7e", "https://a.test/admin/~"),
            (
                "https://a.test/o/7",
                "https://a.test/o/0b5e1c4a-1111-4222-8333-123456789abc",
            ),
        ];
        for (left, right) in same {
            assert!(seen("GET", left).is_some(), "{left}");
            assert_eq!(seen("get", left), seen("GET", right), "{left} {right}");
        }
        assert_eq!(
            spec(Some(A), "/users/{userId}", "1"),
            spec(Some(A), "/users/:id", "2")
        );
        assert_eq!(
            Some(spec(Some(A), "/users/{userId}", "1")),
            seen("GET", "https://a.test/users/7")
        );
    }

    #[test]
    fn pairs_that_are_two_endpoints() {
        let differ = [
            ("https://a.test/x", "http://a.test/x"),
            ("https://a.test/x", "https://staging.a.test/x"),
            ("https://a.test/x", "https://a.test:8443/x"),
            ("https://a.test/x", "https://a.test/X"),
            ("https://a.test/a", "https://a.test/a/"),
            ("https://a.test/a", "https://a.test//a"),
            ("https://a.test/a%2Fb", "https://a.test/a/b"),
            ("https://a.test/users/alice", "https://a.test/users/bob"),
            ("https://a.test/users/me", "https://a.test/users/7"),
        ];
        for (left, right) in differ {
            assert_ne!(seen("GET", left), seen("GET", right), "{left} {right}");
        }
        assert_ne!(
            seen("GET", "https://a.test/x"),
            seen("DELETE", "https://a.test/x")
        );
        let query = |field| {
            seen("POST", "https://a.test/graphql")
                .map(|key| key.with_operation(Some(Operation::graphql("query", [field]))))
        };
        assert_ne!(query("deleteUser"), query("me"));
        // A document without a server is joined with nothing, not even the next one.
        assert_ne!(
            spec(None, "/users/{id}", "1"),
            spec(None, "/users/{id}", "2")
        );
        assert_eq!(
            spec(None, "/users/{id}", "1"),
            spec(None, "/users/{name}", "1")
        );
        assert_ne!(
            Some(spec(None, "/users/{id}", "1")),
            seen("GET", "https://a.test/users/7")
        );
    }

    #[test]
    fn a_declared_route_covers_names_but_not_fixed_text_or_self() {
        let route = spec(Some(A), "/users/{name}", "1");
        let covers = |url| seen("GET", url).is_some_and(|concrete| route.covers(&concrete));
        assert!(covers("https://a.test/users/alice"));
        assert!(!covers("https://a.test/users/me"));
        assert!(!covers("https://a.test/users/alice/orders"));
        assert!(!covers("https://b.test/users/alice"));
        assert!(!covers("https://a.test/users/"));
        assert!(!spec(None, "/users/{name}", "1").covers(&spec(None, "/users/alice", "1")));
        let export = spec(Some(A), "/users/export", "1");
        assert!(export.specificity() > route.specificity());
        let file = spec(Some(A), "/files/{n}.json", "1");
        assert!(seen("GET", "https://a.test/files/a.json").is_some_and(|c| file.covers(&c)));
        assert!(seen("GET", "https://a.test/files/a.xml").is_some_and(|c| !file.covers(&c)));
    }

    #[test]
    fn values_that_are_tokens_are_not_kept_in_a_key() {
        let key = seen(
            "GET",
            "https://a.test/u/bob%40corp.example/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJl",
        );
        assert!(
            key.is_some_and(|k| !k.canonical().contains("corp") && !k.canonical().contains("eyJ"))
        );
    }

    #[test]
    fn a_session_in_a_matrix_parameter_is_no_part_of_a_key() {
        let Some(key) = seen(
            "GET",
            "https://a.test/shop;jsessionid=0A1B2C3D4E5F6A7B8C9D/cart;v=1",
        ) else {
            panic!("no key");
        };
        assert_eq!(key.template(), "/shop/cart");
        assert!(!key.canonical().contains("0A1B"));
        assert_eq!(Some(key), seen("GET", "https://a.test/shop/cart"));
        assert_eq!(
            spec(Some(A), "/shop;x=1/cart", "1"),
            spec(Some(A), "/shop/cart", "1")
        );
    }

    /// Kept beside the key to work it out again, never a value that was folded or cut.
    #[test]
    fn the_path_as_sent_is_kept_only_when_nothing_of_it_was_folded_or_cut() {
        let kept = |url| seen("GET", url).and_then(|key| key.first_path);
        assert_eq!(
            kept("https://a.test/%61dmin/users?x=1").as_deref(),
            Some("/%61dmin/users")
        );
        assert_eq!(kept("https://a.test/users/7"), None);
        assert_eq!(kept("https://a.test/a;jsessionid=1"), None);
    }
}
