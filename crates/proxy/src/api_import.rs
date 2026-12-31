//! OpenAPI 3.x / Swagger 2.0 (JSON & YAML) & GraphQL Introspection Endpoint Importer.
//!
//! Parses API schemas into structured endpoints, synthesizes sample request bodies and
//! GraphQL operation templates, seeds Repeater requests, and persists origin + endpoint
//! nodes/edges into Penta's Asset Graph.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

mod postman;
mod seed;
mod wsdl;

use seed::Written;
pub use seed::{ImportedApiEndpoint, defuse_handles};

use domain::{AssetKind, AssetNode, EndpointKey, RouteSource, Server, SourceKind, WorkspaceStore};
use domain::{ImportLimits, open_import_file, sanitize_re_text};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use url::Url;

use policy::ScopePolicy;
use std::io::Read as _;
use std::path::Path;

use crate::active::after_scheme;
use crate::traffic_schema::request_subjects;

/// Largest description of an API that is read.
pub const MAX_SPEC_BYTES: usize = 4 * 1024 * 1024;
const MAX_IMPORTED_ENDPOINTS: usize = 2000;
const MAX_GQL_NAME_LEN: usize = 128;
const MAX_SCHEMA_SYNTH_DEPTH: usize = 8;
const MAX_SCHEMA_OBJECT_PROPERTIES: usize = 64;
const MAX_GQL_ARGS_PER_FIELD: usize = 32;
const MAX_GQL_OPTIONAL_ARGS_FALLBACK: usize = 4;
const MAX_GQL_SELECTION_FIELDS: usize = 6;
const MAX_YAML_ALIASES: usize = 64;
const MAX_YAML_DEPTH: usize = 64;
const MAX_YAML_NODES: usize = 200_000;

/// Maximum number of Repeater seed requests emitted from a single API specification.
pub const MAX_REPEATER_SEEDS: usize = 256;

/// Something of a file that an import left out or could not read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ImportNote {
    /// Requests that named a vault secret: the handle is broken apart.
    HandlesDefused {
        count: usize,
    },
    ScriptsNotRun {
        count: usize,
    },
    FilesNotRead {
        count: usize,
    },
    RequestsLeftOut {
        count: usize,
    },
    HeadersLeftOut {
        count: usize,
    },
    FoldersLeftOut {
        count: usize,
    },
    UnknownAuth {
        name: String,
        count: usize,
    },
    BadLines {
        count: usize,
        lines: String,
    },
    NotFetched {
        location: String,
    },
    Undefined {
        name: String,
    },
    BodiesCut,
    TooMuchWork,
    OtherPorts {
        count: usize,
    },
    NoAddress {
        count: usize,
    },
    /// Notes of one kind past those named.
    MoreNotes {
        count: usize,
    },
}

impl ImportNote {
    /// Control and bidirectional characters taken out of what the file wrote.
    fn clean(&mut self) {
        if let Self::UnknownAuth { name: text, .. }
        | Self::Undefined { name: text }
        | Self::NotFetched { location: text } = self
        {
            *text = sanitize_re_text(text);
        }
    }
}

impl fmt::Display for ImportNote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let one_or = |count: &usize, one: &'static str, many: &'static str| {
            if *count == 1 { one } else { many }
        };
        match self {
            Self::HandlesDefused { count } => write!(
                f,
                "{count} {} a vault secret; the handle is broken apart, so nothing fills it in",
                one_or(count, "request names", "requests name")
            ),
            Self::ScriptsNotRun { count } => write!(
                f,
                "{count} {} in the collection {} not run",
                one_or(count, "script", "scripts"),
                one_or(count, "was", "were")
            ),
            Self::FilesNotRead { count } => write!(
                f,
                "{count} {} named by a body {} not read or sent",
                one_or(count, "file", "files"),
                one_or(count, "was", "were")
            ),
            Self::RequestsLeftOut { count } => write!(
                f,
                "{count} {} without a usable method or http(s) address {} left out",
                one_or(count, "request", "requests"),
                one_or(count, "was", "were")
            ),
            Self::HeadersLeftOut { count } => write!(
                f,
                "{count} {} that would break a request {} left out",
                one_or(count, "header", "headers"),
                one_or(count, "was", "were")
            ),
            Self::FoldersLeftOut { count } => write!(
                f,
                "{count} {} nested too deeply {} left out",
                one_or(count, "folder", "folders"),
                one_or(count, "was", "were")
            ),
            Self::UnknownAuth { name, count } => write!(
                f,
                "{count} {} `{name}` authorization, which is not applied",
                one_or(count, "request uses", "requests use")
            ),
            Self::BadLines { count, lines } => write!(
                f,
                "{count} {} not a URL, or a method and a URL: {} {lines}",
                one_or(count, "line is", "lines are"),
                one_or(count, "line", "lines")
            ),
            Self::NotFetched { location } => {
                write!(
                    f,
                    "`{location}` is imported by the WSDL and was not fetched"
                )
            }
            Self::Undefined { name } => write!(
                f,
                "`{name}` is not defined in the file, so its place in the body is empty"
            ),
            Self::BodiesCut => write!(
                f,
                "some bodies are cut short: they are too large or nest too deeply"
            ),
            Self::TooMuchWork => write!(
                f,
                "the file takes more work than one import does: some requests or parts of bodies are missing"
            ),
            Self::OtherPorts { count } => write!(
                f,
                "{count} {} not SOAP {} left out",
                one_or(count, "port that is", "ports that are"),
                one_or(count, "was", "were")
            ),
            Self::NoAddress { count } => write!(
                f,
                "{count} {} no http(s) service address: give a base URL",
                one_or(count, "operation has", "operations have")
            ),
            Self::MoreNotes { count } => write!(
                f,
                "{count} more {} not named",
                one_or(count, "note of this kind is", "notes of this kind are")
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiImportResult {
    pub schema_kind: String,
    pub base_url: String,
    pub endpoints: Vec<ImportedApiEndpoint>,
    pub nodes_added: usize,
    /// Requests of the file past the limit of one import.
    pub cut: usize,
    /// What of the file was left out or could not be read.
    pub notes: Vec<ImportNote>,
}

/// Ready-to-replay HTTP request seed made from an API description.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepeaterSeedRequest {
    pub name: String,
    pub method: String,
    pub url: String,
    /// The address as it may be said (see [`ImportedApiEndpoint::shown`]).
    pub shown: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    /// Variables without a value: not to be sent while there are any.
    pub unresolved: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecSeeds {
    pub seeds: Vec<RepeaterSeedRequest>,
    /// Requests of the file past [`MAX_REPEATER_SEEDS`].
    pub cut: usize,
    pub notes: Vec<ImportNote>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpecKind {
    OpenApi,
    Graphql,
    Postman,
    Wsdl,
    UrlList,
}

impl SpecKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::OpenApi => "openapi",
            Self::Graphql => "graphql",
            Self::Postman => "postman",
            Self::Wsdl => "wsdl",
            Self::UrlList => "url_list",
        }
    }

    const fn source(self) -> SourceKind {
        match self {
            Self::OpenApi => SourceKind::OpenApi,
            Self::Graphql => SourceKind::GraphqlSchema,
            Self::Postman => SourceKind::Postman,
            Self::Wsdl => SourceKind::Wsdl,
            Self::UrlList => SourceKind::UrlList,
        }
    }
}

/// What a file describes, before anything is done with it.
struct Parsed {
    kind: SpecKind,
    endpoints: Vec<ImportedApiEndpoint>,
    cut: usize,
    notes: Vec<ImportNote>,
    /// The one server an OpenAPI or GraphQL document is for.
    base: Option<(Url, String)>,
    /// The document as a value, when it is JSON or YAML of those two kinds.
    document: Value,
}

impl Parsed {
    const fn new(kind: SpecKind) -> Self {
        Self {
            kind,
            endpoints: Vec::new(),
            cut: 0,
            notes: Vec::new(),
            base: None,
            document: Value::Null,
        }
    }
}

/// What the base address of an import is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BaseRule {
    /// Nobody gave it: only for a path that stands alone. A server that is a variable without a
    /// value stays one, so that nothing is sent to an address no person named.
    Assumed,
    /// A person gave it for what the file names no server for, such a variable among it.
    Given,
    /// It takes the place of the servers the file names.
    Forced,
}

/// Read an OpenAPI or Swagger document, a GraphQL introspection result, a Postman collection, a
/// WSDL 1.1 document or a list of URLs. `default_base` serves what names no server; `rule` says
/// what else it is for. Every import goes through here,
/// so here is where what a file wrote is made safe to show and to send.
fn parse_spec(raw: &str, default_base: &str, rule: BaseRule) -> Result<Parsed, String> {
    let mut parsed = read_spec(raw, default_base, rule).map_err(|why| sanitize_re_text(&why))?;
    let count = parsed.endpoints.iter().filter(|e| e.defused.any()).count();
    if count > 0 {
        parsed.notes.push(ImportNote::HandlesDefused { count });
    }
    for note in &mut parsed.notes {
        note.clean();
    }
    Ok(parsed)
}

fn read_spec(raw: &str, default_base: &str, rule: BaseRule) -> Result<Parsed, String> {
    if raw.len() > MAX_SPEC_BYTES {
        return Err(format!(
            "API schema size ({} bytes) exceeds maximum of {MAX_SPEC_BYTES} bytes",
            raw.len()
        ));
    }
    let text = raw.trim_start_matches('\u{feff}');
    let base = Some(default_base.trim()).filter(|b| !b.is_empty());
    let force = rule == BaseRule::Forced;
    if text.trim_start().starts_with('<') {
        return wsdl::parse(text, base, force);
    }
    if is_url_list(text) {
        return Ok(url_list(text, base, force));
    }
    let val = parse_api_spec_value(text)?;
    if postman::is_collection(&val) {
        return postman::parse(&val, base, rule);
    }
    let (kind, parsed_base, clean_base, endpoints) =
        extract_endpoints_from_spec(&val, default_base, force)?;
    Ok(Parsed {
        endpoints,
        base: Some((parsed_base, clean_base)),
        document: val,
        ..Parsed::new(kind)
    })
}

/// What a request made from an OpenAPI or GraphQL document is sent with.
fn json_headers(body: &str) -> Vec<(String, String)> {
    let mut headers = vec![("Accept".to_string(), "application/json".to_string())];
    if !body.is_empty() {
        headers.push(("Content-Type".to_string(), "application/json".to_string()));
    }
    headers
}

/// The first line of a list of URLs: an address, or a method and an address.
fn is_url_list(text: &str) -> bool {
    let Some(line) = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
    else {
        return false;
    };
    let words: Vec<&str> = line.split_whitespace().take(3).collect();
    let address = |word: &str| {
        word.starts_with("http://") || word.starts_with("https://") || word.starts_with('/')
    };
    match words.as_slice() {
        [url] => address(url),
        [method, url] => is_method(method) && address(url),
        _ => false,
    }
}

fn is_method(word: &str) -> bool {
    [
        "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE",
    ]
    .iter()
    .any(|method| word.eq_ignore_ascii_case(method))
}

/// Bad lines a note names before it only counts them.
const MAX_BAD_LINES_NAMED: usize = 10;

fn url_list(text: &str, base: Option<&str>, force: bool) -> Parsed {
    let mut out = Parsed::new(SpecKind::UrlList);
    let mut bad = Vec::new();
    let mut bad_count = 0;
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().take(3).collect();
        let request = match words.as_slice() {
            [url] => Some(("GET".to_string(), *url)),
            [method, url] if is_method(method) => Some((method.to_ascii_uppercase(), *url)),
            _ => None,
        };
        let request = request
            .and_then(|(method, url)| Some((method, usable_url(&rebased(url, base, force))?)));
        let Some((method, url)) = request else {
            bad_count += 1;
            if bad.len() < MAX_BAD_LINES_NAMED {
                bad.push((number + 1).to_string());
            }
            continue;
        };
        if out.endpoints.len() >= MAX_IMPORTED_ENDPOINTS {
            out.cut += 1;
            continue;
        }
        let written = Written {
            method,
            path: path_of(&url),
            url,
            named: None,
            summary: String::new(),
            sample_body: String::new(),
            headers: vec![("Accept".to_string(), "*/*".to_string())],
            unresolved: Vec::new(),
            variables: false,
        };
        out.endpoints.push(written.seal());
    }
    if bad_count > 0 {
        let more = if bad_count > bad.len() { ", …" } else { "" };
        out.notes.push(ImportNote::BadLines {
            count: bad_count,
            lines: format!("{}{more}", bad.join(", ")),
        });
    }
    out
}

/// `url` for a `base` the person gave: a path is put under it; with `force` the scheme and host
/// written, a variable included, give way to it.
fn rebased(url: &str, base: Option<&str>, force: bool) -> String {
    let Some(base) = base else {
        return url.to_string();
    };
    if !force && !(url.is_empty() || url.starts_with('/')) {
        return url.to_string();
    }
    let rest = if url.starts_with('/') {
        url
    } else {
        let after = after_scheme(url).unwrap_or(0);
        url[after..]
            .find(['/', '?', '#'])
            .map_or("", |at| &url[after + at..])
    };
    format!("{}{rest}", base.trim_end_matches('/'))
}

/// `url` as it is sent, when it is one of http or https with a host. No scheme means http.
fn usable_url(url: &str) -> Option<String> {
    if url.starts_with('/') || url.is_empty() {
        return None;
    }
    let parsed = if after_scheme(url).is_some() {
        Url::parse(url)
    } else {
        Url::parse(&format!("http://{url}"))
    };
    validate_http_url(parsed.ok()?, "URL")
        .ok()
        .map(String::from)
}

/// Whether a variable stands where the server of `url` should be. A `{{name}}` further on is
/// part of an address, which some file formats send as it is written.
fn unaddressed(url: &str) -> bool {
    url.contains("{{")
        && !Url::parse(url)
            .is_ok_and(|parsed| parsed.host_str().is_some_and(|host| !host.contains('{')))
}

/// Whether nothing but variables without a value (and a port) stands where the server of `url`
/// should be: the file names no part of it.
fn names_no_server(url: &str) -> bool {
    let after = after_scheme(url).unwrap_or(0);
    let authority = url[after..].split(['/', '?', '#']).next().unwrap_or("");
    let mut rest = authority;
    while let Some((before, after)) = rest.split_once("{{") {
        let Some((_, after)) = after.split_once("}}") else {
            return false;
        };
        if !before.bytes().all(|b| b == b':') {
            return false;
        }
        rest = after;
    }
    rest.len() < authority.len() && rest.bytes().all(|b| b == b':' || b.is_ascii_digit())
}

/// The path of `url` without its query, exactly as it is written.
fn path_as_written(url: &str) -> &str {
    let url = url.split(['?', '#']).next().unwrap_or(url);
    let after = after_scheme(url).unwrap_or(0);
    url[after..].find('/').map_or("/", |at| &url[after + at..])
}

/// Whether `endpoint` names a place: no variable without a value is part of its address.
fn names_a_place(endpoint: &ImportedApiEndpoint) -> bool {
    !unaddressed(&endpoint.url) && (endpoint.unresolved.is_empty() || !endpoint.url.contains("{{"))
}

/// The path of `url` without its query.
fn path_of(url: &str) -> String {
    match Url::parse(url) {
        Ok(parsed) if !unaddressed(url) => parsed.path().to_string(),
        _ => url.split(['?', '#']).next().unwrap_or(url).to_string(),
    }
}

/// `url` without its query and login, either of which may hold a credential: what is said of it.
#[must_use]
pub fn shown_url(url: &str) -> String {
    let url = url.split(['?', '#']).next().unwrap_or(url);
    let after = after_scheme(url).unwrap_or(0);
    let authority = url[after..].find('/').map_or(url.len(), |at| after + at);
    match url[after..authority].rfind('@') {
        Some(at) => format!("{}{}", &url[..after], &url[after + at + 1..]),
        None => url.to_string(),
    }
}

/// Those of `requests` (method, URL and the URL as it may be said) that `policy` keeps out of
/// scope, as they are said. Nothing is sent to them, and an import changes no scope.
pub fn out_of_scope<'a>(
    policy: &ScopePolicy,
    requests: impl IntoIterator<Item = (&'a str, &'a str, &'a str)>,
) -> Vec<String> {
    requests
        .into_iter()
        .filter(|(_, url, _)| !unaddressed(url) && !policy.url_in_scope(url))
        .map(|(method, _, shown)| format!("{method} {}", shown_url(shown)))
        .collect()
}

/// The names between `{{` and `}}` in `text`, added to `found` once each.
fn variables_in(text: &str, found: &mut Vec<String>) {
    let mut rest = text;
    while let Some(open) = rest.find("{{") {
        rest = &rest[open + 2..];
        let Some(close) = rest.find("}}") else {
            break;
        };
        let name = clipped(rest[..close].trim());
        if found.len() < MAX_BAD_LINES_NAMED && !found.contains(&name) {
            found.push(name);
        }
        rest = &rest[close + 2..];
    }
}

fn clipped(text: &str) -> String {
    text.chars().take(200).collect()
}

/// The text of a file holding a description of an API: a regular file of at most
/// [`MAX_SPEC_BYTES`].
pub fn read_api_file(path: &Path) -> Result<String, String> {
    let limits = ImportLimits {
        max_file_bytes: MAX_SPEC_BYTES as u64,
        ..ImportLimits::default()
    };
    let mut text = String::new();
    open_import_file(path, &limits)
        .map_err(|e| e.to_string())?
        // A file that grew since it was looked at is still read no further.
        .take(MAX_SPEC_BYTES as u64 + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("cannot read the file: {e}"))?;
    if text.len() > MAX_SPEC_BYTES {
        return Err(format!("the file is larger than {MAX_SPEC_BYTES} bytes"));
    }
    Ok(text)
}

/// Read a description of an API (see [`parse_spec`]) and optionally persist what it describes
/// into the workspace: assets and declared routes. Nothing is sent and no scope changes.
pub fn import_api_schema(
    raw_spec: &str,
    default_base_url: &str,
    store: Option<&WorkspaceStore>,
) -> Result<ApiImportResult, String> {
    let parsed = parse_spec(raw_spec, default_base_url, BaseRule::Given)?;
    let schema_kind = parsed.kind.as_str().to_string();
    let base_url = parsed
        .base
        .as_ref()
        .map(|(_, clean)| clean.clone())
        .unwrap_or_default();

    let mut nodes_added = 0;
    if let Some(st) = store {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
            .unwrap_or(0);
        let mut origins: HashSet<String> = HashSet::new();
        for ep in &parsed.endpoints {
            // An address with a variable names no place yet.
            if !names_a_place(ep) {
                continue;
            }
            let server = match &parsed.base {
                Some((url, clean)) => Some((url.clone(), clean.clone())),
                None => Url::parse(&ep.url)
                    .ok()
                    .map(|url| (url.clone(), url.origin().ascii_serialization())),
            };
            let Some((server, clean)) = server else {
                continue;
            };
            let host = server.host_str().unwrap_or("").to_string();
            let authority = match server.port() {
                Some(port) => format!("{host}:{port}"),
                None => host.clone(),
            };
            let origin_id = format!("origin:{clean}");
            if origins.insert(origin_id.clone())
                && st
                    .upsert_asset(
                        &AssetNode {
                            id: origin_id.clone(),
                            kind: AssetKind::Origin,
                            label: clean.clone(),
                            metadata: json!({
                                "source": schema_kind,
                                "host": host,
                                "base_url": clean,
                            }),
                        },
                        ts,
                    )
                    .is_ok()
            {
                nodes_added += 1;
            }
            let ep_id = format!("endpoint:{authority}:{}:{}", ep.method, ep.path);
            if st
                .upsert_asset(
                    &AssetNode {
                        id: ep_id.clone(),
                        kind: AssetKind::Endpoint,
                        label: format!("{} {}", ep.method, ep.path),
                        metadata: json!({
                            "host": host,
                            "method": ep.method,
                            "url": ep.shown,
                            "summary": ep.summary,
                            "source": schema_kind
                        }),
                    },
                    ts,
                )
                .is_ok()
            {
                let _ = st.add_asset_edge(&origin_id, &ep_id, "exposes");
                nodes_added += 1;
            }
        }
        st.declare_routes(&declared_routes(raw_spec, &parsed))
            .map_err(|e| e.to_string())?;
    }

    Ok(ApiImportResult {
        schema_kind,
        base_url,
        endpoints: parsed.endpoints,
        nodes_added,
        cut: parsed.cut,
        notes: parsed.notes,
    })
}

/// The routes the document declares. Its server is the one it names; a base that was filled in
/// for it, or a schema that names none, gives a route no server.
fn declared_routes(raw_spec: &str, parsed: &Parsed) -> Vec<EndpointKey> {
    let val = &parsed.document;
    let source = RouteSource {
        kind: parsed.kind.source(),
        document: blake3::hash(raw_spec.as_bytes()).to_hex().to_string(),
    };
    let named = val["servers"][0]["url"]
        .as_str()
        .is_some_and(|url| Url::parse(url.trim()).is_ok())
        || val["host"].as_str().is_some_and(|h| !h.trim().is_empty());
    parsed
        .endpoints
        .iter()
        .filter(|ep| names_a_place(ep))
        .flat_map(|ep| match (parsed.kind, &parsed.base) {
            (SpecKind::Graphql, _) => request_subjects("POST", &ep.url, ep.sample_body.as_bytes())
                .into_iter()
                .filter_map(|subject| {
                    let path = Url::parse(&ep.url).ok()?.path().to_string();
                    let route = EndpointKey::declared("POST", None, &path, source.clone());
                    Some(route.with_operation(subject.key.operation().cloned()))
                })
                .collect::<Vec<_>>(),
            (SpecKind::OpenApi, Some((base, _))) => {
                let server = if named {
                    Server::of(base.as_str())
                } else {
                    None
                };
                let path = format!("{}{}", base.path().trim_end_matches('/'), ep.path);
                vec![EndpointKey::declared(
                    &ep.method,
                    server,
                    &path,
                    source.clone(),
                )]
            }
            _ => Url::parse(&ep.url)
                .map(|url| {
                    // A collection's path names its variables, which are the route's parameters.
                    let path = match parsed.kind {
                        SpecKind::Postman => &ep.path,
                        _ => url.path(),
                    };
                    vec![EndpointKey::declared(
                        &ep.method,
                        Server::of(url.as_str()),
                        path,
                        source.clone(),
                    )]
                })
                .unwrap_or_default(),
        })
        .collect()
}

/// Build up to [`MAX_REPEATER_SEEDS`] ready-to-send requests from a description of an API
/// (see [`parse_spec`]).
pub fn build_repeater_seeds_from_spec(
    spec_text: &str,
    base_url_override: Option<&str>,
) -> Result<SpecSeeds, String> {
    let (default_base, rule) = match base_url_override {
        Some(ov) => {
            let _ = parse_http_url(ov, "base_url_override")?;
            (ov, BaseRule::Forced)
        }
        None => ("http://localhost", BaseRule::Assumed),
    };
    let mut parsed = parse_spec(spec_text, default_base, rule)?;
    let cut = parsed.cut + parsed.endpoints.len().saturating_sub(MAX_REPEATER_SEEDS);
    parsed.endpoints.truncate(MAX_REPEATER_SEEDS);

    let seeds = parsed
        .endpoints
        .into_iter()
        .map(|ep| {
            let name = if ep.summary.is_empty() {
                format!("{} {}", ep.method, ep.path)
            } else {
                format!("{} {} ({})", ep.method, ep.path, ep.summary)
            };
            RepeaterSeedRequest {
                name,
                method: ep.method,
                url: ep.url,
                shown: ep.shown,
                headers: ep.headers,
                body: ep.sample_body,
                unresolved: ep.unresolved,
            }
        })
        .collect();

    Ok(SpecSeeds {
        seeds,
        cut,
        notes: parsed.notes,
    })
}

fn parse_api_spec_value(raw_spec: &str) -> Result<Value, String> {
    if let Ok(json_val) = serde_json::from_str::<Value>(raw_spec) {
        return Ok(json_val);
    }

    let alias_count = count_yaml_aliases(raw_spec);
    if alias_count > MAX_YAML_ALIASES {
        return Err(format!(
            "YAML schema contains {alias_count} aliases, exceeding maximum of {MAX_YAML_ALIASES} (expansion DoS protection)"
        ));
    }

    let yaml_val: serde_yaml_ng::Value = serde_yaml_ng::from_str(raw_spec)
        .map_err(|e| format!("Invalid API schema JSON/YAML: {e}"))?;
    let mut node_budget = MAX_YAML_NODES;
    yaml_to_json_value(&yaml_val, 0, &mut node_budget)
}

/// Count YAML alias tokens (`*anchor`) outside quoted strings and comments to prevent
/// billion-laughs alias expansion DoS before deserialization.
fn count_yaml_aliases(raw: &str) -> usize {
    let mut count = 0_usize;
    for line in raw.lines() {
        let bytes = line.as_bytes();
        let mut i = 0_usize;
        let mut in_single = false;
        let mut in_double = false;
        while i < bytes.len() {
            let b = bytes[i];
            if in_double {
                if b == b'\\' {
                    i = i.saturating_add(2);
                    continue;
                }
                if b == b'"' {
                    in_double = false;
                }
                i += 1;
                continue;
            }
            if in_single {
                if b == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i = i.saturating_add(2);
                        continue;
                    }
                    in_single = false;
                }
                i += 1;
                continue;
            }
            match b {
                b'#' if i == 0 || matches!(bytes[i - 1], b' ' | b'\t') => break,
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'*' => {
                    let prev_ok = i == 0
                        || matches!(
                            bytes[i - 1],
                            b' ' | b'\t' | b':' | b'-' | b'[' | b'{' | b','
                        );
                    let next_ok = bytes
                        .get(i + 1)
                        .is_some_and(|&n| n.is_ascii_alphanumeric() || n == b'_' || n == b'-');
                    if prev_ok && next_ok {
                        count = count.saturating_add(1);
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
    count
}

fn yaml_to_json_value(
    yaml: &serde_yaml_ng::Value,
    depth: usize,
    node_budget: &mut usize,
) -> Result<Value, String> {
    if depth > MAX_YAML_DEPTH {
        return Err(format!(
            "YAML schema nesting depth exceeds maximum of {MAX_YAML_DEPTH}"
        ));
    }
    if *node_budget == 0 {
        return Err(format!(
            "YAML schema node count exceeds maximum of {MAX_YAML_NODES}"
        ));
    }
    *node_budget -= 1;

    match yaml {
        serde_yaml_ng::Value::Null => Ok(Value::Null),
        serde_yaml_ng::Value::Bool(b) => Ok(Value::Bool(*b)),
        serde_yaml_ng::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(Value::Number(i.into()))
            } else if let Some(u) = n.as_u64() {
                Ok(Value::Number(u.into()))
            } else if let Some(f) = n.as_f64() {
                Ok(serde_json::Number::from_f64(f).map_or(Value::Null, Value::Number))
            } else {
                Ok(Value::Null)
            }
        }
        serde_yaml_ng::Value::String(s) => Ok(Value::String(s.clone())),
        serde_yaml_ng::Value::Sequence(seq) => {
            let mut arr = Vec::with_capacity(seq.len().min(1024));
            for item in seq {
                arr.push(yaml_to_json_value(item, depth + 1, node_budget)?);
            }
            Ok(Value::Array(arr))
        }
        serde_yaml_ng::Value::Mapping(map) => {
            let mut obj = Map::with_capacity(map.len().min(1024));
            for (k, v) in map {
                let key = yaml_key_to_string(k);
                let val = yaml_to_json_value(v, depth + 1, node_budget)?;
                obj.insert(key, val);
            }
            Ok(Value::Object(obj))
        }
        serde_yaml_ng::Value::Tagged(tagged) => {
            yaml_to_json_value(&tagged.value, depth + 1, node_budget)
        }
    }
}

fn yaml_key_to_string(key: &serde_yaml_ng::Value) -> String {
    match key {
        serde_yaml_ng::Value::String(s) => s.clone(),
        serde_yaml_ng::Value::Number(n) => n.to_string(),
        serde_yaml_ng::Value::Bool(b) => b.to_string(),
        serde_yaml_ng::Value::Null => "null".to_string(),
        serde_yaml_ng::Value::Tagged(t) => yaml_key_to_string(&t.value),
        other => format!("{other:?}"),
    }
}

fn extract_endpoints_from_spec(
    val: &Value,
    default_base_url: &str,
    force_base_override: bool,
) -> Result<(SpecKind, Url, String, Vec<ImportedApiEndpoint>), String> {
    let mut endpoints = Vec::new();
    if val.get("paths").is_some() {
        let resolved_base = if force_base_override {
            parse_default_base(default_base_url)?
        } else {
            resolve_openapi_base_url(val, default_base_url)?
        };
        let clean_base = resolved_base.as_str().trim_end_matches('/').to_string();

        if let Some(paths) = val["paths"].as_object() {
            for (raw_path, methods_obj) in paths {
                let path = if raw_path.starts_with('/') {
                    raw_path.clone()
                } else {
                    format!("/{raw_path}")
                };
                if let Some(map) = methods_obj.as_object() {
                    for (method, spec) in map {
                        let m = method.to_ascii_uppercase();
                        if !matches!(
                            m.as_str(),
                            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" | "HEAD"
                        ) {
                            continue;
                        }
                        if endpoints.len() >= MAX_IMPORTED_ENDPOINTS {
                            return Err(format!(
                                "API schema exceeds maximum of {MAX_IMPORTED_ENDPOINTS} endpoints"
                            ));
                        }
                        let summary = spec["summary"]
                            .as_str()
                            .or_else(|| spec["operationId"].as_str())
                            .unwrap_or("")
                            .to_string();
                        let sample_body =
                            extract_openapi_sample_body(val, methods_obj, spec, m.as_str());
                        let written = Written {
                            method: m,
                            path: path.clone(),
                            url: format!("{clean_base}{path}"),
                            named: None,
                            summary,
                            headers: json_headers(&sample_body),
                            sample_body,
                            unresolved: Vec::new(),
                            variables: false,
                        };
                        endpoints.push(written.seal());
                    }
                }
            }
        }
        Ok((SpecKind::OpenApi, resolved_base, clean_base, endpoints))
    } else if val.get("__schema").is_some() || val["data"].get("__schema").is_some() {
        let schema = val
            .get("__schema")
            .or_else(|| val["data"].get("__schema"))
            .unwrap_or(&Value::Null);
        let parsed_default = parse_default_base(default_base_url)?;
        let clean_base = parsed_default.as_str().trim_end_matches('/').to_string();
        let gql_url = if clean_base.ends_with("/graphql") {
            clean_base
        } else {
            format!("{clean_base}/graphql")
        };
        let query_name: Option<&str> = match schema.get("queryType") {
            Some(Value::Null) => None,
            Some(v) => v.get("name").and_then(Value::as_str),
            None => Some("Query"),
        };
        let mutation_name: Option<&str> = match schema.get("mutationType") {
            Some(Value::Null) | None => None,
            Some(v) => v.get("name").and_then(Value::as_str),
        };
        let mut types_by_name: HashMap<&str, &Value> = HashMap::new();
        if let Some(types) = schema["types"].as_array() {
            for t in types {
                if let Some(tname) = t["name"].as_str() {
                    types_by_name.insert(tname, t);
                }
            }
            for t in types {
                let Some(tname) = t["name"].as_str() else {
                    continue;
                };
                let op_kind = if mutation_name.is_some_and(|m| m == tname) {
                    "mutation"
                } else if query_name.is_some_and(|q| q == tname) {
                    "query"
                } else {
                    continue;
                };
                if let Some(fields) = t["fields"].as_array() {
                    for f in fields {
                        let Some(fname) = f["name"].as_str() else {
                            continue;
                        };
                        if !is_valid_graphql_name(fname) {
                            continue;
                        }
                        if endpoints.len() >= MAX_IMPORTED_ENDPOINTS {
                            return Err(format!(
                                "GraphQL schema exceeds maximum of {MAX_IMPORTED_ENDPOINTS} endpoints"
                            ));
                        }
                        let desc = f["description"].as_str().unwrap_or("").to_string();
                        let query_doc = build_graphql_operation(op_kind, f, fname, &types_by_name);
                        let body = json!({ "query": query_doc }).to_string();
                        let written = Written {
                            method: "POST".to_string(),
                            path: format!("/graphql#{op_kind}:{fname}"),
                            url: gql_url.clone(),
                            named: None,
                            summary: if desc.is_empty() {
                                format!("GraphQL {op_kind} {fname}")
                            } else {
                                desc
                            },
                            headers: json_headers(&body),
                            sample_body: body,
                            unresolved: Vec::new(),
                            variables: false,
                        };
                        endpoints.push(written.seal());
                    }
                }
            }
        }
        Ok((SpecKind::Graphql, parsed_default, gql_url, endpoints))
    } else {
        Err(
            "Unrecognized format: expected OpenAPI or Swagger (`paths`), GraphQL introspection (`__schema`), a Postman collection (`info` and `item`), WSDL 1.1, or a list of URLs."
                .to_string(),
        )
    }
}

fn extract_openapi_sample_body(
    root: &Value,
    path_item: &Value,
    op_spec: &Value,
    method: &str,
) -> String {
    // 1. OpenAPI 3.x requestBody
    if let Some(raw_rb) = op_spec.get("requestBody") {
        let rb = deref_local_once(root, raw_rb);
        if let Some(content) = rb.get("content").and_then(Value::as_object) {
            let media = content
                .get("application/json")
                .or_else(|| {
                    content
                        .iter()
                        .find(|(ct, _)| ct.to_ascii_lowercase().contains("json"))
                        .map(|(_, v)| v)
                })
                .or_else(|| content.get("*/*"));

            if let Some(media_obj) = media {
                if let Some(example) = media_obj.get("example")
                    && !example.is_null()
                    && let Ok(s) = serde_json::to_string(example)
                {
                    return s;
                }
                if let Some(examples) = media_obj.get("examples").and_then(Value::as_object)
                    && let Some(first_val) = examples
                        .values()
                        .find_map(|ex| deref_local_once(root, ex).get("value"))
                    && !first_val.is_null()
                    && let Ok(s) = serde_json::to_string(first_val)
                {
                    return s;
                }
                if let Some(schema) = media_obj.get("schema") {
                    let mut visited = HashSet::new();
                    let sample = synthesize_json_schema(root, schema, &mut visited, 0);
                    if let Ok(s) = serde_json::to_string(&sample) {
                        return s;
                    }
                }
            }
        }
    }

    // 2. Swagger 2.0 `in: body` parameter (operation-level or path-item-level)
    for params_owner in [op_spec, path_item] {
        if let Some(params) = params_owner.get("parameters").and_then(Value::as_array) {
            for raw_param in params {
                let param = deref_local_once(root, raw_param);
                if param.get("in").and_then(Value::as_str) == Some("body")
                    && let Some(schema) = param.get("schema")
                {
                    let mut visited = HashSet::new();
                    let sample = synthesize_json_schema(root, schema, &mut visited, 0);
                    if let Ok(s) = serde_json::to_string(&sample) {
                        return s;
                    }
                }
            }
        }
    }

    if matches!(method, "POST" | "PUT" | "PATCH") {
        "{}".to_string()
    } else {
        String::new()
    }
}

fn deref_local_once<'a>(root: &'a Value, node: &'a Value) -> &'a Value {
    let mut current = node;
    let mut seen = HashSet::new();
    for _ in 0..MAX_SCHEMA_SYNTH_DEPTH {
        let Some(ref_str) = current.get("$ref").and_then(Value::as_str) else {
            break;
        };
        if !seen.insert(ref_str) {
            break;
        }
        let Some(target) = resolve_local_json_pointer(root, ref_str) else {
            break;
        };
        current = target;
    }
    current
}

fn resolve_local_json_pointer<'a>(root: &'a Value, pointer: &str) -> Option<&'a Value> {
    let rest = pointer.strip_prefix("#/")?;
    let mut current = root;
    for raw_seg in rest.split('/') {
        let seg = decode_json_pointer_segment(raw_seg);
        match current {
            Value::Object(map) => {
                current = map.get(seg.as_str())?;
            }
            Value::Array(arr) => {
                let idx: usize = seg.parse().ok()?;
                current = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(current)
}

fn decode_json_pointer_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    let mut chars = seg.chars();
    while let Some(c) = chars.next() {
        if c == '~' {
            match chars.next() {
                Some('0') => out.push('~'),
                Some('1') => out.push('/'),
                Some(other) => {
                    out.push('~');
                    out.push(other);
                }
                None => out.push('~'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn synthesize_json_schema(
    root: &Value,
    schema: &Value,
    visited: &mut HashSet<String>,
    depth: usize,
) -> Value {
    if depth >= MAX_SCHEMA_SYNTH_DEPTH {
        return Value::Null;
    }

    if let Some(ref_str) = schema.get("$ref").and_then(Value::as_str) {
        if !ref_str.starts_with("#/") || visited.contains(ref_str) {
            return Value::Null;
        }
        let Some(target) = resolve_local_json_pointer(root, ref_str) else {
            return Value::Null;
        };
        visited.insert(ref_str.to_string());
        let synthesized = synthesize_json_schema(root, target, visited, depth + 1);
        visited.remove(ref_str);
        return synthesized;
    }

    if let Some(ex) = schema.get("example")
        && !ex.is_null()
    {
        return ex.clone();
    }
    if let Some(def) = schema.get("default")
        && !def.is_null()
    {
        return def.clone();
    }
    if let Some(first_enum) = schema
        .get("enum")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
    {
        return first_enum.clone();
    }

    if let Some(all_of) = schema.get("allOf").and_then(Value::as_array) {
        let mut merged = Map::new();
        let mut fallback = Value::Null;
        for sub in all_of {
            let val = synthesize_json_schema(root, sub, visited, depth + 1);
            match val {
                Value::Object(map) => {
                    for (k, v) in map {
                        if merged.len() >= MAX_SCHEMA_OBJECT_PROPERTIES {
                            break;
                        }
                        merged.insert(k, v);
                    }
                }
                other if !other.is_null() => fallback = other,
                _ => {}
            }
        }
        if !merged.is_empty() {
            return Value::Object(merged);
        }
        if !fallback.is_null() {
            return fallback;
        }
    }

    for composite_key in ["oneOf", "anyOf"] {
        if let Some(variants) = schema.get(composite_key).and_then(Value::as_array) {
            let chosen = variants
                .iter()
                .find(|v| v.get("type").and_then(Value::as_str) != Some("null"))
                .or_else(|| variants.first());
            if let Some(branch) = chosen {
                return synthesize_json_schema(root, branch, visited, depth + 1);
            }
        }
    }

    let schema_type = extract_schema_type(schema);
    match schema_type {
        Some("object") => synthesize_object_schema(root, schema, visited, depth),
        Some("array") => synthesize_array_schema(root, schema, visited, depth),
        Some("string") => Value::String(sample_string_for_format(
            schema.get("format").and_then(Value::as_str),
        )),
        Some("integer") => {
            let num = schema.get("minimum").and_then(Value::as_i64).unwrap_or(1);
            json!(num)
        }
        Some("number") => {
            let num = schema.get("minimum").and_then(Value::as_f64).unwrap_or(1.5);
            serde_json::Number::from_f64(num).map_or_else(|| json!(1), Value::Number)
        }
        Some("boolean") => Value::Bool(true),
        Some("null") => Value::Null,
        _ => {
            if schema.get("properties").is_some() || schema.get("additionalProperties").is_some() {
                synthesize_object_schema(root, schema, visited, depth)
            } else if schema.get("items").is_some() {
                synthesize_array_schema(root, schema, visited, depth)
            } else {
                json!({})
            }
        }
    }
}

fn extract_schema_type(schema: &Value) -> Option<&str> {
    match schema.get("type") {
        Some(Value::String(s)) => Some(s.as_str()),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .find(|&t| t != "null")
            .or_else(|| arr.first().and_then(Value::as_str)),
        _ => None,
    }
}

fn synthesize_object_schema(
    root: &Value,
    schema: &Value,
    visited: &mut HashSet<String>,
    depth: usize,
) -> Value {
    let mut obj = Map::new();
    if let Some(props) = schema.get("properties").and_then(Value::as_object) {
        for (prop_name, prop_schema) in props.iter().take(MAX_SCHEMA_OBJECT_PROPERTIES) {
            let sample = synthesize_json_schema(root, prop_schema, visited, depth + 1);
            obj.insert(prop_name.clone(), sample);
        }
    }
    if obj.is_empty()
        && let Some(addl) = schema.get("additionalProperties")
        && addl.is_object()
    {
        let sample = synthesize_json_schema(root, addl, visited, depth + 1);
        obj.insert("key".to_string(), sample);
    }
    Value::Object(obj)
}

fn synthesize_array_schema(
    root: &Value,
    schema: &Value,
    visited: &mut HashSet<String>,
    depth: usize,
) -> Value {
    if depth + 1 >= MAX_SCHEMA_SYNTH_DEPTH {
        return Value::Array(Vec::new());
    }
    if let Some(items) = schema.get("items") {
        let elem = synthesize_json_schema(root, items, visited, depth + 1);
        Value::Array(vec![elem])
    } else {
        Value::Array(Vec::new())
    }
}

fn sample_string_for_format(format: Option<&str>) -> String {
    match format {
        Some("email") => "user@example.com".to_string(),
        Some("uuid") => "00000000-0000-4000-8000-000000000000".to_string(),
        Some("date-time") => "2026-01-01T00:00:00Z".to_string(),
        Some("date") => "2026-01-01".to_string(),
        Some("uri" | "url") => "https://example.com".to_string(),
        Some("ipv4") => "192.0.2.1".to_string(),
        Some("password") => "sample-secret".to_string(),
        _ => "sample".to_string(),
    }
}

fn build_graphql_operation(
    op_kind: &str,
    field: &Value,
    field_name: &str,
    types_by_name: &HashMap<&str, &Value>,
) -> String {
    let args_part = build_graphql_args_clause(field, types_by_name);
    let selection_part = build_graphql_selection_clause(field, types_by_name);
    format!("{op_kind} {{ {field_name}{args_part}{selection_part} }}")
}

fn build_graphql_args_clause(field: &Value, types_by_name: &HashMap<&str, &Value>) -> String {
    let Some(args) = field.get("args").and_then(Value::as_array) else {
        return String::new();
    };
    let valid_args: Vec<(&str, &Value)> = args
        .iter()
        .filter_map(|arg| {
            let name = arg.get("name").and_then(Value::as_str)?;
            if !is_valid_graphql_name(name) {
                return None;
            }
            Some((name, arg))
        })
        .take(MAX_GQL_ARGS_PER_FIELD)
        .collect();
    if valid_args.is_empty() {
        return String::new();
    }

    let has_non_null = valid_args
        .iter()
        .any(|(_, arg)| is_graphql_non_null(&arg["type"]));

    let selected: Vec<(&str, &Value)> = if has_non_null {
        valid_args
            .into_iter()
            .filter(|(_, arg)| is_graphql_non_null(&arg["type"]))
            .collect()
    } else {
        valid_args
            .into_iter()
            .take(MAX_GQL_OPTIONAL_ARGS_FALLBACK)
            .collect()
    };

    let mut rendered = Vec::with_capacity(selected.len());
    for (arg_name, arg) in selected {
        let mut visited = HashSet::new();
        let val = synthesize_graphql_arg_value(&arg["type"], types_by_name, &mut visited, 0);
        rendered.push(format!("{arg_name}: {val}"));
    }

    if rendered.is_empty() {
        String::new()
    } else {
        format!("({})", rendered.join(", "))
    }
}

fn is_graphql_non_null(type_ref: &Value) -> bool {
    type_ref.get("kind").and_then(Value::as_str) == Some("NON_NULL")
}

fn synthesize_graphql_arg_value(
    type_ref: &Value,
    types_by_name: &HashMap<&str, &Value>,
    visited: &mut HashSet<String>,
    depth: usize,
) -> String {
    if depth >= MAX_SCHEMA_SYNTH_DEPTH {
        return "null".to_string();
    }
    let kind = type_ref.get("kind").and_then(Value::as_str).unwrap_or("");
    match kind {
        "NON_NULL" => {
            if let Some(inner) = type_ref.get("ofType") {
                synthesize_graphql_arg_value(inner, types_by_name, visited, depth)
            } else {
                "\"sample\"".to_string()
            }
        }
        "LIST" => {
            if depth + 1 >= MAX_SCHEMA_SYNTH_DEPTH {
                return "[]".to_string();
            }
            if let Some(inner) = type_ref.get("ofType") {
                let elem = synthesize_graphql_arg_value(inner, types_by_name, visited, depth + 1);
                format!("[{elem}]")
            } else {
                "[]".to_string()
            }
        }
        "ENUM" => {
            let enum_val = type_ref
                .get("name")
                .and_then(Value::as_str)
                .and_then(|name| types_by_name.get(name))
                .and_then(|t| t.get("enumValues"))
                .and_then(Value::as_array)
                .and_then(|vals| vals.first())
                .and_then(|v| v.get("name"))
                .and_then(Value::as_str)
                .filter(|n| is_valid_graphql_name(n))
                .unwrap_or("SAMPLE");
            enum_val.to_string()
        }
        "INPUT_OBJECT" => {
            let Some(tname) = type_ref.get("name").and_then(Value::as_str) else {
                return "{}".to_string();
            };
            if visited.contains(tname) {
                return "{}".to_string();
            }
            let Some(type_def) = types_by_name.get(tname) else {
                return "{}".to_string();
            };
            let Some(input_fields) = type_def.get("inputFields").and_then(Value::as_array) else {
                return "{}".to_string();
            };
            visited.insert(tname.to_string());
            let valid_fields: Vec<(&str, &Value)> = input_fields
                .iter()
                .filter_map(|f| {
                    let fname = f.get("name").and_then(Value::as_str)?;
                    if !is_valid_graphql_name(fname) {
                        return None;
                    }
                    Some((fname, f))
                })
                .take(MAX_GQL_ARGS_PER_FIELD)
                .collect();
            let has_non_null = valid_fields
                .iter()
                .any(|(_, f)| is_graphql_non_null(&f["type"]));
            let selected: Vec<(&str, &Value)> = if has_non_null {
                valid_fields
                    .into_iter()
                    .filter(|(_, f)| is_graphql_non_null(&f["type"]))
                    .collect()
            } else {
                valid_fields
                    .into_iter()
                    .take(MAX_GQL_OPTIONAL_ARGS_FALLBACK)
                    .collect()
            };
            let mut parts = Vec::with_capacity(selected.len());
            for (fname, f) in selected {
                let v = synthesize_graphql_arg_value(&f["type"], types_by_name, visited, depth + 1);
                parts.push(format!("{fname}: {v}"));
            }
            visited.remove(tname);
            if parts.is_empty() {
                "{}".to_string()
            } else {
                format!("{{ {} }}", parts.join(", "))
            }
        }
        _ => match type_ref.get("name").and_then(Value::as_str) {
            Some("Int") => "1".to_string(),
            Some("Float") => "1.0".to_string(),
            Some("Boolean") => "true".to_string(),
            _ => "\"sample\"".to_string(),
        },
    }
}

fn unwrap_graphql_named_type(mut type_ref: &Value) -> (Option<&str>, Option<&str>) {
    for _ in 0..MAX_SCHEMA_SYNTH_DEPTH {
        let kind = type_ref.get("kind").and_then(Value::as_str);
        if matches!(kind, Some("NON_NULL" | "LIST"))
            && let Some(inner) = type_ref.get("ofType")
            && !inner.is_null()
        {
            type_ref = inner;
            continue;
        }
        return (kind, type_ref.get("name").and_then(Value::as_str));
    }
    (None, None)
}

fn build_graphql_selection_clause(field: &Value, types_by_name: &HashMap<&str, &Value>) -> String {
    let Some(ret_type) = field.get("type") else {
        return String::new();
    };
    let (kind, named) = unwrap_graphql_named_type(ret_type);
    if kind == Some("UNION") {
        return " { __typename }".to_string();
    }
    let Some(type_name) = named else {
        return String::new();
    };
    let Some(type_def) = types_by_name.get(type_name) else {
        return String::new();
    };
    let Some(fields) = type_def.get("fields").and_then(Value::as_array) else {
        return String::new();
    };

    let mut leaf_fields: Vec<&str> = Vec::new();
    for f in fields {
        let Some(fname) = f.get("name").and_then(Value::as_str) else {
            continue;
        };
        if !is_valid_graphql_name(fname) {
            continue;
        }
        let (fkind, _) = f
            .get("type")
            .map(unwrap_graphql_named_type)
            .unwrap_or((None, None));
        if matches!(fkind, None | Some("SCALAR" | "ENUM")) {
            leaf_fields.push(fname);
            if leaf_fields.len() >= MAX_GQL_SELECTION_FIELDS {
                break;
            }
        }
    }

    if leaf_fields.is_empty() {
        " { __typename }".to_string()
    } else {
        format!(" {{ {} }}", leaf_fields.join(" "))
    }
}

fn resolve_openapi_base_url(val: &Value, default_base_url: &str) -> Result<Url, String> {
    if let Some(server_url) = val["servers"]
        .as_array()
        .and_then(|arr| arr.first())
        .and_then(|s| s["url"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Ok(abs) = Url::parse(server_url) {
            return validate_http_url(abs, "OpenAPI server URL");
        }
        let default_url = parse_default_base(default_base_url)?;
        let joined = default_url.join(server_url).map_err(|e| {
            format!("Failed to resolve relative OpenAPI server URL '{server_url}': {e}")
        })?;
        return validate_http_url(joined, "resolved OpenAPI server URL");
    }

    if let Some(host) = val["host"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let scheme = val["schemes"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(|s| s.as_str())
            .unwrap_or("https")
            .trim();
        let raw_bp = val["basePath"].as_str().unwrap_or("").trim();
        let bp = if raw_bp.is_empty() || raw_bp.starts_with('/') {
            raw_bp.to_string()
        } else {
            format!("/{raw_bp}")
        };
        return parse_http_url(&format!("{scheme}://{host}{bp}"), "Swagger base URL");
    }

    parse_default_base(default_base_url)
}

/// The base address for a file that names no server.
fn parse_default_base(base: &str) -> Result<Url, String> {
    if base.trim().is_empty() {
        return Err("the file names no server: give a base URL".to_string());
    }
    parse_http_url(base, "base URL")
}

fn parse_http_url(raw: &str, label: &str) -> Result<Url, String> {
    let parsed = Url::parse(raw.trim()).map_err(|e| format!("Invalid {label}: {e}"))?;
    validate_http_url(parsed, label)
}

fn validate_http_url(parsed: Url, label: &str) -> Result<Url, String> {
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "Disallowed scheme '{}' in {label}; only http/https are permitted",
            parsed.scheme()
        ));
    }
    if parsed.host_str().is_none() {
        return Err(format!("Missing host in {label}"));
    }
    Ok(parsed)
}

pub(crate) fn is_valid_graphql_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_GQL_NAME_LEN {
        return false;
    }
    (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_openapi_and_graphql_introspection() -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let oa = r#"{
            "openapi": "3.0.0",
            "servers": [{ "url": "http://127.0.0.1:3000" }],
            "paths": {
                "/api/invoices/{id}": {
                    "get": { "summary": "Fetch invoice" },
                    "delete": { "summary": "Delete invoice" }
                }
            }
        }"#;
        let res = import_api_schema(oa, "http://127.0.0.1:3000", Some(&store))?;
        assert_eq!(res.schema_kind, "openapi");
        assert_eq!(res.endpoints.len(), 2);
        assert!(res.nodes_added >= 3);

        let gql = r#"{
            "data": {
                "__schema": {
                    "queryType": { "name": "Query" },
                    "types": [{
                        "name": "Query",
                        "fields": [{ "name": "viewer", "description": "Current user" }]
                    }]
                }
            }
        }"#;
        let gql_res = import_api_schema(gql, "http://127.0.0.1:3000", Some(&store))?;
        assert_eq!(gql_res.schema_kind, "graphql");
        assert_eq!(gql_res.endpoints.len(), 1);
        assert!(gql_res.endpoints[0].sample_body.contains("viewer"));
        Ok(())
    }

    #[test]
    fn resolves_relative_servers_validates_schemes_normalizes_paths_and_isolates_hosts()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let oa_rel = r#"{
            "openapi": "3.0.0",
            "servers": [{ "url": "/v2" }],
            "paths": {
                "health": { "get": { "summary": "Health check" } }
            }
        }"#;
        let r1 = import_api_schema(oa_rel, "https://alpha.lab.local", Some(&store))?;
        assert_eq!(r1.base_url, "https://alpha.lab.local/v2");
        assert_eq!(r1.endpoints[0].path, "/health");
        assert_eq!(r1.endpoints[0].url, "https://alpha.lab.local/v2/health");

        let r2 = import_api_schema(oa_rel, "https://beta.lab.local", Some(&store))?;
        assert_eq!(r2.endpoints[0].url, "https://beta.lab.local/v2/health");

        let snap = store.load_asset_graph()?.export_snapshot();
        let endpoint_nodes: Vec<_> = snap
            .nodes
            .iter()
            .filter(|n| n.kind == AssetKind::Endpoint)
            .collect();
        assert_eq!(
            endpoint_nodes.len(),
            2,
            "endpoints from different hosts must not collide"
        );
        let origin_node = snap
            .nodes
            .iter()
            .find(|n| n.id == "origin:https://alpha.lab.local/v2")
            .ok_or("missing origin node")?;
        assert_eq!(origin_node.metadata["host"], "alpha.lab.local");

        // Disallowed scheme rejected
        let bad_scheme = r#"{
            "openapi": "3.0.0",
            "servers": [{ "url": "file:///etc/passwd" }],
            "paths": { "/x": { "get": {} } }
        }"#;
        assert!(import_api_schema(bad_scheme, "https://alpha.lab.local", None).is_err());
        Ok(())
    }

    #[test]
    fn respects_null_graphql_mutation_type_validates_field_names_and_enforces_caps()
    -> Result<(), String> {
        let gql = r#"{
            "data": {
                "__schema": {
                    "queryType": { "name": "Query" },
                    "mutationType": null,
                    "types": [
                        {
                            "name": "Query",
                            "fields": [
                                { "name": "validField_1" },
                                { "name": "evil } mutation { dropAll" }
                            ]
                        },
                        {
                            "name": "Mutation",
                            "fields": [{ "name": "deleteAll" }]
                        }
                    ]
                }
            }
        }"#;
        let res = import_api_schema(gql, "https://api.lab.local", None)?;
        assert_eq!(res.endpoints.len(), 1);
        assert_eq!(res.endpoints[0].path, "/graphql#query:validField_1");

        // Oversized schema rejected
        let huge = " ".repeat(MAX_SPEC_BYTES + 1);
        assert!(import_api_schema(&huge, "https://api.lab.local", None).is_err());
        Ok(())
    }

    #[test]
    fn declared_routes_name_a_server_only_when_the_document_does()
    -> Result<(), Box<dyn std::error::Error>> {
        let templates = |spec: &str| -> Result<Vec<(String, bool)>, Box<dyn std::error::Error>> {
            let store = WorkspaceStore::open_in_memory()?;
            import_api_schema(spec, "http://127.0.0.1:3000", Some(&store))?;
            Ok(store
                .subjects(None)?
                .into_iter()
                .filter_map(|s| s.endpoint)
                .map(|e| (e.template().to_string(), e.server().is_some()))
                .collect())
        };
        let named = r#"{"openapi":"3.0.0","servers":[{"url":"https://a.test/v2"}],
            "paths":{"/users/{id}":{"get":{}}}}"#;
        assert_eq!(templates(named)?, [("/v2/users/{id}".to_string(), true)]);
        let unnamed = r#"{"openapi":"3.0.0","paths":{"/users/{id}":{"get":{}}}}"#;
        assert_eq!(templates(unnamed)?, [("/users/{id}".to_string(), false)]);
        Ok(())
    }
}
