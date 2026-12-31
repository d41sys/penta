//! What one host's recorded JavaScript says: the endpoints it names and whether History has
//! them, the secrets in it (masked), the third-party packages it holds and the source maps it
//! points to.
//!
//! [`js_report`] only reads what History holds. The one thing here that sends is
//! [`fetch_source_maps`], which a person asks for and which goes through the ordinary scoped,
//! recorded replay. The address of a map is the target's text too: that function alone decides
//! which may be asked for and with what. Every script and map is the target's text: each is bounded in size, count
//! and nesting, what is over a bound is listed in [`JsReport::left`], and the paths a map names
//! are only ever shown, never used as file paths.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use base64::Engine as _;
use domain::store::{MimeClass, SiteExchange};
use domain::{BlobStore, HeaderList, TrafficRecord, TrafficScheme, WorkspaceStore};
use percent_encoding::percent_decode_str;
use policy::ScopePolicy;
use protect::{ScanSurface, SecretScanner};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::egress;
use crate::encoding::{EncodingError, decode_http_body, is_likely_binary};
use crate::login::LoginUse;
use crate::replay::{ReplayOptions, ReplayRequest, replay_with_options};
use crate::{extract_js_endpoints, linkfinder, sca};

/// The most of one response or source map that is read, unpacked.
pub const MAX_SCRIPT_BYTES: usize = 8 * 1024 * 1024;
/// The most text one report reads; the oldest responses past it are left out.
pub const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// The most distinct responses one report reads.
const MAX_DOCUMENTS: usize = 4_000;
const MAX_ENDPOINTS: usize = 5_000;
const MAX_SECRETS: usize = 500;
const MAX_PACKAGES: usize = 1_000;
const MAX_MAPS: usize = 200;
const MAX_SOURCES: usize = 5_000;
/// The most comparisons of a template with a recorded path one report makes.
const MAX_COMPARISONS: usize = 4_000_000;
/// The most `Referer`s kept between reports.
const MAX_REFERERS: usize = 100_000;
/// The longest `sourceMappingURL` that is not itself the map (`data:`).
const MAX_MAP_URL: usize = 2_048;
const MAX_SOURCE_NAME: usize = 200;
/// The most maps one press of the button asks for.
pub const MAX_MAP_FETCHES: usize = 20;

/// Where something was found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Found {
    /// The recorded exchange whose response holds it (the map's own, for a fetched map).
    pub exchange: i64,
    /// The source a map names, when it was read out of a source map. Shown only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Line in the script or source, from 1.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// The origin of a script that is not the host's own and that only its pages loaded, as
    /// a `Referer` says. `None`: found in the host's own.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
}

/// How a map may be asked for. Set where the script that names it is read: never worked out
/// from the address at the send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapReach {
    /// A script of the host the report was asked for, naming a map on its own origin.
    Own,
    /// Anything else.
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JsEndpoint {
    /// `scheme://host[:port]` the endpoint is on.
    pub origin: String,
    /// The path as named, with its query; a template expression reads `{param}`.
    #[serde(skip)]
    pub path: String,
    /// [`Self::path`] with anything secret in it masked.
    #[serde(rename = "path")]
    pub shown: String,
    /// History has a request for this path on this host, by any method. A `{param}` or
    /// `:name` part matches any one part of a recorded path.
    pub called: bool,
    pub found: Found,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JsSecret {
    pub rule: String,
    pub title: String,
    pub severity: String,
    pub masked: String,
    pub found: Found,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Vulnerability {
    pub id: &'static str,
    pub severity: &'static str,
    pub summary: &'static str,
}

/// Where a package's version was read. Both can be wrong: neither is the code itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionFrom {
    /// The name of a file or of a source, or of a `<script src>`.
    FileName,
    /// A banner comment.
    Comment,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JsPackage {
    pub name: String,
    /// `None` when only a `node_modules/` path names it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// With a version: what it was read from. The vulnerabilities hold only if that is right.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_from: Option<VersionFrom>,
    pub vulnerabilities: Vec<Vulnerability>,
    pub found: Found,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum MapState {
    /// History has no answer for it.
    NotFetched,
    /// Read from this recorded exchange.
    Read { exchange: i64 },
    /// The newest recorded answer is not a 2xx one.
    Answered { exchange: i64, status: u16 },
    /// The recorded answer could not be read as a source map; [`JsReport::left`] says why.
    Unread { exchange: i64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExternalMap {
    /// The address to ask for.
    #[serde(skip)]
    pub url: String,
    #[serde(rename = "url")]
    pub shown: String,
    /// The script that points to it.
    pub script: i64,
    /// Only [`MapReach::Own`] is asked for without a declared scope, and gets a session.
    #[serde(skip)]
    pub reach: MapReach,
    /// The script wrote a vault handle into the address: it is shown without and never asked
    /// for.
    #[serde(skip)]
    pub handle: bool,
    #[serde(flatten)]
    pub state: MapState,
}

impl ExternalMap {
    /// Asking again could bring it.
    #[must_use]
    pub fn wanted(&self) -> bool {
        matches!(self.state, MapState::NotFetched | MapState::Answered { .. })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MapFault {
    /// Not the JSON of a source map, or nested too deeply.
    NotAMap,
    /// A `data:` URL that does not decode.
    BadData,
    /// It names more sources than are read.
    TooManySources,
}

impl MapFault {
    #[must_use]
    pub const fn words(self) -> &'static str {
        match self {
            Self::NotAMap => "not a source map",
            Self::BadData => "an inline map that does not decode",
            Self::TooManySources => "more sources than are read",
        }
    }
}

/// Something the report does not cover, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Left {
    /// A response larger than [`MAX_SCRIPT_BYTES`].
    TooBig {
        exchange: i64,
    },
    /// A response whose stored body cannot be read.
    Unreadable {
        exchange: i64,
    },
    /// History kept only the start of the body.
    CutInHistory {
        exchange: i64,
    },
    BadMap {
        exchange: i64,
        fault: MapFault,
    },
    /// Older responses, not read: the report reads so much and no more.
    Responses {
        count: usize,
    },
    /// More were found than are listed.
    Endpoints,
    Secrets,
    Packages,
    Maps,
    /// It points to a source map that is no web address, or one too long to ask for.
    MapRef {
        exchange: i64,
    },
    /// Endpoints whose address cannot be read, not listed.
    BadAddresses {
        count: usize,
    },
    /// Templated endpoints not compared with every recorded path: there were too many of
    /// both.
    Uncompared {
        count: usize,
    },
}

impl Left {
    #[must_use]
    pub fn words(&self) -> String {
        let mb = MAX_SCRIPT_BYTES / (1024 * 1024);
        match self {
            Self::TooBig { exchange } => format!("#{exchange} is over {mb} MiB and was not read"),
            Self::Unreadable { exchange } => format!("#{exchange}: the body cannot be read"),
            Self::CutInHistory { exchange } => {
                format!("#{exchange}: History kept only the start of the body")
            }
            Self::BadMap { exchange, fault } => format!("#{exchange}: {}", fault.words()),
            Self::Responses { count } => format!("{count} older responses were not read"),
            Self::Endpoints => "not every endpoint named is listed".to_string(),
            Self::Secrets => "not every secret found is listed".to_string(),
            Self::Packages => "not every package found is listed".to_string(),
            Self::Maps => "not every source map is listed".to_string(),
            Self::BadAddresses { count } => {
                format!("{count} endpoints name an address that cannot be read")
            }
            Self::Uncompared { count } => {
                format!("{count} templated endpoints were not compared with every recorded path")
            }
            Self::MapRef { exchange } => format!(
                "#{exchange} points to a source map that cannot be asked for (not http(s), or over {MAX_MAP_URL} characters)"
            ),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct JsReport {
    pub host: String,
    /// Script responses and inline scripts read.
    pub scripts: usize,
    /// Source maps read, inline ones included.
    pub maps: usize,
    /// Those nobody has called come first.
    pub endpoints: Vec<JsEndpoint>,
    pub secrets: Vec<JsSecret>,
    /// Those with known vulnerabilities come first.
    pub packages: Vec<JsPackage>,
    pub external_maps: Vec<ExternalMap>,
    pub left: Vec<Left>,
}

/// A package's name and, when one was read, its version.
type PackageKey = (String, Option<String>);

/// What one unit of text holds.
#[derive(Debug, Default)]
struct Scan {
    bytes: usize,
    scripts: usize,
    maps: usize,
    endpoints: Vec<(String, Option<Arc<str>>)>,
    secrets: Vec<Secret>,
    packages: BTreeMap<PackageKey, (Option<Arc<str>>, Option<VersionFrom>)>,
    /// The external map a script's last comment names.
    map_ref: Option<String>,
    /// A map reference too long to keep.
    long_ref: bool,
    faults: Vec<MapFault>,
    over_endpoints: bool,
    over_secrets: bool,
    over_packages: bool,
}

#[derive(Debug)]
struct Secret {
    rule: String,
    title: String,
    severity: String,
    masked: String,
    fingerprint: String,
    source: Option<Arc<str>>,
    line: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    Script,
    Page,
    Map,
}

type Key = (String, String, Kind);

/// What was read of each response already, so that running a report again reads only what is
/// new. Holds no more than the last report used.
#[derive(Debug, Default)]
pub struct JsCache {
    scans: HashMap<Key, Arc<Scan>>,
    /// By row and its time: the page that loaded a script, `None` when the row names none or
    /// is no script.
    referers: HashMap<(i64, i64), Option<(String, Server)>>,
    read: usize,
    loaded: usize,
}

impl JsCache {
    /// How many responses have been read since the cache was made.
    #[must_use]
    pub const fn responses_read(&self) -> usize {
        self.read
    }

    /// How many History rows have been loaded since the cache was made.
    #[must_use]
    pub const fn rows_loaded(&self) -> usize {
        self.loaded
    }
}

/// Why a response was not read.
enum Unread {
    TooBig,
    Unreadable,
}

/// The unpacked text of a recorded response body.
fn text_of(blobs: &BlobStore, hash: &str, headers: &HeaderList) -> Result<String, Unread> {
    let stored = blobs.size(hash).map_err(|_| Unread::Unreadable)?;
    if stored > MAX_SCRIPT_BYTES as u64 {
        return Err(Unread::TooBig);
    }
    let raw = blobs.get(hash).map_err(|_| Unread::Unreadable)?;
    let encoding = headers.get_joined("content-encoding");
    let bytes = match decode_http_body(encoding.as_deref(), &raw, MAX_SCRIPT_BYTES) {
        Ok(decoded) => decoded.bytes,
        Err(EncodingError::LimitExceeded { .. }) => return Err(Unread::TooBig),
        // A body History holds already unpacked, under a header that still names a coding.
        Err(_) => raw,
    };
    if is_likely_binary(&bytes) {
        return Ok(String::new());
    }
    Ok(String::from_utf8(bytes)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

/// The endpoints, secrets and packages of `text`, which a map names `source`.
fn read_text(text: &str, source: Option<&Arc<str>>, scan: &mut Scan) {
    let room = MAX_ENDPOINTS.saturating_sub(scan.endpoints.len());
    let found = extract_js_endpoints(text, room);
    // The extractor stops at its own cap, so a full batch may have left some.
    scan.over_endpoints |= found.len() >= room.min(1_024);
    scan.endpoints
        .extend(found.into_iter().map(|path| (path, source.cloned())));

    for hit in SecretScanner::new().scan_text(
        text,
        ScanSurface::HttpProxyTraffic,
        "javascript",
        None,
        None,
    ) {
        if scan.secrets.len() >= MAX_SECRETS {
            scan.over_secrets = true;
            break;
        }
        scan.secrets.push(Secret {
            rule: hit.detector_id,
            title: hit.title,
            severity: hit.severity,
            masked: hit.masked_preview,
            fingerprint: hit.fingerprint_blake3,
            source: source.cloned(),
            line: Some(hit.line),
        });
    }

    for (at, _) in text.match_indices("node_modules/") {
        if let Some(name) = package_name(&text[at + "node_modules/".len()..]) {
            push_package(scan, name, None, source);
        }
    }
}

fn push_package(
    scan: &mut Scan,
    name: &str,
    version: Option<(&str, VersionFrom)>,
    source: Option<&Arc<str>>,
) {
    let key = (name.to_string(), version.map(|(v, _)| v.to_string()));
    if scan.packages.len() >= MAX_PACKAGES && !scan.packages.contains_key(&key) {
        scan.over_packages = true;
        return;
    }
    scan.packages
        .entry(key)
        .or_insert_with(|| (source.cloned(), version.map(|(_, from)| from)));
}

/// The package a path after `node_modules/` starts with: `name` or `@scope/name`.
fn package_name(rest: &str) -> Option<&str> {
    fn segment(s: &str) -> usize {
        s.bytes()
            .take(215)
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
            .count()
    }
    let end = if let Some(scoped) = rest.strip_prefix('@') {
        let scope = segment(scoped);
        let after = scoped.get(scope..)?.strip_prefix('/')?;
        let name = segment(after);
        if scope == 0 || name == 0 || after.starts_with('.') {
            return None;
        }
        scope + name + 2
    } else {
        if rest.starts_with('.') {
            return None;
        }
        segment(rest)
    };
    (end > 0 && end <= 214).then(|| &rest[..end])
}

fn libraries(
    path: &str,
    content_type: &str,
    body: &str,
    source: Option<&Arc<str>>,
    scan: &mut Scan,
) {
    for library in sca::detect_libraries(path, content_type, body) {
        let from = if library.source == "banner" {
            VersionFrom::Comment
        } else {
            VersionFrom::FileName
        };
        push_package(scan, &library.name, Some((&library.version, from)), source);
    }
}

#[derive(Deserialize)]
struct SourceMap {
    #[serde(default)]
    version: Option<u32>,
    #[serde(default)]
    sources: Vec<Option<String>>,
    #[serde(default, rename = "sourcesContent")]
    contents: Vec<Option<String>>,
    #[serde(default)]
    sections: Vec<Section>,
}

#[derive(Deserialize)]
struct Section {
    map: Option<SectionMap>,
}

/// A map inside a section: it has no sections of its own.
#[derive(Deserialize)]
struct SectionMap {
    #[serde(default)]
    sources: Vec<Option<String>>,
    #[serde(default, rename = "sourcesContent")]
    contents: Vec<Option<String>>,
}

/// Control characters and the marks that reorder or hide text.
fn hides(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

/// Whether `text`, as written or percent-decoded, names a secret a send would fill in.
#[must_use]
pub fn names_handle(text: &str) -> bool {
    crate::session::names_a_secret(text)
        || crate::session::names_a_secret(&percent_decode_str(text).decode_utf8_lossy())
}

/// The target's text with no handle left in it: nothing read out of a script may be filled
/// with a secret, wherever it is copied to. A text that names one loses its braces.
fn defused(text: String) -> String {
    if !names_handle(&text) {
        return text;
    }
    [
        ("{", "("),
        ("}", ")"),
        ("%7B", "("),
        ("%7b", "("),
        ("%7D", ")"),
        ("%7d", ")"),
    ]
    .into_iter()
    .fold(text, |text, (brace, plain)| text.replace(brace, plain))
}

/// `text` [`defused`], with nothing in it that moves the cursor, reorders or hides.
fn visible(text: String) -> String {
    let text = defused(text);
    if text.contains(hides) {
        text.replace(hides, "\u{fffd}")
    } else {
        text
    }
}

/// The target's text as it may be shown: [`visible`], with secrets masked.
fn shown(text: &str) -> String {
    visible(SecretScanner::new().redact_safe(text).0)
}

/// The `path` of an endpoint on `origin` as it may be shown. Read with its origin: a webhook's
/// address is a secret only as a whole.
fn shown_path(origin: &str, path: &str) -> String {
    let whole = shown(&format!("{origin}{path}"));
    match whole.strip_prefix(origin) {
        Some(path) => path.to_string(),
        None => format!("/{whole}"),
    }
}

/// A source's name as it may be shown, cut when long. Masked first: half a key matches no rule.
fn source_name(name: &str) -> Arc<str> {
    let mut name = shown(name);
    if let Some((cut, _)) = name.char_indices().nth(MAX_SOURCE_NAME) {
        name.truncate(cut);
    }
    name.into()
}

/// What the sources of a source map hold, added to `scan`.
fn read_map(text: &str, scan: &mut Scan) -> Result<(), MapFault> {
    // Servers may put a line in front of the JSON to stop it running as a script.
    let text = text
        .strip_prefix(")]}'")
        .and_then(|rest| rest.split_once('\n'))
        .map_or(text, |(_, json)| json);
    // serde_json turns down JSON nested past its own limit.
    let map: SourceMap = serde_json::from_str(text).map_err(|_| MapFault::NotAMap)?;
    if map.version.is_none() && map.sources.is_empty() && map.sections.is_empty() {
        return Err(MapFault::NotAMap);
    }
    scan.maps += 1;
    let parts = std::iter::once((map.sources, map.contents)).chain(
        map.sections
            .into_iter()
            .filter_map(|s| s.map)
            .map(|m| (m.sources, m.contents)),
    );
    let mut count = 0;
    for (sources, contents) in parts {
        let mut contents = contents.into_iter();
        for source in sources {
            count += 1;
            if count > MAX_SOURCES {
                return Err(MapFault::TooManySources);
            }
            let content = contents.next().flatten();
            let raw = source.unwrap_or_default();
            let name = source_name(&raw);
            for (at, _) in raw.match_indices("node_modules/") {
                if let Some(package) = package_name(&raw[at + "node_modules/".len()..]) {
                    push_package(scan, package, None, Some(&name));
                }
            }
            let body = content.as_deref().unwrap_or_default();
            libraries(&raw, "application/javascript", body, Some(&name), scan);
            if !body.is_empty() {
                read_text(body, Some(&name), scan);
            }
        }
    }
    Ok(())
}

/// The URL the script's `sourceMappingURL` comment gives, when the comment ends the file.
fn map_comment(script: &str) -> Option<&str> {
    const TAG: &str = "sourceMappingURL=";
    let at = script.rfind(TAG)?;
    let before = script[..at].trim_end_matches([' ', '\t']);
    let block = before.ends_with("/*#") || before.ends_with("/*@");
    if !(block || before.ends_with("//#") || before.ends_with("//@")) {
        return None;
    }
    let rest = &script[at + TAG.len()..];
    let end = rest
        .find(|c: char| c.is_whitespace() || c == '*')
        .unwrap_or(rest.len());
    let after = rest[end..].trim();
    let after = if block {
        after.strip_prefix("*/")?.trim()
    } else {
        after
    };
    (end > 0 && after.is_empty()).then(|| &rest[..end])
}

/// The bytes a `data:` URL holds.
fn data_url(url: &str) -> Option<Vec<u8>> {
    let (meta, data) = url.strip_prefix("data:")?.split_once(',')?;
    if meta.ends_with(";base64") {
        base64::engine::general_purpose::STANDARD.decode(data).ok()
    } else {
        Some(percent_decode_str(data).collect())
    }
}

/// Follow a map reference: an inline map is read here, another is kept to be looked up.
fn take_map_ref(reference: &str, scan: &mut Scan) {
    if reference.starts_with("data:") {
        let read = data_url(reference)
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .ok_or(MapFault::BadData)
            .and_then(|json| read_map(&json, scan));
        if let Err(fault) = read {
            scan.faults.push(fault);
        }
    } else if reference.len() <= MAX_MAP_URL {
        scan.map_ref = Some(reference.to_string());
    } else {
        scan.long_ref = true;
    }
}

fn scan_document(kind: Kind, path: &str, text: &str) -> Scan {
    let mut scan = Scan {
        bytes: text.len(),
        ..Scan::default()
    };
    match kind {
        Kind::Script => {
            scan.scripts = 1;
            libraries(path, "application/javascript", text, None, &mut scan);
            // An inline map is kilobytes of base64 that is no code of the script's.
            let reference = map_comment(text);
            let code = reference
                .filter(|r| r.starts_with("data:"))
                .and_then(|r| text.rfind(r))
                .map_or(text, |at| &text[..at]);
            read_text(code, None, &mut scan);
            if let Some(reference) = reference {
                take_map_ref(reference, &mut scan);
            }
        }
        Kind::Page => {
            libraries(path, "text/html", text, None, &mut scan);
            for (src, code) in linkfinder::script_blocks(text) {
                if src.is_some() || code.trim().is_empty() {
                    continue;
                }
                scan.scripts += 1;
                libraries(path, "application/javascript", code, None, &mut scan);
                let secrets = scan.secrets.len();
                read_text(code, None, &mut scan);
                // A line of one block is no line of the page.
                for secret in &mut scan.secrets[secrets..] {
                    secret.line = None;
                }
                if let Some(reference) = map_comment(code) {
                    take_map_ref(reference, &mut scan);
                }
            }
        }
        Kind::Map => {
            if let Err(fault) = read_map(text, &mut scan) {
                scan.faults.push(fault);
            }
        }
    }
    scan
}

/// A host and port as one server, whatever the scheme.
type Server = (String, u16);

fn server_of(url: &Url) -> Option<Server> {
    Some((
        url.host_str()?.to_ascii_lowercase(),
        url.port_or_known_default()?,
    ))
}

/// The origin and server of a History row.
fn origin_of(scheme: TrafficScheme, host: &str) -> Option<(String, Server)> {
    let scheme = scheme.as_http_str().unwrap_or(if host.ends_with(":443") {
        "https"
    } else {
        "http"
    });
    let url = Url::parse(&format!("{scheme}://{host}")).ok()?;
    let server = server_of(&url)?;
    Some((url.origin().ascii_serialization(), server))
}

/// Which servers `host` names: `scheme://host[:port]`, `host:port`, or a bare name for every
/// port of it.
fn wanted_server(host: &str) -> Result<(String, Option<u16>), String> {
    let bad = || format!("'{host}' is not a host");
    let host = host.trim().trim_end_matches('/');
    let url = if host.contains("://") {
        Url::parse(host)
    } else {
        Url::parse(&format!("http://{host}"))
    }
    .map_err(|_| bad())?;
    let name = url.host_str().ok_or_else(bad)?.to_ascii_lowercase();
    let port = if host.contains("://") {
        url.port_or_known_default()
    } else {
        // `Url` drops a port that is the scheme's own; one that was typed still counts.
        host.rsplit_once(':')
            .and_then(|(_, port)| port.parse().ok())
    };
    Ok((name, port))
}

/// A path as two writings of it compare: no query or fragment, escapes read, no trailing `/`.
fn comparable(path: &str) -> String {
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let path = percent_decode_str(path).decode_utf8_lossy();
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Whether the recorded `path` is one the template names: `{…}` stands for any text inside one
/// part, and a part `:name` for any one part.
fn template_matches(template: &str, path: &str) -> bool {
    let mut parts = template.split('/');
    let mut seen = path.split('/');
    loop {
        let (part, segment) = match (parts.next(), seen.next()) {
            (None, None) => return true,
            (Some(part), Some(segment)) => (part, segment),
            _ => return false,
        };
        let matches = if part.len() > 1 && part.starts_with(':') {
            !segment.is_empty()
        } else if let (Some(open), Some(close)) = (part.find('{'), part.rfind('}'))
            && open < close
        {
            let (head, tail) = (&part[..open], &part[close + 1..]);
            // A part that is all expression needs something in its place.
            segment.len() >= (head.len() + tail.len()).max(1)
                && segment.starts_with(head)
                && segment.ends_with(tail)
        } else {
            part == segment
        };
        if !matches {
            return false;
        }
    }
}

/// How many parts a path has.
fn parts(path: &str) -> usize {
    path.split('/').count()
}

fn is_template(path: &str) -> bool {
    path.contains('{') || path.contains("/:")
}

struct Builder {
    report: JsReport,
    endpoints: HashMap<(String, String), usize>,
    /// The server of each endpoint, beside `report.endpoints`.
    servers: Vec<Option<Server>>,
    /// Where each secret stands in `report.secrets`.
    secrets: HashMap<(String, String), usize>,
    bad_addresses: usize,
    /// The inline maps counted.
    inline: HashSet<String>,
    packages: BTreeMap<PackageKey, (Found, Option<VersionFrom>)>,
}

impl Builder {
    fn left(&mut self, left: Left) {
        if !self.report.left.contains(&left) {
            self.report.left.push(left);
        }
    }

    /// Add what one response held. `origin` is where its relative paths lead.
    /// `first` is false when the same bytes were added for another origin already.
    /// `from` is the script's origin when it is not the host's own; what the host's own also
    /// holds is listed as that.
    fn add(&mut self, scan: &Scan, exchange: i64, origin: &str, from: Option<&str>, first: bool) {
        if first {
            self.report.scripts += scan.scripts;
            self.report.maps += scan.maps;
        }
        if scan.long_ref {
            self.left(Left::MapRef { exchange });
        }
        for fault in &scan.faults {
            self.left(Left::BadMap {
                exchange,
                fault: *fault,
            });
        }
        let found = |source: &Option<Arc<str>>, line| Found {
            exchange,
            source: source.as_deref().map(str::to_string),
            line,
            from: from.map(str::to_string),
        };
        for (named, source) in &scan.endpoints {
            let (origin, path) = match named.split_once("://") {
                Some((scheme, rest)) => {
                    let at = rest.find(['/', '?', '#']).unwrap_or(rest.len());
                    let path = &rest[at..];
                    (
                        format!("{scheme}://{}", &rest[..at]),
                        if path.starts_with('/') {
                            path.to_string()
                        } else {
                            format!("/{path}")
                        },
                    )
                }
                None => (origin.to_string(), named.clone()),
            };
            // One origin in one writing, `https://a.test:443` and `https://A.test` alike.
            // What does not read as one is not shown: it was never made safe.
            let Ok(url) = Url::parse(&origin) else {
                self.bad_addresses += 1;
                continue;
            };
            let origin = url.origin().ascii_serialization();
            let key = (origin.clone(), path.clone());
            if let Some(&at) = self.endpoints.get(&key) {
                let known = &mut self.report.endpoints[at].found;
                if known.from.is_some() && from.is_none() {
                    *known = found(source, None);
                }
                continue;
            }
            if self.report.endpoints.len() >= MAX_ENDPOINTS {
                self.left(Left::Endpoints);
                break;
            }
            self.endpoints.insert(key, self.report.endpoints.len());
            self.servers.push(server_of(&url));
            self.report.endpoints.push(JsEndpoint {
                shown: shown_path(&origin, &path),
                origin: defused(origin),
                path: defused(path),
                called: false,
                found: found(source, None),
            });
        }
        for secret in &scan.secrets {
            let key = (secret.rule.clone(), secret.fingerprint.clone());
            if let Some(&at) = self.secrets.get(&key) {
                let known = &mut self.report.secrets[at].found;
                if known.from.is_some() && from.is_none() {
                    *known = found(&secret.source, secret.line);
                }
                continue;
            }
            if self.report.secrets.len() >= MAX_SECRETS {
                self.left(Left::Secrets);
                break;
            }
            self.secrets.insert(key, self.report.secrets.len());
            self.report.secrets.push(JsSecret {
                rule: secret.rule.clone(),
                title: shown(&secret.title),
                severity: secret.severity.clone(),
                masked: visible(secret.masked.clone()),
                found: found(&secret.source, secret.line),
            });
        }
        for (key, (source, version_from)) in &scan.packages {
            let key = key.clone();
            if self.packages.len() >= MAX_PACKAGES && !self.packages.contains_key(&key) {
                self.left(Left::Packages);
                break;
            }
            let (known, _) = self
                .packages
                .entry(key)
                .or_insert_with(|| (found(source, None), *version_from));
            if known.from.is_some() && from.is_none() {
                *known = found(source, None);
            }
        }
        for (over, left) in [
            (scan.over_endpoints, Left::Endpoints),
            (scan.over_secrets, Left::Secrets),
            (scan.over_packages, Left::Packages),
        ] {
            if over {
                self.left(left);
            }
        }
    }

    /// Mark the endpoints History has, then order the lists. A row without a status got no
    /// answer (failed, dropped before it left, or still on its way) and calls nothing.
    fn finish(mut self, rows: &[SiteExchange]) -> JsReport {
        let mut seen: HashMap<Server, BTreeSet<(usize, String)>> = self
            .servers
            .iter()
            .flatten()
            .map(|s| (s.clone(), BTreeSet::new()))
            .collect();
        let mut servers: HashMap<(Option<&str>, &str), Option<Server>> = HashMap::new();
        for row in rows.iter().filter(|row| row.status_code != 0) {
            let server = servers
                .entry((row.scheme.as_http_str(), row.host.as_str()))
                .or_insert_with(|| origin_of(row.scheme, &row.host).map(|(_, s)| s));
            if let Some(paths) = server.as_ref().and_then(|s| seen.get_mut(s)) {
                let path = comparable(&row.path);
                paths.insert((parts(&path), path));
            }
        }
        let mut budget = MAX_COMPARISONS;
        let mut uncompared = 0;
        for (endpoint, server) in self.report.endpoints.iter_mut().zip(&self.servers) {
            let Some(paths) = server.as_ref().and_then(|s| seen.get(s)) else {
                continue;
            };
            let named = comparable(&endpoint.path);
            let key = (parts(&named), named);
            endpoint.called = paths.contains(&key);
            let (count, named) = key;
            if endpoint.called || !is_template(&named) {
                continue;
            }
            // Only paths of as many parts, under the template's fixed start, can match.
            let fixed = &named[..named
                .find('{')
                .into_iter()
                .chain(named.find("/:").map(|at| at + 1))
                .min()
                .unwrap_or(0)];
            let candidates = paths
                .range((count, fixed.to_string())..)
                .take_while(|(n, path)| *n == count && path.starts_with(fixed));
            for (_, path) in candidates {
                let Some(left) = budget.checked_sub(1) else {
                    uncompared += 1;
                    break;
                };
                budget = left;
                if template_matches(&named, path) {
                    endpoint.called = true;
                    break;
                }
            }
        }
        if uncompared > 0 {
            self.left(Left::Uncompared { count: uncompared });
        }
        if self.bad_addresses > 0 {
            let count = self.bad_addresses;
            self.left(Left::BadAddresses { count });
        }
        self.report
            .endpoints
            .sort_by(|a, b| (a.called, &a.origin, &a.path).cmp(&(b.called, &b.origin, &b.path)));

        let versioned: BTreeSet<&str> = self
            .packages
            .keys()
            .filter(|(_, version)| version.is_some())
            .map(|(name, _)| name.as_str())
            .collect();
        let mut packages: Vec<JsPackage> = self
            .packages
            .iter()
            .filter(|((name, version), _)| version.is_some() || !versioned.contains(name.as_str()))
            .map(|((name, version), (found, version_from))| JsPackage {
                version_from: *version_from,
                vulnerabilities: version
                    .as_deref()
                    .map(|v| {
                        sca::advisories_for(name, v)
                            .into_iter()
                            .map(|a| Vulnerability {
                                id: a.id,
                                severity: a.severity,
                                summary: a.summary,
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
                name: shown(name),
                version: version.as_deref().map(shown),
                found: found.clone(),
            })
            .collect();
        packages.sort_by_key(|p| p.vulnerabilities.is_empty());
        self.report.packages = packages;
        self.report
    }
}

/// Reads responses within the report's bounds, from the cache when it has them.
struct Reader<'a> {
    store: &'a WorkspaceStore,
    blobs: &'a BlobStore,
    old: HashMap<Key, Arc<Scan>>,
    cache: &'a mut JsCache,
    old_referers: HashMap<(i64, i64), Option<(String, Server)>>,
    /// What was added already: for which base, from which script origin, under which
    /// `SourceMap` header. A byte copy elsewhere, or another header, is a script of its own.
    added: HashSet<(Key, String, String, Option<String>)>,
    bytes: usize,
    skipped: usize,
}

enum Read {
    Scan {
        scan: Arc<Scan>,
        /// The first time these bytes are read, for whatever origin.
        first: bool,
    },
    /// Over the report's bounds.
    Skipped,
    Failed(Left),
}

/// A recorded response with what says how to read it.
struct Response {
    record: TrafficRecord,
    headers: HeaderList,
}

impl Response {
    fn kind(&self) -> Kind {
        let content_type = self
            .headers
            .get("content-type")
            .unwrap_or_default()
            .to_ascii_lowercase();
        if content_type.contains("html") {
            Kind::Page
        } else {
            Kind::Script
        }
    }

    /// The map the `SourceMap` header names.
    fn map_header(&self) -> Option<&str> {
        self.headers
            .get("sourcemap")
            .or_else(|| self.headers.get("x-sourcemap"))
            .map(str::trim)
            .filter(|v| !v.is_empty())
    }

    /// The origin and server of the page that loaded it, as its `Referer` names it.
    fn referer(&self) -> Option<(String, Server)> {
        let headers = HeaderList::from_json(&self.record.request_headers_json).ok()?;
        // A browser says what it asked for: a link followed to a script is no page loading it.
        if headers.get("sec-fetch-dest").is_some_and(|dest| {
            ![
                "script",
                "worker",
                "sharedworker",
                "serviceworker",
                "audioworklet",
                "paintworklet",
            ]
            .contains(&dest.trim())
        }) {
            return None;
        }
        let url = Url::parse(headers.get("referer")?.trim()).ok()?;
        if !matches!(url.scheme(), "http" | "https") {
            return None;
        }
        Some((url.origin().ascii_serialization(), server_of(&url)?))
    }
}

impl Reader<'_> {
    /// What was kept of row `key`'s `Referer`, carried over to this report's cache.
    fn known_referer(&mut self, key: (i64, i64)) -> Option<Option<(String, Server)>> {
        let known = self.old_referers.remove(&key)?;
        self.cache.referers.insert(key, known.clone());
        Some(known)
    }

    fn response(&mut self, id: i64) -> Result<Option<Response>, String> {
        self.cache.loaded += 1;
        let record = self
            .store
            .get_traffic_by_id(id)
            .map_err(|e| e.to_string())?;
        Ok(record
            .filter(|r| r.response_blob_hash.is_some())
            .map(|record| Response {
                headers: HeaderList::from_json(&record.response_headers_json).unwrap_or_default(),
                record,
            }))
    }

    /// `response` read as `kind` for paths that lead to `base`, from a script of `origin`
    /// (empty for a map). `None`: what it would add was added already.
    fn read(&mut self, response: &Response, kind: Kind, base: &str, origin: &str) -> Option<Read> {
        let id = response.record.id;
        let hash = response.record.response_blob_hash.as_deref()?;
        let path = response
            .record
            .path
            .split(['?', '#'])
            .next()
            .unwrap_or_default();
        let key: Key = (hash.to_string(), path.to_string(), kind);
        // A file served twice is read once.
        let added = (
            key.clone(),
            base.to_string(),
            origin.to_string(),
            response.map_header().map(str::to_string),
        );
        if !self.added.insert(added) {
            return None;
        }
        if let Some(scan) = self.cache.scans.get(&key) {
            return Some(Read::Scan {
                scan: Arc::clone(scan),
                first: false,
            });
        }
        if self.cache.scans.len() >= MAX_DOCUMENTS || self.bytes >= MAX_TOTAL_BYTES {
            self.skipped += 1;
            return Some(Read::Skipped);
        }
        let scan = match self.old.remove(&key) {
            Some(scan) => scan,
            None => match text_of(self.blobs, &key.0, &response.headers) {
                Ok(text) => {
                    self.cache.read += 1;
                    Arc::new(scan_document(kind, path, &text))
                }
                Err(Unread::TooBig) => {
                    return Some(Read::Failed(Left::TooBig { exchange: id }));
                }
                Err(Unread::Unreadable) => {
                    return Some(Read::Failed(Left::Unreadable { exchange: id }));
                }
            },
        };
        self.bytes += scan.bytes;
        self.cache.scans.insert(key, Arc::clone(&scan));
        Some(Read::Scan { scan, first: true })
    }
}

/// What the recorded JavaScript of `host` says. `host` is `scheme://host[:port]`, `host:port`,
/// or a bare name for every port of it. Its JavaScript is the script responses and the inline
/// scripts of the pages History holds from it, and the scripts from elsewhere that a `Referer`
/// says one of its pages loaded, whichever tool recorded them. A script's relative paths lead
/// to the origin of that `Referer`, else to the script's own.
///
/// This reads and sends nothing. It can take seconds: call it off the UI thread.
pub fn js_report(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    host: &str,
    cache: &mut JsCache,
) -> Result<JsReport, String> {
    let (name, port) = wanted_server(host)?;
    let rows = store.list_site_exchanges().map_err(|e| e.to_string())?;
    let mut reader = Reader {
        store,
        blobs,
        old: std::mem::take(&mut cache.scans),
        old_referers: std::mem::take(&mut cache.referers),
        cache,
        added: HashSet::new(),
        bytes: 0,
        skipped: 0,
    };
    let mut builder = Builder {
        report: JsReport {
            host: host.to_string(),
            ..JsReport::default()
        },
        endpoints: HashMap::new(),
        servers: Vec::new(),
        secrets: HashMap::new(),
        bad_addresses: 0,
        inline: HashSet::new(),
        packages: BTreeMap::new(),
    };
    // The maps the scripts point to.
    let mut maps: Vec<MapUse> = Vec::new();
    for row in &rows {
        if !(200..300).contains(&row.status_code) {
            continue;
        }
        let path = row.path.split(['?', '#']).next().unwrap_or_default();
        let scripted = matches!(row.mime_type, Some(MimeClass::Html | MimeClass::Script))
            || path.ends_with(".js")
            || path.ends_with(".mjs");
        if !scripted {
            continue;
        }
        let Some((origin, server)) = origin_of(row.scheme, &row.host) else {
            continue;
        };
        let wanted = |s: &Server| s.0 == name && port.is_none_or(|p| p == s.1);
        let own = wanted(&server);
        // A page of another host holds none of this one's scripts.
        if !own && matches!(row.mime_type, Some(MimeClass::Html)) {
            continue;
        }
        let key = (row.id, row.timestamp_ms);
        let known = reader.known_referer(key);
        if !own
            && let Some(page) = &known
            && !page.as_ref().is_some_and(|(_, s)| wanted(s))
        {
            continue;
        }
        let Some(response) = reader.response(row.id)? else {
            continue;
        };
        let kind = response.kind();
        let page = known.unwrap_or_else(|| {
            let page = (kind == Kind::Script).then(|| response.referer()).flatten();
            if reader.cache.referers.len() < MAX_REFERERS {
                reader.cache.referers.insert(key, page.clone());
            }
            page
        });
        if !own && !page.as_ref().is_some_and(|(_, s)| wanted(s)) {
            continue;
        }
        let base = page.map_or_else(|| origin.clone(), |(page, _)| page);
        let from = (!own).then_some(origin.as_str());
        match reader.read(&response, kind, &base, &origin) {
            Some(Read::Scan { scan, first }) => {
                builder.add(&scan, row.id, &base, from, first);
                if response.record.response_body_cut() {
                    builder.left(Left::CutInHistory { exchange: row.id });
                }
                match response.map_header().or(scan.map_ref.as_deref()) {
                    Some(inline) if inline.starts_with("data:") => {
                        let mut read = Scan::default();
                        take_map_ref(inline, &mut read);
                        let fresh = builder.inline.insert(inline.to_string());
                        builder.add(&read, row.id, &base, from, fresh);
                    }
                    Some(reference) => {
                        let url = Url::parse(&format!("{origin}{}", row.path))
                            .ok()
                            .filter(|_| reference.len() <= MAX_MAP_URL)
                            .and_then(|script| linkfinder::resolve(&script, reference))
                            .and_then(|url| Url::parse(&url).ok());
                        let Some(url) = url else {
                            builder.left(Left::MapRef { exchange: row.id });
                            continue;
                        };
                        let reach = if own && url.origin().ascii_serialization() == origin {
                            MapReach::Own
                        } else {
                            MapReach::Other
                        };
                        if let Some(known) = maps.iter_mut().find(|m| m.url == url) {
                            // Two scripts name it: the host's own says who it is.
                            if reach == MapReach::Own {
                                known.script = row.id;
                                known.reach = reach;
                                known.from = None;
                                known.base = base;
                            }
                        } else if maps.len() < MAX_MAPS {
                            maps.push(MapUse {
                                url,
                                script: row.id,
                                reach,
                                from: from.map(str::to_string),
                                base,
                            });
                        } else {
                            builder.left(Left::Maps);
                        }
                    }
                    None => {}
                }
            }
            Some(Read::Failed(left)) => builder.left(left),
            Some(Read::Skipped) | None => {}
        }
    }

    // The newest answer History has for each map, a 2xx one before any other.
    let mut answers: HashMap<(Server, String), (i64, u16)> = maps
        .iter()
        .filter_map(|m| Some(((server_of(&m.url)?, path_and_query(&m.url)), (0, 0))))
        .collect();
    let paths: HashSet<String> = answers.keys().map(|(_, path)| path.clone()).collect();
    for row in &rows {
        if row.status_code == 0 || row.method != "GET" || !paths.contains(&row.path) {
            continue;
        }
        let Some((_, server)) = origin_of(row.scheme, &row.host) else {
            continue;
        };
        if let Some(answer) = answers.get_mut(&(server, row.path.clone()))
            && (answer.0 == 0
                || !(200..300).contains(&answer.1) && (200..300).contains(&row.status_code))
        {
            *answer = (row.id, row.status_code);
        }
    }
    for MapUse {
        url,
        script,
        reach,
        from,
        base,
    } in maps
    {
        let answer = server_of(&url)
            .and_then(|server| answers.get(&(server, path_and_query(&url))))
            .copied()
            .filter(|(id, _)| *id != 0);
        let state = match answer {
            None => MapState::NotFetched,
            Some((exchange, status)) if !(200..300).contains(&status) => {
                MapState::Answered { exchange, status }
            }
            Some((exchange, _)) => match reader.response(exchange)? {
                Some(response) => match reader.read(&response, Kind::Map, &base, "") {
                    Some(Read::Scan { scan, first }) => {
                        builder.add(&scan, exchange, &base, from.as_deref(), first);
                        if scan.faults.is_empty() {
                            MapState::Read { exchange }
                        } else {
                            MapState::Unread { exchange }
                        }
                    }
                    Some(Read::Failed(left)) => {
                        builder.left(left);
                        MapState::Unread { exchange }
                    }
                    Some(Read::Skipped) => MapState::Unread { exchange },
                    // The same map under a second address.
                    None => MapState::Read { exchange },
                },
                None => MapState::Unread { exchange },
            },
        };
        builder.report.external_maps.push(ExternalMap {
            shown: shown(url.as_str()),
            handle: names_handle(url.as_str()),
            url: defused(url.into()),
            script,
            reach,
            state,
        });
    }
    if reader.skipped > 0 {
        builder.left(Left::Responses {
            count: reader.skipped,
        });
    }
    Ok(builder.finish(&rows))
}

/// An external map a script points to.
struct MapUse {
    url: Url,
    script: i64,
    reach: MapReach,
    /// The script's origin when it is not the host's own.
    from: Option<String>,
    /// Where the paths of its sources lead.
    base: String,
}

fn path_and_query(url: &Url) -> String {
    url.query()
        .map_or_else(|| url.path().to_string(), |q| format!("{}?{q}", url.path()))
}

/// Why a map was not read from the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MapRefusal {
    /// The address holds a `{{vault:…}}` handle.
    Handle,
    /// Another origin than the script's, and no scope the person declared holds it.
    Undeclared,
    /// The replay refused it or got no answer, with why.
    Send(String),
}

impl MapRefusal {
    #[must_use]
    pub fn words(&self) -> &str {
        match self {
            Self::Handle => "the address holds a vault handle",
            Self::Undeclared => "another origin than the script's, outside the declared scope",
            Self::Send(why) => why,
        }
    }
}

/// Ask for the [`ExternalMap::wanted`] maps of a report, those never asked first, one after
/// another, and at most [`MAX_MAP_FETCHES`] of them. Each exchange is recorded for the next
/// report to read; redirects are not followed.
///
/// The address is the target's choice, so it does not carry the person's rights. `policy` is
/// the workspace's scope. A [`MapReach::Own`] map goes as the person's own Repeater send
/// would, with `options`. Any other is asked only when a declared scope holds it, is judged as
/// an automatic tool's request (private, loopback and link-local addresses included), and
/// carries no session rule, login, cookie, hook or vault. An address holding a vault handle is
/// refused either way.
///
/// Returns each address tried or refused, with the status it answered or why not.
pub async fn fetch_source_maps(
    maps: &[ExternalMap],
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    options: ReplayOptions<'_>,
) -> Vec<(String, Result<u16, MapRefusal>)> {
    let own_policy = policy.for_operator();
    let other_policy = policy.for_automatic();
    let workspace = egress::workspace_controls();
    let bare = options
        .pipeline
        .or(workspace.as_deref())
        .map(egress::ProxyPipelineControls::as_given);
    let mut order: Vec<&ExternalMap> = maps.iter().filter(|m| m.wanted()).collect();
    order.sort_by_key(|m| m.state != MapState::NotFetched);
    let mut out = Vec::new();
    let mut sent = 0;
    for map in order {
        if sent == MAX_MAP_FETCHES {
            break;
        }
        let own = map.reach == MapReach::Own;
        let refusal = if map.handle {
            Some(MapRefusal::Handle)
        } else if !own && !other_policy.url_in_declared_scope(&map.url) {
            Some(MapRefusal::Undeclared)
        } else {
            None
        };
        if let Some(refusal) = refusal {
            out.push((map.url.clone(), Err(refusal)));
            continue;
        }
        let request = ReplayRequest {
            method: "GET".to_string(),
            url: map.url.clone(),
            headers: HeaderList::default(),
            body: Vec::new(),
        };
        let mut as_sent = options.clone();
        if !own {
            as_sent.vault_broker = None;
            as_sent.login = LoginUse::Off;
            as_sent.sessions = None;
            as_sent.pipeline = bare.as_ref();
        }
        let policy = if own { &own_policy } else { &other_policy };
        sent += 1;
        let status = replay_with_options(&request, policy, store, as_sent)
            .await
            .map(|response| response.status_code)
            .map_err(|e| MapRefusal::Send(shown(&e.to_string())));
        out.push((map.url.clone(), status));
    }
    out
}

#[cfg(test)]
#[path = "js_report_tests.rs"]
mod tests;
