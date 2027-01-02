//! Fail-closed target scope allowlist/denylist, advanced include/exclude URL rules, and an
//! IPv4/IPv6 SSRF guard.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::risk::{cidr, ip_in_cidr};
use crate::signed_scope::{Held, SignedRefusal, SignedScope};

/// Compiled-size cap for operator-written scope regexes.
const RULE_REGEX_SIZE_LIMIT: usize = 1 << 20;

/// Maximum URL path byte length accepted by path-scope normalization (64 KiB, CWE-400 bound).
pub const MAX_SCOPE_PATH_BYTES: usize = 64 * 1024;

/// Canonical, normalized URL path guaranteed to start with `'/'`, contain no dot segments,
/// no backslashes, no repeated slashes, no control characters, and no double-percent encoding.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalPath(String);

impl CanonicalPath {
    /// Borrow the canonical path string (always `"/"` or `"/seg1/seg2/..."` without trailing `'/'`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Iterate over non-empty path segments (empty iterator for root `"/"`).
    pub fn segments(&self) -> impl Iterator<Item = &str> {
        let trimmed = self.0.strip_prefix('/').unwrap_or(&self.0);
        trimmed.split('/').filter(|s| !s.is_empty())
    }

    /// Strict case-sensitive segment-boundary prefix match (used for `allow_paths`).
    ///
    /// Example: `"/api/v1"` matches `"/api/v1"` and `"/api/v1/users"`,
    /// but NOT `"/api/v10/users"`, `"/api/v1_admin"`, or `"/API/v1/users"`.
    #[must_use]
    pub fn matches_prefix(&self, prefix: &Self) -> bool {
        segments_start_with(self.segments(), prefix)
    }

    /// Case-insensitive segment-boundary prefix match with matrix-parameter stripping
    /// (used for `deny_paths` to prevent case-bypass and `;param` bypasses fail-closed).
    ///
    /// Example: `"/api/v1/admin"` denies `"/api/v1/admin"`, `"/api/v1/ADMIN/users"`,
    /// and `"/api/v1/admin;v=1/users"`, but does NOT deny `"/api/v1/administrator"`.
    #[must_use]
    pub fn matches_prefix_ignore_ascii_case(&self, prefix: &Self) -> bool {
        segments_start_with_ignore_ascii_case(self.segments(), prefix)
    }
}

fn segments_start_with<'a>(
    mut segments: impl Iterator<Item = &'a str>,
    prefix: &CanonicalPath,
) -> bool {
    prefix
        .segments()
        .all(|want| segments.next().is_some_and(|seg| seg == want))
}

fn segments_start_with_ignore_ascii_case<'a>(
    mut segments: impl Iterator<Item = &'a str>,
    prefix: &CanonicalPath,
) -> bool {
    prefix.segments().all(|want| {
        segments.next().is_some_and(|seg| {
            seg.eq_ignore_ascii_case(want)
                || strip_segment_matrix_suffix(seg).eq_ignore_ascii_case(want)
        })
    })
}

/// The segments of a decoded path as written: `..` kept, so a rule also holds for a server
/// that does not resolve it. Empty and `.` segments never lead elsewhere and are left out.
fn literal_segments(decoded: &str) -> impl Iterator<Item = &str> {
    decoded
        .split(['/', '\\'])
        .filter(|s| !s.is_empty() && *s != ".")
}

/// The readings of one URL path that an advanced rule's path regex judges: as written, as
/// [`Url`] puts it, and as a server that decodes and resolves it would take it. An include
/// must match every reading that differs; an exclude matches any of them.
#[derive(Debug)]
pub(crate) struct RulePath<'a> {
    typed: &'a str,
    url: &'a str,
    /// Decoded, dot segments and repeated slashes resolved, a trailing slash kept; `None`
    /// when the path cannot be normalised, which fails every path rule closed.
    resolved: Option<String>,
    /// Whether resolving changed more than percent-encoding.
    differs: bool,
}

impl<'a> RulePath<'a> {
    /// A path that reads one way.
    pub(crate) fn plain(path: &'a str) -> Self {
        Self {
            typed: path,
            url: path,
            resolved: Some(path.to_string()),
            differs: false,
        }
    }

    /// `typed` is the path of the URL as written, `url` what [`Url`] made of it.
    fn of(typed: Option<&'a str>, url: &'a str) -> Self {
        let resolved = typed.and_then(|typed| {
            let canonical = normalize_url_path(typed).ok()?;
            let decoded = decode_path(typed, false).ok()?;
            let mut resolved = canonical.0;
            if resolved != "/"
                && ["/", "\\", "/.", "/.."]
                    .iter()
                    .any(|e| decoded.ends_with(e))
            {
                resolved.push('/');
            }
            let differs = resolved != decoded;
            Some((resolved, differs))
        });
        let (resolved, differs) = match resolved {
            Some((resolved, differs)) => (Some(resolved), differs),
            None => (None, true),
        };
        Self {
            typed: typed.unwrap_or(url),
            url,
            resolved,
            differs,
        }
    }

    fn included_by(&self, re: &Regex) -> bool {
        re.is_match(self.url)
            && self.resolved.as_deref().is_some_and(|resolved| {
                !self.differs || (re.is_match(self.typed) && re.is_match(resolved))
            })
    }

    fn excluded_by(&self, re: &Regex) -> bool {
        re.is_match(self.url)
            || re.is_match(self.typed)
            || self.resolved.as_deref().is_none_or(|r| re.is_match(r))
    }
}

/// The path part of a written URL, as the rules read it.
fn typed_path(raw_url: &str) -> Option<&str> {
    extract_raw_url_path(raw_url.trim_matches(|c: char| c <= ' '))
}

/// Fail-closed errors returned when normalizing a URL path or scope path rule.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PathNormalizationError {
    #[error("path is empty")]
    EmptyPath,
    #[error("path must start with '/'")]
    MissingLeadingSlash,
    #[error("path length {len} exceeds maximum bound {max} bytes")]
    TooLong { len: usize, max: usize },
    #[error("path contains forbidden NUL byte")]
    NullByte,
    #[error("path contains forbidden ASCII control character")]
    ControlCharacter,
    #[error("path contains invalid or truncated percent-encoding")]
    InvalidPercentEncoding,
    #[error("path contains forbidden double percent-encoding")]
    DoublePercentEncoding,
    #[error("decoded path is not valid UTF-8")]
    InvalidUtf8,
    #[error("path contains forbidden dot-segment path parameter traversal")]
    PathParameterTraversal,
    #[error("path rule must not contain query or fragment delimiters")]
    RuleContainsQueryOrFragment,
    #[error("path rule must not contain backslash separators")]
    RuleContainsBackslash,
    #[error("path rule must not contain dot traversal segments")]
    RuleContainsDotSegment,
}

/// Normalize a raw HTTP URL path (with optional `?query` / `#fragment`) in strict `O(N)` time.
///
/// Fails closed on overlong inputs (`> MAX_SCOPE_PATH_BYTES`), NUL bytes (`\0` / `%00`),
/// ASCII control characters, invalid/truncated `%XX` escapes, double-percent encoding
/// (`%252e`, `%252f`, `%255c`, `%25%32%65`, etc.), invalid/overlong UTF-8 (`%c0%af`),
/// and Tomcat/Spring `;` or encoded `?`/`#` empty-base/dot-segment traversal (`..;foo`, `.;bar`, `;foo`, `..%3f`, `..%23`).
/// Resolves `.`, `..`, `%2e`/`%2E`, `%2f`/`%2F`, `%5c`/`%5C`, repeated slashes (`//`),
/// and backslashes (`\`) into a canonical segment-clean path.
pub fn normalize_url_path(raw_path: &str) -> Result<CanonicalPath, PathNormalizationError> {
    if raw_path.len() > MAX_SCOPE_PATH_BYTES {
        return Err(PathNormalizationError::TooLong {
            len: raw_path.len(),
            max: MAX_SCOPE_PATH_BYTES,
        });
    }
    let path_part = raw_path.split(['?', '#']).next().unwrap_or("");
    if path_part.is_empty() {
        return Err(PathNormalizationError::EmptyPath);
    }
    if !path_part.starts_with('/') && !path_part.starts_with('\\') {
        return Err(PathNormalizationError::MissingLeadingSlash);
    }
    canonicalize_path_slice(path_part, false)
}

/// Whether every server takes `path` for the path it is written as: no segment of it climbs or
/// stands still once decoded, and it decodes cleanly.
pub(crate) fn reads_one_way(path: &str) -> bool {
    normalize_url_path(path).is_ok()
        && decode_path(path, false)
            .is_ok_and(|decoded| !decoded.split(['/', '\\']).any(|s| s == "." || s == ".."))
}

fn normalize_path_rule(raw_rule: &str) -> Result<CanonicalPath, PathNormalizationError> {
    if raw_rule.len() > MAX_SCOPE_PATH_BYTES {
        return Err(PathNormalizationError::TooLong {
            len: raw_rule.len(),
            max: MAX_SCOPE_PATH_BYTES,
        });
    }
    let trimmed = raw_rule.trim_matches(' ');
    if trimmed.is_empty() {
        return Err(PathNormalizationError::EmptyPath);
    }
    if trimmed.contains(['?', '#']) {
        return Err(PathNormalizationError::RuleContainsQueryOrFragment);
    }
    if trimmed.contains('\\') {
        return Err(PathNormalizationError::RuleContainsBackslash);
    }
    if !trimmed.starts_with('/') {
        return Err(PathNormalizationError::MissingLeadingSlash);
    }
    canonicalize_path_slice(trimmed, true)
}

/// Percent-decode `path_part`, failing closed on anything a server might read differently.
fn decode_path(path_part: &str, reject_backslash: bool) -> Result<String, PathNormalizationError> {
    let bytes = path_part.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b == 0 {
            return Err(PathNormalizationError::NullByte);
        }
        if b < 0x20 || b == 0x7f {
            return Err(PathNormalizationError::ControlCharacter);
        }
        if b == b'%' {
            if i + 2 >= bytes.len() {
                return Err(PathNormalizationError::InvalidPercentEncoding);
            }
            let Some(hi) = hex_nibble(bytes[i + 1]) else {
                return Err(PathNormalizationError::InvalidPercentEncoding);
            };
            let Some(lo) = hex_nibble(bytes[i + 2]) else {
                return Err(PathNormalizationError::InvalidPercentEncoding);
            };
            let val = (hi << 4) | lo;
            if val == 0 {
                return Err(PathNormalizationError::NullByte);
            }
            if val < 0x20 || val == 0x7f {
                return Err(PathNormalizationError::ControlCharacter);
            }
            if reject_backslash && val == b'\\' {
                return Err(PathNormalizationError::RuleContainsBackslash);
            }
            decoded.push(val);
            i += 3;
        } else {
            decoded.push(b);
            i += 1;
        }
    }

    // Any '%' surviving in `decoded` came from '%25'. If followed by two ASCII hex digits
    // (including via '%25%32%65' -> '%2e'), fail closed as double percent-encoding.
    for idx in 0..decoded.len() {
        if decoded[idx] == b'%'
            && idx + 2 < decoded.len()
            && decoded[idx + 1].is_ascii_hexdigit()
            && decoded[idx + 2].is_ascii_hexdigit()
        {
            return Err(PathNormalizationError::DoublePercentEncoding);
        }
    }

    String::from_utf8(decoded).map_err(|_| PathNormalizationError::InvalidUtf8)
}

fn canonicalize_path_slice(
    path_part: &str,
    reject_dot_and_backslash: bool,
) -> Result<CanonicalPath, PathNormalizationError> {
    let decoded_str = decode_path(path_part, reject_dot_and_backslash)?;
    let mut segments: Vec<&str> = Vec::new();
    for seg in decoded_str.split(['/', '\\']) {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            if reject_dot_and_backslash {
                return Err(PathNormalizationError::RuleContainsDotSegment);
            }
            if seg == ".." {
                segments.pop();
            }
            continue;
        }
        if seg.contains([';', '?', '#']) {
            let base = strip_segment_matrix_suffix(seg);
            if base.is_empty() || base == "." || base == ".." {
                return Err(PathNormalizationError::PathParameterTraversal);
            }
        }
        segments.push(seg);
    }

    if segments.is_empty() {
        return Ok(CanonicalPath("/".to_string()));
    }

    let mut out = String::with_capacity(decoded_str.len().min(MAX_SCOPE_PATH_BYTES) + 1);
    for seg in segments {
        out.push('/');
        out.push_str(seg);
    }
    Ok(CanonicalPath(out))
}

#[inline]
const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[inline]
fn strip_segment_matrix_suffix(seg: &str) -> &str {
    seg.split([';', '?', '#']).next().unwrap_or(seg)
}

/// Extract the raw path substring from `raw_url` BEFORE `url::Url::parse` normalizes dot
/// segments, backslashes, or silently strips `\t`/`\r`/`\n` per WHATWG URL parsing.
fn extract_raw_url_path(raw_url: &str) -> Option<&str> {
    let scheme_end = raw_url.find("://")?;
    let after_scheme = &raw_url[scheme_end + 3..];
    let bytes = after_scheme.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'/' | b'\\' => {
                let tail = &after_scheme[idx..];
                let end = tail.find(['?', '#']).unwrap_or(tail.len());
                return Some(&tail[..end]);
            }
            b'?' | b'#' => return Some("/"),
            _ => {}
        }
    }
    Some("/")
}

/// Schemes an advanced [`ScopeRule`] covers. `Http` also covers `ws`, `Https` also covers `wss`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeProtocol {
    #[default]
    Any,
    Http,
    Https,
}

impl ScopeProtocol {
    fn covers(self, scheme: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Http => scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("ws"),
            Self::Https => {
                scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("wss")
            }
        }
    }
}

/// Whether an advanced rule adds URLs to scope or removes them from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeRuleKind {
    Include,
    Exclude,
}

/// One advanced scope rule as the operator writes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeRuleSpec {
    pub kind: ScopeRuleKind,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub protocol: ScopeProtocol,
    /// Exact host (a leading `*.` also matches subdomains), or with `host_regex` a regex that
    /// must match the whole host, case-insensitively. An exclude's regex also sees the host
    /// with its root dot, or an IPv6 address in brackets.
    pub host: String,
    #[serde(default)]
    pub host_regex: bool,
    /// Port the URL must use (explicit or the scheme default); `None` matches any port.
    #[serde(default)]
    pub port: Option<u16>,
    /// Regex matched from the start of the URL path (query excluded); empty matches every path.
    #[serde(default)]
    pub path: String,
}

const fn default_enabled() -> bool {
    true
}

/// Why a [`ScopeRuleSpec`] was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScopeRuleError {
    #[error("scope rule host is empty")]
    EmptyHost,
    #[error("scope rule port must be between 1 and 65535")]
    ZeroPort,
    #[error("invalid host regex: {0}")]
    HostRegex(String),
    #[error("invalid path regex: {0}")]
    PathRegex(String),
    #[error(transparent)]
    Host(#[from] HostEntryError),
    #[error("the host names port {host} and the port field {field}")]
    TwoPorts { host: u16, field: u16 },
}

/// Why an entry of the host lists, or the host of a rule, names no host.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HostEntryError {
    #[error("'{0}' is a URL: write the host alone, such as shop.example")]
    Url(String),
    #[error("'{0}' is a range of addresses, which only a denied or excluded host can be")]
    Range(String),
    #[error(
        "'{0}' is not a host: write shop.example, *.shop.example or an address, and :8443 after \
         it for one port"
    )]
    NotAHost(String),
}

/// Check what is about to be saved as the allowed and denied hosts. Blank entries say nothing.
///
/// # Errors
/// The first entry that names no host.
pub fn check_host_entries(allow: &[String], deny: &[String]) -> Result<(), HostEntryError> {
    let check = |hosts: &[String], denied: bool| {
        hosts
            .iter()
            .filter(|host| !host.trim().is_empty())
            .try_for_each(|host| host_entry(host, denied).map(drop))
    };
    check(allow, false)?;
    check(deny, true)
}

/// Where a [`ScopePolicy`] holds an entry that does not work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryPlace {
    Allow,
    Deny,
    /// The rule at this index.
    Rule(usize),
}

/// A saved entry that names no host. An allowed one lets nothing through; a denied or excluded
/// one blocks every host until it is corrected, since whom it was for cannot be told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnreadableEntry {
    pub place: EntryPlace,
    /// The entry as it is kept.
    pub entry: String,
    pub why: String,
    pub blocks: bool,
}

#[derive(Debug, Clone)]
enum HostMatcher {
    Exact(String),
    Pattern(Regex),
    /// Saved before the host was checked, and names none: an include matches nothing, an
    /// exclude every host.
    Unreadable(ScopeRuleError),
}

impl std::fmt::Display for ScopeRuleSpec {
    /// The rule as one line: `include https shop.example port 8443 path /api`, a regex host
    /// between slashes.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.kind {
            ScopeRuleKind::Include => "include ",
            ScopeRuleKind::Exclude => "exclude ",
        })?;
        f.write_str(match self.protocol {
            ScopeProtocol::Any => "",
            ScopeProtocol::Http => "http ",
            ScopeProtocol::Https => "https ",
        })?;
        if self.host_regex {
            write!(f, "/{}/", self.host)?;
        } else {
            f.write_str(&self.host)?;
        }
        if let Some(port) = self.port {
            write!(f, " port {port}")?;
        }
        if !self.path.is_empty() {
            write!(f, " path {}", self.path)?;
        }
        if !self.enabled {
            f.write_str(" (off)")?;
        }
        Ok(())
    }
}

/// A validated [`ScopeRuleSpec`] with its regexes compiled. (De)serializes as the spec; one
/// saved with a host that names none is read too ([`ScopePolicy::unreadable_entries`]).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "SavedRule", into = "ScopeRuleSpec")]
pub struct ScopeRule {
    spec: ScopeRuleSpec,
    host: HostMatcher,
    path: Option<Regex>,
}

/// A rule as it was saved.
#[derive(Deserialize)]
struct SavedRule(ScopeRuleSpec);

impl TryFrom<SavedRule> for ScopeRule {
    type Error = ScopeRuleError;

    fn try_from(SavedRule(mut spec): SavedRule) -> Result<Self, Self::Error> {
        spec.host = spec.host.trim().to_string();
        spec.path = spec.path.trim().to_string();
        if spec.host.is_empty() {
            return Err(ScopeRuleError::EmptyHost);
        }
        if spec.port == Some(0) {
            return Err(ScopeRuleError::ZeroPort);
        }
        let host = if spec.host_regex {
            HostMatcher::Pattern(
                compile_rule_regex(&format!("^(?:{})$", spec.host), true)
                    .map_err(ScopeRuleError::HostRegex)?,
            )
        } else {
            rule_host(&mut spec).map_or_else(HostMatcher::Unreadable, HostMatcher::Exact)
        };
        let path = if spec.path.is_empty() {
            None
        } else {
            Some(
                compile_rule_regex(&format!("^(?:{})", spec.path), false)
                    .map_err(ScopeRuleError::PathRegex)?,
            )
        };
        Ok(Self { spec, host, path })
    }
}

impl TryFrom<ScopeRuleSpec> for ScopeRule {
    type Error = ScopeRuleError;

    fn try_from(spec: ScopeRuleSpec) -> Result<Self, Self::Error> {
        let rule = Self::try_from(SavedRule(spec))?;
        match rule.host {
            HostMatcher::Unreadable(why) => Err(why),
            _ => Ok(rule),
        }
    }
}

/// The host of a rule without a regex, as it is compared. A port written after the host of an
/// include is the rule's port; an exclude with one covers every port of the host.
fn rule_host(spec: &mut ScopeRuleSpec) -> Result<String, ScopeRuleError> {
    let exclude = spec.kind == ScopeRuleKind::Exclude;
    let host = host_entry(&spec.host, exclude)?;
    if !exclude && let Some(port) = port_of(&host) {
        match spec.port {
            Some(field) if field != port => {
                return Err(ScopeRuleError::TwoPorts { host: port, field });
            }
            _ => spec.port = Some(port),
        }
        spec.host = host
            .rsplit_once(':')
            .map_or(host.as_str(), |(name, _)| name)
            .to_string();
    }
    Ok(strip_port(&host).to_string())
}

impl From<ScopeRule> for ScopeRuleSpec {
    fn from(rule: ScopeRule) -> Self {
        rule.spec
    }
}

impl ScopeRule {
    #[must_use]
    pub const fn spec(&self) -> &ScopeRuleSpec {
        &self.spec
    }

    /// Whether this is an exclude in use whose host cannot be read.
    fn blocks_unread(&self) -> bool {
        self.spec.enabled
            && self.spec.kind == ScopeRuleKind::Exclude
            && matches!(self.host, HostMatcher::Unreadable(_))
    }

    /// Whether the rule applies to `target`. Unknown URL parts (host-only checks such as a
    /// proxy CONNECT) let an include match, since some URL on that origin may be in scope,
    /// but never let an exclude match, since some URL may not be excluded.
    pub(crate) fn matches(&self, target: &RuleTarget<'_>) -> bool {
        if !self.spec.enabled {
            return false;
        }
        let include = self.spec.kind == ScopeRuleKind::Include;
        let protocol_ok = match target.scheme {
            Some(scheme) => self.spec.protocol.covers(scheme),
            None => include || self.spec.protocol == ScopeProtocol::Any,
        };
        let port_ok = self.spec.port.is_none_or(|want| target.port == Some(want));
        let host_ok = match &self.host {
            HostMatcher::Exact(rule) if include => host_matches(target.host, rule),
            HostMatcher::Exact(rule) => deny_matches(target.host, rule),
            HostMatcher::Unreadable(_) => !include,
            // An exclude covers every spelling of the host: a name with its root dot, an IPv6
            // address in brackets.
            HostMatcher::Pattern(re) => {
                re.is_match(target.host)
                    || (!include
                        && re.is_match(&if target.host.contains(':') {
                            format!("[{}]", target.host)
                        } else {
                            format!("{}.", target.host)
                        }))
            }
        };
        let path_ok = match (&self.path, &target.path) {
            (None, _) => true,
            (Some(re), Some(path)) if include => path.included_by(re),
            (Some(re), Some(path)) => path.excluded_by(re),
            (Some(_), None) => include,
        };
        protocol_ok && port_ok && host_ok && path_ok
    }
}

fn compile_rule_regex(pattern: &str, case_insensitive: bool) -> Result<Regex, String> {
    RegexBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .size_limit(RULE_REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| e.to_string())
}

/// The URL parts an advanced rule inspects; `None` means the caller only knows the host.
pub(crate) struct RuleTarget<'a> {
    pub(crate) scheme: Option<&'a str>,
    pub(crate) host: &'a str,
    pub(crate) port: Option<u16>,
    pub(crate) path: Option<&'a RulePath<'a>>,
}

/// Scheme, effective port and path of a parsed URL under evaluation.
struct UrlParts<'a> {
    scheme: &'a str,
    port: Option<u16>,
    path: RulePath<'a>,
}

/// Where a target sits relative to the configured scope, before risk and operator rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Membership {
    Denylisted,
    Excluded,
    /// No host allowlist and no enabled include rule: the scope says nothing yet.
    Unscoped,
    Outside,
    Inside,
}

/// Risk tier declared on every tool action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionRisk {
    Passive,
    Active,
    Intrusive,
}

impl ActionRisk {
    /// Classify an HTTP method into its default `ActionRisk` tier.
    /// Read-only methods (`GET`, `HEAD`, `OPTIONS`) are `Passive`; all mutating or
    /// unknown methods fail closed to `Active`.
    #[must_use]
    pub fn from_http_method(method: &str) -> Self {
        match method.trim().to_ascii_uppercase().as_str() {
            "GET" | "HEAD" | "OPTIONS" => Self::Passive,
            _ => Self::Active,
        }
    }
}

/// Decision returned by the Policy Gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum PolicyDecision {
    Allow,
    RequireApproval { reason: String },
    Deny { reason: String },
}

impl PolicyDecision {
    /// The stricter of two decisions: `Deny` over `RequireApproval` over `Allow`; `self` when
    /// they are as strict as each other.
    #[must_use]
    pub fn strictest(self, other: Self) -> Self {
        let rank = |d: &Self| match d {
            Self::Allow => 0,
            Self::RequireApproval { .. } => 1,
            Self::Deny { .. } => 2,
        };
        if rank(&other) > rank(&self) {
            other
        } else {
            self
        }
    }
}

/// The workspace store key of the scope saved in the workspace ([`SavedScope`]).
pub const SAVED_SCOPE_KEY: &str = "desktop_scope";

/// The scope as the workspace store holds it. In the desktop app its hosts stand in for
/// `penta.yaml`'s; the advanced rules exist only here.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SavedScope {
    /// Absent when only rules were saved: `penta.yaml`'s hosts stay in effect.
    #[serde(flatten)]
    pub hosts: Option<SavedHosts>,
    #[serde(default)]
    pub rules: Vec<ScopeRule>,
}

/// The host lists and lab switch of a [`SavedScope`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SavedHosts {
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    pub allow_loopback_lab: bool,
}

impl SavedScope {
    /// What a save of `policy` stores.
    #[must_use]
    pub fn of(policy: &ScopePolicy) -> Self {
        Self {
            hosts: Some(SavedHosts {
                allow: policy.allow_hosts().to_vec(),
                deny: policy.deny_hosts().to_vec(),
                allow_loopback_lab: policy.allow_loopback_lab(),
            }),
            rules: policy.rules().to_vec(),
        }
    }

    /// Append the rules not already there, keeping order. Returns how many were added.
    pub fn add_rules(&mut self, rules: &[ScopeRule]) -> usize {
        let before = self.rules.len();
        for rule in rules {
            if !self.rules.iter().any(|known| known.spec() == rule.spec()) {
                self.rules.push(rule.clone());
            }
        }
        self.rules.len() - before
    }
}

/// Fail-closed target scope: host allowlist/denylist plus ordered advanced include/exclude rules.
///
/// A target is in scope when it matches the host allowlist or an enabled include rule, and
/// matches neither the denylist nor an enabled exclude rule. With no allowlist entry and no
/// include rule, automated tools fail closed and the operator policy allows every host.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScopePolicy {
    allow_hosts: Vec<String>,
    deny_hosts: Vec<String>,
    /// The denied hosts that name none. While there is one every target is denied.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    unreadable_deny: Vec<String>,
    allow_loopback_lab: bool,
    /// Hard NIST SP 800-82 Rev. 3 passive-only safety lock (denies all Active/Intrusive actions).
    ///
    /// The lock checks the commands as written, not the files they run: a script or program
    /// file written by an earlier, separate command, or run by `make`, `npm run`, `cargo` or
    /// git hooks, cannot be inspected.
    #[serde(default)]
    passive_only_lock: bool,
    /// Optional URL path prefix allowlist (normalized segment-boundary prefixes; empty = allow all paths on allowed hosts).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    allow_paths: Vec<String>,
    /// Optional URL path prefix denylist (normalized segment-boundary prefixes; always takes precedence over `allow_paths`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    deny_paths: Vec<String>,
    #[serde(default)]
    rules: Vec<ScopeRule>,
    /// The signed scope this policy is held to ([`Self::with_signed_scope`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signed: Option<Held>,
    /// Set by [`Self::for_operator`]; never persisted.
    #[serde(skip)]
    operator: bool,
    /// Set by [`Self::with_agent_gate`]: these are an agent's sends. Never persisted.
    #[serde(skip)]
    pub(crate) agent: Option<std::sync::Arc<crate::effect::AgentGate>>,
}

impl ScopePolicy {
    /// An entry that names no host is kept as it is ([`Self::unreadable_entries`]): an allowed
    /// one matches nothing, and with a denied one every target is denied. Check new entries with
    /// [`check_host_entries`] before they get here.
    #[must_use]
    pub fn new(
        allow_hosts: Vec<String>,
        deny_hosts: Vec<String>,
        allow_loopback_lab: bool,
    ) -> Self {
        let mut unreadable_deny = Vec::new();
        Self {
            allow_hosts: allow_hosts
                .into_iter()
                // Kept as written when it names no host: spelled as a URL would, `172.16`
                // is the host 172.0.0.16, which nobody allowed.
                .map(|h| host_entry(&h, false).unwrap_or_else(|_| h.trim().to_ascii_lowercase()))
                .collect(),
            deny_hosts: deny_hosts
                .into_iter()
                .map(|h| {
                    host_entry(&h, true).unwrap_or_else(|_| {
                        let kept = h.trim().to_ascii_lowercase();
                        if !kept.is_empty() {
                            unreadable_deny.push(kept.clone());
                        }
                        kept
                    })
                })
                .collect(),
            unreadable_deny,
            allow_loopback_lab,
            passive_only_lock: false,
            allow_paths: Vec::new(),
            deny_paths: Vec::new(),
            rules: Vec::new(),
            signed: None,
            operator: false,
            agent: None,
        }
    }

    /// This policy with other host lists. Rules, locks and the signed scope it is held to stay.
    #[must_use]
    pub fn with_hosts(&self, allow: Vec<String>, deny: Vec<String>, loopback_lab: bool) -> Self {
        let hosts = Self::new(allow, deny, loopback_lab);
        Self {
            allow_hosts: hosts.allow_hosts,
            deny_hosts: hosts.deny_hosts,
            unreadable_deny: hosts.unreadable_deny,
            allow_loopback_lab: hosts.allow_loopback_lab,
            ..self.clone()
        }
    }

    /// The policy of a proxy that records every host a person's browser asks for: no allowlist
    /// and no rules. The denylist, the locks and the dates of a signed scope stay.
    #[must_use]
    pub fn opened(&self) -> Self {
        Self {
            allow_hosts: Vec::new(),
            allow_paths: Vec::new(),
            deny_paths: Vec::new(),
            rules: Vec::new(),
            operator: true,
            ..self.clone()
        }
    }

    pub(crate) fn held_to(mut self, signed: Option<Held>) -> Self {
        self.signed = signed;
        self
    }

    /// The signed scope this policy is held to.
    #[must_use]
    pub fn signed_scope(&self) -> Option<&SignedScope> {
        self.signed.as_ref().map(Held::scope)
    }

    /// Why a signed scope lets nothing be sent now: its dates do not hold, or it cannot be
    /// relied on. Every decision on a target asks this, and so does whatever starts something
    /// that can reach the network without naming a target: while there is a reason, a known
    /// network program ([`crate::evaluate_shell_command_with_policy`]) and a plugin action with
    /// a network are refused, and other programs run offline ([`Self::lets_programs_online`]).
    #[must_use]
    pub fn signed_refusal(&self) -> Option<String> {
        self.signed_refusal_why().map(|why| why.to_string())
    }

    /// [`Self::signed_refusal`], for who says it in other words or acts on the kind.
    #[must_use]
    pub fn signed_refusal_why(&self) -> Option<SignedRefusal> {
        self.signed.as_ref()?.refusal()
    }

    /// Whether a program Penta starts without knowing what it does may have the network.
    #[must_use]
    pub fn lets_programs_online(&self) -> bool {
        !self.passive_only_lock() && self.signed_refusal_why().is_none()
    }

    /// Whether what is in effect is still what the signed scope allows. Somebody who allows
    /// other hosts by hand, or lets a denied one through, no longer has a signature for them;
    /// the dates go on holding. Denied hosts and exclude rules on top of the signed ones only
    /// take away, so they leave it signed.
    #[must_use]
    pub fn is_as_signed(&self) -> bool {
        let Some(SignedScope::Trusted(signed)) = self.signed_scope() else {
            return false;
        };
        let signed = signed.spec.hosts();
        let set = |hosts: &[String]| hosts.iter().cloned().collect::<BTreeSet<_>>();
        self.rules
            .iter()
            .all(|rule| rule.spec().kind == ScopeRuleKind::Exclude)
            && !self.has_path_rules()
            && self.allow_loopback_lab == signed.allow_loopback_lab
            && set(&self.allow_hosts) == set(&signed.allow_hosts)
            && set(&self.deny_hosts).is_superset(&set(&signed.deny_hosts))
    }

    /// Policy for traffic a person drives by hand: their own browser through the proxy and
    /// Repeater. An empty allowlist allows every host, and dial-time private/loopback address
    /// checks are off, because the operator can reach those addresses directly anyway.
    /// The denylist and `passive_only_lock` still apply. Automated tools keep the fail-closed policy.
    #[must_use]
    pub fn for_operator(&self) -> Self {
        Self {
            operator: true,
            ..self.clone()
        }
    }

    /// This policy as automated tools judge by it, whoever handed it in: [`Self::for_operator`]
    /// undone. For a request whose address someone else chose.
    #[must_use]
    pub fn for_automatic(&self) -> Self {
        Self {
            operator: false,
            ..self.clone()
        }
    }

    /// The policy the steps of a saved login go under: scope and the locks, without the write
    /// approval asked of an agent, since a person saved the steps.
    #[must_use]
    pub fn for_login_step(&self) -> Self {
        Self {
            agent: None,
            ..self.clone()
        }
    }

    /// Whether `host` (optionally `host:port`) matches the denylist. An IPv6 address that
    /// carries an IPv4 one (mapped, NAT64, 6to4, ...) is that IPv4 address here.
    #[must_use]
    pub fn denies(&self, host: &str) -> bool {
        self.denylisted(&normalize_host_rule(host))
    }

    fn denylisted(&self, normalized: &str) -> bool {
        !self.unreadable_deny.is_empty()
            || self.deny_hosts.iter().any(|d| deny_matches(normalized, d))
    }

    /// Why [`Self::denies`] denies `host`.
    pub(crate) fn denylisted_reason(&self, host: &str) -> String {
        self.unreadable_deny.first().map_or_else(
            || format!("target '{host}' matches workspace denylist"),
            |entry| {
                format!(
                    "'{entry}' on the workspace denylist is not a host, so nothing is sent until \
                     it is corrected (fail-closed)"
                )
            },
        )
    }

    /// The saved entries that do not work, for telling the person: what each says and whether
    /// it blocks every host.
    #[must_use]
    pub fn unreadable_entries(&self) -> Vec<UnreadableEntry> {
        let hosts = |place, entries: &[String], denied: bool| {
            entries
                .iter()
                .filter(|entry| !entry.is_empty())
                .filter_map(|entry| {
                    Some(UnreadableEntry {
                        place,
                        entry: entry.clone(),
                        why: host_entry(entry, denied).err()?.to_string(),
                        blocks: denied,
                    })
                })
                .collect::<Vec<_>>()
        };
        let mut found = hosts(EntryPlace::Allow, &self.allow_hosts, false);
        found.extend(hosts(EntryPlace::Deny, &self.deny_hosts, true));
        for (i, rule) in self.rules.iter().enumerate() {
            if let HostMatcher::Unreadable(why) = &rule.host {
                found.push(UnreadableEntry {
                    place: EntryPlace::Rule(i),
                    entry: rule.spec.host.clone(),
                    why: why.to_string(),
                    blocks: rule.blocks_unread(),
                });
            }
        }
        found
    }

    /// Whether `host` (optionally `host:port`) is inside the workspace scope, ignoring action risk.
    /// Include rules with a path or protocol count here, since some URL on the host may match.
    #[must_use]
    pub fn in_scope(&self, host: &str) -> bool {
        let normalized = normalize_host_rule(host);
        if normalized.is_empty() {
            return false;
        }
        self.membership_allows(self.classify(&normalized, None))
    }

    /// Whether a full URL is inside the workspace scope, ignoring action risk. Path, protocol
    /// and port of advanced rules as well as path prefix rules all apply. Malformed or
    /// non-HTTP(S)/WS URLs are out of scope.
    #[must_use]
    pub fn url_in_scope(&self, raw_url: &str) -> bool {
        if self.has_path_rules() && raw_url.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return false;
        }
        let Ok(parsed) = parse_scope_url(raw_url) else {
            return false;
        };
        let host = parsed.host_str().unwrap_or_default();
        let port = parsed.port_or_known_default();
        let parts = UrlParts {
            scheme: parsed.scheme(),
            port,
            path: self.rule_path(raw_url, parsed.path()),
        };
        let with_port = normalize_host_rule(&join_host_port(host, port));
        let mut membership = self.classify(&with_port, Some(&parts));
        if membership == Membership::Outside && port.is_some() {
            membership = self.classify(&normalize_host_rule(host), Some(&parts));
        }
        if !self.membership_allows(membership) {
            return false;
        }
        if self.has_path_rules() {
            let Some(raw_path) = extract_raw_url_path(raw_url) else {
                return false;
            };
            if !matches!(self.evaluate_path(raw_path), PolicyDecision::Allow)
                || !matches!(self.evaluate_path(parsed.path()), PolicyDecision::Allow)
            {
                return false;
            }
        }
        true
    }

    /// Replace the advanced include/exclude rules, keeping their order.
    #[must_use]
    pub fn with_rules(mut self, rules: Vec<ScopeRule>) -> Self {
        self.rules = rules;
        self
    }

    #[must_use]
    pub fn rules(&self) -> &[ScopeRule] {
        &self.rules
    }

    /// Whether `raw_url` is in a scope the workspace declared: [`Self::url_in_scope`], but an
    /// empty scope (no host allowlist entry, no enabled include rule) holds nothing, even for
    /// the operator. For rules that act only on in-scope traffic.
    #[must_use]
    pub fn url_in_declared_scope(&self, raw_url: &str) -> bool {
        !self.is_unscoped() && self.url_in_scope(raw_url)
    }

    /// No host allowlist entry and no enabled include rule.
    fn is_unscoped(&self) -> bool {
        self.allow_hosts.is_empty()
            && !self
                .rules
                .iter()
                .any(|r| r.spec.enabled && r.spec.kind == ScopeRuleKind::Include)
    }

    const fn membership_allows(&self, membership: Membership) -> bool {
        match membership {
            Membership::Inside => true,
            Membership::Unscoped => self.operator,
            Membership::Denylisted | Membership::Excluded | Membership::Outside => false,
        }
    }

    /// The readings of a URL's path the advanced rules judge; worked out only when some rule
    /// names a path.
    fn rule_path<'a>(&self, raw_url: &'a str, url_path: &'a str) -> RulePath<'a> {
        if self.rules.iter().any(|r| r.path.is_some()) {
            RulePath::of(typed_path(raw_url), url_path)
        } else {
            RulePath::plain("")
        }
    }

    /// Classify a normalized `host[:port]`; `url` carries the rest of the URL when known.
    fn classify(&self, normalized: &str, url: Option<&UrlParts<'_>>) -> Membership {
        if self.denylisted(normalized) {
            return Membership::Denylisted;
        }
        let target = RuleTarget {
            scheme: url.map(|u| u.scheme),
            host: strip_port(normalized),
            port: url.map_or_else(|| port_of(normalized), |u| u.port),
            path: url.map(|u| &u.path),
        };
        let matching = |kind: ScopeRuleKind| {
            self.rules
                .iter()
                .any(|r| r.spec.kind == kind && r.matches(&target))
        };
        if matching(ScopeRuleKind::Exclude) {
            return Membership::Excluded;
        }
        if self.is_unscoped() {
            return Membership::Unscoped;
        }
        if self.allow_hosts.iter().any(|a| host_matches(normalized, a))
            || matching(ScopeRuleKind::Include)
        {
            Membership::Inside
        } else {
            Membership::Outside
        }
    }

    #[must_use]
    pub const fn with_passive_only_lock(mut self, locked: bool) -> Self {
        self.passive_only_lock = locked;
        self
    }

    /// Attach normalized URL path prefix allowlist and denylist rules.
    ///
    /// Valid rules are canonicalized (e.g. `"/api/v1/"` -> `"/api/v1"`). Invalid rules are
    /// retained verbatim so evaluation fails closed rather than silently dropping a rule.
    #[must_use]
    pub fn with_path_rules(mut self, allow_paths: Vec<String>, deny_paths: Vec<String>) -> Self {
        self.allow_paths = canonicalize_rule_list(allow_paths);
        self.deny_paths = canonicalize_rule_list(deny_paths);
        self
    }

    /// Attach URL path prefix allowlist rules.
    #[must_use]
    pub fn with_allow_paths(mut self, allow_paths: Vec<String>) -> Self {
        self.allow_paths = canonicalize_rule_list(allow_paths);
        self
    }

    /// Attach URL path prefix denylist rules (takes precedence over `allow_paths`).
    #[must_use]
    pub fn with_deny_paths(mut self, deny_paths: Vec<String>) -> Self {
        self.deny_paths = canonicalize_rule_list(deny_paths);
        self
    }

    #[must_use]
    pub fn passive_only_lock(&self) -> bool {
        self.passive_only_lock
            || self
                .signed_scope()
                .and_then(SignedScope::scope)
                .is_some_and(|signed| signed.spec.passive_only_lock)
    }

    #[must_use]
    pub const fn allow_loopback_lab(&self) -> bool {
        self.allow_loopback_lab
    }

    #[must_use]
    pub fn allow_hosts(&self) -> &[String] {
        &self.allow_hosts
    }

    #[must_use]
    pub fn deny_hosts(&self) -> &[String] {
        &self.deny_hosts
    }

    #[must_use]
    pub fn allow_paths(&self) -> &[String] {
        &self.allow_paths
    }

    #[must_use]
    pub fn deny_paths(&self) -> &[String] {
        &self.deny_paths
    }

    #[must_use]
    pub fn has_path_rules(&self) -> bool {
        !self.allow_paths.is_empty() || !self.deny_paths.is_empty()
    }

    /// Evaluate a raw URL path against configured `deny_paths` and `allow_paths`.
    ///
    /// When neither `allow_paths` nor `deny_paths` is configured, returns `PolicyDecision::Allow`
    /// for backwards compatibility with host-only policies. When any path rule is configured,
    /// normalization and rule matching fail closed, with `deny_paths` taking strict precedence.
    #[must_use]
    pub fn evaluate_path(&self, raw_path: &str) -> PolicyDecision {
        if !self.has_path_rules() {
            return PolicyDecision::Allow;
        }
        // Both readings: resolved, and as written with its dot segments kept, since a server
        // may do either.
        let path_part = raw_path.split(['?', '#']).next().unwrap_or("");
        let readings = normalize_url_path(raw_path)
            .and_then(|canonical| Ok((canonical, decode_path(path_part, false)?)));
        let (canonical, literal) = match readings {
            Ok(readings) => readings,
            Err(err) => {
                return PolicyDecision::Deny {
                    reason: format!("URL path rejected by scope normalizer (fail-closed): {err}"),
                };
            }
        };

        for raw_deny in &self.deny_paths {
            let deny_rule = match normalize_path_rule(raw_deny) {
                Ok(rule) => rule,
                Err(err) => {
                    return PolicyDecision::Deny {
                        reason: format!(
                            "invalid deny_paths scope rule '{raw_deny}' (fail-closed): {err}"
                        ),
                    };
                }
            };
            if canonical.matches_prefix_ignore_ascii_case(&deny_rule)
                || segments_start_with_ignore_ascii_case(literal_segments(&literal), &deny_rule)
            {
                return PolicyDecision::Deny {
                    reason: format!(
                        "path '{}' matches workspace path denylist '{}'",
                        canonical.as_str(),
                        deny_rule.as_str()
                    ),
                };
            }
        }

        if !self.allow_paths.is_empty() {
            let mut matched = false;
            for raw_allow in &self.allow_paths {
                let allow_rule = match normalize_path_rule(raw_allow) {
                    Ok(rule) => rule,
                    Err(err) => {
                        return PolicyDecision::Deny {
                            reason: format!(
                                "invalid allow_paths scope rule '{raw_allow}' (fail-closed): {err}"
                            ),
                        };
                    }
                };
                if canonical.matches_prefix(&allow_rule)
                    && segments_start_with(literal_segments(&literal), &allow_rule)
                {
                    matched = true;
                }
            }
            if !matched {
                return PolicyDecision::Deny {
                    reason: format!(
                        "path '{}' is outside workspace path allowlist",
                        canonical.as_str()
                    ),
                };
            }
        }

        PolicyDecision::Allow
    }

    /// Evaluate an HTTP request targeting `(host, raw_path)` using `method` against host scope,
    /// path prefix rules, and HTTP method risk (`passive_only_lock`).
    #[must_use]
    pub fn evaluate_http_request(
        &self,
        host: &str,
        raw_path: &str,
        method: &str,
    ) -> PolicyDecision {
        let risk = ActionRisk::from_http_method(method);
        let host_decision = self.evaluate_host(host, risk);
        if matches!(host_decision, PolicyDecision::Deny { .. }) {
            return host_decision;
        }
        if let PolicyDecision::Deny { reason } = self.evaluate_path(raw_path) {
            return PolicyDecision::Deny { reason };
        }
        host_decision
    }

    /// Evaluate an action's risk tier against policy (enforcing `passive_only_lock` and a signed
    /// scope fail-closed even when no target host is attached to the action).
    #[must_use]
    pub fn evaluate_action_risk(&self, risk: ActionRisk, subject: &str) -> PolicyDecision {
        let label = subject.trim();
        let display = if label.is_empty() { "action" } else { label };
        if risk != ActionRisk::Passive
            && let Some(reason) = self.signed_refusal()
        {
            return PolicyDecision::Deny { reason };
        }
        if self.passive_only_lock() && risk != ActionRisk::Passive {
            return PolicyDecision::Deny {
                reason: format!(
                    "passive_only_lock is active (NIST SP 800-82 safety lock): {risk:?} action against '{display}' denied"
                ),
            };
        }
        match risk {
            ActionRisk::Passive | ActionRisk::Active => PolicyDecision::Allow,
            ActionRisk::Intrusive => PolicyDecision::RequireApproval {
                reason: format!(
                    "intrusive action against '{display}' requires explicit operator approval"
                ),
            },
        }
    }

    /// Evaluate an HTTP request targeting `host` using `method` (fail-closed for mutating or
    /// unknown methods under `passive_only_lock`).
    #[must_use]
    pub fn evaluate_http_method(&self, host: &str, method: &str) -> PolicyDecision {
        let risk = ActionRisk::from_http_method(method);
        self.evaluate_host(host, risk)
    }

    /// Evaluate whether an action targeting `host` at `risk` is permitted.
    /// Empty allowlist fails closed.
    #[must_use]
    pub fn evaluate_host(&self, host: &str, risk: ActionRisk) -> PolicyDecision {
        self.evaluate_internal(host, None, risk).decision
    }

    fn evaluate_internal(
        &self,
        host: &str,
        url: Option<&UrlParts<'_>>,
        risk: ActionRisk,
    ) -> HostEvalResult {
        let normalized = normalize_host_rule(host);
        let deny = |reason: String, not_in_allowlist_only: bool| HostEvalResult {
            decision: PolicyDecision::Deny { reason },
            not_in_allowlist_only,
        };
        if normalized.is_empty() {
            return deny(
                "empty target host rejected (fail-closed)".to_string(),
                false,
            );
        }
        if self.is_unscoped() && !self.operator {
            return deny(
                "workspace scope allowlist is empty (fail-closed)".to_string(),
                false,
            );
        }
        match self.classify(&normalized, url) {
            Membership::Denylisted => deny(self.denylisted_reason(&normalized), false),
            Membership::Excluded => deny(
                self.rules.iter().find(|r| r.blocks_unread()).map_or_else(
                    || format!("target '{normalized}' matches a scope exclude rule"),
                    |rule| {
                        format!(
                            "the scope exclude rule for '{}' names no host, so it blocks every \
                             host until it is corrected (fail-closed)",
                            rule.spec.host
                        )
                    },
                ),
                false,
            ),
            Membership::Outside => deny(
                format!("target '{normalized}' is outside workspace scope"),
                true,
            ),
            Membership::Unscoped | Membership::Inside => match self.signed_refusal() {
                Some(reason) => deny(reason, false),
                None => HostEvalResult {
                    decision: self.evaluate_action_risk(risk, &normalized),
                    not_in_allowlist_only: false,
                },
            },
        }
    }

    /// Evaluate a full URL (scheme + host + optional port + path + normalized URL path prefix rules)
    /// against scope policy.
    #[must_use]
    pub fn evaluate_url(&self, raw_url: &str, risk: ActionRisk) -> PolicyDecision {
        if self.has_path_rules() && raw_url.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return PolicyDecision::Deny {
                reason: "target URL contains forbidden control characters (fail-closed)"
                    .to_string(),
            };
        }
        let parsed = match parse_scope_url(raw_url) {
            Ok(parsed) => parsed,
            Err(reason) => return PolicyDecision::Deny { reason },
        };
        let host = parsed.host_str().unwrap_or_default();
        let effective_port = parsed.port_or_known_default();
        let parts = UrlParts {
            scheme: parsed.scheme(),
            port: effective_port,
            path: self.rule_path(raw_url, parsed.path()),
        };
        let eval =
            self.evaluate_internal(&join_host_port(host, effective_port), Some(&parts), risk);
        let host_decision = if eval.not_in_allowlist_only && effective_port.is_some() {
            // Only fall back to bare host when denial was solely "outside allowlist"
            // (NEVER bypass an explicit port-specific denylist match!).
            self.evaluate_internal(host, Some(&parts), risk).decision
        } else {
            eval.decision
        };
        if matches!(host_decision, PolicyDecision::Deny { .. }) {
            return host_decision;
        }
        if self.has_path_rules() {
            let Some(raw_path) = extract_raw_url_path(raw_url) else {
                return PolicyDecision::Deny {
                    reason: format!("unable to extract URL path from '{raw_url}' (fail-closed)"),
                };
            };
            if let PolicyDecision::Deny { reason } = self.evaluate_path(raw_path) {
                return PolicyDecision::Deny { reason };
            }
            if let PolicyDecision::Deny { reason } = self.evaluate_path(parsed.path()) {
                return PolicyDecision::Deny { reason };
            }
        }
        host_decision
    }

    /// Validate a dial-time resolved IP address against SSRF/metadata/private ranges.
    #[must_use]
    pub fn is_dial_ip_allowed(&self, ip: IpAddr) -> bool {
        if self.operator {
            return !ip.is_unspecified();
        }
        self.is_public_or_lab_ip(ip)
    }

    /// The IP-class rules alone, which [`Self::for_operator`] does not switch off: private,
    /// link-local, metadata and reserved ranges are refused, and loopback unless the loopback
    /// lab is on.
    pub(crate) fn is_public_or_lab_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.is_ipv4_allowed(v4),
            IpAddr::V6(v6) => self.is_ipv6_allowed(v6),
        }
    }

    fn is_ipv4_allowed(&self, ip: Ipv4Addr) -> bool {
        if ip.is_loopback() {
            return self.allow_loopback_lab;
        }
        let octets = ip.octets();
        !(octets[0] == 0
            || ip.is_private()
            || ip.is_link_local()
            || ip.is_unspecified()
            || ip.is_broadcast()
            || ip.is_multicast()
            || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
            || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
            || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
            || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
            || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
            || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
            || octets[0] >= 240)
    }

    fn is_ipv6_allowed(&self, ip: Ipv6Addr) -> bool {
        if ip.is_loopback() {
            return self.allow_loopback_lab;
        }
        if ip.is_unspecified() {
            return false;
        }
        if let Some(embedded) = embedded_ipv4(ip) {
            return self.is_ipv4_allowed(embedded);
        }
        let segs = ip.segments();
        // NAT64 local-use prefix 64:ff9b:1::/48 -> block completely as private translation range
        if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
            return false;
        }
        // Teredo 2001:0000::/32
        if segs[0] == 0x2001 && segs[1] == 0x0000 {
            return false;
        }
        // Discard-Only 100::/64
        if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
            return false;
        }
        // Documentation 2001:db8::/32
        if segs[0] == 0x2001 && segs[1] == 0x0db8 {
            return false;
        }
        // Deprecated Site-Local fec0::/10
        if (segs[0] & 0xffc0) == 0xfec0 {
            return false;
        }
        !(ip.is_multicast() || (segs[0] & 0xfe00) == 0xfc00 || (segs[0] & 0xffc0) == 0xfe80)
    }
}

struct HostEvalResult {
    decision: PolicyDecision,
    not_in_allowlist_only: bool,
}

fn canonicalize_rule_list(rules: Vec<String>) -> Vec<String> {
    rules
        .into_iter()
        .map(|raw| match normalize_path_rule(&raw) {
            Ok(canonical) => canonical.0,
            Err(_) => raw,
        })
        .collect()
}

/// An entry of the host lists as targets are compared with it: `shop.example`,
/// `*.shop.example`, an address, each with an optional `:port`, or, where hosts are `denied`, a
/// range of addresses. What a person means to block is read generously, since a wrong guess only
/// blocks more: a URL stands for its host, and `.shop.example` for `*.shop.example`.
fn host_entry(raw: &str, denied: bool) -> Result<String, HostEntryError> {
    let entry = raw.trim().to_ascii_lowercase();
    let not_a_host = || HostEntryError::NotAHost(entry.clone());
    let (has_scheme, rest) = entry
        .split_once("://")
        .map_or((false, entry.as_str()), |(_, rest)| (true, rest));
    if let Some(range) = cidr(rest) {
        return if denied {
            Ok(range)
        } else {
            Err(HostEntryError::Range(entry))
        };
    }
    let (authority, path) = rest.split_at(rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len()));
    if !denied && (has_scheme || !path.is_empty() || authority.contains('@')) {
        return Err(HostEntryError::Url(entry));
    }
    let host = authority.rsplit('@').next().unwrap_or(authority);
    let (name, port) = if let Some(inside) = host.strip_prefix('[') {
        let (address, after) = inside.split_once(']').ok_or_else(not_a_host)?;
        if address.parse::<Ipv6Addr>().is_err() {
            return Err(not_a_host());
        }
        let port = match after {
            "" => None,
            after => Some(after.strip_prefix(':').ok_or_else(not_a_host)?),
        };
        (&host[..address.len() + 2], port)
    } else if host.parse::<Ipv6Addr>().is_ok() {
        (host, None)
    } else {
        host.split_once(':')
            .map_or((host, None), |(name, port)| (name, Some(port)))
    };
    let (name, is_address) = if name.contains(':') {
        (name.to_string(), true)
    } else {
        named_host(name, denied).ok_or_else(not_a_host)?
    };
    // `10.0.0.0/33` and `10.0.0.0/255.0.0.0` are ranges gone wrong, not one address.
    if is_address && path[path.len().min(1)..].starts_with(|c: char| c.is_ascii_digit()) {
        return Err(not_a_host());
    }
    match port {
        None => Ok(name),
        Some(port) => match port.parse::<u16>() {
            Ok(port) if port > 0 => Ok(format!("{name}:{port}")),
            _ => Err(not_a_host()),
        },
    }
}

/// The name or IPv4 address in an entry as URLs spell it, and whether it is an address.
fn named_host(text: &str, denied: bool) -> Option<(String, bool)> {
    let text = text.trim_end_matches('.');
    let under = text
        .strip_prefix("*.")
        .or_else(|| text.strip_prefix('.').filter(|_| denied));
    let name = under.unwrap_or(text);
    let (spelled, is_address) = match url::Host::parse(name).ok()? {
        url::Host::Domain(domain) => (domain.trim_end_matches('.').to_string(), false),
        url::Host::Ipv4(ip) => {
            let spelled = ip.to_string();
            // `10.1` is an address to a URL, and the start of many to a person.
            let whole = name.matches('.').count() == 3
                || name.starts_with("0x")
                || name.parse::<u32>().is_ok_and(|n| n > 0xff_ffff);
            if spelled != name && (under.is_some() || !whole) {
                return None;
            }
            (spelled, true)
        }
        url::Host::Ipv6(_) => return None,
    };
    let is_name = spelled
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        && spelled.split('.').all(|label| !label.is_empty());
    is_name.then(|| {
        if under.is_some() {
            (format!("*.{spelled}"), is_address)
        } else {
            (spelled, is_address)
        }
    })
}

/// A target's `host[:port]` as it is compared: lowercase, without the DNS root dot, so that
/// `Example.com.:443` and `example.com:443` are the same, and spelled as URLs spell it.
fn normalize_host_rule(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if rule_has_port(&lower)
        && let Some((host, port)) = lower.rsplit_once(':')
    {
        return format!("{}:{port}", url_spelling(host.trim_end_matches('.')));
    }
    url_spelling(lower.trim_end_matches('.')).into_owned()
}

/// `xn--` for a name in another script, four numbers for an IPv4 address written otherwise.
fn url_spelling(name: &str) -> Cow<'_, str> {
    if name.is_ascii() && !name.starts_with(|c: char| c.is_ascii_digit()) {
        return Cow::Borrowed(name);
    }
    match url::Host::parse(name) {
        Ok(url::Host::Domain(domain)) => Cow::Owned(domain.trim_end_matches('.').to_string()),
        Ok(url::Host::Ipv4(ip)) => Cow::Owned(ip.to_string()),
        Ok(url::Host::Ipv6(_)) | Err(_) => Cow::Borrowed(name),
    }
}

fn rule_has_port(rule: &str) -> bool {
    if rule.starts_with('[') {
        rule.contains("]:")
    } else {
        rule.bytes().filter(|&b| b == b':').count() == 1
    }
}

fn host_matches(host: &str, rule: &str) -> bool {
    if let Some(suffix) = rule.strip_prefix("*.") {
        let host_no_port = strip_port(host);
        let name = strip_port(suffix);
        (!rule_has_port(suffix) || port_of(host) == port_of(suffix))
            && host_no_port
                .strip_suffix(name)
                .is_some_and(|under| under.is_empty() || under.ends_with('.'))
    } else if rule_has_port(rule) {
        host == rule
    } else {
        strip_port(host) == strip_port(rule)
    }
}

/// [`host_matches`], a range that holds the address, and two IP literals naming the same
/// destination however spelled.
fn deny_matches(host: &str, rule: &str) -> bool {
    if host_matches(host, rule) {
        return true;
    }
    if rule.contains('/') {
        return strip_port(host)
            .parse()
            .is_ok_and(|ip| ip_in_cidr(ip, rule) || ip_in_cidr(unembed_ipv4(ip), rule));
    }
    let address = |text: &str| strip_port(text).parse().ok().map(unembed_ipv4);
    address(rule).is_some_and(|denied| address(host) == Some(denied))
        && (!rule_has_port(rule) || port_of(host) == port_of(rule))
}

/// The IPv4 address an IPv6 address stands for: IPv4-mapped, IPv4-translated, NAT64
/// well-known prefix, 6to4 and the deprecated IPv4-compatible form (not `::` or `::1`).
fn embedded_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let o = ip.octets();
    let low = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
    match ip.segments() {
        [0x2002, ..] => Some(Ipv4Addr::new(o[2], o[3], o[4], o[5])),
        [0, 0, 0, 0, 0, 0, ..] => (!ip.is_unspecified() && !ip.is_loopback()).then_some(low),
        [0, 0, 0, 0, 0, 0xffff, ..]
        | [0, 0, 0, 0, 0xffff, 0, ..]
        | [0x64, 0xff9b, 0, 0, 0, 0, ..] => Some(low),
        _ => None,
    }
}

/// `ip`, or the IPv4 address it stands for ([`embedded_ipv4`]).
pub(crate) fn unembed_ipv4(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => embedded_ipv4(v6).map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

fn strip_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or(host)
    } else if host.bytes().filter(|&b| b == b':').count() == 1 {
        host.split(':').next().unwrap_or(host)
    } else {
        host
    }
}

/// Parse a URL for scope checks: HTTP(S)/WS(S) with a host, or the deny reason.
fn parse_scope_url(raw_url: &str) -> Result<Url, String> {
    let parsed = Url::parse(raw_url).map_err(|_| format!("malformed target URL '{raw_url}'"))?;
    if !matches!(parsed.scheme(), "http" | "https" | "ws" | "wss") {
        return Err(format!("disallowed URL scheme '{}'", parsed.scheme()));
    }
    if parsed.host_str().is_none() {
        return Err("URL missing host".to_string());
    }
    Ok(parsed)
}

fn join_host_port(host: &str, port: Option<u16>) -> String {
    match port {
        Some(p) if host.contains(':') && !host.starts_with('[') => format!("[{host}]:{p}"),
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    }
}

/// Port of a `host:port` or `[v6]:port` string, if it carries one.
fn port_of(host: &str) -> Option<u16> {
    let port = if host.starts_with('[') {
        host.rsplit_once("]:")?.1
    } else if host.bytes().filter(|&b| b == b':').count() == 1 {
        host.split_once(':')?.1
    } else {
        return None;
    };
    port.parse().ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn dns_root_dot_does_not_bypass_the_denylist() {
        let operator =
            ScopePolicy::new(vec![], vec!["ads.example".to_string()], false).for_operator();
        assert!(operator.denies("ads.example.:443"));
        assert!(!operator.in_scope("ADS.example.:443"));
        for url in [
            "http://ads.example./",
            "https://ads.example.:8443/x",
            "wss://user@ads.example./",
        ] {
            assert!(!operator.url_in_scope(url), "{url} in scope");
            assert!(
                matches!(
                    operator.evaluate_url(url, ActionRisk::Passive),
                    PolicyDecision::Deny { .. }
                ),
                "{url} not denied"
            );
        }
        assert!(operator.url_in_scope("https://other.example./"));
    }

    #[test]
    fn a_denied_host_blocks_however_it_was_written() {
        for (entry, url) in [
            ("bücher.example", "https://bücher.example/"),
            ("xn--bcher-kva.example", "https://bücher.example/"),
            ("*.bücher.example", "https://a.xn--bcher-kva.example/"),
            ("*.example.com:8443", "https://a.example.com:8443/"),
            ("https://prod.example.com/", "https://prod.example.com/x"),
            ("prod.example.com/admin", "https://prod.example.com/"),
            (
                "http://u:p@prod.example.com:81/",
                "http://prod.example.com:81/",
            ),
            (".example.com", "https://a.example.com/"),
            ("10.0.0.0/8", "http://10.1.2.3/"),
            ("10.0.0.0/8", "http://[::ffff:10.1.2.3]/"),
            ("[fd00::]/8", "http://[fd00::1]:81/"),
            ("0x7f.0.0.1", "http://127.0.0.1/"),
        ] {
            let allowed = Url::parse(url).unwrap().host_str().unwrap().to_string();
            let deny = vec![entry.to_string()];
            assert_eq!(check_host_entries(&[], &deny), Ok(()), "{entry}");
            let policy = ScopePolicy::new(vec![allowed], deny, true);
            assert!(!policy.url_in_scope(url), "{entry} let {url} through");
            assert!(
                matches!(
                    policy.for_operator().evaluate_url(url, ActionRisk::Passive),
                    PolicyDecision::Deny { .. }
                ),
                "{entry} let the operator reach {url}"
            );
            assert!(policy.unreadable_entries().is_empty(), "{entry}");
            // Policies are rebuilt from the hosts of another one.
            let again = ScopePolicy::new(vec![], policy.deny_hosts().to_vec(), true).for_operator();
            assert_eq!(again.deny_hosts(), policy.deny_hosts());
        }
        let others = ScopePolicy::new(
            vec![],
            vec!["*.example.com:8443".to_string(), "10.0.0.0/8".to_string()],
            true,
        )
        .for_operator();
        assert!(others.url_in_scope("https://a.example.com/"));
        assert!(others.url_in_scope("http://11.0.0.1/"));
    }

    #[test]
    fn an_entry_that_names_no_host_is_refused_and_a_saved_one_is_told_and_fails_closed() {
        for entry in [
            "shop example",
            "*",
            "a.*.example",
            "shop.example:https",
            "shop.example:0",
            "192.168.1",
            "10.0.0.0/33",
            "[::1",
            "https://",
        ] {
            let host = vec![entry.to_string()];
            assert!(check_host_entries(&host, &[]).is_err(), "{entry} allowed");
            assert!(check_host_entries(&[], &host).is_err(), "{entry} denied");

            let denied = ScopePolicy::new(vec!["shop.example".to_string()], host.clone(), false);
            let refused = denied.evaluate_url("https://shop.example/", ActionRisk::Passive);
            assert!(
                matches!(&refused, PolicyDecision::Deny { reason } if reason.contains(entry)),
                "{entry}: {refused:?}"
            );
            assert!(denied.for_operator().denies("other.example:443"), "{entry}");
            let told = denied.unreadable_entries();
            assert!(
                told.len() == 1 && told[0].blocks && told[0].place == EntryPlace::Deny,
                "{entry}: {told:?}"
            );
        }
        // An allowed one opens nothing, and the others go on working.
        for entry in [
            "https://shop.example/",
            "10.0.0.0/8",
            "shop.example/a",
            // The start of many addresses to a person, one other address to a URL.
            "192.168.1",
            "10.1",
            "172.16",
        ] {
            let host = vec![entry.to_string()];
            assert!(check_host_entries(&host, &[]).is_err(), "{entry}");
            let policy = ScopePolicy::new(
                vec![entry.to_string(), "b.example".to_string()],
                vec![],
                true,
            );
            assert!(!policy.url_in_scope("https://shop.example/a"), "{entry}");
            assert!(policy.url_in_scope("https://b.example/"), "{entry}");
            for other in [
                "http://192.168.0.1/",
                "http://10.0.0.1/",
                "http://172.0.0.16/",
            ] {
                assert!(!policy.url_in_scope(other), "{entry} let {other} through");
            }
            let told = policy.unreadable_entries();
            assert!(
                told.len() == 1 && !told[0].blocks && told[0].place == EntryPlace::Allow,
                "{entry}: {told:?}"
            );
        }
        // Blank entries say nothing.
        let blank = vec![String::new(), " ".to_string()];
        assert_eq!(check_host_entries(&blank, &blank), Ok(()));
        assert!(!ScopePolicy::new(vec![], blank, false).denies("shop.example"));
    }

    #[test]
    fn a_rule_reads_the_port_in_its_host_and_an_unreadable_saved_rule_still_loads() {
        let typed = |kind: &str, host: &str, port: Option<u16>| -> ScopeRuleSpec {
            serde_json::from_value(serde_json::json!({"kind": kind, "host": host, "port": port}))
                .unwrap()
        };
        let one_port = rules_only(vec![
            ScopeRule::try_from(typed("include", "shop.example:8443", None)).unwrap(),
        ]);
        assert!(one_port.url_in_scope("https://shop.example:8443/"));
        assert!(!one_port.url_in_scope("https://shop.example/"));
        assert!(ScopeRule::try_from(typed("include", "shop.example:8443", Some(443))).is_err());

        for (host, url) in [
            ("https://shop.example/", "https://shop.example/"),
            ("10.0.0.0/8", "http://10.1.2.3/"),
            ("bücher.example", "https://bücher.example/"),
        ] {
            let exclude = ScopeRule::try_from(typed("exclude", host, None)).unwrap();
            let policy = ScopePolicy::new(vec![], vec![], true)
                .with_rules(vec![exclude])
                .for_operator();
            assert!(!policy.url_in_scope(url), "{host} let {url} through");
            assert!(policy.url_in_scope("https://other.example/"), "{host}");
        }

        let saved = |kind: &str| -> ScopePolicy {
            assert!(ScopeRule::try_from(typed(kind, "shop example", None)).is_err());
            let raw = format!(r#"{{"rules":[{{"kind":"{kind}","host":"shop example"}}]}}"#);
            let saved: SavedScope = serde_json::from_str(&raw).unwrap();
            ScopePolicy::new(vec!["shop.example".to_string()], vec![], false)
                .with_rules(saved.rules)
        };
        let excluded = saved("exclude");
        assert!(!excluded.url_in_scope("https://shop.example/"));
        assert!(excluded.unreadable_entries()[0].blocks);
        let included = saved("include");
        assert!(included.url_in_scope("https://shop.example/"));
        assert_eq!(included.unreadable_entries()[0].place, EntryPlace::Rule(0));
        assert!(!included.unreadable_entries()[0].blocks);
    }

    #[test]
    fn strip_port_preserves_bare_ipv6_and_unwraps_bracketed_ipv6() {
        assert_eq!(strip_port("::1"), "::1");
        assert_eq!(strip_port("fd00:ec2::254"), "fd00:ec2::254");
        assert_eq!(strip_port("[::1]:8080"), "::1");
        assert_eq!(strip_port("[::1]"), "::1");
        assert_eq!(strip_port("example.com:8443"), "example.com");
        assert_eq!(strip_port("example.com"), "example.com");
    }

    #[test]
    fn port_denylist_precedes_host_allowlist_for_explicit_and_default_ports() {
        let policy = ScopePolicy::new(
            vec!["app.example.com".to_string()],
            vec![
                "app.example.com:8443".to_string(),
                "app.example.com:80".to_string(),
            ],
            false,
        );
        assert!(matches!(
            policy.evaluate_url("https://app.example.com:8443/admin", ActionRisk::Passive),
            PolicyDecision::Deny { .. }
        ));
        assert!(matches!(
            policy.evaluate_url("http://app.example.com/plain", ActionRisk::Passive),
            PolicyDecision::Deny { .. }
        ));
        assert_eq!(
            policy.evaluate_url("https://app.example.com/ok", ActionRisk::Passive),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn operator_policy_opens_empty_scope_and_loopback_but_keeps_denylist_and_lock() {
        let empty = ScopePolicy::new(vec![], vec!["ads.example".to_string()], false);
        assert!(!empty.in_scope("localhost:3000"));
        assert!(matches!(
            empty.evaluate_host("localhost:3000", ActionRisk::Passive),
            PolicyDecision::Deny { .. }
        ));
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert!(!empty.is_dial_ip_allowed(loopback));

        let operator = empty.for_operator();
        assert!(operator.in_scope("localhost:3000"));
        assert!(!operator.in_scope("ads.example:443"));
        assert_eq!(
            operator.evaluate_host("localhost:3000", ActionRisk::Active),
            PolicyDecision::Allow
        );
        assert!(operator.is_dial_ip_allowed(loopback));
        assert!(operator.is_dial_ip_allowed(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))));

        let scoped = ScopePolicy::new(vec!["shop.test".to_string()], vec![], false).for_operator();
        assert!(scoped.in_scope("shop.test:443"));
        assert!(!scoped.in_scope("cdn.other.test:443"));
        assert!(matches!(
            scoped.evaluate_host("cdn.other.test:443", ActionRisk::Passive),
            PolicyDecision::Deny { .. }
        ));

        let locked = operator.with_passive_only_lock(true);
        assert!(matches!(
            locked.evaluate_host("localhost:3000", ActionRisk::Active),
            PolicyDecision::Deny { .. }
        ));
    }

    fn rule(
        kind: ScopeRuleKind,
        protocol: ScopeProtocol,
        host: &str,
        port: Option<u16>,
        path: &str,
    ) -> ScopeRule {
        let spec = ScopeRuleSpec {
            kind,
            enabled: true,
            protocol,
            host: host.to_string(),
            host_regex: false,
            port,
            path: path.to_string(),
        };
        match ScopeRule::try_from(spec) {
            Ok(rule) => rule,
            Err(err) => panic!("invalid test rule: {err}"),
        }
    }

    fn rules_only(rules: Vec<ScopeRule>) -> ScopePolicy {
        ScopePolicy::new(vec![], vec![], false).with_rules(rules)
    }

    #[test]
    fn include_rule_matches_protocol_port_and_path_prefix() {
        let policy = rules_only(vec![rule(
            ScopeRuleKind::Include,
            ScopeProtocol::Https,
            "shop.test",
            Some(443),
            "/api/",
        )]);
        assert!(policy.url_in_scope("https://shop.test/api/users?id=1"));
        assert!(policy.url_in_scope("wss://shop.test/api/live"));
        assert!(
            !policy.url_in_scope("http://shop.test/api/users"),
            "protocol"
        );
        assert!(
            !policy.url_in_scope("https://shop.test:8443/api/users"),
            "port"
        );
        assert!(
            !policy.url_in_scope("https://shop.test/static/app.js"),
            "path"
        );
        assert!(
            !policy.url_in_scope("https://shop.test/v2/api/"),
            "path is a prefix match"
        );
        assert!(!policy.url_in_scope("https://other.test/api/"), "host");
        // Automated tools now have an explicit scope instead of failing closed.
        assert_eq!(
            policy.evaluate_url("https://shop.test/api/x", ActionRisk::Passive),
            PolicyDecision::Allow
        );
        assert!(matches!(
            policy.evaluate_url("https://shop.test/static/x", ActionRisk::Passive),
            PolicyDecision::Deny { .. }
        ));
        // A host-only check (proxy CONNECT) cannot see the path, so the origin counts.
        assert!(policy.in_scope("shop.test:443"));
        assert!(!policy.in_scope("shop.test:8443"));
    }

    #[test]
    fn exclude_rule_wins_over_include_and_allowlist() {
        let policy =
            ScopePolicy::new(vec!["*.shop.test".to_string()], vec![], false).with_rules(vec![
                rule(
                    ScopeRuleKind::Include,
                    ScopeProtocol::Any,
                    "shop.test",
                    None,
                    "",
                ),
                rule(
                    ScopeRuleKind::Exclude,
                    ScopeProtocol::Any,
                    "shop.test",
                    None,
                    "/logout",
                ),
                rule(
                    ScopeRuleKind::Exclude,
                    ScopeProtocol::Http,
                    "cdn.shop.test",
                    None,
                    "",
                ),
            ]);
        assert!(policy.url_in_scope("https://shop.test/account"));
        assert!(!policy.url_in_scope("https://shop.test/logout?next=/"));
        assert!(matches!(
            policy.evaluate_url("https://shop.test/logout", ActionRisk::Passive),
            PolicyDecision::Deny { .. }
        ));
        assert!(
            policy.url_in_scope("https://cdn.shop.test/a.js"),
            "exclude is http only"
        );
        assert!(!policy.url_in_scope("http://cdn.shop.test/a.js"));
        // A path- or protocol-limited exclude never removes a whole host from a host-only check.
        assert!(policy.in_scope("shop.test:443"));
        assert!(policy.in_scope("cdn.shop.test:443"));

        let host_wide = policy.with_rules(vec![rule(
            ScopeRuleKind::Exclude,
            ScopeProtocol::Any,
            "cdn.shop.test",
            None,
            "",
        )]);
        assert!(!host_wide.in_scope("cdn.shop.test:443"));
        assert!(host_wide.in_scope("www.shop.test:443"));
    }

    #[test]
    fn host_regex_rule_and_disabled_rules() {
        let Ok(regex_rule) = ScopeRule::try_from(ScopeRuleSpec {
            kind: ScopeRuleKind::Include,
            enabled: true,
            protocol: ScopeProtocol::Any,
            host: r"(api|www)\.shop\.test".to_string(),
            host_regex: true,
            port: None,
            path: String::new(),
        }) else {
            panic!("host regex rule should compile");
        };
        let mut disabled = rule(
            ScopeRuleKind::Exclude,
            ScopeProtocol::Any,
            "api.shop.test",
            None,
            "",
        );
        disabled.spec.enabled = false;
        let policy = rules_only(vec![regex_rule, disabled]);
        assert!(policy.url_in_scope("https://API.shop.test/x"));
        assert!(policy.url_in_scope("http://www.shop.test:8080/"));
        assert!(
            !policy.url_in_scope("https://evilapi.shop.test/"),
            "host regex is anchored"
        );
        assert!(!policy.url_in_scope("https://api.shop.test.evil/"));
    }

    #[test]
    fn rules_keep_denylist_precedence_and_operator_defaults() {
        let policy = ScopePolicy::new(vec![], vec!["shop.test:8443".to_string()], false)
            .with_rules(vec![rule(
                ScopeRuleKind::Include,
                ScopeProtocol::Any,
                "shop.test",
                None,
                "",
            )]);
        assert!(!policy.url_in_scope("https://shop.test:8443/"));
        assert!(!policy.for_operator().in_scope("shop.test:8443"));
        // Include rules make the operator scope explicit: other hosts are no longer open.
        assert!(!policy.for_operator().in_scope("other.test:443"));
        assert!(
            ScopePolicy::default()
                .for_operator()
                .url_in_scope("https://other.test/")
        );
        assert!(!ScopePolicy::default().url_in_scope("https://other.test/"));
    }

    #[test]
    fn rule_specs_round_trip_and_reject_bad_regexes() {
        let policy = rules_only(vec![rule(
            ScopeRuleKind::Exclude,
            ScopeProtocol::Https,
            "a.test",
            Some(8443),
            "/x",
        )]);
        let Ok(json) = serde_json::to_string(policy.rules()) else {
            panic!("rules serialize");
        };
        let Ok(back) = serde_json::from_str::<Vec<ScopeRule>>(&json) else {
            panic!("rules deserialize");
        };
        assert_eq!(back[0].spec(), policy.rules()[0].spec());
        let bad = r#"[{"kind":"include","host":"a.test","path":"(unclosed"}]"#;
        assert!(serde_json::from_str::<Vec<ScopeRule>>(bad).is_err());
        let empty_host = r#"[{"kind":"include","host":"  "}]"#;
        assert!(serde_json::from_str::<Vec<ScopeRule>>(empty_host).is_err());
    }

    #[test]
    fn an_empty_scope_declares_nothing_even_for_the_operator() {
        let empty = ScopePolicy::new(vec![], vec![], true).for_operator();
        assert!(empty.url_in_scope("https://third.party/x"));
        assert!(!empty.url_in_declared_scope("https://third.party/x"));
        assert!(!empty.url_in_declared_scope("wss://third.party/socket"));
        let shop = ScopePolicy::new(vec!["shop.test".to_string()], vec![], true).for_operator();
        assert!(shop.url_in_declared_scope("wss://shop.test/socket"));
        assert!(!shop.url_in_declared_scope("https://third.party/x"));
    }
}
