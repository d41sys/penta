//! Session Cookie Jar & Auth Macro Token Extraction Engine (Burp Session Handling parity).
//!
//! Parses `Set-Cookie` headers into scoped cookies, synthesizes `Cookie` headers per request URL,
//! and executes scope-gated auth macros to extract fresh CSRF/JWT tokens from login responses.

use std::collections::BTreeMap;
use std::net::IpAddr;

use domain::{
    AuthMacroRecord, BlobStore, EventBus, HeaderList, SessionCookieRecord, WorkspaceStore,
};
use policy::{AssessmentIdentity, PinnedResolver, ScopePolicy};
use regex::RegexBuilder;
use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::replay::{
    ForeignHost, ReplayOptions, ReplayRequest, ReplayResponse, replay_with_options,
};
use crate::session_rules::SessionRuleTool;
use crate::tls_profile::{BrowserTlsProfile, PinnedTlsConnector, TlsProfileError, TlsProfileSpec};

/// Session-scoped browser TLS and HTTP identity configuration composing a selectable
/// [`BrowserTlsProfile`] with optional per-origin [`AssessmentIdentity`] overrides and
/// custom session headers.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SessionClientProfile {
    #[serde(default)]
    pub tls_profile: BrowserTlsProfile,
    #[serde(default)]
    pub identity_rules: Vec<AssessmentIdentity>,
    #[serde(default)]
    pub extra_headers: BTreeMap<String, String>,
}

impl SessionClientProfile {
    #[must_use]
    pub fn new(tls_profile: BrowserTlsProfile) -> Self {
        Self {
            tls_profile,
            identity_rules: Vec::new(),
            extra_headers: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn with_identity_rules(mut self, rules: Vec<AssessmentIdentity>) -> Self {
        self.identity_rules = rules;
        self
    }

    /// Add a validated session-level HTTP header (rejecting empty names and CR/LF/NUL).
    pub fn with_header(
        mut self,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<Self, String> {
        let name = name.into();
        let value = value.into();
        if name.trim().is_empty() || contains_ctl_or_crlf(&name) || contains_crlf_or_nul(&value) {
            return Err(
                "Session header contains empty name or forbidden control chars".to_string(),
            );
        }
        remove_header_ci(&mut self.extra_headers, &name);
        self.extra_headers.insert(name, value);
        Ok(self)
    }

    /// Return the underlying [`TlsProfileSpec`] for this session.
    #[must_use]
    pub fn tls_spec(&self) -> TlsProfileSpec {
        self.tls_profile.spec()
    }

    /// Build a verified `rustls::ClientConfig` matching this session's TLS profile.
    pub fn build_tls_config(
        &self,
        extra_roots: &[CertificateDer<'_>],
    ) -> Result<rustls::ClientConfig, TlsProfileError> {
        self.tls_profile.build_client_config(extra_roots)
    }

    /// Build an SSRF-pinned [`PinnedTlsConnector`] matching this session's TLS profile.
    pub fn build_pinned_connector(
        &self,
        resolver: PinnedResolver,
        extra_roots: &[CertificateDer<'_>],
    ) -> Result<PinnedTlsConnector, TlsProfileError> {
        self.tls_profile
            .build_pinned_connector(resolver, extra_roots)
    }

    /// Compose effective HTTP headers for `target_url`:
    /// 1. Browser profile defaults (`User-Agent`, `Accept`, `Accept-Language`, `Sec-CH-UA*`)
    /// 2. Session `extra_headers`
    /// 3. Caller-supplied `base_headers`
    /// 4. Scoped [`AssessmentIdentity`] UA override (if matching `target_url`, takes precedence
    ///    over browser preset UA and clears conflicting `Sec-CH-UA*` client hints)
    /// 5. RFC 6265 scoped cookies from `cookies` matching `target_url`
    pub fn resolve_headers_for_url(
        &self,
        target_url: &str,
        base_headers: &BTreeMap<String, String>,
        cookies: &[SessionCookieRecord],
    ) -> Result<BTreeMap<String, String>, String> {
        let mut out = self.tls_profile.default_headers();

        for (k, v) in &self.extra_headers {
            if k.trim().is_empty() || contains_ctl_or_crlf(k) || contains_crlf_or_nul(v) {
                return Err(
                    "Session extra_headers contain empty name or forbidden control chars"
                        .to_string(),
                );
            }
            remove_header_ci(&mut out, k);
            out.insert(k.clone(), v.clone());
        }

        for (k, v) in base_headers {
            if k.trim().is_empty() || contains_ctl_or_crlf(k) || contains_crlf_or_nul(v) {
                return Err(
                    "Request header contains empty name or forbidden control chars".to_string(),
                );
            }
            remove_header_ci(&mut out, k);
            out.insert(k.clone(), v.clone());
        }

        for rule in &self.identity_rules {
            if let Some(ua) = rule.user_agent_for(target_url) {
                remove_header_ci(&mut out, "user-agent");
                remove_header_ci(&mut out, "sec-ch-ua");
                remove_header_ci(&mut out, "sec-ch-ua-mobile");
                remove_header_ci(&mut out, "sec-ch-ua-platform");
                out.insert("User-Agent".to_string(), ua);
                break;
            }
        }

        if let Some(jar_cookie) = build_cookie_header_for_url(cookies, target_url) {
            let existing_key = out
                .keys()
                .find(|k| k.eq_ignore_ascii_case("cookie"))
                .cloned();
            if let Some(key) = existing_key {
                let existing = out.get(&key).cloned().unwrap_or_default();
                let merged = merge_cookie_pair(&existing, &jar_cookie);
                out.insert(key, merged);
            } else {
                out.insert("Cookie".to_string(), jar_cookie);
            }
        }

        Ok(out)
    }

    /// Apply this session profile in-place to `headers` for `target_url`.
    pub fn apply_to_headers(
        &self,
        target_url: &str,
        headers: &mut BTreeMap<String, String>,
        cookies: &[SessionCookieRecord],
    ) -> Result<(), String> {
        let resolved = self.resolve_headers_for_url(target_url, headers, cookies)?;
        *headers = resolved;
        Ok(())
    }

    /// Compose effective HTTP headers as a [`HeaderList`] for `target_url`.
    pub fn resolve_header_list_for_url(
        &self,
        target_url: &str,
        base_headers: &HeaderList,
        cookies: &[SessionCookieRecord],
    ) -> Result<HeaderList, String> {
        let mut base_map = BTreeMap::new();
        for (k, v) in base_headers {
            remove_header_ci(&mut base_map, k);
            base_map.insert(k.to_string(), v.to_string());
        }
        let resolved = self.resolve_headers_for_url(target_url, &base_map, cookies)?;
        Ok(resolved.into_iter().collect())
    }
}

fn remove_header_ci(headers: &mut BTreeMap<String, String>, name: &str) {
    headers.retain(|k, _| !k.eq_ignore_ascii_case(name));
}

fn merge_cookie_pair(existing: &str, jar: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for raw in existing.split(';') {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((name, _)) = trimmed.split_once('=') {
            seen.push(name.trim().to_string());
        }
        parts.push(trimmed.to_string());
    }
    for raw in jar.split(';') {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let name = trimmed
            .split_once('=')
            .map_or(trimmed, |(n, _)| n.trim())
            .to_string();
        if !seen.iter().any(|s| s == &name) {
            seen.push(name);
            parts.push(trimmed.to_string());
        }
    }
    parts.join("; ")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthMacroOutcome {
    pub macro_id: String,
    pub status_code: u16,
    pub extracted_token: String,
    pub inject_header: String,
    pub inject_value: String,
}

/// Parse a `Set-Cookie` header value into a `SessionCookieRecord`.
///
/// Enforces RFC 6265 §5.3 domain-match validation, rejects control/CRLF characters,
/// honors `Max-Age <= 0` expiry, and encodes domain-scoped cookies with a leading `.`
/// while preserving host-only cookies without a leading `.`. A cookie that names a secret is
/// refused: a target wrote it, and what a jar holds is sent with its handles filled in.
#[must_use]
pub fn parse_set_cookie(
    domain: &str,
    raw_header: &str,
    now_ms: i64,
) -> Option<SessionCookieRecord> {
    let origin_host = normalize_host(domain)?;
    let origin_is_ip = origin_host.parse::<IpAddr>().is_ok();

    let mut parts = raw_header.split(';').map(str::trim);
    let first = parts.next()?;
    let (name, value) = first.split_once('=')?;
    let clean_name = name.trim();
    let clean_value = value.trim();
    if !is_valid_cookie_name(clean_name)
        || !is_valid_cookie_value(clean_value)
        || names_a_secret(first)
    {
        return None;
    }

    let mut path = "/".to_string();
    let mut cookie_domain = origin_host.clone();
    let mut secure = false;
    let mut http_only = false;

    for attr in parts {
        if attr.is_empty() {
            continue;
        }
        if attr.eq_ignore_ascii_case("secure") {
            secure = true;
        } else if attr.eq_ignore_ascii_case("httponly") {
            http_only = true;
        } else if let Some((k, v)) = attr.split_once('=') {
            let attr_key = k.trim();
            let attr_val = v.trim();
            if attr_key.eq_ignore_ascii_case("path") {
                if contains_ctl_or_crlf(attr_val) {
                    return None;
                }
                if attr_val.starts_with('/') {
                    path = attr_val.to_string();
                } else {
                    path = "/".to_string();
                }
            } else if attr_key.eq_ignore_ascii_case("domain") {
                cookie_domain = validate_cookie_domain_attr(&origin_host, origin_is_ip, attr_val)?;
            } else if attr_key.eq_ignore_ascii_case("max-age")
                && let Ok(secs) = attr_val.parse::<i64>()
                && secs <= 0
            {
                return None;
            }
        }
    }

    Some(SessionCookieRecord {
        id: format!("{cookie_domain}:{path}:{clean_name}"),
        domain: cookie_domain,
        path,
        name: clean_name.to_string(),
        value: clean_value.to_string(),
        secure,
        http_only,
        updated_at_ms: now_ms,
    })
}

/// Whether `text` holds what a send fills with a secret: a vault handle, or a login step's
/// placeholder. What a target wrote must never go out holding one.
#[must_use]
pub fn names_a_secret(text: &str) -> bool {
    !protect::extract_vault_handles(text).is_empty() || text.contains("{{secret:")
}

/// Build the `Cookie` header value matching `target_url` from stored jar cookies. A vault
/// handle in one is the person's own: [`parse_set_cookie`] takes none from a target.
#[must_use]
pub fn build_cookie_header_for_url(
    cookies: &[SessionCookieRecord],
    target_url: &str,
) -> Option<String> {
    let parsed = Url::parse(target_url).ok()?;
    let host = normalize_host(parsed.host_str()?)?;
    let host_is_ip = host.parse::<IpAddr>().is_ok();
    let path = parsed.path();
    let is_https = parsed.scheme().eq_ignore_ascii_case("https");

    let matched: Vec<String> = cookies
        .iter()
        .filter(|c| {
            if c.secure && !is_https {
                return false;
            }
            if !is_valid_cookie_name(&c.name) || !is_valid_cookie_value(&c.value) {
                return false;
            }
            let dom_ok = cookie_domain_matches(&host, host_is_ip, &c.domain);
            let path_ok = cookie_path_matches(path, &c.path);
            dom_ok && path_ok
        })
        .map(|c| format!("{}={}", c.name, c.value))
        .collect();
    if matched.is_empty() {
        None
    } else {
        Some(matched.join("; "))
    }
}

/// Extract a token from an auth macro response using `json_key`, `header`, or `regex`.
pub fn extract_macro_token(
    extract_kind: &str,
    extract_pattern: &str,
    resp_headers: &HeaderList,
    resp_body: &str,
) -> Result<String, String> {
    let token = match extract_kind.trim().to_ascii_lowercase().as_str() {
        "header" => resp_headers
            .get(extract_pattern)
            .map(str::to_string)
            .ok_or_else(|| format!("Response header '{extract_pattern}' not found"))?,
        "regex" => {
            let re = RegexBuilder::new(extract_pattern)
                .size_limit(256 * 1024)
                .build()
                .map_err(|e| format!("Invalid extract regex: {e}"))?;
            let caps = re
                .captures(resp_body)
                .ok_or_else(|| "Regex extractor did not match response body".to_string())?;
            caps.get(1)
                .or_else(|| caps.get(0))
                .map_or_else(String::new, |m| m.as_str().to_string())
        }
        "json_key" => {
            // Dotted JSON path (e.g. `data.access_token` or `token`)
            let val: Value = serde_json::from_str(resp_body)
                .map_err(|e| format!("Macro response is not valid JSON: {e}"))?;
            let mut cur = &val;
            let segments: Vec<&str> = extract_pattern
                .split('.')
                .filter(|s| !s.is_empty())
                .collect();
            if segments.is_empty() {
                return Err("JSON key extract pattern cannot be empty".to_string());
            }
            for seg in segments {
                cur = cur.get(seg).ok_or_else(|| {
                    format!("JSON key '{extract_pattern}' missing segment '{seg}'")
                })?;
            }
            cur.as_str()
                .map(ToString::to_string)
                .ok_or_else(|| format!("JSON key '{extract_pattern}' is not a string"))?
        }
        other => {
            return Err(format!(
                "Unsupported extract_kind '{other}'; expected 'json_key', 'header', or 'regex'"
            ));
        }
    };

    if contains_crlf_or_nul(&token) {
        return Err("Extracted macro token contains forbidden CR/LF/NUL characters".to_string());
    }
    Ok(token)
}

/// Execute a persisted `AuthMacroRecord` strictly within `ScopePolicy` + `PinnedResolver`.
pub async fn execute_auth_macro(
    m: &AuthMacroRecord,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: Option<&EventBus>,
) -> Result<AuthMacroOutcome, String> {
    execute_auth_macro_with_headers(m, &HeaderList::new(), policy, store, blobs, bus).await
}

/// Execute an `AuthMacroRecord` with optional custom request headers (preserving any caller
/// `Content-Type` header instead of unconditionally overwriting it with `application/json`).
pub async fn execute_auth_macro_with_headers(
    m: &AuthMacroRecord,
    custom_headers: &HeaderList,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: Option<&EventBus>,
) -> Result<AuthMacroOutcome, String> {
    // Off also means not set up on this computer: a workspace from elsewhere cannot have its
    // login request sent by being picked from a list.
    if !m.enabled {
        return Err(format!("auth macro '{}' is off", m.name));
    }
    if m.inject_header.trim().is_empty() || contains_crlf_or_nul(&m.inject_header) {
        return Err(
            "Auth macro inject_header is empty or contains forbidden characters".to_string(),
        );
    }
    if contains_crlf_or_nul(&m.inject_prefix) {
        return Err("Auth macro inject_prefix contains forbidden CR/LF/NUL characters".to_string());
    }

    let headers = build_macro_request_headers(&m.login_body, custom_headers)?;
    let mut req = ReplayRequest {
        method: m.login_method.clone(),
        url: m.login_url.clone(),
        headers,
        body: m.login_body.as_bytes().to_vec(),
    };
    // The Repeater's cookie and header rules, which a login request may need (a CSRF cookie
    // from the jar), never its login.
    let mut rules = Vec::new();
    for rule in crate::session_rules::load_session_rules(store)? {
        if rule
            .applies_to(SessionRuleTool::Repeater, &req.url)
            .map_err(|e| format!("session rule '{}': {e}", rule.name))?
        {
            rules.push(rule);
        }
    }
    // The send fills what the request then holds, so what the rules add needs no noting.
    crate::session_rules::apply_pre_send(store, &rules, &mut req, &[], &mut Default::default())
        .map_err(|e| e.to_string())?;
    let options = ReplayOptions {
        blobs,
        bus,
        foreign_host: ForeignHost::IfInScope,
        ..ReplayOptions::default()
    };
    let resp = replay_with_options(&req, policy, store, options)
        .await
        .and_then(ReplayResponse::whole)
        .map_err(|e| e.to_string())?;
    let token = extract_macro_token(
        &m.extract_kind,
        &m.extract_pattern,
        &resp.headers,
        &resp.body_utf8,
    )?;
    // The answer is the target's; a handle in it would be filled in by the next send.
    if names_a_secret(&token) {
        return Err("Auth macro token names a vault secret and is not used".to_string());
    }
    let inject_value = format!("{}{}", m.inject_prefix, token);
    if contains_crlf_or_nul(&inject_value) {
        return Err("Auth macro injected header value contains forbidden characters".to_string());
    }
    Ok(AuthMacroOutcome {
        macro_id: m.id.clone(),
        status_code: resp.status_code,
        extracted_token: token,
        inject_header: m.inject_header.clone(),
        inject_value,
    })
}

/// Execute an `AuthMacroRecord` with a [`SessionClientProfile`] (composing browser TLS/UA
/// defaults, `profile.extra_headers`, per-origin [`AssessmentIdentity`] overrides, and
/// scoped jar cookies).
pub async fn execute_auth_macro_with_profile(
    m: &AuthMacroRecord,
    profile: &SessionClientProfile,
    cookies: &[SessionCookieRecord],
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: Option<&EventBus>,
) -> Result<AuthMacroOutcome, String> {
    let merged_headers =
        profile.resolve_header_list_for_url(&m.login_url, &HeaderList::new(), cookies)?;
    execute_auth_macro_with_headers(m, &merged_headers, policy, store, blobs, bus).await
}

fn build_macro_request_headers(
    login_body: &str,
    custom_headers: &HeaderList,
) -> Result<HeaderList, String> {
    let mut headers = HeaderList::new();
    for (k, v) in custom_headers {
        if k.trim().is_empty() || contains_crlf_or_nul(k) || contains_crlf_or_nul(v) {
            return Err(
                "Custom auth macro header contains forbidden CR/LF/NUL characters".to_string(),
            );
        }
        headers.push(k, v);
    }
    let has_content_type = headers.contains("content-type");
    if !has_content_type && !login_body.is_empty() {
        let trimmed = login_body.trim_start();
        let inferred = if trimmed.starts_with('{') || trimmed.starts_with('[') {
            "application/json"
        } else if !trimmed.starts_with('<') && trimmed.contains('=') {
            "application/x-www-form-urlencoded"
        } else {
            "application/json"
        };
        headers.push("Content-Type", inferred);
    }
    Ok(headers)
}

fn normalize_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    if trimmed.is_empty() || contains_ctl_or_crlf(&trimmed) || trimmed.contains(['/', ' ', '\t']) {
        return None;
    }
    Some(trimmed)
}

/// Validate RFC 6265 §5.3 `Domain=` attribute against response origin host.
///
/// Returns the stored domain representation:
/// - IP address matching origin -> exact IP (host-only, no leading `.`)
/// - Valid multi-label parent/exact domain -> `.<domain>` (domain-scoped)
fn validate_cookie_domain_attr(
    origin_host: &str,
    origin_is_ip: bool,
    raw_attr: &str,
) -> Option<String> {
    let lowered = raw_attr.trim().to_ascii_lowercase();
    if lowered.is_empty() || contains_ctl_or_crlf(&lowered) {
        return None;
    }
    // Strip at most one leading dot per RFC 6265 §5.2.3
    let stripped = lowered.strip_prefix('.').unwrap_or(&lowered);
    if stripped.is_empty()
        || stripped.starts_with('.')
        || stripped.ends_with('.')
        || stripped.contains("..")
        || stripped.contains(['/', ' ', '\t', ';'])
    {
        return None;
    }

    let attr_unbracketed = stripped.trim_matches(['[', ']']);
    if attr_unbracketed.parse::<IpAddr>().is_ok() {
        return if origin_is_ip && attr_unbracketed == origin_host {
            Some(origin_host.to_string())
        } else {
            None
        };
    }

    if origin_is_ip {
        return None;
    }

    // Reject single-label domains / TLDs (e.g. `com`, `local`)
    if !stripped.contains('.') {
        return None;
    }

    // RFC 6265 §5.1.3 domain-match: origin must equal attr domain or be a subdomain of it
    let domain_matches = origin_host == stripped || origin_host.ends_with(&format!(".{stripped}"));
    if !domain_matches {
        return None;
    }

    Some(format!(".{stripped}"))
}

fn cookie_domain_matches(req_host: &str, req_is_ip: bool, stored_domain: &str) -> bool {
    let lowered = stored_domain.trim().to_ascii_lowercase();
    if lowered.is_empty() || contains_ctl_or_crlf(&lowered) {
        return false;
    }
    if let Some(base) = lowered.strip_prefix('.') {
        // Domain cookie: must be multi-label non-IP and never match IP requests
        if req_is_ip
            || base.is_empty()
            || !base.contains('.')
            || base.starts_with('.')
            || base.ends_with('.')
            || base.parse::<IpAddr>().is_ok()
        {
            return false;
        }
        req_host == base || req_host.ends_with(&lowered)
    } else {
        // Host-only cookie: exact host match only (never sent to subdomains)
        let clean = lowered.trim_matches(['[', ']']);
        req_host == clean
    }
}

/// RFC 6265 §5.1.4 path-match boundary check.
fn cookie_path_matches(req_path: &str, cookie_path: &str) -> bool {
    if cookie_path.is_empty() || !cookie_path.starts_with('/') {
        return false;
    }
    if req_path == cookie_path {
        return true;
    }
    if !req_path.starts_with(cookie_path) {
        return false;
    }
    cookie_path.ends_with('/') || req_path.as_bytes().get(cookie_path.len()) == Some(&b'/')
}

fn contains_crlf_or_nul(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
}

fn contains_ctl_or_crlf(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn is_valid_cookie_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b > 0x20
                && b < 0x7f
                && !matches!(
                    b,
                    b'(' | b')'
                        | b'<'
                        | b'>'
                        | b'@'
                        | b','
                        | b';'
                        | b':'
                        | b'\\'
                        | b'"'
                        | b'/'
                        | b'['
                        | b']'
                        | b'?'
                        | b'='
                        | b'{'
                        | b'}'
                )
        })
}

fn is_valid_cookie_value(val: &str) -> bool {
    val.bytes().all(|b| b >= 0x20 && b != 0x7f && b != b';')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_macro_token_naming_a_secret_is_refused() -> Result<(), Box<dyn std::error::Error>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let _ = sock.read(&mut [0_u8; 4096]).await;
                let body = r#"{"token":"{{vault:prod/api/key}}"}"#;
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(answer.as_bytes()).await;
            }
        });
        let login = AuthMacroRecord {
            id: "m".to_string(),
            name: "m".to_string(),
            login_method: "GET".to_string(),
            login_url: format!("http://{addr}/login"),
            login_body: String::new(),
            extract_kind: "json_key".to_string(),
            extract_pattern: "token".to_string(),
            inject_header: "Authorization".to_string(),
            inject_prefix: "Bearer ".to_string(),
            enabled: true,
            updated_at_ms: 0,
        };
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let store = WorkspaceStore::open_in_memory()?;
        let refused = execute_auth_macro(&login, &policy, &store, None, None).await;
        assert!(
            refused.as_ref().is_err_and(|e| e.contains("vault secret")),
            "{refused:?}"
        );
        Ok(())
    }

    #[test]
    fn cookie_jar_and_macro_token_extraction_work() -> Result<(), String> {
        let c = parse_set_cookie(
            "api.lab.local",
            "sid=xyz123; Path=/api; HttpOnly; SameSite=Lax",
            100,
        )
        .ok_or_else(|| "cookie parse failed".to_string())?;
        assert!(c.http_only);
        assert_eq!(
            build_cookie_header_for_url(&[c], "http://api.lab.local/api/invoices"),
            Some("sid=xyz123".to_string())
        );

        let tok = extract_macro_token(
            "json_key",
            "data.token",
            &HeaderList::new(),
            r#"{"data":{"token":"eyJ-fresh"}}"#,
        )?;
        assert_eq!(tok, "eyJ-fresh");
        Ok(())
    }

    #[test]
    fn rejects_cross_domain_tld_empty_and_mismatched_ip_cookie_poisoning() {
        // Cross-domain poisoning rejected
        assert!(parse_set_cookie("evil.example", "sid=pwn; Domain=victim.example", 1).is_none());
        assert!(parse_set_cookie("evil-lab.local", "sid=pwn; Domain=lab.local", 1).is_none());
        // Empty, dot-only, and single-label TLD Domain attributes rejected
        assert!(parse_set_cookie("api.example.com", "sid=pwn; Domain=", 1).is_none());
        assert!(parse_set_cookie("api.example.com", "sid=pwn; Domain=.", 1).is_none());
        assert!(parse_set_cookie("api.example.com", "sid=pwn; Domain=com", 1).is_none());
        assert!(parse_set_cookie("api.example.com", "sid=pwn; Domain=.com", 1).is_none());
        assert!(parse_set_cookie("api.example.com", "sid=pwn; Domain=..example.com", 1).is_none());
        // Mismatched IP address rejected
        assert!(parse_set_cookie("127.0.0.1", "sid=pwn; Domain=10.0.0.1", 1).is_none());
        assert!(parse_set_cookie("api.example.com", "sid=pwn; Domain=127.0.0.1", 1).is_none());
        assert!(parse_set_cookie("127.0.0.1", "sid=pwn; Domain=example.com", 1).is_none());

        // Valid parent domain cookie accepted and matches subdomains only under that parent
        let dom_cookie = parse_set_cookie("api.lab.local", "sid=ok; Domain=lab.local", 1);
        assert!(dom_cookie.is_some());
        if let Some(c) = dom_cookie {
            assert_eq!(c.domain, ".lab.local");
            assert_eq!(
                build_cookie_header_for_url(std::slice::from_ref(&c), "https://lab.local/"),
                Some("sid=ok".to_string())
            );
            assert_eq!(
                build_cookie_header_for_url(std::slice::from_ref(&c), "https://admin.lab.local/"),
                Some("sid=ok".to_string())
            );
            assert_eq!(
                build_cookie_header_for_url(std::slice::from_ref(&c), "https://evil-lab.local/"),
                None
            );
        }

        // Exact IP origin accepted as host-only
        let ip_cookie = parse_set_cookie("127.0.0.1", "sid=local; Domain=127.0.0.1", 1);
        assert!(ip_cookie.is_some());
        if let Some(c) = ip_cookie {
            assert_eq!(c.domain, "127.0.0.1");
            assert_eq!(
                build_cookie_header_for_url(std::slice::from_ref(&c), "http://127.0.0.1/"),
                Some("sid=local".to_string())
            );
            assert_eq!(
                build_cookie_header_for_url(std::slice::from_ref(&c), "http://127.0.0.2/"),
                None
            );
        }
    }

    #[test]
    fn enforces_host_only_cookies_and_rfc6265_path_boundaries() -> Result<(), String> {
        let c = parse_set_cookie("api.lab.local", "sid=hostonly; Path=/api", 10)
            .ok_or_else(|| "expected valid host-only cookie".to_string())?;
        assert_eq!(c.domain, "api.lab.local");

        // Host-only must NOT be sent to subdomains
        assert_eq!(
            build_cookie_header_for_url(std::slice::from_ref(&c), "http://sub.api.lab.local/api"),
            None
        );

        // RFC 6265 §5.1.4 path boundary checks
        assert_eq!(
            build_cookie_header_for_url(std::slice::from_ref(&c), "http://api.lab.local/api"),
            Some("sid=hostonly".to_string())
        );
        assert_eq!(
            build_cookie_header_for_url(std::slice::from_ref(&c), "http://api.lab.local/api/v2"),
            Some("sid=hostonly".to_string())
        );
        assert_eq!(
            build_cookie_header_for_url(std::slice::from_ref(&c), "http://api.lab.local/apiv2"),
            None
        );
        Ok(())
    }

    #[test]
    fn rejects_crlf_nul_max_age_expiry_and_unknown_extract_kind() {
        // CRLF & NUL in cookie name/value rejected
        assert!(parse_set_cookie("api.lab.local", "sid\r\nEvil=1", 1).is_none());
        assert!(parse_set_cookie("api.lab.local", "sid=abc\r\nX-Injected: 1", 1).is_none());
        assert!(parse_set_cookie("api.lab.local", "sid=abc\0def", 1).is_none());

        // Max-Age=0 and negative Max-Age expire the cookie immediately
        assert!(parse_set_cookie("api.lab.local", "sid=gone; Max-Age=0", 1).is_none());
        assert!(parse_set_cookie("api.lab.local", "sid=gone; Max-Age=-10", 1).is_none());
        assert!(parse_set_cookie("api.lab.local", "sid=alive; Max-Age=3600", 1).is_some());

        // Unknown extract_kind rejected instead of falling back to json_key
        let err = extract_macro_token(
            "xpath",
            "token",
            &HeaderList::new(),
            r#"{"token":"should-not-fallback"}"#,
        );
        assert!(err.is_err());

        // CRLF / NUL in extracted macro token rejected
        let crlf_tok = extract_macro_token(
            "json_key",
            "token",
            &HeaderList::new(),
            r#"{"token":"abc\r\nX-Smuggled: true"}"#,
        );
        assert!(crlf_tok.is_err());

        let mut hdrs = HeaderList::new();
        hdrs.push("X-Token".to_string(), "tok\0nul".to_string());
        assert!(extract_macro_token("header", "X-Token", &hdrs, "").is_err());
    }

    #[test]
    fn macro_request_headers_respect_custom_content_type_and_form_bodies() -> Result<(), String> {
        let custom: HeaderList = [("content-type", "text/xml")].into_iter().collect();
        let preserved = build_macro_request_headers("{\"a\":1}", &custom)?;
        assert_eq!(
            preserved.iter().collect::<Vec<_>>(),
            vec![("content-type", "text/xml")]
        );

        let form = build_macro_request_headers("user=alice&pass=secret", &HeaderList::new())?;
        assert_eq!(
            form.get("Content-Type"),
            Some("application/x-www-form-urlencoded")
        );

        let json_hdrs = build_macro_request_headers("{\"user\":\"alice\"}", &HeaderList::new())?;
        assert_eq!(json_hdrs.get("Content-Type"), Some("application/json"));
        Ok(())
    }
}
