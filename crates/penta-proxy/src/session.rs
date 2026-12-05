//! Session Cookie Jar & Auth Macro Token Extraction Engine (Burp Session Handling parity).
//!
//! Parses `Set-Cookie` headers into scoped cookies, synthesizes `Cookie` headers per request URL,
//! and executes scope-gated auth macros to extract fresh CSRF/JWT tokens from login responses.

use std::collections::BTreeMap;

use penta_core::{AuthMacroRecord, BlobStore, EventBus, SessionCookieRecord, WorkspaceStore};
use penta_policy::ScopePolicy;
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::replay::{ReplayRequest, replay_request};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthMacroOutcome {
    pub macro_id: String,
    pub status_code: u16,
    pub extracted_token: String,
    pub inject_header: String,
    pub inject_value: String,
}

/// Parse a `Set-Cookie` header value into a `SessionCookieRecord`.
#[must_use]
pub fn parse_set_cookie(
    domain: &str,
    raw_header: &str,
    now_ms: i64,
) -> Option<SessionCookieRecord> {
    let mut parts = raw_header.split(';').map(str::trim);
    let first = parts.next()?;
    let (name, value) = first.split_once('=')?;
    let clean_name = name.trim();
    if clean_name.is_empty() {
        return None;
    }
    let mut path = "/".to_string();
    let mut cookie_domain = domain.to_ascii_lowercase();
    let mut secure = false;
    let mut http_only = false;

    for attr in parts {
        if attr.eq_ignore_ascii_case("secure") {
            secure = true;
        } else if attr.eq_ignore_ascii_case("httponly") {
            http_only = true;
        } else if let Some((k, v)) = attr.split_once('=') {
            if k.trim().eq_ignore_ascii_case("path") && !v.trim().is_empty() {
                path = v.trim().to_string();
            } else if k.trim().eq_ignore_ascii_case("domain") && !v.trim().is_empty() {
                cookie_domain = v.trim().trim_start_matches('.').to_ascii_lowercase();
            }
        }
    }

    Some(SessionCookieRecord {
        id: format!("{cookie_domain}:{path}:{clean_name}"),
        domain: cookie_domain,
        path,
        name: clean_name.to_string(),
        value: value.trim().to_string(),
        secure,
        http_only,
        updated_at_ms: now_ms,
    })
}

/// Build the `Cookie` header value matching `target_url` from stored jar cookies.
#[must_use]
pub fn build_cookie_header_for_url(
    cookies: &[SessionCookieRecord],
    target_url: &str,
) -> Option<String> {
    let parsed = Url::parse(target_url).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    let path = parsed.path();
    let is_https = parsed.scheme().eq_ignore_ascii_case("https");

    let matched: Vec<String> = cookies
        .iter()
        .filter(|c| {
            if c.secure && !is_https {
                return false;
            }
            let dom_ok = host == c.domain || host.ends_with(&format!(".{}", c.domain));
            let path_ok = path.starts_with(&c.path);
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
    resp_headers: &BTreeMap<String, String>,
    resp_body: &str,
) -> Result<String, String> {
    match extract_kind.to_ascii_lowercase().as_str() {
        "header" => resp_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(extract_pattern))
            .map(|(_, v)| v.clone())
            .ok_or_else(|| format!("Response header '{extract_pattern}' not found")),
        "regex" => {
            let re = RegexBuilder::new(extract_pattern)
                .size_limit(256 * 1024)
                .build()
                .map_err(|e| format!("Invalid extract regex: {e}"))?;
            let caps = re
                .captures(resp_body)
                .ok_or_else(|| "Regex extractor did not match response body".to_string())?;
            Ok(caps
                .get(1)
                .or_else(|| caps.get(0))
                .map_or_else(String::new, |m| m.as_str().to_string()))
        }
        _ => {
            // Dotted JSON path (e.g. `data.access_token` or `token`)
            let val: Value = serde_json::from_str(resp_body)
                .map_err(|e| format!("Macro response is not valid JSON: {e}"))?;
            let mut cur = &val;
            for seg in extract_pattern.split('.').filter(|s| !s.is_empty()) {
                cur = cur.get(seg).ok_or_else(|| {
                    format!("JSON key '{extract_pattern}' missing segment '{seg}'")
                })?;
            }
            cur.as_str()
                .map(ToString::to_string)
                .ok_or_else(|| format!("JSON key '{extract_pattern}' is not a string"))
        }
    }
}

/// Execute a persisted `AuthMacroRecord` strictly within `ScopePolicy` + `PinnedResolver`.
pub async fn execute_auth_macro(
    m: &AuthMacroRecord,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: Option<&EventBus>,
) -> Result<AuthMacroOutcome, String> {
    let mut headers = BTreeMap::new();
    if !m.login_body.is_empty() {
        headers.insert("Content-Type".to_string(), "application/json".to_string());
    }
    let req = ReplayRequest {
        method: m.login_method.clone(),
        url: m.login_url.clone(),
        headers,
        body: m.login_body.as_bytes().to_vec(),
    };
    let resp = replay_request(&req, policy, store, blobs, bus)
        .await
        .map_err(|e| e.to_string())?;
    let token = extract_macro_token(
        &m.extract_kind,
        &m.extract_pattern,
        &resp.headers,
        &resp.body_utf8,
    )?;
    let inject_value = format!("{}{}", m.inject_prefix, token);
    Ok(AuthMacroOutcome {
        macro_id: m.id.clone(),
        status_code: resp.status_code,
        extracted_token: token,
        inject_header: m.inject_header.clone(),
        inject_value,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
            &BTreeMap::new(),
            r#"{"data":{"token":"eyJ-fresh"}}"#,
        )?;
        assert_eq!(tok, "eyJ-fresh");
        Ok(())
    }
}
