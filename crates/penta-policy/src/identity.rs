//! Per-origin Assessment Identification User-Agent & canonical Upstream Proxy URL validation
//! inspired by ARTEX (`config/task_user_agents.go`, `db/proxy_pool.go`).

use std::fmt;

use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AssessmentIdentity {
    pub enabled: bool,
    pub engagement_ref: String,
    /// Exact `scheme://host:port` origins allowed to receive the assessment User-Agent.
    pub allowed_origins: Vec<String>,
}

impl AssessmentIdentity {
    /// Validate engagement ref (`^[A-Za-z0-9._-]{0,64}$`) and return the scoped User-Agent
    /// ONLY when `target_url` matches one of `allowed_origins`.
    #[must_use]
    pub fn user_agent_for(&self, target_url: &str) -> Option<String> {
        if !self.enabled || self.allowed_origins.is_empty() {
            return None;
        }
        let clean_ref: String = self
            .engagement_ref
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            .take(64)
            .collect();
        let parsed = Url::parse(target_url).ok()?;
        let origin = canonical_origin(&parsed)?;
        let matches = self
            .allowed_origins
            .iter()
            .filter_map(|o| Url::parse(o.trim()).ok().and_then(|u| canonical_origin(&u)))
            .any(|o| o.eq_ignore_ascii_case(&origin));
        if !matches {
            return None;
        }
        if clean_ref.is_empty() {
            Some("Penta-Assessment/1.0".to_string())
        } else {
            Some(format!("Penta-Assessment/1.0 (engagement={clean_ref})"))
        }
    }
}

fn canonical_origin(url: &Url) -> Option<String> {
    let host = url.host_str()?;
    let port = url.port_or_known_default()?;
    Some(format!("{}://{}:{port}", url.scheme(), host))
}

/// Validate a canonical upstream proxy URL (`http://`, `https://`, `socks5://`, `socks5h://`)
/// rejecting paths, queries, fragments, empty/control/whitespace hosts, and port `0`,
/// and return `(scheme, masked_display)`.
pub fn validate_upstream_proxy_url(raw: &str) -> Result<(String, String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Upstream proxy URL cannot be empty".to_string());
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(
            "Upstream proxy URL must not contain whitespace or control characters".to_string(),
        );
    }
    let parsed = Url::parse(trimmed).map_err(|e| format!("Invalid proxy URL: {e}"))?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https" | "socks5" | "socks5h") {
        return Err("Upstream proxy scheme must be http, https, socks5, or socks5h".to_string());
    }
    if parsed.query().is_some()
        || parsed.fragment().is_some()
        || (parsed.path() != "" && parsed.path() != "/")
    {
        return Err("Upstream proxy URL must not contain path, query, or fragment".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "Upstream proxy URL missing host".to_string())?;
    if host.trim().is_empty() {
        return Err("Upstream proxy URL missing host".to_string());
    }
    if host
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '@'))
    {
        return Err("Upstream proxy host contains invalid characters".to_string());
    }
    let port = parsed
        .port()
        .ok_or_else(|| "Upstream proxy URL must include explicit port".to_string())?;
    if port == 0 {
        return Err("Upstream proxy port must be non-zero".to_string());
    }
    let masked = if !parsed.username().is_empty() || parsed.password().is_some() {
        format!("{scheme}://•••@{host}:{port}")
    } else {
        format!("{scheme}://{host}:{port}")
    };
    Ok((scheme, masked))
}

/// Vault-backed upstream proxy specification separating the masked `display_url` safe for UI
/// and SQLite persistence from an optional opaque `vault_ref` handle resolved just-in-time.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamProxySecretSpec {
    pub display_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_ref: Option<String>,
}

impl fmt::Debug for UpstreamProxySecretSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_display =
            mask_proxy_url_credentials(&self.display_url).unwrap_or_else(|_| "•••".to_string());
        let safe_ref = self.vault_ref.as_deref().map(sanitize_proxy_vault_ref);
        f.debug_struct("UpstreamProxySecretSpec")
            .field("display_url", &safe_display)
            .field("vault_ref", &safe_ref)
            .finish()
    }
}

impl UpstreamProxySecretSpec {
    /// Construct a sanitized [`UpstreamProxySecretSpec`] from a raw proxy URL, masking any
    /// embedded credentials as `***` and validating any provided `vault_ref`.
    pub fn from_raw_url(raw_url: &str, vault_ref: Option<String>) -> Result<Self, String> {
        let display_url = mask_proxy_url_credentials(raw_url)?;
        let clean_ref = match vault_ref {
            Some(raw) if !raw.trim().is_empty() => {
                let Some(key) = normalize_proxy_vault_ref(&raw) else {
                    return Err("Invalid upstream proxy vault_ref handle".to_string());
                };
                Some(key.to_string())
            }
            _ => None,
        };
        Ok(Self {
            display_url,
            vault_ref: clean_ref,
        })
    }

    /// Resolve the live upstream proxy URL just-in-time via `resolver` and validate it with
    /// [`validate_upstream_proxy_url`].
    pub fn resolve_url_with<F, E>(&self, resolver: F) -> Result<String, String>
    where
        F: FnOnce(&str) -> Result<String, E>,
        E: fmt::Display,
    {
        resolve_upstream_proxy_url_with(&self.display_url, self.vault_ref.as_deref(), resolver)
    }
}

/// Validate a canonical upstream proxy URL and mask embedded password/userinfo cleanly as `***`
/// while preserving scheme, host, and explicit port.
pub fn mask_proxy_url_credentials(raw_url: &str) -> Result<String, String> {
    let (scheme, _legacy_masked) = validate_upstream_proxy_url(raw_url)?;
    let parsed = Url::parse(raw_url.trim()).map_err(|e| format!("Invalid proxy URL: {e}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "Upstream proxy URL missing host".to_string())?;
    let port = parsed
        .port()
        .ok_or_else(|| "Upstream proxy URL must include explicit port".to_string())?;

    let user = parsed.username();
    let has_pass = parsed.password().is_some();
    if !user.is_empty() && has_pass {
        Ok(format!("{scheme}://{user}:***@{host}:{port}"))
    } else if !user.is_empty() || has_pass {
        Ok(format!("{scheme}://***@{host}:{port}"))
    } else {
        Ok(format!("{scheme}://{host}:{port}"))
    }
}

/// Detect whether `raw_url` contains masked proxy credential placeholders (`***` or `•••`)
/// so callers never overwrite real secrets or dial with a display-only placeholder.
#[must_use]
pub fn is_masked_proxy_placeholder(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return false;
    }
    let after_scheme = trimmed
        .split_once("://")
        .map_or(trimmed, |(_scheme, rest)| rest);
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    if let Some((userinfo, _host_port)) = authority.rsplit_once('@')
        && userinfo_contains_mask(userinfo)
    {
        return true;
    }
    if let Ok(parsed) = Url::parse(trimmed) {
        let user = parsed.username();
        let pass = parsed.password().unwrap_or("");
        if userinfo_contains_mask(user) || userinfo_contains_mask(pass) {
            return true;
        }
    }
    false
}

/// Resolve an upstream proxy URL just-in-time from `vault_ref` (or a Vault handle in
/// `display_url`), or validate that `display_url` contains no masked `***`/`•••` placeholder
/// when no `vault_ref` is configured, and enforce [`validate_upstream_proxy_url`] on the result.
pub fn resolve_upstream_proxy_url_with<F, E>(
    display_url: &str,
    vault_ref: Option<&str>,
    resolver: F,
) -> Result<String, String>
where
    F: FnOnce(&str) -> Result<String, E>,
    E: fmt::Display,
{
    if let Some(raw_ref) = vault_ref.map(str::trim).filter(|s| !s.is_empty()) {
        let Some(key) = normalize_proxy_vault_ref(raw_ref) else {
            return Err("Invalid upstream proxy vault_ref handle".to_string());
        };
        let resolved = resolver(key)
            .map_err(|e| format!("Failed to resolve upstream proxy secret '{key}': {e}"))?;
        return validate_live_proxy_url(&resolved);
    }

    let trimmed = display_url.trim();
    if let Some(key) = extract_proxy_vault_handle(trimmed) {
        let resolved = resolver(key)
            .map_err(|e| format!("Failed to resolve upstream proxy secret '{key}': {e}"))?;
        return validate_live_proxy_url(&resolved);
    }

    if is_masked_proxy_placeholder(trimmed) {
        return Err(
            "Upstream proxy URL contains masked credentials placeholder without a vault_ref"
                .to_string(),
        );
    }
    validate_live_proxy_url(trimmed)
}

fn validate_live_proxy_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if is_masked_proxy_placeholder(trimmed) {
        return Err(
            "Resolved upstream proxy URL still contains masked credentials placeholder".to_string(),
        );
    }
    if extract_proxy_vault_handle(trimmed).is_some() || trimmed.contains("{{vault:") {
        return Err(
            "Resolved upstream proxy URL still contains an unresolved Vault handle".to_string(),
        );
    }
    validate_upstream_proxy_url(trimmed)?;
    Ok(trimmed.to_string())
}

fn userinfo_contains_mask(userinfo: &str) -> bool {
    userinfo.contains("***")
        || userinfo.contains("•••")
        || userinfo
            .to_ascii_uppercase()
            .contains("%E2%80%A2%E2%80%A2%E2%80%A2")
}

fn is_valid_proxy_vault_key(key: &str) -> bool {
    if key.is_empty() || key.starts_with('/') || key.ends_with('/') || key.contains("..") {
        return false;
    }
    key.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'-'))
}

fn extract_proxy_vault_handle(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    if let Some(inner) = trimmed
        .strip_prefix("{{vault:")
        .and_then(|rest| rest.strip_suffix("}}"))
    {
        return is_valid_proxy_vault_key(inner).then_some(inner);
    }
    if let Some(inner) = trimmed.strip_prefix("vault://") {
        return is_valid_proxy_vault_key(inner).then_some(inner);
    }
    None
}

fn normalize_proxy_vault_ref(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if let Some(key) = extract_proxy_vault_handle(trimmed) {
        return Some(key);
    }
    if trimmed.contains("://") {
        return None;
    }
    is_valid_proxy_vault_key(trimmed).then_some(trimmed)
}

fn sanitize_proxy_vault_ref(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    match normalize_proxy_vault_ref(trimmed) {
        Some(key) => format!("vault:{key}"),
        None => "vault:•••".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assessment_identity_scopes_ua_and_validates_proxy_urls() -> Result<(), String> {
        let id = AssessmentIdentity {
            enabled: true,
            engagement_ref: "ENG-2026-01".to_string(),
            allowed_origins: vec!["http://127.0.0.1:3000".to_string()],
        };
        assert_eq!(
            id.user_agent_for("http://127.0.0.1:3000/api/invoices"),
            Some("Penta-Assessment/1.0 (engagement=ENG-2026-01)".to_string())
        );
        assert_eq!(id.user_agent_for("https://thirdparty.example.com/"), None);

        let (scheme, masked) = validate_upstream_proxy_url("socks5://user:pass@127.0.0.1:9050")?;
        assert_eq!(scheme, "socks5");
        assert_eq!(masked, "socks5://•••@127.0.0.1:9050");

        let (s5h, m5h) = validate_upstream_proxy_url("socks5h://127.0.0.1:9050")?;
        assert_eq!(s5h, "socks5h");
        assert_eq!(m5h, "socks5h://127.0.0.1:9050");

        assert!(validate_upstream_proxy_url("http://127.0.0.1:8080/badpath").is_err());
        Ok(())
    }

    #[test]
    fn rejects_empty_host_port_zero_and_whitespace_or_control_chars() {
        for bad in [
            "",
            "socks5://:9050",
            "socks5h://:9050",
            "http://127.0.0.1:0",
            "socks5://127.0.0.1:0",
            "socks5://bad host:9050",
            "http://127.0.0.1\r\n:8080",
            "http://127.0.0.1\t:8080",
            "http://127.0.0.1:8080?x=1",
            "http://127.0.0.1:8080#frag",
            "ftp://127.0.0.1:21",
        ] {
            assert!(
                validate_upstream_proxy_url(bad).is_err(),
                "expected proxy URL validation failure for {bad:?}"
            );
        }
    }

    #[test]
    fn masks_proxy_credentials_and_detects_masked_placeholders() -> Result<(), String> {
        assert_eq!(
            mask_proxy_url_credentials("socks5://alice:s3cr3t@127.0.0.1:9050")?,
            "socks5://alice:***@127.0.0.1:9050"
        );
        assert_eq!(
            mask_proxy_url_credentials("http://bearer_token_only@proxy.lab.local:8080")?,
            "http://***@proxy.lab.local:8080"
        );
        assert_eq!(
            mask_proxy_url_credentials("https://:secretpass@proxy.lab.local:8443")?,
            "https://***@proxy.lab.local:8443"
        );
        assert_eq!(
            mask_proxy_url_credentials("socks5h://127.0.0.1:9050")?,
            "socks5h://127.0.0.1:9050"
        );
        assert!(mask_proxy_url_credentials("ftp://user:pass@127.0.0.1:21").is_err());

        for masked in [
            "user:***@host",
            "socks5://user:***@127.0.0.1:9050",
            "http://***@proxy.lab.local:8080",
            "socks5://•••@127.0.0.1:9050",
            "socks5://user:%E2%80%A2%E2%80%A2%E2%80%A2@127.0.0.1:9050",
        ] {
            assert!(
                is_masked_proxy_placeholder(masked),
                "expected masked placeholder detection for {masked:?}"
            );
        }

        for live in [
            "socks5://alice:realpass@127.0.0.1:9050",
            "socks5h://127.0.0.1:9050",
            "http://proxy.lab.local:8080",
            "",
        ] {
            assert!(
                !is_masked_proxy_placeholder(live),
                "did not expect masked placeholder for {live:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn resolves_vault_backed_proxy_and_rejects_masked_or_invalid_targets() -> Result<(), String> {
        let resolved = resolve_upstream_proxy_url_with(
            "socks5://alice:***@127.0.0.1:9050",
            Some("proxy/egress-prod"),
            |key| -> Result<String, String> {
                assert_eq!(key, "proxy/egress-prod");
                Ok("socks5://alice:real-vault-secret@127.0.0.1:9050".to_string())
            },
        )?;
        assert_eq!(resolved, "socks5://alice:real-vault-secret@127.0.0.1:9050");

        // Accepts {{vault:...}} and vault://... handles too
        let via_template = resolve_upstream_proxy_url_with(
            "{{vault:proxy/corp-http}}",
            None,
            |key| -> Result<String, String> {
                assert_eq!(key, "proxy/corp-http");
                Ok("http://ops:tok123@10.0.0.5:3128".to_string())
            },
        )?;
        assert_eq!(via_template, "http://ops:tok123@10.0.0.5:3128");

        let via_uri = resolve_upstream_proxy_url_with(
            "socks5://alice:***@127.0.0.1:9050",
            Some("vault://proxy/tor-exit"),
            |key| -> Result<String, String> {
                assert_eq!(key, "proxy/tor-exit");
                Ok("socks5h://127.0.0.1:9050".to_string())
            },
        )?;
        assert_eq!(via_uri, "socks5h://127.0.0.1:9050");

        // Credential-less display_url without vault_ref resolves directly
        let plain = resolve_upstream_proxy_url_with(
            "socks5h://127.0.0.1:9050",
            None,
            |_| -> Result<String, String> { Err("resolver must not be called".to_string()) },
        )?;
        assert_eq!(plain, "socks5h://127.0.0.1:9050");

        // Masked display_url without vault_ref MUST be rejected
        assert!(
            resolve_upstream_proxy_url_with(
                "socks5://user:***@127.0.0.1:9050",
                None,
                |_| -> Result<String, String> { Ok(String::new()) },
            )
            .is_err()
        );
        assert!(
            resolve_upstream_proxy_url_with(
                "socks5://•••@127.0.0.1:9050",
                None,
                |_| -> Result<String, String> { Ok(String::new()) },
            )
            .is_err()
        );

        // Resolver returning invalid proxy URL or still-masked URL MUST be rejected
        assert!(
            resolve_upstream_proxy_url_with(
                "socks5://user:***@127.0.0.1:9050",
                Some("proxy/bad"),
                |_| -> Result<String, String> { Ok("http://127.0.0.1:8080/badpath".to_string()) },
            )
            .is_err()
        );
        assert!(
            resolve_upstream_proxy_url_with(
                "socks5://user:***@127.0.0.1:9050",
                Some("proxy/still-masked"),
                |_| -> Result<String, String> {
                    Ok("socks5://user:***@127.0.0.1:9050".to_string())
                },
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn upstream_proxy_secret_spec_debug_never_leaks_secrets() -> Result<(), String> {
        let spec = UpstreamProxySecretSpec::from_raw_url(
            "socks5://corpuser:TOP_SECRET_PROXY_PASS@proxy.internal:1080",
            Some("vault://proxy/corp-socks".to_string()),
        )?;
        assert_eq!(
            spec.display_url,
            "socks5://corpuser:***@proxy.internal:1080"
        );
        assert_eq!(spec.vault_ref.as_deref(), Some("proxy/corp-socks"));

        let dbg = format!("{spec:?}");
        assert!(!dbg.contains("TOP_SECRET_PROXY_PASS"));
        assert!(dbg.contains("corpuser:***@proxy.internal:1080"));
        assert!(dbg.contains("vault:proxy/corp-socks"));

        // Even if constructed manually with an unmasked raw URL or secret-like vault_ref,
        // Debug still masks both fields.
        let manual = UpstreamProxySecretSpec {
            display_url: "http://admin:LEAK_ME_NOT@10.1.2.3:8080".to_string(),
            vault_ref: Some("http://admin:ALSO_SECRET@10.1.2.3:8080".to_string()),
        };
        let manual_dbg = format!("{manual:?}");
        assert!(!manual_dbg.contains("LEAK_ME_NOT"));
        assert!(!manual_dbg.contains("ALSO_SECRET"));

        let resolved = spec.resolve_url_with(|key| -> Result<String, String> {
            assert_eq!(key, "proxy/corp-socks");
            Ok("socks5://corpuser:TOP_SECRET_PROXY_PASS@proxy.internal:1080".to_string())
        })?;
        assert_eq!(
            resolved,
            "socks5://corpuser:TOP_SECRET_PROXY_PASS@proxy.internal:1080"
        );
        Ok(())
    }
}
