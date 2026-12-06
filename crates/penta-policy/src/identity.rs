//! Per-origin Assessment Identification User-Agent & canonical Upstream Proxy URL validation
//! inspired by ARTEX (`config/task_user_agents.go`, `db/proxy_pool.go`).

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
}
