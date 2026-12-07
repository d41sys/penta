//! PoC Verifier Gate: no candidate finding is promoted to Verified unless a standalone
//! replayable HTTP PoC executes cleanly against the scoped target and satisfies its oracle.

use std::collections::BTreeMap;
use std::net::IpAddr;

use penta_policy::{
    ActionRisk, PinnedResolver, PolicyDecision, ScopePolicy, validate_upstream_proxy_url,
};
use reqwest::header::{HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

/// Maximum HTTP response body size read during PoC verification (2 MiB).
pub const MAX_POC_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("policy denied PoC replay: {0}")]
    PolicyDenied(String),
    #[error("invalid PoC specification: {0}")]
    InvalidSpec(String),
    #[error("invalid upstream proxy URL: {0}")]
    ProxyInvalid(String),
    #[error("PoC response body exceeded {limit_bytes} byte limit")]
    ResponseTooLarge { limit_bytes: usize },
    #[error("HTTP error during PoC replay: {0}")]
    Http(#[from] reqwest::Error),
}

/// Proof-of-Concept lifecycle ensuring zero unverified findings are promoted automatically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStage {
    Candidate,
    Verified,
    Dismissed,
}

impl FindingStage {
    #[must_use]
    pub const fn promote_if_replayed(self, poc_passed: bool) -> Self {
        match (self, poc_passed) {
            (Self::Candidate, true) => Self::Verified,
            (other, _) => other,
        }
    }
}

/// Declarative, deterministic HTTP Proof-of-Concept specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpPocSpec {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
    pub expected_status: u16,
    pub expected_body_substring: String,
}

impl HttpPocSpec {
    /// Render a standalone, shell-safe, secret-redacted `curl` command reproducing this PoC.
    #[must_use]
    pub fn to_curl_command(&self) -> String {
        let mut parts = vec!["curl".to_string(), "-sS".to_string(), "-i".to_string()];
        let method = self.method.trim().to_ascii_uppercase();
        if !method.is_empty() && method != "GET" {
            parts.push("-X".to_string());
            parts.push(shell_single_quote(&method));
        }
        for (k, v) in &self.headers {
            let rendered_value = if is_sensitive_header(k) {
                "<REDACTED>"
            } else {
                v.as_str()
            };
            parts.push("-H".to_string());
            parts.push(shell_single_quote(&format!("{k}: {rendered_value}")));
        }
        if let Some(body) = &self.body {
            parts.push("-d".to_string());
            parts.push(shell_single_quote(body));
        }
        parts.push("--".to_string());
        parts.push(shell_single_quote(&self.url));
        parts.join(" ")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PocReplayOutcome {
    pub passed: bool,
    pub observed_status: u16,
    pub curl_command: String,
    pub evidence_excerpt: String,
}

/// Execute `poc` through `ScopePolicy` (with dial-time DNS pinning or validated proxy)
/// and verify the oracle against a bounded response body.
pub async fn verify_http_poc(
    policy: &ScopePolicy,
    poc: &HttpPocSpec,
    proxy_url: Option<&str>,
) -> Result<PocReplayOutcome, VerifyError> {
    if poc.expected_body_substring.trim().is_empty() {
        return Err(VerifyError::InvalidSpec(
            "expected_body_substring must not be empty or whitespace-only".to_string(),
        ));
    }

    let method_str = poc.method.trim().to_ascii_uppercase();
    if method_str.is_empty() {
        return Err(VerifyError::InvalidSpec(
            "HTTP method must not be empty".to_string(),
        ));
    }
    let method = reqwest::Method::from_bytes(method_str.as_bytes()).map_err(|e| {
        VerifyError::InvalidSpec(format!("invalid HTTP method '{}': {e}", poc.method))
    })?;

    let parsed = Url::parse(&poc.url)
        .map_err(|e| VerifyError::InvalidSpec(format!("invalid target URL: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(VerifyError::InvalidSpec(format!(
            "PoC URL scheme must be http or https, got '{}'",
            parsed.scheme()
        )));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| VerifyError::InvalidSpec("PoC URL missing host".to_string()))?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| VerifyError::InvalidSpec("PoC URL missing known port".to_string()))?;

    let mut validated_headers = Vec::with_capacity(poc.headers.len());
    for (k, v) in &poc.headers {
        let name = HeaderName::from_bytes(k.as_bytes())
            .map_err(|e| VerifyError::InvalidSpec(format!("invalid header name '{k}': {e}")))?;
        let value = HeaderValue::from_str(v).map_err(|e| {
            VerifyError::InvalidSpec(format!("invalid header value for '{k}': {e}"))
        })?;
        validated_headers.push((name, value));
    }

    let risk = match method_str.as_str() {
        "GET" | "HEAD" | "OPTIONS" => ActionRisk::Passive,
        _ => ActionRisk::Active,
    };
    match policy.evaluate_url(&poc.url, risk) {
        PolicyDecision::Allow => {}
        PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
            return Err(VerifyError::PolicyDenied(reason));
        }
    }

    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(10));

    if let Some(proxy) = proxy_url {
        validate_upstream_proxy_url(proxy).map_err(VerifyError::ProxyInvalid)?;
        builder = builder.proxy(reqwest::Proxy::all(proxy.trim())?);
    } else {
        let resolver =
            PinnedResolver::from_system().map_err(|e| VerifyError::PolicyDenied(e.to_string()))?;
        let pinned = resolver
            .resolve_and_pin(policy, host, port, risk)
            .await
            .map_err(|e| VerifyError::PolicyDenied(e.to_string()))?;
        if pinned.is_empty() {
            return Err(VerifyError::PolicyDenied(
                "DNS pinning returned no allowed addresses".to_string(),
            ));
        }
        builder = builder.no_proxy();
        if host.trim_matches(['[', ']']).parse::<IpAddr>().is_err() {
            builder = builder.resolve_to_addrs(host, &pinned);
        }
    }

    let client = builder.build()?;
    let mut req = client.request(method, &poc.url);
    for (name, value) in validated_headers {
        req = req.header(name, value);
    }
    if let Some(body) = &poc.body {
        req = req.body(body.clone());
    }

    let mut resp = req.send().await?;
    let observed_status = resp.status().as_u16();
    if let Some(len) = resp.content_length()
        && len > MAX_POC_RESPONSE_BYTES as u64
    {
        return Err(VerifyError::ResponseTooLarge {
            limit_bytes: MAX_POC_RESPONSE_BYTES,
        });
    }

    let mut body_bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if body_bytes.len().saturating_add(chunk.len()) > MAX_POC_RESPONSE_BYTES {
            return Err(VerifyError::ResponseTooLarge {
                limit_bytes: MAX_POC_RESPONSE_BYTES,
            });
        }
        body_bytes.extend_from_slice(&chunk);
    }

    let text = String::from_utf8_lossy(&body_bytes);
    let passed =
        observed_status == poc.expected_status && text.contains(&poc.expected_body_substring);
    let excerpt: String = text.chars().take(240).collect();

    Ok(PocReplayOutcome {
        passed,
        observed_status,
        curl_command: poc.to_curl_command(),
        evidence_excerpt: excerpt,
    })
}

fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

fn is_sensitive_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "x-api-key"
            | "api-key"
            | "x-auth-token"
            | "x-access-token"
            | "x-csrf-token"
            | "x-xsrf-token"
    ) || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("credential")
        || lower.contains("apikey")
        || lower.contains("api-key")
        || lower.contains("auth")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn to_curl_command_quotes_shell_metacharacters_adds_double_dash_and_redacts_secrets() {
        let mut headers = BTreeMap::new();
        headers.insert(
            "Authorization".to_string(),
            "Bearer super-secret-token-123".to_string(),
        );
        headers.insert("Cookie".to_string(), "session=topsecret".to_string());
        headers.insert("X-Api-Key".to_string(), "sk-live-999".to_string());
        headers.insert(
            "X-Test".to_string(),
            "foo'; rm -rf /; echo 'bar".to_string(),
        );

        let spec = HttpPocSpec {
            method: "POST; $(id)".to_string(),
            url: "-K/etc/passwd'$(whoami)".to_string(),
            headers,
            body: Some("a=1&b='$(cat /etc/passwd)'".to_string()),
            expected_status: 200,
            expected_body_substring: "ok".to_string(),
        };

        let cmd = spec.to_curl_command();
        assert!(!cmd.contains("super-secret-token-123"));
        assert!(!cmd.contains("topsecret"));
        assert!(!cmd.contains("sk-live-999"));
        assert!(cmd.contains("'Authorization: <REDACTED>'"));
        assert!(cmd.contains("'Cookie: <REDACTED>'"));
        assert!(cmd.contains("'X-Api-Key: <REDACTED>'"));
        assert!(cmd.contains("-X 'POST; $(ID)'"));
        assert!(cmd.contains("-- '-K/etc/passwd'\\''$(whoami)'"));
        assert!(cmd.contains("'X-Test: foo'\\''; rm -rf /; echo '\\''bar'"));
        assert!(cmd.contains("-d 'a=1&b='\\''$(cat /etc/passwd)'\\'''"));
    }

    #[tokio::test]
    async fn verify_http_poc_rejects_empty_oracle_bad_method_bad_proxy_and_ssrf_metadata() {
        let policy = ScopePolicy::new(
            vec!["127.0.0.1:3000".to_string(), "169.254.169.254".to_string()],
            vec![],
            true,
        );

        // Empty / whitespace oracle must fail
        let empty_oracle = HttpPocSpec {
            method: "GET".to_string(),
            url: "http://127.0.0.1:3000/".to_string(),
            headers: BTreeMap::new(),
            body: None,
            expected_status: 200,
            expected_body_substring: "   \t\n ".to_string(),
        };
        assert!(matches!(
            verify_http_poc(&policy, &empty_oracle, None).await,
            Err(VerifyError::InvalidSpec(_))
        ));

        // Malformed HTTP method must fail instead of falling back to GET
        let bad_method = HttpPocSpec {
            method: "GET /evil HTTP/1.1".to_string(),
            url: "http://127.0.0.1:3000/".to_string(),
            headers: BTreeMap::new(),
            body: None,
            expected_status: 200,
            expected_body_substring: "ok".to_string(),
        };
        assert!(matches!(
            verify_http_poc(&policy, &bad_method, None).await,
            Err(VerifyError::InvalidSpec(_))
        ));

        // Empty method must fail
        let empty_method = HttpPocSpec {
            method: "   ".to_string(),
            ..bad_method.clone()
        };
        assert!(matches!(
            verify_http_poc(&policy, &empty_method, None).await,
            Err(VerifyError::InvalidSpec(_))
        ));

        // Invalid upstream proxy URL must fail
        let valid_spec = HttpPocSpec {
            method: "GET".to_string(),
            url: "http://127.0.0.1:3000/".to_string(),
            headers: BTreeMap::new(),
            body: None,
            expected_status: 200,
            expected_body_substring: "ok".to_string(),
        };
        assert!(matches!(
            verify_http_poc(&policy, &valid_spec, Some("http://127.0.0.1:8080/badpath")).await,
            Err(VerifyError::ProxyInvalid(_))
        ));

        // Cloud metadata IP must be blocked at dial time by PinnedResolver even if allowlisted!
        let metadata_spec = HttpPocSpec {
            method: "GET".to_string(),
            url: "http://169.254.169.254/latest/meta-data/".to_string(),
            headers: BTreeMap::new(),
            body: None,
            expected_status: 200,
            expected_body_substring: "ami-id".to_string(),
        };
        assert!(matches!(
            verify_http_poc(&policy, &metadata_spec, None).await,
            Err(VerifyError::PolicyDenied(_))
        ));

        // Passive-only lock blocks active POST PoC
        let locked = policy.with_passive_only_lock(true);
        let post_spec = HttpPocSpec {
            method: "post".to_string(),
            url: "http://127.0.0.1:3000/api/mutate".to_string(),
            headers: BTreeMap::new(),
            body: Some("x=1".to_string()),
            expected_status: 200,
            expected_body_substring: "ok".to_string(),
        };
        assert!(matches!(
            verify_http_poc(&locked, &post_spec, None).await,
            Err(VerifyError::PolicyDenied(_))
        ));
    }

    #[tokio::test]
    async fn verify_http_poc_enforces_response_size_cap_and_verifies_valid_response()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0_u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET /huge ") {
                    let body = vec![b'A'; MAX_POC_RESPONSE_BYTES + 128];
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                } else {
                    let body = "verified-sentinel-token";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        });

        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);

        let huge_spec = HttpPocSpec {
            method: "GET".to_string(),
            url: format!("http://{addr}/huge"),
            headers: BTreeMap::new(),
            body: None,
            expected_status: 200,
            expected_body_substring: "AAA".to_string(),
        };
        assert!(matches!(
            verify_http_poc(&policy, &huge_spec, None).await,
            Err(VerifyError::ResponseTooLarge { .. })
        ));

        let mut headers = BTreeMap::new();
        headers.insert("Authorization".to_string(), "Bearer secret-val".to_string());
        let ok_spec = HttpPocSpec {
            method: "get".to_string(),
            url: format!("http://{addr}/ok"),
            headers,
            body: None,
            expected_status: 200,
            expected_body_substring: "verified-sentinel-token".to_string(),
        };
        let outcome = verify_http_poc(&policy, &ok_spec, None).await?;
        assert!(outcome.passed);
        assert_eq!(outcome.observed_status, 200);
        assert!(!outcome.curl_command.contains("secret-val"));
        assert!(outcome.curl_command.contains("<REDACTED>"));
        Ok(())
    }
}
