//! PoC Verifier Gate: no candidate finding is promoted to Verified unless a standalone
//! replayable HTTP PoC executes cleanly against the scoped target and satisfies its oracle.

use std::collections::BTreeMap;

use penta_policy::{ActionRisk, PolicyDecision, ScopePolicy};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("policy denied PoC replay: {0}")]
    PolicyDenied(String),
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
    /// Render a standalone, beginner-readable `curl` command reproducing this PoC.
    #[must_use]
    pub fn to_curl_command(&self) -> String {
        let mut parts = vec!["curl".to_string(), "-sS".to_string(), "-i".to_string()];
        if !self.method.eq_ignore_ascii_case("GET") {
            parts.push("-X".to_string());
            parts.push(self.method.to_ascii_uppercase());
        }
        for (k, v) in &self.headers {
            parts.push("-H".to_string());
            parts.push(format!("'{k}: {v}'"));
        }
        if let Some(body) = &self.body {
            parts.push("-d".to_string());
            parts.push(format!("'{body}'"));
        }
        parts.push(format!("'{}'", self.url));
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

/// Execute `poc` through `ScopePolicy` (and optional `penta-proxy`) and verify the oracle.
pub async fn verify_http_poc(
    policy: &ScopePolicy,
    poc: &HttpPocSpec,
    proxy_url: Option<&str>,
) -> Result<PocReplayOutcome, VerifyError> {
    let risk = match poc.method.to_ascii_uppercase().as_str() {
        "GET" | "HEAD" | "OPTIONS" => ActionRisk::Passive,
        _ => ActionRisk::Active,
    };
    if let PolicyDecision::Deny { reason } = policy.evaluate_url(&poc.url, risk) {
        return Err(VerifyError::PolicyDenied(reason));
    }

    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(10));
    if let Some(proxy) = proxy_url {
        builder = builder.proxy(reqwest::Proxy::all(proxy)?);
    }
    let client = builder.build()?;

    let method = reqwest::Method::from_bytes(poc.method.as_bytes()).unwrap_or(reqwest::Method::GET);
    let mut req = client.request(method, &poc.url);
    for (k, v) in &poc.headers {
        req = req.header(k, v);
    }
    if let Some(body) = &poc.body {
        req = req.body(body.clone());
    }

    let resp = req.send().await?;
    let observed_status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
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
