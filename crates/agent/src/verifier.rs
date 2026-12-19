//! Proof gate. A finding is confirmed only by a PoC the harness runs itself: the attack must
//! satisfy a declared oracle, a control request (the attack with the payload removed) must not,
//! and a fresh replay of the attack must satisfy it again. The proof level is derived here, from
//! what was observed; a caller never supplies it.
//!
//! Levels: L1 claim, L2 cited evidence checked in code (see [`crate::evidence`]), L3 PoC with a
//! failing control and a fresh replay, L4 the PoC fails after a patch while the control behaves
//! as before, L5 formal proof (reserved, never produced).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use base64::Engine;
use policy::{
    ActionRisk, PinnedResolver, PolicyDecision, ScopePolicy, validate_upstream_proxy_url,
};
use regex::{Regex, RegexBuilder};
use reqwest::header::{HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

/// Maximum HTTP response body size read during PoC verification (2 MiB).
pub const MAX_POC_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Per-request timeout. A timing oracle may not ask for a delay at or above it.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_TIME_ORACLE_MS: u64 = 8_000;
const MAX_REGEX_BYTES: usize = 1 << 20;
const MAX_ORACLE_DEPTH: usize = 4;
const MAX_ORACLE_TERMS: usize = 16;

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

/// Lifecycle of a finding in the store (`findings.status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStage {
    Candidate,
    Verified,
    Dismissed,
}

impl FindingStage {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Candidate => "candidate",
            Self::Verified => "verified",
            Self::Dismissed => "dismissed",
        }
    }
}

/// How far a finding has been proven. Ordered: a higher level implies every lower one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ProofLevel {
    L1Claim,
    L2Evidence,
    L3Replayed,
    L4FixVerified,
    /// Reserved for formal proof; no code path produces it.
    L5Formal,
}

impl ProofLevel {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::L1Claim => "L1",
            Self::L2Evidence => "L2",
            Self::L3Replayed => "L3",
            Self::L4FixVerified => "L4",
            Self::L5Formal => "L5",
        }
    }
}

/// One HTTP request of a PoC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PocRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
}

impl PocRequest {
    /// Render a standalone, shell-safe, secret-redacted `curl` command reproducing this request.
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

/// What must hold on the attack and must not hold on the control. Declared before anything is
/// sent. An out-of-band oracle is not supported yet and is refused when parsed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Oracle {
    Status {
        status: u16,
    },
    BodyRegex {
        pattern: String,
    },
    HeaderRegex {
        name: String,
        pattern: String,
    },
    /// The response took at least this long. Both attack runs must reach it and the control
    /// must not.
    TimeAtLeastMs {
        ms: u64,
    },
    /// Every term holds.
    All {
        oracles: Vec<Oracle>,
    },
}

enum CompiledOracle {
    Status(u16),
    Body(Regex),
    Header(String, Regex),
    Time(Duration),
    All(Vec<CompiledOracle>),
}

impl Oracle {
    fn compile(&self, depth: usize) -> Result<CompiledOracle, VerifyError> {
        let regex = |pattern: &str| -> Result<Regex, VerifyError> {
            if pattern.trim().is_empty() {
                return Err(VerifyError::InvalidSpec(
                    "oracle pattern must not be empty or whitespace-only".to_string(),
                ));
            }
            RegexBuilder::new(pattern)
                .size_limit(MAX_REGEX_BYTES)
                .build()
                .map_err(|e| VerifyError::InvalidSpec(format!("invalid oracle regex: {e}")))
        };
        match self {
            Self::Status { status } => {
                if !(100..=599).contains(status) {
                    return Err(VerifyError::InvalidSpec(format!(
                        "oracle status {status} is not an HTTP status"
                    )));
                }
                Ok(CompiledOracle::Status(*status))
            }
            Self::BodyRegex { pattern } => Ok(CompiledOracle::Body(regex(pattern)?)),
            Self::HeaderRegex { name, pattern } => {
                if name.trim().is_empty() {
                    return Err(VerifyError::InvalidSpec(
                        "oracle header name must not be empty".to_string(),
                    ));
                }
                Ok(CompiledOracle::Header(
                    name.trim().to_ascii_lowercase(),
                    regex(pattern)?,
                ))
            }
            Self::TimeAtLeastMs { ms } => {
                if *ms == 0 || *ms > MAX_TIME_ORACLE_MS {
                    return Err(VerifyError::InvalidSpec(format!(
                        "oracle time threshold must be 1..={MAX_TIME_ORACLE_MS} ms"
                    )));
                }
                Ok(CompiledOracle::Time(Duration::from_millis(*ms)))
            }
            Self::All { oracles } => {
                if oracles.is_empty() || oracles.len() > MAX_ORACLE_TERMS {
                    return Err(VerifyError::InvalidSpec(format!(
                        "an 'all' oracle needs 1..={MAX_ORACLE_TERMS} terms"
                    )));
                }
                if depth >= MAX_ORACLE_DEPTH {
                    return Err(VerifyError::InvalidSpec(
                        "oracle nesting is too deep".to_string(),
                    ));
                }
                oracles
                    .iter()
                    .map(|o| o.compile(depth + 1))
                    .collect::<Result<_, _>>()
                    .map(CompiledOracle::All)
            }
        }
    }

    /// Reject an oracle that cannot be evaluated, without sending anything.
    pub fn validate(&self) -> Result<(), VerifyError> {
        self.compile(0).map(drop)
    }
}

impl CompiledOracle {
    fn holds(&self, obs: &Observation) -> bool {
        match self {
            Self::Status(s) => obs.status == *s,
            Self::Body(re) => re.is_match(&String::from_utf8_lossy(&obs.body)),
            Self::Header(name, re) => obs
                .headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case(name) && re.is_match(v)),
            Self::Time(min) => obs.elapsed >= *min,
            Self::All(all) => all.iter().all(|o| o.holds(obs)),
        }
    }
}

/// Attack, control and oracle, declared up front.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PocProof {
    pub attack: PocRequest,
    /// The attack with the payload removed or replaced by a benign value.
    pub control: PocRequest,
    pub oracle: Oracle,
}

/// One response as the harness saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub elapsed: Duration,
}

impl Observation {
    /// JSON for storage as a blob: status, headers, elapsed and the body in base64.
    #[must_use]
    pub fn to_blob_json(&self) -> Vec<u8> {
        serde_json::json!({
            "status": self.status,
            "headers": self.headers,
            "elapsed_ms": u64::try_from(self.elapsed.as_millis()).unwrap_or(u64::MAX),
            "body_base64": base64::engine::general_purpose::STANDARD.encode(&self.body),
        })
        .to_string()
        .into_bytes()
    }
}

/// Why a finding did not reach the level it claimed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", content = "detail", rename_all = "snake_case")]
pub enum DismissalReason {
    OracleFailedOnAttack,
    /// The oracle also holds without the payload, so it proves nothing.
    OracleHeldOnControl,
    /// The attack held once and did not hold on a fresh replay.
    ReplayDiverged,
    /// The control answered with a server error, so it says nothing about the payload.
    ControlInvalid(u16),
    EvidenceMissing(String),
    NoCounterevidence,
    /// A fix check: the attack still satisfies the oracle after the patch.
    FixNotEffective,
    /// A fix check: the attack now makes the server fail, which is not a fix.
    AttackErrored(u16),
}

impl DismissalReason {
    /// Text stored in `verification_note`.
    #[must_use]
    pub fn note(&self) -> String {
        match self {
            Self::OracleFailedOnAttack => "The oracle did not hold on the attack request.".into(),
            Self::OracleHeldOnControl => {
                "The oracle also held on the control request, so it does not depend on the payload."
                    .into()
            }
            Self::ReplayDiverged => {
                "The oracle held once but not on a fresh replay of the attack.".into()
            }
            Self::ControlInvalid(status) => {
                format!(
                    "The control request returned HTTP {status}, so it is not a valid baseline."
                )
            }
            Self::EvidenceMissing(why) => format!("Cited evidence failed the check: {why}"),
            Self::NoCounterevidence => {
                "No counterevidence was considered; a finding cannot pass L2 without it.".into()
            }
            Self::FixNotEffective => "The attack still satisfies the oracle after the fix.".into(),
            Self::AttackErrored(status) => {
                format!("The attack returned HTTP {status} after the fix, which is not a fix.")
            }
        }
    }
}

/// Result of [`run_proof`] or [`verify_fix`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofReport {
    pub attack: Observation,
    pub control: Option<Observation>,
    pub replay: Option<Observation>,
    /// L3 when the proof passed (L4 from [`verify_fix`]); L1 when it was dismissed. A fix check
    /// that fails leaves the finding at L3.
    pub level: ProofLevel,
    pub dismissal: Option<DismissalReason>,
    /// Redacted `curl` for the attack request.
    pub curl_command: String,
}

/// Send one request through the scope policy (dial-time DNS pinning, or a validated upstream
/// proxy) and read at most [`MAX_POC_RESPONSE_BYTES`] of the response.
pub async fn send_once(
    policy: &ScopePolicy,
    req: &PocRequest,
    proxy_url: Option<&str>,
) -> Result<Observation, VerifyError> {
    let method_str = req.method.trim().to_ascii_uppercase();
    if method_str.is_empty() {
        return Err(VerifyError::InvalidSpec(
            "HTTP method must not be empty".to_string(),
        ));
    }
    let method = reqwest::Method::from_bytes(method_str.as_bytes()).map_err(|e| {
        VerifyError::InvalidSpec(format!("invalid HTTP method '{}': {e}", req.method))
    })?;

    let parsed = Url::parse(&req.url)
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

    let mut validated_headers = Vec::with_capacity(req.headers.len());
    for (k, v) in &req.headers {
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
    match policy.evaluate_url(&req.url, risk) {
        PolicyDecision::Allow => {}
        PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
            return Err(VerifyError::PolicyDenied(reason));
        }
    }

    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(REQUEST_TIMEOUT);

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
    let mut builder = client.request(method, &req.url);
    for (name, value) in validated_headers {
        builder = builder.header(name, value);
    }
    if let Some(body) = &req.body {
        builder = builder.body(body.clone());
    }

    let started = Instant::now();
    let mut resp = builder.send().await?;
    let status = resp.status().as_u16();
    let headers = resp
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    if let Some(len) = resp.content_length()
        && len > MAX_POC_RESPONSE_BYTES as u64
    {
        return Err(VerifyError::ResponseTooLarge {
            limit_bytes: MAX_POC_RESPONSE_BYTES,
        });
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if body.len().saturating_add(chunk.len()) > MAX_POC_RESPONSE_BYTES {
            return Err(VerifyError::ResponseTooLarge {
                limit_bytes: MAX_POC_RESPONSE_BYTES,
            });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Observation {
        status,
        headers,
        body,
        elapsed: started.elapsed(),
    })
}

fn check_proof(proof: &PocProof) -> Result<CompiledOracle, VerifyError> {
    if proof.attack == proof.control {
        return Err(VerifyError::InvalidSpec(
            "the control request must differ from the attack request".to_string(),
        ));
    }
    proof.oracle.compile(0)
}

fn dismissed(
    attack: Observation,
    control: Option<Observation>,
    replay: Option<Observation>,
    reason: DismissalReason,
    level: ProofLevel,
    proof: &PocProof,
) -> ProofReport {
    ProofReport {
        attack,
        control,
        replay,
        level,
        dismissal: Some(reason),
        curl_command: proof.attack.to_curl_command(),
    }
}

/// Run the L3 proof: the oracle must hold on the attack, fail on the control, and hold again on
/// a second attack request. Anything else is a dismissal, not an error; an error means the
/// proof could not be run (bad spec, policy denial, transport failure).
pub async fn run_proof(
    policy: &ScopePolicy,
    proof: &PocProof,
    proxy_url: Option<&str>,
) -> Result<ProofReport, VerifyError> {
    let oracle = check_proof(proof)?;
    let attack = send_once(policy, &proof.attack, proxy_url).await?;
    if !oracle.holds(&attack) {
        return Ok(dismissed(
            attack,
            None,
            None,
            DismissalReason::OracleFailedOnAttack,
            ProofLevel::L1Claim,
            proof,
        ));
    }
    let control = send_once(policy, &proof.control, proxy_url).await?;
    if control.status >= 500 {
        let status = control.status;
        return Ok(dismissed(
            attack,
            Some(control),
            None,
            DismissalReason::ControlInvalid(status),
            ProofLevel::L1Claim,
            proof,
        ));
    }
    if oracle.holds(&control) {
        return Ok(dismissed(
            attack,
            Some(control),
            None,
            DismissalReason::OracleHeldOnControl,
            ProofLevel::L1Claim,
            proof,
        ));
    }
    let replay = send_once(policy, &proof.attack, proxy_url).await?;
    if !oracle.holds(&replay) {
        return Ok(dismissed(
            attack,
            Some(control),
            Some(replay),
            DismissalReason::ReplayDiverged,
            ProofLevel::L1Claim,
            proof,
        ));
    }
    Ok(ProofReport {
        attack,
        control: Some(control),
        replay: Some(replay),
        level: ProofLevel::L3Replayed,
        dismissal: None,
        curl_command: proof.attack.to_curl_command(),
    })
}

/// Run the L4 check against a patched target: the oracle must no longer hold on the attack, the
/// attack must not crash the server, and the control must still answer as a valid baseline
/// without satisfying the oracle. A removed endpoint passes both requests with a 404; pair this
/// with a control that exercises behaviour the fix must keep. A failed
/// check leaves the finding at L3 and reports why.
pub async fn verify_fix(
    policy: &ScopePolicy,
    proof: &PocProof,
    proxy_url: Option<&str>,
) -> Result<ProofReport, VerifyError> {
    let oracle = check_proof(proof)?;
    let attack = send_once(policy, &proof.attack, proxy_url).await?;
    if oracle.holds(&attack) {
        return Ok(dismissed(
            attack,
            None,
            None,
            DismissalReason::FixNotEffective,
            ProofLevel::L3Replayed,
            proof,
        ));
    }
    if attack.status >= 500 {
        let status = attack.status;
        return Ok(dismissed(
            attack,
            None,
            None,
            DismissalReason::AttackErrored(status),
            ProofLevel::L3Replayed,
            proof,
        ));
    }
    let control = send_once(policy, &proof.control, proxy_url).await?;
    if control.status >= 500 {
        let status = control.status;
        return Ok(dismissed(
            attack,
            Some(control),
            None,
            DismissalReason::ControlInvalid(status),
            ProofLevel::L3Replayed,
            proof,
        ));
    }
    if oracle.holds(&control) {
        return Ok(dismissed(
            attack,
            Some(control),
            None,
            DismissalReason::OracleHeldOnControl,
            ProofLevel::L3Replayed,
            proof,
        ));
    }
    Ok(ProofReport {
        attack,
        control: Some(control),
        replay: None,
        level: ProofLevel::L4FixVerified,
        dismissal: None,
        curl_command: proof.attack.to_curl_command(),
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
    use crate::test_support::serve;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn get(url: String) -> PocRequest {
        PocRequest {
            method: "GET".to_string(),
            url,
            headers: BTreeMap::new(),
            body: None,
        }
    }

    fn body_has(pattern: &str) -> Oracle {
        Oracle::BodyRegex {
            pattern: pattern.to_string(),
        }
    }

    fn local_policy(addr: std::net::SocketAddr) -> ScopePolicy {
        ScopePolicy::new(vec![addr.to_string()], vec![], true)
    }

    fn zero() -> Duration {
        Duration::ZERO
    }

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

        let req = PocRequest {
            method: "POST; $(id)".to_string(),
            url: "-K/etc/passwd'$(whoami)".to_string(),
            headers,
            body: Some("a=1&b='$(cat /etc/passwd)'".to_string()),
        };

        let cmd = req.to_curl_command();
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
    async fn invalid_specs_policy_denials_and_bad_proxies_are_refused() {
        let policy = ScopePolicy::new(
            vec!["127.0.0.1:3000".to_string(), "169.254.169.254".to_string()],
            vec![],
            true,
        );
        let attack = get("http://127.0.0.1:3000/?q=x".to_string());
        let control = get("http://127.0.0.1:3000/?q=y".to_string());
        let proof = |oracle: Oracle| PocProof {
            attack: attack.clone(),
            control: control.clone(),
            oracle,
        };

        for bad in [
            body_has("   \t\n "),
            body_has("("),
            Oracle::HeaderRegex {
                name: " ".to_string(),
                pattern: "x".to_string(),
            },
            Oracle::Status { status: 42 },
            Oracle::TimeAtLeastMs { ms: 0 },
            Oracle::TimeAtLeastMs { ms: 60_000 },
            Oracle::All { oracles: vec![] },
        ] {
            assert!(
                matches!(
                    run_proof(&policy, &proof(bad.clone()), None).await,
                    Err(VerifyError::InvalidSpec(_))
                ),
                "{bad:?} must be refused"
            );
        }

        // Identical attack and control prove nothing.
        let same = PocProof {
            attack: attack.clone(),
            control: attack.clone(),
            oracle: body_has("ok"),
        };
        assert!(matches!(
            run_proof(&policy, &same, None).await,
            Err(VerifyError::InvalidSpec(_))
        ));

        // Malformed and empty methods fail instead of falling back to GET.
        for method in ["GET /evil HTTP/1.1", "   "] {
            let mut bad = proof(body_has("ok"));
            bad.attack.method = method.to_string();
            assert!(matches!(
                run_proof(&policy, &bad, None).await,
                Err(VerifyError::InvalidSpec(_))
            ));
        }

        assert!(matches!(
            run_proof(
                &policy,
                &proof(body_has("ok")),
                Some("http://127.0.0.1:8080/badpath")
            )
            .await,
            Err(VerifyError::ProxyInvalid(_))
        ));

        // Cloud metadata is blocked at dial time even when allowlisted.
        let metadata = PocProof {
            attack: get("http://169.254.169.254/latest/meta-data/".to_string()),
            control: get("http://169.254.169.254/latest/".to_string()),
            oracle: body_has("ami-id"),
        };
        assert!(matches!(
            run_proof(&policy, &metadata, None).await,
            Err(VerifyError::PolicyDenied(_))
        ));

        // The passive-only lock blocks an active POST PoC.
        let locked = policy.with_passive_only_lock(true);
        let mut post = proof(body_has("ok"));
        post.attack.method = "post".to_string();
        post.attack.body = Some("x=1".to_string());
        assert!(matches!(
            run_proof(&locked, &post, None).await,
            Err(VerifyError::PolicyDenied(_))
        ));
    }

    #[test]
    fn out_of_band_oracle_is_refused_when_parsed() {
        let parsed: Result<Oracle, _> = serde_json::from_str(r#"{"type":"oob_hit","token":"abc"}"#);
        assert!(parsed.is_err());
        let all: Result<Oracle, _> = serde_json::from_str(
            r#"{"type":"all","oracles":[{"type":"status","status":200},{"type":"body_regex","pattern":"x"}]}"#,
        );
        assert!(all.is_ok());
    }

    #[tokio::test]
    async fn send_once_enforces_the_response_size_cap_and_redacts_secrets() -> TestResult {
        let addr = serve(|target, _| {
            if target.starts_with("/huge") {
                (200, "A".repeat(MAX_POC_RESPONSE_BYTES + 128), zero())
            } else {
                (200, "verified-sentinel-token".to_string(), zero())
            }
        })
        .await?;
        let policy = local_policy(addr);
        assert!(matches!(
            send_once(&policy, &get(format!("http://{addr}/huge")), None).await,
            Err(VerifyError::ResponseTooLarge { .. })
        ));

        let mut ok = get(format!("http://{addr}/ok"));
        ok.method = "get".to_string();
        ok.headers
            .insert("Authorization".to_string(), "Bearer secret-val".to_string());
        let obs = send_once(&policy, &ok, None).await?;
        assert_eq!(obs.status, 200);
        assert_eq!(obs.body, b"verified-sentinel-token");
        let curl = ok.to_curl_command();
        assert!(!curl.contains("secret-val") && curl.contains("<REDACTED>"));
        Ok(())
    }

    #[tokio::test]
    async fn an_always_matching_page_fails_at_the_control_step() -> TestResult {
        let addr = serve(|_, _| (200, "welcome PENTA-MARK".to_string(), zero())).await?;
        let proof = PocProof {
            attack: get(format!("http://{addr}/p?q=PENTA-MARK")),
            control: get(format!("http://{addr}/p?q=benign")),
            oracle: body_has("PENTA-MARK"),
        };
        let report = run_proof(&local_policy(addr), &proof, None).await?;
        assert_eq!(report.dismissal, Some(DismissalReason::OracleHeldOnControl));
        assert_eq!(report.level, ProofLevel::L1Claim);
        assert!(report.control.is_some() && report.replay.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn reflected_xss_reaches_l3_with_three_observations() -> TestResult {
        let addr = serve(|target, _| {
            let query = target.split_once('?').map_or("", |(_, q)| q);
            let decoded = url::form_urlencoded::parse(query.as_bytes())
                .find(|(k, _)| k == "q")
                .map(|(_, v)| v.into_owned())
                .unwrap_or_default();
            (200, format!("<html>results for {decoded}</html>"), zero())
        })
        .await?;
        let proof = PocProof {
            attack: get(format!(
                "http://{addr}/search?q=%3Csvg%2Fonload%3Dalert(1)%3E"
            )),
            control: get(format!("http://{addr}/search?q=harmless")),
            oracle: body_has(r"<svg/onload=alert\(1\)>"),
        };
        let report = run_proof(&local_policy(addr), &proof, None).await?;
        assert_eq!(report.dismissal, None);
        assert_eq!(report.level, ProofLevel::L3Replayed);
        let control = report.control.as_ref().ok_or("control")?;
        assert!(!String::from_utf8_lossy(&control.body).contains("<svg"));
        assert!(report.replay.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn a_replay_that_diverges_is_dismissed() -> TestResult {
        // Only the first request reflects, so the fresh replay of the attack does not.
        let addr = serve(|target, nth| {
            if target.contains("attack") && nth == 0 {
                (200, "HIT".to_string(), zero())
            } else {
                (200, "miss".to_string(), zero())
            }
        })
        .await?;
        let proof = PocProof {
            attack: get(format!("http://{addr}/?v=attack")),
            control: get(format!("http://{addr}/?v=control")),
            oracle: body_has("HIT"),
        };
        let report = run_proof(&local_policy(addr), &proof, None).await?;
        assert_eq!(report.dismissal, Some(DismissalReason::ReplayDiverged));
        Ok(())
    }

    #[tokio::test]
    async fn a_control_that_errors_is_not_a_valid_baseline() -> TestResult {
        let addr = serve(|target, _| {
            if target.contains("control") {
                (500, "boom".to_string(), zero())
            } else {
                (200, "HIT".to_string(), zero())
            }
        })
        .await?;
        let proof = PocProof {
            attack: get(format!("http://{addr}/?v=attack")),
            control: get(format!("http://{addr}/?v=control")),
            oracle: body_has("HIT"),
        };
        let report = run_proof(&local_policy(addr), &proof, None).await?;
        assert_eq!(report.dismissal, Some(DismissalReason::ControlInvalid(500)));
        Ok(())
    }

    #[tokio::test]
    async fn an_oracle_that_never_holds_on_the_attack_is_dismissed_before_the_control() -> TestResult
    {
        let addr = serve(|_, _| (200, "nothing here".to_string(), zero())).await?;
        let proof = PocProof {
            attack: get(format!("http://{addr}/?v=attack")),
            control: get(format!("http://{addr}/?v=control")),
            oracle: body_has("HIT"),
        };
        let report = run_proof(&local_policy(addr), &proof, None).await?;
        assert_eq!(
            report.dismissal,
            Some(DismissalReason::OracleFailedOnAttack)
        );
        assert!(report.control.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn a_timing_oracle_needs_both_attack_runs_over_the_threshold() -> TestResult {
        let addr = serve(|target, _| {
            let delay = if target.contains("slow") {
                Duration::from_millis(400)
            } else {
                zero()
            };
            (200, "ok".to_string(), delay)
        })
        .await?;
        let proof = PocProof {
            attack: get(format!("http://{addr}/?v=slow")),
            control: get(format!("http://{addr}/?v=fast")),
            oracle: Oracle::TimeAtLeastMs { ms: 300 },
        };
        let report = run_proof(&local_policy(addr), &proof, None).await?;
        assert_eq!(report.level, ProofLevel::L3Replayed);
        Ok(())
    }

    #[tokio::test]
    async fn an_all_oracle_that_also_holds_on_the_control_is_dismissed() -> TestResult {
        let addr = serve(|_, _| (200, "x".to_string(), zero())).await?;
        let proof = PocProof {
            attack: get(format!("http://{addr}/?v=a")),
            control: get(format!("http://{addr}/?v=b")),
            oracle: Oracle::All {
                oracles: vec![
                    Oracle::Status { status: 200 },
                    Oracle::HeaderRegex {
                        name: "Content-Length".to_string(),
                        pattern: "^1$".to_string(),
                    },
                ],
            },
        };
        let report = run_proof(&local_policy(addr), &proof, None).await?;
        assert_eq!(report.dismissal, Some(DismissalReason::OracleHeldOnControl));
        Ok(())
    }

    #[tokio::test]
    async fn a_fix_passes_only_when_the_attack_fails_and_the_control_still_works() -> TestResult {
        let patched = serve(|target, _| {
            if target.contains("attack") {
                (400, "rejected".to_string(), zero())
            } else {
                (200, "fine".to_string(), zero())
            }
        })
        .await?;
        let vulnerable = serve(|_, _| (200, "HIT".to_string(), zero())).await?;
        let crashing = serve(|target, _| {
            if target.contains("attack") {
                (500, "boom".to_string(), zero())
            } else {
                (200, "fine".to_string(), zero())
            }
        })
        .await?;
        let proof_for = |addr: std::net::SocketAddr| PocProof {
            attack: get(format!("http://{addr}/?v=attack")),
            control: get(format!("http://{addr}/?v=control")),
            oracle: body_has("HIT"),
        };

        let ok = verify_fix(&local_policy(patched), &proof_for(patched), None).await?;
        assert_eq!((ok.level, ok.dismissal), (ProofLevel::L4FixVerified, None));

        let still = verify_fix(&local_policy(vulnerable), &proof_for(vulnerable), None).await?;
        assert_eq!(still.level, ProofLevel::L3Replayed);
        assert_eq!(still.dismissal, Some(DismissalReason::FixNotEffective));

        let crash = verify_fix(&local_policy(crashing), &proof_for(crashing), None).await?;
        assert_eq!(crash.dismissal, Some(DismissalReason::AttackErrored(500)));
        Ok(())
    }
}
