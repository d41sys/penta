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
use domain::WorkspaceStore;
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
const MAX_CALLBACK_WAIT_SECS: u64 = 30;

#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("policy denied PoC replay: {0}")]
    PolicyDenied(String),
    #[error("invalid PoC specification: {0}")]
    InvalidSpec(String),
    #[error("invalid upstream proxy URL: {0}")]
    ProxyInvalid(String),
    #[error("a callback oracle needs a running callback catcher, and this run has none")]
    NoCallbackCatcher,
    #[error("could not read the callback catcher's records: {0}")]
    Callback(String),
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
            Self::L1Claim => domain::PoeLevel::L1.as_str(),
            Self::L2Evidence => domain::PoeLevel::L2.as_str(),
            Self::L3Replayed => domain::PoeLevel::L3.as_str(),
            Self::L4FixVerified => domain::PoeLevel::L4.as_str(),
            Self::L5Formal => domain::PoeLevel::L5.as_str(),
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
/// sent.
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
    /// A callback for this run's token reached the catcher within `wait_secs` of the request.
    /// Every request of the proof gets a fresh token; see [`CallbackProbe`]. The attack must
    /// carry a callback placeholder.
    Callback {
        #[serde(default = "default_callback_wait_secs")]
        wait_secs: u64,
    },
    /// Every term holds.
    All {
        oracles: Vec<Oracle>,
    },
}

const fn default_callback_wait_secs() -> u64 {
    10
}

/// What kind of observation proved a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OracleKind {
    /// A property of the HTTP response.
    Http,
    /// An out-of-band callback received for the attack and not for the control.
    Callback,
    /// How a sandboxed process ended.
    Process,
}

impl OracleKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Callback => "callback",
            Self::Process => "process",
        }
    }

    /// Wording for a person.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Http => "HTTP response oracle",
            Self::Callback => "out-of-band callback oracle",
            Self::Process => "process oracle",
        }
    }
}

enum CompiledOracle {
    Status(u16),
    Body(Regex),
    Header(String, Regex),
    Time(Duration),
    Callback(Duration),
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
            Self::Callback { wait_secs } => {
                if !(1..=MAX_CALLBACK_WAIT_SECS).contains(wait_secs) {
                    return Err(VerifyError::InvalidSpec(format!(
                        "oracle callback wait must be 1..={MAX_CALLBACK_WAIT_SECS} seconds"
                    )));
                }
                Ok(CompiledOracle::Callback(Duration::from_secs(*wait_secs)))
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

    /// Whether the oracle holds on `obs`.
    pub fn evaluate(&self, obs: &Observation) -> Result<bool, VerifyError> {
        Ok(self.compile(0)?.holds(obs))
    }

    /// Reject an oracle that cannot be evaluated, without sending anything.
    pub fn validate(&self) -> Result<(), VerifyError> {
        self.compile(0).map(drop)
    }

    /// The oracle waits for an out-of-band callback, so it can be judged only where a catcher
    /// is running.
    #[must_use]
    pub fn needs_callback(&self) -> bool {
        match self {
            Self::Callback { .. } => true,
            Self::All { oracles } => oracles.iter().any(Self::needs_callback),
            _ => false,
        }
    }

    /// The kind of observation this oracle rests on.
    #[must_use]
    pub fn kind(&self) -> OracleKind {
        if self.needs_callback() {
            OracleKind::Callback
        } else {
            OracleKind::Http
        }
    }
}

impl CompiledOracle {
    fn any(&self, pred: &dyn Fn(&Self) -> bool) -> bool {
        pred(self)
            || match self {
                Self::All(all) => all.iter().any(|o| o.any(pred)),
                _ => false,
            }
    }

    /// The oracle pins a status itself, so a non-2xx attack answer is deliberate.
    fn names_status(&self) -> bool {
        self.any(&|o| matches!(o, Self::Status(_)))
    }

    /// The oracle depends on how long the response took, which one sample cannot show.
    fn is_timing(&self) -> bool {
        self.any(&|o| matches!(o, Self::Time(_)))
    }

    /// How long to wait for a callback after a request: the longest wait of any callback term.
    fn callback_wait(&self) -> Option<Duration> {
        match self {
            Self::Callback(wait) => Some(*wait),
            Self::All(all) => all.iter().filter_map(Self::callback_wait).max(),
            _ => None,
        }
    }

    fn holds(&self, obs: &Observation) -> bool {
        match self {
            Self::Status(s) => obs.status == *s,
            Self::Body(re) => re.is_match(&String::from_utf8_lossy(&obs.body)),
            Self::Header(name, re) => obs
                .headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case(name) && re.is_match(v)),
            Self::Time(min) => obs.elapsed >= *min,
            Self::Callback(_) => !obs.callbacks.is_empty(),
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
    /// The status the control is expected to return when it is not a 2xx or 3xx, for example
    /// 401 for an IDOR control sent without credentials. Without it a control must answer 2xx
    /// or 3xx, or the attack's status class.
    #[serde(default)]
    pub expected_control_status: Option<u16>,
}

/// One response as the harness saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub elapsed: Duration,
    /// The callbacks that reached the catcher for this request's token, when the proof waits
    /// for one.
    pub callbacks: Vec<CallbackHit>,
}

/// One callback the catcher recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallbackHit {
    /// The token the callback carried, unique to the request that was sent.
    pub token: String,
    /// `dns` for a lookup, empty for an HTTP request.
    pub label: String,
    pub method: String,
    pub path: String,
    pub remote_addr: String,
    pub timestamp_ms: i64,
}

impl From<domain::OastCallbackRecord> for CallbackHit {
    fn from(r: domain::OastCallbackRecord) -> Self {
        Self {
            token: r.token,
            label: r.label,
            method: r.method,
            path: r.path,
            remote_addr: r.remote_addr,
            timestamp_ms: r.timestamp_ms,
        }
    }
}

impl CallbackHit {
    /// One line for a person.
    #[must_use]
    pub fn describe(&self) -> String {
        format!("{} {} from {}", self.method, self.path, self.remote_addr)
    }
}

/// A callback catcher the proof reads from: the workspace store the catcher writes into, the
/// URL base callbacks go to and, when a DNS catcher is running, its zone.
#[derive(Debug, Clone)]
pub struct CallbackProbe<'a> {
    pub store: &'a WorkspaceStore,
    /// `http://host:port/cb`; the token is appended as a path segment.
    pub http_base: String,
    pub dns_zone: Option<String>,
}

/// The catcher a run's callback proofs use: one the operator runs (its callback base and DNS
/// zone), or else a loopback catcher the run starts on first use and stops when the run ends.
/// A loopback catcher is reached only by a target on this machine.
#[derive(Debug, Default)]
pub struct CallbackCatcher {
    external: Option<(String, Option<String>)>,
    local: tokio::sync::OnceCell<proxy::RunningOastCatcher>,
}

impl CallbackCatcher {
    /// Use a catcher that is already running and writes into the run's workspace store.
    /// `http_base` is `http://host:port/cb`.
    #[must_use]
    pub fn external(http_base: impl Into<String>, dns_zone: Option<String>) -> Self {
        Self {
            external: Some((http_base.into(), dns_zone)),
            local: tokio::sync::OnceCell::new(),
        }
    }

    /// Whether `url` points at this run's catcher, which is never a target.
    #[must_use]
    pub fn is_catcher_url(&self, url: &str) -> bool {
        match (&self.external, self.local.get()) {
            (Some((base, _)), _) => aims_at_catcher(base, url),
            (None, Some(catcher)) => aims_at_catcher(&catcher.callback_base(), url),
            (None, None) => false,
        }
    }

    /// The probe for `store`, starting the loopback catcher when there is no external one.
    pub async fn probe<'a>(
        &self,
        store: &'a WorkspaceStore,
        bus: &domain::EventBus,
    ) -> Result<CallbackProbe<'a>, VerifyError> {
        if let Some((http_base, dns_zone)) = &self.external {
            return Ok(CallbackProbe {
                store,
                http_base: http_base.clone(),
                dns_zone: dns_zone.clone(),
            });
        }
        let catcher = self
            .local
            .get_or_try_init(|| {
                proxy::start_oast_catcher(
                    "127.0.0.1:0",
                    false,
                    store.clone(),
                    bus.clone(),
                    None,
                    None,
                )
            })
            .await
            .map_err(VerifyError::Callback)?;
        Ok(CallbackProbe {
            store,
            http_base: catcher.callback_base(),
            dns_zone: None,
        })
    }
}

const AIMED_AT_CATCHER: &str = "the request is aimed at the callback catcher itself, so a callback would prove nothing; send it to the target";

const OAST_URL: &str = "{{OAST_URL}}";
const OAST_HOST: &str = "{{OAST_HOST}}";
const OAST_TOKEN: &str = "{{OAST_TOKEN}}";

impl CallbackProbe<'_> {
    fn substitute(&self, text: &str, token: &str) -> Result<String, VerifyError> {
        let mut out = text.replace(OAST_URL, &format!("{}/{token}", self.http_base));
        if out.contains(OAST_HOST) {
            let zone = self.dns_zone.as_deref().ok_or_else(|| {
                VerifyError::InvalidSpec(format!(
                    "{OAST_HOST} needs a DNS callback zone, and none is configured; use {OAST_URL}"
                ))
            })?;
            out = out.replace(OAST_HOST, &format!("{token}.{zone}"));
        }
        Ok(out.replace(OAST_TOKEN, token))
    }

    /// `req` with this run's callback placeholders replaced.
    fn request_for(&self, req: &PocRequest, token: &str) -> Result<PocRequest, VerifyError> {
        let sent = self.substituted(req, token)?;
        // A proof sent at the catcher itself would record its own token and prove nothing.
        let at_zone = self.dns_zone.as_deref().is_some_and(|zone| {
            authority_of(&sent.url)
                .is_some_and(|(host, _)| host == zone || host.ends_with(&format!(".{zone}")))
        });
        if aims_at_catcher(&self.http_base, &sent.url) || at_zone {
            return Err(VerifyError::InvalidSpec(AIMED_AT_CATCHER.to_string()));
        }
        Ok(sent)
    }

    fn substituted(&self, req: &PocRequest, token: &str) -> Result<PocRequest, VerifyError> {
        Ok(PocRequest {
            method: req.method.clone(),
            url: self.substitute(&req.url, token)?,
            headers: req
                .headers
                .iter()
                .map(|(k, v)| Ok((k.clone(), self.substitute(v, token)?)))
                .collect::<Result<_, VerifyError>>()?,
            body: req
                .body
                .as_deref()
                .map(|b| self.substitute(b, token))
                .transpose()?,
        })
    }

    /// Whether a request that will dial one of `peers` would reach the catcher itself. The
    /// names a URL can use for this machine are endless, so this compares what the name
    /// resolved to with the catcher's address: the same ip and port, or any address of this
    /// machine when the catcher is on one (it may be bound to all interfaces).
    async fn refuses_peer(&self, peers: &[std::net::SocketAddr]) -> bool {
        let Some((host, port)) = authority_of(&self.http_base) else {
            return false;
        };
        let catcher_ips: Vec<IpAddr> = match host.parse::<IpAddr>() {
            Ok(ip) => vec![canonical_ip(ip)],
            Err(_) => tokio::net::lookup_host((host.as_str(), port))
                .await
                .map(|addrs| addrs.map(|a| canonical_ip(a.ip())).collect())
                .unwrap_or_default(),
        };
        peers.iter().any(|peer| {
            let ip = canonical_ip(peer.ip());
            peer.port() == port
                && catcher_ips
                    .iter()
                    .any(|c| *c == ip || (is_local_ip(*c) && is_local_ip(ip)))
        })
    }

    /// The callbacks for `token`, waiting up to `wait` for the first.
    async fn hits(&self, token: &str, wait: Duration) -> Result<Vec<CallbackHit>, VerifyError> {
        let started = Instant::now();
        loop {
            let hits = self
                .store
                .list_oast_callbacks_for_token(token, MAX_CALLBACK_HITS)
                .map_err(|e| VerifyError::Callback(e.to_string()))?;
            if !hits.is_empty() || started.elapsed() >= wait {
                return Ok(hits.into_iter().map(CallbackHit::from).collect());
            }
            tokio::time::sleep(CALLBACK_POLL).await;
        }
    }
}

/// `ip` with an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) turned into the IPv4 address.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// `host` and port of `url`: an IP address in canonical form, or a lower-case name without a
/// trailing dot, and the scheme's default port when none is given.
fn authority_of(url: &str) -> Option<(String, u16)> {
    let u = Url::parse(url).ok()?;
    let host = match u.host()? {
        url::Host::Ipv4(ip) => ip.to_string(),
        url::Host::Ipv6(ip) => canonical_ip(IpAddr::V6(ip)).to_string(),
        url::Host::Domain(name) => name.trim_end_matches('.').to_ascii_lowercase(),
    };
    Some((host, u.port_or_known_default()?))
}

fn is_loopback_name(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|ip| canonical_ip(ip).is_loopback() || ip.is_unspecified())
}

/// Whether `ip` is an address of this machine: loopback, or one an interface holds (a socket
/// can bind to it).
fn is_local_ip(ip: IpAddr) -> bool {
    let ip = canonical_ip(ip);
    ip.is_loopback() || ip.is_unspecified() || std::net::UdpSocket::bind((ip, 0)).is_ok()
}

/// Whether `url` points at the catcher whose callback base is `http_base`: the same host and
/// port, or two loopback names with the same port.
fn aims_at_catcher(http_base: &str, url: &str) -> bool {
    let (Some((catcher_host, catcher_port)), Some((host, port))) =
        (authority_of(http_base), authority_of(url))
    else {
        return false;
    };
    port == catcher_port
        && (host == catcher_host || (is_loopback_name(&host) && is_loopback_name(&catcher_host)))
}

fn mentions_callback(req: &PocRequest) -> bool {
    let has = |t: &str| {
        [OAST_URL, OAST_HOST, OAST_TOKEN]
            .iter()
            .any(|p| t.contains(p))
    };
    has(&req.url) || req.headers.values().any(|v| has(v)) || req.body.as_deref().is_some_and(has)
}

const MAX_CALLBACK_HITS: usize = 20;
const CALLBACK_POLL: Duration = Duration::from_millis(100);

impl Observation {
    /// JSON for storage as a blob: status, headers, elapsed and the body in base64.
    #[must_use]
    pub fn to_blob_json(&self) -> Vec<u8> {
        serde_json::json!({
            "status": self.status,
            "headers": self.headers,
            "elapsed_ms": u64::try_from(self.elapsed.as_millis()).unwrap_or(u64::MAX),
            "body_base64": base64::engine::general_purpose::STANDARD.encode(&self.body),
            "callbacks": self.callbacks,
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
    /// The control did not answer like a working request (a 2xx or 3xx, or the attack's status
    /// class), so it says nothing about the payload.
    ControlInvalid(u16),
    /// The attack was answered with an error status and the oracle does not name one, so a
    /// match is more likely an echo in an error page than a vulnerability.
    AttackNotSuccessful(u16),
    /// The replay came from a cache (`Age` above 0 or a cache hit header), not the server.
    ReplayCached,
    /// A fix check: the attack now meets an auth wall, a missing page or a rate limit, which
    /// blocks the request without fixing anything.
    AttackBlocked(u16),
    EvidenceMissing(String),
    NoCounterevidence,
    /// A fix check: the attack still satisfies the oracle after the patch.
    FixNotEffective,
    /// A fix check: the attack now makes the server fail, which is not a fix.
    AttackErrored(u16),
    /// A crash proof that did not reproduce cleanly; the text says how it fell short.
    ProcessNotProven(String),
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
            Self::AttackNotSuccessful(status) => format!(
                "The attack returned HTTP {status} and the oracle does not name a status; an error page is not proof."
            ),
            Self::ReplayCached => {
                "The replay was served from a cache, so it is not a fresh request to the server."
                    .into()
            }
            Self::AttackBlocked(status) => format!(
                "The attack returned HTTP {status} after the fix, which is a block and not a fix."
            ),
            Self::EvidenceMissing(why) => format!("Cited evidence failed the check: {why}"),
            Self::NoCounterevidence => {
                "No counterevidence was considered; a finding cannot pass L2 without it.".into()
            }
            Self::FixNotEffective => "The attack still satisfies the oracle after the fix.".into(),
            Self::AttackErrored(status) => {
                format!("The attack returned HTTP {status} after the fix, which is not a fix.")
            }
            Self::ProcessNotProven(why) => why.clone(),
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
    /// What kind of observation the oracle rests on.
    pub oracle: OracleKind,
}

/// Send one request through the scope policy (dial-time DNS pinning, or a validated upstream
/// proxy) and read at most [`MAX_POC_RESPONSE_BYTES`] of the response.
pub async fn send_once(
    policy: &ScopePolicy,
    req: &PocRequest,
    proxy_url: Option<&str>,
) -> Result<Observation, VerifyError> {
    send_limited(policy, req, proxy_url, MAX_POC_RESPONSE_BYTES).await
}

/// Headers the HTTP client computes itself.
fn is_framing_header(name: &str) -> bool {
    ["host", "content-length", "transfer-encoding", "connection"]
        .iter()
        .any(|framing| name.trim().eq_ignore_ascii_case(framing))
}

/// [`send_once`] with a different response size limit, for feeds larger than a PoC response.
pub async fn send_limited(
    policy: &ScopePolicy,
    req: &PocRequest,
    proxy_url: Option<&str>,
    max_bytes: usize,
) -> Result<Observation, VerifyError> {
    send_guarded(policy, req, proxy_url, max_bytes, None).await
}

/// [`send_limited`] that also refuses to dial the callback catcher of `catcher`, judged on the
/// addresses the host name resolved to when the connection is made. Through an upstream proxy
/// the proxy resolves the name, so only the check on the URL applies.
async fn send_guarded(
    policy: &ScopePolicy,
    req: &PocRequest,
    proxy_url: Option<&str>,
    max_bytes: usize,
    catcher: Option<&CallbackProbe<'_>>,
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
        // The client computes these; a caller-set `Host` would reach another virtual host
        // behind an in-scope address.
        if is_framing_header(k) {
            continue;
        }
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
            policy::note_refused_for_current_job(
                &policy::EgressTarget {
                    method: &method_str,
                    host,
                    port,
                    path: Some(parsed.path()),
                },
                &reason,
            );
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
        let pinned = policy::resolve_for_current_job(
            &resolver,
            policy,
            &policy::EgressTarget {
                method: &method_str,
                host,
                port,
                path: Some(parsed.path()),
            },
            risk,
        )
        .await
        .map_err(|e| VerifyError::PolicyDenied(e.to_string()))?;
        if pinned.is_empty() {
            return Err(VerifyError::PolicyDenied(
                "DNS pinning returned no allowed addresses".to_string(),
            ));
        }
        if let Some(probe) = catcher
            && probe.refuses_peer(&pinned).await
        {
            return Err(VerifyError::InvalidSpec(AIMED_AT_CATCHER.to_string()));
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
        && len > max_bytes as u64
    {
        return Err(VerifyError::ResponseTooLarge {
            limit_bytes: max_bytes,
        });
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(VerifyError::ResponseTooLarge {
                limit_bytes: max_bytes,
            });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Observation {
        status,
        headers,
        body,
        elapsed: started.elapsed(),
        callbacks: Vec::new(),
    })
}

fn check_proof(proof: &PocProof) -> Result<CompiledOracle, VerifyError> {
    if proof.attack == proof.control {
        return Err(VerifyError::InvalidSpec(
            "the control request must differ from the attack request".to_string(),
        ));
    }
    let host = |req: &PocRequest| {
        Url::parse(&req.url)
            .ok()
            .and_then(|u| {
                u.host_str().map(|h| {
                    format!(
                        "{}:{}",
                        h.to_ascii_lowercase(),
                        u.port_or_known_default().unwrap_or(0)
                    )
                })
            })
            .ok_or_else(|| VerifyError::InvalidSpec(format!("invalid target URL '{}'", req.url)))
    };
    if host(&proof.attack)? != host(&proof.control)? {
        return Err(VerifyError::InvalidSpec(
            "the control request must go to the same host and port as the attack".to_string(),
        ));
    }
    let compiled = proof.oracle.compile(0)?;
    if compiled.callback_wait().is_some() && !mentions_callback(&proof.attack) {
        return Err(VerifyError::InvalidSpec(format!(
            "a callback oracle needs the attack to carry {OAST_URL}, {OAST_HOST} or {OAST_TOKEN}"
        )));
    }
    if compiled.callback_wait().is_some() && !mentions_callback(&proof.control) {
        return Err(VerifyError::InvalidSpec(format!(
            "a callback oracle needs the control to carry {OAST_URL}, {OAST_HOST} or {OAST_TOKEN} too, in a spot that does not trigger the callback; otherwise a feature that calls back by design would pass as the bug"
        )));
    }
    Ok(compiled)
}

const TIMING_SAMPLES: usize = 3;

/// Send `req` once, or [`TIMING_SAMPLES`] times for a timing oracle and keep the response with
/// the median elapsed time, so one slow or fast answer does not decide.
async fn sample(
    policy: &ScopePolicy,
    req: &PocRequest,
    proxy_url: Option<&str>,
    oracle: &CompiledOracle,
    probe: Option<&CallbackProbe<'_>>,
) -> Result<Observation, VerifyError> {
    let n = if oracle.is_timing() {
        TIMING_SAMPLES
    } else {
        1
    };
    let mut all = Vec::with_capacity(n);
    for _ in 0..n {
        let Some(wait) = oracle.callback_wait() else {
            all.push(send_once(policy, req, proxy_url).await?);
            continue;
        };
        // A fresh token per request: a hit for one run is never counted for another.
        let probe = probe.ok_or(VerifyError::NoCallbackCatcher)?;
        let token = proxy::generate_oast_identifier();
        let sent = probe.request_for(req, &token)?;
        let mut obs = send_guarded(
            policy,
            &sent,
            proxy_url,
            MAX_POC_RESPONSE_BYTES,
            Some(probe),
        )
        .await?;
        obs.callbacks = probe.hits(&token, wait).await?;
        all.push(obs);
    }
    all.sort_by_key(|o| o.elapsed);
    Ok(all.swap_remove(n / 2))
}

fn is_success(status: u16) -> bool {
    (200..400).contains(&status)
}

/// A control is a valid baseline when it answers like a working request: 2xx or 3xx, or the
/// same status class as the attack. A 401, 403, 404 or 429 control proves nothing unless the proof declares it as expected.
fn control_is_valid(attack: u16, control: u16, declared: Option<u16>) -> bool {
    match declared {
        Some(expected) => control == expected,
        None => is_success(control) || (control < 500 && control / 100 == attack / 100),
    }
}

/// A response that came from a cache rather than the server.
fn served_from_cache(obs: &Observation) -> bool {
    obs.headers.iter().any(|(k, v)| {
        let k = k.to_ascii_lowercase();
        (k == "age" && v.trim().parse::<u64>().is_ok_and(|a| a > 0))
            || (matches!(
                k.as_str(),
                "x-cache" | "x-cache-status" | "cf-cache-status" | "x-proxy-cache"
            ) && v.to_ascii_uppercase().contains("HIT"))
    })
}

/// The attack with headers asking caches to go to the origin.
fn uncached(req: &PocRequest) -> PocRequest {
    let mut fresh = req.clone();
    for (name, value) in [("Cache-Control", "no-cache"), ("Pragma", "no-cache")] {
        if !fresh.headers.keys().any(|k| k.eq_ignore_ascii_case(name)) {
            fresh.headers.insert(name.to_string(), value.to_string());
        }
    }
    fresh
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
        oracle: proof.oracle.kind(),
    }
}

/// Run the L3 proof: the oracle must hold on the attack, fail on the control, and hold again on
/// an uncached second attack request. Unless the oracle names a status itself, the attack must
/// be answered 2xx or 3xx, and the control must go to the same host, answer 2xx or 3xx (or the
/// attack's status class) and not satisfy the oracle. A timing oracle is judged on the median of
/// three samples of both attack and control. Anything else is a dismissal, not an error; an error means the
/// proof could not be run (bad spec, policy denial, transport failure).
pub async fn run_proof(
    policy: &ScopePolicy,
    proof: &PocProof,
    proxy_url: Option<&str>,
    probe: Option<&CallbackProbe<'_>>,
) -> Result<ProofReport, VerifyError> {
    let oracle = check_proof(proof)?;
    let attack = sample(policy, &proof.attack, proxy_url, &oracle, probe).await?;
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
    if !is_success(attack.status) && !oracle.names_status() {
        let status = attack.status;
        return Ok(dismissed(
            attack,
            None,
            None,
            DismissalReason::AttackNotSuccessful(status),
            ProofLevel::L1Claim,
            proof,
        ));
    }
    let control = sample(policy, &proof.control, proxy_url, &oracle, probe).await?;
    if !control_is_valid(attack.status, control.status, proof.expected_control_status) {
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
    let replay = sample(policy, &uncached(&proof.attack), proxy_url, &oracle, probe).await?;
    if served_from_cache(&replay) {
        return Ok(dismissed(
            attack,
            Some(control),
            Some(replay),
            DismissalReason::ReplayCached,
            ProofLevel::L1Claim,
            proof,
        ));
    }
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
        oracle: proof.oracle.kind(),
    })
}

/// Run the L4 check against a patched target: the oracle must no longer hold on the attack, the
/// attack must not crash the server (5xx) or be blocked (401, 403, 404, 429 are walls, not
/// fixes), and the control must answer 2xx without satisfying the oracle. A removed endpoint is
/// a 404 and is therefore refused. A failed check leaves the finding at L3 and reports why.
pub async fn verify_fix(
    policy: &ScopePolicy,
    proof: &PocProof,
    proxy_url: Option<&str>,
    probe: Option<&CallbackProbe<'_>>,
) -> Result<ProofReport, VerifyError> {
    let oracle = check_proof(proof)?;
    let attack = sample(policy, &proof.attack, proxy_url, &oracle, probe).await?;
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
    if matches!(attack.status, 401 | 403 | 404 | 429) {
        let status = attack.status;
        return Ok(dismissed(
            attack,
            None,
            None,
            DismissalReason::AttackBlocked(status),
            ProofLevel::L3Replayed,
            proof,
        ));
    }
    let control = sample(policy, &proof.control, proxy_url, &oracle, probe).await?;
    let control_ok = match proof.expected_control_status {
        Some(expected) => control.status == expected,
        None => (200..300).contains(&control.status),
    };
    if !control_ok {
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
        oracle: proof.oracle.kind(),
    })
}

fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

pub(crate) fn is_sensitive_header(name: &str) -> bool {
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
    use std::sync::atomic::{AtomicUsize, Ordering};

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
            expected_control_status: None,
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
                    run_proof(&policy, &proof(bad.clone()), None, None).await,
                    Err(VerifyError::InvalidSpec(_))
                ),
                "{bad:?} must be refused"
            );
        }

        // Identical attack and control prove nothing.
        let same = PocProof {
            expected_control_status: None,
            attack: attack.clone(),
            control: attack.clone(),
            oracle: body_has("ok"),
        };
        assert!(matches!(
            run_proof(&policy, &same, None, None).await,
            Err(VerifyError::InvalidSpec(_))
        ));

        // Malformed and empty methods fail instead of falling back to GET.
        for method in ["GET /evil HTTP/1.1", "   "] {
            let mut bad = proof(body_has("ok"));
            bad.attack.method = method.to_string();
            assert!(matches!(
                run_proof(&policy, &bad, None, None).await,
                Err(VerifyError::InvalidSpec(_))
            ));
        }

        assert!(matches!(
            run_proof(
                &policy,
                &proof(body_has("ok")),
                Some("http://127.0.0.1:8080/badpath"),
                None
            )
            .await,
            Err(VerifyError::ProxyInvalid(_))
        ));

        // Cloud metadata is blocked at dial time even when allowlisted.
        let metadata = PocProof {
            expected_control_status: None,
            attack: get("http://169.254.169.254/latest/meta-data/".to_string()),
            control: get("http://169.254.169.254/latest/".to_string()),
            oracle: body_has("ami-id"),
        };
        assert!(matches!(
            run_proof(&policy, &metadata, None, None).await,
            Err(VerifyError::PolicyDenied(_))
        ));

        // The passive-only lock blocks an active POST PoC.
        let locked = policy.with_passive_only_lock(true);
        let mut post = proof(body_has("ok"));
        post.attack.method = "post".to_string();
        post.attack.body = Some("x=1".to_string());
        assert!(matches!(
            run_proof(&locked, &post, None, None).await,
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
            expected_control_status: None,
            attack: get(format!("http://{addr}/p?q=PENTA-MARK")),
            control: get(format!("http://{addr}/p?q=benign")),
            oracle: body_has("PENTA-MARK"),
        };
        let report = run_proof(&local_policy(addr), &proof, None, None).await?;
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
            expected_control_status: None,
            attack: get(format!(
                "http://{addr}/search?q=%3Csvg%2Fonload%3Dalert(1)%3E"
            )),
            control: get(format!("http://{addr}/search?q=harmless")),
            oracle: body_has(r"<svg/onload=alert\(1\)>"),
        };
        let report = run_proof(&local_policy(addr), &proof, None, None).await?;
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
            expected_control_status: None,
            attack: get(format!("http://{addr}/?v=attack")),
            control: get(format!("http://{addr}/?v=control")),
            oracle: body_has("HIT"),
        };
        let report = run_proof(&local_policy(addr), &proof, None, None).await?;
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
            expected_control_status: None,
            attack: get(format!("http://{addr}/?v=attack")),
            control: get(format!("http://{addr}/?v=control")),
            oracle: body_has("HIT"),
        };
        let report = run_proof(&local_policy(addr), &proof, None, None).await?;
        assert_eq!(report.dismissal, Some(DismissalReason::ControlInvalid(500)));
        Ok(())
    }

    #[tokio::test]
    async fn an_oracle_that_never_holds_on_the_attack_is_dismissed_before_the_control() -> TestResult
    {
        let addr = serve(|_, _| (200, "nothing here".to_string(), zero())).await?;
        let proof = PocProof {
            expected_control_status: None,
            attack: get(format!("http://{addr}/?v=attack")),
            control: get(format!("http://{addr}/?v=control")),
            oracle: body_has("HIT"),
        };
        let report = run_proof(&local_policy(addr), &proof, None, None).await?;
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
            expected_control_status: None,
            attack: get(format!("http://{addr}/?v=slow")),
            control: get(format!("http://{addr}/?v=fast")),
            oracle: Oracle::TimeAtLeastMs { ms: 300 },
        };
        let report = run_proof(&local_policy(addr), &proof, None, None).await?;
        assert_eq!(report.level, ProofLevel::L3Replayed);
        Ok(())
    }

    #[tokio::test]
    async fn an_all_oracle_that_also_holds_on_the_control_is_dismissed() -> TestResult {
        let addr = serve(|_, _| (200, "x".to_string(), zero())).await?;
        let proof = PocProof {
            expected_control_status: None,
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
        let report = run_proof(&local_policy(addr), &proof, None, None).await?;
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
            expected_control_status: None,
            attack: get(format!("http://{addr}/?v=attack")),
            control: get(format!("http://{addr}/?v=control")),
            oracle: body_has("HIT"),
        };

        let ok = verify_fix(&local_policy(patched), &proof_for(patched), None, None).await?;
        assert_eq!((ok.level, ok.dismissal), (ProofLevel::L4FixVerified, None));

        let still = verify_fix(
            &local_policy(vulnerable),
            &proof_for(vulnerable),
            None,
            None,
        )
        .await?;
        assert_eq!(still.level, ProofLevel::L3Replayed);
        assert_eq!(still.dismissal, Some(DismissalReason::FixNotEffective));

        let crash = verify_fix(&local_policy(crashing), &proof_for(crashing), None, None).await?;
        assert_eq!(crash.dismissal, Some(DismissalReason::AttackErrored(500)));
        Ok(())
    }

    fn marker_server(
        control_status: u16,
        attack_status: u16,
    ) -> impl std::future::Future<Output = Result<std::net::SocketAddr, Box<dyn std::error::Error>>>
    {
        serve(move |target, _| {
            if target.contains("attack") {
                (attack_status, "PENTA-MARK".to_string(), zero())
            } else {
                (control_status, "denied".to_string(), zero())
            }
        })
    }

    fn marker_proof(addr: std::net::SocketAddr) -> PocProof {
        PocProof {
            expected_control_status: None,
            attack: get(format!("http://{addr}/?v=attack")),
            control: get(format!("http://{addr}/?v=control")),
            oracle: body_has("PENTA-MARK"),
        }
    }

    #[tokio::test]
    async fn a_refused_control_is_a_baseline_only_when_the_proof_declares_it() -> TestResult {
        for refused in [400, 401, 403, 404, 429] {
            let addr = marker_server(refused, 200).await?;
            let report = run_proof(&local_policy(addr), &marker_proof(addr), None, None).await?;
            assert_eq!(
                report.dismissal,
                Some(DismissalReason::ControlInvalid(refused)),
                "an undeclared {refused} control proves nothing"
            );
        }
        let addr = marker_server(401, 200).await?;
        let mut proof = marker_proof(addr);
        proof.expected_control_status = Some(401);
        let report = run_proof(&local_policy(addr), &proof, None, None).await?;
        assert_eq!(report.level, ProofLevel::L3Replayed);
        // A declared status must be the one that came back.
        proof.expected_control_status = Some(403);
        let report = run_proof(&local_policy(addr), &proof, None, None).await?;
        assert_eq!(report.dismissal, Some(DismissalReason::ControlInvalid(401)));
        Ok(())
    }

    #[tokio::test]
    async fn a_control_to_another_host_is_refused_before_anything_is_sent() -> TestResult {
        let addr = marker_server(200, 200).await?;
        let mut proof = marker_proof(addr);
        proof.control = get("http://127.0.0.1:1/?v=control".to_string());
        assert!(matches!(
            run_proof(&local_policy(addr), &proof, None, None).await,
            Err(VerifyError::InvalidSpec(m)) if m.contains("same host")
        ));
        Ok(())
    }

    #[tokio::test]
    async fn an_error_page_that_echoes_the_marker_is_not_an_attack_success() -> TestResult {
        let addr = marker_server(200, 404).await?;
        let report = run_proof(&local_policy(addr), &marker_proof(addr), None, None).await?;
        assert_eq!(
            report.dismissal,
            Some(DismissalReason::AttackNotSuccessful(404))
        );
        // An oracle that names the status makes the 404 deliberate.
        let mut proof = marker_proof(addr);
        proof.oracle = Oracle::All {
            oracles: vec![Oracle::Status { status: 404 }, body_has("PENTA-MARK")],
        };
        let report = run_proof(&local_policy(addr), &proof, None, None).await?;
        assert_eq!(report.dismissal, None);
        Ok(())
    }

    #[tokio::test]
    async fn one_slow_control_answer_does_not_decide_a_timing_oracle() -> TestResult {
        let control_hits = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&control_hits);
        let addr = serve(move |target, _| {
            if target.contains("slow") {
                return (200, "ok".to_string(), Duration::from_millis(400));
            }
            // The first control answer is slow, the rest are fast: the median is fast.
            let nth = counter.fetch_add(1, Ordering::SeqCst);
            let delay = if nth == 0 {
                Duration::from_millis(400)
            } else {
                zero()
            };
            (200, "ok".to_string(), delay)
        })
        .await?;
        let proof = PocProof {
            expected_control_status: None,
            attack: get(format!("http://{addr}/?v=slow")),
            control: get(format!("http://{addr}/?v=fast")),
            oracle: Oracle::TimeAtLeastMs { ms: 300 },
        };
        let report = run_proof(&local_policy(addr), &proof, None, None).await?;
        assert_eq!(report.level, ProofLevel::L3Replayed);
        assert_eq!(
            control_hits.load(Ordering::SeqCst),
            3,
            "control is sampled three times"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_replay_served_from_a_cache_is_dismissed() -> TestResult {
        for (name, value) in [
            ("Age", "30"),
            ("X-Cache", "HIT from edge"),
            ("CF-Cache-Status", "HIT"),
        ] {
            let addr = crate::test_support::serve_raw(move |target, nth| {
                let hit = target.contains("attack") && nth > 0;
                let headers = if hit {
                    vec![(name.to_string(), value.to_string())]
                } else {
                    Vec::new()
                };
                let body = if target.contains("attack") {
                    "PENTA-MARK"
                } else {
                    "plain"
                };
                (200, headers, body.to_string(), zero())
            })
            .await?;
            let report = run_proof(&local_policy(addr), &marker_proof(addr), None, None).await?;
            assert_eq!(
                report.dismissal,
                Some(DismissalReason::ReplayCached),
                "{name}"
            );
        }
        Ok(())
    }

    #[test]
    fn the_replay_asks_caches_to_go_to_the_origin_without_overriding_the_callers_headers() {
        let mut req = get("http://x/".to_string());
        req.headers
            .insert("cache-control".to_string(), "max-age=0".to_string());
        let fresh = uncached(&req);
        assert_eq!(
            fresh.headers.get("cache-control").map(String::as_str),
            Some("max-age=0")
        );
        assert_eq!(
            fresh.headers.get("Pragma").map(String::as_str),
            Some("no-cache")
        );
        let plain = uncached(&get("http://x/".to_string()));
        assert_eq!(
            plain.headers.get("Cache-Control").map(String::as_str),
            Some("no-cache")
        );
    }

    #[tokio::test]
    async fn a_fix_check_rejects_walls_and_non_2xx_controls() -> TestResult {
        for wall in [401, 403, 404, 429] {
            let addr = marker_server(200, wall).await?;
            // The oracle no longer matches the wall's body.
            let mut proof = marker_proof(addr);
            proof.oracle = body_has("NO-SUCH-TEXT");
            let report_nomatch = verify_fix(&local_policy(addr), &proof, None, None).await?;
            assert_eq!(
                report_nomatch.dismissal,
                Some(DismissalReason::AttackBlocked(wall)),
                "a {wall} is a block, not a fix"
            );
            assert_eq!(report_nomatch.level, ProofLevel::L3Replayed);
        }
        for control in [301, 400, 404] {
            let addr = marker_server(control, 200).await?;
            let mut proof = marker_proof(addr);
            proof.oracle = body_has("NO-SUCH-TEXT");
            let report = verify_fix(&local_policy(addr), &proof, None, None).await?;
            assert_eq!(
                report.dismissal,
                Some(DismissalReason::ControlInvalid(control)),
                "the fix control must answer 2xx"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn caller_set_framing_headers_are_not_sent() -> TestResult {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await?;
            let mut buf = vec![0_u8; 8192];
            let n = sock.read(&mut buf).await?;
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await?;
            Ok::<_, std::io::Error>(String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase())
        });
        let mut req = get(format!("http://{addr}/"));
        for (k, v) in [
            ("Host", "evil.example"),
            ("content-length", "999"),
            ("Transfer-Encoding", "chunked"),
            ("Connection", "upgrade"),
            ("X-Keep", "yes"),
        ] {
            req.headers.insert(k.to_string(), v.to_string());
        }
        send_limited(&local_policy(addr), &req, None, 1024).await?;
        let seen = server.await??;
        assert!(!seen.contains("evil.example"), "{seen}");
        assert!(!seen.contains("content-length: 999"), "{seen}");
        assert!(!seen.contains("transfer-encoding"), "{seen}");
        assert!(!seen.contains("upgrade"), "{seen}");
        assert!(seen.contains("x-keep: yes"), "{seen}");
        Ok(())
    }

    // ----- callback oracle ------------------------------------------------------------------

    async fn catcher(
        store: &WorkspaceStore,
    ) -> Result<proxy::RunningOastCatcher, Box<dyn std::error::Error>> {
        Ok(proxy::start_oast_catcher(
            "127.0.0.1:0",
            false,
            store.clone(),
            domain::EventBus::new(),
            None,
            None,
        )
        .await?)
    }

    fn ssrf_proof(addr: std::net::SocketAddr, control: &str) -> PocProof {
        PocProof {
            expected_control_status: None,
            attack: get(format!("http://{addr}/fetch?u={{{{OAST_URL}}}}")),
            control: get(format!(
                "http://{addr}/fetch?x={{{{OAST_TOKEN}}}}&u={control}"
            )),
            oracle: Oracle::Callback { wait_secs: 3 },
        }
    }

    #[tokio::test]
    async fn a_callback_for_the_attack_and_not_the_control_proves_a_blind_bug() -> TestResult {
        let addr = crate::test_support::serve_blind_fetch(true).await?;
        let store = WorkspaceStore::open_in_memory()?;
        let catcher = catcher(&store).await?;
        let probe = CallbackProbe {
            store: &store,
            http_base: catcher.callback_base(),
            dns_zone: None,
        };
        let report = run_proof(
            &local_policy(addr),
            &ssrf_proof(addr, "none"),
            None,
            Some(&probe),
        )
        .await?;
        assert_eq!(report.dismissal, None);
        assert_eq!(report.level, ProofLevel::L3Replayed);
        assert_eq!(report.oracle, OracleKind::Callback);
        let replay = report.replay.as_ref().ok_or("no replay")?;
        assert_eq!(report.attack.callbacks.len(), 1);
        assert_eq!(replay.callbacks.len(), 1);
        assert!(
            report
                .control
                .as_ref()
                .is_some_and(|c| c.callbacks.is_empty())
        );
        // Each run had its own token.
        assert_ne!(report.attack.callbacks[0].token, replay.callbacks[0].token);
        Ok(())
    }

    #[tokio::test]
    async fn no_callback_for_the_attack_is_a_failed_oracle() -> TestResult {
        let addr = crate::test_support::serve_blind_fetch(false).await?;
        let store = WorkspaceStore::open_in_memory()?;
        let catcher = catcher(&store).await?;
        let probe = CallbackProbe {
            store: &store,
            http_base: catcher.callback_base(),
            dns_zone: None,
        };
        let mut proof = ssrf_proof(addr, "none");
        proof.oracle = Oracle::Callback { wait_secs: 1 };
        let report = run_proof(&local_policy(addr), &proof, None, Some(&probe)).await?;
        assert_eq!(
            report.dismissal,
            Some(DismissalReason::OracleFailedOnAttack)
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_callback_for_the_control_too_means_the_payload_proves_nothing() -> TestResult {
        let addr = crate::test_support::serve_blind_fetch(true).await?;
        let store = WorkspaceStore::open_in_memory()?;
        let catcher = catcher(&store).await?;
        let probe = CallbackProbe {
            store: &store,
            http_base: catcher.callback_base(),
            dns_zone: None,
        };
        // The control carries a callback URL as well, so the server calls back for it.
        let mut proof = ssrf_proof(addr, "none");
        proof.control = get(format!("http://{addr}/fetch/?u={{{{OAST_URL}}}}"));
        let report = run_proof(&local_policy(addr), &proof, None, Some(&probe)).await?;
        assert_eq!(report.dismissal, Some(DismissalReason::OracleHeldOnControl));
        assert!(report.control.is_some_and(|c| !c.callbacks.is_empty()));
        Ok(())
    }

    #[tokio::test]
    async fn a_callback_proof_that_cannot_work_is_refused_before_anything_is_sent() -> TestResult {
        let addr = crate::test_support::serve_blind_fetch(true).await?;
        let store = WorkspaceStore::open_in_memory()?;
        let catcher = catcher(&store).await?;
        let probe = CallbackProbe {
            store: &store,
            http_base: catcher.callback_base(),
            dns_zone: None,
        };
        let policy = local_policy(addr);

        let mut no_placeholder = ssrf_proof(addr, "none");
        no_placeholder.attack = get(format!("http://{addr}/fetch?u=http://example.invalid/"));
        let refused = run_proof(&policy, &no_placeholder, None, Some(&probe)).await;
        assert!(matches!(refused, Err(VerifyError::InvalidSpec(m)) if m.contains("OAST_URL")));

        for wait_secs in [0, 31] {
            let mut bad_wait = ssrf_proof(addr, "none");
            bad_wait.oracle = Oracle::Callback { wait_secs };
            assert!(matches!(
                run_proof(&policy, &bad_wait, None, Some(&probe)).await,
                Err(VerifyError::InvalidSpec(_))
            ));
        }

        let mut host = ssrf_proof(addr, "none");
        host.attack = get(format!("http://{addr}/fetch?u=http://{{{{OAST_HOST}}}}/"));
        let refused = run_proof(&policy, &host, None, Some(&probe)).await;
        assert!(matches!(refused, Err(VerifyError::InvalidSpec(m)) if m.contains("DNS")));

        assert!(matches!(
            run_proof(&policy, &ssrf_proof(addr, "none"), None, None).await,
            Err(VerifyError::NoCallbackCatcher)
        ));

        // A control with no placeholder cannot tell a payload from a feature that calls back.
        let mut bare_control = ssrf_proof(addr, "none");
        bare_control.control = get(format!("http://{addr}/fetch?u=none"));
        let refused = run_proof(&policy, &bare_control, None, Some(&probe)).await;
        assert!(matches!(refused, Err(VerifyError::InvalidSpec(m)) if m.contains("control")));
        Ok(())
    }

    #[tokio::test]
    async fn a_dns_zone_gives_each_run_its_own_hostname() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let probe = CallbackProbe {
            store: &store,
            http_base: "http://127.0.0.1:9/cb".to_string(),
            dns_zone: Some("oast.test".to_string()),
        };
        let req =
            get("http://t.example/x?h={{OAST_HOST}}&u={{OAST_URL}}&t={{OAST_TOKEN}}".to_string());
        let sent = probe.request_for(&req, "abc123")?;
        assert_eq!(
            sent.url,
            "http://t.example/x?h=abc123.oast.test&u=http://127.0.0.1:9/cb/abc123&t=abc123"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_proof_aimed_at_the_catcher_itself_is_refused_and_never_reaches_l3() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let catcher = catcher(&store).await?;
        let probe = CallbackProbe {
            store: &store,
            http_base: catcher.callback_base(),
            dns_zone: Some("oast.test".to_string()),
        };
        let at = catcher.listen_addr;
        // The catcher is in scope (a loopback lab scope allows any port), so only the
        // verifier stands between the proof and a forged callback.
        let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
        let forged = PocProof {
            expected_control_status: None,
            attack: get(format!("http://{at}/cb/{{{{OAST_TOKEN}}}}")),
            control: get(format!("http://{at}/cb/x?t={{{{OAST_TOKEN}}}}")),
            oracle: Oracle::Callback { wait_secs: 2 },
        };
        let refused = run_proof(&policy, &forged, None, Some(&probe)).await;
        assert!(
            matches!(&refused, Err(VerifyError::InvalidSpec(m)) if m.contains("catcher itself")),
            "{refused:?}"
        );
        // The same through another loopback name.
        let mut alias = forged.clone();
        alias.attack = get(format!(
            "http://localhost:{}/cb/{{{{OAST_TOKEN}}}}",
            at.port()
        ));
        assert!(
            run_proof(&policy, &alias, None, Some(&probe))
                .await
                .is_err()
        );
        // And through a hostname in the DNS zone.
        let mut zone = forged;
        zone.attack = get("http://t.oast.test/{{OAST_TOKEN}}".to_string());
        zone.control = get("http://t.oast.test/y?{{OAST_TOKEN}}".to_string());
        assert!(matches!(
            run_proof(&policy, &zone, None, Some(&probe)).await,
            Err(VerifyError::InvalidSpec(m)) if m.contains("catcher itself")
        ));
        assert!(
            store.list_oast_callbacks(10)?.is_empty(),
            "nothing may have been sent"
        );
        Ok(())
    }

    #[test]
    fn the_catcher_is_not_a_target_for_the_agents_own_requests() {
        let slot = CallbackCatcher::external("http://127.0.0.1:9/cb", None);
        assert!(slot.is_catcher_url("http://127.0.0.1:9/anything"));
        assert!(slot.is_catcher_url("http://localhost:9/"));
        assert!(!slot.is_catcher_url("http://127.0.0.1:10/"));
        assert!(!CallbackCatcher::default().is_catcher_url("http://127.0.0.1:9/"));
    }

    #[test]
    fn every_spelling_of_the_catcher_host_is_recognised_lexically() {
        let base = "http://127.0.0.1:4000/cb";
        for url in [
            "http://127.0.0.1:4000/x",
            "http://[::ffff:127.0.0.1]:4000/x",
            "http://[::ffff:7f00:1]:4000/x",
            "http://localhost:4000/x",
            "http://localhost.:4000/x",
            "http://app.localhost:4000/x",
            "http://2130706433:4000/x",
            "http://127.1:4000/x",
        ] {
            assert!(aims_at_catcher(base, url), "{url}");
        }
        assert!(!aims_at_catcher(base, "http://127.0.0.1:4001/x"));
        assert!(!aims_at_catcher(base, "http://203.0.113.9:4000/x"));
        // A mapped catcher address is the same address.
        assert!(aims_at_catcher(
            "http://[::ffff:127.0.0.1]:4000/cb",
            "http://127.0.0.1:4000/"
        ));
    }

    #[tokio::test]
    async fn what_a_name_resolved_to_is_compared_with_the_catchers_address() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let probe = |base: &str| CallbackProbe {
            store: &store,
            http_base: base.to_string(),
            dns_zone: None,
        };
        let at = |s: &str| -> std::net::SocketAddr { s.parse().unwrap_or_else(|_| unreachable!()) };
        let local = probe("http://127.0.0.1:4000/cb");
        // A host name that resolved to loopback, plain or mapped, on the catcher's port.
        assert!(local.refuses_peer(&[at("127.0.0.1:4000")]).await);
        assert!(local.refuses_peer(&[at("[::ffff:127.0.0.1]:4000")]).await);
        assert!(
            local
                .refuses_peer(&[at("203.0.113.1:80"), at("127.0.0.2:4000")])
                .await
        );
        assert!(!local.refuses_peer(&[at("127.0.0.1:4001")]).await);
        assert!(!local.refuses_peer(&[at("203.0.113.1:4000")]).await);
        // A catcher bound to all interfaces is reached through any address of this machine.
        let wide = probe("http://0.0.0.0:4000/cb");
        assert!(wide.refuses_peer(&[at("127.0.0.1:4000")]).await);
        // A catcher on a remote address is reached only through that address.
        let remote = probe("http://203.0.113.7:4000/cb");
        assert!(remote.refuses_peer(&[at("203.0.113.7:4000")]).await);
        assert!(!remote.refuses_peer(&[at("127.0.0.1:4000")]).await);
        Ok(())
    }

    #[tokio::test]
    async fn a_request_that_dials_the_catcher_is_refused_before_it_is_sent() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let catcher = catcher(&store).await?;
        let probe = CallbackProbe {
            store: &store,
            http_base: catcher.callback_base(),
            dns_zone: None,
        };
        let policy = ScopePolicy::new(
            vec!["127.0.0.1".to_string(), "::ffff:7f00:1".to_string()],
            vec![],
            true,
        );
        let at = catcher.listen_addr;
        // The same address under a spelling the lexical check never sees is still dialled.
        let req = get(format!("http://[::ffff:7f00:1]:{}/cb/x", at.port()));
        let refused = send_guarded(&policy, &req, None, 1024, Some(&probe)).await;
        assert!(
            matches!(&refused, Err(VerifyError::InvalidSpec(m)) if m.contains("catcher itself")),
            "{refused:?}"
        );
        assert!(store.list_oast_callbacks(10)?.is_empty());
        Ok(())
    }
}
