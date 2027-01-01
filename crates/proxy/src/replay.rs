//! HTTP Request Repeater & Multi-Role Auth Differential Replay Engine.
//!
//! Enforces `ScopePolicy` + `PinnedResolver` dial-time DNS pinning on every replay and persists
//! replayed exchanges directly into SQLite + BLAKE3 blobs + FTS5.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use domain::{
    Actor, BlobError, BlobStore, CUT_BODY_REASON, EventBus, EventKind, HeaderList, TrafficRecord,
    TrafficScheme, WorkspaceStore,
};
use http_body_util::Full;
use hyper::Request;
use hyper::client::conn::http1;
use hyper_util::rt::{TokioExecutor, TokioIo};
use policy::{ActionRisk, PaceSlot, PinnedResolver, PolicyDecision, ScopePolicy};
use protect::{AgentVaultBroker, AgentVaultError, WrittenHandles};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;
use url::Url;

use crate::audit_config::TokenExtractor;
use crate::dial::{self, RouteError};
use crate::egress::{
    self, HookHttpRequest, HookHttpResponse, HostLeaseGuard, MAX_SSE_CAPTURE_BYTES,
    MAX_SSE_CAPTURE_DURATION, ProxyPipelineControls, saved_identity,
};
use crate::group_send::{NO_VAULT, holds_handle};
use crate::login::wire::{self, Overlay, Secret};
use crate::login::{LoginUse, SessionRegistry, SignInWhy, Slot};
use crate::raw_http::{MAX_RAW_RESPONSE_BYTES, RawConn, RawLink};
use crate::reach::{TargetTimeouts, TimedBody, TlsVersions};
use crate::routing::UpstreamProxy;
use crate::suite::{HttpExchange, ToolSource};
use crate::upstream::Upstream;

#[derive(Debug, Error)]
pub enum ReplayError {
    #[error("invalid replay URL '{0}': {1}")]
    InvalidUrl(String, String),
    #[error("policy denied replay: {0}")]
    PolicyDenied(String),
    #[error("DNS pinning error: {0}")]
    Dns(String),
    #[error("network/HTTP error: {0}")]
    Transport(String),
    /// The target took longer than the limit for the connection, its answer or the rest of it.
    #[error("network/HTTP error: {0}")]
    TimedOut(String),
    /// A race over HTTP/2 could not be set up; the same race over HTTP/1.1 may still run.
    #[error("HTTP/2: {0}; nothing was released")]
    Http2(String),
    #[error("workspace store error: {0}")]
    Store(String),
    /// The workspace's saved upstream settings cannot be applied; nothing is sent around them.
    #[error("cannot apply the saved upstream settings, so nothing was sent: {0}")]
    Upstream(String),
    /// The request reached the server, so it must not be sent again, but History does not hold
    /// the whole exchange. `traffic_id` is the row marked failed, when one could be written.
    #[error(
        "the request was sent (HTTP {status_code}), but History could not record it in full: {reason}"
    )]
    Unrecorded {
        status_code: u16,
        traffic_id: Option<i64>,
        reason: String,
    },
    /// A `{{vault:…}}` handle could not be filled in with the credential it names.
    #[error(
        "{0}; nothing was sent. A {{{{vault:…}}}} handle stands for a credential this running app \
         holds (to send the text itself, URL-encode a brace)"
    )]
    Vault(String),
    /// The send needed a login that could not sign in. A caller's own retry must not repeat
    /// it: every attempt counts towards locking the account.
    #[error("cannot sign in as {account}: {why}")]
    SignIn {
        account: String,
        why: SignInWhy,
        /// The answer that failed the check, when the request was sent.
        answer: Option<Box<ReplayResponse>>,
    },
}

impl From<RouteError> for ReplayError {
    fn from(err: RouteError) -> Self {
        match err {
            RouteError::Target(err) => Self::Dns(err.to_string()),
            RouteError::Refused(reason) | RouteError::Own(reason) => Self::PolicyDenied(reason),
        }
    }
}

/// How a send reports the vault's refusal.
pub(crate) fn vault_refusal(err: AgentVaultError) -> ReplayError {
    match err {
        AgentVaultError::SecretNotFound(_)
        | AgentVaultError::SecretRevoked(_)
        | AgentVaultError::NotWritten(_) => ReplayError::Vault(err.to_string()),
        _ => ReplayError::PolicyDenied(err.to_string()),
    }
}

impl ReplayError {
    /// What `err` says of `what` that failed on the way to a target.
    pub(crate) fn of_io(what: &str, err: &std::io::Error) -> Self {
        let why = format!("{what}: {err}");
        match err.kind() {
            std::io::ErrorKind::TimedOut => Self::TimedOut(why),
            _ => Self::Transport(why),
        }
    }

    /// The History row of a request that was sent, when this error left one.
    #[must_use]
    pub const fn traffic_id(&self) -> Option<i64> {
        match self {
            Self::Unrecorded { traffic_id, .. } => *traffic_id,
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: HeaderList,
    #[serde(default)]
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayResponse {
    pub traffic_id: i64,
    pub status_code: u16,
    pub headers: HeaderList,
    pub body: Vec<u8>,
    pub body_utf8: String,
    pub duration_ms: u64,
    #[serde(default)]
    pub http_version: HttpVersion,
    /// The request went out on a connection an earlier send of the same [`ConnectionSlot`]
    /// kept open, rather than a new one.
    #[serde(default)]
    pub connection_reused: bool,
    /// Why the body is not the whole answer: it is a placeholder, as it could not be scrubbed
    /// of an injected secret, or it broke off or was cut.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withheld: Option<String>,
}

/// Protocol a response came back over.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum HttpVersion {
    #[default]
    #[serde(rename = "HTTP/1.1")]
    Http11,
    #[serde(rename = "HTTP/2")]
    Http2,
}

impl HttpVersion {
    /// As History records it.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Http11 => "HTTP/1.1",
            Self::Http2 => "HTTP/2",
        }
    }
}

/// Headers HTTP/2 forbids (RFC 9113 §8.2.2); `Host` travels as `:authority`.
const H2_FORBIDDEN_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "host",
];

/// Who may send a `Host` header that names another host than the one connected to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ForeignHost {
    /// Nobody: the agent, MCP and everything not listed below.
    #[default]
    Refused,
    /// Scans, authorization tests and session handling: only a host scope allows too, at the
    /// same port and path.
    IfInScope,
    /// A person typed this `Host`.
    Typed,
}

/// Optional execution context for [`replay_with_options`].
#[derive(Debug, Clone)]
pub struct ReplayOptions<'a> {
    pub blobs: Option<&'a BlobStore>,
    pub bus: Option<&'a EventBus>,
    pub vault_broker: Option<&'a AgentVaultBroker>,
    pub actor_label: &'a str,
    pub pipeline: Option<&'a ProxyPipelineControls>,
    pub tool_source: ToolSource,
    /// Offer HTTP/2 (ALPN `h2` over TLS, prior knowledge over cleartext); HTTPS servers
    /// without HTTP/2 are answered over HTTP/1.1. Not offered when plain HTTP is forwarded in
    /// absolute form through an HTTP upstream proxy.
    pub http2: bool,
    /// How the target is reached: upstream proxy, client certificate and certificate checking.
    /// `None` is what the workspace saved, loaded for this send.
    pub upstream: Option<&'a Upstream>,
    /// While following redirects, send the cookies a response sets on to the next hop on the
    /// same host ([`replay_following_redirects`]).
    pub redirect_cookies: bool,
    /// The Repeater tab's connection slot: an HTTP/1.1 send to the origin its kept connection
    /// goes to reuses it ([`ConnectionSlot`]). `None` opens a new connection for every send.
    pub connection: Option<&'a ConnectionSlot>,
    /// A person typed this request (Repeater, Intruder): its path, query and `#` part go on
    /// the wire as written instead of in `Url`'s normal form, and History records them so.
    /// Scope judges that same target.
    pub typed_target: bool,
    /// What becomes of a `Host` header that names another host than the URL. A
    /// `typed_target` send is a person's own, whatever this says.
    pub foreign_host: ForeignHost,
    /// Where logins keep their sessions. `None`: a login lives for this one send.
    pub sessions: Option<&'a SessionRegistry>,
    /// Whether the send is signed in. The session rules' cookie and header actions apply only
    /// when it is not [`LoginUse::Off`].
    pub login: LoginUse<'a>,
    /// The parts of the request under test, which neither a rule nor a session fills.
    pub tested: &'a [Slot],
    /// A person typed this request in the Repeater: a credential of theirs that the session
    /// never had stays as typed.
    pub keep_typed: bool,
    /// Set when the answer returned failed the login's check and was not cleared: nothing is
    /// to be judged clean from it.
    pub dead_answer: Option<&'a AtomicBool>,
    /// A race keeps to last-byte synchronisation over HTTP/1.1, a connection each, even where
    /// the server speaks HTTP/2 ([`crate::race::run_last_byte_race`]).
    pub race_over_http1: bool,
    /// A limit on the whole of one send, under the client's own. `None`: that one only.
    pub timeout: Option<Duration>,
}

impl Default for ReplayOptions<'_> {
    fn default() -> Self {
        Self {
            blobs: None,
            bus: None,
            vault_broker: None,
            actor_label: "operator",
            pipeline: None,
            tool_source: ToolSource::Repeater,
            http2: false,
            upstream: None,
            redirect_cookies: true,
            connection: None,
            typed_target: false,
            foreign_host: ForeignHost::Refused,
            sessions: None,
            login: LoginUse::Off,
            tested: &[],
            keep_typed: false,
            dead_answer: None,
            race_over_http1: false,
            timeout: None,
        }
    }
}

/// Execute an editable HTTP/HTTPS request strictly gated by `ScopePolicy` + dial-time `PinnedResolver`,
/// persisting the exchange into `store`, `blobs`, FTS5, and `EventBus`.
pub async fn replay_request(
    req: &ReplayRequest,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: Option<&EventBus>,
) -> Result<ReplayResponse, ReplayError> {
    replay_request_with_vault(req, policy, store, blobs, bus, None, "operator").await
}

/// Execute an HTTP/HTTPS replay with live [`ProxyPipelineControls`] (Asset Intercept, Egress Pacer,
/// Leases, Identity UA, Session Jar, Hooks, bounded SSE streaming, SuiteLogger, and SiteMapTree).
pub async fn replay_with_pipeline(
    req: &ReplayRequest,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: Option<&EventBus>,
    pipeline: &ProxyPipelineControls,
) -> Result<ReplayResponse, ReplayError> {
    replay_with_options(
        req,
        policy,
        store,
        ReplayOptions {
            blobs,
            bus,
            vault_broker: None,
            actor_label: "operator",
            pipeline: Some(pipeline),
            ..ReplayOptions::default()
        },
    )
    .await
}

/// Execute an HTTP/HTTPS replay with optional Zero-Leak `AgentVaultBroker` boundary credential
/// injection and automatic response/ledger redaction.
///
/// Any `{{vault:<key>}}` handles in headers, URL, or body are validated against `ScopePolicy`
/// AND the secret's `AccessBundle` strictly at the network boundary. Raw injected credentials
/// are NEVER persisted into SQLite FTS5, BLAKE3 blobs, or returned in `ReplayResponse`.
#[allow(clippy::too_many_arguments)]
pub async fn replay_request_with_vault(
    req: &ReplayRequest,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: Option<&EventBus>,
    vault_broker: Option<&AgentVaultBroker>,
    actor_label: &str,
) -> Result<ReplayResponse, ReplayError> {
    replay_with_options(
        req,
        policy,
        store,
        ReplayOptions {
            blobs,
            bus,
            vault_broker,
            actor_label,
            ..ReplayOptions::default()
        },
    )
    .await
}

/// Execute an HTTP/HTTPS replay with combined vault broker and [`ProxyPipelineControls`] options.
/// With `options.login`, the workspace's session handling rules for `options.tool_source` and
/// their login apply to the send.
///
/// Every replay goes through here, so here it is work a Global Stop drops and reports.
pub async fn replay_with_options(
    req: &ReplayRequest,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    options: ReplayOptions<'_>,
) -> Result<ReplayResponse, ReplayError> {
    let written = WrittenHandles::of(&req.url, &req.headers, &req.body);
    replay_written(req, policy, store, options, written).await
}

/// [`replay_with_options`] for a request whose handles are `written`: a redirect hop, whose
/// address and new cookies are the server's.
pub(crate) async fn replay_written(
    req: &ReplayRequest,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    options: ReplayOptions<'_>,
    written: WrittenHandles,
) -> Result<ReplayResponse, ReplayError> {
    stoppable(async {
        if options.tool_source == ToolSource::Agent
            && let Some(why) = crate::authz::roles::refused_range(&req.url, &req.headers)
        {
            return Err(ReplayError::PolicyDenied(why.to_string()));
        }
        if options.login != LoginUse::Off {
            // Boxed: signing in sends requests of its own, and most senders never come here.
            return Box::pin(crate::login::send(req, policy, store, options, written)).await;
        }
        replay_once(req, policy, store, options, Wire::default(), written)
            .await
            .map(|(response, _)| response)
    })
    .await
}

/// Run `send` as a request a Global Stop drops and reports.
pub(crate) async fn stoppable<T>(
    send: impl Future<Output = Result<T, ReplayError>>,
) -> Result<T, ReplayError> {
    policy::stop::run(policy::stop::WorkKind::Request, send)
        .await
        .unwrap_or_else(|stopped| Err(ReplayError::Transport(stopped.to_string())))
}

/// What one send puts on the wire that is not recorded, and takes out of the answer before
/// anything is written.
#[derive(Default)]
pub(crate) struct Wire<'a> {
    /// A login's session: on the wire, a marker on record.
    pub session: Option<&'a Overlay>,
    /// What fills each `{{secret:name}}` of a login step.
    pub secrets: &'a [(String, Secret)],
    /// The answer is a login step's: every cookie, token and secret field of it is masked.
    pub seal: Option<&'a TokenExtractor>,
    /// Nothing of the session or the secrets goes to a certificate that does not verify.
    pub must_verify: bool,
}

/// The answer as it came, for whoever keeps the session.
#[derive(Default)]
pub(crate) struct Received {
    pub headers: HeaderList,
    /// Decoded; empty unless the answer was sealed.
    pub body: Vec<u8>,
}

/// What a send holds until its answer is in: room on the host, and the host itself while it
/// may change something there.
#[derive(Debug)]
pub struct Held {
    _slot: PaceSlot,
    _lease: Option<HostLeaseGuard>,
}

/// Take the host, then wait for the pacer's leave. In that order: a request that is refused is
/// not one the host got, and [`egress::DEFAULT_LEASE_TTL`] outlasts the wait.
///
/// # Errors
/// The host is another worker's, or whether it is cannot be told.
pub async fn hold(
    pipeline: Option<&ProxyPipelineControls>,
    host_port: &str,
    actor: &str,
    method: &str,
) -> Result<Option<Held>, ReplayError> {
    let Some(pipeline) = pipeline else {
        return Ok(None);
    };
    let lease = pipeline
        .acquire_lease(host_port, actor, method)
        .map_err(ReplayError::PolicyDenied)?;
    let slot = pipeline.pace_egress(host_port).await;
    Ok(Some(Held {
        _slot: slot,
        _lease: lease,
    }))
}

/// One send, without session handling rules.
pub(crate) async fn replay_once(
    req: &ReplayRequest,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    options: ReplayOptions<'_>,
    wire: Wire<'_>,
    written: WrittenHandles,
) -> Result<(ReplayResponse, Option<Received>), ReplayError> {
    let limit = options.timeout;
    let send = Box::pin(exchange(req, policy, store, options, wire, written));
    match limit {
        Some(limit) => egress::timeout_paced(limit, send)
            .await
            .unwrap_or_else(|_| Err(ReplayError::TimedOut("the answer took too long".into()))),
        None => send.await,
    }
}

async fn exchange(
    req: &ReplayRequest,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    options: ReplayOptions<'_>,
    wire: Wire<'_>,
    mut written: WrittenHandles,
) -> Result<(ReplayResponse, Option<Received>), ReplayError> {
    let (saved, as_given);
    let workspace = egress::workspace_controls();
    let options = if options.pipeline.is_some() {
        options
    } else if let Some(controls) = &workspace {
        // No hook or jar puts another login beside an account's own.
        let pipeline = if options.tool_source == ToolSource::Login || wire.session.is_some() {
            as_given = controls.as_given();
            &as_given
        } else {
            controls
        };
        ReplayOptions {
            pipeline: Some(pipeline),
            ..options
        }
    } else {
        // Every sender names the job to the origins that asked for it.
        saved = ProxyPipelineControls::default()
            .with_identity_rules(vec![saved_identity(store).map_err(ReplayError::Upstream)?]);
        ReplayOptions {
            pipeline: Some(&saved),
            ..options
        }
    };
    let orig_parsed = Url::parse(&req.url)
        .map_err(|e| ReplayError::InvalidUrl(req.url.clone(), e.to_string()))?;
    let orig_scheme = orig_parsed.scheme().to_string();
    if orig_scheme != "http" && orig_scheme != "https" {
        return Err(ReplayError::InvalidUrl(
            req.url.clone(),
            format!("unsupported scheme '{orig_scheme}'"),
        ));
    }
    let orig_host = orig_parsed
        .host_str()
        .ok_or_else(|| ReplayError::InvalidUrl(req.url.clone(), "missing host".to_string()))?
        .to_string();
    let orig_port = orig_parsed
        .port_or_known_default()
        .ok_or_else(|| ReplayError::InvalidUrl(req.url.clone(), "missing port".to_string()))?;
    let orig_host_port = format!("{orig_host}:{orig_port}");
    let typed = options.typed_target;
    let target_of = |url: &str, parsed: &Url| {
        if typed {
            egress::typed_request_target(url)
        } else {
            match parsed.query() {
                Some(q) => format!("{}?{q}", parsed.path()),
                None => parsed.path().to_string(),
            }
        }
    };
    let evaluate = |url: &str, risk: ActionRisk| {
        if typed {
            egress::evaluate_typed_url(policy, url, risk)
        } else {
            policy.evaluate_url(url, risk)
        }
    };
    let orig_path_and_query = target_of(&req.url, &orig_parsed);

    if options.vault_broker.is_none() {
        let initial_risk = match req.method.to_ascii_uppercase().as_str() {
            "GET" | "HEAD" | "OPTIONS" => ActionRisk::Passive,
            _ => ActionRisk::Active,
        };
        match evaluate(&req.url, initial_risk) {
            PolicyDecision::Allow => {}
            PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
                return Err(ReplayError::PolicyDenied(reason));
            }
        }
    }

    if let Some(pipeline) = options.pipeline {
        pipeline
            .check_asset_intercept(&orig_host_port, None)
            .map_err(ReplayError::PolicyDenied)?;
    }

    let mut working_method = req.method.clone();
    let mut working_path_and_query = orig_path_and_query.clone();
    let mut working_headers = req.headers.clone();
    let mut working_body = req.body.clone();
    let mut working_url = req.url.clone();

    if let Some(pipeline) = options.pipeline {
        let given = WrittenHandles::of(
            &format!("{working_url} {working_path_and_query}"),
            &working_headers,
            &working_body,
        );
        let hook_req = HookHttpRequest {
            method: working_method,
            scheme: working_url
                .split_once("://")
                .map_or("http", |(scheme, _)| scheme)
                .to_ascii_lowercase(),
            host: orig_host_port.clone(),
            path: working_path_and_query,
            headers: working_headers,
            body: working_body,
        };
        let hook_req = pipeline
            .prepare_request(working_url.clone(), hook_req)
            .await
            .map_err(|e| ReplayError::Transport(format!("request hook error: {e}")))?;
        working_method = hook_req.method;
        working_path_and_query = hook_req.path;
        working_headers = hook_req.headers;
        working_body = hook_req.body;
        written.add_changes(
            &given,
            &WrittenHandles::of(&working_path_and_query, &working_headers, &working_body),
        );
        if working_path_and_query != orig_path_and_query {
            working_url = format!("{orig_scheme}://{orig_host_port}{working_path_and_query}");
        }
    }

    // A marker stands for a session and is never sent.
    if wire::holds_marker(&working_url, &working_headers, &working_body) {
        wire::strip_markers(&mut working_url, &mut working_headers, &mut working_body);
    }

    let injected = match options.vault_broker {
        Some(broker) => Some(
            broker
                .inject_http_request(
                    options.actor_label,
                    &working_method,
                    &working_url,
                    &working_headers,
                    &working_body,
                    policy,
                    options.bus,
                    &written,
                )
                .map_err(vault_refusal)?,
        ),
        None if holds_handle(&working_url, &working_headers, &working_body) => {
            return Err(ReplayError::Vault(NO_VAULT.to_string()));
        }
        None => None,
    };

    // Secrets and the session go on a copy: the working request is what is recorded.
    let own = (!wire.secrets.is_empty() || wire.session.is_some_and(Overlay::sends)).then(|| {
        let (mut url, mut headers, mut body) = match &injected {
            Some(i) => (i.url.clone(), i.headers.clone(), i.body.clone()),
            None => (
                working_url.clone(),
                working_headers.clone(),
                working_body.clone(),
            ),
        };
        wire::fill(&mut url, &mut headers, &mut body, wire.secrets);
        if let Some(session) = wire.session {
            session.put(&mut working_headers, &mut headers);
        }
        (url, headers, body)
    });
    let (wire_url, wire_headers, wire_body): (&str, &HeaderList, &[u8]) = match (&own, &injected) {
        (Some((url, headers, body)), _) => (url, headers, body),
        (None, Some(i)) => (&i.url, &i.headers, &i.body),
        (None, None) => (&working_url, &working_headers, &working_body),
    };

    let parsed = Url::parse(wire_url)
        .map_err(|e| ReplayError::InvalidUrl(working_url.clone(), e.to_string()))?;
    let scheme = parsed.scheme().to_string();
    if scheme != "http" && scheme != "https" {
        return Err(ReplayError::InvalidUrl(
            working_url.clone(),
            format!("unsupported scheme '{scheme}'"),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| ReplayError::InvalidUrl(working_url.clone(), "missing host".to_string()))?
        .to_string();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| ReplayError::InvalidUrl(working_url.clone(), "missing port".to_string()))?;
    let host_port = format!("{host}:{port}");
    let url_filled = wire_url != working_url;
    // A secret filled into the URL is encoded by `Url`, never sent as written.
    let path_and_query = if url_filled {
        match parsed.query() {
            Some(q) => format!("{}?{q}", parsed.path()),
            None => parsed.path().to_string(),
        }
    } else {
        target_of(wire_url, &parsed)
    };
    // What goes on the request line, with each handle where its secret goes.
    let mut stored_path_and_query = Url::parse(&working_url).ok().map_or_else(
        || path_and_query.clone(),
        |u| {
            if url_filled {
                match u.query() {
                    Some(q) => format!("{}?{q}", u.path()),
                    None => u.path().to_string(),
                }
            } else {
                target_of(&working_url, &u)
            }
        },
    );
    if url_filled {
        stored_path_and_query = with_typed_handles(&stored_path_and_query, &working_url);
    }

    let risk = match working_method.to_ascii_uppercase().as_str() {
        "GET" | "HEAD" | "OPTIONS" => ActionRisk::Passive,
        _ => ActionRisk::Active,
    };
    match evaluate(wire_url, risk) {
        PolicyDecision::Allow => {}
        PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
            return Err(ReplayError::PolicyDenied(reason));
        }
    }
    // An agent's send that changes or deletes data needs a person's permission.
    policy
        .check_filled_agent_send(
            &working_method,
            &working_url,
            wire_url,
            wire_headers.iter(),
            wire_body,
        )
        .map_err(ReplayError::PolicyDenied)?;

    let upstream =
        Upstream::given_or_saved(options.upstream, store).map_err(ReplayError::Upstream)?;
    let resolver = PinnedResolver::from_system().map_err(|e| ReplayError::Dns(e.to_string()))?;
    let mut attempt = Attempt {
        store,
        blobs: options.blobs,
        bus: options.bus,
        tool: options.tool_source.traffic_tool(),
        scheme: &scheme,
        host_port: &host_port,
        method: &working_method,
        path: &stored_path_and_query,
        headers: &working_headers,
        body: &working_body,
        redactor: injected.as_ref().map(|i| &i.redactor),
        started: Instant::now(),
        armed: false,
    };
    let route = match dial::route(
        policy,
        &resolver,
        options.pipeline,
        &upstream,
        &host,
        port,
        risk,
    )
    .await
    {
        Ok(route) => route,
        Err(err) => {
            let unresolved = err.is_unresolved();
            let err = ReplayError::from(err);
            if unresolved {
                attempt.failed(&err);
            }
            return Err(err);
        }
    };

    let _held = hold(
        options.pipeline,
        &host_port,
        options.actor_label,
        &working_method,
    )
    .await?;

    egress::validate_request_target_path(&path_and_query)
        .map_err(|e| ReplayError::InvalidUrl(working_url.clone(), e))?;

    const REPLAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

    let https = scheme == "https";
    // Plain HTTP through an HTTP proxy is an absolute-form request on the proxy connection;
    // everything else runs over a tunnel to the destination.
    let absolute_form = route.absolute_form_proxy(https).is_some();
    let (wire_uri, proxy_auth_hdr) = match route.proxy() {
        Some(proxy) if absolute_form => (
            format!("http://{host_port}{path_and_query}"),
            proxy.proxy_authorization(),
        ),
        _ => (path_and_query.clone(), None),
    };

    route.check_asked_host(wire_headers)?;
    let foreign_host = if typed {
        ForeignHost::Typed
    } else {
        options.foreign_host
    };
    let refused_host = wire_headers.iter().any(|(name, value)| {
        if !name.eq_ignore_ascii_case("host") || names_host(value, &host, port) {
            return false;
        }
        match foreign_host {
            ForeignHost::Typed => false,
            // The server may route by the name, the port, or both: scope must allow the name
            // at the port connected to and at the one it gives.
            ForeignHost::IfInScope => bare_authority(value.trim()).is_none_or(|named| {
                [Some(port), named.port_u16()]
                    .into_iter()
                    .flatten()
                    .any(|at| {
                        let url = format!("{scheme}://{}:{at}{path_and_query}", named.host());
                        !matches!(evaluate(&url, risk), PolicyDecision::Allow)
                    })
            }),
            ForeignHost::Refused => true,
        }
    });
    if refused_host {
        return Err(ReplayError::PolicyDenied(match foreign_host {
            ForeignHost::IfInScope => {
                format!("the Host header names a host outside scope, sent to {host_port}")
            }
            _ => format!(
                "the Host header does not name {host_port}: only your own sends may name another host"
            ),
        }));
    }

    let build_request = |h2: bool| {
        let host_header = wire_headers.get("host");
        let uri = if h2 {
            // `Host` becomes `:authority` only as a bare host[:port], so it cannot write the
            // path that scope judged.
            let authority = host_header.unwrap_or(&host_port);
            if bare_authority(authority).is_none() {
                return Err(ReplayError::InvalidUrl(
                    working_url.clone(),
                    "the Host header is not a host[:port], which HTTP/2 needs".to_string(),
                ));
            }
            format!("{scheme}://{authority}{path_and_query}")
        } else {
            wire_uri.clone()
        };
        let mut builder = Request::builder().method(working_method.as_str()).uri(&uri);
        for (k, v) in wire_headers.iter() {
            let forbidden = h2
                && (H2_FORBIDDEN_HEADERS
                    .iter()
                    .any(|h| k.eq_ignore_ascii_case(h))
                    || (k.eq_ignore_ascii_case("te") && !v.eq_ignore_ascii_case("trailers")));
            if !forbidden {
                builder = builder.header(k, v);
            }
        }
        if !h2 && host_header.is_none() {
            builder = builder.header(hyper::header::HOST, &host_port);
        }
        if let Some(auth_val) = &proxy_auth_hdr {
            builder = builder.header("Proxy-Authorization", auth_val.as_str());
        }
        builder
            .body(Full::new(Bytes::from(wire_body.to_vec())))
            .map_err(|e| ReplayError::Transport(e.to_string()))
    };
    // What hyper would not write as typed goes out on our own HTTP/1.1 writer: a target it
    // cannot carry, and framing headers that disagree with the body (it would chunk the
    // body again for a `Transfer-Encoding`).
    let odd_target = !egress::uri_carries(&path_and_query);
    let own_writer = odd_target
        || typed
            && (wire_headers.contains("transfer-encoding")
                || wire_headers
                    .get("content-length")
                    .is_some_and(|v| v.trim().parse() != Ok(wire_body.len())));
    let offer_h2 = options.http2 && !absolute_form && !odd_target;
    let guard_tls = |cert_error: Option<&str>| {
        if wire.must_verify
            && let Some(why) = cert_error
        {
            return Err(ReplayError::PolicyDenied(format!(
                "the certificate of {host_port} did not verify ({why}), so no session or password \
                 is sent to it. To send them anyway, list the host of the login as \
                 https+insecure://{host_port}"
            )));
        }
        crate::upstream_tls::guard_secrets_on_unverified_tls(
            cert_error,
            injected
                .as_ref()
                .map_or(&[][..], |inj| inj.verified_tls_handles.as_slice()),
            &host_port,
            options.bus,
        )
        .map_err(|reason| {
            let role = injected.as_ref().is_some_and(|i| i.role_needs_verified_tls);
            ReplayError::PolicyDenied(if role {
                format!(
                    "{reason}. To send the role to this host anyway, the person binds it to \
                     https+insecure://{host_port} in Authorization > Options > Role hosts"
                )
            } else {
                reason
            })
        })
    };

    // A connection along the route picked above, with TLS done for https.
    let dial = async || -> Result<Dialed, ReplayError> {
        let tcp = route
            .connect_within(REPLAY_CONNECT_TIMEOUT, https)
            .await
            .map_err(|e| ReplayError::of_io("connect failed", &e))?;
        let link = |io, cert_error, remote_ip| RawLink {
            io,
            cert_error,
            remote_ip,
            timeouts: route.timeouts(),
        };
        let remote_ip = route.remote_ip(&tcp);
        if !https {
            return Ok(Dialed {
                link: link(Box::new(tcp), None, remote_ip),
                h2: offer_h2,
            });
        }
        let alpn: &[&[u8]] = if offer_h2 { &[b"h2", b"http/1.1"] } else { &[] };
        let connected = route
            .tls(tcp, alpn, None)
            .await
            .map_err(|e| ReplayError::of_io("TLS handshake failed", &e))?;
        let h2 = connected.stream.get_ref().1.alpn_protocol() == Some(b"h2");
        Ok(Dialed {
            link: link(Box::new(connected.stream), connected.cert_error, remote_ip),
            h2,
        })
    };

    // Everything above ran for this send whether or not a connection is reused: only the
    // socket below may be the one an earlier send of the slot left open.
    let slot = options.connection.filter(|_| !own_writer);
    let key = ConnectionKey {
        https,
        host: host.clone(),
        port,
        addr: route.addr(),
        via: route.proxy().cloned(),
        client_cert: route.identity().map(|i| i.leaf_sha256().to_string()),
        strict_tls: route.strict_tls(),
        offer_h2,
        absolute_form,
        override_to: route.override_to(),
        timeouts: route.timeouts(),
        tls_versions: route.tls_versions(),
    };
    attempt.started = Instant::now();
    attempt.armed = true;
    let mut upstream_cert_error = None;
    let mut remote_ip = String::new();
    let mut keep: Option<H1Conn> = None;
    let mut answered = None;
    let (sse_max_bytes, sse_duration) = options
        .pipeline
        .map_or((MAX_SSE_CAPTURE_BYTES, MAX_SSE_CAPTURE_DURATION), |p| {
            (p.sse_capture_max_bytes, p.sse_capture_duration)
        });
    let mut cut_note = None;
    // The answer broke off: what there is of it is kept, as a failed exchange.
    let mut broke_off = false;
    let network = async {
        if let Some(mut conn) = slot.and_then(|slot| slot.take(&key, Instant::now())) {
            guard_tls(conn.cert_error.as_deref())?;
            match conn.resend(build_request(false)?).await {
                Ok(resp) => {
                    upstream_cert_error.clone_from(&conn.cert_error);
                    remote_ip.clone_from(&conn.remote_ip);
                    answered = Some(Answer::Hyper(resp, HttpVersion::Http11, true));
                    keep = Some(conn);
                }
                // Never written to the kept connection: sent on a new one instead.
                Err(None) => {}
                Err(Some(err)) => return Err(err),
            }
        }
        let answered = match answered {
            Some(answered) => answered,
            None => {
                let Dialed { link, h2 } = dial().await?;
                guard_tls(link.cert_error.as_deref())?;
                upstream_cert_error.clone_from(&link.cert_error);
                remote_ip.clone_from(&link.remote_ip);
                if h2 {
                    let resp = send_h2(link, build_request(true)?).await?;
                    Answer::Hyper(resp, HttpVersion::Http2, false)
                } else if own_writer {
                    let uri = if absolute_form {
                        wire_uri.as_str()
                    } else {
                        path_and_query.as_str()
                    };
                    let mut headers = wire_headers.clone();
                    if let Some(auth) = &proxy_auth_hdr {
                        headers.push("Proxy-Authorization", auth.as_str());
                    }
                    // Boxed: the reader's buffer would otherwise sit in every send's future.
                    let resp = Box::pin(send_own(
                        RawConn::new(link),
                        &working_method,
                        uri,
                        &host_port,
                        &headers,
                        wire_body,
                    ))
                    .await?;
                    if resp.body.len() >= MAX_RAW_RESPONSE_BYTES {
                        cut_note = Some(format!(
                            "response body cut at {MAX_RAW_RESPONSE_BYTES} bytes"
                        ));
                    }
                    if let Some(cut) = &resp.cut {
                        cut_note = Some(cut.clone());
                        broke_off = true;
                    }
                    Answer::Own(resp)
                } else {
                    let mut conn = H1Conn::handshake(link).await?;
                    let resp = conn.send(build_request(false)?).await?;
                    keep = slot.and(Some(conn));
                    Answer::Hyper(resp, HttpVersion::Http11, false)
                }
            }
        };
        Ok::<_, ReplayError>(match answered {
            Answer::Own(resp) => (
                resp.status,
                resp.headers,
                resp.body,
                false,
                HttpVersion::Http11,
                false,
            ),
            Answer::Hyper(upstream_resp, http_version, connection_reused) => {
                let status_code = upstream_resp.status().as_u16();
                let resp_headers = crate::capture_headers(upstream_resp.headers());
                let sse = egress::is_sse_response(&resp_headers);
                let timeouts = route.timeouts();
                let (resp_parts, resp_body) = upstream_resp.into_parts();
                let mut resp_body = TimedBody::new(resp_body, timeouts);
                let broken = |body: &TimedBody<_>, why| {
                    if body.fell_silent() {
                        ReplayError::TimedOut(why)
                    } else {
                        ReplayError::Transport(why)
                    }
                };
                let resp_bytes = if sse {
                    let captured =
                        egress::read_sse_body_bounded(&mut resp_body, sse_max_bytes, sse_duration)
                            .await
                            .map_err(|why| broken(&resp_body, why))?;
                    if let Some(why) = captured.broke_off {
                        cut_note = Some(format!(
                            "{CUT_BODY_REASON} after {} bytes: {why}",
                            captured.bytes.len()
                        ));
                        broke_off = true;
                    }
                    captured.bytes
                } else {
                    match tokio::time::timeout(
                        timeouts.whole_body(REPLAY_REQUEST_TIMEOUT),
                        crate::read_incoming_body_bounded(
                            &resp_parts.headers,
                            &mut resp_body,
                            domain::blobs::MAX_BODY_BYTES,
                        ),
                    )
                    .await
                    {
                        Ok(Ok(bytes)) => bytes,
                        Ok(Err(crate::BoundedBodyError::TooLarge { limit })) => {
                            return Err(ReplayError::Transport(format!(
                                "upstream response body exceeded maximum allowed size of {limit} bytes"
                            )));
                        }
                        Ok(Err(crate::BoundedBodyError::ReadFailed(err))) => {
                            return Err(broken(&resp_body, err));
                        }
                        Err(_) => {
                            return Err(ReplayError::TimedOut(
                                "upstream response body read timed out".to_string(),
                            ));
                        }
                    }
                };
                (
                    status_code,
                    resp_headers,
                    resp_bytes,
                    sse,
                    http_version,
                    connection_reused,
                )
            }
        })
    };
    let (mut status_code, mut resp_headers, mut resp_bytes, sse, http_version, connection_reused) =
        match network.await {
            Ok(answer) => answer,
            Err(err) => {
                attempt.failed(&err);
                return Err(err);
            }
        };
    let duration_ms = u64::try_from(attempt.started.elapsed().as_millis()).unwrap_or(0);
    // Kept only now that the whole response is read, and not when either side asked to close.
    // A bounded SSE read may stop mid-stream, so it never keeps its connection.
    if let (Some(slot), Some(conn)) = (slot, keep)
        && !sse
        && !asks_to_close(wire_headers)
        && !asks_to_close(&resp_headers)
    {
        slot.keep(key, conn);
    }
    if let Some(pipeline) = options.pipeline {
        pipeline.record_egress_status(&host_port, status_code, resp_headers.get("retry-after"));
    }

    let received = (wire.session.is_some() || wire.seal.is_some()).then(|| Received {
        headers: resp_headers.clone(),
        body: if wire.seal.is_some() {
            crate::encoding::decode_body_for_text(
                resp_headers.get_joined("content-encoding").as_deref(),
                &resp_bytes,
            )
            .into_bytes()
        } else {
            Vec::new()
        },
    });
    // What the session and the step secrets leave in the answer goes before anything is kept.
    let session_redactor = received.as_ref().map(|received| {
        let mut scrub: Vec<Secret> = wire
            .session
            .map_or_else(Vec::new, |session| session.scrub.clone());
        let marker = wire.session.map_or("", |session| session.marker.as_str());
        if let Some(extractor) = wire.seal {
            scrub.extend(wire::answer_secrets(
                &received.headers,
                &received.body,
                extractor,
            ));
            scrub.extend(wire::mask_set_cookies(&mut resp_headers, marker, |_| true));
            scrub.extend(wire.secrets.iter().map(|(_, value)| value.clone()));
        } else if let Some(session) = wire.session {
            scrub.extend(wire::mask_set_cookies(&mut resp_headers, marker, |name| {
                session.cookie_names.iter().any(|held| held == name)
            }));
        }
        protect::ResponseRedactor::from_secrets(scrub)
    });

    // Zero-Leak boundary redaction: scrub echoed injected secrets from headers (names + values),
    // compressed/decompressed payloads, binary-prefixed raw bytes, and UTF-8 body before hooks/storage/return.
    let withheld = injected
        .as_ref()
        .and_then(|inj| {
            crate::redact_response_with_vault(&inj.redactor, &mut resp_headers, &mut resp_bytes)
        })
        .or(cut_note);
    let withheld = session_redactor
        .as_ref()
        .and_then(|redactor| {
            crate::redact_response_with_vault(redactor, &mut resp_headers, &mut resp_bytes)
        })
        .or(withheld);

    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0);

    if let Some(pipeline) = options.pipeline {
        let hook_resp = HookHttpResponse {
            method: working_method.clone(),
            host: host_port.clone(),
            path: stored_path_and_query.clone(),
            status_code,
            headers: resp_headers,
            body: resp_bytes,
        };
        let hook_resp = match pipeline.process_response(&host, hook_resp, ts_ms).await {
            Ok(answer) => answer,
            Err(e) => {
                let err = ReplayError::Transport(format!("response hook error: {e}"));
                attempt.failed(&err);
                return Err(err);
            }
        };
        status_code = hook_resp.status_code;
        resp_headers = hook_resp.headers;
        resp_bytes = hook_resp.body;
    }

    let mut body_utf8 = crate::encoding::decode_body_for_text(
        resp_headers.get_joined("content-encoding").as_deref(),
        &resp_bytes,
    );
    if let Some(ref inj) = injected
        && !inj.injected_handles.is_empty()
    {
        body_utf8 = inj.redactor.redact_text(&body_utf8);
    }
    if let Some(redactor) = &session_redactor {
        body_utf8 = redactor.redact_text(&body_utf8);
    }

    attempt.dismiss();

    // Store ONLY the un-injected (placeholder-preserving) request headers & body in blobs/SQLite
    let record = TrafficRecord {
        request_body_missing: false,
        id: 0,
        timestamp_ms: ts_ms,
        method: working_method.to_ascii_uppercase(),
        host: host_port.clone(),
        path: stored_path_and_query.clone(),
        status_code,
        request_blob_hash: None,
        response_blob_hash: None,
        request_headers_json: working_headers.to_json(),
        response_headers_json: resp_headers.to_json(),
        scheme: TrafficScheme::from_scheme(&scheme),
        tool: options.tool_source.traffic_tool(),
        http_version: http_version.name().to_string(),
        state: if broke_off {
            domain::TrafficState::Failed
        } else {
            domain::TrafficState::Complete
        },
        state_reason: withheld.clone().unwrap_or_default(),
    };
    let (traffic_id, unstored) = record_sent(
        store,
        options.blobs,
        record,
        &working_body,
        &resp_bytes,
        &body_utf8,
        duration_ms,
        &remote_ip,
    )?;
    if let Some(err) = upstream_cert_error.as_deref() {
        crate::note_unverified_tls(store, traffic_id, err);
    }

    let req_origin = working_headers.get("origin");
    let passive_ctx = crate::passive::PassiveScanContext {
        status_code: Some(status_code),
        request_origin: req_origin,
        is_https: scheme == "https",
        set_cookie_headers: &[],
        timestamp_ms: ts_ms,
    };
    let _ = crate::passive::scan_and_persist_passive_alerts_with_context(
        store,
        traffic_id,
        &host_port,
        &stored_path_and_query,
        &resp_headers,
        &body_utf8,
        &passive_ctx,
    );
    let _ = crate::passive::extract_and_persist_sse_events(
        store,
        traffic_id,
        &resp_headers,
        &body_utf8,
        ts_ms,
    );

    if let Some(pipeline) = options.pipeline
        && (pipeline.suite_logger.is_some() || pipeline.site_map.is_some())
    {
        let exchange = HttpExchange {
            id: Some(traffic_id.to_string()),
            timestamp_ms: ts_ms,
            scheme: scheme.clone(),
            host: host.clone(),
            port,
            method: working_method.to_ascii_uppercase(),
            path: stored_path_and_query.clone(),
            request_headers: working_headers,
            request_body: working_body,
            status_code: Some(status_code),
            response_headers: resp_headers.clone(),
            response_body: resp_bytes.clone(),
            duration_ms,
        };
        pipeline.record_suite_exchange(options.tool_source, &exchange, policy, None);
    }

    if let Some(bus) = options.bus {
        bus.publish_with_payload(
            Actor::Operator,
            EventKind::TrafficExchangeCaptured,
            format!(
                "Replayed {} {}{} -> {} ({duration_ms}ms)",
                working_method, host_port, stored_path_and_query, status_code
            ),
            json!({
                "traffic_id": traffic_id,
                "replay": true,
                "method": working_method,
                "host": host_port,
                "path": stored_path_and_query,
                "status": status_code,
                "duration_ms": duration_ms,
                "vault_handles_injected": injected.as_ref().map_or(0, |i| i.injected_handles.len()),
            }),
        );
    }

    if let Some(reason) = unstored {
        return Err(ReplayError::Unrecorded {
            status_code,
            traffic_id: Some(traffic_id),
            reason,
        });
    }

    let response = ReplayResponse {
        traffic_id,
        status_code,
        headers: resp_headers,
        body: resp_bytes,
        body_utf8,
        duration_ms,
        http_version,
        connection_reused,
        withheld,
    };
    Ok((response, received))
}

const REPLAY_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// A kept connection idle this long is closed ([`ConnectionSlot`]).
pub const KEPT_CONNECTION_IDLE_LIMIT: Duration = Duration::from_secs(30);
/// How long a kept connection may take to accept its next request.
const KEPT_READY_TIMEOUT: Duration = Duration::from_secs(2);

/// Whether a `Connection` header of `headers` lists the `close` token.
pub(crate) fn asks_to_close(headers: &HeaderList) -> bool {
    headers
        .get_all("connection")
        .flat_map(|v| v.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("close"))
}

/// One request on our own HTTP/1.1 writer, and its response.
async fn send_own(
    mut conn: RawConn,
    method: &str,
    uri: &str,
    host: &str,
    headers: &HeaderList,
    body: &[u8],
) -> Result<crate::raw_http::RawResponse, ReplayError> {
    hyper::Method::from_bytes(method.as_bytes())
        .map_err(|e| ReplayError::Transport(e.to_string()))?;
    egress::validate_header_list(headers).map_err(ReplayError::Transport)?;
    conn.write(&crate::raw_http::request_bytes(
        method, uri, host, headers, body,
    ))
    .await?;
    conn.read_final_response(REPLAY_REQUEST_TIMEOUT, method.eq_ignore_ascii_case("HEAD"))
        .await
        .map_err(ReplayError::from)
}

/// The answer to a request `send` puts on a connection with these limits.
async fn answer<T>(
    timeouts: TargetTimeouts,
    send: impl Future<Output = T>,
) -> Result<T, ReplayError> {
    let limit = timeouts.first_byte().unwrap_or(REPLAY_REQUEST_TIMEOUT);
    tokio::time::timeout(limit, send).await.map_err(|_| {
        ReplayError::TimedOut(format!(
            "the server did not answer within {} s",
            limit.as_secs()
        ))
    })
}

/// A response as it was read: by hyper, or by our own writer's reader.
enum Answer {
    Hyper(hyper::Response<hyper::body::Incoming>, HttpVersion, bool),
    Own(crate::raw_http::RawResponse),
}

/// A new connection, TLS done; `h2` when HTTP/2 goes over it.
struct Dialed {
    link: RawLink,
    h2: bool,
}

/// A Repeater tab's kept HTTP/1.1 connection: a later send of the same tab to the same origin
/// goes out on it instead of a new one, as in Burp's Repeater.
///
/// Reuse changes only the socket. Every send runs scope, DNS pinning, asset intercept, the
/// egress lease, pacing, hooks and session rules exactly as on a new connection before it
/// looks here, and the connection matches only the same scheme, host, port, pinned address,
/// client certificate, certificate checking, TLS versions, time limits, HTTP/2 offer and
/// upstream proxy. The connection is kept only after a whole
/// HTTP/1.1 response was read with neither side asking to close; it is closed on any error or
/// timeout, when it has idled for the slot's idle limit ([`KEPT_CONNECTION_IDLE_LIMIT`] by
/// default; a timer closes it, no later send is needed), and when a send goes elsewhere.
/// HTTP/2 and verbatim sends never use it.
///
/// A request is sent again on a new connection only when it was provably never written to
/// the kept one: the connection was found closed before the write, or hyper handed the
/// request back unsent. A request the server may have read (it closed without answering,
/// or the send timed out) is never sent twice; the error is reported.
///
/// HTTP/1.1 matches a response to a request by order only, so on a reused connection an
/// extra response the server sent unasked would be taken as the next request's.
///
/// One slot belongs to one tab of one workspace: a slot shared wider shares its socket.
#[derive(Debug)]
pub struct ConnectionSlot {
    state: Arc<Mutex<SlotState>>,
    idle_limit: Duration,
}

#[derive(Default)]
struct SlotState {
    kept: Option<Kept>,
    /// Counts [`ConnectionSlot::keep`]s, so an idle timer closes only the connection it was
    /// started for.
    generation: u64,
}

struct Kept {
    key: ConnectionKey,
    conn: H1Conn,
    idle_since: Instant,
    generation: u64,
}

impl std::fmt::Debug for SlotState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlotState")
            .field("kept", &self.kept.is_some())
            .field("generation", &self.generation)
            .finish()
    }
}

impl Default for ConnectionSlot {
    fn default() -> Self {
        Self::with_idle_limit(KEPT_CONNECTION_IDLE_LIMIT)
    }
}

impl ConnectionSlot {
    /// A slot whose kept connection is closed after `idle_limit` without a send.
    #[must_use]
    pub fn with_idle_limit(idle_limit: Duration) -> Self {
        Self {
            state: Arc::default(),
            idle_limit,
        }
    }

    /// Close the kept connection, if any.
    pub fn clear(&self) {
        lock_slot(&self.state).kept.take();
    }

    /// The kept connection when it matches `key`, is still open and has idled less than the
    /// limit at `now`. A kept connection that does not is closed. The slot is left empty
    /// either way: the send owns the connection until [`Self::keep`] gives it back.
    fn take(&self, key: &ConnectionKey, now: Instant) -> Option<H1Conn> {
        let kept = lock_slot(&self.state).kept.take()?;
        (kept.key == *key
            && !kept.conn.sender.is_closed()
            && now.saturating_duration_since(kept.idle_since) < self.limit_of(key))
        .then_some(kept.conn)
    }

    /// The slot's idle limit, or the workspace's when that is shorter.
    fn limit_of(&self, key: &ConnectionKey) -> Duration {
        let limit = self.idle_limit;
        key.timeouts.idle().map_or(limit, |idle| idle.min(limit))
    }

    /// Keep `conn` and start its idle timer. The timer holds the slot weakly and closes the
    /// connection only if it is still this generation's, so a send that took it in the
    /// meantime (and maybe kept it again) is not affected. Runs on the Tokio runtime of the
    /// send that keeps it.
    fn keep(&self, key: ConnectionKey, conn: H1Conn) {
        let idle_limit = self.limit_of(&key);
        let generation = {
            let mut state = lock_slot(&self.state);
            state.generation += 1;
            let generation = state.generation;
            state.kept = Some(Kept {
                key,
                conn,
                idle_since: Instant::now(),
                generation,
            });
            generation
        };
        let state = Arc::downgrade(&self.state);
        tokio::spawn(async move {
            tokio::time::sleep(idle_limit).await;
            let Some(state) = state.upgrade() else {
                return;
            };
            let mut state = lock_slot(&state);
            if state
                .kept
                .as_ref()
                .is_some_and(|k| k.generation == generation)
            {
                state.kept = None;
            }
        });
    }
}

fn lock_slot(state: &Mutex<SlotState>) -> MutexGuard<'_, SlotState> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a kept connection must match to carry a send.
#[derive(Debug, PartialEq, Eq)]
struct ConnectionKey {
    https: bool,
    host: String,
    port: u16,
    /// The address this send pinned; a re-pin elsewhere opens a new connection.
    addr: Option<std::net::SocketAddr>,
    via: Option<UpstreamProxy>,
    /// SHA-256 of the client certificate presented.
    client_cert: Option<String>,
    strict_tls: bool,
    offer_h2: bool,
    /// The connection ends at the upstream proxy, which is sent its own sign-in.
    absolute_form: bool,
    override_to: Option<std::net::IpAddr>,
    timeouts: TargetTimeouts,
    tls_versions: TlsVersions,
}

/// An HTTP/1.1 client connection; it takes another request once its last response is read.
struct H1Conn {
    sender: http1::SendRequest<Full<Bytes>>,
    cert_error: Option<String>,
    remote_ip: String,
    timeouts: TargetTimeouts,
}

impl H1Conn {
    async fn handshake(link: RawLink) -> Result<Self, ReplayError> {
        let (sender, conn) = http1::handshake(TokioIo::new(link.io))
            .await
            .map_err(|e| ReplayError::Transport(e.to_string()))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(Self {
            sender,
            cert_error: link.cert_error,
            remote_ip: link.remote_ip,
            timeouts: link.timeouts,
        })
    }

    async fn send(
        &mut self,
        req: Request<Full<Bytes>>,
    ) -> Result<hyper::Response<hyper::body::Incoming>, ReplayError> {
        answer(self.timeouts, self.sender.send_request(req))
            .await?
            .map_err(|e| ReplayError::Transport(e.to_string()))
    }

    /// Send on a kept connection. `Err(None)` only when the request was provably never
    /// written: the connection was not ready (closed while idle), or hyper handed the request
    /// back before serializing it. Then it may go once more on a new connection. Any other
    /// failure, a timeout included, may follow a request the server read, so it is final.
    async fn resend(
        &mut self,
        req: Request<Full<Bytes>>,
    ) -> Result<hyper::Response<hyper::body::Incoming>, Option<ReplayError>> {
        if !matches!(
            tokio::time::timeout(KEPT_READY_TIMEOUT, self.sender.ready()).await,
            Ok(Ok(()))
        ) {
            return Err(None);
        }
        match answer(self.timeouts, self.sender.try_send_request(req)).await {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(err)) if err.message().is_some() => Err(None),
            Ok(Err(err)) => Err(Some(ReplayError::Transport(err.into_error().to_string()))),
            Err(late) => Err(Some(late)),
        }
    }
}

async fn send_h2(
    link: RawLink,
    req: Request<Full<Bytes>>,
) -> Result<hyper::Response<hyper::body::Incoming>, ReplayError> {
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(link.io))
            .await
            .map_err(|e| ReplayError::Transport(format!("HTTP/2 handshake failed: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    answer(link.timeouts, sender.send_request(req))
        .await?
        .map_err(|e| ReplayError::Transport(format!("HTTP/2 request failed: {e}")))
}

/// The bodies of one exchange that did not go in the blob store.
#[derive(Debug, Default)]
pub(crate) struct Unstored {
    /// What the History row says about each.
    pub notes: Vec<String>,
    /// Those the store could not take. A body over a size limit is only noted.
    pub failed: Vec<String>,
}

impl Unstored {
    pub(crate) fn add(&mut self, which: &str, err: &BlobError) {
        let note = format!("{which} body not stored: {err}");
        if !matches!(err, BlobError::TooLarge { .. }) {
            self.failed.push(note.clone());
        }
        self.notes.push(note);
    }
}

/// Put the bodies of an exchange that was sent in `blobs`, and its `record` in History. A row
/// missing a body says why. One whose body the store could not take is marked failed, and the
/// reason is returned with its id; a body over the size limit is not a failure. `remote_ip` is
/// where it was sent, empty when that is not known.
///
/// # Errors
/// [`ReplayError::Unrecorded`] when the row itself cannot be written.
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_sent(
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    mut record: TrafficRecord,
    request_body: &[u8],
    response_body: &[u8],
    response_text: &str,
    duration_ms: u64,
    remote_ip: &str,
) -> Result<(i64, Option<String>), ReplayError> {
    // Pinned from writing the bodies until the row names them (see `domain::blobs::pin`).
    let blob_pin = domain::blobs::pin();
    let mut unstored = Unstored::default();
    let mut put = |which: &str, body: &[u8]| {
        blobs
            .filter(|_| !body.is_empty())
            .map(|b| b.put(body, &blob_pin))
            .transpose()
            .unwrap_or_else(|err| {
                unstored.add(which, &err);
                None
            })
    };
    record.request_blob_hash = put("request", request_body);
    record.request_body_missing = record.request_blob_hash.is_none() && !request_body.is_empty();
    record.response_blob_hash = put("response", response_body);
    record.state_reason = std::iter::once(std::mem::take(&mut record.state_reason))
        .filter(|note| !note.is_empty())
        .chain(unstored.notes.iter().cloned())
        .collect::<Vec<_>>()
        .join("; ");
    let failed = (!unstored.failed.is_empty()).then(|| unstored.failed.join("; "));
    if failed.is_some() {
        record.state = domain::TrafficState::Failed;
    }
    let recorded = store.record_traffic_timed(
        &record,
        &String::from_utf8_lossy(request_body),
        response_text,
        Some(duration_ms),
    );
    drop(blob_pin);
    match recorded {
        Ok(traffic_id) => {
            if !remote_ip.is_empty() {
                let _ = store.set_traffic_provenance(
                    traffic_id,
                    &domain::store::TrafficProvenance {
                        remote_ip: remote_ip.to_string(),
                        ..domain::store::TrafficProvenance::default()
                    },
                );
            }
            Ok((traffic_id, failed))
        }
        Err(err) => Err(ReplayError::Unrecorded {
            status_code: record.status_code,
            traffic_id: None,
            reason: err.to_string(),
        }),
    }
}

/// A send of Penta's own that has no answer yet. Once armed, History gets one row for it,
/// marked failed, unless its answer is recorded: on [`Attempt::failed`], or when it is dropped
/// by a timeout or a stop. What it holds is what a successful row would: handles, not secrets.
pub(crate) struct Attempt<'a> {
    pub store: &'a WorkspaceStore,
    pub blobs: Option<&'a BlobStore>,
    pub bus: Option<&'a domain::EventBus>,
    pub tool: domain::TrafficTool,
    pub scheme: &'a str,
    pub host_port: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub headers: &'a HeaderList,
    pub body: &'a [u8],
    /// Secrets an error may repeat.
    pub redactor: Option<&'a protect::ResponseRedactor>,
    pub started: Instant,
    pub armed: bool,
}

impl Attempt<'_> {
    /// The send ended with `err`. A refusal before it left is not recorded.
    pub(crate) fn failed(mut self, err: &ReplayError) {
        self.armed = false;
        if matches!(
            err,
            ReplayError::Transport(_) | ReplayError::TimedOut(_) | ReplayError::Dns(_)
        ) {
            // A row that cannot be written is counted by the store; the send's error stands.
            let _ = self.record(&err.to_string());
        }
    }

    /// Nothing answered: record the send as failed and give the row's id.
    ///
    /// # Errors
    /// [`ReplayError::Unrecorded`] when the row cannot be written.
    pub(crate) fn unanswered(mut self, reason: &str) -> Result<i64, ReplayError> {
        self.armed = false;
        self.record(reason)
    }

    /// The answer is in History, or nothing was sent.
    pub(crate) fn dismiss(mut self) {
        self.armed = false;
    }

    fn record(&self, reason: &str) -> Result<i64, ReplayError> {
        let reason = self
            .redactor
            .map_or_else(|| reason.to_string(), |r| r.redact_text(reason));
        let method = self.method.to_ascii_uppercase();
        let record = TrafficRecord {
            id: 0,
            timestamp_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(0)),
            method: method.clone(),
            host: self.host_port.to_string(),
            path: self.path.to_string(),
            status_code: 0,
            request_blob_hash: None,
            response_blob_hash: None,
            request_headers_json: self.headers.to_json(),
            response_headers_json: HeaderList::new().to_json(),
            scheme: TrafficScheme::from_scheme(self.scheme),
            tool: self.tool,
            http_version: String::new(),
            state: domain::TrafficState::Failed,
            state_reason: reason.clone(),
            request_body_missing: false,
        };
        let duration_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let (traffic_id, _) = record_sent(
            self.store,
            self.blobs,
            record,
            self.body,
            &[],
            "",
            duration_ms,
            "",
        )?;
        if let Some(bus) = self.bus {
            bus.publish_with_payload(
                Actor::System,
                EventKind::TrafficExchangeFailed,
                format!(
                    "{method} {}{} -> failed: {reason}",
                    self.host_port, self.path
                ),
                json!({
                    "traffic_id": traffic_id,
                    "method": method,
                    "host": self.host_port,
                    "path": self.path,
                    "state": domain::TrafficState::Failed,
                    "reason": reason,
                }),
            );
        }
        Ok(traffic_id)
    }
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.record("no answer before the send was given up (timed out or stopped)");
        }
    }
}

/// How [`replay_following_redirects`] treats a 3xx response that carries a `Location` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedirectMode {
    /// Return the redirect response as-is.
    #[default]
    Never,
    /// Follow only while the next URL keeps the same origin: scheme, host and port.
    SameHost,
    /// Follow only while the next URL is in the workspace scope.
    InScope,
    /// Follow every redirect, up to the hop limit.
    Always,
}

/// Upper bound on redirects followed for one send, whatever the caller asks for.
pub const MAX_REDIRECT_HOPS: usize = 20;

/// Why a redirect chain ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedirectStop {
    /// The last response is not a redirect.
    Final,
    /// The last response is a redirect, and the mode is [`RedirectMode::Never`].
    NotFollowed,
    /// The next hop changes origin (scheme, host or port) under [`RedirectMode::SameHost`].
    CrossHost,
    /// The next hop is out of the workspace scope under [`RedirectMode::InScope`].
    OutOfScope,
    /// Following the next redirect would exceed the hop limit.
    HopLimit,
    /// The `Location` header is not a usable HTTP or HTTPS URL.
    InvalidLocation,
    /// A later hop failed; see [`RedirectChain::error`].
    Failed,
}

/// One request/response pair of a redirect chain. Every hop is recorded as its own traffic row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedirectHop {
    pub method: String,
    pub url: String,
    pub response: ReplayResponse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedirectChain {
    /// Hops in send order; never empty.
    pub hops: Vec<RedirectHop>,
    pub stop: RedirectStop,
    /// Error of the hop that failed when `stop` is [`RedirectStop::Failed`].
    pub error: Option<String>,
}

/// What the first request of [`replay_following_redirects`] puts on the wire.
#[derive(Debug, Clone, Copy)]
pub enum ReplayInput<'a> {
    /// Sent through [`replay_with_options`]: framing headers are computed from the body, and
    /// session rules and pipeline hooks apply.
    Framed(&'a ReplayRequest),
    /// `raw` is written unchanged to the origin of `url` over HTTP/1.x: request line (version
    /// included), header lines as typed (names, case, order, repeats, `Content-Length` and
    /// `Transfer-Encoding`) and body. Scope and DNS pinning still apply; session rules and
    /// pipeline hooks do not.
    Verbatim { url: &'a str, raw: &'a [u8] },
}

/// Send `input`, then follow redirects according to `mode`, following at most `max_hops`
/// redirects (clamped to [`MAX_REDIRECT_HOPS`]). Each redirect goes through
/// [`replay_with_options`], so scope policy, DNS pinning and traffic recording apply to every
/// hop. Cookies a response sets are sent on to the next hop when it stays on the same host,
/// unless `options.redirect_cookies` is off.
///
/// A failure on the first request is returned as an error; a failure on a later hop ends the
/// chain with [`RedirectStop::Failed`] so the hops already sent stay visible.
pub async fn replay_following_redirects(
    input: ReplayInput<'_>,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    options: ReplayOptions<'_>,
    mode: RedirectMode,
    max_hops: usize,
) -> Result<RedirectChain, ReplayError> {
    let rules = FollowRules {
        mode,
        max_hops,
        cookies: options.redirect_cookies,
    };
    let (current, response) = match input {
        ReplayInput::Framed(req) => (
            req.clone(),
            replay_with_options(req, policy, store, options.clone()).await?,
        ),
        ReplayInput::Verbatim { url, raw } => {
            crate::raw_http::send_verbatim(url, raw, policy, store, &options).await?
        }
    };
    Ok(follow_redirects_from(current, response, policy, store, options, rules).await)
}

/// The redirect chain that starts with `response` to `current`: each redirect `rules` allow is
/// sent through [`replay_with_options`]. A hop that fails ends the chain with
/// [`RedirectStop::Failed`].
pub(crate) async fn follow_redirects_from(
    mut current: ReplayRequest,
    mut response: ReplayResponse,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    options: ReplayOptions<'_>,
    rules: FollowRules,
) -> RedirectChain {
    let mut hops: Vec<RedirectHop> = Vec::new();
    // A hop's address and new cookies are the server's: only what the person wrote in the
    // headers and body of the first request is filled on the way.
    let written = WrittenHandles::of(&current.url, &current.headers, &current.body).without_url();
    loop {
        let step = next_hop(
            &current,
            response.status_code,
            &response.headers,
            rules,
            policy,
            hops.len() + 1,
        );
        hops.push(RedirectHop {
            method: current.method.clone(),
            url: current.url.clone(),
            response,
        });
        let next = match step {
            NextHop::Stop(stop) => {
                return RedirectChain {
                    hops,
                    stop,
                    error: None,
                };
            }
            NextHop::Follow(request) => request,
        };
        // By account a hop its login does not cover goes as it is.
        let mut hop_options = options.clone();
        if !crate::login::covers_hop(store, hop_options.login, &next.method, &next.url) {
            hop_options.login = LoginUse::Off;
        }
        match replay_written(&next, policy, store, hop_options, written.clone()).await {
            Ok(next_response) => {
                current = next;
                response = next_response;
            }
            Err(err) => {
                return RedirectChain {
                    hops,
                    stop: RedirectStop::Failed,
                    error: Some(err.to_string()),
                };
            }
        }
    }
}

/// How a chain follows redirects: the mode, at most `max_hops` redirects (clamped to
/// [`MAX_REDIRECT_HOPS`]), and whether cookies a response sets go on to a same-origin hop.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FollowRules {
    pub mode: RedirectMode,
    pub max_hops: usize,
    pub cookies: bool,
}

/// What comes after a response in a redirect chain.
#[derive(Debug)]
pub(crate) enum NextHop {
    Stop(RedirectStop),
    /// Send this request next.
    Follow(ReplayRequest),
}

/// The step after response `status` with `headers` to `current`, `hops` exchanges into the
/// chain (this one included). One rule set for every sender: the mode decides whether the
/// redirect is followed ([`RedirectMode::InScope`] checks the next URL against `policy`),
/// [`next_redirect_request`] builds the request with only portable headers across origins,
/// and cookies set here go on only to the same origin.
pub(crate) fn next_hop(
    current: &ReplayRequest,
    status: u16,
    headers: &HeaderList,
    rules: FollowRules,
    policy: &ScopePolicy,
    hops: usize,
) -> NextHop {
    let Some(location) = redirect_location(status, headers) else {
        return NextHop::Stop(RedirectStop::Final);
    };
    if rules.mode == RedirectMode::Never {
        return NextHop::Stop(RedirectStop::NotFollowed);
    }
    let Some((mut request, same_origin)) = next_redirect_request(current, status, location) else {
        return NextHop::Stop(RedirectStop::InvalidLocation);
    };
    if rules.mode == RedirectMode::SameHost && !same_origin {
        return NextHop::Stop(RedirectStop::CrossHost);
    }
    if rules.mode == RedirectMode::InScope
        && !matches!(
            policy.evaluate_url(&request.url, ActionRisk::Passive),
            PolicyDecision::Allow
        )
    {
        return NextHop::Stop(RedirectStop::OutOfScope);
    }
    if hops > rules.max_hops.min(MAX_REDIRECT_HOPS) {
        return NextHop::Stop(RedirectStop::HopLimit);
    }
    if same_origin && rules.cookies {
        let secure_ok = request.url.starts_with("https:");
        carry_set_cookies(&mut request.headers, headers, secure_ok);
    }
    NextHop::Follow(request)
}

/// Merge the `name=value` of every `Set-Cookie` in `response` into one `Cookie` header of
/// `headers`; a cookie set again replaces the earlier value, new names are appended. A
/// `Secure` cookie is carried only when `secure_ok` (the next hop is https).
fn carry_set_cookies(headers: &mut HeaderList, response: &HeaderList, secure_ok: bool) {
    let set: Vec<(&str, &str)> = response
        .get_all("set-cookie")
        .filter(|line| {
            secure_ok
                || !line
                    .split(';')
                    .skip(1)
                    .any(|attr| attr.trim().eq_ignore_ascii_case("secure"))
        })
        .filter_map(|line| line.split(';').next()?.split_once('='))
        .map(|(name, value)| (name.trim(), value.trim()))
        .filter(|(name, value)| {
            !name.is_empty() && !crate::session::names_a_secret(&format!("{name}={value}"))
        })
        .collect();
    if set.is_empty() {
        return;
    }
    let mut jar: Vec<(String, String)> = headers
        .get_all("cookie")
        .flat_map(|line| line.split(';'))
        .filter_map(|pair| pair.split_once('='))
        .map(|(name, value)| (name.trim().to_string(), value.trim().to_string()))
        .collect();
    for (name, value) in set {
        match jar.iter_mut().find(|(known, _)| known == name) {
            Some(slot) => value.clone_into(&mut slot.1),
            None => jar.push((name.to_string(), value.to_string())),
        }
    }
    // A role's handle stands for whole cookies and has no name of its own.
    let cookie = headers
        .get_all("cookie")
        .flat_map(|line| line.split(';'))
        .map(str::trim)
        .filter(|part| part.starts_with("{{vault:"))
        .map(ToString::to_string)
        .chain(jar.iter().map(|(name, value)| format!("{name}={value}")))
        .collect::<Vec<_>>()
        .join("; ");
    headers.set("Cookie", cookie);
}

fn redirect_location(status: u16, headers: &HeaderList) -> Option<&str> {
    if !is_redirect_status(status) {
        return None;
    }
    headers
        .get("location")
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

/// Whether `status` is a redirect a chain may follow (with a `Location`).
pub(crate) fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// Build the request for the next hop and report whether it keeps the origin (scheme, host
/// and port all the same).
/// `value` as a `host[:port]` with nothing else in it.
pub(crate) fn bare_authority(value: &str) -> Option<hyper::http::uri::Authority> {
    value
        .parse::<hyper::http::uri::Authority>()
        .ok()
        .filter(|_| !value.contains('@'))
}

/// Whether a `Host` value names `host` at `port`; a value without a port means that one.
pub(crate) fn names_host(value: &str, host: &str, port: u16) -> bool {
    bare_authority(value.trim()).is_some_and(|a| {
        a.port_u16().is_none_or(|named| named == port)
            && a.host()
                .trim_end_matches('.')
                .eq_ignore_ascii_case(host.trim_end_matches('.'))
    })
}

/// Whether a request with `headers`, sent to `host` at `port`, asked for that host and not for
/// another one the same server answers for. One without a `Host` header did.
#[must_use]
pub fn asks_for_host(headers: &HeaderList, host: &str, port: u16) -> bool {
    headers
        .get_all("host")
        .all(|value| names_host(value, host, port))
}

/// The sends of one run that were refused: how many, and why the first one was.
#[derive(Debug, Default)]
pub(crate) struct Refusals {
    count: AtomicUsize,
    first: OnceLock<String>,
}

impl Refusals {
    pub(crate) fn note(&self, reason: String) {
        self.count.fetch_add(1, Ordering::Relaxed);
        // The first reason stands for the run.
        let _ = self.first.set(reason);
    }

    pub(crate) fn warning(&self) -> Option<String> {
        self.first.get().map(|reason| {
            let count = self.count.load(Ordering::Relaxed);
            format!("{count} request(s) were not sent: {reason}")
        })
    }
}

/// `Url` encodes the braces of a handle in a path, and a resend of the recorded row has to see
/// them: `recorded` with each handle that `url` spells out in its path put back. Any other text
/// that reads as a handle once decoded is not one the request wrote, and stays encoded.
fn with_typed_handles(recorded: &str, url: &str) -> String {
    const OPEN: &str = "%7B%7B";
    const CLOSE: &str = "%7D%7D";
    let path = url.split(['?', '#']).next().unwrap_or_default();
    let typed: HashSet<&str> = ["{{vault:", "{{secret:"]
        .iter()
        .flat_map(|open| path.match_indices(open))
        .filter_map(|(at, _)| {
            let rest = &path[at + "{{".len()..];
            let name = &rest[..rest.find(['{', '}'])?];
            rest[name.len()..].starts_with("}}").then_some(name)
        })
        .collect();
    let mut out = String::with_capacity(recorded.len());
    let mut rest = recorded;
    while let Some(at) = rest.find(OPEN) {
        let inside = &rest[at + OPEN.len()..];
        let name = &inside[..inside.find("%7").unwrap_or(inside.len())];
        let after = &inside[name.len()..];
        if after.starts_with(CLOSE) && typed.contains(name) {
            out.push_str(&rest[..at]);
            out.push_str("{{");
            out.push_str(name);
            out.push_str("}}");
            rest = &after[CLOSE.len()..];
        } else {
            // One brace on, so that three in a row still open a handle.
            let (before, next) = rest.split_at(at + OPEN.len() / 2);
            out.push_str(before);
            rest = next;
        }
    }
    out.push_str(rest);
    out
}

/// 303, and 301/302 after POST, become a bodiless GET (HEAD stays HEAD); 307/308 resend as-is.
/// `Host` is dropped so it follows the new URL; on a hop to another origin (a scheme downgrade
/// or a port change too) only [`is_portable_header`]'s headers go along, so credentials of any
/// name stay with their origin;
/// `Content-Length` and `Transfer-Encoding` are recomputed (a verbatim first send may carry
/// them as typed).
fn next_redirect_request(
    current: &ReplayRequest,
    status: u16,
    location: &str,
) -> Option<(ReplayRequest, bool)> {
    let base = Url::parse(&current.url).ok()?;
    let next = base.join(location).ok()?;
    if !matches!(next.scheme(), "http" | "https") || next.host_str().is_none() {
        return None;
    }
    // `Url` lowercases hosts and fills in default ports, so equal origins compare equal.
    let same_origin = next.scheme() == base.scheme()
        && next.host_str() == base.host_str()
        && next.port_or_known_default() == base.port_or_known_default();
    let method = current.method.to_ascii_uppercase();
    let to_get =
        status == 303 && method != "HEAD" || matches!(status, 301 | 302) && method == "POST";
    let mut headers = current.headers.clone();
    headers.retain(|name, _| {
        let name = name.to_ascii_lowercase();
        let framing = matches!(name.as_str(), "content-length" | "transfer-encoding");
        name != "host"
            && !framing
            && !(to_get && name == "content-type")
            && (same_origin || is_portable_header(&name))
    });
    // A body typed in chunks goes on as the plain bytes, under the hop's own framing.
    let chunked = current
        .headers
        .get_joined("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let body = if to_get {
        Vec::new()
    } else if chunked {
        crate::encoding::decode_chunked_body(&current.body, current.body.len())
            .unwrap_or_else(|_| current.body.clone())
    } else {
        current.body.clone()
    };
    let mut next_url = next;
    next_url.set_fragment(None);
    // The server wrote this address: it may not name a login password. A vault handle in it is
    // refused where it would be filled, as one the request did not write.
    if next_url.as_str().contains("{{secret:") {
        return None;
    }
    Some((
        ReplayRequest {
            method: if to_get {
                "GET".to_string()
            } else {
                current.method.clone()
            },
            url: next_url.to_string(),
            headers,
            body,
        },
        same_origin,
    ))
}

/// The headers a hop to another origin keeps: what a browser sends again there, plus what
/// keeps it the same request (its body's type, encoding and language). Every other header,
/// a custom one too, may hold a credential and stays with its origin.
fn is_portable_header(lower: &str) -> bool {
    matches!(
        lower,
        "accept"
            | "accept-encoding"
            | "accept-language"
            | "cache-control"
            | "content-encoding"
            | "content-language"
            | "content-type"
            | "dnt"
            | "pragma"
            | "upgrade-insecure-requests"
            | "user-agent"
    )
}

/// Replay a previously captured exchange from `WorkspaceStore` with optional header overrides.
pub async fn replay_traffic_by_id(
    traffic_id: i64,
    override_headers: &HeaderList,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: Option<&EventBus>,
) -> Result<ReplayResponse, ReplayError> {
    let rec = store
        .get_traffic_by_id(traffic_id)
        .map_err(|e| ReplayError::Store(e.to_string()))?
        .ok_or_else(|| ReplayError::Store(format!("traffic_id {traffic_id} not found")))?;

    let scheme = if rec.host.ends_with(":443") {
        "https"
    } else {
        "http"
    };
    let mut headers = HeaderList::from_json(&rec.request_headers_json).unwrap_or_default();
    for (k, v) in override_headers.iter() {
        headers.set(k, v);
    }
    // A recorded body that cannot be read fails the replay: sending it empty would be
    // another request than the one recorded.
    let body = match rec.request_blob_hash.as_deref() {
        None => Vec::new(),
        Some(hash) => blobs
            .ok_or_else(|| {
                ReplayError::Store(format!(
                    "traffic_id {traffic_id} has a request body, but no blob store was given to read it"
                ))
            })?
            .get(hash)
            .map_err(|e| {
                ReplayError::Store(format!(
                    "the request body of traffic_id {traffic_id} could not be read: {e}"
                ))
            })?,
    };

    let req = ReplayRequest {
        method: rec.method,
        url: format!("{scheme}://{}{}", rec.host, rec.path),
        headers,
        body,
    };
    replay_request(&req, policy, store, blobs, bus).await
}

pub(crate) fn token_jaccard_similarity(a: &str, b: &str) -> f64 {
    if a == b {
        return 1.0;
    }
    let set_a: std::collections::BTreeSet<&str> = a
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    let set_b: std::collections::BTreeSet<&str> = b
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    if set_a.is_empty() && set_b.is_empty() {
        return 1.0;
    }
    let inter = set_a.intersection(&set_b).count();
    let union = set_a.union(&set_b).count();
    if union == 0 {
        0.0
    } else {
        (inter as f64) / (union as f64)
    }
}

#[cfg(test)]
mod redirect_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Local server: `/same` → `/middle` → `http://127.0.0.1:<port>/final`; `/cross` →
    /// `http://localhost:<port>/final`; `/loop/<n>` → `/loop/<n+1>` forever; `/final` → 200.
    async fn start_redirect_server() -> std::io::Result<std::net::SocketAddr> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let port = addr.port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                    if path == "/echo" {
                        let cookie = req
                            .lines()
                            .find_map(|l| {
                                l.split_once(':')
                                    .filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
                                    .map(|(_, v)| v.trim())
                            })
                            .unwrap_or("")
                            .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{cookie}",
                            cookie.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        return;
                    }
                    if path == "/echo-auth" {
                        let header = |name: &str| {
                            req.lines()
                                .find_map(|l| {
                                    l.split_once(':')
                                        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
                                        .map(|(_, v)| v.trim())
                                })
                                .unwrap_or("")
                                .to_string()
                        };
                        let body = format!("{}|{}", header("cookie"), header("authorization"));
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        return;
                    }
                    if path == "/login" {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 302 Found\r\nLocation: /echo\r\nSet-Cookie: sid=abc; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        return;
                    }
                    let location = match path.as_str() {
                        "/same" => Some("/middle".to_string()),
                        "/middle" => Some(format!("http://127.0.0.1:{port}/final")),
                        "/cross" => Some(format!("http://localhost:{port}/final")),
                        p if p.starts_with("/hop/") => Some(p["/hop/".len()..].to_string()),
                        p if p.starts_with("/loop/") => {
                            let n: u32 = p["/loop/".len()..].parse().unwrap_or(0);
                            Some(format!("/loop/{}", n + 1))
                        }
                        _ => None,
                    };
                    let resp = match location {
                        Some(loc) => format!(
                            "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        ),
                        None => {
                            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone"
                                .to_string()
                        }
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        Ok(addr)
    }

    async fn send(
        addr: std::net::SocketAddr,
        path: &str,
        mode: RedirectMode,
        max_hops: usize,
    ) -> Result<(RedirectChain, WorkspaceStore), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(
            vec![addr.to_string(), format!("localhost:{}", addr.port())],
            vec![],
            true,
        );
        let req = ReplayRequest {
            method: "GET".to_string(),
            url: format!("http://{addr}{path}"),
            headers: HeaderList::new(),
            body: Vec::new(),
        };
        let chain = replay_following_redirects(
            ReplayInput::Framed(&req),
            &policy,
            &store,
            ReplayOptions::default(),
            mode,
            max_hops,
        )
        .await?;
        Ok((chain, store))
    }

    fn statuses(chain: &RedirectChain) -> Vec<u16> {
        chain.hops.iter().map(|h| h.response.status_code).collect()
    }

    #[test]
    fn only_a_handle_spelt_out_in_the_path_is_put_back() {
        for (typed, recorded) in [
            ("/{{vault:a}}{{secret:b}}/", "/{{vault:a}}{{secret:b}}/"),
            ("/{{{vault:a}}}", "/%7B{{vault:a}}%7D"),
            (
                "/{{vault:a}}/%7B%7Bvault:b%7D%7D",
                "/{{vault:a}}/%7B%7Bvault:b%7D%7D",
            ),
            ("/{%7Bvault:b}}/%7Bx", "/%7B%7Bvault:b%7D%7D/%7Bx"),
            ("/{{name}}/{{vault:a", "/%7B%7Bname%7D%7D/%7B%7Bvault:a"),
        ] {
            let url = format!("http://a.test{typed}");
            let sent = Url::parse(&url).map(|u| u.path().to_string());
            assert_eq!(
                sent.map(|path| with_typed_handles(&path, &url)).as_deref(),
                Ok(recorded)
            );
        }
        // Each opening is looked at once, whatever follows it.
        let hostile = format!("/{}}}}}", "{{secret:".repeat(400_000));
        let encoded = hostile.replace('{', "%7B").replace('}', "%7D");
        let started = Instant::now();
        assert_eq!(
            with_typed_handles(&encoded, &hostile).len(),
            encoded.len() - 8
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_redirect_and_its_cookies_name_no_secret() {
        let current = ReplayRequest {
            method: "GET".to_string(),
            url: "http://app.test/a".to_string(),
            headers: [("Cookie", "own=1")].into_iter().collect(),
            body: Vec::new(),
        };
        assert!(next_redirect_request(&current, 302, "/b?k={{secret:password}}").is_none());
        let answer: HeaderList = [
            ("Set-Cookie", "a={{vault:prod/api/key}}"),
            ("Set-Cookie", "b=2"),
        ]
        .into_iter()
        .collect();
        let mut headers = current.headers.clone();
        carry_set_cookies(&mut headers, &answer, true);
        assert_eq!(headers.get("cookie"), Some("own=1; b=2"));
    }

    #[tokio::test]
    async fn never_returns_the_redirect() -> Result<(), Box<dyn std::error::Error>> {
        let addr = start_redirect_server().await?;
        let (chain, _) = send(addr, "/same", RedirectMode::Never, 10).await?;
        assert_eq!(statuses(&chain), vec![302]);
        assert_eq!(chain.stop, RedirectStop::NotFollowed);
        Ok(())
    }

    #[tokio::test]
    async fn same_host_follows_on_host_and_stops_cross_host()
    -> Result<(), Box<dyn std::error::Error>> {
        let addr = start_redirect_server().await?;
        let (chain, store) = send(addr, "/same", RedirectMode::SameHost, 10).await?;
        assert_eq!(statuses(&chain), vec![302, 302, 200]);
        assert_eq!(chain.stop, RedirectStop::Final);
        assert_eq!(chain.hops[2].url, format!("http://{addr}/final"));
        assert_eq!(chain.hops[2].response.body_utf8, "done");
        for id in chain.hops.iter().map(|h| h.response.traffic_id) {
            assert!(store.get_traffic_by_id(id)?.is_some(), "hop {id} recorded");
        }

        let (chain, _) = send(addr, "/cross", RedirectMode::SameHost, 10).await?;
        assert_eq!(statuses(&chain), vec![302]);
        assert_eq!(chain.stop, RedirectStop::CrossHost);
        Ok(())
    }

    #[tokio::test]
    async fn always_follows_cross_host_and_enforces_hop_limit()
    -> Result<(), Box<dyn std::error::Error>> {
        let addr = start_redirect_server().await?;
        let (chain, _) = send(addr, "/cross", RedirectMode::Always, 10).await?;
        assert_eq!(statuses(&chain), vec![302, 200]);
        assert_eq!(chain.stop, RedirectStop::Final);
        assert_eq!(
            chain.hops[1].url,
            format!("http://localhost:{}/final", addr.port())
        );

        let (chain, _) = send(addr, "/loop/0", RedirectMode::Always, 3).await?;
        assert_eq!(
            chain.hops.len(),
            4,
            "first request plus three followed redirects"
        );
        assert_eq!(chain.stop, RedirectStop::HopLimit);
        assert!(chain.hops[3].url.ends_with("/loop/3"));
        Ok(())
    }

    #[tokio::test]
    async fn in_scope_follows_inside_the_scope_and_stops_at_its_edge()
    -> Result<(), Box<dyn std::error::Error>> {
        let addr = start_redirect_server().await?;
        let store = WorkspaceStore::open_in_memory()?;
        // Only 127.0.0.1 is in scope: `/cross` sends the next hop to `localhost`.
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let follow = |path: &str| ReplayRequest {
            method: "GET".to_string(),
            url: format!("http://{addr}{path}"),
            headers: HeaderList::new(),
            body: Vec::new(),
        };
        for (path, want, stop) in [
            ("/same", vec![302, 302, 200], RedirectStop::Final),
            ("/cross", vec![302], RedirectStop::OutOfScope),
        ] {
            let req = follow(path);
            let chain = replay_following_redirects(
                ReplayInput::Framed(&req),
                &policy,
                &store,
                ReplayOptions::default(),
                RedirectMode::InScope,
                10,
            )
            .await?;
            assert_eq!(statuses(&chain), want, "{path}");
            assert_eq!(chain.stop, stop, "{path}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn redirect_cookies_are_carried_only_when_asked() -> Result<(), Box<dyn std::error::Error>>
    {
        let addr = start_redirect_server().await?;
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let req = ReplayRequest {
            method: "GET".to_string(),
            url: format!("http://{addr}/login"),
            headers: HeaderList::new(),
            body: Vec::new(),
        };
        for (carry, want) in [(true, "sid=abc"), (false, "")] {
            let chain = replay_following_redirects(
                ReplayInput::Framed(&req),
                &policy,
                &store,
                ReplayOptions {
                    redirect_cookies: carry,
                    ..ReplayOptions::default()
                },
                RedirectMode::SameHost,
                10,
            )
            .await?;
            assert_eq!(statuses(&chain), vec![302, 200]);
            assert_eq!(chain.hops[1].response.body_utf8, want, "carry {carry}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn credentials_cross_only_to_the_same_origin_in_every_mode()
    -> Result<(), Box<dyn std::error::Error>> {
        let a = start_redirect_server().await?;
        let b = start_redirect_server().await?;
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(
            vec![
                a.to_string(),
                b.to_string(),
                format!("localhost:{}", a.port()),
            ],
            vec![],
            true,
        );
        let same = format!("http://{a}/echo-auth");
        let port = format!("http://{b}/echo-auth");
        let host = format!("http://localhost:{}/echo-auth", a.port());
        for mode in [
            RedirectMode::SameHost,
            RedirectMode::InScope,
            RedirectMode::Always,
        ] {
            for (target, kept) in [(&same, true), (&port, false), (&host, false)] {
                let req = ReplayRequest {
                    method: "GET".to_string(),
                    url: format!("http://{a}/hop/{target}"),
                    headers: [("Cookie", "s=1"), ("Authorization", "Bearer t")]
                        .into_iter()
                        .collect(),
                    body: Vec::new(),
                };
                let chain = replay_following_redirects(
                    ReplayInput::Framed(&req),
                    &policy,
                    &store,
                    ReplayOptions::default(),
                    mode,
                    10,
                )
                .await?;
                if !kept && mode == RedirectMode::SameHost {
                    assert_eq!(chain.stop, RedirectStop::CrossHost, "{mode:?} {target}");
                    continue;
                }
                assert_eq!(statuses(&chain), vec![302, 200], "{mode:?} {target}");
                let want = if kept { "s=1|Bearer t" } else { "|" };
                assert_eq!(chain.hops[1].response.body_utf8, want, "{mode:?} {target}");
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn replaying_a_row_whose_body_cannot_be_read_fails_and_sends_nothing()
    -> Result<(), Box<dyn std::error::Error>> {
        let addr = start_redirect_server().await?;
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let id = store.record_traffic(&domain::TrafficRecord {
            request_body_missing: false,
            id: 0,
            timestamp_ms: 0,
            method: "POST".into(),
            host: addr.to_string(),
            path: "/echo".into(),
            status_code: 200,
            request_blob_hash: Some("0".repeat(64)),
            response_blob_hash: None,
            request_headers_json: "[]".into(),
            response_headers_json: "[]".into(),
            scheme: Default::default(),
            tool: Default::default(),
            http_version: String::new(),
            state: Default::default(),
            state_reason: String::new(),
        })?;
        let dir = tempfile::tempdir()?;
        let blobs = BlobStore::open(dir.path())?;
        for given in [None, Some(&blobs)] {
            let err = replay_traffic_by_id(id, &HeaderList::new(), &policy, &store, given, None)
                .await
                .err()
                .ok_or("the replay must fail")?;
            assert!(matches!(err, ReplayError::Store(_)), "{err}");
        }
        assert!(
            store.get_traffic_by_id(id + 1)?.is_none(),
            "nothing was sent or recorded"
        );
        Ok(())
    }

    #[test]
    fn a_downgrade_or_port_change_is_another_origin() -> Result<(), Box<dyn std::error::Error>> {
        let req = ReplayRequest {
            method: "GET".to_string(),
            url: "https://a.test/start".to_string(),
            headers: [
                ("Authorization", "Bearer t"),
                ("X-Api-Key", "k"),
                ("Cookie2", "c"),
                ("Private-Token", "p"),
                ("X-Amz-Security-Token", "a"),
                ("X-Vault-Token", "v"),
                ("X-Anything-Custom", "secret"),
                ("Accept", "*/*"),
            ]
            .into_iter()
            .collect(),
            body: Vec::new(),
        };
        for location in [
            "http://a.test/x",
            "https://a.test:8443/x",
            "https://b.test/x",
        ] {
            let (next, same) =
                next_redirect_request(&req, 302, location).ok_or("expected a next request")?;
            assert!(!same, "{location}");
            assert_eq!(next.headers.len(), 1, "{location}: only Accept is left");
        }
        let (next, same) = next_redirect_request(&req, 302, "https://A.test:443/y")
            .ok_or("expected a next request")?;
        assert!(same);
        assert_eq!(next.headers.len(), 8, "the same origin keeps every header");
        Ok(())
    }

    #[test]
    fn secure_cookies_are_carried_only_to_https() {
        let response: HeaderList = [
            ("Set-Cookie", "sid=1; Path=/; Secure; HttpOnly"),
            ("Set-Cookie", "theme=dark"),
        ]
        .into_iter()
        .collect();
        let mut plain = HeaderList::new();
        carry_set_cookies(&mut plain, &response, false);
        assert_eq!(plain.get("cookie"), Some("theme=dark"));
        let mut tls = HeaderList::new();
        carry_set_cookies(&mut tls, &response, true);
        assert_eq!(tls.get("cookie"), Some("sid=1; theme=dark"));
    }

    #[test]
    fn post_redirect_becomes_bodiless_get_and_drops_cross_host_credentials()
    -> Result<(), Box<dyn std::error::Error>> {
        let req = ReplayRequest {
            method: "POST".to_string(),
            url: "http://a.test/login".to_string(),
            headers: [
                ("Host", "a.test"),
                ("Content-Type", "text/plain"),
                ("Cookie", "s=1"),
            ]
            .into_iter()
            .collect(),
            body: b"x=1".to_vec(),
        };
        let (next, same_host) = next_redirect_request(&req, 302, "http://b.test/home#top")
            .ok_or("expected a next request")?;
        assert!(!same_host);
        assert_eq!(next.method, "GET");
        assert_eq!(next.url, "http://b.test/home");
        assert!(next.body.is_empty());
        assert!(next.headers.is_empty());

        let (next, same_host) =
            next_redirect_request(&req, 307, "/again").ok_or("expected a next request")?;
        assert!(same_host);
        assert_eq!(next.method, "POST");
        assert_eq!(next.body, b"x=1");
        assert_eq!(
            next.headers.len(),
            2,
            "keeps Content-Type and Cookie, drops Host"
        );
        assert!(next_redirect_request(&req, 302, "ftp://a.test/x").is_none());
        Ok(())
    }
}

#[cfg(test)]
mod connection_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Every request a [`kept_server`] read: connection number and path.
    type Seen = Arc<Mutex<Vec<(usize, String)>>>;

    struct Server {
        addr: std::net::SocketAddr,
        accepted: Arc<AtomicUsize>,
        /// Connections the client closed.
        client_closed: Arc<AtomicUsize>,
        seen: Seen,
    }

    impl Server {
        fn sends(&self, path: &str) -> usize {
            self.seen
                .lock()
                .map(|s| s.iter().filter(|(_, p)| p == path).count())
                .unwrap_or(0)
        }
    }

    /// Keeps connections open and answers `<connection number>:<path>`, reading any
    /// `Content-Length` body. `/close` answers with `Connection: close`; after `/then-drop`
    /// the connection's next request is read and the connection closed unanswered; after
    /// `/then-partial` it gets half a status line before the close; `/then-idle-close` is
    /// answered and the connection closed 50 ms later, as a server's idle timeout would.
    async fn kept_server() -> std::io::Result<Server> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let server = Server {
            addr: listener.local_addr()?,
            accepted: Arc::default(),
            client_closed: Arc::default(),
            seen: Arc::default(),
        };
        let (count, closed, log) = (
            Arc::clone(&server.accepted),
            Arc::clone(&server.client_closed),
            Arc::clone(&server.seen),
        );
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let n = count.fetch_add(1, Ordering::SeqCst) + 1;
                let (log, closed) = (Arc::clone(&log), Arc::clone(&closed));
                tokio::spawn(async move {
                    let mut pending = Vec::new();
                    let mut buf = [0_u8; 4096];
                    let mut next: Option<String> = None;
                    loop {
                        let read = match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => {
                                closed.fetch_add(1, Ordering::SeqCst);
                                return;
                            }
                            Ok(read) => read,
                        };
                        pending.extend_from_slice(&buf[..read]);
                        while let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&pending[..end]).to_string();
                            let body_len: usize = head
                                .lines()
                                .find_map(|l| {
                                    l.split_once(':')
                                        .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                                        .and_then(|(_, v)| v.trim().parse().ok())
                                })
                                .unwrap_or(0);
                            if pending.len() < end + 4 + body_len {
                                break;
                            }
                            pending.drain(..end + 4 + body_len);
                            let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                            if let Ok(mut log) = log.lock() {
                                log.push((n, path.clone()));
                            }
                            match next.take().as_deref() {
                                Some("/then-drop") => return,
                                Some("/then-partial") => {
                                    let _ = sock.write_all(b"HTTP/1.1 20").await;
                                    return;
                                }
                                _ => {}
                            }
                            let body = format!("{n}:{path}");
                            let close = path == "/close";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\n{}Content-Length: {}\r\n\r\n{body}",
                                if close { "Connection: close\r\n" } else { "" },
                                body.len()
                            );
                            if sock.write_all(resp.as_bytes()).await.is_err() || close {
                                return;
                            }
                            if path == "/then-idle-close" {
                                tokio::time::sleep(Duration::from_millis(50)).await;
                                return;
                            }
                            next = Some(path);
                        }
                    }
                });
            }
        });
        Ok(server)
    }

    fn request(method: &str, url: String) -> ReplayRequest {
        ReplayRequest {
            method: method.to_string(),
            url,
            headers: HeaderList::new(),
            body: if method == "POST" {
                b"amount=100".to_vec()
            } else {
                Vec::new()
            },
        }
    }

    async fn send_as(
        slot: &ConnectionSlot,
        policy: &ScopePolicy,
        store: &WorkspaceStore,
        method: &str,
        url: String,
    ) -> Result<ReplayResponse, ReplayError> {
        let options = ReplayOptions {
            connection: Some(slot),
            ..ReplayOptions::default()
        };
        replay_with_options(&request(method, url), policy, store, options).await
    }

    async fn send_on(
        slot: &ConnectionSlot,
        policy: &ScopePolicy,
        store: &WorkspaceStore,
        url: String,
    ) -> Result<ReplayResponse, ReplayError> {
        send_as(slot, policy, store, "GET", url).await
    }

    fn setup(
        addr: std::net::SocketAddr,
    ) -> Result<(ConnectionSlot, ScopePolicy, WorkspaceStore), Box<dyn std::error::Error>> {
        let policy = ScopePolicy::new(
            vec![addr.to_string(), format!("localhost:{}", addr.port())],
            vec![],
            true,
        );
        Ok((
            ConnectionSlot::default(),
            policy,
            WorkspaceStore::open_in_memory()?,
        ))
    }

    #[tokio::test]
    async fn two_sends_share_one_connection() -> Result<(), Box<dyn std::error::Error>> {
        let server = kept_server().await?;
        let addr = server.addr;
        let (slot, policy, store) = setup(addr)?;
        let first = send_on(&slot, &policy, &store, format!("http://{addr}/a")).await?;
        let second = send_on(&slot, &policy, &store, format!("http://{addr}/b")).await?;
        assert_eq!(
            (first.body_utf8.as_str(), first.connection_reused),
            ("1:/a", false)
        );
        assert_eq!(
            (second.body_utf8.as_str(), second.connection_reused),
            ("1:/b", true)
        );
        assert_eq!(server.accepted.load(Ordering::SeqCst), 1);

        // Without a slot every send opens its own connection, as before.
        let plain = replay_with_options(
            &request("GET", format!("http://{addr}/c")),
            &policy,
            &store,
            ReplayOptions::default(),
        )
        .await?;
        assert!(!plain.connection_reused);
        assert_eq!(server.accepted.load(Ordering::SeqCst), 2);
        Ok(())
    }

    #[tokio::test]
    async fn connection_close_idle_limit_and_another_host_open_a_new_connection()
    -> Result<(), Box<dyn std::error::Error>> {
        let server = kept_server().await?;
        let addr = server.addr;
        let (slot, policy, store) = setup(addr)?;
        send_on(&slot, &policy, &store, format!("http://{addr}/close")).await?;
        let after_close = send_on(&slot, &policy, &store, format!("http://{addr}/b")).await?;
        assert_eq!(after_close.body_utf8, "2:/b");
        assert!(!after_close.connection_reused);
        let kept = send_on(&slot, &policy, &store, format!("http://{addr}/b2")).await?;
        assert_eq!(kept.body_utf8, "2:/b2");
        assert!(kept.connection_reused);

        if let Some(kept) = lock_slot(&slot.state).kept.as_mut() {
            kept.idle_since = Instant::now()
                .checked_sub(KEPT_CONNECTION_IDLE_LIMIT)
                .ok_or("clock too early")?;
        }
        let after_idle = send_on(&slot, &policy, &store, format!("http://{addr}/c")).await?;
        assert_eq!(after_idle.body_utf8, "3:/c");

        let other_host = format!("http://localhost:{}/d", addr.port());
        let elsewhere = send_on(&slot, &policy, &store, other_host).await?;
        assert_eq!(elsewhere.body_utf8, "4:/d");
        assert!(!elsewhere.connection_reused);
        assert_eq!(server.accepted.load(Ordering::SeqCst), 4);
        Ok(())
    }

    #[tokio::test]
    async fn the_idle_timer_closes_a_kept_connection_and_spares_a_reused_one()
    -> Result<(), Box<dyn std::error::Error>> {
        let server = kept_server().await?;
        let addr = server.addr;
        let (_, policy, store) = setup(addr)?;
        let slot = ConnectionSlot::with_idle_limit(Duration::from_millis(200));
        send_on(&slot, &policy, &store, format!("http://{addr}/a")).await?;
        tokio::time::sleep(Duration::from_millis(120)).await;
        // Taken and kept again: the first timer must not close it.
        let again = send_on(&slot, &policy, &store, format!("http://{addr}/b")).await?;
        assert!(again.connection_reused);
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(server.client_closed.load(Ordering::SeqCst), 0);
        assert!(lock_slot(&slot.state).kept.is_some());

        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(lock_slot(&slot.state).kept.is_none());
        assert_eq!(
            server.client_closed.load(Ordering::SeqCst),
            1,
            "the server sees the close without another send"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_request_the_server_read_and_dropped_is_sent_once_and_fails()
    -> Result<(), Box<dyn std::error::Error>> {
        for method in ["GET", "POST"] {
            let server = kept_server().await?;
            let addr = server.addr;
            let (slot, policy, store) = setup(addr)?;
            send_on(&slot, &policy, &store, format!("http://{addr}/then-drop")).await?;
            let dropped = send_as(&slot, &policy, &store, method, format!("http://{addr}/x")).await;
            assert!(
                matches!(dropped, Err(ReplayError::Transport(_))),
                "{method}: {dropped:?}"
            );
            assert_eq!(server.sends("/x"), 1, "{method}: never sent twice");
            assert_eq!(server.accepted.load(Ordering::SeqCst), 1, "{method}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_connection_found_closed_before_the_write_is_replaced()
    -> Result<(), Box<dyn std::error::Error>> {
        let server = kept_server().await?;
        let addr = server.addr;
        let (slot, policy, store) = setup(addr)?;
        send_on(
            &slot,
            &policy,
            &store,
            format!("http://{addr}/then-idle-close"),
        )
        .await?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let sent = send_as(&slot, &policy, &store, "POST", format!("http://{addr}/x")).await?;
        assert_eq!(sent.body_utf8, "2:/x");
        assert!(!sent.connection_reused);
        assert_eq!(server.sends("/x"), 1);
        Ok(())
    }

    #[tokio::test]
    async fn a_started_response_is_not_retried() -> Result<(), Box<dyn std::error::Error>> {
        let server = kept_server().await?;
        let addr = server.addr;
        let (slot, policy, store) = setup(addr)?;
        send_on(
            &slot,
            &policy,
            &store,
            format!("http://{addr}/then-partial"),
        )
        .await?;
        let failed = send_on(&slot, &policy, &store, format!("http://{addr}/y")).await;
        assert!(
            matches!(failed, Err(ReplayError::Transport(_))),
            "{failed:?}"
        );
        assert_eq!(
            server.accepted.load(Ordering::SeqCst),
            1,
            "no new connection"
        );
        assert_eq!(server.sends("/y"), 1);
        Ok(())
    }

    #[tokio::test]
    async fn the_scope_refuses_before_a_kept_connection_is_used()
    -> Result<(), Box<dyn std::error::Error>> {
        let server = kept_server().await?;
        let addr = server.addr;
        let (slot, _, store) = setup(addr)?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true)
            .with_deny_paths(vec!["/admin".to_string()]);
        send_on(&slot, &policy, &store, format!("http://{addr}/a")).await?;
        let denied = send_on(&slot, &policy, &store, format!("http://{addr}/admin")).await;
        assert!(
            matches!(denied, Err(ReplayError::PolicyDenied(_))),
            "{denied:?}"
        );
        let after = send_on(&slot, &policy, &store, format!("http://{addr}/b")).await?;
        assert!(after.connection_reused);
        assert_eq!(server.accepted.load(Ordering::SeqCst), 1);
        assert_eq!(server.sends("/admin"), 0);
        Ok(())
    }
}

#[cfg(test)]
mod host_tests {
    use super::names_host;

    #[test]
    fn a_spelled_out_default_port_is_the_same_host() {
        assert!(names_host("a.test:443", "a.test", 443));
        assert!(names_host("A.test.", "a.test", 443));
        assert!(!names_host("a.test:9200", "a.test", 443));
    }
}
