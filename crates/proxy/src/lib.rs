//! Built-in local MITM HTTP/HTTPS recording proxy enforcing `penta-policy`, compiled
//! match/rewrite rules, interactive breakpoints, request replay, WebSocket frame capture,
//! and evidence storage into `penta-core` SQLite + FTS5 + BLAKE3 blobs.

pub mod abuse_control;
pub mod active;
pub mod ai_probe;
pub mod alerts;
mod answer;
pub mod api_audit;
pub mod api_import;
pub mod api_map;
pub mod api_scan;
mod as_received;
mod asked_host;
pub mod audit_config;
pub mod authz;
pub mod browser;
pub mod ca;
mod ca_store;
mod client_key;
mod xml;
pub use alerts::{dispatch_alert_channel, dispatch_matching_alerts};
pub use ca_store::{NoSharedCa, shared_ca_dir};
pub mod codegen;
pub mod comparer;
pub mod crawler;
pub mod credential_names;
pub mod crypto_audit;
pub mod decoder;
pub mod decoder_crypto;
pub mod desync;
pub mod dial;
pub mod discovery;
pub mod egress;
pub mod encoding;
pub mod enrich;
mod graphql_doc;
pub mod group_send;
mod in_flight;
pub mod intercept;
pub mod intruder;
mod intruder_rank;
pub mod issue_defs;
pub mod js_report;
pub mod jwt_attack;
pub mod linkfinder;
mod listener_task;
mod login;
mod mcp_servers;
pub mod model_view;
mod next_data;
pub mod oast;
mod oast_answer;
pub mod oast_dns;
mod oast_hit;
pub mod oast_server;
pub mod oast_smtp;
pub mod param_miner;
pub mod passive;
pub mod payloads;
pub mod phone;
mod pool;
pub mod privacy_audit;
pub mod race;
mod race_h2;
mod raw_http;
pub mod reach;
pub mod recorded;
mod relay;
pub mod replay;
pub mod rewrite;
pub mod routing;
pub mod sca;
pub mod scan_report;
mod secret_file;
pub mod sequencer;
pub mod session;
pub mod session_rules;
pub mod show;
pub mod socks5;
mod sql_error;
pub mod suite;
pub mod tags;
pub mod templates;
pub mod tls_assess;
pub mod tls_profile;
mod tls_refusals;
pub mod traffic_schema;
pub mod upstream;
mod upstream_tls;
pub mod viewers;
pub mod websocket;
pub mod wordlists;
mod ws_deflate;
pub mod ws_workbench;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use domain::blobs::MAX_BODY_BYTES as MAX_ACCEPTED_BODY_BYTES;
use domain::{
    Actor, BlobStore, CUT_BODY_REASON, EventBus, EventKind, HeaderList, TrafficRecord,
    TrafficScheme, TrafficState, TrafficTool, WorkspaceStore,
};
use http_body_util::{BodyExt, Either};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri, Version};
use hyper_util::rt::{TokioExecutor, TokioIo};
use policy::{ActionRisk, DnsPinError, PinnedResolver, PolicyDecision, ScopePolicy};
use protect::{AgentVaultBroker, AgentVaultError, WrittenHandles};
use serde_json::json;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use relay::{ProxyBody, full};

use crate::as_received::AsReceived;
use crate::asked_host::AskedHosts;
use crate::in_flight::{ExchangeStart, InFlightSlot};
use crate::listener_task::{STOPPED, Stopped};

pub use abuse_control::{
    ACE_RECEIPT_DOMAIN, AceConfig, AceError, AceProbeObservation, AceReport, AceScenarioKind,
    MAX_ACE_BLOCK_MARKERS, MAX_ACE_BLOCK_STATUSES, MAX_ACE_DELAY_MS, MAX_ACE_MARKER_LEN,
    MAX_ACE_REQUESTS, MAX_ACE_RESPONSE_SCAN_BYTES, compute_ace_verification_receipt,
    default_ace_block_body_markers, default_ace_block_statuses, redact_ace_target_url,
    run_abuse_control_test, run_abuse_control_test_with_pacer,
};
pub use answer::{AnswerBody, MAX_RULE_BODY_BYTES};
pub use api_audit::{
    API4_ARRAY_ITEM_THRESHOLD, API4_LARGE_RESPONSE_BYTES, ApiAuditError, ApiAuditFinding,
    ApiAuditSeverity, ApiExchange, ApiProbeConfig, ApiProbeReport, DEFAULT_API_PROBE_TIMEOUT_MS,
    DEFAULT_GRAPHQL_MAX_ALIASES, DEFAULT_GRAPHQL_MAX_BATCH_SIZE, DEFAULT_GRAPHQL_MAX_DEPTH,
    DEFAULT_GRAPHQL_MAX_DOCUMENT_BYTES, DEFAULT_GRAPHQL_MAX_TOKENS, GraphQlAnalysis,
    GraphQlAuditLimits, MAX_API_AUDIT_BODY_BYTES, MAX_API_JSON_DEPTH, MAX_API_JSON_NODES,
    MAX_API_PROBE_RESPONSE_BYTES, MAX_API_PROBE_TIMEOUT_MS, MIN_API_PROBE_TIMEOUT_MS,
    OwaspApiCategory, UNTRUSTED_CORS_PROBE_ORIGIN, analyze_api_exchange_passive,
    analyze_graphql_document, run_api_active_probes, run_api_active_probes_with_resolver,
};
pub use api_import::{
    ApiImportResult, ImportNote, ImportedApiEndpoint, MAX_SPEC_BYTES, defuse_handles,
    import_api_schema, out_of_scope, read_api_file, shown_url,
};
pub use audit_config::{
    AuditConfigError, AuditExecutionConfig, AuditRoute, AuditStrategy,
    FrequentInsertionPointTracker, MAX_AUDIT_CONSECUTIVE_TIMEOUTS_PER_HOST,
    MAX_AUDIT_FREQUENT_PARAM_OCCURRENCES, MAX_AUDIT_INSERTION_POINTS_PER_REQUEST,
    MAX_AUDIT_PAYLOADS_PER_POINT, MAX_AUTH_MACRO_STEPS, MAX_TRACKED_KEYS, PayloadRelocationRule,
    PayloadRelocationTarget, RelocatableRequest, TokenExtractor, action_risk_for_method,
    apply_payload_relocation, is_forbidden_hop_by_hop_header, validate_custom_header_name,
};
pub use ca::{
    CA_CERT_FILE, CA_DOWNLOAD_HOST, CaCertFormat, CaDownload, CaError, ClientCertError,
    ClientCertPassphrase, ClientIdentity, MAX_CLIENT_CERT_CHAIN_LEN, MAX_CLIENT_CERT_INPUT_BYTES,
    PrivateKeyFormat, WorkspaceCa,
};
pub use codegen::{SnippetLang, generate_request_snippet};
pub use comparer::{
    ByteDiffRange, ByteDiffResult, DiffLine, DiffMasks, DiffOp, DiffResult, DiffSpan,
    WordDiffResult, compute_byte_diff, compute_text_diff, compute_text_diff_masked,
    compute_word_diff_masked,
};
pub use crawler::{
    CrawlConfig, CrawlError, CrawlOptions, CrawlReport, CrawlStrategy, Crawler,
    DEFAULT_CRAWL_MAX_BODY_BYTES, DEFAULT_CRAWL_MAX_DEPTH, DEFAULT_CRAWL_MAX_HIDDEN_LINKS,
    DEFAULT_CRAWL_MAX_PAGES, DEFAULT_CRAWL_REQUEST_TIMEOUT_MS,
    DEFAULT_MAX_CONSECUTIVE_TIMEOUTS_PER_HOST, DiscoveredForm, HtmlExtraction,
    MAX_CRAWL_BODY_BYTES, MAX_CRAWL_DEPTH, MAX_CRAWL_HIDDEN_LINKS, MAX_CRAWL_PAGES,
    MAX_CRAWL_REDIRECT_HOPS, MAX_CRAWL_REQUEST_TIMEOUT_MS, MAX_MAX_CONSECUTIVE_TIMEOUTS_PER_HOST,
    MIN_CRAWL_REQUEST_TIMEOUT_MS, MIN_MAX_CONSECUTIVE_TIMEOUTS_PER_HOST, RobotsRules,
    crawl_targets, extract_fragment_routes, extract_html_surface, extract_js_endpoints,
    parse_robots_txt, parse_sitemap_xml,
};
pub use crypto_audit::{
    CryptoAuditCategory, CryptoAuditError, CryptoAuditFinding, CryptoAuditSeverity,
    CryptoVectorResult, CryptoVectorSuiteReport, MAX_NONCE_SAMPLES, MAX_SAML_BYTES,
    MAX_SOURCE_AUDIT_BYTES, MAX_TIMING_SAMPLES, MIN_HMAC_SHA256_KEY_BYTES,
    MIN_TIMING_SAMPLES_PER_CLASS, NonceSample, OAuthFlowSample, TimingAnalysisReport,
    WELCH_SIGNIFICANCE_THRESHOLD, analyze_timing_side_channel, audit_key_zeroization_source,
    audit_oauth_oidc_flow, audit_saml_assertion, detect_nonce_iv_reuse, observe_exchange_crypto,
    run_crypto_test_vectors,
};
pub use crypto_audit::{MAX_OBSERVED_BODY_BYTES, TrafficCryptoKind, TrafficCryptoObservation};
pub use decoder::{
    DecoderBytes, DecoderPipelineResult, DecoderStep, DecoderStepOutput, JwtAuditFinding,
    JwtInspectionResult, SmartDecodeResult, inspect_jwt, run_decoder_pipeline, smart_decode,
};
pub use egress::{
    ASSESSMENT_IDENTITY_KEY, DEFAULT_LEASE_TTL, HookChain, HookHttpRequest, HookHttpResponse,
    HostLeaseGuard, MAX_SESSION_COOKIES, MAX_SSE_CAPTURE_BYTES, MAX_SSE_CAPTURE_DURATION,
    ProxyPipelineControls, RequestResponseHook, SessionJarStore, SseCaptureResult,
    apply_assessment_identity_ua, is_sse_response, read_sse_body_bounded, saved_identity,
    validate_request_target_path, with_workspace_controls, workspace_controls,
};
pub use egress::{Overdue, timeout_paced};
pub use encoding::{
    DEFAULT_MAX_DECODED_BYTES, DecodedBody, EncodingError, decode_body_for_text,
    decode_chunked_body, decode_http_body, is_likely_binary, unpack_body, unpack_for_export,
};
pub use enrich::{AssetEnrichmentResult, enrich_asset_target};
pub use graphql_doc::is_graphql_mutation_document;
pub use intercept::{
    DEFAULT_MAX_PENDING_INTERCEPTS, ExchangeRequest, HeldRequest, InterceptController,
    InterceptDecision, InterceptExchange, InterceptOutcome, InterceptPhase, InterceptResolution,
    InterceptResolveError, InterceptRule, InterceptRuleAction, InterceptRuleError,
    InterceptRuleScope, MAX_INTERCEPT_HISTORY, PendingIntercept, QuickExclusion,
    STATIC_FILE_EXTENSIONS, STATIC_FILES_RULE_ID, decode_body_b64, default_intercept_rules,
    encode_body_b64, path_directory, path_extension, request_has_params, validate_intercept_rules,
};
pub use intruder::{
    AttackContext, AttackControl, ExtractRule, GrepSettings, IntruderAttack, IntruderConfig,
    IntruderMode, IntruderPreview, IntruderRow, IntruderRunResult, MAX_INTRUDER_CONCURRENCY,
    MAX_INTRUDER_REQUESTS, Refused, RequestTotal, ResourcePool, builtin_intruder_presets,
    expand_intruder_requests, first_request, preview_intruder_attack, retargeted_host,
    run_intruder_attack, run_intruder_batch,
};
pub use intruder_rank::{OddReason, Oddity};
pub use login::{
    AccountAnswer, AccountLogin, AccountRule, AccountSend, AnsweredBy, Caller, CheckResult, Lease,
    LoginBudget, LoginContext, LoginState, LoginUse, LoginUsers, Next, NotUsable, Proof, SentAs,
    SessionRegistry, SignIn, SignInMode, SignInWhy, Slot, Standing, StepResult, TestReport,
    account_login, account_rules, account_state, agent_send_error, confirm_standing,
    holds_session_marker, login_state, login_users, may_sign_out_or_destroy, missing_login_secrets,
    not_signed_in, recorded_account, seal_stored_logins, send_as, set_login_secret,
    strip_all_sessions, test_login, two_rules_named, unsafe_to_follow,
};
pub use oast::{
    OAST_IDENTIFIER_LEN, RunningOastCatcher, generate_oast_identifier, reachable_callback_addr,
    start_loopback_oast_catcher, start_oast_catcher,
};
pub use oast_answer::{
    Answer, AnswerError, MAX_ANSWER_BODY_BYTES, MAX_ANSWER_HEADERS, MAX_REDIRECT_STEPS, Redirect,
    answers, set_answer,
};
pub use oast_hit::shown_received;
pub use passive::{
    PassiveScanContext, analyze_response, analyze_response_with_context,
    extract_and_persist_sse_events, parse_sse_events, scan_and_persist_passive_alerts_with_context,
};
pub use phone::{
    Ended as PhoneEnded, LanAddress, PairedPhone, PhoneCapture, PhoneError, PhoneOptions,
    PhonePage, PhoneStatus, WaitingPhone, grouped_fingerprint, lan_addresses,
    raise_open_file_limit,
};
pub use privacy_audit::{
    DSAR_CANARY_HASH_DOMAIN, DSAR_RECEIPT_DOMAIN, DsarRetainedLocation, DsarSurfaceResult,
    DsarSurfaceStatus, DsarVerdict, DsarVerificationReport, DsarVerifyConfig, MAX_DSAR_CANARY_LEN,
    MAX_DSAR_EXTRA_CANARIES, MAX_DSAR_SUBJECT_ID_LEN, MAX_DSAR_VERIFY_URLS,
    MAX_PRE_CONSENT_EXCHANGES, MAX_PRIVACY_AUDIT_BODY_BYTES, MAX_PRIVACY_AUDIT_FINDINGS,
    NON_ESSENTIAL_COOKIE_MAX_AGE_SECS, PreConsentAuditConfig, PreConsentAuditReport,
    PreConsentExchange, PrivacyAuditError, PrivacyFinding, PrivacyFindingCategory, PrivacySeverity,
    audit_pre_consent_traffic, audit_pre_consent_traffic_with_config, compute_dsar_canary_hash,
    compute_dsar_verification_receipt, verify_dsar_erasure,
};
pub use race::{
    AppFlowJourney, AppFlowStep, MAX_RACE_CONCURRENCY, RaceAttemptOutcome, RaceBurstReport,
    RaceConfig, StepSkipOutcome, probe_workflow_step_skip, run_race_burst,
    run_race_burst_with_config,
};
pub use replay::{
    Cut, ForeignHost, Held, HttpVersion, ReplayError, ReplayOptions, ReplayRequest, ReplayResponse,
    asks_for_host, hold, replay_request, replay_request_with_vault, replay_traffic_by_id,
    replay_with_options, replay_with_pipeline,
};
pub use rewrite::{
    RewriteAction, RewriteEngine, RewriteError, RewriteMatcher, RewritePhase, RewriteRule,
    RewriteTraceEntry, load_rewrite_variables, save_rewrite_variables, validate_rewrite_rule,
};
pub use routing::{
    DEFAULT_INVISIBLE_TLS_PORT, HostPattern, ListenerRouting, RouteStream, UpstreamHop,
    UpstreamProxy, UpstreamProxyKind, UpstreamRule,
};
pub use sequencer::{
    BitPositionStat, CharPositionStat, CompiledTokenLocation, EntropyReport, FipsStatus,
    FipsTestResult, MAX_SEQUENCER_SAMPLES, TokenLocation, analyze_token_samples,
};
pub use session::{
    AuthMacroOutcome, SessionClientProfile, build_cookie_header_for_url, execute_auth_macro,
    execute_auth_macro_with_headers, execute_auth_macro_with_profile, extract_macro_token,
    parse_set_cookie,
};
pub use socks5::{
    DEFAULT_SOCKS5_CONNECT_TIMEOUT, DEFAULT_SOCKS5_HANDSHAKE_TIMEOUT,
    DEFAULT_SOCKS5_MAX_CONNECTIONS, RunningSocks5Proxy, Socks5Config, start_socks5_proxy,
    start_socks5_proxy_with_config,
};
pub use suite::{
    DEFAULT_MAX_INSERTION_BODY_BYTES, DEFAULT_MAX_INSERTION_DEPTH, DEFAULT_MAX_LOG_ENTRIES,
    HttpExchange, MAX_PARAMS_PER_NODE, MAX_SITEMAP_DEPTH, MAX_SITEMAP_NODES, ResourceKind,
    SiteMapNode, SiteMapOrigin, SiteMapTree, SuiteLogEntry, SuiteLogFilter, SuiteLogger,
    ToolSource,
};
pub use templates::{
    AuditTemplate, TemplateEvalResult, TemplateMatcher, evaluate_yaml_template,
    parse_yaml_template, sample_audit_template_yaml,
};
pub use tls_assess::{
    CertFacts, GRADING_RULES, GradeStep, GroupResult, Negotiated, NotTested, Probe, ProtocolResult,
    SuiteResult, TlsAssessError, TlsAssessLimits, TlsAssessment, TlsFinding, TlsGrade, Trust,
    assess_tls, assess_tls_with, cert_facts, name_matches, standard_not_tested, target_key,
    weak_signature,
};
pub use tls_profile::{
    BrowserTlsProfile, MAX_CLIENT_HELLO_BYTES, ParsedClientHello, PinnedTlsConnection,
    PinnedTlsConnector, TlsCipherSuite, TlsFingerprintReport, TlsKxGroup, TlsProfileError,
    TlsProfileSpec, TlsProtocolVersion, capture_wire_client_hello, fingerprint_client_hello,
    inspect_client_hello_bytes, inspect_profile_client_hello, inspect_spec_client_hello, is_grease,
    parse_client_hello,
};
pub use tls_refusals::TlsRefusal;
pub use traffic_schema::{
    ActionParamSpec, CapturedHttpSample, MAX_ARRAY_SAMPLE_ITEMS, MAX_BODY_BYTES,
    MAX_GRAPHQL_OPERATIONS, MAX_HEADERS_PER_OP, MAX_JSON_NODES_PER_BODY, MAX_JSON_SCHEMA_DEPTH,
    MAX_OBJECT_PROPS, MAX_PATH_TEMPLATES, MAX_QUERY_PARAMS_PER_OP, MAX_SERVERS,
    MAX_SYNTH_EXCHANGES, OPENAPI_SYNTH_DIGEST_DOMAIN, READ_ONLY_CATALOG_SCHEMA_VERSION,
    ReadOnlyAction, ReadOnlyActionCatalog, SynthesisStats, SynthesizedApiBundle,
    TrafficSchemaError, is_sensitive_header_name, synthesize_from_workspace_store,
    synthesize_openapi, synthesize_openapi_with_known_secrets,
};
pub use websocket::{
    DEFAULT_MAX_HELD_WS_FRAMES, DEFAULT_MAX_WS_FRAME_BYTES, DEFAULT_MAX_WS_MESSAGE_BYTES,
    HeldWsFrame, ParsedWsFrame, WS_NOTICE_OPCODE, WireWsFrame, WsDecodeError, WsFrameDecoder,
    WsFrameOwner, WsHoldDecision, WsInterceptController, WsMatchKind, WsRelayContext,
    WsRewriteRule, WsRuleDirection, WsRuleError, encode_ws_frame, load_ws_rewrite_rules,
    parse_wire_frame, record_ws_frame, relay_ws_connection, save_ws_rewrite_rules,
};
pub use wordlists::{
    MAX_LAYER0_WORDLIST_BYTES, Wordlist, WordlistCategory, WordlistMetadata, all_wordlists,
    deduplicated_entries, get_wordlist, list_wordlist_metadata, total_embedded_bytes,
    wordlists_by_category,
};
pub use ws_workbench::{
    DEFAULT_WS_TIMEOUT_MS, MAX_WS_FRAME_PAYLOAD_BYTES, MAX_WS_HANDSHAKE_BYTES, MAX_WS_JSON_DEPTH,
    MAX_WS_JSON_NODES, MAX_WS_LOG_FRAMES, MAX_WS_REPLAY_RESPONSE_FRAMES, MAX_WS_TIMEOUT_MS,
    MIN_WS_TIMEOUT_MS, WS_COMPRESSION_BOMB_RATIO, WsDirection, WsHandshakeAudit, WsLoggedFrame,
    WsOpcode, WsPayloadView, WsRepeaterRecorder, WsRepeaterSession, WsRepeaterTarget,
    WsReplayRequest, WsReplayResponse, WsSecurityCategory, WsSecurityFinding, WsSecuritySeverity,
    WsWorkbenchError, WsWorkbenchLog, analyze_ws_security, compute_ws_accept_key,
    encode_ws_client_frame, execute_ws_replay, execute_ws_replay_with_resolver, open_ws_repeater,
    repeater_headers_from_handshake,
};

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error(
        "the proxy listens on this computer only, not on {0}: save a loopback address such as 127.0.0.1"
    )]
    Listen(std::net::IpAddr),
    #[error("proxy I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("CA error: {0}")]
    Ca(#[from] CaError),
    #[error("DNS/policy error: {0}")]
    Policy(String),
    #[error("the saved upstream settings cannot be applied: {0}")]
    Upstream(String),
}

/// Configuration for the per-workspace local MITM recording proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyConfig {
    pub listen_addr: String,
    pub record_bodies: bool,
    pub max_body_bytes: usize,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1:8788".to_string(),
            record_bodies: true,
            max_body_bytes: MAX_ACCEPTED_BODY_BYTES,
        }
    }
}

/// Enforce workspace scope before forwarding an outbound proxied request.
#[must_use]
pub fn check_proxy_target(policy: &ScopePolicy, host: &str, method: &str) -> PolicyDecision {
    let risk = match method.to_ascii_uppercase().as_str() {
        "GET" | "HEAD" | "OPTIONS" => ActionRisk::Passive,
        _ => ActionRisk::Active,
    };
    policy.evaluate_host(host, risk)
}

pub use dial::{Route, RouteError, pin_target_behind, proxy_may_resolve, route};
pub use mcp_servers::{
    MCP_SERVERS_KEY, McpServers, load_mcp_servers, move_mcp_headers, save_mcp_servers,
};
pub use reach::{HostOverrideError, HostOverrideSetting, TargetTimeouts, TlsVersions};
pub use secret_file::{
    Left, LeftBehind, SAVED_ELSEWHERE, migrate_secrets, secret_folder, secrets_saved_elsewhere,
};
pub use upstream::{
    ClientCertSetting, LISTENER_SETTINGS_KEY, ListenerSettings, SecretChanges, Upstream,
    UpstreamKind, UpstreamRuleSetting, is_own_listener, saved_host_rules,
};
pub use upstream_tls::{TLS_UNVERIFIED_TAG, UpstreamTls, note_unverified_tls};

/// Optional runtime controls and vault broker attached when launching a local proxy server.
#[derive(Debug, Default)]
pub struct ProxyStartOptions {
    pub vault_broker: Option<AgentVaultBroker>,
    pub pipeline: ProxyPipelineControls,
    /// Directory holding a persistent CA ([`WorkspaceCa::load_or_generate`]); `None` mints a
    /// throwaway CA for this run.
    pub ca_dir: Option<PathBuf>,
    /// Forward out-of-scope traffic untouched (blind CONNECT tunnel, plain HTTP relay) instead of
    /// refusing it. Only in-scope traffic is decrypted, intercepted, rewritten, and recorded.
    pub passthrough_out_of_scope: bool,
    /// The workspace to tell where this listener is, for its other processes.
    pub announce_in: Option<PathBuf>,
    /// How targets are reached: upstream proxy rules, client certificates, TLS pass-through
    /// hosts and certificate checking. `None` loads what the workspace saved.
    pub upstream: Option<Upstream>,
}

impl ProxyStartOptions {
    #[must_use]
    pub fn with_vault(mut self, broker: AgentVaultBroker) -> Self {
        self.vault_broker = Some(broker);
        self
    }

    #[must_use]
    pub fn with_pipeline(mut self, pipeline: ProxyPipelineControls) -> Self {
        self.pipeline = pipeline;
        self
    }

    #[must_use]
    pub fn with_ca_dir(mut self, dir: PathBuf) -> Self {
        self.ca_dir = Some(dir);
        self
    }

    #[must_use]
    pub fn with_announce_in(mut self, workspace: PathBuf) -> Self {
        self.announce_in = Some(workspace);
        self
    }

    #[must_use]
    pub const fn with_passthrough_out_of_scope(mut self, enabled: bool) -> Self {
        self.passthrough_out_of_scope = enabled;
        self
    }

    #[must_use]
    pub fn with_upstream(mut self, upstream: Upstream) -> Self {
        self.upstream = Some(upstream);
        self
    }
}

#[derive(Debug, Clone)]
struct ProxyState {
    config: ProxyConfig,
    policy: Arc<RwLock<Arc<ScopePolicy>>>,
    resolver: PinnedResolver,
    store: WorkspaceStore,
    blobs: BlobStore,
    bus: EventBus,
    ca: Arc<WorkspaceCa>,
    rewrite: RewriteEngine,
    intercept: InterceptController,
    ws: WsInterceptController,
    vault_broker: Option<AgentVaultBroker>,
    /// What a client gives to have `vault_broker` fill the handles it writes.
    client_key: client_key::ClientKey,
    pipeline: Arc<RwLock<Arc<ProxyPipelineControls>>>,
    passthrough_out_of_scope: bool,
    upstream: Arc<RwLock<Arc<Upstream>>>,
    /// The port the listener is bound to, recorded with each exchange.
    listen_port: u16,
    tls_refusals: Arc<tls_refusals::TlsRefusals>,
    /// Whether the connections come from Penta's own browser crawl: recorded as its traffic and
    /// never held at Intercept.
    from_crawler: bool,
    /// Set when the connections are a paired device's ([`phone`]): what they may use.
    device: Option<dial::Grant>,
    stopped: Stopped,
}

impl ProxyState {
    /// [`dial::route`], and no further than the client may go.
    async fn route(
        &self,
        policy: &ScopePolicy,
        pipeline: &ProxyPipelineControls,
        upstream: &Upstream,
        host: &str,
        port: u16,
        risk: ActionRisk,
    ) -> Result<Route, RouteError> {
        let route = dial::route(
            policy,
            &self.resolver,
            Some(pipeline),
            upstream,
            host,
            port,
            risk,
        )
        .await?;
        self.within_reach(route, host)
    }

    fn within_reach(&self, mut route: Route, host: &str) -> Result<Route, RouteError> {
        let Some(grant) = self.device else {
            return Ok(route);
        };
        if !grant.sessions {
            route = route.without_identity();
        }
        if !grant.this_computer {
            if route.reaches_this_computer() {
                return Err(RouteError::Refused(format!(
                    "{host} is the computer Penta runs on, which this device may not reach"
                )));
            }
            if route.proxy_is_here() {
                route = route.asking_for_checked_address();
            }
        }
        Ok(route)
    }

    fn scope_snapshot(&self) -> Arc<ScopePolicy> {
        Arc::clone(
            &self
                .policy
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Why the open connection `opened` may not go on now: the proxy has stopped, or the scope
    /// in force no longer allows it.
    fn refusal(&self, opened: &dial::OpenTo) -> Option<String> {
        if self.stopped.is_now() {
            return Some(STOPPED.to_string());
        }
        opened.no_longer_allowed(&self.scope_snapshot(), self.passthrough_out_of_scope)
    }

    /// Resolves with the reason once [`Self::refusal`] has one: the proxy was stopped, the scope
    /// was changed, or the dates of a signed one are over.
    async fn no_longer_allowed(&self, opened: &dial::OpenTo) -> String {
        tokio::select! {
            reason = policy::until_refused(|| self.refusal(opened)) => reason,
            () = self.stopped.wait() => STOPPED.to_string(),
        }
    }

    /// Relay a tunnel byte for byte until either side ends it, the workspace's limit on silence
    /// does, the scope no longer allows it or the proxy stops. All but the first is said on the
    /// bus.
    async fn relay_tunnel<C, U>(&self, client: &mut C, upstream: &mut U, opened: &dial::OpenTo)
    where
        C: AsyncRead + AsyncWrite + Unpin,
        U: AsyncRead + AsyncWrite + Unpin,
    {
        let _relay = self.stopped.relay();
        let reason = tokio::select! {
            copied = tokio::io::copy_bidirectional(client, upstream) => {
                let late = copied
                    .err()
                    .and_then(|err| reach::WaitedTooLong::behind(&err));
                let Some(late) = late else {
                    return;
                };
                late.to_string()
            }
            reason = self.no_longer_allowed(opened) => reason,
        };
        self.bus.publish(
            Actor::System,
            EventKind::AssetUpdated,
            format!("Closed the connection to {}: {reason}", opened.target()),
        );
    }

    fn upstream_snapshot(&self) -> Arc<Upstream> {
        Arc::clone(
            &self
                .upstream
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// The request controls as they are set, the same `Arc` until they are changed.
    fn saved_pipeline(&self) -> Arc<ProxyPipelineControls> {
        Arc::clone(
            &self
                .pipeline
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// The request controls, without the saved session cookies for a device that may not use
    /// them.
    fn pipeline_snapshot(&self) -> Arc<ProxyPipelineControls> {
        let pipeline = self.saved_pipeline();
        if pipeline.session_jar.is_some() && self.device.is_some_and(|grant| !grant.sessions) {
            return Arc::new(ProxyPipelineControls {
                session_jar: None,
                ..(*pipeline).clone()
            });
        }
        pipeline
    }
}

/// Running local proxy server handle with live rewrite/intercept controllers and graceful shutdown.
#[derive(Debug)]
pub struct RunningProxy {
    pub addr: SocketAddr,
    pub ca_pem: String,
    /// Chromium `--ignore-certificate-errors-spki-list` value for this proxy's CA.
    pub ca_spki_sha256: String,
    pub rewrite: RewriteEngine,
    pub intercept: InterceptController,
    /// WebSocket frame interception and rewrite rules.
    pub ws: WsInterceptController,
    pipeline: Arc<RwLock<Arc<ProxyPipelineControls>>>,
    policy: Arc<RwLock<Arc<ScopePolicy>>>,
    upstream: Arc<RwLock<Arc<Upstream>>>,
    tls_refusals: Arc<tls_refusals::TlsRefusals>,
    state: Arc<ProxyState>,
    /// Every listener of this proxy stops when it is dropped, and what is open through them ends.
    running: watch::Sender<()>,
    /// Owns the socket of `addr`, which is closed when it ends.
    accepting: tokio::task::JoinHandle<()>,
    /// Gone with the listener.
    _announced: Option<policy::ListenerNote>,
}

/// A further loopback port of a running proxy, for one client whose traffic has to be told
/// apart. The port tells it, so the proxy needs no mark on its requests, which a server could
/// see and a page could set. It closes when this is dropped or the proxy stops.
#[derive(Debug)]
pub struct LoopbackListener {
    pub addr: SocketAddr,
    accepting: tokio::task::JoinHandle<()>,
}

impl LoopbackListener {
    /// Whether it has stopped listening, as when its proxy stopped.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.accepting.is_finished()
    }

    /// Stop listening and wait until the port is free to be bound again.
    pub async fn close(mut self) {
        self.accepting.abort();
        let _ = (&mut self.accepting).await;
    }
}

impl Drop for LoopbackListener {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

impl RunningProxy {
    /// The proxy address for a client whose `{{vault:…}}` handles the vault fills. It holds a key
    /// of this run; a browser must not be given it, or the pages it opens could name a secret.
    #[must_use]
    pub fn vault_url(&self) -> String {
        self.state.client_key.proxy_url(self.addr)
    }

    /// Whether some traffic leaves through an upstream proxy rather than straight to its target.
    #[must_use]
    pub fn chains_upstream(&self) -> bool {
        self.upstream
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .chains()
    }

    /// Which clients refused Penta's certificate, for which host and how often. A host that is
    /// now passed through, or a client that has since accepted, is no longer listed.
    #[must_use]
    pub fn tls_refusals(&self) -> Vec<TlsRefusal> {
        let upstream = Arc::clone(
            &self
                .upstream
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let mut refusals = self.tls_refusals.list();
        refusals.retain(|r| !upstream.is_tls_passthrough(&r.host, r.port));
        refusals
    }

    /// Replace the scope for new requests without restarting the listener.
    /// Requests resumed from interception revalidate against the current scope.
    pub fn update_scope(&self, policy: ScopePolicy) {
        let policy = Arc::new(policy);
        *self
            .policy
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = policy;
    }

    /// Replace how targets are reached (upstream rules, client certificates, TLS pass-through
    /// hosts, certificate checking) for new connections.
    ///
    /// # Errors
    /// A proxy rule names this listener. The running value is left as it was.
    pub fn update_upstream(&self, upstream: Upstream) -> Result<(), ProxyError> {
        upstream
            .check_listener(self.addr)
            .map_err(ProxyError::Upstream)?;
        *self
            .upstream
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(upstream);
        Ok(())
    }

    /// Replace the runtime pipeline controls (hooks, session jar, identity, asset rules, pacer)
    /// for new requests without restarting the listener.
    pub fn update_pipeline(&self, pipeline: ProxyPipelineControls) {
        *self
            .pipeline
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(pipeline);
    }

    /// Open a port on the private network for the person's own phones, recorded and handled
    /// like the main listener's traffic but for what [`phone`] says. It closes when the handle
    /// is dropped and when this proxy stops.
    ///
    /// Call it only for something the person themselves did: no saved setting, agent or plugin
    /// may open this port.
    ///
    /// # Errors
    /// `options.ip` is not of a private network, or the port could not be opened.
    pub async fn phone_listener(&self, options: PhoneOptions) -> Result<PhoneCapture, PhoneError> {
        phone::open(Arc::clone(&self.state), options, self.running.subscribe()).await
    }

    /// Open a port for one browser crawl: what arrives there is recorded as crawler traffic and
    /// never held at Intercept. It also closes when this proxy stops.
    ///
    /// # Errors
    /// No loopback port could be opened.
    pub async fn crawler_listener(&self) -> std::io::Result<LoopbackListener> {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        let state = ProxyState {
            from_crawler: true,
            ..(*self.state).clone()
        };
        Ok(self.serve_beside(listener, addr, dial::OwnPort::crawl(addr), state))
    }

    /// Open a port for the testing browser of the account `name`, on `port` or, for 0, on any
    /// free one. It is the main listener in all but two things: what arrives there is recorded
    /// as `name`'s, and with this port. It also closes when this proxy stops.
    ///
    /// # Errors
    /// The loopback port could not be opened.
    pub async fn account_listener(
        &self,
        name: &str,
        port: u16,
    ) -> std::io::Result<LoopbackListener> {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).await?;
        let addr = listener.local_addr()?;
        let state = ProxyState {
            store: self.state.store.recording_as(name),
            listen_port: addr.port(),
            ..(*self.state).clone()
        };
        Ok(self.serve_beside(listener, addr, dial::OwnPort::proxy(addr), state))
    }

    fn serve_beside(
        &self,
        listener: TcpListener,
        addr: SocketAddr,
        port: dial::OwnPort,
        state: ProxyState,
    ) -> LoopbackListener {
        LoopbackListener {
            addr,
            accepting: tokio::spawn(async move {
                // Held until the listener has closed.
                let _port = port;
                accept_connections(listener, Arc::new(state)).await;
            }),
        }
    }

    /// Stop listening and wait until the socket is closed, so its port can be bound again.
    /// Tunnels and WebSockets end, as no change of the scope would reach them any more. What is
    /// held for a target, and a request that has not gone out yet, is not sent. One that has is
    /// still answered, and its connection takes no other.
    pub async fn shutdown(self) {
        // First, so that a request released or not held from here on sees it.
        drop(self.running);
        self.intercept.stop();
        let _ = self.accepting.await;
        self.state.stopped.relays_ended().await;
    }
}

/// Start the local scoped MITM recording proxy on `config.listen_addr`.
pub async fn start_proxy(
    config: ProxyConfig,
    policy: ScopePolicy,
    store: WorkspaceStore,
    blobs: BlobStore,
    bus: EventBus,
    workspace_name: &str,
) -> Result<RunningProxy, ProxyError> {
    start_proxy_with_options(
        config,
        policy,
        store,
        blobs,
        bus,
        workspace_name,
        ProxyStartOptions::default(),
    )
    .await
}

/// Start the local scoped MITM recording proxy with an optional Zero-Leak `AgentVaultBroker`.
///
/// Any `{{vault:<key>}}` handles sent through this proxy by a client that gives its key
/// ([`RunningProxy::vault_url`]) are validated against `ScopePolicy` + `AccessBundle`, injected
/// strictly on the wire, and scrubbed from returned responses, SQLite FTS5, and BLAKE3 blobs.
pub async fn start_proxy_with_vault(
    config: ProxyConfig,
    policy: ScopePolicy,
    store: WorkspaceStore,
    blobs: BlobStore,
    bus: EventBus,
    workspace_name: &str,
    vault_broker: Option<AgentVaultBroker>,
) -> Result<RunningProxy, ProxyError> {
    start_proxy_with_options(
        config,
        policy,
        store,
        blobs,
        bus,
        workspace_name,
        ProxyStartOptions {
            vault_broker,
            ..ProxyStartOptions::default()
        },
    )
    .await
}

/// Start the local scoped MITM recording proxy with live [`ProxyPipelineControls`].
pub async fn start_proxy_with_pipeline(
    config: ProxyConfig,
    policy: ScopePolicy,
    store: WorkspaceStore,
    blobs: BlobStore,
    bus: EventBus,
    workspace_name: &str,
    pipeline: ProxyPipelineControls,
) -> Result<RunningProxy, ProxyError> {
    start_proxy_with_options(
        config,
        policy,
        store,
        blobs,
        bus,
        workspace_name,
        ProxyStartOptions {
            pipeline,
            ..ProxyStartOptions::default()
        },
    )
    .await
}

/// Start the local scoped MITM recording proxy with combined [`ProxyStartOptions`].
pub async fn start_proxy_with_options(
    config: ProxyConfig,
    policy: ScopePolicy,
    store: WorkspaceStore,
    blobs: BlobStore,
    bus: EventBus,
    workspace_name: &str,
    options: ProxyStartOptions,
) -> Result<RunningProxy, ProxyError> {
    let upstream = match options.upstream {
        Some(upstream) => upstream,
        None => Upstream::load(&store).map_err(ProxyError::Upstream)?,
    };
    // Whoever saved the address, this port serves this computer alone: it authenticates nobody.
    let asked: Vec<SocketAddr> = tokio::net::lookup_host(&config.listen_addr)
        .await?
        .collect();
    if let Some(open) = asked.iter().find(|a| !a.ip().is_loopback()) {
        return Err(ProxyError::Listen(open.ip()));
    }
    let listener = TcpListener::bind(asked.as_slice()).await?;
    let addr = listener.local_addr()?;
    upstream
        .check_listener(addr)
        .map_err(ProxyError::Upstream)?;
    // Off the async threads: the CA folder's lock may be held by another run for a while.
    let ca = match options.ca_dir.clone() {
        Some(dir) => {
            let name = workspace_name.to_string();
            tokio::task::spawn_blocking(move || WorkspaceCa::load_or_generate(&dir, &name))
                .await
                .map_err(std::io::Error::other)??
        }
        None => WorkspaceCa::generate(workspace_name)?,
    };
    if let Some(why) = ca.recovery() {
        bus.publish(Actor::System, EventKind::AssetUpdated, why);
    }
    let ca_pem = ca.ca_cert_pem().to_string();
    let ca_spki_sha256 = ca.spki_sha256_base64();
    let resolver = PinnedResolver::from_system().map_err(|e| ProxyError::Policy(e.to_string()))?;

    // Pending rows a proxy recorded belong to one that stopped before their exchange finished:
    // a workspace has one main. What others are sending is theirs.
    let _ = store.interrupt_pending_proxy_traffic();
    let rewrite = RewriteEngine::new();
    rewrite.set_variables(load_rewrite_variables(&store));
    for failure in rewrite.load_from_store(&store) {
        bus.publish(Actor::System, EventKind::AssetUpdated, failure);
    }
    let intercept = InterceptController::new(bus.clone());
    let ws = WsInterceptController::new(bus.clone());
    let _ = ws.set_rules(load_ws_rewrite_rules(&store));
    let pipeline = Arc::new(RwLock::new(Arc::new(options.pipeline)));
    let policy = Arc::new(RwLock::new(Arc::new(policy)));
    let upstream = Arc::new(RwLock::new(Arc::new(upstream)));

    let tls_refusals = Arc::new(tls_refusals::TlsRefusals::default());
    let (running, stopped) = Stopped::new();
    let state = Arc::new(ProxyState {
        config,
        policy: Arc::clone(&policy),
        resolver,
        store,
        blobs,
        bus,
        ca: Arc::new(ca),
        rewrite: rewrite.clone(),
        intercept: intercept.clone(),
        ws: ws.clone(),
        vault_broker: options.vault_broker,
        client_key: client_key::ClientKey::generate()?,
        pipeline: Arc::clone(&pipeline),
        passthrough_out_of_scope: options.passthrough_out_of_scope,
        upstream: Arc::clone(&upstream),
        listen_port: addr.port(),
        tls_refusals: Arc::clone(&tls_refusals),
        from_crawler: false,
        device: None,
        stopped,
    });

    let announced = options.announce_in.and_then(|workspace| {
        policy::announce_listener(&workspace, addr)
            .inspect_err(|e| {
                state.bus.publish(
                    Actor::System,
                    EventKind::AssetUpdated,
                    format!("other processes of this workspace cannot tell this proxy: {e}"),
                );
            })
            .ok()
    });
    let port = dial::OwnPort::proxy(addr);
    let serving = Arc::clone(&state);
    let accepting = tokio::spawn(async move {
        // Held until the listener has closed.
        let _port = port;
        accept_connections(listener, serving).await;
    });

    Ok(RunningProxy {
        addr,
        ca_pem,
        ca_spki_sha256,
        rewrite,
        intercept,
        ws,
        pipeline,
        policy,
        upstream,
        tls_refusals,
        state,
        running,
        accepting,
        _announced: announced,
    })
}

pub(crate) const fn traffic_tool(from_crawler: bool) -> TrafficTool {
    if from_crawler {
        TrafficTool::Crawler
    } else {
        TrafficTool::Proxy
    }
}

/// Serve the connections of `listener` until its proxy stops.
async fn accept_connections(listener: TcpListener, state: Arc<ProxyState>) {
    loop {
        tokio::select! {
            () = state.stopped.wait() => break,
            accepted = listener.accept() => {
                let Ok((stream, peer)) = accepted else {
                    // Out of descriptors, most likely: it fails again until some are closed.
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                };
                tokio::spawn(serve_listener_connection(stream, peer, Arc::clone(&state)));
            }
        }
    }
}

/// How long a CONNECT tunnel may lie still before its client speaks: one opened ahead of need
/// waits for its first request.
const FIRST_BYTE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Read on until the method of a request line has ended. hyper judges what it reads only once a
/// blank line has arrived, so a client of another protocol that sends one line and waits for the
/// answer would wait for ever.
async fn starts_a_request<S: AsyncRead + Unpin>(client: &mut S, seen: &mut Vec<u8>) -> bool {
    loop {
        let mut line = seen.iter().skip_while(|&&b| b == b'\r' || b == b'\n');
        if let Some(&end) =
            line.find(|&&b| !(b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)))
        {
            return end == b' ';
        }
        if seen.len() > 64 || !matches!(client.read_buf(seen).await, Ok(n) if n > 0) {
            return false;
        }
    }
}

/// TLS record content type `handshake`: the first byte a TLS client sends.
const TLS_HANDSHAKE_RECORD: u8 = 0x16;
const CLIENT_HELLO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// One accepted listener connection. A client that opens with a TLS ClientHello (no CONNECT)
/// is proxied invisibly; anything else is HTTP/1 proxy traffic (absolute-form, CONNECT, or
/// origin-form with a `Host` header). When the proxy stops it ends after the request in hand.
async fn serve_listener_connection(stream: TcpStream, peer: SocketAddr, state: Arc<ProxyState>) {
    let stopped = state.stopped.clone();
    let mut first = [0_u8; 1];
    let peeked = tokio::select! {
        peeked = stream.peek(&mut first) => peeked,
        () = stopped.wait() => return,
    };
    match peeked {
        Ok(0) | Err(_) => return,
        Ok(_) if first[0] == TLS_HANDSHAKE_RECORD => {
            serve_invisible_tls(stream, peer, state).await;
            return;
        }
        Ok(_) => {}
    }
    let pool = Arc::new(pool::Pool::default());
    let svc = service_fn(move |req| {
        let state = Arc::clone(&state);
        let pool = Arc::clone(&pool);
        async move { handle_proxy_request(req, state, pool, peer).await }
    });
    let conn = http1::Builder::new()
        .preserve_header_case(true)
        .serve_connection(TokioIo::new(stream), svc)
        .with_upgrades();
    let mut conn = std::pin::pin!(conn);
    tokio::select! {
        _ = conn.as_mut() => {}
        () = stopped.wait() => {
            conn.as_mut().graceful_shutdown();
            let _ = conn.as_mut().await;
        }
    }
}

/// To a request that had not gone out when the proxy stopped: no change of the scope reaches it.
fn stopped_response() -> Response<ProxyBody> {
    error_response(StatusCode::SERVICE_UNAVAILABLE, STOPPED)
}

async fn handle_proxy_request(
    mut req: Request<Incoming>,
    state: Arc<ProxyState>,
    pool: Arc<pool::Pool>,
    peer: SocketAddr,
) -> Result<Response<ProxyBody>, hyper::Error> {
    if state.stopped.is_now() {
        return Ok(stopped_response());
    }
    if req.method() == Method::CONNECT {
        return Ok(handle_connect(req, state, peer).await);
    }
    let has_key = state.client_key.is_in(req.headers());
    // It is for this proxy: neither the target nor History sees it.
    req.headers_mut().remove(hyper::header::PROXY_AUTHORIZATION);
    Ok(forward_http_request(req, state, &pool, None, false, has_key).await)
}

/// A TLS client that connected straight to the listener: the target host is the ClientHello's
/// SNI and the port the listener's invisible TLS port. Scope, pass-through, upstream routing and
/// DNS pinning then apply exactly as for a CONNECT to that host. Refusals are logged on the bus
/// (there is no HTTP exchange to answer yet) and the connection is closed.
async fn serve_invisible_tls(mut stream: TcpStream, peer: SocketAddr, state: Arc<ProxyState>) {
    let hello = tokio::time::timeout(CLIENT_HELLO_TIMEOUT, read_client_hello(&mut stream)).await;
    let (hello, sni) = match hello {
        Ok(Ok(read)) => read,
        Ok(Err(reason)) => return log_invisible_tls_refusal(&state, peer, None, &reason),
        Err(_) => {
            return log_invisible_tls_refusal(
                &state,
                peer,
                None,
                "no complete ClientHello within 10 seconds",
            );
        }
    };
    let Some(host) = sni else {
        return log_invisible_tls_refusal(
            &state,
            peer,
            None,
            "the ClientHello has no SNI host name, so the target is unknown",
        );
    };
    if state.stopped.is_now() {
        return;
    }
    let port = state.upstream_snapshot().invisible_tls_port();
    match plan_tls_target(&state, &host, port).await {
        Ok(TlsPlan::Tunnel(upstream, timeouts, opened)) => {
            let mut upstream = reach::TimedStream::new(upstream, timeouts);
            if !state.stopped.is_now()
                && upstream.write_all(&hello).await.is_ok()
                && upstream.flush().await.is_ok()
            {
                state
                    .relay_tunnel(&mut stream, &mut upstream, &opened)
                    .await;
            }
        }
        Ok(TlsPlan::Mitm(server_cfg)) => {
            let client = PrefixedStream {
                prefix: Bytes::from(hello),
                inner: stream,
            };
            let client_name = peer.ip().to_string();
            // A connection with no CONNECT has nowhere to give the key.
            let target = (host, port);
            serve_mitm(client, server_cfg, state, target, client_name, false).await;
        }
        Err(refusal) => {
            log_invisible_tls_refusal(
                &state,
                peer,
                Some(&format!("{host}:{port}")),
                refusal.reason(),
            );
        }
    }
}

fn log_invisible_tls_refusal(
    state: &ProxyState,
    peer: SocketAddr,
    target: Option<&str>,
    reason: &str,
) {
    state.bus.publish_with_payload(
        Actor::System,
        EventKind::AssetUpdated,
        format!(
            "Invisible TLS connection from {peer}{} refused: {reason}",
            target.map_or_else(String::new, |t| format!(" to {t}"))
        ),
        json!({
            "invisible_tls_refused": true,
            "peer": peer.to_string(),
            "target": target,
            "reason": reason,
        }),
    );
}

/// Read from `stream` until a whole ClientHello is buffered; returns the bytes read (to replay
/// into the TLS acceptor or a pass-through tunnel) and the SNI host name, if any.
async fn read_client_hello(stream: &mut TcpStream) -> Result<(Vec<u8>, Option<String>), String> {
    let mut acceptor = rustls::server::Acceptor::default();
    let mut buffered = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|err| format!("reading the ClientHello failed: {err}"))?;
        if n == 0 {
            return Err("the client closed before sending a whole ClientHello".to_string());
        }
        buffered.extend_from_slice(&chunk[..n]);
        if buffered.len() > MAX_CLIENT_HELLO_BYTES {
            return Err(format!(
                "the ClientHello is larger than {MAX_CLIENT_HELLO_BYTES} bytes"
            ));
        }
        let mut rest = &chunk[..n];
        while !rest.is_empty() {
            match acceptor.read_tls(&mut rest) {
                Ok(0) => break,
                Ok(_) => {}
                Err(err) => return Err(format!("not a TLS ClientHello: {err}")),
            }
        }
        match acceptor.accept() {
            Ok(Some(accepted)) => {
                let sni = accepted.client_hello().server_name().map(str::to_string);
                return Ok((buffered, sni));
            }
            Ok(None) => {}
            Err((err, _)) => return Err(format!("not a TLS ClientHello: {err}")),
        }
    }
}

/// A stream whose first bytes were already read and are replayed.
struct PrefixedStream<S> {
    prefix: Bytes,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = &mut *self;
        if !this.prefix.is_empty() {
            let n = buf.remaining().min(this.prefix.len());
            buf.put_slice(&this.prefix.split_to(n));
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Forward one proxied request. Its History row is written pending once the request is ready to
/// go upstream; a row the exchange leaves pending fails with the proxy's own answer as reason.
async fn forward_http_request(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
    pool: &Arc<pool::Pool>,
    mitm_host: Option<(String, u16)>,
    upstream_tls: bool,
    has_key: bool,
) -> Response<ProxyBody> {
    let mut in_flight = InFlightSlot::default();
    let resp = forward_http_exchange(
        req,
        state,
        pool,
        mitm_host,
        upstream_tls,
        has_key,
        &mut in_flight,
    )
    .await;
    in_flight.fail_with_response(resp).await
}

async fn forward_http_exchange(
    mut req: Request<Incoming>,
    state: Arc<ProxyState>,
    pool: &Arc<pool::Pool>,
    mitm_host: Option<(String, u16)>,
    upstream_tls: bool,
    has_key: bool,
    in_flight: &mut InFlightSlot,
) -> Response<ProxyBody> {
    let mut method_str = req.method().as_str().to_string();
    let (host, port, mut path_and_query) =
        match extract_target(req.uri(), req.headers(), mitm_host.as_ref()) {
            Ok(target) => target,
            Err(msg) => {
                return error_response(StatusCode::BAD_REQUEST, &msg);
            }
        };
    if mitm_host.is_none() && host.eq_ignore_ascii_case(ca::CA_DOWNLOAD_HOST) {
        return ca_download_response(&state.ca, &path_and_query);
    }
    if mitm_host.is_none() && host.eq_ignore_ascii_case(show::SHOW_HOST) {
        // Staged for a browser here: History's own content.
        if state.device.is_some() {
            return denied_response("that address is for a browser on the computer Penta runs on");
        }
        return show::response(&path_and_query).map(Either::Left);
    }

    let host_port = format!("{host}:{port}");
    let initial_policy = state.scope_snapshot();
    let pipeline_judged = state.saved_pipeline();
    let pipeline = state.pipeline_snapshot();
    // A browser's cookies are the target's writing: one that names a secret is not sent. Taken
    // out here, before rules, hooks and Intercept, where a handle is the person's own.
    if state.vault_broker.is_some() {
        drop_secret_cookies(req.headers_mut());
    }
    let req_as_received = AsReceived::of(req.headers());
    let mut req_headers = capture_headers(req.headers());
    asked_host::name_authority(&mut req_headers, req.uri(), &host, port);
    let asked_hosts = |headers: &HeaderList| {
        AskedHosts::of(headers, &host, port)
            .map_err(|reason| Box::new(error_response(StatusCode::BAD_REQUEST, &reason)))
    };
    let asked = match asked_hosts(&req_headers) {
        Ok(asked) => asked,
        Err(refusal) => return *refusal,
    };
    if let Err(reason) = asked.check(
        &initial_policy,
        &pipeline,
        state.passthrough_out_of_scope,
        &method_str,
        &path_and_query,
    ) {
        return denied_response(&reason);
    }
    // What scope leaves out goes through as it is: no rules, no hooks and never held.
    let passes_through = |asked: &AskedHosts, policy: &ScopePolicy| {
        state.passthrough_out_of_scope && asked.any_outside(policy)
    };
    let untouched = passes_through(&asked, &initial_policy);
    let rewrite = if untouched {
        RewriteEngine::new()
    } else {
        state.rewrite.clone()
    };
    // A CONNECT already chose MITM for this host; only plain HTTP is routed here.
    if state.passthrough_out_of_scope && mitm_host.is_none() && !initial_policy.in_scope(&host_port)
    {
        let upstream =
            match connect_passthrough(&state, &initial_policy, &host, port, &host_port).await {
                Ok(connected) => connected,
                Err(refusal) => {
                    if matches!(refusal, Refusal::Own(_)) {
                        let _ = in_flight.begin(
                            &state,
                            &ExchangeStart {
                                scheme: "http",
                                host_port: &host_port,
                                method: &method_str,
                                path_and_query: &path_and_query,
                                headers: &req_headers,
                                body: &[],
                                body_omitted: None,
                                tool: traffic_tool(state.from_crawler),
                                http_version: in_flight::version_label(req.version()),
                            },
                        );
                    }
                    return refusal.into_response();
                }
            };
        if state.stopped.is_now() {
            return stopped_response();
        }
        return passthrough_http(req, state, upstream, &host_port, &path_and_query).await;
    }
    let decision = initial_policy.evaluate_http_request(&host_port, &path_and_query, &method_str);
    match decision {
        PolicyDecision::Allow => {}
        PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
            return denied_response(&reason);
        }
    }

    // "Only in-scope items" is decided once per exchange, on the URL the client asked for, and
    // only a declared scope counts: an empty one would otherwise let such a rule (an injected
    // token, say) reach every host.
    let scheme_str = if upstream_tls { "https" } else { "http" };
    let rewrite_in_scope = initial_policy
        .url_in_declared_scope(&format!("{scheme_str}://{host_port}{path_and_query}"))
        && asked.all_urls(scheme_str, &path_and_query, |url| {
            initial_policy.url_in_declared_scope(url)
        });
    // A rule may answer in the server's place: before its name is looked up or anything is sent.
    // Not the crawler: what it finds is said of the site.
    if !state.from_crawler
        && let Some(answer) =
            rewrite.answer(&method_str, &host_port, &path_and_query, rewrite_in_scope)
    {
        let in_scope = |url: &str| initial_policy.url_in_scope(url);
        let record = !state.passthrough_out_of_scope
            || (in_scope(&format!("{scheme_str}://{host_port}{path_and_query}"))
                && asked.all_urls(scheme_str, &path_and_query, in_scope));
        let asked = answer::Asked {
            scheme: scheme_str,
            host,
            port,
            host_port,
            method: method_str,
            path_and_query,
            headers: req_headers,
            record,
        };
        let controls = (pipeline, initial_policy);
        return answer::give(req, state, controls, answer, asked, in_flight).await;
    }

    let risk_of = |method: &str| match method {
        "GET" | "HEAD" | "OPTIONS" => ActionRisk::Passive,
        _ => ActionRisk::Active,
    };
    let upstream = state.upstream_snapshot();
    let mut route = match state
        .route(
            &initial_policy,
            &pipeline,
            &upstream,
            &host,
            port,
            risk_of(&method_str),
        )
        .await
    {
        Ok(route) => route,
        Err(err) => {
            if matches!(err, dial::RouteError::Own(_)) {
                let has_body = req.headers().contains_key(hyper::header::CONTENT_LENGTH)
                    || req.headers().contains_key(hyper::header::TRANSFER_ENCODING);
                // Refused whether or not the row could be written; the store has counted a row
                // that was not.
                let _ = in_flight.begin(
                    &state,
                    &ExchangeStart {
                        scheme: if upstream_tls { "https" } else { "http" },
                        host_port: &host_port,
                        method: &method_str,
                        path_and_query: &path_and_query,
                        headers: &req_headers,
                        body: &[],
                        body_omitted: has_body
                            .then_some("request body not stored: the request was not sent"),
                        tool: traffic_tool(state.from_crawler),
                        http_version: in_flight::version_label(req.version()),
                    },
                );
            }
            return denied_response(&err.to_string());
        }
    };

    let is_ws_upgrade = req
        .headers()
        .get(hyper::header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));

    if is_ws_upgrade {
        if !asked.is_empty() {
            route = route.without_identity();
        }
        // Held for the handshake only: the socket stays open as long as both ends want.
        let _slot = match untouched {
            true => None,
            false => {
                let pacing = pipeline.pace_egress(&host_port);
                match policy::stop::run(policy::stop::WorkKind::Request, pacing).await {
                    Ok(slot) => Some(slot),
                    Err(stop) => {
                        return error_response(StatusCode::BAD_GATEWAY, &stop.to_string());
                    }
                }
            }
        };
        if !untouched {
            let target = format!("http://{host_port}{path_and_query}");
            let target = match upstream_tls {
                true => target.replacen("http", "https", 1),
                false => target,
            };
            apply_identity_to_upgrade(&mut req, &pipeline, &target);
        }
        return handle_websocket_upgrade(
            &mut req,
            state,
            route,
            (&host_port, &asked),
            &path_and_query,
            upstream_tls,
        )
        .await;
    }

    let (parts, mut body) = req.into_parts();
    let (mut req_bytes, req_trailers) = match read_whole_bounded(
        &parts.headers,
        &mut body,
        MAX_ACCEPTED_BODY_BYTES,
    )
    .await
    {
        Ok(read) => read,
        Err(BoundedBodyError::TooLarge { limit }) => {
            let scheme = if upstream_tls { "https" } else { "http" };
            if !untouched
                && (!state.passthrough_out_of_scope
                    || initial_policy
                        .url_in_scope(&format!("{scheme}://{host_port}{path_and_query}")))
            {
                // Refused for its size whether or not the row could be written; the store has
                // counted a row that was not.
                let _ = in_flight.begin(
                    &state,
                    &ExchangeStart {
                        scheme,
                        host_port: &host_port,
                        method: &method_str,
                        path_and_query: &path_and_query,
                        headers: &req_headers,
                        body: &[],
                        body_omitted: Some("request body not stored: over the size limit"),
                        tool: traffic_tool(state.from_crawler),
                        http_version: in_flight::version_label(parts.version),
                    },
                );
            }
            discard_upload(&parts.headers, body).await;
            return error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                &format!(
                    "request body exceeded maximum allowed size of {limit} bytes: the request was not sent"
                ),
            );
        }
        Err(BoundedBodyError::ReadFailed(err)) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                &format!("failed to read request body: {err}"),
            );
        }
    };
    // A slow upload may have outlasted the proxy, and what follows may sign in first.
    if state.stopped.is_now() {
        return stopped_response();
    }

    // 1. Request-phase compiled rewrite rules.
    // A body rule reads the plain bytes, so a compressed request is unpacked for it. One that
    // stays packed is no text for a rule to change.
    let still_packed = if req_headers.contains("content-encoding")
        && rewrite.request_body_rule_applies(
            &method_str,
            &host_port,
            &path_and_query,
            rewrite_in_scope,
        ) {
        encoding::try_unpack_body(&mut req_headers, &mut req_bytes, MAX_ACCEPTED_BODY_BYTES).err()
    } else {
        None
    };
    let still_packed = still_packed
        .map(|err| format!("body rules not applied: the request could not be unpacked: {err}"));
    if let Some(why) = &still_packed {
        state.bus.publish(
            Actor::System,
            EventKind::AssetUpdated,
            format!("{host_port}{path_and_query}: {why}"),
        );
    }
    // Without the key only a handle the text of a rule holds is filled. One that appears any
    // other way may be the page's own text, decoded or put together by a rule or a hook.
    let url_of = |path: &str| format!("{scheme_str}://{host_port}{path}");
    let secrets = state.device.is_none_or(|grant| grant.sessions);
    let rule_handles = if state.vault_broker.is_some() && !has_key && secrets {
        rewrite.request_handles()
    } else {
        BTreeMap::new()
    };
    let before_rules = (!rule_handles.is_empty())
        .then(|| WrittenHandles::of(&url_of(&path_and_query), &req_headers, &req_bytes));
    let req_trace = if still_packed.is_some() {
        rewrite.apply_request_head(
            &mut method_str,
            &host_port,
            &mut path_and_query,
            &mut req_headers,
            rewrite_in_scope,
        )
    } else {
        rewrite.apply_request(
            &mut method_str,
            &host_port,
            &mut path_and_query,
            &mut req_headers,
            &mut req_bytes,
            rewrite_in_scope,
        )
    };
    let from_rules = before_rules.map(|before| {
        let after = WrittenHandles::of(&url_of(&path_and_query), &req_headers, &req_bytes);
        let applied = req_trace
            .iter()
            .filter_map(|ran| rule_handles.get(&ran.rule_id));
        WrittenHandles::from_rules(&before, &after, &applied.flatten().cloned().collect())
    });
    let mut edited = !req_trace.is_empty();
    emit_rewrite_trace(&state.bus, &host_port, &path_and_query, &req_trace);

    // Validate the origin-form path after rewrite, before the request controls run.
    if let Err(err) = egress::validate_request_target_path(&path_and_query) {
        return error_response(StatusCode::BAD_REQUEST, &err);
    }

    // Rules may have changed the `Host` line. What is saved for this host, its session cookies
    // and identity, is not for another one.
    let asked = match asked_hosts(&req_headers) {
        Ok(asked) => asked,
        Err(refusal) => return *refusal,
    };
    let pipeline = if asked.is_empty() {
        pipeline
    } else {
        Arc::new(pipeline.for_another_host(!passes_through(&asked, &initial_policy)))
    };

    // 2. Pipeline request controls: AssessmentIdentity UA, SessionJar cookies, and request hooks.
    // They run before the breakpoint, so the operator sees and forwards exactly what goes upstream.
    let hook_req = HookHttpRequest {
        method: method_str.clone(),
        scheme: scheme_str.to_string(),
        host: host_port.clone(),
        path: path_and_query.clone(),
        headers: req_headers,
        body: req_bytes,
    };
    let preparing = pipeline.prepare_request(
        format!("{scheme_str}://{host_port}{path_and_query}"),
        hook_req,
    );
    let hook_req = match policy::stop::run(policy::stop::WorkKind::Request, preparing).await {
        Ok(Ok(prepared)) => prepared,
        Ok(Err(err)) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                &format!("request hook error: {err}"),
            );
        }
        Err(stop) => return error_response(StatusCode::BAD_GATEWAY, &stop.to_string()),
    };
    method_str = hook_req.method;
    path_and_query = hook_req.path;
    req_headers = hook_req.headers;
    req_bytes = hook_req.body;

    // Hooks may have changed it again.
    let asked = match asked_hosts(&req_headers) {
        Ok(asked) => asked,
        Err(refusal) => return *refusal,
    };
    let never_held = state.from_crawler || passes_through(&asked, &initial_policy);
    let rewrite_in_scope = rewrite_in_scope
        && asked.all_urls(scheme_str, &path_and_query, |url| {
            initial_policy.url_in_declared_scope(url)
        });
    let url_in_scope = initial_policy
        .url_in_scope(&format!("{scheme_str}://{host_port}{path_and_query}"))
        && asked.all_urls(scheme_str, &path_and_query, |url| {
            initial_policy.url_in_scope(url)
        });

    // The exchange is in History from here on: pending while held at Intercept and in flight.
    // Host-level scope already let this request through; path/protocol rules decide whether
    // it is recorded when out-of-scope traffic is passed through unrecorded.
    let record_this = !state.passthrough_out_of_scope || url_in_scope;
    let client_http_version = in_flight::version_label(parts.version);
    // The body here is already out of its chunks: the row says how it is framed now.
    let reframed = req_headers.contains("transfer-encoding").then(|| {
        let mut headers = req_headers.clone();
        frame_request(&mut headers, &method_str, req_bytes.len(), parts.version);
        headers
    });
    if record_this
        && let Err(why) = in_flight.begin(
            &state,
            &ExchangeStart {
                scheme: scheme_str,
                host_port: &host_port,
                method: &method_str,
                path_and_query: &path_and_query,
                headers: reframed.as_ref().unwrap_or(&req_headers),
                body: &req_bytes,
                body_omitted: None,
                tool: traffic_tool(state.from_crawler),
                http_version: client_http_version,
            },
        )
    {
        return error_response(StatusCode::SERVICE_UNAVAILABLE, &why);
    }
    req_as_received.say(in_flight, "request");
    if let Some(why) = still_packed {
        in_flight.note(why);
    }

    // 2a. Request-phase interactive intercept breakpoint (never for Penta's own crawler, nor
    // for what passes through)
    // URL-level scope, so path/protocol rules also decide "only in-scope" intercept rules.
    let intercept_in_scope = url_in_scope;
    let request_resolution = if never_held {
        None
    } else {
        state
            .intercept
            .maybe_pause(
                InterceptPhase::Request,
                &InterceptExchange {
                    method: &method_str,
                    host: &host_port,
                    path: &path_and_query,
                    scheme: scheme_str,
                    in_scope: intercept_in_scope,
                    has_params: request_has_params(&path_and_query, &req_headers, &req_bytes),
                    request_intercepted: false,
                    intercept_response: false,
                    http_version: client_http_version,
                    request: None,
                },
                None,
                &req_headers,
                &req_bytes,
            )
            .await
    };
    if state.stopped.is_now() {
        return stopped_response();
    }
    let request_intercepted = request_resolution.is_some();
    let intercept_response = request_resolution
        .as_ref()
        .is_some_and(InterceptResolution::intercepts_response);
    let mut edited_here = false;
    match request_resolution {
        None | Some(InterceptResolution::Forward { .. }) => {}
        Some(InterceptResolution::Modify {
            method,
            path,
            headers,
            body_b64,
            ..
        }) => {
            if let Some(m) = method
                && !m.trim().is_empty()
            {
                method_str = m.trim().to_string();
            }
            if let Some(p) = path
                && !p.is_empty()
            {
                path_and_query = p;
            }
            req_headers = headers;
            if let Some(b64) = body_b64 {
                match intercept::decode_body_b64(&b64) {
                    Ok(bytes) => req_bytes = bytes,
                    Err(err) => return error_response(StatusCode::BAD_REQUEST, &err),
                }
            }
            edited_here = true;
        }
        Some(InterceptResolution::Drop { reason }) => {
            if let Some(pending) = in_flight.take() {
                pending.drop_request(&reason);
            }
            return intercept_dropped_response(&reason);
        }
    }
    frame_request(
        &mut req_headers,
        &method_str,
        req_bytes.len(),
        parts.version,
    );
    // On the row before anything can refuse it or fail: that is what was to be sent.
    if edited_here {
        edited = true;
        if let Err(why) =
            in_flight.edited_request(&method_str, &path_and_query, &req_headers, &req_bytes)
        {
            return error_response(StatusCode::SERVICE_UNAVAILABLE, &why);
        }
        if let Err(err) = egress::validate_request_target_path(&path_and_query) {
            return error_response(StatusCode::BAD_REQUEST, &err);
        }
    }
    let Ok(wire_method) = Method::from_bytes(method_str.as_bytes()) else {
        return error_response(
            StatusCode::BAD_REQUEST,
            &format!("'{method_str}' is not an HTTP method: the request was not sent"),
        );
    };
    let full_target_url = url_of(&path_and_query);

    // Interception may outlast a scope change, and rewrite/hooks/intercept can change method or path.
    let policy = state.scope_snapshot();
    match policy.evaluate_http_request(&host_port, &path_and_query, &method_str) {
        PolicyDecision::Allow => {}
        PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
            return denied_response(&reason);
        }
    }
    let asked = match asked_hosts(&req_headers) {
        Ok(asked) => asked,
        Err(refusal) => return *refusal,
    };
    if let Err(reason) = asked.check(
        &policy,
        &pipeline,
        state.passthrough_out_of_scope,
        &method_str,
        &path_and_query,
    ) {
        return denied_response(&reason);
    }
    // A scope or upstream setting changed while the request was held applies to this send.
    let current = state.upstream_snapshot();
    if !Arc::ptr_eq(&initial_policy, &policy) || !Arc::ptr_eq(&upstream, &current) {
        route = match state
            .route(
                &policy,
                &pipeline,
                &current,
                &host,
                port,
                risk_of(&method_str),
            )
            .await
        {
            Ok(route) => route,
            Err(err) => return denied_response(&err.to_string()),
        };
    }
    if !asked.is_empty() {
        route = route.without_identity();
    }
    drop(initial_policy);

    // 2b. Zero-Leak Agent Vault Proxy boundary credential injection (live MITM traffic)
    // A secret is for the host connected to, so a request for another one gets none.
    if state.vault_broker.is_some()
        && !asked.is_empty()
        && group_send::holds_handle(&full_target_url, &req_headers, &req_bytes)
    {
        return denied_response(&format!(
            "the Host header asks for another host than {host_port}, and vault secrets go only to the host they are sent to"
        ));
    }
    let vault_injected = if let Some(ref broker) = state.vault_broker {
        let written = if has_key {
            WrittenHandles::of(&full_target_url, &req_headers, &req_bytes)
        } else {
            from_rules.unwrap_or_default()
        };
        match broker.inject_http_request(
            "mitm-proxy",
            &method_str,
            &full_target_url,
            &req_headers,
            &req_bytes,
            &policy,
            Some(&state.bus),
            &written,
        ) {
            Ok(inj) => Some(inj),
            Err(AgentVaultError::NotWritten(handle)) if !has_key => {
                let how = if !secrets {
                    "this device gets saved secrets only after you let it use your sessions"
                } else if protect::is_account_handle(&handle) {
                    "name the role to send as in the call (`role`) instead of writing its handle"
                } else {
                    "it is filled only for a client that gives the key in the address \
                     `penta-cli proxy --vault` prints, or from a match-and-replace rule"
                };
                return denied_response(&format!("secret '{handle}' was not filled: {how}"));
            }
            Err(err) => {
                return error_response(
                    StatusCode::FORBIDDEN,
                    &format!("Agent Vault denied request: {err}"),
                );
            }
        }
    } else {
        None
    };

    // Only a URL the vault filled in is re-written; any other goes on as the client sent it.
    let wire_path = vault_injected
        .as_ref()
        .filter(|inj| inj.url != full_target_url)
        .and_then(|inj| url::Url::parse(&inj.url).ok())
        .map_or_else(
            || path_and_query.clone(),
            |u| match u.query() {
                Some(q) => format!("{}?{q}", u.path()),
                None => u.path().to_string(),
            },
        );
    let mut wire_headers = vault_injected
        .as_ref()
        .map_or_else(|| req_headers.clone(), |inj| inj.headers.clone());
    let wire_req_bytes = vault_injected
        .as_ref()
        .map_or_else(|| req_bytes.clone(), |inj| inj.body.clone());

    if let Err(err) = egress::validate_request_target_path(&wire_path) {
        return error_response(StatusCode::BAD_REQUEST, &err);
    }

    // Re-evaluate ScopePolicy on final wire path after any vault URL interpolation.
    match policy.evaluate_http_request(&host_port, &wire_path, &method_str) {
        PolicyDecision::Allow => {}
        PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
            return denied_response(&reason);
        }
    }

    let started = Instant::now();
    let (wire_uri, proxy_auth_hdr) = match route.absolute_form_proxy(upstream_tls) {
        Some(proxy) => (
            format!("http://{host_port}{wire_path}"),
            proxy.proxy_authorization(),
        ),
        _ => (wire_path.clone(), None),
    };
    // An HTTP/2 client names the target in `:authority`; HTTP/1 falls back to `host:port`. One
    // that names another host was judged as a `Host` line, and is not used if that is gone.
    let authority = parts
        .uri
        .authority()
        .filter(|a| replay::names_host(a.as_str(), &host, port))
        .map_or_else(|| host_port.clone(), |a| a.as_str().to_string());
    let wire_req_bytes = Bytes::from(wire_req_bytes);
    // Everything above ran for this request whether or not a connection is reused.
    let target = pool::Target {
        route: &route,
        https: upstream_tls,
        policy: &policy,
        upstream: &current,
    };
    // From here until its response is read or passed on, a Global Stop drops the request.
    let work = policy::stop::begin(policy::stop::WorkKind::Request);
    let stopped =
        |stop: policy::stop::Stopped| error_response(StatusCode::BAD_GATEWAY, &stop.to_string());
    // Before the pacer: a request refused here is not one the host got.
    let _lease = match pipeline.acquire_lease(&host_port, "operator", &method_str) {
        Ok(guard) => guard,
        Err(reason) => return error_response(StatusCode::LOCKED, &reason),
    };
    // What only passes through is not paced: it is not part of the engagement.
    let paced = !(state.passthrough_out_of_scope && asked.any_outside(&policy));
    let mut slot = None;
    if paced {
        slot = match work.unless_stopped(pipeline.pace_egress(&host_port)).await {
            Ok(slot) => Some(slot),
            Err(stop) => return stopped(stop),
        };
    }
    if state.stopped.is_now() {
        return stopped_response();
    }
    let mut conn = match work.unless_stopped(pool.connect(&target)).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(reason)) => return error_response(StatusCode::BAD_GATEWAY, &reason),
        Err(stop) => return stopped(stop),
    };

    // HTTPS upstreams are offered h2 and http/1.1 and spoken to in what they pick; plain HTTP
    // upstreams speak HTTP/1.1. Framing follows the version actually used (vault injection can
    // also change the body length), and the recorded request matches the wire.
    let mut sent_again = false;
    if state.stopped.is_now() {
        return stopped_response();
    }
    let (upstream_resp, upstream_version) = loop {
        if let Err(reason) = upstream_tls::guard_secrets_on_unverified_tls(
            conn.cert_error.as_deref(),
            vault_injected
                .as_ref()
                .map_or(&[][..], |inj| inj.verified_tls_handles.as_slice()),
            &host_port,
            Some(&state.bus),
        ) {
            return error_response(StatusCode::BAD_GATEWAY, &reason);
        }
        let version = conn.version();
        frame_request(&mut req_headers, &method_str, req_bytes.len(), version);
        frame_request(
            &mut wire_headers,
            &method_str,
            wire_req_bytes.len(),
            version,
        );
        // HTTP/1 has trailers only where a `Trailer` line names them, and only in chunks.
        let trailers = req_trailers
            .clone()
            .filter(|_| version == Version::HTTP_2 || wire_headers.contains("trailer"));
        if trailers.is_some() && version != Version::HTTP_2 {
            wire_headers.remove("content-length");
            wire_headers.push("Transfer-Encoding", "chunked");
        }
        let upstream_req = match build_upstream_request(
            wire_method.clone(),
            &wire_uri,
            (&wire_headers, &req_as_received),
            &authority,
            proxy_auth_hdr.as_deref(),
            relay::with_trailers(wire_req_bytes.clone(), trailers),
            version,
        ) {
            Ok(req) => req,
            Err((status, reason)) => return error_response(status, &reason),
        };
        let failure = match work.unless_stopped(conn.send(upstream_req)).await {
            Ok(Ok(resp)) => break (resp, version),
            Ok(Err(failure)) => failure,
            Err(stop) => return stopped(stop),
        };
        // Once more on a new connection, when that cannot do anything twice that matters.
        let may_repeat = match failure {
            // The server did not process it. A fresh HTTP/1 connection says no such thing.
            pool::SendError::Unsent(_) => conn.reused() || version == Version::HTTP_2,
            // A kept connection closed under it, as a browser expects of an idle one.
            pool::SendError::Dropped(_) => {
                conn.reused()
                    && wire_req_bytes.is_empty()
                    && matches!(method_str.as_str(), "GET" | "HEAD" | "OPTIONS")
                    && policy::request_effect(
                        &method_str,
                        &format!("{scheme_str}://{host_port}{wire_path}"),
                        wire_headers.iter(),
                        &wire_req_bytes,
                    ) == policy::Effect::Read
            }
            pool::SendError::Failed(_) => false,
        };
        // Everything this request was checked against still has to be in force.
        let unchanged = || {
            !state.stopped.is_now()
                && Arc::ptr_eq(&policy, &state.scope_snapshot())
                && Arc::ptr_eq(&current, &state.upstream_snapshot())
                && Arc::ptr_eq(&pipeline_judged, &state.saved_pipeline())
        };
        if sent_again || !may_repeat || !unchanged() {
            return error_response(StatusCode::BAD_GATEWAY, &format!("upstream {failure}"));
        }
        sent_again = true;
        // The first attempt's room is given back before another is waited for.
        drop(slot.take());
        let again = async {
            if paced {
                slot = Some(pipeline.pace_egress(&host_port).await);
            }
            pool.connect_new(&target).await
        };
        conn = match work.unless_stopped(again).await {
            Ok(Ok(conn)) => conn,
            Ok(Err(reason)) => return error_response(StatusCode::BAD_GATEWAY, &reason),
            Err(stop) => return stopped(stop),
        };
        // Pacing and dialling take time, in which the tester may have withdrawn the host.
        if !unchanged() {
            return error_response(StatusCode::BAD_GATEWAY, &format!("upstream {failure}"));
        }
        in_flight.note(format!("sent twice: the first attempt failed: {failure}"));
    };
    let remote_ip = conn.remote_ip.clone();
    let upstream_cert_error = conn.cert_error.clone();
    let http_version = in_flight::version_label(upstream_resp.version());

    let mut status_code = upstream_resp.status().as_u16();
    let mut resp_as_received = AsReceived::of(upstream_resp.headers());
    resp_as_received.say(in_flight, "response");
    // A secret is masked in the text, so only the text may go on.
    if vault_injected
        .as_ref()
        .is_some_and(|inj| !inj.redactor.is_empty())
    {
        resp_as_received = AsReceived::default();
    }
    let mut resp_headers = capture_headers(upstream_resp.headers());
    let (_, resp_body) = upstream_resp.into_parts();
    let mut resp_body = reach::TimedBody::new(resp_body, route.timeouts());
    let checkin = pool.checkin(conn, &wire_headers, &resp_headers);
    // An event stream is relayed as it arrives: see `relay`.
    let stream = egress::is_sse_response(&resp_headers)
        && !method_str.eq_ignore_ascii_case("HEAD")
        && !matches!(status_code, 204 | 304);
    // An injected secret is searched for line by line, which an encoded stream, or a secret
    // with a line break in it, defeats.
    let injected = vault_injected
        .as_ref()
        .filter(|inj| !inj.injected_handles.is_empty());
    let withheld_stream = stream
        && injected.is_some_and(|inj| {
            resp_headers.contains("content-encoding") || inj.redactor.spans_lines()
        });
    if stream && !withheld_stream {
        pipeline.record_egress_status(&host_port, status_code, resp_headers.get("retry-after"));
        let ts_ms = now_ms();
        let head = HookHttpResponse {
            method: method_str.clone(),
            host: host_port.clone(),
            path: path_and_query.clone(),
            status_code,
            headers: match &vault_injected {
                Some(inj) => inj.redactor.redact_headers(&resp_headers),
                None => resp_headers,
            },
            body: Vec::new(),
        };
        let head = match hooked_response(&pipeline, &host, head, ts_ms).await {
            Ok(head) => head,
            Err(refusal) => return *refusal,
        };
        status_code = head.status_code;
        let mut resp_headers = head.headers;
        let resp_trace = rewrite.apply_response_head(
            &method_str,
            &host_port,
            &path_and_query,
            &mut status_code,
            &mut resp_headers,
            rewrite_in_scope,
        );
        emit_rewrite_trace(&state.bus, &host_port, &path_and_query, &resp_trace);
        edited |= !resp_trace.is_empty();
        resp_headers.remove("transfer-encoding");
        resp_headers.remove("content-length");
        let mut client_headers = resp_headers.clone();
        if parts.version == Version::HTTP_2 {
            strip_connection_specific(&mut client_headers);
        }
        let mut notes = Vec::new();
        if rewrite.response_body_rule_applies(
            &method_str,
            &host_port,
            &path_and_query,
            status_code,
            rewrite_in_scope,
        ) {
            notes.push("body rules are not applied to an event stream".to_string());
        }
        let held = InterceptExchange {
            method: &method_str,
            host: &host_port,
            path: &path_and_query,
            scheme: scheme_str,
            in_scope: intercept_in_scope,
            has_params: request_has_params(&path_and_query, &req_headers, &req_bytes),
            request_intercepted,
            intercept_response,
            http_version,
            request: Some(ExchangeRequest {
                headers: &req_headers,
                body: &req_bytes,
            }),
        };
        if !never_held
            && state.intercept.will_hold(
                InterceptPhase::Response,
                &held,
                Some(status_code),
                &resp_headers,
            )
        {
            notes.push("an event stream is not held at Intercept".to_string());
        }
        let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
        let exchange = relay::Exchange {
            state: Arc::clone(&state),
            pipeline,
            policy,
            pending: in_flight.take(),
            record_this,
            started,
            ts_ms,
            scheme: scheme_str,
            upstream_tls,
            host,
            host_port,
            port,
            method: method_str,
            path_and_query,
            status_code,
            request_headers: req_headers,
            request_body: Bytes::from(req_bytes),
            response_headers: resp_headers,
            tool: traffic_tool(state.from_crawler),
            http_version,
            edited,
            answered_here: false,
            remote_ip,
            upstream_cert_error,
            notes,
            response_cut: false,
        };
        let redactor = vault_injected
            .filter(|inj| !inj.injected_handles.is_empty())
            .map(|mut inj| std::mem::take(&mut inj.redactor));
        return relay::stream(
            exchange,
            work,
            resp_body,
            checkin,
            redactor,
            &relay::Head {
                status,
                headers: &client_headers,
                as_received: &resp_as_received,
            },
        );
    }
    // A response passes to the client as it arrives, unless something has to read it whole:
    // an injected secret to mask, a breakpoint, a body rule or a hook. A redirect or a
    // challenge is read whole too, so that one cut short still reaches the client.
    let vault = vault_injected
        .as_ref()
        .is_some_and(|inj| !inj.redactor.is_empty());
    let held_at_intercept = !never_held
        && state.intercept.will_hold(
            InterceptPhase::Response,
            &InterceptExchange {
                method: &method_str,
                host: &host_port,
                path: &path_and_query,
                scheme: scheme_str,
                in_scope: intercept_in_scope,
                has_params: request_has_params(&path_and_query, &req_headers, &req_bytes),
                request_intercepted,
                intercept_response,
                http_version,
                request: None,
            },
            Some(status_code),
            &resp_headers,
        );
    let body_rule = rewrite.response_body_rule_applies(
        &method_str,
        &host_port,
        &path_and_query,
        status_code,
        rewrite_in_scope,
    );
    let hooked = pipeline.reads_responses();
    let holds = !withheld_stream
        && (vault || held_at_intercept || body_rule || hooked || headers_suffice(status_code));

    // Why the body the upstream cut short is not here, when the answer still goes on.
    let mut cut = None;
    // Why the body is not the one the server sent.
    let mut too_large = None;
    let mut resp_bytes = Vec::new();
    let mut resp_trailers = None;
    // Whether what has to be read whole turns out to be over the limit.
    let mut over = holds
        && !method_str.eq_ignore_ascii_case("HEAD")
        && status_code != 304
        && resp_headers.get_all("content-length").any(|v| {
            v.trim()
                .parse::<u64>()
                .is_ok_and(|n| n > MAX_ACCEPTED_BODY_BYTES as u64)
        });
    while holds && !over {
        let next = match work.unless_stopped(resp_body.frame()).await {
            Ok(next) => next,
            Err(stop) => return stopped(stop),
        };
        match next {
            None => break,
            Some(Ok(frame)) => match frame.into_data() {
                Ok(data) => {
                    over = resp_bytes.len().saturating_add(data.len()) > MAX_ACCEPTED_BODY_BYTES;
                    resp_bytes.extend_from_slice(&data);
                }
                Err(last) => resp_trailers = last.into_trailers().ok(),
            },
            Some(Err(err)) => {
                let reason = format!(
                    "{CUT_BODY_REASON} after {} bytes (status {status_code}): {err}",
                    resp_bytes.len()
                );
                if !headers_suffice(status_code) {
                    // The cookie was set whatever became of the body.
                    let shown = match &vault_injected {
                        Some(inj) => inj.redactor.redact_headers(&resp_headers),
                        None => resp_headers,
                    };
                    let mut failed = error_response(StatusCode::BAD_GATEWAY, &reason);
                    for value in shown.get_all("set-cookie") {
                        if let Ok(value) = hyper::header::HeaderValue::from_bytes(value.as_bytes())
                        {
                            failed
                                .headers_mut()
                                .append(hyper::header::SET_COOKIE, value);
                        }
                    }
                    return failed;
                }
                // An empty body must not be kept or revalidated as the real one.
                for name in ["cache-control", "etag", "last-modified"] {
                    resp_headers.remove(name);
                }
                resp_headers.push("Cache-Control", "no-store");
                resp_bytes.clear();
                cut = Some(reason);
                break;
            }
        }
    }
    // What cannot be searched for the secrets sent with its request is not passed on.
    if over && vault {
        resp_bytes = WITHHELD_BODY.as_bytes().to_vec();
        resp_headers.remove("content-encoding");
        resp_headers.set("content-length", resp_bytes.len().to_string());
        too_large = Some(format!(
            "response body withheld: over {MAX_ACCEPTED_BODY_BYTES} bytes, too large to search for injected secrets"
        ));
    } else if withheld_stream {
        resp_headers.remove("content-encoding");
        resp_bytes = WITHHELD_BODY.as_bytes().to_vec();
    } else if over || !holds {
        pipeline.record_egress_status(&host_port, status_code, resp_headers.get("retry-after"));
        let ts_ms = now_ms();
        let mut notes = Vec::new();
        if over {
            // Passed on unchanged: what would have read it is named on the row.
            for (applies, what) in [
                (held_at_intercept, "not held at Intercept"),
                (body_rule, "response rules not applied"),
                (hooked, "response hooks not run"),
            ] {
                if applies {
                    notes.push(format!(
                        "{what}: the response is over {MAX_ACCEPTED_BODY_BYTES} bytes"
                    ));
                }
            }
            pipeline.learn_cookies(&host, &resp_headers, ts_ms);
        } else {
            let head = HookHttpResponse {
                method: method_str.clone(),
                host: host_port.clone(),
                path: path_and_query.clone(),
                status_code,
                headers: resp_headers,
                body: Vec::new(),
            };
            let head = match hooked_response(&pipeline, &host, head, ts_ms).await {
                Ok(head) => head,
                Err(refusal) => return *refusal,
            };
            status_code = head.status_code;
            resp_headers = head.headers;
        }
        // Status and header rules apply whatever the size; the body is not here to edit.
        let resp_trace = rewrite.apply_response_head(
            &method_str,
            &host_port,
            &path_and_query,
            &mut status_code,
            &mut resp_headers,
            rewrite_in_scope,
        );
        emit_rewrite_trace(&state.bus, &host_port, &path_and_query, &resp_trace);
        edited |= !resp_trace.is_empty();
        resp_headers.remove("transfer-encoding");
        let mut client_headers = resp_headers.clone();
        if parts.version == Version::HTTP_2 {
            strip_connection_specific(&mut client_headers);
        }
        let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
        let exchange = relay::Exchange {
            state: Arc::clone(&state),
            pipeline,
            policy,
            pending: in_flight.take(),
            record_this,
            started,
            ts_ms,
            scheme: scheme_str,
            upstream_tls,
            host,
            host_port,
            port,
            method: method_str,
            path_and_query,
            status_code,
            request_headers: req_headers,
            request_body: Bytes::from(req_bytes),
            response_headers: resp_headers,
            tool: traffic_tool(state.from_crawler),
            http_version,
            edited,
            answered_here: false,
            remote_ip,
            upstream_cert_error,
            notes,
            response_cut: false,
        };
        let capture_limit = state.config.max_body_bytes.min(MAX_ACCEPTED_BODY_BYTES);
        let download = relay::Download {
            prefix: resp_bytes,
            upstream: resp_body,
            upstream_version,
            capture_limit,
            checkin,
        };
        let head = relay::Head {
            status,
            headers: &client_headers,
            as_received: &resp_as_received,
        };
        return relay::pass_on(exchange, work, download, &head);
    } else if cut.is_none() {
        checkin.done();
    }
    // Read whole: it may now be held at Intercept, which a stop has nothing to do with.
    drop(work);
    drop(slot);
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
    pipeline.record_egress_status(&host_port, status_code, resp_headers.get("retry-after"));

    // Unpack a compressed body the operator will read (response breakpoint) or a body rule will
    // edit, so hold, rules, recording and client all see the same plain bytes.
    let response_exchange = InterceptExchange {
        method: &method_str,
        host: &host_port,
        path: &path_and_query,
        scheme: scheme_str,
        in_scope: intercept_in_scope,
        has_params: request_has_params(&path_and_query, &req_headers, &req_bytes),
        request_intercepted,
        intercept_response,
        http_version,
        request: Some(ExchangeRequest {
            headers: &req_headers,
            body: &req_bytes,
        }),
    };
    if resp_headers.contains("content-encoding")
        && ((!never_held
            && state.intercept.will_hold(
                InterceptPhase::Response,
                &response_exchange,
                Some(status_code),
                &resp_headers,
            ))
            || rewrite.response_body_rule_applies(
                &method_str,
                &host_port,
                &path_and_query,
                status_code,
                rewrite_in_scope,
            ))
    {
        encoding::unpack_body(&mut resp_headers, &mut resp_bytes, MAX_ACCEPTED_BODY_BYTES);
    }

    // 2c. Zero-Leak response echo redaction before hooks/rewrite/intercept/storage/client return
    let withheld = vault_injected.as_ref().and_then(|inj| {
        if let Some(trailers) = &mut resp_trailers {
            *trailers = relay::masked(trailers, &inj.redactor);
        }
        redact_response_with_vault(&inj.redactor, &mut resp_headers, &mut resp_bytes)
    });
    let withheld = withheld.or_else(|| {
        withheld_stream.then(|| {
            "response body withheld: this event stream cannot be searched for injected secrets"
                .to_string()
        })
    });

    // 2d. Pipeline response controls: response hooks and Set-Cookie ingestion into SessionJar
    let ts_ms = now_ms();
    let hook_resp = HookHttpResponse {
        method: method_str.clone(),
        host: host_port.clone(),
        path: path_and_query.clone(),
        status_code,
        headers: resp_headers,
        body: resp_bytes,
    };
    let hook_resp = match hooked_response(&pipeline, &host, hook_resp, ts_ms).await {
        Ok(response) => response,
        Err(refusal) => return *refusal,
    };
    status_code = hook_resp.status_code;
    resp_headers = hook_resp.headers;
    resp_bytes = hook_resp.body;

    // 3. Response-phase compiled rewrite rules. A body that is still packed is no text for a
    // rule to change.
    let still_packed = if resp_headers.contains("content-encoding")
        && rewrite.response_body_rule_applies(
            &method_str,
            &host_port,
            &path_and_query,
            status_code,
            rewrite_in_scope,
        ) {
        encoding::try_unpack_body(&mut resp_headers, &mut resp_bytes, MAX_ACCEPTED_BODY_BYTES).err()
    } else {
        None
    };
    let resp_trace = if still_packed.is_some() {
        rewrite.apply_response_head(
            &method_str,
            &host_port,
            &path_and_query,
            &mut status_code,
            &mut resp_headers,
            rewrite_in_scope,
        )
    } else {
        rewrite.apply_response(
            &method_str,
            &host_port,
            &path_and_query,
            &mut status_code,
            &mut resp_headers,
            &mut resp_bytes,
            rewrite_in_scope,
        )
    };
    let still_packed = still_packed
        .map(|err| format!("body rules not applied: the response could not be unpacked: {err}"));
    emit_rewrite_trace(&state.bus, &host_port, &path_and_query, &resp_trace);
    edited |= !resp_trace.is_empty();

    // 4. Response-phase interactive intercept breakpoint
    let response_resolution = if never_held {
        None
    } else {
        state
            .intercept
            .maybe_pause(
                InterceptPhase::Response,
                &response_exchange,
                Some(status_code),
                &resp_headers,
                &resp_bytes,
            )
            .await
    };
    // A dropped response is still recorded as received; the client gets the drop page.
    let mut dropped_reason = None;
    match response_resolution {
        None | Some(InterceptResolution::Forward { .. }) => {}
        Some(InterceptResolution::Modify {
            status_code: new_st,
            headers,
            body_b64,
            ..
        }) => {
            if let Some(st) = new_st {
                status_code = st;
            }
            resp_headers = headers;
            if let Some(b64) = body_b64 {
                match intercept::decode_body_b64(&b64) {
                    Ok(bytes) => resp_bytes = bytes,
                    Err(err) => return error_response(StatusCode::BAD_REQUEST, &err),
                }
            }
            edited = true;
        }
        Some(InterceptResolution::Drop { reason }) => dropped_reason = Some(reason),
    }

    frame_response(
        &mut resp_headers,
        status_code,
        &method_str,
        resp_bytes.len(),
        upstream_version,
    );

    // 5. Persist the exchange, and feed the Logger and site map.
    let dropped = dropped_reason.as_deref().map(|reason| {
        let reason = reason.trim();
        if reason.is_empty() {
            "response dropped at Intercept".to_string()
        } else {
            format!("response dropped at Intercept: {reason}")
        }
    });
    let resp_bytes_obj = Bytes::from(resp_bytes);
    let failed = cut.is_some();
    let exchange = relay::Exchange {
        state: Arc::clone(&state),
        pipeline,
        policy,
        pending: in_flight.take(),
        record_this,
        started,
        ts_ms,
        scheme: scheme_str,
        upstream_tls,
        host,
        host_port,
        port,
        method: method_str,
        path_and_query,
        status_code,
        request_headers: req_headers,
        request_body: Bytes::from(req_bytes),
        response_headers: resp_headers,
        tool: traffic_tool(state.from_crawler),
        http_version,
        edited,
        answered_here: false,
        remote_ip,
        upstream_cert_error,
        response_cut: cut.is_some(),
        notes: withheld
            .into_iter()
            .chain(too_large)
            .chain(still_packed)
            .chain(cut)
            .collect(),
    };
    let (method_str, mut resp_headers) =
        exchange.record(&resp_bytes_obj, dropped, failed, duration_ms);

    if let Some(reason) = dropped_reason {
        return intercept_dropped_response(&reason);
    }

    // The client may speak the other HTTP version than the upstream did.
    if (parts.version == Version::HTTP_2) != (upstream_version == Version::HTTP_2) {
        frame_response(
            &mut resp_headers,
            status_code,
            &method_str,
            resp_bytes_obj.len(),
            parts.version,
        );
    }
    // A length would leave no room for them in HTTP/1.
    if resp_trailers.is_some() {
        resp_headers.remove("content-length");
    }
    let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
    let mut client_resp = Response::builder().status(status);
    for (name, value) in resp_as_received.lines(&resp_headers) {
        client_resp = client_resp.header(name, value);
    }
    client_resp
        .body(relay::with_trailers(resp_bytes_obj, resp_trailers))
        .unwrap_or_else(|_| {
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "response build failed")
        })
}

/// The assessment User-Agent, when one is set for the upgrade's origin.
fn apply_identity_to_upgrade(
    req: &mut Request<Incoming>,
    pipeline: &ProxyPipelineControls,
    target_url: &str,
) {
    let mut identity = HeaderList::default();
    if let Some(agent) =
        apply_assessment_identity_ua(&mut identity, target_url, &pipeline.identity_rules)
        && let Ok(value) = hyper::header::HeaderValue::from_str(&agent)
    {
        req.headers_mut().insert(hyper::header::USER_AGENT, value);
    }
}

/// The response after the pipeline's hooks and cookie jar; the answer to give instead when a
/// hook failed or a stop came.
async fn hooked_response(
    pipeline: &ProxyPipelineControls,
    origin: &str,
    response: HookHttpResponse,
    now_ms: i64,
) -> Result<HookHttpResponse, Box<Response<ProxyBody>>> {
    let running = pipeline.process_response(origin, response, now_ms);
    let refusal = |why: String| Box::new(error_response(StatusCode::BAD_GATEWAY, &why));
    policy::stop::run(policy::stop::WorkKind::Request, running)
        .await
        .map_err(|stop| refusal(stop.to_string()))?
        .map_err(|err| refusal(format!("response hook error: {err}")))
}

async fn handle_websocket_upgrade(
    req: &mut Request<Incoming>,
    state: Arc<ProxyState>,
    route: dial::Route,
    (host_port, asked): (&str, &AskedHosts),
    path_and_query: &str,
    upstream_tls: bool,
) -> Response<ProxyBody> {
    let tcp = match route.connect(true).await {
        Ok(s) => s,
        Err(err) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                &format!("websocket upstream connect failed: {err}"),
            );
        }
    };

    let remote_ip = route.remote_ip(&tcp);
    let timeouts = route.timeouts();
    let opened = route.opened();
    let mut req_headers = capture_headers(req.headers());
    // Without an extension offer the server cannot pick permessage-deflate, so frames stay
    // plain text that History, Intercept and rewrite rules can read.
    req_headers.remove("sec-websocket-extensions");
    let mut raw_handshake = format!("GET {path_and_query} HTTP/1.1\r\n").into_bytes();
    if !req_headers.contains("host") {
        raw_handshake.extend_from_slice(format!("Host: {host_port}\r\n").as_bytes());
    }
    for (k, v) in AsReceived::of(req.headers()).lines(&req_headers) {
        if !k.eq_ignore_ascii_case("proxy-connection") {
            for part in [k.as_bytes(), b": ", v, b"\r\n"] {
                raw_handshake.extend_from_slice(part);
            }
        }
    }
    raw_handshake.extend_from_slice(b"\r\n");

    if upstream_tls {
        let tls = match route.tls(tcp, &[], None).await {
            Ok(tls) => tls,
            Err(err) => {
                return error_response(
                    StatusCode::BAD_GATEWAY,
                    &format!("websocket TLS connect failed: {err}"),
                );
            }
        };
        complete_ws_tunnel(
            req,
            tls.stream,
            raw_handshake,
            state,
            (host_port, asked, TrafficScheme::Https),
            (tls.cert_error, remote_ip, timeouts, opened),
            path_and_query,
            req_headers,
        )
        .await
    } else {
        complete_ws_tunnel(
            req,
            tcp,
            raw_handshake,
            state,
            (host_port, asked, TrafficScheme::Http),
            (None, remote_ip, timeouts, opened),
            path_and_query,
            req_headers,
        )
        .await
    }
}

/// How long the body of a refused WebSocket may take where the workspace sets no limit.
const REFUSED_UPGRADE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

#[allow(clippy::too_many_arguments)]
async fn complete_ws_tunnel<S>(
    req: &mut Request<Incoming>,
    mut upstream: S,
    raw_handshake: Vec<u8>,
    state: Arc<ProxyState>,
    (host_port, asked, scheme): (&str, &AskedHosts, TrafficScheme),
    (cert_error, remote_ip, timeouts, opened): (
        Option<String>,
        String,
        TargetTimeouts,
        dial::OpenTo,
    ),
    path_and_query: &str,
    req_headers: HeaderList,
) -> Response<ProxyBody>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ws_scheme = if scheme == TrafficScheme::Https {
        "wss"
    } else {
        "ws"
    };
    let ws_url = format!("{ws_scheme}://{host_port}{path_and_query}");
    // Same rule as plain HTTP: when out-of-scope traffic passes through unrecorded, path and
    // protocol scope rules decide whether this connection and its frames are recorded.
    let in_scope = |judge: fn(&ScopePolicy, &str) -> bool| {
        let policy = state.scope_snapshot();
        judge(&policy, &ws_url)
            && asked.all_urls(ws_scheme, path_and_query, |url| judge(&policy, url))
    };
    let record_this = !state.passthrough_out_of_scope || in_scope(ScopePolicy::url_in_scope);
    let mut pending = InFlightSlot::default();
    if record_this
        && let Err(why) = pending.begin(
            &state,
            &ExchangeStart {
                scheme: scheme.as_http_str().unwrap_or("http"),
                host_port,
                method: "GET",
                path_and_query,
                headers: &req_headers,
                body: &[],
                body_omitted: None,
                tool: traffic_tool(state.from_crawler),
                http_version: "HTTP/1.1",
            },
        )
    {
        return error_response(StatusCode::SERVICE_UNAVAILABLE, &why);
    }
    AsReceived::of(req.headers()).say(&mut pending, "request");
    if state.stopped.is_now() {
        return pending.fail_with_response(stopped_response()).await;
    }
    if upstream.write_all(&raw_handshake).await.is_err() || upstream.flush().await.is_err() {
        return pending
            .fail_with_response(error_response(
                StatusCode::BAD_GATEWAY,
                "websocket handshake write failed",
            ))
            .await;
    }

    let mut header_buf = Vec::new();
    let mut tmp = [0_u8; 1024];
    let answer_by = timeouts
        .first_byte()
        .map(|limit| tokio::time::Instant::now() + limit);
    let header_end = loop {
        let read = upstream.read(&mut tmp);
        let read = match answer_by {
            Some(at) => tokio::time::timeout_at(at, read)
                .await
                .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into())),
            None => read.await,
        };
        match read {
            Err(late) if late.kind() == std::io::ErrorKind::TimedOut => {
                return pending
                    .fail_with_response(error_response(
                        StatusCode::BAD_GATEWAY,
                        "websocket handshake timed out",
                    ))
                    .await;
            }
            Ok(0) | Err(_) => {
                return pending
                    .fail_with_response(error_response(
                        StatusCode::BAD_GATEWAY,
                        "websocket handshake EOF",
                    ))
                    .await;
            }
            Ok(n) => {
                header_buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = header_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if header_buf.len() > 32 * 1024 {
                    return pending
                        .fail_with_response(error_response(
                            StatusCode::BAD_GATEWAY,
                            "websocket header too large",
                        ))
                        .await;
                }
            }
        }
    };

    let mut lines = header_buf[..header_end].split(|b| *b == b'\n');
    let status_line = String::from_utf8_lossy(lines.next().unwrap_or_default());
    let status_num = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(502);

    let mut resp_headers = HeaderList::new();
    let mut received = hyper::HeaderMap::new();
    for line in lines {
        if let Some(colon) = line.iter().position(|b| *b == b':') {
            let key = line[..colon].trim_ascii();
            let value = line[colon + 1..].trim_ascii();
            if let (Ok(name), Ok(value)) = (
                hyper::header::HeaderName::from_bytes(key),
                hyper::header::HeaderValue::from_bytes(value),
            ) {
                received.append(name, value);
            }
            resp_headers.push(String::from_utf8_lossy(key), String::from_utf8_lossy(value));
        }
    }
    let resp_as_received = AsReceived::of(&received);
    resp_as_received.say(&mut pending, "response");

    state.pipeline_snapshot().record_egress_status(
        host_port,
        status_num,
        resp_headers.get("retry-after"),
    );

    let mut opened_socket = None;
    let mut body = Bytes::new();
    // Why the whole of a refusal's body is not here.
    let mut cut = None;
    if status_num == 101 {
        opened_socket = Some((upstream, header_buf[header_end..].to_vec()));
    } else {
        let mut refusal = raw_http::RawConn::new(raw_http::RawLink {
            io: Box::new(PrefixedStream {
                prefix: Bytes::from(header_buf),
                inner: upstream,
            }),
            cert_error: None,
            remote_ip: String::new(),
            timeouts,
        });
        let read = tokio::select! {
            read = refusal.read_answer(REFUSED_UPGRADE_TIMEOUT, false) => {
                read.map_err(|err| err.to_string())
            }
            () = state.stopped.wait() => Err(STOPPED.to_string()),
        };
        match read {
            Ok(answer) => {
                let over =
                    !answer.reusable && answer.body.len() == raw_http::MAX_RAW_RESPONSE_BYTES;
                cut = answer.cut.or_else(|| {
                    over.then(|| {
                        format!(
                            "{CUT_BODY_REASON} after {} bytes: that is the most that is read of a \
                             refused WebSocket",
                            answer.body.len()
                        )
                    })
                });
                body = Bytes::from(answer.body);
            }
            Err(why) => cut = Some(format!("{CUT_BODY_REASON}: {why}")),
        }
        // Its chunks are undone, and a cut one is shorter than it said.
        frame_response(
            &mut resp_headers,
            status_num,
            "GET",
            body.len(),
            Version::HTTP_11,
        );
    }

    let traffic_id = pending.take().and_then(|row| {
        // Pinned until the row names it.
        let blob_pin = domain::blobs::pin();
        let mut unstored = replay::Unstored::default();
        let response_blob_hash = maybe_store_blob(&state, &body, &blob_pin).unwrap_or_else(|err| {
            unstored.add("response", &err);
            None
        });
        let coding = resp_headers.get_joined("content-encoding");
        let resp_text = if status_num == 101 {
            "websocket-upgrade".to_string()
        } else if cut.is_some() {
            encoding::decode_cut_body_for_text(coding.as_deref(), &body)
        } else {
            encoding::decode_body_for_text(coding.as_deref(), &body)
        };
        let whole = cut.is_none() && unstored.failed.is_empty();
        let record = TrafficRecord {
            request_body_missing: false,
            id: 0,
            timestamp_ms: now_ms(),
            method: "GET".to_string(),
            host: host_port.to_string(),
            path: path_and_query.to_string(),
            status_code: status_num,
            request_blob_hash: None,
            response_blob_hash,
            request_headers_json: req_headers.to_json(),
            response_headers_json: resp_headers.to_json(),
            scheme,
            tool: traffic_tool(state.from_crawler),
            http_version: "HTTP/1.1".to_string(),
            state: if whole {
                TrafficState::Complete
            } else {
                TrafficState::Failed
            },
            state_reason: cut
                .into_iter()
                .chain(unstored.notes)
                .collect::<Vec<_>>()
                .join("; "),
        };
        let completion = row.complete(&record, "", &resp_text, 0);
        drop(blob_pin);
        match completion {
            in_flight::Completion::Recorded(id) => {
                let _ = state.store.set_traffic_provenance(
                    id,
                    &domain::store::TrafficProvenance {
                        edited: false,
                        remote_ip,
                        listener_port: Some(state.listen_port),
                    },
                );
                state.bus.publish_with_payload(
                    Actor::System,
                    EventKind::TrafficExchangeCaptured,
                    format!("GET {host_port}{path_and_query} -> {status_num}"),
                    json!({
                        "traffic_id": id,
                        "method": "GET",
                        "host": host_port,
                        "path": path_and_query,
                        "status": status_num,
                    }),
                );
                Some(id)
            }
            in_flight::Completion::Gone => {
                // The pending row was deleted meanwhile: nothing names the body just written.
                if let Some(hash) = record.response_blob_hash {
                    let _ = state.store.discard_blobs(&[hash], &state.blobs);
                }
                None
            }
            in_flight::Completion::Failed => None,
        }
    });
    if let (Some(id), Some(err)) = (traffic_id, cert_error.as_deref()) {
        note_unverified_tls(&state.store, id, err);
    }

    if let Some((upstream, trailing)) = opened_socket {
        let on_upgrade = hyper::upgrade::on(req);
        // For WebSocket rules marked "only in-scope items": a declared scope only.
        let in_scope = in_scope(ScopePolicy::url_in_declared_scope);
        // Frames that pass through are not held or changed either.
        let control =
            if state.passthrough_out_of_scope && asked.any_outside(&state.scope_snapshot()) {
                WsInterceptController::new(state.bus.clone())
            } else {
                state.ws.clone()
            };
        let relay = WsRelayContext {
            store: state.store.clone(),
            blobs: state.blobs.clone(),
            bus: state.bus.clone(),
            control,
            traffic_id,
            url: ws_url,
            request_headers_json: req_headers.to_json(),
            record: record_this,
            in_scope,
            from_crawler: state.from_crawler,
        };
        let relaying = Arc::clone(&state);
        tokio::spawn(async move {
            let _relay = relaying.stopped.relay();
            let Ok(upgraded) = on_upgrade.await else {
                return;
            };
            let client = TokioIo::new(upgraded);
            let refusal = || relaying.refusal(&opened);
            let refused = relaying.no_longer_allowed(&opened);
            relay_ws_connection(
                client, upstream, timeouts, trailing, relay, &refusal, refused,
            )
            .await;
        });
    }

    let mut answer =
        Response::builder().status(StatusCode::from_u16(status_num).unwrap_or(StatusCode::OK));
    for (name, value) in resp_as_received.lines(&resp_headers) {
        answer = answer.header(name, value);
    }
    answer
        .body(full(body))
        .unwrap_or_else(|_| error_response(StatusCode::BAD_GATEWAY, "ws upgrade response failed"))
}

async fn handle_connect(
    mut req: Request<Incoming>,
    state: Arc<ProxyState>,
    peer: SocketAddr,
) -> Response<ProxyBody> {
    let has_key = state.client_key.is_in(req.headers());
    req.headers_mut().remove(hyper::header::PROXY_AUTHORIZATION);
    let Some(authority) = req.uri().authority() else {
        return error_response(StatusCode::BAD_REQUEST, "CONNECT missing authority");
    };
    let host = authority.host().to_string();
    let port = match named_port(authority, 443) {
        Ok(port) => port,
        Err(why) => return error_response(StatusCode::BAD_REQUEST, &why),
    };
    // What the client calls itself, to tell one that refuses the certificate from another.
    let client_name = req
        .headers()
        .get(hyper::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map_or_else(
            || peer.ip().to_string(),
            |agent| agent.chars().take(200).collect(),
        );
    let plan = match plan_tls_target(&state, &host, port).await {
        Ok(plan) => plan,
        Err(refusal) => {
            if !matches!(refusal, Refusal::Own(_)) {
                return refusal.into_response();
            }
            // A tunnel to Penta itself; one that would be decrypted is refused at its first
            // request instead.
            let headers = capture_headers(req.headers());
            let mut in_flight = connect_row(&state, &host, port, &headers, req.version());
            return in_flight.fail_with_response(refusal.into_response()).await;
        }
    };

    tokio::spawn(async move {
        let (headers, version) = (capture_headers(req.headers()), req.version());
        let Ok(upgraded) = hyper::upgrade::on(req).await else {
            return;
        };
        let mut client = TokioIo::new(upgraded);
        match plan {
            TlsPlan::Tunnel(upstream, timeouts, opened) => {
                let mut upstream = reach::TimedStream::new(upstream, timeouts);
                state
                    .relay_tunnel(&mut client, &mut upstream, &opened)
                    .await;
            }
            TlsPlan::Mitm(server_cfg) => {
                let mut first = [0_u8; 1];
                let read = tokio::select! {
                    read = tokio::time::timeout(FIRST_BYTE_TIMEOUT, client.read(&mut first)) => read,
                    () = state.stopped.wait() => return,
                };
                let unread = match read {
                    // Opened ahead of need, and not needed.
                    Ok(Ok(0) | Err(_)) => None,
                    Ok(Ok(_)) => {
                        let target = (host.clone(), port);
                        let mut seen = vec![first[0]];
                        let http = first[0] != TLS_HANDSHAKE_RECORD
                            && tokio::select! {
                                http = tokio::time::timeout(
                                    CLIENT_HELLO_TIMEOUT,
                                    starts_a_request(&mut client, &mut seen),
                                ) => http.unwrap_or(false),
                                () = state.stopped.wait() => return,
                            };
                        let client = PrefixedStream {
                            prefix: Bytes::from(seen),
                            inner: client,
                        };
                        let state = Arc::clone(&state);
                        if first[0] == TLS_HANDSHAKE_RECORD {
                            serve_mitm(client, server_cfg, state, target, client_name, has_key)
                                .await;
                            None
                        } else if !http {
                            Some("what the client sent is neither TLS nor HTTP".to_string())
                        } else {
                            // As a browser does for `ws://`.
                            serve_tunnel(client, state, target, false, has_key)
                                .await
                                .map(|why| {
                                    format!("what the client sent is neither TLS nor HTTP: {why}")
                                })
                        }
                    }
                    Err(_) => Some(format!(
                        "the client sent nothing within {} seconds: Penta reads TLS and HTTP, \
                         where the client speaks first",
                        FIRST_BYTE_TIMEOUT.as_secs()
                    )),
                };
                if let Some(why) = unread
                    && let Some(row) = connect_row(&state, &host, port, &headers, version).take()
                {
                    row.fail(&why);
                }
            }
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .body(full(Bytes::new()))
        .unwrap_or_else(|_| {
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "connect response failed")
        })
}

/// The row of a `CONNECT` that came to nothing, for the caller to fail with the reason.
fn connect_row(
    state: &Arc<ProxyState>,
    host: &str,
    port: u16,
    headers: &HeaderList,
    version: Version,
) -> InFlightSlot {
    let mut row = InFlightSlot::default();
    let _ = row.begin(
        state,
        &ExchangeStart {
            scheme: "https",
            host_port: &format!("{host}:{port}"),
            method: "CONNECT",
            path_and_query: "",
            headers,
            body: &[],
            body_omitted: None,
            tool: traffic_tool(state.from_crawler),
            http_version: in_flight::version_label(version),
        },
    );
    row
}

/// What the proxy does with a connection to `host:port` (CONNECT or invisible TLS).
enum TlsPlan {
    /// Blind tunnel to this upstream connection: TLS stays end to end and nothing is recorded.
    Tunnel(RouteStream, TargetTimeouts, dial::OpenTo),
    /// Serve the requests inside, decrypted with this leaf config when they are in TLS.
    Mitm(Arc<rustls::ServerConfig>),
}

/// Why a connection was refused: a CONNECT answers with it, invisible TLS logs it.
enum Refusal {
    Denied(String),
    /// The target is Penta itself.
    Own(String),
    Failed(StatusCode, String),
}

impl Refusal {
    fn reason(&self) -> &str {
        match self {
            Self::Denied(reason) | Self::Own(reason) | Self::Failed(_, reason) => reason,
        }
    }

    fn into_response(self) -> Response<ProxyBody> {
        match self {
            Self::Denied(reason) | Self::Own(reason) => denied_response(&reason),
            Self::Failed(status, reason) => error_response(status, &reason),
        }
    }
}

/// Pass-through hosts and out-of-scope targets (with passthrough on) are tunneled; other targets
/// must be allowed by scope and asset-intercept rules and are decrypted with a CA-signed leaf.
async fn plan_tls_target(state: &ProxyState, host: &str, port: u16) -> Result<TlsPlan, Refusal> {
    let pipeline = state.pipeline_snapshot();
    let host_port = format!("{host}:{port}");
    let policy = state.scope_snapshot();
    let tls_passthrough = state.upstream_snapshot().is_tls_passthrough(host, port)
        && (state.passthrough_out_of_scope
            || matches!(
                policy.evaluate_host(&host_port, ActionRisk::Active),
                PolicyDecision::Allow
            ));
    if tls_passthrough || (state.passthrough_out_of_scope && !policy.in_scope(&host_port)) {
        return connect_passthrough(state, &policy, host, port, &host_port)
            .await
            .map(|(stream, route)| TlsPlan::Tunnel(stream, route.timeouts(), route.opened()));
    }
    match policy.evaluate_host(&host_port, ActionRisk::Active) {
        PolicyDecision::Allow => {}
        PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
            return Err(Refusal::Denied(reason));
        }
    }
    pipeline
        .check_asset_intercept(&host_port, None)
        .map_err(Refusal::Denied)?;
    state
        .ca
        .server_config_for_host(host)
        .map(TlsPlan::Mitm)
        .map_err(|err| {
            Refusal::Failed(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("MITM cert error: {err}"),
            )
        })
}

/// Decrypt a client connection with `server_cfg` (ALPN `h2` and `http/1.1`) and serve it as
/// [`serve_tunnel`] does.
async fn serve_mitm<S>(
    client: S,
    server_cfg: Arc<rustls::ServerConfig>,
    state: Arc<ProxyState>,
    target: (String, u16),
    client_name: String,
    has_key: bool,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let port = target.1;
    let bare = target.0.trim_matches(['[', ']']);
    let tls = match TlsAcceptor::from(server_cfg).accept(client).await {
        Ok(tls) => tls,
        Err(err) => {
            state
                .tls_refusals
                .note(bare, port, &client_name, &err, &state.bus);
            return;
        }
    };
    state.tls_refusals.accepted(bare, port, &client_name);
    serve_tunnel(tls, state, target, true, has_key).await;
}

/// Serve every request of a client connection to `target` through [`forward_http_request`],
/// HTTP/1.1 or HTTP/2 as the client chose, whether it came in TLS (`https`) or plain. HTTP/1
/// upgrades (WebSocket) work; extended CONNECT is not offered on HTTP/2. When the proxy stops it
/// ends after the requests in hand. Returns why, when what came first is not HTTP.
async fn serve_tunnel<S>(
    client: S,
    state: Arc<ProxyState>,
    target: (String, u16),
    https: bool,
    has_key: bool,
) -> Option<String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let stopped = state.stopped.clone();
    let pool = Arc::new(pool::Pool::default());
    let served = Arc::new(AtomicBool::new(false));
    let serving = Arc::clone(&served);
    let svc = service_fn(move |mut req: Request<Incoming>| {
        serving.store(true, Ordering::Relaxed);
        let state = Arc::clone(&state);
        let target = target.clone();
        let pool = Arc::clone(&pool);
        // Some clients repeat it inside the tunnel. Another one is the target's business.
        if state.device.is_some() || state.client_key.is_in(req.headers()) {
            req.headers_mut().remove(hyper::header::PROXY_AUTHORIZATION);
        }
        async move {
            if state.stopped.is_now() {
                return Ok(stopped_response());
            }
            let resp = forward_http_request(req, state, &pool, Some(target), https, has_key).await;
            Ok::<_, hyper::Error>(resp)
        }
    });
    let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    builder
        .http2()
        .max_header_list_size(pool::MAX_HEADER_LIST_BYTES);
    let conn = builder.serve_connection_with_upgrades(TokioIo::new(client), svc);
    let mut conn = std::pin::pin!(conn);
    tokio::select! {
        ended = conn.as_mut() => ended
            .err()
            .filter(|_| !served.load(Ordering::Relaxed))
            .and_then(|err| {
                let err = err.downcast_ref::<hyper::Error>()?;
                err.is_parse().then(|| err.to_string())
            }),
        () = stopped.wait() => {
            conn.as_mut().graceful_shutdown();
            let _ = conn.as_mut().await;
            None
        }
    }
}

/// Dial a target whose bytes are relayed untouched: a host outside the scope, or a TLS
/// pass-through host. The denylist and asset-intercept rules always refuse. Out of scope, the
/// address rules of authorized browsing apply. Either way an upstream proxy whose rule matches
/// the host carries the connection. What is relayed over it keeps the returned route's limits.
async fn connect_passthrough(
    state: &ProxyState,
    policy: &ScopePolicy,
    host: &str,
    port: u16,
    host_port: &str,
) -> Result<(RouteStream, Route), Refusal> {
    let pipeline = state.pipeline_snapshot();
    if policy.denies(host_port) {
        return Err(Refusal::Denied(format!(
            "target '{host_port}' matches workspace denylist"
        )));
    }
    pipeline
        .check_asset_intercept(host_port, None)
        .map_err(Refusal::Denied)?;
    let upstream = state.upstream_snapshot();
    let routed = if policy.in_scope(host_port) {
        state
            .route(
                policy,
                &pipeline,
                &upstream,
                host,
                port,
                ActionRisk::Passive,
            )
            .await
    } else {
        dial::browse(policy, &state.resolver, &pipeline, &upstream, host, port)
            .await
            .and_then(|route| state.within_reach(route, host))
    };
    let route = routed.map_err(|err| match err {
        dial::RouteError::Target(
            err @ (DnsPinError::ResolveFailed { .. } | DnsPinError::NoAddresses { .. }),
        ) => Refusal::Failed(StatusCode::BAD_GATEWAY, err.to_string()),
        dial::RouteError::Target(err) => Refusal::Denied(err.to_string()),
        dial::RouteError::Refused(reason) => Refusal::Denied(reason),
        dial::RouteError::Own(reason) => Refusal::Own(reason),
    })?;
    match route.connect(true).await {
        Ok(stream) => Ok((stream, route)),
        Err(err) => Err(Refusal::Failed(
            StatusCode::BAD_GATEWAY,
            format!("upstream connect failed: {err}"),
        )),
    }
}

/// Relay an out-of-scope plain-HTTP request untouched: no recording, intercept, or rewrite. What
/// follows an upgrade (WebSocket) is relayed as a tunnel is.
async fn passthrough_http(
    mut req: Request<Incoming>,
    state: Arc<ProxyState>,
    (stream, route): (RouteStream, Route),
    host_port: &str,
    path_and_query: &str,
) -> Response<ProxyBody> {
    let (mut sender, conn) = match hyper::client::conn::http1::handshake(TokioIo::new(stream)).await
    {
        Ok(pair) => pair,
        Err(err) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                &format!("upstream HTTP handshake failed: {err}"),
            );
        }
    };
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });
    let timeouts = route.timeouts();
    let client = hyper::upgrade::on(&mut req);
    let (mut parts, body) = req.into_parts();
    parts.uri = match path_and_query.parse::<Uri>() {
        Ok(uri) => uri,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, &err.to_string()),
    };
    parts.headers.remove("proxy-connection");
    if !parts.headers.contains_key(hyper::header::HOST)
        && let Ok(value) = hyper::header::HeaderValue::from_str(host_port)
    {
        parts.headers.insert(hyper::header::HOST, value);
    }
    let answer = sender.send_request(Request::from_parts(parts, body));
    let failed = match timeouts.answer(answer).await {
        Ok(Ok(mut resp)) if resp.status() == StatusCode::SWITCHING_PROTOCOLS => {
            let upstream = hyper::upgrade::on(&mut resp);
            let opened = route.opened();
            tokio::spawn(async move {
                let Ok((client, upstream)) = tokio::try_join!(client, upstream) else {
                    return;
                };
                let mut client = TokioIo::new(client);
                let mut upstream = reach::TimedStream::new(TokioIo::new(upstream), timeouts);
                state
                    .relay_tunnel(&mut client, &mut upstream, &opened)
                    .await;
            });
            return resp.map(|_| full(Bytes::new()));
        }
        Ok(Ok(resp)) => {
            return resp.map(|body| {
                Either::Right(relay::Streamed::Direct(reach::TimedBody::new(
                    body, timeouts,
                )))
            });
        }
        Ok(Err(err)) => err.to_string(),
        Err(late) => late.to_string(),
    };
    error_response(
        StatusCode::BAD_GATEWAY,
        &format!("upstream request failed: {failed}"),
    )
}

fn emit_rewrite_trace(bus: &EventBus, host: &str, path: &str, trace: &[RewriteTraceEntry]) {
    if trace.is_empty() {
        return;
    }
    bus.publish_with_payload(
        Actor::System,
        EventKind::TrafficRewritten,
        format!("Applied {} rewrite action(s) on {host}{path}", trace.len()),
        json!({ "host": host, "path": path, "trace": trace }),
    );
}

/// Stored in place of a response body that could not be decoded, and so could not be searched
/// for the secrets sent with its request.
const WITHHELD_BODY: &str =
    "[REDACTED: response body withheld, it could not be decoded after a vault secret was sent]";

/// Whether `body` is the placeholder for a body nobody could read. Two of them say nothing about
/// whether the responses were alike.
#[must_use]
pub fn is_withheld_body(body: &[u8]) -> bool {
    body == WITHHELD_BODY.as_bytes()
}

/// Scrub echoes of injected secrets from a response. Fails closed: when the body cannot be
/// decoded to its last byte it is replaced by a placeholder, and the reason is returned for the
/// history row.
pub fn redact_response_with_vault(
    redactor: &protect::ResponseRedactor,
    resp_headers: &mut HeaderList,
    resp_bytes: &mut Vec<u8>,
) -> Option<String> {
    if redactor.is_empty() {
        return None;
    }
    *resp_headers = redactor.redact_headers(resp_headers);
    // Every coding the body is under, in the order applied; chunking is already undone.
    let codings: Vec<String> = ["content-encoding", "transfer-encoding"]
        .iter()
        .filter_map(|name| resp_headers.get_joined(name))
        .flat_map(|value| {
            value
                .split(',')
                .map(|part| part.trim().to_ascii_lowercase())
                .collect::<Vec<_>>()
        })
        .filter(|part| !matches!(part.as_str(), "" | "identity" | "chunked"))
        .collect();
    let decoded = match codings.as_slice() {
        [] => Ok(None),
        // Nothing to decode: HEAD, 204 and 304 name a coding for a body they do not send.
        _ if resp_bytes.is_empty() => Ok(None),
        [coding] => {
            encoding::decode_whole_body(coding, resp_bytes, domain::blobs::MAX_BODY_BYTES).map(Some)
        }
        stacked => Err(encoding::EncodingError::UnsupportedEncoding(
            stacked.join(", "),
        )),
    };
    let decoded = match decoded {
        Ok(decoded) => decoded,
        Err(err) => {
            *resp_bytes = WITHHELD_BODY.as_bytes().to_vec();
            resp_headers.remove("content-encoding");
            resp_headers.set("content-length", resp_bytes.len().to_string());
            return Some(format!("response body withheld: {err}"));
        }
    };
    let (mut redacted, mut modified) =
        redactor.redact_bytes(decoded.as_deref().unwrap_or(resp_bytes));
    // A compressed body can also carry text beside its content (gzip names and comments).
    if !modified && decoded.is_some() && redactor.redact_bytes(resp_bytes).1 {
        redacted = decoded.unwrap_or_default();
        modified = true;
    }
    if modified {
        resp_headers.remove("content-encoding");
        *resp_bytes = redacted;
        resp_headers.set("content-length", resp_bytes.len().to_string());
    }
    None
}

fn extract_target(
    uri: &Uri,
    headers: &hyper::HeaderMap,
    mitm_host: Option<&(String, u16)>,
) -> Result<(String, u16, String), String> {
    if let Some((host, port)) = mitm_host {
        let pq = uri
            .path_and_query()
            .map_or_else(|| "/".to_string(), |p| p.as_str().to_string());
        return Ok((host.clone(), *port, pq));
    }

    if let Some(auth) = uri.authority() {
        let host = auth.host().to_string();
        let default_port = if uri.scheme_str() == Some("https") {
            443
        } else {
            80
        };
        let port = named_port(auth, default_port)?;
        let pq = uri
            .path_and_query()
            .map_or_else(|| "/".to_string(), |p| p.as_str().to_string());
        return Ok((host, port, pq));
    }

    if let Some(host_hdr) = headers
        .get(hyper::header::HOST)
        .and_then(|v| v.to_str().ok())
    {
        let authority = replay::bare_authority(host_hdr.trim())
            .ok_or_else(|| format!("Host '{host_hdr}' is not a host[:port]"))?;
        let (host, port) = (authority.host().to_string(), named_port(&authority, 80)?);
        let pq = uri
            .path_and_query()
            .map_or_else(|| "/".to_string(), |p| p.as_str().to_string());
        return Ok((host, port, pq));
    }

    Err("proxy request missing target host".to_string())
}

/// The port `authority` names, or `default` when it names none.
fn named_port(authority: &hyper::http::uri::Authority, default: u16) -> Result<u16, String> {
    let written = authority.as_str();
    let host_port = written.rsplit_once('@').map_or(written, |(_, rest)| rest);
    let port = host_port.rsplit_once(':').map_or("", |(_, port)| port);
    // None at all, the last `:` of an IPv6 address, or one with nothing after it.
    if port.is_empty() || port.ends_with(']') {
        return Ok(default);
    }
    authority
        .port_u16()
        .ok_or_else(|| format!("'{authority}' names a port that is not one"))
}

/// Store `data` when bodies are recorded, and note on the store whether it could be written.
fn maybe_store_blob(
    state: &ProxyState,
    data: &Bytes,
    pin: &domain::blobs::BlobPin,
) -> Result<Option<String>, domain::BlobError> {
    let stored = put_body(state, data, pin);
    if !matches!(stored, Ok(None)) {
        state.store.note_body_write(stored.as_ref().err());
    }
    stored
}

fn put_body(
    state: &ProxyState,
    data: &Bytes,
    pin: &domain::blobs::BlobPin,
) -> Result<Option<String>, domain::BlobError> {
    if !state.config.record_bodies || data.is_empty() {
        return Ok(None);
    }
    if data.len() > state.config.max_body_bytes {
        return Err(domain::BlobError::TooLarge {
            size: data.len(),
            limit: state.config.max_body_bytes,
        });
    }
    state.blobs.put(data, pin).map(Some)
}

/// Every header line as hyper received it: one pair per entry, in iteration order (insertion
/// order within a name), values that are not UTF-8 kept lossily rather than dropped.
pub(crate) fn capture_headers(headers: &hyper::HeaderMap) -> HeaderList {
    headers
        .iter()
        .map(|(k, v)| {
            (
                k.as_str(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect()
}

/// Whether a response whose body was cut still says enough by its headers alone: a redirect,
/// a challenge or a created resource.
fn headers_suffice(status: u16) -> bool {
    (300..400).contains(&status) || matches!(status, 201 | 401 | 407)
}

/// Take out of the `Cookie` lines every cookie that names a secret; what is kept goes in one
/// line, where the first stood.
fn drop_secret_cookies(headers: &mut hyper::HeaderMap) {
    use hyper::header::{COOKIE, HeaderValue};
    let names = |cookie: &[u8]| session::names_a_secret(&String::from_utf8_lossy(cookie));
    if !headers.get_all(COOKIE).iter().any(|v| names(v.as_bytes())) {
        return;
    }
    let kept = headers
        .get_all(COOKIE)
        .iter()
        .flat_map(|line| line.as_bytes().split(|byte| *byte == b';'))
        .map(<[u8]>::trim_ascii)
        .filter(|cookie| !cookie.is_empty() && !names(cookie))
        .collect::<Vec<_>>()
        .join(&b"; "[..]);
    match HeaderValue::from_bytes(&kept) {
        Ok(line) if !line.is_empty() => {
            headers.insert(COOKIE, line);
        }
        _ => {
            headers.remove(COOKIE);
        }
    }
}

/// Request framing for a forwarded or edited body: every `Content-Length`/`Transfer-Encoding`
/// line goes; on HTTP/1 `Content-Length` is set when there is a body or the method carries one.
/// HTTP/2 frames bodies itself, so it gets no length line and no connection-specific headers;
/// HTTP/1 gets the `Cookie` fields an HTTP/2 client split joined back into one line.
pub(crate) fn frame_request(
    headers: &mut HeaderList,
    method: &str,
    body_len: usize,
    version: Version,
) {
    headers.remove("transfer-encoding");
    headers.remove("content-length");
    if version == Version::HTTP_2 {
        strip_connection_specific(headers);
        return;
    }
    // HTTP/2 may split `Cookie` into several fields (RFC 9113 §8.2.3); HTTP/1 needs one line.
    if headers.get_all("cookie").nth(1).is_some() {
        let joined = headers.get_all("cookie").collect::<Vec<_>>().join("; ");
        headers.set("cookie", joined);
    }
    if body_len > 0
        || ["POST", "PUT", "PATCH"]
            .iter()
            .any(|m| m.eq_ignore_ascii_case(method))
    {
        headers.push("Content-Length", body_len.to_string());
    }
}

/// Response framing: like [`frame_request`], with `Content-Length` set on HTTP/1 unless the
/// status (1xx/204/304) or a HEAD request means no body. A HEAD or 304 answer keeps the length
/// the server named: it describes the body that was not sent.
pub(crate) fn frame_response(
    headers: &mut HeaderList,
    status: u16,
    request_method: &str,
    body_len: usize,
    version: Version,
) {
    headers.remove("transfer-encoding");
    let names_unsent_body = status == 304 || request_method.eq_ignore_ascii_case("HEAD");
    if !names_unsent_body {
        headers.remove("content-length");
    }
    if version == Version::HTTP_2 {
        strip_connection_specific(headers);
        return;
    }
    let bodiless = names_unsent_body || (100..200).contains(&status) || status == 204;
    if !bodiless {
        headers.push("Content-Length", body_len.to_string());
    }
}

/// Remove the headers HTTP/2 forbids (RFC 9113 §8.2.2); `TE: trailers` is the one `TE` kept.
fn strip_connection_specific(headers: &mut HeaderList) {
    headers.retain(|name, value| {
        !(["connection", "keep-alive", "proxy-connection", "upgrade"]
            .iter()
            .any(|h| name.eq_ignore_ascii_case(h))
            || (name.eq_ignore_ascii_case("te") && !value.trim().eq_ignore_ascii_case("trailers")))
    });
}

/// The request sent upstream. HTTP/2 carries the authority (the `Host` line, else `authority`)
/// as `:authority` and sends no `Host` line; HTTP/1 adds `Host` when it is missing. A `Host`
/// that is not a bare `host[:port]` is refused for HTTP/2 rather than spliced into the URI,
/// where it could move the path or add userinfo behind History's back.
fn build_upstream_request(
    method: Method,
    wire_uri: &str,
    (headers, as_received): (&HeaderList, &AsReceived),
    authority: &str,
    proxy_authorization: Option<&str>,
    body: ProxyBody,
    version: Version,
) -> Result<Request<ProxyBody>, (StatusCode, String)> {
    let h2 = version == Version::HTTP_2;
    let host_line = headers.get("host");
    let mut builder = if h2 {
        let wanted = host_line.unwrap_or(authority).trim();
        let authority = wanted
            .parse::<hyper::http::uri::Authority>()
            .ok()
            .filter(|a| !a.as_str().contains('@'))
            .ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    format!(
                        "Host '{wanted}' is not a host[:port] and cannot be the HTTP/2 :authority"
                    ),
                )
            })?;
        let uri = Uri::builder()
            .scheme("https")
            .authority(authority)
            .path_and_query(wire_uri)
            .build()
            .map_err(|err| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("invalid request target: {err}"),
                )
            })?;
        Request::builder().method(method).uri(uri)
    } else {
        Request::builder().method(method).uri(wire_uri)
    };
    for (name, value) in as_received.lines(headers) {
        if name.eq_ignore_ascii_case("proxy-connection")
            || (h2 && name.eq_ignore_ascii_case("host"))
        {
            continue;
        }
        builder = builder.header(name, value);
    }
    if !h2 && host_line.is_none() {
        builder = builder.header(hyper::header::HOST, authority);
    }
    if let Some(auth) = proxy_authorization {
        builder = builder.header(hyper::header::PROXY_AUTHORIZATION, auth);
    }
    builder.body(body).map_err(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to build upstream request: {err}"),
        )
    })
}

fn denied_response(reason: &str) -> Response<ProxyBody> {
    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header("X-Penta-Policy", "denied")
        .body(full(Bytes::from(format!("Penta Policy Denied: {reason}"))))
        .unwrap_or_else(|_| Response::new(full(Bytes::from_static(b"Forbidden"))))
}

fn error_response(status: StatusCode, msg: &str) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .body(full(Bytes::from(msg.to_string())))
        .unwrap_or_else(|_| Response::new(full(Bytes::from_static(b"Error"))))
}

/// What the client gets for a message the operator dropped at Intercept.
fn intercept_dropped_response(reason: &str) -> Response<ProxyBody> {
    let reason = reason.trim();
    let detail = if reason.is_empty() {
        String::new()
    } else {
        let escaped = reason
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;");
        format!("<p>Reason: {escaped}</p>")
    };
    let body = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Dropped by Penta Intercept</title></head><body><h1>Dropped by Penta Intercept</h1><p>The operator dropped this message in the Penta Intercept queue.</p>{detail}</body></html>"
    );
    Response::builder()
        .status(StatusCode::BAD_GATEWAY)
        .header(hyper::header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(hyper::header::CONTENT_LENGTH, body.len())
        .header(hyper::header::CACHE_CONTROL, "no-store")
        .body(full(Bytes::from(body)))
        .unwrap_or_else(|_| Response::new(full(Bytes::from_static(b"Dropped"))))
}

/// Answer a request to [`CA_DOWNLOAD_HOST`] from the proxy itself.
fn ca_download_response(ca: &WorkspaceCa, path_and_query: &str) -> Response<ProxyBody> {
    let download = ca.download(path_and_query);
    let mut builder = Response::builder()
        .status(StatusCode::from_u16(download.status).unwrap_or(StatusCode::OK))
        .header(hyper::header::CONTENT_TYPE, download.content_type)
        .header(hyper::header::CONTENT_LENGTH, download.body.len())
        .header(hyper::header::CACHE_CONTROL, "no-store");
    if let Some(disposition) = download.disposition {
        builder = builder.header(hyper::header::CONTENT_DISPOSITION, disposition);
    }
    builder
        .body(full(Bytes::from(download.body)))
        .unwrap_or_else(|_| error_response(StatusCode::INTERNAL_SERVER_ERROR, "CA download failed"))
}

#[derive(Debug)]
pub(crate) enum BoundedBodyError {
    TooLarge { limit: usize },
    ReadFailed(String),
}

pub(crate) fn content_length_exceeds(headers: &hyper::HeaderMap, max_bytes: usize) -> bool {
    headers
        .get_all(hyper::header::CONTENT_LENGTH)
        .iter()
        .any(|v| {
            v.to_str()
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .is_some_and(|n| n > max_bytes as u64)
        })
}

/// Read and drop the rest of an upload that is being refused, so that the client gets to read
/// the answer. A client waiting for `100 Continue` has sent nothing and is not asked to.
async fn discard_upload(headers: &hyper::HeaderMap, mut body: Incoming) {
    /// The most that is read for the sake of an error message.
    const LIMIT: usize = 1024 * 1024 * 1024;
    /// How long an upload may pause before the answer is sent anyway.
    const QUIET: std::time::Duration = std::time::Duration::from_secs(1);
    if headers.contains_key(hyper::header::EXPECT)
        && content_length_exceeds(headers, MAX_ACCEPTED_BODY_BYTES)
    {
        return;
    }
    let mut read = 0_usize;
    while read < LIMIT
        && let Ok(Some(Ok(frame))) = tokio::time::timeout(QUIET, body.frame()).await
    {
        read = read.saturating_add(frame.data_ref().map_or(0, Bytes::len));
    }
}

pub(crate) async fn read_incoming_body_bounded<B>(
    headers: &hyper::HeaderMap,
    body: &mut B,
    max_bytes: usize,
) -> Result<Vec<u8>, BoundedBodyError>
where
    B: hyper::body::Body<Data = Bytes, Error: std::fmt::Display> + Unpin,
{
    read_whole_bounded(headers, body, max_bytes)
        .await
        .map(|(bytes, _)| bytes)
}

/// [`read_incoming_body_bounded`], with the trailers that came after the body.
async fn read_whole_bounded<B>(
    headers: &hyper::HeaderMap,
    body: &mut B,
    max_bytes: usize,
) -> Result<(Vec<u8>, Option<hyper::HeaderMap>), BoundedBodyError>
where
    B: hyper::body::Body<Data = Bytes, Error: std::fmt::Display> + Unpin,
{
    if content_length_exceeds(headers, max_bytes) {
        return Err(BoundedBodyError::TooLarge { limit: max_bytes });
    }
    let mut out = Vec::new();
    let mut trailers = None;
    while let Some(frame_res) = body.frame().await {
        match frame_res.map(hyper::body::Frame::into_data) {
            Ok(Ok(data)) => {
                if out.len().saturating_add(data.len()) > max_bytes {
                    return Err(BoundedBodyError::TooLarge { limit: max_bytes });
                }
                out.extend_from_slice(&data);
            }
            Ok(Err(last)) => trailers = last.into_trailers().ok(),
            Err(err) => return Err(BoundedBodyError::ReadFailed(err.to_string())),
        }
    }
    Ok((out, trailers))
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0)
}

#[cfg(test)]
#[path = "../tests/traffic_provenance/mod.rs"]
mod traffic_provenance;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_line_is_read_with_ipv6_and_without_a_bad_port() {
        let asked = |host: &'static str| {
            let mut headers = hyper::HeaderMap::new();
            headers.insert(
                hyper::header::HOST,
                hyper::header::HeaderValue::from_static(host),
            );
            extract_target(&Uri::from_static("/a"), &headers, None)
        };
        for (host, name, port) in [
            ("[::1]", "[::1]", 80),
            ("[::1]:8080", "[::1]", 8080),
            ("a.test", "a.test", 80),
            ("a.test:8080", "a.test", 8080),
        ] {
            let target = (name.to_string(), port, "/a".to_string());
            assert_eq!(asked(host), Ok(target), "{host}");
        }
        assert!(asked("a.test:99999").is_err());
    }

    #[tokio::test]
    async fn a_stopped_proxys_port_can_be_bound_at_once() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = tempfile::tempdir()?;
        let blobs = BlobStore::open(dir.path().join("blobs"))?;
        let store = WorkspaceStore::open_in_memory()?;
        let start = async |listen_addr: String| {
            let config = ProxyConfig {
                listen_addr,
                ..ProxyConfig::default()
            };
            let (store, blobs) = (store.clone(), blobs.clone());
            let scope = ScopePolicy::default();
            start_proxy(config, scope, store, blobs, EventBus::new(), "again").await
        };
        let running = start("127.0.0.1:0".to_string()).await?;
        let addr = running.addr;
        running.shutdown().await;
        let again = start(addr.to_string()).await?;
        assert_eq!(again.addr, addr);
        again.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn proxy_records_in_scope_http_and_blocks_out_of_scope()
    -> Result<(), Box<dyn std::error::Error>> {
        let upstream = TcpListener::bind("127.0.0.1:0").await?;
        let upstream_addr = upstream.local_addr()?;
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = upstream.accept().await {
                let mut buf = [0_u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\npenta-ok!")
                    .await;
            }
        });

        let dir = tempfile::tempdir()?;
        let blobs = BlobStore::open(dir.path().join("blobs"))?;
        let store = WorkspaceStore::open_in_memory()?;
        let bus = EventBus::new();
        let policy = ScopePolicy::new(vec![upstream_addr.to_string()], vec![], true);

        let running = start_proxy(
            ProxyConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                record_bodies: true,
                max_body_bytes: 1024 * 1024,
            },
            policy,
            store.clone(),
            blobs.clone(),
            bus.clone(),
            "proxy-test",
        )
        .await?;

        let mut client = TcpStream::connect(running.addr).await?;
        let raw_req = format!(
            "GET http://{upstream_addr}/hello HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
        );
        client.write_all(raw_req.as_bytes()).await?;
        let mut resp_buf = Vec::new();
        client.read_to_end(&mut resp_buf).await?;
        let resp_text = String::from_utf8_lossy(&resp_buf);
        assert!(resp_text.contains("200 OK"));
        assert!(resp_text.contains("penta-ok!"));

        let recorded = store.list_traffic(10)?;
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].path, "/hello");
        assert_eq!(recorded[0].status_code, 200);
        // Verify FTS5 index captured response body automatically
        assert_eq!(store.search_traffic_fts("penta-ok", 10)?.len(), 1);

        let mut blocked_client = TcpStream::connect(running.addr).await?;
        blocked_client
            .write_all(b"GET http://evil.example.com/ HTTP/1.1\r\nHost: evil.example.com\r\nConnection: close\r\n\r\n")
            .await?;
        let mut blocked_buf = Vec::new();
        blocked_client.read_to_end(&mut blocked_buf).await?;
        assert!(String::from_utf8_lossy(&blocked_buf).contains("403 Forbidden"));

        running.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn proxy_records_rewrite_edits_remote_ip_and_listener_port()
    -> Result<(), Box<dyn std::error::Error>> {
        let upstream = TcpListener::bind("127.0.0.1:0").await?;
        let upstream_addr = upstream.local_addr()?;
        tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut sock, _)) = upstream.accept().await {
                    let mut buf = [0_u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                }
            }
        });
        let dir = tempfile::tempdir()?;
        let store = WorkspaceStore::open_in_memory()?;
        let running = start_proxy(
            ProxyConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                record_bodies: true,
                max_body_bytes: 1024 * 1024,
            },
            ScopePolicy::new(vec![upstream_addr.to_string()], vec![], true),
            store.clone(),
            BlobStore::open(dir.path().join("blobs"))?,
            EventBus::new(),
            "prov-test",
        )
        .await?;
        running.rewrite.upsert_rule(RewriteRule {
            id: "tag".to_string(),
            name: "Tag".to_string(),
            enabled: true,
            priority: 1,
            phase: RewritePhase::Request,
            matcher: RewriteMatcher {
                path_regex: Some("^/edit".to_string()),
                in_scope_only: true,
                ..RewriteMatcher::default()
            },
            actions: vec![RewriteAction::SetHeader {
                name: "X-Tag".to_string(),
                value: "1".to_string(),
            }],
        })?;
        for path in ["/edit", "/plain"] {
            let mut client = TcpStream::connect(running.addr).await?;
            client
                .write_all(
                    format!(
                        "GET http://{upstream_addr}{path} HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await?;
            let mut out = Vec::new();
            client.read_to_end(&mut out).await?;
        }
        let rows = store
            .query_traffic(
                &domain::store::TrafficQueryFilter::default(),
                domain::store::TrafficSort::default(),
                domain::store::TrafficPage::default(),
            )?
            .rows;
        let row = |path: &str| rows.iter().find(|r| r.record.path == path);
        let edited = row("/edit").ok_or("no /edit row")?;
        let plain = row("/plain").ok_or("no /plain row")?;
        assert!(edited.edited && !plain.edited);
        for r in [edited, plain] {
            assert_eq!(r.remote_ip, "127.0.0.1");
            assert_eq!(r.listener_port, Some(running.addr.port()));
        }
        running.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn in_scope_only_rules_skip_everything_while_the_scope_is_empty()
    -> Result<(), Box<dyn std::error::Error>> {
        let upstream = TcpListener::bind("127.0.0.1:0").await?;
        let upstream_addr = upstream.local_addr()?;
        let (seen_tx, mut seen_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = upstream.accept().await {
                let mut buf = [0_u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let _ = seen_tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            }
        });
        let dir = tempfile::tempdir()?;
        let store = WorkspaceStore::open_in_memory()?;
        // The operator's policy with nothing in scope: every host may be reached.
        let running = start_proxy(
            ProxyConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                record_bodies: true,
                max_body_bytes: 1024 * 1024,
            },
            ScopePolicy::new(vec![], vec![], true).for_operator(),
            store.clone(),
            BlobStore::open(dir.path().join("blobs"))?,
            EventBus::new(),
            "unscoped-test",
        )
        .await?;
        for (id, phase, header) in [
            ("token", RewritePhase::Request, "Authorization"),
            ("mark", RewritePhase::Response, "X-Mark"),
        ] {
            running.rewrite.upsert_rule(RewriteRule {
                id: id.to_string(),
                name: id.to_string(),
                enabled: true,
                priority: 1,
                phase,
                matcher: RewriteMatcher {
                    in_scope_only: true,
                    ..RewriteMatcher::default()
                },
                actions: vec![RewriteAction::SetHeader {
                    name: header.to_string(),
                    value: "Bearer secret".to_string(),
                }],
            })?;
        }
        let mut client = TcpStream::connect(running.addr).await?;
        client
            .write_all(
                format!(
                    "GET http://{upstream_addr}/ HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await?;
        let mut out = Vec::new();
        client.read_to_end(&mut out).await?;
        let seen = tokio::time::timeout(std::time::Duration::from_secs(5), seen_rx.recv())
            .await
            .map_err(|_| "upstream saw nothing")?
            .ok_or("upstream saw nothing")?;
        assert!(
            !seen.to_ascii_lowercase().contains("authorization"),
            "an in-scope-only rule added its header with nothing in scope: {seen}"
        );
        assert!(!String::from_utf8_lossy(&out).contains("X-Mark"));
        running.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn proxy_rewrite_engine_and_live_intercept_modify_traffic()
    -> Result<(), Box<dyn std::error::Error>> {
        // Echo server that reflects request headers & path in its response body
        let upstream = TcpListener::bind("127.0.0.1:0").await?;
        let upstream_addr = upstream.local_addr()?;
        tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut sock, _)) = upstream.accept().await {
                    // Read the head plus any Content-Length body: the proxy may write them in separate segments.
                    let mut req = Vec::new();
                    let mut buf = [0_u8; 4096];
                    loop {
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        req.extend_from_slice(&buf[..n]);
                        let Some(head_end) = req.windows(4).position(|w| w == b"\r\n\r\n") else {
                            if n == 0 {
                                break;
                            }
                            continue;
                        };
                        let head = String::from_utf8_lossy(&req[..head_end]).to_ascii_lowercase();
                        let body_len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if n == 0 || req.len() >= head_end + 4 + body_len {
                            break;
                        }
                    }
                    let req_str = String::from_utf8_lossy(&req).into_owned();
                    let body = format!("ECHO:{req_str}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        });

        let dir = tempfile::tempdir()?;
        let blobs = BlobStore::open(dir.path().join("blobs"))?;
        let store = WorkspaceStore::open_in_memory()?;
        let bus = EventBus::new();
        let policy = ScopePolicy::new(vec![upstream_addr.to_string()], vec![], true);

        let running = start_proxy(
            ProxyConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                record_bodies: true,
                max_body_bytes: 1024 * 1024,
            },
            policy.clone(),
            store.clone(),
            blobs.clone(),
            bus.clone(),
            "rewrite-test",
        )
        .await?;

        // 1. Add request + response rewrite rules
        running.rewrite.upsert_rule(RewriteRule {
            id: "inject-hdr".to_string(),
            name: "Inject audit header".to_string(),
            enabled: true,
            priority: 10,
            phase: RewritePhase::Request,
            matcher: RewriteMatcher::default(),
            actions: vec![RewriteAction::SetHeader {
                name: "X-Penta-Injected".to_string(),
                value: "yes-123".to_string(),
            }],
        })?;
        running.rewrite.upsert_rule(RewriteRule {
            id: "replace-body".to_string(),
            name: "Mask ECHO tag".to_string(),
            enabled: true,
            priority: 20,
            phase: RewritePhase::Response,
            matcher: RewriteMatcher::default(),
            actions: vec![RewriteAction::ReplaceBodyRegex {
                pattern: "ECHO:".to_string(),
                replacement: "REWRITTEN:".to_string(),
                literal: false,
            }],
        })?;

        let mut client = TcpStream::connect(running.addr).await?;
        let raw_req = format!(
            "GET http://{upstream_addr}/api/test HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
        );
        client.write_all(raw_req.as_bytes()).await?;
        let mut resp_buf = Vec::new();
        client.read_to_end(&mut resp_buf).await?;
        let resp_text = String::from_utf8_lossy(&resp_buf);
        assert!(resp_text.contains("REWRITTEN:"));
        assert!(resp_text.contains("yes-123"));

        // 2. Enable interactive intercept, pause a live request, modify its path, and release it
        running.intercept.set_enabled(true);
        let proxy_addr = running.addr;
        let client_task = tokio::spawn(async move {
            let mut c = TcpStream::connect(proxy_addr).await.ok()?;
            let req = format!(
                "GET http://{upstream_addr}/original HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
            );
            c.write_all(req.as_bytes()).await.ok()?;
            let mut out = Vec::new();
            c.read_to_end(&mut out).await.ok()?;
            Some(String::from_utf8_lossy(&out).into_owned())
        });

        let pending = loop {
            let list = running.intercept.list_pending();
            if !list.is_empty() {
                break list;
            }
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        };
        assert_eq!(pending[0].path, "/original");
        let mut mod_headers = pending[0].headers.clone();
        mod_headers.push("X-Intercept-Mod", "modified");
        running.intercept.resolve(
            pending[0].id,
            InterceptResolution::Modify {
                method: Some("PUT".to_string()),
                path: Some("/tampered".to_string()),
                status_code: None,
                headers: mod_headers,
                body_b64: Some(base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    "edited=1",
                )),
                intercept_response: false,
            },
        )?;

        let intercepted_resp = client_task.await?.unwrap_or_default();
        assert!(intercepted_resp.contains("PUT /tampered"));
        assert!(intercepted_resp.contains("modified"));
        assert!(intercepted_resp.contains("edited=1"));

        running.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn a_recorded_exchange_can_be_sent_again() -> Result<(), Box<dyn std::error::Error>> {
        let upstream = TcpListener::bind("127.0.0.1:0").await?;
        let upstream_addr = upstream.local_addr()?;
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = upstream.accept().await {
                let mut buf = [0_u8; 2048];
                let _ = sock.read(&mut buf).await;
                let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\npaid 7";
                let _ = sock.write_all(resp).await;
            }
        });
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec![upstream_addr.to_string()], vec![], true);
        let request = ReplayRequest {
            method: "GET".to_string(),
            url: format!("http://{upstream_addr}/api/invoices/102"),
            headers: HeaderList::new(),
            body: Vec::new(),
        };
        let first = replay_request(&request, &policy, &store, None, None).await?;
        let replayed = replay_traffic_by_id(
            first.traffic_id,
            &HeaderList::new(),
            &policy,
            &store,
            None,
            None,
        )
        .await?;
        assert_eq!(replayed.status_code, 200);
        assert!(replayed.body_utf8.contains("paid 7"));
        Ok(())
    }

    #[tokio::test]
    async fn proxy_preserves_multi_set_cookie_and_threads_passive_context()
    -> Result<(), Box<dyn std::error::Error>> {
        let upstream = TcpListener::bind("127.0.0.1:0").await?;
        let upstream_addr = upstream.local_addr()?;
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = upstream.accept().await {
                let mut buf = [0_u8; 2048];
                let _ = sock.read(&mut buf).await;
                let resp = concat!(
                    "HTTP/1.1 302 Found\r\n",
                    "Location: https://external.example/landing\r\n",
                    "Set-Cookie: first=1; HttpOnly; Secure; SameSite=Strict\r\n",
                    "Set-Cookie: second=2; HttpOnly; SameSite=None\r\n",
                    "Access-Control-Allow-Origin: https://evil.example\r\n",
                    "Access-Control-Allow-Credentials: true\r\n",
                    "Content-Length: 0\r\n",
                    "\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let dir = tempfile::tempdir()?;
        let blobs = BlobStore::open(dir.path().join("blobs"))?;
        let store = WorkspaceStore::open_in_memory()?;
        let bus = EventBus::new();
        let policy = ScopePolicy::new(vec![upstream_addr.to_string()], vec![], true);

        let running = start_proxy(
            ProxyConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                record_bodies: true,
                max_body_bytes: 1024 * 1024,
            },
            policy,
            store.clone(),
            blobs,
            bus,
            "passive-ctx-test",
        )
        .await?;

        let mut client = TcpStream::connect(running.addr).await?;
        let raw_req = format!(
            "GET http://{upstream_addr}/redirect HTTP/1.1\r\nHost: {upstream_addr}\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n"
        );
        client.write_all(raw_req.as_bytes()).await?;
        let mut resp_buf = Vec::new();
        client.read_to_end(&mut resp_buf).await?;
        let resp_text = String::from_utf8_lossy(&resp_buf);
        assert!(resp_text.contains("first=1"));
        assert!(resp_text.contains("second=2"));

        let alerts = store.list_passive_alerts(50)?;
        let rule_ids: Vec<&str> = alerts.iter().map(|a| a.rule_id.as_str()).collect();
        assert!(rule_ids.contains(&"PASSIVE-OPEN-REDIRECT"));
        assert!(rule_ids.contains(&"PASSIVE-COOKIE-SAMESITE-NONE-INSECURE"));
        assert!(rule_ids.contains(&"PASSIVE-CORS-REFLECTED-ORIGIN"));

        running.shutdown().await;
        Ok(())
    }
}
