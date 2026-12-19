//! Built-in local MITM HTTP/HTTPS recording proxy enforcing `penta-policy`, compiled
//! match/rewrite rules, interactive breakpoints, request replay, WebSocket frame capture,
//! and evidence storage into `penta-core` SQLite + FTS5 + BLAKE3 blobs.

pub mod abuse_control;
pub mod active;
pub mod alerts;
pub mod api_audit;
pub mod api_import;
pub mod api_scan;
pub mod audit_config;
pub mod authz;
pub mod browser;
pub mod ca;
pub mod codegen;
pub mod comparer;
pub mod crawler;
pub mod crypto_audit;
pub mod decoder;
pub mod decoder_crypto;
pub mod desync;
pub mod discovery;
pub mod egress;
pub mod encoding;
pub mod enrich;
pub mod group_send;
mod in_flight;
pub mod intercept;
pub mod intruder;
pub mod issue_defs;
mod job_egress;
pub mod jwt_attack;
pub mod linkfinder;
pub mod oast;
pub mod oast_dns;
pub mod oast_smtp;
pub mod param_miner;
pub mod passive;
pub mod payloads;
pub mod privacy_audit;
pub mod race;
mod raw_http;
pub mod replay;
pub mod rewrite;
pub mod routing;
pub mod sca;
pub mod sequencer;
pub mod session;
pub mod session_rules;
pub mod show;
pub mod socks5;
pub mod suite;
pub mod templates;
pub mod tls_assess;
pub mod tls_profile;
pub mod traffic_schema;
mod upstream_tls;
pub mod websocket;
pub mod wordlists;
pub mod ws_workbench;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use domain::store::TrafficProvenance;
use domain::{
    Actor, BlobStore, EventBus, EventKind, HeaderList, TrafficRecord, TrafficScheme, TrafficState,
    TrafficTool, WorkspaceStore,
};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri, Version};
use hyper_util::rt::{TokioExecutor, TokioIo};
use policy::{
    ActionRisk, DnsPinError, EgressDecision, EgressSink, PinnedResolver, PolicyDecision,
    ScopePolicy,
};
use protect::AgentVaultBroker;
use serde_json::json;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

use crate::in_flight::{ExchangeStart, InFlightSlot};

pub use abuse_control::{
    ACE_RECEIPT_DOMAIN, AceConfig, AceError, AceProbeObservation, AceReport, AceScenarioKind,
    MAX_ACE_BLOCK_MARKERS, MAX_ACE_BLOCK_STATUSES, MAX_ACE_DELAY_MS, MAX_ACE_MARKER_LEN,
    MAX_ACE_REQUESTS, MAX_ACE_RESPONSE_SCAN_BYTES, compute_ace_verification_receipt,
    default_ace_block_body_markers, default_ace_block_statuses, redact_ace_target_url,
    run_abuse_control_test, run_abuse_control_test_with_pacer,
};
pub use alerts::{dispatch_alert_channel, dispatch_matching_alerts};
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
pub use api_import::{ApiImportResult, ImportedApiEndpoint, import_api_schema};
pub use audit_config::{
    AuditConfigError, AuditExecutionConfig, AuditStrategy, AuthMacroRefreshEngine, AuthMacroStep,
    AuthRefreshedResponse, FrequentInsertionPointTracker, IssueNoiseReducer,
    MAX_AUDIT_ALERTS_PER_RULE_PER_ORIGIN, MAX_AUDIT_CONSECUTIVE_TIMEOUTS_PER_HOST,
    MAX_AUDIT_FREQUENT_PARAM_OCCURRENCES, MAX_AUDIT_INSERTION_POINTS_PER_REQUEST,
    MAX_AUDIT_PAYLOADS_PER_POINT, MAX_AUTH_MACRO_RESPONSE_BYTES, MAX_AUTH_MACRO_STEPS,
    MAX_AUTH_MACRO_TIMEOUT_MS, MAX_NOISE_BUCKETS, MAX_REFRESH_RETRIES, MAX_TRACKED_KEYS,
    MIN_AUTH_MACRO_TIMEOUT_MS, NoiseDecision, PayloadRelocationRule, PayloadRelocationTarget,
    RefreshedAuthMaterial, RelocatableRequest, SuppressedRuleSummary, TokenExtractor,
    action_risk_for_method, apply_payload_relocation, is_forbidden_hop_by_hop_header,
    validate_custom_header_name,
};
pub use ca::{
    CA_CERT_FILE, CA_DOWNLOAD_HOST, CA_DOWNLOAD_URL, CaCertFormat, CaDownload, CaError,
    ClientCertError, ClientCertPassphrase, ClientIdentity, MAX_CLIENT_CERT_CHAIN_LEN,
    MAX_CLIENT_CERT_INPUT_BYTES, PrivateKeyFormat, UpstreamTlsConfig, WorkspaceCa,
};
pub use codegen::{SnippetLang, generate_request_snippet};
pub use comparer::{
    ByteDiffRange, ByteDiffResult, DiffLine, DiffMasks, DiffOp, DiffResult, DiffSpan,
    WordDiffResult, compute_byte_diff, compute_text_diff, compute_text_diff_masked,
    compute_word_diff, compute_word_diff_masked,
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
    DEFAULT_LEASE_TTL, HookChain, HookHttpRequest, HookHttpResponse, HostLeaseGuard,
    MAX_SESSION_COOKIES, MAX_SSE_CAPTURE_BYTES, MAX_SSE_CAPTURE_DURATION, ProxyPipelineControls,
    RequestResponseHook, SessionJarStore, SseCaptureResult, UpstreamProxyEntry,
    UpstreamProxySelector, apply_assessment_identity_ua, is_sse_response, read_sse_body_bounded,
    validate_request_target_path,
};
pub use encoding::{
    DEFAULT_MAX_DECODED_BYTES, DecodedBody, EncodingError, decode_body_for_text,
    decode_chunked_body, decode_http_body, is_likely_binary, unpack_body,
};
pub use enrich::{AssetEnrichmentResult, enrich_asset_target};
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
    MAX_INTRUDER_REQUESTS, ResourcePool, builtin_intruder_presets, expand_intruder_requests,
    preview_intruder_attack, run_intruder_attack, run_intruder_batch,
};
pub use oast::{
    OAST_IDENTIFIER_LEN, RunningOastCatcher, attribute_oast_callback, generate_oast_identifier,
    reachable_callback_addr, start_loopback_oast_catcher,
    start_loopback_oast_catcher_with_honeytokens, start_oast_catcher,
};
pub use passive::{
    PassiveScanContext, analyze_response, analyze_response_with_context,
    extract_and_persist_sse_events, parse_sse_events, scan_and_persist_passive_alerts,
    scan_and_persist_passive_alerts_with_context, scan_exchange_passively,
};
pub use privacy_audit::{
    DSAR_CANARY_HASH_DOMAIN, DSAR_RECEIPT_DOMAIN, DsarRetainedLocation, DsarSurfaceStatus,
    DsarVerdict, DsarVerificationReport, DsarVerifyConfig, MAX_DSAR_CANARY_LEN,
    MAX_DSAR_EXTRA_CANARIES, MAX_DSAR_SUBJECT_ID_LEN, MAX_DSAR_VERIFY_URLS,
    MAX_PRE_CONSENT_EXCHANGES, MAX_PRIVACY_AUDIT_BODY_BYTES, MAX_PRIVACY_AUDIT_FINDINGS,
    NON_ESSENTIAL_COOKIE_MAX_AGE_SECS, PreConsentAuditConfig, PreConsentAuditReport,
    PreConsentExchange, PrivacyAuditError, PrivacyFinding, PrivacyFindingCategory, PrivacySeverity,
    audit_pre_consent_traffic, audit_pre_consent_traffic_with_config, compute_dsar_canary_hash,
    compute_dsar_verification_receipt, verify_dsar_erasure,
};
pub use race::{
    AppFlowJourney, AppFlowStep, MAX_RACE_CONCURRENCY, RaceAttemptOutcome, RaceBurstReport,
    StepSkipOutcome, probe_workflow_step_skip, run_race_burst,
};
pub use replay::{
    HttpVersion, ReplayError, ReplayOptions, ReplayRequest, ReplayResponse, RoleDiffResult,
    diff_role_replay, replay_request, replay_request_with_vault, replay_traffic_by_id,
    replay_with_options, replay_with_pipeline, replay_with_tls,
};
pub use rewrite::{
    RewriteAction, RewriteEngine, RewriteError, RewriteMatcher, RewritePhase, RewriteRule,
    RewriteTraceEntry, load_rewrite_variables, save_rewrite_variables, validate_rewrite_rule,
};
pub use routing::{
    DEFAULT_INVISIBLE_TLS_PORT, HostPattern, ListenerRouting, UpstreamHop, UpstreamProxy,
    UpstreamProxyKind, UpstreamRule,
};
pub use sequencer::{
    BitPositionStat, CharPositionStat, CompiledTokenLocation, EntropyReport, FipsStatus,
    FipsTestResult, MAX_SEQUENCER_SAMPLES, TokenLocation, analyze_token_samples,
};
pub use session::{
    AuthMacroOutcome, SessionClientProfile, build_cookie_header_for_url, execute_auth_macro,
    execute_auth_macro_with_profile, extract_macro_token, parse_set_cookie,
};
pub use socks5::{
    DEFAULT_SOCKS5_CONNECT_TIMEOUT, DEFAULT_SOCKS5_HANDSHAKE_TIMEOUT,
    DEFAULT_SOCKS5_MAX_CONNECTIONS, RunningSocks5Proxy, Socks5Config, start_socks5_proxy,
    start_socks5_proxy_with_config,
};
pub use suite::{
    DEFAULT_MAX_INSERTION_BODY_BYTES, DEFAULT_MAX_INSERTION_DEPTH, DEFAULT_MAX_INSERTION_POINTS,
    DEFAULT_MAX_LOG_ENTRIES, ExtractionReport, HttpExchange, InsertionPoint, InsertionPointConfig,
    InsertionPointKind, MAX_PARAMS_PER_NODE, MAX_SINK_QUEUE, MAX_SITEMAP_DEPTH, MAX_SITEMAP_NODES,
    MessageSinkRegistry, ResourceKind, Severity, SinkDescriptor, SinkDispatchError, SinkMessage,
    SiteMapFindingSummary, SiteMapNode, SiteMapOrigin, SiteMapTree, SuiteLogEntry, SuiteLogFilter,
    SuiteLogger, ToolSource, extract_insertion_points,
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
pub use traffic_schema::{
    ActionParamSpec, CapturedHttpSample, FoldedPath, FoldedPathParam, MAX_ARRAY_SAMPLE_ITEMS,
    MAX_BODY_BYTES, MAX_HEADERS_PER_OP, MAX_JSON_NODES_PER_BODY, MAX_JSON_SCHEMA_DEPTH,
    MAX_OBJECT_PROPS, MAX_PATH_TEMPLATES, MAX_QUERY_PARAMS_PER_OP, MAX_SERVERS,
    MAX_SYNTH_EXCHANGES, OPENAPI_SYNTH_DIGEST_DOMAIN, READ_ONLY_CATALOG_SCHEMA_VERSION,
    ReadOnlyAction, ReadOnlyActionCatalog, SynthesisStats, SynthesizedApiBundle,
    TrafficSchemaError, fold_path_template, is_graphql_mutation_document, is_sensitive_header_name,
    synthesize_from_workspace_store, synthesize_openapi, synthesize_openapi_with_known_secrets,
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
    #[error("proxy I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("CA error: {0}")]
    Ca(#[from] CaError),
    #[error("DNS/policy error: {0}")]
    Policy(String),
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
            max_body_bytes: 8 * 1024 * 1024,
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

pub use job_egress::{JobEgress, JobSocket, StoreSink as EgressStoreSink};
pub use upstream_tls::{
    TLS_UNVERIFIED_TAG, UpstreamTls, connect_upstream_tls, connect_upstream_tls_alpn,
    connect_upstream_tls_with_config, connect_upstream_tls_with_config_alpn, note_unverified_tls,
    set_verify_upstream_tls, verify_upstream_tls,
};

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
    /// TLS pass-through hosts and ordered upstream proxy rules; see [`ListenerRouting`].
    pub routing: ListenerRouting,
    /// Optional upstream TLS client certificate (mTLS) and extra trusted root CAs.
    pub upstream_tls: UpstreamTlsConfig,
    /// Also told of every egress decision, besides the workspace store that always keeps them.
    pub egress_sink: Option<Arc<dyn EgressSink>>,
}

impl ProxyStartOptions {
    #[must_use]
    pub fn with_egress_sink(mut self, sink: Arc<dyn EgressSink>) -> Self {
        self.egress_sink = Some(sink);
        self
    }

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
    pub const fn with_passthrough_out_of_scope(mut self, enabled: bool) -> Self {
        self.passthrough_out_of_scope = enabled;
        self
    }

    #[must_use]
    pub fn with_routing(mut self, routing: ListenerRouting) -> Self {
        self.routing = routing;
        self
    }

    #[must_use]
    pub fn with_upstream_tls(mut self, upstream_tls: UpstreamTlsConfig) -> Self {
        self.upstream_tls = upstream_tls;
        self
    }
}

#[derive(Debug)]
struct ProxyState {
    config: ProxyConfig,
    policy: Arc<RwLock<Arc<ScopePolicy>>>,
    /// What connections through a job socket are held to: the engagement's scope, not the
    /// operator's browsing scope.
    job_policy: Arc<RwLock<Arc<ScopePolicy>>>,
    resolver: PinnedResolver,
    store: WorkspaceStore,
    blobs: BlobStore,
    bus: EventBus,
    ca: WorkspaceCa,
    rewrite: RewriteEngine,
    intercept: InterceptController,
    ws: WsInterceptController,
    vault_broker: Option<AgentVaultBroker>,
    pipeline: Arc<RwLock<Arc<ProxyPipelineControls>>>,
    passthrough_out_of_scope: bool,
    routing: Arc<RwLock<Arc<ListenerRouting>>>,
    upstream_tls: UpstreamTlsConfig,
    /// The port the listener is bound to, recorded with each exchange.
    listen_port: u16,
    egress_store: job_egress::StoreSink,
    egress_extra: Option<Arc<dyn EgressSink>>,
}

impl ProxyState {
    fn scope_snapshot(&self) -> Arc<ScopePolicy> {
        Arc::clone(
            &self
                .policy
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// The scope a connection is judged by: a job's own, or the operator's for the proxy port.
    fn scope_for(&self, conn: &job_egress::Conn) -> Arc<ScopePolicy> {
        if conn.is_some() {
            Arc::clone(
                &self
                    .job_policy
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            )
        } else {
            self.scope_snapshot()
        }
    }

    /// Out-of-scope traffic passes through only for the operator's own browsing; a job's
    /// out-of-scope request is refused.
    fn passthrough_for(&self, conn: &job_egress::Conn) -> bool {
        self.passthrough_out_of_scope && conn.is_none()
    }

    fn routing_snapshot(&self) -> Arc<ListenerRouting> {
        Arc::clone(
            &self
                .routing
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    fn pipeline_snapshot(&self) -> Arc<ProxyPipelineControls> {
        Arc::clone(
            &self
                .pipeline
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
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
    job_policy: Arc<RwLock<Arc<ScopePolicy>>>,
    routing: Arc<RwLock<Arc<ListenerRouting>>>,
    state: Arc<ProxyState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl RunningProxy {
    /// Replace the scope for new requests without restarting the listener.
    /// Requests resumed from interception revalidate against the current scope.
    pub fn update_scope(&self, policy: ScopePolicy) {
        let policy = Arc::new(policy);
        *self
            .policy
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = policy;
    }

    /// Replace the scope that connections through job sockets are held to. It should be a
    /// fail-closed (non-operator) policy built from the engagement; it keeps the engagement's
    /// expiry. Until this is called jobs use the scope the proxy started with.
    pub fn update_job_scope(&self, policy: ScopePolicy) {
        *self
            .job_policy
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(policy);
    }

    /// Replace TLS pass-through hosts and upstream rules for new connections.
    pub fn update_routing(&self, routing: ListenerRouting) {
        *self
            .routing
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(routing);
    }

    /// Replace the runtime pipeline controls (hooks, session jar, identity, asset rules, pacer)
    /// for new requests without restarting the listener.
    pub fn update_pipeline(&self, pipeline: ProxyPipelineControls) {
        *self
            .pipeline
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(pipeline);
    }

    pub fn shutdown(mut self) {
        self.intercept.set_enabled(false);
        self.ws.disable();
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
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
/// Any `{{vault:<key>}}` handles sent by terminal commands, plugins, or ACP agents through this
/// proxy are validated against `ScopePolicy` + `AccessBundle`, injected strictly on the wire,
/// and scrubbed from returned responses, SQLite FTS5, and BLAKE3 blobs.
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
    let listener = TcpListener::bind(&config.listen_addr).await?;
    let addr = listener.local_addr()?;
    let ca = match &options.ca_dir {
        Some(dir) => WorkspaceCa::load_or_generate(dir, workspace_name)?,
        None => WorkspaceCa::generate(workspace_name)?,
    };
    let ca_pem = ca.ca_cert_pem().to_string();
    let ca_spki_sha256 = ca.spki_sha256_base64();
    let resolver = PinnedResolver::from_system().map_err(|e| ProxyError::Policy(e.to_string()))?;

    // Rows still pending belong to a proxy that stopped before their exchange finished. A live
    // proxy sharing this workspace still finishes its own rows: completion accepts interrupted.
    let _ = store.interrupt_pending_traffic();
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
    let job_policy = Arc::new(RwLock::new(
        policy
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone(),
    ));
    let routing = Arc::new(RwLock::new(Arc::new(options.routing)));

    let store_for_log = store.clone();
    let bus_for_log = bus.clone();
    let state = Arc::new(ProxyState {
        config,
        policy: Arc::clone(&policy),
        job_policy: Arc::clone(&job_policy),
        resolver,
        store,
        blobs,
        bus,
        ca,
        rewrite: rewrite.clone(),
        intercept: intercept.clone(),
        ws: ws.clone(),
        vault_broker: options.vault_broker,
        pipeline: Arc::clone(&pipeline),
        passthrough_out_of_scope: options.passthrough_out_of_scope,
        routing: Arc::clone(&routing),
        upstream_tls: options.upstream_tls,
        listen_port: addr.port(),
        egress_store: job_egress::StoreSink {
            store: store_for_log,
            bus: bus_for_log,
        },
        egress_extra: options.egress_sink,
    });
    let running_state = Arc::clone(&state);

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, peer)) = accepted else { continue; };
                    tokio::spawn(serve_listener_connection(stream, peer.to_string(), Arc::clone(&state), None));
                }
            }
        }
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
        job_policy,
        routing,
        state: running_state,
        shutdown_tx: Some(shutdown_tx),
    })
}

/// TLS record content type `handshake`: the first byte a TLS client sends.
const TLS_HANDSHAKE_RECORD: u8 = 0x16;
const CLIENT_HELLO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// One accepted listener connection, on the TCP port or a job's Unix socket (`conn` is then
/// the job). A client that opens with a TLS ClientHello (no CONNECT) is proxied invisibly;
/// anything else is HTTP/1 proxy traffic (absolute-form, CONNECT, or origin-form with a `Host`
/// header).
async fn serve_listener_connection<S>(
    mut stream: S,
    peer: String,
    state: Arc<ProxyState>,
    conn: job_egress::Conn,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut first = [0_u8; 1];
    match stream.read(&mut first).await {
        Ok(0) | Err(_) => return,
        Ok(_) => {}
    }
    let first_byte = first[0];
    let stream = PrefixedStream {
        prefix: Bytes::copy_from_slice(&first),
        inner: stream,
    };
    if first_byte == TLS_HANDSHAKE_RECORD {
        serve_invisible_tls(stream, peer, state, conn).await;
        return;
    }
    let svc = service_fn(move |req| {
        let state = Arc::clone(&state);
        let conn = conn.clone();
        async move { handle_proxy_request(req, state, conn).await }
    });
    let _ = http1::Builder::new()
        .preserve_header_case(true)
        .serve_connection(TokioIo::new(stream), svc)
        .with_upgrades()
        .await;
}

async fn handle_proxy_request(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
    conn: job_egress::Conn,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if req.method() == Method::CONNECT {
        return Ok(handle_connect(req, state, conn).await);
    }
    Ok(forward_http_request(req, state, None, false, conn).await)
}

/// A TLS client that connected straight to the listener: the target host is the ClientHello's
/// SNI and the port the listener's invisible TLS port. Scope, pass-through, upstream routing and
/// DNS pinning then apply exactly as for a CONNECT to that host. Refusals are logged on the bus
/// (there is no HTTP exchange to answer yet) and the connection is closed.
async fn serve_invisible_tls<S>(
    mut stream: S,
    peer: String,
    state: Arc<ProxyState>,
    conn: job_egress::Conn,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let hello = tokio::time::timeout(CLIENT_HELLO_TIMEOUT, read_client_hello(&mut stream)).await;
    let (hello, sni) = match hello {
        Ok(Ok(read)) => read,
        Ok(Err(reason)) => return log_invisible_tls_refusal(&state, &peer, None, &reason),
        Err(_) => {
            return log_invisible_tls_refusal(
                &state,
                &peer,
                None,
                "no complete ClientHello within 10 seconds",
            );
        }
    };
    let Some(host) = sni else {
        return log_invisible_tls_refusal(
            &state,
            &peer,
            None,
            "the ClientHello has no SNI host name, so the target is unknown",
        );
    };
    let port = state.routing_snapshot().invisible_tls_port;
    match plan_tls_target(&state, &host, port, &conn).await {
        Ok(plan @ (TlsPlan::Tunnel(_) | TlsPlan::SystemTunnel(_))) => {
            let system = matches!(plan, TlsPlan::SystemTunnel(_));
            record_tunnel(&state, &conn, &host, port, system);
            if let TlsPlan::Tunnel(mut upstream) | TlsPlan::SystemTunnel(mut upstream) = plan
                && upstream.write_all(&hello).await.is_ok()
            {
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
            }
        }
        Ok(TlsPlan::Mitm(server_cfg)) => {
            let client = PrefixedStream {
                prefix: Bytes::from(hello),
                inner: stream,
            };
            serve_mitm(client, server_cfg, state, host, port, conn).await;
        }
        Err(refusal) => {
            record_refusal(&state, &conn, &host, port, &refusal);
            log_invisible_tls_refusal(
                &state,
                &peer,
                Some(&format!("{host}:{port}")),
                refusal.reason(),
            );
        }
    }
}

/// One egress record for a TLS tunnel the proxy opened (CONNECT or invisible TLS).
fn record_tunnel(state: &ProxyState, conn: &job_egress::Conn, host: &str, port: u16, system: bool) {
    state.record_egress(
        conn,
        job_egress::Seen {
            method: Some("CONNECT"),
            host,
            port,
            path: None,
            decision: EgressDecision::Allowed,
            reason: None,
            addrs: Vec::new(),
            system,
            traffic_id: None,
        },
    );
}

/// One egress record for a TLS connection the proxy refused.
fn record_refusal(
    state: &ProxyState,
    conn: &job_egress::Conn,
    host: &str,
    port: u16,
    refusal: &Refusal,
) {
    let decision = match refusal {
        Refusal::Denied(_) => EgressDecision::BlockedScope,
        Refusal::Engagement(_) => EgressDecision::BlockedEngagement,
        Refusal::Failed(..) => EgressDecision::UpstreamError,
    };
    state.record_egress(
        conn,
        job_egress::Seen {
            method: Some("CONNECT"),
            host,
            port,
            path: None,
            decision,
            reason: Some(refusal.reason().to_string()),
            addrs: Vec::new(),
            system: false,
            traffic_id: None,
        },
    );
}

fn log_invisible_tls_refusal(state: &ProxyState, peer: &str, target: Option<&str>, reason: &str) {
    state.bus.publish_with_payload(
        Actor::System,
        EventKind::AssetUpdated,
        format!(
            "Invisible TLS connection from {peer}{} refused: {reason}",
            target.map_or_else(String::new, |t| format!(" to {t}"))
        ),
        json!({
            "invisible_tls_refused": true,
            "peer": peer,
            "target": target,
            "reason": reason,
        }),
    );
}

/// Read from `stream` until a whole ClientHello is buffered; returns the bytes read (to replay
/// into the TLS acceptor or a pass-through tunnel) and the SNI host name, if any.
async fn read_client_hello<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(Vec<u8>, Option<String>), String> {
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

/// A client stream whose first bytes were already read (the ClientHello) and are replayed.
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
/// Exactly one egress record is written for it: allowed, or refused/failed as the response says.
async fn forward_http_request(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
    mitm_host: Option<(String, u16)>,
    upstream_tls: bool,
    conn: job_egress::Conn,
) -> Response<Full<Bytes>> {
    let method = req.method().as_str().to_string();
    let target = extract_target(req.uri(), req.headers(), mitm_host.as_ref())
        .ok()
        .filter(|(host, ..)| {
            !host.eq_ignore_ascii_case(ca::CA_DOWNLOAD_HOST)
                && !host.eq_ignore_ascii_case(show::SHOW_HOST)
        });
    // If the client goes away mid-exchange this future is dropped; the guard still writes the
    // record, so a connection that reached upstream is never missing from the egress log.
    let mut guard = EgressGuard {
        state: Arc::clone(&state),
        conn: conn.clone(),
        method: method.clone(),
        target: target.clone(),
        in_flight: InFlightSlot::default(),
        done: false,
    };
    let resp = forward_http_exchange(
        req,
        Arc::clone(&state),
        mitm_host,
        upstream_tls,
        &mut guard.in_flight,
        &conn,
    )
    .await;
    guard.done = true;
    let traffic_id = guard.in_flight.traffic_id();
    let addrs = guard.in_flight.pinned();
    let resp = guard.in_flight.fail_with_response(resp).await;
    if let Some((host, port, path)) = target {
        let outcome = resp.extensions().get::<job_egress::Outcome>().cloned();
        let (decision, reason) = match outcome {
            Some(job_egress::Outcome::NoConnection) => return resp,
            Some(job_egress::Outcome::Denied(decision, reason)) => (decision, Some(reason)),
            Some(job_egress::Outcome::Failed(reason)) => {
                (EgressDecision::UpstreamError, Some(reason))
            }
            None => (EgressDecision::Allowed, None),
        };
        state.record_egress(
            &conn,
            job_egress::Seen {
                method: Some(&method),
                host: &host,
                port,
                path: Some(path.split(['?', '#']).next().unwrap_or(&path)),
                decision,
                reason,
                addrs,
                system: false,
                traffic_id,
            },
        );
    }
    resp
}

/// Writes the egress record of an exchange that was abandoned before it finished.
struct EgressGuard {
    state: Arc<ProxyState>,
    conn: job_egress::Conn,
    method: String,
    target: Option<(String, u16, String)>,
    in_flight: InFlightSlot,
    done: bool,
}

impl Drop for EgressGuard {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let Some((host, port, path)) = &self.target else {
            return;
        };
        // Once the name was resolved the dial had started; before that nothing left the proxy.
        let addrs = self.in_flight.pinned();
        let (decision, reason) = if addrs.is_empty() {
            (
                EgressDecision::ClientAbortedBeforeConnect,
                "the client closed the connection before the proxy connected upstream",
            )
        } else {
            (
                EgressDecision::UpstreamError,
                "the client closed the connection before the exchange finished",
            )
        };
        self.state.record_egress(
            &self.conn,
            job_egress::Seen {
                method: Some(&self.method),
                host,
                port: *port,
                path: Some(path.split(['?', '#']).next().unwrap_or(path)),
                decision,
                reason: Some(reason.to_string()),
                addrs,
                system: false,
                traffic_id: self.in_flight.traffic_id(),
            },
        );
    }
}

async fn forward_http_exchange(
    mut req: Request<Incoming>,
    state: Arc<ProxyState>,
    mitm_host: Option<(String, u16)>,
    upstream_tls: bool,
    in_flight: &mut InFlightSlot,
    conn: &job_egress::Conn,
) -> Response<Full<Bytes>> {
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
        return show::response(&path_and_query);
    }

    let host_port = format!("{host}:{port}");
    let initial_policy = state.scope_for(conn);
    if let Some(reason) = engagement_over(&initial_policy) {
        return denied_response_as(EgressDecision::BlockedEngagement, &reason);
    }
    let pipeline = state.pipeline_snapshot();
    // A CONNECT already chose MITM for this host; only plain HTTP is routed here.
    if state.passthrough_for(conn) && mitm_host.is_none() && !initial_policy.in_scope(&host_port) {
        let upstream =
            match connect_passthrough(&state, &initial_policy, &host, port, &host_port).await {
                Ok(stream) => stream,
                Err(refusal) => return refusal.into_response(),
            };
        return passthrough_http(req, upstream, &host_port, &path_and_query).await;
    }
    let decision = initial_policy.evaluate_http_request(&host_port, &path_and_query, &method_str);
    match decision {
        PolicyDecision::Allow => {}
        PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
            return denied_response(&reason);
        }
    }

    if let Err(reason) = pipeline.check_asset_intercept(&host_port, None) {
        return denied_response(&reason);
    }

    let risk = match method_str.as_str() {
        "GET" | "HEAD" | "OPTIONS" => ActionRisk::Passive,
        _ => ActionRisk::Active,
    };
    let pinned = match conn {
        Some(job) => {
            state
                .resolver
                .resolve_and_pin_for_job(&job.pins, &initial_policy, &host, port, risk)
                .await
        }
        None => {
            state
                .resolver
                .resolve_and_pin(&initial_policy, &host, port, risk)
                .await
        }
    };
    let pinned_addrs = match pinned {
        Ok(addrs) => addrs,
        Err(err) => return denied_response_as(EgressDecision::BlockedDnsPin, &err.to_string()),
    };
    in_flight.note_pinned(pinned_addrs.iter().map(std::net::SocketAddr::ip).collect());

    let Some(&target_addr) = pinned_addrs.first() else {
        return error_response(StatusCode::BAD_GATEWAY, "no pinned target address");
    };

    if let Err(reason) = pipeline.check_asset_intercept(&host_port, Some(target_addr.ip())) {
        return denied_response(&reason);
    }

    let is_ws_upgrade = req
        .headers()
        .get(hyper::header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));

    if is_ws_upgrade {
        return handle_websocket_upgrade(
            &mut req,
            state,
            target_addr,
            &host,
            &host_port,
            &path_and_query,
            upstream_tls,
        )
        .await;
    }

    let _lease_guard = match pipeline.acquire_lease(&host_port, "proxy") {
        Ok(guard) => guard,
        Err(reason) => return error_response(StatusCode::LOCKED, &reason),
    };
    pipeline.pace_egress(&host_port).await;

    let mut req_headers = capture_headers(req.headers());
    let from_crawler = req_headers
        .get_all(CRAWLER_TOOL_HEADER)
        .any(|v| v == CRAWLER_TOKEN.as_str());
    req_headers.remove(CRAWLER_TOOL_HEADER);
    let from_poc = has_poc_identity(&req_headers);
    if from_poc {
        req_headers.remove("proxy-authorization");
    }
    let (parts, body) = req.into_parts();
    let mut req_bytes =
        match read_incoming_body_bounded(&parts.headers, body, MAX_PROXY_BODY_BYTES).await {
            Ok(bytes) => bytes,
            Err(BoundedBodyError::TooLarge { limit }) => {
                return error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    &format!("request body exceeded maximum allowed size of {limit} bytes"),
                );
            }
            Err(BoundedBodyError::ReadFailed(err)) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    &format!("failed to read request body: {err}"),
                );
            }
        };

    // 1. Request-phase compiled rewrite rules. "Only in-scope items" is decided once per
    // exchange, on the URL the client asked for, and only a declared scope counts: an empty
    // one would otherwise let such a rule (an injected token, say) reach every host.
    let rewrite_in_scope = initial_policy.url_in_declared_scope(&format!(
        "{}://{host_port}{path_and_query}",
        if upstream_tls { "https" } else { "http" }
    ));
    let req_trace = state.rewrite.apply_request(
        &mut method_str,
        &host_port,
        &mut path_and_query,
        &mut req_headers,
        &mut req_bytes,
        rewrite_in_scope,
    );
    let mut edited = !req_trace.is_empty();
    emit_rewrite_trace(&state.bus, &host_port, &path_and_query, &req_trace);

    // Validate the origin-form path after rewrite, before the request controls run.
    if let Err(err) = egress::validate_request_target_path(&path_and_query) {
        return error_response(StatusCode::BAD_REQUEST, &err);
    }

    // 2. Pipeline request controls: AssessmentIdentity UA, SessionJar cookies, and request hooks.
    // They run before the breakpoint, so the operator sees and forwards exactly what goes upstream.
    let scheme_str = if upstream_tls { "https" } else { "http" };
    let mut hook_req = HookHttpRequest {
        method: method_str.clone(),
        host: host_port.clone(),
        path: path_and_query.clone(),
        headers: req_headers,
        body: req_bytes,
    };
    if let Err(err) = pipeline.prepare_outgoing_request(
        &format!("{scheme_str}://{host_port}{path_and_query}"),
        &mut hook_req,
    ) {
        return error_response(
            StatusCode::BAD_GATEWAY,
            &format!("request hook error: {err}"),
        );
    }
    method_str = hook_req.method;
    path_and_query = hook_req.path;
    req_headers = hook_req.headers;
    req_bytes = hook_req.body;

    // The exchange is in History from here on: pending while held at Intercept and in flight.
    // Host-level scope already let this request through; path/protocol rules decide whether
    // it is recorded when out-of-scope traffic is passed through unrecorded.
    let record_this = !state.passthrough_for(conn)
        || initial_policy.url_in_scope(&format!("{scheme_str}://{host_port}{path_and_query}"));
    let traffic_tool = if from_crawler {
        TrafficTool::Crawler
    } else if from_poc {
        TrafficTool::Poc
    } else {
        TrafficTool::Proxy
    };
    let client_http_version = in_flight::version_label(parts.version);
    if record_this {
        in_flight.begin(
            &state,
            &ExchangeStart {
                scheme: scheme_str,
                host_port: &host_port,
                method: &method_str,
                path_and_query: &path_and_query,
                headers: &req_headers,
                body: &req_bytes,
                tool: traffic_tool,
                http_version: client_http_version,
            },
        );
    }

    // 2a. Request-phase interactive intercept breakpoint (never for Penta's own crawler)
    // URL-level scope, so path/protocol rules also decide "only in-scope" intercept rules.
    let intercept_in_scope =
        initial_policy.url_in_scope(&format!("{scheme_str}://{host_port}{path_and_query}"));
    let request_resolution = if from_crawler {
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
    let request_intercepted = request_resolution.is_some();
    let intercept_response = request_resolution
        .as_ref()
        .is_some_and(InterceptResolution::intercepts_response);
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
            if let Err(err) = egress::validate_request_target_path(&path_and_query) {
                return error_response(StatusCode::BAD_REQUEST, &err);
            }
            edited = true;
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
    let full_target_url = format!("{scheme_str}://{host_port}{path_and_query}");

    // Interception may outlast a scope change, and rewrite/hooks/intercept can change method or path.
    let policy = state.scope_for(conn);
    match policy.evaluate_http_request(&host_port, &path_and_query, &method_str) {
        PolicyDecision::Allow => {}
        PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
            return denied_response(&reason);
        }
    }
    if !Arc::ptr_eq(&initial_policy, &policy)
        && let Some(addr) = pinned_addrs
            .iter()
            .find(|addr| !policy.is_dial_ip_allowed(addr.ip()))
    {
        return denied_response_as(
            EgressDecision::BlockedDnsPin,
            &DnsPinError::ForbiddenIp {
                host,
                ip: addr.ip(),
            }
            .to_string(),
        );
    }
    drop(initial_policy);

    // 2b. Zero-Leak Agent Vault Proxy boundary credential injection (live MITM traffic)
    let vault_injected = if let Some(ref broker) = state.vault_broker {
        match broker.inject_http_request(
            "mitm-proxy",
            &method_str,
            &full_target_url,
            &req_headers,
            &req_bytes,
            &policy,
            Some(&state.bus),
        ) {
            Ok(inj) => Some(inj),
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

    let wire_path = vault_injected
        .as_ref()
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

    let routed_proxy = state.routing_snapshot().upstream_for(&host, port).cloned();
    let upstream_proxy = if routed_proxy.is_some() {
        None
    } else {
        match pipeline.select_upstream_proxy() {
            Ok(selected) => selected,
            Err(err) => return error_response(StatusCode::BAD_GATEWAY, &err),
        }
    };

    let started = Instant::now();
    let (stream, wire_uri, proxy_auth_hdr) = if let Some(routed) = &routed_proxy {
        let stream = match routed.dial(&host, port, upstream_tls).await {
            Ok(s) => s,
            Err(err) => {
                return error_response(
                    StatusCode::BAD_GATEWAY,
                    &format!("upstream proxy {routed} failed: {err}"),
                );
            }
        };
        if routed.forwards_absolute_form(upstream_tls) {
            (
                stream,
                format!("http://{host_port}{wire_path}"),
                routed.proxy_authorization(),
            )
        } else {
            (stream, wire_path.clone(), None)
        }
    } else if let Some(proxy_entry) = &upstream_proxy {
        if proxy_entry.scheme() != "http" || upstream_tls {
            return error_response(
                StatusCode::BAD_GATEWAY,
                &format!(
                    "upstream proxy '{}' scheme '{}' is unsupported for this HTTP/1 flow",
                    proxy_entry.masked_display(),
                    proxy_entry.scheme()
                ),
            );
        }
        let pinned_proxy_addr = match pipeline
            .resolve_and_pin_upstream_proxy(&state.resolver, &policy, proxy_entry)
            .await
        {
            Ok(addr) => addr,
            Err(err) => return denied_response(&err),
        };
        let stream = match TcpStream::connect(pinned_proxy_addr).await {
            Ok(s) => s,
            Err(err) => {
                if let Some(ref sel) = pipeline.upstream_proxies {
                    sel.mark_healthy(proxy_entry.id(), false);
                }
                return error_response(
                    StatusCode::BAD_GATEWAY,
                    &format!("upstream proxy connect failed: {err}"),
                );
            }
        };
        (
            stream,
            format!("http://{host_port}{wire_path}"),
            proxy_entry.proxy_authorization_header(),
        )
    } else {
        let stream = match TcpStream::connect(target_addr).await {
            Ok(s) => s,
            Err(err) => {
                return error_response(
                    StatusCode::BAD_GATEWAY,
                    &format!("upstream connect failed: {err}"),
                );
            }
        };
        (stream, wire_path.clone(), None)
    };

    let wire_method = Method::from_bytes(method_str.as_bytes()).unwrap_or(parts.method);
    // An HTTP/2 client names the target in `:authority`; HTTP/1 falls back to `host:port`.
    let authority = parts
        .uri
        .authority()
        .map_or_else(|| host_port.clone(), |a| a.as_str().to_string());

    // HTTPS upstreams are offered h2 and http/1.1 and spoken to in what they pick; plain HTTP
    // upstreams speak HTTP/1.1. Framing follows the version actually used (vault injection can
    // also change the body length), and the recorded request matches the wire.
    let mut upstream_cert_error = None;
    let upstream_result = if upstream_tls {
        let tls_res = if state.upstream_tls.is_empty() {
            connect_upstream_tls_alpn(stream, &host, &[b"h2", b"http/1.1"]).await
        } else {
            connect_upstream_tls_with_config_alpn(
                stream,
                &host,
                &[b"h2", b"http/1.1"],
                &state.upstream_tls,
            )
            .await
        };
        let tls = match tls_res {
            Ok(tls) => {
                upstream_cert_error = tls.cert_error;
                tls.stream
            }
            Err(err) => {
                return error_response(
                    StatusCode::BAD_GATEWAY,
                    &format!("upstream TLS handshake failed: {err}"),
                );
            }
        };
        if let Err(reason) = upstream_tls::guard_secrets_on_unverified_tls(
            upstream_cert_error.as_deref(),
            vault_injected
                .as_ref()
                .map_or(&[][..], |inj| inj.injected_handles.as_slice()),
            &host_port,
            Some(&state.bus),
        ) {
            return error_response(StatusCode::BAD_GATEWAY, &reason);
        }
        let version = if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
            Version::HTTP_2
        } else {
            Version::HTTP_11
        };
        frame_request(&mut req_headers, &method_str, req_bytes.len(), version);
        frame_request(
            &mut wire_headers,
            &method_str,
            wire_req_bytes.len(),
            version,
        );
        let upstream_req = match build_upstream_request(
            wire_method,
            &wire_uri,
            &wire_headers,
            &authority,
            proxy_auth_hdr.as_deref(),
            wire_req_bytes,
            version,
        ) {
            Ok(req) => req,
            Err((status, reason)) => return error_response(status, &reason),
        };
        send_upstream(tls, upstream_req, version)
            .await
            .map(|resp| (resp, version))
    } else {
        frame_request(
            &mut req_headers,
            &method_str,
            req_bytes.len(),
            Version::HTTP_11,
        );
        frame_request(
            &mut wire_headers,
            &method_str,
            wire_req_bytes.len(),
            Version::HTTP_11,
        );
        let upstream_req = match build_upstream_request(
            wire_method,
            &wire_uri,
            &wire_headers,
            &authority,
            proxy_auth_hdr.as_deref(),
            wire_req_bytes,
            Version::HTTP_11,
        ) {
            Ok(req) => req,
            Err((status, reason)) => return error_response(status, &reason),
        };
        send_upstream(stream, upstream_req, Version::HTTP_11)
            .await
            .map(|resp| (resp, Version::HTTP_11))
    };
    let (upstream_resp, upstream_version) = match upstream_result {
        Ok(sent) => sent,
        Err(err) => {
            return error_response(StatusCode::BAD_GATEWAY, &format!("upstream {err}"));
        }
    };
    let http_version = in_flight::version_label(upstream_resp.version());

    let mut status_code = upstream_resp.status().as_u16();
    let mut resp_headers = capture_headers(upstream_resp.headers());
    let (_, resp_body) = upstream_resp.into_parts();
    let mut resp_bytes = if egress::is_sse_response(&resp_headers) {
        match egress::read_sse_body_bounded(
            resp_body,
            pipeline.sse_capture_max_bytes,
            pipeline.sse_capture_duration,
        )
        .await
        {
            Ok(cap) => cap.bytes,
            Err(_) => Vec::new(),
        }
    } else {
        if resp_headers.get_all("content-length").any(|v| {
            v.trim()
                .parse::<u64>()
                .is_ok_and(|n| n > MAX_PROXY_RESPONSE_BODY_BYTES as u64)
        }) {
            return error_response(
                StatusCode::BAD_GATEWAY,
                &format!(
                    "upstream response body exceeded maximum allowed size of {MAX_PROXY_RESPONSE_BODY_BYTES} bytes"
                ),
            );
        }
        let mut resp_body = resp_body;
        let mut out = Vec::new();
        while let Some(frame_res) = resp_body.frame().await {
            match frame_res {
                Ok(frame) => {
                    if let Ok(data) = frame.into_data() {
                        if out.len().saturating_add(data.len()) > MAX_PROXY_RESPONSE_BODY_BYTES {
                            return error_response(
                                StatusCode::BAD_GATEWAY,
                                &format!(
                                    "upstream response body exceeded maximum allowed size of {MAX_PROXY_RESPONSE_BODY_BYTES} bytes"
                                ),
                            );
                        }
                        out.extend_from_slice(&data);
                    }
                }
                Err(_) => {
                    out.clear();
                    break;
                }
            }
        }
        out
    };
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
    pipeline.record_egress_status(&host_port, status_code);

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
        && ((!from_crawler
            && state.intercept.will_hold(
                InterceptPhase::Response,
                &response_exchange,
                Some(status_code),
                &resp_headers,
            ))
            || state.rewrite.response_body_rule_applies(
                &method_str,
                &host_port,
                &path_and_query,
                status_code,
                rewrite_in_scope,
            ))
    {
        encoding::unpack_body(
            &mut resp_headers,
            &mut resp_bytes,
            MAX_PROXY_RESPONSE_BODY_BYTES,
        );
    }

    // 2c. Zero-Leak response echo redaction before hooks/rewrite/intercept/storage/client return
    if let Some(ref inj) = vault_injected
        && !inj.injected_handles.is_empty()
    {
        redact_response_with_vault(&inj.redactor, &mut resp_headers, &mut resp_bytes);
    }

    // 2d. Pipeline response controls: response hooks and Set-Cookie ingestion into SessionJar
    let ts_ms = now_ms();
    let mut hook_resp = HookHttpResponse {
        method: method_str.clone(),
        host: host_port.clone(),
        path: path_and_query.clone(),
        status_code,
        headers: resp_headers,
        body: resp_bytes,
    };
    if let Err(err) = pipeline.process_incoming_response(&host, &mut hook_resp, ts_ms) {
        return error_response(
            StatusCode::BAD_GATEWAY,
            &format!("response hook error: {err}"),
        );
    }
    status_code = hook_resp.status_code;
    resp_headers = hook_resp.headers;
    resp_bytes = hook_resp.body;

    // 3. Response-phase compiled rewrite rules
    let resp_trace = state.rewrite.apply_response(
        &method_str,
        &host_port,
        &path_and_query,
        &mut status_code,
        &mut resp_headers,
        &mut resp_bytes,
        rewrite_in_scope,
    );
    emit_rewrite_trace(&state.bus, &host_port, &path_and_query, &resp_trace);
    edited |= !resp_trace.is_empty();

    // 4. Response-phase interactive intercept breakpoint
    let response_resolution = if from_crawler {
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

    // 5. Persist evidence receipt (metadata -> SQLite + FTS5, raw bodies -> BLAKE3 blobs)
    let req_bytes_obj = Bytes::from(req_bytes);
    let resp_bytes_obj = Bytes::from(resp_bytes);
    // Bodies are written only for an exchange History records (one with a pending row);
    // pass-through traffic leaves none on disk.
    let pending = in_flight.take();
    // Pinned from writing the bodies until the row names them: a History delete running
    // meanwhile cannot remove a body it found unreferenced a moment before.
    let blob_pin = domain::blobs::pin();
    let (req_hash, resp_hash) = if pending.is_some() {
        (
            maybe_store_blob(&state, &req_bytes_obj, &blob_pin),
            maybe_store_blob(&state, &resp_bytes_obj, &blob_pin),
        )
    } else {
        (None, None)
    };
    let record = TrafficRecord {
        id: 0,
        timestamp_ms: ts_ms,
        method: method_str.clone(),
        host: host_port.clone(),
        path: path_and_query.clone(),
        status_code,
        request_blob_hash: req_hash,
        response_blob_hash: resp_hash,
        request_headers_json: req_headers.to_json(),
        response_headers_json: resp_headers.to_json(),
        scheme: TrafficScheme::from_scheme(scheme_str),
        tool: traffic_tool,
        http_version: http_version.to_string(),
        state: if dropped_reason.is_some() {
            TrafficState::Dropped
        } else {
            TrafficState::Complete
        },
        state_reason: dropped_reason
            .as_deref()
            .map_or_else(String::new, |reason| {
                let reason = reason.trim();
                if reason.is_empty() {
                    "response dropped at Intercept".to_string()
                } else {
                    format!("response dropped at Intercept: {reason}")
                }
            }),
    };
    let req_text = encoding::decode_body_for_text(
        req_headers.get_joined("content-encoding").as_deref(),
        &req_bytes_obj,
    );
    let resp_text = encoding::decode_body_for_text(
        resp_headers.get_joined("content-encoding").as_deref(),
        &resp_bytes_obj,
    );
    let req_origin = req_headers.get("origin");
    let passive_ctx = passive::PassiveScanContext {
        status_code: Some(status_code),
        request_origin: req_origin,
        is_https: upstream_tls,
        set_cookie_headers: &[],
        timestamp_ms: ts_ms,
    };
    let completion = pending.map(|p| p.complete(&record, &req_text, &resp_text, duration_ms));
    drop(blob_pin);
    let completed = match completion {
        Some(in_flight::Completion::Recorded(id)) => Some(id),
        Some(in_flight::Completion::Gone) => {
            // The pending row was deleted meanwhile: nothing names the bodies just written.
            let written: Vec<String> = record
                .request_blob_hash
                .iter()
                .chain(&record.response_blob_hash)
                .cloned()
                .collect();
            if !written.is_empty() {
                let _ = state.store.discard_blobs(&written, &state.blobs);
            }
            None
        }
        Some(in_flight::Completion::Failed) | None => None,
    };
    let recorded_traffic_id = if let Some(traffic_id) = completed {
        let _ = state.store.set_traffic_provenance(
            traffic_id,
            &TrafficProvenance {
                edited,
                remote_ip: target_addr.ip().to_string(),
                listener_port: Some(state.listen_port),
            },
        );
        let _ = passive::scan_and_persist_passive_alerts_with_context(
            &state.store,
            traffic_id,
            &host_port,
            &path_and_query,
            &resp_headers,
            &resp_text,
            &passive_ctx,
        );
        let _ = passive::extract_and_persist_sse_events(
            &state.store,
            traffic_id,
            &resp_headers,
            &resp_text,
            ts_ms,
        );
        state.bus.publish_with_payload(
            Actor::System,
            EventKind::TrafficExchangeCaptured,
            format!("{method_str} {host_port}{path_and_query} -> {status_code}"),
            json!({
                "traffic_id": traffic_id,
                "method": method_str,
                "host": host_port,
                "path": path_and_query,
                "status": status_code,
                "state": record.state,
            }),
        );
        Some(traffic_id)
    } else {
        None
    };
    if let (Some(id), Some(err)) = (recorded_traffic_id, upstream_cert_error.as_deref()) {
        note_unverified_tls(&state.store, id, err);
    }

    // 6. Record live exchange into attached SuiteLogger (Proxy) and SiteMapTree
    if record_this && (pipeline.suite_logger.is_some() || pipeline.site_map.is_some()) {
        let exchange = HttpExchange {
            id: recorded_traffic_id.map(|id| id.to_string()),
            timestamp_ms: ts_ms,
            scheme: scheme_str.to_string(),
            host: host.clone(),
            port,
            method: method_str.to_ascii_uppercase(),
            path: path_and_query.clone(),
            request_headers: req_headers,
            request_body: req_bytes_obj.to_vec(),
            status_code: Some(status_code),
            response_headers: resp_headers.clone(),
            response_body: resp_bytes_obj.to_vec(),
            duration_ms,
        };
        pipeline.record_suite_exchange(ToolSource::Proxy, &exchange, &policy, None);
    }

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
    let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
    let mut client_resp = Response::builder().status(status);
    for (name, value) in resp_headers.iter() {
        client_resp = client_resp.header(name, value);
    }
    client_resp
        .body(Full::new(resp_bytes_obj))
        .unwrap_or_else(|_| {
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "response build failed")
        })
}

async fn handle_websocket_upgrade(
    req: &mut Request<Incoming>,
    state: Arc<ProxyState>,
    target_addr: SocketAddr,
    host: &str,
    host_port: &str,
    path_and_query: &str,
    upstream_tls: bool,
) -> Response<Full<Bytes>> {
    let routed = state
        .routing_snapshot()
        .upstream_for(host, target_addr.port())
        .cloned();
    let connected = match routed {
        Some(proxy) => proxy.dial(host, target_addr.port(), true).await,
        None => TcpStream::connect(target_addr).await,
    };
    let tcp = match connected {
        Ok(s) => s,
        Err(err) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                &format!("websocket upstream connect failed: {err}"),
            );
        }
    };

    let mut req_headers = capture_headers(req.headers());
    // Without an extension offer the server cannot pick permessage-deflate, so frames stay
    // plain text that History, Intercept and rewrite rules can read.
    req_headers.remove("sec-websocket-extensions");
    let mut raw_handshake = format!("GET {path_and_query} HTTP/1.1\r\n");
    if !req_headers.contains("host") {
        raw_handshake.push_str(&format!("Host: {host_port}\r\n"));
    }
    for (k, v) in req_headers.iter() {
        if !k.eq_ignore_ascii_case("proxy-connection") {
            raw_handshake.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    raw_handshake.push_str("\r\n");

    if upstream_tls {
        let tls_res = if state.upstream_tls.is_empty() {
            connect_upstream_tls(tcp, host).await
        } else {
            connect_upstream_tls_with_config(tcp, host, &state.upstream_tls).await
        };
        let tls = match tls_res {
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
            (host_port, TrafficScheme::Https, tls.cert_error),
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
            (host_port, TrafficScheme::Http, None),
            path_and_query,
            req_headers,
        )
        .await
    }
}

async fn complete_ws_tunnel<S>(
    req: &mut Request<Incoming>,
    mut upstream: S,
    raw_handshake: String,
    state: Arc<ProxyState>,
    (host_port, scheme, cert_error): (&str, TrafficScheme, Option<String>),
    path_and_query: &str,
    req_headers: HeaderList,
) -> Response<Full<Bytes>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if upstream.write_all(raw_handshake.as_bytes()).await.is_err() {
        return error_response(StatusCode::BAD_GATEWAY, "websocket handshake write failed");
    }

    let mut header_buf = Vec::new();
    let mut tmp = [0_u8; 1024];
    let header_end = loop {
        match upstream.read(&mut tmp).await {
            Ok(0) | Err(_) => {
                return error_response(StatusCode::BAD_GATEWAY, "websocket handshake EOF");
            }
            Ok(n) => {
                header_buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = header_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if header_buf.len() > 32 * 1024 {
                    return error_response(StatusCode::BAD_GATEWAY, "websocket header too large");
                }
            }
        }
    };

    let head_str = String::from_utf8_lossy(&header_buf[..header_end]);
    let mut lines = head_str.lines();
    let status_line = lines.next().unwrap_or("");
    let status_num = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(502);

    let mut resp_headers = HeaderList::new();
    let mut resp_builder =
        Response::builder().status(StatusCode::from_u16(status_num).unwrap_or(StatusCode::OK));
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let (key, val) = (k.trim(), v.trim());
            resp_builder = resp_builder.header(key, val);
            resp_headers.push(key, val);
        }
    }

    let ws_scheme = if scheme == TrafficScheme::Https {
        "wss"
    } else {
        "ws"
    };
    let ws_url = format!("{ws_scheme}://{host_port}{path_and_query}");
    // Same rule as plain HTTP: when out-of-scope traffic passes through unrecorded, path and
    // protocol scope rules decide whether this connection and its frames are recorded.
    let record_this =
        !state.passthrough_out_of_scope || state.scope_snapshot().url_in_scope(&ws_url);
    let traffic_id = if record_this {
        state
            .store
            .record_traffic_with_fts(
                &TrafficRecord {
                    id: 0,
                    timestamp_ms: now_ms(),
                    method: "GET".to_string(),
                    host: host_port.to_string(),
                    path: path_and_query.to_string(),
                    status_code: status_num,
                    request_blob_hash: None,
                    response_blob_hash: None,
                    request_headers_json: req_headers.to_json(),
                    response_headers_json: resp_headers.to_json(),
                    scheme,
                    tool: TrafficTool::Proxy,
                    http_version: "HTTP/1.1".to_string(),
                    state: TrafficState::Complete,
                    state_reason: String::new(),
                },
                "",
                "websocket-upgrade",
            )
            .ok()
    } else {
        None
    };
    if let (Some(id), Some(err)) = (traffic_id, cert_error.as_deref()) {
        note_unverified_tls(&state.store, id, err);
    }

    let trailing = header_buf[header_end..].to_vec();
    if status_num == 101 {
        let on_upgrade = hyper::upgrade::on(req);
        // For WebSocket rules marked "only in-scope items": a declared scope only.
        let in_scope = state.scope_snapshot().url_in_declared_scope(&ws_url);
        let relay = WsRelayContext {
            store: state.store.clone(),
            blobs: state.blobs.clone(),
            bus: state.bus.clone(),
            control: state.ws.clone(),
            traffic_id,
            url: ws_url,
            request_headers_json: req_headers.to_json(),
            record: record_this,
            in_scope,
        };
        tokio::spawn(async move {
            let Ok(upgraded) = on_upgrade.await else {
                return;
            };
            relay_ws_connection(TokioIo::new(upgraded), upstream, trailing, relay).await;
        });
    }

    resp_builder
        .body(Full::new(Bytes::new()))
        .unwrap_or_else(|_| error_response(StatusCode::BAD_GATEWAY, "ws upgrade response failed"))
}

async fn handle_connect(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
    conn: job_egress::Conn,
) -> Response<Full<Bytes>> {
    let Some(authority) = req.uri().authority() else {
        return error_response(StatusCode::BAD_REQUEST, "CONNECT missing authority");
    };
    let host = authority.host().to_string();
    let port = authority.port_u16().unwrap_or(443);
    let plan = match plan_tls_target(&state, &host, port, &conn).await {
        Ok(plan) => plan,
        Err(refusal) => {
            record_refusal(&state, &conn, &host, port, &refusal);
            return refusal.into_response();
        }
    };
    if let TlsPlan::Tunnel(_) | TlsPlan::SystemTunnel(_) = &plan {
        record_tunnel(
            &state,
            &conn,
            &host,
            port,
            matches!(plan, TlsPlan::SystemTunnel(_)),
        );
    }

    tokio::spawn(async move {
        let Ok(upgraded) = hyper::upgrade::on(req).await else {
            return;
        };
        let mut client = TokioIo::new(upgraded);
        match plan {
            TlsPlan::Tunnel(mut upstream) | TlsPlan::SystemTunnel(mut upstream) => {
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            }
            TlsPlan::Mitm(server_cfg) => {
                serve_mitm(client, server_cfg, state, host, port, conn).await;
            }
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .body(Full::new(Bytes::new()))
        .unwrap_or_else(|_| {
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "connect response failed")
        })
}

/// What the proxy does with a TLS connection to `host:port` (CONNECT or invisible TLS).
enum TlsPlan {
    /// Blind tunnel to this upstream connection: TLS stays end to end and nothing is recorded.
    Tunnel(TcpStream),
    /// A blind tunnel to a host of the system allowlist, for a job allowed to use it.
    SystemTunnel(TcpStream),
    /// Decrypt with this leaf config and serve the requests inside.
    Mitm(Arc<rustls::ServerConfig>),
}

/// Why a connection was refused: a CONNECT answers with it, invisible TLS logs it.
enum Refusal {
    Denied(String),
    /// The engagement is over (expired) or not yet running.
    Engagement(String),
    Failed(StatusCode, String),
}

impl Refusal {
    fn reason(&self) -> &str {
        match self {
            Self::Denied(reason) | Self::Engagement(reason) | Self::Failed(_, reason) => reason,
        }
    }

    fn into_response(self) -> Response<Full<Bytes>> {
        match self {
            Self::Denied(reason) => denied_response(&reason),
            Self::Engagement(reason) => {
                denied_response_as(EgressDecision::BlockedEngagement, &reason)
            }
            Self::Failed(status, reason) => error_response(status, &reason),
        }
    }
}

/// Pass-through hosts and out-of-scope targets (with passthrough on) are tunneled; other targets
/// must be allowed by scope and asset-intercept rules and are decrypted with a CA-signed leaf.
async fn plan_tls_target(
    state: &ProxyState,
    host: &str,
    port: u16,
    conn: &job_egress::Conn,
) -> Result<TlsPlan, Refusal> {
    let pipeline = state.pipeline_snapshot();
    let host_port = format!("{host}:{port}");
    let policy = state.scope_for(conn);
    // The engagement ending ends everything a job can reach, its model API included.
    if let Some(reason) = engagement_over(&policy) {
        return Err(Refusal::Engagement(reason));
    }
    if let Some(job) = conn
        && port == 443
        && job
            .system_allow
            .as_ref()
            .is_some_and(|hosts| hosts.in_scope(&host_port))
    {
        return connect_system(state, host, port)
            .await
            .map(TlsPlan::SystemTunnel);
    }
    // A job's connection is never tunneled unpinned: it is decrypted like any in-scope one, so
    // its address is pinned and checked.
    let tls_passthrough = conn.is_none()
        && state.routing_snapshot().is_tls_passthrough(host, port)
        && (state.passthrough_for(conn)
            || matches!(
                policy.evaluate_host(&host_port, ActionRisk::Active),
                PolicyDecision::Allow
            ));
    if tls_passthrough || (state.passthrough_for(conn) && !policy.in_scope(&host_port)) {
        return connect_passthrough(state, &policy, host, port, &host_port)
            .await
            .map(TlsPlan::Tunnel);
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

/// Decrypt a client connection with `server_cfg` (ALPN `h2` and `http/1.1`) and serve every
/// request inside through [`forward_http_request`], HTTP/1.1 or HTTP/2 as the client chose.
/// HTTP/1 upgrades (WebSocket) work; extended CONNECT is not offered on HTTP/2.
async fn serve_mitm<S>(
    client: S,
    server_cfg: Arc<rustls::ServerConfig>,
    state: Arc<ProxyState>,
    host: String,
    port: u16,
    conn: job_egress::Conn,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Ok(tls) = TlsAcceptor::from(server_cfg).accept(client).await else {
        return;
    };
    let target = (host, port);
    let svc = service_fn(move |req| {
        let state = Arc::clone(&state);
        let target = target.clone();
        let conn = conn.clone();
        async move {
            Ok::<_, hyper::Error>(forward_http_request(req, state, Some(target), true, conn).await)
        }
    });
    let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    let _ = builder
        .serve_connection_with_upgrades(TokioIo::new(tls), svc)
        .await;
}

/// The reason, when the engagement `policy` was derived from is over.
fn engagement_over(policy: &ScopePolicy) -> Option<String> {
    let end = policy.expires_at_ms()?;
    (now_ms() > end).then(|| format!("the engagement ended at {end} (Unix ms)"))
}

/// Dial a system-allowlist host (a model API). Only the SSRF checks apply: the name must
/// resolve to public addresses.
async fn connect_system(state: &ProxyState, host: &str, port: u16) -> Result<TcpStream, Refusal> {
    let only_this_host = ScopePolicy::new(vec![host.to_string()], Vec::new(), false);
    let addrs = state
        .resolver
        .resolve_and_pin(&only_this_host, host, port, ActionRisk::Passive)
        .await
        .map_err(|err| Refusal::Denied(err.to_string()))?;
    TcpStream::connect(addrs.as_slice()).await.map_err(|err| {
        Refusal::Failed(
            StatusCode::BAD_GATEWAY,
            format!("upstream connect failed: {err}"),
        )
    })
}

/// Dial an out-of-scope target for passthrough. Out of scope is not a licence to bypass the
/// operator's explicit blocks: denylist and asset-intercept rules still refuse, and with an
/// upstream/Tor proxy configured a direct dial would leak the real address, so it refuses too.
async fn connect_passthrough(
    state: &ProxyState,
    policy: &ScopePolicy,
    host: &str,
    port: u16,
    host_port: &str,
) -> Result<TcpStream, Refusal> {
    let pipeline = state.pipeline_snapshot();
    if policy.denies(host_port) {
        return Err(Refusal::Denied(format!(
            "target '{host_port}' matches workspace denylist"
        )));
    }
    pipeline
        .check_asset_intercept(host_port, None)
        .map_err(Refusal::Denied)?;
    if let Some(proxy) = state.routing_snapshot().upstream_for(host, port) {
        return proxy.dial(host, port, true).await.map_err(|err| {
            Refusal::Failed(
                StatusCode::BAD_GATEWAY,
                format!("upstream proxy {proxy} failed: {err}"),
            )
        });
    }
    if pipeline
        .upstream_proxies
        .as_ref()
        .is_some_and(|pool| !pool.is_empty())
    {
        return Err(Refusal::Denied(format!(
            "'{host_port}' is out of scope; out-of-scope passthrough is off while an upstream proxy is configured"
        )));
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.trim_matches(['[', ']']), port))
        .await
        .map_err(|err| {
            Refusal::Failed(
                StatusCode::BAD_GATEWAY,
                format!("DNS resolution failed for '{host}': {err}"),
            )
        })?
        .collect();
    for addr in &addrs {
        pipeline
            .check_asset_intercept(host_port, Some(addr.ip()))
            .map_err(Refusal::Denied)?;
    }
    TcpStream::connect(addrs.as_slice()).await.map_err(|err| {
        Refusal::Failed(
            StatusCode::BAD_GATEWAY,
            format!("upstream connect failed: {err}"),
        )
    })
}

/// Relay an out-of-scope plain-HTTP request untouched: no recording, intercept, or rewrite.
async fn passthrough_http(
    req: Request<Incoming>,
    stream: TcpStream,
    host_port: &str,
    path_and_query: &str,
) -> Response<Full<Bytes>> {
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
        let _ = conn.await;
    });
    let (mut parts, body) = req.into_parts();
    parts.uri = match path_and_query.parse::<Uri>() {
        Ok(uri) => uri,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, &err.to_string()),
    };
    parts.headers.remove("proxy-connection");
    parts.headers.remove(hyper::header::PROXY_AUTHORIZATION);
    if !parts.headers.contains_key(hyper::header::HOST)
        && let Ok(value) = hyper::header::HeaderValue::from_str(host_port)
    {
        parts.headers.insert(hyper::header::HOST, value);
    }
    let resp = match sender.send_request(Request::from_parts(parts, body)).await {
        Ok(resp) => resp,
        Err(err) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                &format!("upstream request failed: {err}"),
            );
        }
    };
    let (parts, body) = resp.into_parts();
    match Limited::new(body, MAX_PROXY_RESPONSE_BODY_BYTES)
        .collect()
        .await
    {
        Ok(collected) => Response::from_parts(parts, Full::new(collected.to_bytes())),
        Err(err) => error_response(
            StatusCode::BAD_GATEWAY,
            &format!("upstream response failed: {err}"),
        ),
    }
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

pub(crate) fn redact_response_with_vault(
    redactor: &protect::ResponseRedactor,
    resp_headers: &mut HeaderList,
    resp_bytes: &mut Vec<u8>,
) {
    *resp_headers = redactor.redact_headers(resp_headers);
    let candidate = match encoding::decode_http_body(
        resp_headers.get_joined("content-encoding").as_deref(),
        resp_bytes,
        encoding::DEFAULT_MAX_DECODED_BYTES,
    ) {
        Ok(decoded) => decoded.bytes,
        Err(_) => resp_bytes.clone(),
    };
    let (redacted_bytes, modified) = redactor.redact_bytes(&candidate);
    if modified {
        resp_headers.remove("content-encoding");
        *resp_bytes = redacted_bytes;
        resp_headers.set("content-length", resp_bytes.len().to_string());
    }
}

/// Header Penta's browser crawler adds to its requests; the proxy strips it, records the
/// exchange as crawler traffic and never holds it for interception.
pub const CRAWLER_TOOL_HEADER: &str = "x-penta-tool";

/// The user name a PoC run puts in its proxy URL. Clients send it as `Proxy-Authorization`;
/// the proxy strips it and records the exchange as PoC traffic.
pub const POC_PROXY_USER: &str = "penta-poc";

/// Whether `headers` carry the PoC proxy identity (HTTP basic with [`POC_PROXY_USER`]).
fn has_poc_identity(headers: &HeaderList) -> bool {
    use base64::Engine as _;
    headers.get_all("proxy-authorization").any(|v| {
        v.strip_prefix("Basic ")
            .and_then(|b| {
                base64::engine::general_purpose::STANDARD
                    .decode(b.trim())
                    .ok()
            })
            .and_then(|raw| String::from_utf8(raw).ok())
            .is_some_and(|c| c.split(':').next() == Some(POC_PROXY_USER))
    })
}

/// Per-process secret value of [`CRAWLER_TOOL_HEADER`], so pages cannot claim to be the crawler.
pub static CRAWLER_TOKEN: LazyLock<String> = LazyLock::new(|| {
    use std::hash::BuildHasher;
    let a = std::collections::hash_map::RandomState::new().hash_one(0_u8);
    let b = std::collections::hash_map::RandomState::new().hash_one(1_u8);
    format!("crawler-{a:016x}{b:016x}")
});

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
        let port = auth.port_u16().unwrap_or(default_port);
        let pq = uri
            .path_and_query()
            .map_or_else(|| "/".to_string(), |p| p.as_str().to_string());
        return Ok((host, port, pq));
    }

    if let Some(host_hdr) = headers
        .get(hyper::header::HOST)
        .and_then(|v| v.to_str().ok())
    {
        let (host, port) = if let Some((h, p)) = host_hdr.rsplit_once(':') {
            (h.to_string(), p.parse::<u16>().unwrap_or(80))
        } else {
            (host_hdr.to_string(), 80)
        };
        let pq = uri
            .path_and_query()
            .map_or_else(|| "/".to_string(), |p| p.as_str().to_string());
        return Ok((host, port, pq));
    }

    Err("proxy request missing target host".to_string())
}

fn maybe_store_blob(
    state: &ProxyState,
    data: &Bytes,
    pin: &domain::blobs::BlobPin,
) -> Option<String> {
    if !state.config.record_bodies || data.is_empty() || data.len() > state.config.max_body_bytes {
        return None;
    }
    state.blobs.put(data, pin).ok()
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
/// status (1xx/204/304) or a HEAD request means no body.
pub(crate) fn frame_response(
    headers: &mut HeaderList,
    status: u16,
    request_method: &str,
    body_len: usize,
    version: Version,
) {
    headers.remove("transfer-encoding");
    headers.remove("content-length");
    if version == Version::HTTP_2 {
        strip_connection_specific(headers);
        return;
    }
    let bodiless = (100..200).contains(&status)
        || matches!(status, 204 | 304)
        || request_method.eq_ignore_ascii_case("HEAD");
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
    headers: &HeaderList,
    authority: &str,
    proxy_authorization: Option<&str>,
    body: Vec<u8>,
    version: Version,
) -> Result<Request<Full<Bytes>>, (StatusCode, String)> {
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
    for (name, value) in headers.iter() {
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
    builder.body(Full::new(Bytes::from(body))).map_err(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to build upstream request: {err}"),
        )
    })
}

/// Send `req` over `io` as HTTP/2 or HTTP/1.1.
async fn send_upstream<S>(
    io: S,
    req: Request<Full<Bytes>>,
    version: Version,
) -> Result<Response<Incoming>, String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if version == Version::HTTP_2 {
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(io))
                .await
                .map_err(|err| format!("HTTP/2 handshake failed: {err}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
            .send_request(req)
            .await
            .map_err(|err| format!("HTTP/2 request failed: {err}"))
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
            .await
            .map_err(|err| format!("HTTP/1 handshake failed: {err}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
            .send_request(req)
            .await
            .map_err(|err| format!("request failed: {err}"))
    }
}

fn denied_response(reason: &str) -> Response<Full<Bytes>> {
    denied_response_as(EgressDecision::BlockedScope, reason)
}

/// A refusal the egress log records as `decision`.
fn denied_response_as(decision: EgressDecision, reason: &str) -> Response<Full<Bytes>> {
    let resp = Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header("X-Penta-Policy", "denied")
        .body(Full::new(Bytes::from(format!(
            "Penta Policy Denied: {reason}"
        ))))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::from_static(b"Forbidden"))));
    job_egress::mark(
        resp,
        job_egress::Outcome::Denied(decision, reason.to_string()),
    )
}

/// An answer the proxy makes itself. A gateway error is an upstream failure for the egress
/// log; any other status means no connection was made.
fn error_response(status: StatusCode, msg: &str) -> Response<Full<Bytes>> {
    let resp = Response::builder()
        .status(status)
        .body(Full::new(Bytes::from(msg.to_string())))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::from_static(b"Error"))));
    let outcome = if matches!(
        status,
        StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT
    ) {
        job_egress::Outcome::Failed(msg.to_string())
    } else {
        job_egress::Outcome::NoConnection
    };
    job_egress::mark(resp, outcome)
}

/// What the client gets for a message the operator dropped at Intercept.
fn intercept_dropped_response(reason: &str) -> Response<Full<Bytes>> {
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
    let resp = Response::builder()
        .status(StatusCode::BAD_GATEWAY)
        .header(hyper::header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(hyper::header::CONTENT_LENGTH, body.len())
        .header(hyper::header::CACHE_CONTROL, "no-store")
        .body(Full::new(Bytes::from(body)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::from_static(b"Dropped"))));
    // Dropped by the operator before anything was sent.
    job_egress::mark(resp, job_egress::Outcome::NoConnection)
}

/// Answer a request to [`CA_DOWNLOAD_HOST`] from the proxy itself.
fn ca_download_response(ca: &WorkspaceCa, path_and_query: &str) -> Response<Full<Bytes>> {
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
        .body(Full::new(Bytes::from(download.body)))
        .unwrap_or_else(|_| error_response(StatusCode::INTERNAL_SERVER_ERROR, "CA download failed"))
}

pub(crate) const MAX_PROXY_BODY_BYTES: usize = 32 * 1024 * 1024;
const MAX_PROXY_RESPONSE_BODY_BYTES: usize = 32 * 1024 * 1024;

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

pub(crate) async fn read_incoming_body_bounded(
    headers: &hyper::HeaderMap,
    mut body: Incoming,
    max_bytes: usize,
) -> Result<Vec<u8>, BoundedBodyError> {
    if content_length_exceeds(headers, max_bytes) {
        return Err(BoundedBodyError::TooLarge { limit: max_bytes });
    }
    let mut out = Vec::new();
    while let Some(frame_res) = body.frame().await {
        match frame_res {
            Ok(frame) => {
                if let Ok(data) = frame.into_data() {
                    if out.len().saturating_add(data.len()) > max_bytes {
                        return Err(BoundedBodyError::TooLarge { limit: max_bytes });
                    }
                    out.extend_from_slice(&data);
                }
            }
            Err(err) => return Err(BoundedBodyError::ReadFailed(err.to_string())),
        }
    }
    Ok(out)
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
    fn the_poc_identity_is_basic_auth_with_the_poc_user_and_nothing_else() {
        use base64::Engine as _;
        let basic = |c: &str| {
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(c)
            )
        };
        let with = |value: String| {
            let mut h = HeaderList::new();
            h.push("Proxy-Authorization", value);
            h
        };
        assert!(has_poc_identity(&with(basic("penta-poc:run"))));
        assert!(has_poc_identity(&with(basic("penta-poc:"))));
        assert!(!has_poc_identity(&with(basic("someone:else"))));
        assert!(!has_poc_identity(&with("Bearer penta-poc".into())));
        assert!(!has_poc_identity(&HeaderList::new()));
    }
    use std::fs;

    #[test]
    fn proxy_blocks_out_of_scope_hosts() {
        let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
        assert_eq!(
            check_proxy_target(&policy, "127.0.0.1", "GET"),
            PolicyDecision::Allow
        );
        assert!(matches!(
            check_proxy_target(&policy, "evil.example.com", "GET"),
            PolicyDecision::Deny { .. }
        ));
    }

    #[test]
    fn workspace_ca_mints_host_leaf_cert() -> Result<(), Box<dyn std::error::Error>> {
        let ca = WorkspaceCa::generate("lab-test")?;
        assert!(ca.ca_cert_pem().contains("BEGIN CERTIFICATE"));
        let cfg1 = ca.server_config_for_host("api.lab.local")?;
        let cfg2 = ca.server_config_for_host("api.lab.local")?;
        assert!(Arc::ptr_eq(&cfg1, &cfg2));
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

        let dir = std::env::temp_dir().join(format!("penta-proxy-test-{}", now_ms()));
        let blobs = BlobStore::open(dir.join("blobs"))?;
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

        running.shutdown();
        let _ = fs::remove_dir_all(&dir);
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
        let dir = std::env::temp_dir().join(format!("penta-proxy-prov-{}", now_ms()));
        let store = WorkspaceStore::open_in_memory()?;
        let running = start_proxy(
            ProxyConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                record_bodies: true,
                max_body_bytes: 1024 * 1024,
            },
            ScopePolicy::new(vec![upstream_addr.to_string()], vec![], true),
            store.clone(),
            BlobStore::open(dir.join("blobs"))?,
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
        running.shutdown();
        let _ = fs::remove_dir_all(&dir);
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
        let dir = std::env::temp_dir().join(format!("penta-proxy-unscoped-{}", now_ms()));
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
            BlobStore::open(dir.join("blobs"))?,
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
        running.shutdown();
        let _ = fs::remove_dir_all(&dir);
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

        let dir = std::env::temp_dir().join(format!("penta-rewrite-int-{}", now_ms()));
        let blobs = BlobStore::open(dir.join("blobs"))?;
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

        running.shutdown();
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn repeater_and_role_diff_detect_idor_like_similarity()
    -> Result<(), Box<dyn std::error::Error>> {
        let upstream = TcpListener::bind("127.0.0.1:0").await?;
        let upstream_addr = upstream.local_addr()?;
        tokio::spawn(async move {
            for _ in 0..3 {
                if let Ok((mut sock, _)) = upstream.accept().await {
                    let mut buf = [0_u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    let body = r#"{"invoice":102,"owner":"bob","amount":9900}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        });

        let store = WorkspaceStore::open_in_memory()?;
        let bus = EventBus::new();
        let policy = ScopePolicy::new(vec![upstream_addr.to_string()], vec![], true);
        let req = ReplayRequest {
            method: "GET".to_string(),
            url: format!("http://{upstream_addr}/api/invoices/102"),
            headers: HeaderList::new(),
            body: Vec::new(),
        };

        let diff = diff_role_replay(
            &req,
            "UserB",
            Some(("Authorization", "Bearer bob")),
            "UserA",
            Some(("Authorization", "Bearer alice")),
            &policy,
            &store,
            ReplayOptions {
                bus: Some(&bus),
                ..ReplayOptions::default()
            },
        )
        .await?;
        assert!(diff.potential_auth_bypass);
        assert!(diff.similarity_ratio >= 0.99);

        let replayed = replay_traffic_by_id(
            diff.baseline_traffic_id,
            &HeaderList::new(),
            &policy,
            &store,
            None,
            None,
        )
        .await?;
        assert_eq!(replayed.status_code, 200);
        assert!(replayed.body_utf8.contains("9900"));
        Ok(())
    }

    #[test]
    fn ws_frame_decoder_unmasks_client_frames_and_reads_server_frames() -> Result<(), WsDecodeError>
    {
        let mut dec = WsFrameDecoder::new();
        // Masked client text frame: FIN=1, opcode=1, MASK=1, len=5, mask=[1,2,3,4], payload="hello"
        let mask = [1_u8, 2, 3, 4];
        let raw_payload = b"hello";
        let mut wire = vec![0x81, 0x80 | 5, mask[0], mask[1], mask[2], mask[3]];
        for (i, b) in raw_payload.iter().enumerate() {
            wire.push(b ^ mask[i % 4]);
        }
        // Unmasked server text frame: "world"
        wire.extend_from_slice(&[0x81, 5]);
        wire.extend_from_slice(b"world");

        let frames = dec.push_and_drain(&wire)?;
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].opcode_name(), "text");
        assert_eq!(frames[0].payload, b"hello");
        assert_eq!(frames[1].payload, b"world");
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

        let dir = std::env::temp_dir().join(format!("penta-passive-ctx-{}", now_ms()));
        let blobs = BlobStore::open(dir.join("blobs"))?;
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

        running.shutdown();
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
