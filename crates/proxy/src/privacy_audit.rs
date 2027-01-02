//! Adversarial Privacy Red Team & DSAR Right-to-Erasure Verifier.
//!
//! Pure-Rust, bounded, linear-time privacy auditors and scoped active erasure verification:
//! - **Pre-Consent Tracker, Cookie & Cross-Context PII Leak Auditor**
//!   ([`audit_pre_consent_traffic`] / [`audit_pre_consent_traffic_with_config`]):
//!   - Flags third-party tracking/analytics beacons sent prior to consent with a configurable
//!     first-party origin allowlist.
//!   - Flags non-essential tracking cookies set via `Set-Cookie` before consent (`_ga`, `_gid`,
//!     `_fbp`, `_fbc`, `_ttp`, `ajs_anonymous_id`, `amplitude_id`, `hubspotutk`, etc., plus
//!     long-lived `Max-Age > 86400` third-party cookies).
//!   - Flags PII leakage in URL query strings and `Referer` headers (emails, US SSNs, phone
//!     numbers, JWTs) with redacted evidence output.
//!   - Flags browser fingerprinting telemetry beacons (Canvas, WebGL, AudioContext, font-list,
//!     and multi-signal hardware entropy beacons) and re-identification quasi-identifier tuples
//!     (`zip + dob + gender`).
//! - **End-to-End Right-to-Erasure (DSAR) Verifier** ([`verify_dsar_erasure`]):
//!   - Strictly enforces `ScopePolicy` + `PinnedResolver` dial-time DNS pinning via
//!     [`crate::replay::replay_request`] (never bypasses `penta-policy`; `passive_only_lock`
//!     blocks the active erasure request fail-closed).
//!   - Optionally pre-checks verification surfaces for a synthetic canary marker, executes the
//!     scoped erasure request (`ActionRisk::Active`), re-queries every verification surface,
//!     and says "erased" only of a surface where the marker was seen before and that then
//!     answered 404 or 410, or a 2xx read whole without the marker. A login or error page served
//!     with status 200 looks like such an answer, so a reader checks the recorded exchange.
//!     It produces a deterministic domain-separated BLAKE3 [`DsarVerificationReport`] receipt
//!     without ever storing raw canary values in the receipt.

use std::collections::BTreeSet;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use domain::{Actor, BlobStore, EventBus, EventKind, HeaderList, WorkspaceStore};
use policy::{ActionRisk, PolicyDecision, ScopePolicy};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use url::Url;

use crate::replay::{ReplayError, ReplayRequest, ReplayResponse, replay_request};

/// Maximum exchanges scanned in a single pre-consent audit call.
pub const MAX_PRE_CONSENT_EXCHANGES: usize = 10_000;

/// Maximum UTF-8 bytes inspected per field/body during pre-consent or DSAR response scanning (`512 KiB`).
pub const MAX_PRIVACY_AUDIT_BODY_BYTES: usize = 512 * 1024;

/// Maximum findings emitted by a single pre-consent audit pass.
pub const MAX_PRIVACY_AUDIT_FINDINGS: usize = 2_048;

/// Maximum verification surface URLs allowed in one [`DsarVerifyConfig`].
pub const MAX_DSAR_VERIFY_URLS: usize = 64;

/// Maximum byte length of a DSAR subject identifier.
pub const MAX_DSAR_SUBJECT_ID_LEN: usize = 128;

/// Maximum byte length of a DSAR synthetic canary marker.
pub const MAX_DSAR_CANARY_LEN: usize = 256;

/// Maximum extra canary markers allowed alongside the primary canary.
pub const MAX_DSAR_EXTRA_CANARIES: usize = 16;

/// Default `Max-Age` threshold in seconds (24 hours) above which pre-consent third-party cookies are flagged.
pub const NON_ESSENTIAL_COOKIE_MAX_AGE_SECS: i64 = 86_400;

/// BLAKE3 domain separator for DSAR erasure verification receipts.
pub const DSAR_RECEIPT_DOMAIN: &str = "penta:dsar-erasure-receipt:v1";

/// BLAKE3 domain separator for hashing DSAR synthetic canary markers.
pub const DSAR_CANARY_HASH_DOMAIN: &str = "penta:dsar-canary:v1";

const MAX_JSON_WALK_DEPTH: usize = 32;
const MAX_JSON_WALK_NODES: usize = 4_096;

/// Errors returned by privacy auditing and DSAR erasure verification.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PrivacyAuditError {
    #[error("invalid DSAR verification configuration: {0}")]
    InvalidConfig(String),
    #[error("scope policy denied DSAR operation: {0}")]
    PolicyDenied(String),
    #[error("DNS pinning or SSRF guard blocked DSAR operation: {0}")]
    DnsBlocked(String),
    #[error("HTTP transport failed during DSAR operation: {0}")]
    Transport(String),
    #[error("workspace store error during DSAR operation: {0}")]
    Store(String),
}

/// Severity classification for privacy red-team findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacySeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// Category of privacy violation detected in traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyFindingCategory {
    PreConsentTrackerBeacon,
    PreConsentTrackingCookie,
    UrlQueryPiiLeak,
    RefererPiiLeak,
    FingerprintingTelemetry,
    QuasiIdentifierReidentification,
}

/// Captured HTTP exchange supplied to the pre-consent & cross-context privacy auditor.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PreConsentExchange {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub request_headers: HeaderList,
    #[serde(default)]
    pub response_headers: HeaderList,
    #[serde(default)]
    pub request_body: String,
    #[serde(default)]
    pub response_body: String,
    /// Optional first-party origin or host for this browsing context (e.g. `"https://app.example.com"`).
    #[serde(default)]
    pub first_party_origin: Option<String>,
    /// Whether explicit user consent had already been granted before this exchange.
    #[serde(default)]
    pub consent_granted: bool,
}

/// Configuration for [`audit_pre_consent_traffic_with_config`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PreConsentAuditConfig {
    /// First-party origins or hostnames explicitly excluded from third-party tracker/cookie alerts.
    #[serde(default)]
    pub first_party_origins: Vec<String>,
    /// Additional tracker host/path substrings to flag in addition to built-in signatures.
    #[serde(default)]
    pub extra_tracker_patterns: Vec<String>,
    /// Override `Max-Age` threshold (in seconds) for third-party pre-consent cookies (default `86400`).
    #[serde(default)]
    pub max_essential_cookie_age_secs: Option<i64>,
}

/// Single privacy finding emitted by [`audit_pre_consent_traffic`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyFinding {
    pub rule_id: String,
    pub category: PrivacyFindingCategory,
    pub severity: PrivacySeverity,
    pub exchange_index: usize,
    pub url: String,
    pub title: String,
    pub detail: String,
    /// Bounded, redacted evidence marker (never embeds raw sensitive PII verbatim).
    pub evidence_redacted: String,
    pub remediation: String,
}

/// Summary report produced by [`audit_pre_consent_traffic`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PreConsentAuditReport {
    pub exchanges_scanned: usize,
    pub exchanges_skipped_limit: usize,
    pub findings: Vec<PrivacyFinding>,
    pub tracker_beacon_count: usize,
    pub tracking_cookie_count: usize,
    pub pii_leak_count: usize,
    pub fingerprinting_count: usize,
    pub reidentification_count: usize,
    pub truncated: bool,
}

impl PreConsentAuditReport {
    fn push_finding(&mut self, finding: PrivacyFinding) {
        if self.findings.len() >= MAX_PRIVACY_AUDIT_FINDINGS {
            self.truncated = true;
            return;
        }
        match finding.category {
            PrivacyFindingCategory::PreConsentTrackerBeacon => self.tracker_beacon_count += 1,
            PrivacyFindingCategory::PreConsentTrackingCookie => self.tracking_cookie_count += 1,
            PrivacyFindingCategory::UrlQueryPiiLeak | PrivacyFindingCategory::RefererPiiLeak => {
                self.pii_leak_count += 1;
            }
            PrivacyFindingCategory::FingerprintingTelemetry => self.fingerprinting_count += 1,
            PrivacyFindingCategory::QuasiIdentifierReidentification => {
                self.reidentification_count += 1;
            }
        }
        self.findings.push(finding);
    }
}

/// Configuration for [`verify_dsar_erasure`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsarVerifyConfig {
    /// Synthetic subject identifier (e.g. `"alice-dsar"`).
    pub subject_id: String,
    /// Primary synthetic canary marker expected to be erased (e.g. `"dsar-canary-alice@example.test"`).
    pub canary_marker: String,
    /// Optional additional synthetic canary markers (e.g. phone number) that must also be absent post-erasure.
    #[serde(default)]
    pub extra_canary_markers: Vec<String>,
    /// HTTP method for the erasure request (e.g. `"DELETE"` or `"POST"`).
    /// Always evaluated at `ActionRisk::Active` against `ScopePolicy`.
    pub erasure_method: String,
    /// Scoped URL of the erasure endpoint.
    pub erasure_url: String,
    /// Optional headers sent with the erasure request.
    #[serde(default)]
    pub erasure_headers: HeaderList,
    /// Optional body bytes sent with the erasure request.
    #[serde(default)]
    pub erasure_body: Vec<u8>,
    /// Optional headers sent on every `verify_urls` `GET` request.
    #[serde(default)]
    pub verify_headers: HeaderList,
    /// Scoped verification endpoints queried before (optional) and after erasure.
    pub verify_urls: Vec<String>,
    /// Confirm the canary exists on at least one verification surface before issuing erasure (default `true`).
    #[serde(default = "default_true")]
    pub run_pre_check: bool,
    /// Match canary markers ASCII case-insensitively (default `true`).
    #[serde(default = "default_true")]
    pub case_insensitive_match: bool,
}

const fn default_true() -> bool {
    true
}

/// Outcome verdict for an end-to-end DSAR erasure verification run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DsarVerdict {
    /// Every marker was seen before, every surface that held one was seen without it, and none
    /// still holds one.
    Erased,
    /// Erasure request returned 2xx, but one or more surfaces still returned canary PII.
    RetainedPii,
    /// Erasure request did not return a 2xx status code.
    ErasureRequestFailed,
    /// Pre-check enabled and canary was not found on any surface prior to erasure (erasure skipped).
    PreCheckNotFound,
    /// No surface still shows a marker, but one could not be read, none was seen to hold one
    /// before, or a marker was never seen before, so erasure is not shown.
    Unconfirmed,
}

impl DsarVerdict {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Erased => "erased",
            Self::RetainedPii => "retained_pii",
            Self::ErasureRequestFailed => "erasure_request_failed",
            Self::PreCheckNotFound => "pre_check_not_found",
            Self::Unconfirmed => "unconfirmed",
        }
    }
}

/// What one surface says about the erasure, after the erasure request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DsarSurfaceResult {
    /// It still shows the marker.
    Kept,
    /// It showed the marker before and now does not.
    Gone,
    /// It gave no answer that shows whether the marker is gone.
    Unconfirmed,
    /// The marker was not seen here before, so its absence proves nothing.
    Unproven,
}

/// Per-endpoint observation recorded during [`verify_dsar_erasure`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsarSurfaceStatus {
    pub url: String,
    pub pre_erasure_status: Option<u16>,
    pub pre_erasure_canary_found: Option<bool>,
    pub post_erasure_status: Option<u16>,
    pub post_erasure_canary_found: bool,
    pub traffic_ids: Vec<i64>,
    /// `None` when the surface was not read after the erasure request.
    #[serde(default)]
    pub result: Option<DsarSurfaceResult>,
    /// Why, in a few words. Not covered by the receipt.
    #[serde(default)]
    pub reason: String,
}

/// Exact verification surface where residual canary PII was still observed post-erasure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsarRetainedLocation {
    pub url: String,
    pub status_code: u16,
    /// Location of the retained canary (`"body"`, `"headers"`, or `"headers+body"`).
    pub location: String,
    pub traffic_id: i64,
}

/// Tamper-evident verification report returned by [`verify_dsar_erasure`].
///
/// Raw canary values are never stored in this report; only [`Self::canary_hash`] and
/// [`Self::verification_receipt`] (domain-separated BLAKE3 hex digests) are persisted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsarVerificationReport {
    pub subject_id: String,
    pub canary_hash: String,
    pub verdict: DsarVerdict,
    pub pre_check_performed: bool,
    pub pre_erasure_found: bool,
    pub erasure_status_code: Option<u16>,
    pub erasure_traffic_id: Option<i64>,
    pub endpoint_statuses: Vec<DsarSurfaceStatus>,
    pub retained_locations: Vec<DsarRetainedLocation>,
    /// Markers no first look saw, by position: 1 is the canary marker, the extra ones follow.
    #[serde(default)]
    pub unseen_markers: Vec<usize>,
    pub verification_receipt: String,
}

const TRACKER_SIGNATURES: &[(&str, Option<&str>, &str)] = &[
    ("doubleclick.net", None, "Google DoubleClick"),
    ("google-analytics.com", None, "Google Analytics"),
    ("analytics.google.com", None, "Google Analytics"),
    ("googletagmanager.com", None, "Google Tag Manager"),
    ("googlesyndication.com", None, "Google AdSense"),
    ("googleadservices.com", None, "Google Ads"),
    ("facebook.com", Some("/tr"), "Meta Pixel"),
    ("connect.facebook.net", None, "Meta Pixel SDK"),
    ("segment.io", None, "Segment"),
    ("segment.com", Some("/v1"), "Segment"),
    ("cdn.segment.com", None, "Segment"),
    ("mixpanel.com", None, "Mixpanel"),
    ("hotjar.com", None, "Hotjar"),
    ("hotjar.io", None, "Hotjar"),
    ("clarity.ms", None, "Microsoft Clarity"),
    ("analytics.tiktok.com", None, "TikTok Analytics"),
    ("tiktok.com", Some("/api/v2/pixel"), "TikTok Pixel"),
    ("amplitude.com", None, "Amplitude"),
    ("heap.io", None, "Heap Analytics"),
    ("heapanalytics.com", None, "Heap Analytics"),
    ("fullstory.com", None, "FullStory"),
    ("hs-analytics.net", None, "HubSpot Analytics"),
    ("hubspot.com", Some("/__ptq.gif"), "HubSpot Tracking"),
    ("criteo.com", None, "Criteo"),
    ("criteo.net", None, "Criteo"),
    ("taboola.com", None, "Taboola"),
    ("outbrain.com", None, "Outbrain"),
    ("adsrvr.org", None, "The Trade Desk"),
    ("scorecardresearch.com", None, "Comscore"),
    ("snapchat.com", Some("/p"), "Snap Pixel"),
    ("sc-static.net", None, "Snap Pixel"),
    ("px.ads.linkedin.com", None, "LinkedIn Insight"),
    ("ads.twitter.com", None, "X/Twitter Ads"),
    ("t.co", Some("/i/adsct"), "X/Twitter Ads"),
];

const TRACKING_COOKIE_EXACT: &[&str] = &[
    "_ga",
    "_gid",
    "_gat",
    "_fbp",
    "_fbc",
    "_ttp",
    "ajs_anonymous_id",
    "ajs_user_id",
    "amplitude_id",
    "hubspotutk",
    "__hstc",
    "__hssc",
    "_hjid",
    "_hjsessionuser",
    "_clck",
    "_clsk",
    "_uetsid",
    "_uetvid",
    "_gcl_au",
    "_pin_unauth",
    "_scid",
    "mp_mixpanel__c",
    "fs_uid",
    "optimizelyenduserid",
    "__utma",
    "__utmb",
    "__utmc",
    "__utmz",
    "muid",
];

const TRACKING_COOKIE_PREFIXES: &[&str] = &[
    "_ga_",
    "_gat_",
    "_hjsessionuser_",
    "_hjsession_",
    "amplitude_id_",
    "_pk_id.",
    "_pk_ses.",
];

const HIGH_SIGNAL_FINGERPRINT_KEYS: &[&str] = &[
    "canvashash",
    "canvasfp",
    "canvasfingerprint",
    "canvasdata",
    "canvas2d",
    "todataurl",
    "webglhash",
    "webglfp",
    "webglfingerprint",
    "webglrenderer",
    "webglvendor",
    "unmaskedrenderer",
    "unmaskedvendor",
    "webglparams",
    "audiohash",
    "audiofp",
    "audiofingerprint",
    "audiocontext",
    "audioctxhash",
    "offlineaudiocontext",
    "fontlist",
    "fontshash",
    "fontfingerprint",
    "installedfonts",
    "availablefonts",
    "systemfonts",
];

const CORROBORATING_FINGERPRINT_KEYS: &[&str] = &[
    "devicememory",
    "hardwareconcurrency",
    "screenresolution",
    "colordepth",
    "timezoneoffset",
    "pluginshash",
    "touchsupport",
    "webdriver",
    "pixelratio",
    "platform",
];

const QUASI_ID_POSTAL_KEYS: &[&str] = &[
    "zip",
    "zipcode",
    "postal",
    "postalcode",
    "postcode",
    "zip5",
    "zip9",
];

const QUASI_ID_DOB_KEYS: &[&str] = &[
    "dob",
    "dateofbirth",
    "birthdate",
    "birthday",
    "birthyear",
    "bornon",
    "birthdt",
];

const QUASI_ID_GENDER_KEYS: &[&str] = &["gender", "sex", "biologicalsex", "genderidentity"];

/// Audit captured HTTP exchanges for pre-consent tracker beacons, pre-consent tracking cookies,
/// URL/Referer PII leaks, browser fingerprinting telemetry, and quasi-identifier re-identification.
#[must_use]
pub fn audit_pre_consent_traffic(exchanges: &[PreConsentExchange]) -> PreConsentAuditReport {
    audit_pre_consent_traffic_with_config(exchanges, &PreConsentAuditConfig::default())
}

/// Configurable variant of [`audit_pre_consent_traffic`] supporting a shared first-party origin
/// allowlist, custom tracker patterns, and a custom third-party cookie `Max-Age` threshold.
#[must_use]
pub fn audit_pre_consent_traffic_with_config(
    exchanges: &[PreConsentExchange],
    config: &PreConsentAuditConfig,
) -> PreConsentAuditReport {
    let mut report = PreConsentAuditReport::default();
    let max_cookie_age = config
        .max_essential_cookie_age_secs
        .unwrap_or(NON_ESSENTIAL_COOKIE_MAX_AGE_SECS);
    let global_first_party: Vec<String> = config
        .first_party_origins
        .iter()
        .filter_map(|origin| extract_origin_host(origin))
        .collect();
    let extra_patterns: Vec<String> = config
        .extra_tracker_patterns
        .iter()
        .map(|p| p.trim().to_ascii_lowercase())
        .filter(|p| !p.is_empty())
        .collect();

    let scan_count = exchanges.len().min(MAX_PRE_CONSENT_EXCHANGES);
    report.exchanges_scanned = scan_count;
    report.exchanges_skipped_limit = exchanges.len().saturating_sub(scan_count);
    if report.exchanges_skipped_limit > 0 {
        report.truncated = true;
    }

    for (idx, exchange) in exchanges.iter().take(scan_count).enumerate() {
        let mut first_party_hosts = global_first_party.clone();
        if let Some(origin) = exchange.first_party_origin.as_deref()
            && let Some(host) = extract_origin_host(origin)
        {
            first_party_hosts.push(host);
        }

        let parsed_url = Url::parse(&exchange.url).ok();
        let req_host = parsed_url
            .as_ref()
            .and_then(|u| u.host_str())
            .map(str::to_ascii_lowercase);
        let req_path = parsed_url
            .as_ref()
            .map(|u| u.path().to_ascii_lowercase())
            .unwrap_or_default();

        // 1. Pre-consent third-party tracker/analytics beacons
        if !exchange.consent_granted
            && let Some(host) = req_host.as_deref()
            && !is_first_party_host(host, &first_party_hosts)
            && let Some(vendor) = match_tracker_beacon(host, &req_path, &extra_patterns)
        {
            report.push_finding(PrivacyFinding {
                rule_id: "PRIV-TRACKER-PRE-CONSENT".to_string(),
                category: PrivacyFindingCategory::PreConsentTrackerBeacon,
                severity: PrivacySeverity::High,
                exchange_index: idx,
                url: redact_url_query(&exchange.url),
                title: format!("Pre-consent third-party tracker beacon ({vendor})"),
                detail: format!(
                    "Request to third-party tracking endpoint '{host}' was transmitted prior to user consent."
                ),
                evidence_redacted: format!("host={host}, vendor={vendor}"),
                remediation: "Gate third-party analytics and advertising tags behind explicit opt-in consent before loading or transmitting beacons.".to_string(),
            });
        }

        // 2. Pre-consent non-essential tracking cookies (`Set-Cookie`)
        if !exchange.consent_granted {
            let cookie_ctx = CookieAuditCtx {
                req_host: req_host.as_deref(),
                first_party_hosts: &first_party_hosts,
                max_cookie_age,
                extra_patterns: &extra_patterns,
            };
            inspect_pre_consent_cookies(idx, exchange, &cookie_ctx, &mut report);
        }

        // 3. PII leakage in URL query string
        if let Some(parsed) = parsed_url.as_ref()
            && let Some(raw_query) = parsed.query()
        {
            let bounded_query = truncate_utf8(raw_query, MAX_PRIVACY_AUDIT_BODY_BYTES);
            let pairs: Vec<(String, String)> =
                url::form_urlencoded::parse(bounded_query.as_bytes())
                    .take(MAX_JSON_WALK_NODES)
                    .map(|(k, v)| (k.into_owned(), v.into_owned()))
                    .collect();
            let surface = PiiSurfaceSpec {
                exchange_index: idx,
                exchange_url: &exchange.url,
                category: PrivacyFindingCategory::UrlQueryPiiLeak,
                rule_prefix: "PRIV-PII-URL-QUERY",
                surface_label: "URL query string",
            };
            inspect_pii_surface(&surface, bounded_query, &pairs, &mut report);
        }

        // 4. PII leakage in `Referer` headers
        for referer in exchange.request_headers.get_all("referer") {
            let bounded_ref = truncate_utf8(referer, MAX_PRIVACY_AUDIT_BODY_BYTES);
            let decoded_ref = percent_decode_bounded(bounded_ref, MAX_PRIVACY_AUDIT_BODY_BYTES);
            let ref_pairs: Vec<(String, String)> = Url::parse(bounded_ref)
                .ok()
                .map(|u| {
                    u.query_pairs()
                        .map(|(k, v)| (k.into_owned(), v.into_owned()))
                        .collect()
                })
                .unwrap_or_default();
            let surface = PiiSurfaceSpec {
                exchange_index: idx,
                exchange_url: &exchange.url,
                category: PrivacyFindingCategory::RefererPiiLeak,
                rule_prefix: "PRIV-PII-REFERER",
                surface_label: "Referer header",
            };
            inspect_pii_surface(&surface, &decoded_ref, &ref_pairs, &mut report);
        }

        // 5. Browser fingerprinting beacons & 6. Quasi-identifier re-identification tuples
        let mut request_fields = Vec::new();
        if let Some(parsed) = parsed_url.as_ref()
            && let Some(raw_query) = parsed.query()
        {
            let bounded_query = truncate_utf8(raw_query, MAX_PRIVACY_AUDIT_BODY_BYTES);
            for (k, v) in
                url::form_urlencoded::parse(bounded_query.as_bytes()).take(MAX_JSON_WALK_NODES)
            {
                request_fields.push((k.into_owned(), !v.trim().is_empty()));
            }
        }
        collect_body_fields(&exchange.request_body, &mut request_fields);
        inspect_fingerprinting_signals(idx, exchange, &request_fields, &mut report);
        inspect_quasi_identifiers(idx, &exchange.url, "request", &request_fields, &mut report);

        if !exchange.response_body.is_empty() {
            let mut response_fields = Vec::new();
            collect_body_fields(&exchange.response_body, &mut response_fields);
            inspect_quasi_identifiers(
                idx,
                &exchange.url,
                "response",
                &response_fields,
                &mut report,
            );
        }
    }

    report
}

/// Compute the domain-separated BLAKE3 digest for one or more DSAR synthetic canary markers.
#[must_use]
pub fn compute_dsar_canary_hash(primary_canary: &str, extra_canaries: &[String]) -> String {
    let mut hasher = blake3::Hasher::new();
    update_len_prefixed(&mut hasher, DSAR_CANARY_HASH_DOMAIN.as_bytes());
    update_len_prefixed(&mut hasher, primary_canary.as_bytes());
    hasher.update(&(extra_canaries.len() as u64).to_le_bytes());
    for extra in extra_canaries {
        update_len_prefixed(&mut hasher, extra.as_bytes());
    }
    hasher.finalize().to_hex().to_string()
}

/// Compute the deterministic, domain-separated BLAKE3 verification receipt over
/// `(subject_id, canary_hash, verdict, endpoint_statuses, unseen_markers)`.
#[must_use]
pub fn compute_dsar_verification_receipt(
    subject_id: &str,
    canary_hash: &str,
    verdict: DsarVerdict,
    endpoint_statuses: &[DsarSurfaceStatus],
    unseen_markers: &[usize],
) -> String {
    let mut hasher = blake3::Hasher::new();
    update_len_prefixed(&mut hasher, DSAR_RECEIPT_DOMAIN.as_bytes());
    update_len_prefixed(&mut hasher, subject_id.as_bytes());
    update_len_prefixed(&mut hasher, canary_hash.as_bytes());
    update_len_prefixed(&mut hasher, verdict.as_str().as_bytes());
    hasher.update(&(endpoint_statuses.len() as u64).to_le_bytes());
    for ep in endpoint_statuses {
        update_len_prefixed(&mut hasher, ep.url.as_bytes());
        hasher.update(&ep.pre_erasure_status.unwrap_or(0).to_le_bytes());
        hasher.update(&[match ep.pre_erasure_canary_found {
            None => 0,
            Some(false) => 1,
            Some(true) => 2,
        }]);
        hasher.update(&ep.post_erasure_status.unwrap_or(0).to_le_bytes());
        hasher.update(&[u8::from(ep.post_erasure_canary_found)]);
    }
    // Nothing is added when there are none, so earlier receipts still check out.
    for position in unseen_markers {
        hasher.update(&(*position as u64).to_le_bytes());
    }
    hasher.finalize().to_hex().to_string()
}

/// Execute an end-to-end Right-to-Erasure (DSAR) verification workflow strictly gated by
/// `ScopePolicy` and `PinnedResolver` dial-time DNS pinning via [`replay_request`]. A Global Stop
/// ends the whole check, not only the request in flight.
pub async fn verify_dsar_erasure(
    config: &DsarVerifyConfig,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: Option<&EventBus>,
) -> Result<DsarVerificationReport, PrivacyAuditError> {
    policy::stop::run(
        policy::stop::WorkKind::Scan,
        check_erasure(config, policy, store, blobs, bus),
    )
    .await
    .unwrap_or_else(|stopped| Err(PrivacyAuditError::Transport(stopped.to_string())))
}

async fn check_erasure(
    config: &DsarVerifyConfig,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: Option<&EventBus>,
) -> Result<DsarVerificationReport, PrivacyAuditError> {
    validate_dsar_config(config)?;

    // Fail-closed upfront policy gate BEFORE any network I/O:
    // - Erasure URL MUST be permitted at ActionRisk::Active (blocked under passive_only_lock).
    // - Every verification URL MUST be permitted at ActionRisk::Passive.
    match policy.evaluate_url(&config.erasure_url, ActionRisk::Active) {
        PolicyDecision::Allow => {}
        PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
            return Err(PrivacyAuditError::PolicyDenied(reason));
        }
    }
    for url in &config.verify_urls {
        match policy.evaluate_url(url, ActionRisk::Passive) {
            PolicyDecision::Allow => {}
            PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
                return Err(PrivacyAuditError::PolicyDenied(reason));
            }
        }
    }

    let canary_hash = compute_dsar_canary_hash(&config.canary_marker, &config.extra_canary_markers);
    let normalized_canaries: Vec<String> = std::iter::once(&config.canary_marker)
        .chain(config.extra_canary_markers.iter())
        .map(|c| {
            if config.case_insensitive_match {
                c.to_ascii_lowercase()
            } else {
                c.clone()
            }
        })
        .collect();

    let mut endpoint_statuses: Vec<DsarSurfaceStatus> = config
        .verify_urls
        .iter()
        .map(|url| DsarSurfaceStatus {
            url: url.clone(),
            pre_erasure_status: None,
            pre_erasure_canary_found: None,
            post_erasure_status: None,
            post_erasure_canary_found: false,
            traffic_ids: Vec::new(),
            result: None,
            reason: String::new(),
        })
        .collect();

    // Step 1: Optional pre-erasure canary confirmation
    let mut pre_erasure_found = false;
    let mut seen = vec![false; normalized_canaries.len()];
    // Why the first look at a surface may have missed the marker.
    let mut first_look_missed = vec![None; endpoint_statuses.len()];
    if config.run_pre_check {
        for (status, missed) in endpoint_statuses.iter_mut().zip(&mut first_look_missed) {
            let probe = ReplayRequest {
                method: "GET".to_string(),
                url: status.url.clone(),
                headers: config.verify_headers.clone(),
                body: Vec::new(),
            };
            let resp = replay_request(&probe, policy, store, blobs, bus)
                .await
                .map_err(map_replay_error)?;
            let body = SearchedBody::of(&resp);
            let mut found = false;
            for (marker, seen) in normalized_canaries.iter().zip(&mut seen) {
                let here = detect_canary_in_response(
                    &resp,
                    &body,
                    std::slice::from_ref(marker),
                    config.case_insensitive_match,
                )
                .is_some();
                *seen |= here;
                found |= here;
            }
            status.pre_erasure_status = Some(resp.status_code);
            status.pre_erasure_canary_found = Some(found);
            if !found {
                *missed = match resp.status_code {
                    200..=299 | 404 | 410 => body
                        .unread
                        .map(|_| "not read whole before the erasure".to_string()),
                    code => Some(format!(
                        "answered {code} before the erasure, so not known to be clean"
                    )),
                };
            }
            status.traffic_ids.push(resp.traffic_id);
            if found {
                pre_erasure_found = true;
            }
        }

        if !pre_erasure_found {
            let verdict = DsarVerdict::PreCheckNotFound;
            let verification_receipt = compute_dsar_verification_receipt(
                &config.subject_id,
                &canary_hash,
                verdict,
                &endpoint_statuses,
                &[],
            );
            let report = DsarVerificationReport {
                subject_id: config.subject_id.clone(),
                canary_hash,
                verdict,
                pre_check_performed: true,
                pre_erasure_found: false,
                erasure_status_code: None,
                erasure_traffic_id: None,
                endpoint_statuses,
                retained_locations: Vec::new(),
                unseen_markers: Vec::new(),
                verification_receipt,
            };
            publish_dsar_event(bus, &report);
            return Ok(report);
        }
    }

    // Step 2: Send scoped erasure request (ActionRisk::Active enforced both upfront & inside replay_request)
    let erasure_req = ReplayRequest {
        method: config.erasure_method.trim().to_ascii_uppercase(),
        url: config.erasure_url.clone(),
        headers: config.erasure_headers.clone(),
        body: config.erasure_body.clone(),
    };
    let erasure_resp = replay_request(&erasure_req, policy, store, blobs, bus)
        .await
        .map_err(map_replay_error)?;
    let erasure_status_code = Some(erasure_resp.status_code);
    let erasure_traffic_id = Some(erasure_resp.traffic_id);

    if !(200..300).contains(&erasure_resp.status_code) {
        let verdict = DsarVerdict::ErasureRequestFailed;
        let verification_receipt = compute_dsar_verification_receipt(
            &config.subject_id,
            &canary_hash,
            verdict,
            &endpoint_statuses,
            &[],
        );
        let report = DsarVerificationReport {
            subject_id: config.subject_id.clone(),
            canary_hash,
            verdict,
            pre_check_performed: config.run_pre_check,
            pre_erasure_found,
            erasure_status_code,
            erasure_traffic_id,
            endpoint_statuses,
            retained_locations: Vec::new(),
            unseen_markers: Vec::new(),
            verification_receipt,
        };
        publish_dsar_event(bus, &report);
        return Ok(report);
    }

    // Step 3: Re-query every verification surface post-erasure
    let mut retained_locations = Vec::new();
    for (status, missed) in endpoint_statuses.iter_mut().zip(first_look_missed) {
        let probe = ReplayRequest {
            method: "GET".to_string(),
            url: status.url.clone(),
            headers: config.verify_headers.clone(),
            body: Vec::new(),
        };
        let resp = match replay_request(&probe, policy, store, blobs, bus).await {
            Ok(resp) => resp,
            // The erasure request is out: what the other surfaces say must not be lost.
            Err(ReplayError::Transport(reason) | ReplayError::TimedOut(reason)) => {
                status.result = Some(DsarSurfaceResult::Unconfirmed);
                status.reason = format!("no whole answer: {reason}");
                continue;
            }
            Err(err) => return Err(map_replay_error(err)),
        };
        let body = SearchedBody::of(&resp);
        let retained_where = detect_canary_in_response(
            &resp,
            &body,
            &normalized_canaries,
            config.case_insensitive_match,
        );
        let (result, reason) = judge_surface(
            status.pre_erasure_canary_found,
            missed,
            resp.status_code,
            retained_where,
            body.unread,
        );
        status.result = Some(result);
        status.reason = reason;
        status.post_erasure_status = Some(resp.status_code);
        status.post_erasure_canary_found = retained_where.is_some();
        status.traffic_ids.push(resp.traffic_id);
        if let Some(location) = retained_where {
            retained_locations.push(DsarRetainedLocation {
                url: status.url.clone(),
                status_code: resp.status_code,
                location: location.to_string(),
                traffic_id: resp.traffic_id,
            });
        }
    }

    let unseen_markers: Vec<usize> = (1..)
        .zip(&seen)
        .filter(|(_, seen)| config.run_pre_check && !**seen)
        .map(|(position, _)| position)
        .collect();
    let any = |result| endpoint_statuses.iter().any(|s| s.result == Some(result));
    let verdict = if any(DsarSurfaceResult::Kept) {
        DsarVerdict::RetainedPii
    } else if !unseen_markers.is_empty()
        || any(DsarSurfaceResult::Unconfirmed)
        || !any(DsarSurfaceResult::Gone)
    {
        DsarVerdict::Unconfirmed
    } else {
        DsarVerdict::Erased
    };
    let verification_receipt = compute_dsar_verification_receipt(
        &config.subject_id,
        &canary_hash,
        verdict,
        &endpoint_statuses,
        &unseen_markers,
    );
    let report = DsarVerificationReport {
        subject_id: config.subject_id.clone(),
        canary_hash,
        verdict,
        pre_check_performed: config.run_pre_check,
        pre_erasure_found,
        erasure_status_code,
        erasure_traffic_id,
        endpoint_statuses,
        retained_locations,
        unseen_markers,
        verification_receipt,
    };
    publish_dsar_event(bus, &report);
    Ok(report)
}

fn validate_dsar_config(config: &DsarVerifyConfig) -> Result<(), PrivacyAuditError> {
    if config.subject_id.trim().is_empty() || config.subject_id.len() > MAX_DSAR_SUBJECT_ID_LEN {
        return Err(PrivacyAuditError::InvalidConfig(format!(
            "subject_id must be 1..={MAX_DSAR_SUBJECT_ID_LEN} bytes"
        )));
    }
    if config.canary_marker.trim().is_empty() || config.canary_marker.len() > MAX_DSAR_CANARY_LEN {
        return Err(PrivacyAuditError::InvalidConfig(format!(
            "canary_marker must be 1..={MAX_DSAR_CANARY_LEN} bytes"
        )));
    }
    if config.extra_canary_markers.len() > MAX_DSAR_EXTRA_CANARIES {
        return Err(PrivacyAuditError::InvalidConfig(format!(
            "extra_canary_markers exceeds limit {MAX_DSAR_EXTRA_CANARIES}"
        )));
    }
    for extra in &config.extra_canary_markers {
        if extra.trim().is_empty() || extra.len() > MAX_DSAR_CANARY_LEN {
            return Err(PrivacyAuditError::InvalidConfig(format!(
                "every extra_canary_marker must be 1..={MAX_DSAR_CANARY_LEN} bytes"
            )));
        }
    }
    let method = config.erasure_method.trim();
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(PrivacyAuditError::InvalidConfig(
            "erasure_method must be a valid ASCII HTTP method".to_string(),
        ));
    }
    validate_http_url(&config.erasure_url, "erasure_url")?;
    if config.verify_urls.is_empty() || config.verify_urls.len() > MAX_DSAR_VERIFY_URLS {
        return Err(PrivacyAuditError::InvalidConfig(format!(
            "verify_urls must contain 1..={MAX_DSAR_VERIFY_URLS} URLs"
        )));
    }
    for url in &config.verify_urls {
        validate_http_url(url, "verify_urls")?;
    }
    Ok(())
}

fn validate_http_url(raw: &str, label: &str) -> Result<(), PrivacyAuditError> {
    let parsed = Url::parse(raw).map_err(|err| {
        PrivacyAuditError::InvalidConfig(format!("invalid {label} '{raw}': {err}"))
    })?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(PrivacyAuditError::InvalidConfig(format!(
            "{label} '{raw}' must be an http:// or https:// URL with a host"
        )));
    }
    Ok(())
}

fn map_replay_error(err: ReplayError) -> PrivacyAuditError {
    match err {
        ReplayError::InvalidUrl(u, msg) => {
            PrivacyAuditError::InvalidConfig(format!("invalid URL '{u}': {msg}"))
        }
        ReplayError::PolicyDenied(reason) => PrivacyAuditError::PolicyDenied(reason),
        ReplayError::Dns(reason) => PrivacyAuditError::DnsBlocked(reason),
        ReplayError::Transport(reason) | ReplayError::TimedOut(reason) => {
            PrivacyAuditError::Transport(reason)
        }
        err @ ReplayError::Http2(_) => PrivacyAuditError::Transport(err.to_string()),
        ReplayError::Store(reason) => PrivacyAuditError::Store(reason),
        err @ ReplayError::Unrecorded { .. } => PrivacyAuditError::Store(err.to_string()),
        err @ (ReplayError::Vault(_) | ReplayError::Upstream(_) | ReplayError::SignIn { .. }) => {
            PrivacyAuditError::PolicyDenied(err.to_string())
        }
    }
}

/// What a surface that answered after the erasure request says about it, and why.
fn judge_surface(
    seen_before: Option<bool>,
    first_look_missed: Option<String>,
    status: u16,
    found: Option<&str>,
    unread: Option<String>,
) -> (DsarSurfaceResult, String) {
    use DsarSurfaceResult::{Gone, Kept, Unconfirmed, Unproven};
    if let Some(location) = found {
        let location = location.replace('+', " and ");
        return (Kept, format!("the marker is still in the {location}"));
    }
    match (seen_before, first_look_missed) {
        (None, _) => return (Unproven, "not read before the erasure".to_string()),
        // It may have held the marker unseen, and may hold it still.
        (Some(false), Some(missed)) if !matches!(status, 404 | 410) => {
            return (Unconfirmed, missed);
        }
        (Some(false), _) => return (Unproven, "the marker was not here before".to_string()),
        (Some(true), _) => {}
    }
    match (status, unread) {
        (404 | 410, _) => (Gone, format!("answered {status}")),
        (200..=299, None) => (Gone, format!("answered {status} without the marker")),
        (200..=299, Some(unread)) => (Unconfirmed, unread),
        (401 | 403, _) => (
            Unconfirmed,
            format!("answered {status}; read it with another account"),
        ),
        (429 | 500..=599, _) => (
            Unconfirmed,
            format!("answered {status}; run the check again later"),
        ),
        (300..=399, _) => (Unconfirmed, format!("answered {status}, a redirect")),
        _ => (Unconfirmed, format!("answered {status}")),
    }
}

/// The body of a response as it is searched for a marker.
struct SearchedBody {
    text: String,
    /// Why part of the body was not searched.
    unread: Option<String>,
}

impl SearchedBody {
    fn of(resp: &ReplayResponse) -> Self {
        // Every coding the body is under, in the order applied; chunking is already undone.
        let codings: Vec<String> = ["content-encoding", "transfer-encoding"]
            .iter()
            .filter_map(|name| resp.headers.get_joined(name))
            .collect();
        let codings = codings.join(",");
        let codings: Vec<&str> = codings
            .split(',')
            .filter(|coding| !coding.trim().eq_ignore_ascii_case("chunked"))
            .collect();
        // `body_utf8` is empty for bytes that are not text and for a body over its limit, so the
        // bytes themselves are unpacked and searched.
        let unpacked = crate::encoding::unpack_for_export(&codings.join(","), &resp.body);
        let limit = MAX_PRIVACY_AUDIT_BODY_BYTES;
        let unread = if let Some(reason) = &resp.withheld {
            Some(format!("the body was withheld: {reason}"))
        } else if let Some(reason) = &resp.cut {
            Some(format!("the answer is not whole: {reason}"))
        } else if resp.status_code == 206 {
            Some("answered with a part of the page".to_string())
        } else if crate::egress::is_sse_response(&resp.headers) {
            Some("answered with a stream, which has no end".to_string())
        } else {
            match &unpacked {
                None => Some("the body could not be unpacked".to_string()),
                Some(bytes) if bytes.len() > limit => Some(format!(
                    "the page is over {} KiB, the most that is searched",
                    limit / 1024
                )),
                Some(_) => None,
            }
        };
        let text = match unpacked {
            Some(mut bytes) => {
                bytes.truncate(limit);
                String::from_utf8_lossy(&bytes).into_owned()
            }
            None => truncate_utf8(&resp.body_utf8, limit).to_string(),
        };
        Self { text, unread }
    }
}

fn detect_canary_in_response(
    resp: &ReplayResponse,
    body: &SearchedBody,
    normalized_canaries: &[String],
    case_insensitive: bool,
) -> Option<&'static str> {
    let mut in_headers = false;
    for (_, value) in resp.headers.iter() {
        let bounded = truncate_utf8(value, MAX_PRIVACY_AUDIT_BODY_BYTES);
        let haystack = if case_insensitive {
            bounded.to_ascii_lowercase()
        } else {
            bounded.to_string()
        };
        if normalized_canaries
            .iter()
            .any(|needle| haystack.contains(needle.as_str()))
        {
            in_headers = true;
            break;
        }
    }

    let lowered = case_insensitive.then(|| body.text.to_ascii_lowercase());
    let haystack = lowered.as_deref().unwrap_or(&body.text);
    let in_body = normalized_canaries
        .iter()
        .any(|needle| haystack.contains(needle.as_str()));

    match (in_headers, in_body) {
        (true, true) => Some("headers+body"),
        (true, false) => Some("headers"),
        (false, true) => Some("body"),
        (false, false) => None,
    }
}

fn publish_dsar_event(bus: Option<&EventBus>, report: &DsarVerificationReport) {
    let Some(bus) = bus else {
        return;
    };
    let kind = if report.verdict == DsarVerdict::RetainedPii {
        EventKind::FindingVerified
    } else {
        EventKind::AssetUpdated
    };
    bus.publish_with_payload(
        Actor::System,
        kind,
        format!(
            "DSAR erasure verification for '{}' finished with verdict '{}'",
            report.subject_id,
            report.verdict.as_str()
        ),
        json!({
            "subject_id": report.subject_id,
            "canary_hash": report.canary_hash,
            "verdict": report.verdict.as_str(),
            "retained_count": report.retained_locations.len(),
            "verification_receipt": report.verification_receipt,
        }),
    );
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    let len = bytes.len() as u64;
    hasher.update(&len.to_le_bytes());
    hasher.update(bytes);
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn extract_origin_host(origin_or_host: &str) -> Option<String> {
    let trimmed = origin_or_host.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains("://") {
        Url::parse(trimmed)
            .ok()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
    } else {
        let host_port = trimmed.split('/').next().unwrap_or("");
        let host = if let Some(rest) = host_port.strip_prefix('[') {
            rest.split(']').next().unwrap_or("")
        } else {
            host_port.split(':').next().unwrap_or("")
        };
        let normalized = host.trim_start_matches('.').to_ascii_lowercase();
        if normalized.is_empty() {
            None
        } else {
            Some(normalized)
        }
    }
}

fn is_first_party_host(target_host: &str, allowed_hosts: &[String]) -> bool {
    allowed_hosts.iter().any(|allowed| {
        !allowed.is_empty()
            && (target_host == allowed
                || (target_host.len() > allowed.len()
                    && target_host.ends_with(allowed.as_str())
                    && target_host.as_bytes()[target_host.len() - allowed.len() - 1] == b'.'))
    })
}

fn host_matches_domain(host: &str, domain: &str) -> bool {
    host == domain
        || (host.len() > domain.len()
            && host.ends_with(domain)
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

fn match_tracker_beacon(host: &str, path: &str, extra_patterns: &[String]) -> Option<&'static str> {
    for &(sig_host, sig_path, vendor) in TRACKER_SIGNATURES {
        if host_matches_domain(host, sig_host)
            && sig_path.is_none_or(|prefix| path.starts_with(prefix))
        {
            return Some(vendor);
        }
    }
    let host_and_path = format!("{host}{path}");
    for pattern in extra_patterns {
        if host_and_path.contains(pattern.as_str()) {
            return Some("Custom Tracker Rule");
        }
    }
    None
}

#[derive(Debug)]
struct ParsedSetCookie {
    name: String,
    max_age: Option<i64>,
    domain: Option<String>,
    same_site: Option<String>,
}

fn parse_set_cookie_attrs(raw: &str) -> Option<ParsedSetCookie> {
    let bounded = truncate_utf8(raw, 8_192);
    let mut parts = bounded.split(';');
    let first = parts.next()?.trim();
    let (name_raw, _) = first.split_once('=')?;
    let name = name_raw.trim().to_string();
    if name.is_empty() {
        return None;
    }

    let mut max_age = None;
    let mut domain = None;
    let mut same_site = None;
    for attr in parts {
        let trimmed = attr.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("max-age") {
                max_age = val.parse::<i64>().ok().or(max_age);
            } else if key.eq_ignore_ascii_case("domain") {
                let d = val.trim_start_matches('.').to_ascii_lowercase();
                if !d.is_empty() {
                    domain = Some(d);
                }
            } else if key.eq_ignore_ascii_case("samesite") {
                same_site = Some(val.to_ascii_lowercase());
            }
        }
    }

    Some(ParsedSetCookie {
        name,
        max_age,
        domain,
        same_site,
    })
}

fn is_known_tracking_cookie(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if TRACKING_COOKIE_EXACT.contains(&lower.as_str()) {
        return true;
    }
    if TRACKING_COOKIE_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return true;
    }
    lower.starts_with("mp_") && lower.ends_with("_mixpanel")
}

struct CookieAuditCtx<'a> {
    req_host: Option<&'a str>,
    first_party_hosts: &'a [String],
    max_cookie_age: i64,
    extra_patterns: &'a [String],
}

fn inspect_pre_consent_cookies(
    idx: usize,
    exchange: &PreConsentExchange,
    ctx: &CookieAuditCtx<'_>,
    report: &mut PreConsentAuditReport,
) {
    for raw_cookie in exchange.response_headers.get_all("set-cookie") {
        let Some(parsed) = parse_set_cookie_attrs(raw_cookie) else {
            continue;
        };
        if is_known_tracking_cookie(&parsed.name) {
            report.push_finding(PrivacyFinding {
                rule_id: "PRIV-COOKIE-TRACKING-PRE-CONSENT".to_string(),
                category: PrivacyFindingCategory::PreConsentTrackingCookie,
                severity: PrivacySeverity::High,
                exchange_index: idx,
                url: redact_url_query(&exchange.url),
                title: format!("Pre-consent tracking cookie set ('{}')", parsed.name),
                detail: format!(
                    "Non-essential analytics/advertising cookie '{}' was issued via Set-Cookie prior to user consent.",
                    parsed.name
                ),
                evidence_redacted: format!("cookie_name={}", parsed.name),
                remediation: "Defer issuing non-essential tracking cookies until explicit consent is recorded.".to_string(),
            });
            continue;
        }

        let Some(age) = parsed.max_age else {
            continue;
        };
        if age <= ctx.max_cookie_age {
            continue;
        }

        let effective_host = parsed.domain.as_deref().or(ctx.req_host);
        let is_third_party = if !ctx.first_party_hosts.is_empty() {
            effective_host.is_some_and(|h| !is_first_party_host(h, ctx.first_party_hosts))
        } else {
            parsed.same_site.as_deref() == Some("none")
                || effective_host
                    .is_some_and(|h| match_tracker_beacon(h, "", ctx.extra_patterns).is_some())
                || matches!(
                    (parsed.domain.as_deref(), ctx.req_host),
                    (Some(dom), Some(host)) if !host_matches_domain(host, dom)
                )
        };

        if is_third_party {
            report.push_finding(PrivacyFinding {
                rule_id: "PRIV-COOKIE-LONGLIVED-3P-PRE-CONSENT".to_string(),
                category: PrivacyFindingCategory::PreConsentTrackingCookie,
                severity: PrivacySeverity::Medium,
                exchange_index: idx,
                url: redact_url_query(&exchange.url),
                title: format!("Long-lived third-party cookie set before consent ('{}')", parsed.name),
                detail: format!(
                    "Third-party cookie '{}' sets Max-Age={age}s (exceeding {}s threshold) prior to user consent.",
                    parsed.name, ctx.max_cookie_age
                ),
                evidence_redacted: format!("cookie_name={}, max_age={age}", parsed.name),
                remediation: "Restrict pre-consent cookies to strictly necessary first-party session state.".to_string(),
            });
        }
    }
}

struct PiiSurfaceSpec<'a> {
    exchange_index: usize,
    exchange_url: &'a str,
    category: PrivacyFindingCategory,
    rule_prefix: &'a str,
    surface_label: &'a str,
}

fn inspect_pii_surface(
    spec: &PiiSurfaceSpec<'_>,
    raw_text: &str,
    kv_pairs: &[(String, String)],
    report: &mut PreConsentAuditReport,
) {
    let idx = spec.exchange_index;
    let exchange_url = spec.exchange_url;
    let category = spec.category;
    let rule_id = spec.rule_prefix;
    let surface_label = spec.surface_label;
    let mut emitted_kinds: BTreeSet<&'static str> = BTreeSet::new();
    let decoded = percent_decode_bounded(raw_text, MAX_PRIVACY_AUDIT_BODY_BYTES);

    // 1. Email detection
    if let Some(email) = find_email_linear(&decoded)
        .or_else(|| kv_pairs.iter().find_map(|(_, v)| find_email_linear(v)))
        && emitted_kinds.insert("email")
    {
        report.push_finding(PrivacyFinding {
            rule_id: format!("{rule_id}-EMAIL"),
            category,
            severity: PrivacySeverity::High,
            exchange_index: idx,
            url: redact_url_query(exchange_url),
            title: format!("Email address leaked in {surface_label}"),
            detail: format!(
                "An email address appeared in the {surface_label}, exposing personal data to server logs, browser history, and third-party Referer headers."
            ),
            evidence_redacted: redact_email(&email),
            remediation: "Move personal identifiers out of URLs into authenticated POST bodies or opaque session tokens and enforce a strict Referrer-Policy.".to_string(),
        });
    }

    // 2. US SSN detection
    let ssn_hit = find_ssn_linear(&decoded).or_else(|| {
        kv_pairs.iter().find_map(|(k, v)| {
            find_ssn_linear(v).or_else(|| {
                let norm = normalize_field_key(k);
                if matches!(
                    norm.as_str(),
                    "ssn" | "socialsecurity" | "socialsecuritynumber" | "taxid"
                ) {
                    let digits: String = v.chars().filter(char::is_ascii_digit).collect();
                    if digits.len() == 9 && is_valid_ssn_digits(&digits) {
                        return Some(format!(
                            "{}-{}-{}",
                            &digits[0..3],
                            &digits[3..5],
                            &digits[5..9]
                        ));
                    }
                }
                None
            })
        })
    });
    if let Some(ssn) = ssn_hit
        && emitted_kinds.insert("ssn")
    {
        report.push_finding(PrivacyFinding {
            rule_id: format!("{rule_id}-SSN"),
            category,
            severity: PrivacySeverity::Critical,
            exchange_index: idx,
            url: redact_url_query(exchange_url),
            title: format!("SSN leaked in {surface_label}"),
            detail: format!(
                "A US Social Security Number pattern appeared in the {surface_label}."
            ),
            evidence_redacted: redact_ssn(&ssn),
            remediation: "Never transmit government identifiers in URLs or Referer headers; use encrypted POST payloads and Referrer-Policy: no-referrer.".to_string(),
        });
    }

    // 3. JWT detection
    if let Some(jwt) =
        find_jwt_linear(&decoded).or_else(|| kv_pairs.iter().find_map(|(_, v)| find_jwt_linear(v)))
        && emitted_kinds.insert("jwt")
    {
        report.push_finding(PrivacyFinding {
            rule_id: format!("{rule_id}-JWT"),
            category,
            severity: PrivacySeverity::High,
            exchange_index: idx,
            url: redact_url_query(exchange_url),
            title: format!("JWT bearer token leaked in {surface_label}"),
            detail: format!(
                "A JSON Web Token appeared in the {surface_label}, risking credential leakage via logs and cross-origin navigation."
            ),
            evidence_redacted: redact_jwt(&jwt),
            remediation: "Transmit JWTs exclusively in Authorization headers or HttpOnly cookies, never in URL parameters.".to_string(),
        });
    }

    // 4. Phone number detection
    let phone_hit = find_phone_linear(&decoded).or_else(|| {
        kv_pairs.iter().find_map(|(k, v)| {
            find_phone_linear(v).or_else(|| {
                let norm = normalize_field_key(k);
                if matches!(
                    norm.as_str(),
                    "phone" | "phonenumber" | "tel" | "telephone" | "mobile" | "cell"
                ) {
                    let digits: String = v.chars().filter(char::is_ascii_digit).collect();
                    if (7..=15).contains(&digits.len()) {
                        return Some(v.clone());
                    }
                }
                None
            })
        })
    });
    if let Some(phone) = phone_hit
        && emitted_kinds.insert("phone")
    {
        report.push_finding(PrivacyFinding {
            rule_id: format!("{rule_id}-PHONE"),
            category,
            severity: PrivacySeverity::High,
            exchange_index: idx,
            url: redact_url_query(exchange_url),
            title: format!("Phone number leaked in {surface_label}"),
            detail: format!("A phone number appeared in the {surface_label}."),
            evidence_redacted: redact_phone(&phone),
            remediation: "Remove phone numbers from URLs and set Referrer-Policy: strict-origin or no-referrer.".to_string(),
        });
    }
}

fn inspect_fingerprinting_signals(
    idx: usize,
    exchange: &PreConsentExchange,
    request_fields: &[(String, bool)],
    report: &mut PreConsentAuditReport,
) {
    let mut high_hits: BTreeSet<String> = BTreeSet::new();
    let mut corroborating_hits: BTreeSet<String> = BTreeSet::new();

    for (key, has_value) in request_fields {
        if !has_value {
            continue;
        }
        let norm = normalize_field_key(key);
        if HIGH_SIGNAL_FINGERPRINT_KEYS.contains(&norm.as_str()) {
            high_hits.insert(norm);
        } else if CORROBORATING_FINGERPRINT_KEYS.contains(&norm.as_str()) {
            corroborating_hits.insert(norm);
        }
    }

    // Also scan bounded request body for explicit API fingerprint markers (e.g. AudioContext / WebGL strings).
    if !exchange.request_body.is_empty() {
        let lower_body = truncate_utf8(&exchange.request_body, MAX_PRIVACY_AUDIT_BODY_BYTES)
            .to_ascii_lowercase();
        for (marker, label) in [
            ("offlineaudiocontext", "offlineaudiocontext"),
            ("audiocontext", "audiocontext"),
            ("webgl_debug_renderer_info", "webgl_debug_renderer_info"),
            ("todataurl", "todataurl"),
        ] {
            if lower_body.contains(marker) {
                high_hits.insert(label.to_string());
            }
        }
    }

    if !high_hits.is_empty() || corroborating_hits.len() >= 3 {
        let mut signals: Vec<String> = high_hits.into_iter().collect();
        signals.extend(corroborating_hits);
        signals.truncate(12);
        report.push_finding(PrivacyFinding {
            rule_id: "PRIV-FINGERPRINT-BEACON".to_string(),
            category: PrivacyFindingCategory::FingerprintingTelemetry,
            severity: PrivacySeverity::High,
            exchange_index: idx,
            url: redact_url_query(&exchange.url),
            title: "Browser fingerprinting telemetry beacon detected".to_string(),
            detail: format!(
                "Request transmits high-entropy browser/device fingerprinting parameters ({}).",
                signals.join(", ")
            ),
            evidence_redacted: format!("signals=[{}]", signals.join(",")),
            remediation: "Remove passive browser fingerprinting collectors (Canvas, WebGL, AudioContext, font enumeration) or require explicit informed consent.".to_string(),
        });
    }
}

fn inspect_quasi_identifiers(
    idx: usize,
    url: &str,
    surface: &str,
    fields: &[(String, bool)],
    report: &mut PreConsentAuditReport,
) {
    let mut postal_key: Option<String> = None;
    let mut dob_key: Option<String> = None;
    let mut gender_key: Option<String> = None;

    for (key, has_value) in fields {
        if !has_value {
            continue;
        }
        let norm = normalize_field_key(key);
        if postal_key.is_none() && QUASI_ID_POSTAL_KEYS.contains(&norm.as_str()) {
            postal_key = Some(key.clone());
        } else if dob_key.is_none() && QUASI_ID_DOB_KEYS.contains(&norm.as_str()) {
            dob_key = Some(key.clone());
        } else if gender_key.is_none() && QUASI_ID_GENDER_KEYS.contains(&norm.as_str()) {
            gender_key = Some(key.clone());
        }
    }

    if let (Some(postal), Some(dob), Some(gender)) = (postal_key, dob_key, gender_key) {
        report.push_finding(PrivacyFinding {
            rule_id: "PRIV-REIDENT-QUASI-ID".to_string(),
            category: PrivacyFindingCategory::QuasiIdentifierReidentification,
            severity: PrivacySeverity::High,
            exchange_index: idx,
            url: redact_url_query(url),
            title: format!("Re-identification quasi-identifier tuple exposed in {surface}"),
            detail: format!(
                "Payload combines postal code ('{postal}'), date of birth ('{dob}'), and gender ('{gender}'), enabling high-confidence individual re-identification."
            ),
            evidence_redacted: format!("surface={surface}, fields=[{postal},{dob},{gender}]"),
            remediation: "Generalize or suppress quasi-identifiers (e.g. truncate ZIP to 3 digits, bucket age ranges) to satisfy k-anonymity before sharing.".to_string(),
        });
    }
}

fn collect_body_fields(body: &str, out: &mut Vec<(String, bool)>) {
    let bounded = truncate_utf8(body, MAX_PRIVACY_AUDIT_BODY_BYTES).trim();
    if bounded.is_empty() {
        return;
    }
    if (bounded.starts_with('{') || bounded.starts_with('['))
        && let Ok(val) = serde_json::from_str::<Value>(bounded)
    {
        collect_json_fields(&val, out);
        return;
    }
    if bounded.contains('=') {
        for (k, v) in url::form_urlencoded::parse(bounded.as_bytes()) {
            if out.len() >= MAX_JSON_WALK_NODES {
                break;
            }
            if !k.is_empty() {
                out.push((k.into_owned(), !v.trim().is_empty()));
            }
        }
    }
}

fn collect_json_fields(root: &Value, out: &mut Vec<(String, bool)>) {
    let mut stack: Vec<(&Value, usize)> = vec![(root, 0)];
    let mut visited = 0usize;
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_JSON_WALK_DEPTH || visited >= MAX_JSON_WALK_NODES {
            break;
        }
        visited += 1;
        match node {
            Value::Object(map) => {
                for (k, v) in map {
                    if out.len() >= MAX_JSON_WALK_NODES {
                        return;
                    }
                    let non_empty = match v {
                        Value::Null => false,
                        Value::String(s) => !s.trim().is_empty(),
                        Value::Array(arr) => !arr.is_empty(),
                        Value::Object(obj) => !obj.is_empty(),
                        Value::Bool(_) | Value::Number(_) => true,
                    };
                    out.push((k.clone(), non_empty));
                    if matches!(v, Value::Object(_) | Value::Array(_)) {
                        stack.push((v, depth + 1));
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    if visited >= MAX_JSON_WALK_NODES {
                        return;
                    }
                    if matches!(item, Value::Object(_) | Value::Array(_)) {
                        stack.push((item, depth + 1));
                    }
                }
            }
            _ => {}
        }
    }
}

fn normalize_field_key(key: &str) -> String {
    key.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn redact_url_query(raw_url: &str) -> String {
    match raw_url.split_once('?') {
        Some((base, _)) => format!("{base}?<redacted>"),
        None => raw_url.to_string(),
    }
}

fn percent_decode_bounded(input: &str, max_bytes: usize) -> String {
    let bytes = truncate_utf8(input, max_bytes).as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

const fn is_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

const fn is_email_domain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

/// Linear `O(N)` email scanner.
fn find_email_linear(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'@' {
            i += 1;
            continue;
        }
        let mut local_start = i;
        while local_start > 0 && i - local_start < 64 && is_email_local_byte(bytes[local_start - 1])
        {
            local_start -= 1;
        }
        let mut domain_end = i + 1;
        while domain_end < bytes.len()
            && domain_end - (i + 1) < 253
            && is_email_domain_byte(bytes[domain_end])
        {
            domain_end += 1;
        }

        let local = &text[local_start..i];
        let domain = &text[i + 1..domain_end];
        if is_valid_email_parts(local, domain) {
            return Some(format!("{local}@{domain}"));
        }
        i = domain_end.max(i + 1);
    }
    None
}

fn is_valid_email_parts(local: &str, domain: &str) -> bool {
    if local.is_empty()
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local.bytes().any(|b| b.is_ascii_alphanumeric())
    {
        return false;
    }
    if domain.len() < 4
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.starts_with('-')
        || domain.ends_with('-')
        || domain.contains("..")
    {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return false;
        }
    }
    let Some(tld) = labels.last() else {
        return false;
    };
    (2..=24).contains(&tld.len()) && tld.bytes().all(|b| b.is_ascii_alphabetic())
}

/// Linear `O(N)` US SSN scanner (`DDD-DD-DDDD`).
fn find_ssn_linear(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    if bytes.len() < 11 {
        return None;
    }
    for i in 0..=bytes.len() - 11 {
        let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        let next_ok = i + 11 == bytes.len() || !bytes[i + 11].is_ascii_alphanumeric();
        if !prev_ok || !next_ok {
            continue;
        }
        let s = &bytes[i..i + 11];
        if s[0].is_ascii_digit()
            && s[1].is_ascii_digit()
            && s[2].is_ascii_digit()
            && s[3] == b'-'
            && s[4].is_ascii_digit()
            && s[5].is_ascii_digit()
            && s[6] == b'-'
            && s[7].is_ascii_digit()
            && s[8].is_ascii_digit()
            && s[9].is_ascii_digit()
            && s[10].is_ascii_digit()
        {
            let candidate = &text[i..i + 11];
            let digits = format!(
                "{}{}{}",
                &candidate[0..3],
                &candidate[4..6],
                &candidate[7..11]
            );
            if is_valid_ssn_digits(&digits) {
                return Some(candidate.to_string());
            }
        }
    }
    None
}

fn is_valid_ssn_digits(digits: &str) -> bool {
    if digits.len() != 9 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let area = &digits[0..3];
    let group = &digits[3..5];
    let serial = &digits[5..9];
    let area_num = area.parse::<u16>().unwrap_or(0);
    area != "000" && area != "666" && area_num < 900 && group != "00" && serial != "0000"
}

const fn is_jwt_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
}

/// Linear `O(N)` JWT scanner.
fn find_jwt_linear(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if !is_jwt_token_byte(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_jwt_token_byte(bytes[i]) {
            i += 1;
        }
        let token = &text[start..i];
        if token.len() < 30 {
            continue;
        }
        let mut parts = token.split('.');
        let (Some(hdr), Some(pay), Some(sig), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if hdr.len() >= 8
            && pay.len() >= 8
            && sig.len() >= 8
            && hdr.starts_with("eyJ")
            && pay.starts_with("eyJ")
            && let Ok(decoded_hdr) = URL_SAFE_NO_PAD.decode(hdr)
            && let Ok(hdr_str) = std::str::from_utf8(&decoded_hdr)
            && hdr_str.contains("\"alg\"")
        {
            return Some(token.to_string());
        }
    }
    None
}

const fn is_phone_char(b: u8) -> bool {
    b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'(' | b')' | b' ' | b'.')
}

/// Linear `O(N)` formatted phone number scanner (excludes raw IDs, dates, and IPv4 addresses).
fn find_phone_linear(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if !is_phone_char(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_phone_char(bytes[i]) {
            i += 1;
        }
        let raw_run = text[start..i].trim();
        if raw_run.is_empty() || raw_run.len() > 28 {
            continue;
        }
        if is_likely_phone(raw_run) {
            return Some(raw_run.to_string());
        }
    }
    None
}

fn is_likely_phone(candidate: &str) -> bool {
    let trimmed = candidate.trim_matches(|c: char| matches!(c, ' ' | '-' | '.'));
    if trimmed.is_empty() {
        return false;
    }
    let Some(first) = trimmed.as_bytes().first().copied() else {
        return false;
    };
    let Some(last) = trimmed.as_bytes().last().copied() else {
        return false;
    };
    if !(first == b'+' || first == b'(' || first.is_ascii_digit()) || !last.is_ascii_digit() {
        return false;
    }
    let digits = trimmed.bytes().filter(u8::is_ascii_digit).count();
    if !(10..=15).contains(&digits) {
        return false;
    }
    // Reject IPv4 addresses (4 dot-separated groups with no leading '+')
    let dot_count = trimmed.bytes().filter(|&b| b == b'.').count();
    if dot_count >= 3 && !trimmed.starts_with('+') {
        return false;
    }
    // Require at least one explicit phone cue (leading '+', parentheses, or at least two separators).
    let has_plus = trimmed.starts_with('+');
    let has_parens = trimmed.contains('(') && trimmed.contains(')');
    let sep_count = trimmed
        .bytes()
        .filter(|&b| matches!(b, b'-' | b' ' | b'.'))
        .count();
    has_plus || has_parens || sep_count >= 2
}

fn redact_email(email: &str) -> String {
    match email.split_once('@') {
        Some((local, domain)) => {
            let first = local.chars().next().unwrap_or('*');
            format!("email:{first}***@{domain}")
        }
        None => "email:<redacted>".to_string(),
    }
}

fn redact_ssn(ssn: &str) -> String {
    let digits: String = ssn.chars().filter(char::is_ascii_digit).collect();
    if digits.len() >= 4 {
        format!("ssn:***-**-{}", &digits[digits.len() - 4..])
    } else {
        "ssn:<redacted>".to_string()
    }
}

fn redact_phone(phone: &str) -> String {
    let digits: String = phone.chars().filter(char::is_ascii_digit).collect();
    if digits.len() >= 4 {
        format!("phone:***{}", &digits[digits.len() - 4..])
    } else {
        "phone:<redacted>".to_string()
    }
}

fn redact_jwt(jwt: &str) -> String {
    let prefix = truncate_utf8(jwt, 6);
    format!("jwt:{prefix}...<redacted>")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_jwt() -> String {
        let h = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
        let p = URL_SAFE_NO_PAD.encode(r#"{"sub":"user-123","email":"alice@example.test"}"#);
        format!("{h}.{p}.sig1234567890")
    }

    #[test]
    fn flags_pre_consent_tracker_beacons_and_honors_first_party_and_consent() {
        let exchanges = vec![
            PreConsentExchange {
                method: "GET".to_string(),
                url: "https://www.google-analytics.com/g/collect?v=2&tid=G-TEST".to_string(),
                first_party_origin: Some("https://shop.example.test".to_string()),
                consent_granted: false,
                ..PreConsentExchange::default()
            },
            PreConsentExchange {
                method: "POST".to_string(),
                url: "https://www.facebook.com/tr?id=12345&ev=PageView".to_string(),
                first_party_origin: Some("https://shop.example.test".to_string()),
                consent_granted: false,
                ..PreConsentExchange::default()
            },
            // Same tracker AFTER consent must not be flagged as pre-consent tracker beacon
            PreConsentExchange {
                method: "GET".to_string(),
                url: "https://www.clarity.ms/collect".to_string(),
                first_party_origin: Some("https://shop.example.test".to_string()),
                consent_granted: true,
                ..PreConsentExchange::default()
            },
            // First-party telemetry endpoint allowlisted via config must not be flagged
            PreConsentExchange {
                method: "POST".to_string(),
                url: "https://metrics.shop.example.test/collect".to_string(),
                consent_granted: false,
                ..PreConsentExchange::default()
            },
        ];

        let cfg = PreConsentAuditConfig {
            first_party_origins: vec!["https://shop.example.test".to_string()],
            extra_tracker_patterns: vec!["metrics.shop.example.test".to_string()],
            max_essential_cookie_age_secs: None,
        };
        let report = audit_pre_consent_traffic_with_config(&exchanges, &cfg);
        assert_eq!(report.tracker_beacon_count, 2);
        assert!(
            report
                .findings
                .iter()
                .all(|f| f.exchange_index == 0 || f.exchange_index == 1)
        );
    }

    #[test]
    fn flags_pre_consent_tracking_and_long_lived_third_party_cookies() {
        let mut h1 = HeaderList::new();
        h1.push(
            "Set-Cookie",
            "_ga=GA1.1.12345.67890; Path=/; Max-Age=63072000",
        );
        h1.push("Set-Cookie", "hubspotutk=abc123; Path=/; Max-Age=31536000");
        h1.push(
            "Set-Cookie",
            "csrf_token=ok; Path=/; HttpOnly; Max-Age=3600",
        );

        let mut h2 = HeaderList::new();
        h2.push(
            "Set-Cookie",
            "partner_uid=xyz; Domain=.adpartner.example; Path=/; Max-Age=172800; SameSite=None; Secure",
        );

        let exchanges = vec![
            PreConsentExchange {
                method: "GET".to_string(),
                url: "https://app.example.test/".to_string(),
                response_headers: h1,
                first_party_origin: Some("https://app.example.test".to_string()),
                consent_granted: false,
                ..PreConsentExchange::default()
            },
            PreConsentExchange {
                method: "GET".to_string(),
                url: "https://cdn.adpartner.example/widget.js".to_string(),
                response_headers: h2,
                first_party_origin: Some("https://app.example.test".to_string()),
                consent_granted: false,
                ..PreConsentExchange::default()
            },
        ];

        let report = audit_pre_consent_traffic(&exchanges);
        assert_eq!(report.tracking_cookie_count, 3);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "PRIV-COOKIE-LONGLIVED-3P-PRE-CONSENT")
        );
    }

    #[test]
    fn flags_pii_leaks_in_url_query_and_referer_with_redaction() {
        let jwt = sample_jwt();
        let mut req_headers = HeaderList::new();
        req_headers.push(
            "Referer",
            format!("https://app.example.test/reset?token={jwt}&ssn=123-45-6789"),
        );

        let exchanges = vec![PreConsentExchange {
            method: "GET".to_string(),
            url: "https://cdn.thirdparty.test/pixel.gif?email=alice%40example.test&phone=%2B1-555-234-5678".to_string(),
            request_headers: req_headers,
            consent_granted: true,
            ..PreConsentExchange::default()
        }];

        let report = audit_pre_consent_traffic(&exchanges);
        assert_eq!(report.pii_leak_count, 4);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "PRIV-PII-URL-QUERY-EMAIL")
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "PRIV-PII-URL-QUERY-PHONE")
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "PRIV-PII-REFERER-JWT")
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "PRIV-PII-REFERER-SSN")
        );
        // Ensure raw PII values are never echoed verbatim in findings
        for finding in &report.findings {
            assert!(!finding.evidence_redacted.contains("alice@example.test"));
            assert!(!finding.evidence_redacted.contains("123-45-6789"));
            assert!(!finding.evidence_redacted.contains(&jwt));
            assert!(!finding.url.contains("alice"));
        }
    }

    #[test]
    fn flags_fingerprinting_beacons_and_quasi_identifier_reidentification() {
        let exchanges = vec![
            PreConsentExchange {
                method: "POST".to_string(),
                url: "https://telemetry.example.test/fp?canvas_hash=9f8e7d6c".to_string(),
                request_body: r#"{"webgl_renderer":"ANGLE Metal","font_list":["Arial","Menlo"]}"#
                    .to_string(),
                consent_granted: false,
                ..PreConsentExchange::default()
            },
            PreConsentExchange {
                method: "POST".to_string(),
                url: "https://partner.example.test/audience".to_string(),
                request_body: r#"{"zip_code":"02139","date_of_birth":"1990-04-12","gender":"F"}"#
                    .to_string(),
                consent_granted: true,
                ..PreConsentExchange::default()
            },
        ];

        let report = audit_pre_consent_traffic(&exchanges);
        assert_eq!(report.fingerprinting_count, 1);
        assert_eq!(report.reidentification_count, 1);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.category == PrivacyFindingCategory::FingerprintingTelemetry)
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.category == PrivacyFindingCategory::QuasiIdentifierReidentification)
        );
    }

    #[test]
    fn truncate_utf8_never_splits_multibyte_chars() {
        let s = "héllo-🔒-world";
        for max in 0..=s.len() + 2 {
            let sliced = truncate_utf8(s, max);
            assert!(sliced.len() <= max);
            assert!(s.starts_with(sliced));
        }
    }

    #[test]
    fn dsar_receipt_is_deterministic_domain_separated_and_tamper_evident() {
        let canary_hash = compute_dsar_canary_hash("dsar-canary-1@example.test", &[]);
        assert_eq!(canary_hash.len(), 64);
        assert!(!canary_hash.contains("dsar-canary-1"));

        let ep = vec![DsarSurfaceStatus {
            url: "http://127.0.0.1:8080/dsar/profile/s1".to_string(),
            pre_erasure_status: Some(200),
            pre_erasure_canary_found: Some(true),
            post_erasure_status: Some(404),
            post_erasure_canary_found: false,
            result: Some(DsarSurfaceResult::Gone),
            reason: String::new(),
            traffic_ids: vec![1, 3],
        }];

        let r1 =
            compute_dsar_verification_receipt("s1", &canary_hash, DsarVerdict::Erased, &ep, &[]);
        let r2 =
            compute_dsar_verification_receipt("s1", &canary_hash, DsarVerdict::Erased, &ep, &[]);
        let r_tampered = compute_dsar_verification_receipt(
            "s1",
            &canary_hash,
            DsarVerdict::RetainedPii,
            &ep,
            &[],
        );
        assert_eq!(r1, r2);
        assert_eq!(r1.len(), 64);
        assert_ne!(r1, r_tampered);
    }

    #[test]
    fn a_withheld_body_does_not_show_that_the_marker_is_gone() {
        let resp = ReplayResponse {
            traffic_id: 1,
            status_code: 200,
            headers: HeaderList::new(),
            body: b"placeholder".to_vec(),
            body_utf8: "placeholder".to_string(),
            duration_ms: 1,
            http_version: crate::replay::HttpVersion::Http11,
            connection_reused: false,
            withheld: Some("response body withheld: made up".to_string()),
            cut: None,
        };
        let body = SearchedBody::of(&resp);
        let (result, reason) = judge_surface(Some(true), None, 200, None, body.unread);
        assert_eq!(result, DsarSurfaceResult::Unconfirmed);
        assert!(reason.contains("withheld"));
    }
}
