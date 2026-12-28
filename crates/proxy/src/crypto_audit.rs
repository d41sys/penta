//! Applied Cryptography & Protocol State-Machine Verifiers (`W16`).
//!
//! Pure Rust, bounded, deterministic offline security auditors covering:
//! - OAuth 2.0 / OIDC authorization flow checks (RFC 9700 Security BCP: PKCE, `state`/`nonce`,
//!   strict `redirect_uri` validation, implicit grant detection, weak JWT algorithm checks).
//! - SAML 2.0 assertion inspection (bounded XML scanning for missing `<Signature>`, XML Signature
//!   Wrapping (XSW) indicators, `NotOnOrAfter`/`InResponseTo` replay protections, weak SHA-1
//!   digests, and DTD/XXE markers).
//! - Nonce/IV reuse & predictability detection (catastrophic `(key_id, nonce)` reuse in AEAD
//!   modes, all-zero nonces, short AEAD nonces, and sequential/predictable IVs).
//! - Timing side-channel statistical verification using Welch's t-test (`|t| >= 4.5`, CWE-208)
//!   with explicit NaN, zero-variance, and small-sample guards.
//! - Static key-zeroization source audit scanning secret/key buffers for missing explicit
//!   memory-wiping primitives (`Zeroize`, `Zeroizing`, `explicit_bzero`, `SecureZeroMemory`) and
//!   elidable plain `memset` calls.
//! - Deterministic NIST/RFC Known-Answer Test (KAT) verification suite covering SHA-256, SHA-512,
//!   HMAC-SHA256, AES-256-GCM, ChaCha20-Poly1305, and Ed25519.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::aead::{AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::hmac;
use ring::signature::{ED25519, Ed25519KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use thiserror::Error;
use url::Url;

/// Hard upper bound on SAML assertion XML size inspected (`512 KiB`).
pub const MAX_SAML_BYTES: usize = 512 * 1024;

/// Hard upper bound on source snippet bytes inspected by [`audit_key_zeroization_source`] (`512 KiB`).
pub const MAX_SOURCE_AUDIT_BYTES: usize = 512 * 1024;

/// Hard upper bound on nonce samples evaluated by [`detect_nonce_iv_reuse`].
pub const MAX_NONCE_SAMPLES: usize = 100_000;

/// Hard upper bound on timing samples per class evaluated by [`analyze_timing_side_channel`].
pub const MAX_TIMING_SAMPLES: usize = 1_000_000;

/// Standard TVLA / Dudect Welch's t-test threshold (`|t| >= 4.5` indicates significant timing leak).
pub const WELCH_SIGNIFICANCE_THRESHOLD: f64 = 4.5;

/// Minimum sample count required in each timing class to compute Welch's t-statistic.
pub const MIN_TIMING_SAMPLES_PER_CLASS: usize = 2;

/// Minimum recommended HMAC key size in bytes for `HS256` (RFC 7518 Section 3.2).
pub const MIN_HMAC_SHA256_KEY_BYTES: usize = 32;

const WEAK_KEY_HINTS: &[&str] = &[
    "weak",
    "short",
    "secret",
    "default",
    "changeme",
    "password",
    "hardcoded",
    "test",
    "dev",
    "demo",
    "example",
    "12345",
];

const SENSITIVE_KEY_IDENTIFIERS: &[&str] = &[
    "secret_key",
    "secretkey",
    "private_key",
    "privatekey",
    "priv_key",
    "privkey",
    "signing_key",
    "signingkey",
    "session_key",
    "sessionkey",
    "master_key",
    "masterkey",
    "aes_key",
    "aeskey",
    "hmac_key",
    "hmackey",
    "encryption_key",
    "encryptionkey",
    "decryption_key",
    "decryptionkey",
    "shared_secret",
    "sharedsecret",
    "key_material",
    "keymaterial",
    "key_bytes",
    "keybytes",
    "raw_key",
    "rawkey",
    "secret_bytes",
    "secretbytes",
    "seed_bytes",
    "seedbytes",
    "plaintext_key",
    "plaintextkey",
];

const ZEROIZATION_PRIMITIVES: &[&str] = &[
    "zeroize",
    "zeroizing",
    "zeroizeondrop",
    "explicit_bzero",
    "securezeromemory",
    "openssl_cleanse",
    "sodium_memzero",
    "memset_s",
    "secretbox",
    "secretslice",
    "secretstring",
];

/// Errors returned by bounded cryptographic protocol auditors.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoAuditError {
    #[error("SAML assertion XML is empty")]
    EmptySaml,
    #[error("SAML assertion exceeds maximum byte size ({size} > {max})")]
    SamlTooLarge { size: usize, max: usize },
}

/// Severity classification for applied cryptography findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CryptoAuditSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// Functional category of an applied cryptography audit finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CryptoAuditCategory {
    OAuthOidc,
    Saml,
    NonceIvReuse,
    TimingSideChannel,
    KeyZeroization,
    TestVector,
}

/// Deterministic security finding emitted by an applied cryptography verifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoAuditFinding {
    pub id: String,
    pub category: CryptoAuditCategory,
    pub severity: CryptoAuditSeverity,
    pub cwe: String,
    pub title: String,
    pub detail: String,
    pub remediation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
}

/// Observed OAuth 2.0 / OpenID Connect authorization flow parameters for state-machine verification.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthFlowSample {
    /// Requested `response_type` (e.g., `"code"`, `"token"`, `"id_token token"`).
    #[serde(default)]
    pub response_type: Option<String>,
    /// Requested `redirect_uri` observed on the authorization or token request.
    #[serde(default)]
    pub redirect_uri: Option<String>,
    /// Registered exact allowlist of client `redirect_uri` values.
    #[serde(default)]
    pub registered_redirect_uris: Vec<String>,
    /// PKCE `code_challenge` parameter.
    #[serde(default)]
    pub code_challenge: Option<String>,
    /// PKCE `code_challenge_method` parameter (expected `"S256"`).
    #[serde(default)]
    pub code_challenge_method: Option<String>,
    /// CSRF `state` parameter.
    #[serde(default)]
    pub state: Option<String>,
    /// Previously observed `state` values across sessions (for replay/reuse detection).
    #[serde(default)]
    pub prior_states: Vec<String>,
    /// OIDC `nonce` parameter binding the ID token to the client session.
    #[serde(default)]
    pub nonce: Option<String>,
    /// Previously observed `nonce` values across sessions (for replay/reuse detection).
    #[serde(default)]
    pub prior_nonces: Vec<String>,
    /// Requested OAuth/OIDC scopes (e.g., `["openid", "profile"]`).
    #[serde(default)]
    pub scopes: Vec<String>,
    /// JWT `alg` header claim observed on issued tokens (e.g., `"RS256"`, `"none"`, `"HS256"`).
    #[serde(default)]
    pub jwt_alg: Option<String>,
    /// Optional compact JWT whose JOSE header is inspected for weak `alg` claims.
    #[serde(default)]
    pub jwt_token: Option<String>,
    /// Optional symmetric HMAC secret byte length when `HS*` signing is used.
    #[serde(default)]
    pub jwt_hmac_key_bytes: Option<usize>,
    /// Optional static/config hint describing the JWT signing key quality (e.g., `"short"`, `"default"`).
    #[serde(default)]
    pub jwt_key_hint: Option<String>,
}

/// Observed encryption nonce/IV sample under a given key identifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NonceSample {
    pub key_id: String,
    pub algorithm: String,
    pub nonce_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
}

/// Statistical Welch's t-test timing side-channel analysis output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimingAnalysisReport {
    pub baseline_count: usize,
    pub candidate_count: usize,
    pub baseline_mean_ns: f64,
    pub candidate_mean_ns: f64,
    pub baseline_variance_ns2: f64,
    pub candidate_variance_ns2: f64,
    pub mean_diff_ns: f64,
    pub welch_t: f64,
    pub degrees_of_freedom: f64,
    pub threshold: f64,
    pub significant_leak: bool,
    pub insufficient_samples: bool,
    pub zero_variance: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding: Option<CryptoAuditFinding>,
}

/// Individual cryptographic Known-Answer Test (KAT) verification outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoVectorResult {
    pub id: String,
    pub algorithm: String,
    pub standard: String,
    pub passed: bool,
    pub detail: String,
}

/// Summary report returned by [`run_crypto_test_vectors`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoVectorSuiteReport {
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub all_passed: bool,
    pub results: Vec<CryptoVectorResult>,
}

// ============================================================================
// 1. OAuth 2.0 / OIDC Flow State-Machine Auditor
// ============================================================================

/// Audit an OAuth 2.0 / OIDC flow sample against RFC 9700 Security BCP and OWASP ASVS v5.0.
#[must_use]
pub fn audit_oauth_oidc_flow(flow: &OAuthFlowSample) -> Vec<CryptoAuditFinding> {
    let mut findings = Vec::new();

    let response_tokens: Vec<String> = flow
        .response_type
        .as_deref()
        .map(|rt| {
            rt.split_whitespace()
                .map(str::to_ascii_lowercase)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let uses_implicit_token = response_tokens.iter().any(|t| t == "token");
    let uses_code_flow = response_tokens.is_empty() || response_tokens.iter().any(|t| t == "code");
    let is_oidc = flow.scopes.iter().any(|s| s.eq_ignore_ascii_case("openid"))
        || response_tokens.iter().any(|t| t == "id_token");

    // 1. Deprecated implicit grant (`response_type=token`)
    if uses_implicit_token {
        findings.push(CryptoAuditFinding {
            id: "oauth-implicit-flow".to_string(),
            category: CryptoAuditCategory::OAuthOidc,
            severity: CryptoAuditSeverity::High,
            cwe: "CWE-522".to_string(),
            title: "Deprecated OAuth 2.0 implicit grant (`response_type=token`)".to_string(),
            detail: format!(
                "Authorization request uses response_type='{}', exposing access tokens in URL fragments, browser history, and Referer headers.",
                flow.response_type.as_deref().unwrap_or("token")
            ),
            remediation: "Migrate to Authorization Code flow with PKCE (`response_type=code` and `code_challenge_method=S256`) per RFC 9700 Section 2.1.2.".to_string(),
            location: Some("response_type".to_string()),
        });
    }

    // 2. PKCE enforcement & `code_challenge_method=plain` check
    let code_challenge = flow
        .code_challenge
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if uses_code_flow && code_challenge.is_none() {
        findings.push(CryptoAuditFinding {
            id: "oauth-missing-pkce".to_string(),
            category: CryptoAuditCategory::OAuthOidc,
            severity: CryptoAuditSeverity::High,
            cwe: "CWE-345".to_string(),
            title: "Missing PKCE `code_challenge` in OAuth 2.0 authorization flow".to_string(),
            detail: "Authorization code request omits `code_challenge`, leaving authorization codes vulnerable to interception and injection attacks.".to_string(),
            remediation: "Require PKCE (`code_challenge` with `code_challenge_method=S256`) on all OAuth 2.0 clients per RFC 9700 Section 2.1.1.".to_string(),
            location: Some("code_challenge".to_string()),
        });
    } else if code_challenge.is_some() {
        match flow
            .code_challenge_method
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(method) if method.eq_ignore_ascii_case("plain") => {
                findings.push(CryptoAuditFinding {
                    id: "oauth-pkce-plain".to_string(),
                    category: CryptoAuditCategory::OAuthOidc,
                    severity: CryptoAuditSeverity::High,
                    cwe: "CWE-327".to_string(),
                    title: "Weak PKCE `code_challenge_method=plain`".to_string(),
                    detail: "PKCE uses `plain` instead of `S256`, exposing the raw verifier in front-channel redirects and server logs.".to_string(),
                    remediation: "Enforce `code_challenge_method=S256` and reject `plain` on the authorization server.".to_string(),
                    location: Some("code_challenge_method".to_string()),
                });
            }
            Some(method) if !method.eq_ignore_ascii_case("s256") => {
                findings.push(CryptoAuditFinding {
                    id: "oauth-pkce-unknown-method".to_string(),
                    category: CryptoAuditCategory::OAuthOidc,
                    severity: CryptoAuditSeverity::Medium,
                    cwe: "CWE-327".to_string(),
                    title: "Unsupported PKCE `code_challenge_method`".to_string(),
                    detail: format!(
                        "PKCE specifies non-standard `code_challenge_method='{method}'` instead of `S256`."
                    ),
                    remediation: "Use `code_challenge_method=S256` exclusively.".to_string(),
                    location: Some("code_challenge_method".to_string()),
                });
            }
            None => {
                findings.push(CryptoAuditFinding {
                    id: "oauth-pkce-implicit-plain".to_string(),
                    category: CryptoAuditCategory::OAuthOidc,
                    severity: CryptoAuditSeverity::High,
                    cwe: "CWE-327".to_string(),
                    title: "PKCE `code_challenge_method` omitted (defaults to `plain`)"
                        .to_string(),
                    detail: "RFC 7636 defaults omitted `code_challenge_method` to `plain`, weakening front-channel code verifier protection.".to_string(),
                    remediation: "Explicitly send and require `code_challenge_method=S256`.".to_string(),
                    location: Some("code_challenge_method".to_string()),
                });
            }
            Some(_) => {}
        }
    }

    // 3. CSRF `state` presence and reuse
    match flow
        .state
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => {
            findings.push(CryptoAuditFinding {
                id: "oauth-missing-state".to_string(),
                category: CryptoAuditCategory::OAuthOidc,
                severity: CryptoAuditSeverity::Medium,
                cwe: "CWE-352".to_string(),
                title: "Missing OAuth 2.0 CSRF `state` parameter".to_string(),
                detail: "Authorization request omits `state`, permitting login CSRF and cross-account binding attacks.".to_string(),
                remediation: "Generate a cryptographically random per-request `state` token bound to the user agent session and verify exact equality on callback.".to_string(),
                location: Some("state".to_string()),
            });
        }
        Some(state) => {
            if flow.prior_states.iter().any(|prior| prior.trim() == state) {
                findings.push(CryptoAuditFinding {
                    id: "oauth-reused-state".to_string(),
                    category: CryptoAuditCategory::OAuthOidc,
                    severity: CryptoAuditSeverity::High,
                    cwe: "CWE-352".to_string(),
                    title: "Reused OAuth 2.0 `state` parameter across sessions".to_string(),
                    detail: "Observed `state` value duplicates a previously used authorization state, breaking CSRF and replay guarantees.".to_string(),
                    remediation: "Generate a fresh >=128-bit random `state` per authorization attempt and invalidate it immediately upon callback.".to_string(),
                    location: Some("state".to_string()),
                });
            }
        }
    }

    // 4. OIDC `nonce` presence and reuse
    match flow
        .nonce
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None if is_oidc => {
            findings.push(CryptoAuditFinding {
                id: "oidc-missing-nonce".to_string(),
                category: CryptoAuditCategory::OAuthOidc,
                severity: CryptoAuditSeverity::Medium,
                cwe: "CWE-294".to_string(),
                title: "Missing OIDC `nonce` parameter".to_string(),
                detail: "OpenID Connect flow omits `nonce`, allowing replayed ID tokens to be injected into victim sessions.".to_string(),
                remediation: "Include a high-entropy single-use `nonce` in the authentication request and validate the matching `nonce` claim inside the signed ID token.".to_string(),
                location: Some("nonce".to_string()),
            });
        }
        Some(nonce) if flow.prior_nonces.iter().any(|prior| prior.trim() == nonce) => {
            findings.push(CryptoAuditFinding {
                id: "oidc-reused-nonce".to_string(),
                category: CryptoAuditCategory::OAuthOidc,
                severity: CryptoAuditSeverity::High,
                cwe: "CWE-294".to_string(),
                title: "Reused OIDC `nonce` parameter".to_string(),
                detail: "Observed OIDC `nonce` matches a previously consumed nonce, enabling ID token replay.".to_string(),
                remediation: "Bind a fresh cryptographically random single-use `nonce` to each authentication session and reject replays.".to_string(),
                location: Some("nonce".to_string()),
            });
        }
        Some(_) | None => {}
    }

    // 5. Redirect URI strict validation (open redirect, subdomain, path traversal, wildcards)
    audit_redirect_uri(flow, &mut findings);

    // 6. Weak JWT algorithm (`none`, `HS256` with short/weak key hint)
    audit_oauth_jwt_alg(flow, &mut findings);

    findings
}

fn audit_redirect_uri(flow: &OAuthFlowSample, findings: &mut Vec<CryptoAuditFinding>) {
    if flow
        .registered_redirect_uris
        .iter()
        .any(|uri| uri.contains('*'))
    {
        findings.push(CryptoAuditFinding {
            id: "oauth-wildcard-redirect-uri".to_string(),
            category: CryptoAuditCategory::OAuthOidc,
            severity: CryptoAuditSeverity::High,
            cwe: "CWE-601".to_string(),
            title: "Wildcard pattern in registered OAuth `redirect_uri` allowlist".to_string(),
            detail: "Registered `redirect_uri` allowlist contains `*` wildcard matching, violating RFC 9700 exact-match requirements.".to_string(),
            remediation: "Replace wildcard patterns with exact pre-registered redirect URIs.".to_string(),
            location: Some("registered_redirect_uris".to_string()),
        });
    }

    let Some(raw_uri) = flow
        .redirect_uri
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return;
    };

    let lower = raw_uri.to_ascii_lowercase();
    let has_path_traversal = lower.contains("/../")
        || lower.ends_with("/..")
        || lower.contains("%2e%2e")
        || lower.contains("..\\");
    if has_path_traversal {
        findings.push(CryptoAuditFinding {
            id: "oauth-redirect-path-traversal".to_string(),
            category: CryptoAuditCategory::OAuthOidc,
            severity: CryptoAuditSeverity::High,
            cwe: "CWE-601".to_string(),
            title: "Path traversal sequence in OAuth `redirect_uri`".to_string(),
            detail: "Requested `redirect_uri` contains path traversal segments (`..`), which can pivot callbacks to open redirects on the same origin.".to_string(),
            remediation: "Reject non-normalized paths and enforce byte-for-byte exact comparison against pre-registered `redirect_uri` values.".to_string(),
            location: Some("redirect_uri".to_string()),
        });
    }

    match Url::parse(raw_uri) {
        Err(_) => {
            findings.push(CryptoAuditFinding {
                id: "oauth-redirect-invalid-uri".to_string(),
                category: CryptoAuditCategory::OAuthOidc,
                severity: CryptoAuditSeverity::High,
                cwe: "CWE-601".to_string(),
                title: "Malformed OAuth `redirect_uri`".to_string(),
                detail: "Requested `redirect_uri` fails strict RFC 3986 URL parsing.".to_string(),
                remediation:
                    "Validate and strictly match `redirect_uri` against pre-registered HTTPS URIs."
                        .to_string(),
                location: Some("redirect_uri".to_string()),
            });
        }
        Ok(parsed) => {
            let scheme = parsed.scheme();
            let host = parsed.host_str().unwrap_or("");
            let is_loopback = matches!(host, "localhost" | "127.0.0.1" | "[::1]");

            if matches!(scheme, "javascript" | "data" | "vbscript") {
                findings.push(CryptoAuditFinding {
                    id: "oauth-redirect-dangerous-scheme".to_string(),
                    category: CryptoAuditCategory::OAuthOidc,
                    severity: CryptoAuditSeverity::Critical,
                    cwe: "CWE-601".to_string(),
                    title: format!("Dangerous `{scheme}:` scheme in OAuth `redirect_uri`"),
                    detail: "Redirect URI uses a scriptable URI scheme enabling direct token theft and XSS.".to_string(),
                    remediation: "Permit only pre-registered `https://` redirect URIs (or loopback `http://127.0.0.1` for native apps).".to_string(),
                    location: Some("redirect_uri".to_string()),
                });
            } else if scheme == "http" && !is_loopback {
                findings.push(CryptoAuditFinding {
                    id: "oauth-redirect-insecure-http".to_string(),
                    category: CryptoAuditCategory::OAuthOidc,
                    severity: CryptoAuditSeverity::High,
                    cwe: "CWE-319".to_string(),
                    title: "Plaintext `http://` OAuth `redirect_uri` on non-loopback host"
                        .to_string(),
                    detail: format!(
                        "Redirect URI targets plaintext HTTP host '{host}', exposing authorization codes or tokens on the network."
                    ),
                    remediation: "Require `https://` for all non-loopback redirect URIs.".to_string(),
                    location: Some("redirect_uri".to_string()),
                });
            }

            if !parsed.username().is_empty() || parsed.password().is_some() {
                findings.push(CryptoAuditFinding {
                    id: "oauth-redirect-userinfo-confusion".to_string(),
                    category: CryptoAuditCategory::OAuthOidc,
                    severity: CryptoAuditSeverity::High,
                    cwe: "CWE-601".to_string(),
                    title: "Userinfo `@` authority confusion in OAuth `redirect_uri`".to_string(),
                    detail: format!(
                        "Redirect URI contains userinfo credentials before host '{host}', a classic parser-differential open-redirect bypass."
                    ),
                    remediation: "Forbid userinfo components in `redirect_uri` and enforce exact string allowlist matching.".to_string(),
                    location: Some("redirect_uri".to_string()),
                });
            }

            if !flow.registered_redirect_uris.is_empty()
                && !flow
                    .registered_redirect_uris
                    .iter()
                    .any(|reg| reg == raw_uri)
            {
                let mut reason = "does not exactly match any registered redirect_uri".to_string();
                for reg in &flow.registered_redirect_uris {
                    if let Ok(reg_url) = Url::parse(reg) {
                        let reg_host = reg_url.host_str().unwrap_or("");
                        if !host.is_empty()
                            && !reg_host.is_empty()
                            && host != reg_host
                            && host.ends_with(&format!(".{reg_host}"))
                        {
                            reason = format!(
                                "targets unregistered subdomain '{host}' of registered host '{reg_host}'"
                            );
                            break;
                        }
                        if host == reg_host && parsed.path() != reg_url.path() {
                            reason = format!(
                                "drifts from registered path '{}' to '{}' (open-redirect / prefix-match bypass)",
                                reg_url.path(),
                                parsed.path()
                            );
                            break;
                        }
                    }
                }
                findings.push(CryptoAuditFinding {
                    id: "oauth-redirect-uri-mismatch".to_string(),
                    category: CryptoAuditCategory::OAuthOidc,
                    severity: CryptoAuditSeverity::Critical,
                    cwe: "CWE-601".to_string(),
                    title: "Mismatched or permissive OAuth `redirect_uri`".to_string(),
                    detail: format!("Requested `redirect_uri` {reason}."),
                    remediation: "Enforce exact byte-for-byte string matching against pre-registered `redirect_uri` entries per RFC 9700 Section 2.1.".to_string(),
                    location: Some("redirect_uri".to_string()),
                });
            }
        }
    }
}

fn audit_oauth_jwt_alg(flow: &OAuthFlowSample, findings: &mut Vec<CryptoAuditFinding>) {
    let extracted_alg = flow.jwt_token.as_deref().and_then(extract_jwt_header_alg);
    let effective_alg = flow
        .jwt_alg
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or(extracted_alg);

    let Some(alg) = effective_alg else {
        return;
    };

    if alg.eq_ignore_ascii_case("none") {
        findings.push(CryptoAuditFinding {
            id: "oauth-jwt-alg-none".to_string(),
            category: CryptoAuditCategory::OAuthOidc,
            severity: CryptoAuditSeverity::Critical,
            cwe: "CWE-347".to_string(),
            title: "Unsigned JWT accepted (`alg: none`)".to_string(),
            detail: "Issued or accepted OAuth/OIDC JWT specifies `alg: none`, disabling cryptographic signature verification.".to_string(),
            remediation: "Pin an explicit asymmetric signature algorithm (`EdDSA`, `ES256`, or `RS256`) on the verifier and reject `alg: none`.".to_string(),
            location: Some("jwt.header.alg".to_string()),
        });
        return;
    }

    let alg_upper = alg.to_ascii_uppercase();
    if alg_upper.starts_with("HS") {
        let short_key = flow
            .jwt_hmac_key_bytes
            .is_some_and(|len| len < MIN_HMAC_SHA256_KEY_BYTES);
        let weak_hint = flow.jwt_key_hint.as_deref().is_some_and(|hint| {
            let lower = hint.trim().to_ascii_lowercase();
            lower.is_empty() || WEAK_KEY_HINTS.iter().any(|w| lower.contains(w))
        });
        if short_key || weak_hint {
            let reason = match (flow.jwt_hmac_key_bytes, flow.jwt_key_hint.as_deref()) {
                (Some(len), _) if len < MIN_HMAC_SHA256_KEY_BYTES => {
                    format!(
                        "symmetric HMAC secret length ({len} bytes) is below the {MIN_HMAC_SHA256_KEY_BYTES}-byte minimum for {alg_upper}"
                    )
                }
                (_, Some(hint)) => {
                    format!(
                        "key configuration indicates a weak/guessable HMAC secret ('{}')",
                        truncate_utf8(hint.trim(), 40)
                    )
                }
                _ => "symmetric HMAC key does not meet minimum entropy requirements".to_string(),
            };
            findings.push(CryptoAuditFinding {
                id: "oauth-jwt-weak-hmac".to_string(),
                category: CryptoAuditCategory::OAuthOidc,
                severity: CryptoAuditSeverity::High,
                cwe: "CWE-326".to_string(),
                title: format!("Weak `{alg_upper}` JWT signing key"),
                detail: format!(
                    "OAuth/OIDC token uses symmetric `{alg_upper}` where {reason}, enabling offline brute-force token forgery."
                ),
                remediation: "Prefer asymmetric JWT signatures (`EdDSA` or `ES256`) via JWKS, or use a >=256-bit CSPRNG secret for `HS256`.".to_string(),
                location: Some("jwt.header.alg".to_string()),
            });
        }
    }
}

fn extract_jwt_header_alg(token: &str) -> Option<String> {
    let header_b64 = token.trim().split('.').next()?;
    if header_b64.is_empty() || header_b64.len() > 4096 {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD.decode(header_b64).ok()?;
    let val: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    val.get("alg")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
}

// ============================================================================
// 2. SAML 2.0 Assertion & XML Signature Wrapping (XSW) Verifier
// ============================================================================

/// Inspect a SAML 2.0 XML response or assertion with strict byte limits (`MAX_SAML_BYTES`).
pub fn audit_saml_assertion(xml: &str) -> Result<Vec<CryptoAuditFinding>, CryptoAuditError> {
    if xml.trim().is_empty() {
        return Err(CryptoAuditError::EmptySaml);
    }
    if xml.len() > MAX_SAML_BYTES {
        return Err(CryptoAuditError::SamlTooLarge {
            size: xml.len(),
            max: MAX_SAML_BYTES,
        });
    }

    let lower = xml.to_ascii_lowercase();
    let mut findings = Vec::new();

    // 1. External DTD / XXE risk (`<!DOCTYPE`, `<!ENTITY`)
    if lower.contains("<!doctype") || lower.contains("<!entity") {
        findings.push(CryptoAuditFinding {
            id: "saml-xxe-doctype".to_string(),
            category: CryptoAuditCategory::Saml,
            severity: CryptoAuditSeverity::Critical,
            cwe: "CWE-611".to_string(),
            title: "SAML XML contains `<!DOCTYPE>` / `<!ENTITY>` declaration (XXE risk)"
                .to_string(),
            detail: "SAML assertion includes DTD or XML entity declarations, exposing XML parsers to XXE file disclosure and entity expansion DoS.".to_string(),
            remediation: "Disable DTD processing and external entity resolution completely on the SAML XML parser before signature verification.".to_string(),
            location: Some("xml.doctype".to_string()),
        });
    }

    // 2. Missing XML Digital Signature
    let signature_count = count_xml_open_tags(&lower, "signature");
    if signature_count == 0 {
        findings.push(CryptoAuditFinding {
            id: "saml-missing-signature".to_string(),
            category: CryptoAuditCategory::Saml,
            severity: CryptoAuditSeverity::Critical,
            cwe: "CWE-347".to_string(),
            title: "SAML assertion lacks an XML `<Signature>` element".to_string(),
            detail: "No `<Signature>` (or `<ds:Signature>`) element was found in the SAML XML payload, allowing arbitrary assertion forgery.".to_string(),
            remediation: "Require valid XML digital signatures over the `<Assertion>` (or full `<Response>`) anchored to a pinned IdP X.509 certificate.".to_string(),
            location: Some("Signature".to_string()),
        });
    }

    // 3. Multiple `<Assertion>` / XML Signature Wrapping (XSW) indicators
    let assertion_count = count_xml_open_tags(&lower, "assertion");
    if assertion_count > 1 {
        findings.push(CryptoAuditFinding {
            id: "saml-xsw-multiple-assertions".to_string(),
            category: CryptoAuditCategory::Saml,
            severity: CryptoAuditSeverity::Critical,
            cwe: "CWE-347".to_string(),
            title: format!(
                "Multiple SAML `<Assertion>` elements detected ({assertion_count}) — XSW indicator"
            ),
            detail: "Multiple `<Assertion>` elements in a single SAML payload are the primary indicator of XML Signature Wrapping (XSW1–XSW8) attacks where an unsigned attacker assertion is processed alongside a signed benign assertion.".to_string(),
            remediation: "Enforce strict XML schema validation, require a single `<Assertion>` at the expected XPath, and extract identity attributes exclusively from the DOM subtree referenced by the verified `<ds:Reference URI>`.".to_string(),
            location: Some("Assertion".to_string()),
        });
    }

    // Additional XSW indicator: empty `<Reference URI="">` or `<Extensions>` containing an assertion
    if signature_count > 0 && (lower.contains("uri=\"\"") || lower.contains("uri=''")) {
        findings.push(CryptoAuditFinding {
            id: "saml-xsw-empty-reference-uri".to_string(),
            category: CryptoAuditCategory::Saml,
            severity: CryptoAuditSeverity::High,
            cwe: "CWE-347".to_string(),
            title: "SAML `<ds:Reference>` uses empty `URI=\"\"` binding".to_string(),
            detail: "An empty `<Reference URI=\"\">` omits explicit `#ID` binding to the target `<Assertion>`, increasing exposure to signature wrapping and transform ambiguities.".to_string(),
            remediation: "Bind `<ds:Reference URI=\"#<assertion-id>\">` explicitly to the unique `ID` attribute of the signed element.".to_string(),
            location: Some("Reference/@URI".to_string()),
        });
    }

    // XML comment splitting inside `<NameID>` (e.g. `admin@corp.example<!--x-->.evil.example`)
    if has_comment_inside_nameid(&lower) {
        findings.push(CryptoAuditFinding {
            id: "saml-nameid-comment-injection".to_string(),
            category: CryptoAuditCategory::Saml,
            severity: CryptoAuditSeverity::High,
            cwe: "CWE-347".to_string(),
            title: "XML comment embedded inside SAML `<NameID>`".to_string(),
            detail: "Comments inside `<NameID>` can cause XML canonicalization vs. DOM text-node truncation differentials (CVE-2017-11427 class).".to_string(),
            remediation: "Reject SAML assertions containing XML comments inside `<NameID>` or concatenate all text nodes strictly after C14N.".to_string(),
            location: Some("NameID".to_string()),
        });
    }

    // 4. Missing `NotOnOrAfter` replay/expiry bound
    if !lower.contains("notonorafter=") {
        findings.push(CryptoAuditFinding {
            id: "saml-missing-notonorafter".to_string(),
            category: CryptoAuditCategory::Saml,
            severity: CryptoAuditSeverity::High,
            cwe: "CWE-613".to_string(),
            title: "SAML assertion omits `NotOnOrAfter` expiration bound".to_string(),
            detail: "Without `NotOnOrAfter` on `<Conditions>` / `<SubjectConfirmationData>`, captured SAML assertions remain valid indefinitely.".to_string(),
            remediation: "Require and enforce short-lived `NotOnOrAfter` timestamps with bounded clock-skew tolerance.".to_string(),
            location: Some("Conditions/@NotOnOrAfter".to_string()),
        });
    }

    // 5. Missing `InResponseTo` request binding
    if !lower.contains("inresponseto=") {
        findings.push(CryptoAuditFinding {
            id: "saml-missing-inresponseto".to_string(),
            category: CryptoAuditCategory::Saml,
            severity: CryptoAuditSeverity::Medium,
            cwe: "CWE-294".to_string(),
            title: "SAML assertion omits `InResponseTo` request binding".to_string(),
            detail: "Absence of `InResponseTo` indicates an unsolicited / IdP-initiated assertion that cannot be correlated with an SP AuthnRequest, facilitating login CSRF and replay.".to_string(),
            remediation: "Enforce SP-initiated SAML flows and verify `InResponseTo` matches an active, single-use AuthnRequest ID.".to_string(),
            location: Some("SubjectConfirmationData/@InResponseTo".to_string()),
        });
    }

    // 6. Weak XMLDSig digest / signature algorithm (`sha1`, `rsa-sha1`, `md5`)
    let weak_alg_markers = [
        "xmldsig#sha1",
        "xmldsig#rsa-sha1",
        "xmldsig#dsa-sha1",
        "xmldsig#hmac-sha1",
        "xmldsig-more#rsa-md5",
        "algorithm=\"http://www.w3.org/2000/09/xmldsig#sha1\"",
        "algorithm='http://www.w3.org/2000/09/xmldsig#sha1'",
        "algorithm=\"http://www.w3.org/2000/09/xmldsig#rsa-sha1\"",
        "algorithm='http://www.w3.org/2000/09/xmldsig#rsa-sha1'",
    ];
    let has_weak_digest =
        weak_alg_markers.iter().any(|m| lower.contains(m)) || contains_weak_saml_alg_attr(&lower);
    if has_weak_digest {
        findings.push(CryptoAuditFinding {
            id: "saml-weak-sha1-digest".to_string(),
            category: CryptoAuditCategory::Saml,
            severity: CryptoAuditSeverity::High,
            cwe: "CWE-328".to_string(),
            title: "SAML XML signature uses deprecated SHA-1 / RSA-SHA1 algorithm".to_string(),
            detail: "SAML `<DigestMethod>` or `<SignatureMethod>` relies on SHA-1 (or MD5), which is vulnerable to chosen-prefix collision attacks.".to_string(),
            remediation: "Upgrade SAML XML signatures to `xmldsig-more#rsa-sha256` (or `ecdsa-sha256`) with `xmlenc#sha256` digests.".to_string(),
            location: Some("SignatureMethod/DigestMethod".to_string()),
        });
    }

    Ok(findings)
}

/// Count opening XML elements whose local name equals `local_name` (case-insensitive, input must be
/// ASCII-lowercased), supporting optional XML namespace prefixes like `saml:assertion` or `ds:signature`.
fn count_xml_open_tags(lower_xml: &str, local_name: &str) -> usize {
    let bytes = lower_xml.as_bytes();
    let mut count = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            // Skip XML comments `<!-- ... -->`
            if lower_xml[i..].starts_with("<!--") {
                if let Some(end) = lower_xml[i + 4..].find("-->") {
                    i += 4 + end + 3;
                    continue;
                }
                break;
            }
            // Skip closing tags, processing instructions, declarations
            let next_pos = i + 1;
            if next_pos < bytes.len()
                && !matches!(
                    bytes[next_pos],
                    b'/' | b'!' | b'?' | b' ' | b'\t' | b'\n' | b'\r'
                )
            {
                let mut end = next_pos;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric()
                        || matches!(bytes[end], b':' | b'_' | b'-' | b'.'))
                {
                    end += 1;
                }
                let tag = &lower_xml[next_pos..end];
                let local = tag.rsplit(':').next().unwrap_or(tag);
                let followed_by_delim = end < bytes.len()
                    && matches!(bytes[end], b'>' | b'/' | b' ' | b'\t' | b'\n' | b'\r');
                if local == local_name && followed_by_delim {
                    count += 1;
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    count
}

fn has_comment_inside_nameid(lower_xml: &str) -> bool {
    let mut cursor = 0usize;
    while let Some(rel) = lower_xml[cursor..].find("nameid") {
        let pos = cursor + rel;
        // Confirm it is an opening tag `<nameid` or `<prefix:nameid`
        let prefix_ok = pos > 0
            && (lower_xml.as_bytes()[pos - 1] == b'<' || lower_xml.as_bytes()[pos - 1] == b':');
        let after = pos + "nameid".len();
        let suffix_ok = after < lower_xml.len()
            && matches!(
                lower_xml.as_bytes()[after],
                b'>' | b' ' | b'\t' | b'\n' | b'\r'
            );
        if prefix_ok && suffix_ok {
            let Some(gt_rel) = lower_xml[after..].find('>') else {
                return false;
            };
            let content_start = after + gt_rel + 1;
            // Self-closing `<nameid .../>` has no body; advance past `>` and continue.
            if lower_xml.as_bytes()[after + gt_rel - 1] == b'/' {
                cursor = content_start;
                continue;
            }
            let Some(close_rel) = lower_xml[content_start..].find("nameid>") else {
                return false;
            };
            if lower_xml[content_start..content_start + close_rel].contains("<!--") {
                return true;
            }
            cursor = content_start + close_rel + "nameid>".len();
            continue;
        }
        cursor = after;
    }
    false
}

fn contains_weak_saml_alg_attr(lower_xml: &str) -> bool {
    let mut cursor = 0usize;
    while let Some(rel) = lower_xml[cursor..].find("algorithm=") {
        let start = cursor + rel + "algorithm=".len();
        if start >= lower_xml.len() {
            break;
        }
        let quote = lower_xml.as_bytes()[start];
        if quote == b'"' || quote == b'\'' {
            let val_start = start + 1;
            if let Some(end_rel) = lower_xml[val_start..].find(char::from(quote)) {
                let val = &lower_xml[val_start..val_start + end_rel];
                if val.ends_with("#sha1")
                    || val.ends_with("-sha1")
                    || val.ends_with("#md5")
                    || val.ends_with("-md5")
                {
                    return true;
                }
                cursor = val_start + end_rel + 1;
                continue;
            }
        }
        cursor = start;
    }
    false
}

// ============================================================================
// 3. Nonce / IV Reuse & Predictability Detector
// ============================================================================

/// Detect duplicate `(key_id, nonce_hex)` reuse, all-zero nonces, short AEAD nonces, and
/// sequential/predictable IV progressions across observed samples.
#[must_use]
pub fn detect_nonce_iv_reuse(samples: &[NonceSample]) -> Vec<CryptoAuditFinding> {
    let capped = &samples[..samples.len().min(MAX_NONCE_SAMPLES)];
    let mut findings = Vec::new();

    // Track occurrences of `(key_id, normalized_nonce_hex)`
    let mut pair_counts: BTreeMap<(String, String), (usize, String)> = BTreeMap::new();
    // Track ordered decoded nonce bytes per `key_id` for sequential/predictable IV analysis
    let mut per_key_history: BTreeMap<String, Vec<(String, Vec<u8>)>> = BTreeMap::new();
    let mut zero_nonce_keys: BTreeSet<String> = BTreeSet::new();
    let mut short_nonce_keys: BTreeSet<String> = BTreeSet::new();

    for sample in capped {
        let norm_hex = normalize_hex(&sample.nonce_hex);
        if norm_hex.is_empty() {
            continue;
        }

        let entry = pair_counts
            .entry((sample.key_id.clone(), norm_hex.clone()))
            .or_insert_with(|| (0, sample.algorithm.clone()));
        entry.0 += 1;

        if let Ok(bytes) = hex::decode(&norm_hex) {
            if !bytes.is_empty()
                && bytes.iter().all(|&b| b == 0)
                && zero_nonce_keys.insert(sample.key_id.clone())
            {
                findings.push(CryptoAuditFinding {
                    id: format!("crypto-all-zero-nonce-{}", sanitize_id(&sample.key_id)),
                    category: CryptoAuditCategory::NonceIvReuse,
                    severity: CryptoAuditSeverity::High,
                    cwe: "CWE-329".to_string(),
                    title: format!("All-zero nonce/IV observed for key '{}'", sample.key_id),
                    detail: format!(
                        "Algorithm '{}' emitted an all-zero {}-byte nonce/IV, indicating a hardcoded or uninitialized IV.",
                        sample.algorithm,
                        bytes.len()
                    ),
                    remediation: "Generate a unique CSPRNG nonce (or hardware-backed monotonic counter for AEAD) for every encryption operation.".to_string(),
                    location: sample.context.clone().or_else(|| Some(sample.key_id.clone())),
                });
            }

            let alg_lower = sample.algorithm.to_ascii_lowercase();
            let is_aead_96 = alg_lower.contains("gcm") || alg_lower.contains("chacha20");
            if is_aead_96 && bytes.len() < 12 && short_nonce_keys.insert(sample.key_id.clone()) {
                findings.push(CryptoAuditFinding {
                    id: format!("crypto-short-aead-nonce-{}", sanitize_id(&sample.key_id)),
                    category: CryptoAuditCategory::NonceIvReuse,
                    severity: CryptoAuditSeverity::High,
                    cwe: "CWE-330".to_string(),
                    title: format!("Undersized AEAD nonce ({} bytes) for key '{}'", bytes.len(), sample.key_id),
                    detail: format!(
                        "Algorithm '{}' used a {}-byte nonce instead of the standard 12-byte (96-bit) AEAD nonce, sharply increasing collision risk.",
                        sample.algorithm,
                        bytes.len()
                    ),
                    remediation: "Use 96-bit (12-byte) nonces for AES-GCM / ChaCha20-Poly1305 or 192-bit nonces with XChaCha20-Poly1305.".to_string(),
                    location: sample.context.clone().or_else(|| Some(sample.key_id.clone())),
                });
            }

            per_key_history
                .entry(sample.key_id.clone())
                .or_default()
                .push((sample.algorithm.clone(), bytes));
        }
    }

    // 1. Catastrophic `(key_id, nonce_hex)` reuse (CWE-323)
    for ((key_id, nonce_hex), (count, algorithm)) in &pair_counts {
        if *count > 1 {
            findings.push(CryptoAuditFinding {
                id: format!(
                    "crypto-nonce-reuse-{}-{}",
                    sanitize_id(key_id),
                    truncate_utf8(nonce_hex, 12)
                ),
                category: CryptoAuditCategory::NonceIvReuse,
                severity: CryptoAuditSeverity::Critical,
                cwe: "CWE-323".to_string(),
                title: format!(
                    "Catastrophic nonce/IV reuse under key '{key_id}' ({count} occurrences)"
                ),
                detail: format!(
                    "Identical nonce prefix '{}...' was reused {count} times under key '{key_id}' with '{algorithm}'. In AES-GCM and ChaCha20-Poly1305 this leaks plaintext XOR and allows authentication key recovery (Forbidden Attack).",
                    truncate_utf8(nonce_hex, 16)
                ),
                remediation: "Never reuse a (key, nonce) pair. Rotate keys before nonce-space exhaustion, derive per-message subkeys via HKDF, or use AES-GCM-SIV / XChaCha20-Poly1305.".to_string(),
                location: Some(key_id.clone()),
            });
        }
    }

    // 2. Sequential / constant-stride predictable IVs per key (CWE-329)
    for (key_id, history) in &per_key_history {
        if history.len() < 3 {
            continue;
        }
        if let Some((stride, endian_label, alg)) = detect_predictable_stride(history) {
            let alg_lower = alg.to_ascii_lowercase();
            let is_cbc = alg_lower.contains("cbc");
            let severity = if is_cbc {
                CryptoAuditSeverity::High
            } else {
                CryptoAuditSeverity::Medium
            };
            findings.push(CryptoAuditFinding {
                id: format!("crypto-sequential-iv-{}", sanitize_id(key_id)),
                category: CryptoAuditCategory::NonceIvReuse,
                severity,
                cwe: "CWE-329".to_string(),
                title: format!("Sequential/predictable IV progression for key '{key_id}'"),
                detail: format!(
                    "Observed consecutive constant {endian_label} IV/nonce stride (+{stride}) under key '{key_id}' ({alg}). Predictable IVs break IND-CPA security in CBC mode and risk cross-process collision if counters are not persisted atomically."
                ),
                remediation: "Use CSPRNG IVs for CBC mode (or migrate to authenticated encryption with properly managed unique nonces / SIV construction).".to_string(),
                location: Some(key_id.clone()),
            });
        }
    }

    findings
}

fn detect_predictable_stride(
    history: &[(String, Vec<u8>)],
) -> Option<(u128, &'static str, String)> {
    // Check both big-endian and little-endian trailing <= 16-byte integer views.
    for (endian_label, big_endian) in [("big-endian", true), ("little-endian", false)] {
        let mut consecutive_same_delta = 0usize;
        let mut last_delta: Option<u128> = None;

        for pair in history.windows(2) {
            let (_, ref a) = pair[0];
            let (ref alg_b, ref b) = pair[1];
            if a.len() != b.len() || a.is_empty() {
                consecutive_same_delta = 0;
                last_delta = None;
                continue;
            }
            let va = tail_to_u128(a, big_endian);
            let vb = tail_to_u128(b, big_endian);
            if let Some(delta) = vb.checked_sub(va)
                && delta > 0
                && delta <= 1024
            {
                if last_delta == Some(delta) {
                    consecutive_same_delta += 1;
                    if consecutive_same_delta >= 1 {
                        return Some((delta, endian_label, alg_b.clone()));
                    }
                } else {
                    last_delta = Some(delta);
                    consecutive_same_delta = 0;
                }
            } else {
                last_delta = None;
                consecutive_same_delta = 0;
            }
        }
    }
    None
}

fn tail_to_u128(bytes: &[u8], big_endian: bool) -> u128 {
    let mut buf = [0u8; 16];
    let take = bytes.len().min(16);
    if big_endian {
        let slice = &bytes[bytes.len() - take..];
        buf[16 - take..].copy_from_slice(slice);
        u128::from_be_bytes(buf)
    } else {
        let slice = &bytes[..take];
        buf[..take].copy_from_slice(slice);
        u128::from_le_bytes(buf)
    }
}

fn normalize_hex(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    stripped
        .chars()
        .filter(|c| !matches!(c, ' ' | '\t' | '\n' | '\r' | ':' | '-' | '_'))
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

// ============================================================================
// 4. Timing Side-Channel Analyzer (Welch's t-test)
// ============================================================================

/// Perform a deterministic two-sample Welch's t-test over nanosecond timing measurements.
///
/// Guards against small sample sizes (`< 2`), zero-variance distributions, and `NaN`/infinite
/// floating-point edge cases so `welch_t` and `degrees_of_freedom` are always finite.
#[must_use]
pub fn analyze_timing_side_channel(
    baseline_ns: &[u64],
    candidate_ns: &[u64],
) -> TimingAnalysisReport {
    let base = &baseline_ns[..baseline_ns.len().min(MAX_TIMING_SAMPLES)];
    let cand = &candidate_ns[..candidate_ns.len().min(MAX_TIMING_SAMPLES)];

    if base.len() < MIN_TIMING_SAMPLES_PER_CLASS || cand.len() < MIN_TIMING_SAMPLES_PER_CLASS {
        let b_mean = if base.is_empty() {
            0.0
        } else {
            welford_mean_var(base).0
        };
        let c_mean = if cand.is_empty() {
            0.0
        } else {
            welford_mean_var(cand).0
        };
        return TimingAnalysisReport {
            baseline_count: base.len(),
            candidate_count: cand.len(),
            baseline_mean_ns: b_mean,
            candidate_mean_ns: c_mean,
            baseline_variance_ns2: 0.0,
            candidate_variance_ns2: 0.0,
            mean_diff_ns: c_mean - b_mean,
            welch_t: 0.0,
            degrees_of_freedom: 0.0,
            threshold: WELCH_SIGNIFICANCE_THRESHOLD,
            significant_leak: false,
            insufficient_samples: true,
            zero_variance: false,
            finding: None,
        };
    }

    let (b_mean, b_var) = welford_mean_var(base);
    let (c_mean, c_var) = welford_mean_var(cand);
    let mean_diff = c_mean - b_mean;

    let n1 = base.len() as f64;
    let n2 = cand.len() as f64;
    let a = b_var / n1;
    let b = c_var / n2;
    let se2 = a + b;

    if !se2.is_finite() || se2 <= 0.0 {
        return TimingAnalysisReport {
            baseline_count: base.len(),
            candidate_count: cand.len(),
            baseline_mean_ns: b_mean,
            candidate_mean_ns: c_mean,
            baseline_variance_ns2: b_var,
            candidate_variance_ns2: c_var,
            mean_diff_ns: mean_diff,
            welch_t: 0.0,
            degrees_of_freedom: 0.0,
            threshold: WELCH_SIGNIFICANCE_THRESHOLD,
            significant_leak: false,
            insufficient_samples: false,
            zero_variance: true,
            finding: None,
        };
    }

    let raw_t = mean_diff / se2.sqrt();
    let welch_t = if raw_t.is_finite() { raw_t } else { 0.0 };

    let df_denom = (a * a) / (n1 - 1.0) + (b * b) / (n2 - 1.0);
    let degrees_of_freedom = if df_denom.is_finite() && df_denom > 0.0 {
        let df = (se2 * se2) / df_denom;
        if df.is_finite() { df } else { 0.0 }
    } else {
        0.0
    };

    let significant_leak = welch_t.abs() >= WELCH_SIGNIFICANCE_THRESHOLD;
    let finding = if significant_leak {
        Some(CryptoAuditFinding {
            id: "crypto-timing-side-channel".to_string(),
            category: CryptoAuditCategory::TimingSideChannel,
            severity: CryptoAuditSeverity::High,
            cwe: "CWE-208".to_string(),
            title: format!(
                "Statistically significant timing side-channel detected (|t| = {:.2} >= {:.1})",
                welch_t.abs(),
                WELCH_SIGNIFICANCE_THRESHOLD
            ),
            detail: format!(
                "Welch's t-test detected a significant execution-time difference between baseline (mean {:.1} ns, n={}) and candidate (mean {:.1} ns, n={}) classes: t = {:.3}, df = {:.1}.",
                b_mean,
                base.len(),
                c_mean,
                cand.len(),
                welch_t,
                degrees_of_freedom
            ),
            remediation: "Replace secret-dependent branches and early-exit comparisons with constant-time primitives (e.g., `subtle::ConstantTimeEq`, `ring::constant_time::verify_slices_are_equal`).".to_string(),
            location: Some("timing.welch_t_test".to_string()),
        })
    } else {
        None
    };

    TimingAnalysisReport {
        baseline_count: base.len(),
        candidate_count: cand.len(),
        baseline_mean_ns: b_mean,
        candidate_mean_ns: c_mean,
        baseline_variance_ns2: b_var,
        candidate_variance_ns2: c_var,
        mean_diff_ns: mean_diff,
        welch_t,
        degrees_of_freedom,
        threshold: WELCH_SIGNIFICANCE_THRESHOLD,
        significant_leak,
        insufficient_samples: false,
        zero_variance: false,
        finding,
    }
}

fn welford_mean_var(samples: &[u64]) -> (f64, f64) {
    let mut mean = 0.0_f64;
    let mut m2 = 0.0_f64;
    for (idx, &val) in samples.iter().enumerate() {
        let x = val as f64;
        let k = (idx + 1) as f64;
        let delta = x - mean;
        mean += delta / k;
        let delta2 = x - mean;
        m2 += delta * delta2;
    }
    let variance = if samples.len() >= 2 {
        let v = m2 / ((samples.len() - 1) as f64);
        if v.is_finite() && v >= 0.0 { v } else { 0.0 }
    } else {
        0.0
    };
    (if mean.is_finite() { mean } else { 0.0 }, variance)
}

// ============================================================================
// 5. Key Zeroization Static Source Audit
// ============================================================================

/// Statically audit source code for cryptographic secret/key buffers that lack explicit
/// zeroization (`Zeroize`, `Zeroizing`, `explicit_bzero`, `SecureZeroMemory`, etc.) or rely on
/// compiler-elidable plain `memset`.
#[must_use]
pub fn audit_key_zeroization_source(source: &str) -> Vec<CryptoAuditFinding> {
    let bounded = truncate_utf8(source, MAX_SOURCE_AUDIT_BYTES);
    let lower_full = bounded.to_ascii_lowercase();
    let file_has_zeroization = ZEROIZATION_PRIMITIVES
        .iter()
        .any(|prim| lower_full.contains(prim));

    let mut findings = Vec::new();
    let mut flagged_vars: BTreeSet<String> = BTreeSet::new();

    for (idx, raw_line) in bounded.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
        {
            continue;
        }
        let lower_line = trimmed.to_ascii_lowercase();

        // Flag plain `memset(..., 0, ...)` used on key material without safe volatile wipe
        if lower_line.contains("memset(")
            && !lower_line.contains("memset_s(")
            && SENSITIVE_KEY_IDENTIFIERS
                .iter()
                .any(|id| contains_identifier(&lower_line, id))
        {
            findings.push(CryptoAuditFinding {
                id: format!("crypto-elidable-memset-line-{line_no}"),
                category: CryptoAuditCategory::KeyZeroization,
                severity: CryptoAuditSeverity::Medium,
                cwe: "CWE-14".to_string(),
                title: "Secret buffer cleared with compiler-elidable `memset`".to_string(),
                detail: format!(
                    "Line {line_no} invokes plain `memset` on sensitive key material; optimizing compilers may eliminate dead stores before scope exit."
                ),
                remediation: "Use `zeroize::Zeroize`, `explicit_bzero`, `SecureZeroMemory`, or `memset_s` to prevent dead-store elimination.".to_string(),
                location: Some(format!("line {line_no}")),
            });
        }

        if file_has_zeroization {
            continue;
        }

        // Detect declarations/assignments of sensitive key/secret buffers
        if is_buffer_declaration_or_assignment(&lower_line) {
            for &ident in SENSITIVE_KEY_IDENTIFIERS {
                if contains_identifier(&lower_line, ident) && flagged_vars.insert(ident.to_string())
                {
                    findings.push(CryptoAuditFinding {
                        id: format!("crypto-missing-zeroize-{ident}"),
                        category: CryptoAuditCategory::KeyZeroization,
                        severity: CryptoAuditSeverity::Medium,
                        cwe: "CWE-226".to_string(),
                        title: format!(
                            "Secret/key buffer `{ident}` lacks explicit memory zeroization"
                        ),
                        detail: format!(
                            "Line {line_no} allocates or binds secret key material `{ident}`, but no explicit zeroization primitive (`Zeroize`, `Zeroizing`, `explicit_bzero`, `SecureZeroMemory`) was found in the source unit."
                        ),
                        remediation: "Wrap key buffers in `zeroize::Zeroizing<...>` or derive `ZeroizeOnDrop` (Rust) / wipe with `explicit_bzero` or `SecureZeroMemory` (C/C++) immediately after use.".to_string(),
                        location: Some(format!("line {line_no}")),
                    });
                    break;
                }
            }
        }
    }

    findings
}

fn is_buffer_declaration_or_assignment(lower_line: &str) -> bool {
    let has_decl_kw = lower_line.starts_with("let ")
        || lower_line.starts_with("const ")
        || lower_line.starts_with("var ")
        || lower_line.starts_with("static ")
        || lower_line.starts_with("unsigned char ")
        || lower_line.starts_with("uint8_t ")
        || lower_line.starts_with("char ")
        || lower_line.starts_with("byte ")
        || lower_line.starts_with("pub ")
        || lower_line.contains(":=");
    let has_assign = lower_line.contains('=')
        && !lower_line.contains("==")
        && !lower_line.contains("!=")
        && !lower_line.contains("<=")
        && !lower_line.contains(">=");
    let is_c_array_decl = lower_line.contains('[') && lower_line.contains(']') && has_decl_kw;
    (has_decl_kw && (has_assign || is_c_array_decl)) || has_assign
}

fn contains_identifier(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(needle) {
        let pos = start + rel;
        let end = pos + needle.len();
        let left_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let right_ok = end == bytes.len() || !is_ident_byte(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

const fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

// ============================================================================
// 6. Deterministic NIST / RFC Cryptographic Test Vector Suite
// ============================================================================

/// Execute deterministic NIST/RFC cryptographic Known-Answer Tests (KATs) using workspace
/// `sha2` and `ring` primitives (`SHA-256`, `SHA-512`, `HMAC-SHA256`, `AES-256-GCM`,
/// `ChaCha20-Poly1305`, and `Ed25519`).
#[must_use]
pub fn run_crypto_test_vectors() -> CryptoVectorSuiteReport {
    let results = vec![
        verify_sha256_vector(),
        verify_sha512_vector(),
        verify_hmac_sha256_vector(),
        verify_aes_256_gcm_vector(),
        verify_chacha20_poly1305_vector(),
        verify_ed25519_vector(),
    ];

    let total = results.len();
    let passed = results.iter().filter(|r| r.passed).count();
    let failed = total - passed;

    CryptoVectorSuiteReport {
        total,
        passed,
        failed,
        all_passed: failed == 0,
        results,
    }
}

fn verify_sha256_vector() -> CryptoVectorResult {
    const EXPECTED: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let digest = hex::encode(Sha256::digest(b"abc"));
    let passed = digest == EXPECTED;
    CryptoVectorResult {
        id: "sha256-fips-180-4-abc".to_string(),
        algorithm: "SHA-256".to_string(),
        standard: "NIST FIPS 180-4".to_string(),
        passed,
        detail: if passed {
            "SHA-256(\"abc\") matched FIPS 180-4 expected digest".to_string()
        } else {
            format!("digest mismatch: got {digest}")
        },
    }
}

fn verify_sha512_vector() -> CryptoVectorResult {
    const EXPECTED: &str = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";
    let digest = hex::encode(Sha512::digest(b"abc"));
    let passed = digest == EXPECTED;
    CryptoVectorResult {
        id: "sha512-fips-180-4-abc".to_string(),
        algorithm: "SHA-512".to_string(),
        standard: "NIST FIPS 180-4".to_string(),
        passed,
        detail: if passed {
            "SHA-512(\"abc\") matched FIPS 180-4 expected digest".to_string()
        } else {
            format!("digest mismatch: got {digest}")
        },
    }
}

fn verify_hmac_sha256_vector() -> CryptoVectorResult {
    const EXPECTED: &str = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
    let key = hmac::Key::new(hmac::HMAC_SHA256, &[0x0b; 20]);
    let tag = hmac::sign(&key, b"Hi There");
    let actual = hex::encode(tag.as_ref());
    let verified = hmac::verify(&key, b"Hi There", tag.as_ref()).is_ok();
    let passed = actual == EXPECTED && verified;
    CryptoVectorResult {
        id: "hmac-sha256-rfc-4231-tc1".to_string(),
        algorithm: "HMAC-SHA256".to_string(),
        standard: "RFC 4231 Test Case 1".to_string(),
        passed,
        detail: if passed {
            "HMAC-SHA256 sign and verify matched RFC 4231 Test Case 1".to_string()
        } else {
            format!("HMAC mismatch: got {actual}")
        },
    }
}

fn verify_aes_256_gcm_vector() -> CryptoVectorResult {
    const KEY_HEX: &str = "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308";
    const NONCE_HEX: &str = "cafebabefacedbaddecaf888";
    const PT_HEX: &str = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39";
    const AAD_HEX: &str = "feedfacedeadbeeffeedfacedeadbeefabaddad2";
    const EXPECTED_CT_TAG_HEX: &str = "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f66276fc6ece0f4e1768cddf8853bb2d551b";

    let outcome = (|| -> Result<(), String> {
        let key_bytes = hex::decode(KEY_HEX).map_err(|e| e.to_string())?;
        let nonce_bytes = hex::decode(NONCE_HEX).map_err(|e| e.to_string())?;
        let pt = hex::decode(PT_HEX).map_err(|e| e.to_string())?;
        let aad = hex::decode(AAD_HEX).map_err(|e| e.to_string())?;

        let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
            .map_err(|_| "AES-256-GCM key init failed".to_string())?;
        let key = LessSafeKey::new(unbound);

        let nonce = Nonce::try_assume_unique_for_key(&nonce_bytes)
            .map_err(|_| "AES-256-GCM nonce init failed".to_string())?;
        let mut buf = pt.clone();
        key.seal_in_place_append_tag(nonce, Aad::from(&aad), &mut buf)
            .map_err(|_| "AES-256-GCM seal failed".to_string())?;

        let actual_hex = hex::encode(&buf);
        if actual_hex != EXPECTED_CT_TAG_HEX {
            return Err(format!("ciphertext+tag mismatch: {actual_hex}"));
        }

        // Verify tamper rejection
        let mut tampered = buf.clone();
        if let Some(last) = tampered.last_mut() {
            *last ^= 0x01;
        }
        let nonce_tamper = Nonce::try_assume_unique_for_key(&nonce_bytes)
            .map_err(|_| "nonce init failed".to_string())?;
        if key
            .open_in_place(nonce_tamper, Aad::from(&aad), &mut tampered)
            .is_ok()
        {
            return Err("tampered GCM tag was accepted".to_string());
        }

        // Verify valid decryption round-trip
        let nonce_open = Nonce::try_assume_unique_for_key(&nonce_bytes)
            .map_err(|_| "nonce init failed".to_string())?;
        let opened = key
            .open_in_place(nonce_open, Aad::from(&aad), &mut buf)
            .map_err(|_| "AES-256-GCM open failed".to_string())?;
        if opened != pt.as_slice() {
            return Err("decrypted plaintext mismatch".to_string());
        }
        Ok(())
    })();

    let (passed, detail) = match outcome {
        Ok(()) => (
            true,
            "AES-256-GCM seal, open, and tag tamper-rejection matched NIST SP 800-38D".to_string(),
        ),
        Err(err) => (false, err),
    };

    CryptoVectorResult {
        id: "aes-256-gcm-nist-sp-800-38d-tc16".to_string(),
        algorithm: "AES-256-GCM".to_string(),
        standard: "NIST SP 800-38D Test Case 16".to_string(),
        passed,
        detail,
    }
}

fn verify_chacha20_poly1305_vector() -> CryptoVectorResult {
    const KEY_HEX: &str = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";
    const NONCE_HEX: &str = "070000004041424344454647";
    const AAD_HEX: &str = "50515253c0c1c2c3c4c5c6c7";
    const PT: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    const EXPECTED_CT_TAG_HEX: &str = "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691";

    let outcome = (|| -> Result<(), String> {
        let key_bytes = hex::decode(KEY_HEX).map_err(|e| e.to_string())?;
        let nonce_bytes = hex::decode(NONCE_HEX).map_err(|e| e.to_string())?;
        let aad = hex::decode(AAD_HEX).map_err(|e| e.to_string())?;

        let unbound = UnboundKey::new(&CHACHA20_POLY1305, &key_bytes)
            .map_err(|_| "ChaCha20-Poly1305 key init failed".to_string())?;
        let key = LessSafeKey::new(unbound);

        let nonce = Nonce::try_assume_unique_for_key(&nonce_bytes)
            .map_err(|_| "nonce init failed".to_string())?;
        let mut buf = PT.to_vec();
        key.seal_in_place_append_tag(nonce, Aad::from(&aad), &mut buf)
            .map_err(|_| "ChaCha20-Poly1305 seal failed".to_string())?;

        let actual_hex = hex::encode(&buf);
        if actual_hex != EXPECTED_CT_TAG_HEX {
            return Err(format!("ciphertext+tag mismatch: {actual_hex}"));
        }

        let nonce_open = Nonce::try_assume_unique_for_key(&nonce_bytes)
            .map_err(|_| "nonce init failed".to_string())?;
        let opened = key
            .open_in_place(nonce_open, Aad::from(&aad), &mut buf)
            .map_err(|_| "ChaCha20-Poly1305 open failed".to_string())?;
        if opened != PT {
            return Err("decrypted plaintext mismatch".to_string());
        }
        Ok(())
    })();

    let (passed, detail) = match outcome {
        Ok(()) => (
            true,
            "ChaCha20-Poly1305 seal and open matched RFC 8439 Section 2.8.2".to_string(),
        ),
        Err(err) => (false, err),
    };

    CryptoVectorResult {
        id: "chacha20-poly1305-rfc-8439-2-8-2".to_string(),
        algorithm: "ChaCha20-Poly1305".to_string(),
        standard: "RFC 8439 Section 2.8.2".to_string(),
        passed,
        detail,
    }
}

fn verify_ed25519_vector() -> CryptoVectorResult {
    const SEED_HEX: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const PUB_HEX: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const EXPECTED_SIG_HEX: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

    let outcome = (|| -> Result<(), String> {
        let seed = hex::decode(SEED_HEX).map_err(|e| e.to_string())?;
        let pub_bytes = hex::decode(PUB_HEX).map_err(|e| e.to_string())?;
        let kp = Ed25519KeyPair::from_seed_and_public_key(&seed, &pub_bytes)
            .map_err(|_| "Ed25519 key pair init failed".to_string())?;
        let sig = kp.sign(b"");
        let actual_hex = hex::encode(sig.as_ref());
        if actual_hex != EXPECTED_SIG_HEX {
            return Err(format!("signature mismatch: {actual_hex}"));
        }
        let verifier = UnparsedPublicKey::new(&ED25519, &pub_bytes);
        verifier
            .verify(b"", sig.as_ref())
            .map_err(|_| "valid Ed25519 signature failed verification".to_string())?;
        if verifier.verify(b"tampered", sig.as_ref()).is_ok() {
            return Err("forged Ed25519 message was accepted".to_string());
        }
        Ok(())
    })();

    let (passed, detail) = match outcome {
        Ok(()) => (
            true,
            "Ed25519 sign, verify, and forgery rejection matched RFC 8032 TEST 1".to_string(),
        ),
        Err(err) => (false, err),
    };

    CryptoVectorResult {
        id: "ed25519-rfc-8032-test1".to_string(),
        algorithm: "Ed25519".to_string(),
        standard: "RFC 8032 Section 7.1 TEST 1".to_string(),
        passed,
        detail,
    }
}

fn sanitize_id(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(32));
    for ch in input.chars().take(32) {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    if out.is_empty() {
        "unknown".to_string()
    } else {
        out
    }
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

// ---- cryptography seen in captured traffic --------------------------------------------------

/// Most bytes of one body [`observe_exchange_crypto`] reads.
pub const MAX_OBSERVED_BODY_BYTES: usize = 64 * 1024;

const MAX_OBSERVED_JWTS: usize = 8;
const MAX_OBSERVED_COOKIES: usize = 16;

/// What kind of cryptographic fact an exchange showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficCryptoKind {
    /// The `alg` of a JWT in a header, a cookie or a body.
    JwtAlgorithm,
    /// The flags of a `Set-Cookie`.
    CookieFlags,
    /// A SHA-1 or MD5 digest named by a header or an XML signature.
    WeakHash,
}

/// One fact: what, where and, when it is a weakness, why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficCryptoObservation {
    pub kind: TrafficCryptoKind,
    /// The algorithm, or the cookie name.
    pub name: String,
    /// Where it was seen and what goes with it.
    pub detail: String,
    /// Why it is weak; `None` when it is not.
    pub weak: Option<String>,
}

fn jwt_regex() -> Option<&'static regex::Regex> {
    static RE: std::sync::OnceLock<Option<regex::Regex>> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*").ok()
    })
    .as_ref()
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> impl Iterator<Item = &'a str> {
    headers
        .iter()
        .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn digest_algorithm(value: &str) -> Option<String> {
    let rest = value.trim().strip_prefix_ignore_case("digest")?;
    let low = rest.to_ascii_lowercase();
    let at = low.find("algorithm=");
    Some(match at {
        Some(i) => low[i + 10..]
            .trim_start_matches('"')
            .split(['"', ',', ' '])
            .next()
            .unwrap_or("")
            .to_string(),
        // RFC 2617 digest authentication without an algorithm means MD5.
        None => "md5".to_string(),
    })
}

trait StripPrefixIgnoreCase {
    fn strip_prefix_ignore_case(&self, prefix: &str) -> Option<&str>;
}

impl StripPrefixIgnoreCase for str {
    fn strip_prefix_ignore_case(&self, prefix: &str) -> Option<&str> {
        let head = self.get(..prefix.len())?;
        head.eq_ignore_ascii_case(prefix)
            .then(|| &self[prefix.len()..])
    }
}

/// The cryptography one exchange shows: the algorithm of each JWT in it, the flags of each
/// cookie it sets, and the SHA-1 or MD5 digests it names (`Content-MD5`, HTTP Digest
/// authentication without a stronger algorithm, `X-Hub-Signature: sha1=`, SHA-1 or MD5 in an
/// XML signature). Reads at most [`MAX_OBSERVED_BODY_BYTES`] of each body, 8 tokens and 16 cookies.
#[must_use]
pub fn observe_exchange_crypto(
    request_headers: &[(String, String)],
    response_headers: &[(String, String)],
    request_body: &[u8],
    response_body: &[u8],
) -> Vec<TrafficCryptoObservation> {
    let mut out: Vec<TrafficCryptoObservation> = Vec::new();
    let mut seen_tokens: BTreeSet<String> = BTreeSet::new();
    let cap =
        |b: &[u8]| String::from_utf8_lossy(&b[..b.len().min(MAX_OBSERVED_BODY_BYTES)]).into_owned();
    let (req_body, resp_body) = (cap(request_body), cap(response_body));

    let places = [
        (
            "request header",
            request_headers
                .iter()
                .map(|(_, v)| v.as_str())
                .collect::<Vec<_>>(),
        ),
        (
            "response header",
            response_headers
                .iter()
                .map(|(_, v)| v.as_str())
                .collect::<Vec<_>>(),
        ),
        ("request body", vec![req_body.as_str()]),
        ("response body", vec![resp_body.as_str()]),
    ];
    for (place, texts) in &places {
        for text in texts {
            for m in jwt_regex().into_iter().flat_map(|re| re.find_iter(text)) {
                if seen_tokens.len() >= MAX_OBSERVED_JWTS {
                    break;
                }
                if !seen_tokens.insert(m.as_str().to_string()) {
                    continue;
                }
                if let Ok(jwt) = crate::decoder::inspect_jwt(m.as_str()) {
                    let alg = jwt.algorithm;
                    let weak = alg
                        .eq_ignore_ascii_case("none")
                        .then(|| "alg none: the token has no signature".to_string());
                    out.push(TrafficCryptoObservation {
                        kind: TrafficCryptoKind::JwtAlgorithm,
                        name: alg,
                        detail: format!("JWT in a {place}"),
                        weak,
                    });
                }
            }
        }
    }

    for raw in header(response_headers, "set-cookie").take(MAX_OBSERVED_COOKIES) {
        let mut parts = raw.split(';').map(str::trim);
        let Some(name) = parts
            .next()
            .and_then(|p| p.split_once('='))
            .map(|(n, _)| n.trim())
        else {
            continue;
        };
        let attrs: Vec<String> = parts.map(str::to_ascii_lowercase).collect();
        let secure = attrs.iter().any(|a| a == "secure");
        let http_only = attrs.iter().any(|a| a == "httponly");
        let same_site = attrs
            .iter()
            .find_map(|a| a.strip_prefix("samesite="))
            .map(str::to_string);
        let mut gaps = Vec::new();
        if !secure {
            gaps.push("no Secure flag");
        }
        if !http_only {
            gaps.push("no HttpOnly flag");
        }
        out.push(TrafficCryptoObservation {
            kind: TrafficCryptoKind::CookieFlags,
            name: name.to_string(),
            detail: format!(
                "Secure {}, HttpOnly {}, SameSite {}",
                if secure { "yes" } else { "no" },
                if http_only { "yes" } else { "no" },
                same_site.as_deref().unwrap_or("not set"),
            ),
            weak: (!gaps.is_empty()).then(|| gaps.join(", ")),
        });
    }

    let mut weak_hash = |name: &str, detail: &str, why: &str| {
        out.push(TrafficCryptoObservation {
            kind: TrafficCryptoKind::WeakHash,
            name: name.to_string(),
            detail: detail.to_string(),
            weak: Some(why.to_string()),
        });
    };
    if header(request_headers, "content-md5").next().is_some()
        || header(response_headers, "content-md5").next().is_some()
    {
        weak_hash(
            "MD5",
            "Content-MD5 header",
            "MD5 collides; use a SHA-256 digest",
        );
    }
    for (place, headers, name) in [
        ("Authorization header", request_headers, "authorization"),
        (
            "WWW-Authenticate header",
            response_headers,
            "www-authenticate",
        ),
    ] {
        for v in header(headers, name) {
            if digest_algorithm(v).is_some_and(|a| a == "md5" || a == "md5-sess") {
                weak_hash(
                    "MD5",
                    &format!("HTTP Digest authentication in the {place}"),
                    "MD5 collides; use SHA-256",
                );
            }
        }
    }
    for headers in [request_headers, response_headers] {
        if header(headers, "x-hub-signature")
            .any(|v| v.trim_start().to_ascii_lowercase().starts_with("sha1="))
        {
            weak_hash(
                "HMAC-SHA1",
                "X-Hub-Signature header",
                "SHA-1 based signature; use X-Hub-Signature-256",
            );
        }
    }
    for (place, body) in [("request body", &req_body), ("response body", &resp_body)] {
        if body.len() <= MAX_SAML_BYTES
            && body.to_ascii_lowercase().contains("xmldsig")
            && let Ok(findings) = audit_saml_assertion(body)
            && findings.iter().any(|f| f.id == "saml-weak-sha1-digest")
        {
            weak_hash(
                "SHA-1",
                &format!("XML signature in the {place}"),
                "SHA-1 or MD5 in an XML signature",
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oauth_audit_detects_missing_pkce_plain_implicit_redirect_state_nonce_and_weak_jwt() {
        let insecure = OAuthFlowSample {
            response_type: Some("code token".to_string()),
            redirect_uri: Some("https://evil.app.example/callback/../open".to_string()),
            registered_redirect_uris: vec!["https://app.example/callback".to_string()],
            code_challenge: Some("raw-verifier-value".to_string()),
            code_challenge_method: Some("plain".to_string()),
            state: Some("reused-state-123".to_string()),
            prior_states: vec!["reused-state-123".to_string()],
            nonce: None,
            prior_nonces: Vec::new(),
            scopes: vec!["openid".to_string(), "profile".to_string()],
            jwt_alg: Some("none".to_string()),
            jwt_token: None,
            jwt_hmac_key_bytes: None,
            jwt_key_hint: None,
        };
        let findings = audit_oauth_oidc_flow(&insecure);
        let ids: BTreeSet<&str> = findings.iter().map(|f| f.id.as_str()).collect();
        assert!(ids.contains("oauth-implicit-flow"));
        assert!(ids.contains("oauth-pkce-plain"));
        assert!(ids.contains("oauth-reused-state"));
        assert!(ids.contains("oidc-missing-nonce"));
        assert!(ids.contains("oauth-redirect-path-traversal"));
        assert!(ids.contains("oauth-redirect-uri-mismatch"));
        assert!(ids.contains("oauth-jwt-alg-none"));

        let hs256_weak = OAuthFlowSample {
            response_type: Some("code".to_string()),
            redirect_uri: Some("https://app.example/callback".to_string()),
            registered_redirect_uris: vec!["https://app.example/callback".to_string()],
            code_challenge: None,
            code_challenge_method: None,
            state: None,
            prior_states: Vec::new(),
            nonce: Some("n-1".to_string()),
            prior_nonces: vec!["n-1".to_string()],
            scopes: vec!["openid".to_string()],
            jwt_alg: Some("HS256".to_string()),
            jwt_token: None,
            jwt_hmac_key_bytes: Some(12),
            jwt_key_hint: Some("short-secret".to_string()),
        };
        let weak_findings = audit_oauth_oidc_flow(&hs256_weak);
        let weak_ids: BTreeSet<&str> = weak_findings.iter().map(|f| f.id.as_str()).collect();
        assert!(weak_ids.contains("oauth-missing-pkce"));
        assert!(weak_ids.contains("oauth-missing-state"));
        assert!(weak_ids.contains("oidc-reused-nonce"));
        assert!(weak_ids.contains("oauth-jwt-weak-hmac"));
    }

    #[test]
    fn oauth_audit_accepts_hardened_rfc9700_flow() {
        let secure = OAuthFlowSample {
            response_type: Some("code".to_string()),
            redirect_uri: Some("https://app.example/oauth/callback".to_string()),
            registered_redirect_uris: vec!["https://app.example/oauth/callback".to_string()],
            code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".to_string()),
            code_challenge_method: Some("S256".to_string()),
            state: Some("fresh-entropy-state-9f8e7d6c".to_string()),
            prior_states: vec!["old-state-11111111".to_string()],
            nonce: Some("fresh-oidc-nonce-1a2b3c4d".to_string()),
            prior_nonces: vec!["old-nonce-00000000".to_string()],
            scopes: vec!["openid".to_string(), "email".to_string()],
            jwt_alg: Some("ES256".to_string()),
            jwt_token: None,
            jwt_hmac_key_bytes: None,
            jwt_key_hint: None,
        };
        let findings = audit_oauth_oidc_flow(&secure);
        assert!(
            findings.is_empty(),
            "hardened RFC 9700 flow should have zero findings, got: {findings:?}"
        );
    }

    #[test]
    fn saml_audit_detects_xsw_xxe_missing_sig_sha1_and_enforces_size_limit()
    -> Result<(), Box<dyn std::error::Error>> {
        let bad_saml = r##"<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">
  <saml:Assertion ID="_signed">
    <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
      <ds:SignedInfo>
        <ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/>
        <ds:Reference URI="">
          <ds:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"/>
        </ds:Reference>
      </ds:SignedInfo>
    </ds:Signature>
    <saml:Subject><saml:NameID>admin@corp.example<!--x-->.evil.example</saml:NameID></saml:Subject>
  </saml:Assertion>
  <saml:Assertion ID="_injected">
    <saml:Subject><saml:NameID>root@corp.example</saml:NameID></saml:Subject>
  </saml:Assertion>
</samlp:Response>"##;

        let findings = audit_saml_assertion(bad_saml)?;
        let ids: BTreeSet<&str> = findings.iter().map(|f| f.id.as_str()).collect();
        assert!(ids.contains("saml-xxe-doctype"));
        assert!(ids.contains("saml-xsw-multiple-assertions"));
        assert!(ids.contains("saml-xsw-empty-reference-uri"));
        assert!(ids.contains("saml-nameid-comment-injection"));
        assert!(ids.contains("saml-missing-notonorafter"));
        assert!(ids.contains("saml-missing-inresponseto"));
        assert!(ids.contains("saml-weak-sha1-digest"));

        let unsigned_saml = "<saml:Assertion ID=\"_1\"><saml:Conditions NotOnOrAfter=\"2030-01-01T00:00:00Z\"/></saml:Assertion>";
        let unsigned_findings = audit_saml_assertion(unsigned_saml)?;
        assert!(
            unsigned_findings
                .iter()
                .any(|f| f.id == "saml-missing-signature")
        );

        let clean_saml = r##"<samlp:Response InResponseTo="_req123">
  <saml:Assertion ID="_assert1">
    <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
      <ds:SignedInfo>
        <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
        <ds:Reference URI="#_assert1">
          <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
        </ds:Reference>
      </ds:SignedInfo>
    </ds:Signature>
    <saml:Subject>
      <saml:NameID>alice@corp.example</saml:NameID>
      <saml:SubjectConfirmationData InResponseTo="_req123" NotOnOrAfter="2030-01-01T00:05:00Z"/>
    </saml:Subject>
    <saml:Conditions NotOnOrAfter="2030-01-01T00:05:00Z"/>
  </saml:Assertion>
</samlp:Response>"##;
        let clean_findings = audit_saml_assertion(clean_saml)?;
        assert!(clean_findings.is_empty(), "got: {clean_findings:?}");

        assert!(matches!(
            audit_saml_assertion("   "),
            Err(CryptoAuditError::EmptySaml)
        ));
        let oversized = "a".repeat(MAX_SAML_BYTES + 1);
        assert!(matches!(
            audit_saml_assertion(&oversized),
            Err(CryptoAuditError::SamlTooLarge { .. })
        ));
        Ok(())
    }

    #[test]
    fn nonce_iv_detector_flags_reuse_all_zero_and_sequential_ivs() {
        let samples = vec![
            NonceSample {
                key_id: "k-aead".to_string(),
                algorithm: "AES-256-GCM".to_string(),
                nonce_hex: "00112233445566778899aabb".to_string(),
                context: Some("msg-1".to_string()),
            },
            NonceSample {
                key_id: "k-aead".to_string(),
                algorithm: "AES-256-GCM".to_string(),
                nonce_hex: "00112233445566778899aabb".to_string(),
                context: Some("msg-2".to_string()),
            },
            NonceSample {
                key_id: "k-zero".to_string(),
                algorithm: "ChaCha20-Poly1305".to_string(),
                nonce_hex: "000000000000000000000000".to_string(),
                context: Some("msg-zero".to_string()),
            },
            NonceSample {
                key_id: "k-cbc".to_string(),
                algorithm: "AES-256-CBC".to_string(),
                nonce_hex: "00000000000000000000000000000001".to_string(),
                context: None,
            },
            NonceSample {
                key_id: "k-cbc".to_string(),
                algorithm: "AES-256-CBC".to_string(),
                nonce_hex: "00000000000000000000000000000002".to_string(),
                context: None,
            },
            NonceSample {
                key_id: "k-cbc".to_string(),
                algorithm: "AES-256-CBC".to_string(),
                nonce_hex: "00000000000000000000000000000003".to_string(),
                context: None,
            },
        ];

        let findings = detect_nonce_iv_reuse(&samples);
        assert!(
            findings
                .iter()
                .any(|f| f.cwe == "CWE-323" && f.severity == CryptoAuditSeverity::Critical)
        );
        assert!(
            findings
                .iter()
                .any(|f| f.id.starts_with("crypto-all-zero-nonce"))
        );
        assert!(
            findings
                .iter()
                .any(|f| f.id.starts_with("crypto-sequential-iv"))
        );
    }

    #[test]
    fn timing_side_channel_welch_t_detects_leak_and_guards_edge_cases() {
        // Clear timing leak: baseline ~1000ns vs candidate ~1600ns
        let baseline: Vec<u64> = (0..50).map(|i| 1_000 + (i % 7) * 3).collect();
        let candidate: Vec<u64> = (0..50).map(|i| 1_600 + (i % 7) * 3).collect();
        let leak_report = analyze_timing_side_channel(&baseline, &candidate);
        assert!(leak_report.significant_leak);
        assert!(leak_report.welch_t.is_finite());
        assert!(leak_report.welch_t.abs() >= WELCH_SIGNIFICANCE_THRESHOLD);
        assert!(
            leak_report
                .finding
                .as_ref()
                .is_some_and(|f| f.cwe == "CWE-208")
        );

        // Constant-time distributions: identical variance/mean
        let ct_report = analyze_timing_side_channel(&baseline, &baseline);
        assert!(!ct_report.significant_leak);
        assert!(ct_report.welch_t.is_finite());
        assert!(ct_report.welch_t.abs() < 1e-9);
        assert!(ct_report.finding.is_none());

        // Zero-variance guard (must never produce NaN or Inf)
        let zv = analyze_timing_side_channel(&[100, 100, 100], &[100, 100, 100]);
        assert!(zv.zero_variance);
        assert!(zv.welch_t.is_finite());
        assert!(zv.degrees_of_freedom.is_finite());
        assert!(!zv.significant_leak);

        // Insufficient samples guard
        let small = analyze_timing_side_channel(&[100], &[200]);
        assert!(small.insufficient_samples);
        assert!(small.welch_t.is_finite());
        assert!(!small.significant_leak);
    }

    #[test]
    fn key_zeroization_audit_flags_unwiped_keys_and_accepts_zeroizing_code() {
        let vulnerable = r#"
fn decrypt_record(raw: &[u8]) {
    let mut aes_key = [0x42u8; 32];
    let private_key = raw.to_vec();
    memset(aes_key, 0, 32);
}
"#;
        let findings = audit_key_zeroization_source(vulnerable);
        assert!(findings.iter().any(|f| f.cwe == "CWE-226"));
        assert!(findings.iter().any(|f| f.cwe == "CWE-14"));

        let hardened = r#"
use zeroize::Zeroizing;
fn decrypt_record(raw: &[u8]) {
    let aes_key = Zeroizing::new([0x42u8; 32]);
    let _ = (aes_key, raw);
}
"#;
        let clean_findings = audit_key_zeroization_source(hardened);
        assert!(clean_findings.is_empty(), "got: {clean_findings:?}");
    }

    #[test]
    fn crypto_test_vectors_all_pass_deterministically() {
        let report = run_crypto_test_vectors();
        assert_eq!(report.total, 6);
        assert_eq!(report.passed, 6);
        assert_eq!(report.failed, 0);
        assert!(report.all_passed, "vector failures: {:?}", report.results);
    }

    #[test]
    fn saml_audit_repeated_nameid_payloads_complete_in_linear_time()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::time::{Duration, Instant};

        let unclosed_open_tags = "<nameid ".repeat(32_768);
        assert_eq!(unclosed_open_tags.len(), 256 * 1024);
        let start = Instant::now();
        let findings_unclosed = audit_saml_assertion(&unclosed_open_tags)?;
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "unclosed `<nameid ` scan exceeded 1s: {:?}",
            start.elapsed()
        );
        assert!(
            !findings_unclosed
                .iter()
                .any(|f| f.id == "saml-nameid-comment-injection")
        );

        let repeated_open_tags = "<nameid>".repeat(32_768);
        assert_eq!(repeated_open_tags.len(), 256 * 1024);
        let start = Instant::now();
        let findings_repeated = audit_saml_assertion(&repeated_open_tags)?;
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "repeated `<nameid>` scan exceeded 1s: {:?}",
            start.elapsed()
        );
        assert!(
            !findings_repeated
                .iter()
                .any(|f| f.id == "saml-nameid-comment-injection")
        );

        // Self-closing `<nameid />` before a commented `<nameid>` must still detect injection
        let self_closing_then_comment =
            "<saml:NameID /><saml:NameID>admin<!--x-->@corp.example</saml:NameID>";
        let findings_comment = audit_saml_assertion(self_closing_then_comment)?;
        assert!(
            findings_comment
                .iter()
                .any(|f| f.id == "saml-nameid-comment-injection")
        );

        Ok(())
    }

    #[test]
    fn observed_exchange_crypto_names_algorithms_flags_and_weak_hashes() {
        let token = |header: &str| {
            format!(
                "{}.{}.{}",
                URL_SAFE_NO_PAD.encode(header),
                URL_SAFE_NO_PAD.encode(r#"{"sub":"u1"}"#),
                URL_SAFE_NO_PAD.encode("signature-bytes")
            )
        };
        let h = |n: &str, v: String| (n.to_string(), v);
        let found = observe_exchange_crypto(
            &[
                h(
                    "Authorization",
                    format!("Bearer {}", token(r#"{"alg":"none"}"#)),
                ),
                h(
                    "Authorization",
                    "Digest username=\"a\", realm=\"r\"".to_string(),
                ),
            ],
            &[
                h("Set-Cookie", "sid=abc; Path=/; HttpOnly".to_string()),
                h(
                    "Set-Cookie",
                    "tok=1; Secure; HttpOnly; SameSite=Lax".to_string(),
                ),
                h("Content-MD5", "Q2hlY2sgSW50ZWdyaXR5IQ==".to_string()),
            ],
            b"",
            format!(r#"{{"access_token":"{}"}}"#, token(r#"{"alg":"ES256"}"#)).as_bytes(),
        );
        let kinds = |k: TrafficCryptoKind| -> Vec<&TrafficCryptoObservation> {
            found.iter().filter(|o| o.kind == k).collect()
        };
        let jwts = kinds(TrafficCryptoKind::JwtAlgorithm);
        assert_eq!(jwts.len(), 2);
        assert!(jwts.iter().any(|o| o.name == "none" && o.weak.is_some()));
        assert!(jwts.iter().any(|o| o.name == "ES256" && o.weak.is_none()));
        let cookies = kinds(TrafficCryptoKind::CookieFlags);
        assert_eq!(cookies.len(), 2);
        assert_eq!(cookies[0].weak.as_deref(), Some("no Secure flag"));
        assert!(cookies[1].weak.is_none());
        let hashes = kinds(TrafficCryptoKind::WeakHash);
        assert_eq!(
            hashes.len(),
            2,
            "Content-MD5 and Digest without algorithm: {hashes:?}"
        );
        assert!(observe_exchange_crypto(&[], &[], b"", b"plain text, no tokens").is_empty());
    }
}
