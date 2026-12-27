//! Ed25519 cryptographic signing and verification for plugin registries, evidence receipts,
//! time-windowed engagement scopes, and release artifacts.

use std::sync::atomic::{Ordering, compiler_fence};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::scope::ScopePolicy;

/// Protocol prefix for domain-separated Ed25519 payloads.
const DOMAIN_PAYLOAD_PREFIX: &[u8] = b"penta-ed25519-domain-v1\0";

/// Domain separation tag for Ed25519-signed time-windowed engagement scopes.
pub const ENGAGEMENT_SCOPE_DOMAIN: &str = "penta-engagement-scope-v1";

#[derive(Debug, Error)]
pub enum SignatureError {
    #[error("invalid hex encoding: {0}")]
    InvalidHex(#[from] hex::FromHexError),
    #[error("invalid Ed25519 key length (expected 32 bytes, got {0})")]
    InvalidKeyLength(usize),
    #[error("invalid Ed25519 signature length (expected 64 bytes, got {0})")]
    InvalidSigLength(usize),
    #[error("Ed25519 key parse error: {0}")]
    InvalidKey(String),
    #[error("Ed25519 signature verification failed")]
    VerificationFailed,
    #[error("invalid signing domain: must be non-empty and free of NUL bytes")]
    InvalidDomain,
    #[error("invalid engagement scope specification: {0}")]
    InvalidScopeSpec(String),
    #[error("engagement scope is not yet active (now_ms={now_ms} < not_before_ms={not_before_ms})")]
    ScopeNotYetActive { now_ms: i64, not_before_ms: i64 },
    #[error("engagement scope has expired (now_ms={now_ms} > not_after_ms={not_after_ms})")]
    ScopeExpired { now_ms: i64, not_after_ms: i64 },
}

/// Safe stack buffer guard that scrubs secret key seed bytes on drop without `unsafe`.
struct ScrubbingSeed([u8; 32]);

impl Drop for ScrubbingSeed {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Ephemeral or persisted Ed25519 signing keypair (hex-serializable public key).
pub struct SigningKeyPair {
    signing: SigningKey,
}

impl std::fmt::Debug for SigningKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKeyPair")
            .field("public_key_hex", &self.public_key_hex())
            .finish_non_exhaustive()
    }
}

impl SigningKeyPair {
    #[must_use]
    pub fn generate() -> Self {
        let mut seed = ScrubbingSeed([0_u8; 32]);
        rand::rng().fill_bytes(&mut seed.0);
        let signing = SigningKey::from_bytes(&seed.0);
        drop(seed);
        Self { signing }
    }

    /// The keypair of a 32-byte hex seed, as the owner of a signing key keeps it.
    pub fn from_seed_hex(seed_hex: &str) -> Result<Self, SignatureError> {
        let mut seed = ScrubbingSeed([0_u8; 32]);
        // The decoder's error names a character and its place: that is part of the seed.
        hex::decode_to_slice(seed_hex.trim(), &mut seed.0)
            .map_err(|_| SignatureError::InvalidKey("expected 64 hex characters".to_string()))?;
        Ok(Self {
            signing: SigningKey::from_bytes(&seed.0),
        })
    }

    #[must_use]
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.signing.verifying_key().to_bytes())
    }

    #[must_use]
    pub fn sign_hex(&self, message: &[u8]) -> String {
        let sig = self.signing.sign(message);
        hex::encode(sig.to_bytes())
    }

    #[must_use]
    pub fn signing_key(&self) -> &SigningKey {
        &self.signing
    }

    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }
}

/// Strictly verify an Ed25519 hex signature against a 32-byte hex public key and raw message
/// bytes, rejecting non-canonical malleable signatures (`S >= L`) and small-order keys/points.
pub fn verify_ed25519_hex(
    public_key_hex: &str,
    message: &[u8],
    signature_hex: &str,
) -> Result<(), SignatureError> {
    let pk_bytes = hex::decode(public_key_hex.trim())?;
    let pk_arr: [u8; 32] = pk_bytes
        .as_slice()
        .try_into()
        .map_err(|_| SignatureError::InvalidKeyLength(pk_bytes.len()))?;
    let verifying_key =
        VerifyingKey::from_bytes(&pk_arr).map_err(|e| SignatureError::InvalidKey(e.to_string()))?;

    let sig = parse_signature_hex(signature_hex)?;

    verifying_key
        .verify_strict(message, &sig)
        .map_err(|_| SignatureError::VerificationFailed)
}

/// Sign an arbitrary byte payload under an explicit length-framed domain separation tag,
/// returning the lowercase 128-character hex-encoded Ed25519 signature.
#[must_use]
pub fn sign_domain_payload(signing_key: &SigningKey, domain: &str, payload: &[u8]) -> String {
    let framed = build_domain_message(domain, payload);
    let sig = signing_key.sign(&framed);
    hex::encode(sig.to_bytes())
}

/// Strictly verify a domain-separated Ed25519 hex signature using `verify_strict`, rejecting
/// cross-domain replays, malleable (`S >= L`) signatures, small-order keys/points, and tampered
/// payloads.
pub fn verify_domain_payload_strict(
    verifying_key: &VerifyingKey,
    domain: &str,
    payload: &[u8],
    sig_hex: &str,
) -> Result<(), SignatureError> {
    if domain.trim().is_empty() || domain.contains('\0') {
        return Err(SignatureError::InvalidDomain);
    }
    let sig = parse_signature_hex(sig_hex)?;
    let framed = build_domain_message(domain, payload);
    verifying_key
        .verify_strict(&framed, &sig)
        .map_err(|_| SignatureError::VerificationFailed)
}

/// Time-windowed, issuer-bound engagement authorization scope specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngagementScopeSpec {
    pub engagement_id: String,
    pub issuer: String,
    pub not_before_ms: i64,
    pub not_after_ms: i64,
    pub allow_hosts: Vec<String>,
    pub deny_hosts: Vec<String>,
    pub allow_loopback_lab: bool,
    pub passive_only_lock: bool,
}

/// Cryptographically signed time-windowed engagement scope envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEngagementScope {
    pub spec: EngagementScopeSpec,
    pub key_id: String,
    pub signature_hex: String,
}

/// Validate and sign an [`EngagementScopeSpec`] with Ed25519 under [`ENGAGEMENT_SCOPE_DOMAIN`].
///
/// Rejects invalid validity windows (`not_before_ms > not_after_ms`) and empty `engagement_id`,
/// `issuer`, or `key_id` before signing.
pub fn sign_engagement_scope(
    spec: EngagementScopeSpec,
    key_id: &str,
    signing_key: &SigningKey,
) -> Result<SignedEngagementScope, SignatureError> {
    validate_engagement_scope_spec(&spec, key_id)?;
    let canonical = canonical_engagement_scope_bytes(&spec, key_id);
    let signature_hex = sign_domain_payload(signing_key, ENGAGEMENT_SCOPE_DOMAIN, &canonical);
    Ok(SignedEngagementScope {
        spec,
        key_id: key_id.to_string(),
        signature_hex,
    })
}

/// Strictly verify a [`SignedEngagementScope`] against `verifying_key` at wall-clock timestamp
/// `now_ms`, rejecting tampered envelopes, malleable signatures, reversed windows, not-yet-active
/// scopes (`now_ms < not_before_ms`), and expired scopes (`now_ms > not_after_ms`).
///
/// On success, constructs the corresponding fail-closed [`ScopePolicy`] (including
/// `passive_only_lock`).
pub fn verify_engagement_scope_strict(
    signed: &SignedEngagementScope,
    verifying_key: &VerifyingKey,
    now_ms: i64,
) -> Result<ScopePolicy, SignatureError> {
    let canonical = canonical_engagement_scope_bytes(&signed.spec, &signed.key_id);
    verify_domain_payload_strict(
        verifying_key,
        ENGAGEMENT_SCOPE_DOMAIN,
        &canonical,
        &signed.signature_hex,
    )?;
    validate_engagement_scope_spec(&signed.spec, &signed.key_id)?;

    if now_ms < signed.spec.not_before_ms {
        return Err(SignatureError::ScopeNotYetActive {
            now_ms,
            not_before_ms: signed.spec.not_before_ms,
        });
    }
    if now_ms > signed.spec.not_after_ms {
        return Err(SignatureError::ScopeExpired {
            now_ms,
            not_after_ms: signed.spec.not_after_ms,
        });
    }

    Ok(ScopePolicy::new(
        signed.spec.allow_hosts.clone(),
        signed.spec.deny_hosts.clone(),
        signed.spec.allow_loopback_lab,
    )
    .with_passive_only_lock(signed.spec.passive_only_lock))
}

fn parse_signature_hex(signature_hex: &str) -> Result<Signature, SignatureError> {
    let sig_bytes = hex::decode(signature_hex.trim())?;
    let sig_arr: [u8; 64] = sig_bytes
        .as_slice()
        .try_into()
        .map_err(|_| SignatureError::InvalidSigLength(sig_bytes.len()))?;
    Ok(Signature::from_bytes(&sig_arr))
}

fn build_domain_message(domain: &str, payload: &[u8]) -> Vec<u8> {
    let mut msg =
        Vec::with_capacity(DOMAIN_PAYLOAD_PREFIX.len() + 8 + domain.len() + 1 + 8 + payload.len());
    msg.extend_from_slice(DOMAIN_PAYLOAD_PREFIX);
    push_len_prefixed_bytes(&mut msg, domain.as_bytes());
    msg.push(0);
    push_len_prefixed_bytes(&mut msg, payload);
    msg
}

fn validate_engagement_scope_spec(
    spec: &EngagementScopeSpec,
    key_id: &str,
) -> Result<(), SignatureError> {
    if spec.engagement_id.trim().is_empty() {
        return Err(SignatureError::InvalidScopeSpec(
            "engagement_id must not be empty".to_string(),
        ));
    }
    if spec.issuer.trim().is_empty() {
        return Err(SignatureError::InvalidScopeSpec(
            "issuer must not be empty".to_string(),
        ));
    }
    if key_id.trim().is_empty() {
        return Err(SignatureError::InvalidScopeSpec(
            "key_id must not be empty".to_string(),
        ));
    }
    if spec.not_before_ms > spec.not_after_ms {
        return Err(SignatureError::InvalidScopeSpec(format!(
            "invalid validity window: not_before_ms ({}) > not_after_ms ({})",
            spec.not_before_ms, spec.not_after_ms
        )));
    }
    Ok(())
}

fn canonical_engagement_scope_bytes(spec: &EngagementScopeSpec, key_id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    push_len_prefixed_bytes(&mut out, key_id.as_bytes());
    push_len_prefixed_bytes(&mut out, spec.engagement_id.as_bytes());
    push_len_prefixed_bytes(&mut out, spec.issuer.as_bytes());
    out.extend_from_slice(&spec.not_before_ms.to_be_bytes());
    out.extend_from_slice(&spec.not_after_ms.to_be_bytes());
    push_len_prefixed_str_list(&mut out, &spec.allow_hosts);
    push_len_prefixed_str_list(&mut out, &spec.deny_hosts);
    out.push(u8::from(spec.allow_loopback_lab));
    out.push(u8::from(spec.passive_only_lock));
    out
}

fn push_len_prefixed_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn push_len_prefixed_str_list(buf: &mut Vec<u8>, values: &[String]) {
    let count = u64::try_from(values.len()).unwrap_or(u64::MAX);
    buf.extend_from_slice(&count.to_be_bytes());
    for item in values {
        push_len_prefixed_bytes(buf, item.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ed25519 basepoint order `L = 2^252 + 27742317777372353535851937790883648493` in little-endian.
    const ED25519_ORDER_L_LE: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];

    fn add_le_32(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
        let mut out = [0_u8; 32];
        let mut carry: u16 = 0;
        for i in 0..32 {
            let sum = u16::from(a[i]) + u16::from(b[i]) + carry;
            out[i] = (sum & 0xff) as u8;
            carry = sum >> 8;
        }
        out
    }

    #[test]
    fn rejects_invalid_hex_and_bad_key_or_signature_lengths() {
        let kp = SigningKeyPair::generate();
        let valid_sig = kp.sign_hex(b"hello");

        assert!(matches!(
            verify_ed25519_hex("not-valid-hex!!", b"hello", &valid_sig),
            Err(SignatureError::InvalidHex(_))
        ));
        assert!(matches!(
            verify_ed25519_hex(&kp.public_key_hex(), b"hello", "zz"),
            Err(SignatureError::InvalidHex(_))
        ));
        assert!(matches!(
            verify_ed25519_hex("deadbeef", b"hello", &valid_sig),
            Err(SignatureError::InvalidKeyLength(4))
        ));
        assert!(matches!(
            verify_ed25519_hex(&kp.public_key_hex(), b"hello", "deadbeef"),
            Err(SignatureError::InvalidSigLength(4))
        ));
    }

    #[test]
    fn rejects_small_order_identity_public_key_forgery() {
        // Compressed Ed25519 identity point (order 1): y = 1, x = 0.
        // Non-strict `verify` accepts (R = identity, S = 0) under pk = identity for ANY message.
        let mut identity_point = [0_u8; 32];
        identity_point[0] = 1;
        let pk_hex = hex::encode(identity_point);

        let mut forged_sig = [0_u8; 64];
        forged_sig[..32].copy_from_slice(&identity_point);
        let sig_hex = hex::encode(forged_sig);

        assert!(matches!(
            verify_ed25519_hex(&pk_hex, b"arbitrary-malicious-manifest", &sig_hex),
            Err(SignatureError::VerificationFailed)
        ));
    }

    #[test]
    fn rejects_malleable_non_canonical_s_plus_l_signature() -> Result<(), Box<dyn std::error::Error>>
    {
        let kp = SigningKeyPair::generate();
        let msg = b"penta-plugin-registry-manifest";
        let sig_hex = kp.sign_hex(msg);
        verify_ed25519_hex(&kp.public_key_hex(), msg, &sig_hex)?;

        // Construct malleable signature (R, S + L) where S + L >= L
        let mut raw_sig = hex::decode(&sig_hex)?;
        let s_orig: [u8; 32] = raw_sig[32..64].try_into()?;
        let s_malleated = add_le_32(&s_orig, &ED25519_ORDER_L_LE);
        raw_sig[32..64].copy_from_slice(&s_malleated);
        let malleated_hex = hex::encode(raw_sig);

        assert!(matches!(
            verify_ed25519_hex(&kp.public_key_hex(), msg, &malleated_hex),
            Err(SignatureError::VerificationFailed)
        ));
        Ok(())
    }

    #[test]
    fn domain_payload_signing_rejects_cross_domain_bit_tamper_and_malleability()
    -> Result<(), Box<dyn std::error::Error>> {
        let kp = SigningKeyPair::generate();
        let other = SigningKeyPair::generate();
        let domain = "penta-archive-receipt-v1";
        let payload = b"canonical-receipt-bytes-0123456789abcdef";

        let sig_hex = sign_domain_payload(kp.signing_key(), domain, payload);
        verify_domain_payload_strict(&kp.verifying_key(), domain, payload, &sig_hex)?;

        // Cross-domain confusion rejected
        assert!(matches!(
            verify_domain_payload_strict(
                &kp.verifying_key(),
                "penta-engagement-scope-v1",
                payload,
                &sig_hex
            ),
            Err(SignatureError::VerificationFailed)
        ));

        // 1-bit payload tamper rejected
        let mut tampered_payload = payload.to_vec();
        tampered_payload[0] ^= 0x01;
        assert!(matches!(
            verify_domain_payload_strict(&kp.verifying_key(), domain, &tampered_payload, &sig_hex),
            Err(SignatureError::VerificationFailed)
        ));

        // 1-bit signature tamper rejected
        let mut raw_sig = hex::decode(&sig_hex)?;
        raw_sig[0] ^= 0x01;
        assert!(matches!(
            verify_domain_payload_strict(
                &kp.verifying_key(),
                domain,
                payload,
                &hex::encode(&raw_sig)
            ),
            Err(SignatureError::VerificationFailed)
        ));

        // Malleable S + L signature rejected
        let mut malleated_sig = hex::decode(&sig_hex)?;
        let s_orig: [u8; 32] = malleated_sig[32..64].try_into()?;
        let s_malleated = add_le_32(&s_orig, &ED25519_ORDER_L_LE);
        malleated_sig[32..64].copy_from_slice(&s_malleated);
        assert!(matches!(
            verify_domain_payload_strict(
                &kp.verifying_key(),
                domain,
                payload,
                &hex::encode(&malleated_sig)
            ),
            Err(SignatureError::VerificationFailed)
        ));

        // Wrong verifying key rejected
        assert!(matches!(
            verify_domain_payload_strict(&other.verifying_key(), domain, payload, &sig_hex),
            Err(SignatureError::VerificationFailed)
        ));

        // Empty or NUL-containing domain rejected
        assert!(matches!(
            verify_domain_payload_strict(&kp.verifying_key(), "", payload, &sig_hex),
            Err(SignatureError::InvalidDomain)
        ));
        assert!(matches!(
            verify_domain_payload_strict(&kp.verifying_key(), "bad\0domain", payload, &sig_hex),
            Err(SignatureError::InvalidDomain)
        ));
        Ok(())
    }

    #[test]
    fn engagement_scope_signing_builds_exact_policy_and_enforces_time_window_and_integrity()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::scope::{ActionRisk, PolicyDecision};

        let kp = SigningKeyPair::generate();
        let spec = EngagementScopeSpec {
            engagement_id: "ENG-2026-042".to_string(),
            issuer: "secops-authority@acme.example".to_string(),
            not_before_ms: 1_700_000_000_000,
            not_after_ms: 1_700_086_400_000,
            allow_hosts: vec!["*.target.example".to_string(), "127.0.0.1:8443".to_string()],
            deny_hosts: vec!["prod-db.target.example".to_string()],
            allow_loopback_lab: true,
            passive_only_lock: true,
        };

        let signed = sign_engagement_scope(spec.clone(), "auth-key-2026-q4", kp.signing_key())?;

        // Valid window builds the exact ScopePolicy (including passive_only_lock)
        let policy =
            verify_engagement_scope_strict(&signed, &kp.verifying_key(), 1_700_010_000_000)?;
        assert_eq!(
            policy.allow_hosts(),
            &["*.target.example", "127.0.0.1:8443"]
        );
        assert_eq!(policy.deny_hosts(), &["prod-db.target.example"]);
        assert!(policy.allow_loopback_lab());
        assert!(policy.passive_only_lock());
        assert_eq!(
            policy.evaluate_host("app.target.example", ActionRisk::Passive),
            PolicyDecision::Allow
        );
        assert!(matches!(
            policy.evaluate_host("app.target.example", ActionRisk::Active),
            PolicyDecision::Deny { .. }
        ));
        assert!(matches!(
            policy.evaluate_host("prod-db.target.example", ActionRisk::Passive),
            PolicyDecision::Deny { .. }
        ));

        // Exact inclusive boundary timestamps succeed
        verify_engagement_scope_strict(&signed, &kp.verifying_key(), spec.not_before_ms)?;
        verify_engagement_scope_strict(&signed, &kp.verifying_key(), spec.not_after_ms)?;

        // Not-yet-active window rejected (`now_ms < not_before_ms`)
        assert!(matches!(
            verify_engagement_scope_strict(&signed, &kp.verifying_key(), spec.not_before_ms - 1),
            Err(SignatureError::ScopeNotYetActive {
                now_ms,
                not_before_ms,
            }) if now_ms == spec.not_before_ms - 1 && not_before_ms == spec.not_before_ms
        ));

        // Expired window rejected (`now_ms > not_after_ms`)
        assert!(matches!(
            verify_engagement_scope_strict(&signed, &kp.verifying_key(), spec.not_after_ms + 1),
            Err(SignatureError::ScopeExpired {
                now_ms,
                not_after_ms,
            }) if now_ms == spec.not_after_ms + 1 && not_after_ms == spec.not_after_ms
        ));

        // Tampering allow_hosts, passive_only_lock, or key_id fails strict verification
        let mut tampered_hosts = signed.clone();
        tampered_hosts
            .spec
            .allow_hosts
            .push("unauthorized.example".to_string());
        assert!(matches!(
            verify_engagement_scope_strict(&tampered_hosts, &kp.verifying_key(), 1_700_010_000_000),
            Err(SignatureError::VerificationFailed)
        ));

        let mut tampered_lock = signed.clone();
        tampered_lock.spec.passive_only_lock = false;
        assert!(matches!(
            verify_engagement_scope_strict(&tampered_lock, &kp.verifying_key(), 1_700_010_000_000),
            Err(SignatureError::VerificationFailed)
        ));

        let mut tampered_key_id = signed.clone();
        tampered_key_id.key_id = "other-key".to_string();
        assert!(matches!(
            verify_engagement_scope_strict(
                &tampered_key_id,
                &kp.verifying_key(),
                1_700_010_000_000
            ),
            Err(SignatureError::VerificationFailed)
        ));

        // Reversed validity window rejected before signing AND during verification
        let mut reversed = spec.clone();
        reversed.not_before_ms = 2_000;
        reversed.not_after_ms = 1_000;
        assert!(matches!(
            sign_engagement_scope(reversed.clone(), "auth-key-2026-q4", kp.signing_key()),
            Err(SignatureError::InvalidScopeSpec(_))
        ));

        let manually_signed_reversed = SignedEngagementScope {
            signature_hex: sign_domain_payload(
                kp.signing_key(),
                ENGAGEMENT_SCOPE_DOMAIN,
                &canonical_engagement_scope_bytes(&reversed, "auth-key-2026-q4"),
            ),
            key_id: "auth-key-2026-q4".to_string(),
            spec: reversed,
        };
        assert!(matches!(
            verify_engagement_scope_strict(&manually_signed_reversed, &kp.verifying_key(), 1_500),
            Err(SignatureError::InvalidScopeSpec(_))
        ));

        // Empty engagement_id, issuer, or key_id rejected before signing
        let mut empty_id = spec.clone();
        empty_id.engagement_id = "   ".to_string();
        assert!(matches!(
            sign_engagement_scope(empty_id, "auth-key-2026-q4", kp.signing_key()),
            Err(SignatureError::InvalidScopeSpec(_))
        ));

        let mut empty_issuer = spec.clone();
        empty_issuer.issuer = String::new();
        assert!(matches!(
            sign_engagement_scope(empty_issuer, "auth-key-2026-q4", kp.signing_key()),
            Err(SignatureError::InvalidScopeSpec(_))
        ));

        assert!(matches!(
            sign_engagement_scope(spec, "", kp.signing_key()),
            Err(SignatureError::InvalidScopeSpec(_))
        ));
        Ok(())
    }

    #[test]
    fn a_malformed_seed_is_not_echoed_by_its_error() {
        for seed in [format!("{}Z", "1".repeat(63)), "Z".repeat(3)] {
            let Err(e) = SigningKeyPair::from_seed_hex(&seed) else {
                panic!("a malformed seed was accepted");
            };
            let words = e.to_string();
            assert!(!words.contains('Z') && !words.contains("63"), "{words}");
        }
    }
}
