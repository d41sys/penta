//! Ed25519 signing and strict verification, for plugin signatures, archive receipts and signed
//! scopes ([`crate::signed_scope`]).

use std::sync::atomic::{Ordering, compiler_fence};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use thiserror::Error;

/// Protocol prefix for domain-separated Ed25519 payloads.
const DOMAIN_PAYLOAD_PREFIX: &[u8] = b"penta-ed25519-domain-v1\0";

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
    pub fn signing_key(&self) -> &SigningKey {
        &self.signing
    }

    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }
}

/// The public key written as 64 hex characters.
pub fn public_key_from_hex(public_key_hex: &str) -> Result<VerifyingKey, SignatureError> {
    let bytes = hex::decode(public_key_hex.trim())?;
    let bytes: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| SignatureError::InvalidKeyLength(bytes.len()))?;
    VerifyingKey::from_bytes(&bytes).map_err(|e| SignatureError::InvalidKey(e.to_string()))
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

pub(crate) fn push_len_prefixed_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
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
        let key = SigningKeyPair::generate().verifying_key();
        assert!(matches!(
            public_key_from_hex("not-valid-hex!!"),
            Err(SignatureError::InvalidHex(_))
        ));
        assert!(matches!(
            public_key_from_hex("deadbeef"),
            Err(SignatureError::InvalidKeyLength(4))
        ));
        assert!(matches!(
            verify_domain_payload_strict(&key, "d", b"hello", "zz"),
            Err(SignatureError::InvalidHex(_))
        ));
        assert!(matches!(
            verify_domain_payload_strict(&key, "d", b"hello", "deadbeef"),
            Err(SignatureError::InvalidSigLength(4))
        ));
    }

    #[test]
    fn rejects_small_order_identity_public_key_forgery() {
        // Compressed Ed25519 identity point (order 1): y = 1, x = 0.
        // Non-strict `verify` accepts (R = identity, S = 0) under pk = identity for ANY message.
        let mut identity_point = [0_u8; 32];
        identity_point[0] = 1;
        let key = public_key_from_hex(&hex::encode(identity_point)).unwrap();

        let mut forged_sig = [0_u8; 64];
        forged_sig[..32].copy_from_slice(&identity_point);
        let sig_hex = hex::encode(forged_sig);

        assert!(matches!(
            verify_domain_payload_strict(&key, "d", b"arbitrary-malicious-manifest", &sig_hex),
            Err(SignatureError::VerificationFailed)
        ));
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
