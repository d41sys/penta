//! Ed25519 cryptographic signing and verification for plugin registries and release artifacts.

use std::sync::atomic::{Ordering, compiler_fence};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use thiserror::Error;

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

    #[must_use]
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.signing.verifying_key().to_bytes())
    }

    #[must_use]
    pub fn sign_hex(&self, message: &[u8]) -> String {
        let sig = self.signing.sign(message);
        hex::encode(sig.to_bytes())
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

    let sig_bytes = hex::decode(signature_hex.trim())?;
    let sig_arr: [u8; 64] = sig_bytes
        .as_slice()
        .try_into()
        .map_err(|_| SignatureError::InvalidSigLength(sig_bytes.len()))?;
    let sig = Signature::from_bytes(&sig_arr);

    verifying_key
        .verify_strict(message, &sig)
        .map_err(|_| SignatureError::VerificationFailed)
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
}
