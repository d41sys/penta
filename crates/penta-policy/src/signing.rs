//! Ed25519 cryptographic signing and verification for plugin registries and release artifacts.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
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
        let mut seed = [0_u8; 32];
        rand::rng().fill_bytes(&mut seed);
        Self {
            signing: SigningKey::from_bytes(&seed),
        }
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

/// Verify an Ed25519 hex signature against a 32-byte hex public key and raw message bytes.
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
        .verify(message, &sig)
        .map_err(|_| SignatureError::VerificationFailed)
}
