//! Local Rust Key Management Service (KMS) — Infisical KMS parity in zero-dependency pure Rust.
//!
//! Provides versioned Key Encryption Keys (KEKs), AES-256-GCM envelope encryption (fresh per-payload
//! Data Encryption Key wrapped by KEK), key rotation, and Ed25519 digital signing/verification
//! without ever exposing raw master key bytes to callers or logs.

use std::collections::BTreeMap;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::audit::{AuditDecision, ProtectionAuditLog, now_ms};

#[derive(Debug, Error)]
pub enum KmsError {
    #[error("KMS key ID must not be empty")]
    InvalidKeyId,
    #[error("KMS key '{0}' not found")]
    KeyNotFound(String),
    #[error("KMS key '{0}' already exists; use explicit rotation instead")]
    KeyAlreadyExists(String),
    #[error("KMS key '{0}' version {1} not found")]
    KeyVersionNotFound(String, u32),
    #[error("KMS key '{0}' version counter exhausted")]
    VersionExhausted(String),
    #[error("KMS key '{0}' is disabled")]
    KeyDisabled(String),
    #[error("envelope crypto failure")]
    CryptoFailed,
    #[error("base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("signature verification failed")]
    SignatureInvalid,
    #[error("persistence store error: {0}")]
    Store(String),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

fn build_wrap_aad(key_id: &str, key_version: u32, aad_context: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(38 + key_id.len() + aad_context.len());
    aad.extend_from_slice(b"penta.kms.wrap.v2\0");
    aad.extend_from_slice(&(key_id.len() as u64).to_be_bytes());
    aad.extend_from_slice(key_id.as_bytes());
    aad.extend_from_slice(&key_version.to_be_bytes());
    aad.extend_from_slice(&(aad_context.len() as u64).to_be_bytes());
    aad.extend_from_slice(aad_context.as_bytes());
    aad
}

fn build_store_aad(key_kind: &str, key_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(34 + key_kind.len() + key_id.len());
    aad.extend_from_slice(b"penta.kms.store.v2\0");
    aad.extend_from_slice(&(key_kind.len() as u64).to_be_bytes());
    aad.extend_from_slice(key_kind.as_bytes());
    aad.extend_from_slice(&(key_id.len() as u64).to_be_bytes());
    aad.extend_from_slice(key_id.as_bytes());
    aad
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SealedKmsPayload {
    nonce_b64: String,
    ciphertext_b64: String,
}

#[derive(Serialize, Deserialize)]
struct PlainSymmetricKeyMaterial {
    versions_b64: BTreeMap<u32, String>,
    active_version: u32,
    enabled: bool,
    created_at_ms: u64,
}

#[derive(Serialize, Deserialize)]
struct PlainEd25519KeyMaterial {
    seed_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KmsKeyMetadata {
    pub key_id: String,
    pub active_version: u32,
    pub version_count: usize,
    pub enabled: bool,
    pub created_at_ms: u64,
}

/// Envelope-encrypted payload (fresh random DEK encrypts data; KEK wraps DEK with versioned AAD).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvelopeCiphertext {
    pub key_id: String,
    pub key_version: u32,
    pub wrapped_dek_b64: String,
    pub wrap_nonce_b64: String,
    pub data_ciphertext_b64: String,
    pub data_nonce_b64: String,
}

#[derive(Clone)]
struct KeyMaterial {
    versions: BTreeMap<u32, Zeroizing<[u8; 32]>>,
    active_version: u32,
    enabled: bool,
    created_at_ms: u64,
}

/// Local-first pure-Rust KMS managing symmetric envelope keys and Ed25519 signing keys.
#[derive(Default)]
pub struct LocalKms {
    symmetric_keys: BTreeMap<String, KeyMaterial>,
    signing_keys: BTreeMap<String, SigningKey>,
    audit: ProtectionAuditLog,
}

impl std::fmt::Debug for LocalKms {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalKms")
            .field("symmetric_key_count", &self.symmetric_keys.len())
            .field("signing_key_count", &self.signing_keys.len())
            .finish_non_exhaustive()
    }
}

impl LocalKms {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn audit_log(&self) -> &ProtectionAuditLog {
        &self.audit
    }

    /// Create (or rotate if already present and enabled) a named 256-bit AES-GCM Key Encryption Key (KEK).
    /// Fails closed if the key is currently disabled (call [`Self::enable_key`] explicitly first)
    /// or if the version counter would overflow `u32::MAX`.
    pub fn create_or_rotate_key(&mut self, key_id: &str) -> Result<KmsKeyMetadata, KmsError> {
        if key_id.trim().is_empty() {
            return Err(KmsError::InvalidKeyId);
        }
        if let Some(existing) = self.symmetric_keys.get(key_id) {
            if !existing.enabled {
                return Err(KmsError::KeyDisabled(key_id.to_string()));
            }
            if existing.active_version.checked_add(1).is_none() {
                return Err(KmsError::VersionExhausted(key_id.to_string()));
            }
        }

        let mut raw = Zeroizing::new([0_u8; 32]);
        rand::rng().fill_bytes(raw.as_mut());
        let ts = now_ms();
        let entry = self
            .symmetric_keys
            .entry(key_id.to_string())
            .or_insert_with(|| KeyMaterial {
                versions: BTreeMap::new(),
                active_version: 0,
                enabled: true,
                created_at_ms: ts,
            });
        let next_ver = entry
            .active_version
            .checked_add(1)
            .ok_or_else(|| KmsError::VersionExhausted(key_id.to_string()))?;
        entry.versions.insert(next_ver, raw);
        entry.active_version = next_ver;

        self.audit.record(
            "kms",
            "rotate_key",
            key_id,
            AuditDecision::Rotated,
            format!("Activated KEK version v{next_ver}"),
        );

        Ok(KmsKeyMetadata {
            key_id: key_id.to_string(),
            active_version: next_ver,
            version_count: entry.versions.len(),
            enabled: entry.enabled,
            created_at_ms: entry.created_at_ms,
        })
    }

    /// Disable a key so new encryptions/decryptions/rotations fail closed.
    pub fn disable_key(&mut self, key_id: &str) -> Result<(), KmsError> {
        let entry = self
            .symmetric_keys
            .get_mut(key_id)
            .ok_or_else(|| KmsError::KeyNotFound(key_id.to_string()))?;
        entry.enabled = false;
        self.audit.record(
            "kms",
            "disable_key",
            key_id,
            AuditDecision::Revoked,
            "Disabled KEK",
        );
        Ok(())
    }

    /// Explicitly re-enable a previously disabled KEK.
    pub fn enable_key(&mut self, key_id: &str) -> Result<(), KmsError> {
        let entry = self
            .symmetric_keys
            .get_mut(key_id)
            .ok_or_else(|| KmsError::KeyNotFound(key_id.to_string()))?;
        entry.enabled = true;
        self.audit.record(
            "kms",
            "enable_key",
            key_id,
            AuditDecision::Allowed,
            "Enabled KEK",
        );
        Ok(())
    }

    /// Envelope-encrypt `plaintext` using a freshly generated 256-bit DEK wrapped by `key_id`.
    pub fn envelope_encrypt(
        &self,
        key_id: &str,
        aad_context: &str,
        plaintext: &[u8],
    ) -> Result<EnvelopeCiphertext, KmsError> {
        let km = self
            .symmetric_keys
            .get(key_id)
            .ok_or_else(|| KmsError::KeyNotFound(key_id.to_string()))?;
        if !km.enabled {
            return Err(KmsError::KeyDisabled(key_id.to_string()));
        }
        let kek = km
            .versions
            .get(&km.active_version)
            .ok_or_else(|| KmsError::KeyVersionNotFound(key_id.to_string(), km.active_version))?;

        let mut dek = Zeroizing::new([0_u8; 32]);
        rand::rng().fill_bytes(dek.as_mut());

        // 1. Encrypt payload with fresh DEK
        let mut data_nonce_bytes = [0_u8; 12];
        rand::rng().fill_bytes(&mut data_nonce_bytes);
        let data_cipher = Aes256Gcm::new((&*dek).into());
        let data_ct = data_cipher
            .encrypt(
                Nonce::from_slice(&data_nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: aad_context.as_bytes(),
                },
            )
            .map_err(|_| KmsError::CryptoFailed)?;

        // 2. Wrap DEK with KEK bound to length-prefixed (key_id, version, aad_context)
        let mut wrap_nonce_bytes = [0_u8; 12];
        rand::rng().fill_bytes(&mut wrap_nonce_bytes);
        let wrap_aad = build_wrap_aad(key_id, km.active_version, aad_context);
        let kek_cipher = Aes256Gcm::new((&**kek).into());
        let wrapped_dek = kek_cipher
            .encrypt(
                Nonce::from_slice(&wrap_nonce_bytes),
                Payload {
                    msg: dek.as_slice(),
                    aad: &wrap_aad,
                },
            )
            .map_err(|_| KmsError::CryptoFailed)?;

        self.audit.record(
            "kms",
            "envelope_encrypt",
            key_id,
            AuditDecision::Allowed,
            format!(
                "Envelope-encrypted {} bytes with v{}",
                plaintext.len(),
                km.active_version
            ),
        );

        Ok(EnvelopeCiphertext {
            key_id: key_id.to_string(),
            key_version: km.active_version,
            wrapped_dek_b64: STANDARD.encode(wrapped_dek),
            wrap_nonce_b64: STANDARD.encode(wrap_nonce_bytes),
            data_ciphertext_b64: STANDARD.encode(data_ct),
            data_nonce_b64: STANDARD.encode(data_nonce_bytes),
        })
    }

    fn unwrap_dek(
        &self,
        envelope: &EnvelopeCiphertext,
        aad_context: &str,
    ) -> Result<Zeroizing<[u8; 32]>, KmsError> {
        let km = self
            .symmetric_keys
            .get(&envelope.key_id)
            .ok_or_else(|| KmsError::KeyNotFound(envelope.key_id.clone()))?;
        if !km.enabled {
            return Err(KmsError::KeyDisabled(envelope.key_id.clone()));
        }
        let kek = km.versions.get(&envelope.key_version).ok_or_else(|| {
            KmsError::KeyVersionNotFound(envelope.key_id.clone(), envelope.key_version)
        })?;

        let wrapped_dek = STANDARD.decode(&envelope.wrapped_dek_b64)?;
        let wrap_nonce = STANDARD.decode(&envelope.wrap_nonce_b64)?;
        if wrap_nonce.len() != 12 {
            return Err(KmsError::CryptoFailed);
        }

        let wrap_aad = build_wrap_aad(&envelope.key_id, envelope.key_version, aad_context);
        let kek_cipher = Aes256Gcm::new((&**kek).into());
        let dek_vec = Zeroizing::new(
            kek_cipher
                .decrypt(
                    Nonce::from_slice(&wrap_nonce),
                    Payload {
                        msg: &wrapped_dek,
                        aad: &wrap_aad,
                    },
                )
                .map_err(|_| KmsError::CryptoFailed)?,
        );
        if dek_vec.len() != 32 {
            return Err(KmsError::CryptoFailed);
        }
        let mut dek = Zeroizing::new([0_u8; 32]);
        dek.copy_from_slice(dek_vec.as_slice());
        Ok(dek)
    }

    /// Envelope-decrypt ciphertext using the exact historical KEK version recorded in the envelope.
    pub fn envelope_decrypt(
        &self,
        envelope: &EnvelopeCiphertext,
        aad_context: &str,
    ) -> Result<Zeroizing<Vec<u8>>, KmsError> {
        let dek = self.unwrap_dek(envelope, aad_context)?;
        let data_ct = STANDARD.decode(&envelope.data_ciphertext_b64)?;
        let data_nonce = STANDARD.decode(&envelope.data_nonce_b64)?;
        if data_nonce.len() != 12 {
            return Err(KmsError::CryptoFailed);
        }

        let data_cipher = Aes256Gcm::new((&*dek).into());
        let plain = data_cipher
            .decrypt(
                Nonce::from_slice(&data_nonce),
                Payload {
                    msg: &data_ct,
                    aad: aad_context.as_bytes(),
                },
            )
            .map_err(|_| KmsError::CryptoFailed)?;

        Ok(Zeroizing::new(plain))
    }

    /// Re-wrap an existing envelope's DEK under the key's current active KEK version without
    /// re-encrypting the underlying payload ciphertext.
    pub fn rewrap_envelope(
        &self,
        envelope: &EnvelopeCiphertext,
        aad_context: &str,
    ) -> Result<EnvelopeCiphertext, KmsError> {
        let dek = self.unwrap_dek(envelope, aad_context)?;
        let km = self
            .symmetric_keys
            .get(&envelope.key_id)
            .ok_or_else(|| KmsError::KeyNotFound(envelope.key_id.clone()))?;
        let active_kek = km.versions.get(&km.active_version).ok_or_else(|| {
            KmsError::KeyVersionNotFound(envelope.key_id.clone(), km.active_version)
        })?;

        let mut new_wrap_nonce = [0_u8; 12];
        rand::rng().fill_bytes(&mut new_wrap_nonce);
        let new_wrap_aad = build_wrap_aad(&envelope.key_id, km.active_version, aad_context);
        let kek_cipher = Aes256Gcm::new((&**active_kek).into());
        let wrapped_dek = kek_cipher
            .encrypt(
                Nonce::from_slice(&new_wrap_nonce),
                Payload {
                    msg: dek.as_slice(),
                    aad: &new_wrap_aad,
                },
            )
            .map_err(|_| KmsError::CryptoFailed)?;

        self.audit.record(
            "kms",
            "rewrap_envelope",
            &envelope.key_id,
            AuditDecision::Rotated,
            format!(
                "Rewrapped envelope DEK from v{} to v{}",
                envelope.key_version, km.active_version
            ),
        );

        Ok(EnvelopeCiphertext {
            key_id: envelope.key_id.clone(),
            key_version: km.active_version,
            wrapped_dek_b64: STANDARD.encode(wrapped_dek),
            wrap_nonce_b64: STANDARD.encode(new_wrap_nonce),
            data_ciphertext_b64: envelope.data_ciphertext_b64.clone(),
            data_nonce_b64: envelope.data_nonce_b64.clone(),
        })
    }

    /// Create a new Ed25519 asymmetric signing key and return its lowercase hex public key.
    /// Rejects duplicate key IDs to prevent silent key overwrite (use [`Self::rotate_signing_key`]).
    pub fn create_signing_key(&mut self, key_id: &str) -> Result<String, KmsError> {
        if key_id.trim().is_empty() {
            return Err(KmsError::InvalidKeyId);
        }
        if self.signing_keys.contains_key(key_id) {
            return Err(KmsError::KeyAlreadyExists(key_id.to_string()));
        }
        let mut seed = Zeroizing::new([0_u8; 32]);
        rand::rng().fill_bytes(seed.as_mut());
        let sk = SigningKey::from_bytes(&seed);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        self.signing_keys.insert(key_id.to_string(), sk);
        self.audit.record(
            "kms",
            "create_signing_key",
            key_id,
            AuditDecision::Allowed,
            "Generated Ed25519 signing key",
        );
        Ok(pk_hex)
    }

    /// Explicitly rotate an existing Ed25519 signing key and return its new lowercase hex public key.
    pub fn rotate_signing_key(&mut self, key_id: &str) -> Result<String, KmsError> {
        if !self.signing_keys.contains_key(key_id) {
            return Err(KmsError::KeyNotFound(key_id.to_string()));
        }
        let mut seed = Zeroizing::new([0_u8; 32]);
        rand::rng().fill_bytes(seed.as_mut());
        let sk = SigningKey::from_bytes(&seed);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        self.signing_keys.insert(key_id.to_string(), sk);
        self.audit.record(
            "kms",
            "rotate_signing_key",
            key_id,
            AuditDecision::Rotated,
            "Rotated Ed25519 signing key",
        );
        Ok(pk_hex)
    }

    /// Sign arbitrary bytes (e.g., report/plugin/SBOM attestation) with a named Ed25519 KMS key.
    pub fn sign_ed25519(&self, key_id: &str, message: &[u8]) -> Result<String, KmsError> {
        let sk = self
            .signing_keys
            .get(key_id)
            .ok_or_else(|| KmsError::KeyNotFound(key_id.to_string()))?;
        let sig = sk.sign(message);
        self.audit.record(
            "kms",
            "sign_ed25519",
            key_id,
            AuditDecision::Allowed,
            format!("Signed {} bytes with Ed25519 key", message.len()),
        );
        Ok(hex::encode(sig.to_bytes()))
    }

    /// Verify an Ed25519 hex signature against a hex public key.
    pub fn verify_ed25519(
        public_key_hex: &str,
        message: &[u8],
        signature_hex: &str,
    ) -> Result<(), KmsError> {
        let pk_bytes = hex::decode(public_key_hex).map_err(|_| KmsError::SignatureInvalid)?;
        let sig_bytes = hex::decode(signature_hex).map_err(|_| KmsError::SignatureInvalid)?;
        let pk_arr: [u8; 32] = pk_bytes
            .as_slice()
            .try_into()
            .map_err(|_| KmsError::SignatureInvalid)?;
        let sig_arr: [u8; 64] = sig_bytes
            .as_slice()
            .try_into()
            .map_err(|_| KmsError::SignatureInvalid)?;
        let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|_| KmsError::SignatureInvalid)?;
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify(message, &sig)
            .map_err(|_| KmsError::SignatureInvalid)
    }

    /// Persist all symmetric KEK versions and Ed25519 signing keys into `WorkspaceStore`
    /// (`kms_keys` table), AES-256-GCM encrypted under `master_key` with per-key AAD.
    pub fn save_to_store(
        &self,
        master_key: &[u8; 32],
        store: &penta_core::WorkspaceStore,
    ) -> Result<usize, KmsError> {
        let ts = i64::try_from(now_ms()).unwrap_or(0);
        let cipher = Aes256Gcm::new(master_key.into());
        let mut count = 0usize;

        for (key_id, km) in &self.symmetric_keys {
            let versions_b64: BTreeMap<u32, String> = km
                .versions
                .iter()
                .map(|(&ver, bytes)| (ver, STANDARD.encode(bytes.as_slice())))
                .collect();
            let plain = Zeroizing::new(serde_json::to_vec(&PlainSymmetricKeyMaterial {
                versions_b64,
                active_version: km.active_version,
                enabled: km.enabled,
                created_at_ms: km.created_at_ms,
            })?);
            let mut nonce_bytes = [0_u8; 12];
            rand::rng().fill_bytes(&mut nonce_bytes);
            let aad = build_store_aad("symmetric_kek", key_id);
            let ct = cipher
                .encrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: plain.as_slice(),
                        aad: &aad,
                    },
                )
                .map_err(|_| KmsError::CryptoFailed)?;
            let sealed_json = serde_json::to_string(&SealedKmsPayload {
                nonce_b64: STANDARD.encode(nonce_bytes),
                ciphertext_b64: STANDARD.encode(ct),
            })?;
            store
                .upsert_kms_key_row(&penta_core::KmsKeyRow {
                    key_id: key_id.clone(),
                    key_kind: "symmetric_kek".to_string(),
                    active_version: km.active_version,
                    enabled: km.enabled,
                    sealed_material_json: sealed_json,
                    updated_at_ms: ts,
                })
                .map_err(|e| KmsError::Store(e.to_string()))?;
            count += 1;
        }

        for (key_id, sk) in &self.signing_keys {
            let seed = Zeroizing::new(sk.to_bytes());
            let plain = Zeroizing::new(serde_json::to_vec(&PlainEd25519KeyMaterial {
                seed_b64: STANDARD.encode(seed.as_slice()),
            })?);
            let mut nonce_bytes = [0_u8; 12];
            rand::rng().fill_bytes(&mut nonce_bytes);
            let aad = build_store_aad("ed25519_signing", key_id);
            let ct = cipher
                .encrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: plain.as_slice(),
                        aad: &aad,
                    },
                )
                .map_err(|_| KmsError::CryptoFailed)?;
            let sealed_json = serde_json::to_string(&SealedKmsPayload {
                nonce_b64: STANDARD.encode(nonce_bytes),
                ciphertext_b64: STANDARD.encode(ct),
            })?;
            store
                .upsert_kms_key_row(&penta_core::KmsKeyRow {
                    key_id: key_id.clone(),
                    key_kind: "ed25519_signing".to_string(),
                    active_version: 1,
                    enabled: true,
                    sealed_material_json: sealed_json,
                    updated_at_ms: ts,
                })
                .map_err(|e| KmsError::Store(e.to_string()))?;
            count += 1;
        }

        Ok(count)
    }

    /// Restore encrypted KMS keys from `WorkspaceStore` (`kms_keys` table).
    /// Fails closed on wrong `master_key` or AAD/ciphertext tampering.
    pub fn load_from_store(
        master_key: &[u8; 32],
        store: &penta_core::WorkspaceStore,
    ) -> Result<Self, KmsError> {
        let rows = store
            .list_kms_key_rows()
            .map_err(|e| KmsError::Store(e.to_string()))?;
        let cipher = Aes256Gcm::new(master_key.into());
        let mut kms = Self::new();

        for row in rows {
            let sealed: SealedKmsPayload = serde_json::from_str(&row.sealed_material_json)?;
            let nonce = STANDARD.decode(&sealed.nonce_b64)?;
            let ct = STANDARD.decode(&sealed.ciphertext_b64)?;
            if nonce.len() != 12 {
                return Err(KmsError::CryptoFailed);
            }
            match row.key_kind.as_str() {
                "symmetric_kek" => {
                    let aad = build_store_aad("symmetric_kek", &row.key_id);
                    let plain = Zeroizing::new(
                        cipher
                            .decrypt(
                                Nonce::from_slice(&nonce),
                                Payload {
                                    msg: &ct,
                                    aad: &aad,
                                },
                            )
                            .map_err(|_| KmsError::CryptoFailed)?,
                    );
                    let parsed: PlainSymmetricKeyMaterial = serde_json::from_slice(&plain)?;
                    let mut versions = BTreeMap::new();
                    for (ver, b64) in parsed.versions_b64 {
                        let raw = Zeroizing::new(STANDARD.decode(b64)?);
                        if raw.len() != 32 {
                            return Err(KmsError::CryptoFailed);
                        }
                        let mut arr = Zeroizing::new([0_u8; 32]);
                        arr.copy_from_slice(raw.as_slice());
                        versions.insert(ver, arr);
                    }
                    kms.symmetric_keys.insert(
                        row.key_id,
                        KeyMaterial {
                            versions,
                            active_version: parsed.active_version,
                            enabled: parsed.enabled,
                            created_at_ms: parsed.created_at_ms,
                        },
                    );
                }
                "ed25519_signing" => {
                    let aad = build_store_aad("ed25519_signing", &row.key_id);
                    let plain = Zeroizing::new(
                        cipher
                            .decrypt(
                                Nonce::from_slice(&nonce),
                                Payload {
                                    msg: &ct,
                                    aad: &aad,
                                },
                            )
                            .map_err(|_| KmsError::CryptoFailed)?,
                    );
                    let parsed: PlainEd25519KeyMaterial = serde_json::from_slice(&plain)?;
                    let raw = Zeroizing::new(STANDARD.decode(parsed.seed_b64)?);
                    if raw.len() != 32 {
                        return Err(KmsError::CryptoFailed);
                    }
                    let mut seed = Zeroizing::new([0_u8; 32]);
                    seed.copy_from_slice(raw.as_slice());
                    kms.signing_keys
                        .insert(row.key_id, SigningKey::from_bytes(&seed));
                }
                _ => return Err(KmsError::CryptoFailed),
            }
        }

        Ok(kms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_encryption_survives_key_rotation_and_enforces_aad()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut kms = LocalKms::new();
        let m1 = kms.create_or_rotate_key("workspace-blobs")?;
        assert_eq!(m1.active_version, 1);

        let env = kms.envelope_encrypt("workspace-blobs", "blob:abc", b"sensitive-evidence")?;
        // Rotate to v2 -> historical v1 envelope must still decrypt cleanly!
        let m2 = kms.create_or_rotate_key("workspace-blobs")?;
        assert_eq!(m2.active_version, 2);

        let plain = kms.envelope_decrypt(&env, "blob:abc")?;
        assert_eq!(plain.as_slice(), b"sensitive-evidence");

        // Rewrap DEK under v2 without touching payload ciphertext
        let rewrapped = kms.rewrap_envelope(&env, "blob:abc")?;
        assert_eq!(rewrapped.key_version, 2);
        assert_eq!(rewrapped.data_ciphertext_b64, env.data_ciphertext_b64);
        assert_ne!(rewrapped.wrapped_dek_b64, env.wrapped_dek_b64);
        let plain_rewrapped = kms.envelope_decrypt(&rewrapped, "blob:abc")?;
        assert_eq!(plain_rewrapped.as_slice(), b"sensitive-evidence");

        // Wrong AAD context fails closed
        assert!(kms.envelope_decrypt(&env, "blob:wrong").is_err());

        // Ed25519 sign & verify + audit recording
        let pk = kms.create_signing_key("report-signer")?;
        let sig = kms.sign_ed25519("report-signer", b"penta-sarif-report")?;
        LocalKms::verify_ed25519(&pk, b"penta-sarif-report", &sig)?;
        assert!(LocalKms::verify_ed25519(&pk, b"tampered", &sig).is_err());
        assert!(
            kms.audit_log()
                .snapshot()
                .iter()
                .any(|e| e.action == "sign_ed25519" && e.resource == "report-signer")
        );
        assert!(kms.audit_log().verify_chain());

        // Persist encrypted KMS state to SQLite WAL and verify reload + wrong-key fail-closed
        let store = penta_core::WorkspaceStore::open_in_memory()?;
        let master = [0x77_u8; 32];
        assert_eq!(kms.save_to_store(&master, &store)?, 2);

        let restored = LocalKms::load_from_store(&master, &store)?;
        let plain2 = restored.envelope_decrypt(&env, "blob:abc")?;
        assert_eq!(plain2.as_slice(), b"sensitive-evidence");
        let sig2 = restored.sign_ed25519("report-signer", b"reloaded-doc")?;
        LocalKms::verify_ed25519(&pk, b"reloaded-doc", &sig2)?;

        assert!(LocalKms::load_from_store(&[0x99_u8; 32], &store).is_err());
        Ok(())
    }

    #[test]
    fn disabled_key_cannot_silently_reenable_and_signing_key_rejects_duplicate()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut kms = LocalKms::new();
        kms.create_or_rotate_key("kek-1")?;
        kms.disable_key("kek-1")?;

        // Rotating a disabled key must fail closed instead of silently re-enabling
        assert!(matches!(
            kms.create_or_rotate_key("kek-1"),
            Err(KmsError::KeyDisabled(_))
        ));
        assert!(matches!(
            kms.envelope_encrypt("kek-1", "ctx", b"data"),
            Err(KmsError::KeyDisabled(_))
        ));

        // Explicit enable_key restores rotation & encryption
        kms.enable_key("kek-1")?;
        let rotated = kms.create_or_rotate_key("kek-1")?;
        assert_eq!(rotated.active_version, 2);
        assert!(kms.envelope_encrypt("kek-1", "ctx", b"data").is_ok());

        // Version overflow fails closed via checked_add
        if let Some(km) = kms.symmetric_keys.get_mut("kek-1") {
            km.active_version = u32::MAX;
        }
        assert!(matches!(
            kms.create_or_rotate_key("kek-1"),
            Err(KmsError::VersionExhausted(_))
        ));

        // Duplicate create_signing_key rejected; explicit rotate_signing_key succeeds
        let pk1 = kms.create_signing_key("attest-key")?;
        assert!(matches!(
            kms.create_signing_key("attest-key"),
            Err(KmsError::KeyAlreadyExists(_))
        ));
        let pk2 = kms.rotate_signing_key("attest-key")?;
        assert_ne!(pk1, pk2);

        // Length-prefixed wrap AAD cannot collide across dot-delimited ".v" key IDs
        assert_ne!(
            build_wrap_aad("foo.v1", 2, "bar"),
            build_wrap_aad("foo", 1, "v2.bar")
        );
        assert_ne!(build_wrap_aad("a.b", 1, "c"), build_wrap_aad("a", 1, "b.c"));
        assert!(kms.audit_log().verify_chain());
        Ok(())
    }
}
