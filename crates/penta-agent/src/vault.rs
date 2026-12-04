//! Multi-role Credential Vault sealed with AES-256-GCM and per-row AAD (`credentials.<id>.<role>`).

use std::collections::BTreeMap;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("encryption failed")]
    EncryptFailed,
    #[error("decryption/AAD authentication failed")]
    DecryptFailed,
    #[error("invalid base64 payload: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("credential '{0}' not found")]
    NotFound(String),
}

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedCredential {
    pub id: String,
    pub role: AuthRole,
    pub header_name: String,
    pub ciphertext_b64: String,
    pub nonce_b64: String,
}

/// In-memory AES-256-GCM sealed credential bank bound to a 256-bit master key.
#[derive(Clone)]
pub struct CredentialVault {
    cipher: Aes256Gcm,
    entries: BTreeMap<AuthRole, SealedCredential>,
}

impl std::fmt::Debug for CredentialVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialVault")
            .field("roles", &self.entries.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl CredentialVault {
    #[must_use]
    pub fn from_key(key: &[u8; 32]) -> Self {
        Self {
            cipher: Aes256Gcm::new(key.into()),
            entries: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn generate_ephemeral() -> Self {
        let mut key = [0_u8; 32];
        rand::rng().fill_bytes(&mut key);
        Self::from_key(&key)
    }

    /// Seal a secret header value (e.g., `Bearer ...` or `session=...`) bound by AAD to `(id, role)`.
    pub fn store_role_secret(
        &mut self,
        id: impl Into<String>,
        role: AuthRole,
        header_name: impl Into<String>,
        secret_value: &str,
    ) -> Result<SealedCredential, VaultError> {
        let id = id.into();
        let header_name = header_name.into();
        let mut nonce_bytes = [0_u8; 12];
        rand::rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let aad = aad_for(&id, role);
        let ct = self
            .cipher
            .encrypt(
                nonce,
                Payload {
                    msg: secret_value.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| VaultError::EncryptFailed)?;

        let sealed = SealedCredential {
            id,
            role,
            header_name,
            ciphertext_b64: STANDARD.encode(ct),
            nonce_b64: STANDARD.encode(nonce_bytes),
        };
        self.entries.insert(role, sealed.clone());
        Ok(sealed)
    }

    /// Unseal a credential for `role`, verifying its per-row AAD matches `(id, role)`.
    pub fn unseal_record(&self, sealed: &SealedCredential) -> Result<String, VaultError> {
        let ct = STANDARD.decode(&sealed.ciphertext_b64)?;
        let nonce_bytes = STANDARD.decode(&sealed.nonce_b64)?;
        if nonce_bytes.len() != 12 {
            return Err(VaultError::DecryptFailed);
        }
        let nonce = Nonce::from_slice(&nonce_bytes);
        let aad = aad_for(&sealed.id, sealed.role);
        let plain = self
            .cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| VaultError::DecryptFailed)?;
        String::from_utf8(plain).map_err(|_| VaultError::DecryptFailed)
    }

    pub fn header_for_role(&self, role: AuthRole) -> Result<(String, String), VaultError> {
        let sealed = self
            .entries
            .get(&role)
            .ok_or_else(|| VaultError::NotFound(role.as_str().to_string()))?;
        let val = self.unseal_record(sealed)?;
        Ok((sealed.header_name.clone(), val))
    }
}

fn aad_for(id: &str, role: AuthRole) -> String {
    format!("credentials.{id}.{}", role.as_str())
}
