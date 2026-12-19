//! Multi-role Credential Vault sealed with AES-256-GCM and length-prefixed per-row AAD
//! binding `(id, role, header_name)` with `zeroize` memory hygiene.

use std::collections::BTreeMap;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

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
    #[error("invalid credential input: {0}")]
    InvalidInput(String),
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
        let mut key = Zeroizing::new([0_u8; 32]);
        rand::rng().fill_bytes(&mut *key);
        Self::from_key(&key)
    }

    /// Seal a secret header value (e.g., `Bearer ...` or `session=...`) bound by unambiguous
    /// length-prefixed AAD to `(id, role, header_name)`.
    pub fn store_role_secret(
        &mut self,
        id: impl Into<String>,
        role: AuthRole,
        header_name: impl Into<String>,
        secret_value: &str,
    ) -> Result<SealedCredential, VaultError> {
        let id = id.into();
        let header_name = header_name.into();
        validate_header_name(&header_name)?;
        validate_secret_value(secret_value)?;

        let mut nonce_bytes = [0_u8; 12];
        rand::rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let aad = aad_for(&id, role, &header_name);
        let ct = self
            .cipher
            .encrypt(
                nonce,
                Payload {
                    msg: secret_value.as_bytes(),
                    aad: &aad,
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

    /// Unseal a credential for `role`, verifying its length-prefixed AAD matches `(id, role, header_name)`.
    pub fn unseal_record(&self, sealed: &SealedCredential) -> Result<String, VaultError> {
        let ct = STANDARD.decode(&sealed.ciphertext_b64)?;
        let nonce_bytes = STANDARD.decode(&sealed.nonce_b64)?;
        if nonce_bytes.len() != 12 {
            return Err(VaultError::DecryptFailed);
        }
        let nonce = Nonce::from_slice(&nonce_bytes);
        let aad = aad_for(&sealed.id, sealed.role, &sealed.header_name);
        let plain = Zeroizing::new(
            self.cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: &ct,
                        aad: &aad,
                    },
                )
                .map_err(|_| VaultError::DecryptFailed)?,
        );
        std::str::from_utf8(&plain)
            .map(ToOwned::to_owned)
            .map_err(|_| VaultError::DecryptFailed)
    }

    /// Every stored secret as it can appear in plain text: the header value, the token of a
    /// `Scheme token` value, and each `;`-, `=`- or space-delimited component of at least 8
    /// characters (a cookie echoed in pieces). Encoded echoes (URL-encoded, base64) are out of
    /// scope. For scrubbing text that leaves the process.
    #[must_use]
    pub fn secret_values(&self) -> Vec<String> {
        let mut values = std::collections::BTreeSet::new();
        for sealed in self.entries.values() {
            let Ok(value) = self.unseal_record(sealed) else {
                continue;
            };
            for part in value.split([';', '=', ' ']) {
                let part = part.trim();
                if part.len() >= 8 {
                    values.insert(part.to_string());
                }
            }
            if value.len() >= 4 {
                values.insert(value);
            }
        }
        let mut values: Vec<String> = values.into_iter().collect();
        values.sort_by_key(|v| std::cmp::Reverse(v.len()));
        values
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

fn validate_header_name(name: &str) -> Result<(), VaultError> {
    if name.is_empty() {
        return Err(VaultError::InvalidInput(
            "header_name must not be empty".to_string(),
        ));
    }
    if !name.bytes().all(is_rfc9110_tchar) {
        return Err(VaultError::InvalidInput(
            "header_name must be a valid RFC 9110 token without whitespace or control characters"
                .to_string(),
        ));
    }
    Ok(())
}

fn validate_secret_value(value: &str) -> Result<(), VaultError> {
    if value.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
        return Err(VaultError::InvalidInput(
            "secret_value must not contain CR, LF, or NUL bytes".to_string(),
        ));
    }
    Ok(())
}

const fn is_rfc9110_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn aad_for(id: &str, role: AuthRole, header_name: &str) -> Vec<u8> {
    let fields = [
        id.as_bytes(),
        role.as_str().as_bytes(),
        header_name.as_bytes(),
    ];
    let mut aad = Vec::with_capacity(14 + fields.iter().map(|f| 8 + f.len()).sum::<usize>());
    aad.extend_from_slice(b"penta.vault.v2");
    for field in fields {
        let len = u64::try_from(field.len()).unwrap_or(u64::MAX);
        aad.extend_from_slice(&len.to_be_bytes());
        aad.extend_from_slice(field);
    }
    aad
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_name_and_id_swap_fail_aad_authentication() -> Result<(), Box<dyn std::error::Error>> {
        let mut vault = CredentialVault::generate_ephemeral();
        let mut sealed = vault.store_role_secret(
            "cred-hdr",
            AuthRole::UserA,
            "X-Custom-Token",
            "secret-value-123",
        )?;
        assert_eq!(vault.unseal_record(&sealed)?, "secret-value-123");

        let mut swapped_header = sealed.clone();
        swapped_header.header_name = "Authorization".to_string();
        assert!(matches!(
            vault.unseal_record(&swapped_header),
            Err(VaultError::DecryptFailed)
        ));

        sealed.id = "cred-other".to_string();
        assert!(matches!(
            vault.unseal_record(&sealed),
            Err(VaultError::DecryptFailed)
        ));
        Ok(())
    }

    #[test]
    fn length_prefixed_aad_prevents_delimiter_boundary_collisions() {
        let a = aad_for("a.user_a", AuthRole::UserA, "X-Test");
        let b = aad_for("a", AuthRole::UserA, "user_a.X-Test");
        assert_ne!(a, b);
    }

    #[test]
    fn store_role_secret_rejects_crlf_nul_and_invalid_header_names() {
        let mut vault = CredentialVault::generate_ephemeral();
        assert!(matches!(
            vault.store_role_secret("c1", AuthRole::UserA, "", "Bearer ok"),
            Err(VaultError::InvalidInput(_))
        ));
        assert!(matches!(
            vault.store_role_secret("c2", AuthRole::UserA, "X-Bad\r\nInjected", "Bearer ok"),
            Err(VaultError::InvalidInput(_))
        ));
        assert!(matches!(
            vault.store_role_secret("c3", AuthRole::UserA, "Bad Header:Name", "Bearer ok"),
            Err(VaultError::InvalidInput(_))
        ));
        assert!(matches!(
            vault.store_role_secret(
                "c4",
                AuthRole::UserA,
                "Authorization",
                "Bearer ok\r\nX-Evil: 1"
            ),
            Err(VaultError::InvalidInput(_))
        ));
        assert!(matches!(
            vault.store_role_secret("c5", AuthRole::UserA, "Authorization", "Bearer ok\0null"),
            Err(VaultError::InvalidInput(_))
        ));
    }

    #[test]
    fn secret_values_include_delimited_components_of_a_cookie() -> Result<(), VaultError> {
        let mut vault = CredentialVault::generate_ephemeral();
        vault.store_role_secret(
            "c",
            AuthRole::UserA,
            "Cookie",
            "session=abcdefgh12345678; theme=dark",
        )?;
        let values = vault.secret_values();
        assert!(values.contains(&"session=abcdefgh12345678; theme=dark".to_string()));
        assert!(values.contains(&"abcdefgh12345678".to_string()));
        assert!(!values.iter().any(|v| v == "dark"));
        Ok(())
    }
}
