//! Optional OS Keychain master-key sealing (`keyring` crate: macOS Keychain, Windows
//! Credential Manager, Linux Secret Service), a headless [`EncryptedFileKeySealer`]
//! (AES-256-GCM + BLAKE3 KDF + `0o600` atomic writes) for Linux/CI servers without an OS
//! credential store, plus a zero-side-effect [`InMemoryKeySealer`] for deterministic testing.
//!
//! Hardened per NIST SP 800-57 Part 1 Rev. 5 §5.3:
//! - Strict identifier validation (`validate_keychain_id`) rejecting empty, whitespace-only,
//!   NUL (`\0`), and control characters in `workspace_id` and `service`.
//! - Degenerate all-zero 256-bit master keys rejected on both store and load.
//! - Loaded master keys stay inside `Zeroizing<[u8; 32]>` directly with zero unzeroized copies.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

const FILE_SEALER_SCHEMA_VERSION: u32 = 1;
const FILE_SEALER_KDF_CONTEXT: &str = "penta.keychain.file-sealer.v1.kek";
const FILE_SEALER_KDF_NAME: &str = "blake3-derive-key-v1";

#[derive(Debug, Error)]
pub enum KeychainError {
    #[error("OS keychain unavailable: {0}")]
    Unavailable(String),
    #[error("master key not found in keychain for workspace '{0}'")]
    KeyNotFound(String),
    #[error("invalid master key material stored in keychain")]
    InvalidKeyMaterial,
    #[error("invalid keychain identifier '{field}': {reason}")]
    InvalidIdentifier { field: &'static str, reason: String },
    #[error(
        "failed to decrypt sealed master key (wrong passphrase, workspace AAD mismatch, or tampered keyfile)"
    )]
    DecryptionFailed,
    #[error("keyfile I/O error: {0}")]
    Io(String),
    #[error("keychain backend error: {0}")]
    Backend(String),
}

/// Validate a keychain identifier (`workspace_id` or `service`) per NIST SP 800-57 §5.3.
///
/// Rejects empty, whitespace-only, NUL (`\0`), or ASCII/Unicode control characters.
pub fn validate_keychain_id(field: &'static str, value: &str) -> Result<(), KeychainError> {
    if value.trim().is_empty() {
        return Err(KeychainError::InvalidIdentifier {
            field,
            reason: "must not be empty or whitespace-only".to_string(),
        });
    }
    if value
        .chars()
        .any(|c| c == '\0' || c.is_ascii_control() || c.is_control())
    {
        return Err(KeychainError::InvalidIdentifier {
            field,
            reason: "must not contain NUL or control characters".to_string(),
        });
    }
    Ok(())
}

/// Reject degenerate all-zero 256-bit master keys (constant-time comparison).
fn validate_master_key(key: &[u8; 32]) -> Result<(), KeychainError> {
    if bool::from(key.as_slice().ct_eq(&[0_u8; 32])) {
        return Err(KeychainError::InvalidKeyMaterial);
    }
    Ok(())
}

/// Pluggable master-key sealing interface (implemented by [`OsKeychainSealer`],
/// [`EncryptedFileKeySealer`], and [`InMemoryKeySealer`]).
pub trait MasterKeySealer: Send + Sync {
    fn store_master_key(&self, workspace_id: &str, key: &[u8; 32]) -> Result<(), KeychainError>;
    fn load_master_key(&self, workspace_id: &str) -> Result<Zeroizing<[u8; 32]>, KeychainError>;
    fn delete_master_key(&self, workspace_id: &str) -> Result<(), KeychainError>;
}

/// Process-local in-memory sealer storing `Zeroizing<[u8; 32]>` keys (for tests and ephemeral workspaces).
#[derive(Default)]
pub struct InMemoryKeySealer {
    keys: Mutex<BTreeMap<String, Zeroizing<[u8; 32]>>>,
}

impl std::fmt::Debug for InMemoryKeySealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.keys.lock().map(|m| m.len()).unwrap_or(0);
        f.debug_struct("InMemoryKeySealer")
            .field("sealed_workspace_count", &count)
            .finish_non_exhaustive()
    }
}

impl InMemoryKeySealer {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl MasterKeySealer for InMemoryKeySealer {
    fn store_master_key(&self, workspace_id: &str, key: &[u8; 32]) -> Result<(), KeychainError> {
        validate_keychain_id("workspace_id", workspace_id)?;
        validate_master_key(key)?;
        let mut guard = self
            .keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(workspace_id.to_string(), Zeroizing::new(*key));
        Ok(())
    }

    fn load_master_key(&self, workspace_id: &str) -> Result<Zeroizing<[u8; 32]>, KeychainError> {
        validate_keychain_id("workspace_id", workspace_id)?;
        let guard = self
            .keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = guard
            .get(workspace_id)
            .cloned()
            .ok_or_else(|| KeychainError::KeyNotFound(workspace_id.to_string()))?;
        validate_master_key(&key)?;
        Ok(key)
    }

    fn delete_master_key(&self, workspace_id: &str) -> Result<(), KeychainError> {
        validate_keychain_id("workspace_id", workspace_id)?;
        let mut guard = self
            .keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .remove(workspace_id)
            .map(|_| ())
            .ok_or_else(|| KeychainError::KeyNotFound(workspace_id.to_string()))
    }
}

/// Native cross-OS Keychain sealer backed by the `keyring` crate:
/// - macOS: Keychain Services
/// - Windows: Windows Credential Manager
/// - Linux: Secret Service (D-Bus / zbus)
#[derive(Debug, Clone)]
pub struct OsKeychainSealer {
    service: String,
}

impl Default for OsKeychainSealer {
    fn default() -> Self {
        Self::new("io.penta.vault")
    }
}

impl OsKeychainSealer {
    #[must_use]
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    #[must_use]
    pub fn service(&self) -> &str {
        &self.service
    }

    /// Check whether the host OS credential store is available in this runtime environment.
    #[must_use]
    pub fn is_available() -> bool {
        #[cfg(feature = "os-keychain")]
        {
            keyring::Entry::store_status().is_ok()
        }
        #[cfg(not(feature = "os-keychain"))]
        {
            false
        }
    }

    #[cfg(feature = "os-keychain")]
    fn account_for(workspace_id: &str) -> String {
        format!("workspace:{workspace_id}")
    }
}

impl MasterKeySealer for OsKeychainSealer {
    fn store_master_key(&self, workspace_id: &str, key: &[u8; 32]) -> Result<(), KeychainError> {
        validate_keychain_id("service", &self.service)?;
        validate_keychain_id("workspace_id", workspace_id)?;
        validate_master_key(key)?;
        #[cfg(feature = "os-keychain")]
        {
            let account = Self::account_for(workspace_id);
            let entry = keyring::Entry::new(&self.service, &account).map_err(map_keyring_err)?;
            let encoded = Zeroizing::new(STANDARD.encode(key));
            entry.set_password(&encoded).map_err(map_keyring_err)?;
            Ok(())
        }
        #[cfg(not(feature = "os-keychain"))]
        {
            Err(KeychainError::Unavailable(
                "penta-protect compiled without 'os-keychain' feature".to_string(),
            ))
        }
    }

    fn load_master_key(&self, workspace_id: &str) -> Result<Zeroizing<[u8; 32]>, KeychainError> {
        validate_keychain_id("service", &self.service)?;
        validate_keychain_id("workspace_id", workspace_id)?;
        #[cfg(feature = "os-keychain")]
        {
            let account = Self::account_for(workspace_id);
            let entry = keyring::Entry::new(&self.service, &account).map_err(map_keyring_err)?;
            let encoded = Zeroizing::new(entry.get_password().map_err(|e| match e {
                keyring::Error::NoEntry => KeychainError::KeyNotFound(workspace_id.to_string()),
                other => map_keyring_err(other),
            })?);
            let decoded = Zeroizing::new(
                STANDARD
                    .decode(encoded.as_bytes())
                    .map_err(|_| KeychainError::InvalidKeyMaterial)?,
            );
            if decoded.len() != 32 {
                return Err(KeychainError::InvalidKeyMaterial);
            }
            let mut key = Zeroizing::new([0_u8; 32]);
            key.copy_from_slice(decoded.as_slice());
            validate_master_key(&key)?;
            Ok(key)
        }
        #[cfg(not(feature = "os-keychain"))]
        {
            Err(KeychainError::Unavailable(
                "penta-protect compiled without 'os-keychain' feature".to_string(),
            ))
        }
    }

    fn delete_master_key(&self, workspace_id: &str) -> Result<(), KeychainError> {
        validate_keychain_id("service", &self.service)?;
        validate_keychain_id("workspace_id", workspace_id)?;
        #[cfg(feature = "os-keychain")]
        {
            let account = Self::account_for(workspace_id);
            let entry = keyring::Entry::new(&self.service, &account).map_err(map_keyring_err)?;
            entry.delete_credential().map_err(|e| match e {
                keyring::Error::NoEntry => KeychainError::KeyNotFound(workspace_id.to_string()),
                other => map_keyring_err(other),
            })?;
            Ok(())
        }
        #[cfg(not(feature = "os-keychain"))]
        {
            Err(KeychainError::Unavailable(
                "penta-protect compiled without 'os-keychain' feature".to_string(),
            ))
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct SealedKeyFileEnvelope {
    version: u32,
    kdf: String,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

/// Headless encrypted-file master-key sealer for Linux/CI environments without an OS keychain.
///
/// Derives a 256-bit KEK with `blake3::derive_key` from a `Zeroizing<String>` passphrase and a
/// per-file random 128-bit salt, seals the 32-byte workspace master key with AES-256-GCM using a
/// fresh 96-bit nonce and `workspace_id` AAD, and atomically writes the sealed envelope with
/// `0o600` permissions on Unix.
pub struct EncryptedFileKeySealer {
    key_file_path: PathBuf,
    passphrase: Zeroizing<String>,
}

impl std::fmt::Debug for EncryptedFileKeySealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedFileKeySealer")
            .field("key_file_path", &self.key_file_path)
            .finish_non_exhaustive()
    }
}

impl EncryptedFileKeySealer {
    /// Construct an [`EncryptedFileKeySealer`] targeting `key_file_path` with a zeroizing passphrase.
    pub fn new(
        key_file_path: impl Into<PathBuf>,
        passphrase: Zeroizing<String>,
    ) -> Result<Self, KeychainError> {
        if passphrase.trim().is_empty() {
            return Err(KeychainError::InvalidIdentifier {
                field: "passphrase",
                reason: "must not be empty or whitespace-only".to_string(),
            });
        }
        Ok(Self {
            key_file_path: key_file_path.into(),
            passphrase,
        })
    }

    /// Construct an [`EncryptedFileKeySealer`] by reading the passphrase from environment variable
    /// `env_var` directly into a `Zeroizing<String>`.
    pub fn from_env(
        key_file_path: impl Into<PathBuf>,
        env_var: &str,
    ) -> Result<Self, KeychainError> {
        validate_keychain_id("passphrase_env", env_var)?;
        let raw = std::env::var(env_var).map_err(|_| {
            KeychainError::Unavailable(format!(
                "keyfile passphrase environment variable '{env_var}' is not set"
            ))
        })?;
        Self::new(key_file_path, Zeroizing::new(raw))
    }

    #[must_use]
    pub fn key_file_path(&self) -> &Path {
        &self.key_file_path
    }

    fn derive_kek(&self, salt: &[u8; 16]) -> Zeroizing<[u8; 32]> {
        let mut material =
            Zeroizing::new(Vec::with_capacity(salt.len() + 1 + self.passphrase.len()));
        material.extend_from_slice(salt);
        material.push(0x1f);
        material.extend_from_slice(self.passphrase.as_bytes());
        Zeroizing::new(blake3::derive_key(FILE_SEALER_KDF_CONTEXT, &material))
    }

    fn aad_for(workspace_id: &str) -> String {
        format!("penta.keychain.file-sealer.v1:{workspace_id}")
    }
}

impl MasterKeySealer for EncryptedFileKeySealer {
    fn store_master_key(&self, workspace_id: &str, key: &[u8; 32]) -> Result<(), KeychainError> {
        validate_keychain_id("workspace_id", workspace_id)?;
        validate_master_key(key)?;

        let mut salt = [0_u8; 16];
        let mut nonce_bytes = [0_u8; 12];
        rand::rng().fill_bytes(&mut salt);
        rand::rng().fill_bytes(&mut nonce_bytes);

        let kek = self.derive_kek(&salt);
        let cipher = Aes256Gcm::new((&*kek).into());
        let nonce = Nonce::from_slice(&nonce_bytes);
        let aad = Self::aad_for(workspace_id);
        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: key.as_slice(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| KeychainError::Backend("failed to encrypt master key".to_string()))?;

        let envelope = SealedKeyFileEnvelope {
            version: FILE_SEALER_SCHEMA_VERSION,
            kdf: FILE_SEALER_KDF_NAME.to_string(),
            salt_b64: STANDARD.encode(salt),
            nonce_b64: STANDARD.encode(nonce_bytes),
            ciphertext_b64: STANDARD.encode(ciphertext),
        };
        let encoded =
            serde_json::to_vec_pretty(&envelope).map_err(|e| KeychainError::Io(e.to_string()))?;
        atomic_write_restricted(&self.key_file_path, &encoded)
    }

    fn load_master_key(&self, workspace_id: &str) -> Result<Zeroizing<[u8; 32]>, KeychainError> {
        validate_keychain_id("workspace_id", workspace_id)?;
        let raw = match fs::read(&self.key_file_path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(KeychainError::KeyNotFound(workspace_id.to_string()));
            }
            Err(err) => return Err(KeychainError::Io(err.to_string())),
        };
        let envelope: SealedKeyFileEnvelope =
            serde_json::from_slice(&raw).map_err(|_| KeychainError::InvalidKeyMaterial)?;
        if envelope.version != FILE_SEALER_SCHEMA_VERSION || envelope.kdf != FILE_SEALER_KDF_NAME {
            return Err(KeychainError::InvalidKeyMaterial);
        }
        let salt_vec = STANDARD
            .decode(envelope.salt_b64.as_bytes())
            .map_err(|_| KeychainError::InvalidKeyMaterial)?;
        let salt: [u8; 16] = salt_vec
            .as_slice()
            .try_into()
            .map_err(|_| KeychainError::InvalidKeyMaterial)?;
        let nonce_vec = STANDARD
            .decode(envelope.nonce_b64.as_bytes())
            .map_err(|_| KeychainError::InvalidKeyMaterial)?;
        if nonce_vec.len() != 12 {
            return Err(KeychainError::InvalidKeyMaterial);
        }
        let ciphertext = STANDARD
            .decode(envelope.ciphertext_b64.as_bytes())
            .map_err(|_| KeychainError::InvalidKeyMaterial)?;

        let kek = self.derive_kek(&salt);
        let cipher = Aes256Gcm::new((&*kek).into());
        let nonce = Nonce::from_slice(&nonce_vec);
        let aad = Self::aad_for(workspace_id);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: &ciphertext,
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| KeychainError::DecryptionFailed)?,
        );
        if plaintext.len() != 32 {
            return Err(KeychainError::InvalidKeyMaterial);
        }
        let mut key = Zeroizing::new([0_u8; 32]);
        key.copy_from_slice(plaintext.as_slice());
        validate_master_key(&key)?;
        Ok(key)
    }

    fn delete_master_key(&self, workspace_id: &str) -> Result<(), KeychainError> {
        validate_keychain_id("workspace_id", workspace_id)?;
        match fs::remove_file(&self.key_file_path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                Err(KeychainError::KeyNotFound(workspace_id.to_string()))
            }
            Err(err) => Err(KeychainError::Io(err.to_string())),
        }
    }
}

fn atomic_write_restricted(path: &Path, data: &[u8]) -> Result<(), KeychainError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| KeychainError::Io(e.to_string()))?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.key.enc");
    let mut suffix = [0_u8; 8];
    rand::rng().fill_bytes(&mut suffix);
    let tmp_path = parent.join(format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        hex::encode(suffix)
    ));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| KeychainError::Io(e.to_string()))?;

    let write_res = (|| -> io::Result<()> {
        file.write_all(data)?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(KeychainError::Io(err.to_string()));
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(KeychainError::Io(err.to_string()));
    }
    Ok(())
}

#[cfg(feature = "os-keychain")]
fn map_keyring_err(err: keyring::Error) -> KeychainError {
    match err {
        keyring::Error::NoDefaultStore => {
            KeychainError::Unavailable("no default OS credential store available".to_string())
        }
        keyring::Error::PlatformFailure(e) => KeychainError::Unavailable(e.to_string()),
        other => KeychainError::Backend(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_keyfile(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut r = [0_u8; 4];
        rand::rng().fill_bytes(&mut r);
        std::env::temp_dir()
            .join(format!("penta-keychain-{label}-{nanos}-{}", hex::encode(r)))
            .join(".penta-vault.key.enc")
    }

    #[test]
    fn in_memory_sealer_roundtrips_and_deletes_master_key() -> Result<(), Box<dyn std::error::Error>>
    {
        let sealer = InMemoryKeySealer::new();
        let key = [0xAB_u8; 32];
        assert!(matches!(
            sealer.load_master_key("ws-01"),
            Err(KeychainError::KeyNotFound(_))
        ));
        sealer.store_master_key("ws-01", &key)?;
        let loaded = sealer.load_master_key("ws-01")?;
        assert_eq!(&*loaded, &key);
        // Debug representation must never leak key bytes
        assert!(!format!("{sealer:?}").contains("171"));
        sealer.delete_master_key("ws-01")?;
        assert!(sealer.load_master_key("ws-01").is_err());
        Ok(())
    }

    #[test]
    fn invalid_identifiers_rejected_across_all_sealers() -> Result<(), Box<dyn std::error::Error>> {
        let valid_key = [0x5A_u8; 32];
        let bad_ids = ["", "   ", "\t\n", "ws\0null", "ws\nnewline", "ws\x1besc"];

        let mem = InMemoryKeySealer::new();
        let os_ok_service = OsKeychainSealer::new("io.penta.vault");
        let os_bad_service = OsKeychainSealer::new("io.penta\0bad");
        let keyfile = unique_keyfile("bad-ids");
        let file_sealer = EncryptedFileKeySealer::new(
            &keyfile,
            Zeroizing::new("strong-passphrase-123".to_string()),
        )?;

        for bad in bad_ids {
            assert!(matches!(
                mem.store_master_key(bad, &valid_key),
                Err(KeychainError::InvalidIdentifier {
                    field: "workspace_id",
                    ..
                })
            ));
            assert!(matches!(
                mem.load_master_key(bad),
                Err(KeychainError::InvalidIdentifier {
                    field: "workspace_id",
                    ..
                })
            ));
            assert!(matches!(
                mem.delete_master_key(bad),
                Err(KeychainError::InvalidIdentifier {
                    field: "workspace_id",
                    ..
                })
            ));
            assert!(matches!(
                os_ok_service.store_master_key(bad, &valid_key),
                Err(KeychainError::InvalidIdentifier {
                    field: "workspace_id",
                    ..
                })
            ));
            assert!(matches!(
                os_ok_service.load_master_key(bad),
                Err(KeychainError::InvalidIdentifier {
                    field: "workspace_id",
                    ..
                })
            ));
            assert!(matches!(
                os_ok_service.delete_master_key(bad),
                Err(KeychainError::InvalidIdentifier {
                    field: "workspace_id",
                    ..
                })
            ));
            assert!(matches!(
                file_sealer.store_master_key(bad, &valid_key),
                Err(KeychainError::InvalidIdentifier {
                    field: "workspace_id",
                    ..
                })
            ));
            assert!(matches!(
                file_sealer.load_master_key(bad),
                Err(KeychainError::InvalidIdentifier {
                    field: "workspace_id",
                    ..
                })
            ));
            assert!(matches!(
                file_sealer.delete_master_key(bad),
                Err(KeychainError::InvalidIdentifier {
                    field: "workspace_id",
                    ..
                })
            ));
        }

        // Invalid service identifier rejected by OsKeychainSealer before touching OS keychain
        assert!(matches!(
            os_bad_service.store_master_key("valid-ws", &valid_key),
            Err(KeychainError::InvalidIdentifier {
                field: "service",
                ..
            })
        ));
        assert!(matches!(
            os_bad_service.load_master_key("valid-ws"),
            Err(KeychainError::InvalidIdentifier {
                field: "service",
                ..
            })
        ));
        assert!(matches!(
            os_bad_service.delete_master_key("valid-ws"),
            Err(KeychainError::InvalidIdentifier {
                field: "service",
                ..
            })
        ));

        // Empty/whitespace passphrase rejected by EncryptedFileKeySealer::new
        assert!(matches!(
            EncryptedFileKeySealer::new(&keyfile, Zeroizing::new("   ".to_string())),
            Err(KeychainError::InvalidIdentifier {
                field: "passphrase",
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn all_zero_master_key_rejected_on_store_and_load() -> Result<(), Box<dyn std::error::Error>> {
        let zero_key = [0_u8; 32];
        let mem = InMemoryKeySealer::new();
        assert!(matches!(
            mem.store_master_key("ws-zero", &zero_key),
            Err(KeychainError::InvalidKeyMaterial)
        ));
        // Even if corrupted state were injected directly into the backing map, load must reject it.
        mem.keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert("ws-zero".to_string(), Zeroizing::new(zero_key));
        assert!(matches!(
            mem.load_master_key("ws-zero"),
            Err(KeychainError::InvalidKeyMaterial)
        ));

        let os = OsKeychainSealer::default();
        assert!(matches!(
            os.store_master_key("ws-zero", &zero_key),
            Err(KeychainError::InvalidKeyMaterial)
        ));

        let keyfile = unique_keyfile("zero-key");
        let file_sealer =
            EncryptedFileKeySealer::new(&keyfile, Zeroizing::new("passphrase-zero".to_string()))?;
        assert!(matches!(
            file_sealer.store_master_key("ws-zero", &zero_key),
            Err(KeychainError::InvalidKeyMaterial)
        ));

        // Craft a valid AES-GCM sealed file containing an all-zero key and confirm load rejects it.
        let salt = [7_u8; 16];
        let nonce_bytes = [9_u8; 12];
        let kek = file_sealer.derive_kek(&salt);
        let cipher = Aes256Gcm::new((&*kek).into());
        let aad = EncryptedFileKeySealer::aad_for("ws-zero");
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &zero_key,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| io::Error::other("encrypt"))?;
        let env = SealedKeyFileEnvelope {
            version: FILE_SEALER_SCHEMA_VERSION,
            kdf: FILE_SEALER_KDF_NAME.to_string(),
            salt_b64: STANDARD.encode(salt),
            nonce_b64: STANDARD.encode(nonce_bytes),
            ciphertext_b64: STANDARD.encode(ct),
        };
        atomic_write_restricted(&keyfile, &serde_json::to_vec_pretty(&env)?)?;
        assert!(matches!(
            file_sealer.load_master_key("ws-zero"),
            Err(KeychainError::InvalidKeyMaterial)
        ));

        if let Some(parent) = keyfile.parent() {
            let _ = fs::remove_dir_all(parent);
        }
        Ok(())
    }

    #[test]
    fn encrypted_file_sealer_roundtrips_enforces_aad_passphrase_and_0600_perms()
    -> Result<(), Box<dyn std::error::Error>> {
        let keyfile = unique_keyfile("roundtrip");
        let pass = "ultra-secret-ci-passphrase-!@#";
        let sealer = EncryptedFileKeySealer::new(&keyfile, Zeroizing::new(pass.to_string()))?;

        // Debug output must never leak the passphrase
        assert!(!format!("{sealer:?}").contains(pass));

        // Missing file reports KeyNotFound so SecretVault::load_or_create_with_sealer creates fresh key
        assert!(matches!(
            sealer.load_master_key("ws-prod"),
            Err(KeychainError::KeyNotFound(_))
        ));

        let key = [0xCD_u8; 32];
        sealer.store_master_key("ws-prod", &key)?;

        // File must exist with 0o600 permissions on Unix
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&keyfile)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "sealed keyfile must have 0o600 permissions");
        }

        // Sealed file must never contain raw master key bytes or plaintext passphrase
        let disk_raw = fs::read(&keyfile)?;
        assert!(!disk_raw.windows(32).any(|w| w == key));
        assert!(!String::from_utf8_lossy(&disk_raw).contains(pass));

        // Exact workspace + passphrase round-trips cleanly
        let loaded = sealer.load_master_key("ws-prod")?;
        assert_eq!(&*loaded, &key);

        // Wrong workspace_id AAD is rejected
        assert!(matches!(
            sealer.load_master_key("ws-other"),
            Err(KeychainError::DecryptionFailed)
        ));

        // Wrong passphrase is rejected
        let wrong_pass = EncryptedFileKeySealer::new(
            &keyfile,
            Zeroizing::new("wrong-passphrase-999".to_string()),
        )?;
        assert!(matches!(
            wrong_pass.load_master_key("ws-prod"),
            Err(KeychainError::DecryptionFailed)
        ));

        // Delete removes keyfile and subsequent load returns KeyNotFound
        sealer.delete_master_key("ws-prod")?;
        assert!(matches!(
            sealer.load_master_key("ws-prod"),
            Err(KeychainError::KeyNotFound(_))
        ));
        assert!(matches!(
            sealer.delete_master_key("ws-prod"),
            Err(KeychainError::KeyNotFound(_))
        ));

        if let Some(parent) = keyfile.parent() {
            let _ = fs::remove_dir_all(parent);
        }
        Ok(())
    }
}
