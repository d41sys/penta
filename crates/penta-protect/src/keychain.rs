//! Optional OS Keychain master-key sealing (`keyring` crate: macOS Keychain, Windows
//! Credential Manager, Linux Secret Service) plus a zero-side-effect `InMemoryKeySealer`
//! for deterministic testing and ephemeral sessions.

use std::collections::BTreeMap;
use std::sync::Mutex;

#[cfg(feature = "os-keychain")]
use base64::Engine;
#[cfg(feature = "os-keychain")]
use base64::engine::general_purpose::STANDARD;
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum KeychainError {
    #[error("OS keychain unavailable: {0}")]
    Unavailable(String),
    #[error("master key not found in keychain for workspace '{0}'")]
    KeyNotFound(String),
    #[error("invalid master key material stored in keychain")]
    InvalidKeyMaterial,
    #[error("keychain backend error: {0}")]
    Backend(String),
}

/// Pluggable master-key sealing interface (implemented by [`OsKeychainSealer`] and [`InMemoryKeySealer`]).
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
        let count = self
            .keys
            .lock()
            .map(|m| m.len())
            .unwrap_or(0);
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
        let mut guard = self
            .keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(workspace_id.to_string(), Zeroizing::new(*key));
        Ok(())
    }

    fn load_master_key(&self, workspace_id: &str) -> Result<Zeroizing<[u8; 32]>, KeychainError> {
        let guard = self
            .keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .get(workspace_id)
            .cloned()
            .ok_or_else(|| KeychainError::KeyNotFound(workspace_id.to_string()))
    }

    fn delete_master_key(&self, workspace_id: &str) -> Result<(), KeychainError> {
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
            let _ = (workspace_id, key);
            Err(KeychainError::Unavailable(
                "penta-protect compiled without 'os-keychain' feature".to_string(),
            ))
        }
    }

    fn load_master_key(&self, workspace_id: &str) -> Result<Zeroizing<[u8; 32]>, KeychainError> {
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
            let arr: [u8; 32] = decoded
                .as_slice()
                .try_into()
                .map_err(|_| KeychainError::InvalidKeyMaterial)?;
            Ok(Zeroizing::new(arr))
        }
        #[cfg(not(feature = "os-keychain"))]
        {
            let _ = workspace_id;
            Err(KeychainError::Unavailable(
                "penta-protect compiled without 'os-keychain' feature".to_string(),
            ))
        }
    }

    fn delete_master_key(&self, workspace_id: &str) -> Result<(), KeychainError> {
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
            let _ = workspace_id;
            Err(KeychainError::Unavailable(
                "penta-protect compiled without 'os-keychain' feature".to_string(),
            ))
        }
    }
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

    #[test]
    fn in_memory_sealer_roundtrips_and_deletes_master_key()
    -> Result<(), Box<dyn std::error::Error>> {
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
}
