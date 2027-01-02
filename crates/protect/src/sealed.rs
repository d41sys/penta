//! Documents kept in the workspace encrypted under a key derived from the vault's: encryption
//! keys, machine identities with their leases, the private CA.
//!
//! Each is one AES-256-GCM ciphertext bound to its name, so a row cannot be edited or stand in
//! for another. A document with a field this version does not know is refused, not read without it:
//! the next change would store it without that field, and an earlier CA or a key would be gone.
//! What a document is made of therefore denies unknown fields.
//!
//! Someone who can write the database can still put back an older copy of a row.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use domain::{StoreError, WorkspaceStore};
use rand::RngCore;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::audit::{AuditDecision, ProtectionAuditLog, now_ms};
use crate::vault::SecretVault;

/// How often a change is made anew when another writer came first.
const TRIES: usize = 4;

#[derive(Debug, Error)]
pub enum SealedError {
    #[error("the workspace could not be read or written: {0}")]
    Store(#[from] StoreError),
    #[error(
        "the stored {0} cannot be opened: it was changed, or sealed with another workspace's vault key"
    )]
    Unreadable(&'static str),
    #[error(
        "the stored {0} holds something this Penta does not know: a newer Penta may have written it. Nothing was changed; open this workspace with the newest Penta"
    )]
    Unknown(&'static str),
    #[error("the {0} could not be sealed")]
    Unsealable(&'static str),
    #[error("another process keeps changing the {0}; try again")]
    Busy(&'static str),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sealed {
    nonce_b64: String,
    ciphertext_b64: String,
}

/// The sealed documents of one workspace, and the log their changes are written to.
#[derive(Clone)]
pub struct SealedState {
    key: Zeroizing<[u8; 32]>,
    store: WorkspaceStore,
    audit: ProtectionAuditLog,
}

impl std::fmt::Debug for SealedState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedState").finish_non_exhaustive()
    }
}

impl SealedState {
    /// The documents sealed under the key of `vault`, which is open.
    #[must_use]
    pub fn open(vault: &SecretVault, store: &WorkspaceStore, audit: ProtectionAuditLog) -> Self {
        Self {
            key: vault.sealed_state_key(),
            store: store.clone(),
            audit,
        }
    }

    pub(crate) fn store(&self) -> &WorkspaceStore {
        &self.store
    }

    pub(crate) fn record(
        &self,
        actor: &str,
        action: &str,
        resource: &str,
        decision: AuditDecision,
        detail: impl Into<String>,
    ) {
        self.audit.record(actor, action, resource, decision, detail);
    }

    /// The document `name` as it is stored now; the empty one when there is none.
    pub(crate) fn read<T: Default + DeserializeOwned>(
        &self,
        name: &'static str,
    ) -> Result<T, SealedError> {
        match self.store.sealed_document(name)? {
            Some(sealed) => parse(name, &self.unseal(name, &sealed)?),
            None => Ok(T::default()),
        }
    }

    /// Change the document `name` and store it, from the stored one each time: nothing another
    /// process wrote is lost. `change` may run more than once.
    pub(crate) fn update<T, R, E>(
        &self,
        name: &'static str,
        mut change: impl FnMut(&mut T) -> Result<R, E>,
    ) -> Result<R, E>
    where
        T: Default + Serialize + DeserializeOwned,
        E: From<SealedError>,
    {
        for _ in 0..TRIES {
            let stored = self
                .store
                .sealed_document(name)
                .map_err(SealedError::from)?;
            let plain = match &stored {
                Some(sealed) => Some(self.unseal(name, sealed)?),
                None => None,
            };
            let mut document: T = match &plain {
                Some(plain) => parse(name, plain)?,
                None => T::default(),
            };
            let result = change(&mut document)?;
            let changed = Zeroizing::new(
                serde_json::to_vec(&document).map_err(|_| SealedError::Unsealable(name))?,
            );
            if plain.as_ref() == Some(&changed) {
                return Ok(result);
            }
            let sealed = self.seal(name, &changed)?;
            let now = i64::try_from(now_ms()).unwrap_or(i64::MAX);
            if self
                .store
                .swap_sealed_document(name, stored.as_deref(), &sealed, now)
                .map_err(SealedError::from)?
            {
                return Ok(result);
            }
        }
        Err(SealedError::Busy(name).into())
    }

    fn seal(&self, name: &'static str, plain: &[u8]) -> Result<String, SealedError> {
        let mut nonce = [0_u8; 12];
        rand::rng().fill_bytes(&mut nonce);
        let ciphertext = Aes256Gcm::new((&*self.key).into())
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plain,
                    aad: name.as_bytes(),
                },
            )
            .map_err(|_| SealedError::Unsealable(name))?;
        serde_json::to_string(&Sealed {
            nonce_b64: STANDARD.encode(nonce),
            ciphertext_b64: STANDARD.encode(ciphertext),
        })
        .map_err(|_| SealedError::Unsealable(name))
    }

    fn unseal(&self, name: &'static str, sealed: &str) -> Result<Zeroizing<Vec<u8>>, SealedError> {
        let unreadable = || SealedError::Unreadable(name);
        let sealed: Sealed =
            serde_json::from_str(sealed).map_err(|_| SealedError::Unknown(name))?;
        let nonce: [u8; 12] = STANDARD
            .decode(&sealed.nonce_b64)
            .ok()
            .and_then(|n| n.try_into().ok())
            .ok_or_else(unreadable)?;
        let ciphertext = STANDARD
            .decode(&sealed.ciphertext_b64)
            .map_err(|_| unreadable())?;
        Aes256Gcm::new((&*self.key).into())
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: name.as_bytes(),
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| unreadable())
    }
}

fn parse<T: DeserializeOwned>(name: &'static str, plain: &[u8]) -> Result<T, SealedError> {
    serde_json::from_slice(plain).map_err(|_| SealedError::Unknown(name))
}

/// For the tests of each document: with a field of a later version in any of `parts` (JSON
/// pointers), `change` is refused and what is stored stays as it is.
#[cfg(test)]
pub(crate) fn assert_a_later_field_is_kept(
    state: &SealedState,
    name: &'static str,
    parts: &[&str],
    change: impl Fn() -> Result<(), String>,
) -> Result<(), Box<dyn std::error::Error>> {
    use serde_json::Value;
    let known: Value = state.read(name)?;
    for part in parts {
        let mut later = known.clone();
        later
            .pointer_mut(part)
            .and_then(Value::as_object_mut)
            .ok_or_else(|| format!("no object at {part:?}"))?
            .insert("from_later".into(), Value::Bool(true));
        let put = |value: &Value| {
            state.update(name, |stored: &mut Value| {
                stored.clone_from(value);
                Ok::<_, SealedError>(())
            })
        };
        put(&later)?;
        let stored = state.store().sealed_document(name)?;
        let refused = change()
            .err()
            .ok_or_else(|| format!("{part:?} was ignored"))?;
        assert_eq!(refused, SealedError::Unknown(name).to_string(), "{part:?}");
        assert_eq!(state.store().sealed_document(name)?, stored, "{part:?}");
        put(&known)?;
        change()?;
        put(&known)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_document_opens_only_under_its_own_key_and_name() -> Result<(), Box<dyn std::error::Error>>
    {
        let store = WorkspaceStore::open_in_memory()?;
        let state = |key: u8| {
            let vault = SecretVault::from_master_key([key; 32]);
            SealedState::open(&vault, &store, ProtectionAuditLog::new())
        };
        let add = |state: &SealedState, word: &str| {
            state.update("first", |words: &mut Vec<String>| {
                words.push(word.to_string());
                Ok::<_, SealedError>(())
            })
        };
        add(&state(1), "one")?;
        add(&state(1), "two")?;
        assert_eq!(state(1).read::<Vec<String>>("first")?, ["one", "two"]);

        let sealed = store.sealed_document("first")?.ok_or("stored")?;
        assert!(!sealed.contains("one"));
        store.swap_sealed_document("second", None, &sealed, 1)?;
        assert!(state(1).read::<Vec<String>>("second").is_err());

        assert!(state(2).read::<Vec<String>>("first").is_err());
        assert!(
            add(&state(2), "x").is_err(),
            "nor is it written over with another key"
        );
        assert_eq!(store.sealed_document("first")?, Some(sealed));
        Ok(())
    }
}
