//! Machine identities and the secrets lent to them for a limited time.
//!
//! A program signs in to the proxy as a machine identity and may have a `{{vault:…}}` handle
//! filled only while it holds a lease on that secret. [`LeaseBroker::check`] asks the workspace
//! at each use, so a revocation from another window or command holds for the next request.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use rand::RngCore;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::audit::{AuditDecision, now_ms};
use crate::private_file::place;
use crate::sealed::{SealedError, SealedState};
use crate::vault::{SecretVault, canonicalize_lookup_key};

/// Shortest and longest time a secret is lent for, in seconds.
pub const MIN_LEASE_SECONDS: u64 = 30;
pub const MAX_LEASE_SECONDS: u64 = 86_400;

const DOCUMENT: &str = "machine identities and leases";
const SECRET_HASH_CONTEXT: &str = "penta.pam.v2.machine-identity-secret";
const MAX_NAME_CHARS: usize = 80;
/// Leases that are over are kept for the list up to this many; the audit log keeps them all.
const ENDED_KEPT: usize = 200;
/// What a client id starts with.
const CLIENT_ID_START: &str = "mi_";
/// How often the time is written down while leases are used.
const TIME_KEPT_EVERY_MS: u64 = 60_000;

#[derive(Debug, Error)]
pub enum LeaseError {
    #[error("a machine identity needs a name of 1 to {MAX_NAME_CHARS} characters")]
    InvalidName,
    #[error("there is no machine identity '{0}'")]
    IdentityNotFound(String),
    #[error("machine identity '{0}' has been revoked")]
    IdentityRevoked(String),
    #[error("there is no lease '{0}'")]
    LeaseNotFound(String),
    #[error("the vault holds no secret '{0}' that can be lent")]
    SecretNotFound(String),
    #[error("a lease lasts {MIN_LEASE_SECONDS} seconds to 24 hours, not {0} seconds")]
    InvalidDuration(u64),
    #[error("the credentials could not be written: {0}")]
    File(#[from] policy::FsConfinementError),
    #[error(transparent)]
    Sealed(#[from] SealedError),
}

/// Why a machine identity may not use a secret now.
#[derive(Debug, Error)]
pub enum LeaseRefusal {
    #[error("machine identity '{0}' has been revoked")]
    IdentityRevoked(String),
    #[error("the lease of machine identity '{0}' has expired")]
    Expired(String),
    #[error("the lease of machine identity '{0}' has been revoked")]
    Revoked(String),
    #[error("machine identity '{0}' has no lease on it")]
    NoLease(String),
    #[error("the leases cannot be read: {0}")]
    Unreadable(#[from] SealedError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineIdentity {
    pub client_id: String,
    pub name: String,
    pub created_at_ms: u64,
    pub revoked_at_ms: Option<u64>,
}

#[derive(Serialize, Deserialize)]
struct StoredIdentity {
    identity: MachineIdentity,
    secret_hash_hex: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseState {
    Active,
    Expired,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    pub lease_id: String,
    pub client_id: String,
    /// Vault key of the secret lent.
    pub secret_key: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    /// How it ended, once that was noticed; ask [`Lease::state`], which also reads the clock.
    ended: Option<LeaseState>,
}

impl Lease {
    #[must_use]
    pub fn state(&self, now_ms: u64) -> LeaseState {
        match self.ended {
            Some(ended) => ended,
            None if now_ms >= self.expires_at_ms => LeaseState::Expired,
            None => LeaseState::Active,
        }
    }

    fn overdue(&self, now_ms: u64) -> bool {
        self.ended.is_none() && now_ms >= self.expires_at_ms
    }
}

#[derive(Default, Serialize, Deserialize)]
struct Book {
    identities: BTreeMap<String, StoredIdentity>,
    leases: Vec<Lease>,
    /// The latest time the leases were used at: it has not become earlier, whatever the clock says.
    #[serde(default)]
    seen_ms: u64,
}

impl Book {
    fn identity(&mut self, client_id: &str) -> Result<&mut MachineIdentity, LeaseError> {
        self.identities
            .get_mut(client_id)
            .map(|stored| &mut stored.identity)
            .ok_or_else(|| LeaseError::IdentityNotFound(client_id.to_string()))
    }

    /// Whether something here is to be written down at `now_ms`.
    fn is_behind(&self, now_ms: u64) -> bool {
        now_ms >= self.seen_ms.saturating_add(TIME_KEPT_EVERY_MS)
            || self.leases.iter().any(|lease| lease.overdue(now_ms))
    }

    fn drop_old_ended(&mut self) {
        let mut over = self.leases.iter().filter(|l| l.ended.is_some()).count();
        self.leases.retain(|lease| {
            let drop = over > ENDED_KEPT && lease.ended.is_some();
            over -= usize::from(drop);
            !drop
        });
    }
}

/// The machine identities of one workspace and the leases they hold.
#[derive(Debug, Clone)]
pub struct LeaseBroker {
    state: SealedState,
    clock: Arc<Mutex<(u64, Instant)>>,
}

impl LeaseBroker {
    /// Opens the workspace's leases, and ends those that ran out while it was closed.
    ///
    /// # Errors
    /// The stored leases cannot be opened.
    pub fn open(state: SealedState) -> Result<Self, LeaseError> {
        let broker = Self {
            state,
            clock: Arc::new(Mutex::new((0, Instant::now()))),
        };
        broker.sweep()?;
        Ok(broker)
    }

    /// The time now, no earlier than `seen_ms` and no earlier than it ran on here: a clock set back
    /// gives a lease no more time.
    fn now(&self, seen_ms: u64) -> u64 {
        let mut clock = self.clock.lock().unwrap_or_else(PoisonError::into_inner);
        let (then, at) = *clock;
        let ran = u64::try_from(at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let now = now_ms().max(seen_ms).max(then.saturating_add(ran));
        *clock = (now, Instant::now());
        now
    }

    /// The workspace the identities and leases are kept in.
    pub(crate) fn store(&self) -> &domain::WorkspaceStore {
        self.state.store()
    }

    /// Whether `name` is how a machine identity calls itself, known here or not.
    #[must_use]
    pub fn is_client_id(name: &str) -> bool {
        name.starts_with(CLIENT_ID_START)
    }

    /// Every machine identity and every lease, newest first.
    ///
    /// # Errors
    /// The stored leases cannot be opened.
    pub fn list(&self) -> Result<(Vec<MachineIdentity>, Vec<Lease>), LeaseError> {
        let book: Book = self.state.read(DOCUMENT)?;
        let mut identities: Vec<_> = book.identities.into_values().map(|s| s.identity).collect();
        identities.sort_by_key(|i| std::cmp::Reverse(i.created_at_ms));
        let mut leases = book.leases;
        leases.reverse();
        Ok((identities, leases))
    }

    /// Make an identity. Its secret is given here once and only its hash is kept.
    ///
    /// # Errors
    /// The name cannot be used, or the identity not stored.
    pub fn register(&self, name: &str) -> Result<(MachineIdentity, Zeroizing<String>), LeaseError> {
        let name = name.trim();
        if name.is_empty()
            || name.chars().count() > MAX_NAME_CHARS
            || name.chars().any(char::is_control)
        {
            return Err(LeaseError::InvalidName);
        }
        let mut raw = Zeroizing::new([0_u8; 32]);
        rand::rng().fill_bytes(raw.as_mut());
        let secret = Zeroizing::new(hex::encode(raw.as_slice()));
        let identity = MachineIdentity {
            client_id: format!("{CLIENT_ID_START}{}", random_id()),
            name: name.to_string(),
            created_at_ms: now_ms(),
            revoked_at_ms: None,
        };
        self.state.update(DOCUMENT, |book: &mut Book| {
            book.identities.insert(
                identity.client_id.clone(),
                StoredIdentity {
                    identity: identity.clone(),
                    secret_hash_hex: hash_secret(&secret),
                },
            );
            Ok::<_, LeaseError>(())
        })?;
        self.record(
            "register_identity",
            &identity.client_id,
            AuditDecision::Allowed,
            format!("Registered machine identity '{name}'"),
        );
        Ok((identity, secret))
    }

    /// [`Self::register`], with the credentials written to `file` as `client_id:client_secret`
    /// for its owner only. An identity whose credentials could not be written is revoked.
    ///
    /// # Errors
    /// As for [`Self::register`], or the file cannot be written.
    pub fn register_to(&self, name: &str, file: &Path) -> Result<MachineIdentity, LeaseError> {
        let (folder, file) = place(file)?;
        let (identity, secret) = self.register(name)?;
        let credentials = Zeroizing::new(format!("{}:{}\n", identity.client_id, &*secret));
        if let Err(why) = folder.write_private_atomic(file, credentials.as_bytes()) {
            self.revoke_identity(&identity.client_id)?;
            return Err(why.into());
        }
        Ok(identity)
    }

    /// Take an identity away for good, with every lease it holds.
    ///
    /// # Errors
    /// There is no such identity, or the change cannot be stored.
    pub fn revoke_identity(&self, client_id: &str) -> Result<MachineIdentity, LeaseError> {
        let revoked = self.state.update(DOCUMENT, |book: &mut Book| {
            let now = self.now(book.seen_ms);
            let identity = book.identity(client_id)?;
            identity.revoked_at_ms.get_or_insert(now);
            let identity = identity.clone();
            for lease in &mut book.leases {
                if lease.client_id == client_id && lease.state(now) == LeaseState::Active {
                    lease.ended = Some(LeaseState::Revoked);
                }
            }
            Ok::<_, LeaseError>(identity)
        })?;
        self.record(
            "revoke_identity",
            client_id,
            AuditDecision::Revoked,
            format!("Revoked machine identity '{}' and its leases", revoked.name),
        );
        Ok(revoked)
    }

    /// Whether `secret` is that of the identity `client_id`, which has not been revoked.
    #[must_use]
    pub fn authenticate(&self, client_id: &str, secret: &str) -> bool {
        let Ok(book) = self.state.read::<Book>(DOCUMENT) else {
            return false;
        };
        let stored = book.identities.get(client_id);
        let known = stored.is_some_and(|stored| {
            stored.identity.revoked_at_ms.is_none()
                && bool::from(
                    hash_secret(secret)
                        .as_bytes()
                        .ct_eq(stored.secret_hash_hex.as_bytes()),
                )
        });
        if !known {
            self.record(
                "sign_in",
                // What a stranger calls itself is not written down.
                stored.map_or("unknown identity", |_| client_id),
                AuditDecision::Blocked,
                "Unknown or revoked identity, or a wrong secret",
            );
        }
        known
    }

    /// Lend the secret `secret_key` of `vault` to `client_id`. What the secret itself allows
    /// (hosts, methods, paths) holds on top.
    ///
    /// # Errors
    /// There is no such identity or secret, or the time is out of range.
    pub fn grant(
        &self,
        vault: &SecretVault,
        client_id: &str,
        secret_key: &str,
        seconds: u64,
    ) -> Result<Lease, LeaseError> {
        if !(MIN_LEASE_SECONDS..=MAX_LEASE_SECONDS).contains(&seconds) {
            return Err(LeaseError::InvalidDuration(seconds));
        }
        let secret_key = canonicalize_lookup_key(secret_key);
        if vault.get_record(&secret_key).is_none_or(|rec| rec.revoked) {
            return Err(LeaseError::SecretNotFound(secret_key));
        }
        let lease = self.state.update(DOCUMENT, |book: &mut Book| {
            if book.identity(client_id)?.revoked_at_ms.is_some() {
                return Err(LeaseError::IdentityRevoked(client_id.to_string()));
            }
            let now = self.now(book.seen_ms);
            book.seen_ms = now;
            let lease = Lease {
                lease_id: format!("lease_{}", random_id()),
                client_id: client_id.to_string(),
                secret_key: secret_key.clone(),
                issued_at_ms: now,
                expires_at_ms: now.saturating_add(seconds * 1_000),
                ended: None,
            };
            book.leases.push(lease.clone());
            Ok(lease)
        })?;
        self.record(
            "grant_lease",
            &lease.lease_id,
            AuditDecision::Allowed,
            format!("Lent '{}' to {client_id} for {seconds} s", lease.secret_key),
        );
        Ok(lease)
    }

    /// End a lease now. One that is over stays as it ended.
    ///
    /// # Errors
    /// There is no such lease, or the change cannot be stored.
    pub fn revoke_lease(&self, lease_id: &str) -> Result<Lease, LeaseError> {
        let lease = self.state.update(DOCUMENT, |book: &mut Book| {
            let now = self.now(book.seen_ms);
            let lease = book
                .leases
                .iter_mut()
                .find(|lease| lease.lease_id == lease_id)
                .ok_or_else(|| LeaseError::LeaseNotFound(lease_id.to_string()))?;
            if lease.state(now) == LeaseState::Active {
                lease.ended = Some(LeaseState::Revoked);
            }
            Ok::<_, LeaseError>(lease.clone())
        })?;
        self.record(
            "revoke_lease",
            lease_id,
            AuditDecision::Revoked,
            format!("Took '{}' back from {}", lease.secret_key, lease.client_id),
        );
        Ok(lease)
    }

    /// Mark the leases that ran out as ended and write each to the audit log, and write down the
    /// time it is.
    fn sweep(&self) -> Result<(), LeaseError> {
        let book: Book = self.state.read(DOCUMENT)?;
        if book.leases.is_empty() || !book.is_behind(self.now(book.seen_ms)) {
            return Ok(());
        }
        let ended = self.state.update(DOCUMENT, |book: &mut Book| {
            let now = self.now(book.seen_ms);
            book.seen_ms = now;
            let mut ended = Vec::new();
            for lease in book.leases.iter_mut().filter(|l| l.overdue(now)) {
                lease.ended = Some(LeaseState::Expired);
                ended.push(lease.clone());
            }
            book.drop_old_ended();
            Ok::<_, LeaseError>(ended)
        })?;
        for lease in &ended {
            self.record(
                "lease_expired",
                &lease.lease_id,
                AuditDecision::Revoked,
                format!("'{}' lent to {} ran out", lease.secret_key, lease.client_id),
            );
        }
        Ok(())
    }

    /// Whether `client_id` may use `secret_key` at this moment.
    ///
    /// # Errors
    /// Why not. Leases that cannot be read allow nothing.
    pub fn check(&self, client_id: &str, secret_key: &str) -> Result<(), LeaseRefusal> {
        let mut book: Book = self.state.read(DOCUMENT)?;
        let now = self.now(book.seen_ms);
        if book.is_behind(now) {
            // What cannot be written down is refused below all the same.
            let _ = self.sweep();
        }
        if book
            .identity(client_id)
            .is_ok_and(|identity| identity.revoked_at_ms.is_some())
        {
            return Err(LeaseRefusal::IdentityRevoked(client_id.to_string()));
        }
        let mut last = None;
        for lease in &book.leases {
            if lease.client_id == client_id && lease.secret_key == secret_key {
                let state = lease.state(now);
                if state == LeaseState::Active {
                    return Ok(());
                }
                last = Some(state);
            }
        }
        let who = client_id.to_string();
        Err(match last {
            Some(LeaseState::Expired) => LeaseRefusal::Expired(who),
            Some(_) => LeaseRefusal::Revoked(who),
            None => LeaseRefusal::NoLease(who),
        })
    }

    fn record(
        &self,
        action: &str,
        resource: &str,
        decision: AuditDecision,
        detail: impl Into<String>,
    ) {
        self.state
            .record("leases", action, resource, decision, detail);
    }
}

fn random_id() -> String {
    let mut bytes = [0_u8; 8];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// The secret is 256 random bits, so a plain hash of it cannot be searched.
fn hash_secret(secret: &str) -> String {
    hex::encode(blake3::derive_key(SECRET_HASH_CONTEXT, secret.as_bytes()))
}

#[cfg(test)]
impl LeaseBroker {
    /// As if the leases had been used at `ms`, before the clock was set back.
    fn used_at_for_test(&self, ms: u64) -> Result<(), LeaseError> {
        self.state.update(DOCUMENT, |book: &mut Book| {
            book.seen_ms = ms;
            Ok(())
        })
    }

    /// Let a lease run out without waiting.
    pub(crate) fn expire_for_test(&self, lease_id: &str) -> Result<(), LeaseError> {
        self.state.update(DOCUMENT, |book: &mut Book| {
            for lease in &mut book.leases {
                if lease.lease_id == lease_id {
                    lease.expires_at_ms = 1;
                }
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::ProtectionAuditLog;
    use crate::vault::AccessBundle;

    #[test]
    fn an_identity_signs_in_only_with_its_secret_and_until_it_is_revoked()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = domain::WorkspaceStore::open_in_memory()?;
        let mut vault = SecretVault::from_master_key([3_u8; 32]);
        vault.put_secret("prod", "", "token", "value", AccessBundle::deny_all())?;
        let open = || {
            LeaseBroker::open(SealedState::open(
                &vault,
                &store,
                ProtectionAuditLog::kept_in(store.clone()),
            ))
        };
        let leases = open()?;
        let (ci, secret) = leases.register("CI runner")?;
        let (other, _) = leases.register("other")?;
        assert!(leases.authenticate(&ci.client_id, &secret));
        assert!(!leases.authenticate(&other.client_id, &secret));

        let lease = leases.grant(&vault, &ci.client_id, "prod/token", 60)?;
        assert!(
            leases
                .grant(&vault, &ci.client_id, "prod/none", 60)
                .is_err()
        );
        leases.expire_for_test(&lease.lease_id)?;
        open()?;

        // A clock set back does not give a lease its time again.
        let lease = leases.grant(&vault, &ci.client_id, "prod/token", 60)?;
        assert!(open()?.check(&ci.client_id, "prod/token").is_ok());
        leases.used_at_for_test(lease.expires_at_ms)?;
        assert!(matches!(
            open()?.check(&ci.client_id, "prod/token"),
            Err(LeaseRefusal::Expired(_))
        ));
        let logged = store.list_protection_audit_rows()?;
        assert!(logged.iter().any(|row| row.action == "lease_expired"));

        leases.revoke_identity(&ci.client_id)?;
        assert!(!leases.authenticate(&ci.client_id, &secret));
        assert!(matches!(
            leases.grant(&vault, &ci.client_id, "prod/token", 60),
            Err(LeaseError::IdentityRevoked(_))
        ));
        Ok(())
    }
}
