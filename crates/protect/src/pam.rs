//! Machine identities and the secrets lent to them for a limited time.
//!
//! A program signs in to the proxy as a machine identity and may have a `{{vault:…}}` handle
//! filled only while it holds a lease on that secret. [`LeaseBroker::check`] asks the workspace
//! at each use, so a revocation from another window or command holds for the next request.
//!
//! A lease is for the value the secret had when it was lent ([`Lease::value_id`]). It ends with
//! that value: when the secret is revoked, deleted, rolled back or given another one, whoever
//! does it. Bringing the secret back, or adding another under its name, does not bring the lease
//! back. What the secret's policy allows can change meanwhile and holds at once, either way.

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
use crate::vault::{SealedSecretRecord, SecretVault, canonicalize_lookup_key};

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
/// A clock is put right by less than this all the time; one that goes back further was set back.
const CLOCK_SLACK_MS: u64 = 60_000;

#[derive(Debug, Error)]
pub enum LeaseError {
    #[error(
        "a machine identity needs a name of 1 to {MAX_NAME_CHARS} characters, none of them invisible"
    )]
    InvalidName,
    #[error("there is a machine identity named '{0}' already: choose another name, or revoke it")]
    NameInUse(String),
    #[error("there is no machine identity '{0}'")]
    IdentityNotFound(String),
    #[error("machine identity '{0}' has been revoked")]
    IdentityRevoked(String),
    #[error("there is no lease '{0}'")]
    LeaseNotFound(String),
    #[error("the vault holds no secret '{0}' that can be lent")]
    SecretNotFound(String),
    #[error("the secret '{0}' was changed elsewhere: lock the vault, unlock it and lend it again")]
    SecretChanged(String),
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
    #[error(
        "the lease of machine identity '{0}' was ended because this computer's clock was set back"
    )]
    ClockSetBack(String),
    #[error(
        "the lease of machine identity '{0}' has ended: the secret was revoked, deleted or given another value"
    )]
    SecretChanged(String),
    #[error("the lease of machine identity '{0}' was ended because a backup was restored")]
    Restored(String),
    #[error("the lease of machine identity '{0}' has been revoked")]
    Revoked(String),
    #[error("machine identity '{0}' has no lease on it")]
    NoLease(String),
    #[error("the leases cannot be read: {0}")]
    Unreadable(#[from] SealedError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineIdentity {
    pub client_id: String,
    pub name: String,
    pub created_at_ms: u64,
    pub revoked_at_ms: Option<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredIdentity {
    identity: MachineIdentity,
    secret_hash_hex: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseState {
    Active,
    Expired,
    /// The clock was set back while it ran, so nobody can say how much of it is left.
    ClockSetBack,
    /// The secret was revoked, deleted or given another value.
    SecretChanged,
    /// A backup or an archive was restored: it may have been revoked since that was made.
    Restored,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    pub lease_id: String,
    pub client_id: String,
    /// Vault key of the secret lent.
    pub secret_key: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    /// Which value of the secret is lent. One lent before this was kept is over.
    #[serde(default)]
    value_id: String,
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
}

/// Mark those of `leases` that are over at `now_ms` as ended, and give them back. `seen_ms` is the
/// latest time seen before: with a clock that was set back since, nobody can say how much of a
/// lease is left, so all of them are over.
pub fn end_leases(leases: &mut [Lease], seen_ms: u64, now_ms: u64) -> Vec<Lease> {
    let over_at = now_ms.max(seen_ms);
    let all = set_back(seen_ms, now_ms);
    leases
        .iter_mut()
        .filter(|lease| lease.ended.is_none() && (all || over_at >= lease.expires_at_ms))
        .map(|lease| {
            lease.ended = Some(if all && now_ms < lease.expires_at_ms {
                LeaseState::ClockSetBack
            } else {
                LeaseState::Expired
            });
            lease.clone()
        })
        .collect()
}

fn set_back(seen_ms: u64, now_ms: u64) -> bool {
    now_ms.saturating_add(CLOCK_SLACK_MS) < seen_ms
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Book {
    identities: BTreeMap<String, StoredIdentity>,
    leases: Vec<Lease>,
    /// The latest time the leases were used at, by the clock of then.
    #[serde(default)]
    seen_ms: u64,
    /// How often the clock turned out to be set back, and `seen_ms` began anew.
    #[serde(default)]
    set_back: u64,
    /// [`domain::WorkspaceStore::restored_copy`] when the leases were last looked at.
    #[serde(default)]
    restored: String,
}

impl Book {
    fn identity(&mut self, client_id: &str) -> Result<&mut MachineIdentity, LeaseError> {
        self.identities
            .get_mut(client_id)
            .map(|stored| &mut stored.identity)
            .ok_or_else(|| LeaseError::IdentityNotFound(client_id.to_string()))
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
    clock: Arc<Mutex<Option<Seen>>>,
}

/// The clock as this process last read it, while [`Book::set_back`] was `set_back`.
#[derive(Debug, Clone, Copy)]
struct Seen {
    set_back: u64,
    now_ms: u64,
    at: Instant,
}

impl LeaseBroker {
    /// Opens the workspace's leases, and ends those that ran out while it was closed.
    ///
    /// # Errors
    /// The stored leases cannot be opened.
    pub fn open(state: SealedState) -> Result<Self, LeaseError> {
        let broker = Self {
            state,
            clock: Arc::default(),
        };
        broker.sweep()?;
        Ok(broker)
    }

    /// Bring `book` to this moment: its leases that are over are ended, and given back.
    fn settle(&self, book: &mut Book) -> Result<Vec<Lease>, SealedError> {
        let mut ended = self.settle_clock(book);
        let restored = self.store().restored_copy()?;
        for lease in book.leases.iter_mut().filter(|lease| lease.ended.is_none()) {
            lease.ended = if book.restored != restored {
                Some(LeaseState::Restored)
            } else if self.live_value(&lease.secret_key)?.as_deref() != Some(&*lease.value_id) {
                Some(LeaseState::SecretChanged)
            } else {
                continue;
            };
            ended.push(lease.clone());
        }
        book.restored = restored;
        Ok(ended)
    }

    /// Which value of the secret `key` may be used, as it is stored now. Whoever fills the secret
    /// in checks the row itself against the vault's key.
    fn live_value(&self, key: &str) -> Result<Option<String>, SealedError> {
        let row = self.store().vault_secret_row(key)?;
        Ok(row
            .and_then(|row| serde_json::from_str(&row.sealed_record_json).ok())
            .and_then(|rec: SealedSecretRecord| rec.live_value().map(str::to_string)))
    }

    fn settle_clock(&self, book: &mut Book) -> Vec<Lease> {
        let now_ms = now_ms();
        let mut clock = self.clock.lock().unwrap_or_else(PoisonError::into_inner);
        if book.identities.is_empty() {
            // Nobody to lend to: no time has to be kept yet.
            *clock = None;
            return Vec::new();
        }
        // What the clock must show by now if nobody set it.
        let ran_to = clock
            .filter(|seen| seen.set_back == book.set_back)
            .map_or(0, |seen| {
                let ran = u64::try_from(seen.at.elapsed().as_millis()).unwrap_or(u64::MAX);
                seen.now_ms.saturating_add(ran)
            });
        let seen_ms = book.seen_ms.max(ran_to);
        let ended = end_leases(&mut book.leases, seen_ms, now_ms);
        if set_back(seen_ms, now_ms) {
            // `clock` stays: until this is stored, the next look has to find it again.
            book.seen_ms = now_ms;
            book.set_back += 1;
        } else {
            book.seen_ms = book.seen_ms.max(now_ms);
            *clock = Some(Seen {
                set_back: book.set_back,
                now_ms,
                at: Instant::now(),
            });
        }
        ended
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

    /// Every machine identity and every lease, newest first. A lease is active here when
    /// [`Self::check`] would allow it.
    ///
    /// # Errors
    /// The stored leases cannot be opened.
    pub fn list(&self) -> Result<(Vec<MachineIdentity>, Vec<Lease>), LeaseError> {
        let mut book: Book = self.state.read(DOCUMENT)?;
        self.settle(&mut book)?;
        let mut identities: Vec<_> = book.identities.into_values().map(|s| s.identity).collect();
        identities.sort_by_key(|i| std::cmp::Reverse(i.created_at_ms));
        let mut leases = book.leases;
        leases.reverse();
        Ok((identities, leases))
    }

    /// Make an identity. Its secret is given here once and only its hash is kept.
    ///
    /// # Errors
    /// The name cannot be used or is that of another one that is not revoked, or the identity is
    /// not stored.
    pub fn register(&self, name: &str) -> Result<(MachineIdentity, Zeroizing<String>), LeaseError> {
        let unseen = |c: char| c.is_control() || policy::is_invisible_format_char(c);
        let name = name.trim();
        if name.chars().any(unseen) {
            return Err(LeaseError::InvalidName);
        }
        // Names that differ in their spaces only look the same.
        let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
        if name.is_empty() || name.chars().count() > MAX_NAME_CHARS {
            return Err(LeaseError::InvalidName);
        }
        let mut raw = Zeroizing::new([0_u8; 32]);
        rand::rng().fill_bytes(raw.as_mut());
        let secret = Zeroizing::new(hex::encode(raw.as_slice()));
        let identity = MachineIdentity {
            client_id: format!("{CLIENT_ID_START}{}", random_id()),
            name: name.clone(),
            created_at_ms: now_ms(),
            revoked_at_ms: None,
        };
        self.state.update(DOCUMENT, |book: &mut Book| {
            let same = |s: &StoredIdentity| {
                s.identity.revoked_at_ms.is_none()
                    && s.identity.name.to_lowercase() == name.to_lowercase()
            };
            if book.identities.values().any(same) {
                return Err(LeaseError::NameInUse(name.clone()));
            }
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
        let credentials = Zeroizing::new(format!("{}:{}\n", identity.client_id, *secret));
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
        self.sweep()?;
        let revoked = self.state.update(DOCUMENT, |book: &mut Book| {
            let identity = book.identity(client_id)?;
            identity.revoked_at_ms.get_or_insert_with(now_ms);
            let identity = identity.clone();
            for lease in &mut book.leases {
                if lease.client_id == client_id && lease.ended.is_none() {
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
    ///
    /// # Errors
    /// The identities cannot be read.
    pub fn authenticate(&self, client_id: &str, secret: &str) -> Result<bool, LeaseRefusal> {
        let book: Book = self.state.read(DOCUMENT)?;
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
        Ok(known)
    }

    /// Lend the secret `secret_key` of `vault` to `client_id`. What the secret itself allows
    /// (hosts, methods, paths) holds on top.
    ///
    /// # Errors
    /// There is no such identity, the secret is not stored as `vault` holds it, or the time is out
    /// of range.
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
        let Some(value_id) = vault
            .get_record(&secret_key)
            .and_then(|rec| rec.live_value())
        else {
            return Err(LeaseError::SecretNotFound(secret_key));
        };
        let (lease, ended) = self.state.update(DOCUMENT, |book: &mut Book| {
            if book.identity(client_id)?.revoked_at_ms.is_some() {
                return Err(LeaseError::IdentityRevoked(client_id.to_string()));
            }
            let ended = self.settle(book)?;
            // Not a value the person who lends it has not seen.
            if self.live_value(&secret_key)?.as_deref() != Some(value_id) {
                return Err(LeaseError::SecretChanged(secret_key.clone()));
            }
            let now = now_ms();
            let lease = Lease {
                lease_id: format!("lease_{}", random_id()),
                client_id: client_id.to_string(),
                secret_key: secret_key.clone(),
                issued_at_ms: now,
                expires_at_ms: now.saturating_add(seconds * 1_000),
                value_id: value_id.to_string(),
                ended: None,
            };
            book.leases.push(lease.clone());
            Ok((lease, ended))
        })?;
        self.record_ended(&ended);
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
        self.sweep()?;
        let lease = self.state.update(DOCUMENT, |book: &mut Book| {
            let lease = book
                .leases
                .iter_mut()
                .find(|lease| lease.lease_id == lease_id)
                .ok_or_else(|| LeaseError::LeaseNotFound(lease_id.to_string()))?;
            lease.ended.get_or_insert(LeaseState::Revoked);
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

    /// The book as it is at this moment. What changed in it is stored, and each lease that ran out
    /// written to the audit log, as far as that works: what is given back counts either way.
    fn current(&self) -> Result<(Book, Result<(), LeaseError>), SealedError> {
        let mut book: Book = self.state.read(DOCUMENT)?;
        let (seen_ms, set_back) = (book.seen_ms, book.set_back);
        let ended = self.settle(&mut book)?;
        let changed = !ended.is_empty()
            || book.set_back != set_back
            || book.seen_ms >= seen_ms.saturating_add(TIME_KEPT_EVERY_MS);
        if !changed {
            return Ok((book, Ok(())));
        }
        let stored = self.state.update(DOCUMENT, |book: &mut Book| {
            let ended = self.settle(book)?;
            book.drop_old_ended();
            Ok::<_, LeaseError>(ended)
        });
        Ok((book, stored.map(|ended| self.record_ended(&ended))))
    }

    /// End the leases that ran out, and note the time. Called once a minute while secrets are
    /// lent, it has a clock that was set back noticed before the next lease is granted.
    ///
    /// # Errors
    /// The stored leases cannot be read or written.
    pub fn sweep(&self) -> Result<(), LeaseError> {
        self.current()?.1
    }

    fn record_ended(&self, ended: &[Lease]) {
        for lease in ended {
            let why = match lease.ended {
                Some(LeaseState::ClockSetBack) => "was ended: this computer's clock was set back",
                Some(LeaseState::SecretChanged) => {
                    "was ended: the secret was revoked, deleted or given another value"
                }
                Some(LeaseState::Restored) => "was ended: a backup was restored",
                _ => "ran out",
            };
            self.record(
                "lease_expired",
                &lease.lease_id,
                AuditDecision::Revoked,
                format!("'{}' lent to {} {why}", lease.secret_key, lease.client_id),
            );
        }
    }

    /// Whether `client_id` may use `secret_key` at this moment.
    ///
    /// # Errors
    /// Why not. Leases that cannot be read allow nothing.
    pub fn check(&self, client_id: &str, secret_key: &str) -> Result<(), LeaseRefusal> {
        let (mut book, _) = self.current()?;
        if book
            .identity(client_id)
            .is_ok_and(|identity| identity.revoked_at_ms.is_some())
        {
            return Err(LeaseRefusal::IdentityRevoked(client_id.to_string()));
        }
        let mut last = None;
        for lease in &book.leases {
            if lease.client_id == client_id && lease.secret_key == secret_key {
                match lease.ended {
                    None => return Ok(()),
                    ended => last = ended,
                }
            }
        }
        let who = client_id.to_string();
        Err(match last {
            Some(LeaseState::Expired) => LeaseRefusal::Expired(who),
            Some(LeaseState::ClockSetBack) => LeaseRefusal::ClockSetBack(who),
            Some(LeaseState::SecretChanged) => LeaseRefusal::SecretChanged(who),
            Some(LeaseState::Restored) => LeaseRefusal::Restored(who),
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
    /// As if the clock had shown `ms` when the leases were last used.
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
        vault.save_to_store(&store)?;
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
        // Two of one name could not be told apart where a secret is lent.
        for same in [" ci Runner", "CI  runner", "CI\u{a0}runner"] {
            assert!(
                matches!(leases.register(same), Err(LeaseError::NameInUse(_))),
                "{same:?}"
            );
        }
        assert!(matches!(
            leases.register("CI\u{200b} runner"),
            Err(LeaseError::InvalidName)
        ));
        assert!(leases.authenticate(&ci.client_id, &secret)?);
        assert!(!leases.authenticate(&other.client_id, &secret)?);

        let lease = leases.grant(&vault, &ci.client_id, "prod/token", 60)?;
        assert!(
            leases
                .grant(&vault, &ci.client_id, "prod/none", 60)
                .is_err()
        );
        leases.expire_for_test(&lease.lease_id)?;
        open()?;

        // A clock that was a year ahead, or is set back, ends what is lent. What is lent after
        // that runs on the clock as it is now, in each process.
        leases.grant(&vault, &ci.client_id, "prod/token", 60)?;
        assert!(leases.check(&ci.client_id, "prod/token").is_ok());
        leases.used_at_for_test(now_ms() + 365 * 24 * 3_600_000)?;
        let active = |leases: &LeaseBroker| {
            leases
                .list()
                .map(|(_, all)| all.iter().filter(|l| l.ended.is_none()).count())
        };
        assert_eq!(active(&leases)?, 0);
        assert!(matches!(
            leases.check(&ci.client_id, "prod/token"),
            Err(LeaseRefusal::ClockSetBack(_))
        ));
        let lease = open()?.grant(&vault, &ci.client_id, "prod/token", 60)?;
        assert!(lease.expires_at_ms <= now_ms() + 60_000);
        assert!(leases.check(&ci.client_id, "prod/token").is_ok());
        assert_eq!(active(&leases)?, 1);
        let logged = store.list_protection_audit_rows()?;
        assert!(logged.iter().any(|row| row.action == "lease_expired"));

        leases.revoke_identity(&ci.client_id)?;
        assert!(!leases.authenticate(&ci.client_id, &secret)?);
        assert!(matches!(
            leases.grant(&vault, &ci.client_id, "prod/token", 60),
            Err(LeaseError::IdentityRevoked(_))
        ));
        leases.register("CI runner")?;
        Ok(())
    }

    #[test]
    fn programs_and_leases_of_a_later_penta_are_not_written_over()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = domain::WorkspaceStore::open_in_memory()?;
        let mut vault = SecretVault::from_master_key([3_u8; 32]);
        vault.put_secret("prod", "", "token", "value", AccessBundle::deny_all())?;
        vault.save_to_store(&store)?;
        let leases =
            LeaseBroker::open(SealedState::open(&vault, &store, ProtectionAuditLog::new()))?;
        let (ci, _) = leases.register("ci")?;
        leases.grant(&vault, &ci.client_id, "prod/token", 600)?;
        let program = format!("/identities/{}", ci.client_id);
        crate::sealed::assert_a_later_field_is_kept(
            &leases.state,
            DOCUMENT,
            &["", "/leases/0", &program, &format!("{program}/identity")],
            || {
                leases
                    .register("other")
                    .map(drop)
                    .map_err(|e| e.to_string())
            },
        )
    }

    #[test]
    fn a_lease_ends_with_the_value_it_was_given_for() -> Result<(), Box<dyn std::error::Error>> {
        const KEY: &str = "prod/key";
        let dir = tempfile::tempdir()?;
        let db = dir.path().join("workspace.sqlite");
        let store = domain::WorkspaceStore::open(&db)?;
        let mut vault = SecretVault::from_master_key([3_u8; 32]);
        let put = |vault: &mut SecretVault, value: &str| {
            vault.put_secret_reviving_with_audit(
                "prod",
                "",
                "key",
                value,
                AccessBundle::deny_all(),
                None,
            )?;
            vault.save_record(KEY, &store)
        };
        let open = |vault: &SecretVault, store: &domain::WorkspaceStore| {
            LeaseBroker::open(SealedState::open(vault, store, ProtectionAuditLog::new()))
        };
        put(&mut vault, "one")?;
        let leases = open(&vault, &store)?;
        let (program, _) = leases.register("runner")?;
        let id = program.client_id;
        let over = |leases: &LeaseBroker| {
            matches!(leases.check(&id, KEY), Err(LeaseRefusal::SecretChanged(_)))
        };

        // What the policy allows may change; the value is still the one that was lent.
        leases.grant(&vault, &id, KEY, 86_400)?;
        vault.update_bundle(
            KEY,
            AccessBundle::for_http(vec!["a.test".into()], vec!["GET".into()], vec![]),
        )?;
        vault.save_record(KEY, &store)?;
        leases.check(&id, KEY)?;

        put(&mut vault, "two")?;
        assert!(over(&leases), "another value");

        // Nobody looks at the lease between the two steps.
        leases.grant(&vault, &id, KEY, 86_400)?;
        vault.revoke_secret(KEY)?;
        vault.save_record(KEY, &store)?;
        put(&mut vault, "two")?;
        assert!(over(&leases), "revoked and restored");

        leases.grant(&vault, &id, KEY, 86_400)?;
        vault.remove_secret(KEY, &store)?;
        put(&mut vault, "two")?;
        assert!(over(&leases), "deleted and added again");

        let stale = vault.clone();
        put(&mut vault, "three")?;
        assert!(matches!(
            leases.grant(&stale, &id, KEY, 60),
            Err(LeaseError::SecretChanged(_))
        ));

        // A backup holds the lease as it was before it was revoked.
        let lease = leases.grant(&vault, &id, KEY, 86_400)?;
        let backup = domain::back_up(&db, 5)?;
        leases.revoke_lease(&lease.lease_id)?;
        drop(leases);
        drop(store);
        domain::restore_backup(&db, &backup.path)?;
        let store = domain::WorkspaceStore::open(&db)?;
        let leases = open(&vault, &store)?;
        assert!(matches!(
            leases.check(&id, KEY),
            Err(LeaseRefusal::Restored(_))
        ));
        leases.grant(&vault, &id, KEY, 60)?;
        leases.check(&id, KEY)?;
        Ok(())
    }
}
