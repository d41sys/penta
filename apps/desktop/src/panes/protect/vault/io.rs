//! What the vault does with the key file and the workspace store. Everything here may block on
//! the disk or on the key derivation, so it runs off the UI thread (`work` in the parent) and
//! takes and returns plain values.

use std::path::PathBuf;

use domain::{WorkspaceLayout, WorkspaceStore, load_manifest};
use protect::keychain::EncryptedFileKeySealer;
use protect::keychain::{KdfCost, KdfUpgrade, KeyFileState};
use protect::{
    InfisicalSyncError, LeaseBroker, LeaseError, PkiError, PrivatePkiCa, ProtectVaultError,
    ProtectionAuditLog, SealedError, SealedState, SecretVault,
};
use zeroize::Zeroizing;

use super::Phase;
use super::lists::Books;
use crate::App;

/// The key file's name: the one `penta vault` uses.
const KEY_FILE: &str = ".penta-vault.key.enc";

/// Where the vault's files are: what a background step needs, cloned out of the app.
#[derive(Clone)]
pub(super) struct Target {
    pub workspace_dir: PathBuf,
    pub store: WorkspaceStore,
    /// What one passphrase guess costs; production passes `KdfCost::DEFAULT`.
    pub cost: KdfCost,
}

impl Target {
    fn key_file(&self) -> PathBuf {
        self.workspace_dir.join(KEY_FILE)
    }

    /// The id the key is sealed for: the workspace's name, as `penta vault` takes it.
    fn workspace_id(&self) -> String {
        let layout = WorkspaceLayout::from_root(&self.workspace_dir);
        if let Ok(manifest) = load_manifest(&layout)
            && !manifest.name.trim().is_empty()
        {
            return manifest.name;
        }
        layout
            .root
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("workspace")
            .to_string()
    }

    fn sealer(&self, passphrase: Zeroizing<String>) -> Result<EncryptedFileKeySealer, String> {
        EncryptedFileKeySealer::with_cost(self.key_file(), passphrase, self.cost)
            .map_err(|e| e.to_string())
    }
}

/// What a vault that was opened gives back.
pub(super) struct Opened {
    pub vault: SecretVault,
    /// The master key, for reading the store again before each change.
    pub key: Zeroizing<[u8; 32]>,
    /// Stored rows that fail verification under the key.
    pub bad: Vec<String>,
    /// Whether the key file was upgraded to the current format, or could not be: said once.
    pub upgrade: KdfUpgrade,
    /// The programs, leases and certificates, or why they cannot be read.
    pub books: Books,
}

/// Why a step did not work. The step runs off the UI thread; [`Failure::say`] puts it in words
/// back on it.
pub(super) enum Failure {
    Vault(ProtectVaultError),
    /// A catalog key that says it all.
    Said(&'static str),
    Other(String),
}

impl From<ProtectVaultError> for Failure {
    fn from(e: ProtectVaultError) -> Self {
        Self::Vault(e)
    }
}

impl From<LeaseError> for Failure {
    fn from(e: LeaseError) -> Self {
        match e {
            LeaseError::Sealed(SealedError::Unknown(_)) => {
                Self::Said("protect.vault.err.newer_leases")
            }
            e => Self::Other(e.to_string()),
        }
    }
}

impl From<PkiError> for Failure {
    fn from(e: PkiError) -> Self {
        match e {
            PkiError::Sealed(SealedError::Unknown(_)) => {
                Self::Said("protect.vault.err.newer_certs")
            }
            e => Self::Other(e.to_string()),
        }
    }
}

impl From<InfisicalSyncError> for Failure {
    fn from(e: InfisicalSyncError) -> Self {
        Self::Other(e.to_string())
    }
}

impl Failure {
    pub(super) fn say(&self, app: &App) -> String {
        match self {
            Self::Vault(e) => say(app, e),
            Self::Said(key) => app.text(key),
            Self::Other(why) => why.clone(),
        }
    }
}

/// A vault error in the window's words.
pub(super) fn say(app: &App, e: &ProtectVaultError) -> String {
    match e {
        ProtectVaultError::IntegrityFailed => app.text("protect.vault.err.mismatch_key"),
        ProtectVaultError::ChangedElsewhere(key) => {
            app.format("protect.vault.err.changed_elsewhere", &[("key", key)])
        }
        ProtectVaultError::OrphanedSecrets(n) => {
            app.plural("protect.vault.err.orphaned", *n as f64, &[("count", n)])
        }
        ProtectVaultError::Store(why) => app.format("protect.vault.err.store", &[("error", why)]),
        other => other.to_string(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    /// Make a new vault: there must be no key file.
    Create,
    /// Open the vault that is there: a missing key file is an error, never a new key.
    Open,
}

/// A vault error in English, as the audit log keeps it.
pub(super) fn describe(e: &ProtectVaultError) -> String {
    match e {
        ProtectVaultError::IntegrityFailed => {
            "The stored secrets do not match this vault's key: they were changed, or sealed with another key.".to_string()
        }
        ProtectVaultError::ChangedElsewhere(key) => format!(
            "{key} was changed somewhere else. Lock the vault and unlock it again to see it as it is now."
        ),
        ProtectVaultError::OrphanedSecrets(n) => format!(
            "This workspace holds {} but has no key file for them. A new vault would not open them, so none is made.",
            ui::count_label(*n, "sealed secret", "sealed secrets")
        ),
        ProtectVaultError::Store(why) => format!("The workspace store refused the change: {why}"),
        other => other.to_string(),
    }
}

/// Looks at the vault without opening it: nothing, a key file, or something broken. The key
/// file is read with a size and type limit and no passphrase.
pub(super) fn probe(t: &Target) -> Result<Phase, Failure> {
    let sealer = t
        .sealer(Zeroizing::new("probe".to_string()))
        .map_err(Failure::Other)?;
    let sealed = t
        .store
        .sealed_item_count()
        .map_err(|e| Failure::Other(e.to_string()))?;
    match sealer.probe() {
        KeyFileState::Missing if sealed == 0 => Ok(Phase::Missing),
        KeyFileState::Missing => Err(Failure::Said("protect.vault.err.keychain")),
        KeyFileState::Present { .. } => Ok(Phase::Locked),
        KeyFileState::Unusable(why) => Err(Failure::Other(why)),
    }
}

pub(super) fn open(
    t: &Target,
    passphrase: Zeroizing<String>,
    mode: Mode,
    audit: ProtectionAuditLog,
) -> Result<Opened, Failure> {
    let ws = t.workspace_id();
    let sealer = t.sealer(passphrase).map_err(Failure::Other)?;
    let (vault, bad, key, upgrade) = match mode {
        Mode::Create => {
            let vault = SecretVault::create_with_sealer(&ws, &sealer, &t.store)?;
            // The key file was just sealed; opening it gives the key for later reads.
            let unlocked = sealer
                .unlock(&ws)
                .map_err(|e| Failure::Other(e.to_string()))?;
            (
                vault,
                Vec::new(),
                unlocked.key.clone(),
                KdfUpgrade::NotNeeded,
            )
        }
        Mode::Open => {
            let unlocked = sealer
                .unlock(&ws)
                .map_err(|e| Failure::Other(e.to_string()))?;
            let key = unlocked.key.clone();
            let (vault, bad) = SecretVault::load_from_store_lenient(key.clone(), &t.store)?;
            (vault, bad, key, unlocked.upgrade.clone())
        }
    };
    let books = books(t, &vault, &audit);
    Ok(Opened {
        vault: vault.with_audit_log(audit),
        key,
        bad,
        upgrade,
        books,
    })
}

/// The programs, leases and certificates as they are stored now; leases that ran out end here.
/// A record that cannot be read does not keep the other one from being shown.
pub(super) fn books(t: &Target, vault: &SecretVault, audit: &ProtectionAuditLog) -> Books {
    let sealed = SealedState::open(vault, &t.store, audit.clone());
    let mut books = Books {
        now_ms: u64::try_from(crate::host::now_ms()).unwrap_or(0),
        ..Books::default()
    };
    match LeaseBroker::open(sealed.clone()).and_then(|broker| broker.list()) {
        Ok((programs, leases)) => (books.programs, books.leases) = (programs, leases),
        Err(e) => books.leases_unread = Some(e.into()),
    }
    let ca = PrivatePkiCa::new(sealed);
    match ca.list().and_then(|certs| Ok((certs, ca.authorities()?))) {
        Ok((certs, cas)) => (books.certs, books.cas) = (certs, cas),
        Err(e) => books.certs_unread = Some(e.into()),
    }
    books
}

/// Reads the store again with the master key: the vault as it is stored now, with the audit
/// log attached. Every change starts from this, so what was done elsewhere stands.
pub(super) fn fresh(
    t: &Target,
    key: &Zeroizing<[u8; 32]>,
    audit: &ProtectionAuditLog,
) -> Result<(SecretVault, Vec<String>), Failure> {
    SecretVault::load_from_store_lenient(key.clone(), &t.store)
        .map(|(v, bad)| (v.with_audit_log(audit.clone()), bad))
        .map_err(Failure::Vault)
}

/// Writes the one record `key`; a refusal is recorded in the audit log.
pub(super) fn save_record(
    t: &Target,
    vault: &SecretVault,
    key: &str,
    audit: &ProtectionAuditLog,
) -> Result<(), Failure> {
    vault
        .save_record(key, &t.store)
        .map_err(|e| not_saved(key, e, audit))
}

/// Writes every record of `vault` that changed, or none.
pub(super) fn save_all(
    t: &Target,
    vault: &SecretVault,
    audit: &ProtectionAuditLog,
) -> Result<(), Failure> {
    vault
        .save_to_store(&t.store)
        .map(|_| ())
        .map_err(|e| not_saved("vault", e, audit))
}

fn not_saved(resource: &str, e: ProtectVaultError, audit: &ProtectionAuditLog) -> Failure {
    audit.record(
        super::ACTOR,
        "vault_save_failed",
        resource,
        protect::AuditDecision::Blocked,
        describe(&e),
    );
    Failure::Vault(e)
}

/// Removes `key` from the store and from `vault`; if the store refuses, nothing changes.
pub(super) fn remove(
    t: &Target,
    vault: &mut SecretVault,
    key: &str,
    audit: &ProtectionAuditLog,
) -> Result<(), Failure> {
    vault
        .remove_secret_with_audit(super::ACTOR, key, &t.store, Some(audit))
        .map(|_| ())
        .map_err(Failure::Vault)
}
