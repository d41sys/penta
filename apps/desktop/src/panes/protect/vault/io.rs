//! What the vault does with the key file and the workspace store. Everything here may block on
//! the disk or on the key derivation, so it runs off the UI thread (`work` in the parent) and
//! takes and returns plain values.

use std::path::PathBuf;

use domain::{WorkspaceLayout, WorkspaceStore, load_manifest};
use protect::keychain::EncryptedFileKeySealer;
use protect::keychain::{KdfCost, KdfUpgrade, KeyFileState};
use protect::{ProtectVaultError, ProtectionAuditLog, SecretVault};
use zeroize::Zeroizing;

use super::Phase;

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
    /// A line to say once: the key file was upgraded to the current format, or could not be.
    pub notice: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    /// Make a new vault: there must be no key file.
    Create,
    /// Open the vault that is there: a missing key file is an error, never a new key.
    Open,
}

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
pub(super) fn probe(t: &Target) -> Result<Phase, String> {
    let sealer = t.sealer(Zeroizing::new("probe".to_string()))?;
    let rows = t
        .store
        .list_vault_secret_rows()
        .map_err(|e| e.to_string())?;
    match sealer.probe() {
        KeyFileState::Missing if rows.is_empty() => Ok(Phase::Missing),
        KeyFileState::Missing => Err(
            "This workspace has secrets sealed with a key the desktop app cannot open (an OS keychain key). Close this workspace in the app, then open them with penta vault in a terminal.".to_string(),
        ),
        KeyFileState::Present { .. } => Ok(Phase::Locked),
        KeyFileState::Unusable(why) => Err(why),
    }
}

pub(super) fn open(
    t: &Target,
    passphrase: Zeroizing<String>,
    mode: Mode,
    audit: ProtectionAuditLog,
) -> Result<Opened, String> {
    let ws = t.workspace_id();
    let sealer = t.sealer(passphrase)?;
    let (vault, bad, key, notice) = match mode {
        Mode::Create => {
            let vault = SecretVault::create_with_sealer(&ws, &sealer, &t.store)
                .map_err(|e| describe(&e))?;
            // The key file was just sealed; opening it gives the key for later reads.
            let unlocked = sealer.unlock(&ws).map_err(|e| e.to_string())?;
            (vault, Vec::new(), unlocked.key.clone(), None)
        }
        Mode::Open => {
            let unlocked = sealer.unlock(&ws).map_err(|e| e.to_string())?;
            let notice = match &unlocked.upgrade {
                KdfUpgrade::NotNeeded => None,
                KdfUpgrade::Upgraded => {
                    Some("The key file was upgraded to the current format.".to_string())
                }
                KdfUpgrade::Failed(why) => Some(format!(
                    "The key file could not be upgraded and is unchanged: {why}"
                )),
            };
            let key = unlocked.key.clone();
            let (vault, bad) = SecretVault::load_from_store_lenient(key.clone(), &t.store)
                .map_err(|e| describe(&e))?;
            (vault, bad, key, notice)
        }
    };
    Ok(Opened {
        vault: vault.with_audit_log(audit),
        key,
        bad,
        notice,
    })
}

/// Reads the store again with the master key: the vault as it is stored now, with the audit
/// log attached. Every change starts from this, so what was done elsewhere stands.
pub(super) fn fresh(
    t: &Target,
    key: &Zeroizing<[u8; 32]>,
    audit: &ProtectionAuditLog,
) -> Result<(SecretVault, Vec<String>), String> {
    SecretVault::load_from_store_lenient(key.clone(), &t.store)
        .map(|(v, bad)| (v.with_audit_log(audit.clone()), bad))
        .map_err(|e| describe(&e))
}

/// Writes the one record `key`; a refusal is recorded in the audit log.
pub(super) fn save_record(
    t: &Target,
    vault: &SecretVault,
    key: &str,
    audit: &ProtectionAuditLog,
) -> Result<(), String> {
    vault.save_record(key, &t.store).map_err(|e| {
        let why = describe(&e);
        audit.record(
            super::ACTOR,
            "vault_save_failed",
            key,
            protect::AuditDecision::Blocked,
            &why,
        );
        why
    })
}

/// Removes `key` from the store and from `vault`; if the store refuses, nothing changes.
pub(super) fn remove(
    t: &Target,
    vault: &mut SecretVault,
    key: &str,
    audit: &ProtectionAuditLog,
) -> Result<(), String> {
    vault
        .remove_secret_with_audit(super::ACTOR, key, &t.store, Some(audit))
        .map(|_| ())
        .map_err(|e| describe(&e))
}
