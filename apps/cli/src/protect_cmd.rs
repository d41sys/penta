//! `penta-cli protect`: named keys, machine identities and their leases, the private CA, the
//! Infisical import, the audit log and the honeytokens of a workspace.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use clap::{Args, Subcommand, ValueEnum};
use domain::{WorkspaceLayout, WorkspaceStore, load_manifest};
use policy::read_picked_file;
use protect::{
    AccessBundle, CertState, CertTemplate, DetachedSignature, EnvelopeCiphertext, ImportChange,
    InfisicalSyncConfig, KeyKind, LeaseBroker, LocalKms, PrivatePkiCa, ProtectionAuditEntry,
    ProtectionAuditLog, RevocationReason, SealedState, SecretVault, StoredAudit,
    check_stored_audit, verify_audit_entries_with_anchor,
};
use serde::Serialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{
    MAX_AUDIT_FILE_BYTES, now_epoch_ms, open_reader, open_store, open_workspace_vault,
    read_bounded_utf8_file, refuse_unwritable, sending_scope,
};

const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
/// An input of that size, encrypted.
const MAX_ENVELOPE_BYTES: u64 = 96 * 1024 * 1024;

// The workspace whose vault a command opens. No doc comment: clap would take it for the help of
// a command that has none of its own.
#[derive(Debug, Args)]
pub(crate) struct VaultAt {
    #[arg(long)]
    workspace: PathBuf,
    /// Read the passphrase for `<workspace>/.penta-vault.key.enc` from this environment variable
    /// instead of using the OS keychain.
    #[arg(long = "keyfile-passphrase-env")]
    keyfile_passphrase_env: Option<String>,
}

struct Opened {
    store: WorkspaceStore,
    vault: SecretVault,
}

impl VaultAt {
    pub(crate) fn workspace(&self) -> &Path {
        &self.workspace
    }

    fn open(&self) -> Result<Opened, String> {
        let layout = WorkspaceLayout::from_root(&self.workspace);
        let store = open_store(&layout.db_file)?;
        let vault = open_workspace_vault(&layout, &store, self.keyfile_passphrase_env.as_deref())?;
        Ok(Opened { store, vault })
    }
}

impl Opened {
    fn sealed(&self) -> SealedState {
        SealedState::open(&self.vault, &self.store, audit_log(&self.store))
    }

    fn leases(&self) -> Result<LeaseBroker, String> {
        LeaseBroker::open(self.sealed()).map_err(|e| e.to_string())
    }
}

/// What this command does with the vault, kept in the workspace's audit log.
static AUDIT: OnceLock<ProtectionAuditLog> = OnceLock::new();

/// The audit log of this command; it works on one workspace.
pub(crate) fn audit_log(store: &WorkspaceStore) -> ProtectionAuditLog {
    AUDIT
        .get_or_init(|| ProtectionAuditLog::kept_in(store.clone()))
        .clone()
}

/// Write what the audit log still holds back, and say so if an entry is missing from it.
pub(crate) fn finish_audit() {
    let Some(audit) = AUDIT.get() else {
        return;
    };
    audit.write_left_out();
    if audit.take_lost() {
        eprintln!("warning: what was done could not be written to the workspace's audit log");
    }
}

fn print_json(value: &impl Serialize) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    println!("{text}");
    Ok(())
}

/// The bytes of `path`, or of the standard input for `-`.
fn read_input(path: &Path, max: u64) -> Result<Zeroizing<Vec<u8>>, String> {
    if path == Path::new("-") {
        let mut bytes = Zeroizing::new(Vec::new());
        std::io::stdin()
            .lock()
            .take(max + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("failed to read the standard input: {e}"))?;
        if bytes.len() as u64 > max {
            return Err(format!("the standard input is over {max} bytes"));
        }
        return Ok(bytes);
    }
    let path = std::path::absolute(path).map_err(|e| e.to_string())?;
    read_picked_file(&path, max)
        .map(Zeroizing::new)
        .map_err(|e| e.to_string())
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path, what: &str) -> Result<T, String> {
    serde_json::from_slice(&read_input(path, MAX_ENVELOPE_BYTES)?)
        .map_err(|e| format!("'{}' is not {what}: {e}", path.display()))
}

/// Write `value` to `out`, or print it: for what is no secret.
fn give(value: &impl Serialize, out: Option<&Path>) -> Result<(), String> {
    let Some(out) = out else {
        return print_json(value);
    };
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    write_out(out, text.as_bytes())
}

/// Write `bytes` to `out`, whole or not at all: it may be the only copy of what it replaces.
fn write_out(out: &Path, bytes: &[u8]) -> Result<(), String> {
    refuse_unwritable(out)?;
    protect::write_private_file(out, bytes)
        .map_err(|e| format!("failed to write '{}': {e}", out.display()))?;
    println!("Wrote {}", out.display());
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum KeyUse {
    Encryption,
    Signing,
}

#[derive(Debug, Subcommand)]
pub(crate) enum KmsCommands {
    /// Make a named key. It is sealed in the workspace and never leaves it.
    Create {
        #[command(flatten)]
        at: VaultAt,
        #[arg(long)]
        key: String,
        #[arg(long = "for", value_enum, default_value = "encryption")]
        purpose: KeyUse,
    },
    /// List the keys; a signing key with its public key.
    List {
        #[command(flatten)]
        at: VaultAt,
    },
    /// Make a new version of a key. What older versions encrypted or signed still opens.
    Rotate {
        #[command(flatten)]
        at: VaultAt,
        #[arg(long)]
        key: String,
    },
    /// Refuse a key for everything but verifying signatures, until it is enabled again.
    Disable {
        #[command(flatten)]
        at: VaultAt,
        #[arg(long)]
        key: String,
    },
    /// Let a disabled key be used again.
    Enable {
        #[command(flatten)]
        at: VaultAt,
        #[arg(long)]
        key: String,
    },
    /// Encrypt a file of up to 64 MiB, or the standard input with `--in -`.
    Encrypt {
        #[command(flatten)]
        at: VaultAt,
        #[arg(long)]
        key: String,
        #[arg(long = "in")]
        input: PathBuf,
        /// Printed when not given.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Decrypt into a file only you can read.
    Decrypt {
        #[command(flatten)]
        at: VaultAt,
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Move an encrypted file to the newest version of its key. The content is not decrypted.
    Rewrap {
        #[command(flatten)]
        at: VaultAt,
        #[arg(long = "in")]
        input: PathBuf,
        /// Printed when not given; the same file as `--in` is replaced.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Sign a file (Ed25519).
    Sign {
        #[command(flatten)]
        at: VaultAt,
        #[arg(long)]
        key: String,
        #[arg(long = "in")]
        input: PathBuf,
        /// Printed when not given.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Check a file against a signature made by `sign`; fails when it does not match.
    Verify {
        #[command(flatten)]
        at: VaultAt,
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        signature: PathBuf,
    },
}

impl KmsCommands {
    pub(crate) fn workspace(&self) -> &Path {
        match self {
            Self::Create { at, .. }
            | Self::List { at }
            | Self::Rotate { at, .. }
            | Self::Disable { at, .. }
            | Self::Enable { at, .. }
            | Self::Encrypt { at, .. }
            | Self::Decrypt { at, .. }
            | Self::Rewrap { at, .. }
            | Self::Sign { at, .. }
            | Self::Verify { at, .. } => at.workspace(),
        }
    }
}

pub(crate) fn kms(action: KmsCommands) -> Result<(), String> {
    let open = |at: &VaultAt| Ok::<_, String>(LocalKms::new(at.open()?.sealed()));
    let failed = |e: protect::KmsError| e.to_string();
    match action {
        KmsCommands::Create { at, key, purpose } => {
            let kind = match purpose {
                KeyUse::Encryption => KeyKind::Encryption,
                KeyUse::Signing => KeyKind::Signing,
            };
            print_json(&open(&at)?.create(&key, kind).map_err(failed)?)
        }
        KmsCommands::List { at } => print_json(&open(&at)?.list().map_err(failed)?),
        KmsCommands::Rotate { at, key } => print_json(&open(&at)?.rotate(&key).map_err(failed)?),
        KmsCommands::Disable { at, key } => {
            print_json(&open(&at)?.set_enabled(&key, false).map_err(failed)?)
        }
        KmsCommands::Enable { at, key } => {
            print_json(&open(&at)?.set_enabled(&key, true).map_err(failed)?)
        }
        KmsCommands::Encrypt {
            at,
            key,
            input,
            out,
        } => {
            let plain = read_input(&input, MAX_INPUT_BYTES)?;
            let sealed = open(&at)?.encrypt(&key, &plain).map_err(failed)?;
            give(&sealed, out.as_deref())
        }
        KmsCommands::Decrypt { at, input, out } => {
            refuse_unwritable(&out)?;
            let envelope: EnvelopeCiphertext = read_json(&input, "a file `encrypt` wrote")?;
            let plain = open(&at)?.decrypt(&envelope).map_err(failed)?;
            write_out(&out, &plain)
        }
        KmsCommands::Rewrap { at, input, out } => {
            let envelope: EnvelopeCiphertext = read_json(&input, "a file `encrypt` wrote")?;
            give(
                &open(&at)?.rewrap(&envelope).map_err(failed)?,
                out.as_deref(),
            )
        }
        KmsCommands::Sign {
            at,
            key,
            input,
            out,
        } => {
            let message = read_input(&input, MAX_INPUT_BYTES)?;
            let signature = open(&at)?.sign(&key, &message).map_err(failed)?;
            give(&signature, out.as_deref())
        }
        KmsCommands::Verify {
            at,
            input,
            signature,
        } => {
            let message = read_input(&input, MAX_INPUT_BYTES)?;
            let signature: DetachedSignature = read_json(&signature, "a signature `sign` wrote")?;
            open(&at)?.verify(&signature, &message).map_err(failed)?;
            print_json(&json!({
                "verified": true,
                "key_id": signature.key_id,
                "key_version": signature.key_version,
            }))
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Machine identities and leases
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Subcommand)]
pub(crate) enum IdentityCommands {
    /// Register a program that may be lent secrets, and write its credentials to a file.
    Add {
        #[command(flatten)]
        at: VaultAt,
        #[arg(long)]
        name: String,
        /// Where the credentials go, as `CLIENT_ID:CLIENT_SECRET`. Only you can read the file,
        /// and they are not shown again.
        #[arg(long)]
        out: PathBuf,
    },
    /// List the machine identities.
    List {
        #[command(flatten)]
        at: VaultAt,
    },
    /// Shut a machine identity out and end its leases, from its next request on.
    Revoke {
        #[command(flatten)]
        at: VaultAt,
        #[arg(long)]
        id: String,
    },
}

impl IdentityCommands {
    pub(crate) fn workspace(&self) -> &Path {
        match self {
            Self::Add { at, .. } | Self::List { at } | Self::Revoke { at, .. } => at.workspace(),
        }
    }
}

pub(crate) fn identity(action: IdentityCommands) -> Result<(), String> {
    match action {
        IdentityCommands::Add { at, name, out } => {
            refuse_unwritable(&out)?;
            let identity = at
                .open()?
                .leases()?
                .register_to(&name, &out)
                .map_err(|e| e.to_string())?;
            print_json(&json!({
                "identity": identity,
                "credentials_file": out.display().to_string(),
                "use": "give the file's content as the user of the proxy address of \
                        `penta-cli proxy --vault`: http://CLIENT_ID:CLIENT_SECRET@ADDRESS",
            }))
        }
        IdentityCommands::List { at } => {
            print_json(&at.open()?.leases()?.list().map_err(|e| e.to_string())?.0)
        }
        IdentityCommands::Revoke { at, id } => print_json(
            &at.open()?
                .leases()?
                .revoke_identity(&id)
                .map_err(|e| e.to_string())?,
        ),
    }
}

#[derive(Debug, Subcommand)]
pub(crate) enum LeaseCommands {
    /// Lend one vault secret to a machine identity for a limited time. The lease ends at once when
    /// the secret is revoked, deleted or given another value, or a backup is restored.
    Grant {
        #[command(flatten)]
        at: VaultAt,
        /// The client id `identity add` printed.
        #[arg(long)]
        identity: String,
        /// The vault key of the secret, such as `prod/api/token`.
        #[arg(long)]
        secret: String,
        #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=1440))]
        minutes: u64,
    },
    /// List the leases and how each ended: run out, revoked, or with the value it was for.
    List {
        #[command(flatten)]
        at: VaultAt,
    },
    /// End a lease now: the secret is refused from the next request on.
    Revoke {
        #[command(flatten)]
        at: VaultAt,
        #[arg(long)]
        id: String,
    },
}

impl LeaseCommands {
    pub(crate) fn workspace(&self) -> &Path {
        match self {
            Self::Grant { at, .. } | Self::List { at } | Self::Revoke { at, .. } => at.workspace(),
        }
    }
}

fn now_ms() -> u64 {
    u64::try_from(now_epoch_ms()).unwrap_or(0)
}

fn lease_json(lease: &protect::Lease) -> Value {
    json!({
        "lease_id": lease.lease_id,
        "client_id": lease.client_id,
        "secret": lease.secret_key,
        "state": lease.state(now_ms()),
        "issued_at_ms": lease.issued_at_ms,
        "expires_at_ms": lease.expires_at_ms,
    })
}

pub(crate) fn lease(action: LeaseCommands) -> Result<(), String> {
    match action {
        LeaseCommands::Grant {
            at,
            identity,
            secret,
            minutes,
        } => {
            let opened = at.open()?;
            let lease = opened
                .leases()?
                .grant(&opened.vault, &identity, &secret, minutes * 60)
                .map_err(|e| e.to_string())?;
            print_json(&lease_json(&lease))
        }
        LeaseCommands::List { at } => {
            let (_, leases) = at.open()?.leases()?.list().map_err(|e| e.to_string())?;
            print_json(&leases.iter().map(lease_json).collect::<Vec<_>>())
        }
        LeaseCommands::Revoke { at, id } => {
            let lease = at
                .open()?
                .leases()?
                .revoke_lease(&id)
                .map_err(|e| e.to_string())?;
            print_json(&lease_json(&lease))
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Private CA
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum CertUse {
    /// A server.
    Server,
    /// A client that signs in with a certificate.
    Client,
    /// A machine that is both.
    Runner,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum RevokeWhy {
    Unspecified,
    KeyCompromise,
    Superseded,
    NoLongerUsed,
}

#[derive(Debug, Subcommand)]
pub(crate) enum PkiCommands {
    /// Issue a certificate and write it, its key and the CA certificate to a folder, readable
    /// by you only. The first one makes the workspace's private CA.
    Issue {
        #[command(flatten)]
        at: VaultAt,
        #[arg(long)]
        cn: String,
        /// Another host name or address it is good for (repeatable).
        #[arg(long = "san")]
        sans: Vec<String>,
        #[arg(long = "for", value_enum, default_value = "client")]
        purpose: CertUse,
        #[arg(long, default_value_t = 24)]
        ttl_hours: u64,
        #[arg(long)]
        out_dir: PathBuf,
    },
    /// List the certificates issued and their state.
    List {
        #[command(flatten)]
        at: VaultAt,
    },
    /// Take a certificate back. Write the CRL again afterwards: that is what tells others.
    Revoke {
        #[command(flatten)]
        at: VaultAt,
        #[arg(long)]
        serial: String,
        #[arg(long, value_enum, default_value = "unspecified")]
        reason: RevokeWhy,
    },
    /// Write the signed list of revoked certificates of one CA (PEM).
    Crl {
        #[command(flatten)]
        at: VaultAt,
        /// Name or id of an earlier CA, as `list-cas` prints it; the current one when not given.
        #[arg(long)]
        ca: Option<String>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Write the CA certificate (PEM), for others to trust.
    Ca {
        #[command(flatten)]
        at: VaultAt,
        /// Name or id of an earlier CA, as `list-cas` prints it; the current one when not given.
        #[arg(long)]
        ca: Option<String>,
        #[arg(long)]
        out: PathBuf,
    },
    /// List the workspace's private CAs: the one that issues now, then earlier ones.
    ListCas {
        #[command(flatten)]
        at: VaultAt,
    },
    /// Make a new CA that issues from now on: when the key of the one you have leaked, or it ends.
    NewCa {
        #[command(flatten)]
        at: VaultAt,
        /// Make it. Without this only what would happen is said.
        #[arg(long)]
        yes: bool,
    },
    /// Check that a CA of this workspace issued a certificate and that it is neither expired nor revoked.
    Verify {
        #[command(flatten)]
        at: VaultAt,
        #[arg(long)]
        cert: PathBuf,
    },
}

impl PkiCommands {
    pub(crate) fn workspace(&self) -> &Path {
        match self {
            Self::Issue { at, .. }
            | Self::List { at }
            | Self::Revoke { at, .. }
            | Self::Crl { at, .. }
            | Self::Ca { at, .. }
            | Self::ListCas { at }
            | Self::NewCa { at, .. }
            | Self::Verify { at, .. } => at.workspace(),
        }
    }
}

fn cert_json(cert: &protect::IssuedCertRecord) -> Value {
    let state: CertState = cert.state(now_ms());
    json!({
        "serial": cert.serial,
        "ca": cert.authority,
        "common_name": cert.common_name,
        "sans": cert.sans,
        "template": cert.template,
        "state": state,
        "issued_at_ms": cert.issued_at_ms,
        "expires_at_ms": cert.expires_at_ms,
        "revoked": cert.revoked,
    })
}

pub(crate) fn pki(action: PkiCommands) -> Result<(), String> {
    let open = |at: &VaultAt| Ok::<_, String>(PrivatePkiCa::new(at.open()?.sealed()));
    let failed = |e: protect::PkiError| e.to_string();
    match action {
        PkiCommands::Issue {
            at,
            cn,
            sans,
            purpose,
            ttl_hours,
            out_dir,
        } => {
            std::fs::create_dir_all(&out_dir)
                .map_err(|e| format!("failed to create '{}': {e}", out_dir.display()))?;
            let template = match purpose {
                CertUse::Server => CertTemplate::ServerTls,
                CertUse::Client => CertTemplate::ClientMtls,
                CertUse::Runner => CertTemplate::RemoteRunner,
            };
            let (cert, files) = open(&at)?
                .issue_to(&out_dir, &cn, &sans, template, ttl_hours)
                .map_err(failed)?;
            print_json(&json!({ "certificate": cert_json(&cert), "files": files }))
        }
        PkiCommands::List { at } => {
            let issued = open(&at)?.list().map_err(failed)?;
            print_json(&issued.iter().map(cert_json).collect::<Vec<_>>())
        }
        PkiCommands::Revoke { at, serial, reason } => {
            let reason = match reason {
                RevokeWhy::Unspecified => RevocationReason::Unspecified,
                RevokeWhy::KeyCompromise => RevocationReason::KeyCompromise,
                RevokeWhy::Superseded => RevocationReason::Superseded,
                RevokeWhy::NoLongerUsed => RevocationReason::CessationOfOperation,
            };
            print_json(&cert_json(
                &open(&at)?.revoke(&serial, reason).map_err(failed)?,
            ))
        }
        PkiCommands::Crl { at, ca, out } => {
            refuse_unwritable(&out)?;
            let crl = open(&at)?.signed_crl(ca.as_deref()).map_err(failed)?;
            write_out(&out, crl.as_bytes())
        }
        PkiCommands::Ca { at, ca, out } => {
            let pem = open(&at)?.ca_cert_pem(ca.as_deref()).map_err(failed)?;
            write_out(&out, pem.as_bytes())
        }
        PkiCommands::ListCas { at } => print_json(&open(&at)?.authorities().map_err(failed)?),
        PkiCommands::NewCa { at, yes: false } => {
            let cas = open(&at)?.authorities().map_err(failed)?;
            let Some(ca) = cas.first() else {
                return Err(failed(protect::PkiError::NoAuthority));
            };
            Err(format!(
                "nothing was done. A new CA would issue every certificate from now on, and whoever \
                 checks them needs its certificate. Certificates of '{}' stay good wherever it is \
                 trusted, until they end: if its key leaked, take it out of everything that trusts \
                 it, because a revocation list cannot stop certificates made with that key. Run \
                 this again with --yes to make the new CA",
                ca.name
            ))
        }
        PkiCommands::NewCa { at, yes: true } => {
            print_json(&open(&at)?.replace_authority().map_err(failed)?)
        }
        PkiCommands::Verify { at, cert } => {
            let pem = read_bounded_utf8_file(&cert, 1024 * 1024)?;
            print_json(&cert_json(&open(&at)?.verify(&pem).map_err(failed)?))
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Infisical
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Args)]
pub(crate) struct ImportInfisical {
    #[arg(long)]
    pub(crate) workspace: PathBuf,
    /// Address of the Infisical server; https, except on this computer.
    #[arg(long, default_value = "https://app.infisical.com")]
    server: String,
    #[arg(long)]
    project: String,
    #[arg(long)]
    environment: String,
    #[arg(long, default_value = "/")]
    path: String,
    /// Client id of an Infisical machine identity (Universal Auth).
    #[arg(long)]
    client_id: String,
    /// Read its client secret from this environment variable.
    #[arg(long, required_unless_present = "client_secret_key")]
    client_secret_env: Option<String>,
    /// Or from this key of the vault.
    #[arg(long, conflicts_with = "client_secret_env")]
    client_secret_key: Option<String>,
    /// Host new secrets may be sent to (repeatable), together with --allow-method. Without one
    /// they are sent nowhere.
    #[arg(long = "allow-host", requires = "allow_methods")]
    allow_hosts: Vec<String>,
    #[arg(long = "allow-method", requires = "allow_hosts")]
    allow_methods: Vec<String>,
    #[arg(long = "allow-path", requires = "allow_hosts")]
    allow_paths: Vec<String>,
    /// Store them. Without this only what would change is printed.
    #[arg(long)]
    yes: bool,
}

pub(crate) async fn import_infisical(
    keyfile_passphrase_env: Option<&str>,
    args: ImportInfisical,
) -> Result<(), String> {
    let layout = WorkspaceLayout::from_root(&args.workspace);
    let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
    let store = open_store(&layout.db_file)?;
    let mut vault = open_workspace_vault(&layout, &store, keyfile_passphrase_env)?;
    let secret = match (&args.client_secret_env, &args.client_secret_key) {
        (Some(name), _) => Zeroizing::new(std::env::var(name).map_err(|_| {
            format!("environment variable '{name}' is not set or is not valid UTF-8")
        })?),
        (None, Some(key)) => vault.unseal_live(key).map_err(|e| e.to_string())?,
        (None, None) => return Err("name --client-secret-env or --client-secret-key".to_string()),
    };
    let failed = |e: protect::InfisicalSyncError| e.to_string();
    let policy = protect::infisical_policy(
        &args.server,
        &sending_scope(&layout, &manifest, &store)?,
        store.local_only().on,
    )
    .map_err(failed)?;
    let fetched = protect::fetch_from_infisical(
        &InfisicalSyncConfig {
            base_url: args.server,
            project_id: args.project,
            environment: args.environment,
            secret_path: args.path,
        },
        &args.client_id,
        secret.trim(),
        &policy,
    )
    .await
    .map_err(failed)?;
    let plan: Vec<Value> = fetched
        .plan(&vault)
        .into_iter()
        .map(|item| {
            let (change, why) = match item.change {
                ImportChange::New => ("new", None),
                ImportChange::Changed => ("new version", None),
                ImportChange::Unchanged => ("unchanged", None),
                ImportChange::Skipped(why) => ("skipped", Some(why)),
            };
            json!({ "name": item.name, "key": item.vault_key, "change": change, "why": why })
        })
        .collect();
    let stored = if args.yes {
        let bundle = if args.allow_hosts.is_empty() {
            AccessBundle::deny_all()
        } else {
            AccessBundle::for_http(args.allow_hosts, args.allow_methods, args.allow_paths)
        };
        let stored = fetched.store(&mut vault, &bundle).map_err(failed)?;
        vault.save_to_store(&store).map_err(|e| e.to_string())?;
        stored
    } else {
        eprintln!("Nothing was stored. Run it again with --yes to store these.");
        Vec::new()
    };
    print_json(&json!({ "plan": plan, "stored": stored }))
}

// ---------------------------------------------------------------------------------------------
// Audit log, exposure, honeytokens
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Args)]
pub(crate) struct AuditVerify {
    #[arg(long)]
    pub(crate) workspace: PathBuf,
    /// An exported log to check instead of the workspace's own. Changes inside it show; a cut
    /// end shows only with --expect-tip.
    #[arg(long, conflicts_with = "accept")]
    file: Option<PathBuf>,
    /// The `tip` an earlier run printed: fails unless that entry is still in the log.
    #[arg(long)]
    expect_tip: Option<String>,
    /// Take the log as it is from now on, after a backup was restored on purpose.
    #[arg(long)]
    accept: bool,
}

pub(crate) fn audit_verify(args: &AuditVerify) -> Result<(), String> {
    if !args.workspace.is_dir() {
        return Err(format!(
            "workspace directory '{}' does not exist",
            args.workspace.display()
        ));
    }
    let tip = args.expect_tip.as_deref();
    let failed = |of: &str, entries: usize| {
        format!(
            "audit log integrity verification failed for {of} ({entries} entries): tampering or hash chain break detected"
        )
    };
    if let Some(file) = &args.file {
        let raw = read_bounded_utf8_file(file, MAX_AUDIT_FILE_BYTES)
            .map_err(|e| format!("failed to read audit log '{}': {e}", file.display()))?;
        let entries: Vec<ProtectionAuditEntry> = serde_json::from_str(&raw).map_err(|e| {
            format!(
                "invalid protection audit log JSON in '{}': {e}",
                file.display()
            )
        })?;
        if !verify_audit_entries_with_anchor(&entries, tip) {
            return Err(failed(&format!("'{}'", file.display()), entries.len()));
        }
        return print_json(&json!({
            "verified": true,
            "entry_count": entries.len(),
            "file": file.display().to_string(),
            "tip": entries.last().map(|e| &e.entry_hash),
            "cut_end_checked": tip.is_some(),
        }));
    }
    let store = open_store(&WorkspaceLayout::from_root(&args.workspace).db_file)?;
    let (entries, state) = check_stored_audit(&store).map_err(|e| e.to_string())?;
    if state == StoredAudit::Broken || !verify_audit_entries_with_anchor(&entries, tip) {
        return Err(failed("this workspace", entries.len()));
    }
    if args.accept {
        store
            .reset_protection_audit_anchor()
            .map_err(|e| e.to_string())?;
    } else if let Some(doubt) = doubt(state, entries.len()) {
        return Err(format!(
            "{doubt}. If you know why, run this again with --accept"
        ));
    }
    let checked = args.accept || state == StoredAudit::Whole || tip.is_some();
    if !checked {
        eprintln!(
            "note: this computer has no record of this log yet, so a cut end would not show; --accept starts one"
        );
    }
    print_json(&json!({
        "verified": true,
        "entry_count": entries.len(),
        "tip": entries.last().map(|e| &e.entry_hash),
        "cut_end_checked": checked && !args.accept,
    }))
}

/// Why a log of `entries` entries whose chain holds may not be the whole one.
fn doubt(state: StoredAudit, entries: usize) -> Option<String> {
    match state {
        StoredAudit::Cut { seen } => Some(format!(
            "the end of the audit log is missing or was replaced, as by restoring a backup: this computer saw entry {seen}, and the log has {entries} entries"
        )),
        StoredAudit::AnchorDamaged => Some(
            "this computer's own record of the audit log is damaged, so a cut end would not show"
                .to_string(),
        ),
        StoredAudit::Whole | StoredAudit::NoAnchor | StoredAudit::Broken => None,
    }
}

pub(crate) fn audit_export(workspace: &Path, out: &Path) -> Result<(), String> {
    let store = open_reader(&WorkspaceLayout::from_root(workspace))?;
    let (entries, state) = check_stored_audit(&store).map_err(|e| e.to_string())?;
    if state == StoredAudit::Broken {
        eprintln!("warning: an entry of this log was changed, taken out or put in");
    } else if let Some(doubt) = doubt(state, entries.len()) {
        eprintln!("warning: {doubt}");
    }
    give(&entries, Some(out))
}

pub(crate) fn exposure(vault: &SecretVault, folders: &[PathBuf]) -> Result<(), String> {
    let report = protect::find_exposed_secrets(vault, folders).map_err(|e| e.to_string())?;
    print_json(&report)?;
    if report.found.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{} place(s) hold a secret of the vault in plain text",
            report.found.len()
        ))
    }
}

pub(crate) fn honeytokens(workspace: &Path) -> Result<(), String> {
    let store = open_reader(&WorkspaceLayout::from_root(workspace))?;
    print_json(&protect::canary_sightings(&store).map_err(|e| e.to_string())?)
}
