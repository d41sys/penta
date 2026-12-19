//! Optional OS Keychain master-key sealing (`keyring` crate: macOS Keychain, Windows
//! Credential Manager, Linux Secret Service), a headless [`EncryptedFileKeySealer`]
//! (AES-256-GCM + scrypt KDF + `0o600` atomic writes) for Linux/CI servers without an OS
//! credential store, plus a zero-side-effect [`InMemoryKeySealer`] for deterministic testing.
//!
//! Hardened per NIST SP 800-57 Part 1 Rev. 5 §5.3:
//! - Strict identifier validation (`validate_keychain_id`) rejecting empty, whitespace-only,
//!   NUL (`\0`), and control characters in `workspace_id` and `service`.
//! - Degenerate all-zero 256-bit master keys rejected on both store and load.
//! - Loaded master keys stay inside `Zeroizing<[u8; 32]>` directly with zero unzeroized copies.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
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
        "cannot unlock the key file: wrong passphrase or the file was tampered with (the two cannot be told apart)"
    )]
    DecryptionFailed,
    #[error("key file is not usable: {0}")]
    KeyFileNotRegular(String),
    #[error("key file is too large ({size} bytes, at most {max})")]
    KeyFileTooLarge { size: u64, max: u64 },
    #[error("incomplete key file (a create was interrupted); if no secrets exist yet, delete it")]
    KeyFileIncomplete,
    #[error("key file is malformed: {0}")]
    KeyFileMalformed(String),
    #[error("key file uses an unsupported kdf '{kdf}' (version {version})")]
    UnsupportedKdf { kdf: String, version: u32 },
    #[error("key file kdf cost refused: {0}")]
    KdfCostRefused(String),
    #[error("a key file already exists at {0}; it was not touched")]
    KeyFileExists(String),
    #[error("a master key for workspace '{0}' already exists; it was not touched")]
    AlreadyExists(String),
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

    /// Store a brand-new master key, refusing to overwrite an existing one
    /// ([`KeychainError::AlreadyExists`]). Backends override this with an atomic no-clobber write.
    fn create_master_key(&self, workspace_id: &str, key: &[u8; 32]) -> Result<(), KeychainError> {
        match self.load_master_key(workspace_id) {
            Err(KeychainError::KeyNotFound(_)) => self.store_master_key(workspace_id, key),
            Ok(_) => Err(KeychainError::AlreadyExists(workspace_id.to_string())),
            Err(e) => Err(e),
        }
    }

    /// Remove a key left half-written by an interrupted [`Self::create_master_key`]; `true` when
    /// one was removed. Only for a caller that knows no secrets were sealed under it yet.
    fn discard_incomplete_master_key(&self, _workspace_id: &str) -> Result<bool, KeychainError> {
        Ok(false)
    }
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

/// Key-file schema written before the memory-hard KDF: one `blake3::derive_key` call.
const LEGACY_SCHEMA_VERSION: u32 = 1;
const LEGACY_KDF_NAME: &str = "blake3-derive-key-v1";
const LEGACY_KDF_CONTEXT: &str = "penta.keychain.file-sealer.v1.kek";
/// Current key-file schema: scrypt with the cost stored in the file.
const SCRYPT_SCHEMA_VERSION: u32 = 2;
const SCRYPT_KDF_NAME: &str = "scrypt";
/// A sealed key file is a few hundred bytes; anything above this is not ours.
pub const MAX_KEY_FILE_BYTES: u64 = 4096;

/// scrypt cost of a key file (`N = 2^log_n`, block size `r`, parallelism `p`).
///
/// Reading a key file accepts only costs inside a fixed range, so a hostile file cannot demand
/// gigabytes or hours: `log_n` 10..=20, `r` 1..=16, `p` 1..=4 and `N * r * p <= 2^21`
/// (at most 256 MiB of memory, about twice the default work).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfCost {
    log_n: u8,
    r: u32,
    p: u32,
}

impl KdfCost {
    /// Cost of every newly written key file: `N = 2^17`, `r = 8`, `p = 1` (128 MiB).
    pub const DEFAULT: Self = Self {
        log_n: 17,
        r: 8,
        p: 1,
    };
    const MIN_LOG_N: u8 = 10;
    const MAX_LOG_N: u8 = 20;
    const MAX_R: u32 = 16;
    const MAX_P: u32 = 4;
    const MAX_WORK: u64 = 1 << 21;

    /// Validate a cost against the fixed allowed range.
    ///
    /// Anything below [`KdfCost::DEFAULT`] weakens the file and is meant for tests only.
    pub fn new(log_n: u8, r: u32, p: u32) -> Result<Self, KeychainError> {
        let refuse = |why: String| Err(KeychainError::KdfCostRefused(why));
        if !(Self::MIN_LOG_N..=Self::MAX_LOG_N).contains(&log_n) {
            return refuse(format!(
                "log_n {log_n} outside {}..={}",
                Self::MIN_LOG_N,
                Self::MAX_LOG_N
            ));
        }
        if !(1..=Self::MAX_R).contains(&r) {
            return refuse(format!("r {r} outside 1..={}", Self::MAX_R));
        }
        if !(1..=Self::MAX_P).contains(&p) {
            return refuse(format!("p {p} outside 1..={}", Self::MAX_P));
        }
        let work = (1_u64 << log_n) * u64::from(r) * u64::from(p);
        if work > Self::MAX_WORK {
            return refuse(format!("N*r*p = {work} exceeds {}", Self::MAX_WORK));
        }
        Ok(Self { log_n, r, p })
    }

    #[must_use]
    pub const fn log_n(self) -> u8 {
        self.log_n
    }

    #[must_use]
    pub const fn r(self) -> u32 {
        self.r
    }

    #[must_use]
    pub const fn p(self) -> u32 {
        self.p
    }

    fn weaker_than(self, other: Self) -> bool {
        self.log_n < other.log_n || self.r < other.r || self.p < other.p
    }
}

impl Default for KdfCost {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct KdfParamsFile {
    log_n: u8,
    r: u32,
    p: u32,
}

#[derive(Debug, Serialize, Deserialize)]
struct SealedKeyFileEnvelope {
    version: u32,
    kdf: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf_params: Option<KdfParamsFile>,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

/// The key derivation a key file was written with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KdfSpec {
    LegacyBlake3,
    Scrypt(KdfCost),
}

impl KdfSpec {
    fn from_envelope(env: &SealedKeyFileEnvelope) -> Result<Self, KeychainError> {
        match (env.version, env.kdf.as_str(), env.kdf_params.as_ref()) {
            (LEGACY_SCHEMA_VERSION, LEGACY_KDF_NAME, None) => Ok(Self::LegacyBlake3),
            (SCRYPT_SCHEMA_VERSION, SCRYPT_KDF_NAME, Some(p)) => {
                Ok(Self::Scrypt(KdfCost::new(p.log_n, p.r, p.p)?))
            }
            (LEGACY_SCHEMA_VERSION, LEGACY_KDF_NAME, Some(_))
            | (SCRYPT_SCHEMA_VERSION, SCRYPT_KDF_NAME, None) => {
                Err(KeychainError::KeyFileMalformed(
                    "kdf parameters do not match the kdf version".to_string(),
                ))
            }
            _ => Err(KeychainError::UnsupportedKdf {
                kdf: printable_ascii(&env.kdf, 32),
                version: env.version,
            }),
        }
    }

    /// AAD binding the workspace and, for scrypt files, the kdf name, schema version, cost and salt.
    fn aad(self, workspace_id: &str, salt: &[u8; 16]) -> String {
        match self {
            Self::LegacyBlake3 => format!("penta.keychain.file-sealer.v1:{workspace_id}"),
            Self::Scrypt(c) => format!(
                "penta.keychain.file-sealer.v2:{workspace_id}:{SCRYPT_KDF_NAME}:{SCRYPT_SCHEMA_VERSION}:{}:{}:{}:{}",
                c.log_n,
                c.r,
                c.p,
                hex::encode(salt)
            ),
        }
    }
}

/// Text taken from a key file, safe to show: printable ASCII only (anything else becomes `?`),
/// at most `max` characters.
fn printable_ascii(text: &str, max: usize) -> String {
    text.chars()
        .take(max)
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// Read-only: the pre-scrypt derivation, kept only to open (and then upgrade) old key files.
fn legacy_blake3_kek(passphrase: &str, salt: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    let mut material = Zeroizing::new(Vec::with_capacity(salt.len() + 1 + passphrase.len()));
    material.extend_from_slice(salt);
    material.push(0x1f);
    material.extend_from_slice(passphrase.as_bytes());
    Zeroizing::new(blake3::derive_key(LEGACY_KDF_CONTEXT, &material))
}

fn scrypt_kek(
    passphrase: &str,
    salt: &[u8; 16],
    cost: KdfCost,
) -> Result<Zeroizing<[u8; 32]>, KeychainError> {
    let params = scrypt::Params::new(cost.log_n, cost.r, cost.p)
        .map_err(|e| KeychainError::KdfCostRefused(e.to_string()))?;
    let mut out = Zeroizing::new([0_u8; 32]);
    scrypt::scrypt(passphrase.as_bytes(), salt, &params, out.as_mut())
        .map_err(|e| KeychainError::Backend(e.to_string()))?;
    Ok(out)
}

/// A key file that passed size, shape, kdf and cost checks (not yet decrypted).
struct ParsedKeyFile {
    spec: KdfSpec,
    kdf: String,
    version: u32,
    salt: [u8; 16],
    nonce: [u8; 12],
    ciphertext: Vec<u8>,
}

fn parse_key_file(raw: &[u8]) -> Result<ParsedKeyFile, KeychainError> {
    if raw.is_empty() {
        return Err(KeychainError::KeyFileIncomplete);
    }
    let env: SealedKeyFileEnvelope = serde_json::from_slice(raw).map_err(|e| {
        if e.is_eof() {
            return KeychainError::KeyFileIncomplete;
        }
        KeychainError::KeyFileMalformed(format!(
            "not a sealed key file ({:?} at line {} column {})",
            e.classify(),
            e.line(),
            e.column()
        ))
    })?;
    let spec = KdfSpec::from_envelope(&env)?;
    let bad = |what: &str| KeychainError::KeyFileMalformed(format!("invalid {what}"));
    let salt = STANDARD
        .decode(env.salt_b64.as_bytes())
        .ok()
        .and_then(|v| <[u8; 16]>::try_from(v).ok())
        .ok_or_else(|| bad("salt"))?;
    let nonce = STANDARD
        .decode(env.nonce_b64.as_bytes())
        .ok()
        .and_then(|v| <[u8; 12]>::try_from(v).ok())
        .ok_or_else(|| bad("nonce"))?;
    let ciphertext = STANDARD
        .decode(env.ciphertext_b64.as_bytes())
        .map_err(|_| bad("ciphertext"))?;
    Ok(ParsedKeyFile {
        spec,
        kdf: env.kdf,
        version: env.version,
        salt,
        nonce,
        ciphertext,
    })
}

/// Open `path` for reading without following a symlink at the final component and without
/// blocking on a FIFO.
fn open_no_follow(path: &Path) -> io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    {
        if fs::symlink_metadata(path)?.file_type().is_symlink() {
            return Err(io::Error::other("symlink"));
        }
    }
    opts.open(path)
}

/// Read the key file at `path`: `None` when missing, an error when it is a symlink, not a
/// regular file, or larger than [`MAX_KEY_FILE_BYTES`].
fn read_key_file_bounded(path: &Path) -> Result<Option<Vec<u8>>, KeychainError> {
    let shown = path.display();
    let not_regular = || {
        KeychainError::KeyFileNotRegular(format!(
            "{shown} must be a regular file (symlinks and special files are refused)"
        ))
    };
    let file = match open_no_follow(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Err(not_regular()),
        #[cfg(not(unix))]
        Err(e) if e.to_string() == "symlink" => return Err(not_regular()),
        Err(e) => return Err(KeychainError::Io(e.to_string())),
    };
    let meta = file
        .metadata()
        .map_err(|e| KeychainError::Io(e.to_string()))?;
    if !meta.is_file() {
        return Err(not_regular());
    }
    let too_large = |size| KeychainError::KeyFileTooLarge {
        size,
        max: MAX_KEY_FILE_BYTES,
    };
    if meta.len() > MAX_KEY_FILE_BYTES {
        return Err(too_large(meta.len()));
    }
    let mut buf = Vec::new();
    file.take(MAX_KEY_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| KeychainError::Io(e.to_string()))?;
    if buf.len() as u64 > MAX_KEY_FILE_BYTES {
        return Err(too_large(buf.len() as u64));
    }
    Ok(Some(buf))
}

/// What is at a key-file path, learned without a passphrase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyFileState {
    /// No file there.
    Missing,
    /// A well-formed key file written with this `kdf` / schema `version`.
    Present { kdf: String, version: u32 },
    /// Something is there that cannot be unlocked; the text says why.
    Unusable(String),
}

/// Inspect the key file at `path` (bounded read, no passphrase, no KDF work, no writes).
#[must_use]
pub fn probe_key_file(path: &Path) -> KeyFileState {
    match read_key_file_bounded(path) {
        Ok(None) => KeyFileState::Missing,
        Ok(Some(raw)) => match parse_key_file(&raw) {
            Ok(p) => KeyFileState::Present {
                kdf: p.kdf,
                version: p.version,
            },
            Err(e) => KeyFileState::Unusable(e.to_string()),
        },
        Err(e) => KeyFileState::Unusable(e.to_string()),
    }
}

/// Whether [`EncryptedFileKeySealer::unlock`] rewrote an old key file with the current KDF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KdfUpgrade {
    /// The file already used the current KDF at the configured cost.
    NotNeeded,
    /// The file was atomically replaced by one using the current KDF.
    Upgraded,
    /// Re-sealing failed; the old file is untouched and still opens.
    Failed(String),
}

/// A successfully unlocked master key and what happened to the key file.
pub struct Unlocked {
    pub key: Zeroizing<[u8; 32]>,
    pub upgrade: KdfUpgrade,
}

impl std::fmt::Debug for Unlocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Unlocked")
            .field("upgrade", &self.upgrade)
            .finish_non_exhaustive()
    }
}

/// Headless encrypted-file master-key sealer for Linux/CI environments without an OS keychain.
///
/// Derives a 256-bit KEK with scrypt ([`KdfCost`], stored in the file) from a `Zeroizing<String>`
/// passphrase and a per-file random 128-bit salt, seals the 32-byte workspace master key with
/// AES-256-GCM using a fresh 96-bit nonce and `workspace_id` AAD, and atomically writes the sealed
/// envelope with `0o600` permissions on Unix. Files written with the old BLAKE3 KDF still open and
/// are re-sealed with scrypt on the next successful unlock.
///
/// Every derivation is plain blocking work (about 0.1 to 0.5 s at the default cost): call it off
/// a UI thread.
pub struct EncryptedFileKeySealer {
    key_file_path: PathBuf,
    passphrase: Zeroizing<String>,
    cost: KdfCost,
    upgrade_failure: Mutex<Option<String>>,
}

impl std::fmt::Debug for EncryptedFileKeySealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedFileKeySealer")
            .field("key_file_path", &self.key_file_path)
            .field("cost", &self.cost)
            .finish_non_exhaustive()
    }
}

impl EncryptedFileKeySealer {
    /// Construct an [`EncryptedFileKeySealer`] targeting `key_file_path` with a zeroizing passphrase
    /// and the default scrypt cost.
    pub fn new(
        key_file_path: impl Into<PathBuf>,
        passphrase: Zeroizing<String>,
    ) -> Result<Self, KeychainError> {
        Self::with_cost(key_file_path, passphrase, KdfCost::DEFAULT)
    }

    /// Like [`Self::new`] with an explicit scrypt cost for files this sealer writes (tests use a
    /// cheaper one; production uses [`KdfCost::DEFAULT`]).
    pub fn with_cost(
        key_file_path: impl Into<PathBuf>,
        passphrase: Zeroizing<String>,
        cost: KdfCost,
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
            cost,
            upgrade_failure: Mutex::new(None),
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

    /// State of this sealer's key file (see [`probe_key_file`]).
    #[must_use]
    pub fn probe(&self) -> KeyFileState {
        probe_key_file(&self.key_file_path)
    }

    /// The message of the last failed automatic re-seal done by
    /// [`MasterKeySealer::load_master_key`], if any (cleared by this call).
    pub fn take_upgrade_failure(&self) -> Option<String> {
        self.upgrade_failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    fn derive_kek(
        &self,
        spec: KdfSpec,
        salt: &[u8; 16],
    ) -> Result<Zeroizing<[u8; 32]>, KeychainError> {
        match spec {
            KdfSpec::LegacyBlake3 => Ok(legacy_blake3_kek(&self.passphrase, salt)),
            KdfSpec::Scrypt(cost) => scrypt_kek(&self.passphrase, salt, cost),
        }
    }

    /// Encode a freshly sealed scrypt key file for `key` (no key validation).
    fn seal_unchecked(&self, workspace_id: &str, key: &[u8; 32]) -> Result<Vec<u8>, KeychainError> {
        let spec = KdfSpec::Scrypt(self.cost);
        let mut salt = [0_u8; 16];
        let mut nonce_bytes = [0_u8; 12];
        rand::rng().fill_bytes(&mut salt);
        rand::rng().fill_bytes(&mut nonce_bytes);

        let kek = self.derive_kek(spec, &salt)?;
        let cipher = Aes256Gcm::new((&*kek).into());
        let aad = spec.aad(workspace_id, &salt);
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: key.as_slice(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| KeychainError::Backend("failed to encrypt master key".to_string()))?;

        let envelope = SealedKeyFileEnvelope {
            version: SCRYPT_SCHEMA_VERSION,
            kdf: SCRYPT_KDF_NAME.to_string(),
            kdf_params: Some(KdfParamsFile {
                log_n: self.cost.log_n,
                r: self.cost.r,
                p: self.cost.p,
            }),
            salt_b64: STANDARD.encode(salt),
            nonce_b64: STANDARD.encode(nonce_bytes),
            ciphertext_b64: STANDARD.encode(ciphertext),
        };
        serde_json::to_vec_pretty(&envelope).map_err(|e| KeychainError::Io(e.to_string()))
    }

    /// Unlock the existing key file with this sealer's passphrase; never creates a file
    /// ([`KeychainError::KeyNotFound`] when missing).
    ///
    /// A file written with the old BLAKE3 KDF (or a weaker scrypt cost) is re-sealed with this
    /// sealer's KDF after the unlock succeeds; a failed re-seal leaves the old file intact and is
    /// reported in [`Unlocked::upgrade`]. A wrong passphrase never changes the file.
    pub fn unlock(&self, workspace_id: &str) -> Result<Unlocked, KeychainError> {
        validate_keychain_id("workspace_id", workspace_id)?;
        let raw = read_key_file_bounded(&self.key_file_path)?
            .ok_or_else(|| KeychainError::KeyNotFound(workspace_id.to_string()))?;
        let parsed = parse_key_file(&raw)?;

        let kek = self.derive_kek(parsed.spec, &parsed.salt)?;
        let cipher = Aes256Gcm::new((&*kek).into());
        let aad = parsed.spec.aad(workspace_id, &parsed.salt);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&parsed.nonce),
                    Payload {
                        msg: &parsed.ciphertext,
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| KeychainError::DecryptionFailed)?,
        );
        let mut key = Zeroizing::new([0_u8; 32]);
        if plaintext.len() != key.len() {
            return Err(KeychainError::InvalidKeyMaterial);
        }
        key.copy_from_slice(plaintext.as_slice());
        validate_master_key(&key)?;

        let needs_upgrade = match parsed.spec {
            KdfSpec::LegacyBlake3 => true,
            KdfSpec::Scrypt(cost) => cost.weaker_than(self.cost),
        };
        let upgrade = if needs_upgrade {
            match self.seal_unchecked(workspace_id, &key).and_then(|encoded| {
                atomic_write_restricted(&self.key_file_path, &encoded, WriteMode::Replace)
            }) {
                Ok(()) => KdfUpgrade::Upgraded,
                Err(e) => KdfUpgrade::Failed(e.to_string()),
            }
        } else {
            KdfUpgrade::NotNeeded
        };
        Ok(Unlocked { key, upgrade })
    }
}

impl MasterKeySealer for EncryptedFileKeySealer {
    fn store_master_key(&self, workspace_id: &str, key: &[u8; 32]) -> Result<(), KeychainError> {
        validate_keychain_id("workspace_id", workspace_id)?;
        validate_master_key(key)?;
        let encoded = self.seal_unchecked(workspace_id, key)?;
        atomic_write_restricted(&self.key_file_path, &encoded, WriteMode::Replace)
    }

    /// Create the key file holding `key`; an existing file (valid or not) is never touched
    /// ([`KeychainError::KeyFileExists`]).
    fn create_master_key(&self, workspace_id: &str, key: &[u8; 32]) -> Result<(), KeychainError> {
        validate_keychain_id("workspace_id", workspace_id)?;
        validate_master_key(key)?;
        let encoded = self.seal_unchecked(workspace_id, key)?;
        atomic_write_restricted(&self.key_file_path, &encoded, WriteMode::CreateNew)
    }

    fn load_master_key(&self, workspace_id: &str) -> Result<Zeroizing<[u8; 32]>, KeychainError> {
        let unlocked = self.unlock(workspace_id)?;
        if let KdfUpgrade::Failed(msg) = unlocked.upgrade {
            *self
                .upgrade_failure
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(msg);
        }
        Ok(unlocked.key)
    }

    fn discard_incomplete_master_key(&self, workspace_id: &str) -> Result<bool, KeychainError> {
        validate_keychain_id("workspace_id", workspace_id)?;
        let Some(raw) = read_key_file_bounded(&self.key_file_path)? else {
            return Ok(false);
        };
        if !matches!(parse_key_file(&raw), Err(KeychainError::KeyFileIncomplete)) {
            return Ok(false);
        }
        fs::remove_file(&self.key_file_path).map_err(|e| KeychainError::Io(e.to_string()))?;
        Ok(true)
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteMode {
    /// Atomically replace any existing file.
    Replace,
    /// Fail with [`KeychainError::KeyFileExists`] if the path is taken.
    CreateNew,
}

/// Fallback for [`WriteMode::CreateNew`]: `create_new` on the final path with mode `0o600` and an
/// fsync. Not atomic against a crash mid-write, so a partial file we created is removed on failure.
fn create_new_in_place(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    let written = file.write_all(data).and_then(|()| file.sync_all());
    if written.is_err() {
        drop(file);
        let _ = fs::remove_file(path);
    }
    written
}

fn atomic_write_restricted(path: &Path, data: &[u8], mode: WriteMode) -> Result<(), KeychainError> {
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

    let placed = match mode {
        WriteMode::Replace => fs::rename(&tmp_path, path),
        WriteMode::CreateNew => {
            let linked = fs::hard_link(&tmp_path, path);
            let _ = fs::remove_file(&tmp_path);
            match linked {
                // Volumes without hard links (FAT, some network and FUSE mounts).
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::Unsupported | io::ErrorKind::PermissionDenied
                    ) =>
                {
                    create_new_in_place(path, data)
                }
                other => other,
            }
        }
    };
    if let Err(err) = placed {
        let _ = fs::remove_file(&tmp_path);
        return Err(if err.kind() == io::ErrorKind::AlreadyExists {
            KeychainError::KeyFileExists(path.display().to_string())
        } else {
            KeychainError::Io(err.to_string())
        });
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

    /// Cheapest allowed scrypt cost, so tests do not each spend 100+ ms.
    fn test_sealer(path: &Path, pass: &str) -> Result<EncryptedFileKeySealer, KeychainError> {
        EncryptedFileKeySealer::with_cost(
            path,
            Zeroizing::new(pass.to_string()),
            KdfCost::new(10, 8, 1)?,
        )
    }

    fn cleanup(keyfile: &Path) {
        if let Some(parent) = keyfile.parent() {
            let _ = fs::remove_dir_all(parent);
        }
    }

    /// Write a key file in the old BLAKE3 format, derived with the read-only legacy function.
    fn write_legacy_file(
        path: &Path,
        pass: &str,
        ws: &str,
        key: &[u8; 32],
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let salt = [3_u8; 16];
        let nonce = [5_u8; 12];
        let kek = legacy_blake3_kek(pass, &salt);
        let aad = KdfSpec::LegacyBlake3.aad(ws, &salt);
        let ct = Aes256Gcm::new((&*kek).into())
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: key,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| io::Error::other("encrypt"))?;
        let env = SealedKeyFileEnvelope {
            version: LEGACY_SCHEMA_VERSION,
            kdf: LEGACY_KDF_NAME.to_string(),
            kdf_params: None,
            salt_b64: STANDARD.encode(salt),
            nonce_b64: STANDARD.encode(nonce),
            ciphertext_b64: STANDARD.encode(ct),
        };
        let bytes = serde_json::to_vec_pretty(&env)?;
        atomic_write_restricted(path, &bytes, WriteMode::Replace)?;
        Ok(bytes)
    }

    fn write_raw(path: &Path, bytes: &[u8]) -> io::Result<()> {
        fs::create_dir_all(path.parent().ok_or_else(|| io::Error::other("no parent"))?)?;
        fs::write(path, bytes)
    }

    fn envelope_json(version: u32, kdf: &str, params: Option<(u8, u32, u32)>) -> Vec<u8> {
        let env = SealedKeyFileEnvelope {
            version,
            kdf: kdf.to_string(),
            kdf_params: params.map(|(log_n, r, p)| KdfParamsFile { log_n, r, p }),
            salt_b64: STANDARD.encode([1_u8; 16]),
            nonce_b64: STANDARD.encode([2_u8; 12]),
            ciphertext_b64: STANDARD.encode([4_u8; 48]),
        };
        serde_json::to_vec(&env).unwrap_or_default()
    }

    #[test]
    fn new_key_file_uses_scrypt_at_default_cost_and_derivation_time_is_reported()
    -> Result<(), Box<dyn std::error::Error>> {
        let keyfile = unique_keyfile("scrypt-new");
        let sealer =
            EncryptedFileKeySealer::new(&keyfile, Zeroizing::new("a-long-passphrase".to_string()))?;
        let key = [0x42_u8; 32];
        let started = std::time::Instant::now();
        sealer.store_master_key("ws", &key)?;
        let derive = started.elapsed();
        println!("one scrypt derivation + seal at default cost: {derive:?}");
        assert!(derive < std::time::Duration::from_secs(10));

        assert_eq!(
            sealer.probe(),
            KeyFileState::Present {
                kdf: "scrypt".to_string(),
                version: 2
            }
        );
        let env: SealedKeyFileEnvelope = serde_json::from_slice(&fs::read(&keyfile)?)?;
        let params = env.kdf_params.ok_or("params stored in the file")?;
        assert_eq!((params.log_n, params.r, params.p), (17, 8, 1));

        let started = std::time::Instant::now();
        let unlocked = sealer.unlock("ws")?;
        println!("one scrypt unlock at default cost: {:?}", started.elapsed());
        assert_eq!(&*unlocked.key, &key);
        assert_eq!(unlocked.upgrade, KdfUpgrade::NotNeeded);
        cleanup(&keyfile);
        Ok(())
    }

    #[test]
    fn legacy_blake3_file_opens_and_is_upgraded_to_scrypt() -> Result<(), Box<dyn std::error::Error>>
    {
        let keyfile = unique_keyfile("legacy-upgrade");
        let key = [0x77_u8; 32];
        write_legacy_file(&keyfile, "old-passphrase", "ws", &key)?;
        let sealer = test_sealer(&keyfile, "old-passphrase")?;
        assert_eq!(
            sealer.probe(),
            KeyFileState::Present {
                kdf: LEGACY_KDF_NAME.to_string(),
                version: 1
            }
        );

        let unlocked = sealer.unlock("ws")?;
        assert_eq!(&*unlocked.key, &key);
        assert_eq!(unlocked.upgrade, KdfUpgrade::Upgraded);
        assert_eq!(
            sealer.probe(),
            KeyFileState::Present {
                kdf: "scrypt".to_string(),
                version: 2
            }
        );
        // The upgraded file opens with the same key and needs no further upgrade.
        let again = sealer.unlock("ws")?;
        assert_eq!(&*again.key, &key);
        assert_eq!(again.upgrade, KdfUpgrade::NotNeeded);
        cleanup(&keyfile);
        Ok(())
    }

    #[test]
    fn trait_load_upgrades_legacy_file_too() -> Result<(), Box<dyn std::error::Error>> {
        let keyfile = unique_keyfile("legacy-trait");
        let key = [0x78_u8; 32];
        write_legacy_file(&keyfile, "old-passphrase", "ws", &key)?;
        let sealer = test_sealer(&keyfile, "old-passphrase")?;
        assert_eq!(&*sealer.load_master_key("ws")?, &key);
        assert!(matches!(
            sealer.probe(),
            KeyFileState::Present { ref kdf, .. } if kdf == "scrypt"
        ));
        assert!(sealer.take_upgrade_failure().is_none());
        cleanup(&keyfile);
        Ok(())
    }

    #[test]
    fn wrong_passphrase_fails_and_leaves_legacy_and_new_files_unchanged()
    -> Result<(), Box<dyn std::error::Error>> {
        let keyfile = unique_keyfile("wrong-pass");
        let legacy = write_legacy_file(&keyfile, "right-pass", "ws", &[0x11_u8; 32])?;
        let wrong = test_sealer(&keyfile, "wrong-pass")?;
        assert!(matches!(
            wrong.unlock("ws"),
            Err(KeychainError::DecryptionFailed)
        ));
        assert_eq!(fs::read(&keyfile)?, legacy);

        let right = test_sealer(&keyfile, "right-pass")?;
        right.unlock("ws")?;
        let upgraded = fs::read(&keyfile)?;
        assert!(matches!(
            wrong.unlock("ws"),
            Err(KeychainError::DecryptionFailed)
        ));
        assert_eq!(fs::read(&keyfile)?, upgraded);
        cleanup(&keyfile);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn failed_reseal_keeps_the_old_file_and_is_reported() -> Result<(), Box<dyn std::error::Error>>
    {
        use std::os::unix::fs::PermissionsExt;
        let keyfile = unique_keyfile("reseal-fail");
        let key = [0x21_u8; 32];
        let legacy = write_legacy_file(&keyfile, "pass-xyz", "ws", &key)?;
        let dir = keyfile.parent().ok_or("parent")?.to_path_buf();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500))?;

        let sealer = test_sealer(&keyfile, "pass-xyz")?;
        let outcome = sealer.unlock("ws");
        let via_trait = sealer.load_master_key("ws");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;

        let unlocked = outcome?;
        assert_eq!(&*unlocked.key, &key);
        assert!(matches!(unlocked.upgrade, KdfUpgrade::Failed(_)));
        assert_eq!(&*via_trait?, &key);
        assert!(sealer.take_upgrade_failure().is_some());
        assert_eq!(fs::read(&keyfile)?, legacy, "old file must be intact");
        cleanup(&keyfile);
        Ok(())
    }

    #[test]
    fn hostile_kdf_parameters_and_unknown_kdfs_are_refused_before_any_work()
    -> Result<(), Box<dyn std::error::Error>> {
        let keyfile = unique_keyfile("hostile");
        let sealer = test_sealer(&keyfile, "pass-xyz")?;
        let hostile: [(u8, u32, u32); 7] = [
            (30, 8, 1),
            (63, 8, 1),
            (20, 16, 4),
            (17, 8, 1000),
            (17, u32::MAX, 1),
            (9, 8, 1),
            (17, 0, 1),
        ];
        for (log_n, r, p) in hostile {
            write_raw(&keyfile, &envelope_json(2, "scrypt", Some((log_n, r, p))))?;
            let started = std::time::Instant::now();
            assert!(
                matches!(sealer.unlock("ws"), Err(KeychainError::KdfCostRefused(_))),
                "cost {log_n}/{r}/{p} must be refused"
            );
            assert!(started.elapsed() < std::time::Duration::from_millis(500));
            assert!(matches!(sealer.probe(), KeyFileState::Unusable(_)));
        }
        for (version, kdf, params) in [
            (2, "argon2id", Some((17, 8, 1))),
            (3, "scrypt", Some((17, 8, 1))),
            (1, "scrypt", None),
            (2, "blake3-derive-key-v1", None),
        ] {
            write_raw(&keyfile, &envelope_json(version, kdf, params))?;
            assert!(
                matches!(
                    sealer.unlock("ws"),
                    Err(KeychainError::UnsupportedKdf { .. })
                ),
                "{kdf} v{version} must be refused"
            );
        }
        // scrypt without parameters, or legacy with parameters: malformed, not a fallback.
        write_raw(&keyfile, &envelope_json(2, "scrypt", None))?;
        assert!(matches!(
            sealer.unlock("ws"),
            Err(KeychainError::KeyFileMalformed(_))
        ));
        write_raw(
            &keyfile,
            &envelope_json(1, LEGACY_KDF_NAME, Some((17, 8, 1))),
        )?;
        assert!(matches!(
            sealer.unlock("ws"),
            Err(KeychainError::KeyFileMalformed(_))
        ));
        cleanup(&keyfile);
        Ok(())
    }

    #[test]
    fn unusable_key_files_give_distinct_errors_quickly() -> Result<(), Box<dyn std::error::Error>> {
        let keyfile = unique_keyfile("unusable");
        let sealer = test_sealer(&keyfile, "pass-xyz")?;
        let started = std::time::Instant::now();

        // missing
        assert!(matches!(
            sealer.unlock("ws"),
            Err(KeychainError::KeyNotFound(_))
        ));
        assert_eq!(sealer.probe(), KeyFileState::Missing);

        // oversized: rejected on size alone
        write_raw(
            &keyfile,
            &vec![b' '; usize::try_from(MAX_KEY_FILE_BYTES)? + 1],
        )?;
        assert!(matches!(
            sealer.unlock("ws"),
            Err(KeychainError::KeyFileTooLarge { .. })
        ));
        assert!(matches!(sealer.probe(), KeyFileState::Unusable(_)));

        // malformed
        write_raw(&keyfile, b"not json")?;
        assert!(matches!(
            sealer.unlock("ws"),
            Err(KeychainError::KeyFileMalformed(_))
        ));
        write_raw(&keyfile, b"{\"version\":2}")?;
        assert!(matches!(
            sealer.unlock("ws"),
            Err(KeychainError::KeyFileMalformed(_))
        ));

        // a directory
        fs::remove_file(&keyfile)?;
        fs::create_dir(&keyfile)?;
        assert!(matches!(
            sealer.unlock("ws"),
            Err(KeychainError::KeyFileNotRegular(_))
        ));
        fs::remove_dir(&keyfile)?;

        #[cfg(unix)]
        {
            // symlink to a valid key file is refused, the target is not read
            let real = keyfile.with_file_name("real.key");
            let other = test_sealer(&real, "pass-xyz")?;
            other.store_master_key("ws", &[9_u8; 32])?;
            std::os::unix::fs::symlink(&real, &keyfile)?;
            assert!(matches!(
                sealer.unlock("ws"),
                Err(KeychainError::KeyFileNotRegular(_))
            ));
            assert!(matches!(sealer.probe(), KeyFileState::Unusable(_)));
            fs::remove_file(&keyfile)?;

            // FIFO: must not block
            let made = std::process::Command::new("mkfifo")
                .arg(&keyfile)
                .status()?;
            assert!(made.success(), "mkfifo failed");
            assert!(matches!(
                sealer.unlock("ws"),
                Err(KeychainError::KeyFileNotRegular(_))
            ));
            assert!(matches!(sealer.probe(), KeyFileState::Unusable(_)));
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "refusals must not derive keys or block"
        );
        cleanup(&keyfile);
        Ok(())
    }

    #[test]
    fn unlock_on_a_missing_file_creates_nothing_and_create_never_overwrites()
    -> Result<(), Box<dyn std::error::Error>> {
        let keyfile = unique_keyfile("no-create");
        let sealer = test_sealer(&keyfile, "pass-xyz")?;
        assert!(matches!(
            sealer.unlock("ws"),
            Err(KeychainError::KeyNotFound(_))
        ));
        assert!(matches!(
            sealer.load_master_key("ws"),
            Err(KeychainError::KeyNotFound(_))
        ));
        assert!(!keyfile.exists());
        assert!(!keyfile.parent().ok_or("parent")?.exists());

        sealer.create_master_key("ws", &[0x31_u8; 32])?;
        let before = fs::read(&keyfile)?;
        assert!(matches!(
            sealer.create_master_key("ws", &[0x32_u8; 32]),
            Err(KeychainError::KeyFileExists(_))
        ));
        // even a wrong passphrase cannot replace it through create
        let other = test_sealer(&keyfile, "other-pass")?;
        assert!(matches!(
            other.create_master_key("ws", &[0x33_u8; 32]),
            Err(KeychainError::KeyFileExists(_))
        ));
        assert_eq!(fs::read(&keyfile)?, before);
        assert_eq!(&*sealer.unlock("ws")?.key, &[0x31_u8; 32]);
        cleanup(&keyfile);
        Ok(())
    }

    #[test]
    fn create_new_in_place_writes_0600_and_never_replaces() -> Result<(), Box<dyn std::error::Error>>
    {
        let keyfile = unique_keyfile("in-place");
        fs::create_dir_all(keyfile.parent().ok_or("parent")?)?;
        create_new_in_place(&keyfile, b"first")?;
        let err = create_new_in_place(&keyfile, b"second")
            .err()
            .ok_or("must refuse")?;
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&keyfile)?, b"first");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&keyfile)?.permissions().mode() & 0o777, 0o600);
        }
        cleanup(&keyfile);
        Ok(())
    }

    #[test]
    fn text_from_a_hostile_key_file_is_bounded_printable_ascii()
    -> Result<(), Box<dyn std::error::Error>> {
        let keyfile = unique_keyfile("hostile-text");
        let sealer = test_sealer(&keyfile, "pass-xyz")?;
        let nasty = format!("evil\u{202e}\u{1b}[31m{}", "x".repeat(500));
        write_raw(&keyfile, &envelope_json(2, &nasty, Some((17, 8, 1))))?;
        let msg = match sealer.unlock("ws") {
            Err(e @ KeychainError::UnsupportedKdf { .. }) => e.to_string(),
            other => return Err(format!("unexpected: {other:?}").into()),
        };
        assert!(
            msg.chars().all(|c| c.is_ascii_graphic() || c == ' '),
            "{msg}"
        );
        assert!(msg.len() < 200);

        write_raw(
            &keyfile,
            "{\"version\": \"\u{202e}attacker\u{1b}[2J\"}".as_bytes(),
        )?;
        let msg = sealer.unlock("ws").err().ok_or("must fail")?.to_string();
        assert!(
            msg.chars().all(|c| c.is_ascii_graphic() || c == ' '),
            "{msg}"
        );
        assert!(!msg.contains("attacker"));
        cleanup(&keyfile);
        Ok(())
    }

    #[test]
    fn scrypt_file_is_bound_to_its_cost_parameters() -> Result<(), Box<dyn std::error::Error>> {
        let keyfile = unique_keyfile("aad-bound");
        let sealer = test_sealer(&keyfile, "pass-xyz")?;
        sealer.store_master_key("ws", &[0x44_u8; 32])?;
        // Rewriting the stored cost makes the file undecryptable even with the right passphrase.
        let mut env: SealedKeyFileEnvelope = serde_json::from_slice(&fs::read(&keyfile)?)?;
        env.kdf_params = Some(KdfParamsFile {
            log_n: 10,
            r: 8,
            p: 2,
        });
        write_raw(&keyfile, &serde_json::to_vec(&env)?)?;
        assert!(matches!(
            sealer.unlock("ws"),
            Err(KeychainError::DecryptionFailed)
        ));
        let aad = |c| KdfSpec::Scrypt(c).aad("ws", &[1_u8; 16]);
        assert_ne!(aad(KdfCost::new(10, 8, 1)?), aad(KdfCost::new(11, 8, 1)?));
        assert_ne!(
            KdfSpec::Scrypt(KdfCost::DEFAULT).aad("ws", &[1_u8; 16]),
            KdfSpec::Scrypt(KdfCost::DEFAULT).aad("ws", &[2_u8; 16])
        );
        cleanup(&keyfile);
        Ok(())
    }

    #[test]
    fn interrupted_create_is_reported_as_incomplete_and_only_that_file_is_discardable()
    -> Result<(), Box<dyn std::error::Error>> {
        let keyfile = unique_keyfile("incomplete");
        let sealer = test_sealer(&keyfile, "pass-xyz")?;
        sealer.store_master_key("ws", &[0x55_u8; 32])?;
        let whole = fs::read(&keyfile)?;
        assert!(!sealer.discard_incomplete_master_key("ws")?);
        assert_eq!(
            fs::read(&keyfile)?,
            whole,
            "a complete file is never discarded"
        );

        for cut in [0, 1, whole.len() / 2, whole.len() - 3] {
            write_raw(&keyfile, &whole[..cut])?;
            assert!(matches!(
                sealer.unlock("ws"),
                Err(KeychainError::KeyFileIncomplete)
            ));
            assert!(matches!(sealer.probe(), KeyFileState::Unusable(_)));
        }
        write_raw(&keyfile, b"not json at all")?;
        assert!(!sealer.discard_incomplete_master_key("ws")?);
        assert!(keyfile.exists());

        write_raw(&keyfile, &whole[..whole.len() / 2])?;
        assert!(sealer.discard_incomplete_master_key("ws")?);
        assert!(!keyfile.exists());
        cleanup(&keyfile);
        Ok(())
    }

    #[test]
    fn default_create_master_key_refuses_an_existing_key() -> Result<(), Box<dyn std::error::Error>>
    {
        let mem = InMemoryKeySealer::new();
        mem.create_master_key("ws", &[1_u8; 32])?;
        assert!(matches!(
            mem.create_master_key("ws", &[2_u8; 32]),
            Err(KeychainError::AlreadyExists(_))
        ));
        assert_eq!(&*mem.load_master_key("ws")?, &[1_u8; 32]);
        Ok(())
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
        let file_sealer = test_sealer(&keyfile, "passphrase-zero")?;
        assert!(matches!(
            file_sealer.store_master_key("ws-zero", &zero_key),
            Err(KeychainError::InvalidKeyMaterial)
        ));

        // Craft a valid AES-GCM sealed file containing an all-zero key and confirm load rejects it.
        let encoded = file_sealer.seal_unchecked("ws-zero", &zero_key)?;
        atomic_write_restricted(&keyfile, &encoded, WriteMode::Replace)?;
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
        let sealer = test_sealer(&keyfile, pass)?;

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
        let wrong_pass = test_sealer(&keyfile, "wrong-passphrase-999")?;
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
