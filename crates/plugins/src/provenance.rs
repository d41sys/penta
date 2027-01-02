//! Who made a plugin, checked before any of its files are published.
//!
//! One gate ([`check`]) serves both publication points: a plugin folder about to be moved into
//! `plugins/<id>` and a downloaded artifact about to be unpacked.
//!
//! A signature ([`PluginSignature`]) names a key, the SHA-256 digest of the content and an
//! Ed25519 signature over both. A folder carries it as [`SIGNATURE_FILE`]; its digest covers
//! the files an install publishes (`plugin.yaml` and the guide; a pinned Git checkout is held
//! by the commit the signed manifest names). An artifact's digest is that of the downloaded
//! bytes, and its signature comes with the manifest entry that names the download. The plugin
//! registry is signed the same way over the exact bytes of `registry.json`
//! ([`crate::registry`]), by keys of its own.
//!
//! # Trust roots, rotation and revocation
//!
//! The public keys Penta trusts are built in from `trust_roots.json`:
//! - `keys`: `{"id", "public_key"}` entries (32-byte Ed25519 public keys, hex), for plugins.
//! - `registry_keys`: the same, for the registry. While it is empty no registry is checked.
//! - `revoked_keys`: key ids whose signatures are refused.
//! - `revoked_digests`: content digests refused whoever signed them.
//!
//! To rotate, add the new key beside the old one and release; sign with the new key; once the
//! releases that trust only the old key are gone, move its id to `revoked_keys` and release
//! again. A leaked key is moved to `revoked_keys` at once, and the content it should still
//! vouch for is signed again with another key.
//!
//! A signature that is present but wrong is never accepted. Only the absence of a signature
//! can be overridden, and only by a caller that says so ([`Unsigned::Allow`]).

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use policy::{
    SigningKeyPair, public_key_from_hex, sign_domain_payload, verify_domain_payload_strict,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::manifest::PluginManifest;

/// The signature file at the top of a plugin folder.
pub const SIGNATURE_FILE: &str = "penta.sig";
/// Marker of an install being staged; never part of a plugin.
pub(crate) const STAGING_MARKER: &str = ".penta-incoming";
const MAX_SIGNATURE_BYTES: u64 = 4 * 1024;
/// Most entries of a plugin folder or pinned Git checkout.
pub(crate) const MAX_SIGNED_ENTRIES: usize = 4_096;
const MAX_SIGNED_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum ProvenanceError {
    #[error(
        "this plugin is not signed, so Penta cannot tell who made it. To install it anyway, \
         confirm the unsigned warning in the app, or pass --allow-unsigned-local on the command line"
    )]
    Unsigned,
    #[error("it is signed by '{0}', a key Penta does not trust")]
    UnknownKey(String),
    #[error("it is signed by '{0}', a key that has been revoked")]
    RevokedKey(String),
    #[error("this content ({0}) has been revoked")]
    RevokedContent(String),
    #[error("it was changed after it was signed (expected {expected}, found {actual})")]
    DigestMismatch { expected: String, actual: String },
    #[error("its signature does not verify")]
    BadSignature,
    #[error("its signature cannot be read: {0}")]
    Malformed(String),
    #[error("Penta's trusted keys cannot be read: {0}")]
    TrustRoots(String),
    #[error("cannot read the plugin's files: {0}")]
    Io(#[from] io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedKey {
    pub id: String,
    pub public_key: String,
}

/// The keys signatures are checked against, and what has been revoked.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustRoots {
    #[serde(default)]
    pub keys: Vec<TrustedKey>,
    /// The keys the plugin registry may be signed by.
    #[serde(default)]
    pub registry_keys: Vec<TrustedKey>,
    #[serde(default)]
    pub revoked_keys: BTreeSet<String>,
    #[serde(default)]
    pub revoked_digests: BTreeSet<String>,
}

impl TrustRoots {
    /// The trust roots built into this release.
    pub fn bundled() -> Result<Self, ProvenanceError> {
        serde_json::from_str(include_str!("../trust_roots.json"))
            .map_err(|e| ProvenanceError::TrustRoots(e.to_string()))
    }
}

/// What a signature is about; the kind is part of the signed message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Content {
    /// The files of a plugin folder.
    Bundle,
    /// The bytes of a downloaded artifact.
    Artifact,
    /// The bytes of `registry.json`.
    Registry,
}

impl Content {
    const fn domain(self) -> &'static str {
        match self {
            Self::Bundle => "penta-plugin-bundle-v1",
            Self::Artifact => "penta-plugin-artifact-v1",
            Self::Registry => "penta-plugin-registry-v1",
        }
    }

    fn keys(self, trust: &TrustRoots) -> &[TrustedKey] {
        match self {
            Self::Bundle | Self::Artifact => &trust.keys,
            Self::Registry => &trust.registry_keys,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginSignature {
    pub key_id: String,
    pub sha256: String,
    pub signature: String,
}

impl PluginSignature {
    /// Sign `sha256` (hex) of `content` with `key`, known to users as `key_id`.
    #[must_use]
    pub fn sign(content: Content, sha256: &str, key_id: &str, key: &SigningKeyPair) -> Self {
        Self {
            key_id: key_id.to_string(),
            sha256: sha256.to_string(),
            signature: sign_domain_payload(
                key.signing_key(),
                content.domain(),
                &signed_payload(key_id, sha256),
            ),
        }
    }
}

fn signed_payload(key_id: &str, sha256: &str) -> Vec<u8> {
    format!("{}:{key_id}{sha256}", key_id.len()).into_bytes()
}

/// Whether content without a signature may still be published.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsigned {
    Refuse,
    /// The operator was told the content is unsigned and chose to install it.
    Allow,
}

/// What the gate found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Provenance {
    Signed { key_id: String },
    Unsigned,
}

/// What one install is checked against.
#[derive(Debug, Clone, Copy)]
pub struct ProvenanceCheck<'a> {
    pub trust: &'a TrustRoots,
    pub unsigned: Unsigned,
}

/// Who signed the content whose SHA-256 is `sha256`. A missing signature is not an error here;
/// [`require`] decides whether it may be published.
pub fn inspect(
    content: Content,
    sha256: &str,
    signature: Option<&PluginSignature>,
    trust: &TrustRoots,
) -> Result<Provenance, ProvenanceError> {
    if trust
        .revoked_digests
        .iter()
        .any(|d| d.eq_ignore_ascii_case(sha256))
    {
        return Err(ProvenanceError::RevokedContent(sha256.to_string()));
    }
    let Some(sig) = signature else {
        return Ok(Provenance::Unsigned);
    };
    if trust.revoked_keys.contains(&sig.key_id) {
        return Err(ProvenanceError::RevokedKey(sig.key_id.clone()));
    }
    let key = content
        .keys(trust)
        .iter()
        .find(|k| k.id == sig.key_id)
        .ok_or_else(|| ProvenanceError::UnknownKey(sig.key_id.clone()))?;
    if sig.sha256 != sha256 {
        return Err(ProvenanceError::DigestMismatch {
            expected: sig.sha256.clone(),
            actual: sha256.to_string(),
        });
    }
    let verifying = public_key_from_hex(&key.public_key)
        .map_err(|e| ProvenanceError::TrustRoots(format!("key '{}': {e}", key.id)))?;
    verify_domain_payload_strict(
        &verifying,
        content.domain(),
        &signed_payload(&sig.key_id, sha256),
        &sig.signature,
    )
    .map_err(|_| ProvenanceError::BadSignature)?;
    Ok(Provenance::Signed {
        key_id: sig.key_id.clone(),
    })
}

/// The one rule both publication points apply to what [`inspect`] found: a valid
/// signature passes, unsigned content only when the caller allows it.
pub fn require(found: Provenance, unsigned: Unsigned) -> Result<Provenance, ProvenanceError> {
    match found {
        Provenance::Unsigned if unsigned == Unsigned::Refuse => Err(ProvenanceError::Unsigned),
        found => Ok(found),
    }
}

/// The signature file of the plugin folder `dir`, when it has one.
pub fn read_signature(dir: &Path) -> Result<Option<PluginSignature>, ProvenanceError> {
    read_signature_file(&dir.join(SIGNATURE_FILE))
}

/// The signature in the file `path`, when there is one.
pub(crate) fn read_signature_file(path: &Path) -> Result<Option<PluginSignature>, ProvenanceError> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
        Ok(meta) if !meta.is_file() || meta.len() > MAX_SIGNATURE_BYTES => {
            return Err(ProvenanceError::Malformed(format!(
                "{} is not a small file",
                path.display()
            )));
        }
        Ok(_) => {}
    }
    serde_json::from_slice(&fs::read(path)?)
        .map(Some)
        .map_err(|e| ProvenanceError::Malformed(e.to_string()))
}

/// Every file below `dir` as `/`-separated relative paths. A symlink or special file is an
/// error: its content would not be covered by the digest.
fn files_below(dir: &Path, skip_dir: Option<&str>) -> Result<Vec<String>, ProvenanceError> {
    let mut out = Vec::new();
    let mut seen = 0_usize;
    let mut stack = vec![(PathBuf::new(), String::new())];
    while let Some((rel, shown)) = stack.pop() {
        for entry in fs::read_dir(dir.join(&rel))? {
            let entry = entry?;
            seen += 1;
            if seen > MAX_SIGNED_ENTRIES {
                return Err(ProvenanceError::Malformed(format!(
                    "the plugin folder holds more than {MAX_SIGNED_ENTRIES} entries"
                )));
            }
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| ProvenanceError::Malformed("a file name is not UTF-8".to_string()))?;
            let child = if shown.is_empty() {
                name.clone()
            } else {
                format!("{shown}/{name}")
            };
            let kind = entry.file_type()?;
            if kind.is_dir() {
                if !(shown.is_empty() && skip_dir == Some(name.as_str())) {
                    stack.push((rel.join(&name), child));
                }
            } else if kind.is_file() {
                out.push(child);
            } else {
                return Err(ProvenanceError::Malformed(format!(
                    "'{child}' is not a plain file"
                )));
            }
        }
    }
    Ok(out)
}

/// SHA-256 over the paths and contents of `files` (relative to `dir`), in path order.
fn files_digest(dir: &Path, mut files: Vec<String>) -> Result<String, ProvenanceError> {
    files.retain(|f| f != SIGNATURE_FILE && f != STAGING_MARKER);
    files.sort();
    files.dedup();
    let mut outer = Sha256::new();
    let mut total = 0_u64;
    let mut buf = [0_u8; 8192];
    for rel in files {
        let path = dir.join(&rel);
        if !fs::symlink_metadata(&path)?.is_file() {
            return Err(ProvenanceError::Malformed(format!(
                "'{rel}' is not a plain file"
            )));
        }
        let mut file = fs::File::open(&path)?;
        let mut inner = Sha256::new();
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > MAX_SIGNED_BYTES {
                return Err(ProvenanceError::Malformed(format!(
                    "the plugin folder is larger than {MAX_SIGNED_BYTES} bytes"
                )));
            }
            inner.update(&buf[..n]);
        }
        outer.update((rel.len() as u64).to_le_bytes());
        outer.update(rel.as_bytes());
        outer.update(inner.finalize());
    }
    Ok(hex::encode(outer.finalize()))
}

/// The digest of everything below `dir` but the signature, the staging marker and `skip_dir`.
pub(crate) fn tree_digest(dir: &Path, skip_dir: Option<&str>) -> Result<String, ProvenanceError> {
    files_digest(dir, files_below(dir, skip_dir)?)
}

/// The digest a bundle's signature covers: the files an install copies out of it.
pub fn bundle_digest(dir: &Path, manifest: &PluginManifest) -> Result<String, ProvenanceError> {
    let mut files = vec!["plugin.yaml".to_string(), manifest.guide.clone()];
    files.extend(manifest.extra_files().cloned());
    files_digest(dir, files)
}

/// Sign the plugin bundle in `dir` and write its [`SIGNATURE_FILE`].
pub fn sign_bundle(
    dir: &Path,
    manifest: &PluginManifest,
    key_id: &str,
    key: &SigningKeyPair,
) -> Result<PluginSignature, ProvenanceError> {
    let signature =
        PluginSignature::sign(Content::Bundle, &bundle_digest(dir, manifest)?, key_id, key);
    write_signature_file(&dir.join(SIGNATURE_FILE), &signature)?;
    Ok(signature)
}

/// Write `signature` to `path`. A link left there is replaced, never written through.
pub(crate) fn write_signature_file(
    path: &Path,
    signature: &PluginSignature,
) -> Result<(), ProvenanceError> {
    let json = serde_json::to_vec_pretty(signature)
        .map_err(|e| ProvenanceError::Malformed(e.to_string()))?;
    if fs::symlink_metadata(path).is_ok() {
        fs::remove_file(path)?;
    }
    fs::File::create_new(path)?.write_all(&json)?;
    Ok(())
}

/// Who signed the bundle in `dir`, as the install dialog shows before anything is copied.
pub fn inspect_bundle(
    dir: &Path,
    manifest: &PluginManifest,
    trust: &TrustRoots,
) -> Result<Provenance, ProvenanceError> {
    let signature = read_signature(dir)?;
    inspect(
        Content::Bundle,
        &bundle_digest(dir, manifest)?,
        signature.as_ref(),
        trust,
    )
}
