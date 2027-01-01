//! The signed receipt beside a workspace archive: `penta-cli archive export --sign-key-file`
//! writes it and `archive verify --key` checks it. An archive carries its own checksums, which
//! whoever changes it can write again; only the receipt tells that it is the one exported.

use std::fs;
use std::path::{Path, PathBuf};

use domain::archive::{
    ARCHIVE_RECEIPT_DOMAIN, ArchiveIntegrityReceipt, canonical_archive_receipt_bytes,
    compute_archive_integrity_receipt,
};
use ed25519_dalek::VerifyingKey;
use policy::{SigningKeyPair, sign_domain_payload, verify_domain_payload_strict};
use serde_json::Value;
use zeroize::Zeroizing;

const MAX_RECEIPT_BYTES: u64 = 64 * 1024;

/// Where the receipt of `archive` lies.
pub fn beside(archive: &Path) -> PathBuf {
    let mut name = archive.as_os_str().to_owned();
    name.push(".receipt.json");
    PathBuf::from(name)
}

/// The signing key in `file`, a 32-byte hex seed.
pub fn signing_key(file: &Path) -> Result<SigningKeyPair, String> {
    let seed = fs::read_to_string(file)
        .map(Zeroizing::new)
        .map_err(|e| format!("cannot read {}: {e}", file.display()))?;
    SigningKeyPair::from_seed_hex(&seed)
        .map_err(|e| format!("{} is not a 32-byte hex seed: {e}", file.display()))
}

/// Write the receipt of `archive` beside it, signed with `key`.
pub fn sign(archive: &Path, key: &SigningKeyPair, now_ms: i64) -> Result<PathBuf, String> {
    let receipt = compute_archive_integrity_receipt(archive, &key.public_key_hex(), now_ms)
        .map_err(|e| e.to_string())?;
    let signature = sign_domain_payload(
        key.signing_key(),
        ARCHIVE_RECEIPT_DOMAIN,
        &canonical_archive_receipt_bytes(&receipt),
    );
    let signed = serde_json::json!({ "receipt": receipt, "signature": signature });
    let text = serde_json::to_string_pretty(&signed).map_err(|e| e.to_string())?;
    let path = beside(archive);
    crate::write_private_no_symlink(&path, text.as_bytes())?;
    Ok(path)
}

/// Check that the holder of the key whose public half is `key` signed the receipt in `file`,
/// and that it is a receipt of `archive` as it is now.
pub fn check(archive: &Path, file: &Path, key: &str) -> Result<ArchiveIntegrityReceipt, String> {
    let mut public = [0_u8; 32];
    hex::decode_to_slice(key.trim(), &mut public)
        .map_err(|_| "--key is a public key of 64 hex characters".to_string())?;
    let key = VerifyingKey::from_bytes(&public)
        .map_err(|_| "--key is not an Ed25519 public key".to_string())?;

    let text = crate::read_bounded_utf8_file(file, MAX_RECEIPT_BYTES)?;
    let unreadable = |e: serde_json::Error| format!("{} is no receipt: {e}", file.display());
    let mut signed: Value = serde_json::from_str(&text).map_err(unreadable)?;
    let receipt: ArchiveIntegrityReceipt =
        serde_json::from_value(signed["receipt"].take()).map_err(unreadable)?;
    verify_domain_payload_strict(
        &key,
        ARCHIVE_RECEIPT_DOMAIN,
        &canonical_archive_receipt_bytes(&receipt),
        signed["signature"].as_str().unwrap_or_default(),
    )
    .map_err(|e| {
        format!(
            "{} was changed or not signed with this key: {e}",
            file.display()
        )
    })?;
    let now = compute_archive_integrity_receipt(archive, &receipt.key_id, receipt.signed_at_ms)
        .map_err(|e| e.to_string())?;
    if now != receipt {
        return Err(format!(
            "{} is not the archive this receipt was signed for",
            archive.display()
        ));
    }
    Ok(receipt)
}
