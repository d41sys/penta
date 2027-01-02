//! Named keys that never leave the workspace: AES-256-GCM envelope encryption (a fresh data key
//! for each file, wrapped by the named key) and Ed25519 signatures.
//!
//! Each key has versions. A rotation makes a new one for what comes next and keeps the old ones,
//! so what they encrypted still opens and what they signed still verifies.

use std::collections::BTreeMap;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::audit::{AuditDecision, now_ms};
use crate::sealed::{SealedError, SealedState};

const DOCUMENT: &str = "encryption and signing keys";
const MAX_KEY_ID_CHARS: usize = 64;

#[derive(Debug, Error)]
pub enum KmsError {
    #[error("a key name is 1 to {MAX_KEY_ID_CHARS} letters, digits, `.`, `_` or `-`, not '{0}'")]
    InvalidKeyId(String),
    #[error("there is no key '{0}'")]
    KeyNotFound(String),
    #[error("there is a key '{0}' already; rotate it to get a new version")]
    KeyAlreadyExists(String),
    #[error("key '{0}' has no version {1}")]
    KeyVersionNotFound(String, u32),
    #[error("key '{0}' cannot be rotated any more")]
    VersionExhausted(String),
    #[error("key '{0}' is disabled")]
    KeyDisabled(String),
    #[error("key '{0}' is for {1}")]
    WrongKind(String, KeyKind),
    #[error("this was not encrypted with key '{0}' of this workspace, or it was changed")]
    CannotOpen(String),
    #[error("the encryption failed")]
    CryptoFailed,
    #[error("the signature does not match: the file or the signature was changed")]
    SignatureInvalid,
    #[error(transparent)]
    Sealed(#[from] SealedError),
}

/// What a key does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyKind {
    Encryption,
    Signing,
}

impl std::fmt::Display for KeyKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Encryption => "encryption",
            Self::Signing => "signing",
        })
    }
}

/// 32 secret bytes: an AES-256 key or an Ed25519 seed.
struct KeyBytes(Zeroizing<[u8; 32]>);

impl KeyBytes {
    fn random() -> Self {
        let mut bytes = Zeroizing::new([0_u8; 32]);
        rand::rng().fill_bytes(bytes.as_mut());
        Self(bytes)
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new((&*self.0).into())
    }

    fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.0)
    }
}

impl Serialize for KeyBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&Zeroizing::new(STANDARD.encode(self.0.as_slice())))
    }
}

impl<'de> Deserialize<'de> for KeyBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = Zeroizing::new(String::deserialize(deserializer)?);
        let raw = Zeroizing::new(
            STANDARD
                .decode(text.as_bytes())
                .map_err(serde::de::Error::custom)?,
        );
        let mut bytes = Zeroizing::new([0_u8; 32]);
        if raw.len() != bytes.len() {
            return Err(serde::de::Error::custom("a key is 32 bytes"));
        }
        bytes.copy_from_slice(&raw);
        Ok(Self(bytes))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    kind: KeyKind,
    versions: BTreeMap<u32, KeyBytes>,
    active_version: u32,
    enabled: bool,
    created_at_ms: u64,
}

type Keys = BTreeMap<String, Key>;

impl Key {
    fn version(&self, key_id: &str, version: u32) -> Result<&KeyBytes, KmsError> {
        self.versions
            .get(&version)
            .ok_or_else(|| KmsError::KeyVersionNotFound(key_id.to_string(), version))
    }

    fn metadata(&self, key_id: &str) -> KmsKeyMetadata {
        KmsKeyMetadata {
            key_id: key_id.to_string(),
            kind: self.kind,
            active_version: self.active_version,
            enabled: self.enabled,
            created_at_ms: self.created_at_ms,
            public_key_hex: (self.kind == KeyKind::Signing)
                .then(|| self.versions.get(&self.active_version))
                .flatten()
                .map(|key| hex::encode(key.signing_key().verifying_key().to_bytes())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KmsKeyMetadata {
    pub key_id: String,
    pub kind: KeyKind,
    pub active_version: u32,
    pub enabled: bool,
    pub created_at_ms: u64,
    /// Of the active version of a signing key, for someone else to verify with.
    pub public_key_hex: Option<String>,
}

/// An encrypted file: a fresh data key encrypts the content, the named key wraps the data key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvelopeCiphertext {
    pub key_id: String,
    pub key_version: u32,
    pub wrapped_dek_b64: String,
    pub wrap_nonce_b64: String,
    pub data_ciphertext_b64: String,
    pub data_nonce_b64: String,
}

/// A signature, with the key it says it was made by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetachedSignature {
    pub algorithm: String,
    pub key_id: String,
    pub key_version: u32,
    pub signature_hex: String,
}

/// The named keys of one workspace.
#[derive(Debug, Clone)]
pub struct LocalKms {
    state: SealedState,
}

impl LocalKms {
    #[must_use]
    pub fn new(state: SealedState) -> Self {
        Self { state }
    }

    /// # Errors
    /// The stored keys cannot be opened.
    pub fn list(&self) -> Result<Vec<KmsKeyMetadata>, KmsError> {
        let keys: Keys = self.state.read(DOCUMENT)?;
        Ok(keys.iter().map(|(id, key)| key.metadata(id)).collect())
    }

    /// Make a key. A name that is taken is refused, whatever its kind.
    ///
    /// # Errors
    /// The name cannot be used, or the key not stored.
    pub fn create(&self, key_id: &str, kind: KeyKind) -> Result<KmsKeyMetadata, KmsError> {
        let fits = (1..=MAX_KEY_ID_CHARS).contains(&key_id.len())
            && key_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        if !fits {
            return Err(KmsError::InvalidKeyId(key_id.to_string()));
        }
        let made = self.state.update(DOCUMENT, |keys: &mut Keys| {
            if keys.contains_key(key_id) {
                return Err(KmsError::KeyAlreadyExists(key_id.to_string()));
            }
            let key = Key {
                kind,
                versions: BTreeMap::from([(1, KeyBytes::random())]),
                active_version: 1,
                enabled: true,
                created_at_ms: now_ms(),
            };
            let made = key.metadata(key_id);
            keys.insert(key_id.to_string(), key);
            Ok(made)
        })?;
        self.record(
            "create_key",
            key_id,
            AuditDecision::Allowed,
            format!("Made a key for {kind}"),
        );
        Ok(made)
    }

    /// Make a new version of an enabled key, used from now on.
    ///
    /// # Errors
    /// There is no such key, it is disabled, or the change cannot be stored.
    pub fn rotate(&self, key_id: &str) -> Result<KmsKeyMetadata, KmsError> {
        let rotated = self.change(key_id, |key| {
            if !key.enabled {
                return Err(KmsError::KeyDisabled(key_id.to_string()));
            }
            let next = key
                .active_version
                .checked_add(1)
                .ok_or_else(|| KmsError::VersionExhausted(key_id.to_string()))?;
            key.versions.insert(next, KeyBytes::random());
            key.active_version = next;
            Ok(())
        })?;
        self.record(
            "rotate_key",
            key_id,
            AuditDecision::Rotated,
            format!("Version {} is in use now", rotated.active_version),
        );
        Ok(rotated)
    }

    /// Switch a key off or on. A disabled one neither encrypts, opens, signs nor rotates; what
    /// it signed before still verifies.
    ///
    /// # Errors
    /// There is no such key, or the change cannot be stored.
    pub fn set_enabled(&self, key_id: &str, enabled: bool) -> Result<KmsKeyMetadata, KmsError> {
        let changed = self.change(key_id, |key| {
            key.enabled = enabled;
            Ok(())
        })?;
        if enabled {
            self.record("enable_key", key_id, AuditDecision::Allowed, "Switched on");
        } else {
            self.record(
                "disable_key",
                key_id,
                AuditDecision::Revoked,
                "Switched off",
            );
        }
        Ok(changed)
    }

    fn change(
        &self,
        key_id: &str,
        mut change: impl FnMut(&mut Key) -> Result<(), KmsError>,
    ) -> Result<KmsKeyMetadata, KmsError> {
        self.state.update(DOCUMENT, |keys: &mut Keys| {
            let key = keys
                .get_mut(key_id)
                .ok_or_else(|| KmsError::KeyNotFound(key_id.to_string()))?;
            change(key)?;
            Ok(key.metadata(key_id))
        })
    }

    /// The enabled key `key_id`, for a use of `kind`.
    fn usable(&self, key_id: &str, kind: KeyKind) -> Result<Key, KmsError> {
        let key = self.of_kind(key_id, kind)?;
        if key.enabled {
            Ok(key)
        } else {
            Err(KmsError::KeyDisabled(key_id.to_string()))
        }
    }

    fn of_kind(&self, key_id: &str, kind: KeyKind) -> Result<Key, KmsError> {
        let mut keys: Keys = self.state.read(DOCUMENT)?;
        let key = keys
            .remove(key_id)
            .ok_or_else(|| KmsError::KeyNotFound(key_id.to_string()))?;
        if key.kind == kind {
            Ok(key)
        } else {
            Err(KmsError::WrongKind(key_id.to_string(), key.kind))
        }
    }

    /// Encrypt `plaintext` with a new data key, wrapped by the active version of `key_id`.
    ///
    /// # Errors
    /// The key cannot be used.
    pub fn encrypt(&self, key_id: &str, plaintext: &[u8]) -> Result<EnvelopeCiphertext, KmsError> {
        let key = self.usable(key_id, KeyKind::Encryption)?;
        let data_key = KeyBytes::random();
        let (data_nonce_b64, data_ciphertext_b64) = encrypt(&data_key, b"", plaintext)?;
        let version = key.active_version;
        let (wrap_nonce_b64, wrapped_dek_b64) = encrypt(
            key.version(key_id, version)?,
            &wrap_aad(key_id, version),
            data_key.0.as_slice(),
        )?;
        self.record(
            "encrypt",
            key_id,
            AuditDecision::Allowed,
            format!("Encrypted {} bytes with version {version}", plaintext.len()),
        );
        Ok(EnvelopeCiphertext {
            key_id: key_id.to_string(),
            key_version: version,
            wrapped_dek_b64,
            wrap_nonce_b64,
            data_ciphertext_b64,
            data_nonce_b64,
        })
    }

    /// Open `envelope` with the version of the key that wrapped it.
    ///
    /// # Errors
    /// The key cannot be used, or it does not open the envelope.
    pub fn decrypt(&self, envelope: &EnvelopeCiphertext) -> Result<Zeroizing<Vec<u8>>, KmsError> {
        let key = self.usable(&envelope.key_id, KeyKind::Encryption)?;
        let plain = decrypt(
            &unwrap_data_key(&key, envelope)?,
            b"",
            &envelope.data_nonce_b64,
            &envelope.data_ciphertext_b64,
        )
        .ok_or_else(|| KmsError::CannotOpen(envelope.key_id.clone()))?;
        self.record(
            "decrypt",
            &envelope.key_id,
            AuditDecision::Allowed,
            format!("Opened {} bytes", plain.len()),
        );
        Ok(plain)
    }

    /// Wrap the data key of `envelope` with the active version, leaving the content as it is.
    ///
    /// # Errors
    /// The key cannot be used, or it does not open the envelope.
    pub fn rewrap(&self, envelope: &EnvelopeCiphertext) -> Result<EnvelopeCiphertext, KmsError> {
        let key_id = &envelope.key_id;
        let key = self.usable(key_id, KeyKind::Encryption)?;
        let data_key = unwrap_data_key(&key, envelope)?;
        let version = key.active_version;
        let (wrap_nonce_b64, wrapped_dek_b64) = encrypt(
            key.version(key_id, version)?,
            &wrap_aad(key_id, version),
            data_key.0.as_slice(),
        )?;
        self.record(
            "rewrap",
            key_id,
            AuditDecision::Rotated,
            format!("From version {} to {version}", envelope.key_version),
        );
        Ok(EnvelopeCiphertext {
            key_version: version,
            wrapped_dek_b64,
            wrap_nonce_b64,
            ..envelope.clone()
        })
    }

    /// Sign `message` with the active version of `key_id`.
    ///
    /// # Errors
    /// The key cannot be used.
    pub fn sign(&self, key_id: &str, message: &[u8]) -> Result<DetachedSignature, KmsError> {
        let key = self.usable(key_id, KeyKind::Signing)?;
        let version = key.active_version;
        let signature = key.version(key_id, version)?.signing_key().sign(message);
        self.record(
            "sign",
            key_id,
            AuditDecision::Allowed,
            format!("Signed {} bytes with version {version}", message.len()),
        );
        Ok(DetachedSignature {
            algorithm: "ed25519".to_string(),
            key_id: key_id.to_string(),
            key_version: version,
            signature_hex: hex::encode(signature.to_bytes()),
        })
    }

    /// Whether `signature` is of `message` by the key it names, which is one of this workspace:
    /// the public key is the stored one, never one that comes with the signature.
    ///
    /// # Errors
    /// It is not, or there is no such key.
    pub fn verify(&self, signature: &DetachedSignature, message: &[u8]) -> Result<(), KmsError> {
        let key = self.of_kind(&signature.key_id, KeyKind::Signing)?;
        let public: VerifyingKey = key
            .version(&signature.key_id, signature.key_version)?
            .signing_key()
            .verifying_key();
        let bytes: [u8; 64] = hex::decode(&signature.signature_hex)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .filter(|_| signature.algorithm == "ed25519")
            .ok_or(KmsError::SignatureInvalid)?;
        public
            .verify_strict(message, &Signature::from_bytes(&bytes))
            .map_err(|_| KmsError::SignatureInvalid)
    }

    fn record(
        &self,
        action: &str,
        key_id: &str,
        decision: AuditDecision,
        detail: impl Into<String>,
    ) {
        self.state.record("kms", action, key_id, decision, detail);
    }
}

fn unwrap_data_key(key: &Key, envelope: &EnvelopeCiphertext) -> Result<KeyBytes, KmsError> {
    let cannot_open = || KmsError::CannotOpen(envelope.key_id.clone());
    let raw = decrypt(
        key.version(&envelope.key_id, envelope.key_version)?,
        &wrap_aad(&envelope.key_id, envelope.key_version),
        &envelope.wrap_nonce_b64,
        &envelope.wrapped_dek_b64,
    )
    .ok_or_else(cannot_open)?;
    let mut bytes = Zeroizing::new([0_u8; 32]);
    if raw.len() != bytes.len() {
        return Err(cannot_open());
    }
    bytes.copy_from_slice(&raw);
    Ok(KeyBytes(bytes))
}

fn wrap_aad(key_id: &str, version: u32) -> Vec<u8> {
    let mut aad = b"penta.kms.wrap.v3\0".to_vec();
    aad.extend_from_slice(&version.to_be_bytes());
    aad.extend_from_slice(key_id.as_bytes());
    aad
}

/// The nonce and the ciphertext, in base64.
fn encrypt(key: &KeyBytes, aad: &[u8], msg: &[u8]) -> Result<(String, String), KmsError> {
    let mut nonce = [0_u8; 12];
    rand::rng().fill_bytes(&mut nonce);
    let ciphertext = key
        .cipher()
        .encrypt(Nonce::from_slice(&nonce), Payload { msg, aad })
        .map_err(|_| KmsError::CryptoFailed)?;
    Ok((STANDARD.encode(nonce), STANDARD.encode(ciphertext)))
}

fn decrypt(key: &KeyBytes, aad: &[u8], nonce: &str, msg: &str) -> Option<Zeroizing<Vec<u8>>> {
    let nonce: [u8; 12] = STANDARD.decode(nonce).ok()?.try_into().ok()?;
    let msg = STANDARD.decode(msg).ok()?;
    key.cipher()
        .decrypt(Nonce::from_slice(&nonce), Payload { msg: &msg, aad })
        .ok()
        .map(Zeroizing::new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::ProtectionAuditLog;
    use crate::vault::SecretVault;

    fn kms() -> Result<LocalKms, domain::StoreError> {
        let store = domain::WorkspaceStore::open_in_memory()?;
        let vault = SecretVault::from_master_key([7_u8; 32]);
        let log = ProtectionAuditLog::new();
        Ok(LocalKms::new(SealedState::open(&vault, &store, log)))
    }

    #[test]
    fn what_an_old_version_encrypted_opens_after_a_rotation_and_a_rewrap()
    -> Result<(), Box<dyn std::error::Error>> {
        let kms = kms()?;
        kms.create("files", KeyKind::Encryption)?;
        let first = kms.encrypt("files", b"evidence")?;
        kms.rotate("files")?;
        assert_eq!(kms.decrypt(&first)?.as_slice(), b"evidence");

        let rewrapped = kms.rewrap(&first)?;
        assert_eq!(rewrapped.key_version, 2);
        assert_eq!(rewrapped.data_ciphertext_b64, first.data_ciphertext_b64);
        assert_eq!(kms.decrypt(&rewrapped)?.as_slice(), b"evidence");

        let relabelled = EnvelopeCiphertext {
            key_version: 2,
            ..first
        };
        assert!(matches!(
            kms.decrypt(&relabelled),
            Err(KmsError::CannotOpen(_))
        ));
        Ok(())
    }

    #[test]
    fn a_signature_from_before_a_rotation_verifies_and_a_changed_one_does_not()
    -> Result<(), Box<dyn std::error::Error>> {
        let kms = kms()?;
        kms.create("reports", KeyKind::Signing)?;
        let signature = kms.sign("reports", b"report")?;
        kms.rotate("reports")?;
        kms.verify(&signature, b"report")?;
        assert!(kms.verify(&signature, b"another report").is_err());
        let relabelled = DetachedSignature {
            key_version: 2,
            ..signature
        };
        assert!(kms.verify(&relabelled, b"report").is_err());
        Ok(())
    }

    #[test]
    fn a_key_of_a_later_penta_is_not_written_over() -> Result<(), Box<dyn std::error::Error>> {
        let kms = kms()?;
        kms.create("files", KeyKind::Encryption)?;
        let rotate = || kms.rotate("files").map(drop).map_err(|e| e.to_string());
        crate::sealed::assert_a_later_field_is_kept(&kms.state, DOCUMENT, &["/files"], rotate)
    }

    #[test]
    fn a_disabled_key_does_nothing_until_it_is_enabled() -> Result<(), Box<dyn std::error::Error>> {
        let kms = kms()?;
        kms.create("files", KeyKind::Encryption)?;
        let sealed = kms.encrypt("files", b"x")?;
        kms.set_enabled("files", false)?;
        let refused = |r: Result<(), KmsError>| matches!(r, Err(KmsError::KeyDisabled(_)));
        assert!(refused(kms.encrypt("files", b"x").map(drop)));
        assert!(refused(kms.decrypt(&sealed).map(drop)));
        assert!(refused(kms.rotate("files").map(drop)));
        kms.set_enabled("files", true)?;
        assert_eq!(kms.decrypt(&sealed)?.as_slice(), b"x");

        assert!(matches!(
            kms.create("files", KeyKind::Signing),
            Err(KmsError::KeyAlreadyExists(_))
        ));
        assert!(matches!(
            kms.sign("files", b"x"),
            Err(KmsError::WrongKind(..))
        ));
        Ok(())
    }
}
