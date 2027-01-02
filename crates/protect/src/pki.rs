//! A private certificate authority for one workspace: certificates for test servers, mTLS clients
//! and remote runners, and the signed list (CRL) of those taken back.
//!
//! The authority is made with its first certificate and kept sealed. A certificate's own private
//! key is handed out once, at issue, and never kept.
//!
//! A new authority takes the place of one whose key leaked or that has run out. The one before
//! signs no more certificates, but its own stay listed and it still signs its revocation list.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateRevocationListParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, RevokedCertParams,
    SerialNumber,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::{Duration, OffsetDateTime};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::audit::AuditDecision;
use crate::sealed::{SealedError, SealedState};

const DOCUMENT: &str = "private certificate authority";
/// What the name of an authority begins with; a short id of its own follows, so that two are told
/// apart. The first ones had none.
const CA_NAME: &str = "Penta Private CA";
/// How long the authority is valid: 5 years.
pub const ROOT_CA_LIFETIME_DAYS: i64 = 365 * 5;
/// The longest a certificate may be valid for, in hours: 365 days.
pub const MAX_LEAF_TTL_HOURS: u64 = 8_760;
/// How long a revocation list says it is current for.
const CRL_DAYS: i64 = 7;
/// A certificate with less time than this left expires soon.
const SOON_MS: u64 = 30 * 24 * 3_600_000;
/// The authority's certificate, in a folder of issued ones.
const CA_FILE: &str = "penta-ca.crt";
const MAX_CA_CERT_BYTES: u64 = 64 * 1024;

#[derive(Debug, Error)]
pub enum PkiError {
    #[error("the certificate could not be made: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("there is no private CA in this workspace yet: issue a certificate first")]
    NoAuthority,
    #[error("the private CA has expired: make a new one")]
    AuthorityExpired,
    #[error("there is no private CA '{0}' in this workspace")]
    UnknownAuthority(String),
    #[error("there is no certificate '{0}'")]
    CertNotFound(String),
    #[error("a certificate needs a name, without control characters")]
    EmptySubject,
    #[error("'{0}' is neither a host name nor an IP address")]
    InvalidSan(String),
    #[error("a certificate is valid for 1 to {MAX_LEAF_TTL_HOURS} hours, not {0}")]
    InvalidLifetime(u64),
    #[error("this workspace's private CA did not issue this certificate")]
    UntrustedIssuer,
    #[error("certificate '{0}' has been revoked")]
    CertRevoked(String),
    #[error("certificate '{0}' has expired")]
    CertExpired(String),
    #[error(
        "'{0}' there is another CA's certificate, or cannot be read: choose another folder, so that certificates of two CAs are not mixed up"
    )]
    OtherAuthority(PathBuf),
    #[error("the certificate could not be written: {0}")]
    File(#[from] policy::FsConfinementError),
    #[error(transparent)]
    Sealed(#[from] SealedError),
}

/// What a certificate is for, which its extended key usage holds it to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertTemplate {
    ServerTls,
    ClientMtls,
    /// A machine that is both: it connects and is connected to.
    RemoteRunner,
}

/// Why a certificate was taken back, as its revocation list says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationReason {
    Unspecified,
    KeyCompromise,
    Superseded,
    CessationOfOperation,
}

impl From<RevocationReason> for rcgen::RevocationReason {
    fn from(reason: RevocationReason) -> Self {
        match reason {
            RevocationReason::Unspecified => Self::Unspecified,
            RevocationReason::KeyCompromise => Self::KeyCompromise,
            RevocationReason::Superseded => Self::Superseded,
            RevocationReason::CessationOfOperation => Self::CessationOfOperation,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CertState {
    Valid,
    ExpiresSoon,
    Expired,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuedCertRecord {
    pub serial: String,
    /// The name of the authority that issued it.
    #[serde(default = "first_name")]
    pub authority: String,
    serial_number: u64,
    pub common_name: String,
    pub sans: Vec<String>,
    pub template: CertTemplate,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub revoked: Option<Revocation>,
    pub cert_pem: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revocation {
    pub at_ms: u64,
    pub reason: RevocationReason,
}

impl IssuedCertRecord {
    #[must_use]
    pub fn state(&self, now_ms: u64) -> CertState {
        if self.revoked.is_some() {
            CertState::Revoked
        } else if now_ms >= self.expires_at_ms {
            CertState::Expired
        } else if self.expires_at_ms - now_ms < SOON_MS
            && self.expires_at_ms - self.issued_at_ms > SOON_MS
        {
            CertState::ExpiresSoon
        } else {
            CertState::Valid
        }
    }
}

/// A new certificate with its private key, which is given here only.
pub struct IssuedCertBundle {
    pub record: IssuedCertRecord,
    pub private_key_pem: Zeroizing<String>,
    pub ca_cert_pem: String,
}

/// Where [`PrivatePkiCa::issue_to`] put a certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CertFiles {
    pub certificate: PathBuf,
    pub private_key: PathBuf,
    pub authority: PathBuf,
}

impl std::fmt::Debug for IssuedCertBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedCertBundle")
            .field("serial", &self.record.serial)
            .finish_non_exhaustive()
    }
}

/// A private CA of the workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CaInfo {
    pub name: String,
    /// Whether new certificates come from it.
    pub current: bool,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
}

fn first_name() -> String {
    CA_NAME.to_string()
}

/// The private key of the authority, in PEM.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct AuthorityKey(String);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Authority {
    #[serde(default = "first_name")]
    name: String,
    key_pem: AuthorityKey,
    cert_pem: String,
    not_before_s: i64,
    not_after_s: i64,
    crl_number: u64,
    issued: BTreeMap<String, IssuedCertRecord>,
    /// Those it took the place of, newest first. Each holds none itself.
    #[serde(default)]
    earlier: Vec<Authority>,
}

impl Authority {
    fn create() -> Result<Self, PkiError> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let end = now + ROOT_CA_LIFETIME_DAYS * 86_400;
        let name = format!("{CA_NAME} {:08X}", rand::random::<u32>());
        let key = KeyPair::generate()?;
        let cert = root_params(&name, now, end)?.self_signed(&key)?;
        Ok(Self {
            name,
            key_pem: AuthorityKey(key.serialize_pem()),
            cert_pem: cert.pem(),
            not_before_s: now,
            not_after_s: end,
            crl_number: 0,
            issued: BTreeMap::new(),
            earlier: Vec::new(),
        })
    }

    /// This authority, then those before it.
    fn all(&self) -> impl Iterator<Item = &Self> {
        std::iter::once(self).chain(&self.earlier)
    }

    /// The one named `name`, in full or by its id alone; this one when none is named.
    fn named(&mut self, name: Option<&str>) -> Result<&mut Self, PkiError> {
        let Some(name) = name.map(str::trim) else {
            return Ok(self);
        };
        let is = |ca: &Self| {
            ca.name.eq_ignore_ascii_case(name)
                || ca
                    .name
                    .strip_prefix(CA_NAME)
                    .map(str::trim_start)
                    .is_some_and(|id| !id.is_empty() && id.eq_ignore_ascii_case(name))
        };
        if is(self) {
            return Ok(self);
        }
        self.earlier
            .iter_mut()
            .find(|ca| is(ca))
            .ok_or_else(|| PkiError::UnknownAuthority(name.to_string()))
    }

    /// What signs: the key, and a certificate with the same name and key as the stored one.
    /// What is handed out as the CA's certificate is always the stored one.
    fn signer(&self) -> Result<(Certificate, KeyPair), PkiError> {
        let key = KeyPair::from_pem(&self.key_pem.0)?;
        let cert =
            root_params(&self.name, self.not_before_s, self.not_after_s)?.self_signed(&key)?;
        Ok((cert, key))
    }

    fn sign_crl(&mut self) -> Result<String, PkiError> {
        self.crl_number = self.crl_number.saturating_add(1);
        let this_update = OffsetDateTime::now_utc();
        let revoked_certs = self
            .issued
            .values()
            .filter_map(|cert| Some((cert, cert.revoked?)))
            .map(|(cert, revoked)| {
                Ok(RevokedCertParams {
                    serial_number: SerialNumber::from(cert.serial_number),
                    revocation_time: at_seconds(
                        i64::try_from(revoked.at_ms / 1_000).unwrap_or(i64::MAX),
                    )?,
                    reason_code: Some(revoked.reason.into()),
                    invalidity_date: None,
                })
            })
            .collect::<Result<_, PkiError>>()?;
        let (cert, key) = self.signer()?;
        let crl = CertificateRevocationListParams {
            this_update,
            next_update: this_update + Duration::days(CRL_DAYS),
            crl_number: SerialNumber::from(self.crl_number),
            issuing_distribution_point: None,
            revoked_certs,
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&cert, &key)?;
        Ok(crl.pem()?)
    }
}

/// Refuses `folder` when it holds the certificate of another authority than `ours`, which the
/// certificates in it need.
fn refuse_other_authority(
    root: &policy::WorkspaceRoot,
    folder: &Path,
    ours: Option<&str>,
) -> Result<(), PkiError> {
    match root.read_bytes(CA_FILE, MAX_CA_CERT_BYTES) {
        Err(policy::FsConfinementError::Io(why)) if why.kind() == std::io::ErrorKind::NotFound => {
            Ok(())
        }
        Ok(held) if ours.is_some_and(|ours| ours.as_bytes() == held) => Ok(()),
        _ => Err(PkiError::OtherAuthority(folder.join(CA_FILE))),
    }
}

/// A root that signs only end certificates: path length 0 (RFC 5280 §4.2.1.9).
fn root_params(
    name: &str,
    not_before_s: i64,
    not_after_s: i64,
) -> Result<CertificateParams, PkiError> {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.not_before = at_seconds(not_before_s)?;
    params.not_after = at_seconds(not_after_s)?;
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params.distinguished_name.push(DnType::CommonName, name);
    params
        .distinguished_name
        .push(DnType::OrganizationName, "Penta");
    Ok(params)
}

fn at_seconds(seconds: i64) -> Result<OffsetDateTime, PkiError> {
    OffsetDateTime::from_unix_timestamp(seconds).map_err(|_| PkiError::Rcgen(rcgen::Error::Time))
}

fn to_ms(at: OffsetDateTime) -> u64 {
    u64::try_from(at.unix_timestamp_nanos() / 1_000_000).unwrap_or(0)
}

/// The private CA of one workspace.
#[derive(Debug, Clone)]
pub struct PrivatePkiCa {
    state: SealedState,
}

impl PrivatePkiCa {
    #[must_use]
    pub fn new(state: SealedState) -> Self {
        Self { state }
    }

    /// Every certificate issued, by earlier authorities too, newest first.
    ///
    /// # Errors
    /// The stored authority cannot be opened.
    pub fn list(&self) -> Result<Vec<IssuedCertRecord>, PkiError> {
        let authority: Option<Authority> = self.state.read(DOCUMENT)?;
        let mut issued: Vec<_> = authority
            .iter()
            .flat_map(Authority::all)
            .flat_map(|a| a.issued.values().cloned())
            .collect();
        issued.sort_by_key(|cert: &IssuedCertRecord| std::cmp::Reverse(cert.issued_at_ms));
        Ok(issued)
    }

    /// The authorities of this workspace: the current one, then those before it.
    ///
    /// # Errors
    /// The stored authority cannot be opened.
    pub fn authorities(&self) -> Result<Vec<CaInfo>, PkiError> {
        let current: Option<Authority> = self.state.read(DOCUMENT)?;
        let ms = |seconds: i64| u64::try_from(seconds).unwrap_or(0).saturating_mul(1_000);
        Ok(current
            .iter()
            .flat_map(Authority::all)
            .enumerate()
            .map(|(i, ca)| CaInfo {
                name: ca.name.clone(),
                current: i == 0,
                created_at_ms: ms(ca.not_before_s),
                expires_at_ms: ms(ca.not_after_s),
            })
            .collect())
    }

    /// Make a new authority, which issues from now on. Certificates of the one before stay as
    /// they are: they are good wherever it is trusted, until they end or are revoked.
    ///
    /// # Errors
    /// There is none to take the place of, or the new one cannot be stored.
    pub fn replace_authority(&self) -> Result<CaInfo, PkiError> {
        let (old, new) = self
            .state
            .update(DOCUMENT, |stored: &mut Option<Authority>| {
                let mut old = stored.take().ok_or(PkiError::NoAuthority)?;
                let mut new = Authority::create()?;
                let names = (old.name.clone(), new.name.clone());
                let before = std::mem::take(&mut old.earlier);
                new.earlier = std::iter::once(old).chain(before).collect();
                *stored = Some(new);
                Ok::<_, PkiError>(names)
            })?;
        self.state.record(
            "pki",
            "replace_ca",
            &new,
            AuditDecision::Rotated,
            format!("Took the place of '{old}'"),
        );
        self.authorities()?
            .into_iter()
            .find(|ca| ca.name == new)
            .ok_or(PkiError::UnknownAuthority(new))
    }

    /// The certificate of the authority `ca`, for what is to trust it; of the current one when
    /// none is named.
    ///
    /// # Errors
    /// There is no such authority.
    pub fn ca_cert_pem(&self, ca: Option<&str>) -> Result<String, PkiError> {
        let mut current = self
            .state
            .read::<Option<Authority>>(DOCUMENT)?
            .ok_or(PkiError::NoAuthority)?;
        Ok(current.named(ca)?.cert_pem.clone())
    }

    /// [`Self::issue`], with the certificate, its key and the authority's certificate written to
    /// `folder` for their owner only. A certificate that could not be written is revoked. Serials
    /// are random, so one folder can take the certificates of several computers.
    ///
    /// # Errors
    /// As for [`Self::issue`], a file cannot be written, or `folder` is another CA's.
    pub fn issue_to(
        &self,
        folder: &Path,
        common_name: &str,
        sans: &[String],
        template: CertTemplate,
        ttl_hours: u64,
    ) -> Result<(IssuedCertRecord, CertFiles), PkiError> {
        let root = policy::WorkspaceRoot::open(folder)?;
        let ours = match self.ca_cert_pem(None) {
            Ok(pem) => Some(pem),
            Err(PkiError::NoAuthority) => None,
            Err(why) => return Err(why),
        };
        refuse_other_authority(&root, folder, ours.as_deref())?;
        let issued = self.issue(common_name, sans, template, ttl_hours)?;
        self.write_to(&root, folder, issued)
    }

    /// Write what was `issued` to `folder`, or revoke it.
    fn write_to(
        &self,
        root: &policy::WorkspaceRoot,
        folder: &Path,
        issued: IssuedCertBundle,
    ) -> Result<(IssuedCertRecord, CertFiles), PkiError> {
        let serial = &issued.record.serial;
        let (certificate, private_key) = (format!("{serial}.crt"), format!("{serial}.key"));
        let write = || {
            // A new authority may have been made since the folder was looked at.
            refuse_other_authority(root, folder, Some(&issued.ca_cert_pem))?;
            for (name, pem) in [
                (private_key.as_str(), issued.private_key_pem.as_str()),
                (&certificate, &issued.record.cert_pem),
                (CA_FILE, &issued.ca_cert_pem),
            ] {
                root.write_private_atomic(name, pem.as_bytes())?;
            }
            Ok::<_, PkiError>(())
        };
        if let Err(why) = write() {
            self.revoke(serial, RevocationReason::CessationOfOperation)?;
            return Err(why);
        }
        let files = CertFiles {
            certificate: folder.join(certificate),
            private_key: folder.join(private_key),
            authority: folder.join(CA_FILE),
        };
        Ok((issued.record, files))
    }

    /// Issue a certificate for `common_name` and the host names and addresses `sans`, making the
    /// authority first if there is none.
    ///
    /// # Errors
    /// A name or the lifetime cannot be used, or the certificate not stored.
    pub fn issue(
        &self,
        common_name: &str,
        sans: &[String],
        template: CertTemplate,
        ttl_hours: u64,
    ) -> Result<IssuedCertBundle, PkiError> {
        let common_name = common_name.trim();
        if common_name.is_empty() || common_name.chars().any(char::is_control) {
            return Err(PkiError::EmptySubject);
        }
        let sans = subject_names(common_name, sans)?;
        if !(1..=MAX_LEAF_TTL_HOURS).contains(&ttl_hours) {
            return Err(PkiError::InvalidLifetime(ttl_hours));
        }
        let bundle = self
            .state
            .update(DOCUMENT, |stored: &mut Option<Authority>| {
                let authority = match stored {
                    Some(authority) => authority,
                    None => stored.insert(Authority::create()?),
                };
                let now = at_seconds(OffsetDateTime::now_utc().unix_timestamp())?;
                let ca_end = at_seconds(authority.not_after_s)?;
                if now >= ca_end {
                    return Err(PkiError::AuthorityExpired);
                }
                let end =
                    (now + Duration::hours(i64::try_from(ttl_hours).unwrap_or(1))).min(ca_end);
                // Positive, as RFC 5280 wants it.
                let serial_number = rand::random::<u64>() >> 1;
                let mut params = CertificateParams::new(sans.clone())?;
                params.serial_number = Some(SerialNumber::from(serial_number));
                params.is_ca = IsCa::ExplicitNoCa;
                // Names the key that signed it: two authorities differ in that for certain.
                params.use_authority_key_identifier_extension = true;
                params.not_before = now;
                params.not_after = end;
                params
                    .distinguished_name
                    .push(DnType::CommonName, common_name);
                params.key_usages = vec![
                    KeyUsagePurpose::DigitalSignature,
                    KeyUsagePurpose::KeyEncipherment,
                ];
                params.extended_key_usages = match template {
                    CertTemplate::ServerTls => vec![ExtendedKeyUsagePurpose::ServerAuth],
                    CertTemplate::ClientMtls => vec![ExtendedKeyUsagePurpose::ClientAuth],
                    CertTemplate::RemoteRunner => vec![
                        ExtendedKeyUsagePurpose::ClientAuth,
                        ExtendedKeyUsagePurpose::ServerAuth,
                    ],
                };
                let (ca_cert, ca_key) = authority.signer()?;
                let key = KeyPair::generate()?;
                let cert = params.signed_by(&key, &ca_cert, &ca_key)?;
                let record = IssuedCertRecord {
                    serial: format!("PNT-{serial_number:016X}"),
                    authority: authority.name.clone(),
                    serial_number,
                    common_name: common_name.to_string(),
                    sans: sans.clone(),
                    template,
                    issued_at_ms: to_ms(now),
                    expires_at_ms: to_ms(end),
                    revoked: None,
                    cert_pem: cert.pem(),
                };
                authority
                    .issued
                    .insert(record.serial.clone(), record.clone());
                Ok(IssuedCertBundle {
                    record,
                    private_key_pem: Zeroizing::new(key.serialize_pem()),
                    ca_cert_pem: authority.cert_pem.clone(),
                })
            })?;
        self.state.record(
            "pki",
            "issue_cert",
            &bundle.record.serial,
            AuditDecision::Allowed,
            format!("Issued for '{common_name}', {ttl_hours} h"),
        );
        Ok(bundle)
    }

    /// Take a certificate back. One that was before keeps its time and reason.
    ///
    /// # Errors
    /// There is no such certificate, or the change cannot be stored.
    pub fn revoke(
        &self,
        serial: &str,
        reason: RevocationReason,
    ) -> Result<IssuedCertRecord, PkiError> {
        let at_ms = to_ms(OffsetDateTime::now_utc());
        let revoked = self
            .state
            .update(DOCUMENT, |stored: &mut Option<Authority>| {
                let cert = stored
                    .iter_mut()
                    .flat_map(|ca| {
                        std::iter::once(&mut ca.issued)
                            .chain(ca.earlier.iter_mut().map(|ca| &mut ca.issued))
                    })
                    .find_map(|issued| issued.get_mut(serial))
                    .ok_or_else(|| PkiError::CertNotFound(serial.to_string()))?;
                cert.revoked.get_or_insert(Revocation { at_ms, reason });
                Ok::<_, PkiError>(cert.clone())
            })?;
        self.state.record(
            "pki",
            "revoke_cert",
            serial,
            AuditDecision::Revoked,
            format!("Revoked the certificate of '{}'", revoked.common_name),
        );
        Ok(revoked)
    }

    /// A revocation list of now (RFC 5280), in PEM, signed by the authority `ca` and holding its
    /// certificates only; of the current one when none is named.
    ///
    /// # Errors
    /// There is no such authority, or its count of lists cannot be stored.
    pub fn signed_crl(&self, ca: Option<&str>) -> Result<String, PkiError> {
        self.state
            .update(DOCUMENT, |stored: &mut Option<Authority>| {
                stored
                    .as_mut()
                    .ok_or(PkiError::NoAuthority)?
                    .named(ca)?
                    .sign_crl()
            })
    }

    /// The record of a certificate this workspace's authorities issued, if it is good now.
    ///
    /// # Errors
    /// It is another workspace's, revoked or expired.
    pub fn verify(&self, cert_pem: &str) -> Result<IssuedCertRecord, PkiError> {
        let cert = self
            .list()?
            .into_iter()
            .find(|cert| cert.cert_pem.trim() == cert_pem.trim())
            .ok_or(PkiError::UntrustedIssuer)?;
        match cert.state(to_ms(OffsetDateTime::now_utc())) {
            CertState::Revoked => Err(PkiError::CertRevoked(cert.serial)),
            CertState::Expired => Err(PkiError::CertExpired(cert.serial)),
            CertState::Valid | CertState::ExpiresSoon => Ok(cert),
        }
    }
}

/// `sans` without repeats, and the common name too when it is a host name or an address.
fn subject_names(common_name: &str, sans: &[String]) -> Result<Vec<String>, PkiError> {
    let mut names: Vec<String> = Vec::new();
    for san in sans.iter().map(|san| san.trim()) {
        if !is_host_or_address(san) {
            return Err(PkiError::InvalidSan(san.to_string()));
        }
        if !names.iter().any(|name| name == san) {
            names.push(san.to_string());
        }
    }
    if is_host_or_address(common_name) {
        if !names.iter().any(|name| name == common_name) {
            names.push(common_name.to_string());
        }
    } else if names.is_empty() {
        return Err(PkiError::InvalidSan(common_name.to_string()));
    }
    Ok(names)
}

fn is_host_or_address(name: &str) -> bool {
    if name.parse::<IpAddr>().is_ok() {
        return true;
    }
    let host = name.strip_prefix("*.").unwrap_or(name);
    name.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::ProtectionAuditLog;
    use crate::vault::SecretVault;
    use x509_parser::pem::parse_x509_pem;
    use x509_parser::prelude::{CertificateRevocationList, FromDer};

    /// The CA as another process opens it each time.
    fn ca(key: u8, store: &domain::WorkspaceStore) -> PrivatePkiCa {
        let vault = SecretVault::from_master_key([key; 32]);
        PrivatePkiCa::new(SealedState::open(&vault, store, ProtectionAuditLog::new()))
    }

    #[test]
    fn a_reopened_ca_signs_what_its_first_certificate_verifies_and_lists_the_revoked_serial()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = domain::WorkspaceStore::open_in_memory()?;
        let none = ca(1, &store).signed_crl(None);
        assert!(matches!(none, Err(PkiError::NoAuthority)));
        let first = ca(1, &store).issue("one.lab", &[], CertTemplate::ServerTls, 24)?;
        let second = ca(1, &store).issue(
            "Runner #2",
            &["127.0.0.1".to_string()],
            CertTemplate::RemoteRunner,
            24,
        )?;
        assert_eq!(first.ca_cert_pem, second.ca_cert_pem);

        let (_, ca_pem) = parse_x509_pem(second.ca_cert_pem.as_bytes())?;
        let root = ca_pem.parse_x509()?;
        let limits = root.basic_constraints()?.ok_or("no constraints")?;
        assert_eq!(
            (limits.value.ca, limits.value.path_len_constraint),
            (true, Some(0))
        );
        let (_, leaf_pem) = parse_x509_pem(second.record.cert_pem.as_bytes())?;
        let leaf = leaf_pem.parse_x509()?;
        leaf.verify_signature(Some(root.public_key()))?;
        assert_eq!(leaf.issuer(), root.subject());

        ca(1, &store).revoke(&second.record.serial, RevocationReason::Superseded)?;
        let crl = ca(1, &store).signed_crl(None)?;
        let (_, crl_pem) = parse_x509_pem(crl.as_bytes())?;
        let (_, list) = CertificateRevocationList::from_der(&crl_pem.contents)?;
        list.verify_signature(root.public_key())?;
        let revoked: Vec<_> = list
            .iter_revoked_certificates()
            .map(|entry| entry.raw_serial().to_vec())
            .collect();
        assert_eq!(revoked, [leaf.raw_serial().to_vec()]);
        Ok(())
    }

    #[test]
    fn a_new_ca_is_told_apart_from_the_old_one_which_still_lists_what_it_revoked()
    -> Result<(), Box<dyn std::error::Error>> {
        use x509_parser::extensions::ParsedExtension;
        let store = domain::WorkspaceStore::open_in_memory()?;
        let issue = || ca(1, &store).issue("one.lab", &[], CertTemplate::ServerTls, 24);
        assert!(matches!(
            ca(1, &store).replace_authority(),
            Err(PkiError::NoAuthority)
        ));
        // One that was made before authorities had names of their own.
        let mut first = Authority::create()?;
        let key = KeyPair::from_pem(&first.key_pem.0)?;
        first.cert_pem = root_params(CA_NAME, first.not_before_s, first.not_after_s)?
            .self_signed(&key)?
            .pem();
        let mut first = serde_json::to_value(first)?;
        let fields = first.as_object_mut().ok_or("no object")?;
        fields.remove("name").ok_or("no name")?;
        fields.remove("earlier").ok_or("no earlier ones")?;
        ca(1, &store)
            .state
            .update(DOCUMENT, |stored: &mut Option<serde_json::Value>| {
                *stored = Some(first.clone());
                Ok::<_, PkiError>(())
            })?;
        let old = issue()?;
        let new_ca = ca(1, &store).replace_authority()?;
        let new = issue()?;

        let (_, old_ca_pem) = parse_x509_pem(old.ca_cert_pem.as_bytes())?;
        let (_, new_ca_pem) = parse_x509_pem(new.ca_cert_pem.as_bytes())?;
        let (old_root, new_root) = (old_ca_pem.parse_x509()?, new_ca_pem.parse_x509()?);
        assert_ne!(old_root.subject(), new_root.subject());
        for (issued, root, other) in [(&old, &old_root, &new_root), (&new, &new_root, &old_root)] {
            let (_, pem) = parse_x509_pem(issued.record.cert_pem.as_bytes())?;
            let leaf = pem.parse_x509()?;
            assert_eq!(leaf.issuer(), root.subject());
            leaf.verify_signature(Some(root.public_key()))?;
            assert!(leaf.verify_signature(Some(other.public_key())).is_err());
            let named = leaf
                .extensions()
                .iter()
                .find_map(|e| match e.parsed_extension() {
                    ParsedExtension::AuthorityKeyIdentifier(id) => {
                        id.key_identifier.as_ref().map(|id| id.0)
                    }
                    _ => None,
                });
            let own = root
                .extensions()
                .iter()
                .find_map(|e| match e.parsed_extension() {
                    ParsedExtension::SubjectKeyIdentifier(id) => Some(id.0),
                    _ => None,
                });
            assert!(
                named.is_some() && named == own,
                "the key that signed is named"
            );
            ca(1, &store).verify(&issued.record.cert_pem)?;
        }

        // Only the old one lists what it revoked, and it signs that list itself.
        ca(1, &store).revoke(&old.record.serial, RevocationReason::KeyCompromise)?;
        let listed = |name: &str, root: &x509_parser::certificate::X509Certificate<'_>| {
            let pem = ca(1, &store).signed_crl(Some(name))?;
            let (_, pem) = parse_x509_pem(pem.as_bytes())?;
            let (_, list) = CertificateRevocationList::from_der(&pem.contents)?;
            list.verify_signature(root.public_key())?;
            Ok::<_, Box<dyn std::error::Error>>(list.iter_revoked_certificates().count())
        };
        assert_eq!(listed(CA_NAME, &old_root)?, 1);
        assert_eq!(listed(&new_ca.name, &new_root)?, 0);
        assert!(ca(1, &store).signed_crl(Some("other")).is_err());
        assert_eq!(ca(1, &store).list()?.len(), 2);
        Ok(())
    }

    #[test]
    fn a_ca_of_a_later_penta_is_not_written_over() -> Result<(), Box<dyn std::error::Error>> {
        let store = domain::WorkspaceStore::open_in_memory()?;
        let ca = ca(1, &store);
        let issue = || ca.issue("one.lab", &[], CertTemplate::ServerTls, 24);
        let serial = issue()?.record.serial;
        ca.revoke(&serial, RevocationReason::Superseded)?;
        ca.replace_authority()?;
        let old = format!("/earlier/0/issued/{serial}");
        crate::sealed::assert_a_later_field_is_kept(
            &ca.state,
            DOCUMENT,
            &["", "/earlier/0", &old, &format!("{old}/revoked")],
            || issue().map(drop).map_err(|e| e.to_string()),
        )
    }

    #[test]
    fn a_certificate_is_good_only_from_this_ca_and_until_it_is_revoked()
    -> Result<(), Box<dyn std::error::Error>> {
        let (here, there) = (
            domain::WorkspaceStore::open_in_memory()?,
            domain::WorkspaceStore::open_in_memory()?,
        );
        let ours = ca(1, &here).issue("api.lab", &[], CertTemplate::ServerTls, 24)?;
        let theirs = ca(1, &there).issue("api.lab", &[], CertTemplate::ServerTls, 24)?;
        ca(1, &here).verify(&ours.record.cert_pem)?;
        // Files of two CAs do not end up in one folder, where one would replace the other's.
        let folder = tempfile::tempdir()?;
        let to_folder = |store| {
            ca(1, store).issue_to(folder.path(), "db.lab", &[], CertTemplate::ServerTls, 24)
        };
        to_folder(&here)?;
        to_folder(&here)?;
        assert!(matches!(
            to_folder(&there),
            Err(PkiError::OtherAuthority(_))
        ));
        // Nor when a new CA is made between the look at the folder and the issue.
        let files = || -> std::io::Result<Vec<_>> {
            let mut files = Vec::new();
            for entry in std::fs::read_dir(folder.path())? {
                let path = entry?.path();
                files.push((std::fs::read(&path)?, path));
            }
            files.sort();
            Ok(files)
        };
        let before = files()?;
        ca(1, &here).replace_authority()?;
        let late = ca(1, &here).issue("db.lab", &[], CertTemplate::ServerTls, 24)?;
        let cert_pem = late.record.cert_pem.clone();
        let root = policy::WorkspaceRoot::open(folder.path())?;
        assert!(matches!(
            ca(1, &here).write_to(&root, folder.path(), late),
            Err(PkiError::OtherAuthority(_))
        ));
        assert_eq!(files()?, before);
        assert!(matches!(
            ca(1, &here).verify(&cert_pem),
            Err(PkiError::CertRevoked(_))
        ));
        assert!(matches!(
            ca(1, &here).verify(&theirs.record.cert_pem),
            Err(PkiError::UntrustedIssuer)
        ));
        assert_eq!(
            ours.record.state(ours.record.expires_at_ms),
            CertState::Expired
        );

        let revoke = |reason| ca(1, &here).revoke(&ours.record.serial, reason);
        let first = revoke(RevocationReason::KeyCompromise)?;
        assert_eq!(revoke(RevocationReason::Superseded)?.revoked, first.revoked);
        assert!(matches!(
            ca(1, &here).verify(&ours.record.cert_pem),
            Err(PkiError::CertRevoked(_))
        ));

        let bad = ca(1, &here).issue(
            "ok.lab",
            &["bad name".to_string()],
            CertTemplate::ServerTls,
            24,
        );
        assert!(matches!(bad, Err(PkiError::InvalidSan(_))));
        Ok(())
    }
}
