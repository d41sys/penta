//! A private certificate authority for one workspace: certificates for test servers, mTLS clients
//! and remote runners, and the signed list (CRL) of those taken back.
//!
//! The authority is made with its first certificate and kept sealed. A certificate's own private
//! key is handed out once, at issue, and never kept.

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
const CA_NAME: &str = "Penta Private CA";
/// How long the authority is valid: 5 years.
pub const ROOT_CA_LIFETIME_DAYS: i64 = 365 * 5;
/// The longest a certificate may be valid for, in hours: 365 days.
pub const MAX_LEAF_TTL_HOURS: u64 = 8_760;
/// How long a revocation list says it is current for.
const CRL_DAYS: i64 = 7;
/// A certificate with less time than this left expires soon.
const SOON_MS: u64 = 30 * 24 * 3_600_000;
const MAX_CA_CERT_BYTES: u64 = 64 * 1024;

#[derive(Debug, Error)]
pub enum PkiError {
    #[error("the certificate could not be made: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("there is no private CA in this workspace yet: issue a certificate first")]
    NoAuthority,
    #[error("the private CA has expired")]
    AuthorityExpired,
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
pub struct IssuedCertRecord {
    pub serial: String,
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

/// The private key of the authority, in PEM.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct AuthorityKey(String);

#[derive(Serialize, Deserialize)]
struct Authority {
    key_pem: AuthorityKey,
    cert_pem: String,
    not_before_s: i64,
    not_after_s: i64,
    crl_number: u64,
    issued: BTreeMap<String, IssuedCertRecord>,
}

impl Authority {
    fn create() -> Result<Self, PkiError> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let end = now + ROOT_CA_LIFETIME_DAYS * 86_400;
        let key = KeyPair::generate()?;
        let cert = root_params(now, end)?.self_signed(&key)?;
        Ok(Self {
            key_pem: AuthorityKey(key.serialize_pem()),
            cert_pem: cert.pem(),
            not_before_s: now,
            not_after_s: end,
            crl_number: 0,
            issued: BTreeMap::new(),
        })
    }

    /// What signs: the key, and a certificate with the same name and key as the stored one.
    /// What is handed out as the CA's certificate is always the stored one.
    fn signer(&self) -> Result<(Certificate, KeyPair), PkiError> {
        let key = KeyPair::from_pem(&self.key_pem.0)?;
        let cert = root_params(self.not_before_s, self.not_after_s)?.self_signed(&key)?;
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

/// A root that signs only end certificates: path length 0 (RFC 5280 §4.2.1.9).
fn root_params(not_before_s: i64, not_after_s: i64) -> Result<CertificateParams, PkiError> {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.not_before = at_seconds(not_before_s)?;
    params.not_after = at_seconds(not_after_s)?;
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params.distinguished_name.push(DnType::CommonName, CA_NAME);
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

    /// Every certificate issued, newest first.
    ///
    /// # Errors
    /// The stored authority cannot be opened.
    pub fn list(&self) -> Result<Vec<IssuedCertRecord>, PkiError> {
        let authority: Option<Authority> = self.state.read(DOCUMENT)?;
        let mut issued: Vec<_> = authority
            .map(|a| a.issued.into_values().collect())
            .unwrap_or_default();
        issued.sort_by_key(|cert: &IssuedCertRecord| std::cmp::Reverse(cert.issued_at_ms));
        Ok(issued)
    }

    /// The authority's certificate, for what is to trust it.
    ///
    /// # Errors
    /// There is none yet.
    pub fn ca_cert_pem(&self) -> Result<String, PkiError> {
        self.state
            .read::<Option<Authority>>(DOCUMENT)?
            .map(|authority| authority.cert_pem)
            .ok_or(PkiError::NoAuthority)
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
        let authority = "penta-ca.crt";
        match root.read_bytes(authority, MAX_CA_CERT_BYTES) {
            Err(policy::FsConfinementError::Io(why))
                if why.kind() == std::io::ErrorKind::NotFound => {}
            Ok(held) if self.ca_cert_pem().is_ok_and(|ours| ours.as_bytes() == held) => {}
            _ => return Err(PkiError::OtherAuthority(folder.join(authority))),
        }
        let issued = self.issue(common_name, sans, template, ttl_hours)?;
        let serial = &issued.record.serial;
        let (certificate, private_key) = (format!("{serial}.crt"), format!("{serial}.key"));
        let written = [
            (private_key.as_str(), issued.private_key_pem.as_str()),
            (&certificate, &issued.record.cert_pem),
            (authority, &issued.ca_cert_pem),
        ]
        .into_iter()
        .try_for_each(|(name, pem)| root.write_private_atomic(name, pem.as_bytes()));
        if let Err(why) = written {
            self.revoke(serial, RevocationReason::CessationOfOperation)?;
            return Err(why.into());
        }
        let files = CertFiles {
            certificate: folder.join(certificate),
            private_key: folder.join(private_key),
            authority: folder.join(authority),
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
                    .as_mut()
                    .and_then(|authority| authority.issued.get_mut(serial))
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

    /// A revocation list of now (RFC 5280), signed by the authority, in PEM.
    ///
    /// # Errors
    /// There is no authority yet, or its count of lists cannot be stored.
    pub fn signed_crl(&self) -> Result<String, PkiError> {
        self.state
            .update(DOCUMENT, |stored: &mut Option<Authority>| {
                stored.as_mut().ok_or(PkiError::NoAuthority)?.sign_crl()
            })
    }

    /// The record of a certificate this authority issued, if it is good now.
    ///
    /// # Errors
    /// It is another authority's, revoked or expired.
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
        let none = ca(1, &store).signed_crl();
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
        let crl = ca(1, &store).signed_crl()?;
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
