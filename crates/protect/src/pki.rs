//! Local Private Certificate Authority & X.509 PKI Lifecycle Manager (Infisical PKI parity).
//!
//! Pure-Rust (`rcgen`) Private CA supporting:
//! - Path-length constrained (`BasicConstraints::Constrained(0)`) internal Root CA
//! - Typed certificate templates (`ServerTls`, `ClientMtls`, `RemoteRunner`) with EKU enforcement
//! - Deterministic ASN.1 serial issuance, expiration alerting, and signed RFC 5280 PEM CRLs

use std::collections::BTreeMap;
use std::net::IpAddr;

use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, RevocationReason,
    RevokedCertParams, SerialNumber,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

use crate::audit::{AuditDecision, ProtectionAuditLog};

/// Explicit Root CA validity lifetime (5 years).
pub const ROOT_CA_LIFETIME_DAYS: i64 = 365 * 5;
/// Maximum permitted leaf certificate TTL (365 days / 8,760 hours).
pub const MAX_LEAF_TTL_HOURS: u64 = 8_760;

#[derive(Debug, Error)]
pub enum PkiError {
    #[error("PKI certificate generation error: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("certificate serial '{0}' not found")]
    CertNotFound(String),
    #[error("subject common name must not be empty")]
    EmptySubject,
    #[error("invalid Subject Alternative Name '{0}'")]
    InvalidSan(String),
    #[error("certificate PEM is invalid or not issued by this Private CA")]
    UntrustedIssuer,
    #[error("certificate serial '{0}' has been revoked")]
    CertRevoked(String),
    #[error("certificate serial '{0}' is expired")]
    CertExpired(String),
    #[error("certificate serial '{0}' is not yet valid")]
    CertNotYetValid(String),
}

fn offset_dt_to_ms(dt: OffsetDateTime) -> u64 {
    u64::try_from(dt.unix_timestamp_nanos() / 1_000_000).unwrap_or(0)
}

fn is_valid_san_candidate(candidate: &str) -> bool {
    if candidate.is_empty()
        || candidate.len() > 253
        || candidate
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    if candidate.parse::<IpAddr>().is_ok() {
        return true;
    }
    // RFC 1035 / wildcard DNS name check
    let host = candidate.strip_prefix("*.").unwrap_or(candidate);
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertTemplate {
    ServerTls,
    ClientMtls,
    RemoteRunner,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedCertRecord {
    pub serial: String,
    pub serial_number: u64,
    pub common_name: String,
    pub sans: Vec<String>,
    pub template: CertTemplate,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub revoked: bool,
    pub revoked_at_ms: Option<u64>,
    pub fingerprint_blake3: String,
    pub cert_pem: String,
}

/// Bundle returned once at issuance (private key wrapped in `Zeroizing<String>`).
pub struct IssuedCertBundle {
    pub record: IssuedCertRecord,
    pub private_key_pem: Zeroizing<String>,
    pub ca_cert_pem: String,
}

impl std::fmt::Debug for IssuedCertBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedCertBundle")
            .field("serial", &self.record.serial)
            .field("common_name", &self.record.common_name)
            .field("template", &self.record.template)
            .finish_non_exhaustive()
    }
}

/// Pure-Rust Internal Private CA & X.509 lifecycle registry.
pub struct PrivatePkiCa {
    ca_name: String,
    ca_key: KeyPair,
    ca_cert: rcgen::Certificate,
    ca_cert_pem: String,
    ca_not_before: OffsetDateTime,
    ca_not_after: OffsetDateTime,
    next_serial: u64,
    crl_number: u64,
    latest_crl_pem: Option<String>,
    revoked_times: BTreeMap<String, OffsetDateTime>,
    revoked_reasons: BTreeMap<String, RevocationReason>,
    issued: BTreeMap<String, IssuedCertRecord>,
    audit: ProtectionAuditLog,
}

impl std::fmt::Debug for PrivatePkiCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivatePkiCa")
            .field("ca_name", &self.ca_name)
            .field("issued_count", &self.issued.len())
            .field("crl_number", &self.crl_number)
            .finish_non_exhaustive()
    }
}

impl PrivatePkiCa {
    /// Initialize a fresh self-signed internal Root CA constrained to `pathLenConstraint = 0`
    /// (RFC 5280 §4.2.1.9 — leaf issuance only; prevents subordinate CA signing) with an explicit
    /// 5-year validity window.
    pub fn initialize(ca_name: &str) -> Result<Self, PkiError> {
        let trimmed_name = ca_name.trim();
        if trimmed_name.is_empty() || trimmed_name.chars().any(char::is_control) {
            return Err(PkiError::EmptySubject);
        }
        let now = OffsetDateTime::now_utc();
        let not_after = now + Duration::days(ROOT_CA_LIFETIME_DAYS);

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.not_before = now;
        params.not_after = not_after;
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params
            .distinguished_name
            .push(DnType::CommonName, trimmed_name.to_string());
        params
            .distinguished_name
            .push(DnType::OrganizationName, "Penta Local PKI".to_string());

        let ca_key = KeyPair::generate()?;
        let ca_cert = params.self_signed(&ca_key)?;
        let ca_cert_pem = ca_cert.pem();

        let audit = ProtectionAuditLog::new();
        audit.record(
            "pki",
            "init_root_ca",
            trimmed_name,
            AuditDecision::Allowed,
            format!(
                "Initialized path-constrained (pathLen=0) internal Private Root CA ({ROOT_CA_LIFETIME_DAYS}d lifetime)"
            ),
        );

        Ok(Self {
            ca_name: trimmed_name.to_string(),
            ca_key,
            ca_cert,
            ca_cert_pem,
            ca_not_before: now,
            ca_not_after: not_after,
            next_serial: 1,
            crl_number: 0,
            latest_crl_pem: None,
            revoked_times: BTreeMap::new(),
            revoked_reasons: BTreeMap::new(),
            issued: BTreeMap::new(),
            audit,
        })
    }

    #[must_use]
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    #[must_use]
    pub fn latest_crl_pem(&self) -> Option<&str> {
        self.latest_crl_pem.as_deref()
    }

    #[must_use]
    pub const fn crl_number(&self) -> u64 {
        self.crl_number
    }

    #[must_use]
    pub fn audit_log(&self) -> &ProtectionAuditLog {
        &self.audit
    }

    /// Issue a signed leaf X.509 certificate under the Private CA using a named template & bounded TTL.
    pub fn issue_cert(
        &mut self,
        common_name: &str,
        sans: Vec<String>,
        template: CertTemplate,
        ttl_hours: u64,
    ) -> Result<IssuedCertBundle, PkiError> {
        let cn = common_name.trim();
        if cn.is_empty() || cn.chars().any(char::is_control) {
            return Err(PkiError::EmptySubject);
        }

        let mut subject_alt_names = Vec::new();
        for raw_san in sans {
            let trimmed = raw_san.trim();
            if !is_valid_san_candidate(trimmed) {
                return Err(PkiError::InvalidSan(raw_san));
            }
            if !subject_alt_names.iter().any(|s| s == trimmed) {
                subject_alt_names.push(trimmed.to_string());
            }
        }
        if !subject_alt_names.iter().any(|s| s == cn) {
            if is_valid_san_candidate(cn) {
                subject_alt_names.push(cn.to_string());
            } else if subject_alt_names.is_empty() {
                return Err(PkiError::InvalidSan(cn.to_string()));
            }
        }

        let serial_number = self.next_serial;
        let serial = format!("PNT-{serial_number:08X}");

        let mut params = CertificateParams::new(subject_alt_names.clone())?;
        params.serial_number = Some(SerialNumber::from(serial_number));
        params.is_ca = IsCa::ExplicitNoCa;
        params
            .distinguished_name
            .push(DnType::CommonName, cn.to_string());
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

        let now = OffsetDateTime::now_utc();
        let clamped_hours = ttl_hours.clamp(1, MAX_LEAF_TTL_HOURS);
        let requested_not_after = now + Duration::hours(i64::try_from(clamped_hours).unwrap_or(24));
        let effective_not_after = requested_not_after.min(self.ca_not_after);
        params.not_before = now;
        params.not_after = effective_not_after;

        let leaf_key = KeyPair::generate()?;
        let leaf_cert = params.signed_by(&leaf_key, &self.ca_cert, &self.ca_key)?;
        let cert_pem = leaf_cert.pem();
        let private_key_pem = Zeroizing::new(leaf_key.serialize_pem());

        self.next_serial = self.next_serial.saturating_add(1);
        let issued_at_ms = offset_dt_to_ms(now);
        let expires_at_ms = offset_dt_to_ms(effective_not_after);
        let fingerprint_blake3 = blake3::hash(cert_pem.as_bytes()).to_hex().to_string();

        let record = IssuedCertRecord {
            serial: serial.clone(),
            serial_number,
            common_name: cn.to_string(),
            sans: subject_alt_names,
            template,
            issued_at_ms,
            expires_at_ms,
            revoked: false,
            revoked_at_ms: None,
            fingerprint_blake3,
            cert_pem,
        };
        self.issued.insert(serial.clone(), record.clone());
        self.audit.record(
            "pki",
            "issue_cert",
            &serial,
            AuditDecision::Allowed,
            format!("Issued {template:?} cert for '{cn}' (ttl={clamped_hours}h)"),
        );

        Ok(IssuedCertBundle {
            record,
            private_key_pem,
            ca_cert_pem: self.ca_cert_pem.clone(),
        })
    }

    /// Revoke an issued certificate by serial number (default reason `KeyCompromise`) and re-sign
    /// an RFC 5280 PEM CRL. Idempotent: revoking an already-revoked serial returns its existing
    /// record without bumping `crl_number` or altering `revoked_at_ms`.
    pub fn revoke_cert(&mut self, serial: &str) -> Result<IssuedCertRecord, PkiError> {
        self.revoke_cert_with_reason(serial, RevocationReason::KeyCompromise)
    }

    /// Revoke an issued certificate with an explicit RFC 5280 `RevocationReason`.
    /// Idempotent on already-revoked serials.
    pub fn revoke_cert_with_reason(
        &mut self,
        serial: &str,
        reason: RevocationReason,
    ) -> Result<IssuedCertRecord, PkiError> {
        let rev_dt = OffsetDateTime::now_utc();
        let rev_ts_ms = offset_dt_to_ms(rev_dt);
        let (record_clone, cn) = {
            let rec = self
                .issued
                .get_mut(serial)
                .ok_or_else(|| PkiError::CertNotFound(serial.to_string()))?;
            if rec.revoked {
                return Ok(rec.clone());
            }
            rec.revoked = true;
            rec.revoked_at_ms = Some(rev_ts_ms);
            (rec.clone(), rec.common_name.clone())
        };
        self.revoked_times.insert(serial.to_string(), rev_dt);
        self.revoked_reasons.insert(serial.to_string(), reason);
        let crl_pem = self.generate_signed_crl_pem()?;
        self.latest_crl_pem = Some(crl_pem);

        self.audit.record(
            "pki",
            "revoke_cert",
            serial,
            AuditDecision::Revoked,
            format!(
                "Revoked certificate for '{cn}' ({reason:?}) and published signed RFC 5280 CRL #{}",
                self.crl_number
            ),
        );
        Ok(record_clone)
    }

    /// Generate and sign a fresh RFC 5280 X.509 v2 Certificate Revocation List (`-----BEGIN X509 CRL-----`).
    pub fn generate_signed_crl_pem(&mut self) -> Result<String, PkiError> {
        self.crl_number = self.crl_number.saturating_add(1);
        let this_update = OffsetDateTime::now_utc();
        let next_update = this_update + Duration::days(7);

        let revoked_certs: Vec<RevokedCertParams> = self
            .issued
            .values()
            .filter(|c| c.revoked)
            .map(|c| {
                let revocation_time = self
                    .revoked_times
                    .get(&c.serial)
                    .copied()
                    .unwrap_or(this_update);
                let reason_code = self
                    .revoked_reasons
                    .get(&c.serial)
                    .copied()
                    .unwrap_or(RevocationReason::KeyCompromise);
                RevokedCertParams {
                    serial_number: SerialNumber::from(c.serial_number),
                    revocation_time,
                    reason_code: Some(reason_code),
                    invalidity_date: None,
                }
            })
            .collect();

        let crl = CertificateRevocationListParams {
            this_update,
            next_update,
            crl_number: SerialNumber::from(self.crl_number),
            issuing_distribution_point: None,
            revoked_certs,
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&self.ca_cert, &self.ca_key)?;

        let pem = crl.pem()?;
        self.latest_crl_pem = Some(pem.clone());
        Ok(pem)
    }

    /// Return whether `serial` has been revoked by this Private CA.
    #[must_use]
    pub fn is_revoked(&self, serial: &str) -> bool {
        self.issued.get(serial).is_some_and(|c| c.revoked)
    }

    /// Verify a leaf certificate PEM against this Private CA:
    /// checks issuer match, non-revocation status, and active validity window (now).
    pub fn verify_leaf_cert(&self, cert_pem: &str) -> Result<&IssuedCertRecord, PkiError> {
        let now_ts_ms = offset_dt_to_ms(OffsetDateTime::now_utc());
        self.verify_leaf_cert_at(cert_pem, now_ts_ms)
    }

    /// Verify a leaf certificate PEM against this Private CA at an explicit UTC timestamp (ms).
    pub fn verify_leaf_cert_at(
        &self,
        cert_pem: &str,
        at_ms: u64,
    ) -> Result<&IssuedCertRecord, PkiError> {
        if !cert_pem.contains("-----BEGIN CERTIFICATE-----")
            || !cert_pem.contains("-----END CERTIFICATE-----")
        {
            return Err(PkiError::UntrustedIssuer);
        }
        let fingerprint = blake3::hash(cert_pem.as_bytes()).to_hex().to_string();
        let rec = self
            .issued
            .values()
            .find(|c| c.fingerprint_blake3 == fingerprint && c.cert_pem == cert_pem)
            .ok_or(PkiError::UntrustedIssuer)?;
        if rec.revoked {
            return Err(PkiError::CertRevoked(rec.serial.clone()));
        }
        let ca_nb = offset_dt_to_ms(self.ca_not_before);
        let ca_na = offset_dt_to_ms(self.ca_not_after);
        if at_ms < ca_nb || at_ms < rec.issued_at_ms {
            return Err(PkiError::CertNotYetValid(rec.serial.clone()));
        }
        if at_ms > ca_na || at_ms > rec.expires_at_ms {
            return Err(PkiError::CertExpired(rec.serial.clone()));
        }
        Ok(rec)
    }

    /// Return all revoked serial numbers (internal CRL view).
    #[must_use]
    pub fn list_revoked_serials(&self) -> Vec<String> {
        self.issued
            .values()
            .filter(|c| c.revoked)
            .map(|c| c.serial.clone())
            .collect()
    }

    /// Identify active (non-revoked, not yet expired) certificates expiring within `within_hours`.
    #[must_use]
    pub fn expiring_within_hours(&self, within_hours: u64) -> Vec<IssuedCertRecord> {
        let now = offset_dt_to_ms(OffsetDateTime::now_utc());
        let cutoff = now.saturating_add(within_hours.saturating_mul(3_600_000));
        self.issued
            .values()
            .filter(|c| !c.revoked && c.expires_at_ms > now && c.expires_at_ms <= cutoff)
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::pem::parse_x509_pem;
    use x509_parser::prelude::{CertificateRevocationList, FromDer};

    #[test]
    fn private_ca_is_path_constrained_and_emits_signed_rfc5280_crl()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut ca = PrivatePkiCa::initialize("Penta Engagement Root CA")?;
        assert!(ca.ca_cert_pem().contains("BEGIN CERTIFICATE"));

        // Verify RFC 5280 BasicConstraints: CA=true, pathLenConstraint=0 and explicit 5y lifetime
        let (_, pem_ca) = parse_x509_pem(ca.ca_cert_pem().as_bytes())?;
        let parsed_ca = pem_ca.parse_x509()?;
        let bc = parsed_ca
            .basic_constraints()?
            .ok_or("missing BasicConstraints extension")?;
        assert!(bc.value.ca);
        assert_eq!(bc.value.path_len_constraint, Some(0));
        let validity = parsed_ca.validity();
        let lifetime_secs = validity.not_after.timestamp() - validity.not_before.timestamp();
        assert_eq!(lifetime_secs, ROOT_CA_LIFETIME_DAYS * 86_400);

        let issued = ca.issue_cert(
            "runner-01.lab.local",
            vec!["127.0.0.1".to_string()],
            CertTemplate::ClientMtls,
            24,
        )?;
        assert!(issued.record.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(issued.private_key_pem.contains("BEGIN PRIVATE KEY"));
        assert_eq!(ca.expiring_within_hours(48).len(), 1);
        assert!(ca.list_revoked_serials().is_empty());
        assert!(!ca.is_revoked(&issued.record.serial));
        assert!(ca.verify_leaf_cert(&issued.record.cert_pem).is_ok());

        ca.revoke_cert(&issued.record.serial)?;
        assert!(ca.is_revoked(&issued.record.serial));
        assert_eq!(
            ca.list_revoked_serials(),
            vec![issued.record.serial.clone()]
        );
        assert_eq!(ca.crl_number(), 1);

        let crl_pem = ca.latest_crl_pem().ok_or("missing signed CRL PEM")?;
        assert!(crl_pem.contains("BEGIN X509 CRL"));
        assert!(crl_pem.contains("END X509 CRL"));

        // Parse DER CRL with x509-parser and confirm revoked serial matches issued leaf cert
        let (_, pem_crl) = parse_x509_pem(crl_pem.as_bytes())?;
        let (_, parsed_crl) = CertificateRevocationList::from_der(&pem_crl.contents)?;
        let revoked_serials: Vec<Vec<u8>> = parsed_crl
            .iter_revoked_certificates()
            .map(|entry| entry.raw_serial().to_vec())
            .collect();
        assert_eq!(revoked_serials.len(), 1);
        assert_eq!(revoked_serials[0], vec![1_u8]);

        assert!(ca.audit_log().verify_chain());
        Ok(())
    }

    #[test]
    fn pki_caps_leaf_ttl_idempotent_revocation_expiry_filter_and_verification()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut ca = PrivatePkiCa::initialize("Penta Primary CA")?;
        let mut other_ca = PrivatePkiCa::initialize("Untrusted Rogue CA")?;

        // Excessive leaf TTL is capped at 365 days (8,760h) and cert timestamps match record
        let issued = ca.issue_cert(
            "api.lab.local",
            vec!["api.lab.local".to_string(), "127.0.0.1".to_string()],
            CertTemplate::ServerTls,
            1_000_000,
        )?;
        assert_eq!(
            issued.record.expires_at_ms - issued.record.issued_at_ms,
            MAX_LEAF_TTL_HOURS * 3_600_000
        );
        assert_eq!(issued.record.sans.len(), 2);

        // Descriptive CN with valid explicit SANs succeeds without injecting spaces as a SAN
        let descriptive = ca.issue_cert(
            "Penta Remote Runner #1",
            vec!["runner.lab.local".to_string()],
            CertTemplate::RemoteRunner,
            12,
        )?;
        assert_eq!(descriptive.record.common_name, "Penta Remote Runner #1");
        assert_eq!(descriptive.record.sans, vec!["runner.lab.local"]);

        // Invalid SAN is rejected
        assert!(matches!(
            ca.issue_cert(
                "valid.local",
                vec!["bad san with space".to_string()],
                CertTemplate::ServerTls,
                24
            ),
            Err(PkiError::InvalidSan(_))
        ));

        // Verification enforces issuer match, validity window, and non-revocation
        let rogue_leaf =
            other_ca.issue_cert("api.lab.local", vec![], CertTemplate::ServerTls, 24)?;
        assert!(matches!(
            ca.verify_leaf_cert(&rogue_leaf.record.cert_pem),
            Err(PkiError::UntrustedIssuer)
        ));
        assert!(matches!(
            ca.verify_leaf_cert_at(
                &issued.record.cert_pem,
                issued.record.issued_at_ms.saturating_sub(1)
            ),
            Err(PkiError::CertNotYetValid(_))
        ));
        assert!(matches!(
            ca.verify_leaf_cert_at(
                &issued.record.cert_pem,
                issued.record.expires_at_ms.saturating_add(1)
            ),
            Err(PkiError::CertExpired(_))
        ));

        // Idempotent revocation preserves crl_number and original revoked_at_ms
        let first_rev = ca
            .revoke_cert_with_reason(&issued.record.serial, RevocationReason::AffiliationChanged)?;
        assert_eq!(ca.crl_number(), 1);
        let second_rev = ca.revoke_cert(&issued.record.serial)?;
        assert_eq!(ca.crl_number(), 1);
        assert_eq!(first_rev.revoked_at_ms, second_rev.revoked_at_ms);
        assert!(matches!(
            ca.verify_leaf_cert(&issued.record.cert_pem),
            Err(PkiError::CertRevoked(_))
        ));

        // Already-expired certificates must NOT be reported by expiring_within_hours
        if let Some(rec) = ca.issued.get_mut(&descriptive.record.serial) {
            rec.expires_at_ms = 1_000;
        }
        assert!(ca.expiring_within_hours(24).is_empty());
        assert!(ca.expiring_within_hours(u64::MAX).is_empty());
        Ok(())
    }
}
