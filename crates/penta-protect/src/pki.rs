//! Local Private Certificate Authority & X.509 PKI Lifecycle Manager (Infisical PKI parity).
//!
//! Pure-Rust (`rcgen`) Private CA supporting:
//! - Path-length constrained (`BasicConstraints::Constrained(0)`) internal Root CA
//! - Typed certificate templates (`ServerTls`, `ClientMtls`, `RemoteRunner`) with EKU enforcement
//! - Deterministic ASN.1 serial issuance, expiration alerting, and signed RFC 5280 PEM CRLs

use std::collections::BTreeMap;

use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, RevocationReason,
    RevokedCertParams, SerialNumber,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

use crate::audit::{AuditDecision, ProtectionAuditLog, now_ms};

#[derive(Debug, Error)]
pub enum PkiError {
    #[error("PKI certificate generation error: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("certificate serial '{0}' not found")]
    CertNotFound(String),
    #[error("subject common name must not be empty")]
    EmptySubject,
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
    next_serial: u64,
    crl_number: u64,
    latest_crl_pem: Option<String>,
    revoked_times: BTreeMap<String, OffsetDateTime>,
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
    /// (RFC 5280 §4.2.1.9 — leaf issuance only; prevents subordinate CA signing).
    pub fn initialize(ca_name: &str) -> Result<Self, PkiError> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params
            .distinguished_name
            .push(DnType::CommonName, ca_name.to_string());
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
            ca_name,
            AuditDecision::Allowed,
            "Initialized path-constrained (pathLen=0) internal Private Root CA",
        );

        Ok(Self {
            ca_name: ca_name.to_string(),
            ca_key,
            ca_cert,
            ca_cert_pem,
            next_serial: 1,
            crl_number: 0,
            latest_crl_pem: None,
            revoked_times: BTreeMap::new(),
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

    /// Issue a signed leaf X.509 certificate under the Private CA using a named template & TTL.
    pub fn issue_cert(
        &mut self,
        common_name: &str,
        sans: Vec<String>,
        template: CertTemplate,
        ttl_hours: u64,
    ) -> Result<IssuedCertBundle, PkiError> {
        if common_name.trim().is_empty() {
            return Err(PkiError::EmptySubject);
        }
        let mut subject_alt_names = sans.clone();
        if !subject_alt_names.iter().any(|s| s == common_name) {
            subject_alt_names.push(common_name.to_string());
        }
        let serial_number = self.next_serial;
        let serial = format!("PNT-{serial_number:08X}");

        let mut params = CertificateParams::new(subject_alt_names.clone())?;
        params.serial_number = Some(SerialNumber::from(serial_number));
        params.is_ca = IsCa::ExplicitNoCa;
        params
            .distinguished_name
            .push(DnType::CommonName, common_name.to_string());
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
        let clamped_hours = ttl_hours.clamp(1, 87_600);
        params.not_before = now;
        params.not_after = now + Duration::hours(i64::try_from(clamped_hours).unwrap_or(24));

        let leaf_key = KeyPair::generate()?;
        let leaf_cert = params.signed_by(&leaf_key, &self.ca_cert, &self.ca_key)?;
        let cert_pem = leaf_cert.pem();
        let private_key_pem = Zeroizing::new(leaf_key.serialize_pem());

        self.next_serial = self.next_serial.saturating_add(1);
        let issued_at_ms = now_ms();
        let expires_at_ms = issued_at_ms.saturating_add(clamped_hours * 3_600_000);
        let fingerprint_blake3 = blake3::hash(cert_pem.as_bytes()).to_hex().to_string();

        let record = IssuedCertRecord {
            serial: serial.clone(),
            serial_number,
            common_name: common_name.to_string(),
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
            format!("Issued {template:?} cert for '{common_name}' (ttl={clamped_hours}h)"),
        );

        Ok(IssuedCertBundle {
            record,
            private_key_pem,
            ca_cert_pem: self.ca_cert_pem.clone(),
        })
    }

    /// Revoke an issued certificate by serial number and immediately re-sign a fresh RFC 5280 PEM CRL.
    pub fn revoke_cert(&mut self, serial: &str) -> Result<IssuedCertRecord, PkiError> {
        let rev_ts_ms = now_ms();
        let rev_dt = OffsetDateTime::now_utc();
        let (record_clone, cn) = {
            let rec = self
                .issued
                .get_mut(serial)
                .ok_or_else(|| PkiError::CertNotFound(serial.to_string()))?;
            rec.revoked = true;
            rec.revoked_at_ms = Some(rev_ts_ms);
            (rec.clone(), rec.common_name.clone())
        };
        self.revoked_times.insert(serial.to_string(), rev_dt);
        let crl_pem = self.generate_signed_crl_pem()?;
        self.latest_crl_pem = Some(crl_pem);

        self.audit.record(
            "pki",
            "revoke_cert",
            serial,
            AuditDecision::Revoked,
            format!(
                "Revoked certificate for '{cn}' and published signed RFC 5280 CRL #{}",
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
                RevokedCertParams {
                    serial_number: SerialNumber::from(c.serial_number),
                    revocation_time,
                    reason_code: Some(RevocationReason::KeyCompromise),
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

    /// Return all revoked serial numbers (internal CRL view).
    #[must_use]
    pub fn list_revoked_serials(&self) -> Vec<String> {
        self.issued
            .values()
            .filter(|c| c.revoked)
            .map(|c| c.serial.clone())
            .collect()
    }

    /// Identify active certificates expiring within `within_hours`.
    #[must_use]
    pub fn expiring_within_hours(&self, within_hours: u64) -> Vec<IssuedCertRecord> {
        let cutoff = now_ms().saturating_add(within_hours * 3_600_000);
        self.issued
            .values()
            .filter(|c| !c.revoked && c.expires_at_ms <= cutoff)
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

        // Verify RFC 5280 BasicConstraints: CA=true, pathLenConstraint=0
        let (_, pem_ca) = parse_x509_pem(ca.ca_cert_pem().as_bytes())?;
        let parsed_ca = pem_ca.parse_x509()?;
        let bc = parsed_ca
            .basic_constraints()?
            .ok_or("missing BasicConstraints extension")?;
        assert!(bc.value.ca);
        assert_eq!(bc.value.path_len_constraint, Some(0));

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

        ca.revoke_cert(&issued.record.serial)?;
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
}
