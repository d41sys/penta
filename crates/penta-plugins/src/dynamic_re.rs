//! Defensive binary analysis, bounded coverage-guided QA fuzzing, read-only runtime
//! telemetry observer templates, and firmware/container-isolation hardening checklists.
//!
//! All builders are pure-Rust, zero-network, and fail-closed:
//! - Symbol identifiers are strictly constrained to ASCII `[A-Za-z0-9_.$:]` (max 128 chars)
//!   to eliminate script-injection vectors in read-only diagnostic templates.
//! - Debugger and fuzzer builders emit direct non-shell `argv` arrays with hard upper
//!   bounds on runtime, memory, corpus size, and relative artifact paths.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum permitted length for a runtime symbol identifier.
pub const MAX_SYMBOL_IDENTIFIER_LEN: usize = 128;

/// Errors returned by the observer template renderer.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DynamicReError {
    #[error("invalid symbol identifier '{identifier}': {reason}")]
    InvalidSymbolIdentifier { identifier: String, reason: String },
    #[error("missing required symbol identifier for template '{0}'")]
    MissingSymbolIdentifier(&'static str),
}

/// Read-only runtime API telemetry observer templates for authorized QA and defensive audits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryObserverTemplate {
    /// Observes TLS verification and certificate-pinning callbacks without mutating outcomes.
    TlsPinningAudit,
    /// Inventories runtime cryptographic algorithm API calls for CBOM/PQC audits.
    CryptoApiInventory,
    /// Logs file-open boundary events to verify workspace and sandbox confinement.
    FileIoBoundaryAudit,
    /// Observes entry metadata for a caller-supplied validated symbol identifier.
    SymbolCallObserver,
}

/// Rendered read-only diagnostic telemetry observer bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedTelemetryObserver {
    pub template: TelemetryObserverTemplate,
    pub target_symbol: String,
    pub read_only: bool,
    pub description: String,
    pub observer_script: String,
}

impl TelemetryObserverTemplate {
    /// Stable snake_case template identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TlsPinningAudit => "tls_pinning_audit",
            Self::CryptoApiInventory => "crypto_api_inventory",
            Self::FileIoBoundaryAudit => "file_io_boundary_audit",
            Self::SymbolCallObserver => "symbol_call_observer",
        }
    }

    /// Default read-only API symbol observed when no explicit symbol override is supplied.
    #[must_use]
    pub const fn default_symbol(self) -> Option<&'static str> {
        match self {
            Self::TlsPinningAudit => Some("SSL_CTX_set_verify"),
            Self::CryptoApiInventory => Some("EVP_CipherInit_ex"),
            Self::FileIoBoundaryAudit => Some("openat"),
            Self::SymbolCallObserver => None,
        }
    }

    /// Render a strictly read-only diagnostic observer template after validating the symbol.
    pub fn render(
        self,
        target_symbol: Option<&str>,
    ) -> Result<RenderedTelemetryObserver, DynamicReError> {
        render_telemetry_observer(self, target_symbol)
    }
}

/// Strictly validate a runtime symbol identifier against ASCII `[A-Za-z0-9_.$:]` (1..=128 chars).
///
/// Rejects empty strings, whitespace, quotes, backticks, newlines, semicolons, control bytes,
/// and non-ASCII characters to prevent script injection in generated observer templates.
pub fn validate_symbol_identifier(symbol: &str) -> Result<&str, DynamicReError> {
    if symbol.is_empty() {
        return Err(DynamicReError::InvalidSymbolIdentifier {
            identifier: String::new(),
            reason: "symbol identifier must not be empty".to_string(),
        });
    }
    if symbol.len() > MAX_SYMBOL_IDENTIFIER_LEN {
        return Err(DynamicReError::InvalidSymbolIdentifier {
            identifier: symbol.chars().take(32).collect(),
            reason: format!(
                "symbol identifier exceeds maximum length of {MAX_SYMBOL_IDENTIFIER_LEN} characters"
            ),
        });
    }
    if !symbol
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$' | b':'))
    {
        return Err(DynamicReError::InvalidSymbolIdentifier {
            identifier: symbol.chars().take(32).collect(),
            reason: "symbol identifier must contain only ASCII [A-Za-z0-9_.$:]".to_string(),
        });
    }
    Ok(symbol)
}

/// Render a read-only diagnostic telemetry observer template for the given template kind and symbol.
pub fn render_telemetry_observer(
    template: TelemetryObserverTemplate,
    target_symbol: Option<&str>,
) -> Result<RenderedTelemetryObserver, DynamicReError> {
    let resolved_symbol = match target_symbol {
        Some(sym) => validate_symbol_identifier(sym)?,
        None => template
            .default_symbol()
            .ok_or_else(|| DynamicReError::MissingSymbolIdentifier(template.as_str()))?,
    };

    let (event_name, description) = match template {
        TelemetryObserverTemplate::TlsPinningAudit => (
            "tls_pinning_audit",
            "Read-only observer verifying TLS certificate-pinning callback invocation without altering verification results.",
        ),
        TelemetryObserverTemplate::CryptoApiInventory => (
            "crypto_api_inventory",
            "Read-only observer recording cryptographic API symbol invocations for CBOM and PQC readiness auditing.",
        ),
        TelemetryObserverTemplate::FileIoBoundaryAudit => (
            "file_io_boundary_audit",
            "Read-only observer logging file-open call metadata to audit workspace and sandbox confinement.",
        ),
        TelemetryObserverTemplate::SymbolCallObserver => (
            "symbol_call_observer",
            "Read-only diagnostic observer logging validated symbol entry metadata without mutating arguments or return values.",
        ),
    };

    let observer_script = format!(
        "// Penta read-only diagnostic telemetry observer ({event_name})\n\
         // Mode: read_only_audit (never mutates arguments, memory, or return values)\n\
         \"use strict\";\n\
         const TARGET_SYMBOL = \"{resolved_symbol}\";\n\
         const targetAddr = Module.findExportByName(null, TARGET_SYMBOL);\n\
         if (targetAddr !== null) {{\n\
           Interceptor.attach(targetAddr, {{\n\
             onEnter() {{\n\
               send({{\n\
                 event: \"{event_name}\",\n\
                 symbol: TARGET_SYMBOL,\n\
                 mode: \"read_only_audit\",\n\
                 thread_id: this.threadId,\n\
                 timestamp_ms: Date.now()\n\
               }});\n\
             }}\n\
           }});\n\
         }} else {{\n\
           send({{\n\
             event: \"{event_name}_unresolved\",\n\
             symbol: TARGET_SYMBOL,\n\
             mode: \"read_only_audit\"\n\
           }});\n\
         }}\n"
    );

    Ok(RenderedTelemetryObserver {
        template,
        target_symbol: resolved_symbol.to_string(),
        read_only: true,
        description: description.to_string(),
        observer_script,
    })
}

/// Hardening domain category for firmware and container-isolation audit checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardeningCategory {
    FilesystemIntegrity,
    CredentialHygiene,
    PrivilegeMinimization,
    SyscallConfinement,
    RootfsImmutability,
}

/// Severity rating for a defensive hardening checklist item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardeningSeverity {
    Critical,
    High,
    Medium,
}

/// Single deterministic defensive verification item in a firmware & isolation audit checklist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareAuditCheckItem {
    pub id: String,
    pub category: HardeningCategory,
    pub severity: HardeningSeverity,
    pub title: String,
    pub verification_goal: String,
    pub standard_ref: String,
}

/// Deterministic firmware and container-isolation hardening checklist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareAuditChecklist {
    pub schema_version: String,
    pub items: Vec<FirmwareAuditCheckItem>,
}

impl FirmwareAuditChecklist {
    /// Return checklist items matching a specific hardening category.
    #[must_use]
    pub fn items_by_category(&self, category: HardeningCategory) -> Vec<&FirmwareAuditCheckItem> {
        self.items
            .iter()
            .filter(|item| item.category == category)
            .collect()
    }
}

/// Return the deterministic default firmware and container-isolation hardening checklist.
#[must_use]
pub fn default_firmware_hardening_checklist() -> FirmwareAuditChecklist {
    FirmwareAuditChecklist {
        schema_version: "1.0.0".to_string(),
        items: vec![
            FirmwareAuditCheckItem {
                id: "fw-fs-integrity".to_string(),
                category: HardeningCategory::FilesystemIntegrity,
                severity: HardeningSeverity::High,
                title: "SquashFS and CramFS Image Integrity Verification".to_string(),
                verification_goal: "Verify partition signatures, checksums, and symlink-confinement across extracted SquashFS/CramFS images before mounting or auditing.".to_string(),
                standard_ref: "NIST SP 800-193".to_string(),
            },
            FirmwareAuditCheckItem {
                id: "fw-cred-hygiene".to_string(),
                category: HardeningCategory::CredentialHygiene,
                severity: HardeningSeverity::Critical,
                title: "Hardcoded Credential and Private Key Sweep".to_string(),
                verification_goal: "Scan extracted firmware filesystems for embedded passwords, factory backdoor accounts, API tokens, and plaintext private keys.".to_string(),
                standard_ref: "OWASP IoT Top 10 / CWE-798".to_string(),
            },
            FirmwareAuditCheckItem {
                id: "fw-priv-minimization".to_string(),
                category: HardeningCategory::PrivilegeMinimization,
                severity: HardeningSeverity::High,
                title: "SUID/SGID and Linux Capabilities Minimization".to_string(),
                verification_goal: "Audit setuid/setgid binaries and verify container and service workloads drop all unnecessary Linux capabilities (--cap-drop=ALL, no-new-privileges).".to_string(),
                standard_ref: "CIS Linux / CWE-250".to_string(),
            },
            FirmwareAuditCheckItem {
                id: "fw-syscall-confinement".to_string(),
                category: HardeningCategory::SyscallConfinement,
                severity: HardeningSeverity::High,
                title: "Seccomp-BPF and AppArmor Profile Verification".to_string(),
                verification_goal: "Confirm restrictive seccomp-BPF syscall allowlists and AppArmor/SELinux MAC profiles confine embedded daemons and OCI analysis containers.".to_string(),
                standard_ref: "NIST SP 800-190".to_string(),
            },
            FirmwareAuditCheckItem {
                id: "fw-readonly-rootfs".to_string(),
                category: HardeningCategory::RootfsImmutability,
                severity: HardeningSeverity::High,
                title: "Read-Only Root Filesystem Verification".to_string(),
                verification_goal: "Verify root filesystems mount read-only (--read-only / immutable SquashFS) and scratch mounts enforce noexec,nosuid,nodev.".to_string(),
                standard_ref: "CIS Docker / OWASP Embedded".to_string(),
            },
        ],
    }
}
