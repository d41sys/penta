//! Defensive binary analysis, bounded coverage-guided QA fuzzing, read-only runtime
//! telemetry observer templates, and firmware/container-isolation hardening checklists.
//!
//! All builders are pure-Rust, zero-network, and fail-closed:
//! - Symbol identifiers are strictly constrained to ASCII `[A-Za-z0-9_.$:]` (max 128 chars)
//!   to eliminate script-injection vectors in read-only diagnostic templates.
//! - Debugger and fuzzer builders emit direct non-shell `argv` arrays with hard upper
//!   bounds on runtime, memory, corpus size, and relative artifact paths.

use std::path::{Component, Path};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum permitted length for a runtime symbol identifier.
pub const MAX_SYMBOL_IDENTIFIER_LEN: usize = 128;

/// Maximum permitted length for a relative artifact, corpus, or output path.
pub const MAX_RELATIVE_PATH_LEN: usize = 512;

/// Hard upper bound for batch debugger crash-triage timeout (10 minutes).
pub const MAX_DEBUGGER_TIMEOUT_SECS: u64 = 600;

/// Maximum number of target arguments passed to a batch debugger plan.
pub const MAX_DEBUGGER_ARGS: usize = 32;

/// Maximum byte length of a single target argument passed to a batch debugger plan.
pub const MAX_DEBUGGER_ARG_LEN: usize = 512;

/// Hard upper bound for a bounded QA fuzzing run duration (1 hour).
pub const MAX_FUZZ_TIME_SECS: u64 = 3_600;

/// Minimum permitted RSS memory limit for a fuzzing run (16 MiB).
pub const MIN_FUZZ_RSS_MIB: u64 = 16;

/// Hard upper bound for a fuzzing run RSS memory limit (8 GiB).
pub const MAX_FUZZ_RSS_MIB: u64 = 8_192;

/// Hard upper bound for corpus/execution inputs per bounded fuzzing run.
pub const MAX_FUZZ_CORPUS_INPUTS: u64 = 100_000;

/// Errors returned by defensive binary analysis, debugger, and fuzzer builders.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DynamicReError {
    #[error("invalid symbol identifier '{identifier}': {reason}")]
    InvalidSymbolIdentifier { identifier: String, reason: String },
    #[error("missing required symbol identifier for template '{0}'")]
    MissingSymbolIdentifier(&'static str),
    #[error("unsafe relative path for '{field}': {reason}")]
    InvalidPath { field: &'static str, reason: String },
    #[error("invalid debugger configuration: {0}")]
    InvalidDebuggerConfig(String),
    #[error("invalid fuzzer configuration: {0}")]
    InvalidFuzzerConfig(String),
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

/// Supported batch native debuggers for deterministic crash-backtrace collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DebuggerKind {
    Gdb,
    Lldb,
}

impl DebuggerKind {
    /// Executable name for direct non-shell process invocation.
    #[must_use]
    pub const fn binary_name(self) -> &'static str {
        match self {
            Self::Gdb => "gdb",
            Self::Lldb => "lldb",
        }
    }
}

/// Bounded non-interactive debugger batch plan for crash backtrace triage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebuggerBatchPlan {
    pub debugger: DebuggerKind,
    pub binary_path: String,
    #[serde(default)]
    pub core_dump_path: Option<String>,
    #[serde(default)]
    pub target_args: Vec<String>,
    pub timeout_secs: u64,
}

impl DebuggerBatchPlan {
    /// Validate path safety, argument hygiene, and bounded timeout constraints.
    pub fn validate(&self) -> Result<(), DynamicReError> {
        validate_safe_relative_path(&self.binary_path, "binary_path")?;
        if self.timeout_secs == 0 || self.timeout_secs > MAX_DEBUGGER_TIMEOUT_SECS {
            return Err(DynamicReError::InvalidDebuggerConfig(format!(
                "timeout_secs must be in 1..={MAX_DEBUGGER_TIMEOUT_SECS}, got {}",
                self.timeout_secs
            )));
        }
        if let Some(core_path) = &self.core_dump_path {
            validate_safe_relative_path(core_path, "core_dump_path")?;
            if !self.target_args.is_empty() {
                return Err(DynamicReError::InvalidDebuggerConfig(
                    "target_args must be empty when inspecting a static core_dump_path".to_string(),
                ));
            }
        }
        if self.target_args.len() > MAX_DEBUGGER_ARGS {
            return Err(DynamicReError::InvalidDebuggerConfig(format!(
                "target_args count {} exceeds maximum of {MAX_DEBUGGER_ARGS}",
                self.target_args.len()
            )));
        }
        for (idx, arg) in self.target_args.iter().enumerate() {
            if arg.len() > MAX_DEBUGGER_ARG_LEN {
                return Err(DynamicReError::InvalidDebuggerConfig(format!(
                    "target_args[{idx}] exceeds maximum length of {MAX_DEBUGGER_ARG_LEN} bytes"
                )));
            }
            if arg.chars().any(char::is_control) {
                return Err(DynamicReError::InvalidDebuggerConfig(format!(
                    "target_args[{idx}] must not contain NUL or control characters"
                )));
            }
        }
        Ok(())
    }
}

/// Build a strict, non-shell batch debugger `argv` array to collect crash backtraces safely.
///
/// Disables auto-loaded init files (`--nx` for GDB, `--no-lldbinit` for LLDB), enforces
/// bounded `timeout_secs <= 600`, and validates relative paths against traversal and flag injection.
pub fn build_debugger_batch_argv(plan: &DebuggerBatchPlan) -> Result<Vec<String>, DynamicReError> {
    plan.validate()?;

    let mut argv = match plan.debugger {
        DebuggerKind::Gdb => {
            let mut cmd = vec![
                DebuggerKind::Gdb.binary_name().to_string(),
                "--batch".to_string(),
                "--nx".to_string(),
                "-ex".to_string(),
                "set pagination off".to_string(),
                "-ex".to_string(),
                "set confirm off".to_string(),
            ];
            if let Some(core_path) = &plan.core_dump_path {
                cmd.extend([
                    "-ex".to_string(),
                    "thread apply all bt".to_string(),
                    "-ex".to_string(),
                    "info registers".to_string(),
                    "-ex".to_string(),
                    "quit".to_string(),
                    "-c".to_string(),
                    core_path.clone(),
                    "--".to_string(),
                    plan.binary_path.clone(),
                ]);
            } else {
                cmd.extend([
                    "-ex".to_string(),
                    "run".to_string(),
                    "-ex".to_string(),
                    "thread apply all bt".to_string(),
                    "-ex".to_string(),
                    "info registers".to_string(),
                    "-ex".to_string(),
                    "quit".to_string(),
                    "--args".to_string(),
                    plan.binary_path.clone(),
                ]);
                cmd.extend(plan.target_args.iter().cloned());
            }
            cmd
        }
        DebuggerKind::Lldb => {
            let mut cmd = vec![
                DebuggerKind::Lldb.binary_name().to_string(),
                "--batch".to_string(),
                "--no-lldbinit".to_string(),
            ];
            if let Some(core_path) = &plan.core_dump_path {
                cmd.extend([
                    "-c".to_string(),
                    core_path.clone(),
                    "-o".to_string(),
                    "bt all".to_string(),
                    "-o".to_string(),
                    "register read".to_string(),
                    "-o".to_string(),
                    "quit".to_string(),
                    "--".to_string(),
                    plan.binary_path.clone(),
                ]);
            } else {
                cmd.extend([
                    "-o".to_string(),
                    "run".to_string(),
                    "-o".to_string(),
                    "bt all".to_string(),
                    "-o".to_string(),
                    "register read".to_string(),
                    "-o".to_string(),
                    "quit".to_string(),
                    "--".to_string(),
                    plan.binary_path.clone(),
                ]);
                cmd.extend(plan.target_args.iter().cloned());
            }
            cmd
        }
    };

    argv.shrink_to_fit();
    Ok(argv)
}

/// Supported coverage-guided and property-based QA fuzzing engines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FuzzerEngine {
    LibFuzzer,
    AflPlusPlus,
    CargoFuzz,
    Foundry,
    Echidna,
}

/// Resource-bounded QA fuzzing run configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuzzRunConfig {
    pub engine: FuzzerEngine,
    pub target: String,
    pub corpus_dir: String,
    pub output_dir: String,
    pub max_time_secs: u64,
    pub max_rss_mib: u64,
    pub max_corpus_inputs: u64,
    pub minimize_crashes: bool,
}

impl FuzzRunConfig {
    /// Enforce hard upper bounds on duration, memory, corpus inputs, and path hygiene.
    pub fn validate(&self) -> Result<(), DynamicReError> {
        validate_safe_relative_path(&self.target, "target")?;
        if self
            .target
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, ';' | '|' | '&' | '`' | '$' | '\'' | '"'))
        {
            return Err(DynamicReError::InvalidFuzzerConfig(
                "target must not contain whitespace or shell metacharacters".to_string(),
            ));
        }
        validate_safe_relative_path(&self.corpus_dir, "corpus_dir")?;
        validate_safe_relative_path(&self.output_dir, "output_dir")?;

        if self.max_time_secs == 0 || self.max_time_secs > MAX_FUZZ_TIME_SECS {
            return Err(DynamicReError::InvalidFuzzerConfig(format!(
                "max_time_secs must be in 1..={MAX_FUZZ_TIME_SECS}, got {}",
                self.max_time_secs
            )));
        }
        if self.max_rss_mib < MIN_FUZZ_RSS_MIB || self.max_rss_mib > MAX_FUZZ_RSS_MIB {
            return Err(DynamicReError::InvalidFuzzerConfig(format!(
                "max_rss_mib must be in {MIN_FUZZ_RSS_MIB}..={MAX_FUZZ_RSS_MIB}, got {}",
                self.max_rss_mib
            )));
        }
        if self.max_corpus_inputs == 0 || self.max_corpus_inputs > MAX_FUZZ_CORPUS_INPUTS {
            return Err(DynamicReError::InvalidFuzzerConfig(format!(
                "max_corpus_inputs must be in 1..={MAX_FUZZ_CORPUS_INPUTS}, got {}",
                self.max_corpus_inputs
            )));
        }
        Ok(())
    }
}

/// Build a strict, resource-bounded, non-shell `argv` plan for a QA fuzzing engine.
///
/// Rejects unbounded or zero timeouts (`> 3600s`), RSS ceilings (`> 8192 MiB`),
/// corpus/execution counts (`> 100_000`), and unsafe paths before returning any arguments.
pub fn build_fuzzer_argv(config: &FuzzRunConfig) -> Result<Vec<String>, DynamicReError> {
    config.validate()?;

    let argv = match config.engine {
        FuzzerEngine::LibFuzzer => {
            let mut cmd = vec![
                config.target.clone(),
                format!("-max_total_time={}", config.max_time_secs),
                format!("-rss_limit_mb={}", config.max_rss_mib),
                format!("-runs={}", config.max_corpus_inputs),
                format!("-artifact_prefix={}/", config.output_dir),
            ];
            if config.minimize_crashes {
                cmd.push("-minimize_crash=1".to_string());
            }
            cmd.push(config.corpus_dir.clone());
            cmd
        }
        FuzzerEngine::AflPlusPlus => vec![
            "afl-fuzz".to_string(),
            "-i".to_string(),
            config.corpus_dir.clone(),
            "-o".to_string(),
            config.output_dir.clone(),
            "-V".to_string(),
            config.max_time_secs.to_string(),
            "-m".to_string(),
            config.max_rss_mib.to_string(),
            "-E".to_string(),
            config.max_corpus_inputs.to_string(),
            "--".to_string(),
            config.target.clone(),
        ],
        FuzzerEngine::CargoFuzz => {
            let mut cmd = vec![
                "cargo".to_string(),
                "fuzz".to_string(),
                "run".to_string(),
                config.target.clone(),
                config.corpus_dir.clone(),
                "--".to_string(),
                format!("-max_total_time={}", config.max_time_secs),
                format!("-rss_limit_mb={}", config.max_rss_mib),
                format!("-runs={}", config.max_corpus_inputs),
                format!("-artifact_prefix={}/", config.output_dir),
            ];
            if config.minimize_crashes {
                cmd.push("-minimize_crash=1".to_string());
            }
            cmd
        }
        FuzzerEngine::Foundry => vec![
            "forge".to_string(),
            "test".to_string(),
            "--offline".to_string(),
            "--root".to_string(),
            config.corpus_dir.clone(),
            "--match-contract".to_string(),
            config.target.clone(),
            "--fuzz-runs".to_string(),
            config.max_corpus_inputs.to_string(),
            "--out".to_string(),
            config.output_dir.clone(),
            "--json".to_string(),
        ],
        FuzzerEngine::Echidna => vec![
            "echidna".to_string(),
            config.target.clone(),
            "--test-mode".to_string(),
            "assertion".to_string(),
            "--test-limit".to_string(),
            config.max_corpus_inputs.to_string(),
            "--timeout".to_string(),
            config.max_time_secs.to_string(),
            "--corpus-dir".to_string(),
            config.corpus_dir.clone(),
            "--shrink-limit".to_string(),
            if config.minimize_crashes {
                "5000".to_string()
            } else {
                "0".to_string()
            },
            "--format".to_string(),
            "json".to_string(),
        ],
    };

    Ok(argv)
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

fn has_windows_drive_prefix(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn validate_safe_relative_path(raw: &str, field: &'static str) -> Result<(), DynamicReError> {
    if raw.trim().is_empty() {
        return Err(DynamicReError::InvalidPath {
            field,
            reason: "path must not be empty".to_string(),
        });
    }
    if raw != raw.trim() {
        return Err(DynamicReError::InvalidPath {
            field,
            reason: "path must not have leading or trailing whitespace".to_string(),
        });
    }
    if raw.len() > MAX_RELATIVE_PATH_LEN {
        return Err(DynamicReError::InvalidPath {
            field,
            reason: format!("path exceeds maximum length of {MAX_RELATIVE_PATH_LEN} bytes"),
        });
    }
    if raw.starts_with('-') {
        return Err(DynamicReError::InvalidPath {
            field,
            reason: "path must not start with '-' (prevents flag injection)".to_string(),
        });
    }
    if raw.chars().any(char::is_control) {
        return Err(DynamicReError::InvalidPath {
            field,
            reason: "path must not contain NUL or control characters".to_string(),
        });
    }
    if raw.contains('\\') {
        return Err(DynamicReError::InvalidPath {
            field,
            reason: "path must not contain backslashes".to_string(),
        });
    }
    if raw.starts_with('/') || raw.ends_with('/') {
        return Err(DynamicReError::InvalidPath {
            field,
            reason: "path must be a relative path without leading or trailing '/'".to_string(),
        });
    }
    if has_windows_drive_prefix(raw) {
        return Err(DynamicReError::InvalidPath {
            field,
            reason: "path must not include a Windows drive prefix".to_string(),
        });
    }
    if raw.split('/').any(str::is_empty) {
        return Err(DynamicReError::InvalidPath {
            field,
            reason: "path must not contain empty segments".to_string(),
        });
    }

    let mut has_normal = false;
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(_) => has_normal = true,
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(DynamicReError::InvalidPath {
                    field,
                    reason: "path must not contain '..' traversal or root/prefix components"
                        .to_string(),
                });
            }
        }
    }
    if !has_normal {
        return Err(DynamicReError::InvalidPath {
            field,
            reason: "path must contain at least one normal path segment".to_string(),
        });
    }

    Ok(())
}
