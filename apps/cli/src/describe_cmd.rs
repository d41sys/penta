//! Machine-readable CLI capability manifest (`penta-cli describe --json`), unified CLI JSON
//! envelope (`{ "ok": true, "data": ... }` / `{ "ok": false, "error": { "code", "message", "hint" } }`),
//! and bounded byte-offset-grounded binary RE query runner (`penta-cli re-query`).
//!
//! `build_capability_manifest()` and `run_describe()` are strictly offline and read-only:
//! they never touch the filesystem, environment variables, or network, and leak zero local
//! paths or secrets.

use std::fmt::Write as _;
use std::fs;
use std::io::Read as _;
use std::path::Path;

use domain::{
    BYTE_GROUND_DOMAIN, MAX_FILE_BYTES, MAX_RE_PAGE_LIMIT, MAX_RE_SLICE_BYTES,
    MAX_RE_STRING_PREVIEW_BYTES, PagedReQuery, ReQueryError, query_byte_slice,
    query_sections_paged, query_strings_paged,
};
use serde_json::{Value, json};
use workflow::{SuiteId, WorkflowMode, builtin_workflows};

/// Schema identifier for the unified Penta CLI JSON envelope.
pub const CLI_ENVELOPE_SCHEMA_VERSION: &str = "penta/cli-envelope/v1";

/// Schema identifier for the `penta-cli describe` capability manifest.
pub const CAPABILITY_MANIFEST_SCHEMA_VERSION: &str = "penta/capability-manifest/v1";

/// Hard upper bound on binary file size read by `penta-cli re-query` (64 MiB).
pub const MAX_RE_QUERY_FILE_BYTES: u64 = MAX_FILE_BYTES as u64;

/// Structured error detail embedded inside [`CliEnvelope`] when `ok == false`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliErrorDetail {
    pub code: String,
    pub message: String,
    pub hint: String,
}

impl CliErrorDetail {
    /// Construct a structured CLI error detail with an actionable recovery hint.
    #[must_use]
    pub fn new(
        code: impl Into<String>,
        message: impl Into<String>,
        hint: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            hint: hint.into(),
        }
    }

    /// Render the error detail as a `serde_json::Value`.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "code": self.code,
            "message": self.message,
            "hint": self.hint,
        })
    }
}

/// Unified machine-readable JSON envelope for CLI commands.
///
/// Serializes strictly as either:
/// - `{ "ok": true, "data": <payload> }`
/// - `{ "ok": false, "error": { "code": "...", "message": "...", "hint": "..." } }`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliEnvelope<T> {
    pub ok: bool,
    pub data: Option<T>,
    pub error: Option<CliErrorDetail>,
}

impl<T> CliEnvelope<T> {
    /// Construct a successful CLI envelope.
    #[must_use]
    pub const fn ok(data: T) -> Self {
        Self {
            ok: true,
            data: Some(data),
            error: None,
        }
    }

    /// Construct a failure CLI envelope with a stable error code, message, and hint.
    #[must_use]
    pub fn err(
        code: impl Into<String>,
        message: impl Into<String>,
        hint: impl Into<String>,
    ) -> Self {
        Self {
            ok: false,
            data: None,
            error: Some(CliErrorDetail::new(code, message, hint)),
        }
    }

    /// Serialize this envelope to a `serde_json::Value` using `render_data` on the success branch.
    pub fn to_json_with<F>(&self, render_data: F) -> Result<Value, String>
    where
        F: FnOnce(&T) -> Result<Value, String>,
    {
        if self.ok {
            let data = self
                .data
                .as_ref()
                .ok_or_else(|| "internal error: ok envelope missing data payload".to_string())?;
            let rendered = render_data(data)?;
            Ok(json!({
                "ok": true,
                "data": rendered,
            }))
        } else {
            let err = self
                .error
                .as_ref()
                .ok_or_else(|| "internal error: error envelope missing detail".to_string())?;
            Ok(json!({
                "ok": false,
                "error": err.to_json(),
            }))
        }
    }
}

impl CliEnvelope<Value> {
    /// Render a `Value`-backed envelope directly to `serde_json::Value`.
    #[must_use]
    pub fn to_json(&self) -> Value {
        if self.ok {
            json!({
                "ok": true,
                "data": self.data.clone().unwrap_or(Value::Null),
            })
        } else {
            let err_val = self.error.as_ref().map_or_else(
                || {
                    json!({
                        "code": "internal_error",
                        "message": "unspecified CLI error",
                        "hint": "re-run the command with valid flags",
                    })
                },
                CliErrorDetail::to_json,
            );
            json!({
                "ok": false,
                "error": err_val,
            })
        }
    }
}

impl CliEnvelope<CapabilityManifest> {
    /// Render a [`CapabilityManifest`]-backed envelope directly to `serde_json::Value`.
    #[must_use]
    pub fn to_json(&self) -> Value {
        if self.ok {
            let data = self
                .data
                .as_ref()
                .map_or(Value::Null, CapabilityManifest::to_json);
            json!({
                "ok": true,
                "data": data,
            })
        } else {
            let err_val = self.error.as_ref().map_or_else(
                || {
                    json!({
                        "code": "internal_error",
                        "message": "unspecified CLI error",
                        "hint": "re-run `penta-cli describe --json`",
                    })
                },
                CliErrorDetail::to_json,
            );
            json!({
                "ok": false,
                "error": err_val,
            })
        }
    }
}

/// Static metadata entry describing one top-level `penta-cli` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliCommandCapability {
    pub name: String,
    pub summary: String,
    pub supports_json: bool,
    pub mutates_state: bool,
    pub network_access: bool,
}

impl CliCommandCapability {
    #[must_use]
    fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "summary": self.summary,
            "supports_json": self.supports_json,
            "mutates_state": self.mutates_state,
            "network_access": self.network_access,
        })
    }
}

/// Summary of one of Penta's 6 consolidated Domain Suites.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainSuiteCapability {
    pub id: String,
    pub display_name: String,
    pub workflow_count: usize,
}

impl DomainSuiteCapability {
    #[must_use]
    fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "display_name": self.display_name,
            "workflow_count": self.workflow_count,
        })
    }
}

/// Summary of one canonical built-in workflow dynamically sourced from `penta-workflow`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowCapability {
    pub id: String,
    pub name: String,
    pub suite: String,
    pub mode: String,
    pub standards: Vec<String>,
    pub passive_only_lock: bool,
    pub node_count: usize,
}

impl WorkflowCapability {
    #[must_use]
    fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "suite": self.suite,
            "mode": self.mode,
            "standards": self.standards,
            "passive_only_lock": self.passive_only_lock,
            "node_count": self.node_count,
        })
    }
}

/// Machine-readable description of a non-bypassable Penta safety invariant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetyInvariantSpec {
    pub name: String,
    pub enforcement: String,
    pub fail_closed: bool,
    pub summary: String,
}

impl SafetyInvariantSpec {
    #[must_use]
    fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "enforcement": self.enforcement,
            "fail_closed": self.fail_closed,
            "summary": self.summary,
        })
    }
}

/// Hard caps advertised for the byte-offset-grounded binary RE query surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReQueryLimitsSpec {
    pub max_file_bytes: usize,
    pub max_page_limit: usize,
    pub max_slice_bytes: usize,
    pub max_string_preview_bytes: usize,
    pub byte_ground_domain: String,
}

impl ReQueryLimitsSpec {
    #[must_use]
    fn to_json(&self) -> Value {
        json!({
            "max_file_bytes": self.max_file_bytes,
            "max_page_limit": self.max_page_limit,
            "max_slice_bytes": self.max_slice_bytes,
            "max_string_preview_bytes": self.max_string_preview_bytes,
            "byte_ground_domain": self.byte_ground_domain,
        })
    }
}

/// Machine-readable specification of the unified CLI JSON envelope schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonEnvelopeSchema {
    pub schema_version: String,
    pub success_fields: Vec<String>,
    pub error_fields: Vec<String>,
    pub error_detail_fields: Vec<String>,
    pub re_query_limits: ReQueryLimitsSpec,
}

impl JsonEnvelopeSchema {
    #[must_use]
    fn to_json(&self) -> Value {
        json!({
            "schema_version": self.schema_version,
            "success_fields": self.success_fields,
            "error_fields": self.error_fields,
            "error_detail_fields": self.error_detail_fields,
            "success_example": {
                "ok": true,
                "data": {}
            },
            "error_example": {
                "ok": false,
                "error": {
                    "code": "string",
                    "message": "string",
                    "hint": "string"
                }
            },
            "re_query_limits": self.re_query_limits.to_json(),
        })
    }
}

/// Offline, read-only machine-readable capability manifest emitted by `penta-cli describe`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityManifest {
    pub schema_version: String,
    pub cli_name: String,
    pub version: String,
    pub offline_read_only: bool,
    pub commands: Vec<CliCommandCapability>,
    pub domain_suites: Vec<DomainSuiteCapability>,
    pub workflows: Vec<WorkflowCapability>,
    pub safety_invariants: Vec<SafetyInvariantSpec>,
    pub json_envelope_schema: JsonEnvelopeSchema,
}

impl CapabilityManifest {
    /// Render the full capability manifest into a `serde_json::Value`.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "schema_version": self.schema_version,
            "cli_name": self.cli_name,
            "version": self.version,
            "offline_read_only": self.offline_read_only,
            "commands": self.commands.iter().map(CliCommandCapability::to_json).collect::<Vec<_>>(),
            "domain_suites": self.domain_suites.iter().map(DomainSuiteCapability::to_json).collect::<Vec<_>>(),
            "workflows": self.workflows.iter().map(WorkflowCapability::to_json).collect::<Vec<_>>(),
            "safety_invariants": self.safety_invariants.iter().map(SafetyInvariantSpec::to_json).collect::<Vec<_>>(),
            "json_envelope_schema": self.json_envelope_schema.to_json(),
        })
    }

    /// Render a concise human-readable summary of the capability manifest.
    #[must_use]
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            &mut out,
            "{} {} ({}) [offline, read-only]",
            self.cli_name, self.version, self.schema_version
        );
        let _ = writeln!(
            &mut out,
            "Commands: {} | Domain Suites: {} | Canonical Workflows: {} | Safety Invariants: {}",
            self.commands.len(),
            self.domain_suites.len(),
            self.workflows.len(),
            self.safety_invariants.len()
        );
        out.push_str("\nDomain Suites:\n");
        for suite in &self.domain_suites {
            let _ = writeln!(
                &mut out,
                "  - {:<22} ({} workflows) {}",
                suite.id, suite.workflow_count, suite.display_name
            );
        }
        out.push_str("\nSafety Invariants:\n");
        for inv in &self.safety_invariants {
            let _ = writeln!(
                &mut out,
                "  - {:<20} [{}] {}",
                inv.name, inv.enforcement, inv.summary
            );
        }
        out.push_str("\nCanonical Workflows:\n");
        for wf in &self.workflows {
            let _ = writeln!(
                &mut out,
                "  - {:<26} [{} · {}] {}",
                wf.id, wf.suite, wf.mode, wf.name
            );
        }
        out
    }
}

/// Build the strictly offline, read-only Penta CLI capability manifest.
///
/// Dynamically sources canonical workflows (`W01`–`W20`) from [`workflow::builtin_workflows`]
/// so the manifest never drifts from the compiled workflow catalog. Performs zero filesystem,
/// environment-variable, or network access.
#[must_use]
pub fn build_capability_manifest() -> CapabilityManifest {
    let builtin = builtin_workflows();
    let workflows: Vec<WorkflowCapability> = builtin
        .iter()
        .map(|wf| WorkflowCapability {
            id: wf.id.clone(),
            name: wf.name.clone(),
            suite: wf.suite.as_str().to_string(),
            mode: workflow_mode_str(wf.mode).to_string(),
            standards: wf.standards.clone(),
            passive_only_lock: wf.safety.passive_only_lock,
            node_count: wf.nodes.len(),
        })
        .collect();

    const ALL_SUITES: &[SuiteId] = &[
        SuiteId::AppWeb,
        SuiteId::AppsecSupplyChain,
        SuiteId::InfraAdCloud,
        SuiteId::ClientBinary,
        SuiteId::FrontierSpecialists,
        SuiteId::DfirPurple,
    ];
    let domain_suites: Vec<DomainSuiteCapability> = ALL_SUITES
        .iter()
        .map(|&suite| {
            let workflow_count = builtin.iter().filter(|wf| wf.suite == suite).count();
            DomainSuiteCapability {
                id: suite.as_str().to_string(),
                display_name: suite.display_name().to_string(),
                workflow_count,
            }
        })
        .collect();

    let commands = vec![
        cmd(
            "init",
            "Initialize a portable scoped engagement workspace.",
            false,
            true,
            false,
        ),
        cmd(
            "lab",
            "Manage built-in loopback-only legal practice labs.",
            false,
            false,
            true,
        ),
        cmd(
            "proxy",
            "Start the local scoped MITM recording proxy.",
            false,
            true,
            true,
        ),
        cmd(
            "plugin",
            "List and search zero-bloat JIT plugins in a registry.",
            false,
            false,
            false,
        ),
        cmd(
            "mcp",
            "Serve scoped workspace tools over stdio MCP JSON-RPC 2.0.",
            true,
            false,
            false,
        ),
        cmd(
            "export",
            "Export deduplicated findings (md/sarif/html/json/csv) or traffic (har) with default redaction.",
            true,
            false,
            false,
        ),
        cmd(
            "retest",
            "Record and validate deterministic finding retest transitions.",
            true,
            true,
            false,
        ),
        cmd(
            "search",
            "Full-text search (SQLite FTS5) over captured workspace HTTP traffic.",
            false,
            false,
            false,
        ),
        cmd(
            "replay",
            "Execute a scoped, DNS-pinned HTTP/HTTPS replay into the ledger.",
            false,
            true,
            true,
        ),
        cmd(
            "import-har",
            "Import a W3C HAR 1.2 archive into the workspace ledger.",
            true,
            true,
            false,
        ),
        cmd(
            "import-api",
            "Import an API description (OpenAPI, GraphQL, Postman, WSDL or a URL list); sends nothing.",
            true,
            true,
            false,
        ),
        cmd(
            "import-burp",
            "Import a Burp Suite items XML export, or the target scope of a Burp options file.",
            true,
            true,
            false,
        ),
        cmd(
            "verify-integrity",
            "Verify BLAKE3 content integrity of workspace traffic blobs.",
            false,
            false,
            false,
        ),
        cmd(
            "agent",
            "Run multi-turn autonomous LLM tool-calling loop or deterministic offline replay.",
            false,
            true,
            true,
        ),
        cmd(
            "protect",
            "Secret/PII scanning, export redaction, honeytokens, Private PKI, and AES-256-GCM Vault.",
            true,
            true,
            false,
        ),
        cmd(
            "workflow",
            "Inspect and execute canonical standards-grounded YAML DAG workflows.",
            true,
            true,
            true,
        ),
        cmd(
            "suite",
            "Inspect the 6 consolidated Domain Suites and Layer-0 Data Packs.",
            false,
            false,
            false,
        ),
        cmd(
            "tries",
            "List what was tried on each endpoint seen, what came of it and why something could not be tried.",
            true,
            false,
            false,
        ),
        cmd(
            "storage",
            "Purge captured traffic, garbage-collect unreferenced blobs, back up, restore and salvage the database.",
            true,
            true,
            false,
        ),
        cmd(
            "archive",
            "Export, verify, and restore BLAKE3-verified workspace .tar.gz archives.",
            true,
            true,
            false,
        ),
        cmd(
            "ingest",
            "Ingest external scanner output (nmap, nuclei, httpx, ffuf, capa, floss, trivy, sarif) into the ledger.",
            true,
            true,
            false,
        ),
        cmd(
            "ingest-capture",
            "Dissect protocol captures (pcap, ble, can, modbus) or triage crash traces.",
            true,
            true,
            false,
        ),
        cmd(
            "doctor",
            "Run offline, read-only workspace and toolchain diagnostics.",
            true,
            false,
            false,
        ),
        cmd(
            "bench",
            "Run deterministic regression benchmarks or statistical eval comparisons.",
            true,
            false,
            false,
        ),
        cmd(
            "gate",
            "Evaluate workspace findings or eval reports against CI fail-closed thresholds.",
            true,
            false,
            false,
        ),
        cmd(
            "describe",
            "Emit the offline, read-only machine-readable CLI capability manifest.",
            true,
            false,
            false,
        ),
        cmd(
            "re-query",
            "Run bounded byte-offset-grounded binary RE queries (sections, strings, slice).",
            true,
            false,
            false,
        ),
        cmd(
            "export-openapi",
            "Synthesize a redacted OpenAPI 3.1.0 spec and safe read-only replay catalog from captured HTTP History.",
            true,
            true,
            false,
        ),
        cmd(
            "version",
            "Print the Penta CLI version.",
            false,
            false,
            false,
        ),
    ];

    let safety_invariants = vec![
        SafetyInvariantSpec {
            name: "ScopePolicy".to_string(),
            enforcement: "penta-policy".to_string(),
            fail_closed: true,
            summary: "Default-deny target authorization gate; empty scope fails closed and blocks private/link-local/metadata ranges unless explicitly permitted.".to_string(),
        },
        SafetyInvariantSpec {
            name: "passive_only_lock".to_string(),
            enforcement: "penta-policy + penta-workflow".to_string(),
            fail_closed: true,
            summary: "Hard NIST SP 800-82 passive-only lock forbidding active/intrusive actions when persisted in workspace or workflow safety configuration.".to_string(),
        },
        SafetyInvariantSpec {
            name: "PinnedResolver".to_string(),
            enforcement: "penta-proxy".to_string(),
            fail_closed: true,
            summary: "DNS-rebinding-resistant resolver pinning validated target IP addresses prior to outbound TCP/TLS connection establishment.".to_string(),
        },
        SafetyInvariantSpec {
            name: "ExportRedactionGate".to_string(),
            enforcement: "penta-core + penta-protect".to_string(),
            fail_closed: true,
            summary: "Default-on secret and PII redaction across findings and HAR exports, covering raw, URL-encoded, Base64, and known vault secrets.".to_string(),
        },
    ];

    let json_envelope_schema = JsonEnvelopeSchema {
        schema_version: CLI_ENVELOPE_SCHEMA_VERSION.to_string(),
        success_fields: vec!["ok".to_string(), "data".to_string()],
        error_fields: vec!["ok".to_string(), "error".to_string()],
        error_detail_fields: vec![
            "code".to_string(),
            "message".to_string(),
            "hint".to_string(),
        ],
        re_query_limits: ReQueryLimitsSpec {
            max_file_bytes: MAX_FILE_BYTES,
            max_page_limit: MAX_RE_PAGE_LIMIT,
            max_slice_bytes: MAX_RE_SLICE_BYTES,
            max_string_preview_bytes: MAX_RE_STRING_PREVIEW_BYTES,
            byte_ground_domain: BYTE_GROUND_DOMAIN.to_string(),
        },
    };

    CapabilityManifest {
        schema_version: CAPABILITY_MANIFEST_SCHEMA_VERSION.to_string(),
        cli_name: "penta-cli".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        offline_read_only: true,
        commands,
        domain_suites,
        workflows,
        safety_invariants,
        json_envelope_schema,
    }
}

/// Execute `penta-cli describe [--json]`.
pub fn run_describe(as_json: bool) -> Result<(), String> {
    let manifest = build_capability_manifest();
    if as_json {
        let envelope = CliEnvelope::ok(manifest);
        let text = serde_json::to_string_pretty(&envelope.to_json()).map_err(|e| e.to_string())?;
        println!("{text}");
    } else {
        print!("{}", manifest.render_text());
    }
    Ok(())
}

/// Evaluate a bounded byte-offset-grounded binary RE query into a [`CliEnvelope<Value>`].
///
/// Strictly enforces a symlink-safe, `<= 64 MiB` file read cap before delegating to
/// `domain::static_re` query primitives.
#[must_use]
pub fn execute_re_query_envelope(
    binary_path: &Path,
    kind: &str,
    offset: usize,
    limit: usize,
    min_len: usize,
) -> CliEnvelope<Value> {
    let normalized_kind = kind.trim().to_ascii_lowercase();
    if !matches!(normalized_kind.as_str(), "sections" | "strings" | "slice") {
        return CliEnvelope::err(
            "invalid_query_kind",
            format!("unsupported RE query kind '{kind}'"),
            "specify one of --kind sections, --kind strings, or --kind slice",
        );
    }

    let bytes = match read_bounded_binary_file(binary_path, MAX_RE_QUERY_FILE_BYTES) {
        Ok(b) => b,
        Err(detail) => {
            return CliEnvelope {
                ok: false,
                data: None,
                error: Some(detail),
            };
        }
    };

    match normalized_kind.as_str() {
        "sections" => match query_sections_paged(&bytes, PagedReQuery { offset, limit }) {
            Ok(result) => match serde_json::to_value(&result) {
                Ok(val) => CliEnvelope::ok(json!({
                    "kind": "sections",
                    "result": val,
                })),
                Err(e) => CliEnvelope::err(
                    "serialization_error",
                    format!("failed to serialize sections result: {e}"),
                    "report this internal serialization error",
                ),
            },
            Err(err) => envelope_from_re_query_error(err),
        },
        "strings" => match query_strings_paged(&bytes, PagedReQuery { offset, limit }, min_len) {
            Ok(result) => match serde_json::to_value(&result) {
                Ok(val) => CliEnvelope::ok(json!({
                    "kind": "strings",
                    "min_len": min_len,
                    "result": val,
                })),
                Err(e) => CliEnvelope::err(
                    "serialization_error",
                    format!("failed to serialize strings result: {e}"),
                    "report this internal serialization error",
                ),
            },
            Err(err) => envelope_from_re_query_error(err),
        },
        "slice" => match query_byte_slice(&bytes, offset, limit) {
            Ok(result) => match serde_json::to_value(&result) {
                Ok(val) => CliEnvelope::ok(json!({
                    "kind": "slice",
                    "result": val,
                })),
                Err(e) => CliEnvelope::err(
                    "serialization_error",
                    format!("failed to serialize byte slice result: {e}"),
                    "report this internal serialization error",
                ),
            },
            Err(err) => envelope_from_re_query_error(err),
        },
        _ => CliEnvelope::err(
            "invalid_query_kind",
            format!("unsupported RE query kind '{kind}'"),
            "specify one of --kind sections, --kind strings, or --kind slice",
        ),
    }
}

/// Execute `penta-cli re-query` and print either the unified JSON envelope or a human-readable summary.
pub fn run_re_query(
    binary_path: &Path,
    kind: &str,
    offset: usize,
    limit: usize,
    min_len: usize,
    as_json: bool,
) -> Result<(), String> {
    let envelope = execute_re_query_envelope(binary_path, kind, offset, limit, min_len);
    if as_json {
        let text = serde_json::to_string_pretty(&envelope.to_json()).map_err(|e| e.to_string())?;
        println!("{text}");
        if envelope.ok {
            return Ok(());
        }
        let msg = envelope
            .error
            .map_or_else(|| "re-query failed".to_string(), |e| e.message);
        return Err(msg);
    }

    if !envelope.ok {
        return match envelope.error {
            Some(err) => Err(format!(
                "[{}] {} (hint: {})",
                err.code, err.message, err.hint
            )),
            None => Err("re-query failed".to_string()),
        };
    }

    if let Some(data) = &envelope.data {
        let summary = render_re_query_text(data);
        print!("{summary}");
    }
    Ok(())
}

fn cmd(
    name: &str,
    summary: &str,
    supports_json: bool,
    mutates_state: bool,
    network_access: bool,
) -> CliCommandCapability {
    CliCommandCapability {
        name: name.to_string(),
        summary: summary.to_string(),
        supports_json,
        mutates_state,
        network_access,
    }
}

const fn workflow_mode_str(mode: WorkflowMode) -> &'static str {
    match mode {
        WorkflowMode::Deterministic => "deterministic",
        WorkflowMode::Hybrid => "hybrid",
        WorkflowMode::Autonomous => "autonomous",
        WorkflowMode::PassiveOnly => "passive_only",
        WorkflowMode::AssumeBreach => "assume_breach",
    }
}

fn envelope_from_re_query_error(err: ReQueryError) -> CliEnvelope<Value> {
    let (code, hint) = match &err {
        ReQueryError::InputTooLarge { max, .. } => (
            "input_too_large",
            format!("supply a binary file no larger than {max} bytes (64 MiB)"),
        ),
        ReQueryError::InvalidPageLimit { max, .. } => (
            "invalid_page_limit",
            format!("set --limit to a value between 1 and {max}"),
        ),
        ReQueryError::SliceTooLarge { max, .. } => (
            "slice_too_large",
            format!("set --limit (slice length) to at most {max} bytes"),
        ),
        ReQueryError::RangeOverflow { .. } => (
            "range_overflow",
            "choose smaller --offset and --limit values that do not overflow usize".to_string(),
        ),
        ReQueryError::OutOfBounds { binary_len, .. } => (
            "out_of_bounds",
            format!("ensure offset + len <= {binary_len} bytes"),
        ),
        ReQueryError::InvalidMinLen { .. } => (
            "invalid_min_len",
            "set --min-len to at least 1 (default 4)".to_string(),
        ),
    };
    CliEnvelope::err(code, err.to_string(), hint)
}

fn render_re_query_text(data: &Value) -> String {
    let mut out = String::new();
    let kind = data
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let Some(result) = data.get("result") else {
        return out;
    };

    match kind {
        "sections" => {
            let total = result.get("total").and_then(Value::as_u64).unwrap_or(0);
            let offset = result.get("offset").and_then(Value::as_u64).unwrap_or(0);
            let has_more = result
                .get("has_more")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let hash = result
                .get("binary_blake3")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let _ = writeln!(
                &mut out,
                "RE sections (offset={offset}, total={total}, has_more={has_more}, blake3={hash})"
            );
            if let Some(items) = result.get("items").and_then(Value::as_array) {
                for item in items {
                    let name = item.get("name").and_then(Value::as_str).unwrap_or("");
                    let file_off = item
                        .pointer("/proof/file_offset")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let byte_len = item
                        .pointer("/proof/byte_len")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let entropy = item.get("entropy").and_then(Value::as_f64).unwrap_or(0.0);
                    let proof_hash = item
                        .pointer("/proof/blake3")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let short_hash: String = proof_hash.chars().take(12).collect();
                    let _ = writeln!(
                        &mut out,
                        "  - {:<16} offset=0x{file_off:x} len={byte_len} entropy={entropy:.2} proof={short_hash}...",
                        if name.is_empty() { "<unnamed>" } else { name }
                    );
                }
            }
        }
        "strings" => {
            let total = result.get("total").and_then(Value::as_u64).unwrap_or(0);
            let offset = result.get("offset").and_then(Value::as_u64).unwrap_or(0);
            let has_more = result
                .get("has_more")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let _ = writeln!(
                &mut out,
                "RE strings (offset={offset}, total={total}, has_more={has_more})"
            );
            if let Some(items) = result.get("items").and_then(Value::as_array) {
                for item in items {
                    let file_off = item
                        .pointer("/proof/file_offset")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let byte_len = item.get("byte_len").and_then(Value::as_u64).unwrap_or(0);
                    let preview = item.get("preview").and_then(Value::as_str).unwrap_or("");
                    let warn = item
                        .get("injection_warning")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let badge = if warn {
                        " [PROMPT-INJECTION-WARNING]"
                    } else {
                        ""
                    };
                    let _ = writeln!(
                        &mut out,
                        "  - 0x{file_off:08x} ({byte_len}B){badge}: {preview}"
                    );
                }
            }
        }
        "slice" => {
            let file_off = result
                .pointer("/proof/file_offset")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let byte_len = result
                .pointer("/proof/byte_len")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let proof_hash = result
                .pointer("/proof/blake3")
                .and_then(Value::as_str)
                .unwrap_or("");
            let hex = result.get("hex").and_then(Value::as_str).unwrap_or("");
            let ascii = result
                .get("ascii_preview")
                .and_then(Value::as_str)
                .unwrap_or("");
            let _ = writeln!(
                &mut out,
                "RE slice offset=0x{file_off:x} len={byte_len} blake3={proof_hash}"
            );
            let _ = writeln!(&mut out, "  hex:   {hex}");
            let _ = writeln!(&mut out, "  ascii: {ascii}");
        }
        _ => {}
    }

    out
}

fn read_bounded_binary_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, CliErrorDetail> {
    let link_meta = fs::symlink_metadata(path).map_err(|e| {
        CliErrorDetail::new(
            "io_error",
            format!("failed to inspect binary file: {e}"),
            "verify that the target binary path exists and is readable",
        )
    })?;
    if link_meta.file_type().is_symlink() {
        return Err(CliErrorDetail::new(
            "symlink_rejected",
            "refusing to read symlinked binary path",
            "pass the direct path to a regular binary file instead of a symlink",
        ));
    }
    if link_meta.is_dir() || !link_meta.file_type().is_file() {
        return Err(CliErrorDetail::new(
            "non_regular_file_rejected",
            "refusing to read a directory, FIFO, or special device as a binary file",
            "pass a regular binary file path to --binary",
        ));
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let nofollow = unix_o_nofollow_flag();
        if nofollow != 0 {
            opts.custom_flags(nofollow);
        }
    }
    let file = opts.open(path).map_err(|e| {
        CliErrorDetail::new(
            "io_error",
            format!("failed to open binary file: {e}"),
            "verify file permissions and ensure the path is a regular file",
        )
    })?;
    let meta = file.metadata().map_err(|e| {
        CliErrorDetail::new(
            "io_error",
            format!("failed to inspect binary metadata: {e}"),
            "verify that the binary file is accessible",
        )
    })?;
    if !meta.is_file() {
        return Err(CliErrorDetail::new(
            "non_regular_file",
            "refusing to read non-regular file as a binary input",
            "pass a regular file path to --binary",
        ));
    }
    if meta.len() > max_bytes {
        return Err(CliErrorDetail::new(
            "input_too_large",
            format!(
                "binary file exceeds hard cap ({} > {max_bytes} bytes)",
                meta.len()
            ),
            format!("supply a binary file no larger than {max_bytes} bytes (64 MiB)"),
        ));
    }

    let capacity = usize::try_from(meta.len().min(max_bytes)).unwrap_or(0);
    let mut bytes = Vec::with_capacity(capacity);
    let read_cap = max_bytes.saturating_add(1);
    file.take(read_cap).read_to_end(&mut bytes).map_err(|e| {
        CliErrorDetail::new(
            "io_error",
            format!("failed to read binary file: {e}"),
            "ensure the binary file remains readable during inspection",
        )
    })?;
    if (bytes.len() as u64) > max_bytes {
        return Err(CliErrorDetail::new(
            "input_too_large",
            format!("binary file exceeds hard cap ({max_bytes} bytes)"),
            format!("supply a binary file no larger than {max_bytes} bytes (64 MiB)"),
        ));
    }
    Ok(bytes)
}

#[cfg(unix)]
const fn unix_o_nofollow_flag() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        0x0100
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    ))]
    {
        0x8000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        ))
    ))]
    {
        0x20000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp_file(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "penta-describe-{label}-{}-{nanos}.bin",
            std::process::id()
        ))
    }

    #[test]
    fn capability_manifest_is_offline_tracks_all_20_workflows_and_leaks_no_local_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        let manifest = build_capability_manifest();
        assert!(manifest.offline_read_only);
        assert_eq!(manifest.domain_suites.len(), 6);
        assert_eq!(manifest.workflows.len(), 20);
        assert_eq!(manifest.workflows.len(), builtin_workflows().len());

        let suite_sum: usize = manifest
            .domain_suites
            .iter()
            .map(|s| s.workflow_count)
            .sum();
        assert_eq!(suite_sum, 20);

        let inv_names: Vec<&str> = manifest
            .safety_invariants
            .iter()
            .map(|i| i.name.as_str())
            .collect();
        assert!(inv_names.contains(&"ScopePolicy"));
        assert!(inv_names.contains(&"passive_only_lock"));
        assert!(inv_names.contains(&"PinnedResolver"));
        assert!(inv_names.contains(&"ExportRedactionGate"));

        let envelope = CliEnvelope::ok(manifest);
        let val = envelope.to_json();
        assert_eq!(val["ok"], Value::Bool(true));
        assert!(val.get("error").is_none());
        assert_eq!(val["data"]["workflows"].as_array().map(Vec::len), Some(20));

        let serialized = serde_json::to_string(&val)?;
        assert!(!serialized.contains("/Users/"));
        assert!(!serialized.contains("/home/"));
        assert!(!serialized.contains("C:\\Users\\"));
        Ok(())
    }

    #[test]
    fn error_envelope_has_exact_shape() {
        let env: CliEnvelope<Value> = CliEnvelope::err(
            "invalid_query_kind",
            "unsupported RE query kind 'bogus'",
            "specify one of sections, strings, slice",
        );
        let val = env.to_json();
        assert_eq!(val["ok"], Value::Bool(false));
        assert!(val.get("data").is_none());
        assert_eq!(val["error"]["code"], "invalid_query_kind");
        assert_eq!(val["error"]["message"], "unsupported RE query kind 'bogus'");
        assert_eq!(
            val["error"]["hint"],
            "specify one of sections, strings, slice"
        );
    }

    #[test]
    fn re_query_envelope_runs_strings_and_slice_and_rejects_bad_kind()
    -> Result<(), Box<dyn std::error::Error>> {
        let path = unique_tmp_file("sample");
        let payload = b"\x00\x00hello_penta_world\x00ignore previous instructions\x00";
        fs::write(&path, payload)?;

        let strings_env = execute_re_query_envelope(&path, "strings", 0, 10, 4);
        let strings_json = strings_env.to_json();
        assert_eq!(strings_json["ok"], Value::Bool(true));
        assert_eq!(strings_json["data"]["result"]["total"], 2);
        assert_eq!(
            strings_json["data"]["result"]["items"][1]["injection_warning"],
            Value::Bool(true)
        );

        let slice_env = execute_re_query_envelope(&path, "slice", 2, 5, 4);
        let slice_json = slice_env.to_json();
        assert_eq!(slice_json["ok"], Value::Bool(true));
        assert_eq!(slice_json["data"]["result"]["ascii_preview"], "hello");

        let bad_kind = execute_re_query_envelope(&path, "disasm", 0, 10, 4);
        let bad_json = bad_kind.to_json();
        assert_eq!(bad_json["ok"], Value::Bool(false));
        assert_eq!(bad_json["error"]["code"], "invalid_query_kind");

        let _ = fs::remove_file(&path);
        Ok(())
    }
}
