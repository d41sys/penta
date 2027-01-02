//! SQLite WAL persistence ledger with versioned, checksum-verified migrations.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::events::{Actor, EventKind, WorkspaceEvent};
use crate::graph::{
    AssetGraph, AssetKind, AssetNode, ExplorationGraph, ExplorationKind, ExplorationNode,
    ExplorationStatus, GraphSnapshot,
};
use crate::headers::HeaderList;
use crate::notify::severity_rank;
use crate::static_re::{EvidenceKind, StaticTriageReport};
use identity::{adopt_by_fingerprint, known_by_fingerprint, set_other_ports_apart};

mod attachments;
pub use attachments::{
    AttachmentError, FindingAttachment, MAX_ALT_TEXT_CHARS, MAX_CAPTION_CHARS, MAX_MASKS,
    NewAttachment,
};
mod logins;
mod model_sends;
mod verdicts;
mod ws_history;
pub use logins::{LOGIN_STOPS_AFTER, LoginGate, LoginOutcome, LoginRecord};
pub use model_sends::{MODEL_SENDS_KEPT, ModelSend, SendOutcome, SentRefs};
pub use verdicts::{
    FindingVerdict, MachineEffect, MachineResult, VerdictAnswer, VerdictEffect, VerdictSource,
    VerdictStanding, finding_verdict_label,
};
pub use ws_history::{
    NewWsConnection, WebSocketFrameRecord, WsConnectionRecord, WsFrameAnnotation,
};
mod traffic_filter;
mod traffic_query;
mod traffic_values;
mod trust;
pub use traffic_filter::FilterExpr;
pub use traffic_query::{
    ANSWERED_REASON, CAPTURE_CUT_REASON, CUT_BODY_REASON, MAX_SORTED_BY_VALUE, MimeClass,
    ScopeCheck, SiteExchange, TrafficPage, TrafficQueryFilter, TrafficQueryResult, TrafficQueryRow,
    TrafficSearch, TrafficSort, TrafficSortColumn,
};
pub use traffic_values::{
    CompiledRule, Found, MAX_DISTINCT, MAX_MATCHES, MAX_PARAMS, MAX_RULE_BYTES, Message,
    VALUE_BODY_LIMIT, VALUE_CHARS, ValueCount, ValueKind, ValueRule, ValueSide, ValueTally,
};
mod backup;
pub use backup::{
    BACKUP_SETTINGS_KEY, BACKUPS_DIR, Backup, BackupKind, BackupOutcome, BackupSettings,
    PurgedBackups, SalvageReport, back_up, back_up_if_due, list_backups, newest_good_backup,
    restore_backup, salvage_workspace, workspace_database,
};
pub use trust::{
    InactiveGrant, LetThrough, LetThroughEntry, LocalOnly, TrustStamp, adopt_used_workspaces,
    new_workspaces_local_only, set_new_workspaces_local_only, trust_problem, trust_stamp,
};
mod elsewhere;
mod organizer;
mod recording;
pub use elsewhere::Seen;
pub use organizer::{
    NewOrganizerItem, ORGANIZER_DEFAULT_COLLECTION_ID, OrganizerCollection, OrganizerFilter,
    OrganizerItem, OrganizerStatus,
};
pub use recording::{LOW_DISK_BYTES, RecordingNotice, RecordingStatus, RecordingWatch};
mod code_review;
mod finding_priority;
mod identity;
mod imports;
mod issues;
#[cfg(test)]
mod ledger_tests;
mod links;
pub use links::LinkId;
mod subjects;
use crate::endpoint::Server;
pub use subjects::{Declared, SubjectKind, SubjectRecord};
use subjects::{Purge, purge_ledger};
mod tries;
pub use tries::{
    Cell, Check, EndpointLedger, Evidence, EvidenceRole, NewTry, ParamLocation, ParamRef, Role,
    TryActor, TryId, TryReason, TryRecord, Verdict,
};
mod retest;
pub use retest::{
    AttackCheck, ControlCheck, FindingRetestInput, RetestTransitionOutcome, RetestVerdict,
    VerdictBy, given_by_words,
};
mod review;
mod run_history;
pub use code_review::{
    MAX_CODE_REVIEW_ANNOTATION_BODY_BYTES, MAX_CODE_REVIEW_ANNOTATION_CATEGORY_BYTES,
};
pub use finding_priority::{
    CatalogStatus, EPSS_CATALOG, FindingCvss4Record, KEV_CATALOG, ProvenFinding, ProvenWrite,
};
pub use issues::{
    FindingLane, FindingLifecycle, RESOLVED_FINDING_STATUSES, RESOLVED_TRIAGE_STATES, TestedSystem,
    finding_is_open, finding_is_resolved, triage_label,
};
pub use run_history::{HiddenTurns, RUN_HISTORY_TURN_WINDOW, RunHistoryHit, RunHistoryKind};

const MIGRATION_0001_NAME: &str = "0001_initial_schema";
const MIGRATION_0001_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    label TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS asset_edges (
    source_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    relation TEXT NOT NULL,
    PRIMARY KEY (source_id, target_id, relation),
    FOREIGN KEY (source_id) REFERENCES assets(id) ON DELETE CASCADE,
    FOREIGN KEY (target_id) REFERENCES assets(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS exploration_nodes (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    asset_anchor TEXT,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS exploration_edges (
    source_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    relation TEXT NOT NULL,
    PRIMARY KEY (source_id, target_id, relation),
    FOREIGN KEY (source_id) REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    FOREIGN KEY (target_id) REFERENCES exploration_nodes(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS traffic_exchanges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_ms INTEGER NOT NULL,
    method TEXT NOT NULL,
    host TEXT NOT NULL,
    path TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    request_blob_hash TEXT,
    response_blob_hash TEXT,
    request_headers_json TEXT NOT NULL DEFAULT '{}',
    response_headers_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_traffic_host_status ON traffic_exchanges(host, status_code);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    vuln_class TEXT NOT NULL,
    status TEXT NOT NULL,
    asset_id TEXT,
    traffic_id INTEGER,
    summary TEXT NOT NULL,
    poc_script TEXT,
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS poc_replays (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL,
    timestamp_ms INTEGER NOT NULL,
    passed INTEGER NOT NULL,
    exit_code INTEGER NOT NULL,
    evidence_blob_hash TEXT,
    FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS credentials (
    id TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    label TEXT NOT NULL,
    ciphertext_b64 TEXT NOT NULL,
    nonce_b64 TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS approval_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_ms INTEGER NOT NULL,
    action_summary TEXT NOT NULL,
    risk TEXT NOT NULL,
    decision TEXT NOT NULL,
    decided_by TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_ms INTEGER NOT NULL,
    actor TEXT NOT NULL,
    kind TEXT NOT NULL,
    summary TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT 'null'
);
"#;

const MIGRATION_0002_NAME: &str = "0002_production_fts_and_ledgers";
const MIGRATION_0002_SQL: &str = r#"
CREATE VIRTUAL TABLE IF NOT EXISTS traffic_fts USING fts5(
    traffic_id UNINDEXED,
    method,
    host,
    path,
    req_headers,
    resp_headers,
    req_body_text,
    resp_body_text
);

CREATE TABLE IF NOT EXISTS websocket_frames (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    traffic_id INTEGER,
    timestamp_ms INTEGER NOT NULL,
    direction TEXT NOT NULL,
    opcode TEXT NOT NULL,
    payload_preview TEXT NOT NULL,
    payload_blob_hash TEXT
);

CREATE INDEX IF NOT EXISTS idx_ws_frames_traffic ON websocket_frames(traffic_id, id);

CREATE TABLE IF NOT EXISTS rewrite_rules (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    priority INTEGER NOT NULL DEFAULT 100,
    rule_json TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS llm_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    turn_index INTEGER NOT NULL,
    timestamp_ms INTEGER NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    request_json TEXT NOT NULL,
    response_json TEXT NOT NULL,
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_llm_sessions_sid ON llm_sessions(session_id, turn_index);
"#;

const MIGRATION_0003_NAME: &str = "0003_artex_parity_ledgers";
const MIGRATION_0003_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS approval_rules (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    match_kind TEXT NOT NULL,
    pattern TEXT NOT NULL,
    action TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS coverage_entries (
    id TEXT PRIMARY KEY,
    surface TEXT NOT NULL,
    risk_area TEXT NOT NULL,
    outcome TEXT NOT NULL,
    evidence TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS finding_retests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL,
    timestamp_ms INTEGER NOT NULL,
    verdict TEXT NOT NULL,
    status_code INTEGER,
    summary TEXT NOT NULL,
    evidence_blob_hash TEXT
);

CREATE INDEX IF NOT EXISTS idx_finding_retests_fid ON finding_retests(finding_id, id);

CREATE TABLE IF NOT EXISTS workspace_kv (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
"#;

const MIGRATION_0004_NAME: &str = "0004_hypotheses_and_extensions";
const MIGRATION_0004_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS hypotheses (
    id TEXT PRIMARY KEY,
    hypothesis TEXT NOT NULL,
    direction TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    close_reason TEXT NOT NULL DEFAULT '',
    new_evidence TEXT NOT NULL DEFAULT '',
    reopen_reason TEXT NOT NULL DEFAULT '',
    updated_at_ms INTEGER NOT NULL
);
"#;

const MIGRATION_0005_NAME: &str = "0005_full_security_workbench";
const MIGRATION_0005_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS luau_hooks (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    phase TEXT NOT NULL DEFAULT 'request',
    enabled INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    script TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sse_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    traffic_id INTEGER,
    timestamp_ms INTEGER NOT NULL,
    event_type TEXT NOT NULL DEFAULT 'message',
    event_id TEXT NOT NULL DEFAULT '',
    data_preview TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS asset_intercept_rules (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    match_kind TEXT NOT NULL,
    pattern TEXT NOT NULL,
    action TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS command_audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_ms INTEGER NOT NULL,
    command TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    risk_reasons_json TEXT NOT NULL DEFAULT '[]',
    decision TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT 'operator'
);

CREATE TABLE IF NOT EXISTS alert_deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    channel_id TEXT NOT NULL,
    channel_name TEXT NOT NULL,
    timestamp_ms INTEGER NOT NULL,
    status TEXT NOT NULL,
    http_status INTEGER,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    error_text TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS finding_evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL,
    traffic_id INTEGER NOT NULL,
    poe_level TEXT NOT NULL DEFAULT 'L2',
    note TEXT NOT NULL DEFAULT '',
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS finding_triage (
    finding_id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL DEFAULT '',
    poe_level TEXT NOT NULL DEFAULT 'L1',
    triage_status TEXT NOT NULL DEFAULT 'pending',
    verification_note TEXT NOT NULL DEFAULT '',
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS passive_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    traffic_id INTEGER,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    host TEXT NOT NULL,
    path TEXT NOT NULL,
    evidence TEXT NOT NULL,
    promoted_finding_id TEXT,
    created_at_ms INTEGER NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_passive_alerts_dedup ON passive_alerts(host, rule_id, path);

CREATE TABLE IF NOT EXISTS task_goals (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    constraint_rule TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    proof_traffic_id INTEGER,
    proof_note TEXT NOT NULL DEFAULT '',
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS rsi_lessons (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    lesson TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'general',
    mode TEXT NOT NULL DEFAULT 'shadow',
    evidence_count INTEGER NOT NULL DEFAULT 1,
    withdrawn INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL
);
"#;

const MIGRATION_0006_NAME: &str = "0006_round3_workbench";
const MIGRATION_0006_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS traffic_annotations (
    traffic_id INTEGER PRIMARY KEY,
    color TEXT NOT NULL DEFAULT '',
    bookmarked INTEGER NOT NULL DEFAULT 0,
    tags_json TEXT NOT NULL DEFAULT '[]',
    note TEXT NOT NULL DEFAULT '',
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS oast_callbacks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    headers_json TEXT NOT NULL DEFAULT '{}',
    body_preview TEXT NOT NULL DEFAULT '',
    remote_addr TEXT NOT NULL DEFAULT '',
    timestamp_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_templates (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'medium',
    enabled INTEGER NOT NULL DEFAULT 1,
    yaml_text TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS session_cookies (
    id TEXT PRIMARY KEY,
    domain TEXT NOT NULL,
    path TEXT NOT NULL DEFAULT '/',
    name TEXT NOT NULL,
    value TEXT NOT NULL,
    secure INTEGER NOT NULL DEFAULT 0,
    http_only INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_macros (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    login_method TEXT NOT NULL DEFAULT 'POST',
    login_url TEXT NOT NULL,
    login_body TEXT NOT NULL DEFAULT '',
    extract_kind TEXT NOT NULL DEFAULT 'json_key',
    extract_pattern TEXT NOT NULL,
    inject_header TEXT NOT NULL DEFAULT 'Authorization',
    inject_prefix TEXT NOT NULL DEFAULT 'Bearer ',
    enabled INTEGER NOT NULL DEFAULT 1,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS custom_tools (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT 'http',
    schema_json TEXT NOT NULL DEFAULT '{}',
    template_json TEXT NOT NULL DEFAULT '{}',
    enabled INTEGER NOT NULL DEFAULT 1,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS proxy_pool (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    scheme TEXT NOT NULL,
    address TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    active INTEGER NOT NULL DEFAULT 0,
    last_check_ok INTEGER NOT NULL DEFAULT 0,
    egress_ip TEXT NOT NULL DEFAULT '',
    updated_at_ms INTEGER NOT NULL
);
"#;

const MIGRATION_0007_NAME: &str = "0007_protect_and_workflow";
const MIGRATION_0007_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS vault_secrets (
    canonical_key TEXT PRIMARY KEY,
    env TEXT NOT NULL,
    folder TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    sealed_record_json TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS protection_audit_log (
    seq INTEGER PRIMARY KEY,
    timestamp_ms INTEGER NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    resource TEXT NOT NULL,
    decision TEXT NOT NULL,
    detail TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS honeytokens (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    kind TEXT NOT NULL,
    decoy_value TEXT NOT NULL,
    placement TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    trigger_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS pki_certificates (
    serial TEXT PRIMARY KEY,
    common_name TEXT NOT NULL,
    template TEXT NOT NULL,
    issued_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    fingerprint_blake3 TEXT NOT NULL,
    cert_pem TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS workflow_runs (
    run_id TEXT PRIMARY KEY,
    workflow_id TEXT NOT NULL,
    status TEXT NOT NULL,
    state_json TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
"#;

const MIGRATION_0008_NAME: &str = "0008_kms_and_pam";
const MIGRATION_0008_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS kms_keys (
    key_id TEXT PRIMARY KEY,
    key_kind TEXT NOT NULL,
    active_version INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1,
    sealed_material_json TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS pam_machine_identities (
    client_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    allowed_scopes_json TEXT NOT NULL DEFAULT '[]',
    revoked INTEGER NOT NULL DEFAULT 0,
    sealed_auth_json TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS pam_dynamic_leases (
    lease_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    resource TEXT NOT NULL,
    principal TEXT NOT NULL,
    issued_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    workflow_run_id TEXT
);

CREATE TABLE IF NOT EXISTS pam_elevations (
    request_id TEXT PRIMARY KEY,
    actor TEXT NOT NULL,
    target_resource TEXT NOT NULL,
    justification TEXT NOT NULL,
    ttl_seconds INTEGER NOT NULL,
    status TEXT NOT NULL,
    approved_by TEXT,
    expires_at_ms INTEGER,
    session_audit_hash TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
"#;

const MIGRATION_0009_NAME: &str = "0009_referential_integrity";
const MIGRATION_0009_SQL: &str = r#"
CREATE TRIGGER IF NOT EXISTS trg_findings_after_delete_cleanup
AFTER DELETE ON findings
BEGIN
    DELETE FROM finding_retests WHERE finding_id = OLD.id;
    DELETE FROM finding_evidence WHERE finding_id = OLD.id;
    DELETE FROM finding_triage WHERE finding_id = OLD.id;
END;

CREATE TRIGGER IF NOT EXISTS trg_traffic_exchanges_after_delete_cleanup
AFTER DELETE ON traffic_exchanges
BEGIN
    DELETE FROM traffic_annotations WHERE traffic_id = OLD.id;
END;
"#;

const MIGRATION_0010_NAME: &str = "0010_telemetry_and_binary_triage";
const MIGRATION_0010_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS llm_telemetry (
    id TEXT PRIMARY KEY,
    created_at_ms INTEGER NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    latency_ms INTEGER NOT NULL CHECK (latency_ms >= 0),
    prompt_tokens INTEGER NOT NULL DEFAULT 0 CHECK (prompt_tokens >= 0),
    completion_tokens INTEGER NOT NULL DEFAULT 0 CHECK (completion_tokens >= 0),
    failover_from TEXT,
    attempt_count INTEGER NOT NULL DEFAULT 1 CHECK (attempt_count >= 1),
    status TEXT NOT NULL,
    error_summary TEXT
);

CREATE INDEX IF NOT EXISTS idx_llm_telemetry_created_at
    ON llm_telemetry(created_at_ms DESC);

CREATE TABLE IF NOT EXISTS binary_triage_reports (
    id TEXT PRIMARY KEY,
    created_at_ms INTEGER NOT NULL,
    file_name TEXT NOT NULL,
    sha256 TEXT NOT NULL UNIQUE,
    blake3 TEXT NOT NULL,
    format TEXT NOT NULL,
    size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
    overall_entropy REAL NOT NULL,
    anomaly_count INTEGER NOT NULL DEFAULT 0,
    llm_injection_count INTEGER NOT NULL DEFAULT 0,
    report_json TEXT NOT NULL,
    yara_rule TEXT
);

CREATE INDEX IF NOT EXISTS idx_binary_triage_reports_created_at
    ON binary_triage_reports(created_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_finding_triage_fingerprint
    ON finding_triage(fingerprint);
"#;

const MIGRATION_0011_NAME: &str = "0011_traffic_provenance";
const MIGRATION_0011_SQL: &str = r#"
ALTER TABLE traffic_exchanges ADD COLUMN scheme TEXT NOT NULL DEFAULT '';
ALTER TABLE traffic_exchanges ADD COLUMN tool TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_traffic_tool ON traffic_exchanges(tool, id);
"#;

/// Header columns move from one-value-per-name objects to ordered `[name, value]` arrays. The
/// rows themselves are rewritten in Rust by [`convert_legacy_header_rows`] (`Set-Cookie`
/// values joined by `\n` split back into separate lines).
const MIGRATION_0017_NAME: &str = "0017_header_lists";
const MIGRATION_0017_SQL: &str = "-- rows rewritten by convert_legacy_header_rows\n";

/// Exchange lifecycle (pending rows written before the response) and protocol version.
/// Existing rows were all recorded after their response, so they default to complete.
const MIGRATION_0018_NAME: &str = "0018_traffic_lifecycle";
const MIGRATION_0018_SQL: &str = r#"
ALTER TABLE traffic_exchanges ADD COLUMN state TEXT NOT NULL DEFAULT 'complete';
ALTER TABLE traffic_exchanges ADD COLUMN state_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE traffic_exchanges ADD COLUMN http_version TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_traffic_pending ON traffic_exchanges(state) WHERE state = 'pending';
"#;

/// Highlight colours are stored under their own names. The old theme-token names map to the
/// nearest colour; `accent`, which every note used to get, becomes no highlight. An annotation
/// left with nothing in it is removed, as `patch_traffic_annotations` does.
const MIGRATION_0019_NAME: &str = "0019_highlight_colour_names";
const MIGRATION_0019_SQL: &str = r#"
UPDATE traffic_annotations SET color = CASE color
    WHEN 'danger' THEN 'red'
    WHEN 'warn' THEN 'orange'
    WHEN 'ok' THEN 'green'
    WHEN 'info' THEN 'blue'
    ELSE ''
END
WHERE color IN ('danger', 'warn', 'ok', 'info', 'accent');
DELETE FROM traffic_annotations
WHERE color = '' AND bookmarked = 0 AND note = '' AND tags_json IN ('[]', '');
"#;

/// New evidence rows are L1 (a claim) until something proves more; the column defaulted to L2.
/// Rows Penta itself wrote above L1 for records it never verified come down with it: a promoted
/// passive alert, a proof the gate dismissed and an agent's `claimed` evidence. Verified
/// records and levels an operator chose are left alone.
const MIGRATION_0031_NAME: &str = "0031_evidence_is_a_claim_until_proven";
const MIGRATION_0031_SQL: &str = r#"
DROP TRIGGER trg_findings_after_delete_cleanup;
CREATE TABLE finding_evidence_l1 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL,
    traffic_id INTEGER NOT NULL,
    poe_level TEXT NOT NULL DEFAULT 'L1',
    note TEXT NOT NULL DEFAULT '',
    created_at_ms INTEGER NOT NULL
);
INSERT INTO finding_evidence_l1 (id, finding_id, traffic_id, poe_level, note, created_at_ms)
    SELECT id, finding_id, traffic_id, poe_level, note, created_at_ms FROM finding_evidence;
DROP TABLE finding_evidence;
ALTER TABLE finding_evidence_l1 RENAME TO finding_evidence;
CREATE INDEX idx_finding_evidence_traffic ON finding_evidence(traffic_id);
CREATE TRIGGER trg_findings_after_delete_cleanup
AFTER DELETE ON findings
BEGIN
    DELETE FROM finding_retests WHERE finding_id = OLD.id;
    DELETE FROM finding_evidence WHERE finding_id = OLD.id;
    DELETE FROM finding_triage WHERE finding_id = OLD.id;
END;
UPDATE finding_evidence SET poe_level = 'L1'
WHERE poe_level = 'claimed'
   OR (poe_level = 'L2' AND finding_id IN (
        SELECT finding_id FROM finding_triage
        WHERE poe_level = 'L2' AND triage_status = 'pending'
          AND verification_note = 'Promoted from live Passive Security Scanner.'));
UPDATE finding_triage SET poe_level = 'L1'
WHERE poe_level = 'L2' AND triage_status = 'pending'
  AND (verification_note = 'Promoted from live Passive Security Scanner.'
       OR verification_note LIKE 'Dismissed: %');
"#;

/// A finding's fingerprint says the method, which an older Penta does not match: it would add
/// each such finding again. Stored keys are rewritten as findings are reported.
const MIGRATION_0040_NAME: &str = "0040_finding_identity";
const MIGRATION_0040_SQL: &str = "-- keys rewritten by store::identity\n";

/// The account whose testing browser sent the exchange; empty for every other exchange.
const MIGRATION_0041_NAME: &str = "0041_traffic_account";
const MIGRATION_0041_SQL: &str = r#"
ALTER TABLE traffic_exchanges ADD COLUMN account TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_traffic_account ON traffic_exchanges(account) WHERE account <> '';
"#;

/// The paired device that sent the exchange, by the name the person gave it; empty for every
/// other exchange. A device is not an account, so it has a column of its own.
const MIGRATION_0042_NAME: &str = "0042_traffic_device";
const MIGRATION_0042_SQL: &str = r#"
ALTER TABLE traffic_exchanges ADD COLUMN device TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_traffic_device ON traffic_exchanges(device) WHERE device <> '';
"#;

/// The port of a finding an earlier Penta stored is read from its evidence.
const MIGRATION_0044_NAME: &str = "0044_finding_evidence_index";
const MIGRATION_0044_SQL: &str =
    "CREATE INDEX idx_finding_evidence_finding ON finding_evidence(finding_id);";

/// Bodies may be stored compressed, which an older Penta would call damaged.
const MIGRATION_0045_NAME: &str = "0045_compressed_blobs";
const MIGRATION_0045_SQL: &str = "-- written by blobs::pack\n";

const MIGRATIONS: &[(&str, &str)] = &[
    (MIGRATION_0001_NAME, MIGRATION_0001_SQL),
    (MIGRATION_0002_NAME, MIGRATION_0002_SQL),
    (MIGRATION_0003_NAME, MIGRATION_0003_SQL),
    (MIGRATION_0004_NAME, MIGRATION_0004_SQL),
    (MIGRATION_0005_NAME, MIGRATION_0005_SQL),
    (MIGRATION_0006_NAME, MIGRATION_0006_SQL),
    (MIGRATION_0007_NAME, MIGRATION_0007_SQL),
    (MIGRATION_0008_NAME, MIGRATION_0008_SQL),
    (MIGRATION_0009_NAME, MIGRATION_0009_SQL),
    (MIGRATION_0010_NAME, MIGRATION_0010_SQL),
    (MIGRATION_0011_NAME, MIGRATION_0011_SQL),
    (
        traffic_query::MIGRATION_0012_NAME,
        traffic_query::MIGRATION_0012_SQL,
    ),
    (
        ws_history::MIGRATION_0013_NAME,
        ws_history::MIGRATION_0013_SQL,
    ),
    (
        organizer::MIGRATION_0015_NAME,
        organizer::MIGRATION_0015_SQL,
    ),
    (issues::MIGRATION_0016_NAME, issues::MIGRATION_0016_SQL),
    (MIGRATION_0017_NAME, MIGRATION_0017_SQL),
    (MIGRATION_0018_NAME, MIGRATION_0018_SQL),
    (MIGRATION_0019_NAME, MIGRATION_0019_SQL),
    (
        code_review::MIGRATION_0020_NAME,
        code_review::MIGRATION_0020_SQL,
    ),
    (
        traffic_query::MIGRATION_0021_NAME,
        traffic_query::MIGRATION_0021_SQL,
    ),
    (
        ws_history::MIGRATION_0022_NAME,
        ws_history::MIGRATION_0022_SQL,
    ),
    (issues::MIGRATION_0023_NAME, issues::MIGRATION_0023_SQL),
    (
        organizer::MIGRATION_0024_NAME,
        organizer::MIGRATION_0024_SQL,
    ),
    (
        traffic_query::MIGRATION_0025_NAME,
        traffic_query::MIGRATION_0025_SQL,
    ),
    (
        traffic_query::MIGRATION_0026_NAME,
        traffic_query::MIGRATION_0026_SQL,
    ),
    (review::MIGRATION_0027_NAME, review::MIGRATION_0027_SQL),
    (
        finding_priority::MIGRATION_0029_NAME,
        finding_priority::MIGRATION_0029_SQL,
    ),
    (imports::MIGRATION_0030_NAME, imports::MIGRATION_0030_SQL),
    // The ledger goes by name: a database that took 0032 first still gets 0031.
    (MIGRATION_0031_NAME, MIGRATION_0031_SQL),
    (
        attachments::MIGRATION_0032_NAME,
        attachments::MIGRATION_0032_SQL,
    ),
    (retest::MIGRATION_0033_NAME, retest::MIGRATION_0033_SQL),
    (
        ws_history::MIGRATION_0034_NAME,
        ws_history::MIGRATION_0034_SQL,
    ),
    (subjects::MIGRATION_0035_NAME, subjects::MIGRATION_0035_SQL),
    (
        model_sends::MIGRATION_0036_NAME,
        model_sends::MIGRATION_0036_SQL,
    ),
    (verdicts::MIGRATION_0037_NAME, verdicts::MIGRATION_0037_SQL),
    (verdicts::MIGRATION_0038_NAME, verdicts::MIGRATION_0038_SQL),
    (logins::MIGRATION_0039_NAME, logins::MIGRATION_0039_SQL),
    (MIGRATION_0040_NAME, MIGRATION_0040_SQL),
    (MIGRATION_0041_NAME, MIGRATION_0041_SQL),
    (MIGRATION_0042_NAME, MIGRATION_0042_SQL),
    (MIGRATION_0044_NAME, MIGRATION_0044_SQL),
    (MIGRATION_0045_NAME, MIGRATION_0045_SQL),
];

const MIGRATION_LEDGER_SQL: &str = "CREATE TABLE IF NOT EXISTS schema_migrations (
    name TEXT PRIMARY KEY,
    checksum TEXT NOT NULL,
    applied_at_ms INTEGER NOT NULL
);";

/// Maximum input byte length accepted for an FTS5 search query before truncation (CWE-400).
pub const MAX_FTS_QUERY_BYTES: usize = 1_024;
/// Maximum whitespace-separated tokens accepted for an FTS5 search query (CWE-400).
pub const MAX_FTS_QUERY_TOKENS: usize = 32;
/// Hard upper bound for SQL `LIMIT` clauses across store listing/search queries (OWASP API4).
pub const MAX_QUERY_LIMIT: usize = 10_000;
const MAX_QUERY_LIMIT_I64: i64 = 10_000;
/// Hard upper bound for `list_llm_telemetry` query results.
pub const MAX_LLM_TELEMETRY_LIMIT: usize = 2_000;
/// Hard upper bound for `list_binary_triage_reports` query results.
pub const MAX_BINARY_TRIAGE_LIMIT: usize = 500;

/// Every `(table, column)` that names a blob by hash; each column is indexed (migration
/// 0025), so a deletion checks its blobs with one lookup per hash and column.
const BLOB_REFERENCES: [(&str, &str); 8] = [
    ("traffic_exchanges", "request_blob_hash"),
    ("traffic_exchanges", "response_blob_hash"),
    ("poc_replays", "evidence_blob_hash"),
    ("websocket_frames", "payload_blob_hash"),
    ("finding_retests", "evidence_blob_hash"),
    ("organizer_items", "request_blob_hash"),
    ("organizer_items", "response_blob_hash"),
    ("finding_attachments", "blob_hash"),
];

/// The number a migration's name starts with: the schema it brings a database to.
fn schema_number(name: &str) -> u32 {
    name.split('_')
        .next()
        .and_then(|digits| digits.parse().ok())
        .unwrap_or(0)
}

/// Refuse a database that a newer Penta migrated, before anything is written to it: this
/// build does not know what the newer schema expects of its writers.
pub(crate) fn refuse_newer_schema(conn: &Connection) -> Result<(), StoreError> {
    // Damage in the pages that hold the schema shows here first.
    let damaged = |err: rusqlite::Error| match err.sqlite_error_code() {
        Some(rusqlite::ErrorCode::DatabaseCorrupt) => StoreError::Damaged(err.to_string()),
        _ => StoreError::Sqlite(err),
    };
    let ledger: bool = conn
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master
             WHERE type = 'table' AND name = 'schema_migrations')",
            [],
            |row| row.get(0),
        )
        .map_err(damaged)?;
    if !ledger {
        return Ok(());
    }
    let mut applied = conn
        .prepare("SELECT name FROM schema_migrations")
        .map_err(damaged)?;
    let newest = applied
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(damaged)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(damaged)?
        .into_iter()
        .filter(|name| !MIGRATIONS.iter().any(|(known, _)| known == name))
        .map(|name| schema_number(&name))
        .max();
    match newest {
        None => Ok(()),
        Some(found) => Err(StoreError::NewerSchema {
            found,
            supported: MIGRATIONS.last().map_or(0, |(name, _)| schema_number(name)),
            app: env!("CARGO_PKG_VERSION"),
        }),
    }
}

/// Refuse a database whose pages or write-ahead log do not add up (`PRAGMA quick_check`).
/// A check that could not run, because the database is busy or the disk failed, says nothing
/// about damage.
fn check_integrity(conn: &Connection) -> Result<(), StoreError> {
    let verdict: String = conn
        .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
        .map_err(|e| match e.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase) => {
                StoreError::Damaged(e.to_string())
            }
            _ => StoreError::Sqlite(e),
        })?;
    if verdict.eq_ignore_ascii_case("ok") {
        Ok(())
    } else {
        Err(StoreError::Damaged(verdict))
    }
}

/// Apply the migrations `wanted` that `conn` lacks, in order.
fn migrate(conn: &mut Connection, wanted: impl Fn(&str) -> bool) -> Result<(), StoreError> {
    conn.execute_batch(MIGRATION_LEDGER_SQL)?;
    for &(name, sql) in MIGRATIONS {
        if !wanted(name) {
            continue;
        }
        // 0017 rewrites rows in the transaction that records it, so a crash can never
        // leave it marked applied with rows still in the legacy form.
        let applied = if name == MIGRATION_0017_NAME {
            apply_migration_with(conn, name, sql, convert_legacy_header_rows)?
        } else {
            apply_migration(conn, name, sql)?
        };
        if applied && name == traffic_query::MIGRATION_0012_NAME {
            traffic_query::backfill_traffic_metadata(conn)?;
        }
    }
    Ok(())
}

fn has_migration_ledger(conn: &Connection) -> Result<bool, StoreError> {
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master
         WHERE type = 'table' AND name = 'schema_migrations')",
        [],
        |row| row.get(0),
    )?)
}

/// Whether an existing database lacks a migration this build would apply to it.
///
/// # Errors
/// For an applied migration whose checksum is not this build's.
fn upgrade_pending(conn: &Connection) -> Result<bool, StoreError> {
    if !has_migration_ledger(conn)? {
        return Ok(false);
    }
    let mut applied = conn.prepare("SELECT checksum FROM schema_migrations WHERE name = ?1")?;
    let mut pending = false;
    for &(name, sql) in MIGRATIONS {
        match applied
            .query_row([name], |row| row.get::<_, String>(0))
            .optional()?
        {
            Some(recorded) if recorded != migration_checksum(sql) => {
                return Err(StoreError::MigrationChecksumMismatch {
                    name: name.to_string(),
                });
            }
            Some(_) => {}
            None => pending = true,
        }
    }
    Ok(pending)
}

fn migration_checksum(sql: &str) -> String {
    blake3::hash(sql.as_bytes()).to_hex().to_string()
}

fn with_damage_advice(error: StoreError, path: &Path) -> StoreError {
    match error {
        StoreError::Damaged(what) => {
            StoreError::Damaged(format!("{what}. {}", backup::damage_advice(path)))
        }
        other => other,
    }
}

/// The `workspace_kv` key the authorization checks' settings are saved under.
pub const AUTHZ_SETTINGS_KEY: &str = "authz_settings";

/// The blob a verified finding's replay row names: the hashes of the observations that prove it.
/// Those blobs are referenced for as long as the row names the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofManifest {
    pub attack: String,
    pub control: Option<String>,
    pub replay: Option<String>,
}

/// The observations the evidence blob `hash` names: none when it is not a proof manifest.
fn manifest_children(
    blobs: &crate::blobs::BlobStore,
    hash: &str,
) -> Result<impl Iterator<Item = String> + use<>, crate::blobs::BlobError> {
    let manifest = match blobs.get(hash) {
        Ok(bytes) => serde_json::from_slice::<ProofManifest>(&bytes).ok(),
        // Not a blob name, so no blob.
        Err(crate::blobs::BlobError::InvalidHash(_)) => None,
        Err(err) => return Err(err),
    };
    Ok(manifest
        .into_iter()
        .flat_map(|m| [Some(m.attack), m.control, m.replay])
        .flatten())
}

/// The observations named by the proof manifests among the replay rows. A manifest that cannot
/// be read is an error: what reads this removes or drops what it misses. A deletion asks before
/// it deletes a row, so that error leaves everything in place.
fn proof_observations(
    conn: &Connection,
    blobs: &crate::blobs::BlobStore,
) -> Result<Vec<String>, StoreError> {
    let mut out = Vec::new();
    for hash in evidence_hashes(conn)? {
        match manifest_children(blobs, &hash) {
            Ok(children) => out.extend(children),
            Err(source) => {
                let finding = conn.query_row(
                    "SELECT finding_id FROM poc_replays WHERE evidence_blob_hash = ?1 LIMIT 1",
                    [&hash],
                    |row| row.get(0),
                )?;
                return Err(StoreError::ProofManifest {
                    hash,
                    finding,
                    source,
                });
            }
        }
    }
    Ok(out)
}

/// The blobs the replay rows name.
fn evidence_hashes(conn: &Connection) -> Result<Vec<String>, StoreError> {
    let mut stmt = conn.prepare(&blob_reference_query(("poc_replays", "evidence_blob_hash")))?;
    let hashes = stmt
        .query_map([], |r| r.get(0))?
        .collect::<Result<Vec<String>, _>>()?;
    Ok(hashes)
}

/// The query listing every hash `table.column` names.
fn blob_reference_query((table, column): (&str, &str)) -> String {
    format!("SELECT {column} FROM {table} WHERE {column} IS NOT NULL")
}

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("{0}")]
    Ledger(String),
    #[error("migration checksum mismatch for '{name}'")]
    MigrationChecksumMismatch { name: String },
    #[error("invalid retest verdict '{0}': expected one of {names}", names = RetestVerdict::names())]
    InvalidRetestVerdict(String),
    #[error("finding '{0}' not found")]
    FindingNotFound(String),
    /// [`WorkspaceStore::record_proven_finding`] would have written over it.
    #[error("finding '{id}' already holds a result this proof does not replace")]
    FindingHeld {
        id: String,
        /// The stored finding is of the bug that was being proven.
        same_bug: bool,
    },
    #[error("traffic exchange '{0}' not found")]
    TrafficNotFound(i64),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("invalid hypothesis transition: {0}")]
    InvalidHypothesisTransition(String),
    #[error(
        "workspace database failed its integrity check: {0}. Restore the workspace from a \
         backup or an archive, or run `penta-cli doctor` for details"
    )]
    Damaged(String),
    #[error("workspace database needs an upgrade: open it once with a command that writes")]
    NeedsUpgrade,
    #[error("backup: {0}")]
    Backup(String),
    #[error(
        "this workspace was written by a newer Penta: it has database schema {found}, and this \
         Penta ({app}) knows schemas up to {supported}. Nothing was changed. Open it with a \
         newer Penta, or restore a backup made before it was upgraded"
    )]
    NewerSchema {
        found: u32,
        supported: u32,
        app: &'static str,
    },
    #[error(
        "proof manifest {hash} cannot be read, so the blobs it names are unknown and nothing was \
         removed: {source}. Restore that file under blobs/ from a workspace archive, or delete \
         the finding {finding} that holds it"
    )]
    ProofManifest {
        hash: String,
        finding: String,
        source: crate::blobs::BlobError,
    },
}

impl StoreError {
    /// Another connection held the database for longer than a write waits for it.
    #[must_use]
    pub fn is_busy(&self) -> bool {
        matches!(
            self,
            Self::Sqlite(rusqlite::Error::SqliteFailure(e, _))
                if matches!(
                    e.code,
                    rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                )
        )
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficScheme {
    Http,
    Https,
    #[default]
    Unknown,
}

impl TrafficScheme {
    #[must_use]
    pub fn from_scheme(scheme: &str) -> Self {
        if scheme.eq_ignore_ascii_case("https") {
            Self::Https
        } else if scheme.eq_ignore_ascii_case("http") {
            Self::Http
        } else {
            Self::Unknown
        }
    }

    #[must_use]
    pub const fn as_http_str(self) -> Option<&'static str> {
        match self {
            Self::Http => Some("http"),
            Self::Https => Some("https"),
            Self::Unknown => None,
        }
    }
}

impl rusqlite::types::FromSql for TrafficScheme {
    fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        Ok(Self::from_scheme(value.as_str()?))
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficTool {
    Proxy,
    Repeater,
    Intruder,
    Scanner,
    Crawler,
    Sequencer,
    Discovery,
    Import,
    Agent,
    Authz,
    /// A step of a session rule's login.
    Login,
    /// A request of a script a person ran.
    Script,
    #[default]
    Unknown,
}

impl TrafficTool {
    const fn as_db_str(self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::Repeater => "repeater",
            Self::Intruder => "intruder",
            Self::Scanner => "scanner",
            Self::Crawler => "crawler",
            Self::Sequencer => "sequencer",
            Self::Discovery => "discovery",
            Self::Import => "import",
            Self::Agent => "agent",
            Self::Authz => "authz",
            Self::Login => "login",
            Self::Script => "script",
            Self::Unknown => "",
        }
    }
}

impl rusqlite::types::FromSql for TrafficTool {
    fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        Ok(match value.as_str()? {
            "proxy" => Self::Proxy,
            "repeater" => Self::Repeater,
            "intruder" => Self::Intruder,
            "scanner" => Self::Scanner,
            "crawler" => Self::Crawler,
            "sequencer" => Self::Sequencer,
            "discovery" => Self::Discovery,
            "import" => Self::Import,
            "agent" => Self::Agent,
            "authz" => Self::Authz,
            "login" => Self::Login,
            "script" => Self::Script,
            _ => Self::Unknown,
        })
    }
}

/// Lifecycle of a recorded exchange. Live proxy exchanges are written `Pending` when the request
/// goes upstream (or is held at Intercept) and finish in one of the other states.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficState {
    Pending,
    #[default]
    Complete,
    /// Ended without a usable response (upstream error, client gone, proxy error).
    Failed,
    /// The operator dropped the request or the response at Intercept.
    Dropped,
    /// Still pending when the process stopped.
    Interrupted,
}

impl TrafficState {
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Complete => "complete",
            Self::Failed => "failed",
            Self::Dropped => "dropped",
            Self::Interrupted => "interrupted",
        }
    }
}

impl rusqlite::types::FromSql for TrafficState {
    fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        Ok(match value.as_str()? {
            "pending" => Self::Pending,
            "failed" => Self::Failed,
            "dropped" => Self::Dropped,
            "interrupted" => Self::Interrupted,
            _ => Self::Complete,
        })
    }
}

/// How many exchanges of one address [`WorkspaceStore::newest_page_as_sent`] looks through for
/// one of the same session before it takes the best it has.
const MAX_FITS_LOOKED_AT: usize = 1000;

/// How well an exchange goes with a session, from worst to best.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SessionFit {
    /// It was sent for someone else, or Penta cannot tell.
    Other,
    /// It says nothing the session would not, but less: it may have been sent signed out.
    Less,
    /// It says all the session would and something the session does not know, such as a cookie a
    /// script set later.
    More,
    Same,
}

/// Persisted traffic exchange metadata row (raw bodies live in `BlobStore`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficRecord {
    pub id: i64,
    pub timestamp_ms: i64,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status_code: u16,
    pub request_blob_hash: Option<String>,
    pub response_blob_hash: Option<String>,
    pub request_headers_json: String,
    pub response_headers_json: String,
    #[serde(default)]
    pub scheme: TrafficScheme,
    #[serde(default)]
    pub tool: TrafficTool,
    /// Protocol of the recorded exchange: "HTTP/1.0" | "HTTP/1.1" | "HTTP/2"; "" when unknown.
    #[serde(default)]
    pub http_version: String,
    #[serde(default)]
    pub state: TrafficState,
    /// Why the exchange ended without a normal response; "" for complete and pending rows.
    #[serde(default)]
    pub state_reason: String,
    /// The request had a body and History does not hold it, so the request cannot be judged or
    /// sent again as it was.
    #[serde(default)]
    pub request_body_missing: bool,
}

impl TrafficRecord {
    /// The stored response body is less than what the server had to send: it broke off on the
    /// way or History kept its start only. What is in it was received; nothing in it being
    /// missing means anything.
    #[must_use]
    pub fn response_body_cut(&self) -> bool {
        [CUT_BODY_REASON, CAPTURE_CUT_REASON]
            .iter()
            .any(|reason| self.state_reason.contains(reason))
    }

    /// A rule of Penta's gave this answer: no server was asked, so it says nothing of the site.
    #[must_use]
    pub fn answered_by_penta(&self) -> bool {
        self.state_reason.starts_with(ANSWERED_REASON)
    }

    /// Take from a login step's row what an agent is not shown: its headers and bodies. The
    /// method, the address and the status stay.
    pub fn hide_login_step(&mut self) {
        if self.tool == TrafficTool::Login {
            self.request_headers_json = "[]".to_string();
            self.response_headers_json = "[]".to_string();
            self.request_blob_hash = None;
            self.response_blob_hash = None;
        }
    }
}

/// Persisted finding record anchored to an asset and captured HTTP exchange.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingRecord {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub vuln_class: String,
    pub status: String,
    pub asset_id: Option<String>,
    pub traffic_id: Option<i64>,
    pub summary: String,
    pub poc_script: Option<String>,
    pub created_at_ms: i64,
}

/// Full-text search hit across HTTP headers, URLs, and request/response bodies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficSearchHit {
    pub record: TrafficRecord,
    pub matched_excerpt: String,
}

/// Persisted proxy rewrite rule record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedRewriteRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub priority: i32,
    pub rule_json: String,
    pub updated_at_ms: i64,
}

/// Persisted LLM turn for deterministic audit & replay (`llmrec`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmTurnRecord {
    pub id: i64,
    pub session_id: String,
    pub turn_index: i64,
    pub timestamp_ms: i64,
    pub provider: String,
    pub model: String,
    pub request_json: String,
    pub response_json: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
}

/// One decision of the approval audit trail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalHistoryRecord {
    pub id: i64,
    pub timestamp_ms: i64,
    pub action_summary: String,
    pub risk: String,
    /// `allow`, `ask` or `deny`.
    pub decision: String,
    pub decided_by: String,
}

/// Persisted command/tool approval rule (`string`, `regex`, or AST `argv_prefix`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRuleRecord {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub match_kind: String,
    pub pattern: String,
    pub action: String,
    pub created_at_ms: i64,
}

/// Persisted assessment coverage ledger row (`reported`, `no_issue_found`, `ruled_out`, `not_applicable`, `needs_followup`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageEntryRecord {
    pub id: String,
    pub surface: String,
    pub risk_area: String,
    pub outcome: String,
    pub evidence: String,
    pub reason: String,
    pub updated_at_ms: i64,
}

/// Persisted verification retest verdict for an existing finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingRetestRecord {
    pub id: i64,
    pub finding_id: String,
    pub timestamp_ms: i64,
    pub verdict: String,
    pub status_code: Option<u16>,
    pub summary: String,
    pub evidence_blob_hash: Option<String>,
    /// `person` or `run`; empty for a row from before this was kept.
    #[serde(default)]
    pub given_by: String,
}

/// Persisted planner hypothesis row with explicit close/reopen evidence tracking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HypothesisRecord {
    pub id: String,
    pub hypothesis: String,
    pub direction: String,
    pub status: String,
    pub close_reason: String,
    pub new_evidence: String,
    pub reopen_reason: String,
    pub updated_at_ms: i64,
}

/// Persisted PoC replay execution receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PocReplayRecord {
    pub id: i64,
    pub finding_id: String,
    pub timestamp_ms: i64,
    pub passed: bool,
    pub exit_code: i32,
    pub evidence_blob_hash: Option<String>,
}

/// Result of verifying all referenced BLAKE3 blobs in a workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityReport {
    pub checked_blobs: usize,
    pub missing_or_corrupt: Vec<String>,
}

/// What [`WorkspaceStore::import_finding`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Imported {
    Added,
    /// A finding had the fingerprint.
    Known,
    /// The one that had it opened again.
    Reopened,
}

/// Serialized SQLite WAL ledger for a single Penta workspace.
#[derive(Clone)]
pub struct WorkspaceStore {
    conn: Arc<Mutex<Connection>>,
    /// Reads a stored body whole, for searches past the indexed start of one.
    body_reader: Option<BodyReader>,
    /// What reading bodies answered, by query and exchange.
    body_verdicts: BodyVerdicts,
    /// The first value a sort read from each exchange.
    first_values: FirstValues,
    /// Shared by every clone: what recording has lost.
    health: Arc<recording::Health>,
    purge_notice: Arc<std::sync::Mutex<Option<PurgedBackups>>>,
    /// Why the last backup found the database damaged.
    damage: Arc<std::sync::Mutex<Option<String>>>,
    /// Stands in for the login secrets file of a workspace that is no file.
    secrets: Arc<std::sync::Mutex<Vec<u8>>>,
    /// Tells [`Self::watch_assets`] of each asset written; shared by every clone.
    new_assets: tokio::sync::broadcast::Sender<AssetNode>,
    /// The account this handle's exchanges are recorded under ([`Self::recording_as`]).
    account: Option<Arc<str>>,
    /// The paired device its exchanges are recorded from ([`Self::recording_from_device`]).
    device: Option<Arc<str>>,
}

/// How many written assets a watcher may be behind before the oldest are dropped.
const ASSET_FEED_CAPACITY: usize = 1024;

fn asset_feed() -> tokio::sync::broadcast::Sender<AssetNode> {
    tokio::sync::broadcast::Sender::new(ASSET_FEED_CAPACITY)
}

/// `(query, traffic id)` to the hash of the row's columns and whether the row is kept.
type BodyVerdicts = Arc<Mutex<HashMap<(u64, i64), (u64, Option<bool>)>>>;

/// `(rule, traffic id)` to the value; with the hash of what it was read from while the row can
/// still change.
type FirstValues = Arc<Mutex<HashMap<(u64, i64), (Option<u64>, Option<String>)>>>;

/// Given a stored body's blob hash and its `Content-Encoding`: the whole decoded body, or
/// `None` when it cannot be read to its last byte.
pub type BodyReader = Arc<dyn Fn(&str, Option<&str>) -> Option<Vec<u8>> + Send + Sync>;

impl std::fmt::Debug for WorkspaceStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkspaceStore").finish_non_exhaustive()
    }
}

impl WorkspaceStore {
    /// Search and filter expressions read whole bodies through `reader`; without one, an
    /// exchange whose indexed text is only the start of a body is counted as unread.
    #[must_use]
    pub fn with_body_reader(mut self, reader: BodyReader) -> Self {
        self.body_reader = Some(reader);
        self.body_verdicts = BodyVerdicts::default();
        self.first_values = FirstValues::default();
        self
    }

    /// A handle that records every exchange it writes as sent by the account `name`.
    #[must_use]
    pub fn recording_as(&self, name: &str) -> Self {
        Self {
            account: Some(Arc::from(name)),
            ..self.clone()
        }
    }

    /// A handle that records every exchange it writes as sent from the device `name`.
    #[must_use]
    pub fn recording_from_device(&self, name: &str) -> Self {
        Self {
            device: Some(Arc::from(name)),
            ..self.clone()
        }
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref();
        // Opening would create an empty database where the restored one belongs.
        crate::archive::refuse_interrupted_restore(path)?;
        #[cfg(unix)]
        ensure_private_db_file(path)?;
        let conn = Connection::open(path)?;
        let mut store = Self::configure_and_migrate(conn, Some(path))
            .map_err(|e| with_damage_advice(e, path))?;
        store.health = Arc::new(recording::Health::in_dir(path.parent()));
        #[cfg(unix)]
        restrict_db_file_permissions(path)?;
        Ok(store)
    }

    /// [`Self::open`] for a process that does not have the workspace to itself: it never
    /// creates or upgrades a database, since others may be working in it.
    ///
    /// # Errors
    /// [`StoreError::NeedsUpgrade`] when the database is missing or a migration is.
    pub fn open_current(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref();
        if Self::needs_upgrade(path)? {
            return Err(StoreError::NeedsUpgrade);
        }
        #[cfg(unix)]
        ensure_private_db_file(path)?;
        let conn = Connection::open(path)?;
        let mut store = Self::configure(conn).map_err(|e| with_damage_advice(e, path))?;
        store.health = Arc::new(recording::Health::in_dir(path.parent()));
        #[cfg(unix)]
        restrict_db_file_permissions(path)?;
        Ok(store)
    }

    /// Whether opening the database at `path` would create or upgrade it. Nothing is changed.
    ///
    /// # Errors
    /// For a database that cannot be read, or that a newer Penta wrote.
    pub fn needs_upgrade(path: impl AsRef<Path>) -> Result<bool, StoreError> {
        let path = path.as_ref();
        crate::archive::refuse_interrupted_restore(path)?;
        if !path.is_file() {
            return Ok(true);
        }
        let conn = existing_connection(path)?;
        refuse_newer_schema(&conn).map_err(|e| with_damage_advice(e, path))?;
        Ok(!has_migration_ledger(&conn)? || upgrade_pending(&conn)?)
    }

    /// Mark what was left `Pending` in the database at `path` `Interrupted`, as
    /// [`Self::interrupt_pending_traffic`] does, without opening it as a store.
    ///
    /// # Errors
    /// When the database cannot be written.
    pub fn interrupt_pending_at(path: impl AsRef<Path>) -> Result<usize, StoreError> {
        interrupt_pending(&existing_connection(path.as_ref())?, false)
    }

    /// Open an existing database without changing it, for a process that only reads beside the
    /// workspace's writer.
    ///
    /// # Errors
    /// [`StoreError::NeedsUpgrade`] when a migration is missing.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let conn = Self::read_only_connection(path.as_ref())?;
        check_integrity(&conn).map_err(|e| with_damage_advice(e, path.as_ref()))?;
        refuse_newer_schema(&conn)?;
        {
            let mut applied = conn.prepare("SELECT 1 FROM schema_migrations WHERE name = ?1")?;
            for (name, _) in MIGRATIONS {
                if !applied.exists([name])? {
                    return Err(StoreError::NeedsUpgrade);
                }
            }
        }
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            body_reader: None,
            body_verdicts: BodyVerdicts::default(),
            first_values: FirstValues::default(),
            health: Arc::default(),
            purge_notice: Arc::default(),
            damage: Arc::default(),
            secrets: Arc::default(),
            new_assets: asset_feed(),
            account: None,
            device: None,
        })
    }

    /// One value of the workspace's key-value table, read without checking or changing the
    /// database: for a glance at a workspace that is not being opened.
    pub fn peek_kv(path: impl AsRef<Path>, key: &str) -> Result<Option<String>, StoreError> {
        Self::open_to_read(path)?.get_kv(key)
    }

    /// [`Self::peek_kv`] with what is off because it was not allowed on this machine: to tell a
    /// person about it, never to act on.
    pub fn peek_stored_kv(path: impl AsRef<Path>, key: &str) -> Result<Option<String>, StoreError> {
        Self::open_to_read(path)?.stored_kv(key)
    }

    /// The database as it is, without migrating it; only reads work.
    fn open_to_read(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Ok(Self {
            conn: Arc::new(Mutex::new(Self::read_only_connection(path)?)),
            body_reader: None,
            body_verdicts: BodyVerdicts::default(),
            first_values: FirstValues::default(),
            health: Arc::default(),
            purge_notice: Arc::default(),
            damage: Arc::default(),
            secrets: Arc::default(),
            new_assets: asset_feed(),
            account: None,
            device: None,
        })
    }

    fn read_only_connection(path: impl AsRef<Path>) -> Result<Connection, StoreError> {
        let conn = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.execute_batch("PRAGMA busy_timeout = 5000;")?;
        refuse_newer_schema(&conn)?;
        Ok(conn)
    }

    /// A new database at `path` with only the migrations in `only` (all, when `None`), for
    /// salvage to copy rows of that schema into.
    fn create_with_migrations(path: &Path, only: Option<&[String]>) -> Result<(), StoreError> {
        #[cfg(unix)]
        ensure_private_db_file(path)?;
        let mut conn = Connection::open(path)?;
        migrate(&mut conn, |name| {
            only.is_none_or(|only| only.iter().any(|n| n == name))
        })
    }

    /// Run the migrations `path` lacks, without the copy made before an upgrade: for a
    /// database that salvage has just written.
    fn open_upgrading(path: &Path) -> Result<Self, StoreError> {
        Self::configure_and_migrate(Connection::open(path)?, None)
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        Self::configure_and_migrate(conn, None)
    }

    /// `file` is the database on disk, backed up before an upgrade of its schema.
    fn configure_and_migrate(conn: Connection, file: Option<&Path>) -> Result<Self, StoreError> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        // Before the first statement that writes, `journal_mode` included.
        refuse_newer_schema(&conn)?;
        let upgrading = file.is_some() && upgrade_pending(&conn)?;
        if upgrading && let Some(file) = file {
            check_integrity(&conn)?;
            backup::before_upgrade(&conn, file)?;
        }
        let store = Self::configure(conn)?;
        migrate(
            &mut store
                .conn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            |_| true,
        )?;
        if let Some(file) = file {
            backup::after_upgrade(file)?;
        }
        Ok(store)
    }

    /// Set up a connection that writes, and check the database behind it.
    fn configure(mut conn: Connection) -> Result<Self, StoreError> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA secure_delete = ON;",
        )
        // Damage in the pages that hold the schema shows here, before the check below.
        .map_err(|err| match err.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseCorrupt) => StoreError::Damaged(err.to_string()),
            _ => StoreError::Sqlite(err),
        })?;
        check_integrity(&conn)?;
        // Other processes write too: a transaction that reads before it writes waits for its
        // turn at the start instead of failing when another wrote in between.
        conn.set_transaction_behavior(TransactionBehavior::Immediate);

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            body_reader: None,
            body_verdicts: BodyVerdicts::default(),
            first_values: FirstValues::default(),
            health: Arc::default(),
            purge_notice: Arc::default(),
            damage: Arc::default(),
            secrets: Arc::default(),
            new_assets: asset_feed(),
            account: None,
            device: None,
        })
    }

    /// Return whether SQLite `PRAGMA secure_delete` is active on this workspace connection.
    pub fn secure_delete_enabled(&self) -> Result<bool, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let enabled: i64 = conn.query_row("PRAGMA secure_delete", [], |row| row.get(0))?;
        Ok(enabled != 0)
    }

    pub fn applied_migrations(&self) -> Result<Vec<String>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare("SELECT name FROM schema_migrations ORDER BY name ASC")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn upsert_asset(&self, asset: &AssetNode, timestamp_ms: i64) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let kind = serde_json::to_string(&asset.kind)?;
        let meta = serde_json::to_string(&asset.metadata)?;
        conn.execute(
            "INSERT INTO assets (id, kind, label, metadata_json, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET kind = excluded.kind, label = excluded.label, metadata_json = excluded.metadata_json",
            params![asset.id, kind, asset.label, meta, timestamp_ms],
        )?;
        if self.new_assets.receiver_count() > 0 {
            // Fails only when the last watcher has just left.
            let _ = self.new_assets.send(asset.clone());
        }
        Ok(())
    }

    /// Every asset written from now on through this store or a clone of it, inserts and updates
    /// alike. A watcher that falls behind loses the oldest.
    #[must_use]
    pub fn watch_assets(&self) -> tokio::sync::broadcast::Receiver<AssetNode> {
        self.new_assets.subscribe()
    }

    /// The asset `id`, when the graph holds it.
    pub fn asset(&self, id: &str) -> Result<Option<AssetNode>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let row = conn
            .query_row(
                "SELECT kind, label, metadata_json FROM assets WHERE id = ?1",
                params![id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((kind, label, metadata)) = row else {
            return Ok(None);
        };
        Ok(Some(AssetNode {
            id: id.to_string(),
            kind: serde_json::from_str(&kind)?,
            label,
            metadata: serde_json::from_str(&metadata)?,
        }))
    }

    pub fn add_asset_edge(
        &self,
        source_id: &str,
        target_id: &str,
        relation: &str,
    ) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT OR IGNORE INTO asset_edges (source_id, target_id, relation) VALUES (?1, ?2, ?3)",
            params![source_id, target_id, relation],
        )?;
        Ok(())
    }

    /// Makes the assets whose metadata says they are of `plane`, and the edges between them, exactly
    /// those of `graph`, and keeps `record` (a key and its value) with them: all in one
    /// transaction, or nothing. Returns how many nodes and edges are new, and how many edges
    /// are gone.
    ///
    /// # Errors
    /// When the write fails.
    pub fn replace_asset_plane(
        &self,
        plane: &str,
        graph: &GraphSnapshot<AssetNode>,
        record: (&str, &str),
        timestamp_ms: i64,
    ) -> Result<(usize, usize, usize), StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut added = Vec::new();
        let (mut edges, mut gone) = (0, 0);
        {
            let mut old_nodes: HashSet<String> = tx
                .prepare("SELECT id FROM assets WHERE json_extract(metadata_json, '$.plane') = ?1")?
                .query_map(params![plane], |row| row.get(0))?
                .collect::<Result<_, _>>()?;
            let mut old_edges: HashSet<(String, String, String)> = tx
                .prepare(
                    "WITH plane AS
                       (SELECT id FROM assets WHERE json_extract(metadata_json, '$.plane') = ?1)
                     SELECT source_id, target_id, relation FROM asset_edges
                     WHERE source_id IN plane AND target_id IN plane",
                )?
                .query_map(params![plane], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })?
                .collect::<Result<_, _>>()?;
            let mut write = tx.prepare(
                "INSERT INTO assets (id, kind, label, metadata_json, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(id) DO UPDATE SET
                   kind = excluded.kind,
                   label = excluded.label,
                   metadata_json = excluded.metadata_json",
            )?;
            for node in &graph.nodes {
                let kind = serde_json::to_string(&node.kind)?;
                let meta = serde_json::to_string(&node.metadata)?;
                write.execute(params![node.id, kind, node.label, meta, timestamp_ms])?;
                if !old_nodes.remove(&node.id) {
                    added.push(node);
                }
            }
            let mut link = tx.prepare(
                "INSERT OR IGNORE INTO asset_edges (source_id, target_id, relation)
                 VALUES (?1, ?2, ?3)",
            )?;
            for edge in &graph.edges {
                let key = (
                    edge.source.clone(),
                    edge.target.clone(),
                    edge.relation.clone(),
                );
                if !old_edges.remove(&key) {
                    edges += link.execute(params![key.0, key.1, key.2])?;
                }
            }
            let mut unlink = tx.prepare(
                "DELETE FROM asset_edges
                 WHERE source_id = ?1 AND target_id = ?2 AND relation = ?3",
            )?;
            for (source, target, relation) in &old_edges {
                gone += unlink.execute(params![source, target, relation])?;
            }
            let mut forget = tx.prepare("DELETE FROM assets WHERE id = ?1")?;
            for id in &old_nodes {
                forget.execute(params![id])?;
            }
            tx.execute(
                "INSERT INTO workspace_kv (key, value, updated_at_ms)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET
                   value = excluded.value,
                   updated_at_ms = excluded.updated_at_ms",
                params![record.0, record.1, timestamp_ms],
            )?;
        }
        tx.commit()?;
        if self.new_assets.receiver_count() > 0 {
            for node in &added {
                // Fails only when the last watcher has just left.
                let _ = self.new_assets.send((*node).clone());
            }
        }
        Ok((added.len(), edges, gone))
    }

    pub fn load_asset_graph(&self) -> Result<AssetGraph, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut graph = AssetGraph::new();
        let mut stmt = conn.prepare("SELECT id, kind, label, metadata_json FROM assets")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        for row in rows {
            let (id, kind_raw, label, meta_raw) = row?;
            let kind: AssetKind = serde_json::from_str(&kind_raw)?;
            let metadata: serde_json::Value = serde_json::from_str(&meta_raw)?;
            graph.upsert_node(AssetNode {
                id,
                kind,
                label,
                metadata,
            });
        }
        let mut edge_stmt =
            conn.prepare("SELECT source_id, target_id, relation FROM asset_edges")?;
        let edges = edge_stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        for edge in edges {
            let (src, dst, rel) = edge?;
            graph.connect(&src, &dst, rel);
        }
        Ok(graph)
    }

    pub fn upsert_exploration_node(
        &self,
        node: &ExplorationNode,
        updated_at_ms: i64,
    ) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let kind = serde_json::to_string(&node.kind)?;
        let status = serde_json::to_string(&node.status)?;
        conn.execute(
            "INSERT INTO exploration_nodes (id, kind, title, status, asset_anchor, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET title = excluded.title, status = excluded.status, asset_anchor = excluded.asset_anchor, updated_at_ms = excluded.updated_at_ms",
            params![node.id, kind, node.title, status, node.asset_anchor, updated_at_ms],
        )?;
        Ok(())
    }

    pub fn add_exploration_edge(
        &self,
        source_id: &str,
        target_id: &str,
        relation: &str,
    ) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT OR IGNORE INTO exploration_edges (source_id, target_id, relation) VALUES (?1, ?2, ?3)",
            params![source_id, target_id, relation],
        )?;
        Ok(())
    }

    pub fn load_exploration_graph(&self) -> Result<ExplorationGraph, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut graph = ExplorationGraph::new();
        let mut stmt =
            conn.prepare("SELECT id, kind, title, status, asset_anchor FROM exploration_nodes")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Option<String>>(4)?,
            ))
        })?;
        for row in rows {
            let (id, kind_raw, title, status_raw, asset_anchor) = row?;
            let kind: ExplorationKind = serde_json::from_str(&kind_raw)?;
            let status: ExplorationStatus = serde_json::from_str(&status_raw)?;
            graph.upsert_node(ExplorationNode {
                id,
                kind,
                title,
                status,
                asset_anchor,
            });
        }
        let mut edge_stmt =
            conn.prepare("SELECT source_id, target_id, relation FROM exploration_edges")?;
        let edges = edge_stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        for edge in edges {
            let (src, dst, rel) = edge?;
            graph.connect(&src, &dst, rel);
        }
        Ok(graph)
    }

    pub fn record_traffic(&self, record: &TrafficRecord) -> Result<i64, StoreError> {
        self.record_traffic_with_fts(record, "", "")
    }

    /// Persist a traffic exchange AND index its headers, URL, and text bodies into SQLite FTS5
    /// atomically inside a single transaction.
    pub fn record_traffic_with_fts(
        &self,
        record: &TrafficRecord,
        req_body_text: &str,
        resp_body_text: &str,
    ) -> Result<i64, StoreError> {
        self.record_traffic_timed(record, req_body_text, resp_body_text, None)
    }

    /// Like [`Self::record_traffic_with_fts`], also storing how long the exchange took.
    /// Response length, MIME class, page title and extension are derived here from the
    /// response headers and body, so every tool gets the same History columns.
    pub fn record_traffic_timed(
        &self,
        record: &TrafficRecord,
        req_body_text: &str,
        resp_body_text: &str,
        duration_ms: Option<u64>,
    ) -> Result<i64, StoreError> {
        let written = self.insert_traffic(record, req_body_text, resp_body_text, duration_ms);
        self.noted(written, recording::Unwritten::Lost)
    }

    /// Write the row of an exchange nothing has been sent for yet: one that fails means the
    /// caller refuses the request instead of sending it unrecorded.
    pub fn begin_traffic(
        &self,
        record: &TrafficRecord,
        req_body_text: &str,
    ) -> Result<i64, StoreError> {
        let written = self.insert_traffic(record, req_body_text, "", None);
        self.noted(written, recording::Unwritten::Refused)
    }

    fn insert_traffic(
        &self,
        record: &TrafficRecord,
        req_body_text: &str,
        resp_body_text: &str,
        duration_ms: Option<u64>,
    ) -> Result<i64, StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction()?;
        let id = insert_exchange(
            &tx,
            record,
            req_body_text,
            resp_body_text,
            duration_ms,
            self.account.as_deref(),
            self.device.as_deref(),
        )?;
        tx.commit()?;
        Ok(id)
    }

    /// Finish a `Pending` exchange recorded by [`Self::record_traffic_timed`]: every column
    /// (except the start timestamp) and its FTS row are replaced by `record`. A row another
    /// proxy's start marked `Interrupted` is finished too: the live exchange knows better.
    ///
    /// Returns `false` when the row is gone or already finished.
    pub fn complete_traffic(
        &self,
        id: i64,
        record: &TrafficRecord,
        req_body_text: &str,
        resp_body_text: &str,
        duration_ms: Option<u64>,
    ) -> Result<bool, StoreError> {
        let written = self.update_traffic(id, record, req_body_text, resp_body_text, duration_ms);
        self.noted(written, recording::Unwritten::Lost)
    }

    /// Show on a pending row what has come of a response that is still arriving. One that cannot
    /// be written is no loss yet: [`WorkspaceStore::complete_traffic`] writes the row again.
    pub fn show_arriving_traffic(
        &self,
        id: i64,
        record: &TrafficRecord,
        req_body_text: &str,
        resp_body_text: &str,
        duration_ms: Option<u64>,
    ) -> Result<bool, StoreError> {
        self.update_traffic(id, record, req_body_text, resp_body_text, duration_ms)
    }

    /// Name the body a held request will be sent with, before it goes: the pending row then
    /// holds what reaches the target. The body it replaces is queued for removal.
    pub fn set_pending_request_body(&self, id: i64, hash: &str) -> Result<(), StoreError> {
        let written = (|| {
            let mut conn = self
                .conn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let tx = conn.transaction()?;
            tx.execute(
                "INSERT INTO blob_removal_retries (hash, due_ms)
                 SELECT request_blob_hash, 0 FROM traffic_exchanges
                 WHERE id = ?1 AND state = 'pending'
                   AND request_blob_hash IS NOT NULL AND request_blob_hash IS NOT ?2
                 ON CONFLICT(hash) DO UPDATE SET due_ms = 0",
                params![id, hash],
            )?;
            tx.execute(
                "UPDATE traffic_exchanges SET request_blob_hash = ?2, request_body_missing = 0
                 WHERE id = ?1 AND state = 'pending'",
                params![id, hash],
            )?;
            tx.commit()?;
            Ok::<_, StoreError>(())
        })();
        self.noted(written, recording::Unwritten::Refused)
    }

    fn update_traffic(
        &self,
        id: i64,
        record: &TrafficRecord,
        req_body_text: &str,
        resp_body_text: &str,
        duration_ms: Option<u64>,
    ) -> Result<bool, StoreError> {
        let request_headers = normalized_headers_json(&record.request_headers_json);
        let response_headers = normalized_headers_json(&record.response_headers_json);
        let derived = traffic_query::derive_traffic_metadata(
            &record.path,
            record.status_code,
            &response_headers,
            Some(resp_body_text),
        );
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction()?;
        // A request body Intercept or a hook replaced after the pending row was written, or the
        // start of a response shown while it arrived, is named by nothing once the row
        // completes: queue it for removal (rolled back with the update when the row is no
        // longer pending).
        tx.execute(
            "INSERT INTO blob_removal_retries (hash, due_ms)
             SELECT response_blob_hash, 0 FROM traffic_exchanges
             WHERE id = ?1 AND state IN ('pending', 'interrupted')
               AND response_blob_hash IS NOT NULL AND response_blob_hash IS NOT ?2
             ON CONFLICT(hash) DO UPDATE SET due_ms = 0",
            params![id, record.response_blob_hash],
        )?;
        tx.execute(
            "INSERT INTO blob_removal_retries (hash, due_ms)
             SELECT request_blob_hash, 0 FROM traffic_exchanges
             WHERE id = ?1 AND state IN ('pending', 'interrupted')
               AND request_blob_hash IS NOT NULL AND request_blob_hash IS NOT ?2
             ON CONFLICT(hash) DO UPDATE SET due_ms = 0",
            params![id, record.request_blob_hash],
        )?;
        let changed = tx.execute(
            "UPDATE traffic_exchanges SET
                method = ?2, host = ?3, path = ?4, status_code = ?5, request_blob_hash = ?6,
                response_blob_hash = ?7, request_headers_json = ?8, response_headers_json = ?9,
                scheme = ?10, tool = ?11, response_length = ?12, mime_type = ?13, page_title = ?14,
                duration_ms = ?15, extension = ?16, http_version = ?17, state = ?18,
                state_reason = ?19, param_count = ?20, request_body_missing = ?21
             WHERE id = ?1 AND state IN ('pending', 'interrupted')",
            params![
                id,
                record.method,
                record.host,
                record.path,
                i64::from(record.status_code),
                record.request_blob_hash,
                record.response_blob_hash,
                request_headers,
                response_headers,
                record.scheme.as_http_str().unwrap_or_default(),
                record.tool.as_db_str(),
                derived.response_length,
                derived.mime_db_str(),
                derived.page_title,
                duration_ms.and_then(|d| i64::try_from(d).ok()),
                derived.extension,
                record.http_version,
                record.state.as_db_str(),
                record.state_reason,
                traffic_query::param_count(&record.path, &request_headers, req_body_text),
                record.request_body_missing,
            ],
        )?;
        if changed == 0 {
            return Ok(false);
        }
        tx.execute("DELETE FROM traffic_fts WHERE traffic_id = ?1", params![id])?;
        insert_traffic_fts(
            &tx,
            id,
            record,
            &request_headers,
            &response_headers,
            req_body_text,
            resp_body_text,
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// End a `Pending` (or wrongly `Interrupted`) exchange without a response (`Failed`,
    /// `Dropped`), keeping what was recorded when it started. Returns `false` when it was
    /// gone or already finished.
    pub fn finish_pending_traffic(
        &self,
        id: i64,
        state: TrafficState,
        reason: &str,
        duration_ms: Option<u64>,
    ) -> Result<bool, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let changed = conn.execute(
            "UPDATE traffic_exchanges SET state = ?2, state_reason = ?3, duration_ms = ?4
             WHERE id = ?1 AND state IN ('pending', 'interrupted')",
            params![
                id,
                state.as_db_str(),
                reason,
                duration_ms.and_then(|d| i64::try_from(d).ok()),
            ],
        )?;
        Ok(changed > 0)
    }

    /// Mark every `Pending` exchange `Interrupted`. Only for who has the workspace to itself:
    /// the rows then belong to processes that stopped mid-exchange.
    pub fn interrupt_pending_traffic(&self) -> Result<usize, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        interrupt_pending(&conn, false)
    }

    /// [`Self::interrupt_pending_traffic`] for the exchanges a proxy recorded, which only the
    /// one main of a workspace does: what other processes are sending stays pending.
    pub fn interrupt_pending_proxy_traffic(&self) -> Result<usize, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        interrupt_pending(&conn, true)
    }

    /// The ids of the exchanges recorded after `id`, newest first.
    pub fn traffic_ids_after(&self, id: i64) -> Result<Vec<i64>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt =
            conn.prepare("SELECT id FROM traffic_exchanges WHERE id > ?1 ORDER BY id DESC")?;
        let ids = stmt.query_map(params![id], |row| row.get(0))?;
        Ok(ids.collect::<Result<_, _>>()?)
    }

    /// Fetch a single captured traffic exchange by primary key.
    /// Every exchange's id, newest first.
    pub fn traffic_ids(&self) -> Result<Vec<i64>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare("SELECT id FROM traffic_exchanges ORDER BY id DESC")?;
        let ids = stmt.query_map([], |row| row.get(0))?;
        Ok(ids.collect::<Result<_, _>>()?)
    }

    /// The exchanges whose request or response body is the blob `hash`, newest first, at most
    /// a few: enough to say how those bytes were sent.
    ///
    /// # Errors
    /// Returns [`StoreError`] on `SQLite` read failures.
    pub fn traffic_ids_with_blob(&self, hash: &str) -> Result<Vec<i64>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id FROM traffic_exchanges
             WHERE request_blob_hash = ?1 OR response_blob_hash = ?1
             ORDER BY id DESC LIMIT 8",
        )?;
        let ids = stmt.query_map([hash], |row| row.get(0))?;
        Ok(ids.collect::<Result<_, _>>()?)
    }

    pub fn get_traffic_by_id(&self, id: i64) -> Result<Option<TrafficRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, timestamp_ms, method, host, path, status_code, request_blob_hash, response_blob_hash,
                    request_headers_json, response_headers_json, scheme, tool, http_version, state, state_reason, request_body_missing
             FROM traffic_exchanges WHERE id = ?1",
        )?;
        let mut rows = stmt.query_map(params![id], map_traffic_row)?;
        match rows.next() {
            Some(row) => Ok(Some(row?)),
            None => Ok(None),
        }
    }

    /// The newest exchange in which the target itself answered a GET of exactly
    /// `scheme://host:port` + `path` (with its query) with 200:
    /// one Penta's proxy, crawler, Repeater or agent sent, not an imported one, and not one a
    /// rewrite rule or the operator changed on the way. One whose request headers `asked` turns
    /// down is passed over: a `Host` header can ask that address for another site's page.
    ///
    /// `fit` tells from a row's account ("" when not known) and request headers whose it is. The
    /// newest of the best fit is the answer, out of the newest [`MAX_FITS_LOOKED_AT`] rows.
    pub fn newest_page_as_sent(
        &self,
        scheme: &str,
        host: &str,
        port: u16,
        path: &str,
        asked: impl Fn(&HeaderList) -> bool,
        fit: impl Fn(&str, &HeaderList) -> SessionFit,
    ) -> Result<Option<(TrafficRecord, SessionFit)>, StoreError> {
        // A row names its port, but one without a port means the scheme's own.
        let with_port = format!("{host}:{port}");
        let bare = match (scheme, port) {
            ("http", 80) | ("https", 443) => host,
            _ => &with_port,
        };
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, timestamp_ms, method, host, path, status_code, request_blob_hash, response_blob_hash,
                    request_headers_json, response_headers_json, scheme, tool, http_version, state, state_reason, request_body_missing, account
             FROM traffic_exchanges
             WHERE host IN (?1, ?2) AND status_code = 200 AND path = ?3 AND scheme = ?4
               AND method = 'GET' AND edited = 0
               AND tool IN ('proxy', 'crawler', 'repeater', 'agent')
             ORDER BY id DESC",
        )?;
        let rows = stmt.query_map(params![with_port, bare, path, scheme], |row| {
            Ok((map_traffic_row(row)?, row.get::<_, String>("account")?))
        })?;
        let mut best: Option<(TrafficRecord, SessionFit)> = None;
        for (i, row) in rows.enumerate() {
            if best.is_some() && i >= MAX_FITS_LOOKED_AT {
                break;
            }
            let (row, account) = row?;
            let headers = HeaderList::from_json(&row.request_headers_json)?;
            if !asked(&headers) {
                continue;
            }
            let fit = fit(&account, &headers);
            if best.as_ref().is_none_or(|(_, known)| fit > *known) {
                best = Some((row, fit));
            }
            if fit == SessionFit::Same {
                break;
            }
        }
        Ok(best)
    }

    /// The account exchange `id` was recorded as; "" when it is not known.
    pub fn traffic_account(&self, id: i64) -> Result<String, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let account = conn
            .query_row(
                "SELECT account FROM traffic_exchanges WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(account.unwrap_or_default())
    }

    /// Full-text search across HTTP traffic (URLs, headers, request & response bodies) using SQLite FTS5.
    pub fn search_traffic_fts(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<TrafficSearchHit>, StoreError> {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        let sanitized = sanitize_fts5_query(trimmed);
        if sanitized.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT t.id, t.timestamp_ms, t.method, t.host, t.path, t.status_code,
                    t.request_blob_hash, t.response_blob_hash, t.request_headers_json, t.response_headers_json,
                    t.scheme, t.tool,
                    snippet(traffic_fts, -1, '[', ']', '...', 16),
                    t.http_version, t.state, t.state_reason, t.request_body_missing
             FROM traffic_fts
             JOIN traffic_exchanges t ON t.id = traffic_fts.traffic_id
             WHERE traffic_fts MATCH ?1
             ORDER BY rank, t.id DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![sanitized, clamp_query_limit(limit)], |row| {
            Ok(TrafficSearchHit {
                record: map_traffic_row(row)?,
                matched_excerpt: row.get::<_, Option<String>>(12)?.unwrap_or_default(),
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn upsert_rewrite_rule(&self, rule: &PersistedRewriteRule) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO rewrite_rules (id, name, enabled, priority, rule_json, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
               name = excluded.name,
               enabled = excluded.enabled,
               priority = excluded.priority,
               rule_json = excluded.rule_json,
               updated_at_ms = excluded.updated_at_ms",
            params![
                rule.id,
                rule.name,
                i64::from(rule.enabled),
                i64::from(rule.priority),
                rule.rule_json,
                rule.updated_at_ms,
            ],
        )?;
        drop(conn);
        self.record_rewrite_rule(rule)
    }

    pub fn list_rewrite_rules(&self) -> Result<Vec<PersistedRewriteRule>, StoreError> {
        let mut rows = self.stored_rewrite_rules()?;
        self.filter_rewrite_rules(&mut rows);
        Ok(rows)
    }

    pub(super) fn stored_rewrite_rules(&self) -> Result<Vec<PersistedRewriteRule>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, name, enabled, priority, rule_json, updated_at_ms
             FROM rewrite_rules ORDER BY priority ASC, id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let enabled: i64 = row.get(2)?;
            let priority: i64 = row.get(3)?;
            Ok(PersistedRewriteRule {
                id: row.get(0)?,
                name: row.get(1)?,
                enabled: enabled != 0,
                priority: i32::try_from(priority).unwrap_or(100),
                rule_json: row.get(4)?,
                updated_at_ms: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn delete_rewrite_rule(&self, id: &str) -> Result<bool, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let deleted = conn.execute("DELETE FROM rewrite_rules WHERE id = ?1", params![id])?;
        Ok(deleted > 0)
    }

    pub fn record_llm_turn(&self, turn: &LlmTurnRecord) -> Result<i64, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO llm_sessions
                (session_id, turn_index, timestamp_ms, provider, model, request_json, response_json, prompt_tokens, completion_tokens)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                turn.session_id,
                turn.turn_index,
                turn.timestamp_ms,
                turn.provider,
                turn.model,
                turn.request_json,
                turn.response_json,
                i64::try_from(turn.prompt_tokens).unwrap_or(0),
                i64::try_from(turn.completion_tokens).unwrap_or(0),
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_llm_turns(&self, session_id: &str) -> Result<Vec<LlmTurnRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, session_id, turn_index, timestamp_ms, provider, model, request_json, response_json, prompt_tokens, completion_tokens
             FROM llm_sessions WHERE session_id = ?1 ORDER BY turn_index ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![session_id], |row| {
            let pt: i64 = row.get(8)?;
            let ct: i64 = row.get(9)?;
            Ok(LlmTurnRecord {
                id: row.get(0)?,
                session_id: row.get(1)?,
                turn_index: row.get(2)?,
                timestamp_ms: row.get(3)?,
                provider: row.get(4)?,
                model: row.get(5)?,
                request_json: row.get(6)?,
                response_json: row.get(7)?,
                prompt_tokens: u64::try_from(pt).unwrap_or(0),
                completion_tokens: u64::try_from(ct).unwrap_or(0),
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn record_poc_replay(&self, replay: &PocReplayRecord) -> Result<i64, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO poc_replays (finding_id, timestamp_ms, passed, exit_code, evidence_blob_hash)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                replay.finding_id,
                replay.timestamp_ms,
                i64::from(replay.passed),
                i64::from(replay.exit_code),
                replay.evidence_blob_hash,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_poc_replays(&self, finding_id: &str) -> Result<Vec<PocReplayRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, finding_id, timestamp_ms, passed, exit_code, evidence_blob_hash
             FROM poc_replays WHERE finding_id = ?1 ORDER BY id DESC",
        )?;
        let rows = stmt.query_map(params![finding_id], |row| {
            let passed: i64 = row.get(3)?;
            let exit_code: i64 = row.get(4)?;
            Ok(PocReplayRecord {
                id: row.get(0)?,
                finding_id: row.get(1)?,
                timestamp_ms: row.get(2)?,
                passed: passed != 0,
                exit_code: i32::try_from(exit_code).unwrap_or(-1),
                evidence_blob_hash: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Verify every BLAKE3 blob hash referenced across all 4 evidence tables (`traffic_exchanges`,
    /// `poc_replays`, `websocket_frames`, `finding_retests`) exists and passes hash verification,
    /// and run SQLite `PRAGMA quick_check` and `PRAGMA foreign_key_check`.
    pub fn verify_workspace_integrity(
        &self,
        blobs: &crate::blobs::BlobStore,
    ) -> Result<IntegrityReport, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut checked = 0_usize;
        let mut missing_or_corrupt = Vec::new();

        for reference in BLOB_REFERENCES {
            let mut stmt = conn.prepare(&blob_reference_query(reference))?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            for row in rows {
                let hash = row?;
                checked += 1;
                if blobs.get(&hash).is_err() {
                    missing_or_corrupt.push(hash);
                }
            }
        }

        for manifest in evidence_hashes(&conn)? {
            // One that cannot be read is listed by the pass above.
            for hash in manifest_children(blobs, &manifest).into_iter().flatten() {
                checked += 1;
                if blobs.get(&hash).is_err() {
                    missing_or_corrupt.push(hash);
                }
            }
        }

        let mut qc_stmt = conn.prepare("PRAGMA quick_check")?;
        let qc_rows = qc_stmt.query_map([], |row| row.get::<_, String>(0))?;
        for row in qc_rows {
            let status = row?;
            if !status.eq_ignore_ascii_case("ok") {
                missing_or_corrupt.push(format!("sqlite:quick_check:{status}"));
            }
        }

        let mut fk_stmt = conn.prepare("PRAGMA foreign_key_check")?;
        let fk_rows = fk_stmt.query_map([], |row| {
            let table: String = row.get(0)?;
            let rowid: Option<i64> = row.get(1)?;
            let parent: String = row.get(2)?;
            let fkid: i64 = row.get(3)?;
            Ok((table, rowid, parent, fkid))
        })?;
        for row in fk_rows {
            let (table, rowid, parent, fkid) = row?;
            let rowid_str = rowid.map_or_else(|| "null".to_string(), |v| v.to_string());
            missing_or_corrupt.push(format!(
                "sqlite:foreign_key_check:{table}:{rowid_str}:{parent}:{fkid}"
            ));
        }

        Ok(IntegrityReport {
            checked_blobs: checked,
            missing_or_corrupt,
        })
    }

    pub fn list_traffic(&self, limit: usize) -> Result<Vec<TrafficRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, timestamp_ms, method, host, path, status_code, request_blob_hash, response_blob_hash,
                    request_headers_json, response_headers_json, scheme, tool, http_version, state, state_reason, request_body_missing
             FROM traffic_exchanges ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![clamp_query_limit(limit)], map_traffic_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Store a machine's finding. `source` says whose result it is: `verified` shows the flaw,
    /// any other status says it was seen. A finding a person judged is not written; the result
    /// is noted on it.
    ///
    /// # Errors
    /// For [`VerdictSource::Person`], whose writes are [`Self::upsert_finding_by_hand`], or
    /// when the write fails.
    pub fn upsert_finding(
        &self,
        finding: &FindingRecord,
        source: VerdictSource,
    ) -> Result<(), StoreError> {
        verdicts::machine_only(source)?;
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        upsert_in(&tx, finding, source)?;
        tx.commit()?;
        Ok(())
    }

    /// Store what a person wrote in a finding. The status and lane of an existing finding are
    /// left alone: its verdict is given by triage, lane or retest.
    pub fn upsert_finding_by_hand(&self, finding: &FindingRecord) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO findings
                (id, title, severity, vuln_class, status, asset_id, traffic_id, summary, poc_script, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(id) DO UPDATE SET
                title = excluded.title,
                severity = excluded.severity,
                traffic_id = excluded.traffic_id,
                summary = excluded.summary,
                poc_script = excluded.poc_script",
            params![
                finding.id,
                finding.title,
                finding.severity,
                finding.vuln_class,
                finding.status,
                finding.asset_id,
                finding.traffic_id,
                finding.summary,
                finding.poc_script,
                finding.created_at_ms,
            ],
        )?;
        Ok(())
    }

    /// Whether the proof gate alone dismissed the finding: a proof of it did not hold, and
    /// no person has judged it.
    pub fn dismissed_by_gate(&self, finding_id: &str) -> Result<bool, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        is_dismissed_by_gate(&conn, finding_id)
    }

    /// Atomically deduplicate and persist a finding using an explicit canonical `fingerprint`
    /// inside a `BEGIN IMMEDIATE` transaction.
    ///
    /// When `fingerprint` is non-empty and matches an existing `finding_triage.fingerprint` whose
    /// parent finding row exists, mutable fields on the existing finding are merged in place
    /// (elevating severity/status when higher and updating `summary`, `poc_script`, `traffic_id`,
    /// and triage `updated_at_ms`) without wiping `fingerprint` or creating a duplicate row,
    /// returning `(existing_id, true)`. One only the proof gate dismissed is reopened with the
    /// new report's text instead, keeping why it was dismissed as its note.
    ///
    /// Otherwise inserts (or updates by primary key) the finding, records `fingerprint` in
    /// `finding_triage` when non-empty, and returns `(finding.id.clone(), false)`.
    ///
    /// A finding a person judged, matched by fingerprint or id, is not written: the result is
    /// noted on it and `(its id, true)` returned. `source` is as in [`Self::upsert_finding`].
    ///
    /// # Errors
    /// For an empty id, [`VerdictSource::Person`], or a failed write.
    pub fn upsert_finding_dedup_with_fingerprint(
        &self,
        finding: &FindingRecord,
        fingerprint: &str,
        source: VerdictSource,
    ) -> Result<(String, bool), StoreError> {
        self.dedup_finding(finding, fingerprint, source, false)
    }

    /// Record `finding` under `fingerprint` unless one is known by it, which is then left as it
    /// is: a new report does not replace its text or severity. Only one that the proof gate
    /// alone dismissed is reopened as this report. Returns the finding's id and whether it was
    /// known, looked up and written in one step.
    ///
    /// # Errors
    /// As [`Self::upsert_finding_dedup_with_fingerprint`].
    pub fn report_finding(
        &self,
        finding: &FindingRecord,
        fingerprint: &str,
        source: VerdictSource,
    ) -> Result<(String, bool), StoreError> {
        self.dedup_finding(finding, fingerprint, source, true)
    }

    fn dedup_finding(
        &self,
        finding: &FindingRecord,
        fingerprint: &str,
        source: VerdictSource,
        keep_known: bool,
    ) -> Result<(String, bool), StoreError> {
        verdicts::machine_only(source)?;
        if finding.id.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "finding id must not be empty".to_string(),
            ));
        }
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let outcome = dedup_in(&tx, finding, fingerprint.trim(), source, keep_known)?;
        tx.commit()?;
        Ok(outcome)
    }

    /// Add what an import found, with its triage row, in one transaction: a report of the same
    /// fingerprint by another process comes before both or after both. A finding that has the
    /// fingerprint is not written over; `seen` is noted on it, and one that only the proof gate
    /// had dismissed opens again.
    ///
    /// # Errors
    /// When the write fails.
    pub fn import_finding(
        &self,
        finding: &FindingRecord,
        triage: &FindingTriageRecord,
        seen: &str,
    ) -> Result<Imported, StoreError> {
        let source = VerdictSource::Import;
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let outcome = match adopt_by_fingerprint(&tx, &triage.fingerprint)? {
            Some(known) if is_dismissed_by_gate(&tx, &known)? => {
                dedup_in(&tx, finding, &triage.fingerprint, source, false)?;
                Imported::Reopened
            }
            Some(known) => {
                let found = Some(MachineResult::Found);
                verdicts::guard(&tx, &known, found, source, seen, triage.updated_at_ms)?;
                Imported::Known
            }
            None => {
                upsert_in(&tx, finding, source)?;
                triage_in(&tx, triage, source)?;
                Imported::Added
            }
        };
        tx.commit()?;
        Ok(outcome)
    }

    pub fn get_finding(&self, finding_id: &str) -> Result<Option<FindingRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, title, severity, vuln_class, status, asset_id, traffic_id, summary, poc_script, created_at_ms
             FROM findings WHERE id = ?1 LIMIT 1",
        )?;
        stmt.query_row(params![finding_id], |row| {
            Ok(FindingRecord {
                id: row.get(0)?,
                title: row.get(1)?,
                severity: row.get(2)?,
                vuln_class: row.get(3)?,
                status: row.get(4)?,
                asset_id: row.get(5)?,
                traffic_id: row.get(6)?,
                summary: row.get(7)?,
                poc_script: row.get(8)?,
                created_at_ms: row.get(9)?,
            })
        })
        .optional()
        .map_err(StoreError::from)
    }

    pub fn list_findings(&self) -> Result<Vec<FindingRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        read_findings(&conn)
    }

    pub fn record_event(&self, event: &WorkspaceEvent) -> Result<i64, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let actor = serde_json::to_string(&event.actor)?;
        let kind = serde_json::to_string(&event.kind)?;
        let payload = serde_json::to_string(&event.payload)?;
        conn.execute(
            "INSERT INTO events (timestamp_ms, actor, kind, summary, payload_json) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                i64::try_from(event.timestamp_ms).unwrap_or(i64::MAX),
                actor,
                kind,
                event.summary,
                payload,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_events(&self, limit: usize) -> Result<Vec<WorkspaceEvent>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, timestamp_ms, actor, kind, summary, payload_json FROM events ORDER BY id ASC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![clamp_query_limit(limit)], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, ts, actor_raw, kind_raw, summary, payload_raw) = row?;
            let actor: Actor = serde_json::from_str(&actor_raw)?;
            let kind: EventKind = serde_json::from_str(&kind_raw)?;
            let payload: serde_json::Value = serde_json::from_str(&payload_raw)?;
            out.push(WorkspaceEvent {
                id: u64::try_from(id).unwrap_or(0),
                timestamp_ms: u64::try_from(ts).unwrap_or(0),
                actor,
                kind,
                summary,
                payload,
            });
        }
        Ok(out)
    }

    pub fn record_approval(
        &self,
        timestamp_ms: i64,
        action_summary: &str,
        risk: &str,
        decision: &str,
        decided_by: &str,
    ) -> Result<i64, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO approval_history (timestamp_ms, action_summary, risk, decision, decided_by)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![timestamp_ms, action_summary, risk, decision, decided_by],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// The newest approval decisions, latest first.
    pub fn list_approval_history(
        &self,
        limit: usize,
    ) -> Result<Vec<ApprovalHistoryRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, timestamp_ms, action_summary, risk, decision, decided_by
             FROM approval_history ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![clamp_query_limit(limit)], |row| {
            Ok(ApprovalHistoryRecord {
                id: row.get(0)?,
                timestamp_ms: row.get(1)?,
                action_summary: row.get(2)?,
                risk: row.get(3)?,
                decision: row.get(4)?,
                decided_by: row.get(5)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn upsert_approval_rule(&self, rule: &ApprovalRuleRecord) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO approval_rules (id, name, enabled, match_kind, pattern, action, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
               name = excluded.name,
               enabled = excluded.enabled,
               match_kind = excluded.match_kind,
               pattern = excluded.pattern,
               action = excluded.action",
            params![
                rule.id,
                rule.name,
                i32::from(rule.enabled),
                rule.match_kind,
                rule.pattern,
                rule.action,
                rule.created_at_ms
            ],
        )?;
        drop(conn);
        self.record_row(rule)
    }

    pub fn list_approval_rules(&self) -> Result<Vec<ApprovalRuleRecord>, StoreError> {
        let mut rows = self.stored_approval_rules()?;
        self.filter_rows(&mut rows);
        Ok(rows)
    }

    pub(super) fn stored_approval_rules(&self) -> Result<Vec<ApprovalRuleRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, name, enabled, match_kind, pattern, action, created_at_ms
             FROM approval_rules ORDER BY created_at_ms DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            let enabled_i: i32 = row.get(2)?;
            Ok(ApprovalRuleRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                enabled: enabled_i != 0,
                match_kind: row.get(3)?,
                pattern: row.get(4)?,
                action: row.get(5)?,
                created_at_ms: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn delete_approval_rule(&self, id: &str) -> Result<bool, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let affected = conn.execute("DELETE FROM approval_rules WHERE id = ?1", params![id])?;
        Ok(affected > 0)
    }

    pub fn upsert_coverage_entry(&self, entry: &CoverageEntryRecord) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        write_coverage_entry(&conn, entry)
    }

    /// [`Self::upsert_coverage_entry`] for a result a run records: an entry that says `reported`
    /// is only replaced by another `reported`, or once the finding it cites is dismissed or gone.
    /// `cited` reads that finding's id from the entry's evidence; an entry that cites none stands.
    /// `false` when it stood.
    ///
    /// # Errors
    /// When the entry or its finding cannot be read, or the write fails.
    pub fn record_coverage_result(
        &self,
        entry: &CoverageEntryRecord,
        cited: fn(&str) -> Option<&str>,
    ) -> Result<bool, StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // One transaction: no other writer changes the entry or the finding in between.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let reported: Option<String> = tx
            .query_row(
                "SELECT evidence FROM coverage_entries WHERE id = ?1 AND outcome = 'reported'",
                params![entry.id],
                |row| row.get(0),
            )
            .optional()?;
        if entry.outcome != "reported"
            && let Some(evidence) = reported
            && match cited(&evidence) {
                Some(id) => finding_stands_in(&tx, id)?,
                None => true,
            }
        {
            return Ok(false);
        }
        write_coverage_entry(&tx, entry)?;
        tx.commit()?;
        Ok(true)
    }

    /// Whether the finding `id` exists and neither the proof gate nor a person dismissed it.
    ///
    /// # Errors
    /// When it cannot be read.
    pub fn finding_stands(&self, id: &str) -> Result<bool, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        finding_stands_in(&conn, id)
    }

    pub fn list_coverage_entries(&self) -> Result<Vec<CoverageEntryRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, surface, risk_area, outcome, evidence, reason, updated_at_ms
             FROM coverage_entries ORDER BY updated_at_ms DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(CoverageEntryRecord {
                id: row.get(0)?,
                surface: row.get(1)?,
                risk_area: row.get(2)?,
                outcome: row.get(3)?,
                evidence: row.get(4)?,
                reason: row.get(5)?,
                updated_at_ms: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list_finding_retests(
        &self,
        finding_id: Option<&str>,
    ) -> Result<Vec<FindingRetestRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        read_retests(&conn, finding_id)
    }

    /// The folder holding the database, where owner-only secret files are kept; `None` for a
    /// workspace held in memory.
    #[must_use]
    pub fn folder(&self) -> Option<std::path::PathBuf> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let path = conn.path().filter(|p| !p.is_empty())?;
        std::path::Path::new(path)
            .parent()
            .map(std::path::Path::to_path_buf)
    }

    /// A random id of this workspace, written into it the first time it is asked for. A copy of
    /// the workspace has the same one; another workspace in its place does not.
    ///
    /// # Errors
    /// When the settings cannot be read or written.
    pub fn workspace_id(&self) -> Result<String, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT OR IGNORE INTO workspace_kv (key, value, updated_at_ms)
             VALUES ('workspace_id', lower(hex(randomblob(16))), 0)",
            [],
        )?;
        Ok(conn.query_row(
            "SELECT value FROM workspace_kv WHERE key = 'workspace_id'",
            [],
            |row| row.get(0),
        )?)
    }

    pub fn set_kv(&self, key: &str, value: &str, updated_at_ms: i64) -> Result<(), StoreError> {
        let (value, refused) = match self.refuse_over_inactive(key, value)? {
            Some((rest, refusal)) => (Cow::Owned(rest), Err(refusal)),
            None => (Cow::Borrowed(value), Ok(())),
        };
        self.record_kv(key, &value)?;
        let value = self.keep_inactive(key, &value)?;
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO workspace_kv (key, value, updated_at_ms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET
               value = excluded.value,
               updated_at_ms = excluded.updated_at_ms",
            params![key, value, updated_at_ms],
        )?;
        refused
    }

    /// Forget `key` and whatever it holds, so its default applies. Only for a person who asks
    /// for a setting to be reset.
    ///
    /// # Errors
    /// When the settings cannot be written.
    pub fn delete_kv(&self, key: &str) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute("DELETE FROM workspace_kv WHERE key = ?1", params![key])?;
        Ok(())
    }

    /// Save live authorization checks as off, so they stay off until a person turns them on.
    /// Returns whether they were on.
    ///
    /// # Errors
    /// When the settings cannot be read or written.
    pub fn pause_live_authz(&self, now_ms: i64) -> Result<bool, StoreError> {
        let Some(raw) = self.get_kv(AUTHZ_SETTINGS_KEY)? else {
            return Ok(false);
        };
        let mut settings: serde_json::Value = serde_json::from_str(&raw)
            .map_err(|e| StoreError::InvalidInput(format!("saved authorization settings: {e}")))?;
        if settings.get("live").and_then(serde_json::Value::as_bool) != Some(true) {
            return Ok(false);
        }
        settings["live"] = serde_json::Value::Bool(false);
        self.set_kv(AUTHZ_SETTINGS_KEY, &settings.to_string(), now_ms)?;
        Ok(true)
    }

    /// The value of `key`; what it grants that was not given on this machine is switched off.
    pub fn get_kv(&self, key: &str) -> Result<Option<String>, StoreError> {
        Ok(self
            .stored_kv(key)?
            .and_then(|value| self.filter_kv(key, value)))
    }

    pub(super) fn stored_kv(&self, key: &str) -> Result<Option<String>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let res = conn.query_row(
            "SELECT value FROM workspace_kv WHERE key = ?1",
            params![key],
            |row| row.get::<_, String>(0),
        );
        match res {
            Ok(v) => Ok(Some(v)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(err) => Err(StoreError::Sqlite(err)),
        }
    }

    pub fn upsert_hypothesis(&self, rec: &HypothesisRecord) -> Result<(), StoreError> {
        if rec.id.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "hypothesis id must not be empty".to_string(),
            ));
        }
        let incoming_status = rec.status.trim().to_ascii_lowercase();
        // An unrecognised status is neither open nor closed, so it would slip past both the
        // close-reason and the reopen-evidence rules below.
        if !is_hypothesis_closed_status(&incoming_status)
            && !is_hypothesis_open_status(&incoming_status)
        {
            return Err(StoreError::InvalidInput(format!(
                "unknown hypothesis status '{}': expected open, active, investigating, reopened, \
                 closed, refuted, or confirmed",
                rec.status
            )));
        }
        if is_hypothesis_closed_status(&incoming_status) && rec.close_reason.trim().is_empty() {
            return Err(StoreError::InvalidHypothesisTransition(
                "transitioning a hypothesis to a closed state requires a non-empty close_reason"
                    .to_string(),
            ));
        }

        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let existing_status: Option<String> = tx
            .query_row(
                "SELECT status FROM hypotheses WHERE id = ?1 LIMIT 1",
                params![rec.id],
                |row| row.get(0),
            )
            .optional()?;

        if let Some(prev) = existing_status {
            let prev_norm = prev.trim().to_ascii_lowercase();
            if is_hypothesis_closed_status(&prev_norm)
                && is_hypothesis_open_status(&incoming_status)
                && (rec.new_evidence.trim().is_empty() || rec.reopen_reason.trim().is_empty())
            {
                return Err(StoreError::InvalidHypothesisTransition(
                    "reopening a closed hypothesis requires non-empty new_evidence and reopen_reason"
                        .to_string(),
                ));
            }
        }

        tx.execute(
            "INSERT INTO hypotheses (id, hypothesis, direction, status, close_reason, new_evidence, reopen_reason, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
               hypothesis = excluded.hypothesis,
               direction = excluded.direction,
               status = excluded.status,
               close_reason = excluded.close_reason,
               new_evidence = excluded.new_evidence,
               reopen_reason = excluded.reopen_reason,
               updated_at_ms = excluded.updated_at_ms",
            params![
                rec.id,
                rec.hypothesis,
                rec.direction,
                rec.status,
                rec.close_reason,
                rec.new_evidence,
                rec.reopen_reason,
                rec.updated_at_ms
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn list_hypotheses(&self) -> Result<Vec<HypothesisRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, hypothesis, direction, status, close_reason, new_evidence, reopen_reason, updated_at_ms
             FROM hypotheses ORDER BY updated_at_ms DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(HypothesisRecord {
                id: row.get(0)?,
                hypothesis: row.get(1)?,
                direction: row.get(2)?,
                status: row.get(3)?,
                close_reason: row.get(4)?,
                new_evidence: row.get(5)?,
                reopen_reason: row.get(6)?,
                updated_at_ms: row.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn upsert_luau_hook(&self, hook: &LuauHookRecord) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO luau_hooks (id, name, phase, enabled, version, script, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
               name = excluded.name,
               phase = excluded.phase,
               enabled = excluded.enabled,
               version = luau_hooks.version + 1,
               script = excluded.script,
               updated_at_ms = excluded.updated_at_ms",
            params![
                hook.id,
                hook.name,
                hook.phase,
                i32::from(hook.enabled),
                hook.version,
                hook.script,
                hook.updated_at_ms,
            ],
        )?;
        drop(conn);
        self.record_row(hook)
    }

    pub fn list_luau_hooks(&self) -> Result<Vec<LuauHookRecord>, StoreError> {
        let mut rows = self.stored_luau_hooks()?;
        self.filter_rows(&mut rows);
        Ok(rows)
    }

    pub(super) fn stored_luau_hooks(&self) -> Result<Vec<LuauHookRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, name, phase, enabled, version, script, updated_at_ms
             FROM luau_hooks ORDER BY updated_at_ms DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(LuauHookRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                phase: row.get(2)?,
                enabled: row.get::<_, i32>(3)? != 0,
                version: row.get(4)?,
                script: row.get(5)?,
                updated_at_ms: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn delete_luau_hook(&self, id: &str) -> Result<bool, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let affected = conn.execute("DELETE FROM luau_hooks WHERE id = ?1", params![id])?;
        Ok(affected > 0)
    }

    pub fn record_sse_event(&self, ev: &SseEventRecord) -> Result<i64, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO sse_events (traffic_id, timestamp_ms, event_type, event_id, data_preview)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                ev.traffic_id,
                ev.timestamp_ms,
                ev.event_type,
                ev.event_id,
                ev.data_preview
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_sse_events(&self, limit: usize) -> Result<Vec<SseEventRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let lim = clamp_query_limit(limit);
        let mut stmt = conn.prepare(
            "SELECT id, traffic_id, timestamp_ms, event_type, event_id, data_preview
             FROM sse_events ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![lim], |row| {
            Ok(SseEventRecord {
                id: row.get(0)?,
                traffic_id: row.get(1)?,
                timestamp_ms: row.get(2)?,
                event_type: row.get(3)?,
                event_id: row.get(4)?,
                data_preview: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn upsert_asset_intercept_rule(
        &self,
        rule: &AssetInterceptRuleRecord,
    ) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO asset_intercept_rules (id, name, enabled, match_kind, pattern, action, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
               name = excluded.name,
               enabled = excluded.enabled,
               match_kind = excluded.match_kind,
               pattern = excluded.pattern,
               action = excluded.action",
            params![
                rule.id,
                rule.name,
                i32::from(rule.enabled),
                rule.match_kind,
                rule.pattern,
                rule.action,
                rule.created_at_ms
            ],
        )?;
        Ok(())
    }

    pub fn list_asset_intercept_rules(&self) -> Result<Vec<AssetInterceptRuleRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, name, enabled, match_kind, pattern, action, created_at_ms
             FROM asset_intercept_rules ORDER BY created_at_ms DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(AssetInterceptRuleRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                enabled: row.get::<_, i32>(2)? != 0,
                match_kind: row.get(3)?,
                pattern: row.get(4)?,
                action: row.get(5)?,
                created_at_ms: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn delete_asset_intercept_rule(&self, id: &str) -> Result<bool, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let affected = conn.execute(
            "DELETE FROM asset_intercept_rules WHERE id = ?1",
            params![id],
        )?;
        Ok(affected > 0)
    }

    pub fn record_command_audit(&self, rec: &CommandAuditRecord) -> Result<i64, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let reasons_json = serde_json::to_string(&rec.risk_reasons)?;
        conn.execute(
            "INSERT INTO command_audit_log (timestamp_ms, command, risk_score, risk_reasons_json, decision, actor)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                rec.timestamp_ms,
                rec.command,
                i64::from(rec.risk_score),
                reasons_json,
                rec.decision,
                rec.actor
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_command_audits(&self, limit: usize) -> Result<Vec<CommandAuditRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let lim = clamp_query_limit(limit);
        let mut stmt = conn.prepare(
            "SELECT id, timestamp_ms, command, risk_score, risk_reasons_json, decision, actor
             FROM command_audit_log ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![lim], |row| {
            let raw_reasons: String = row.get(4)?;
            let reasons: Vec<String> = serde_json::from_str(&raw_reasons).unwrap_or_default();
            let score: i64 = row.get(3)?;
            Ok(CommandAuditRecord {
                id: row.get(0)?,
                timestamp_ms: row.get(1)?,
                command: row.get(2)?,
                risk_score: u8::try_from(score.clamp(0, 100)).unwrap_or(0),
                risk_reasons: reasons,
                decision: row.get(5)?,
                actor: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn record_alert_delivery(&self, rec: &AlertDeliveryRecord) -> Result<i64, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO alert_deliveries (channel_id, channel_name, timestamp_ms, status, http_status, latency_ms, error_text, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                rec.channel_id,
                rec.channel_name,
                rec.timestamp_ms,
                rec.status,
                rec.http_status.map(i64::from),
                rec.latency_ms,
                rec.error_text,
                rec.payload_json
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_alert_deliveries(
        &self,
        limit: usize,
    ) -> Result<Vec<AlertDeliveryRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let lim = clamp_query_limit(limit);
        let mut stmt = conn.prepare(
            "SELECT id, channel_id, channel_name, timestamp_ms, status, http_status, latency_ms, error_text, payload_json
             FROM alert_deliveries ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![lim], |row| {
            let status_code: Option<i64> = row.get(5)?;
            Ok(AlertDeliveryRecord {
                id: row.get(0)?,
                channel_id: row.get(1)?,
                channel_name: row.get(2)?,
                timestamp_ms: row.get(3)?,
                status: row.get(4)?,
                http_status: status_code.and_then(|v| u16::try_from(v).ok()),
                latency_ms: row.get(6)?,
                error_text: row.get(7)?,
                payload_json: row.get(8)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn bind_finding_evidence(&self, rec: &FindingEvidenceRecord) -> Result<i64, StoreError> {
        self.insert_finding_evidence(rec, false)
    }

    /// [`Self::bind_finding_evidence`] unless that exchange is bound to the finding already.
    ///
    /// # Errors
    /// As [`Self::bind_finding_evidence`].
    pub fn bind_finding_evidence_once(
        &self,
        rec: &FindingEvidenceRecord,
    ) -> Result<(), StoreError> {
        self.insert_finding_evidence(rec, true).map(drop)
    }

    fn insert_finding_evidence(
        &self,
        rec: &FindingEvidenceRecord,
        once: bool,
    ) -> Result<i64, StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction()?;
        let parent_exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM findings WHERE id = ?1 LIMIT 1",
                params![rec.finding_id],
                |row| row.get(0),
            )
            .optional()?;
        if parent_exists.is_none() {
            return Err(StoreError::FindingNotFound(rec.finding_id.clone()));
        }
        tx.execute(
            "INSERT INTO finding_evidence (finding_id, traffic_id, poe_level, note, created_at_ms)
             SELECT ?1, ?2, ?3, ?4, ?5
             WHERE NOT ?6 OR NOT EXISTS (SELECT 1 FROM finding_evidence
                                         WHERE finding_id = ?1 AND traffic_id = ?2)",
            params![
                rec.finding_id,
                rec.traffic_id,
                rec.poe_level,
                rec.note,
                rec.created_at_ms,
                once
            ],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        Ok(id)
    }

    pub fn list_finding_evidence(
        &self,
        finding_id: Option<&str>,
    ) -> Result<Vec<FindingEvidenceRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        read_evidence(&conn, finding_id)
    }

    /// Write a finding's triage row. From [`VerdictSource::Person`] the triage state is a
    /// person's verdict, written with the lane and status that go with it. From a machine,
    /// nothing is written to a finding a person judged.
    ///
    /// # Errors
    /// For an unknown finding or a failed write.
    pub fn upsert_finding_triage(
        &self,
        rec: &FindingTriageRecord,
        source: VerdictSource,
    ) -> Result<(), StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        triage_in(&tx, rec, source)?;
        tx.commit()?;
        Ok(())
    }

    /// Set a finding's proof level and verification note, those given. Neither is a verdict:
    /// its status, lane and triage state stay.
    ///
    /// # Errors
    /// For an unknown finding or a failed write.
    pub fn set_finding_proof(
        &self,
        finding_id: &str,
        poe_level: Option<&str>,
        note: Option<&str>,
    ) -> Result<(), StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(before) = verdicts::State::read(&tx, finding_id)? else {
            return Err(StoreError::FindingNotFound(finding_id.to_string()));
        };
        let closed_at: Option<i64> = tx.query_row(
            "SELECT closed_at_ms FROM findings WHERE id = ?1",
            params![finding_id],
            |row| row.get(0),
        )?;
        let now_ms = current_epoch_ms();
        let inserted = tx.execute(
            "INSERT INTO finding_triage (finding_id, fingerprint, poe_level, triage_status, verification_note, updated_at_ms)
             VALUES (?1, '', 'L1', 'pending', '', ?2)
             ON CONFLICT(finding_id) DO NOTHING",
            params![finding_id, now_ms],
        )?;
        if inserted > 0 {
            // The insert trigger reopens a resolved finding; this write is no verdict.
            tx.execute(
                "UPDATE findings SET status = ?2 WHERE id = ?1",
                params![finding_id, before.status],
            )?;
            tx.execute(
                "UPDATE findings SET closed_at_ms = ?2 WHERE id = ?1",
                params![finding_id, closed_at],
            )?;
        }
        tx.execute(
            "UPDATE finding_triage SET
                poe_level = COALESCE(?2, poe_level),
                verification_note = COALESCE(?3, verification_note),
                updated_at_ms = ?4
             WHERE finding_id = ?1",
            params![finding_id, poe_level, note, now_ms],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn list_finding_triages(&self) -> Result<Vec<FindingTriageRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        read_triages(&conn)
    }

    /// The oldest finding with this fingerprint, one the proof gate dismissed last, since a
    /// failed proof of an open finding is stored beside it under the same fingerprint.
    pub fn find_finding_by_fingerprint(&self, fp: &str) -> Result<Option<String>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        known_by_fingerprint(&conn, fp)
    }

    pub fn record_passive_alert(&self, alert: &PassiveAlertRecord) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT OR IGNORE INTO passive_alerts (traffic_id, rule_id, severity, title, host, path, evidence, promoted_finding_id, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                alert.traffic_id,
                alert.rule_id,
                alert.severity,
                alert.title,
                alert.host,
                alert.path,
                alert.evidence,
                alert.promoted_finding_id,
                alert.created_at_ms
            ],
        )?;
        Ok(())
    }

    pub fn list_passive_alerts(&self, limit: usize) -> Result<Vec<PassiveAlertRecord>, StoreError> {
        self.passive_alerts(clamp_query_limit(limit))
    }

    /// Every passive alert, newest first: what a report counts and what an alert is looked up in.
    pub fn all_passive_alerts(&self) -> Result<Vec<PassiveAlertRecord>, StoreError> {
        // SQLite reads a negative limit as none.
        self.passive_alerts(-1)
    }

    fn passive_alerts(&self, lim: i64) -> Result<Vec<PassiveAlertRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, traffic_id, rule_id, severity, title, host, path, evidence, promoted_finding_id, created_at_ms
             FROM passive_alerts ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![lim], |row| {
            Ok(PassiveAlertRecord {
                id: row.get(0)?,
                traffic_id: row.get(1)?,
                rule_id: row.get(2)?,
                severity: row.get(3)?,
                title: row.get(4)?,
                host: row.get(5)?,
                path: row.get(6)?,
                evidence: row.get(7)?,
                promoted_finding_id: row.get(8)?,
                created_at_ms: row.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn mark_passive_alert_promoted(
        &self,
        alert_id: i64,
        finding_id: &str,
    ) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "UPDATE passive_alerts SET promoted_finding_id = ?1 WHERE id = ?2",
            params![finding_id, alert_id],
        )?;
        Ok(())
    }

    pub fn upsert_task_goal(&self, goal: &TaskGoalRecord) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO task_goals (id, title, constraint_rule, status, proof_traffic_id, proof_note, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
               title = excluded.title,
               constraint_rule = excluded.constraint_rule,
               status = excluded.status,
               proof_traffic_id = excluded.proof_traffic_id,
               proof_note = excluded.proof_note,
               updated_at_ms = excluded.updated_at_ms",
            params![
                goal.id,
                goal.title,
                goal.constraint_rule,
                goal.status,
                goal.proof_traffic_id,
                goal.proof_note,
                goal.updated_at_ms
            ],
        )?;
        Ok(())
    }

    pub fn list_task_goals(&self) -> Result<Vec<TaskGoalRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, title, constraint_rule, status, proof_traffic_id, proof_note, updated_at_ms
             FROM task_goals ORDER BY updated_at_ms DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(TaskGoalRecord {
                id: row.get(0)?,
                title: row.get(1)?,
                constraint_rule: row.get(2)?,
                status: row.get(3)?,
                proof_traffic_id: row.get(4)?,
                proof_note: row.get(5)?,
                updated_at_ms: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn upsert_rsi_lesson(&self, lesson: &RsiLessonRecord) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO rsi_lessons (id, title, lesson, category, mode, evidence_count, withdrawn, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
               title = excluded.title,
               lesson = excluded.lesson,
               category = excluded.category,
               mode = excluded.mode,
               evidence_count = excluded.evidence_count,
               withdrawn = excluded.withdrawn,
               updated_at_ms = excluded.updated_at_ms",
            params![
                lesson.id,
                lesson.title,
                lesson.lesson,
                lesson.category,
                lesson.mode,
                lesson.evidence_count,
                i32::from(lesson.withdrawn),
                lesson.updated_at_ms
            ],
        )?;
        Ok(())
    }

    pub fn list_rsi_lessons(&self) -> Result<Vec<RsiLessonRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, title, lesson, category, mode, evidence_count, withdrawn, updated_at_ms
             FROM rsi_lessons ORDER BY updated_at_ms DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(RsiLessonRecord {
                id: row.get(0)?,
                title: row.get(1)?,
                lesson: row.get(2)?,
                category: row.get(3)?,
                mode: row.get(4)?,
                evidence_count: row.get(5)?,
                withdrawn: row.get::<_, i32>(6)? != 0,
                updated_at_ms: row.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list_all_llm_turns(&self, limit: usize) -> Result<Vec<LlmTurnRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let lim = clamp_query_limit(limit);
        let mut stmt = conn.prepare(
            "SELECT id, session_id, turn_index, timestamp_ms, provider, model, request_json, response_json, prompt_tokens, completion_tokens
             FROM llm_sessions ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![lim], |row| {
            Ok(LlmTurnRecord {
                id: row.get(0)?,
                session_id: row.get(1)?,
                turn_index: row.get(2)?,
                timestamp_ms: row.get(3)?,
                provider: row.get(4)?,
                model: row.get(5)?,
                request_json: row.get(6)?,
                response_json: row.get(7)?,
                prompt_tokens: row.get(8)?,
                completion_tokens: row.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn upsert_traffic_annotation(
        &self,
        ann: &TrafficAnnotationRecord,
    ) -> Result<(), StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tags_json = serde_json::to_string(&ann.tags)?;
        let tx = conn.transaction()?;
        let parent_exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM traffic_exchanges WHERE id = ?1 LIMIT 1",
                params![ann.traffic_id],
                |row| row.get(0),
            )
            .optional()?;
        if parent_exists.is_none() {
            return Err(StoreError::TrafficNotFound(ann.traffic_id));
        }
        tx.execute(
            "INSERT INTO traffic_annotations (traffic_id, color, bookmarked, tags_json, note, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(traffic_id) DO UPDATE SET
               color = excluded.color,
               bookmarked = excluded.bookmarked,
               tags_json = excluded.tags_json,
               note = excluded.note,
               updated_at_ms = excluded.updated_at_ms",
            params![
                ann.traffic_id,
                ann.color,
                i32::from(ann.bookmarked),
                tags_json,
                ann.note,
                ann.updated_at_ms
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Apply `patch` to the annotation of every exchange in `traffic_ids`, keeping the fields it
    /// leaves out. An annotation left with no colour, note, tags or bookmark is removed. All or
    /// nothing: an unknown exchange id fails the whole call.
    pub fn patch_traffic_annotations(
        &self,
        traffic_ids: &[i64],
        patch: &TrafficAnnotationPatch,
        updated_at_ms: i64,
    ) -> Result<(), StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction()?;
        for &traffic_id in traffic_ids {
            let parent_exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM traffic_exchanges WHERE id = ?1 LIMIT 1",
                    params![traffic_id],
                    |row| row.get(0),
                )
                .optional()?;
            if parent_exists.is_none() {
                return Err(StoreError::TrafficNotFound(traffic_id));
            }
            let existing: Option<(String, bool, String, String)> = tx
                .query_row(
                    "SELECT color, bookmarked, tags_json, note FROM traffic_annotations WHERE traffic_id = ?1",
                    params![traffic_id],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get::<_, i32>(1)? != 0,
                            row.get(2)?,
                            row.get(3)?,
                        ))
                    },
                )
                .optional()?;
            let (color, bookmarked, tags_json, note) =
                existing.unwrap_or_else(|| (String::new(), false, "[]".to_string(), String::new()));
            let color = patch.color.clone().unwrap_or(color);
            let note = patch.note.as_deref().map_or(note, |n| n.trim().to_string());
            let bookmarked = patch.bookmarked.unwrap_or(bookmarked);
            let tags_json = match &patch.tags {
                Some(tags) => serde_json::to_string(
                    &tags
                        .iter()
                        .map(|t| t.trim())
                        .filter(|t| !t.is_empty())
                        .collect::<Vec<_>>(),
                )?,
                None => tags_json,
            };
            let has_tags = !matches!(tags_json.trim(), "" | "[]");
            if color.is_empty() && note.is_empty() && !bookmarked && !has_tags {
                tx.execute(
                    "DELETE FROM traffic_annotations WHERE traffic_id = ?1",
                    params![traffic_id],
                )?;
                continue;
            }
            tx.execute(
                "INSERT INTO traffic_annotations (traffic_id, color, bookmarked, tags_json, note, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(traffic_id) DO UPDATE SET
                   color = excluded.color,
                   bookmarked = excluded.bookmarked,
                   tags_json = excluded.tags_json,
                   note = excluded.note,
                   updated_at_ms = excluded.updated_at_ms",
                params![
                    traffic_id,
                    color,
                    i32::from(bookmarked),
                    tags_json,
                    note,
                    updated_at_ms
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_traffic_annotations(
        &self,
    ) -> Result<HashMap<i64, TrafficAnnotationRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT traffic_id, color, bookmarked, tags_json, note, updated_at_ms FROM traffic_annotations",
        )?;
        let rows = stmt.query_map([], |row| {
            let tags_raw: String = row.get(3)?;
            let tags: Vec<String> = serde_json::from_str(&tags_raw).unwrap_or_default();
            Ok(TrafficAnnotationRecord {
                traffic_id: row.get(0)?,
                color: row.get(1)?,
                bookmarked: row.get::<_, i32>(2)? != 0,
                tags,
                note: row.get(4)?,
                updated_at_ms: row.get(5)?,
            })
        })?;
        let mut out = HashMap::new();
        for r in rows {
            let rec = r?;
            out.insert(rec.traffic_id, rec);
        }
        Ok(out)
    }

    pub fn record_oast_callback(&self, cb: &OastCallbackRecord) -> Result<i64, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO oast_callbacks (token, label, method, path, headers_json, body_preview, remote_addr, timestamp_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                cb.token,
                cb.label,
                cb.method,
                cb.path,
                cb.headers_json,
                cb.body_preview,
                cb.remote_addr,
                cb.timestamp_ms
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_oast_callbacks(&self, limit: usize) -> Result<Vec<OastCallbackRecord>, StoreError> {
        self.oast_callbacks(clamp_query_limit(limit))
    }

    /// Every out-of-band callback, newest first: what hits are counted over.
    pub fn all_oast_callbacks(&self) -> Result<Vec<OastCallbackRecord>, StoreError> {
        // SQLite reads a negative limit as none.
        self.oast_callbacks(-1)
    }

    fn oast_callbacks(&self, lim: i64) -> Result<Vec<OastCallbackRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, token, label, method, path, headers_json, body_preview, remote_addr, timestamp_ms
             FROM oast_callbacks ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![lim], |row| {
            Ok(OastCallbackRecord {
                id: row.get(0)?,
                token: row.get(1)?,
                label: row.get(2)?,
                method: row.get(3)?,
                path: row.get(4)?,
                headers_json: row.get(5)?,
                body_preview: row.get(6)?,
                remote_addr: row.get(7)?,
                timestamp_ms: row.get(8)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn upsert_audit_template(&self, tpl: &AuditTemplateRecord) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO audit_templates (id, name, severity, enabled, yaml_text, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
               name = excluded.name,
               severity = excluded.severity,
               enabled = excluded.enabled,
               yaml_text = excluded.yaml_text,
               updated_at_ms = excluded.updated_at_ms",
            params![
                tpl.id,
                tpl.name,
                tpl.severity,
                i32::from(tpl.enabled),
                tpl.yaml_text,
                tpl.updated_at_ms
            ],
        )?;
        Ok(())
    }

    pub fn list_audit_templates(&self) -> Result<Vec<AuditTemplateRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, name, severity, enabled, yaml_text, updated_at_ms
             FROM audit_templates ORDER BY updated_at_ms DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(AuditTemplateRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                severity: row.get(2)?,
                enabled: row.get::<_, i32>(3)? != 0,
                yaml_text: row.get(4)?,
                updated_at_ms: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn delete_audit_template(&self, id: &str) -> Result<bool, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(conn.execute("DELETE FROM audit_templates WHERE id = ?1", params![id])? > 0)
    }

    pub fn upsert_session_cookie(&self, c: &SessionCookieRecord) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO session_cookies (id, domain, path, name, value, secure, http_only, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
               value = excluded.value,
               secure = excluded.secure,
               http_only = excluded.http_only,
               updated_at_ms = excluded.updated_at_ms",
            params![
                c.id,
                c.domain,
                c.path,
                c.name,
                c.value,
                i32::from(c.secure),
                i32::from(c.http_only),
                c.updated_at_ms
            ],
        )?;
        Ok(())
    }

    pub fn list_session_cookies(&self) -> Result<Vec<SessionCookieRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, domain, path, name, value, secure, http_only, updated_at_ms
             FROM session_cookies ORDER BY domain ASC, name ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(SessionCookieRecord {
                id: row.get(0)?,
                domain: row.get(1)?,
                path: row.get(2)?,
                name: row.get(3)?,
                value: row.get(4)?,
                secure: row.get::<_, i32>(5)? != 0,
                http_only: row.get::<_, i32>(6)? != 0,
                updated_at_ms: row.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn delete_session_cookie(&self, id: &str) -> Result<bool, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(conn.execute("DELETE FROM session_cookies WHERE id = ?1", params![id])? > 0)
    }

    pub fn upsert_auth_macro(&self, m: &AuthMacroRecord) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO auth_macros (id, name, login_method, login_url, login_body, extract_kind, extract_pattern, inject_header, inject_prefix, enabled, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(id) DO UPDATE SET
               name = excluded.name,
               login_method = excluded.login_method,
               login_url = excluded.login_url,
               login_body = excluded.login_body,
               extract_kind = excluded.extract_kind,
               extract_pattern = excluded.extract_pattern,
               inject_header = excluded.inject_header,
               inject_prefix = excluded.inject_prefix,
               enabled = excluded.enabled,
               updated_at_ms = excluded.updated_at_ms",
            params![
                m.id,
                m.name,
                m.login_method,
                m.login_url,
                m.login_body,
                m.extract_kind,
                m.extract_pattern,
                m.inject_header,
                m.inject_prefix,
                i32::from(m.enabled),
                m.updated_at_ms
            ],
        )?;
        drop(conn);
        self.record_row(m)
    }

    pub fn list_auth_macros(&self) -> Result<Vec<AuthMacroRecord>, StoreError> {
        let mut rows = self.stored_auth_macros()?;
        self.filter_rows(&mut rows);
        Ok(rows)
    }

    pub(super) fn stored_auth_macros(&self) -> Result<Vec<AuthMacroRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, name, login_method, login_url, login_body, extract_kind, extract_pattern, inject_header, inject_prefix, enabled, updated_at_ms
             FROM auth_macros ORDER BY updated_at_ms DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(AuthMacroRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                login_method: row.get(2)?,
                login_url: row.get(3)?,
                login_body: row.get(4)?,
                extract_kind: row.get(5)?,
                extract_pattern: row.get(6)?,
                inject_header: row.get(7)?,
                inject_prefix: row.get(8)?,
                enabled: row.get::<_, i32>(9)? != 0,
                updated_at_ms: row.get(10)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn delete_auth_macro(&self, id: &str) -> Result<bool, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(conn.execute("DELETE FROM auth_macros WHERE id = ?1", params![id])? > 0)
    }

    pub fn upsert_custom_tool(&self, t: &CustomToolRecord) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO custom_tools (id, name, description, kind, schema_json, template_json, enabled, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
               name = excluded.name,
               description = excluded.description,
               kind = excluded.kind,
               schema_json = excluded.schema_json,
               template_json = excluded.template_json,
               enabled = excluded.enabled,
               updated_at_ms = excluded.updated_at_ms",
            params![
                t.id,
                t.name,
                t.description,
                t.kind,
                t.schema_json,
                t.template_json,
                i32::from(t.enabled),
                t.updated_at_ms
            ],
        )?;
        drop(conn);
        self.record_row(t)
    }

    pub fn list_custom_tools(&self) -> Result<Vec<CustomToolRecord>, StoreError> {
        let mut rows = self.stored_custom_tools()?;
        self.filter_rows(&mut rows);
        Ok(rows)
    }

    pub(super) fn stored_custom_tools(&self) -> Result<Vec<CustomToolRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, name, description, kind, schema_json, template_json, enabled, updated_at_ms
             FROM custom_tools ORDER BY updated_at_ms DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(CustomToolRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                description: row.get(2)?,
                kind: row.get(3)?,
                schema_json: row.get(4)?,
                template_json: row.get(5)?,
                enabled: row.get::<_, i32>(6)? != 0,
                updated_at_ms: row.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn delete_custom_tool(&self, id: &str) -> Result<bool, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(conn.execute("DELETE FROM custom_tools WHERE id = ?1", params![id])? > 0)
    }

    /// Delete every exchange to `host`, as [`WorkspaceStore::delete_traffic`] does; the
    /// exchanges are chosen inside the deleting transaction, so one captured meanwhile goes too.
    pub fn purge_traffic_by_host(
        &self,
        host: &str,
        blobs: &crate::blobs::BlobStore,
    ) -> Result<DeletedTraffic, StoreError> {
        let named = ["http", "https"]
            .iter()
            .filter_map(|scheme| Server::of_stored(scheme, host))
            .collect();
        self.delete_traffic_matching(blobs, Some(Purge::Matching(named)), |tx| {
            check_purged_host(tx, host)?;
            tx.execute(
                "INSERT OR IGNORE INTO temp.doomed_traffic (id)
                 SELECT id FROM traffic_exchanges WHERE host = ?1",
                params![host],
            )?;
            Ok(())
        })
    }

    /// Delete every exchange to `host` whose stored scheme is one of `schemes` (`""` for an
    /// exchange recorded without one), as [`WorkspaceStore::purge_traffic_by_host`] does.
    pub fn purge_traffic_by_origin(
        &self,
        host: &str,
        schemes: &[&str],
        blobs: &crate::blobs::BlobStore,
    ) -> Result<DeletedTraffic, StoreError> {
        let named = schemes
            .iter()
            .filter_map(|scheme| Server::of_stored(scheme, host))
            .collect();
        self.delete_traffic_matching(blobs, Some(Purge::Matching(named)), |tx| {
            check_purged_host(tx, host)?;
            let mut insert = tx.prepare(
                "INSERT OR IGNORE INTO temp.doomed_traffic (id)
                 SELECT id FROM traffic_exchanges WHERE host = ?1 AND COALESCE(scheme, '') = ?2",
            )?;
            for scheme in schemes {
                insert.execute(params![host, scheme])?;
            }
            Ok(())
        })
    }

    /// Delete every exchange, as [`WorkspaceStore::delete_traffic`] does.
    pub fn purge_all_traffic(
        &self,
        blobs: &crate::blobs::BlobStore,
    ) -> Result<DeletedTraffic, StoreError> {
        self.delete_traffic_matching(blobs, Some(Purge::All), |tx| {
            tx.execute(
                "INSERT OR IGNORE INTO temp.doomed_traffic (id) SELECT id FROM traffic_exchanges",
                [],
            )?;
            Ok(())
        })
    }

    /// Delete exchanges `ids` with their annotations and search rows in one transaction, then
    /// remove from `blobs` the bodies nothing stored still references. An exchange a finding or
    /// a goal still names as evidence stays, and is reported in [`DeletedTraffic::kept`].
    ///
    /// The rows go first, without the blob [`removal_gate`](crate::blobs::removal_gate), so
    /// capture never waits on a large deletion; the gate is then held only while the store
    /// decides which bodies nothing names (see [`WorkspaceStore::finish_blob_removals`]).
    pub fn delete_traffic(
        &self,
        ids: &[i64],
        blobs: &crate::blobs::BlobStore,
    ) -> Result<DeletedTraffic, StoreError> {
        self.delete_traffic_matching(blobs, None, |tx| {
            let mut insert =
                tx.prepare("INSERT OR IGNORE INTO temp.doomed_traffic (id) VALUES (?1)")?;
            for id in ids {
                insert.execute([id])?;
            }
            Ok(())
        })
    }

    /// [`WorkspaceStore::delete_traffic`] of the exchanges `choose` puts in
    /// `temp.doomed_traffic`. A `purge` also takes what the ledger of subjects and tries holds
    /// of them, and replaces the older backups once the rows are gone, whether or not their
    /// bodies then can be removed.
    fn delete_traffic_matching(
        &self,
        blobs: &crate::blobs::BlobStore,
        purge: Option<Purge>,
        choose: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<(), StoreError>,
    ) -> Result<DeletedTraffic, StoreError> {
        let purged = purge.is_some();
        let (deleted, kept, forgotten) = {
            let mut conn = self
                .conn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let tx = conn.transaction()?;
            // Before any row goes: what proofs keep must be known.
            proof_observations(&tx, blobs)?;
            ensure_deletion_tables(&tx)?;
            tx.execute("DELETE FROM temp.doomed_traffic", [])?;
            choose(&tx)?;
            let mut kept = Vec::new();
            for (reason, sql) in KEPT_TRAFFIC_QUERIES {
                let ids = {
                    let mut stmt = tx.prepare(sql)?;
                    stmt.query_map([], |row| row.get::<_, i64>(0))?
                        .collect::<Result<Vec<_>, _>>()?
                };
                let mut spare = tx.prepare("DELETE FROM temp.doomed_traffic WHERE id = ?1")?;
                for id in ids {
                    spare.execute([id])?;
                    kept.push(KeptTraffic { id, reason });
                }
            }
            kept.sort_by_key(|k| k.id);
            for column in ["request_blob_hash", "response_blob_hash"] {
                tx.execute(
                    &format!(
                        "INSERT INTO blob_removal_retries (hash, due_ms)
                         SELECT {column}, 0 FROM traffic_exchanges
                         WHERE id IN (SELECT id FROM temp.doomed_traffic) AND {column} IS NOT NULL
                         ON CONFLICT(hash) DO UPDATE SET due_ms = 0"
                    ),
                    [],
                )?;
            }
            tx.execute(
                "DELETE FROM traffic_annotations WHERE traffic_id IN (SELECT id FROM temp.doomed_traffic)",
                [],
            )?;
            tx.execute(
                "DELETE FROM traffic_fts WHERE traffic_id IN (SELECT id FROM temp.doomed_traffic)",
                [],
            )?;
            let forgotten = match purge {
                Some(purge) => purge_ledger(&tx, purge)?,
                None => 0,
            };
            let deleted = tx.execute(
                "DELETE FROM traffic_exchanges WHERE id IN (SELECT id FROM temp.doomed_traffic)",
                [],
            )?;
            tx.execute("DELETE FROM temp.doomed_traffic", [])?;
            tx.commit()?;
            (deleted, kept, forgotten)
        };
        if purged && deleted + forgotten > 0 {
            self.purged();
        }
        let removed = self.finish_blob_removals(blobs)?;
        Ok(DeletedTraffic {
            deleted,
            kept,
            ..removed
        })
    }

    /// Remove the bodies deletions left to decide, queued in `blob_removal_retries` (so a crash
    /// loses none): those their rows held, and those kept earlier because they were just
    /// written, once [`BLOB_REMOVAL_GRACE`](crate::blobs::BLOB_REMOVAL_GRACE) has passed. Each
    /// goes when no stored row names it; one written within the grace is queued again. Every
    /// deletion runs it, and so do storage clean-up and opening the workspace.
    ///
    /// The blob [`removal_gate`](crate::blobs::removal_gate) is held while deciding (before the
    /// store lock, as pinned writers take them), and released before any file goes.
    pub fn finish_blob_removals(
        &self,
        blobs: &crate::blobs::BlobStore,
    ) -> Result<DeletedTraffic, StoreError> {
        let gate = crate::blobs::removal_gate();
        let orphaned = {
            let mut conn = self
                .conn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let tx = conn.transaction()?;
            ensure_deletion_tables(&tx)?;
            tx.execute("DELETE FROM temp.held_blobs", [])?;
            tx.execute(
                "INSERT OR IGNORE INTO temp.held_blobs (h)
                 SELECT hash FROM blob_removal_retries WHERE due_ms <= ?1",
                params![unix_ms()],
            )?;
            let due: Vec<String> = {
                let mut stmt = tx.prepare("SELECT h FROM temp.held_blobs")?;
                stmt.query_map([], |row| row.get(0))?
                    .collect::<Result<_, _>>()?
            };
            let orphaned = orphaned_blobs(&tx, blobs)?;
            // A hash a row names again needs no removal; the others leave the queue only once
            // their file is gone (below), so a crash or a failed removal retries them.
            let mut settle = tx.prepare("DELETE FROM blob_removal_retries WHERE hash = ?1")?;
            for hash in due.iter().filter(|h| orphaned.binary_search(h).is_err()) {
                settle.execute([hash])?;
            }
            drop(settle);
            tx.commit()?;
            orphaned
        };
        let removed = remove_blobs(blobs, &orphaned, gate.release());
        {
            let conn = self
                .conn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut settle = conn.prepare("DELETE FROM blob_removal_retries WHERE hash = ?1")?;
            for hash in &removed.gone {
                settle.execute([hash])?;
            }
            let due = unix_ms().saturating_add(
                i64::try_from(crate::blobs::BLOB_REMOVAL_GRACE.as_millis()).unwrap_or(i64::MAX),
            );
            let mut retry = conn.prepare(
                "INSERT OR REPLACE INTO blob_removal_retries (hash, due_ms) VALUES (?1, ?2)",
            )?;
            for hash in &removed.kept_fresh {
                retry.execute(params![hash, due])?;
            }
        }
        Ok(DeletedTraffic {
            kept_fresh: removed.kept_fresh.len(),
            orphaned,
            blob_failures: removed.failures,
            ..DeletedTraffic::default()
        })
    }

    /// Remove bodies a writer stored but whose row never came to be (the exchange was deleted
    /// while it was still pending), as [`WorkspaceStore::finish_blob_removals`] does: a body no
    /// row names goes once the grace has passed.
    pub fn discard_blobs(
        &self,
        hashes: &[String],
        blobs: &crate::blobs::BlobStore,
    ) -> Result<DeletedTraffic, StoreError> {
        self.queue_blob_removals(hashes)?;
        self.finish_blob_removals(blobs)
    }

    /// The bodies queued for removal and not yet gone (kept while within the grace), sorted.
    pub fn queued_blob_removals(&self) -> Result<Vec<String>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare("SELECT hash FROM blob_removal_retries ORDER BY hash")?;
        let hashes = stmt
            .query_map([], |row| row.get(0))?
            .collect::<Result<Vec<String>, _>>()?;
        Ok(hashes)
    }

    /// Queue `hashes` for [`WorkspaceStore::finish_blob_removals`] to decide now.
    fn queue_blob_removals(&self, hashes: &[String]) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut queue = conn.prepare(
            "INSERT INTO blob_removal_retries (hash, due_ms) VALUES (?1, 0)
             ON CONFLICT(hash) DO UPDATE SET due_ms = 0",
        )?;
        for hash in hashes {
            queue.execute([hash])?;
        }
        Ok(())
    }

    /// Record how exchange `id` was carried: whether Match and replace or Intercept changed
    /// it, the address it went to, and the listener port the client used.
    pub fn set_traffic_provenance(
        &self,
        id: i64,
        provenance: &TrafficProvenance,
    ) -> Result<bool, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let changed = conn.execute(
            "UPDATE traffic_exchanges SET edited = ?2, remote_ip = ?3, listener_port = ?4
             WHERE id = ?1",
            params![
                id,
                provenance.edited,
                provenance.remote_ip,
                provenance.listener_port
            ],
        )?;
        Ok(changed > 0)
    }

    /// Every blob the workspace still needs: those rows name and those their proof manifests
    /// (read from `blobs`) name.
    pub fn referenced_blob_hashes(
        &self,
        blobs: &crate::blobs::BlobStore,
    ) -> Result<HashSet<String>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        referenced_blob_hashes_in(&conn, blobs)
    }

    pub fn compact_storage(&self) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO traffic_fts(traffic_fts) VALUES('optimize')",
            [],
        )?;
        conn.execute_batch("VACUUM;")?;
        Ok(())
    }
}

/// What keeps an exchange from being deleted, with the query listing which of the exchanges
/// in `temp.doomed_traffic` it keeps (each `traffic_id` column is indexed, migration 0025).
const KEPT_TRAFFIC_QUERIES: [(KeptReason, &str); 3] = [
    (
        KeptReason::FindingEvidence,
        "SELECT d.id FROM temp.doomed_traffic d
         WHERE EXISTS (SELECT 1 FROM finding_evidence WHERE traffic_id = d.id)",
    ),
    (
        KeptReason::FindingEvidence,
        "SELECT d.id FROM temp.doomed_traffic d
         WHERE EXISTS (SELECT 1 FROM findings WHERE traffic_id = d.id)",
    ),
    (
        KeptReason::GoalProof,
        "SELECT d.id FROM temp.doomed_traffic d
         WHERE EXISTS (SELECT 1 FROM task_goals WHERE proof_traffic_id = d.id)",
    ),
];

/// Every blob hash the database behind `conn` names, directly or through a proof manifest in
/// `blobs`. A referencing table that cannot be read
/// is an error, never an empty answer: what reads this removes or drops what it misses.
pub(crate) fn referenced_blob_hashes_in(
    conn: &Connection,
    blobs: &crate::blobs::BlobStore,
) -> Result<HashSet<String>, StoreError> {
    let mut set: HashSet<String> = proof_observations(conn, blobs)?.into_iter().collect();
    for reference in BLOB_REFERENCES {
        // An archive or export reads a database an earlier version made as it is; a table that
        // version did not have names no blob.
        if reference.0 == "finding_attachments" && !table_exists(conn, reference.0)? {
            continue;
        }
        let mut stmt = conn.prepare(&blob_reference_query(reference))?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for row in rows {
            set.insert(row?);
        }
    }
    Ok(set)
}

fn table_exists(conn: &Connection, table: &str) -> Result<bool, rusqlite::Error> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        [table],
        |row| row.get(0),
    )
}

/// Milliseconds since the epoch, for the blob removal queue.
fn unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// The per-connection tables a deletion works in: the exchanges it removes, and the blob
/// hashes [`WorkspaceStore::finish_blob_removals`] is deciding.
fn ensure_deletion_tables(tx: &rusqlite::Transaction<'_>) -> Result<(), StoreError> {
    tx.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS doomed_traffic (id INTEGER PRIMARY KEY);
         CREATE TEMP TABLE IF NOT EXISTS held_blobs (h TEXT PRIMARY KEY);",
    )?;
    Ok(())
}

/// What became of the blobs a deletion found unreferenced.
struct BlobRemovals {
    /// Removed, or already absent.
    gone: Vec<String>,
    /// Why some could not go (`"<hash>: <error>"`); they stay queued.
    failures: Vec<String>,
    /// Written within the grace window, so left for a later removal.
    kept_fresh: Vec<String>,
}

/// Remove the `orphaned` blobs a deletion found, with the `cutoff` its gate gave (the rows are
/// gone either way, so a failure leaves only an unreferenced file behind).
fn remove_blobs(
    blobs: &crate::blobs::BlobStore,
    orphaned: &[String],
    cutoff: crate::blobs::RemovalCutoff,
) -> BlobRemovals {
    let mut removals = BlobRemovals {
        gone: Vec::new(),
        failures: Vec::new(),
        kept_fresh: Vec::new(),
    };
    for hash in orphaned {
        match blobs.remove(hash, cutoff) {
            Ok(crate::blobs::BlobRemoval::KeptFresh) => removals.kept_fresh.push(hash.clone()),
            Ok(crate::blobs::BlobRemoval::Removed | crate::blobs::BlobRemoval::Absent) => {
                removals.gone.push(hash.clone());
            }
            Err(e) => removals.failures.push(format!("{hash}: {e}")),
        }
    }
    removals
}

/// The hashes in `temp.held_blobs` that no stored row references any more, sorted, leaving
/// the table empty: one indexed `EXISTS` pass per referencing column.
fn orphaned_blobs(
    tx: &rusqlite::Transaction<'_>,
    blobs: &crate::blobs::BlobStore,
) -> Result<Vec<String>, StoreError> {
    let held: bool = tx.query_row("SELECT EXISTS (SELECT 1 FROM temp.held_blobs)", [], |r| {
        r.get(0)
    })?;
    if !held {
        return Ok(Vec::new());
    }
    let mut observed = tx.prepare("DELETE FROM temp.held_blobs WHERE h = ?1")?;
    for hash in proof_observations(tx, blobs)? {
        observed.execute([hash])?;
    }
    drop(observed);
    for (table, column) in BLOB_REFERENCES {
        tx.execute(
            &format!(
                "DELETE FROM temp.held_blobs
                 WHERE EXISTS (SELECT 1 FROM {table} WHERE {column} = held_blobs.h)"
            ),
            [],
        )?;
    }
    let orphaned = {
        let mut stmt = tx.prepare("SELECT h FROM temp.held_blobs ORDER BY h")?;
        stmt.query_map([], |row| row.get(0))?
            .collect::<Result<Vec<String>, _>>()?
    };
    tx.execute("DELETE FROM temp.held_blobs", [])?;
    Ok(orphaned)
}

/// What [`WorkspaceStore::delete_traffic`] (exchanges) or
/// [`WorkspaceStore::delete_ws_frames`] (WebSocket messages) removed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeletedTraffic {
    pub deleted: usize,
    /// The exchanges left in place because something still names them as evidence.
    pub kept: Vec<KeptTraffic>,
    /// Blob hashes the deleted rows held that no stored row references any more.
    pub orphaned: Vec<String>,
    /// Why some of those blobs could not be removed (`"<hash>: <error>"`); the rows went.
    pub blob_failures: Vec<String>,
    /// Those blobs left on disk because they were written within
    /// [`BLOB_REMOVAL_GRACE`](crate::blobs::BLOB_REMOVAL_GRACE) of the deletion; the next
    /// storage clean-up removes them if nothing names them by then.
    pub kept_fresh: usize,
}

impl DeletedTraffic {
    /// "2 kept: evidence for a finding" (one clause per reason), or `None` when all went.
    pub fn kept_summary(&self) -> Option<String> {
        let clauses: Vec<String> = [KeptReason::FindingEvidence, KeptReason::GoalProof]
            .into_iter()
            .filter_map(|reason| {
                let n = self.kept.iter().filter(|k| k.reason == reason).count();
                (n > 0).then(|| format!("{n} kept: {}", reason.label()))
            })
            .collect();
        (!clauses.is_empty()).then(|| clauses.join("; "))
    }
}

/// An exchange [`WorkspaceStore::delete_traffic`] left in place, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeptTraffic {
    pub id: i64,
    pub reason: KeptReason,
}

/// Why an exchange cannot be deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeptReason {
    /// A finding names it, as its exchange or as evidence.
    FindingEvidence,
    /// A goal names it as its proof.
    GoalProof,
}

impl KeptReason {
    pub fn label(self) -> &'static str {
        match self {
            Self::FindingEvidence => "evidence for a finding",
            Self::GoalProof => "proof for a goal",
        }
    }
}

/// How an exchange was carried, written by the proxy once it is recorded.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficProvenance {
    /// Match and replace or Intercept changed the request or the response.
    pub edited: bool,
    /// The address the request was sent to (`""` when unknown).
    pub remote_ip: String,
    /// The proxy listener port the client connected to.
    pub listener_port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficAnnotationRecord {
    pub traffic_id: i64,
    pub color: String,
    pub bookmarked: bool,
    pub tags: Vec<String>,
    pub note: String,
    pub updated_at_ms: i64,
}

/// Annotation fields to change on exchanges; `None` keeps the stored value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TrafficAnnotationPatch {
    pub color: Option<String>,
    pub note: Option<String>,
    pub bookmarked: Option<bool>,
    /// Replaces the tag list; entries are trimmed and empty ones dropped.
    pub tags: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OastCallbackRecord {
    pub id: i64,
    pub token: String,
    pub label: String,
    pub method: String,
    pub path: String,
    pub headers_json: String,
    pub body_preview: String,
    pub remote_addr: String,
    pub timestamp_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditTemplateRecord {
    pub id: String,
    pub name: String,
    pub severity: String,
    pub enabled: bool,
    pub yaml_text: String,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionCookieRecord {
    pub id: String,
    pub domain: String,
    pub path: String,
    pub name: String,
    pub value: String,
    pub secure: bool,
    pub http_only: bool,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthMacroRecord {
    pub id: String,
    pub name: String,
    pub login_method: String,
    pub login_url: String,
    pub login_body: String,
    pub extract_kind: String,
    pub extract_pattern: String,
    pub inject_header: String,
    pub inject_prefix: String,
    pub enabled: bool,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomToolRecord {
    pub id: String,
    pub name: String,
    pub description: String,
    pub kind: String,
    pub schema_json: String,
    pub template_json: String,
    pub enabled: bool,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LuauHookRecord {
    pub id: String,
    pub name: String,
    pub phase: String,
    pub enabled: bool,
    pub version: i64,
    pub script: String,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SseEventRecord {
    pub id: i64,
    pub traffic_id: Option<i64>,
    pub timestamp_ms: i64,
    pub event_type: String,
    pub event_id: String,
    pub data_preview: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetInterceptRuleRecord {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub match_kind: String,
    pub pattern: String,
    pub action: String,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandAuditRecord {
    pub id: i64,
    pub timestamp_ms: i64,
    pub command: String,
    pub risk_score: u8,
    pub risk_reasons: Vec<String>,
    pub decision: String,
    pub actor: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertDeliveryRecord {
    pub id: i64,
    pub channel_id: String,
    pub channel_name: String,
    pub timestamp_ms: i64,
    pub status: String,
    pub http_status: Option<u16>,
    pub latency_ms: i64,
    pub error_text: String,
    pub payload_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingEvidenceRecord {
    pub id: i64,
    pub finding_id: String,
    pub traffic_id: i64,
    pub poe_level: String,
    pub note: String,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingTriageRecord {
    pub finding_id: String,
    pub fingerprint: String,
    pub poe_level: String,
    pub triage_status: String,
    pub verification_note: String,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassiveAlertRecord {
    pub id: i64,
    pub traffic_id: Option<i64>,
    pub rule_id: String,
    pub severity: String,
    pub title: String,
    pub host: String,
    pub path: String,
    pub evidence: String,
    pub promoted_finding_id: Option<String>,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskGoalRecord {
    pub id: String,
    pub title: String,
    pub constraint_rule: String,
    pub status: String,
    pub proof_traffic_id: Option<i64>,
    pub proof_note: String,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsiLessonRecord {
    pub id: String,
    pub title: String,
    pub lesson: String,
    pub category: String,
    pub mode: String,
    pub evidence_count: i64,
    pub withdrawn: bool,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSecretRow {
    pub canonical_key: String,
    pub env: String,
    pub folder: String,
    pub name: String,
    pub sealed_record_json: String,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionAuditRow {
    pub seq: i64,
    pub timestamp_ms: i64,
    pub actor: String,
    pub action: String,
    pub resource: String,
    pub decision: String,
    pub detail: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoneytokenRow {
    pub id: String,
    pub label: String,
    pub kind: String,
    pub decoy_value: String,
    pub placement: String,
    pub created_at_ms: i64,
    pub trigger_count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PkiCertificateRow {
    pub serial: String,
    pub common_name: String,
    pub template: String,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
    pub revoked: bool,
    pub fingerprint_blake3: String,
    pub cert_pem: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowRunRow {
    pub run_id: String,
    pub workflow_id: String,
    pub status: String,
    pub state_json: String,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KmsKeyRow {
    pub key_id: String,
    pub key_kind: String,
    pub active_version: u32,
    pub enabled: bool,
    pub sealed_material_json: String,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PamMachineIdentityRow {
    pub client_id: String,
    pub name: String,
    pub allowed_scopes_json: String,
    pub revoked: bool,
    pub sealed_auth_json: String,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PamDynamicLeaseRow {
    pub lease_id: String,
    pub kind: String,
    pub resource: String,
    pub principal: String,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
    pub revoked: bool,
    pub workflow_run_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PamElevationRow {
    pub request_id: String,
    pub actor: String,
    pub target_resource: String,
    pub justification: String,
    pub ttl_seconds: i64,
    pub status: String,
    pub approved_by: Option<String>,
    pub expires_at_ms: Option<i64>,
    pub session_audit_hash: String,
    pub updated_at_ms: i64,
}

impl WorkspaceStore {
    /// Persist a sealed Vault secret record (ciphertext + AccessBundle metadata only; zero plaintext).
    pub fn upsert_vault_secret_row(&self, row: &VaultSecretRow) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO vault_secrets (canonical_key, env, folder, name, sealed_record_json, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(canonical_key) DO UPDATE SET
               env = excluded.env,
               folder = excluded.folder,
               name = excluded.name,
               sealed_record_json = excluded.sealed_record_json,
               updated_at_ms = excluded.updated_at_ms",
            params![
                row.canonical_key,
                row.env,
                row.folder,
                row.name,
                row.sealed_record_json,
                row.updated_at_ms
            ],
        )?;
        Ok(())
    }

    /// Compare-and-swap one sealed Vault secret row: write `row` only if the stored
    /// `sealed_record_json` still equals `expected` (`None` = the row must not exist yet).
    /// Returns `false`, writing nothing, when the row changed (or appeared, or vanished) meanwhile.
    pub fn swap_vault_secret_row(
        &self,
        expected: Option<&str>,
        row: &VaultSecretRow,
    ) -> Result<bool, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let changed = match expected {
            None => conn.execute(
                "INSERT INTO vault_secrets (canonical_key, env, folder, name, sealed_record_json, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(canonical_key) DO NOTHING",
                params![
                    row.canonical_key,
                    row.env,
                    row.folder,
                    row.name,
                    row.sealed_record_json,
                    row.updated_at_ms
                ],
            )?,
            Some(old) => conn.execute(
                "UPDATE vault_secrets SET env = ?2, folder = ?3, name = ?4,
                   sealed_record_json = ?5, updated_at_ms = ?6
                 WHERE canonical_key = ?1 AND sealed_record_json = ?7",
                params![
                    row.canonical_key,
                    row.env,
                    row.folder,
                    row.name,
                    row.sealed_record_json,
                    row.updated_at_ms,
                    old
                ],
            )?,
        };
        Ok(changed == 1)
    }

    /// Remove one sealed Vault secret row (the whole record, every version).
    pub fn delete_vault_secret_row(&self, canonical_key: &str) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "DELETE FROM vault_secrets WHERE canonical_key = ?1",
            params![canonical_key],
        )?;
        Ok(())
    }

    pub fn list_vault_secret_rows(&self) -> Result<Vec<VaultSecretRow>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT canonical_key, env, folder, name, sealed_record_json, updated_at_ms
             FROM vault_secrets ORDER BY canonical_key ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(VaultSecretRow {
                    canonical_key: r.get(0)?,
                    env: r.get(1)?,
                    folder: r.get(2)?,
                    name: r.get(3)?,
                    sealed_record_json: r.get(4)?,
                    updated_at_ms: r.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Append the protection audit row `next` builds from the last one, in one transaction so
    /// two writers cannot chain from the same row.
    pub fn append_protection_audit_row(
        &self,
        next: impl FnOnce(Option<&ProtectionAuditRow>) -> ProtectionAuditRow,
    ) -> Result<(), StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let last = tx
            .query_row(
                "SELECT seq, timestamp_ms, actor, action, resource, decision, detail, prev_hash, entry_hash
                 FROM protection_audit_log ORDER BY seq DESC LIMIT 1",
                [],
                protection_audit_row,
            )
            .optional()?;
        let row = next(last.as_ref());
        tx.execute(
            "INSERT INTO protection_audit_log
             (seq, timestamp_ms, actor, action, resource, decision, detail, prev_hash, entry_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                row.seq,
                row.timestamp_ms,
                row.actor,
                row.action,
                row.resource,
                row.decision,
                row.detail,
                row.prev_hash,
                row.entry_hash
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn list_protection_audit_rows(
        &self,
        limit: usize,
    ) -> Result<Vec<ProtectionAuditRow>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT seq, timestamp_ms, actor, action, resource, decision, detail, prev_hash, entry_hash
             FROM protection_audit_log ORDER BY seq ASC LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![clamp_query_limit(limit)], protection_audit_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn upsert_honeytoken_row(&self, row: &HoneytokenRow) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO honeytokens (id, label, kind, decoy_value, placement, created_at_ms, trigger_count)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET trigger_count = excluded.trigger_count",
            params![
                row.id,
                row.label,
                row.kind,
                row.decoy_value,
                row.placement,
                row.created_at_ms,
                row.trigger_count
            ],
        )?;
        Ok(())
    }

    pub fn list_honeytoken_rows(&self) -> Result<Vec<HoneytokenRow>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, label, kind, decoy_value, placement, created_at_ms, trigger_count
             FROM honeytokens ORDER BY created_at_ms DESC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(HoneytokenRow {
                    id: r.get(0)?,
                    label: r.get(1)?,
                    kind: r.get(2)?,
                    decoy_value: r.get(3)?,
                    placement: r.get(4)?,
                    created_at_ms: r.get(5)?,
                    trigger_count: r.get(6)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Add one hit to a honeytoken's count.
    pub fn count_honeytoken_hit(&self, id: &str) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "UPDATE honeytokens SET trigger_count = trigger_count + 1 WHERE id = ?1",
            params![id],
        )?;
        Ok(())
    }

    pub fn delete_honeytoken_row(&self, id: &str) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute("DELETE FROM honeytokens WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn upsert_pki_cert_row(&self, row: &PkiCertificateRow) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO pki_certificates
             (serial, common_name, template, issued_at_ms, expires_at_ms, revoked, fingerprint_blake3, cert_pem)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(serial) DO UPDATE SET revoked = excluded.revoked",
            params![
                row.serial,
                row.common_name,
                row.template,
                row.issued_at_ms,
                row.expires_at_ms,
                i64::from(row.revoked),
                row.fingerprint_blake3,
                row.cert_pem
            ],
        )?;
        Ok(())
    }

    pub fn list_pki_cert_rows(&self) -> Result<Vec<PkiCertificateRow>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT serial, common_name, template, issued_at_ms, expires_at_ms, revoked, fingerprint_blake3, cert_pem
             FROM pki_certificates ORDER BY issued_at_ms DESC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let rev: i64 = r.get(5)?;
                Ok(PkiCertificateRow {
                    serial: r.get(0)?,
                    common_name: r.get(1)?,
                    template: r.get(2)?,
                    issued_at_ms: r.get(3)?,
                    expires_at_ms: r.get(4)?,
                    revoked: rev != 0,
                    fingerprint_blake3: r.get(6)?,
                    cert_pem: r.get(7)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Persist a resumable `penta-workflow` DAG run checkpoint into SQLite WAL.
    pub fn upsert_workflow_run_row(&self, row: &WorkflowRunRow) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO workflow_runs (run_id, workflow_id, status, state_json, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(run_id) DO UPDATE SET
               status = excluded.status,
               state_json = excluded.state_json,
               updated_at_ms = excluded.updated_at_ms",
            params![
                row.run_id,
                row.workflow_id,
                row.status,
                row.state_json,
                row.updated_at_ms
            ],
        )?;
        Ok(())
    }

    pub fn get_workflow_run_row(&self, run_id: &str) -> Result<Option<WorkflowRunRow>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT run_id, workflow_id, status, state_json, updated_at_ms
             FROM workflow_runs WHERE run_id = ?1",
        )?;
        let mut rows = stmt.query_map(params![run_id], |r| {
            Ok(WorkflowRunRow {
                run_id: r.get(0)?,
                workflow_id: r.get(1)?,
                status: r.get(2)?,
                state_json: r.get(3)?,
                updated_at_ms: r.get(4)?,
            })
        })?;
        match rows.next() {
            Some(Ok(row)) => Ok(Some(row)),
            Some(Err(e)) => Err(StoreError::Sqlite(e)),
            None => Ok(None),
        }
    }

    pub fn list_workflow_run_rows(&self, limit: usize) -> Result<Vec<WorkflowRunRow>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT run_id, workflow_id, status, state_json, updated_at_ms
             FROM workflow_runs ORDER BY updated_at_ms DESC LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![clamp_query_limit(limit)], |r| {
                Ok(WorkflowRunRow {
                    run_id: r.get(0)?,
                    workflow_id: r.get(1)?,
                    status: r.get(2)?,
                    state_json: r.get(3)?,
                    updated_at_ms: r.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Persist a sealed KMS key row (ciphertext material only; zero plaintext key bytes).
    pub fn upsert_kms_key_row(&self, row: &KmsKeyRow) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO kms_keys (key_id, key_kind, active_version, enabled, sealed_material_json, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(key_id) DO UPDATE SET
               key_kind = excluded.key_kind,
               active_version = excluded.active_version,
               enabled = excluded.enabled,
               sealed_material_json = excluded.sealed_material_json,
               updated_at_ms = excluded.updated_at_ms",
            params![
                row.key_id,
                row.key_kind,
                i64::from(row.active_version),
                i64::from(row.enabled),
                row.sealed_material_json,
                row.updated_at_ms
            ],
        )?;
        Ok(())
    }

    pub fn list_kms_key_rows(&self) -> Result<Vec<KmsKeyRow>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT key_id, key_kind, active_version, enabled, sealed_material_json, updated_at_ms
             FROM kms_keys ORDER BY key_id ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let ver: i64 = r.get(2)?;
                let en: i64 = r.get(3)?;
                Ok(KmsKeyRow {
                    key_id: r.get(0)?,
                    key_kind: r.get(1)?,
                    active_version: u32::try_from(ver).unwrap_or(1),
                    enabled: en != 0,
                    sealed_material_json: r.get(4)?,
                    updated_at_ms: r.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Persist a PAM Machine Identity row with encrypted salt + keyed BLAKE3 verifier.
    pub fn upsert_pam_identity_row(&self, row: &PamMachineIdentityRow) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO pam_machine_identities
             (client_id, name, allowed_scopes_json, revoked, sealed_auth_json, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(client_id) DO UPDATE SET
               name = excluded.name,
               allowed_scopes_json = excluded.allowed_scopes_json,
               revoked = excluded.revoked,
               sealed_auth_json = excluded.sealed_auth_json,
               updated_at_ms = excluded.updated_at_ms",
            params![
                row.client_id,
                row.name,
                row.allowed_scopes_json,
                i64::from(row.revoked),
                row.sealed_auth_json,
                row.updated_at_ms
            ],
        )?;
        Ok(())
    }

    pub fn list_pam_identity_rows(&self) -> Result<Vec<PamMachineIdentityRow>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT client_id, name, allowed_scopes_json, revoked, sealed_auth_json, updated_at_ms
             FROM pam_machine_identities ORDER BY client_id ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let rev: i64 = r.get(3)?;
                Ok(PamMachineIdentityRow {
                    client_id: r.get(0)?,
                    name: r.get(1)?,
                    allowed_scopes_json: r.get(2)?,
                    revoked: rev != 0,
                    sealed_auth_json: r.get(4)?,
                    updated_at_ms: r.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn upsert_pam_lease_row(&self, row: &PamDynamicLeaseRow) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO pam_dynamic_leases
             (lease_id, kind, resource, principal, issued_at_ms, expires_at_ms, revoked, workflow_run_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(lease_id) DO UPDATE SET
               revoked = excluded.revoked,
               expires_at_ms = excluded.expires_at_ms",
            params![
                row.lease_id,
                row.kind,
                row.resource,
                row.principal,
                row.issued_at_ms,
                row.expires_at_ms,
                i64::from(row.revoked),
                row.workflow_run_id
            ],
        )?;
        Ok(())
    }

    pub fn list_pam_lease_rows(&self) -> Result<Vec<PamDynamicLeaseRow>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT lease_id, kind, resource, principal, issued_at_ms, expires_at_ms, revoked, workflow_run_id
             FROM pam_dynamic_leases ORDER BY issued_at_ms DESC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let rev: i64 = r.get(6)?;
                Ok(PamDynamicLeaseRow {
                    lease_id: r.get(0)?,
                    kind: r.get(1)?,
                    resource: r.get(2)?,
                    principal: r.get(3)?,
                    issued_at_ms: r.get(4)?,
                    expires_at_ms: r.get(5)?,
                    revoked: rev != 0,
                    workflow_run_id: r.get(7)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn upsert_pam_elevation_row(&self, row: &PamElevationRow) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO pam_elevations
             (request_id, actor, target_resource, justification, ttl_seconds, status, approved_by, expires_at_ms, session_audit_hash, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(request_id) DO UPDATE SET
               status = excluded.status,
               approved_by = excluded.approved_by,
               expires_at_ms = excluded.expires_at_ms,
               updated_at_ms = excluded.updated_at_ms",
            params![
                row.request_id,
                row.actor,
                row.target_resource,
                row.justification,
                row.ttl_seconds,
                row.status,
                row.approved_by,
                row.expires_at_ms,
                row.session_audit_hash,
                row.updated_at_ms
            ],
        )?;
        Ok(())
    }

    pub fn list_pam_elevation_rows(&self) -> Result<Vec<PamElevationRow>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT request_id, actor, target_resource, justification, ttl_seconds, status, approved_by, expires_at_ms, session_audit_hash, updated_at_ms
             FROM pam_elevations ORDER BY updated_at_ms DESC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(PamElevationRow {
                    request_id: r.get(0)?,
                    actor: r.get(1)?,
                    target_resource: r.get(2)?,
                    justification: r.get(3)?,
                    ttl_seconds: r.get(4)?,
                    status: r.get(5)?,
                    approved_by: r.get(6)?,
                    expires_at_ms: r.get(7)?,
                    session_audit_hash: r.get(8)?,
                    updated_at_ms: r.get(9)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Persist an LLM provider invocation telemetry row (idempotent by `id`).
    pub fn record_llm_telemetry(&self, record: &LlmTelemetryRecord) -> Result<(), StoreError> {
        if record.id.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "llm_telemetry id must not be empty".to_string(),
            ));
        }
        if record.provider.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "llm_telemetry provider must not be empty".to_string(),
            ));
        }
        if record.model.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "llm_telemetry model must not be empty".to_string(),
            ));
        }
        if record.status.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "llm_telemetry status must not be empty".to_string(),
            ));
        }
        if record.attempt_count == 0 {
            return Err(StoreError::InvalidInput(
                "llm_telemetry attempt_count must be >= 1".to_string(),
            ));
        }
        let latency_ms = i64::try_from(record.latency_ms).unwrap_or(i64::MAX);
        let prompt_tokens = i64::try_from(record.prompt_tokens).unwrap_or(i64::MAX);
        let completion_tokens = i64::try_from(record.completion_tokens).unwrap_or(i64::MAX);
        let attempt_count = i64::from(record.attempt_count);

        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO llm_telemetry
                (id, created_at_ms, provider, model, latency_ms, prompt_tokens, completion_tokens, failover_from, attempt_count, status, error_summary)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(id) DO UPDATE SET
                created_at_ms = excluded.created_at_ms,
                provider = excluded.provider,
                model = excluded.model,
                latency_ms = excluded.latency_ms,
                prompt_tokens = excluded.prompt_tokens,
                completion_tokens = excluded.completion_tokens,
                failover_from = excluded.failover_from,
                attempt_count = excluded.attempt_count,
                status = excluded.status,
                error_summary = excluded.error_summary",
            params![
                record.id,
                record.created_at_ms,
                record.provider,
                record.model,
                latency_ms,
                prompt_tokens,
                completion_tokens,
                record.failover_from,
                attempt_count,
                record.status,
                record.error_summary,
            ],
        )?;
        Ok(())
    }

    /// List recent LLM telemetry entries ordered newest-first (`limit` clamped to `<= 2000`).
    pub fn list_llm_telemetry(&self, limit: usize) -> Result<Vec<LlmTelemetryRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let lim = clamp_limit_to(limit, MAX_LLM_TELEMETRY_LIMIT);
        let mut stmt = conn.prepare(
            "SELECT id, created_at_ms, provider, model, latency_ms, prompt_tokens, completion_tokens, failover_from, attempt_count, status, error_summary
             FROM llm_telemetry
             ORDER BY created_at_ms DESC, id DESC
             LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![lim], map_llm_telemetry_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Aggregate LLM call counts, failures, failovers, average latency, and token totals per provider.
    pub fn summarize_llm_telemetry(&self) -> Result<Vec<ProviderTelemetrySummary>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT
                provider,
                COUNT(*) AS total_calls,
                SUM(CASE WHEN LOWER(TRIM(status)) NOT IN ('ok', 'success', 'succeeded', 'completed') THEN 1 ELSE 0 END) AS failed_calls,
                SUM(CASE WHEN failover_from IS NOT NULL AND TRIM(failover_from) != '' THEN 1 ELSE 0 END) AS failover_calls,
                AVG(CAST(latency_ms AS REAL)) AS avg_latency_ms,
                SUM(prompt_tokens) AS total_prompt_tokens,
                SUM(completion_tokens) AS total_completion_tokens
             FROM llm_telemetry
             GROUP BY provider
             ORDER BY provider ASC",
        )?;
        let rows = stmt
            .query_map([], |row| {
                let total_calls = u64::try_from(row.get::<_, i64>(1)?).unwrap_or(0);
                let failed_calls = u64::try_from(row.get::<_, i64>(2)?).unwrap_or(0);
                let failover_calls = u64::try_from(row.get::<_, i64>(3)?).unwrap_or(0);
                let avg_latency_ms: f64 = row.get::<_, Option<f64>>(4)?.unwrap_or(0.0);
                let total_prompt_tokens = u64::try_from(row.get::<_, i64>(5)?).unwrap_or(0);
                let total_completion_tokens = u64::try_from(row.get::<_, i64>(6)?).unwrap_or(0);
                Ok(ProviderTelemetrySummary {
                    provider: row.get(0)?,
                    total_calls,
                    failed_calls,
                    failover_calls,
                    avg_latency_ms,
                    total_prompt_tokens,
                    total_completion_tokens,
                    total_tokens: total_prompt_tokens.saturating_add(total_completion_tokens),
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Persist a static reverse-engineering binary triage report (idempotent upsert by `sha256`).
    ///
    /// Preserves an existing `yara_rule` when `yara_rule` is `None` on subsequent upserts.
    pub fn save_binary_triage_report(
        &self,
        file_name: &str,
        report: &StaticTriageReport,
        yara_rule: Option<&str>,
    ) -> Result<StoredBinaryTriageRecord, StoreError> {
        let clean_name = file_name.trim();
        if clean_name.is_empty() {
            return Err(StoreError::InvalidInput(
                "binary triage file_name must not be empty".to_string(),
            ));
        }
        let sha256 = report.sha256.trim().to_ascii_lowercase();
        if sha256.is_empty() {
            return Err(StoreError::InvalidInput(
                "binary triage report sha256 must not be empty".to_string(),
            ));
        }

        let created_at_ms = current_epoch_ms();
        let id = format!("re-{sha256}");
        let format_str = report.format.as_str().to_string();
        let size_bytes = i64::try_from(report.size_bytes).unwrap_or(i64::MAX);
        let anomaly_count = i64::try_from(report.anomalies.len()).unwrap_or(i64::MAX);
        let llm_injection_count_usize = report
            .evidence
            .iter()
            .filter(|ev| ev.kind == EvidenceKind::LlmInjectionText)
            .count();
        let llm_injection_count = i64::try_from(llm_injection_count_usize).unwrap_or(i64::MAX);
        let report_json = serde_json::to_string(report)?;
        let yara_clean = yara_rule.filter(|s| !s.trim().is_empty());

        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO binary_triage_reports
                (id, created_at_ms, file_name, sha256, blake3, format, size_bytes, overall_entropy, anomaly_count, llm_injection_count, report_json, yara_rule)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(sha256) DO UPDATE SET
                created_at_ms = excluded.created_at_ms,
                file_name = excluded.file_name,
                blake3 = excluded.blake3,
                format = excluded.format,
                size_bytes = excluded.size_bytes,
                overall_entropy = excluded.overall_entropy,
                anomaly_count = excluded.anomaly_count,
                llm_injection_count = excluded.llm_injection_count,
                report_json = excluded.report_json,
                yara_rule = COALESCE(excluded.yara_rule, binary_triage_reports.yara_rule)",
            params![
                id,
                created_at_ms,
                clean_name,
                sha256,
                report.blake3,
                format_str,
                size_bytes,
                report.overall_entropy,
                anomaly_count,
                llm_injection_count,
                report_json,
                yara_clean,
            ],
        )?;

        let stored = tx.query_row(
            "SELECT id, created_at_ms, file_name, sha256, blake3, format, size_bytes, overall_entropy, anomaly_count, llm_injection_count, report_json, yara_rule
             FROM binary_triage_reports
             WHERE sha256 = ?1
             LIMIT 1",
            params![sha256],
            map_binary_triage_row,
        )?;
        tx.commit()?;
        Ok(stored)
    }

    /// Look up a persisted static binary triage report by its lowercase SHA-256 hex digest.
    pub fn get_binary_triage_report_by_sha256(
        &self,
        sha256: &str,
    ) -> Result<Option<StoredBinaryTriageRecord>, StoreError> {
        let normalized = sha256.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return Ok(None);
        }
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let row = conn
            .query_row(
                "SELECT id, created_at_ms, file_name, sha256, blake3, format, size_bytes, overall_entropy, anomaly_count, llm_injection_count, report_json, yara_rule
                 FROM binary_triage_reports
                 WHERE sha256 = ?1
                 LIMIT 1",
                params![normalized],
                map_binary_triage_row,
            )
            .optional()?;
        Ok(row)
    }

    /// List persisted static binary triage reports ordered newest-first (`limit` clamped to `<= 500`).
    pub fn list_binary_triage_reports(
        &self,
        limit: usize,
    ) -> Result<Vec<StoredBinaryTriageRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let lim = clamp_limit_to(limit, MAX_BINARY_TRIAGE_LIMIT);
        let mut stmt = conn.prepare(
            "SELECT id, created_at_ms, file_name, sha256, blake3, format, size_bytes, overall_entropy, anomaly_count, llm_injection_count, report_json, yara_rule
             FROM binary_triage_reports
             ORDER BY created_at_ms DESC, id DESC
             LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![lim], map_binary_triage_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}

/// Persisted LLM provider invocation telemetry row (latency, tokens, failovers, status).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmTelemetryRecord {
    pub id: String,
    pub created_at_ms: i64,
    pub provider: String,
    pub model: String,
    pub latency_ms: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub failover_from: Option<String>,
    pub attempt_count: u32,
    pub status: String,
    pub error_summary: Option<String>,
}

/// Aggregated LLM telemetry metrics per provider.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderTelemetrySummary {
    pub provider: String,
    pub total_calls: u64,
    pub failed_calls: u64,
    pub failover_calls: u64,
    pub avg_latency_ms: f64,
    pub total_prompt_tokens: u64,
    pub total_completion_tokens: u64,
    pub total_tokens: u64,
}

/// Persisted static reverse-engineering binary triage report with optional YARA-X rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredBinaryTriageRecord {
    pub id: String,
    pub created_at_ms: i64,
    pub file_name: String,
    pub sha256: String,
    pub blake3: String,
    pub format: String,
    pub size_bytes: u64,
    pub overall_entropy: f64,
    pub anomaly_count: usize,
    pub llm_injection_count: usize,
    pub report_json: String,
    pub yara_rule: Option<String>,
}

impl StoredBinaryTriageRecord {
    /// Deserialize the persisted JSON payload back into a [`StaticTriageReport`].
    pub fn parse_report(&self) -> Result<StaticTriageReport, StoreError> {
        Ok(serde_json::from_str(&self.report_json)?)
    }
}

fn map_finding_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<FindingRecord> {
    Ok(FindingRecord {
        id: row.get(0)?,
        title: row.get(1)?,
        severity: row.get(2)?,
        vuln_class: row.get(3)?,
        status: row.get(4)?,
        asset_id: row.get(5)?,
        traffic_id: row.get(6)?,
        summary: row.get(7)?,
        poc_script: row.get(8)?,
        created_at_ms: row.get(9)?,
    })
}

fn map_llm_telemetry_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<LlmTelemetryRecord> {
    let latency_ms = u64::try_from(row.get::<_, i64>(4)?).unwrap_or(0);
    let prompt_tokens = u64::try_from(row.get::<_, i64>(5)?).unwrap_or(0);
    let completion_tokens = u64::try_from(row.get::<_, i64>(6)?).unwrap_or(0);
    let attempt_count = u32::try_from(row.get::<_, i64>(8)?).unwrap_or(1).max(1);
    Ok(LlmTelemetryRecord {
        id: row.get(0)?,
        created_at_ms: row.get(1)?,
        provider: row.get(2)?,
        model: row.get(3)?,
        latency_ms,
        prompt_tokens,
        completion_tokens,
        failover_from: row.get(7)?,
        attempt_count,
        status: row.get(9)?,
        error_summary: row.get(10)?,
    })
}

fn map_binary_triage_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredBinaryTriageRecord> {
    let size_bytes = u64::try_from(row.get::<_, i64>(6)?).unwrap_or(0);
    let anomaly_count = usize::try_from(row.get::<_, i64>(8)?).unwrap_or(0);
    let llm_injection_count = usize::try_from(row.get::<_, i64>(9)?).unwrap_or(0);
    Ok(StoredBinaryTriageRecord {
        id: row.get(0)?,
        created_at_ms: row.get(1)?,
        file_name: row.get(2)?,
        sha256: row.get(3)?,
        blake3: row.get(4)?,
        format: row.get(5)?,
        size_bytes,
        overall_entropy: row.get(7)?,
        anomaly_count,
        llm_injection_count,
        report_json: row.get(10)?,
        yara_rule: row.get(11)?,
    })
}

/// SQL for a finding `f` with triage row `ft` that the proof gate dismissed and nobody has
/// judged since. Only the gate writes the status `dismissed`.
const DISMISSED_BY_GATE: &str =
    "(f.status = 'dismissed' AND f.lane = 'refuted' AND ft.triage_status = 'pending')";

fn finding_stands_in(conn: &Connection, id: &str) -> Result<bool, StoreError> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM findings
         WHERE id = ?1 AND lane != 'refuted' AND status != 'false_positive')",
        params![id],
        |row| row.get(0),
    )?)
}

fn write_coverage_entry(conn: &Connection, entry: &CoverageEntryRecord) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO coverage_entries (id, surface, risk_area, outcome, evidence, reason, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
               surface = excluded.surface,
               risk_area = excluded.risk_area,
               outcome = excluded.outcome,
               evidence = excluded.evidence,
               reason = excluded.reason,
               updated_at_ms = excluded.updated_at_ms",
        params![
            entry.id,
            entry.surface,
            entry.risk_area,
            entry.outcome,
            entry.evidence,
            entry.reason,
            entry.updated_at_ms
        ],
    )?;
    Ok(())
}

/// What a report of a finding with `status` says of it.
fn reported_result(status: &str) -> MachineResult {
    if status.eq_ignore_ascii_case("verified") {
        MachineResult::Shown
    } else {
        MachineResult::Found
    }
}

pub(super) fn read_findings(conn: &Connection) -> Result<Vec<FindingRecord>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT id, title, severity, vuln_class, status, asset_id, traffic_id, summary, poc_script, created_at_ms
         FROM findings ORDER BY created_at_ms DESC",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(FindingRecord {
            id: row.get(0)?,
            title: row.get(1)?,
            severity: row.get(2)?,
            vuln_class: row.get(3)?,
            status: row.get(4)?,
            asset_id: row.get(5)?,
            traffic_id: row.get(6)?,
            summary: row.get(7)?,
            poc_script: row.get(8)?,
            created_at_ms: row.get(9)?,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub(super) fn read_triages(conn: &Connection) -> Result<Vec<FindingTriageRecord>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT finding_id, fingerprint, poe_level, triage_status, verification_note, updated_at_ms
         FROM finding_triage ORDER BY updated_at_ms DESC",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(FindingTriageRecord {
            finding_id: row.get(0)?,
            fingerprint: row.get(1)?,
            poe_level: row.get(2)?,
            triage_status: row.get(3)?,
            verification_note: row.get(4)?,
            updated_at_ms: row.get(5)?,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub(super) fn read_retests(
    conn: &Connection,
    finding_id: Option<&str>,
) -> Result<Vec<FindingRetestRecord>, StoreError> {
    let mut out = Vec::new();
    if let Some(fid) = finding_id {
        let mut stmt = conn.prepare(
            "SELECT id, finding_id, timestamp_ms, verdict, status_code, summary, evidence_blob_hash, given_by
             FROM finding_retests WHERE finding_id = ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(
            params![fid, clamp_query_limit(MAX_QUERY_LIMIT)],
            map_retest_row,
        )?;
        for r in rows {
            out.push(r?);
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT id, finding_id, timestamp_ms, verdict, status_code, summary, evidence_blob_hash, given_by
             FROM finding_retests ORDER BY id DESC LIMIT 1000",
        )?;
        let rows = stmt.query_map([], map_retest_row)?;
        for r in rows {
            out.push(r?);
        }
    }
    Ok(out)
}

pub(super) fn read_evidence(
    conn: &Connection,
    finding_id: Option<&str>,
) -> Result<Vec<FindingEvidenceRecord>, StoreError> {
    let lim = clamp_query_limit(MAX_QUERY_LIMIT);
    let mut out = Vec::new();
    if let Some(fid) = finding_id {
        let mut stmt = conn.prepare(
            "SELECT id, finding_id, traffic_id, poe_level, note, created_at_ms
             FROM finding_evidence WHERE finding_id = ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![fid, lim], map_evidence_row)?;
        for r in rows {
            out.push(r?);
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT id, finding_id, traffic_id, poe_level, note, created_at_ms
             FROM finding_evidence ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![lim], map_evidence_row)?;
        for r in rows {
            out.push(r?);
        }
    }
    Ok(out)
}

/// What a report reads of the findings.
pub(crate) struct ReportRows {
    pub(crate) findings: Vec<FindingRecord>,
    pub(crate) triages: Vec<FindingTriageRecord>,
    pub(crate) evidence: Vec<FindingEvidenceRecord>,
    pub(crate) retests: Vec<FindingRetestRecord>,
    pub(crate) cvss4: Vec<FindingCvss4Record>,
    pub(crate) standings: std::collections::HashMap<String, VerdictStanding>,
    pub(crate) lifecycles: Vec<FindingLifecycle>,
    /// The retests, by id, whose result was not applied.
    pub(crate) not_applied: std::collections::HashSet<i64>,
}

impl WorkspaceStore {
    /// All of [`ReportRows`] in one read transaction, so a write between two reads cannot put
    /// one state of a finding beside another.
    pub(crate) fn report_rows(&self) -> Result<ReportRows, StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // One snapshot that only reads: it takes no write lock.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        Ok(ReportRows {
            findings: read_findings(&tx)?,
            triages: read_triages(&tx)?,
            evidence: read_evidence(&tx, None)?,
            retests: read_retests(&tx, None)?,
            cvss4: finding_priority::read_cvss4_vectors(&tx)?,
            standings: verdicts::read_standings(&tx, None)?,
            lifecycles: issues::read_lifecycles(&tx)?,
            not_applied: retest::read_not_applied(&tx)?,
        })
    }
}

/// Merge another report of the finding `cur` into it: severity and status only rise, and a
/// resolved status stays.
fn merge_finding(
    conn: &Connection,
    cur: &FindingRecord,
    finding: &FindingRecord,
) -> Result<(), StoreError> {
    let merged_severity = if severity_rank(&finding.severity) > severity_rank(&cur.severity) {
        finding.severity.as_str()
    } else {
        cur.severity.as_str()
    };
    // A resolved status (fixed, false positive, duplicate...) is only reopened by a
    // retest or a triage change, never by a rescan finding the same issue again.
    let cur_resolved =
        RESOLVED_FINDING_STATUSES.contains(&cur.status.trim().to_ascii_lowercase().as_str());
    let merged_status = if !cur_resolved
        && finding_status_rank(&finding.status) > finding_status_rank(&cur.status)
    {
        finding.status.as_str()
    } else {
        cur.status.as_str()
    };
    let merged_summary = if !finding.summary.trim().is_empty() {
        finding.summary.as_str()
    } else {
        cur.summary.as_str()
    };
    let merged_poc = finding
        .poc_script
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or(cur.poc_script.as_deref());
    let merged_traffic_id = finding.traffic_id.or(cur.traffic_id);
    let merged_asset_id = cur.asset_id.as_deref().or(finding.asset_id.as_deref());
    let merged_title = if cur.title.trim().is_empty() {
        finding.title.as_str()
    } else {
        cur.title.as_str()
    };

    conn.execute(
        "UPDATE findings
         SET title = ?1,
             severity = ?2,
             status = ?3,
             asset_id = ?4,
             traffic_id = ?5,
             summary = ?6,
             poc_script = ?7
         WHERE id = ?8",
        params![
            merged_title,
            merged_severity,
            merged_status,
            merged_asset_id,
            merged_traffic_id,
            merged_summary,
            merged_poc,
            cur.id,
        ],
    )?;
    conn.execute(
        "UPDATE finding_triage SET updated_at_ms = ?1 WHERE finding_id = ?2",
        params![finding.created_at_ms.max(current_epoch_ms()), cur.id],
    )?;
    Ok(())
}

/// [`WorkspaceStore::upsert_finding`] inside `tx`.
fn upsert_in(
    tx: &Connection,
    finding: &FindingRecord,
    source: VerdictSource,
) -> Result<(), StoreError> {
    let result = reported_result(&finding.status);
    let now_ms = current_epoch_ms();
    let title = &finding.title;
    if verdicts::guard(tx, &finding.id, Some(result), source, title, now_ms)?.is_none() {
        let before = verdicts::State::read(tx, &finding.id)?;
        write_finding(tx, finding)?;
        verdicts::record_change(
            tx,
            &finding.id,
            before.as_ref(),
            Some(result),
            source,
            title,
            now_ms,
        )?;
    }
    Ok(())
}

/// [`WorkspaceStore::upsert_finding_triage`] inside `tx`.
fn triage_in(
    tx: &Connection,
    rec: &FindingTriageRecord,
    source: VerdictSource,
) -> Result<(), StoreError> {
    let Some(before) = verdicts::State::read(tx, &rec.finding_id)? else {
        return Err(StoreError::FindingNotFound(rec.finding_id.clone()));
    };
    let id = &rec.finding_id;
    let note = &rec.verification_note;
    let now_ms = current_epoch_ms();
    if source == VerdictSource::Person {
        tx.execute(
            "INSERT INTO finding_triage
                 (finding_id, fingerprint, poe_level, triage_status, verification_note,
                  updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(finding_id) DO NOTHING",
            params![
                id,
                rec.fingerprint,
                rec.poe_level,
                before.triage,
                note,
                rec.updated_at_ms
            ],
        )?;
        // A row just inserted may have reopened the finding by its trigger.
        tx.execute(
            "UPDATE findings SET status = ?2 WHERE id = ?1",
            params![id, before.status],
        )?;
        verdicts::person_triages(tx, id, &rec.triage_status, note, rec.updated_at_ms)?;
        tx.execute(
            "UPDATE finding_triage SET
                 fingerprint = CASE WHEN ?2 != '' THEN ?2 ELSE fingerprint END,
                 poe_level = ?3, verification_note = ?4, updated_at_ms = ?5
             WHERE finding_id = ?1",
            params![id, rec.fingerprint, rec.poe_level, note, rec.updated_at_ms],
        )?;
    } else {
        let result = match rec.triage_status.as_str() {
            "confirmed" => MachineResult::Shown,
            "fixed" => MachineResult::Gone,
            _ => MachineResult::Found,
        };
        if verdicts::guard(tx, id, Some(result), source, note, now_ms)?.is_none() {
            let stand = tries::finding_stand(tx, id)?;
            write_triage(tx, rec)?;
            verdicts::record_change(tx, id, Some(&before), Some(result), source, note, now_ms)?;
            tries::follow_finding(tx, id, &source.actor(), stand)?;
        }
    }
    Ok(())
}

/// [`WorkspaceStore::report_finding`] and its upsert form inside `tx`.
fn dedup_in(
    tx: &Connection,
    finding: &FindingRecord,
    fp: &str,
    source: VerdictSource,
    keep_known: bool,
) -> Result<(String, bool), StoreError> {
    let result = reported_result(&finding.status);
    let known = adopt_by_fingerprint(tx, fp)?;
    if keep_known
        && let Some(id) = &known
        && !is_dismissed_by_gate(tx, id)?
    {
        return Ok((id.clone(), true));
    }
    let existing: Option<FindingRecord> = match known {
        Some(id) => tx
            .query_row(
                "SELECT id, title, severity, vuln_class, status, asset_id, traffic_id, summary,
                        poc_script, created_at_ms
                 FROM findings WHERE id = ?1",
                params![id],
                map_finding_row,
            )
            .optional()?,
        None => None,
    };
    let target = existing.as_ref().map_or(&finding.id, |cur| &cur.id).clone();
    let now_ms = current_epoch_ms();
    let note = &finding.title;
    if verdicts::guard(tx, &target, Some(result), source, note, now_ms)?.is_some() {
        return Ok((target, true));
    }
    let before = verdicts::State::read(tx, &target)?;
    let merged = existing.is_some();
    match existing {
        Some(cur) if is_dismissed_by_gate(tx, &cur.id)? => {
            reopen_dismissed(tx, &cur.id, finding)?;
        }
        Some(cur) => merge_finding(tx, &cur, finding)?,
        None => insert_finding(tx, finding, fp)?,
    }
    verdicts::record_change(
        tx,
        &target,
        before.as_ref(),
        Some(result),
        source,
        note,
        now_ms,
    )?;
    Ok((target, merged))
}

/// Insert a finding no fingerprint matched, or update it by its id, with its `fp`.
fn insert_finding(conn: &Connection, finding: &FindingRecord, fp: &str) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO findings
            (id, title, severity, vuln_class, status, asset_id, traffic_id, summary, poc_script, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT(id) DO UPDATE SET
            title = excluded.title,
            severity = excluded.severity,
            status = excluded.status,
            asset_id = COALESCE(excluded.asset_id, findings.asset_id),
            traffic_id = COALESCE(excluded.traffic_id, findings.traffic_id),
            summary = excluded.summary,
            poc_script = COALESCE(excluded.poc_script, findings.poc_script)",
        params![
            finding.id,
            finding.title,
            finding.severity,
            finding.vuln_class,
            finding.status,
            finding.asset_id,
            finding.traffic_id,
            finding.summary,
            finding.poc_script,
            finding.created_at_ms,
        ],
    )?;
    if !fp.is_empty() {
        conn.execute(
            "INSERT INTO finding_triage
                (finding_id, fingerprint, poe_level, triage_status, verification_note, updated_at_ms)
             VALUES (?1, ?2, 'L1', 'pending', '', ?3)
             ON CONFLICT(finding_id) DO UPDATE SET
                fingerprint = CASE
                    WHEN finding_triage.fingerprint = '' THEN excluded.fingerprint
                    ELSE finding_triage.fingerprint
                END,
                updated_at_ms = excluded.updated_at_ms",
            params![finding.id, fp, finding.created_at_ms],
        )?;
    }
    Ok(())
}

/// Write a triage row as given; an empty fingerprint keeps the stored one.
fn write_triage(conn: &Connection, rec: &FindingTriageRecord) -> Result<(), StoreError> {
    set_other_ports_apart(conn, &rec.fingerprint)?;
    conn.execute(
        "INSERT INTO finding_triage (finding_id, fingerprint, poe_level, triage_status, verification_note, updated_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(finding_id) DO UPDATE SET
           fingerprint = CASE WHEN excluded.fingerprint != '' THEN excluded.fingerprint ELSE finding_triage.fingerprint END,
           poe_level = excluded.poe_level,
           triage_status = excluded.triage_status,
           verification_note = excluded.verification_note,
           updated_at_ms = excluded.updated_at_ms",
        params![
            rec.finding_id,
            rec.fingerprint,
            rec.poe_level,
            rec.triage_status,
            rec.verification_note,
            rec.updated_at_ms
        ],
    )?;
    Ok(())
}

fn write_finding(conn: &Connection, finding: &FindingRecord) -> Result<(), StoreError> {
    conn.execute(
            "INSERT INTO findings
                (id, title, severity, vuln_class, status, asset_id, traffic_id, summary, poc_script, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(id) DO UPDATE SET
                title = excluded.title,
                severity = excluded.severity,
                status = excluded.status,
                traffic_id = excluded.traffic_id,
                summary = excluded.summary,
                poc_script = excluded.poc_script",
            params![
                finding.id,
                finding.title,
                finding.severity,
                finding.vuln_class,
                finding.status,
                finding.asset_id,
                finding.traffic_id,
                finding.summary,
                finding.poc_script,
                finding.created_at_ms,
            ],
        )?;
    Ok(())
}

/// Refuse an IPv6 address without its brackets that no exchange is recorded under: it names no
/// server, and a purge of it would seem done.
fn check_purged_host(conn: &Connection, host: &str) -> Result<(), StoreError> {
    if host.starts_with('[') || host.matches(':').count() < 2 {
        return Ok(());
    }
    let recorded: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM traffic_exchanges WHERE host = ?1)",
        params![host],
        |row| row.get(0),
    )?;
    if recorded {
        return Ok(());
    }
    Err(StoreError::InvalidInput(format!(
        "nothing is recorded under `{host}`: write an IPv6 address in brackets, with the port \
         after them, such as `[::1]:8080`"
    )))
}

fn is_dismissed_by_gate(conn: &Connection, finding_id: &str) -> Result<bool, StoreError> {
    let by_state: bool = conn.query_row(
        &format!(
            "SELECT EXISTS (SELECT 1 FROM findings f JOIN finding_triage ft ON ft.finding_id = f.id
             WHERE f.id = ?1 AND {DISMISSED_BY_GATE})"
        ),
        params![finding_id],
        |row| row.get(0),
    )?;
    Ok(by_state && !verdicts::is_judged(conn, finding_id)?)
}

/// Make the dismissed finding `id` the one `report` tells of. The CVSS vector of the failed proof
/// goes, since the report brings its own severity.
fn reopen_dismissed(conn: &Connection, id: &str, report: &FindingRecord) -> Result<(), StoreError> {
    conn.execute(
        "UPDATE findings SET title = ?2, severity = ?3, status = ?4, lane = 'candidate',
             asset_id = COALESCE(?5, asset_id), traffic_id = COALESCE(?6, traffic_id),
             summary = ?7, poc_script = ?8
         WHERE id = ?1",
        params![
            id,
            report.title,
            report.severity,
            report.status,
            report.asset_id,
            report.traffic_id,
            report.summary,
            report.poc_script,
        ],
    )?;
    conn.execute(
        "UPDATE finding_triage SET updated_at_ms = ?2, poe_level = 'L1',
             verification_note = 'Reported again after a proof did not hold. ' || verification_note
         WHERE finding_id = ?1",
        params![id, report.created_at_ms.max(current_epoch_ms())],
    )?;
    conn.execute(
        "DELETE FROM finding_cvss4 WHERE finding_id = ?1",
        params![id],
    )?;
    Ok(())
}

fn finding_status_rank(status: &str) -> u8 {
    match status.trim().to_ascii_lowercase().as_str() {
        "verified" => 3,
        "fixed" => 2,
        "candidate" => 1,
        _ => 0,
    }
}

fn is_hypothesis_closed_status(normalized_status: &str) -> bool {
    matches!(normalized_status, "closed" | "refuted" | "confirmed")
}

fn is_hypothesis_open_status(normalized_status: &str) -> bool {
    matches!(
        normalized_status,
        "open" | "active" | "investigating" | "reopened"
    )
}

fn current_epoch_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0)
}

fn clamp_limit_to(limit: usize, max: usize) -> i64 {
    let clamped = limit.min(max);
    i64::try_from(clamped).unwrap_or(i64::MAX)
}

fn map_evidence_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<FindingEvidenceRecord> {
    Ok(FindingEvidenceRecord {
        id: row.get(0)?,
        finding_id: row.get(1)?,
        traffic_id: row.get(2)?,
        poe_level: row.get(3)?,
        note: row.get(4)?,
        created_at_ms: row.get(5)?,
    })
}

fn map_retest_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<FindingRetestRecord> {
    let sc: Option<i64> = row.get(4)?;
    Ok(FindingRetestRecord {
        id: row.get(0)?,
        finding_id: row.get(1)?,
        timestamp_ms: row.get(2)?,
        verdict: row.get(3)?,
        status_code: sc.and_then(|v| u16::try_from(v).ok()),
        summary: row.get(5)?,
        evidence_blob_hash: row.get(6)?,
        given_by: row.get(7)?,
    })
}

#[cfg(unix)]
fn restrict_db_file_permissions(path: &Path) -> Result<(), StoreError> {
    use std::ffi::OsString;
    use std::os::unix::fs::PermissionsExt;

    let perms = std::fs::Permissions::from_mode(0o600);
    if path.exists() {
        std::fs::set_permissions(path, perms.clone())?;
    }
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = OsString::from(path.as_os_str());
        sidecar.push(suffix);
        let sidecar_path = std::path::PathBuf::from(sidecar);
        if sidecar_path.exists() {
            std::fs::set_permissions(&sidecar_path, perms.clone())?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn ensure_private_db_file(path: &Path) -> Result<(), StoreError> {
    use std::os::unix::fs::OpenOptionsExt;

    if path == Path::new(":memory:") || path.as_os_str().is_empty() {
        return Ok(());
    }
    if path.exists() {
        return restrict_db_file_permissions(path);
    }
    if path
        .parent()
        .is_some_and(|p| p.as_os_str().is_empty() || p.is_dir())
    {
        match std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
        {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                restrict_db_file_permissions(path)?;
            }
            Err(err) => return Err(StoreError::Io(err)),
        }
    }
    Ok(())
}

fn protection_audit_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ProtectionAuditRow> {
    Ok(ProtectionAuditRow {
        seq: r.get(0)?,
        timestamp_ms: r.get(1)?,
        actor: r.get(2)?,
        action: r.get(3)?,
        resource: r.get(4)?,
        decision: r.get(5)?,
        detail: r.get(6)?,
        prev_hash: r.get(7)?,
        entry_hash: r.get(8)?,
    })
}

/// A connection that may write to a database that is there, waiting for other writers.
fn existing_connection(path: &Path) -> Result<Connection, StoreError> {
    let conn = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(conn)
}

fn interrupt_pending(conn: &Connection, only_proxy: bool) -> Result<usize, StoreError> {
    Ok(conn.execute(
        "UPDATE traffic_exchanges
         SET state = 'interrupted', state_reason = CASE
             WHEN status_code = 0 THEN 'Penta stopped before the response arrived'
             ELSE state_reason || '; Penta stopped before the response ended'
         END
         WHERE state = 'pending' AND (NOT ?1 OR tool = ?2)",
        params![only_proxy, TrafficTool::Proxy.as_db_str()],
    )?)
}

fn clamp_query_limit(limit: usize) -> i64 {
    i64::try_from(limit.min(MAX_QUERY_LIMIT)).unwrap_or(MAX_QUERY_LIMIT_I64)
}

/// Apply `sql` once under `name`; returns whether it ran now (false when already recorded).
fn apply_migration(conn: &mut Connection, name: &str, sql: &str) -> Result<bool, StoreError> {
    apply_migration_with(conn, name, sql, |_| Ok(()))
}

/// [`apply_migration`] that also runs `data_step` inside the migration's transaction, before
/// the ledger row is written.
fn apply_migration_with(
    conn: &mut Connection,
    name: &str,
    sql: &str,
    data_step: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<(), StoreError>,
) -> Result<bool, StoreError> {
    let checksum = migration_checksum(sql);
    let recorded = |conn: &Connection| -> Result<bool, StoreError> {
        let prev: Option<String> = conn
            .query_row(
                "SELECT checksum FROM schema_migrations WHERE name = ?1",
                params![name],
                |row| row.get(0),
            )
            .optional()?;
        match prev {
            Some(prev) if prev != checksum => Err(StoreError::MigrationChecksumMismatch {
                name: name.to_string(),
            }),
            prev => Ok(prev.is_some()),
        }
    };
    // Looked at first without the write lock, which opening an up-to-date database never takes.
    if recorded(conn)? {
        return Ok(false);
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if recorded(&tx)? {
        return Ok(false);
    }

    tx.execute_batch(sql)?;
    data_step(&tx)?;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0);
    tx.execute(
        "INSERT INTO schema_migrations (name, checksum, applied_at_ms) VALUES (?1, ?2, ?3)",
        params![name, checksum, now_ms],
    )?;
    tx.commit()?;
    Ok(true)
}

/// The stored header form: a [`HeaderList`] array. Legacy objects are converted; text that is
/// not header JSON at all stores as an empty list.
pub(crate) fn normalized_headers_json(raw: &str) -> String {
    HeaderList::from_json(raw).unwrap_or_default().to_json()
}

/// Migration 0017: rewrite every legacy object header column to the array form. Rows that do
/// not parse as headers are left as they are.
fn convert_legacy_header_rows(tx: &rusqlite::Transaction<'_>) -> Result<(), StoreError> {
    for (table, column) in [
        ("traffic_exchanges", "request_headers_json"),
        ("traffic_exchanges", "response_headers_json"),
        ("ws_connections", "request_headers_json"),
    ] {
        let rows = {
            let mut stmt = tx.prepare(&format!(
                "SELECT id, {column} FROM {table} WHERE substr(ltrim({column}), 1, 1) = '{{'"
            ))?;
            stmt.query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?
        };
        let mut update = tx.prepare(&format!("UPDATE {table} SET {column} = ?2 WHERE id = ?1"))?;
        for (id, raw) in rows {
            if let Ok(headers) = HeaderList::from_json(&raw) {
                update.execute(params![id, headers.to_json()])?;
            }
        }
    }
    Ok(())
}

/// Map a traffic row selected with the columns of `get_traffic_by_id` (positions 0-11) plus
/// `http_version`, `state` and `state_reason` (read by name, anywhere in the select list).
fn map_traffic_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TrafficRecord> {
    let status: i64 = row.get(5)?;
    Ok(TrafficRecord {
        id: row.get(0)?,
        timestamp_ms: row.get(1)?,
        method: row.get(2)?,
        host: row.get(3)?,
        path: row.get(4)?,
        status_code: u16::try_from(status).unwrap_or(0),
        request_blob_hash: row.get(6)?,
        response_blob_hash: row.get(7)?,
        request_headers_json: row.get(8)?,
        response_headers_json: row.get(9)?,
        scheme: row.get(10)?,
        tool: row.get(11)?,
        http_version: row.get("http_version")?,
        state: row.get("state")?,
        state_reason: row.get("state_reason")?,
        request_body_missing: row.get("request_body_missing")?,
    })
}

/// Insert one exchange row and its FTS row inside the caller's transaction.
fn insert_exchange(
    tx: &rusqlite::Transaction<'_>,
    record: &TrafficRecord,
    req_body_text: &str,
    resp_body_text: &str,
    duration_ms: Option<u64>,
    account: Option<&str>,
    device: Option<&str>,
) -> Result<i64, StoreError> {
    let request_headers = normalized_headers_json(&record.request_headers_json);
    let response_headers = normalized_headers_json(&record.response_headers_json);
    let derived = traffic_query::derive_traffic_metadata(
        &record.path,
        record.status_code,
        &response_headers,
        Some(resp_body_text),
    );
    tx.execute(
        "INSERT INTO traffic_exchanges
            (timestamp_ms, method, host, path, status_code, request_blob_hash, response_blob_hash,
             request_headers_json, response_headers_json, scheme, tool,
             response_length, mime_type, page_title, duration_ms, extension,
             http_version, state, state_reason, param_count, request_body_missing, account, device)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23)",
        params![
            record.timestamp_ms,
            record.method,
            record.host,
            record.path,
            i64::from(record.status_code),
            record.request_blob_hash,
            record.response_blob_hash,
            request_headers,
            response_headers,
            record.scheme.as_http_str().unwrap_or_default(),
            record.tool.as_db_str(),
            derived.response_length,
            derived.mime_db_str(),
            derived.page_title,
            duration_ms.and_then(|d| i64::try_from(d).ok()),
            derived.extension,
            record.http_version,
            record.state.as_db_str(),
            record.state_reason,
            traffic_query::param_count(&record.path, &request_headers, req_body_text),
            record.request_body_missing,
            account.unwrap_or_default(),
            device.unwrap_or_default(),
        ],
    )?;
    let id = tx.last_insert_rowid();
    insert_traffic_fts(
        tx,
        id,
        record,
        &request_headers,
        &response_headers,
        req_body_text,
        resp_body_text,
    )?;
    Ok(id)
}

fn insert_traffic_fts(
    tx: &rusqlite::Transaction<'_>,
    id: i64,
    record: &TrafficRecord,
    request_headers: &str,
    response_headers: &str,
    req_body_text: &str,
    resp_body_text: &str,
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO traffic_fts (traffic_id, method, host, path, req_headers, resp_headers, req_body_text, resp_body_text)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            id,
            record.method,
            record.host,
            record.path,
            request_headers,
            response_headers,
            truncate_fts_body(req_body_text, 65_536),
            truncate_fts_body(resp_body_text, 65_536),
        ],
    )?;
    Ok(())
}

fn truncate_fts_body(body: &str, max_bytes: usize) -> &str {
    if body.len() <= max_bytes {
        return body;
    }
    let mut end = max_bytes;
    while end > 0 && !body.is_char_boundary(end) {
        end -= 1;
    }
    &body[..end]
}

/// Whether a search of History would find `query` in one text that is not stored: for a caller
/// that shows less of an exchange than [`WorkspaceStore::search_traffic_fts`] searches.
#[derive(Debug)]
pub struct SearchProbe {
    conn: Connection,
    query: String,
}

impl SearchProbe {
    /// # Errors
    /// When the index cannot be made.
    pub fn new(query: &str) -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        // The tokenizer of `traffic_fts`, the default one.
        conn.execute_batch("CREATE VIRTUAL TABLE shown USING fts5(text)")?;
        Ok(Self {
            conn,
            query: sanitize_fts5_query(query.trim()),
        })
    }

    /// # Errors
    /// When the text cannot be searched.
    pub fn finds(&self, text: &str) -> Result<bool, StoreError> {
        if self.query.is_empty() {
            return Ok(false);
        }
        self.conn.execute("DELETE FROM shown", [])?;
        self.conn
            .execute("INSERT INTO shown (text) VALUES (?1)", [text])?;
        Ok(self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM shown WHERE shown MATCH ?1)",
            [&self.query],
            |row| row.get(0),
        )?)
    }
}

/// Safely quote and bound user search terms for FTS5: strips embedded NUL bytes, caps total
/// input bytes to `MAX_FTS_QUERY_BYTES` on a UTF-8 char boundary, and caps token count to
/// `MAX_FTS_QUERY_TOKENS` so punctuation or oversized token floods never DoS SQLite FTS5.
fn sanitize_fts5_query(raw: &str) -> String {
    let quoted: Vec<String> = search_terms(raw)
        .iter()
        .map(|term| format!("\"{}\"", term.replace('"', "\"\"")))
        .collect();
    quoted.join(" ")
}

/// The words of a search, without NUL bytes and within the byte and count limits above.
fn search_terms(raw: &str) -> Vec<String> {
    truncate_fts_body(raw.trim(), MAX_FTS_QUERY_BYTES)
        .replace('\0', "")
        .split_whitespace()
        .take(MAX_FTS_QUERY_TOKENS)
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod retest_tests {
    use super::*;
    use crate::events::EventBus;

    fn seed_finding(store: &WorkspaceStore, id: &str, status: &str) -> Result<(), StoreError> {
        store.upsert_finding(
            &FindingRecord {
                id: id.to_string(),
                title: "IDOR on invoices".to_string(),
                severity: "high".to_string(),
                vuln_class: "CWE-639".to_string(),
                status: status.to_string(),
                asset_id: Some("endpoint:/api/invoices/101".to_string()),
                traffic_id: None,
                summary: "Cross-tenant read".to_string(),
                poc_script: None,
                created_at_ms: 1000,
            },
            crate::VerdictSource::Scan,
        )
    }

    #[test]
    fn only_a_runs_fix_is_verified_and_a_fix_that_did_not_hold_loses_the_level()
    -> Result<(), StoreError> {
        let store = WorkspaceStore::open_in_memory()?;
        let record = |id: &str, verdict: &str, given_by| {
            store.record_finding_retest_with_events(
                &FindingRetestInput {
                    finding_id: id,
                    timestamp_ms: 2000,
                    verdict,
                    status_code: None,
                    summary: "",
                    evidence_blob_hash: None,
                    given_by,
                },
                None,
            )
        };
        let level = |id: &str| -> Result<Option<String>, StoreError> {
            Ok(store
                .list_finding_triages()?
                .into_iter()
                .find(|triage| triage.finding_id == id)
                .map(|triage| triage.poe_level))
        };
        seed_finding(&store, "F-run", "verified")?;
        seed_finding(&store, "F-said", "verified")?;

        record("F-said", "fixed", VerdictBy::Person)?;
        record("F-run", "fixed", VerdictBy::Run)?;
        assert_eq!(level("F-said")?.as_deref(), Some("L1"));
        assert_eq!(level("F-run")?.as_deref(), Some("L4"));

        record("F-run", "still_vulnerable", VerdictBy::Person)?;
        assert_eq!(level("F-run")?.as_deref(), Some("L3"));
        let said: Vec<String> = store
            .list_finding_retests(Some("F-run"))?
            .into_iter()
            .map(|retest| retest.given_by)
            .collect();
        assert!(said.contains(&"run".to_string()) && said.contains(&"person".to_string()));
        Ok(())
    }

    /// Every pair of observations, against the one rule: only a passing control and a clear
    /// answer can say fixed, and only those can say still vulnerable.
    #[test]
    fn retest_oracle_says_fixed_only_from_a_passing_control_and_a_clear_answer() {
        use AttackCheck as A;
        use ControlCheck as C;
        use RetestVerdict as V;
        let attacks = [
            None,
            Some(A::Reproduced),
            Some(A::NotReproduced),
            Some(A::AuthFailed),
            Some(A::ExecutionFailed),
            Some(A::Ambiguous),
        ];
        let table = [
            (
                C::Passed,
                [
                    V::ExecutionFailed,
                    V::StillVulnerable,
                    V::Fixed,
                    V::AuthFailed,
                    V::ExecutionFailed,
                    V::Inconclusive,
                ],
            ),
            (
                C::AuthFailed,
                [
                    V::AuthFailed,
                    V::AuthFailed,
                    V::AuthFailed,
                    V::AuthFailed,
                    V::ExecutionFailed,
                    V::AuthFailed,
                ],
            ),
            (C::ExecutionFailed, [V::ExecutionFailed; 6]),
            (
                C::Ambiguous,
                [
                    V::Inconclusive,
                    V::Inconclusive,
                    V::Inconclusive,
                    V::Inconclusive,
                    V::ExecutionFailed,
                    V::Inconclusive,
                ],
            ),
            (
                C::NotConfigured,
                [
                    V::Inconclusive,
                    V::Inconclusive,
                    V::Inconclusive,
                    V::Inconclusive,
                    V::ExecutionFailed,
                    V::Inconclusive,
                ],
            ),
        ];
        for (control, expected) in table {
            for (attack, expected) in attacks.into_iter().zip(expected) {
                assert_eq!(
                    V::judge(control, attack),
                    expected,
                    "{control:?} {attack:?}"
                );
            }
        }
    }

    /// A finding closed for any reason comes back with its closing time cleared and the time it
    /// came back, in the triage state and lane that say it is proven.
    #[test]
    fn still_vulnerable_reopens_a_closed_finding_and_other_verdicts_leave_it()
    -> Result<(), StoreError> {
        for closed_as in ["fixed", "false_positive", "accepted_risk"] {
            let store = WorkspaceStore::open_in_memory()?;
            seed_finding(&store, "F", closed_as)?;
            let state = |store: &WorkspaceStore| -> Result<_, StoreError> {
                let conn = store
                    .conn
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                Ok(conn.query_row(
                    "SELECT f.status, f.closed_at_ms IS NOT NULL, f.reopened_at_ms,
                            (SELECT triage_status FROM finding_triage WHERE finding_id = f.id)
                     FROM findings f WHERE f.id = 'F'",
                    [],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, bool>(1)?,
                            row.get::<_, Option<i64>>(2)?,
                            row.get::<_, Option<String>>(3)?,
                        ))
                    },
                )?)
            };
            let before = state(&store)?;
            for verdict in ["inconclusive", "auth_failed", "execution_failed"] {
                store.record_finding_retest("F", 2000, verdict, None, verdict, None)?;
                assert_eq!(state(&store)?, before, "{verdict} after {closed_as}");
            }

            store.record_finding_retest("F", 3000, "still_vulnerable", Some(200), "back", None)?;
            assert_eq!(
                state(&store)?,
                (
                    "verified".to_string(),
                    false,
                    Some(3000),
                    Some("confirmed".to_string())
                ),
                "{closed_as}"
            );
            assert_eq!(store.finding_reopened_at("F")?, Some(3000));
        }
        Ok(())
    }

    #[test]
    fn a_retest_of_a_duplicate_is_recorded_and_moves_nothing() -> Result<(), StoreError> {
        let store = WorkspaceStore::open_in_memory()?;
        seed_finding(&store, "F", "duplicate")?;
        for verdict in ["still_vulnerable", "fixed"] {
            store.record_finding_retest("F", 2000, verdict, Some(200), verdict, None)?;
            assert_eq!(
                store.get_finding("F")?.map(|finding| finding.status),
                Some("duplicate".to_string())
            );
        }
        assert_eq!(store.list_finding_retests(Some("F"))?.len(), 2);
        Ok(())
    }

    /// A database from before 0033, with the old verdict name and a History row that only said
    /// in words that its request body is missing.
    #[test]
    fn migration_0033_renames_reproduced_and_marks_missing_bodies() -> Result<(), StoreError> {
        let mut conn = Connection::open_in_memory()?;
        conn.execute_batch(MIGRATION_LEDGER_SQL)?;
        for &(name, sql) in MIGRATIONS
            .iter()
            .take_while(|(name, _)| *name < retest::MIGRATION_0033_NAME)
        {
            if name == MIGRATION_0017_NAME {
                apply_migration_with(&mut conn, name, sql, convert_legacy_header_rows)?;
            } else {
                apply_migration(&mut conn, name, sql)?;
            }
        }
        conn.execute_batch(
            "INSERT INTO findings (id, title, severity, vuln_class, status, summary, created_at_ms)
                 VALUES ('F', 't', 'high', 'CWE-639', 'verified', 's', 1);
             INSERT INTO finding_retests (finding_id, timestamp_ms, verdict, summary)
                 VALUES ('F', 2, 'reproduced', 'old'), ('F', 3, 'fixed', 'old');
             INSERT INTO traffic_exchanges
                     (timestamp_ms, method, host, path, status_code, state_reason)
                 VALUES (1, 'POST', 'h', '/lost', 200, 'request body not stored: too large'),
                        (2, 'GET', 'h', '/none', 200, '');",
        )?;

        let store = WorkspaceStore::configure_and_migrate(conn, None)?;

        let mut verdicts: Vec<_> = store
            .list_finding_retests(Some("F"))?
            .into_iter()
            .map(|retest| retest.verdict)
            .collect();
        verdicts.sort();
        assert_eq!(verdicts, ["fixed", "still_vulnerable"]);
        let conn = store
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let strings = |sql: &str| -> Result<Vec<String>, StoreError> {
            let mut query = conn.prepare(sql)?;
            let rows = query.query_map([], |row| row.get(0))?;
            Ok(rows.collect::<Result<_, _>>()?)
        };
        assert_eq!(
            strings("SELECT recorded_as FROM finding_retests ORDER BY timestamp_ms")?,
            ["reproduced", ""]
        );
        assert_eq!(
            strings("SELECT path FROM traffic_exchanges WHERE request_body_missing = 1")?,
            ["/lost"]
        );
        Ok(())
    }

    #[test]
    fn retest_state_machine_enforces_bidirectional_transitions_and_emits_audit_events()
    -> Result<(), StoreError> {
        let store = WorkspaceStore::open_in_memory()?;
        let bus = EventBus::new();
        seed_finding(&store, "F-100", "verified")?;

        // 1. Unknown verdict is rejected cleanly with no DB mutation
        let bad_verdict = store.record_finding_retest("F-100", 1001, "patched", None, "bad", None);
        assert!(matches!(
            bad_verdict,
            Err(StoreError::InvalidRetestVerdict(_))
        ));
        assert!(store.list_finding_retests(Some("F-100"))?.is_empty());

        // 2. Missing finding ID is rejected cleanly with no retest row inserted
        let missing =
            store.record_finding_retest("F-DOES-NOT-EXIST", 1001, "fixed", None, "n/a", None);
        assert!(matches!(missing, Err(StoreError::FindingNotFound(_))));
        assert!(store.list_finding_retests(None)?.is_empty());

        // 3. Fixed verdict transitions status verified -> fixed
        let out1 = store.record_finding_retest_with_events(
            &FindingRetestInput {
                finding_id: "F-100",
                timestamp_ms: 1002,
                verdict: "fixed",
                status_code: Some(403),
                summary: "Server now returns 403 Forbidden",
                evidence_blob_hash: None,
                given_by: VerdictBy::Person,
            },
            Some(&bus),
        )?;
        assert_eq!(out1.previous_status, "verified");
        assert_eq!(out1.new_status, "fixed");
        assert_eq!(out1.verdict, RetestVerdict::Fixed);
        assert_eq!(
            store.get_finding("F-100")?.map(|f| f.status),
            Some("fixed".to_string())
        );

        // 4. Inconclusive preserves existing 'fixed' status
        let out2 = store.record_finding_retest_with_events(
            &FindingRetestInput {
                finding_id: "F-100",
                timestamp_ms: 1003,
                verdict: "inconclusive",
                status_code: Some(503),
                summary: "Staging backend unavailable",
                evidence_blob_hash: None,
                given_by: VerdictBy::Person,
            },
            Some(&bus),
        )?;
        assert_eq!(out2.previous_status, "fixed");
        assert_eq!(out2.new_status, "fixed");
        assert_eq!(
            store.get_finding("F-100")?.map(|f| f.status),
            Some("fixed".to_string())
        );

        // 5. Reproduced reopens a previously 'fixed' finding on regression -> 'verified'
        let out3 = store.record_finding_retest_with_events(
            &FindingRetestInput {
                finding_id: "F-100",
                timestamp_ms: 1004,
                verdict: "still_vulnerable",
                status_code: Some(200),
                summary: "Regression after deploy; invoice 102 readable again",
                evidence_blob_hash: None,
                given_by: VerdictBy::Person,
            },
            Some(&bus),
        )?;
        assert_eq!(out3.previous_status, "fixed");
        assert_eq!(out3.new_status, "verified");
        assert_eq!(
            store.get_finding("F-100")?.map(|f| f.status),
            Some("verified".to_string())
        );

        // 6. All 3 retests persisted and 3 audit events emitted on EventBus
        let history = store.list_finding_retests(Some("F-100"))?;
        assert_eq!(history.len(), 3);
        let events = bus.snapshot();
        assert_eq!(events.len(), 3);
        assert_eq!(events[2].payload["event"], "finding_retest_recorded");
        assert_eq!(events[2].payload["previous_status"], "fixed");
        assert_eq!(events[2].payload["new_status"], "verified");
        Ok(())
    }
}

#[cfg(test)]
mod hardening_unit_tests {
    use super::*;

    #[test]
    fn traffic_provenance_migration_preserves_legacy_rows() -> Result<(), StoreError> {
        let mut conn = Connection::open_in_memory()?;
        conn.execute_batch(MIGRATION_LEDGER_SQL)?;
        for &(name, sql) in MIGRATIONS
            .iter()
            .take_while(|(name, _)| *name <= MIGRATION_0010_NAME)
        {
            apply_migration(&mut conn, name, sql)?;
        }
        conn.execute(
            "INSERT INTO traffic_exchanges (timestamp_ms, method, host, path, status_code)
             VALUES (1000, 'GET', 'legacy.example:443', '/old', 200)",
            [],
        )?;
        let id = conn.last_insert_rowid();

        let store = WorkspaceStore::configure_and_migrate(conn, None)?;
        let Some(row) = store.get_traffic_by_id(id)? else {
            panic!("legacy traffic must survive the migration");
        };
        assert_eq!(row.path, "/old");
        assert_eq!(row.scheme, TrafficScheme::Unknown);
        assert_eq!(row.tool, TrafficTool::Unknown);
        Ok(())
    }

    #[test]
    fn header_list_migration_converts_legacy_object_rows() -> Result<(), StoreError> {
        let mut conn = Connection::open_in_memory()?;
        conn.execute_batch(MIGRATION_LEDGER_SQL)?;
        for &(name, sql) in MIGRATIONS
            .iter()
            .take_while(|(name, _)| *name < MIGRATION_0017_NAME)
        {
            apply_migration(&mut conn, name, sql)?;
        }
        let legacy_response = r#"{"content-type":"text/html","set-cookie":"a=1\nb=2"}"#;
        conn.execute(
            "INSERT INTO traffic_exchanges
             (timestamp_ms, method, host, path, status_code, request_headers_json, response_headers_json)
             VALUES (1000, 'GET', 'legacy.example', '/old', 200, ?1, ?2)",
            rusqlite::params![r#"{"host":"legacy.example"}"#, legacy_response],
        )?;
        let traffic_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO ws_connections (url, tool, opened_ms, request_headers_json)
             VALUES ('ws://legacy.example/', 'proxy', 1000, ?1)",
            [r#"{"cookie":"sid=1"}"#],
        )?;
        let ws_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO traffic_exchanges
             (timestamp_ms, method, host, path, status_code, request_headers_json, response_headers_json)
             VALUES (1001, 'GET', 'legacy.example', '/bad', 200, '{not json', '{\"n\":1}')",
            [],
        )?;
        let bad_id = conn.last_insert_rowid();

        let store = WorkspaceStore::configure_and_migrate(conn, None)?;
        let Some(bad) = store.get_traffic_by_id(bad_id)? else {
            panic!("unparseable legacy row must survive the migration");
        };
        assert_eq!(bad.request_headers_json, "{not json");
        assert_eq!(bad.response_headers_json, r#"{"n":1}"#);
        let Some(row) = store.get_traffic_by_id(traffic_id)? else {
            panic!("legacy traffic must survive the migration");
        };
        assert!(row.response_headers_json.starts_with('['));
        let response = HeaderList::from_json(&row.response_headers_json)?;
        assert_eq!(response.get("content-type"), Some("text/html"));
        assert_eq!(
            response.get_all("set-cookie").collect::<Vec<_>>(),
            ["a=1", "b=2"]
        );
        assert_eq!(
            HeaderList::from_json(&row.request_headers_json)?.get("host"),
            Some("legacy.example")
        );
        let Some(ws) = store.get_ws_connection(ws_id)? else {
            panic!("legacy ws connection must survive the migration");
        };
        assert!(ws.request_headers_json.starts_with('['));
        assert_eq!(
            HeaderList::from_json(&ws.request_headers_json)?.get("cookie"),
            Some("sid=1")
        );
        Ok(())
    }

    #[test]
    fn apply_migration_rolls_back_partial_ddl_and_propagates_lookup_errors()
    -> Result<(), StoreError> {
        let mut conn = Connection::open_in_memory()?;
        conn.execute_batch(
            "CREATE TABLE schema_migrations (
                name TEXT PRIMARY KEY,
                checksum TEXT NOT NULL,
                applied_at_ms INTEGER NOT NULL
            );",
        )?;

        // Statement 1 succeeds, statement 2 fails -> transaction must roll back statement 1.
        let bad_sql = "CREATE TABLE partial_should_rollback (id INTEGER PRIMARY KEY);
                       THIS IS INVALID SQL;";
        let res = apply_migration(&mut conn, "9999_bad", bad_sql);
        assert!(matches!(res, Err(StoreError::Sqlite(_))));

        let table_exists: Option<String> = conn
            .query_row(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='partial_should_rollback'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        assert!(
            table_exists.is_none(),
            "partial DDL must be rolled back on migration failure"
        );

        let recorded: Option<String> = conn
            .query_row(
                "SELECT name FROM schema_migrations WHERE name='9999_bad'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        assert!(
            recorded.is_none(),
            "failed migration must not be recorded in schema_migrations"
        );

        // Missing schema_migrations table must propagate StoreError::Sqlite instead of .ok()
        let mut broken_conn = Connection::open_in_memory()?;
        let lookup_err = apply_migration(
            &mut broken_conn,
            "0001_test",
            "CREATE TABLE ok_tbl (id INTEGER PRIMARY KEY);",
        );
        assert!(matches!(lookup_err, Err(StoreError::Sqlite(_))));
        Ok(())
    }

    #[test]
    fn attachment_migration_applies_to_a_database_that_holds_findings() -> Result<(), StoreError> {
        let mut conn = Connection::open_in_memory()?;
        conn.execute_batch(MIGRATION_LEDGER_SQL)?;
        for &(name, sql) in MIGRATIONS
            .iter()
            .take_while(|(name, _)| *name != "0032_finding_attachments")
        {
            if name == MIGRATION_0017_NAME {
                apply_migration_with(&mut conn, name, sql, convert_legacy_header_rows)?;
            } else {
                apply_migration(&mut conn, name, sql)?;
            }
        }
        conn.execute(
            "INSERT INTO findings (id, title, severity, vuln_class, status, summary, created_at_ms)
             VALUES ('F-old', 't', 'high', 'CWE-639', 'verified', 's', 1)",
            [],
        )?;
        // An archive of such a workspace lists its blobs without upgrading it.
        let dir = std::env::temp_dir().join("penta-older-db-blobs");
        let Ok(blobs) = crate::blobs::BlobStore::open(dir) else {
            panic!("a blob store in the temp directory");
        };
        assert!(referenced_blob_hashes_in(&conn, &blobs)?.is_empty());

        let store = WorkspaceStore::configure_and_migrate(conn, None)?;
        assert!(store.list_finding_attachments(None)?.is_empty());
        assert_eq!(store.list_findings()?.len(), 1);
        Ok(())
    }

    #[test]
    fn a_database_that_took_0032_first_still_gets_0031() -> Result<(), StoreError> {
        let mut conn = Connection::open_in_memory()?;
        conn.execute_batch(MIGRATION_LEDGER_SQL)?;
        for &(name, sql) in MIGRATIONS
            .iter()
            .filter(|(name, _)| *name != MIGRATION_0031_NAME)
        {
            if name == MIGRATION_0017_NAME {
                apply_migration_with(&mut conn, name, sql, convert_legacy_header_rows)?;
            } else {
                apply_migration(&mut conn, name, sql)?;
            }
        }
        conn.execute_batch(
            "INSERT INTO findings (id, title, severity, vuln_class, status, summary, created_at_ms)
                 VALUES ('F-old', 't', 'high', 'CWE-639', 'verified', 's', 1);
             INSERT INTO finding_attachments
                     (id, finding_id, blob_hash, format, file_name, width, height, caption,
                      alt_text, masks_json, created_at_ms)
                 VALUES ('A1', 'F-old', 'h', 'png', 'a.png', 1, 1, '', 'alt', '[]', 1);
             INSERT INTO finding_evidence (finding_id, traffic_id, poe_level, note, created_at_ms)
                 VALUES ('F-old', 1, 'claimed', '', 1);",
        )?;

        let store = WorkspaceStore::configure_and_migrate(conn, None)?;
        assert_eq!(
            store.list_finding_evidence(Some("F-old"))?[0].poe_level,
            "L1"
        );
        assert_eq!(store.list_finding_attachments(None)?.len(), 1);
        // Both migrations' triggers on `findings` are in place.
        store
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .execute("DELETE FROM findings WHERE id = 'F-old'", [])?;
        assert!(store.list_finding_attachments(None)?.is_empty());
        assert!(store.list_finding_evidence(Some("F-old"))?.is_empty());
        Ok(())
    }

    #[test]
    fn lifecycle_migration_marks_existing_rows_complete() -> Result<(), StoreError> {
        let mut conn = Connection::open_in_memory()?;
        conn.execute_batch(MIGRATION_LEDGER_SQL)?;
        for &(name, sql) in MIGRATIONS
            .iter()
            .take_while(|(name, _)| *name < MIGRATION_0018_NAME)
        {
            if name == MIGRATION_0017_NAME {
                apply_migration_with(&mut conn, name, sql, convert_legacy_header_rows)?;
            } else {
                apply_migration(&mut conn, name, sql)?;
            }
        }
        conn.execute(
            "INSERT INTO traffic_exchanges (timestamp_ms, method, host, path, status_code)
             VALUES (1000, 'GET', 'legacy.example', '/old', 200)",
            [],
        )?;
        let id = conn.last_insert_rowid();
        let store = WorkspaceStore::configure_and_migrate(conn, None)?;
        let Some(row) = store.get_traffic_by_id(id)? else {
            panic!("legacy traffic must survive the migration");
        };
        assert_eq!(row.state, TrafficState::Complete);
        assert_eq!(row.http_version, "");
        assert_eq!(row.state_reason, "");
        Ok(())
    }

    #[test]
    fn highlight_migration_renames_old_colours_and_clears_the_default_one() -> Result<(), StoreError>
    {
        let mut conn = Connection::open_in_memory()?;
        conn.execute_batch(MIGRATION_LEDGER_SQL)?;
        for &(name, sql) in MIGRATIONS
            .iter()
            .take_while(|(name, _)| *name < MIGRATION_0019_NAME)
        {
            if name == MIGRATION_0017_NAME {
                apply_migration_with(&mut conn, name, sql, convert_legacy_header_rows)?;
            } else {
                apply_migration(&mut conn, name, sql)?;
            }
        }
        for (id, color, note) in [
            (1, "danger", "kept"),
            (2, "accent", "kept"),
            (3, "cyan", "kept"),
            (4, "accent", ""),
        ] {
            conn.execute(
                "INSERT INTO traffic_exchanges (id, timestamp_ms, method, host, path, status_code)
                 VALUES (?1, 1000, 'GET', 'legacy.example', '/old', 200)",
                [id],
            )?;
            conn.execute(
                "INSERT INTO traffic_annotations (traffic_id, color, note, updated_at_ms)
                 VALUES (?1, ?2, ?3, 1000)",
                rusqlite::params![id, color, note],
            )?;
        }
        let store = WorkspaceStore::configure_and_migrate(conn, None)?;
        let annotations = store.list_traffic_annotations()?;
        let colour = |id: i64| annotations.get(&id).map(|a| a.color.as_str());
        assert_eq!(colour(1), Some("red"));
        assert_eq!(colour(2), Some(""));
        assert_eq!(colour(3), Some("cyan"));
        assert_eq!(colour(4), None);
        Ok(())
    }

    #[test]
    fn pending_rows_finish_once_and_a_live_finisher_beats_the_interrupt_sweep()
    -> Result<(), StoreError> {
        let dir =
            std::env::temp_dir().join(format!("penta-store-lifecycle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("workspace.db");
        let pending = |p: &str| TrafficRecord {
            method: "GET".to_string(),
            host: "a.test:80".to_string(),
            path: p.to_string(),
            http_version: "HTTP/2".to_string(),
            state: TrafficState::Pending,
            ..TrafficRecord::default()
        };
        let complete = |p: &str| TrafficRecord {
            status_code: 200,
            response_headers_json: r#"[["Content-Type","text/plain"]]"#.to_string(),
            state: TrafficState::Complete,
            ..pending(p)
        };
        let live = WorkspaceStore::open(&path)?;
        let done_id = live.record_traffic_timed(&pending("/done"), "", "", None)?;
        let failed_id = live.record_traffic_timed(&pending("/failed"), "", "", None)?;
        let slow_id = live.record_traffic_timed(&pending("/slow"), "", "", None)?;
        let left_id = live.record_traffic_timed(&pending("/left"), "", "", None)?;
        assert!(live.complete_traffic(
            done_id,
            &complete("/done"),
            "",
            "finished body",
            Some(7)
        )?);
        assert!(
            !live.complete_traffic(done_id, &complete("/done"), "", "again", Some(7))?,
            "a finished row is not completed twice"
        );
        assert!(live.finish_pending_traffic(
            failed_id,
            TrafficState::Failed,
            "upstream gone",
            Some(3)
        )?);
        assert!(!live.finish_pending_traffic(done_id, TrafficState::Failed, "late", None)?);
        assert_eq!(live.search_traffic_fts("finished", 10)?.len(), 1);
        assert!(live.search_traffic_fts("again", 10)?.is_empty());

        // A row already showing part of a response.
        let shown_id = live.record_traffic_timed(&pending("/shown"), "", "", None)?;
        let mut shown = pending("/shown");
        shown.status_code = 200;
        shown.state_reason = format!("{CAPTURE_CUT_REASON}: still arriving");
        assert!(live.complete_traffic(shown_id, &shown, "", "part", None)?);
        // A response that is whole, on a row that failed for its request body.
        let whole = TrafficRecord {
            state: TrafficState::Failed,
            state_reason: "request body not stored: disk full".to_string(),
            response_blob_hash: Some("hash".to_string()),
            ..pending("/whole")
        };
        assert!(!whole.response_body_cut());

        // Another process opening the workspace (CLI, MCP server) leaves live rows alone.
        let other = WorkspaceStore::open(&path)?;
        let row = |id| {
            other
                .get_traffic_by_id(id)?
                .ok_or(StoreError::TrafficNotFound(id))
        };
        assert_eq!(row(slow_id)?.state, TrafficState::Pending);
        // A sweep by whoever has the workspace to itself; a live exchange still finishes.
        assert_eq!(other.interrupt_pending_traffic()?, 3);
        let shown = row(shown_id)?;
        assert!(shown.response_body_cut(), "{}", shown.state_reason);
        assert!(
            shown
                .state_reason
                .contains("still arriving; Penta stopped before the response ended"),
            "{}",
            shown.state_reason
        );
        assert_eq!(row(slow_id)?.state, TrafficState::Interrupted);
        assert!(live.complete_traffic(slow_id, &complete("/slow"), "", "slow body", Some(9))?);

        let done = row(done_id)?;
        assert_eq!(done.state, TrafficState::Complete);
        assert_eq!(done.status_code, 200);
        assert_eq!(done.http_version, "HTTP/2");
        let failed = row(failed_id)?;
        assert_eq!(failed.state, TrafficState::Failed);
        assert_eq!(failed.state_reason, "upstream gone");
        let slow = row(slow_id)?;
        assert_eq!(slow.state, TrafficState::Complete);
        assert_eq!(
            slow.state_reason, "",
            "the interrupt reason does not survive completion"
        );
        assert_eq!(slow.status_code, 200);
        let left = row(left_id)?;
        assert_eq!(left.state, TrafficState::Interrupted);
        assert!(!left.state_reason.is_empty());
        drop((live, other));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn sanitize_fts5_query_strips_nul_and_enforces_byte_and_token_bounds() {
        assert_eq!(sanitize_fts5_query("\0\0\0   \0"), "");
        assert_eq!(sanitize_fts5_query("foo\0bar baz"), "\"foobar\" \"baz\"");

        // Multi-byte UTF-8 boundary truncation must never panic
        let utf8_flood = "é".repeat(MAX_FTS_QUERY_BYTES);
        let sanitized_utf8 = sanitize_fts5_query(&utf8_flood);
        assert!(sanitized_utf8.len() <= MAX_FTS_QUERY_BYTES + 2);

        // Token flood capped at MAX_FTS_QUERY_TOKENS
        let flood = (0..5_000)
            .map(|i| format!("w{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        let sanitized = sanitize_fts5_query(&flood);
        assert_eq!(sanitized.split_whitespace().count(), MAX_FTS_QUERY_TOKENS);
    }
}

#[cfg(test)]
mod vault_row_tests {
    use super::*;

    fn row(key: &str) -> VaultSecretRow {
        VaultSecretRow {
            canonical_key: key.to_string(),
            env: "engagement".to_string(),
            folder: String::new(),
            name: key.to_string(),
            sealed_record_json: "{}".to_string(),
            updated_at_ms: 1,
        }
    }

    #[test]
    fn deleting_a_vault_row_removes_only_that_row_and_keeps_the_store_sound()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let dir = std::env::temp_dir().join(format!("penta-vault-rows-{}", std::process::id()));
        let blobs = crate::blobs::BlobStore::open(&dir)?;
        store.upsert_vault_secret_row(&row("a"))?;
        store.upsert_vault_secret_row(&row("b"))?;
        store.delete_vault_secret_row("a")?;
        let left: Vec<String> = store
            .list_vault_secret_rows()?
            .into_iter()
            .map(|r| r.canonical_key)
            .collect();
        assert_eq!(left, ["b"]);
        // A key that is not there is not an error: the delete is idempotent.
        store.delete_vault_secret_row("a")?;
        let report = store.verify_workspace_integrity(&blobs)?;
        std::fs::remove_dir_all(&dir)?;
        assert!(report.missing_or_corrupt.is_empty());
        Ok(())
    }
}

#[cfg(test)]
mod several_writers_tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn pending(tool: TrafficTool) -> TrafficRecord {
        TrafficRecord {
            request_body_missing: false,
            id: 0,
            timestamp_ms: 1,
            method: "GET".into(),
            host: "a.test".into(),
            path: "/".into(),
            status_code: 0,
            request_blob_hash: None,
            response_blob_hash: None,
            request_headers_json: "[]".into(),
            response_headers_json: "[]".into(),
            scheme: TrafficScheme::Http,
            tool,
            http_version: String::new(),
            state: TrafficState::Pending,
            state_reason: String::new(),
        }
    }

    fn finding(id: &str, severity: &str) -> FindingRecord {
        FindingRecord {
            id: id.into(),
            title: format!("report {id}"),
            severity: severity.into(),
            vuln_class: "CWE-79".into(),
            status: "candidate".into(),
            asset_id: None,
            traffic_id: None,
            summary: id.into(),
            poc_script: None,
            created_at_ms: 1,
        }
    }

    #[test]
    fn only_open_creates_or_upgrades_a_database() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("workspace.sqlite");
        assert!(WorkspaceStore::needs_upgrade(&path)?);
        assert!(matches!(
            WorkspaceStore::open_current(&path),
            Err(StoreError::NeedsUpgrade)
        ));
        assert!(!path.exists());
        drop(WorkspaceStore::open(&path)?);
        assert!(!WorkspaceStore::needs_upgrade(&path)?);
        let raw = Connection::open(&path)?;
        raw.execute_batch(
            "DELETE FROM schema_migrations
             WHERE name = (SELECT max(name) FROM schema_migrations)",
        )?;
        let ledger = |raw: &Connection| {
            raw.query_row("SELECT count(*) FROM schema_migrations", [], |r| {
                r.get::<_, i64>(0)
            })
        };
        let before = ledger(&raw)?;
        assert!(WorkspaceStore::needs_upgrade(&path)?);
        assert!(matches!(
            WorkspaceStore::open_current(&path),
            Err(StoreError::NeedsUpgrade)
        ));
        assert_eq!(ledger(&raw)?, before);

        // A migration that is not the one this build would have applied.
        raw.execute("UPDATE schema_migrations SET checksum = 'other'", [])?;
        for opened in [
            WorkspaceStore::open_current(&path),
            WorkspaceStore::open(&path),
        ] {
            assert!(matches!(
                opened,
                Err(StoreError::MigrationChecksumMismatch { .. })
            ));
        }
        Ok(())
    }

    #[test]
    fn a_proxys_sweep_leaves_what_others_are_sending() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let proxied = store.begin_traffic(&pending(TrafficTool::Proxy), "")?;
        let replayed = store.begin_traffic(&pending(TrafficTool::Repeater), "")?;
        assert_eq!(store.interrupt_pending_proxy_traffic()?, 1);
        let state = |id| store.get_traffic_by_id(id).map(|row| row.map(|r| r.state));
        assert_eq!(state(proxied)?, Some(TrafficState::Interrupted));
        assert_eq!(state(replayed)?, Some(TrafficState::Pending));
        Ok(())
    }

    #[test]
    fn a_reported_finding_is_not_replaced_by_a_later_report_of_it() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let first = store.report_finding(&finding("one", "low"), "fp", VerdictSource::Agent)?;
        assert_eq!(first, ("one".to_string(), false));
        let second =
            store.report_finding(&finding("two", "critical"), "fp", VerdictSource::Agent)?;
        assert_eq!(second, ("one".to_string(), true));
        assert_eq!(
            store.get_finding("one")?.map(|f| f.severity),
            Some("low".to_string())
        );
        let evidence = FindingEvidenceRecord {
            id: 0,
            finding_id: "one".into(),
            traffic_id: 7,
            poe_level: "L1".into(),
            note: String::new(),
            created_at_ms: 1,
        };
        store.bind_finding_evidence_once(&evidence)?;
        store.bind_finding_evidence_once(&evidence)?;
        assert_eq!(store.list_finding_evidence(Some("one"))?.len(), 1);
        Ok(())
    }

    /// Each store has a connection of its own, as each process has.
    #[test]
    fn writers_at_once_append_one_audit_chain() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("workspace.sqlite");
        drop(WorkspaceStore::open(&path)?);
        let writers: Vec<_> = (0..3)
            .map(|writer| {
                let path = path.clone();
                std::thread::spawn(move || -> Result<(), StoreError> {
                    let store = WorkspaceStore::open_current(&path)?;
                    for n in 0..40 {
                        store.append_protection_audit_row(|last| ProtectionAuditRow {
                            seq: last.map_or(1, |l| l.seq + 1),
                            timestamp_ms: 1,
                            actor: format!("writer {writer}"),
                            action: n.to_string(),
                            resource: String::new(),
                            decision: String::new(),
                            detail: String::new(),
                            prev_hash: last.map_or_else(String::new, |l| l.entry_hash.clone()),
                            entry_hash: format!("{writer}-{n}"),
                        })?;
                    }
                    Ok(())
                })
            })
            .collect();
        for writer in writers {
            writer.join().map_err(|_| "a writer panicked")??;
        }
        let rows = WorkspaceStore::open_current(&path)?.list_protection_audit_rows(1000)?;
        assert_eq!(rows.len(), 120);
        assert!(rows.windows(2).all(|w| w[1].prev_hash == w[0].entry_hash));
        Ok(())
    }
}
