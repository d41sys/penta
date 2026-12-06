//! SQLite WAL persistence ledger with versioned, checksum-verified migrations.

use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::events::{Actor, EventKind, WorkspaceEvent};
use crate::graph::{
    AssetGraph, AssetKind, AssetNode, ExplorationGraph, ExplorationKind, ExplorationNode,
    ExplorationStatus,
};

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

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("migration checksum mismatch for '{name}'")]
    MigrationChecksumMismatch { name: String },
}

/// Persisted traffic exchange metadata row (raw bodies live in `BlobStore`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// Persisted WebSocket frame metadata (raw bytes live in `BlobStore`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebSocketFrameRecord {
    pub id: i64,
    pub traffic_id: Option<i64>,
    pub timestamp_ms: i64,
    pub direction: String,
    pub opcode: String,
    pub payload_preview: String,
    pub payload_blob_hash: Option<String>,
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

/// Serialized SQLite WAL ledger for a single Penta workspace.
#[derive(Debug, Clone)]
pub struct WorkspaceStore {
    conn: Arc<Mutex<Connection>>,
}

impl WorkspaceStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let conn = Connection::open(path)?;
        Self::configure_and_migrate(conn)
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        Self::configure_and_migrate(conn)
    }

    fn configure_and_migrate(conn: Connection) -> Result<Self, StoreError> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                name TEXT PRIMARY KEY,
                checksum TEXT NOT NULL,
                applied_at_ms INTEGER NOT NULL
            );",
        )?;

        apply_migration(&conn, MIGRATION_0001_NAME, MIGRATION_0001_SQL)?;
        apply_migration(&conn, MIGRATION_0002_NAME, MIGRATION_0002_SQL)?;
        apply_migration(&conn, MIGRATION_0003_NAME, MIGRATION_0003_SQL)?;
        apply_migration(&conn, MIGRATION_0004_NAME, MIGRATION_0004_SQL)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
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
        Ok(())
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

    /// Persist a traffic exchange AND index its headers, URL, and text bodies into SQLite FTS5.
    pub fn record_traffic_with_fts(
        &self,
        record: &TrafficRecord,
        req_body_text: &str,
        resp_body_text: &str,
    ) -> Result<i64, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO traffic_exchanges
                (timestamp_ms, method, host, path, status_code, request_blob_hash, response_blob_hash, request_headers_json, response_headers_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                record.timestamp_ms,
                record.method,
                record.host,
                record.path,
                i64::from(record.status_code),
                record.request_blob_hash,
                record.response_blob_hash,
                record.request_headers_json,
                record.response_headers_json,
            ],
        )?;
        let id = conn.last_insert_rowid();
        let req_excerpt = truncate_fts_body(req_body_text, 65_536);
        let resp_excerpt = truncate_fts_body(resp_body_text, 65_536);
        conn.execute(
            "INSERT INTO traffic_fts (traffic_id, method, host, path, req_headers, resp_headers, req_body_text, resp_body_text)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                id,
                record.method,
                record.host,
                record.path,
                record.request_headers_json,
                record.response_headers_json,
                req_excerpt,
                resp_excerpt,
            ],
        )?;
        Ok(id)
    }

    /// Fetch a single captured traffic exchange by primary key.
    pub fn get_traffic_by_id(&self, id: i64) -> Result<Option<TrafficRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT id, timestamp_ms, method, host, path, status_code, request_blob_hash, response_blob_hash, request_headers_json, response_headers_json
             FROM traffic_exchanges WHERE id = ?1",
        )?;
        let mut rows = stmt.query_map(params![id], |row| {
            let status_i64: i64 = row.get(5)?;
            Ok(TrafficRecord {
                id: row.get(0)?,
                timestamp_ms: row.get(1)?,
                method: row.get(2)?,
                host: row.get(3)?,
                path: row.get(4)?,
                status_code: u16::try_from(status_i64).unwrap_or(0),
                request_blob_hash: row.get(6)?,
                response_blob_hash: row.get(7)?,
                request_headers_json: row.get(8)?,
                response_headers_json: row.get(9)?,
            })
        })?;
        match rows.next() {
            Some(row) => Ok(Some(row?)),
            None => Ok(None),
        }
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT t.id, t.timestamp_ms, t.method, t.host, t.path, t.status_code,
                    t.request_blob_hash, t.response_blob_hash, t.request_headers_json, t.response_headers_json,
                    snippet(traffic_fts, -1, '[', ']', '...', 16)
             FROM traffic_fts
             JOIN traffic_exchanges t ON t.id = traffic_fts.traffic_id
             WHERE traffic_fts MATCH ?1
             ORDER BY rank, t.id DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(
            params![sanitized, i64::try_from(limit).unwrap_or(100)],
            |row| {
                let status_i64: i64 = row.get(5)?;
                Ok(TrafficSearchHit {
                    record: TrafficRecord {
                        id: row.get(0)?,
                        timestamp_ms: row.get(1)?,
                        method: row.get(2)?,
                        host: row.get(3)?,
                        path: row.get(4)?,
                        status_code: u16::try_from(status_i64).unwrap_or(0),
                        request_blob_hash: row.get(6)?,
                        response_blob_hash: row.get(7)?,
                        request_headers_json: row.get(8)?,
                        response_headers_json: row.get(9)?,
                    },
                    matched_excerpt: row.get::<_, Option<String>>(10)?.unwrap_or_default(),
                })
            },
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn record_ws_frame(&self, frame: &WebSocketFrameRecord) -> Result<i64, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO websocket_frames (traffic_id, timestamp_ms, direction, opcode, payload_preview, payload_blob_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                frame.traffic_id,
                frame.timestamp_ms,
                frame.direction,
                frame.opcode,
                frame.payload_preview,
                frame.payload_blob_hash,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_ws_frames(
        &self,
        traffic_id: Option<i64>,
        limit: usize,
    ) -> Result<Vec<WebSocketFrameRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let lim = i64::try_from(limit).unwrap_or(200);
        let mut out = Vec::new();
        if let Some(tid) = traffic_id {
            let mut stmt = conn.prepare(
                "SELECT id, traffic_id, timestamp_ms, direction, opcode, payload_preview, payload_blob_hash
                 FROM websocket_frames WHERE traffic_id = ?1 ORDER BY id ASC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![tid, lim], map_ws_row)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, traffic_id, timestamp_ms, direction, opcode, payload_preview, payload_blob_hash
                 FROM websocket_frames ORDER BY id DESC LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![lim], map_ws_row)?;
            for r in rows {
                out.push(r?);
            }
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
        Ok(())
    }

    pub fn list_rewrite_rules(&self) -> Result<Vec<PersistedRewriteRule>, StoreError> {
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

    /// Verify every BLAKE3 blob hash referenced by `traffic_exchanges` exists and passes hash verification.
    pub fn verify_workspace_integrity(
        &self,
        blobs: &crate::blobs::BlobStore,
    ) -> Result<IntegrityReport, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt =
            conn.prepare("SELECT request_blob_hash, response_blob_hash FROM traffic_exchanges")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, Option<String>>(0)?,
                row.get::<_, Option<String>>(1)?,
            ))
        })?;
        let mut checked = 0_usize;
        let mut missing_or_corrupt = Vec::new();
        for row in rows {
            let (req_h, resp_h) = row?;
            for hash in req_h.into_iter().chain(resp_h) {
                checked += 1;
                if blobs.get(&hash).is_err() {
                    missing_or_corrupt.push(hash);
                }
            }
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
            "SELECT id, timestamp_ms, method, host, path, status_code, request_blob_hash, response_blob_hash, request_headers_json, response_headers_json
             FROM traffic_exchanges ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![i64::try_from(limit).unwrap_or(200)], |row| {
            let status_i64: i64 = row.get(5)?;
            Ok(TrafficRecord {
                id: row.get(0)?,
                timestamp_ms: row.get(1)?,
                method: row.get(2)?,
                host: row.get(3)?,
                path: row.get(4)?,
                status_code: u16::try_from(status_i64).unwrap_or(0),
                request_blob_hash: row.get(6)?,
                response_blob_hash: row.get(7)?,
                request_headers_json: row.get(8)?,
                response_headers_json: row.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn upsert_finding(&self, finding: &FindingRecord) -> Result<(), StoreError> {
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

    pub fn list_findings(&self) -> Result<Vec<FindingRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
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
        let rows = stmt.query_map(params![i64::try_from(limit).unwrap_or(500)], |row| {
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
        Ok(())
    }

    pub fn list_approval_rules(&self) -> Result<Vec<ApprovalRuleRecord>, StoreError> {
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

    pub fn record_finding_retest(
        &self,
        finding_id: &str,
        timestamp_ms: i64,
        verdict: &str,
        status_code: Option<u16>,
        summary: &str,
        evidence_blob_hash: Option<&str>,
    ) -> Result<i64, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO finding_retests (finding_id, timestamp_ms, verdict, status_code, summary, evidence_blob_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                finding_id,
                timestamp_ms,
                verdict,
                status_code.map(i64::from),
                summary,
                evidence_blob_hash
            ],
        )?;
        if verdict == "fixed" {
            let _ = conn.execute(
                "UPDATE findings SET status = 'fixed' WHERE id = ?1",
                params![finding_id],
            );
        }
        Ok(conn.last_insert_rowid())
    }

    pub fn list_finding_retests(
        &self,
        finding_id: Option<&str>,
    ) -> Result<Vec<FindingRetestRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out = Vec::new();
        if let Some(fid) = finding_id {
            let mut stmt = conn.prepare(
                "SELECT id, finding_id, timestamp_ms, verdict, status_code, summary, evidence_blob_hash
                 FROM finding_retests WHERE finding_id = ?1 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map(params![fid], map_retest_row)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, finding_id, timestamp_ms, verdict, status_code, summary, evidence_blob_hash
                 FROM finding_retests ORDER BY id DESC LIMIT 100",
            )?;
            let rows = stmt.query_map([], map_retest_row)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    pub fn set_kv(&self, key: &str, value: &str, updated_at_ms: i64) -> Result<(), StoreError> {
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
        Ok(())
    }

    pub fn get_kv(&self, key: &str) -> Result<Option<String>, StoreError> {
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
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
    })
}

fn apply_migration(conn: &Connection, name: &str, sql: &str) -> Result<(), StoreError> {
    let checksum = blake3::hash(sql.as_bytes()).to_hex().to_string();
    let existing: Option<String> = conn
        .query_row(
            "SELECT checksum FROM schema_migrations WHERE name = ?1",
            params![name],
            |row| row.get(0),
        )
        .ok();

    if let Some(prev) = existing {
        if prev != checksum {
            return Err(StoreError::MigrationChecksumMismatch {
                name: name.to_string(),
            });
        }
        return Ok(());
    }

    conn.execute_batch(sql)?;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0);
    conn.execute(
        "INSERT INTO schema_migrations (name, checksum, applied_at_ms) VALUES (?1, ?2, ?3)",
        params![name, checksum, now_ms],
    )?;
    Ok(())
}

fn map_ws_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<WebSocketFrameRecord> {
    Ok(WebSocketFrameRecord {
        id: row.get(0)?,
        traffic_id: row.get(1)?,
        timestamp_ms: row.get(2)?,
        direction: row.get(3)?,
        opcode: row.get(4)?,
        payload_preview: row.get(5)?,
        payload_blob_hash: row.get(6)?,
    })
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

/// Safely quote user search terms for FTS5 so punctuation (like `/api/invoices` or `alg=none`)
/// never causes SQLite FTS5 syntax errors while preserving multi-term AND matching.
fn sanitize_fts5_query(raw: &str) -> String {
    let tokens: Vec<String> = raw
        .split_whitespace()
        .filter(|t| !t.is_empty())
        .map(|tok| format!("\"{}\"", tok.replace('"', "\"\"")))
        .collect();
    if tokens.is_empty() {
        "\"\"".to_string()
    } else {
        tokens.join(" ")
    }
}
