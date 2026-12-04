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
        Ok(conn.last_insert_rowid())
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
