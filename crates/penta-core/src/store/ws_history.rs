//! WebSocket history: connections, their frames, and the ordered frame rewrite rules.

use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use super::{StoreError, TrafficTool, WorkspaceStore, clamp_query_limit};

pub(super) const MIGRATION_0013_NAME: &str = "0013_websocket_connections";
pub(super) const MIGRATION_0013_SQL: &str = r#"
CREATE TABLE ws_connections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    traffic_id INTEGER,
    url TEXT NOT NULL,
    tool TEXT NOT NULL,
    source_connection_id INTEGER,
    opened_ms INTEGER NOT NULL,
    closed_ms INTEGER,
    request_headers_json TEXT NOT NULL DEFAULT '{}'
);

ALTER TABLE websocket_frames ADD COLUMN connection_id INTEGER;
ALTER TABLE websocket_frames ADD COLUMN payload_len INTEGER;
ALTER TABLE websocket_frames ADD COLUMN edited INTEGER NOT NULL DEFAULT 0;
CREATE INDEX idx_ws_frames_connection ON websocket_frames(connection_id, id);

INSERT INTO ws_connections (traffic_id, url, tool, opened_ms, closed_ms, request_headers_json)
SELECT t.id,
       CASE WHEN t.scheme = 'https' THEN 'wss://' ELSE 'ws://' END || t.host || t.path,
       'proxy',
       MIN(f.timestamp_ms),
       MAX(f.timestamp_ms),
       t.request_headers_json
FROM websocket_frames f JOIN traffic_exchanges t ON t.id = f.traffic_id
GROUP BY t.id
ORDER BY t.id;

UPDATE websocket_frames
SET connection_id = (SELECT c.id FROM ws_connections c WHERE c.traffic_id = websocket_frames.traffic_id)
WHERE traffic_id IS NOT NULL;

CREATE TABLE ws_rewrite_rules (
    position INTEGER PRIMARY KEY,
    rule_json TEXT NOT NULL
);
"#;

const FRAME_COLUMNS: &str = "id, traffic_id, timestamp_ms, direction, opcode, payload_preview, \
     payload_blob_hash, connection_id, payload_len, edited";

const CONNECTION_SELECT: &str = "SELECT c.id, c.traffic_id, c.url, c.tool, c.source_connection_id,
        c.opened_ms, c.closed_ms, c.request_headers_json,
        (SELECT COUNT(*) FROM websocket_frames f
          WHERE f.connection_id = c.id AND f.direction = 'client_to_server'),
        (SELECT COUNT(*) FROM websocket_frames f
          WHERE f.connection_id = c.id AND f.direction = 'server_to_client')
     FROM ws_connections c";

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
    /// Owning [`WsConnectionRecord`]; `None` for frames captured before connections existed.
    pub connection_id: Option<i64>,
    /// Full payload length in bytes; `None` for frames captured before lengths were stored.
    pub payload_len: Option<i64>,
    /// A rewrite rule or the operator changed the payload before it was forwarded.
    pub edited: bool,
}

/// One WebSocket connection: the proxied upgrade or a Repeater-opened session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsConnectionRecord {
    pub id: i64,
    /// Handshake exchange in traffic history (proxy connections only).
    pub traffic_id: Option<i64>,
    pub url: String,
    /// `Proxy` for intercepted browser connections, `Repeater` for operator-opened sessions.
    pub tool: TrafficTool,
    /// Connection whose handshake a Repeater session reused.
    pub source_connection_id: Option<i64>,
    pub opened_ms: i64,
    pub closed_ms: Option<i64>,
    pub request_headers_json: String,
    pub frames_to_server: i64,
    pub frames_to_client: i64,
}

/// Fields needed to open a [`WsConnectionRecord`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewWsConnection {
    pub traffic_id: Option<i64>,
    pub url: String,
    pub tool: TrafficTool,
    pub source_connection_id: Option<i64>,
    pub opened_ms: i64,
    pub request_headers_json: String,
}

impl WorkspaceStore {
    pub fn record_ws_frame(&self, frame: &WebSocketFrameRecord) -> Result<i64, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO websocket_frames (traffic_id, timestamp_ms, direction, opcode,
                payload_preview, payload_blob_hash, connection_id, payload_len, edited)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                frame.traffic_id,
                frame.timestamp_ms,
                frame.direction,
                frame.opcode,
                frame.payload_preview,
                frame.payload_blob_hash,
                frame.connection_id,
                frame.payload_len,
                frame.edited,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Frames of one handshake exchange in capture order, or the newest frames overall.
    pub fn list_ws_frames(
        &self,
        traffic_id: Option<i64>,
        limit: usize,
    ) -> Result<Vec<WebSocketFrameRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let lim = clamp_query_limit(limit);
        if let Some(tid) = traffic_id {
            let mut stmt = conn.prepare(&format!(
                "SELECT {FRAME_COLUMNS} FROM websocket_frames
                 WHERE traffic_id = ?1 ORDER BY id ASC LIMIT ?2"
            ))?;
            let rows = stmt.query_map(params![tid, lim], map_ws_row)?;
            rows.collect::<Result<_, _>>().map_err(StoreError::from)
        } else {
            let mut stmt = conn.prepare(&format!(
                "SELECT {FRAME_COLUMNS} FROM websocket_frames ORDER BY id DESC LIMIT ?1"
            ))?;
            let rows = stmt.query_map(params![lim], map_ws_row)?;
            rows.collect::<Result<_, _>>().map_err(StoreError::from)
        }
    }

    /// Frames of one connection in capture order, starting after `after_id` when given.
    pub fn list_ws_connection_frames(
        &self,
        connection_id: i64,
        after_id: Option<i64>,
        limit: usize,
    ) -> Result<Vec<WebSocketFrameRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(&format!(
            "SELECT {FRAME_COLUMNS} FROM websocket_frames
             WHERE connection_id = ?1 AND id > ?2 ORDER BY id ASC LIMIT ?3"
        ))?;
        let rows = stmt.query_map(
            params![
                connection_id,
                after_id.unwrap_or(0),
                clamp_query_limit(limit)
            ],
            map_ws_row,
        )?;
        rows.collect::<Result<_, _>>().map_err(StoreError::from)
    }

    pub fn get_ws_frame(&self, id: i64) -> Result<Option<WebSocketFrameRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.query_row(
            &format!("SELECT {FRAME_COLUMNS} FROM websocket_frames WHERE id = ?1"),
            params![id],
            map_ws_row,
        )
        .optional()
        .map_err(StoreError::from)
    }

    pub fn open_ws_connection(&self, new: &NewWsConnection) -> Result<i64, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO ws_connections (traffic_id, url, tool, source_connection_id, opened_ms,
                request_headers_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                new.traffic_id,
                new.url,
                new.tool.as_db_str(),
                new.source_connection_id,
                new.opened_ms,
                super::normalized_headers_json(&new.request_headers_json),
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Mark a connection closed; later calls keep the first close time.
    pub fn close_ws_connection(&self, id: i64, closed_ms: i64) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "UPDATE ws_connections SET closed_ms = ?2 WHERE id = ?1 AND closed_ms IS NULL",
            params![id, closed_ms],
        )?;
        Ok(())
    }

    /// Newest connections first, with per-direction frame counts.
    pub fn list_ws_connections(&self, limit: usize) -> Result<Vec<WsConnectionRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(&format!("{CONNECTION_SELECT} ORDER BY c.id DESC LIMIT ?1"))?;
        let rows = stmt.query_map(params![clamp_query_limit(limit)], map_connection_row)?;
        rows.collect::<Result<_, _>>().map_err(StoreError::from)
    }

    pub fn get_ws_connection(&self, id: i64) -> Result<Option<WsConnectionRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.query_row(
            &format!("{CONNECTION_SELECT} WHERE c.id = ?1"),
            params![id],
            map_connection_row,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Ordered WebSocket rewrite rules as stored JSON documents.
    pub fn list_ws_rewrite_rules(&self) -> Result<Vec<String>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare("SELECT rule_json FROM ws_rewrite_rules ORDER BY position")?;
        let rows = stmt.query_map([], |row| row.get(0))?;
        rows.collect::<Result<_, _>>().map_err(StoreError::from)
    }

    /// Replace the whole ordered rule list atomically.
    pub fn replace_ws_rewrite_rules(&self, rules_json: &[String]) -> Result<(), StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM ws_rewrite_rules", [])?;
        for (position, rule) in rules_json.iter().enumerate() {
            tx.execute(
                "INSERT INTO ws_rewrite_rules (position, rule_json) VALUES (?1, ?2)",
                params![i64::try_from(position).unwrap_or(i64::MAX), rule],
            )?;
        }
        tx.commit()?;
        Ok(())
    }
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
        connection_id: row.get(7)?,
        payload_len: row.get(8)?,
        edited: row.get(9)?,
    })
}

fn map_connection_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<WsConnectionRecord> {
    Ok(WsConnectionRecord {
        id: row.get(0)?,
        traffic_id: row.get(1)?,
        url: row.get(2)?,
        tool: row.get(3)?,
        source_connection_id: row.get(4)?,
        opened_ms: row.get(5)?,
        closed_ms: row.get(6)?,
        request_headers_json: row.get(7)?,
        frames_to_server: row.get(8)?,
        frames_to_client: row.get(9)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(connection_id: i64, direction: &str, ts: i64) -> WebSocketFrameRecord {
        WebSocketFrameRecord {
            id: 0,
            traffic_id: None,
            timestamp_ms: ts,
            direction: direction.to_string(),
            opcode: "text".to_string(),
            payload_preview: "x".to_string(),
            payload_blob_hash: None,
            connection_id: Some(connection_id),
            payload_len: Some(1),
            edited: false,
        }
    }

    #[test]
    fn connections_group_frames_and_close_once() -> Result<(), StoreError> {
        let store = WorkspaceStore::open_in_memory()?;
        let new = |url: &str, tool| NewWsConnection {
            traffic_id: None,
            url: url.to_string(),
            tool,
            source_connection_id: None,
            opened_ms: 10,
            request_headers_json: "{}".to_string(),
        };
        let a = store.open_ws_connection(&new("ws://a/", TrafficTool::Proxy))?;
        let b = store.open_ws_connection(&new("ws://b/", TrafficTool::Repeater))?;
        store.record_ws_frame(&frame(a, "client_to_server", 11))?;
        store.record_ws_frame(&frame(a, "server_to_client", 12))?;
        let last_a = store.record_ws_frame(&frame(a, "server_to_client", 13))?;
        store.record_ws_frame(&frame(b, "client_to_server", 14))?;
        store.close_ws_connection(a, 20)?;
        store.close_ws_connection(a, 30)?;

        let listed = store.list_ws_connections(10)?;
        assert_eq!(listed.iter().map(|c| c.id).collect::<Vec<_>>(), vec![b, a]);
        let conn_a = store
            .get_ws_connection(a)?
            .ok_or(StoreError::TrafficNotFound(a))?;
        assert_eq!((conn_a.frames_to_server, conn_a.frames_to_client), (1, 2));
        assert_eq!(conn_a.closed_ms, Some(20));
        assert_eq!(listed[0].tool, TrafficTool::Repeater);

        let frames_a = store.list_ws_connection_frames(a, None, 10)?;
        assert_eq!(frames_a.len(), 3);
        assert!(
            store
                .list_ws_connection_frames(a, Some(last_a), 10)?
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn rewrite_rules_keep_order_on_replace() -> Result<(), StoreError> {
        let store = WorkspaceStore::open_in_memory()?;
        store.replace_ws_rewrite_rules(&["b".to_string(), "a".to_string()])?;
        store.replace_ws_rewrite_rules(&["c".to_string(), "b".to_string(), "a".to_string()])?;
        assert_eq!(store.list_ws_rewrite_rules()?, vec!["c", "b", "a"]);
        Ok(())
    }

    #[test]
    fn migration_groups_existing_frames_under_their_handshake() -> Result<(), StoreError> {
        let mut conn = rusqlite::Connection::open_in_memory()?;
        conn.execute_batch(super::super::MIGRATION_LEDGER_SQL)?;
        for &(name, sql) in super::super::MIGRATIONS
            .iter()
            .take_while(|(name, _)| *name < MIGRATION_0013_NAME)
        {
            super::super::apply_migration(&mut conn, name, sql)?;
        }
        conn.execute(
            "INSERT INTO traffic_exchanges (timestamp_ms, method, host, path, status_code, scheme)
             VALUES (1000, 'GET', 'chat.example:443', '/live', 101, 'https')",
            [],
        )?;
        let tid = conn.last_insert_rowid();
        for ts in [1001, 1005] {
            conn.execute(
                "INSERT INTO websocket_frames (traffic_id, timestamp_ms, direction, opcode,
                    payload_preview) VALUES (?1, ?2, 'client_to_server', 'text', 'hi')",
                params![tid, ts],
            )?;
        }

        let store = WorkspaceStore::configure_and_migrate(conn)?;
        let listed = store.list_ws_connections(10)?;
        assert_eq!(listed.len(), 1);
        let c = &listed[0];
        assert_eq!(c.url, "wss://chat.example:443/live");
        assert_eq!(c.traffic_id, Some(tid));
        assert_eq!((c.opened_ms, c.closed_ms), (1001, Some(1005)));
        assert_eq!(c.frames_to_server, 2);
        Ok(())
    }
}
