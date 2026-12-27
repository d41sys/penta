//! WebSocket history: connections, their frames, and the ordered frame rewrite rules.

use std::collections::HashMap;

use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use super::trust::JsonRule;
use super::{DeletedTraffic, StoreError, TrafficTool, WorkspaceStore, clamp_query_limit};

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

/// A note and a highlight colour per WebSocket message, removed with the message.
pub(super) const MIGRATION_0022_NAME: &str = "0022_ws_frame_annotations";
pub(super) const MIGRATION_0022_SQL: &str = r#"
CREATE TABLE ws_frame_annotations (
    frame_id INTEGER PRIMARY KEY,
    note TEXT NOT NULL DEFAULT '',
    color TEXT NOT NULL DEFAULT '',
    updated_at_ms INTEGER NOT NULL
);
CREATE TRIGGER trg_websocket_frames_after_delete_cleanup
AFTER DELETE ON websocket_frames
BEGIN
    DELETE FROM ws_frame_annotations WHERE frame_id = OLD.id;
END;
"#;

/// The wire size of a compressed message, whose payload is stored inflated.
pub(super) const MIGRATION_0034_NAME: &str = "0034_ws_frame_compressed_len";
pub(super) const MIGRATION_0034_SQL: &str = "
ALTER TABLE websocket_frames ADD COLUMN compressed_len INTEGER;
";

/// The note and highlight colour of one WebSocket message.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsFrameAnnotation {
    pub note: String,
    /// A highlight colour name (`red`, `blue`…), `""` for none.
    pub color: String,
}

const FRAME_COLUMNS: &str = "id, traffic_id, timestamp_ms, direction, opcode, payload_preview, \
     payload_blob_hash, connection_id, payload_len, edited, compressed_len";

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
    /// Payload bytes on the wire when the message was compressed (`permessage-deflate`); its
    /// payload and `payload_len` are the inflated ones.
    pub compressed_len: Option<i64>,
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
        let written = self.insert_ws_frame(frame);
        self.noted(written, super::recording::Unwritten::Lost)
    }

    fn insert_ws_frame(&self, frame: &WebSocketFrameRecord) -> Result<i64, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO websocket_frames (traffic_id, timestamp_ms, direction, opcode,
                payload_preview, payload_blob_hash, connection_id, payload_len, edited,
                compressed_len)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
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
                frame.compressed_len,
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

    /// Every connection, newest first.
    pub fn all_ws_connections(&self) -> Result<Vec<WsConnectionRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(&format!("{CONNECTION_SELECT} ORDER BY c.id DESC"))?;
        let rows = stmt.query_map([], map_connection_row)?;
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

    /// Frames stored without a connection (captured before connections were recorded), in
    /// capture order.
    pub fn list_ws_unowned_frames(
        &self,
        limit: usize,
    ) -> Result<Vec<WebSocketFrameRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(&format!(
            "SELECT {FRAME_COLUMNS} FROM websocket_frames
             WHERE connection_id IS NULL ORDER BY id ASC LIMIT ?1"
        ))?;
        let rows = stmt.query_map(params![clamp_query_limit(limit)], map_ws_row)?;
        rows.collect::<Result<_, _>>().map_err(StoreError::from)
    }

    /// How many frames are stored without a connection.
    pub fn count_ws_unowned_frames(&self) -> Result<u64, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM websocket_frames WHERE connection_id IS NULL",
            [],
            |row| row.get(0),
        )?;
        Ok(u64::try_from(n).unwrap_or(0))
    }

    /// Notes and highlights of the frames of `connection_id` (`None`: frames without one).
    pub fn ws_frame_annotations(
        &self,
        connection_id: Option<i64>,
    ) -> Result<HashMap<i64, WsFrameAnnotation>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT a.frame_id, a.note, a.color FROM ws_frame_annotations a
             JOIN websocket_frames f ON f.id = a.frame_id
             WHERE f.connection_id IS ?1",
        )?;
        let rows = stmt.query_map(params![connection_id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                WsFrameAnnotation {
                    note: row.get(1)?,
                    color: row.get(2)?,
                },
            ))
        })?;
        rows.collect::<Result<_, _>>().map_err(StoreError::from)
    }

    /// Set the note and/or colour (`None` keeps it) of frames `ids`; an annotation left empty
    /// is removed. All or nothing: an unknown frame fails the call.
    pub fn patch_ws_frame_annotations(
        &self,
        ids: &[i64],
        note: Option<&str>,
        color: Option<&str>,
        updated_at_ms: i64,
    ) -> Result<(), StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction()?;
        for &id in ids {
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM websocket_frames WHERE id = ?1",
                    params![id],
                    |row| row.get(0),
                )
                .optional()?;
            if exists.is_none() {
                return Err(StoreError::InvalidInput(format!(
                    "WebSocket message #{id} does not exist"
                )));
            }
            let (old_note, old_color) = tx
                .query_row(
                    "SELECT note, color FROM ws_frame_annotations WHERE frame_id = ?1",
                    params![id],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
                )
                .optional()?
                .unwrap_or_default();
            let note = note.map_or(old_note, |n| n.trim().to_string());
            let color = color.map_or(old_color, str::to_string);
            if note.is_empty() && color.is_empty() {
                tx.execute(
                    "DELETE FROM ws_frame_annotations WHERE frame_id = ?1",
                    params![id],
                )?;
                continue;
            }
            tx.execute(
                "INSERT INTO ws_frame_annotations (frame_id, note, color, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(frame_id) DO UPDATE SET
                   note = excluded.note, color = excluded.color,
                   updated_at_ms = excluded.updated_at_ms",
                params![id, note, color, updated_at_ms],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Delete frames `ids` with their annotations, then remove from `blobs` the payloads
    /// nothing stored references any more, as [`WorkspaceStore::delete_traffic`] does.
    pub fn delete_ws_frames(
        &self,
        ids: &[i64],
        blobs: &crate::blobs::BlobStore,
    ) -> Result<DeletedTraffic, StoreError> {
        let deleted = {
            let mut conn = self
                .conn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let tx = conn.transaction()?;
            // Before any row goes: what proofs keep must be known.
            super::proof_observations(&tx, blobs)?;
            let mut deleted = 0;
            for &id in ids {
                tx.execute(
                    "INSERT INTO blob_removal_retries (hash, due_ms)
                     SELECT payload_blob_hash, 0 FROM websocket_frames
                     WHERE id = ?1 AND payload_blob_hash IS NOT NULL
                     ON CONFLICT(hash) DO UPDATE SET due_ms = 0",
                    params![id],
                )?;
                deleted += tx.execute("DELETE FROM websocket_frames WHERE id = ?1", params![id])?;
            }
            tx.commit()?;
            deleted
        };
        Ok(DeletedTraffic {
            deleted,
            ..self.finish_blob_removals(blobs)?
        })
    }

    /// Ordered WebSocket rewrite rules as stored JSON documents; one not given on this
    /// machine reads as switched off.
    pub fn list_ws_rewrite_rules(&self) -> Result<Vec<String>, StoreError> {
        let mut rules = self.stored_ws_rewrite_rules()?;
        self.filter_json_rules(JsonRule::WebSocket, &mut rules);
        Ok(rules)
    }

    pub(super) fn stored_ws_rewrite_rules(&self) -> Result<Vec<String>, StoreError> {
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
        drop(conn);
        self.record_json_rules(JsonRule::WebSocket, rules_json)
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
        compressed_len: row.get(10)?,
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
            compressed_len: None,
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
    fn frame_notes_highlights_unowned_frames_and_delete() -> Result<(), Box<dyn std::error::Error>>
    {
        let store = WorkspaceStore::open_in_memory()?;
        let dir = std::env::temp_dir().join(format!("penta-ws-delete-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let blobs = crate::blobs::BlobStore::open(&dir)?;
        let (blob_a, blob_b) = (
            blobs.put(b"a", &crate::blobs::pin())?,
            blobs.put(b"b", &crate::blobs::pin())?,
        );
        for hash in [&blob_a, &blob_b] {
            std::fs::File::options()
                .write(true)
                .open(dir.join(&hash[..2]).join(hash))?
                .set_modified(std::time::SystemTime::UNIX_EPOCH)?;
        }
        let c = store.open_ws_connection(&NewWsConnection {
            traffic_id: None,
            url: "ws://a/".to_string(),
            tool: TrafficTool::Proxy,
            source_connection_id: None,
            opened_ms: 1,
            request_headers_json: "[]".to_string(),
        })?;
        let owned = store.record_ws_frame(&WebSocketFrameRecord {
            payload_blob_hash: Some(blob_a.clone()),
            ..frame(c, "client_to_server", 2)
        })?;
        let loose = store.record_ws_frame(&WebSocketFrameRecord {
            connection_id: None,
            payload_blob_hash: Some(blob_b.clone()),
            ..frame(c, "server_to_client", 3)
        })?;

        store.patch_ws_frame_annotations(&[owned], Some("  token here "), Some("red"), 9)?;
        store.patch_ws_frame_annotations(&[loose], None, Some("blue"), 9)?;
        let notes = store.ws_frame_annotations(Some(c))?;
        assert_eq!(
            notes.get(&owned),
            Some(&WsFrameAnnotation {
                note: "token here".to_string(),
                color: "red".to_string()
            })
        );
        assert_eq!(notes.len(), 1);
        assert_eq!(
            store
                .ws_frame_annotations(None)?
                .get(&loose)
                .map(|a| a.color.as_str()),
            Some("blue")
        );
        // Clearing both fields removes the annotation; an unknown frame fails the call.
        store.patch_ws_frame_annotations(&[loose], Some(""), Some(""), 10)?;
        assert!(store.ws_frame_annotations(None)?.is_empty());
        assert!(
            store
                .patch_ws_frame_annotations(&[loose, 999], Some("x"), None, 10)
                .is_err()
        );
        assert!(store.ws_frame_annotations(None)?.is_empty());

        assert_eq!(store.count_ws_unowned_frames()?, 1);
        let unowned = store.list_ws_unowned_frames(10)?;
        assert_eq!(
            unowned.iter().map(|f| f.id).collect::<Vec<_>>(),
            vec![loose]
        );

        let gone = store.delete_ws_frames(&[owned, loose], &blobs)?;
        assert_eq!(gone.deleted, 2);
        let mut both = vec![blob_a.clone(), blob_b.clone()];
        both.sort();
        assert_eq!(gone.orphaned, both);
        assert!(gone.blob_failures.is_empty());
        assert!(blobs.get(&blob_a).is_err() && blobs.get(&blob_b).is_err());
        let _ = std::fs::remove_dir_all(&dir);
        assert!(store.ws_frame_annotations(Some(c))?.is_empty());
        assert_eq!(store.count_ws_unowned_frames()?, 0);
        Ok(())
    }

    #[test]
    fn migration_0022_annotates_frames_recorded_before_it() -> Result<(), StoreError> {
        let mut conn = rusqlite::Connection::open_in_memory()?;
        conn.execute_batch(super::super::MIGRATION_LEDGER_SQL)?;
        for &(name, sql) in super::super::MIGRATIONS
            .iter()
            .take_while(|(name, _)| *name != MIGRATION_0022_NAME)
        {
            super::super::apply_migration(&mut conn, name, sql)?;
        }
        conn.execute(
            "INSERT INTO websocket_frames (timestamp_ms, direction, opcode, payload_preview)
             VALUES (5, 'client_to_server', 'text', 'old')",
            [],
        )?;
        let old = conn.last_insert_rowid();
        let store = WorkspaceStore::configure_and_migrate(conn, None)?;
        assert!(store.ws_frame_annotations(None)?.is_empty());
        store.patch_ws_frame_annotations(&[old], Some("before 0022"), None, 1)?;
        assert_eq!(
            store
                .ws_frame_annotations(None)?
                .get(&old)
                .map(|a| a.note.as_str()),
            Some("before 0022")
        );
        Ok(())
    }

    #[test]
    fn rewrite_rules_keep_order_on_replace() -> Result<(), StoreError> {
        let store = WorkspaceStore::open_in_memory()?;
        let [a, b, c] = ["a", "b", "c"].map(|id| format!(r#"{{"id":"{id}"}}"#));
        store.replace_ws_rewrite_rules(&[b.clone(), a.clone()])?;
        store.replace_ws_rewrite_rules(&[c.clone(), b.clone(), a.clone()])?;
        assert_eq!(store.list_ws_rewrite_rules()?, vec![c, b, a]);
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

        let store = WorkspaceStore::configure_and_migrate(conn, None)?;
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
