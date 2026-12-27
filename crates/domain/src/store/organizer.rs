//! Organizer: stashed request/response evidence grouped into named collections.
//!
//! Items keep their own copy of the message (blob hashes plus metadata), so purging or
//! deleting traffic history never removes them.

use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use super::{StoreError, WorkspaceStore, clamp_query_limit, current_epoch_ms};

pub(super) const MIGRATION_0015_NAME: &str = "0015_organizer";
pub(super) const MIGRATION_0015_SQL: &str = r#"
CREATE TABLE organizer_collections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    created_ms INTEGER NOT NULL
);

INSERT INTO organizer_collections (id, name, created_ms) VALUES (1, 'Default', 0);

CREATE TABLE organizer_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    collection_id INTEGER NOT NULL REFERENCES organizer_collections(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'new'
        CHECK (status IN ('new', 'in_progress', 'postponed', 'done', 'ignored')),
    notes TEXT NOT NULL DEFAULT '',
    tool TEXT NOT NULL,
    method TEXT NOT NULL,
    url TEXT NOT NULL,
    status_code INTEGER,
    response_len INTEGER,
    request_blob_hash TEXT NOT NULL,
    response_blob_hash TEXT,
    source_traffic_id INTEGER,
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL
);
CREATE INDEX idx_organizer_items_collection ON organizer_items(collection_id, id);
"#;

/// An item's highlight colour ("" for none), as History's annotations name colours.
pub(super) const MIGRATION_0024_NAME: &str = "0024_organizer_highlight";
pub(super) const MIGRATION_0024_SQL: &str =
    "ALTER TABLE organizer_items ADD COLUMN highlight TEXT NOT NULL DEFAULT '';";

/// Longest highlight colour name stored.
const MAX_HIGHLIGHT_CHARS: usize = 32;

/// Collection every workspace starts with; it cannot be deleted and receives the items of
/// deleted collections.
pub const ORGANIZER_DEFAULT_COLLECTION_ID: i64 = 1;

const ITEM_COLUMNS: &str = "id, collection_id, status, notes, tool, method, url, status_code, \
     response_len, request_blob_hash, response_blob_hash, source_traffic_id, created_ms, updated_ms, \
     highlight";

/// Review state of an Organizer item.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrganizerStatus {
    #[default]
    New,
    InProgress,
    Postponed,
    Done,
    Ignored,
}

impl OrganizerStatus {
    const fn as_db_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::InProgress => "in_progress",
            Self::Postponed => "postponed",
            Self::Done => "done",
            Self::Ignored => "ignored",
        }
    }
}

impl rusqlite::types::FromSql for OrganizerStatus {
    fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        match value.as_str()? {
            "new" => Ok(Self::New),
            "in_progress" => Ok(Self::InProgress),
            "postponed" => Ok(Self::Postponed),
            "done" => Ok(Self::Done),
            "ignored" => Ok(Self::Ignored),
            other => Err(rusqlite::types::FromSqlError::Other(
                format!("unknown organizer status '{other}'").into(),
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizerCollection {
    pub id: i64,
    pub name: String,
    pub created_ms: i64,
    pub item_count: i64,
}

/// A message to stash; the caller has already written the bytes to the blob store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewOrganizerItem {
    pub collection_id: i64,
    pub tool: String,
    pub method: String,
    pub url: String,
    pub status_code: Option<u16>,
    pub response_len: Option<i64>,
    pub request_blob_hash: String,
    pub response_blob_hash: Option<String>,
    pub source_traffic_id: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizerItem {
    pub id: i64,
    pub collection_id: i64,
    pub status: OrganizerStatus,
    pub notes: String,
    pub tool: String,
    pub method: String,
    pub url: String,
    pub status_code: Option<u16>,
    pub response_len: Option<i64>,
    pub request_blob_hash: String,
    pub response_blob_hash: Option<String>,
    /// Traffic exchange the item was stashed from; it may no longer exist.
    pub source_traffic_id: Option<i64>,
    pub created_ms: i64,
    pub updated_ms: i64,
    /// Highlight colour name ("" for none).
    #[serde(default)]
    pub highlight: String,
}

/// Item filter; empty lists and empty text match everything.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OrganizerFilter {
    pub collection_id: Option<i64>,
    pub statuses: Vec<OrganizerStatus>,
    pub tools: Vec<String>,
    /// Case-insensitive substring of the method, URL or notes.
    pub text: String,
}

fn map_item(row: &rusqlite::Row<'_>) -> rusqlite::Result<OrganizerItem> {
    let status_code: Option<i64> = row.get(7)?;
    Ok(OrganizerItem {
        id: row.get(0)?,
        collection_id: row.get(1)?,
        status: row.get(2)?,
        notes: row.get(3)?,
        tool: row.get(4)?,
        method: row.get(5)?,
        url: row.get(6)?,
        status_code: status_code.and_then(|c| u16::try_from(c).ok()),
        response_len: row.get(8)?,
        request_blob_hash: row.get(9)?,
        response_blob_hash: row.get(10)?,
        source_traffic_id: row.get(11)?,
        created_ms: row.get(12)?,
        updated_ms: row.get(13)?,
        highlight: row.get(14)?,
    })
}

fn collection_name(name: &str) -> Result<&str, StoreError> {
    let name = name.trim();
    if name.is_empty() {
        return Err(StoreError::InvalidInput(
            "collection name must not be empty".into(),
        ));
    }
    Ok(name)
}

fn ids_json(ids: &[i64]) -> Result<String, StoreError> {
    Ok(serde_json::to_string(ids)?)
}

impl WorkspaceStore {
    fn organizer_conn(&self) -> std::sync::MutexGuard<'_, rusqlite::Connection> {
        self.conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn organizer_collections(&self) -> Result<Vec<OrganizerCollection>, StoreError> {
        let conn = self.organizer_conn();
        let mut stmt = conn.prepare(
            "SELECT c.id, c.name, c.created_ms,
                    (SELECT COUNT(*) FROM organizer_items i WHERE i.collection_id = c.id)
             FROM organizer_collections c ORDER BY c.id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(OrganizerCollection {
                id: row.get(0)?,
                name: row.get(1)?,
                created_ms: row.get(2)?,
                item_count: row.get(3)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn create_organizer_collection(
        &self,
        name: &str,
    ) -> Result<OrganizerCollection, StoreError> {
        let name = collection_name(name)?;
        let conn = self.organizer_conn();
        let created_ms = current_epoch_ms();
        conn.execute(
            "INSERT INTO organizer_collections (name, created_ms) VALUES (?1, ?2)",
            params![name, created_ms],
        )?;
        Ok(OrganizerCollection {
            id: conn.last_insert_rowid(),
            name: name.to_string(),
            created_ms,
            item_count: 0,
        })
    }

    /// Returns `false` when the collection does not exist.
    pub fn rename_organizer_collection(&self, id: i64, name: &str) -> Result<bool, StoreError> {
        let name = collection_name(name)?;
        let conn = self.organizer_conn();
        Ok(conn.execute(
            "UPDATE organizer_collections SET name = ?2 WHERE id = ?1",
            params![id, name],
        )? > 0)
    }

    /// Delete a collection and move its items to the default collection; returns how many
    /// items moved.
    pub fn delete_organizer_collection(&self, id: i64) -> Result<usize, StoreError> {
        if id == ORGANIZER_DEFAULT_COLLECTION_ID {
            return Err(StoreError::InvalidInput(
                "the default collection cannot be deleted".into(),
            ));
        }
        let mut conn = self.organizer_conn();
        let tx = conn.transaction()?;
        let moved = tx.execute(
            "UPDATE organizer_items SET collection_id = ?2, updated_ms = ?3 WHERE collection_id = ?1",
            params![id, ORGANIZER_DEFAULT_COLLECTION_ID, current_epoch_ms()],
        )?;
        tx.execute(
            "DELETE FROM organizer_collections WHERE id = ?1",
            params![id],
        )?;
        tx.commit()?;
        Ok(moved)
    }

    pub fn stash_organizer_item(
        &self,
        item: &NewOrganizerItem,
    ) -> Result<OrganizerItem, StoreError> {
        let conn = self.organizer_conn();
        let now = current_epoch_ms();
        conn.execute(
            "INSERT INTO organizer_items (collection_id, tool, method, url, status_code,
                 response_len, request_blob_hash, response_blob_hash, source_traffic_id,
                 created_ms, updated_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
            params![
                item.collection_id,
                item.tool,
                item.method,
                item.url,
                item.status_code,
                item.response_len,
                item.request_blob_hash,
                item.response_blob_hash,
                item.source_traffic_id,
                now,
            ],
        )?;
        let id = conn.last_insert_rowid();
        Ok(conn.query_row(
            &format!("SELECT {ITEM_COLUMNS} FROM organizer_items WHERE id = ?1"),
            params![id],
            map_item,
        )?)
    }

    pub fn organizer_item(&self, id: i64) -> Result<Option<OrganizerItem>, StoreError> {
        let conn = self.organizer_conn();
        Ok(conn
            .query_row(
                &format!("SELECT {ITEM_COLUMNS} FROM organizer_items WHERE id = ?1"),
                params![id],
                map_item,
            )
            .optional()?)
    }

    /// Newest first.
    pub fn list_organizer_items(
        &self,
        filter: &OrganizerFilter,
        limit: usize,
    ) -> Result<Vec<OrganizerItem>, StoreError> {
        let statuses: Vec<&str> = filter.statuses.iter().map(|s| s.as_db_str()).collect();
        let statuses = serde_json::to_string(&statuses)?;
        let tools = serde_json::to_string(&filter.tools)?;
        let conn = self.organizer_conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {ITEM_COLUMNS} FROM organizer_items
             WHERE (?1 IS NULL OR collection_id = ?1)
               AND (json_array_length(?2) = 0 OR status IN (SELECT value FROM json_each(?2)))
               AND (json_array_length(?3) = 0 OR tool IN (SELECT value FROM json_each(?3)))
               AND (?4 = '' OR instr(lower(method || ' ' || url || ' ' || notes), lower(?4)) > 0)
             ORDER BY id DESC LIMIT ?5"
        ))?;
        let rows = stmt.query_map(
            params![
                filter.collection_id,
                statuses,
                tools,
                filter.text.trim(),
                clamp_query_limit(limit)
            ],
            map_item,
        )?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Change status and/or notes; `None` when the item does not exist.
    pub fn update_organizer_item(
        &self,
        id: i64,
        status: Option<OrganizerStatus>,
        notes: Option<&str>,
    ) -> Result<Option<OrganizerItem>, StoreError> {
        {
            let conn = self.organizer_conn();
            conn.execute(
                "UPDATE organizer_items
                 SET status = COALESCE(?2, status), notes = COALESCE(?3, notes), updated_ms = ?4
                 WHERE id = ?1",
                params![
                    id,
                    status.map(OrganizerStatus::as_db_str),
                    notes,
                    current_epoch_ms()
                ],
            )?;
        }
        self.organizer_item(id)
    }

    /// Set the highlight colour of items `ids` ("" clears it); how many changed.
    pub fn set_organizer_highlight(&self, ids: &[i64], color: &str) -> Result<usize, StoreError> {
        let color = color.trim();
        if color.chars().count() > MAX_HIGHLIGHT_CHARS
            || !color.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(StoreError::InvalidInput(
                "highlight colour must be a short colour name".into(),
            ));
        }
        let conn = self.organizer_conn();
        Ok(conn.execute(
            "UPDATE organizer_items SET highlight = ?2, updated_ms = ?3
             WHERE id IN (SELECT value FROM json_each(?1))",
            params![ids_json(ids)?, color, current_epoch_ms()],
        )?)
    }

    pub fn move_organizer_items(
        &self,
        ids: &[i64],
        collection_id: i64,
    ) -> Result<usize, StoreError> {
        let conn = self.organizer_conn();
        Ok(conn.execute(
            "UPDATE organizer_items SET collection_id = ?2, updated_ms = ?3
             WHERE id IN (SELECT value FROM json_each(?1))",
            params![ids_json(ids)?, collection_id, current_epoch_ms()],
        )?)
    }

    pub fn delete_organizer_items(&self, ids: &[i64]) -> Result<usize, StoreError> {
        let conn = self.organizer_conn();
        Ok(conn.execute(
            "DELETE FROM organizer_items WHERE id IN (SELECT value FROM json_each(?1))",
            params![ids_json(ids)?],
        )?)
    }

    /// Delete every item in a collection, keeping the collection.
    pub fn clear_organizer_collection(&self, collection_id: i64) -> Result<usize, StoreError> {
        let conn = self.organizer_conn();
        Ok(conn.execute(
            "DELETE FROM organizer_items WHERE collection_id = ?1",
            params![collection_id],
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{TrafficRecord, TrafficScheme, TrafficTool};

    fn stash(
        store: &WorkspaceStore,
        collection_id: i64,
        tool: &str,
        url: &str,
    ) -> Result<OrganizerItem, StoreError> {
        store.stash_organizer_item(&NewOrganizerItem {
            collection_id,
            tool: tool.into(),
            method: "GET".into(),
            url: url.into(),
            status_code: Some(200),
            response_len: Some(42),
            request_blob_hash: format!("req-{url}"),
            response_blob_hash: Some(format!("resp-{url}")),
            source_traffic_id: None,
        })
    }

    fn found<T>(value: Option<T>) -> Result<T, StoreError> {
        value.ok_or_else(|| StoreError::InvalidInput("organizer item missing".into()))
    }

    #[test]
    fn highlight_is_stored_per_item_and_cleared_with_empty() -> Result<(), StoreError> {
        let store = WorkspaceStore::open_in_memory()?;
        let a = stash(
            &store,
            ORGANIZER_DEFAULT_COLLECTION_ID,
            "proxy",
            "https://a.test/",
        )?;
        let b = stash(
            &store,
            ORGANIZER_DEFAULT_COLLECTION_ID,
            "proxy",
            "https://b.test/",
        )?;
        assert_eq!(a.highlight, "");
        assert_eq!(store.set_organizer_highlight(&[a.id], "red")?, 1);
        assert_eq!(found(store.organizer_item(a.id)?)?.highlight, "red");
        assert_eq!(found(store.organizer_item(b.id)?)?.highlight, "");
        store.set_organizer_highlight(&[a.id], "")?;
        assert_eq!(found(store.organizer_item(a.id)?)?.highlight, "");
        assert!(
            store
                .set_organizer_highlight(&[a.id], "red'; DROP TABLE x;--")
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn stashed_item_survives_purging_its_source_traffic() -> Result<(), Box<dyn std::error::Error>>
    {
        let store = WorkspaceStore::open_in_memory()?;
        let blob_dir =
            std::env::temp_dir().join(format!("penta-organizer-purge-{}", std::process::id()));
        let blobs = crate::blobs::BlobStore::open(&blob_dir)?;
        let traffic_id = store.record_traffic(&TrafficRecord {
            request_body_missing: false,
            id: 0,
            timestamp_ms: 1,
            method: "POST".into(),
            host: "shop.test".into(),
            path: "/login".into(),
            status_code: 302,
            request_blob_hash: Some("req-hash".into()),
            response_blob_hash: Some("resp-hash".into()),
            request_headers_json: "{}".into(),
            response_headers_json: "{}".into(),
            scheme: TrafficScheme::Https,
            tool: TrafficTool::Proxy,
            http_version: String::new(),
            state: crate::TrafficState::Complete,
            state_reason: String::new(),
        })?;
        let item = store.stash_organizer_item(&NewOrganizerItem {
            collection_id: ORGANIZER_DEFAULT_COLLECTION_ID,
            tool: "proxy".into(),
            method: "POST".into(),
            url: "https://shop.test/login".into(),
            status_code: Some(302),
            response_len: Some(120),
            request_blob_hash: "req-hash".into(),
            response_blob_hash: Some("resp-hash".into()),
            source_traffic_id: Some(traffic_id),
        })?;

        store.purge_all_traffic(&blobs)?;
        assert!(store.get_traffic_by_id(traffic_id)?.is_none());

        let kept = found(store.organizer_item(item.id)?)?;
        assert_eq!(kept, item);
        let referenced = store.referenced_blob_hashes(&blobs)?;
        assert!(referenced.contains("req-hash") && referenced.contains("resp-hash"));
        let _ = std::fs::remove_dir_all(&blob_dir);
        Ok(())
    }

    #[test]
    fn items_move_between_collections_and_deleted_collections_fall_back_to_default()
    -> Result<(), StoreError> {
        let store = WorkspaceStore::open_in_memory()?;
        let triage = store.create_organizer_collection("  Triage ")?;
        assert_eq!(triage.name, "Triage");
        let a = stash(
            &store,
            ORGANIZER_DEFAULT_COLLECTION_ID,
            "proxy",
            "https://a.test/",
        )?;
        let b = stash(
            &store,
            ORGANIZER_DEFAULT_COLLECTION_ID,
            "proxy",
            "https://b.test/",
        )?;

        assert_eq!(store.move_organizer_items(&[a.id, b.id], triage.id)?, 2);
        let counts: Vec<(String, i64)> = store
            .organizer_collections()?
            .into_iter()
            .map(|c| (c.name, c.item_count))
            .collect();
        assert_eq!(counts, [("Default".into(), 0), ("Triage".into(), 2)]);

        assert!(store.rename_organizer_collection(triage.id, "Auth")?);
        assert_eq!(store.delete_organizer_collection(triage.id)?, 2);
        let collections = store.organizer_collections()?;
        assert_eq!(collections.len(), 1);
        assert_eq!(collections[0].item_count, 2);
        assert!(
            store
                .delete_organizer_collection(ORGANIZER_DEFAULT_COLLECTION_ID)
                .is_err()
        );
        assert!(store.create_organizer_collection(" ").is_err());
        Ok(())
    }

    #[test]
    fn status_and_notes_update_independently() -> Result<(), StoreError> {
        let store = WorkspaceStore::open_in_memory()?;
        let item = stash(
            &store,
            ORGANIZER_DEFAULT_COLLECTION_ID,
            "repeater",
            "https://a.test/",
        )?;
        assert_eq!(item.status, OrganizerStatus::New);
        let updated = found(store.update_organizer_item(
            item.id,
            Some(OrganizerStatus::InProgress),
            None,
        )?)?;
        assert_eq!(updated.status, OrganizerStatus::InProgress);
        assert_eq!(updated.notes, "");
        let updated =
            found(store.update_organizer_item(item.id, None, Some("IDOR on user id"))?)?;
        assert_eq!(updated.status, OrganizerStatus::InProgress);
        assert_eq!(updated.notes, "IDOR on user id");
        assert!(
            store
                .update_organizer_item(9_999, None, Some("x"))?
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn filter_by_collection_status_tool_and_text() -> Result<(), StoreError> {
        let store = WorkspaceStore::open_in_memory()?;
        let other = store.create_organizer_collection("Other")?;
        let login = stash(
            &store,
            ORGANIZER_DEFAULT_COLLECTION_ID,
            "proxy",
            "https://a.test/login",
        )?;
        let cart = stash(
            &store,
            ORGANIZER_DEFAULT_COLLECTION_ID,
            "repeater",
            "https://a.test/cart",
        )?;
        let elsewhere = stash(&store, other.id, "proxy", "https://b.test/login")?;
        store.update_organizer_item(
            cart.id,
            Some(OrganizerStatus::Done),
            Some("Price TAMPERING"),
        )?;

        let ids = |filter: OrganizerFilter| -> Result<Vec<i64>, StoreError> {
            Ok(store
                .list_organizer_items(&filter, 100)?
                .into_iter()
                .map(|i| i.id)
                .collect())
        };
        assert_eq!(
            ids(OrganizerFilter::default())?,
            [elsewhere.id, cart.id, login.id]
        );
        let default_only = Some(ORGANIZER_DEFAULT_COLLECTION_ID);
        assert_eq!(
            ids(OrganizerFilter {
                collection_id: default_only,
                ..OrganizerFilter::default()
            })?,
            [cart.id, login.id]
        );
        assert_eq!(
            ids(OrganizerFilter {
                statuses: vec![OrganizerStatus::New],
                tools: vec!["proxy".into()],
                ..OrganizerFilter::default()
            })?,
            [elsewhere.id, login.id]
        );
        assert_eq!(
            ids(OrganizerFilter {
                text: "tampering".into(),
                ..OrganizerFilter::default()
            })?,
            [cart.id]
        );
        assert_eq!(
            ids(OrganizerFilter {
                collection_id: default_only,
                text: "LOGIN".into(),
                ..OrganizerFilter::default()
            })?,
            [login.id]
        );

        assert_eq!(store.delete_organizer_items(&[login.id])?, 1);
        assert_eq!(
            store.clear_organizer_collection(ORGANIZER_DEFAULT_COLLECTION_ID)?,
            1
        );
        assert_eq!(ids(OrganizerFilter::default())?, [elsewhere.id]);
        Ok(())
    }
}
