//! Noticing what other processes write into the database: they have an event bus of their own.

use std::sync::PoisonError;

use rusqlite::Connection;

use super::{StoreError, WorkspaceStore};

/// How far a watcher has seen the database.
#[derive(Debug, Clone, Copy)]
pub struct Seen {
    /// SQLite's count of the commits other connections made, as this connection reads it.
    version: i64,
    /// The row of the newest asset.
    asset: i64,
}

fn seen(conn: &Connection) -> Result<Seen, StoreError> {
    // The assets first: with an unchanged version read after them, every one is this store's.
    let asset = conn.query_row("SELECT COALESCE(MAX(rowid), 0) FROM assets", [], |row| {
        row.get(0)
    })?;
    let version = conn.query_row("PRAGMA data_version", [], |row| row.get(0))?;
    Ok(Seen { version, asset })
}

impl WorkspaceStore {
    /// The database as it is now, for [`Self::changed_elsewhere`] to go on from.
    pub fn seen(&self) -> Result<Seen, StoreError> {
        seen(&self.conn.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Whether another connection has committed since `last`, which moves on to now. The assets
    /// that came with it go to [`Self::watch_assets`], as this store's own do when written.
    pub fn changed_elsewhere(&self, last: &mut Seen) -> Result<bool, StoreError> {
        let now = self.seen()?;
        if now.version == last.version {
            *last = now;
            return Ok(false);
        }
        // A deleted newest row gives its number to the next one.
        let from = last.asset.min(now.asset);
        if self.new_assets.receiver_count() > 0 {
            for id in self.assets_between(from, now.asset)? {
                if let Some(asset) = self.asset(&id)? {
                    // Fails only when the last watcher has just left.
                    let _ = self.new_assets.send(asset);
                }
            }
        }
        *last = now;
        Ok(true)
    }

    fn assets_between(&self, after: i64, to: i64) -> Result<Vec<String>, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let mut rows =
            conn.prepare("SELECT id FROM assets WHERE rowid > ?1 AND rowid <= ?2 ORDER BY rowid")?;
        let ids = rows.query_map([after, to], |row| row.get(0))?;
        Ok(ids.collect::<Result<_, _>>()?)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::{AssetKind, AssetNode};

    fn asset(id: &str) -> AssetNode {
        AssetNode {
            id: id.to_string(),
            kind: AssetKind::Host,
            label: id.to_string(),
            metadata: serde_json::Value::Null,
        }
    }

    #[test]
    fn only_what_another_connection_wrote_is_a_change_and_its_new_assets_are_told() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("w.sqlite");
        let here = WorkspaceStore::open(&path).unwrap();
        let there = WorkspaceStore::open(&path).unwrap();
        there.upsert_asset(&asset("before"), 1).unwrap();
        let mut last = here.seen().unwrap();
        let mut told = here.watch_assets();

        here.upsert_asset(&asset("own"), 1).unwrap();
        assert!(!here.changed_elsewhere(&mut last).unwrap());
        assert_eq!(told.try_recv().unwrap().id, "own");
        assert!(told.try_recv().is_err());

        there.set_kv("k", "v", 1).unwrap();
        there.upsert_asset(&asset("theirs"), 1).unwrap();
        assert!(here.changed_elsewhere(&mut last).unwrap());
        assert_eq!(told.try_recv().unwrap().id, "theirs");
        assert!(
            told.try_recv().is_err(),
            "neither the old one nor the own one again"
        );
        assert!(!here.changed_elsewhere(&mut last).unwrap(), "told once");
    }
}
