//! Links: that two things belong together, why, who says so and whether it holds. Joining two
//! endpoints is a link, never a merge, and a link a person rejected stays rejected.

use std::collections::HashMap;

use rusqlite::{Connection, TransactionBehavior, params};

use super::subjects::join_next;
use super::{StoreError, WorkspaceStore, unix_ms};
use crate::endpoint::SubjectId;

/// The number of a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinkId(pub i64);

impl WorkspaceStore {
    /// A person's word on a route an endpoint was joined to: it holds, or it does not. A link
    /// that is confirmed takes the place of one a rule made to another route and nobody judged.
    ///
    /// # Errors
    /// [`StoreError::Ledger`] when there is no such link, or it is to be confirmed while a
    /// person's own or confirmed link joins its endpoint to another route.
    pub fn judge_link(&self, id: LinkId, holds: bool) -> Result<(), StoreError> {
        let state = if holds { "confirmed" } else { "rejected" };
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if holds {
            give_way(&tx, id.0)?;
        }
        let changed = tx.execute(
            "UPDATE links SET state = ?2, judged_at_ms = ?3
                 WHERE id = ?1 AND relation = 'same_as'",
            params![id.0, state, unix_ms()],
        )?;
        if changed == 0 {
            return Err(StoreError::Ledger(format!("there is no link {}", id.0)));
        }
        if !holds {
            join_next(&tx, id.0)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// For each subject a live `same_as` link joins to a route, that route and the link. One hop: what the
    /// route itself is linked to is not followed.
    pub(super) fn route_links(
        &self,
    ) -> Result<HashMap<SubjectId, (SubjectId, LinkId)>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT from_id, to_id, id FROM links WHERE relation = 'same_as' AND state <> 'rejected'
                 AND from_kind = 'subject' AND to_kind = 'subject'",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                SubjectId::from_stored(row.get(0)?),
                (SubjectId::from_stored(row.get(1)?), LinkId(row.get(2)?)),
            ))
        })?;
        rows.collect::<Result<_, _>>().map_err(StoreError::from)
    }
}

/// Make room for the link `id` to be confirmed.
fn give_way(conn: &Connection, id: i64) -> Result<(), StoreError> {
    let others = "relation = 'same_as' AND state <> 'rejected' AND id <> ?1
         AND (from_kind, from_id) = (SELECT from_kind, from_id FROM links
             WHERE id = ?1 AND relation = 'same_as')";
    conn.execute(
        &format!("DELETE FROM links WHERE {others} AND made_by = 'rule' AND judged_at_ms IS NULL"),
        [id],
    )?;
    let held: bool = conn.query_row(
        &format!("SELECT EXISTS (SELECT 1 FROM links WHERE {others})"),
        [id],
        |row| row.get(0),
    )?;
    if held {
        return Err(StoreError::Ledger(format!(
            "link {id} cannot be confirmed: its path is joined to another route by a link that \
             was confirmed or made by a person. Reject that one first."
        )));
    }
    Ok(())
}
