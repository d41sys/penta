//! Issue triage in bulk, issue deletion, session handling rule persistence, and the recorded
//! `Set-Cookie` lookup that session rules use as a cookie jar.

use rusqlite::{TransactionBehavior, params};

use super::{StoreError, WorkspaceStore, current_epoch_ms};

pub(super) const MIGRATION_0016_NAME: &str = "0016_session_rules";
pub(super) const MIGRATION_0016_SQL: &str = r#"
CREATE TABLE session_rules (
    position INTEGER PRIMARY KEY,
    rule_json TEXT NOT NULL
);
"#;

/// Recorded exchanges scanned for `Set-Cookie` per cookie-jar lookup, newest first.
const COOKIE_JAR_SCAN_LIMIT: i64 = 500;

impl WorkspaceStore {
    /// Set the triage state of every finding in `ids` in one transaction, keeping each
    /// finding's fingerprint. Ids without a finding row are skipped. Returns how many changed.
    pub fn set_findings_triage_state(
        &self,
        ids: &[String],
        triage_state: &str,
    ) -> Result<usize, StoreError> {
        let state = triage_state.trim();
        if state.is_empty() {
            return Err(StoreError::InvalidInput(
                "triage state must not be empty".to_string(),
            ));
        }
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now_ms = current_epoch_ms();
        let mut changed = 0;
        {
            let mut upsert = tx.prepare(
                "INSERT INTO finding_triage
                    (finding_id, fingerprint, poe_level, triage_status, verification_note, updated_at_ms)
                 SELECT id, '', 'L1', ?2, '', ?3 FROM findings WHERE id = ?1
                 ON CONFLICT(finding_id) DO UPDATE SET
                    triage_status = excluded.triage_status,
                    updated_at_ms = excluded.updated_at_ms",
            )?;
            for id in ids {
                changed += upsert.execute(params![id, state, now_ms])?;
            }
        }
        tx.commit()?;
        Ok(changed)
    }

    /// Delete the findings in `ids`; their triage, evidence bindings and retests go with them.
    /// Recorded traffic is kept. Returns how many findings were deleted.
    pub fn delete_findings(&self, ids: &[String]) -> Result<usize, StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut deleted = 0;
        {
            let mut delete = tx.prepare("DELETE FROM findings WHERE id = ?1")?;
            for id in ids {
                deleted += delete.execute(params![id])?;
            }
        }
        tx.commit()?;
        Ok(deleted)
    }

    /// Session handling rules as stored JSON documents, in evaluation order.
    pub fn session_rules_json(&self) -> Result<Vec<String>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare("SELECT rule_json FROM session_rules ORDER BY position")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Replace every session handling rule with `rules`, kept in the given order.
    pub fn replace_session_rules_json(&self, rules: &[String]) -> Result<(), StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM session_rules", [])?;
        {
            let mut insert =
                tx.prepare("INSERT INTO session_rules (position, rule_json) VALUES (?1, ?2)")?;
            for (position, rule) in (0_i64..).zip(rules) {
                insert.execute(params![position, rule])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Raw `Set-Cookie` values recorded on responses from `hostname` (any port), oldest first,
    /// so that applying them in order leaves the latest value of each cookie.
    pub fn recorded_set_cookies_for_host(&self, hostname: &str) -> Result<Vec<String>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = conn.prepare(
            "SELECT response_headers_json FROM traffic_exchanges
             WHERE (host = ?1 OR host LIKE ?2 ESCAPE '\\')
               AND response_headers_json LIKE '%set-cookie%'
             ORDER BY id DESC LIMIT ?3",
        )?;
        let escaped = hostname
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        let rows = stmt.query_map(
            params![hostname, format!("{escaped}:%"), COOKIE_JAR_SCAN_LIMIT],
            |row| row.get::<_, String>(0),
        )?;
        let mut newest_first = Vec::new();
        for row in rows {
            let Ok(headers) =
                serde_json::from_str::<std::collections::BTreeMap<String, String>>(&row?)
            else {
                continue;
            };
            let mut values: Vec<String> = headers
                .into_iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
                .flat_map(|(_, v)| {
                    v.split('\n')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect::<Vec<_>>()
                })
                .collect();
            // Reversed so the final reversal restores header order within one response.
            values.reverse();
            newest_first.extend(values);
        }
        newest_first.reverse();
        Ok(newest_first)
    }
}

#[cfg(test)]
mod tests {
    use crate::{FindingRecord, TrafficRecord, WorkspaceStore};

    fn finding(id: &str) -> FindingRecord {
        FindingRecord {
            id: id.to_string(),
            title: format!("Issue {id}"),
            severity: "high".to_string(),
            vuln_class: "sqli".to_string(),
            status: "candidate".to_string(),
            asset_id: Some("app.test".to_string()),
            traffic_id: None,
            summary: String::new(),
            poc_script: None,
            created_at_ms: 1,
        }
    }

    #[test]
    fn bulk_triage_and_delete_touch_only_existing_findings()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        store.upsert_finding_dedup_with_fingerprint(&finding("a"), "fp-a")?;
        store.upsert_finding(&finding("b"))?;
        let ids = ["a".to_string(), "b".to_string(), "missing".to_string()];
        assert_eq!(store.set_findings_triage_state(&ids, "false_positive")?, 2);
        let triages = store.list_finding_triages()?;
        assert_eq!(triages.len(), 2);
        assert!(triages.iter().all(|t| t.triage_status == "false_positive"));
        let a = triages.iter().find(|t| t.finding_id == "a").ok_or("a")?;
        assert_eq!(a.fingerprint, "fp-a");

        assert_eq!(store.delete_findings(&ids[..1])?, 1);
        assert!(store.get_finding("a")?.is_none());
        assert!(store.get_finding("b")?.is_some());
        assert_eq!(store.list_finding_triages()?.len(), 1);
        Ok(())
    }

    #[test]
    fn session_rules_keep_their_order() -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let rules = vec!["{\"n\":2}".to_string(), "{\"n\":1}".to_string()];
        store.replace_session_rules_json(&rules)?;
        assert_eq!(store.session_rules_json()?, rules);
        store.replace_session_rules_json(&rules[1..])?;
        assert_eq!(store.session_rules_json()?, vec!["{\"n\":1}".to_string()]);
        Ok(())
    }

    #[test]
    fn recorded_set_cookies_are_scoped_to_the_host_and_ordered_oldest_first()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let record = |host: &str, cookies: &str| TrafficRecord {
            host: host.to_string(),
            method: "GET".to_string(),
            path: "/".to_string(),
            status_code: 200,
            request_headers_json: "{}".to_string(),
            response_headers_json: serde_json::json!({ "set-cookie": cookies }).to_string(),
            ..TrafficRecord::default()
        };
        store.record_traffic(&record("app.test:443", "sid=old; Path=/\nlang=en"))?;
        store.record_traffic(&record("other.test", "sid=foreign"))?;
        store.record_traffic(&record("app.test", "sid=new"))?;
        assert_eq!(
            store.recorded_set_cookies_for_host("app.test")?,
            vec!["sid=old; Path=/", "lang=en", "sid=new"]
        );
        Ok(())
    }
}
