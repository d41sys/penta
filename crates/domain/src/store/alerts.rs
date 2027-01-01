//! Which findings wait for an alert, and what became of the alerts sent (`finding_alerts`).
//!
//! Every way of recording a finding, in any process, ends in an insert into `findings` or an
//! update of it, so triggers there are the one place that queues: a new finding, and one whose
//! severity rises. `finding_alerts_told` keeps the severity each channel was told a finding at, so
//! a channel hears of it once at each: also when it is deleted and found again.

use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::Serialize;

use super::{FindingRecord, StoreError, WorkspaceStore, clamp_query_limit, unix_ms};
use crate::text_enum::text_enum;

pub(super) const MIGRATION_NAME: &str = "0048_finding_alerts";
// The ranks are those of `notify::severity_rank`. `WHERE NOT EXISTS` and not `OR IGNORE`: an
// `OR REPLACE` of the outer insert would win over it.
pub(super) const MIGRATION_SQL: &str = r#"
CREATE TABLE finding_alerts (
    finding_id TEXT PRIMARY KEY,
    queued_at_ms INTEGER NOT NULL,
    taken_at_ms INTEGER
);
CREATE TABLE finding_alerts_told (
    finding_id TEXT NOT NULL,
    channel_id TEXT NOT NULL,
    severity_rank INTEGER NOT NULL,
    PRIMARY KEY (finding_id, channel_id)
);
CREATE INDEX idx_finding_alerts_waiting ON finding_alerts(queued_at_ms) WHERE taken_at_ms IS NULL;
CREATE TRIGGER trg_findings_queue_alert AFTER INSERT ON findings
WHEN EXISTS (SELECT 1 FROM workspace_kv WHERE key = 'alert_channels' AND value = 'on')
BEGIN
    INSERT INTO finding_alerts (finding_id, queued_at_ms)
    SELECT NEW.id, CAST(strftime('%s', 'now') AS INTEGER) * 1000
    WHERE NOT EXISTS (SELECT 1 FROM finding_alerts WHERE finding_id = NEW.id);
END;
CREATE TRIGGER trg_findings_requeue_alert AFTER UPDATE OF severity ON findings
WHEN CASE lower(trim(NEW.severity)) WHEN 'critical' THEN 4 WHEN 'high' THEN 3
        WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END
    > CASE lower(trim(OLD.severity)) WHEN 'critical' THEN 4 WHEN 'high' THEN 3
        WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END
    AND EXISTS (SELECT 1 FROM workspace_kv WHERE key = 'alert_channels' AND value = 'on')
BEGIN
    UPDATE finding_alerts SET taken_at_ms = NULL WHERE finding_id = NEW.id;
    INSERT INTO finding_alerts (finding_id, queued_at_ms)
    SELECT NEW.id, CAST(strftime('%s', 'now') AS INTEGER) * 1000
    WHERE NOT EXISTS (SELECT 1 FROM finding_alerts WHERE finding_id = NEW.id);
END;
"#;

/// The `workspace_kv` key that says whether new findings are queued; the trigger reads it. The
/// channels themselves are kept outside the workspace.
const ALERTS_KV: &str = "alert_channels";

/// How many deliveries are kept.
const DELIVERIES_KEPT: i64 = 200;

/// Longer than any send takes. One still under way after that was left by a Penta that ended.
const SENDING_AT_MOST_MS: i64 = 5 * 60 * 1000;
const LEFT_UNSENT: &str = "Penta ended while this was being sent, so it may not have arrived";

text_enum! {
    /// What became of an alert.
    AlertOutcome {
        /// Under way.
        Sending = "sending",
        Sent = "sent",
        Failed = "failed",
        /// Sent without an answer, so it may have arrived. It is not sent again.
        Unsure = "unsure",
        /// Held back because the workspace's data is kept local.
        Held = "held",
        /// Ended by Stop all.
        Stopped = "stopped",
    }
}

/// One alert that was sent, or was to be. The address is never in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AlertDeliveryRecord {
    pub id: i64,
    pub channel_id: String,
    pub channel_name: String,
    pub timestamp_ms: i64,
    pub status: AlertOutcome,
    pub http_status: Option<u16>,
    pub latency_ms: i64,
    pub error_text: String,
    pub payload_json: String,
}

impl WorkspaceStore {
    /// Whether new findings are queued for alerts.
    ///
    /// # Errors
    /// The database cannot be read.
    pub fn alerts_on(&self) -> Result<bool, StoreError> {
        Ok(self.get_kv(ALERTS_KV)?.is_some_and(|value| value == "on"))
    }

    /// Start or stop queueing new findings. What waited before a change is let go: nobody is
    /// left to tell, or it was found before anybody asked to be told.
    ///
    /// # Errors
    /// The database cannot be written.
    pub fn set_alerts_on(&self, on: bool) -> Result<(), StoreError> {
        let value = if on { "on" } else { "off" };
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now: Option<String> = tx
            .query_row(
                "SELECT value FROM workspace_kv WHERE key = ?1",
                [ALERTS_KV],
                |row| row.get(0),
            )
            .optional()?;
        if now.as_deref().unwrap_or("off") == value {
            return Ok(());
        }
        let at = unix_ms();
        tx.execute(
            "INSERT INTO workspace_kv (key, value, updated_at_ms) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value,
                 updated_at_ms = excluded.updated_at_ms",
            params![ALERTS_KV, value, at],
        )?;
        tx.execute(
            "UPDATE finding_alerts SET taken_at_ms = ?1 WHERE taken_at_ms IS NULL",
            [at],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Whether a finding waits for its alert. Cheap enough to ask every second.
    ///
    /// # Errors
    /// The database cannot be read.
    pub fn finding_alerts_waiting(&self) -> Result<bool, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM finding_alerts WHERE taken_at_ms IS NULL)",
            [],
            |row| row.get(0),
        )?)
    }

    /// The findings that wait for their alert, which from now on are nobody else's to send:
    /// another process at the same queue gets none of them. Those deleted meanwhile are left out.
    ///
    /// # Errors
    /// The database cannot be read or written.
    pub fn take_finding_alerts(&self) -> Result<Vec<FindingRecord>, StoreError> {
        let ids: Vec<String> = {
            let conn = self
                .conn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            conn.prepare(
                "UPDATE finding_alerts SET taken_at_ms = ?1 WHERE taken_at_ms IS NULL
                 RETURNING finding_id",
            )?
            .query_map([unix_ms()], |row| row.get(0))?
            .collect::<Result<_, _>>()?
        };
        let mut findings = Vec::with_capacity(ids.len());
        for id in ids {
            findings.extend(self.get_finding(&id)?);
        }
        Ok(findings)
    }

    /// Mark `channel` as told of `findings`, each with its [`crate::severity_rank`], and return
    /// for each whether it had not been told of it at that severity or a worse one.
    ///
    /// # Errors
    /// The database cannot be written; then none is marked.
    pub fn claim_finding_alerts(
        &self,
        channel: &str,
        findings: &[(&str, u8)],
    ) -> Result<Vec<bool>, StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let claimed = {
            let mut claim = tx.prepare(
                "INSERT INTO finding_alerts_told (finding_id, channel_id, severity_rank)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(finding_id, channel_id) DO UPDATE SET
                     severity_rank = excluded.severity_rank
                 WHERE excluded.severity_rank > finding_alerts_told.severity_rank",
            )?;
            findings
                .iter()
                .map(|(finding, rank)| {
                    let told = claim.execute(params![finding, channel, i64::from(*rank)])?;
                    Ok::<bool, StoreError>(told > 0)
                })
                .collect::<Result<Vec<_>, _>>()?
        };
        tx.commit()?;
        Ok(claimed)
    }

    /// Keep what became of the alert recorded as `rec.id`.
    ///
    /// # Errors
    /// The database cannot be written.
    pub fn finish_alert_delivery(&self, rec: &AlertDeliveryRecord) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "UPDATE alert_deliveries SET status = ?2, http_status = ?3, latency_ms = ?4,
                 error_text = ?5
             WHERE id = ?1",
            params![
                rec.id,
                rec.status.as_str(),
                rec.http_status.map(i64::from),
                rec.latency_ms,
                rec.error_text
            ],
        )?;
        Ok(())
    }

    /// Keep an alert, and let go of the oldest beyond the newest 200.
    ///
    /// # Errors
    /// The database cannot be written.
    pub fn record_alert_delivery(&self, rec: &AlertDeliveryRecord) -> Result<i64, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "INSERT INTO alert_deliveries (channel_id, channel_name, timestamp_ms, status,
                 http_status, latency_ms, error_text, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                rec.channel_id,
                rec.channel_name,
                rec.timestamp_ms,
                rec.status.as_str(),
                rec.http_status.map(i64::from),
                rec.latency_ms,
                rec.error_text,
                rec.payload_json
            ],
        )?;
        let id = conn.last_insert_rowid();
        conn.execute(
            "DELETE FROM alert_deliveries WHERE id <= ?1",
            [id - DELIVERIES_KEPT],
        )?;
        Ok(id)
    }

    /// The newest deliveries first. One that was never finished reads as unsure.
    ///
    /// # Errors
    /// The database cannot be read.
    pub fn list_alert_deliveries(
        &self,
        limit: usize,
    ) -> Result<Vec<AlertDeliveryRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let left_before = unix_ms() - SENDING_AT_MOST_MS;
        let rows = conn
            .prepare(
                "SELECT id, channel_id, channel_name, timestamp_ms, status, http_status,
                     latency_ms, error_text, payload_json
                 FROM alert_deliveries ORDER BY id DESC LIMIT ?1",
            )?
            .query_map([clamp_query_limit(limit)], |row| {
                let status: String = row.get(4)?;
                let http_status: Option<i64> = row.get(5)?;
                let timestamp_ms: i64 = row.get(3)?;
                let mut status = AlertOutcome::from_stored(&status);
                let mut error_text: String = row.get(7)?;
                if status == AlertOutcome::Sending && timestamp_ms < left_before {
                    status = AlertOutcome::Unsure;
                    error_text = LEFT_UNSENT.to_string();
                }
                Ok(AlertDeliveryRecord {
                    id: row.get(0)?,
                    channel_id: row.get(1)?,
                    channel_name: row.get(2)?,
                    timestamp_ms,
                    status,
                    http_status: http_status.and_then(|v| u16::try_from(v).ok()),
                    latency_ms: row.get(6)?,
                    error_text,
                    payload_json: row.get(8)?,
                })
            })?
            .collect::<Result<_, _>>()?;
        Ok(rows)
    }
}
