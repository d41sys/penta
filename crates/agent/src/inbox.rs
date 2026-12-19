//! The approval inbox: durable requests for the tool calls a job parked behind an operator
//! decision. Only the gated call waits; the loop goes on with the rest.
//!
//! A decision is single-shot and refused after the request expires. Expiry is a rejection:
//! there is no "allow on timeout".

use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use domain::{
    Actor, ApprovalError, ApprovalRow, ApprovalState, EventBus, EventKind, StoreError,
    WorkspaceStore,
};
use serde_json::{Value, json};
use tokio::sync::Notify;

use crate::acp::redact_acp_payload;
use crate::autonomous::{ToolCall, now_ms};
use crate::ledger::{Effect, args_hash};

/// Longest summary an operator is shown. A call that needs more cannot be approved.
pub const MAX_SUMMARY_CHARS: usize = 8_000;
/// Default time an unanswered request waits before it expires.
pub const DEFAULT_APPROVAL_TTL: Duration = Duration::from_secs(30 * 60);

/// How an operator answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Approve,
    Reject { message: Option<String> },
}

/// How a parked call was settled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedOutcome {
    Approved,
    Rejected { message: Option<String> },
    Expired,
    Cancelled { reason: String },
}

/// A parked call whose request was settled and whose outcome the model has not seen yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub approval_id: String,
    pub call: ToolCall,
    pub outcome: ResolvedOutcome,
}

/// Given to the autonomous loop of one job.
pub trait ApprovalFeed: Send + Sync {
    /// Settled requests not yet delivered to the model, oldest decision first.
    fn drain(&self) -> Vec<Resolved>;
    /// Resolves when [`drain`](Self::drain) would return something.
    fn ready(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
    /// Requests still waiting for an answer.
    fn pending(&self) -> usize;
    /// The model has seen the outcome of `approval_id`.
    fn delivered(&self, approval_id: &str);
}

/// What `request` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requested {
    pub row: ApprovalRow,
    /// This call made a new row.
    pub created: bool,
    /// The row belongs to an earlier, identical, still pending call; no row was made.
    pub duplicate: bool,
}

#[derive(Debug)]
pub struct ApprovalInbox {
    store: WorkspaceStore,
    bus: EventBus,
    wake: Notify,
}

impl ApprovalInbox {
    #[must_use]
    pub fn new(store: WorkspaceStore, bus: EventBus) -> Arc<Self> {
        Arc::new(Self {
            store,
            bus,
            wake: Notify::new(),
        })
    }

    /// Park `call` of `job_id` behind an operator decision. `ttl` of `None` never expires.
    pub fn request(
        &self,
        job_id: &str,
        call: &ToolCall,
        reason: &str,
        origin: &str,
        effect: Effect,
        ttl: Option<Duration>,
    ) -> Result<Requested, StoreError> {
        let hash = args_hash(&call.arguments);
        if let Some(existing) = self
            .store
            .list_approvals(None, Some(job_id), 1_000)?
            .into_iter()
            .find(|r| r.call_id == call.id)
        {
            return Ok(Requested {
                row: existing,
                created: false,
                duplicate: false,
            });
        }
        if let Some(pending) = self
            .store
            .pending_approval_for_args(job_id, &call.name, &hash)?
        {
            return Ok(Requested {
                row: pending,
                created: false,
                duplicate: true,
            });
        }
        let now = now_ms();
        let (summary, truncated) = summarize_call(call);
        let row = ApprovalRow {
            id: hex::encode(rand::random::<[u8; 16]>()),
            job_id: job_id.to_string(),
            call_id: call.id.clone(),
            tool: call.name.clone(),
            args_hash: hash,
            args_json: serde_json::to_string(&call.arguments).unwrap_or_default(),
            summary,
            reason: reason.to_string(),
            origin: origin.to_string(),
            effect: effect.as_str().to_string(),
            truncated,
            state: ApprovalState::Pending,
            created_ms: now,
            expires_ms: ttl.map(|t| now.saturating_add(i64::try_from(t.as_millis()).unwrap_or(0))),
            decided_ms: None,
            decided_by: None,
            message: None,
            delivered: false,
            notified_ms: None,
        };
        let (row, created) = self.store.insert_approval(&row)?;
        if created {
            self.publish(EventKind::ApprovalRequested, &row);
        }
        Ok(Requested {
            row,
            created,
            duplicate: false,
        })
    }

    /// Answer a request. Fails when it is not pending, has expired, or shows a cut-off call.
    pub fn resolve(
        &self,
        id: &str,
        decision: &Decision,
        by: &str,
        now_ms: i64,
    ) -> Result<ApprovalRow, ApprovalError> {
        let (state, message) = match decision {
            Decision::Approve => (ApprovalState::Approved, None),
            Decision::Reject { message } => (ApprovalState::Rejected, message.as_deref()),
        };
        let row = self.store.decide_approval(id, state, by, message, now_ms)?;
        self.publish(EventKind::ApprovalResolved, &row);
        self.wake.notify_waiters();
        Ok(row)
    }

    /// Expire every request past its time. Run every few seconds.
    pub fn sweep_expired(&self, now_ms: i64) -> Result<Vec<ApprovalRow>, StoreError> {
        let rows = self.store.expire_approvals(now_ms)?;
        for row in &rows {
            self.publish(EventKind::ApprovalResolved, row);
        }
        if !rows.is_empty() {
            self.wake.notify_waiters();
        }
        Ok(rows)
    }

    /// Cancel the pending requests of a job that ended or was cancelled.
    pub fn cancel_job(&self, job_id: &str, reason: &str) -> Result<usize, StoreError> {
        let rows = self.store.cancel_job_approvals(job_id, reason, now_ms())?;
        for row in &rows {
            self.publish(EventKind::ApprovalResolved, row);
        }
        self.wake.notify_waiters();
        Ok(rows.len())
    }

    pub fn list(
        &self,
        state: Option<ApprovalState>,
        job_id: Option<&str>,
    ) -> Result<Vec<ApprovalRow>, StoreError> {
        self.store.list_approvals(state, job_id, 500)
    }

    /// Delete decided, delivered requests older than `retention`.
    pub fn prune(&self, retention: Duration) -> Result<usize, StoreError> {
        let cutoff = now_ms().saturating_sub(i64::try_from(retention.as_millis()).unwrap_or(0));
        self.store.prune_decided_approvals(cutoff)
    }

    /// The feed one job's loop reads.
    #[must_use]
    pub fn feed(self: &Arc<Self>, job_id: &str) -> Arc<dyn ApprovalFeed> {
        Arc::new(JobFeed {
            inbox: Arc::clone(self),
            job_id: job_id.to_string(),
        })
    }

    fn publish(&self, kind: EventKind, row: &ApprovalRow) {
        self.bus.publish_with_payload(
            Actor::Agent,
            kind,
            format!("{} {}: {}", row.tool, row.state.as_str(), row.summary),
            json!({
                "approval_id": row.id,
                "job_id": row.job_id,
                "call_id": row.call_id,
                "tool": row.tool,
                "state": row.state.as_str(),
                "effect": row.effect,
            }),
        );
    }
}

struct JobFeed {
    inbox: Arc<ApprovalInbox>,
    job_id: String,
}

impl JobFeed {
    fn undelivered(&self) -> Vec<ApprovalRow> {
        self.inbox
            .store
            .undelivered_approvals(&self.job_id)
            .unwrap_or_default()
    }
}

impl ApprovalFeed for JobFeed {
    fn drain(&self) -> Vec<Resolved> {
        self.undelivered()
            .into_iter()
            .filter_map(|row| {
                let arguments: Value = serde_json::from_str(&row.args_json).ok()?;
                let outcome = match row.state {
                    ApprovalState::Approved => ResolvedOutcome::Approved,
                    ApprovalState::Rejected => ResolvedOutcome::Rejected {
                        message: row.message.clone(),
                    },
                    ApprovalState::Expired => ResolvedOutcome::Expired,
                    ApprovalState::Cancelled => ResolvedOutcome::Cancelled {
                        reason: row.message.clone().unwrap_or_default(),
                    },
                    ApprovalState::Pending => return None,
                };
                Some(Resolved {
                    approval_id: row.id,
                    call: ToolCall {
                        id: row.call_id,
                        name: row.tool,
                        arguments,
                    },
                    outcome,
                })
            })
            .collect()
    }

    fn ready(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            loop {
                let notified = self.inbox.wake.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if !self.undelivered().is_empty() {
                    return;
                }
                notified.await;
            }
        })
    }

    fn pending(&self) -> usize {
        self.inbox
            .store
            .count_pending_approvals(&self.job_id)
            .unwrap_or(0)
    }

    fn delivered(&self, approval_id: &str) {
        let _ = self.inbox.store.mark_approval_delivered(approval_id);
    }
}

/// Escape characters that hide what a text says: controls, zero-width marks and bidi overrides.
#[must_use]
pub fn escape_invisible(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let hidden = matches!(
            c,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        ) || (c.is_control() && c != '\n' && c != '\t');
        if hidden {
            out.push_str(&format!("\\u{{{:04X}}}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

/// What the operator reads for `call`: its own arguments with credential fields redacted and
/// invisible characters escaped. `true` when the text had to be cut.
#[must_use]
pub fn summarize_call(call: &ToolCall) -> (String, bool) {
    let args = redact_acp_payload(&call.arguments);
    let text = if call.name == "http_request" {
        let mut text = format!(
            "{} {}",
            args["method"].as_str().unwrap_or("GET"),
            args["url"].as_str().unwrap_or_default()
        );
        if let Some(headers) = args.get("headers") {
            text.push_str(&format!("\nheaders: {headers}"));
        }
        if let Some(body) = args["body"].as_str().filter(|b| !b.is_empty()) {
            text.push_str("\n\n");
            text.push_str(body);
        }
        text
    } else {
        format!(
            "{}\n{}",
            call.name,
            serde_json::to_string_pretty(&args).unwrap_or_default()
        )
    };
    let escaped = escape_invisible(&text);
    if escaped.chars().count() > MAX_SUMMARY_CHARS {
        let cut: String = escaped.chars().take(MAX_SUMMARY_CHARS).collect();
        (format!("{cut}\n[cut off]"), true)
    } else {
        (escaped, false)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn call(id: &str, url: &str) -> ToolCall {
        ToolCall {
            id: id.into(),
            name: "http_request".into(),
            arguments: json!({ "method": "POST", "url": url, "body": "x=1" }),
        }
    }

    fn inbox() -> (Arc<ApprovalInbox>, WorkspaceStore) {
        let store = WorkspaceStore::open_in_memory().unwrap();
        (ApprovalInbox::new(store.clone(), EventBus::new()), store)
    }

    #[test]
    fn bidi_and_zero_width_characters_are_escaped_in_the_summary() {
        let c = call("1", "http://lab/\u{202E}admin\u{200B}");
        let (summary, truncated) = summarize_call(&c);
        assert!(!truncated);
        assert!(summary.contains("\\u{202E}") && summary.contains("\\u{200B}"));
        assert!(!summary.contains('\u{202E}'));
    }

    #[test]
    fn a_body_too_long_to_show_marks_the_request_truncated_and_unapprovable() {
        let (inbox, _) = inbox();
        let mut c = call("1", "http://lab/x");
        c.arguments["body"] = json!("a".repeat(MAX_SUMMARY_CHARS + 10));
        let req = inbox
            .request("j", &c, "asks", "mode", Effect::Mutating, None)
            .unwrap();
        assert!(req.row.truncated);
        assert!(
            inbox
                .resolve(&req.row.id, &Decision::Approve, "cli", now_ms())
                .is_err()
        );
        assert!(
            inbox
                .resolve(
                    &req.row.id,
                    &Decision::Reject { message: None },
                    "cli",
                    now_ms()
                )
                .is_ok()
        );
    }

    #[test]
    fn an_identical_pending_call_does_not_create_a_second_row() {
        let (inbox, store) = inbox();
        let first = inbox
            .request(
                "j",
                &call("1", "http://lab/x"),
                "asks",
                "mode",
                Effect::Mutating,
                None,
            )
            .unwrap();
        let again = inbox
            .request(
                "j",
                &call("2", "http://lab/x"),
                "asks",
                "mode",
                Effect::Mutating,
                None,
            )
            .unwrap();
        assert!(first.created && again.duplicate && !again.created);
        assert_eq!(again.row.id, first.row.id);
        assert_eq!(store.count_pending_approvals("j").unwrap(), 1);
        // Asking again for the same call id returns the stored row, not a new one.
        let same = inbox
            .request(
                "j",
                &call("1", "http://lab/x"),
                "asks",
                "mode",
                Effect::Mutating,
                None,
            )
            .unwrap();
        assert!(!same.created && !same.duplicate);
    }

    #[tokio::test]
    async fn the_feed_wakes_on_a_decision_and_delivers_once() {
        let (inbox, _) = inbox();
        let feed = inbox.feed("j");
        let req = inbox
            .request(
                "j",
                &call("1", "http://lab/x"),
                "asks",
                "mode",
                Effect::Mutating,
                None,
            )
            .unwrap();
        assert_eq!(feed.pending(), 1);
        assert!(feed.drain().is_empty());
        let waiter = {
            let feed = Arc::clone(&feed);
            tokio::spawn(async move { feed.ready().await })
        };
        tokio::task::yield_now().await;
        inbox
            .resolve(&req.row.id, &Decision::Approve, "cli", now_ms())
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .unwrap()
            .unwrap();
        let drained = feed.drain();
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].outcome, ResolvedOutcome::Approved);
        assert_eq!(drained[0].call.id, "1");
        feed.delivered(&req.row.id);
        assert!(feed.drain().is_empty());
        assert_eq!(feed.pending(), 0);
    }

    #[test]
    fn an_expired_request_reaches_the_feed_as_expired() {
        let (inbox, _) = inbox();
        let feed = inbox.feed("j");
        inbox
            .request(
                "j",
                &call("1", "http://lab/x"),
                "asks",
                "mode",
                Effect::Mutating,
                Some(Duration::from_millis(1)),
            )
            .unwrap();
        let swept = inbox.sweep_expired(now_ms() + 10).unwrap();
        assert_eq!(swept.len(), 1);
        assert_eq!(feed.drain()[0].outcome, ResolvedOutcome::Expired);
    }
}
