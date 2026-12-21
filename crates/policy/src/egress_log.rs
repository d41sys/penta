//! One record per egress decision, tagged with the job and tool call that made the connection.

use std::net::IpAddr;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

/// Which job, and which tool call of it, a connection belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EgressTag {
    pub job_id: String,
    pub tool_call_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressDecision {
    Allowed,
    BlockedScope,
    BlockedDnsPin,
    BlockedEngagement,
    UpstreamError,
    /// The client went away before the proxy had an upstream address to dial.
    ClientAbortedBeforeConnect,
}

impl EgressDecision {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::BlockedScope => "blocked_scope",
            Self::BlockedDnsPin => "blocked_dns_pin",
            Self::BlockedEngagement => "blocked_engagement",
            Self::UpstreamError => "upstream_error",
            Self::ClientAbortedBeforeConnect => "client_aborted_before_connect",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressRecord {
    pub at_ms: i64,
    /// `None` for a connection that did not come through a job's socket.
    pub tag: Option<EgressTag>,
    pub method: Option<String>,
    pub host: String,
    pub port: u16,
    pub path: Option<String>,
    pub decision: EgressDecision,
    pub reason: Option<String>,
    pub addrs: Vec<IpAddr>,
    /// Allowed by the engagement-independent system allowlist (model API hosts), not by scope.
    pub system: bool,
    /// The History row of the exchange this decision let through, when it was recorded.
    pub traffic_id: Option<i64>,
}

/// Receives every egress decision. Implementations must not block.
pub trait EgressSink: Send + Sync + std::fmt::Debug {
    fn record(&self, record: EgressRecord);
}

/// Keeps records in memory, for a job's own log and for tests.
#[derive(Debug, Default)]
pub struct MemoryEgressSink(Mutex<Vec<EgressRecord>>);

impl MemoryEgressSink {
    #[must_use]
    pub fn records(&self) -> Vec<EgressRecord> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl EgressSink for MemoryEgressSink {
    fn record(&self, record: EgressRecord) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(record);
    }
}

/// What an in-process network call of a background job reports to: the egress log, tagged with
/// the job and the tool call, and the job's DNS pins.
#[derive(Debug, Clone)]
pub struct JobEgress {
    pub sink: std::sync::Arc<dyn EgressSink>,
    pub pins: std::sync::Arc<crate::JobPins>,
    pub job_id: String,
    pub tool_call_id: Option<String>,
}

tokio::task_local! {
    static CURRENT_JOB_EGRESS: JobEgress;
}

impl JobEgress {
    /// The same job's egress for one tool call.
    #[must_use]
    pub fn for_call(&self, tool_call_id: &str) -> Self {
        Self {
            tool_call_id: Some(tool_call_id.to_string()),
            ..self.clone()
        }
    }

    /// Runs `work` with this as the egress of every network call it makes in this task.
    pub async fn scope<F: std::future::Future>(self, work: F) -> F::Output {
        CURRENT_JOB_EGRESS.scope(self, work).await
    }

    fn record(
        &self,
        what: &EgressTarget<'_>,
        decision: EgressDecision,
        reason: Option<String>,
        addrs: Vec<IpAddr>,
    ) {
        self.sink.record(EgressRecord {
            at_ms: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX)),
            tag: Some(EgressTag {
                job_id: self.job_id.clone(),
                tool_call_id: self.tool_call_id.clone(),
            }),
            method: Some(what.method.to_string()),
            host: what.host.to_string(),
            port: what.port,
            path: what.path.map(str::to_string),
            decision,
            reason,
            addrs,
            system: false,
            traffic_id: None,
        });
    }
}

/// The destination of one send, for the egress log.
#[derive(Debug, Clone, Copy)]
pub struct EgressTarget<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub path: Option<&'a str>,
}

/// The running tool call's egress, when it belongs to a background job.
#[must_use]
pub fn current_job_egress() -> Option<JobEgress> {
    CURRENT_JOB_EGRESS.try_with(Clone::clone).ok()
}

/// Notes that the scope refused a send before any lookup, when the call belongs to a job.
pub fn note_refused_for_current_job(what: &EgressTarget<'_>, reason: &str) {
    if let Some(egress) = current_job_egress() {
        egress.record(
            what,
            EgressDecision::BlockedScope,
            Some(reason.to_string()),
            Vec::new(),
        );
    }
}

/// Resolves and pins `what.host` for a send. A call that belongs to a job also holds the answer
/// to what the job saw first for the name, and the decision is written to the egress log.
///
/// # Errors
/// The scope, the address checks or the job's pin refuse the name.
pub async fn resolve_for_current_job(
    resolver: &crate::PinnedResolver,
    policy: &crate::ScopePolicy,
    what: &EgressTarget<'_>,
    risk: crate::ActionRisk,
) -> Result<Vec<std::net::SocketAddr>, crate::DnsPinError> {
    let Some(egress) = current_job_egress() else {
        return resolver
            .resolve_and_pin(policy, what.host, what.port, risk)
            .await;
    };
    match resolver
        .resolve_and_pin_for_job(&egress.pins, policy, what.host, what.port, risk)
        .await
    {
        Ok(addrs) => {
            egress.record(
                what,
                EgressDecision::Allowed,
                None,
                addrs.iter().map(std::net::SocketAddr::ip).collect(),
            );
            Ok(addrs)
        }
        Err(err) => {
            let decision = match err {
                crate::DnsPinError::ScopeDenied { .. } => EgressDecision::BlockedScope,
                _ => EgressDecision::BlockedDnsPin,
            };
            egress.record(what, decision, Some(err.to_string()), Vec::new());
            Err(err)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod job_egress_tests {
    use std::sync::Arc;

    use super::*;
    use crate::{ActionRisk, PinnedResolver, ScopePolicy};

    #[tokio::test]
    async fn a_jobs_lookups_are_logged_with_the_call_and_pinned() {
        let sink = Arc::new(MemoryEgressSink::default());
        let egress = JobEgress {
            sink: Arc::clone(&sink) as Arc<dyn EgressSink>,
            pins: Arc::new(crate::JobPins::default()),
            job_id: "job-1".into(),
            tool_call_id: None,
        };
        let policy = ScopePolicy::new(vec!["127.0.0.1".into()], vec![], true);
        let resolver = PinnedResolver::from_system().unwrap();
        let what = EgressTarget {
            method: "GET",
            host: "127.0.0.1",
            port: 80,
            path: Some("/a"),
        };
        egress
            .for_call("call-9")
            .scope(async {
                resolve_for_current_job(&resolver, &policy, &what, ActionRisk::Passive)
                    .await
                    .unwrap();
                let other = EgressTarget {
                    host: "10.9.9.9",
                    ..what
                };
                assert!(
                    resolve_for_current_job(&resolver, &policy, &other, ActionRisk::Passive)
                        .await
                        .is_err()
                );
            })
            .await;
        let rows = sink.records();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].decision, EgressDecision::Allowed);
        let tag = rows[0].tag.as_ref().unwrap();
        assert_eq!(
            (tag.job_id.as_str(), tag.tool_call_id.as_deref()),
            ("job-1", Some("call-9"))
        );
        assert_eq!(rows[1].decision, EgressDecision::BlockedScope);
        // Outside a job nothing is logged and nothing is pinned.
        assert!(current_job_egress().is_none());
    }
}
