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
