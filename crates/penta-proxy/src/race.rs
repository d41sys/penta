//! Barrier-Synchronized Concurrent Race Condition Burst Engine & Two-Eye App-Flow Step-Skipper.
//!
//! Inspired by PortSwigger Research (James Kettle's Single-Packet / Limit-Overrun race testing)
//! and Jason Haddix's "Two-Eye" baseline application workflow methodology.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use penta_core::{BlobStore, EventBus, WorkspaceStore};
use penta_policy::ScopePolicy;
use serde::{Deserialize, Serialize};
use tokio::sync::Barrier;

use crate::replay::{ReplayError, ReplayRequest, replay_request};

pub const MAX_RACE_CONCURRENCY: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaceAttemptOutcome {
    pub index: usize,
    pub status_code: u16,
    pub body_len: usize,
    pub duration_ms: u64,
    pub traffic_id: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaceBurstReport {
    pub target_url: String,
    pub concurrency: usize,
    pub total_wall_ms: u64,
    pub status_histogram: BTreeMap<u16, usize>,
    pub success_2xx_count: usize,
    pub potential_race_condition: bool,
    pub attempts: Vec<RaceAttemptOutcome>,
}

/// Fire `concurrency` (capped at `MAX_RACE_CONCURRENCY`) barrier-synchronized HTTP requests
/// simultaneously through Penta's scoped, DNS-pinned replay engine to surface limit-overrun
/// race conditions (e.g., multiple 200 OKs on a single-use coupon or transfer endpoint).
pub async fn run_race_burst(
    req: &ReplayRequest,
    concurrency: usize,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: Option<&EventBus>,
) -> Result<RaceBurstReport, ReplayError> {
    let count = concurrency.clamp(2, MAX_RACE_CONCURRENCY);
    let barrier = Arc::new(Barrier::new(count));
    let started = Instant::now();

    let mut handles = Vec::with_capacity(count);
    for idx in 0..count {
        let b = Arc::clone(&barrier);
        let req_clone = req.clone();
        let pol_clone = policy.clone();
        let store_clone = store.clone();
        let blobs_clone = blobs.cloned();
        let bus_clone = bus.cloned();
        handles.push(tokio::spawn(async move {
            b.wait().await;
            let resp = replay_request(
                &req_clone,
                &pol_clone,
                &store_clone,
                blobs_clone.as_ref(),
                bus_clone.as_ref(),
            )
            .await?;
            Ok::<RaceAttemptOutcome, ReplayError>(RaceAttemptOutcome {
                index: idx,
                status_code: resp.status_code,
                body_len: resp.body.len(),
                duration_ms: resp.duration_ms,
                traffic_id: resp.traffic_id,
            })
        }));
    }

    let mut attempts = Vec::with_capacity(count);
    let mut histogram: BTreeMap<u16, usize> = BTreeMap::new();
    let mut success_2xx_count = 0usize;

    for h in handles {
        let outcome = h
            .await
            .map_err(|e| ReplayError::Transport(format!("race worker panicked: {e}")))??;
        *histogram.entry(outcome.status_code).or_insert(0) += 1;
        if (200..300).contains(&outcome.status_code) {
            success_2xx_count += 1;
        }
        attempts.push(outcome);
    }

    attempts.sort_by_key(|a| a.index);
    let total_wall_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
    // Flag potential race when multiple simultaneous state-mutating calls succeed OR responses diverge
    let is_mutating = !matches!(
        req.method.to_ascii_uppercase().as_str(),
        "GET" | "HEAD" | "OPTIONS"
    );
    let potential_race_condition =
        (is_mutating && success_2xx_count > 1) || histogram.len() > 1;

    Ok(RaceBurstReport {
        target_url: req.url.clone(),
        concurrency: count,
        total_wall_ms,
        status_histogram: histogram,
        success_2xx_count,
        potential_race_condition,
        attempts,
    })
}

/// Ordered step in a "Two-Eye" baseline application workflow (e.g., `cart -> verify -> checkout`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppFlowStep {
    pub step_index: usize,
    pub label: String,
    pub request: ReplayRequest,
    pub expected_baseline_status: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppFlowJourney {
    pub name: String,
    pub steps: Vec<AppFlowStep>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepSkipOutcome {
    pub skipped_step_label: String,
    pub probed_step_label: String,
    pub status_code: u16,
    pub potential_workflow_bypass: bool,
    pub traffic_id: i64,
}

/// Two-Eye Workflow Step-Skip Probe: jumps straight to step `target_step_idx` without executing
/// prerequisite steps `0..target_step_idx` to detect broken server-side state-machine enforcement.
pub async fn probe_workflow_step_skip(
    journey: &AppFlowJourney,
    target_step_idx: usize,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: Option<&EventBus>,
) -> Result<StepSkipOutcome, ReplayError> {
    let step = journey.steps.get(target_step_idx).ok_or_else(|| {
        ReplayError::InvalidUrl(
            journey.name.clone(),
            format!("step index {target_step_idx} out of bounds"),
        )
    })?;
    let skipped_label = if target_step_idx > 0 {
        journey
            .steps
            .get(target_step_idx - 1)
            .map_or_else(|| "prerequisite".to_string(), |s| s.label.clone())
    } else {
        "none".to_string()
    };

    let resp = replay_request(&step.request, policy, store, blobs, bus).await?;
    let potential_workflow_bypass =
        target_step_idx > 0 && (200..300).contains(&resp.status_code);

    Ok(StepSkipOutcome {
        skipped_step_label: skipped_label,
        probed_step_label: step.label.clone(),
        status_code: resp.status_code,
        potential_workflow_bypass,
        traffic_id: resp.traffic_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn race_burst_detects_concurrent_limit_overrun_and_step_skip()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let counter = Arc::new(AtomicUsize::new(0));
        let counter_clone = Arc::clone(&counter);

        let srv = tokio::spawn(async move {
            // Serve 6 requests: 5 race attempts + 1 step-skip probe
            for _ in 0..6 {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let c = Arc::clone(&counter_clone);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 1024];
                        let _ = stream.read(&mut buf).await;
                        let n = c.fetch_add(1, Ordering::SeqCst);
                        // First 2 concurrent calls slip through with 200 OK (classic TOCTOU race!)
                        let status = if n < 2 || n == 5 {
                            "200 OK"
                        } else {
                            "409 Conflict"
                        };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    });
                }
            }
        });

        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
        let req = ReplayRequest {
            method: "POST".to_string(),
            url: format!("http://{addr}/api/coupon/redeem"),
            headers: BTreeMap::new(),
            body: b"{\"code\":\"SAVE50\"}".to_vec(),
        };

        let report = run_race_burst(&req, 5, &policy, &store, None, None).await?;
        assert_eq!(report.concurrency, 5);
        assert!(report.potential_race_condition);
        assert!(report.success_2xx_count >= 2);

        let journey = AppFlowJourney {
            name: "checkout".to_string(),
            steps: vec![
                AppFlowStep {
                    step_index: 0,
                    label: "verify-payment".to_string(),
                    request: req.clone(),
                    expected_baseline_status: 200,
                },
                AppFlowStep {
                    step_index: 1,
                    label: "finalize-order".to_string(),
                    request: ReplayRequest {
                        method: "POST".to_string(),
                        url: format!("http://{addr}/api/order/finalize"),
                        headers: BTreeMap::new(),
                        body: Vec::new(),
                    },
                    expected_baseline_status: 200,
                },
            ],
        };
        let skip = probe_workflow_step_skip(&journey, 1, &policy, &store, None, None).await?;
        assert!(skip.potential_workflow_bypass);
        let _ = srv.await;
        Ok(())
    }
}
