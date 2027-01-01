//! Barrier-Synchronized Concurrent Race Condition Burst Engine & Two-Eye App-Flow Step-Skipper.
//!
//! Inspired by PortSwigger Research (James Kettle's Single-Packet / Limit-Overrun race testing)
//! and Jason Haddix's "Two-Eye" baseline application workflow methodology.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use domain::{BlobStore, EventBus, WorkspaceStore};
use policy::{ActionRisk, PinnedResolver, PolicyDecision, ScopePolicy};
use serde::{Deserialize, Serialize};
use tokio::sync::Barrier;
use url::Url;

use crate::dial;
use crate::group_send::{NO_VAULT, answer_through_pipeline, holds_handle, through_pipeline};
use crate::login::{LoginUse, SessionRegistry};
use crate::race_h2;
use crate::raw_http::{RawReadError, RawResponse, RawTarget, record_exchange, serialize_request};
use crate::replay::{
    ForeignHost, ReplayError, ReplayOptions, ReplayRequest, replay_request, replay_with_options,
};
use crate::suite::ToolSource;
use crate::upstream::Upstream;

pub const MAX_RACE_CONCURRENCY: usize = 32;
pub const DEFAULT_RACE_REQUEST_TIMEOUT_MS: u64 = 10_000;

/// Configuration for barrier-synchronized concurrent race bursts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaceConfig {
    /// Per-worker HTTP request timeout in milliseconds.
    pub request_timeout_ms: u64,
    /// Whether a person typed the request's `Host`.
    #[serde(skip)]
    pub foreign_host: ForeignHost,
}

impl Default for RaceConfig {
    fn default() -> Self {
        Self {
            request_timeout_ms: DEFAULT_RACE_REQUEST_TIMEOUT_MS,
            foreign_host: ForeignHost::Refused,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaceAttemptOutcome {
    pub index: usize,
    pub status_code: u16,
    pub body_len: usize,
    pub duration_ms: u64,
    pub traffic_id: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub timed_out: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaceBurstReport {
    pub target_url: String,
    pub concurrency: usize,
    pub total_wall_ms: u64,
    pub status_histogram: BTreeMap<u16, usize>,
    pub success_2xx_count: usize,
    #[serde(default)]
    pub error_count: usize,
    #[serde(default)]
    pub timeout_count: usize,
    pub potential_race_condition: bool,
    pub attempts: Vec<RaceAttemptOutcome>,
}

/// Fire `concurrency` (`2..=MAX_RACE_CONCURRENCY`) barrier-synchronized HTTP requests
/// simultaneously through Penta's scoped, DNS-pinned replay engine to surface limit-overrun
/// race conditions (e.g., multiple 200 OKs on a single-use coupon or transfer endpoint).
///
/// Enforces `ActionRisk::Active` up front (honoring `passive_only_lock` even on `GET`/`HEAD`
/// bursts) and applies [`DEFAULT_RACE_REQUEST_TIMEOUT_MS`] per worker.
pub async fn run_race_burst(
    req: &ReplayRequest,
    concurrency: usize,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: Option<&EventBus>,
) -> Result<RaceBurstReport, ReplayError> {
    run_race_burst_with_config(
        req,
        concurrency,
        &RaceConfig::default(),
        policy,
        store,
        blobs,
        bus,
    )
    .await
}

/// Execute a barrier-synchronized concurrent HTTP race burst with an explicit [`RaceConfig`].
///
/// Validates concurrency bounds (`2..=MAX_RACE_CONCURRENCY`), parses and verifies the target URL,
/// enforces `ActionRisk::Active` scope policy and dial-time SSRF/DNS pinning BEFORE spawning any
/// worker tasks, wraps every worker in `tokio::time::timeout`, and joins all worker handles cleanly
/// so per-worker failures or timeouts never leak background tasks.
pub async fn run_race_burst_with_config(
    req: &ReplayRequest,
    concurrency: usize,
    config: &RaceConfig,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: Option<&EventBus>,
) -> Result<RaceBurstReport, ReplayError> {
    policy::stop::run(
        policy::stop::WorkKind::Request,
        run_race_burst_with_config_now(req, concurrency, config, policy, store, blobs, bus),
    )
    .await
    .unwrap_or_else(|stopped| Err(ReplayError::Transport(stopped.to_string())))
}

async fn run_race_burst_with_config_now(
    req: &ReplayRequest,
    concurrency: usize,
    config: &RaceConfig,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: Option<&EventBus>,
) -> Result<RaceBurstReport, ReplayError> {
    if !(2..=MAX_RACE_CONCURRENCY).contains(&concurrency) {
        return Err(ReplayError::PolicyDenied(format!(
            "invalid race concurrency {concurrency}: must be between 2 and {MAX_RACE_CONCURRENCY}"
        )));
    }
    if config.request_timeout_ms == 0 {
        return Err(ReplayError::Transport(
            "race request timeout must be greater than 0ms".to_string(),
        ));
    }

    // Pre-validate URL, Active scope policy (blocking passive_only_lock even on GET/HEAD/OPTIONS),
    // and dial-time DNS/SSRF rules once before spawning any worker tasks.
    let parsed = Url::parse(&req.url)
        .map_err(|e| ReplayError::InvalidUrl(req.url.clone(), e.to_string()))?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(ReplayError::InvalidUrl(
            req.url.clone(),
            format!("unsupported scheme '{scheme}'"),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| ReplayError::InvalidUrl(req.url.clone(), "missing host".to_string()))?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| ReplayError::InvalidUrl(req.url.clone(), "missing port".to_string()))?;

    match policy.evaluate_url(&req.url, ActionRisk::Active) {
        PolicyDecision::Allow => {}
        PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
            return Err(ReplayError::PolicyDenied(reason));
        }
    }

    let upstream = Arc::new(Upstream::load(store).map_err(ReplayError::Upstream)?);
    let resolver = PinnedResolver::from_system().map_err(|e| ReplayError::Dns(e.to_string()))?;
    dial::route(
        policy,
        &resolver,
        None,
        &upstream,
        host,
        port,
        ActionRisk::Active,
    )
    .await?;

    let timeout_dur = Duration::from_millis(config.request_timeout_ms);
    let timeout_ms = config.request_timeout_ms;
    let foreign_host = config.foreign_host;
    let barrier = Arc::new(Barrier::new(concurrency));
    let started = Instant::now();

    // One session for the whole burst: its copies must not each sign in.
    let sessions = Arc::new(SessionRegistry::new());
    let mut handles = Vec::with_capacity(concurrency);
    for idx in 0..concurrency {
        let b = Arc::clone(&barrier);
        let req_clone = req.clone();
        let pol_clone = policy.clone();
        let store_clone = store.clone();
        let blobs_clone = blobs.cloned();
        let bus_clone = bus.cloned();
        let upstream = Arc::clone(&upstream);
        let sessions = Arc::clone(&sessions);
        handles.push(tokio::spawn(async move {
            b.wait().await;
            let attempt_started = Instant::now();
            match tokio::time::timeout(
                timeout_dur,
                replay_with_options(
                    &req_clone,
                    &pol_clone,
                    &store_clone,
                    ReplayOptions {
                        blobs: blobs_clone.as_ref(),
                        bus: bus_clone.as_ref(),
                        foreign_host,
                        upstream: Some(&upstream),
                        sessions: Some(&sessions),
                        login: LoginUse::Rules,
                        ..ReplayOptions::default()
                    },
                ),
            )
            .await
            {
                Ok(Ok(resp)) => RaceAttemptOutcome {
                    index: idx,
                    status_code: resp.status_code,
                    body_len: resp.body.len(),
                    duration_ms: resp.duration_ms,
                    traffic_id: resp.traffic_id,
                    error: None,
                    timed_out: false,
                },
                Ok(Err(err)) => RaceAttemptOutcome {
                    index: idx,
                    // A request that was answered keeps its status and row.
                    status_code: match &err {
                        ReplayError::Unrecorded { status_code, .. } => *status_code,
                        _ => 0,
                    },
                    body_len: 0,
                    duration_ms: u64::try_from(attempt_started.elapsed().as_millis()).unwrap_or(0),
                    traffic_id: err.traffic_id().unwrap_or(0),
                    error: Some(err.to_string()),
                    timed_out: false,
                },
                Err(_) => RaceAttemptOutcome {
                    index: idx,
                    status_code: 0,
                    body_len: 0,
                    duration_ms: u64::try_from(attempt_started.elapsed().as_millis())
                        .unwrap_or(timeout_ms),
                    traffic_id: 0,
                    error: Some(format!("request timed out after {timeout_ms}ms")),
                    timed_out: true,
                },
            }
        }));
    }

    let mut attempts = Vec::with_capacity(concurrency);
    let mut histogram: BTreeMap<u16, usize> = BTreeMap::new();
    let mut success_2xx_count = 0usize;
    let mut error_count = 0usize;
    let mut timeout_count = 0usize;

    // Join EVERY worker handle without short-circuiting so no background tasks leak.
    for (idx, h) in handles.into_iter().enumerate() {
        let outcome = match h.await {
            Ok(outcome) => outcome,
            Err(join_err) => RaceAttemptOutcome {
                index: idx,
                status_code: 0,
                body_len: 0,
                duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(0),
                traffic_id: 0,
                error: Some(format!("race worker panicked: {join_err}")),
                timed_out: false,
            },
        };
        if outcome.error.is_some() {
            error_count += 1;
            if outcome.timed_out {
                timeout_count += 1;
            }
        }
        if outcome.status_code != 0 {
            *histogram.entry(outcome.status_code).or_insert(0) += 1;
            if (200..300).contains(&outcome.status_code) {
                success_2xx_count += 1;
            }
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
    let potential_race_condition = (is_mutating && success_2xx_count > 1) || histogram.len() > 1;

    Ok(RaceBurstReport {
        target_url: req.url.clone(),
        concurrency,
        total_wall_ms,
        status_histogram: histogram,
        success_2xx_count,
        error_count,
        timeout_count,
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
    policy::stop::run(
        policy::stop::WorkKind::Request,
        probe_workflow_step_skip_now(journey, target_step_idx, policy, store, blobs, bus),
    )
    .await
    .unwrap_or_else(|stopped| Err(ReplayError::Transport(stopped.to_string())))
}

async fn probe_workflow_step_skip_now(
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
    let potential_workflow_bypass = target_step_idx > 0 && (200..300).contains(&resp.status_code);

    Ok(StepSkipOutcome {
        skipped_step_label: skipped_label,
        probed_step_label: step.label.clone(),
        status_code: resp.status_code,
        potential_workflow_bypass,
        traffic_id: resp.traffic_id,
    })
}

/// One request of a last-byte synchronised race.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LastByteOutcome {
    pub index: usize,
    pub status_code: Option<u16>,
    pub body_len: usize,
    pub traffic_id: Option<i64>,
    /// Time from releasing this request's last byte to the end of its response.
    pub response_ms: u64,
    pub error: Option<String>,
}

/// How a race's requests were released.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "way")]
pub enum RaceRelease {
    /// HTTP/1.1, a connection each: their last bytes were written one after another.
    #[serde(rename_all = "camelCase")]
    LastByte {
        /// Microseconds between releasing the first and the last request.
        spread_us: u64,
    },
    /// HTTP/2, one connection: their final frames were written at once.
    #[serde(rename_all = "camelCase")]
    Http2 {
        /// Bytes of the released frames, before TLS.
        bytes: usize,
        /// TCP segments those take; 1 is a single packet from this machine.
        packets: usize,
        /// Final frames in that write. Fewer than the requests: the others did not go with
        /// them.
        held: usize,
        /// The write stopped waiting for a final frame that could not be written.
        forced: bool,
        /// An upstream proxy carried them and may have split them again.
        via_proxy: bool,
        /// Requests the server had answered before their final frame left.
        answered_early: usize,
        /// Names of typed headers HTTP/2 does not carry.
        dropped: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LastByteRaceReport {
    pub outcomes: Vec<LastByteOutcome>,
    pub release: RaceRelease,
    pub status_histogram: BTreeMap<u16, usize>,
}

/// Send up to [`MAX_RACE_CONCURRENCY`] requests so that the server gets them together.
///
/// When all of them go to one HTTPS origin whose server offers HTTP/2, they share one
/// connection, each sent but for its final frame, and those frames leave in one write (the
/// single-packet technique). Otherwise, or with [`ReplayOptions::race_over_http1`], each goes
/// on an HTTP/1.1 connection of its own, held back by its final byte, and the final bytes are
/// released together (last-byte synchronisation). [`LastByteRaceReport::release`] says which.
///
/// Every request is scope-checked as an active action, and every exchange is recorded.
/// Connections go the way `upstream` says; `None` is what the workspace saved.
pub async fn run_last_byte_race(
    requests: &[ReplayRequest],
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    options: &ReplayOptions<'_>,
    timeout: Duration,
) -> Result<LastByteRaceReport, ReplayError> {
    policy::stop::run(
        policy::stop::WorkKind::Request,
        run_last_byte_race_now(requests, policy, store, options, timeout),
    )
    .await
    .unwrap_or_else(|stopped| Err(ReplayError::Transport(stopped.to_string())))
}

async fn run_last_byte_race_now(
    requests: &[ReplayRequest],
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    options: &ReplayOptions<'_>,
    timeout: Duration,
) -> Result<LastByteRaceReport, ReplayError> {
    if !(2..=MAX_RACE_CONCURRENCY).contains(&requests.len()) {
        return Err(ReplayError::Transport(format!(
            "a race needs 2 to {MAX_RACE_CONCURRENCY} requests"
        )));
    }
    let upstream =
        Upstream::given_or_saved(options.upstream, store).map_err(ReplayError::Upstream)?;
    // A marker stands for a session and is never sent.
    let mut requests = Cow::Borrowed(requests);
    if requests
        .iter()
        .any(|r| crate::login::wire::holds_marker(&r.url, &r.headers, &r.body))
    {
        for r in requests.to_mut() {
            crate::login::wire::strip_markers(&mut r.url, &mut r.headers, &mut r.body);
        }
    }
    if let Some(pipeline) = options.pipeline {
        for r in requests.to_mut() {
            *r = through_pipeline(r, pipeline)
                .await
                .map_err(ReplayError::Transport)?;
        }
    }
    let requests = &*requests;
    let mut prepared = Vec::with_capacity(requests.len());
    for req in requests {
        if holds_handle(&req.url, &req.headers, &req.body) {
            return Err(ReplayError::Vault(NO_VAULT.to_string()));
        }
        match policy.evaluate_url(&req.url, ActionRisk::Active) {
            PolicyDecision::Allow => {}
            PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
                return Err(ReplayError::PolicyDenied(reason));
            }
        }
        let target = RawTarget::resolve(
            &req.url,
            policy,
            &upstream,
            options.pipeline,
            ActionRisk::Active,
            |_| {},
        )
        .await?;
        let bytes = serialize_request(req, &target)?;
        prepared.push((target, bytes));
    }
    let mut leases = Vec::new();
    let mut slots = Vec::new();
    if let Some(pipeline) = options.pipeline {
        for (req, (target, _)) in requests.iter().zip(&prepared) {
            leases.extend(
                pipeline
                    .acquire_lease(&target.host_port, options.actor_label, &req.method)
                    .map_err(ReplayError::PolicyDenied)?,
            );
        }
        // The point of a race is that its requests go together: it takes one place on a host.
        let hosts: BTreeSet<&str> = prepared.iter().map(|(t, _)| t.host.as_str()).collect();
        for host in hosts {
            slots.push(pipeline.pace_egress(host).await);
        }
    }
    let mut over_h2 = None;
    let targets: Vec<&RawTarget> = prepared.iter().map(|(t, _)| t).collect();
    if !options.race_over_http1
        && let Some((planned, dropped)) = race_h2::plan(requests, &targets)
        && let Some((io, cert_error)) = targets[0].connect_h2().await?
    {
        let released = race_h2::run(io, cert_error, planned, timeout).await?;
        over_h2 = Some((
            released.answers,
            RaceRelease::Http2 {
                bytes: released.bytes,
                packets: released.packets,
                held: released.held,
                forced: released.forced,
                via_proxy: targets[0].proxied(),
                answered_early: released.answered_early,
                dropped,
            },
        ));
    }
    let (responses, release) = match over_h2 {
        Some(answered) => answered,
        None => release_last_bytes(requests, &prepared, timeout).await?,
    };

    let mut outcomes = Vec::with_capacity(requests.len());
    let mut status_histogram = BTreeMap::new();
    for (index, ((resp, response_ms), (req, (target, _)))) in responses
        .into_iter()
        .zip(requests.iter().zip(&prepared))
        .enumerate()
    {
        let outcome = match resp {
            Ok(mut resp) => {
                if let Some(pipeline) = options.pipeline {
                    pipeline.record_egress_status(
                        &target.host_port,
                        resp.status,
                        resp.headers.get("retry-after"),
                    );
                }
                let hooked = match options.pipeline {
                    Some(pipeline) => {
                        answer_through_pipeline(pipeline, target, req, &mut resp).await
                    }
                    None => Ok(()),
                };
                if let Err(why) = hooked {
                    outcomes.push(LastByteOutcome {
                        index,
                        status_code: None,
                        body_len: 0,
                        traffic_id: None,
                        response_ms,
                        error: Some(why),
                    });
                    continue;
                }
                *status_histogram.entry(resp.status).or_default() += 1;
                let recorded = record_exchange(
                    store,
                    options.blobs,
                    options.bus,
                    ToolSource::Repeater,
                    target,
                    req,
                    &resp,
                    response_ms,
                    String::new(),
                );
                let (traffic_id, error) = match recorded {
                    Ok(id) => (Some(id), None),
                    Err(err) => (err.traffic_id(), Some(err.to_string())),
                };
                LastByteOutcome {
                    index,
                    status_code: Some(resp.status),
                    body_len: resp.body.len(),
                    traffic_id,
                    response_ms,
                    error,
                }
            }
            Err(err) => LastByteOutcome {
                index,
                status_code: None,
                body_len: 0,
                traffic_id: None,
                response_ms,
                error: Some(err),
            },
        };
        outcomes.push(outcome);
    }
    Ok(LastByteRaceReport {
        outcomes,
        release,
        status_histogram,
    })
}

/// The answers of a race, in its requests' order, each with the milliseconds it took.
type Answers = Vec<(Result<RawResponse, String>, u64)>;

/// Last-byte synchronisation: a connection each, all but the final byte, then the final bytes.
async fn release_last_bytes(
    requests: &[ReplayRequest],
    prepared: &[(RawTarget, Vec<u8>)],
    timeout: Duration,
) -> Result<(Answers, RaceRelease), ReplayError> {
    let mut conns =
        futures_util::future::join_all(prepared.iter().map(|(target, _)| target.connect()))
            .await
            .into_iter()
            .collect::<Result<Vec<_>, _>>()?;
    for (conn, (_, bytes)) in conns.iter_mut().zip(prepared) {
        conn.write(&bytes[..bytes.len() - 1]).await?;
    }
    // Let the server parse everything it has before the release.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut released = Vec::with_capacity(conns.len());
    for (conn, (_, bytes)) in conns.iter_mut().zip(prepared) {
        conn.write(&bytes[bytes.len() - 1..]).await?;
        released.push(Instant::now());
    }
    let spread_us = released
        .last()
        .zip(released.first())
        .map_or(0, |(last, first)| {
            u64::try_from(last.duration_since(*first).as_micros()).unwrap_or(u64::MAX)
        });

    let responses =
        futures_util::future::join_all(conns.iter_mut().zip(&released).zip(requests).map(
            |((conn, at), req)| async move {
                let head_only = req.method.eq_ignore_ascii_case("HEAD");
                let resp = conn
                    .read_response(timeout, head_only)
                    .await
                    .map_err(|err| match err {
                        RawReadError::Timeout => "no response before the timeout".into(),
                        RawReadError::Closed => "connection closed without a response".into(),
                        RawReadError::Invalid(e) => e,
                    });
                (
                    resp,
                    u64::try_from(at.elapsed().as_millis()).unwrap_or(u64::MAX),
                )
            },
        ))
        .await;
    Ok((responses, RaceRelease::LastByte { spread_us }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::HeaderList;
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
            headers: HeaderList::new(),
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
                        headers: HeaderList::new(),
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

    #[tokio::test]
    async fn rejects_invalid_concurrency_bounds_instead_of_clamping()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
        let req = ReplayRequest {
            method: "POST".to_string(),
            url: "http://127.0.0.1:9/api/redeem".to_string(),
            headers: HeaderList::new(),
            body: Vec::new(),
        };

        for bad in [0usize, 1, MAX_RACE_CONCURRENCY + 1, 100] {
            let res = run_race_burst(&req, bad, &policy, &store, None, None).await;
            assert!(
                matches!(res, Err(ReplayError::PolicyDenied(_))),
                "expected PolicyDenied for concurrency={bad}, got {res:?}"
            );
        }

        // Zero timeout must also be rejected
        let zero_timeout = run_race_burst_with_config(
            &req,
            2,
            &RaceConfig {
                request_timeout_ms: 0,
                ..RaceConfig::default()
            },
            &policy,
            &store,
            None,
            None,
        )
        .await;
        assert!(matches!(zero_timeout, Err(ReplayError::Transport(_))));
        Ok(())
    }

    #[tokio::test]
    async fn passive_only_lock_blocks_get_head_options_race_burst_before_spawning()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);

        let srv = tokio::spawn(async move {
            while let Ok((_stream, _)) = listener.accept().await {
                hits_clone.fetch_add(1, Ordering::SeqCst);
            }
        });

        let store = WorkspaceStore::open_in_memory()?;
        let locked_policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true)
            .with_passive_only_lock(true);

        for method in ["GET", "HEAD", "OPTIONS"] {
            let req = ReplayRequest {
                method: method.to_string(),
                url: format!("http://{addr}/api/balance"),
                headers: HeaderList::new(),
                body: Vec::new(),
            };
            let res = run_race_burst(&req, 4, &locked_policy, &store, None, None).await;
            assert!(
                matches!(res, Err(ReplayError::PolicyDenied(_))),
                "{method} race burst must be denied under passive_only_lock"
            );
        }

        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "zero connections may be dialed when passive_only_lock denies a race burst"
        );
        srv.abort();
        Ok(())
    }

    #[tokio::test]
    async fn rejects_out_of_scope_and_ssrf_targets_up_front()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;

        // Out-of-scope host denied
        let scoped_policy = ScopePolicy::new(vec!["allowed.lab.local".to_string()], vec![], false);
        let oos_req = ReplayRequest {
            method: "POST".to_string(),
            url: "http://evil.example.com/api/transfer".to_string(),
            headers: HeaderList::new(),
            body: Vec::new(),
        };
        assert!(matches!(
            run_race_burst(&oos_req, 3, &scoped_policy, &store, None, None).await,
            Err(ReplayError::PolicyDenied(_))
        ));

        // Cloud metadata SSRF denied even if mistakenly present in allowlist
        let ssrf_policy = ScopePolicy::new(vec!["169.254.169.254".to_string()], vec![], false);
        let ssrf_req = ReplayRequest {
            method: "GET".to_string(),
            url: "http://169.254.169.254/latest/meta-data/".to_string(),
            headers: HeaderList::new(),
            body: Vec::new(),
        };
        assert!(matches!(
            run_race_burst(&ssrf_req, 2, &ssrf_policy, &store, None, None).await,
            Err(ReplayError::Dns(_))
        ));

        // Loopback denied when allow_loopback_lab == false
        let no_loopback_policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], false);
        let lb_req = ReplayRequest {
            method: "POST".to_string(),
            url: "http://127.0.0.1:8080/admin".to_string(),
            headers: HeaderList::new(),
            body: Vec::new(),
        };
        assert!(matches!(
            run_race_burst(&lb_req, 2, &no_loopback_policy, &store, None, None).await,
            Err(ReplayError::Dns(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn rejects_out_of_scope_paths_before_dns_resolution_with_zero_upstream_hits()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);

        let srv = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                hits_clone.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    let resp =
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true)
            .with_allow_paths(vec!["/api/v1".to_string()])
            .with_deny_paths(vec!["/api/v1/admin".to_string()]);

        for denied_path in ["/api/v1/%2e%2e/admin", "/api/v1/admin/users"] {
            let req = ReplayRequest {
                method: "POST".to_string(),
                url: format!("http://{addr}{denied_path}"),
                headers: HeaderList::new(),
                body: Vec::new(),
            };
            let res = run_race_burst(&req, 3, &policy, &store, None, None).await;
            assert!(
                matches!(res, Err(ReplayError::PolicyDenied(_))),
                "expected PolicyDenied for {denied_path}, got {res:?}"
            );
        }

        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "zero connections may be dialed when path scope denies a race burst"
        );

        // Verify fail-fast happens BEFORE resolve_and_pin: with loopback dialing disabled,
        // an out-of-scope path must return PolicyDenied rather than reaching Dns pinning.
        let no_loopback_path_policy =
            ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], false)
                .with_allow_paths(vec!["/api/v1".to_string()]);
        let traversal_req = ReplayRequest {
            method: "POST".to_string(),
            url: format!("http://{addr}/api/v1/%2e%2e/admin"),
            headers: HeaderList::new(),
            body: Vec::new(),
        };
        assert!(matches!(
            run_race_burst(
                &traversal_req,
                2,
                &no_loopback_path_policy,
                &store,
                None,
                None
            )
            .await,
            Err(ReplayError::PolicyDenied(_))
        ));

        let in_scope_blocked_dns_req = ReplayRequest {
            method: "POST".to_string(),
            url: format!("http://{addr}/api/v1/coupon"),
            headers: HeaderList::new(),
            body: Vec::new(),
        };
        assert!(matches!(
            run_race_burst(
                &in_scope_blocked_dns_req,
                2,
                &no_loopback_path_policy,
                &store,
                None,
                None
            )
            .await,
            Err(ReplayError::Dns(_))
        ));

        // Positive control: an allowed path on the permitted loopback policy succeeds.
        let allowed_req = ReplayRequest {
            method: "POST".to_string(),
            url: format!("http://{addr}/api/v1/coupon"),
            headers: HeaderList::new(),
            body: Vec::new(),
        };
        let report = run_race_burst(&allowed_req, 2, &policy, &store, None, None).await?;
        assert_eq!(report.success_2xx_count, 2);
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        srv.abort();
        Ok(())
    }

    #[tokio::test]
    async fn hung_server_triggers_per_worker_timeout_without_stalling_burst()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        // Accept sockets and intentionally hold them open without replying
        let srv = tokio::spawn(async move {
            let mut held = Vec::new();
            for _ in 0..4 {
                if let Ok((stream, _)) = listener.accept().await {
                    held.push(stream);
                }
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
        let req = ReplayRequest {
            method: "POST".to_string(),
            url: format!("http://{addr}/api/slow"),
            headers: HeaderList::new(),
            body: b"{}".to_vec(),
        };

        let started = Instant::now();
        let report = run_race_burst_with_config(
            &req,
            4,
            &RaceConfig {
                request_timeout_ms: 150,
                ..RaceConfig::default()
            },
            &policy,
            &store,
            None,
            None,
        )
        .await?;
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "burst stalled past worker timeout"
        );
        assert_eq!(report.concurrency, 4);
        assert_eq!(report.attempts.len(), 4);
        assert_eq!(report.timeout_count, 4);
        assert_eq!(report.error_count, 4);
        assert_eq!(report.success_2xx_count, 0);
        assert!(
            report
                .attempts
                .iter()
                .all(|a| a.timed_out && a.error.is_some())
        );

        srv.abort();
        Ok(())
    }

    #[tokio::test]
    async fn partial_connection_resets_do_not_abort_healthy_race_workers()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let counter = Arc::new(AtomicUsize::new(0));
        let counter_clone = Arc::clone(&counter);

        let srv = tokio::spawn(async move {
            for _ in 0..6 {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let c = Arc::clone(&counter_clone);
                    tokio::spawn(async move {
                        let n = c.fetch_add(1, Ordering::SeqCst);
                        if n.is_multiple_of(2) {
                            // Drop connection immediately without writing HTTP response
                            drop(stream);
                        } else {
                            let mut buf = [0u8; 1024];
                            let _ = stream.read(&mut buf).await;
                            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                            let _ = stream.write_all(resp.as_bytes()).await;
                        }
                    });
                }
            }
        });

        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
        let req = ReplayRequest {
            method: "POST".to_string(),
            url: format!("http://{addr}/api/flaky"),
            headers: HeaderList::new(),
            body: Vec::new(),
        };

        let report = run_race_burst(&req, 6, &policy, &store, None, None).await?;
        assert_eq!(report.concurrency, 6);
        assert_eq!(report.attempts.len(), 6);
        assert_eq!(report.success_2xx_count, 3);
        assert_eq!(report.error_count, 3);
        assert_eq!(report.timeout_count, 0);
        assert!(report.potential_race_condition);
        let _ = srv.await;
        Ok(())
    }

    #[tokio::test]
    async fn thirty_two_way_max_concurrency_stress_test_completes_cleanly()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let counter = Arc::new(AtomicUsize::new(0));
        let counter_clone = Arc::clone(&counter);

        let srv = tokio::spawn(async move {
            for _ in 0..MAX_RACE_CONCURRENCY {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let c = Arc::clone(&counter_clone);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 1024];
                        let _ = stream.read(&mut buf).await;
                        let n = c.fetch_add(1, Ordering::SeqCst);
                        let status = if n < 3 {
                            "200 OK"
                        } else {
                            "429 Too Many Requests"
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
            url: format!("http://{addr}/api/transfer"),
            headers: HeaderList::new(),
            body: b"{\"amount\":100}".to_vec(),
        };

        let report =
            run_race_burst(&req, MAX_RACE_CONCURRENCY, &policy, &store, None, None).await?;
        assert_eq!(report.concurrency, MAX_RACE_CONCURRENCY);
        assert_eq!(report.attempts.len(), MAX_RACE_CONCURRENCY);
        assert_eq!(report.error_count, 0);
        assert_eq!(report.success_2xx_count, 3);
        assert_eq!(report.status_histogram.get(&200), Some(&3));
        assert_eq!(
            report.status_histogram.get(&429),
            Some(&(MAX_RACE_CONCURRENCY - 3))
        );
        assert!(report.potential_race_condition);
        let _ = srv.await;
        Ok(())
    }
}
