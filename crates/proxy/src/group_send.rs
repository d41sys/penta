//! Repeater group sends: the requests of a tab group in order over one HTTP/1.1 connection, in
//! order over a connection each, or together through the last-byte race engine.
//!
//! Every request is scope-checked, DNS-pinned and recorded in history, as a single send is,
//! and follows redirects as its tab's single send would ([`GroupRequest`]).

use protect::WrittenHandles;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use domain::{HeaderList, WorkspaceStore};
use policy::{ActionRisk, PolicyDecision, ScopePolicy};
use serde::{Deserialize, Serialize};
use url::{Origin, Url};

use crate::egress::{
    HookHttpRequest, HookHttpResponse, ProxyPipelineControls, evaluate_typed_url,
    typed_request_target, validate_request_target_path,
};
use crate::race::{RaceRelease, run_last_byte_race};
use crate::raw_http::{RawConn, RawResponse, RawTarget, record_exchange, serialize_request};
use crate::replay::{
    Attempt, FollowRules, HttpVersion, MAX_REDIRECT_HOPS, NextHop, RedirectChain, RedirectMode,
    RedirectStop, ReplayError, ReplayInput, ReplayOptions, ReplayRequest, ReplayResponse,
    asks_to_close, follow_redirects_from, is_redirect_status, next_hop, replay_following_redirects,
    replay_written, vault_refusal,
};
use crate::upstream::Upstream;

/// How a group's requests go out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupSendMode {
    /// One after another on one kept-alive HTTP/1.1 connection; every request must go to the
    /// same origin.
    SingleConnection,
    /// One after another, each on its own connection.
    SeparateConnections,
    /// All at once through the race engine: one packet over HTTP/2 where the server speaks
    /// it, else their last bytes released together.
    Parallel,
    /// [`GroupSendMode::Parallel`] that keeps to last bytes over HTTP/1.1.
    ParallelHttp1,
}

impl GroupSendMode {
    /// Whether the requests go all at once, through the race engine.
    #[must_use]
    pub const fn is_parallel(self) -> bool {
        matches!(self, Self::Parallel | Self::ParallelHttp1)
    }
}

/// One request of a group, with the redirect settings of its tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRequest {
    pub request: ReplayRequest,
    pub redirect: RedirectMode,
    /// Cookies a redirect response sets go on to a same-origin hop.
    pub redirect_cookies: bool,
}

impl GroupRequest {
    fn rules(&self) -> FollowRules {
        FollowRules {
            mode: self.redirect,
            max_hops: MAX_REDIRECT_HOPS,
            cookies: self.redirect_cookies,
        }
    }
}

/// One exchange of a group request's redirect chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupHop {
    pub method: String,
    pub url: String,
    pub status_code: u16,
    /// The history row of the exchange.
    pub traffic_id: i64,
    pub duration_ms: u64,
    pub http_version: HttpVersion,
}

impl GroupHop {
    fn of(req: &ReplayRequest, resp: &ReplayResponse) -> Self {
        Self {
            method: req.method.clone(),
            url: req.url.clone(),
            status_code: resp.status_code,
            traffic_id: resp.traffic_id,
            duration_ms: resp.duration_ms,
            http_version: resp.http_version,
        }
    }
}

/// What became of one request of a group, in the group's order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupSendOutcome {
    pub index: usize,
    /// The request's exchange, then one per redirect followed; empty when nothing came back.
    pub hops: Vec<GroupHop>,
    /// Why the chain ended; [`RedirectStop::Failed`] with `error` when a send failed.
    pub stop: RedirectStop,
    pub error: Option<String>,
    /// How a parallel group was released; the same for all of its requests.
    pub release: Option<RaceRelease>,
    /// Nothing was released over HTTP/2: [`GroupSendMode::ParallelHttp1`] may still run it.
    pub http1_may_work: bool,
}

impl GroupSendOutcome {
    fn failed(index: usize, error: String) -> Self {
        Self {
            index,
            hops: Vec::new(),
            stop: RedirectStop::Failed,
            error: Some(error),
            release: None,
            http1_may_work: false,
        }
    }

    fn of_chain(index: usize, chain: RedirectChain) -> Self {
        Self {
            index,
            hops: chain
                .hops
                .iter()
                .map(|h| GroupHop {
                    method: h.method.clone(),
                    url: h.url.clone(),
                    status_code: h.response.status_code,
                    traffic_id: h.response.traffic_id,
                    duration_ms: h.response.duration_ms,
                    http_version: h.response.http_version,
                })
                .collect(),
            stop: chain.stop,
            error: chain.error,
            release: None,
            http1_may_work: false,
        }
    }

    /// The status of the last exchange.
    #[must_use]
    pub fn status_code(&self) -> Option<u16> {
        self.hops.last().map(|h| h.status_code)
    }

    /// The history row of the last exchange.
    #[must_use]
    pub fn traffic_id(&self) -> Option<i64> {
        self.hops.last().map(|h| h.traffic_id)
    }
}

/// How long one response of a group may take.
const GROUP_RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);

/// Why a handle is not sent when there is nothing to fill it in with.
pub(crate) const NO_VAULT: &str =
    "this request holds a {{vault:…}} handle and this send has no vault to fill it in";

/// Whether `text` holds a `{{vault:…}}` placeholder.
fn text_has_vault_placeholders(text: &str) -> bool {
    !protect::extract_vault_handles(text).is_empty()
}

/// Whether a URL, headers or body hold a `{{vault:…}}` placeholder.
pub(crate) fn holds_handle(url: &str, headers: &HeaderList, body: &[u8]) -> bool {
    text_has_vault_placeholders(url)
        || headers.iter().any(|(_, v)| text_has_vault_placeholders(v))
        || text_has_vault_placeholders(&String::from_utf8_lossy(body))
}

fn risk_of(req: &ReplayRequest) -> ActionRisk {
    match req.method.to_ascii_uppercase().as_str() {
        "GET" | "HEAD" | "OPTIONS" => ActionRisk::Passive,
        _ => ActionRisk::Active,
    }
}

/// Send `requests` as `mode` says, each following redirects as its [`GroupRequest`] says with
/// the rules of a single send ([`next_hop`]): every hop is scope-checked, and a hop to another
/// origin carries only portable headers. A request that fails does not stop the ones after
/// it, except on a single connection the server closed, where the rest are reported as not
/// sent.
pub async fn send_group(
    requests: &[GroupRequest],
    mode: GroupSendMode,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    options: ReplayOptions<'_>,
) -> Vec<GroupSendOutcome> {
    // A group is Repeater tabs: each goes out as typed, whichever way it goes.
    let options = ReplayOptions {
        typed_target: true,
        race_over_http1: mode == GroupSendMode::ParallelHttp1,
        ..options
    };
    if mode != GroupSendMode::SingleConnection
        && options.vault_broker.is_some()
        && requests
            .iter()
            .any(|r| holds_handle(&r.request.url, &r.request.headers, &r.request.body))
    {
        // Each of these sends is redacted with its own secrets only, so a secret echoed in
        // another request's response would be recorded.
        return (0..requests.len())
            .map(|i| {
                GroupSendOutcome::failed(
                    i,
                    "vault placeholders are filled in a group sent over one connection only".into(),
                )
            })
            .collect();
    }
    match mode {
        GroupSendMode::SeparateConnections => {
            let mut out = Vec::with_capacity(requests.len());
            for (index, req) in requests.iter().enumerate() {
                let chain = replay_following_redirects(
                    ReplayInput::Framed(&req.request),
                    policy,
                    store,
                    ReplayOptions {
                        redirect_cookies: req.redirect_cookies,
                        ..options.clone()
                    },
                    req.redirect,
                    MAX_REDIRECT_HOPS,
                )
                .await;
                out.push(match chain {
                    Ok(chain) => GroupSendOutcome::of_chain(index, chain),
                    Err(e) => GroupSendOutcome::failed(index, e.to_string()),
                });
            }
            out
        }
        GroupSendMode::Parallel | GroupSendMode::ParallelHttp1 => {
            if requests.len() == 1 {
                return Box::pin(send_group(
                    requests,
                    GroupSendMode::SeparateConnections,
                    policy,
                    store,
                    options,
                ))
                .await;
            }
            let race: Vec<ReplayRequest> = requests.iter().map(|r| r.request.clone()).collect();
            let report =
                match run_last_byte_race(&race, policy, store, &options, GROUP_RESPONSE_TIMEOUT)
                    .await
                {
                    Ok(report) => report,
                    Err(e) => {
                        let http1_may_work = matches!(e, ReplayError::Http2(_));
                        return (0..requests.len())
                            .map(|i| GroupSendOutcome {
                                http1_may_work,
                                ..GroupSendOutcome::failed(i, e.to_string())
                            })
                            .collect();
                    }
                };
            let release = report.release;
            let version = match release {
                RaceRelease::Http2 { .. } => HttpVersion::Http2,
                RaceRelease::LastByte { .. } => HttpVersion::Http11,
            };
            let mut raced = report.outcomes;
            raced.sort_by_key(|o| o.index);
            let mut out = Vec::with_capacity(raced.len());
            for o in raced {
                let (Some(req), Some(status_code), Some(traffic_id), None) =
                    (requests.get(o.index), o.status_code, o.traffic_id, &o.error)
                else {
                    let mut failed = GroupSendOutcome::failed(
                        o.index,
                        o.error.unwrap_or_else(|| "no response".to_string()),
                    );
                    failed.release = Some(release.clone());
                    out.push(failed);
                    continue;
                };
                let first = ReplayResponse {
                    traffic_id,
                    status_code,
                    headers: HeaderList::new(),
                    body: Vec::new(),
                    body_utf8: String::new(),
                    duration_ms: o.response_ms,
                    http_version: version,
                    connection_reused: false,
                    withheld: None,
                };
                let mut outcome = follow_raced(o.index, req, first, policy, store, &options)
                    .await
                    .unwrap_or_else(|e| GroupSendOutcome::failed(o.index, e));
                outcome.release = Some(release.clone());
                out.push(outcome);
            }
            out
        }
        GroupSendMode::SingleConnection => {
            single_connection(requests, policy, store, &options).await
        }
    }
}

/// A raced response's redirect chain: the race released only the first requests together,
/// so the redirects after them go one after another on connections of their own. The
/// response headers are read back from the row the race recorded.
async fn follow_raced(
    index: usize,
    req: &GroupRequest,
    mut first: ReplayResponse,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    options: &ReplayOptions<'_>,
) -> Result<GroupSendOutcome, String> {
    if is_redirect_status(first.status_code) {
        let row = store
            .get_traffic_by_id(first.traffic_id)
            .map_err(|e| e.to_string())?
            .ok_or("the raced response is not in History")?;
        first.headers = HeaderList::from_json(&row.response_headers_json)
            .map_err(|e| format!("the raced response's headers are unreadable: {e}"))?;
    }
    let chain = follow_redirects_from(
        req.request.clone(),
        first,
        policy,
        store,
        options.clone(),
        req.rules(),
    )
    .await;
    Ok(GroupSendOutcome::of_chain(index, chain))
}

/// What a request on the group's connection leaves of the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnAfter {
    Open,
    /// Nothing more goes on it; `sent` when this request went out first.
    Closed {
        sent: bool,
    },
}

/// Send `p` on `conn` and record the exchange; the response is scrubbed of every secret in
/// `redactors` first. Gives the hop and the response headers, and what is left of `conn`.
async fn exchange(
    conn: &mut RawConn,
    target: &RawTarget,
    p: &Prepared,
    redactors: &[&protect::ResponseRedactor],
    store: &WorkspaceStore,
    options: &ReplayOptions<'_>,
) -> (Result<(GroupHop, HeaderList), String>, ConnAfter) {
    let bytes = match serialize_request(&p.wire, target) {
        Ok(b) => b,
        Err(e) => return (Err(e.to_string()), ConnAfter::Open),
    };
    let _slot = match options.pipeline {
        Some(pipeline) => Some(pipeline.pace_egress(&target.host_port).await),
        None => None,
    };
    let started = Instant::now();
    let lost = |e: ReplayError| {
        unanswered(&p.record, store, options, started, &e);
        e.to_string()
    };
    if let Err(e) = conn.write(&bytes).await {
        return (Err(lost(e)), ConnAfter::Closed { sent: false });
    }
    let head_only = p.record.method.eq_ignore_ascii_case("HEAD");
    let mut resp = match conn
        .read_final_response(GROUP_RESPONSE_TIMEOUT, head_only)
        .await
    {
        Ok(resp) => resp,
        Err(e) => {
            let e = ReplayError::Transport(e.to_string());
            return (Err(lost(e)), ConnAfter::Closed { sent: true });
        }
    };
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mut withheld = String::new();
    for redactor in redactors {
        if let Some(reason) =
            crate::redact_response_with_vault(redactor, &mut resp.headers, &mut resp.body)
        {
            withheld = reason;
        }
    }
    if let Some(pipeline) = options.pipeline {
        pipeline.record_egress_status(
            &target.host_port,
            resp.status,
            resp.headers.get("retry-after"),
        );
    }
    // A body cut at the cap leaves its rest in the stream: anything read after it, a
    // response or a redirect's `Location`, would be made of those bytes.
    let after = if !resp.reusable || asks_to_close(&resp.headers) {
        ConnAfter::Closed { sent: true }
    } else {
        ConnAfter::Open
    };
    if let Some(pipeline) = options.pipeline
        && let Err(e) = answer_through_pipeline(pipeline, target, &p.record, &mut resp).await
    {
        return (Err(e), after);
    }
    let recorded = record_exchange(
        store,
        options.blobs,
        options.bus,
        options.tool_source.clone(),
        target,
        &p.record,
        &resp,
        duration_ms,
        withheld,
    )
    .map(|traffic_id| {
        (
            GroupHop {
                method: p.record.method.clone(),
                url: p.record.url.clone(),
                status_code: resp.status,
                traffic_id,
                duration_ms,
                http_version: HttpVersion::Http11,
            },
            resp.headers,
        )
    })
    .map_err(|e| e.to_string());
    (recorded, after)
}

/// Put in History that `req`, a send of the group, got no answer because of `err`.
fn unanswered(
    req: &ReplayRequest,
    store: &WorkspaceStore,
    options: &ReplayOptions<'_>,
    started: Instant,
    err: &ReplayError,
) {
    let Ok(url) = Url::parse(&req.url) else {
        return;
    };
    let host_port = format!(
        "{}:{}",
        url.host_str().unwrap_or_default(),
        url.port_or_known_default().unwrap_or_default()
    );
    Attempt {
        store,
        blobs: options.blobs,
        bus: options.bus,
        tool: options.tool_source.traffic_tool(),
        scheme: url.scheme(),
        host_port: &host_port,
        method: &req.method,
        path: &typed_request_target(&req.url),
        headers: &req.headers,
        body: &req.body,
        redactor: None,
        started,
        armed: false,
        row: None,
    }
    .failed(err);
}

fn not_sent(closed_after: usize) -> String {
    format!("not sent: the server closed the connection after request {closed_after}")
}

async fn single_connection(
    requests: &[GroupRequest],
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    options: &ReplayOptions<'_>,
) -> Vec<GroupSendOutcome> {
    let all_failed = |why: String| -> Vec<GroupSendOutcome> {
        (0..requests.len())
            .map(|i| GroupSendOutcome::failed(i, why.clone()))
            .collect()
    };
    let Some(first) = requests.first().map(|r| &r.request) else {
        return Vec::new();
    };
    let origin = |req: &ReplayRequest| Url::parse(&req.url).ok().map(|u| u.origin());
    let Some(first_origin) = origin(first) else {
        return all_failed(format!("'{}' is not a URL", first.url));
    };
    if requests
        .iter()
        .any(|r| origin(&r.request).as_ref() != Some(&first_origin))
    {
        return all_failed(
            "a single connection carries requests to one origin; these go to several".into(),
        );
    }
    // Every request is scope-checked before anything is sent.
    for req in requests.iter().map(|r| &r.request) {
        if let PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } =
            policy.evaluate_url(&req.url, risk_of(req))
        {
            return all_failed(reason);
        }
    }
    let risk = if requests
        .iter()
        .any(|r| risk_of(&r.request) == ActionRisk::Active)
    {
        ActionRisk::Active
    } else {
        ActionRisk::Passive
    };
    let upstream = match Upstream::given_or_saved(options.upstream, store) {
        Ok(upstream) => upstream,
        Err(e) => return all_failed(ReplayError::Upstream(e).to_string()),
    };
    let started = Instant::now();
    let resolved = RawTarget::resolve(
        &first.url,
        policy,
        &upstream,
        options.pipeline,
        risk,
        // Nothing was filled in yet: the requests hold their handles.
        |err| {
            for r in requests {
                unanswered(&r.request, store, options, started, err);
            }
        },
    )
    .await;
    let target = match resolved {
        Ok(target) => target,
        Err(e) => return all_failed(e.to_string()),
    };
    // Every request is prepared first, so each response can be scrubbed of the secrets of
    // the whole group: a server may echo request 1's secret in response 3.
    let mut prepared: Vec<Result<Prepared, String>> = Vec::with_capacity(requests.len());
    for r in requests {
        let written = written_by(&r.request);
        prepared.push(prepare(&r.request, written, policy, options).await);
    }
    // One lease for the connection's life, as a single send holds one for its request.
    let _lease = match options.pipeline {
        Some(pipeline) => match pipeline.acquire_lease(
            &target.host_port,
            options.actor_label,
            // The most any of them may change, as the hooks left them.
            prepared
                .iter()
                .filter_map(|p| p.as_ref().ok().map(|p| p.wire.method.as_str()))
                .find(|m| ActionRisk::from_http_method(m) != ActionRisk::Passive)
                .unwrap_or("GET"),
        ) {
            Ok(guard) => guard,
            Err(reason) => return all_failed(reason),
        },
        None => None,
    };
    let started = Instant::now();
    let mut conn = match target.connect().await {
        Ok(c) => c,
        Err(e) => {
            for p in prepared.iter().flatten() {
                unanswered(&p.record, store, options, started, &e);
            }
            return all_failed(e.to_string());
        }
    };
    let redactors: Vec<&protect::ResponseRedactor> = prepared
        .iter()
        .filter_map(|p| p.as_ref().ok()?.injected.as_ref())
        .map(|i| &i.redactor)
        .collect();
    let chains = Chains {
        target: &target,
        origin: &first_origin,
        redactors: &redactors,
        policy,
        store,
        options,
    };
    let mut out = Vec::with_capacity(requests.len());
    let mut closed_after: Option<usize> = None;
    for ((index, prepared), req) in prepared.iter().enumerate().zip(requests) {
        if let Some(n) = closed_after {
            out.push(GroupSendOutcome::failed(index, not_sent(n)));
            continue;
        }
        let prepared = match prepared {
            Ok(prepared) => prepared,
            Err(e) => {
                out.push(GroupSendOutcome::failed(index, e.clone()));
                continue;
            }
        };
        let (result, after) =
            exchange(&mut conn, &target, prepared, &redactors, store, options).await;
        if let ConnAfter::Closed { sent } = after {
            closed_after = Some(if sent { index + 1 } else { index });
        }
        let (hop, headers) = match result {
            Ok(exchanged) => exchanged,
            Err(e) => {
                out.push(GroupSendOutcome::failed(index, e));
                continue;
            }
        };
        out.push(
            chains
                .follow(index, req, hop, headers, &mut conn, &mut closed_after)
                .await,
        );
    }
    out
}

/// What following redirects on a single connection needs besides the connection.
struct Chains<'a, 'o> {
    target: &'a RawTarget,
    /// The connection's origin.
    origin: &'a Origin,
    /// Every secret of the group.
    redactors: &'a [&'a protect::ResponseRedactor],
    policy: &'a ScopePolicy,
    store: &'a WorkspaceStore,
    options: &'a ReplayOptions<'o>,
}

impl Chains<'_, '_> {
    /// Request `index`'s redirect chain after its first exchange `hop`. A hop to the
    /// connection's origin goes on the connection, prepared as the group's requests are; a
    /// hop elsewhere goes out on its own connection as a single send's hop does, except when
    /// the group holds vault secrets: that response could not be scrubbed of them, so the
    /// chain stops there as [`RedirectStop::CrossHost`].
    async fn follow(
        &self,
        index: usize,
        req: &GroupRequest,
        hop: GroupHop,
        mut headers: HeaderList,
        conn: &mut RawConn,
        closed_after: &mut Option<usize>,
    ) -> GroupSendOutcome {
        let mut outcome = GroupSendOutcome {
            index,
            hops: vec![hop],
            stop: RedirectStop::Final,
            error: None,
            release: None,
            http1_may_work: false,
        };
        let mut current = req.request.clone();
        // What a redirect may fill: the address and new cookies are the server's.
        let written = written_by(&req.request).without_url();
        loop {
            let status = outcome.hops.last().map_or(0, |h| h.status_code);
            let next = match next_hop(
                &current,
                status,
                &headers,
                req.rules(),
                self.policy,
                outcome.hops.len(),
            ) {
                NextHop::Stop(stop) => {
                    outcome.stop = stop;
                    return outcome;
                }
                NextHop::Follow(next) => next,
            };
            let on_conn = Url::parse(&next.url).is_ok_and(|u| u.origin() == *self.origin);
            let sent = if on_conn {
                self.on_conn(index, &next, written.clone(), conn, closed_after)
                    .await
            } else if !self.redactors.is_empty() {
                outcome.stop = RedirectStop::CrossHost;
                return outcome;
            } else {
                replay_written(
                    &next,
                    self.policy,
                    self.store,
                    self.options.clone(),
                    written.clone(),
                )
                .await
                .map(|resp| (GroupHop::of(&next, &resp), resp.headers))
                .map_err(|e| e.to_string())
            };
            match sent {
                Ok((hop, next_headers)) => {
                    outcome.hops.push(hop);
                    headers = next_headers;
                    current = next;
                }
                Err(e) => {
                    outcome.stop = RedirectStop::Failed;
                    outcome.error = Some(e);
                    return outcome;
                }
            }
        }
    }

    async fn on_conn(
        &self,
        index: usize,
        next: &ReplayRequest,
        written: WrittenHandles,
        conn: &mut RawConn,
        closed_after: &mut Option<usize>,
    ) -> Result<(GroupHop, HeaderList), String> {
        if let Some(n) = *closed_after {
            return Err(not_sent(n));
        }
        let p = prepare(next, written, self.policy, self.options).await?;
        let mut redactors = self.redactors.to_vec();
        redactors.extend(p.injected.as_ref().map(|i| &i.redactor));
        let (result, after) =
            exchange(conn, self.target, &p, &redactors, self.store, self.options).await;
        if after != ConnAfter::Open {
            *closed_after = Some(index + 1);
        }
        result
    }
}

fn written_by(req: &ReplayRequest) -> WrittenHandles {
    WrittenHandles::of(&req.url, &req.headers, &req.body)
}

/// `req` after the pipeline's identity, session and request hooks, on the same origin and with
/// a target that can be sent. What the hooks made of it is still to be checked against scope.
pub(crate) async fn through_pipeline(
    req: &ReplayRequest,
    pipeline: &ProxyPipelineControls,
) -> Result<ReplayRequest, String> {
    let url = Url::parse(&req.url).map_err(|e| format!("'{}' is not a URL: {e}", req.url))?;
    let path = typed_request_target(&req.url);
    let hook = HookHttpRequest {
        method: req.method.clone(),
        scheme: url.scheme().to_string(),
        host: url.host_str().map_or_else(String::new, |h| {
            url.port_or_known_default()
                .map_or_else(|| h.to_string(), |p| format!("{h}:{p}"))
        }),
        path: path.clone(),
        headers: req.headers.clone(),
        body: req.body.clone(),
    };
    let hook = pipeline
        .prepare_request(req.url.clone(), hook)
        .await
        .map_err(|e| format!("request hook error: {e}"))?;
    validate_request_target_path(&hook.path)?;
    Ok(ReplayRequest {
        method: hook.method,
        url: if hook.path == path {
            req.url.clone()
        } else {
            format!("{}{}", url.origin().ascii_serialization(), hook.path)
        },
        headers: hook.headers,
        body: hook.body,
    })
}

/// `resp`, already scrubbed of secrets, after the pipeline's response hooks and session jar.
pub(crate) async fn answer_through_pipeline(
    pipeline: &ProxyPipelineControls,
    target: &RawTarget,
    req: &ReplayRequest,
    resp: &mut RawResponse,
) -> Result<(), String> {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(0));
    let hook = HookHttpResponse {
        method: req.method.clone(),
        host: target.host_port.clone(),
        path: typed_request_target(&req.url),
        status_code: resp.status,
        headers: std::mem::take(&mut resp.headers),
        body: std::mem::take(&mut resp.body),
    };
    let hook = pipeline
        .process_response(&target.host, hook, now_ms)
        .await
        .map_err(|e| format!("response hook error: {e}"))?;
    resp.status = hook.status_code;
    resp.headers = hook.headers;
    resp.body = hook.body;
    Ok(())
}

/// `req` as a single send would put it on the wire: through the pipeline's scope, identity,
/// session and request hooks, scope-checked again with the method the hooks left, its
/// origin-form target checked, then its vault placeholders filled in. Gives the request to
/// record (placeholders kept, as a single send records it) and the one to send, which must
/// stay on the connection's origin.
async fn prepare(
    req: &ReplayRequest,
    mut written: WrittenHandles,
    policy: &ScopePolicy,
    options: &ReplayOptions<'_>,
) -> Result<Prepared, String> {
    let url = Url::parse(&req.url).map_err(|e| format!("'{}' is not a URL: {e}", req.url))?;
    let origin = url.origin();
    let mut out = req.clone();
    out.headers.remove("connection");
    // A marker stands for a session and is never sent.
    crate::login::wire::strip_markers(&mut out.url, &mut out.headers, &mut out.body);
    if let Some(pipeline) = options.pipeline {
        let given = WrittenHandles::of(&out.url, &out.headers, &out.body);
        out = through_pipeline(&out, pipeline).await?;
        out.headers.remove("connection");
        written.add_changes(
            &given,
            &WrittenHandles::of(&out.url, &out.headers, &out.body),
        );
    } else {
        validate_request_target_path(&typed_request_target(&out.url))?;
    }
    if let PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } =
        evaluate_typed_url(policy, &out.url, risk_of(&out))
    {
        return Err(reason);
    }
    let Some(broker) = options.vault_broker else {
        if holds_handle(&out.url, &out.headers, &out.body) {
            return Err(ReplayError::Vault(NO_VAULT.into()).to_string());
        }
        return Ok(Prepared {
            wire: out.clone(),
            record: out,
            injected: None,
        });
    };
    let mut injected = broker
        .inject_http_request(
            options.actor_label,
            &out.method,
            &out.url,
            &out.headers,
            &out.body,
            policy,
            options.bus,
            &written,
        )
        .map_err(|e| match vault_refusal(e) {
            ReplayError::PolicyDenied(reason) => reason,
            other => other.to_string(),
        })?;
    let wire_origin = Url::parse(&injected.url).ok().map(|u| u.origin());
    if wire_origin.as_ref() != Some(&origin) {
        return Err(
            "a vault secret moved the request to another origin than the connection's".into(),
        );
    }
    let mut wire = ReplayRequest {
        method: out.method.clone(),
        url: std::mem::take(&mut injected.url),
        headers: std::mem::take(&mut injected.headers),
        body: std::mem::take(&mut injected.body),
    };
    wire.headers.remove("connection");
    Ok(Prepared {
        record: out,
        wire,
        injected: Some(injected),
    })
}

/// One request of a single-connection group, ready to go.
struct Prepared {
    /// As History records it: vault placeholders, not secrets.
    record: ReplayRequest,
    /// As it goes on the wire.
    wire: ReplayRequest,
    /// What the vault filled in; its redactor scrubs secrets the response echoes before it is
    /// recorded.
    injected: Option<protect::InjectedHttpRequest>,
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use domain::HeaderList;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    /// Every path a [`keep_alive_server`] read, in order.
    type Paths = Arc<std::sync::Mutex<Vec<String>>>;

    /// Answers every request on a connection with `<connection number>:<path>`, keeping the
    /// connection open, and counts connections. `/close` and `/close-list` ask to close
    /// (the second as `keep-alive, close`); `/interim` sends `100` and `103` first; `/huge`
    /// sends a body past the read cap whose tail reads as a redirect.
    async fn keep_alive_server() -> std::io::Result<(std::net::SocketAddr, Arc<AtomicUsize>, Paths)>
    {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let connections = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&connections);
        let paths: Paths = Arc::default();
        let log = Arc::clone(&paths);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
                let seen = Arc::clone(&log);
                tokio::spawn(async move {
                    let mut pending = Vec::new();
                    let mut buf = [0_u8; 4096];
                    loop {
                        let Ok(read) = sock.read(&mut buf).await else {
                            return;
                        };
                        if read == 0 {
                            return;
                        }
                        pending.extend_from_slice(&buf[..read]);
                        while let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&pending[..end]).to_string();
                            pending.drain(..end + 4);
                            let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                            if let Ok(mut log) = seen.lock() {
                                log.push(path.clone());
                            }
                            let body = if path == "/huge" {
                                // Past the read cap, the body holds what reads as a redirect.
                                let mut body = "a".repeat(crate::raw_http::MAX_RAW_RESPONSE_BYTES);
                                body.push_str("HTTP/1.1 302 Found\r\nLocation: /leftover\r\nContent-Length: 0\r\n\r\n");
                                body
                            } else {
                                format!("{n}:{path}")
                            };
                            let close = match path.as_str() {
                                "/close" => "Connection: close\r\n",
                                "/close-list" => "Connection: keep-alive, close\r\n",
                                _ => "",
                            };
                            let interim = if path == "/interim" {
                                "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n"
                            } else {
                                ""
                            };
                            let resp = format!(
                                "{interim}HTTP/1.1 200 OK\r\n{close}Content-Length: {}\r\n\r\n{body}",
                                body.len()
                            );
                            if sock.write_all(resp.as_bytes()).await.is_err() || !close.is_empty() {
                                return;
                            }
                        }
                    }
                });
            }
        });
        Ok((addr, connections, paths))
    }

    fn get(addr: std::net::SocketAddr, path: &str) -> ReplayRequest {
        ReplayRequest {
            method: "GET".into(),
            url: format!("http://{addr}{path}"),
            headers: HeaderList::new(),
            body: Vec::new(),
        }
    }

    #[tokio::test]
    async fn interim_responses_are_skipped_and_each_request_gets_its_own_answer()
    -> Result<(), Box<dyn std::error::Error>> {
        let (addr, connections, _) = keep_alive_server().await?;
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let out = send_group(
            &plain([get(addr, "/interim"), get(addr, "/b")]),
            GroupSendMode::SingleConnection,
            &policy,
            &store,
            ReplayOptions::default(),
        )
        .await;
        assert_eq!(
            out.iter()
                .map(GroupSendOutcome::status_code)
                .collect::<Vec<_>>(),
            [Some(200), Some(200)],
            "{out:?}"
        );
        assert_eq!(bodies(&store, &out), ["/interim", "/b"]);
        assert_eq!(connections.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[tokio::test]
    async fn close_in_a_connection_token_list_ends_the_connection()
    -> Result<(), Box<dyn std::error::Error>> {
        let (addr, _, paths) = keep_alive_server().await?;
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let out = send_group(
            &plain([get(addr, "/close-list"), get(addr, "/after")]),
            GroupSendMode::SingleConnection,
            &policy,
            &store,
            ReplayOptions::default(),
        )
        .await;
        assert_eq!(out[0].status_code(), Some(200));
        assert!(
            out[1]
                .error
                .as_deref()
                .is_some_and(|e| e.contains("not sent")),
            "{out:?}"
        );
        let paths = paths.lock().map(|p| p.clone()).unwrap_or_default();
        assert_eq!(paths, ["/close-list"]);
        Ok(())
    }

    #[tokio::test]
    async fn a_body_cut_at_the_cap_ends_the_connection_and_its_rest_is_never_read()
    -> Result<(), Box<dyn std::error::Error>> {
        let (addr, _, paths) = keep_alive_server().await?;
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let follow = |path: &str| GroupRequest {
            request: get(addr, path),
            redirect: RedirectMode::Always,
            redirect_cookies: true,
        };
        let out = send_group(
            &[follow("/huge"), follow("/after")],
            GroupSendMode::SingleConnection,
            &policy,
            &store,
            ReplayOptions::default(),
        )
        .await;
        assert_eq!(out[0].status_code(), Some(200), "{out:?}");
        assert_eq!(out[0].hops.len(), 1);
        assert!(
            out[1]
                .error
                .as_deref()
                .is_some_and(|e| e.contains("not sent")),
            "{out:?}"
        );
        let paths = paths.lock().map(|p| p.clone()).unwrap_or_default();
        assert_eq!(paths, ["/huge"], "no hop parsed from the cut body's rest");
        Ok(())
    }

    /// The requests as a group whose tabs do not follow redirects.
    fn plain(reqs: impl AsRef<[ReplayRequest]>) -> Vec<GroupRequest> {
        reqs.as_ref()
            .iter()
            .map(|request| GroupRequest {
                request: request.clone(),
                redirect: RedirectMode::Never,
                redirect_cookies: true,
            })
            .collect()
    }

    /// Every request head a [`redirect_server`] read, with its connection number.
    type Heads = Arc<std::sync::Mutex<Vec<(usize, String)>>>;

    /// Keeps connections open. `/same` redirects to `/landing` and sets `sid=1`; `/cross`
    /// redirects to the same server under `localhost`; anything else answers 200.
    async fn redirect_server() -> std::io::Result<(std::net::SocketAddr, Heads)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let heads: Heads = Arc::default();
        let log = Arc::clone(&heads);
        let connections = Arc::new(AtomicUsize::new(0));
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let n = connections.fetch_add(1, Ordering::SeqCst) + 1;
                let log = Arc::clone(&log);
                tokio::spawn(async move {
                    let mut pending = Vec::new();
                    let mut buf = [0_u8; 4096];
                    loop {
                        let Ok(read) = sock.read(&mut buf).await else {
                            return;
                        };
                        if read == 0 {
                            return;
                        }
                        pending.extend_from_slice(&buf[..read]);
                        while let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&pending[..end]).to_string();
                            pending.drain(..end + 4);
                            let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                            if let Ok(mut log) = log.lock() {
                                log.push((n, head));
                            }
                            let resp = match path.as_str() {
                                "/same" => "HTTP/1.1 302 Found\r\nLocation: /landing\r\nSet-Cookie: sid=1\r\nContent-Length: 0\r\n\r\n".to_string(),
                                "/cross" => format!(
                                    "HTTP/1.1 302 Found\r\nLocation: http://localhost:{}/landing\r\nContent-Length: 0\r\n\r\n",
                                    addr.port()
                                ),
                                _ => "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_string(),
                            };
                            if sock.write_all(resp.as_bytes()).await.is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });
        Ok((addr, heads))
    }

    #[tokio::test]
    async fn every_group_mode_follows_redirects_as_a_single_send_does()
    -> Result<(), Box<dyn std::error::Error>> {
        for mode in [
            GroupSendMode::SingleConnection,
            GroupSendMode::SeparateConnections,
            GroupSendMode::Parallel,
        ] {
            for redirect in [
                RedirectMode::Never,
                RedirectMode::SameHost,
                RedirectMode::Always,
            ] {
                let (addr, heads) = redirect_server().await?;
                let store = WorkspaceStore::open_in_memory()?;
                let policy = ScopePolicy::new(
                    vec![addr.to_string(), format!("localhost:{}", addr.port())],
                    vec![],
                    true,
                );
                let with_credentials = |path: &str| {
                    let mut req = get(addr, path);
                    for (k, v) in [
                        ("Authorization", "Bearer t"),
                        ("Cookie", "s=1"),
                        ("Accept", "text/plain"),
                    ] {
                        req.headers.push(k, v);
                    }
                    GroupRequest {
                        request: req,
                        redirect,
                        redirect_cookies: true,
                    }
                };
                let group = [with_credentials("/same"), with_credentials("/cross")];
                let out = send_group(&group, mode, &policy, &store, ReplayOptions::default()).await;
                let label = format!("{mode:?} {redirect:?}: {out:?}");
                let statuses =
                    |o: &GroupSendOutcome| o.hops.iter().map(|h| h.status_code).collect::<Vec<_>>();
                let heads = heads.lock().map(|h| h.clone()).unwrap_or_default();
                let landing: Vec<&(usize, String)> = heads
                    .iter()
                    .filter(|(_, h)| h.starts_with("GET /landing "))
                    .collect();
                if redirect == RedirectMode::Never {
                    assert!(out.iter().all(|o| statuses(o) == [302]), "{label}");
                    assert!(out.iter().all(|o| o.stop == RedirectStop::NotFollowed));
                    assert!(landing.is_empty(), "{label}");
                    continue;
                }
                assert_eq!(statuses(&out[0]), [302, 200], "{label}");
                assert!(out[0].hops[1].url.ends_with("/landing"), "{label}");
                let same = landing
                    .iter()
                    .find(|(_, h)| h.contains("Bearer t"))
                    .ok_or_else(|| format!("same-origin hop keeps credentials: {label}"))?;
                assert!(same.1.contains("sid=1"), "the cookie set goes on: {label}");
                if mode == GroupSendMode::SingleConnection {
                    let first = heads
                        .iter()
                        .find(|(_, h)| h.starts_with("GET /same "))
                        .map(|(n, _)| *n);
                    assert_eq!(first, Some(same.0), "same-origin hop on the connection");
                }
                if redirect == RedirectMode::SameHost {
                    assert_eq!(statuses(&out[1]), [302], "{label}");
                    assert_eq!(out[1].stop, RedirectStop::CrossHost);
                    assert_eq!(landing.len(), 1, "{label}");
                    continue;
                }
                assert_eq!(statuses(&out[1]), [302, 200], "{label}");
                assert!(
                    out[1].hops[1].url.starts_with("http://localhost:"),
                    "{label}"
                );
                let cross = landing
                    .iter()
                    .find(|(_, h)| !h.contains("Bearer t"))
                    .ok_or_else(|| format!("cross-origin hop: {label}"))?;
                let lower = cross.1.to_ascii_lowercase();
                assert!(
                    !lower.contains("cookie") && !lower.contains("authorization"),
                    "{label}"
                );
                assert!(
                    lower.contains("accept: text/plain"),
                    "portable headers go on: {label}"
                );
                if mode == GroupSendMode::SingleConnection {
                    assert_ne!(Some(cross.0), heads.first().map(|(n, _)| *n), "{label}");
                }
                for id in out.iter().flat_map(|o| o.hops.iter().map(|h| h.traffic_id)) {
                    assert!(store.get_traffic_by_id(id)?.is_some(), "hop {id} recorded");
                }
            }
        }
        Ok(())
    }

    fn bodies(store: &WorkspaceStore, out: &[GroupSendOutcome]) -> Vec<String> {
        out.iter()
            .map(|o| {
                o.traffic_id()
                    .and_then(|id| store.get_traffic_by_id(id).ok().flatten())
                    .map(|t| t.path)
                    .unwrap_or_default()
            })
            .collect()
    }

    #[tokio::test]
    async fn single_connection_reuses_one_connection_and_records_each_exchange()
    -> Result<(), Box<dyn std::error::Error>> {
        let (addr, connections, _) = keep_alive_server().await?;
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let reqs = [get(addr, "/a"), get(addr, "/b"), get(addr, "/c")];
        let out = send_group(
            &plain(&reqs),
            GroupSendMode::SingleConnection,
            &policy,
            &store,
            ReplayOptions::default(),
        )
        .await;
        assert!(out.iter().all(|o| o.status_code() == Some(200)), "{out:?}");
        assert_eq!(connections.load(Ordering::SeqCst), 1);
        assert_eq!(bodies(&store, &out), ["/a", "/b", "/c"]);

        let separate = send_group(
            &plain(&reqs),
            GroupSendMode::SeparateConnections,
            &policy,
            &store,
            ReplayOptions::default(),
        )
        .await;
        assert!(separate.iter().all(|o| o.status_code() == Some(200)));
        assert_eq!(connections.load(Ordering::SeqCst), 4);
        Ok(())
    }

    #[tokio::test]
    async fn single_connection_stops_after_close_and_refuses_mixed_or_out_of_scope_groups()
    -> Result<(), Box<dyn std::error::Error>> {
        let (addr, _, _) = keep_alive_server().await?;
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let out = send_group(
            &plain([get(addr, "/close"), get(addr, "/after")]),
            GroupSendMode::SingleConnection,
            &policy,
            &store,
            ReplayOptions::default(),
        )
        .await;
        assert_eq!(out[0].status_code(), Some(200));
        assert!(
            out[1]
                .error
                .as_deref()
                .is_some_and(|e| e.contains("closed"))
        );

        let mut elsewhere = get(addr, "/x");
        elsewhere.url = format!("http://localhost:{}/x", addr.port());
        let mixed = send_group(
            &plain([get(addr, "/a"), elsewhere]),
            GroupSendMode::SingleConnection,
            &policy,
            &store,
            ReplayOptions::default(),
        )
        .await;
        assert!(
            mixed
                .iter()
                .all(|o| o.error.is_some() && o.traffic_id().is_none())
        );

        let narrow = ScopePolicy::new(vec!["example.invalid".to_string()], vec![], true);
        let denied = send_group(
            &plain([get(addr, "/a")]),
            GroupSendMode::SingleConnection,
            &narrow,
            &store,
            ReplayOptions::default(),
        )
        .await;
        assert!(denied[0].error.is_some());
        Ok(())
    }

    #[derive(Debug)]
    struct BadPath;

    impl crate::egress::RequestResponseHook for BadPath {
        fn on_request(&self, req: &mut HookHttpRequest) -> Result<(), String> {
            req.path = "/bad path".to_string();
            Ok(())
        }
        fn on_response(&self, _: &mut crate::egress::HookHttpResponse) -> Result<(), String> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn single_connection_is_paced_and_checks_each_target()
    -> Result<(), Box<dyn std::error::Error>> {
        let (addr, _, _) = keep_alive_server().await?;
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let pacer = policy::EgressPacer::new(policy::PaceConfig {
            requests_per_second: 4.0,
            burst: 1.0,
        });
        let paced = crate::ProxyPipelineControls::default().with_pacer(Arc::new(pacer));
        let started = Instant::now();
        let out = send_group(
            &plain([get(addr, "/a"), get(addr, "/b"), get(addr, "/c")]),
            GroupSendMode::SingleConnection,
            &policy,
            &store,
            ReplayOptions {
                pipeline: Some(&paced),
                ..ReplayOptions::default()
            },
        )
        .await;
        assert!(out.iter().all(|o| o.status_code() == Some(200)), "{out:?}");
        assert!(
            started.elapsed() >= Duration::from_millis(400),
            "three sends at 4 a second with a burst of 1 wait twice: {:?}",
            started.elapsed()
        );

        let hooked = crate::ProxyPipelineControls::default().with_hooks(Arc::new(BadPath));
        let out = send_group(
            &plain([get(addr, "/a")]),
            GroupSendMode::SingleConnection,
            &policy,
            &store,
            ReplayOptions {
                pipeline: Some(&hooked),
                ..ReplayOptions::default()
            },
        )
        .await;
        assert!(out[0].traffic_id().is_none(), "{out:?}");
        assert!(out[0].error.is_some());
        Ok(())
    }

    #[derive(Debug)]
    struct ToPost;

    impl crate::egress::RequestResponseHook for ToPost {
        fn on_request(&self, req: &mut HookHttpRequest) -> Result<(), String> {
            req.method = "POST".to_string();
            Ok(())
        }
        fn on_response(&self, _: &mut crate::egress::HookHttpResponse) -> Result<(), String> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn the_scope_sees_the_method_the_hooks_leave() -> Result<(), Box<dyn std::error::Error>> {
        let (addr, _, _) = keep_alive_server().await?;
        let store = WorkspaceStore::open_in_memory()?;
        // Passive requests only: the hook's POST is active and must be refused.
        let passive_only =
            ScopePolicy::new(vec![addr.to_string()], vec![], true).with_passive_only_lock(true);
        let hooked = crate::ProxyPipelineControls::default().with_hooks(Arc::new(ToPost));
        let out = send_group(
            &plain([get(addr, "/a")]),
            GroupSendMode::SingleConnection,
            &passive_only,
            &store,
            ReplayOptions {
                pipeline: Some(&hooked),
                ..ReplayOptions::default()
            },
        )
        .await;
        assert!(out[0].traffic_id().is_none(), "{out:?}");
        assert!(out[0].error.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn vault_placeholders_are_filled_on_the_wire_and_kept_in_history()
    -> Result<(), Box<dyn std::error::Error>> {
        use protect::{AccessBundle, AgentVaultBroker, SecretVault};
        let (addr, seen) = header_echo_server().await?;
        let mut vault = SecretVault::generate_ephemeral();
        vault.put_secret(
            "engagement",
            "api",
            "key",
            "s3cr3t-token",
            AccessBundle::for_http(
                vec!["127.0.0.1".to_string(), addr.to_string()],
                vec!["GET".to_string()],
                vec!["/api".to_string()],
            ),
        )?;
        let broker = AgentVaultBroker::new(vault);
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let mut req = get(addr, "/api/me");
        req.headers
            .push("Authorization", "Bearer {{vault:engagement/api/key}}");
        let out = send_group(
            &plain([req]),
            GroupSendMode::SingleConnection,
            &policy,
            &store,
            ReplayOptions {
                vault_broker: Some(&broker),
                ..ReplayOptions::default()
            },
        )
        .await;
        assert_eq!(out[0].status_code(), Some(200), "{out:?}");
        let wire = seen.lock().map(|s| s.clone()).unwrap_or_default();
        assert!(wire.contains("Bearer s3cr3t-token"), "{wire}");
        let id = out[0].traffic_id().ok_or("recorded")?;
        let row = store.get_traffic_by_id(id)?.ok_or("row")?;
        let recorded = format!("{row:?}");
        assert!(
            !recorded.contains("s3cr3t-token"),
            "the secret stays out of History"
        );
        Ok(())
    }

    #[tokio::test]
    async fn every_response_is_scrubbed_of_every_secret_of_the_group()
    -> Result<(), Box<dyn std::error::Error>> {
        use protect::{AccessBundle, AgentVaultBroker, SecretVault};
        let addr = previous_auth_server().await?;
        let mut vault = SecretVault::generate_ephemeral();
        vault.put_secret(
            "engagement",
            "api",
            "key",
            "s3cr3t-token",
            AccessBundle::for_http(
                vec!["127.0.0.1".to_string(), addr.to_string()],
                vec!["GET".to_string()],
                vec!["/api".to_string()],
            ),
        )?;
        let broker = AgentVaultBroker::new(vault);
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let mut first = get(addr, "/api/one");
        first
            .headers
            .push("Authorization", "Bearer {{vault:engagement/api/key}}");
        let group = [first, get(addr, "/api/two")];
        let options = || ReplayOptions {
            vault_broker: Some(&broker),
            ..ReplayOptions::default()
        };
        let out = send_group(
            &plain(&group),
            GroupSendMode::SingleConnection,
            &policy,
            &store,
            options(),
        )
        .await;
        assert!(out.iter().all(|o| o.status_code() == Some(200)), "{out:?}");
        // Response 2 echoes request 1's Authorization in X-Echo.
        let id = out[1].traffic_id().ok_or("recorded")?;
        let row = format!("{:?}", store.get_traffic_by_id(id)?.ok_or("row")?);
        assert!(row.contains("X-Echo") || row.contains("x-echo"), "{row}");
        assert!(!row.contains("s3cr3t-token"), "{row}");

        for mode in [GroupSendMode::SeparateConnections, GroupSendMode::Parallel] {
            let refused = send_group(&plain(&group), mode, &policy, &store, options()).await;
            assert!(
                refused
                    .iter()
                    .all(|o| o.error.as_deref().is_some_and(|e| e.contains("vault"))),
                "{mode:?}: {refused:?}"
            );
        }
        Ok(())
    }

    /// Keeps connections open; each response's `X-Echo` holds the previous request's
    /// Authorization on that connection.
    async fn previous_auth_server() -> std::io::Result<std::net::SocketAddr> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut pending = Vec::new();
                    let mut previous = String::new();
                    let mut buf = [0_u8; 4096];
                    loop {
                        let Ok(read) = sock.read(&mut buf).await else {
                            return;
                        };
                        if read == 0 {
                            return;
                        }
                        pending.extend_from_slice(&buf[..read]);
                        while let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&pending[..end]).to_string();
                            pending.drain(..end + 4);
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nX-Echo: {previous}\r\nContent-Length: 2\r\n\r\nok"
                            );
                            previous = head
                                .lines()
                                .find_map(|l| {
                                    l.split_once(':')
                                        .filter(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                                        .map(|(_, v)| v.trim().to_string())
                                })
                                .unwrap_or_default();
                            if sock.write_all(resp.as_bytes()).await.is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });
        Ok(addr)
    }

    /// Answers once with 200, keeping what the request's head said.
    async fn header_echo_server()
    -> std::io::Result<(std::net::SocketAddr, Arc<std::sync::Mutex<String>>)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let seen = Arc::new(std::sync::Mutex::new(String::new()));
        let keep = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0_u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if let Ok(mut s) = keep.lock() {
                    *s = String::from_utf8_lossy(&buf[..n]).to_string();
                }
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            }
        });
        Ok((addr, seen))
    }

    #[tokio::test]
    async fn parallel_sends_every_request_through_the_race_engine()
    -> Result<(), Box<dyn std::error::Error>> {
        let (addr, connections, _) = keep_alive_server().await?;
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let out = send_group(
            &plain([get(addr, "/p1"), get(addr, "/p2"), get(addr, "/p3")]),
            GroupSendMode::Parallel,
            &policy,
            &store,
            ReplayOptions::default(),
        )
        .await;
        assert_eq!(out.iter().map(|o| o.index).collect::<Vec<_>>(), [0, 1, 2]);
        assert!(out.iter().all(|o| o.status_code() == Some(200)), "{out:?}");
        assert_eq!(connections.load(Ordering::SeqCst), 3);
        Ok(())
    }
}
