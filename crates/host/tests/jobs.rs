//! Jobs in the daemon, driven the way a client drives them: submit, let the dispatcher run,
//! look at the job and its approvals, answer, resume.

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent::{
    AgentMessage, LlmBackend, LlmError, LlmTurnResponse, TokenUsage, ToolCall, ToolSchema,
};
use domain::{
    ApprovalRuleRecord, WorkspaceLayout, WorkspaceStore, init_workspace, load_manifest,
    save_manifest,
};
use host::jobs::{BackendFactory, JobManager, ManagerConfig, StreamItem, now_ms};
use host::runtime::WorkspaceRuntime;
use policy::{Authorizer, EffectAction, EffectClass, Engagement, Target};
use protocol::{
    BaselineWire, DecisionWire, JobInfo, JobSpecWire, LimitsWire, PriceWire, ScheduleWire,
    WatchSpecWire,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Notify;

type TestResult = Result<(), Box<dyn std::error::Error>>;

// ---- scripted model -------------------------------------------------------------------------

struct Script {
    turns: Mutex<Vec<LlmTurnResponse>>,
    requests: Mutex<usize>,
    /// The n-th call (counting from 1) waits until this is notified.
    hold: Option<(usize, Arc<Notify>)>,
}

impl Script {
    fn new(mut turns: Vec<LlmTurnResponse>) -> Arc<Self> {
        turns.reverse();
        Arc::new(Self {
            turns: Mutex::new(turns),
            requests: Mutex::new(0),
            hold: None,
        })
    }

    fn held(turns: Vec<LlmTurnResponse>, hold: Arc<Notify>) -> Arc<Self> {
        Self::held_at(1, turns, hold)
    }

    fn held_at(nth: usize, mut turns: Vec<LlmTurnResponse>, hold: Arc<Notify>) -> Arc<Self> {
        turns.reverse();
        Arc::new(Self {
            turns: Mutex::new(turns),
            requests: Mutex::new(0),
            hold: Some((nth, hold)),
        })
    }

    fn requests(&self) -> usize {
        self.requests.lock().map(|r| *r).unwrap_or(0)
    }
}

impl LlmBackend for Script {
    fn provider_label(&self) -> String {
        "script".into()
    }

    fn model_label(&self) -> String {
        "script".into()
    }

    fn complete<'a>(
        &'a self,
        _messages: &'a [AgentMessage],
        _tools: &'a [ToolSchema],
    ) -> Pin<Box<dyn Future<Output = Result<LlmTurnResponse, LlmError>> + Send + 'a>> {
        Box::pin(async move {
            let nth = {
                let mut n = self
                    .requests
                    .lock()
                    .map_err(|_| LlmError::InvalidResponse("lock".into()))?;
                *n += 1;
                *n
            };
            if let Some((at, hold)) = &self.hold
                && *at == nth
            {
                hold.notified().await;
            }
            self.turns
                .lock()
                .ok()
                .and_then(|mut t| t.pop())
                .ok_or_else(|| LlmError::InvalidResponse("script exhausted".into()))
        })
    }
}

fn reply(content: &str, calls: Vec<ToolCall>, tokens: u64) -> LlmTurnResponse {
    LlmTurnResponse {
        content: content.into(),
        tool_calls: calls,
        usage: TokenUsage {
            prompt_tokens: tokens,
            completion_tokens: 0,
        },
        finish: Default::default(),
    }
}

fn http(addr: SocketAddr, id: &str, method: &str, path: &str) -> ToolCall {
    ToolCall {
        id: id.into(),
        name: "http_request".into(),
        arguments: json!({ "method": method, "url": format!("http://{addr}{path}") }),
    }
}

/// Hands each started job the next scripted model.
#[derive(Default)]
struct Scripted {
    next: Mutex<VecDeque<Arc<dyn LlmBackend>>>,
}

impl Scripted {
    fn push(&self, backend: Arc<dyn LlmBackend>) {
        if let Ok(mut q) = self.next.lock() {
            q.push_back(backend);
        }
    }
}

impl BackendFactory for Scripted {
    fn backend(
        &self,
        _runtime: &WorkspaceRuntime,
        _spec: &JobSpecWire,
    ) -> Result<Arc<dyn LlmBackend>, String> {
        self.next
            .lock()
            .ok()
            .and_then(|mut q| q.pop_front())
            .ok_or_else(|| "no scripted model left".to_string())
    }
}

// ---- target and workspace -------------------------------------------------------------------

async fn target() -> Result<(SocketAddr, Arc<Mutex<BTreeMap<String, usize>>>), std::io::Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let hits = Arc::new(Mutex::new(BTreeMap::new()));
    let seen = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = head
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_string();
                if let Ok(mut hits) = seen.lock() {
                    *hits.entry(path).or_insert(0) += 1;
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nServer: shop/1\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    Ok((addr, hits))
}

fn hits(map: &Arc<Mutex<BTreeMap<String, usize>>>, path: &str) -> usize {
    map.lock()
        .ok()
        .and_then(|m| m.get(path).copied())
        .unwrap_or(0)
}

fn engagement(hosts: &[&str]) -> Engagement {
    let mut e = Engagement::new(
        "ENG-JOBS",
        Authorizer {
            name: "Test Authorizer".to_string(),
            organization: "Test Org".to_string(),
            contact: "test@example.test".to_string(),
            reference: None,
        },
        hosts
            .iter()
            .map(|h| Target::Host((*h).to_string()))
            .collect(),
        0,
        i64::MAX / 2,
    );
    e.rules.allow_loopback_lab = true;
    e
}

fn workspace(root: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let dir = root.join("ws");
    let layout = init_workspace(&dir, "jobs", &["127.0.0.1".to_string()])?;
    let mut manifest = load_manifest(&layout)?;
    manifest.engagement = Some(engagement(&["127.0.0.1"]));
    save_manifest(&layout, &manifest)?;
    Ok(dir)
}

fn manager(root: &Path, factory: &Arc<Scripted>) -> Arc<JobManager> {
    let mut cfg = ManagerConfig::new(root.join("run").join("jobs-index.json"));
    cfg.per_workspace = 2;
    cfg.max_concurrent = 4;
    JobManager::new(cfg, Arc::clone(factory) as Arc<dyn BackendFactory>)
}

fn spec(dir: &Path, objective: &str) -> JobSpecWire {
    JobSpecWire {
        workspace_dir: dir.to_string_lossy().into_owned(),
        objective: objective.to_string(),
        goal: None,
        mode: "act".to_string(),
        provider_id: None,
        limits: LimitsWire::default(),
        price: None,
        priority: 0,
        approval_ttl_secs: None,
        approval_mode: Some("auto".to_string()),
        parent_id: None,
        max_turns: Some(20),
        watch_id: None,
        swarm: false,
    }
}

/// Saved rule: every POST asks.
fn ask_before_post(store: &WorkspaceStore) -> TestResult {
    store.upsert_approval_rule(&ApprovalRuleRecord {
        id: "ask-post".into(),
        name: "Ask before POST".into(),
        enabled: true,
        match_kind: "string".into(),
        pattern: "\"POST\"".into(),
        action: "ask".into(),
        created_at_ms: 1,
    })?;
    Ok(())
}

async fn wait_for<F: Fn(&JobInfo) -> bool>(
    mgr: &Arc<JobManager>,
    id: &str,
    what: &str,
    done: F,
) -> Result<JobInfo, Box<dyn std::error::Error>> {
    for _ in 0..500 {
        mgr.dispatch_once(now_ms()).await;
        let job = mgr.get_job(id)?;
        if done(&job) {
            return Ok(job);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Err(format!(
        "job {id} never reached: {what} (last: {:?})",
        mgr.get_job(id)?
    )
    .into())
}

async fn collect_events(mgr: &Arc<JobManager>, id: &str, since: Option<u64>) -> Vec<(u64, String)> {
    let Ok(mut stream) = mgr.attach(id, since) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    loop {
        match tokio::time::timeout(Duration::from_secs(5), stream.next()).await {
            Ok(StreamItem::Event(row)) => out.push((u64::try_from(row.seq).unwrap_or(0), row.kind)),
            Ok(StreamItem::Text(_)) => {}
            Ok(StreamItem::Ended(_)) | Err(_) => return out,
        }
    }
}

// ---- #322 -----------------------------------------------------------------------------------

#[tokio::test]
async fn a_submitted_job_runs_without_a_client_and_its_events_replay_without_gaps() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = workspace(tmp.path())?;
    let (addr, seen) = target().await?;
    let factory = Arc::new(Scripted::default());
    factory.push(Script::new(vec![
        reply("looking", vec![http(addr, "c1", "GET", "/health")], 10),
        reply("all fine", vec![], 10),
    ]));
    let mgr = manager(tmp.path(), &factory);
    let job = mgr.submit(spec(&dir, "check the shop"))?;
    assert_eq!(job.state, "queued");

    let done = wait_for(&mgr, &job.id, "done", |j| j.state == "done").await?;
    assert_eq!(hits(&seen, "/health"), 1);
    assert_eq!(done.stop_reason.as_deref(), Some("answered"));
    // The request left a row in the egress log, tagged with the job and the tool call.
    let egress = mgr.runtime(&dir)?.store.egress_for_job(&job.id)?;
    assert_eq!(egress.len(), 1, "{egress:?}");
    assert_eq!(egress[0].tool_call_id.as_deref(), Some("c1"));
    assert_eq!(egress[0].path.as_deref(), Some("/health"));
    assert_eq!(egress[0].decision, "allowed");

    let all = collect_events(&mgr, &job.id, None).await;
    let seqs: Vec<u64> = all.iter().map(|(s, _)| *s).collect();
    assert_eq!(seqs, (1..=u64::try_from(all.len())?).collect::<Vec<_>>());
    assert!(all.iter().any(|(_, k)| k == "tool_result"));
    assert_eq!(all.last().map(|(_, k)| k.as_str()), Some("state"));
    // Re-attaching after event 3 yields exactly the rest.
    let rest = collect_events(&mgr, &job.id, Some(3)).await;
    assert_eq!(rest, all[3..].to_vec());
    Ok(())
}

#[tokio::test]
async fn the_money_cap_pauses_the_job_and_a_raised_cap_lets_it_finish() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = workspace(tmp.path())?;
    let (addr, _) = target().await?;
    let factory = Arc::new(Scripted::default());
    // $10 per million tokens: each 30000-token reply costs $0.30. The price is low so the
    // estimated prompt (the tool list is long) does not reach the cap before the first call.
    let script = Script::new(vec![
        reply("a", vec![http(addr, "c1", "GET", "/a")], 30_000),
        reply("b", vec![http(addr, "c2", "GET", "/b")], 30_000),
        reply("c", vec![http(addr, "c3", "GET", "/c")], 30_000),
        reply("d", vec![], 30_000),
    ]);
    factory.push(script.clone());
    let mgr = manager(tmp.path(), &factory);
    let mut s = spec(&dir, "spend");
    s.limits.max_usd = Some(0.8);
    s.price = Some(PriceWire {
        input_per_million: 10.0,
        output_per_million: 10.0,
    });
    let job = mgr.submit(s)?;
    let paused = wait_for(&mgr, &job.id, "paused", |j| j.state == "paused").await?;
    assert_eq!(paused.pause_reason.as_deref(), Some("budget:money"));
    assert!(paused.spent.usd < 0.8 + 0.31, "{:?}", paused.spent);
    let sent = script.requests();
    assert!(
        (1..4).contains(&sent),
        "the cap stopped it part-way: {sent}"
    );

    // The same model continues from the checkpoint once there is room.
    factory.push(script.clone());
    mgr.resume(
        &job.id,
        Some(LimitsWire {
            max_usd: Some(100.0),
            ..LimitsWire::default()
        }),
        false,
    )?;
    let done = wait_for(&mgr, &job.id, "done", |j| j.state == "done").await?;
    assert_eq!(script.requests(), 4);
    assert!(done.spent.usd > 1.1, "{:?}", done.spent);
    Ok(())
}

#[tokio::test]
async fn a_daemon_that_stops_hands_its_job_to_the_next_one_which_continues_it() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = workspace(tmp.path())?;
    let (addr, seen) = target().await?;
    let factory = Arc::new(Scripted::default());
    let hold = Arc::new(Notify::new());
    factory.push(Script::held(
        vec![reply("never seen", vec![http(addr, "c1", "GET", "/x")], 10)],
        Arc::clone(&hold),
    ));
    let first = manager(tmp.path(), &factory);
    let job = first.submit(spec(&dir, "long job"))?;
    wait_for(&first, &job.id, "running", |j| j.state == "running").await?;
    first.shutdown(Duration::from_secs(5)).await;
    assert_eq!(first.get_job(&job.id)?.state, "queued");

    // A new process: it finds the workspace in the index and runs the job.
    let second_factory = Arc::new(Scripted::default());
    second_factory.push(Script::new(vec![
        reply("go", vec![http(addr, "c2", "GET", "/y")], 10),
        reply("done", vec![], 10),
    ]));
    let second = manager(tmp.path(), &second_factory);
    assert!(second.restore_workspaces().is_empty());
    let done = wait_for(&second, &job.id, "done", |j| j.state == "done").await?;
    assert_eq!(hits(&seen, "/y"), 1);
    assert_eq!(hits(&seen, "/x"), 0);
    assert_eq!(done.attempt, 0);
    Ok(())
}

#[tokio::test]
async fn a_job_whose_runner_died_is_queued_again_with_a_later_attempt() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = workspace(tmp.path())?;
    let factory = Arc::new(Scripted::default());
    let mgr = manager(tmp.path(), &factory);
    let job = mgr.submit(spec(&dir, "orphan"))?;
    let rt = mgr.runtime(&dir)?;
    // Another process claimed it and died: its lease is already over.
    let claimed = rt
        .store
        .claim_next_job(now_ms(), "dead-daemon", now_ms() - 1)?;
    assert!(claimed.is_some());
    mgr.maintain(now_ms());
    let again = mgr.get_job(&job.id)?;
    assert_eq!(again.state, "queued");
    assert_eq!(again.attempt, 1);

    factory.push(Script::new(vec![reply("fine", vec![], 5)]));
    wait_for(&mgr, &job.id, "done", |j| j.state == "done").await?;
    Ok(())
}

#[tokio::test]
async fn the_dispatcher_honours_the_global_cap_and_priority() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = workspace(tmp.path())?;
    let factory = Arc::new(Scripted::default());
    let mut cfg = ManagerConfig::new(tmp.path().join("run").join("jobs-index.json"));
    cfg.max_concurrent = 1;
    cfg.per_workspace = 1;
    let mgr = JobManager::new(cfg, Arc::clone(&factory) as Arc<dyn BackendFactory>);
    let hold = Arc::new(Notify::new());
    factory.push(Script::held(
        vec![reply("high done", vec![], 5)],
        Arc::clone(&hold),
    ));
    factory.push(Script::new(vec![reply("low done", vec![], 5)]));
    let low = mgr.submit(spec(&dir, "low"))?;
    let mut urgent = spec(&dir, "high");
    urgent.priority = 10;
    let high = mgr.submit(urgent)?;

    assert_eq!(mgr.dispatch_once(now_ms()).await, 1);
    assert_eq!(mgr.get_job(&high.id)?.state, "running");
    assert_eq!(mgr.get_job(&low.id)?.state, "queued");
    assert_eq!(
        mgr.dispatch_once(now_ms()).await,
        0,
        "the cap holds while one runs"
    );

    hold.notify_one();
    wait_for(&mgr, &low.id, "done", |j| j.state == "done").await?;
    assert_eq!(mgr.get_job(&high.id)?.state, "done");
    Ok(())
}

#[tokio::test]
async fn a_job_refuses_to_resume_after_its_scope_changed_unless_the_change_is_accepted()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = workspace(tmp.path())?;
    let factory = Arc::new(Scripted::default());
    let mgr = manager(tmp.path(), &factory);
    let job = mgr.submit(spec(&dir, "scoped"))?;
    // The operator widens the engagement before the job starts.
    let layout = WorkspaceLayout::from_root(&dir);
    let mut manifest = load_manifest(&layout)?;
    manifest.engagement = Some(engagement(&["127.0.0.1", "10.9.9.9"]));
    save_manifest(&layout, &manifest)?;

    let paused = wait_for(&mgr, &job.id, "paused", |j| j.state == "paused").await?;
    assert_eq!(paused.pause_reason.as_deref(), Some("scope_changed"));
    assert!(mgr.resume(&job.id, None, false).is_err());
    factory.push(Script::new(vec![reply("ok", vec![], 5)]));
    mgr.resume(&job.id, None, true)?;
    wait_for(&mgr, &job.id, "done", |j| j.state == "done").await?;
    Ok(())
}

#[tokio::test]
async fn an_act_job_needs_an_active_engagement() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("bare");
    init_workspace(&dir, "bare", &[])?;
    let factory = Arc::new(Scripted::default());
    let mgr = manager(tmp.path(), &factory);
    let err = mgr.submit(spec(&dir, "no authorization")).err();
    assert!(err.is_some_and(|e| e.to_string().contains("engagement")));
    // Reading the workspace needs none.
    let mut ask = spec(&dir, "what is here?");
    ask.mode = "ask".into();
    assert!(mgr.submit(ask).is_ok());
    Ok(())
}

#[tokio::test]
async fn workers_spend_from_their_parents_budget() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = workspace(tmp.path())?;
    let (addr, _) = target().await?;
    let factory = Arc::new(Scripted::default());
    let hold = Arc::new(Notify::new());
    // The parent stays running: its first model call is held.
    factory.push(Script::held(
        vec![reply("parent done", vec![], 100)],
        Arc::clone(&hold),
    ));
    factory.push(Script::new(vec![
        reply("w", vec![http(addr, "w1", "GET", "/w")], 400),
        reply("worker done", vec![], 400),
    ]));
    let mgr = manager(tmp.path(), &factory);
    let mut parent_spec = spec(&dir, "parent");
    parent_spec.limits.max_tokens = Some(10_000);
    let parent = mgr.submit(parent_spec)?;
    wait_for(&mgr, &parent.id, "running", |j| j.state == "running").await?;
    let mut worker_spec = spec(&dir, "worker");
    worker_spec.parent_id = Some(parent.id.clone());
    let worker = mgr.submit(worker_spec)?;
    wait_for(&mgr, &worker.id, "done", |j| j.state == "done").await?;
    hold.notify_one();
    let parent = wait_for(&mgr, &parent.id, "done", |j| j.state == "done").await?;
    assert!(
        parent.spent.tokens >= 800 + 100,
        "the parent's total includes its worker: {:?}",
        parent.spent
    );
    Ok(())
}

// ---- #323 -----------------------------------------------------------------------------------

#[tokio::test]
async fn a_gated_post_parks_while_the_job_tests_other_endpoints_and_runs_once_approved()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = workspace(tmp.path())?;
    let (addr, seen) = target().await?;
    let factory = Arc::new(Scripted::default());
    factory.push(Script::new(vec![
        reply(
            "probing",
            vec![
                http(addr, "p1", "POST", "/order"),
                http(addr, "g1", "GET", "/items"),
            ],
            10,
        ),
        reply("more", vec![http(addr, "g2", "GET", "/users")], 10),
        reply("nothing else to do", vec![], 10),
        reply("the approved call is done", vec![], 10),
    ]));
    let mgr = manager(tmp.path(), &factory);
    ask_before_post(&mgr.runtime(&dir)?.store)?;
    let job = mgr.submit(spec(&dir, "test the shop"))?;

    let waiting = wait_for(&mgr, &job.id, "waiting_approval", |j| {
        j.state == "waiting_approval"
    })
    .await?;
    assert_eq!(waiting.pending_approvals, 1);
    assert_eq!(hits(&seen, "/items"), 1);
    assert_eq!(hits(&seen, "/users"), 1);
    assert_eq!(hits(&seen, "/order"), 0, "the gated call waits");

    let pending = mgr.list_approvals(None, Some("pending"), None)?;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].tool, "http_request");
    assert!(pending[0].summary.contains("POST") && pending[0].summary.contains("/order"));
    assert!(!pending[0].truncated);

    // Much later, from the inbox.
    mgr.resolve_approval(&pending[0].id, &DecisionWire::Approve, "cli")?;
    let done = wait_for(&mgr, &job.id, "done", |j| j.state == "done").await?;
    assert_eq!(hits(&seen, "/order"), 1);
    assert_eq!(done.pending_approvals, 0);
    // Answering twice does nothing more.
    assert!(
        mgr.resolve_approval(&pending[0].id, &DecisionWire::Approve, "cli")
            .is_err()
    );
    assert_eq!(hits(&seen, "/order"), 1);
    Ok(())
}

#[tokio::test]
async fn a_rejection_and_an_expiry_never_run_the_call() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = workspace(tmp.path())?;
    let (addr, seen) = target().await?;
    let factory = Arc::new(Scripted::default());
    factory.push(Script::new(vec![
        reply(
            "two writes",
            vec![
                http(addr, "p1", "POST", "/cart"),
                http(addr, "p2", "POST", "/wishlist"),
            ],
            10,
        ),
        reply("giving up on those", vec![], 10),
        reply("both are settled", vec![], 10),
    ]));
    let mgr = manager(tmp.path(), &factory);
    ask_before_post(&mgr.runtime(&dir)?.store)?;
    let mut s = spec(&dir, "writes");
    s.approval_ttl_secs = Some(60);
    let job = mgr.submit(s)?;
    wait_for(&mgr, &job.id, "waiting", |j| j.state == "waiting_approval").await?;

    let pending = mgr.list_approvals(None, Some("pending"), None)?;
    assert_eq!(pending.len(), 2);
    let cart = pending
        .iter()
        .find(|a| a.summary.contains("/cart"))
        .ok_or("cart request")?;
    mgr.resolve_approval(
        &cart.id,
        &DecisionWire::Reject {
            message: Some("not in this run".into()),
        },
        "desktop",
    )?;
    // The other one is never answered: it expires after its time-to-live.
    mgr.maintain(now_ms() + 61_000);
    let done = wait_for(&mgr, &job.id, "done", |j| j.state == "done").await?;
    assert_eq!(done.pending_approvals, 0);
    assert_eq!(hits(&seen, "/cart") + hits(&seen, "/wishlist"), 0);

    let wishlist = mgr
        .list_approvals(None, None, Some(&job.id))?
        .into_iter()
        .find(|a| a.summary.contains("/wishlist"))
        .ok_or("wishlist request")?;
    assert_eq!(wishlist.state, "expired");
    // A late approval is refused and runs nothing.
    assert!(
        mgr.resolve_approval(&wishlist.id, &DecisionWire::Approve, "cli")
            .is_err()
    );
    assert_eq!(hits(&seen, "/wishlist"), 0);
    Ok(())
}

#[tokio::test]
async fn a_parked_call_survives_a_daemon_restart_and_runs_once_when_approved() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = workspace(tmp.path())?;
    let (addr, seen) = target().await?;
    let factory = Arc::new(Scripted::default());
    factory.push(Script::new(vec![
        reply(
            "write and read",
            vec![
                http(addr, "p1", "POST", "/order"),
                http(addr, "g1", "GET", "/items"),
            ],
            10,
        ),
        reply("waiting on the operator", vec![], 10),
    ]));
    let first = manager(tmp.path(), &factory);
    ask_before_post(&first.runtime(&dir)?.store)?;
    let job = first.submit(spec(&dir, "restartable"))?;
    wait_for(&first, &job.id, "waiting", |j| {
        j.state == "waiting_approval"
    })
    .await?;
    first.shutdown(Duration::from_secs(5)).await;

    let second_factory = Arc::new(Scripted::default());
    second_factory.push(Script::new(vec![reply("approved call ran", vec![], 10)]));
    let second = manager(tmp.path(), &second_factory);
    assert!(second.restore_workspaces().is_empty());
    let pending = second.list_approvals(None, Some("pending"), None)?;
    assert_eq!(pending.len(), 1, "the request is still in the inbox");
    second.resolve_approval(&pending[0].id, &DecisionWire::Approve, "cli")?;
    wait_for(&second, &job.id, "done", |j| j.state == "done").await?;
    assert_eq!(hits(&seen, "/order"), 1);
    assert_eq!(hits(&seen, "/items"), 1, "what already ran is not repeated");
    Ok(())
}

// ---- watches --------------------------------------------------------------------------------

#[tokio::test]
async fn a_watch_sets_a_baseline_first_then_reports_what_changed() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = workspace(tmp.path())?;
    let (addr, _) = target().await?;
    let factory = Arc::new(Scripted::default());
    factory.push(Script::new(vec![
        reply("run 1", vec![http(addr, "a", "GET", "/home")], 5),
        reply("done 1", vec![], 5),
    ]));
    factory.push(Script::new(vec![
        reply("run 2", vec![http(addr, "b", "GET", "/admin")], 5),
        reply("done 2", vec![], 5),
    ]));
    let mgr = manager(tmp.path(), &factory);
    let watch = mgr.create_watch(
        Some("nightly".into()),
        WatchSpecWire {
            job: spec(&dir, "recheck the shop"),
            schedule: ScheduleWire::Interval {
                secs: 3600,
                jitter_secs: 0,
            },
            baseline: BaselineWire::Rolling,
        },
    )?;
    assert!(watch.active_job_id.is_none());

    // The daemon was down for a day: the watch is far overdue and runs once.
    let day_later = now_ms() + 24 * 3_600_000;
    mgr.scheduler_tick(day_later);
    let first = mgr.list_watches(None)?.remove(0);
    let first_job = first.active_job_id.clone().ok_or("a job was submitted")?;
    assert!(first.next_run_ms > day_later);
    mgr.scheduler_tick(day_later + 1);
    assert_eq!(
        mgr.list_jobs(None, &[], 50)?.len(),
        1,
        "no second run for the missed periods"
    );

    wait_for(&mgr, &first_job, "done", |j| j.state == "done").await?;
    let events = collect_events(&mgr, &first_job, None).await;
    assert!(events.iter().any(|(_, k)| k == "baseline_set"));
    assert!(!events.iter().any(|(_, k)| k == "baseline_delta"));
    assert!(mgr.list_watches(None)?[0].active_job_id.is_none());

    mgr.scheduler_tick(day_later + 2 * 3_600_000);
    let second_job = mgr.list_watches(None)?[0]
        .active_job_id
        .clone()
        .ok_or("the next run started")?;
    assert_ne!(second_job, first_job);
    wait_for(&mgr, &second_job, "done", |j| j.state == "done").await?;
    let rt = mgr.runtime(&dir)?;
    let events = rt.store.job_events_since(&second_job, 0, 1000)?;
    let delta = events
        .iter()
        .find(|e| e.kind == "baseline_delta")
        .ok_or("a delta event")?;
    assert!(
        delta.payload_json.contains("/admin"),
        "{}",
        delta.payload_json
    );
    Ok(())
}

#[tokio::test]
async fn a_watch_whose_last_run_is_still_going_skips_the_tick() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = workspace(tmp.path())?;
    let factory = Arc::new(Scripted::default());
    let hold = Arc::new(Notify::new());
    factory.push(Script::held(
        vec![reply("slow", vec![], 5)],
        Arc::clone(&hold),
    ));
    let mgr = manager(tmp.path(), &factory);
    mgr.create_watch(
        Some("slow".into()),
        WatchSpecWire {
            job: spec(&dir, "slow run"),
            schedule: ScheduleWire::Interval {
                secs: 60,
                jitter_secs: 0,
            },
            baseline: BaselineWire::Pinned {
                label: "release".into(),
            },
        },
    )?;
    let t0 = now_ms() + 61_000;
    mgr.scheduler_tick(t0);
    let job = mgr.list_watches(None)?[0]
        .active_job_id
        .clone()
        .ok_or("job")?;
    wait_for(&mgr, &job, "running", |j| j.state == "running").await?;
    mgr.scheduler_tick(t0 + 61_000);
    assert_eq!(mgr.list_jobs(None, &[], 50)?.len(), 1);
    hold.notify_one();
    wait_for(&mgr, &job, "done", |j| j.state == "done").await?;
    Ok(())
}

fn active_scan(addr: SocketAddr, id: &str) -> ToolCall {
    ToolCall {
        id: id.into(),
        name: "active_scan".into(),
        arguments: json!({ "urls": [format!("http://{addr}/probe?q=1")], "max_requests": 3 }),
    }
}

#[tokio::test]
async fn a_job_offers_the_native_tools_and_the_engagement_decides_whether_one_asks() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = workspace(tmp.path())?;
    let (addr, seen) = target().await?;
    let factory = Arc::new(Scripted::default());
    factory.push(Script::new(vec![
        reply("scanning", vec![active_scan(addr, "s1")], 10),
        reply("waiting", vec![], 10),
        reply("done", vec![], 10),
    ]));
    let mgr = manager(tmp.path(), &factory);
    let job = mgr.submit(spec(&dir, "scan the shop"))?;

    // A noisy tool asks under the default engagement rules, whatever the job's approval mode.
    wait_for(&mgr, &job.id, "waiting_approval", |j| {
        j.state == "waiting_approval"
    })
    .await?;
    let pending = mgr.list_approvals(None, Some("pending"), None)?;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].tool, "active_scan");
    assert!(pending[0].reason.contains("noisy"), "{}", pending[0].reason);
    assert!(
        seen.lock().map(|h| h.is_empty()).unwrap_or(false),
        "it waits"
    );
    Ok(())
}

#[tokio::test]
async fn a_job_runs_a_native_tool_the_engagement_allows() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = workspace(tmp.path())?;
    let layout = WorkspaceLayout::from_root(&dir);
    let mut manifest = load_manifest(&layout)?;
    if let Some(e) = manifest.engagement.as_mut() {
        e.rules.effects = e
            .rules
            .effects
            .clone()
            .with(EffectClass::Noisy, EffectAction::Allow);
    }
    save_manifest(&layout, &manifest)?;
    let (addr, seen) = target().await?;
    let factory = Arc::new(Scripted::default());
    factory.push(Script::new(vec![
        reply("scanning", vec![active_scan(addr, "s1")], 10),
        reply("done", vec![], 10),
    ]));
    let mgr = manager(tmp.path(), &factory);
    let job = mgr.submit(spec(&dir, "scan the shop"))?;
    wait_for(&mgr, &job.id, "done", |j| j.state == "done").await?;
    assert!(
        seen.lock().map(|h| !h.is_empty()).unwrap_or(false),
        "the native engine sent its probes"
    );
    Ok(())
}

// ---- swarm jobs -----------------------------------------------------------------------------

fn swarm_spec(dir: &Path, objective: &str) -> JobSpecWire {
    JobSpecWire {
        swarm: true,
        ..spec(dir, objective)
    }
}

fn tool(id: &str, name: &str, arguments: serde_json::Value) -> ToolCall {
    ToolCall {
        id: id.into(),
        name: name.into(),
        arguments,
    }
}

/// One coordinator turn: start a web agent and wait for it, so only that agent asks next.
fn delegate_and_wait() -> LlmTurnResponse {
    reply(
        "",
        vec![
            tool(
                "d1",
                "delegate",
                json!({ "specialist": "web", "objective": "Probe the shop" }),
            ),
            tool("w1", "wait_agents", json!({})),
        ],
        10,
    )
}

fn finish_goal(summary: &str) -> LlmTurnResponse {
    reply(
        "",
        vec![tool(
            "fin",
            "finish_goal",
            json!({ "status": "achieved", "summary": summary }),
        )],
        10,
    )
}

#[tokio::test]
async fn a_swarm_job_runs_a_coordinator_and_its_specialist_to_the_end() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = workspace(tmp.path())?;
    let factory = Arc::new(Scripted::default());
    factory.push(Script::new(vec![
        delegate_and_wait(),
        finish_goal("web found nothing"),
        finish_goal("report written"),
    ]));
    let mgr = manager(tmp.path(), &factory);
    let job = mgr.submit(swarm_spec(&dir, "assess the shop"))?;
    let done = wait_for(&mgr, &job.id, "done", |j| j.state == "done").await?;
    assert_eq!(done.stop_reason.as_deref(), Some("goal_achieved"));

    let nodes = mgr.runtime(&dir)?.store.list_agent_nodes(Some(&job.id))?;
    assert_eq!(nodes.len(), 2, "{nodes:?}");
    assert!(nodes.iter().all(|n| n.status == "done"), "{nodes:?}");
    let events = collect_events(&mgr, &job.id, None).await;
    assert!(events.iter().any(|(_, k)| k == "agent"), "{events:?}");
    Ok(())
}

#[tokio::test]
async fn a_swarm_job_that_stops_midway_continues_its_tree_in_the_next_daemon() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = workspace(tmp.path())?;
    let factory = Arc::new(Scripted::default());
    let hold = Arc::new(Notify::new());
    // The web agent's first model call never answers: the daemon stops while it works.
    factory.push(Script::held_at(
        2,
        vec![delegate_and_wait(), finish_goal("never seen")],
        Arc::clone(&hold),
    ));
    let first = manager(tmp.path(), &factory);
    let job = first.submit(swarm_spec(&dir, "assess the shop"))?;
    wait_for(&first, &job.id, "web agent started", |_| {
        first.runtime(&dir).is_ok_and(|rt| {
            rt.store
                .list_agent_nodes(Some(&job.id))
                .is_ok_and(|n| n.len() == 2)
        })
    })
    .await?;
    first.shutdown(Duration::from_secs(5)).await;
    assert_eq!(first.get_job(&job.id)?.state, "queued");

    // The next daemon: the coordinator is not started over (no second delegate), the web agent
    // starts its task, and the coordinator reads its report.
    let second_factory = Arc::new(Scripted::default());
    let script = Script::new(vec![
        finish_goal("web found nothing"),
        finish_goal("report written"),
    ]);
    second_factory.push(Arc::clone(&script) as Arc<dyn LlmBackend>);
    let second = manager(tmp.path(), &second_factory);
    assert!(second.restore_workspaces().is_empty());
    wait_for(&second, &job.id, "done", |j| j.state == "done").await?;
    let nodes = second
        .runtime(&dir)?
        .store
        .list_agent_nodes(Some(&job.id))?;
    assert_eq!(nodes.len(), 2, "{nodes:?}");
    assert!(nodes.iter().all(|n| n.status == "done"), "{nodes:?}");
    assert_eq!(script.requests(), 2);
    Ok(())
}

#[tokio::test]
async fn a_swarm_job_must_run_in_act_mode() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = workspace(tmp.path())?;
    let factory = Arc::new(Scripted::default());
    factory.push(Script::new(vec![]));
    let mgr = manager(tmp.path(), &factory);
    let mut s = swarm_spec(&dir, "explain");
    s.mode = "ask".into();
    let job = mgr.submit(s)?;
    let failed = wait_for(&mgr, &job.id, "failed", |j| j.state == "failed").await?;
    assert!(
        failed
            .stop_reason
            .as_deref()
            .is_some_and(|r| r.contains("act mode")),
        "{failed:?}"
    );
    Ok(())
}
