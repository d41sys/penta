//! A coordinator and specialists: each specialist starts fresh with its own tools, skills and
//! model, they share one workspace, engagement and budget, and each is steered, stopped and
//! compacted on its own.

mod common;
mod scripted;

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use agent::specialists::{CODE, COORDINATOR, WEB};
use agent::{
    AgentId, AgentMessage, AgentStatus, BackendFactory, LlmBackend, LlmError, LlmTurnResponse,
    SharedBudget, SpecialistProfile, StopReason, SwarmConfig, SwarmEnv, SwarmRuntime, TokenUsage,
    ToolSchema, builtin_profiles, route_backends,
};
use domain::blobs::BlobStore;
use domain::{EventBus, WorkspaceStore};
use policy::ScopePolicy;
use scripted::{Script, TestResult, call, finish, serve, turn};
use serde_json::{Value, json};
use tokio::sync::Notify;

/// Wraps a script: optionally waits for a signal before its first reply, and signals when its
/// n-th request arrives.
struct Hooked {
    inner: Arc<Script>,
    wait_first: Option<Arc<Notify>>,
    signal_at: Option<(usize, Arc<Notify>)>,
    count: AtomicUsize,
}

impl Hooked {
    fn new(inner: Arc<Script>) -> Self {
        Self {
            inner,
            wait_first: None,
            signal_at: None,
            count: AtomicUsize::new(0),
        }
    }
}

impl LlmBackend for Hooked {
    fn provider_label(&self) -> String {
        self.inner.provider_label()
    }

    fn model_label(&self) -> String {
        self.inner.model_label()
    }

    fn supports_summary(&self) -> bool {
        false
    }

    fn complete<'a>(
        &'a self,
        messages: &'a [AgentMessage],
        tools: &'a [ToolSchema],
    ) -> Pin<Box<dyn Future<Output = Result<LlmTurnResponse, LlmError>> + Send + 'a>> {
        Box::pin(async move {
            let n = self.count.fetch_add(1, Ordering::SeqCst) + 1;
            if let Some((at, signal)) = &self.signal_at
                && *at == n
            {
                signal.notify_one();
            }
            if n == 1
                && let Some(gate) = &self.wait_first
            {
                gate.notified().await;
            }
            self.inner.complete(messages, tools).await
        })
    }
}

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

struct Fixture {
    store: Arc<WorkspaceStore>,
    blobs: Arc<BlobStore>,
    dir: PathBuf,
}

impl Fixture {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "penta-swarm-{}-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::SeqCst),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(dir.join("repo/src"))?;
        std::fs::write(
            dir.join("repo/src/app.rs"),
            "fn handler(q: &str) {\n    run(q);\n}\n",
        )?;
        Ok(Self {
            store: Arc::new(WorkspaceStore::open_in_memory()?),
            blobs: Arc::new(BlobStore::open(dir.join("blobs"))?),
            dir,
        })
    }

    fn runtime(
        &self,
        scope: &str,
        budget: Arc<SharedBudget>,
        backends: BackendFactory,
        profiles: Vec<SpecialistProfile>,
        with_repo: bool,
    ) -> Arc<SwarmRuntime> {
        let env = SwarmEnv {
            policy: Arc::new(ScopePolicy::new(vec![scope.to_string()], vec![], true)),
            store: Arc::clone(&self.store),
            blobs: Some(Arc::clone(&self.blobs)),
            bus: EventBus::new(),
            vault: Arc::new(agent::CredentialVault::generate_ephemeral()),
            vault_broker: None,
            proxy_url: None,
        };
        let mut cfg = SwarmConfig::new("run1", common::active_engagement(), budget, backends);
        if with_repo {
            cfg.repo_root = Some(self.dir.join("repo"));
        }
        SwarmRuntime::new(env, cfg, profiles)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Hands each specialist the backend registered for its id.
fn by_profile(map: Vec<(&'static str, Arc<dyn LlmBackend>)>) -> BackendFactory {
    let map: HashMap<&'static str, Arc<dyn LlmBackend>> = map.into_iter().collect();
    Arc::new(move |p| {
        map.get(p.id)
            .cloned()
            .ok_or_else(|| format!("no backend for {}", p.id))
    })
}

fn delegate(id: &str, specialist: &str, objective: &str) -> agent::ToolCall {
    call(
        id,
        "delegate",
        json!({ "specialist": specialist, "objective": objective }),
    )
}

fn tool_result(messages: &[AgentMessage], name: &str) -> Vec<String> {
    messages
        .iter()
        .filter_map(|m| match m {
            AgentMessage::ToolResult {
                name: n, content, ..
            } if n == name => Some(content.clone()),
            _ => None,
        })
        .collect()
}

fn tool_names(tools: &[ToolSchema]) -> Vec<String> {
    let mut v: Vec<String> = tools.iter().map(|t| t.name.clone()).collect();
    v.sort();
    v
}

#[tokio::test]
async fn a_web_and_a_code_specialist_each_get_their_own_tools_model_and_context() -> TestResult {
    let addr = serve(|_| (200, "ok".to_string())).await?;
    let fx = Fixture::new()?;
    let coordinator = Arc::new(Script::new(
        "deep-model",
        vec![
            turn(
                "",
                vec![
                    delegate("d1", "web", "Probe the shop"),
                    delegate("d2", "code", "Review the handler"),
                ],
            ),
            turn("", vec![call("w", "wait_agents", json!({}))]),
            turn("", vec![finish("both reported")]),
        ],
    ));
    // The web specialist tries a repository tool it does not have.
    let web = Arc::new(Script::new(
        "web-model",
        vec![
            turn(
                "",
                vec![call("x", "read_repo_file", json!({ "path": "src/app.rs" }))],
            ),
            turn("", vec![finish("web done")]),
        ],
    ));
    // The code specialist tries a network tool it does not have.
    let code = Arc::new(Script::new(
        "deep-model",
        vec![
            turn(
                "",
                vec![
                    call(
                        "y",
                        "http_request",
                        json!({ "method": "GET", "url": format!("http://{addr}/") }),
                    ),
                    call("z", "read_repo_file", json!({ "path": "src/app.rs" })),
                ],
            ),
            turn("", vec![finish("code done")]),
        ],
    ));
    let mut queues: HashMap<String, VecDeque<Arc<Script>>> = HashMap::new();
    queues.insert(
        "deep-model".into(),
        VecDeque::from([Arc::clone(&coordinator), Arc::clone(&code)]),
    );
    queues.insert("web-model".into(), VecDeque::from([Arc::clone(&web)]));
    let queues = Arc::new(Mutex::new(queues));
    let routing = agent::ModelRoleRouting {
        default_model: "web-model".into(),
        smol_model: None,
        reasoning_model: Some("deep-model".into()),
    };
    let backends = route_backends(routing, move |name| {
        let mut q = queues.lock().map_err(|e| e.to_string())?;
        let script = q
            .get_mut(name)
            .and_then(VecDeque::pop_front)
            .ok_or_else(|| format!("no script for {name}"))?;
        Ok(Arc::new(Hooked::new(script)) as Arc<dyn LlmBackend>)
    });
    let rt = fx.runtime(
        &addr.to_string(),
        Arc::new(SharedBudget::new(1_000_000)),
        backends,
        builtin_profiles(),
        true,
    );
    let summary = rt
        .run_root(COORDINATOR, "Assess the shop and its repo")
        .await?;
    assert_eq!(summary.stop_reason, StopReason::GoalAchieved);

    let nodes = rt.nodes();
    assert_eq!(nodes.len(), 3);
    let find = |name: &str| nodes.iter().find(|n| n.specialist == name);
    let web_node = find(WEB).ok_or("web node")?;
    let code_node = find(CODE).ok_or("code node")?;
    assert_eq!(web_node.parent, Some(AgentId::ROOT));
    assert_eq!(code_node.parent, Some(AgentId::ROOT));
    assert_eq!(web_node.status, AgentStatus::Done);
    assert_eq!(code_node.status, AgentStatus::Done);
    assert_eq!(web_node.model, "web-model");
    assert_eq!(code_node.model, "deep-model");

    // Tool sets differ, and the coordinator alone can delegate.
    let web_req = web.requests();
    let code_req = code.requests();
    let web_tools = tool_names(&web_req[0].1);
    let code_tools = tool_names(&code_req[0].1);
    assert!(web_tools.contains(&"http_request".to_string()));
    assert!(!web_tools.contains(&"read_repo_file".to_string()));
    assert!(code_tools.contains(&"read_repo_file".to_string()));
    assert!(!code_tools.contains(&"http_request".to_string()));
    for tools in [&web_tools, &code_tools] {
        assert!(!tools.contains(&"delegate".to_string()));
        assert!(
            !tools.contains(&"retest_poc".to_string()) || tools.contains(&"verify_poc".to_string())
        );
    }
    assert!(tool_names(&coordinator.requests()[0].1).contains(&"delegate".to_string()));

    // A specialist starts fresh: its system prompt and the task, not the coordinator's chat.
    for (script, skill) in [
        (&web, "api-surface-review"),
        (&code, "Source Code Sink Review"),
    ] {
        let first = &script.requests()[0].0;
        assert_eq!(first.len(), 2);
        let text = serde_json::to_string(first)?;
        assert!(text.contains(skill), "{skill} missing");
        assert!(!text.contains("Assess the shop and its repo"));
    }
    assert!(serde_json::to_string(&web.requests()[0].0)?.contains("Probe the shop"));

    // Each is refused what is outside its set, and the call never ran.
    let refused = tool_result(&web.requests()[1].0, "read_repo_file");
    assert!(refused[0].contains("not available"), "{}", refused[0]);
    let code_second = &code.requests()[1].0;
    assert!(tool_result(code_second, "http_request")[0].contains("not available"));
    let read = tool_result(code_second, "read_repo_file");
    assert!(read[0].contains("fn handler"), "{}", read[0]);

    // Persisted for the UI.
    let stored = fx.store.list_agent_nodes(Some("run1"))?;
    assert_eq!(stored.len(), 3);
    Ok(())
}

#[tokio::test]
async fn a_steer_message_reaches_the_running_agent_without_two_user_turns_in_a_row() -> TestResult {
    let addr = serve(|_| (200, "ok".to_string())).await?;
    let fx = Fixture::new()?;
    let release = Arc::new(Notify::new());
    let coordinator = Arc::new(Script::new(
        "deep-model",
        vec![
            turn("", vec![delegate("d", "web", "Probe the shop")]),
            turn(
                "",
                vec![call(
                    "s",
                    "steer_agent",
                    json!({ "agent_id": "a1", "message": "focus on /admin" }),
                )],
            ),
            turn("", vec![call("w", "wait_agents", json!({}))]),
            turn("", vec![finish("ok")]),
        ],
    ));
    let web = Arc::new(Script::new(
        "web-model",
        vec![turn("", vec![finish("done")])],
    ));
    let mut coord_backend = Hooked::new(Arc::clone(&coordinator));
    // The child may start only once the steer call has been made.
    coord_backend.signal_at = Some((3, Arc::clone(&release)));
    let mut web_backend = Hooked::new(Arc::clone(&web));
    web_backend.wait_first = Some(Arc::clone(&release));
    let backends = by_profile(vec![
        (COORDINATOR, Arc::new(coord_backend)),
        (WEB, Arc::new(web_backend)),
    ]);
    let rt = fx.runtime(
        &addr.to_string(),
        Arc::new(SharedBudget::new(1_000_000)),
        backends,
        builtin_profiles(),
        false,
    );
    rt.run_root(COORDINATOR, "Go").await?;

    let first = &web.requests()[0].0;
    let users: Vec<&AgentMessage> = first
        .iter()
        .filter(|m| matches!(m, AgentMessage::User { .. }))
        .collect();
    assert_eq!(users.len(), 1, "the note is merged into the task turn");
    assert!(serde_json::to_string(first)?.contains("focus on /admin"));
    for pair in first.windows(2) {
        assert!(!matches!(
            (&pair[0], &pair[1]),
            (AgentMessage::User { .. }, AgentMessage::User { .. })
        ));
    }
    Ok(())
}

#[tokio::test]
async fn aborting_stops_one_agent_and_ending_the_run_stops_the_rest_with_no_more_model_calls()
-> TestResult {
    let addr = serve(|_| (200, "ok".to_string())).await?;
    let fx = Fixture::new()?;
    let never = Arc::new(Notify::new());
    let coordinator = Arc::new(Script::new(
        "deep-model",
        vec![
            turn(
                "",
                vec![delegate("d1", "web", "A"), delegate("d2", "api_auth", "B")],
            ),
            turn(
                "",
                vec![call("a", "abort_agent", json!({ "agent_id": "a1" }))],
            ),
            // The run ends while a2 is still parked.
            turn("", vec![finish("enough")]),
        ],
    ));
    let web = Arc::new(Script::new("m", vec![turn("", vec![finish("x")])]));
    let api = Arc::new(Script::new("m", vec![turn("", vec![finish("x")])]));
    let mut web_backend = Hooked::new(Arc::clone(&web));
    web_backend.wait_first = Some(Arc::clone(&never));
    let mut api_backend = Hooked::new(Arc::clone(&api));
    api_backend.wait_first = Some(Arc::clone(&never));
    let backends = by_profile(vec![
        (COORDINATOR, Arc::new(Hooked::new(Arc::clone(&coordinator)))),
        (WEB, Arc::new(web_backend)),
        ("api_auth", Arc::new(api_backend)),
    ]);
    let rt = fx.runtime(
        &addr.to_string(),
        Arc::new(SharedBudget::new(1_000_000)),
        backends,
        builtin_profiles(),
        false,
    );
    rt.run_root(COORDINATOR, "Go").await?;
    rt.settle().await;

    let status = |id: u32| rt.node(AgentId(id)).map(|n| n.status);
    assert_eq!(status(1), Some(AgentStatus::Cancelled));
    assert_eq!(status(2), Some(AgentStatus::Cancelled));
    assert_eq!(status(0), Some(AgentStatus::Done));
    assert_eq!(web.calls(), 0);
    assert_eq!(api.calls(), 0);
    Ok(())
}

#[tokio::test]
async fn one_budget_stops_every_agent_of_the_tree() -> TestResult {
    let addr = serve(|_| (200, "ok".to_string())).await?;
    let fx = Fixture::new()?;
    let coordinator = Arc::new(Script::new(
        "deep-model",
        vec![
            turn("", vec![delegate("d", "web", "A")]),
            turn("", vec![call("w", "wait_agents", json!({}))]),
            turn("", vec![finish("unreachable")]),
        ],
    ));
    // The child alone spends more than the whole tree may.
    let mut spend = turn("", vec![call("a", "list_assets", json!({}))]);
    spend.usage = TokenUsage {
        prompt_tokens: 0,
        completion_tokens: 500,
    };
    let web = Arc::new(Script::new(
        "m",
        vec![spend, turn("", vec![finish("unreachable")])],
    ));
    let backends = by_profile(vec![
        (COORDINATOR, Arc::new(Hooked::new(Arc::clone(&coordinator)))),
        (WEB, Arc::new(Hooked::new(Arc::clone(&web)))),
    ]);
    let budget = Arc::new(SharedBudget::new(400));
    let rt = fx.runtime(
        &addr.to_string(),
        Arc::clone(&budget),
        backends,
        builtin_profiles(),
        false,
    );
    let summary = rt.run_root(COORDINATOR, "Go").await?;
    rt.settle().await;
    assert_eq!(
        rt.node(AgentId(1)).map(|n| n.status),
        Some(AgentStatus::BudgetStopped)
    );
    assert_eq!(summary.stop_reason, StopReason::BudgetStopped);
    assert_eq!(web.calls(), 1, "no model call after the budget is gone");
    assert_eq!(coordinator.calls(), 2);
    assert!(budget.exhausted());

    // With the budget already gone nothing new starts.
    let late = Arc::new(Script::new(
        "deep-model",
        vec![
            turn("", vec![delegate("d", "web", "B")]),
            turn("", vec![finish("ok")]),
        ],
    ));
    let backends = by_profile(vec![(
        COORDINATOR,
        Arc::new(Hooked::new(Arc::clone(&late))),
    )]);
    let rt = fx.runtime(
        &addr.to_string(),
        budget,
        backends,
        builtin_profiles(),
        false,
    );
    let summary = rt.run_root(COORDINATOR, "Go").await?;
    assert_eq!(summary.stop_reason, StopReason::BudgetStopped);
    assert_eq!(late.calls(), 0);
    Ok(())
}

fn verify_args(id: &str, cwe: &str, addr: std::net::SocketAddr, traffic: i64) -> Value {
    let mut args = scripted::verify_args(
        id,
        traffic,
        &format!("http://{addr}/echo?q=MARK-{id}"),
        &format!("http://{addr}/echo?q=plain"),
        &format!("MARK-{id}"),
    );
    args["cwe"] = json!(cwe);
    args
}

#[tokio::test]
async fn specialists_write_to_one_workspace_and_the_report_lists_what_they_confirmed() -> TestResult
{
    let addr = serve(|t| {
        let q = t.split_once("q=").map_or("", |(_, q)| q);
        (200, format!("<html>{q}</html>"))
    })
    .await?;
    let fx = Fixture::new()?;
    let traffic = scripted::seed_traffic(&fx.store, "/echo")?;
    let coordinator = Arc::new(Script::new(
        "deep-model",
        vec![
            turn(
                "",
                vec![delegate("d1", "web", "A"), delegate("d2", "api_auth", "B")],
            ),
            turn("", vec![call("w", "wait_agents", json!({}))]),
            turn("", vec![call("l", "list_findings", json!({}))]),
            turn("", vec![finish("merged")]),
        ],
    ));
    let web = Arc::new(Script::new(
        "m",
        vec![
            turn(
                "",
                vec![call(
                    "v",
                    "verify_poc",
                    verify_args("F-WEB", "cwe-79", addr, traffic),
                )],
            ),
            turn("", vec![finish("web found one")]),
        ],
    ));
    let api = Arc::new(Script::new(
        "m",
        vec![
            turn(
                "",
                vec![call(
                    "v",
                    "verify_poc",
                    verify_args("F-API", "cwe-639", addr, traffic),
                )],
            ),
            turn(
                "",
                vec![call(
                    "f",
                    "finish_goal",
                    json!({ "status": "achieved", "summary": "api found one", "open_items": ["admin routes untested"] }),
                )],
            ),
        ],
    ));
    let backends = by_profile(vec![
        (COORDINATOR, Arc::new(Hooked::new(Arc::clone(&coordinator)))),
        (WEB, Arc::new(Hooked::new(web))),
        ("api_auth", Arc::new(Hooked::new(api))),
    ]);
    let rt = fx.runtime(
        &addr.to_string(),
        Arc::new(SharedBudget::new(1_000_000)),
        backends,
        builtin_profiles(),
        false,
    );
    rt.run_root(COORDINATOR, "Go").await?;

    let ids: Vec<String> = fx
        .store
        .list_findings()?
        .into_iter()
        .map(|f| f.id)
        .collect();
    assert!(ids.contains(&"F-WEB".to_string()) && ids.contains(&"F-API".to_string()));
    // The coordinator sees both through the shared workspace.
    let listing = tool_result(&coordinator.requests()[3].0, "list_findings");
    assert!(listing[0].contains("F-WEB") && listing[0].contains("F-API"));
    // And each specialist's report names its own confirmed finding and open item.
    let web_report = rt.report(AgentId(1)).ok_or("web report")?;
    assert_eq!(web_report.confirmed, vec!["F-WEB".to_string()]);
    let api_report = rt.report(AgentId(2)).ok_or("api report")?;
    assert_eq!(api_report.confirmed, vec!["F-API".to_string()]);
    assert!(
        api_report
            .open_items
            .contains(&"admin routes untested".to_string())
    );
    Ok(())
}

#[tokio::test]
async fn a_specialist_compacts_its_own_history() -> TestResult {
    let addr = serve(|_| (200, "ok".to_string())).await?;
    let fx = Fixture::new()?;
    let coordinator = Arc::new(Script::new(
        "deep-model",
        vec![
            turn("", vec![delegate("d", "web", "Long job")]),
            turn("", vec![call("w", "wait_agents", json!({}))]),
            turn("", vec![finish("ok")]),
        ],
    ));
    let mut turns: Vec<LlmTurnResponse> = (0..20)
        .map(|i| turn("", vec![call(&format!("t{i}"), "list_assets", json!({}))]))
        .collect();
    turns.push(turn("", vec![finish("done")]));
    let web = Arc::new(Script::new("m", turns));
    let backends = by_profile(vec![
        (COORDINATOR, Arc::new(Hooked::new(Arc::clone(&coordinator)))),
        (WEB, Arc::new(Hooked::new(Arc::clone(&web)))),
    ]);
    let mut profiles = builtin_profiles();
    for p in &mut profiles {
        if p.id == WEB {
            p.max_history_messages = 8;
            p.max_turns = 30;
        }
    }
    let rt = fx.runtime(
        &addr.to_string(),
        Arc::new(SharedBudget::new(1_000_000)),
        backends,
        profiles,
        false,
    );
    rt.run_root(COORDINATOR, "Go").await?;

    let longest = web
        .requests()
        .iter()
        .map(|(m, _)| m.len())
        .max()
        .unwrap_or(0);
    assert!(longest <= 12, "child history grew to {longest} messages");
    assert_eq!(web.calls(), 21);
    // The coordinator's own conversation was never touched by the child's turns.
    assert!(coordinator.requests().iter().all(|(m, _)| m.len() <= 8));
    Ok(())
}

#[tokio::test]
async fn a_specialist_follows_the_playbooks_that_fit_its_task_not_only_its_fixed_ones() -> TestResult
{
    let fx = Fixture::new()?;
    let coordinator = Arc::new(Script::new(
        "deep-model",
        vec![
            turn(
                "",
                vec![delegate(
                    "d1",
                    "web",
                    "Test the GraphQL endpoint: introspection, query depth and per-resolver authorization",
                )],
            ),
            turn("", vec![call("w", "wait_agents", json!({}))]),
            turn("", vec![finish("reported")]),
        ],
    ));
    let web = Arc::new(Script::new(
        "web-model",
        vec![turn("", vec![finish("web done")])],
    ));
    let mut queues: HashMap<String, VecDeque<Arc<Script>>> = HashMap::new();
    queues.insert(
        "deep-model".into(),
        VecDeque::from([Arc::clone(&coordinator)]),
    );
    queues.insert("web-model".into(), VecDeque::from([Arc::clone(&web)]));
    let queues = Arc::new(Mutex::new(queues));
    let routing = agent::ModelRoleRouting {
        default_model: "web-model".into(),
        smol_model: None,
        reasoning_model: Some("deep-model".into()),
    };
    let backends = route_backends(routing, move |name| {
        let mut q = queues.lock().map_err(|e| e.to_string())?;
        let script = q
            .get_mut(name)
            .and_then(VecDeque::pop_front)
            .ok_or_else(|| format!("no script for {name}"))?;
        Ok(Arc::new(Hooked::new(script)) as Arc<dyn LlmBackend>)
    });
    let rt = fx.runtime(
        "127.0.0.1:9",
        Arc::new(SharedBudget::new(1_000_000)),
        backends,
        builtin_profiles(),
        false,
    );
    rt.run_root(COORDINATOR, "Assess the API").await?;
    let first = serde_json::to_string(&web.requests()[0].0)?;
    assert!(
        first.contains("GraphQL API Security Review"),
        "matched playbook missing"
    );
    assert!(
        first.contains("API Surface & Endpoint Review"),
        "fixed playbook kept"
    );
    assert!(
        !first.contains("Smart Contract Audit"),
        "unrelated playbook left out"
    );
    Ok(())
}
