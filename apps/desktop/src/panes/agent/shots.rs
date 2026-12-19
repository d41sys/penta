//! The agent chat drawn over seeded conversations (no model is reachable in a test): a tool
//! call stays folded until pressed, an approval waits inline, a reply streams with Stop in the
//! composer, a failed turn offers Retry, New chat shows the example prompts and a prompt fills
//! the composer. With `PENTA_AGENT_SHOTS=<dir>` each state is
//! also pictured (and its tree written) at 1512x949, 1280x800 and 900x600, light and dark.

use std::path::{Path, PathBuf};

use domain::init_workspace;
use serde_json::json;
use weft::Runtime;
use weft::script::{Options, run};

use super::autonomous::sync;
use super::model::{AgentEntry, Backend, FinishReason, Setup, ToolStatus};
use crate::App;

const REPLY: &str = "Two endpoints take an object id the second role can change:\n\n\
- `GET /api/invoices/{id}` returns another tenant's invoice.\n\
- `PATCH /api/users/{id}` accepts a role change.\n\n\
The request that shows it:\n\n\
```http\nGET /api/invoices/101 HTTP/1.1\nHost: shop.lab\nCookie: session=bob\n```\n\n\
I recorded both as hypotheses.";

/// A workspace in a folder removed when the returned guard drops.
fn workspace() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("lab");
    init_workspace(&folder.join(".penta/workspace"), "lab", &[]).unwrap();
    (dir, folder)
}

fn step(rt: &mut Runtime<App>, shots: &Path, source: &str) {
    let mut opts = Options::new("agent-shots", shots);
    opts.pictures = std::env::var_os("WEFT_NO_GPU").is_none();
    if let Err(e) = run(rt, source, &opts) {
        panic!("{e}\nin:\n{source}");
    }
}

/// Pictures of the pane as it is now, named `state`, when `PENTA_AGENT_SHOTS` names a folder.
fn pictures(rt: &mut Runtime<App>, state: &str) {
    let Some(dir) = std::env::var_os("PENTA_AGENT_SHOTS").map(PathBuf::from) else {
        return;
    };
    std::fs::create_dir_all(dir.join("trees")).unwrap();
    let mut s = String::new();
    for (w, h) in [(1512, 949), (1280, 800), (900, 600)] {
        for theme in ["light", "dark"] {
            let on = if theme == "dark" { "on" } else { "off" };
            s.push_str(&format!(
                "size {w} {h}\ndark {on}\ntick 300\nsettle\ntree {}\nshot {}\n",
                dir.join("trees")
                    .join(format!("{state}-{w}x{h}-{theme}.json"))
                    .display(),
                dir.join(format!("agent-{state}-{w}x{h}-{theme}.png"))
                    .display(),
            ));
        }
    }
    s.push_str("size 1512 949\ndark off\ntick 100\nsettle\n");
    step(rt, &dir, &s);
}

/// Opens a chat titled `title` with `entries`, running (a reply streaming in `stream`) or not.
fn seed_chat(app: &mut App, title: &str, entries: Vec<AgentEntry>, running: bool, stream: &str) {
    let a = &mut app.agent.autonomous;
    let id = a.registry.create(title, Setup::default()).unwrap();
    {
        let mut tasks = a.registry.lock();
        let task = tasks.get_mut(&id).unwrap();
        task.entries = entries;
        task.running = running;
        task.stream_text = stream.to_string();
    }
    a.selected_id = Some(id);
    sync(app);
}

fn conversation() -> Vec<AgentEntry> {
    vec![
        AgentEntry::User {
            at_ms: 1,
            text: "Check the invoice endpoints for IDOR between alice and bob.".into(),
            attached: vec!["API Surface & Endpoint Review".into()],
            goal: None,
        },
        AgentEntry::Tool {
            at_ms: 2,
            call_id: "c1".into(),
            name: "search_traffic".into(),
            target: String::new(),
            arguments: json!({"query": "/api/invoices", "limit": 20}),
            status: ToolStatus::Done,
            result: Some("3 exchanges: GET /api/invoices/101, /102, /103".into()),
        },
        AgentEntry::Assistant {
            at_ms: 4,
            text: REPLY.into(),
        },
        AgentEntry::User {
            at_ms: 5,
            text: "Send the PATCH as bob to confirm.".into(),
            attached: Vec::new(),
            goal: None,
        },
        AgentEntry::Tool {
            at_ms: 6,
            call_id: "c3".into(),
            name: "http_request".into(),
            target: String::new(),
            arguments: json!({"url": "https://shop.lab/api/users/7", "method": "PATCH"}),
            status: ToolStatus::PendingApproval,
            result: None,
        },
    ]
}

#[test]
fn the_chat_folds_tool_calls_waits_for_approval_streams_and_retries_failures() {
    let (_dir, folder) = workspace();
    let shots = folder.join("script");
    std::fs::create_dir_all(&shots).unwrap();
    let mut rt = Runtime::new(
        App::new(&folder, true),
        crate::view,
        (1512.0, 949.0),
        1.0,
        false,
    );
    crate::setup(&mut rt, true);
    step(
        &mut rt,
        &shots,
        "size 1512 949\nkey k cmd\ntick 100\nsettle\ntype Agent\ntick 100\n\
         key Enter\ntick 300\nsettle\n",
    );

    // The empty chat: one line and example prompts; a prompt fills the composer.
    pictures(&mut rt, "empty");
    let prompt = rt.rect_of("agent-empty-prompt-0").expect("example prompt");
    rt.press_at(prompt.x + prompt.w / 2.0, prompt.y + prompt.h / 2.0);
    assert!(
        rt.state()
            .agent
            .autonomous
            .prompt_text
            .starts_with("List the in-scope hosts"),
        "a prompt fills the composer"
    );

    // A conversation: tool calls are one line each until pressed; an approval waits inline.
    rt.update(|app, _| {
        app.agent.autonomous.prompt_text.clear();
        seed_chat(app, "Invoice IDOR", conversation(), true, "");
    });
    step(&mut rt, &shots, "tick 300\nsettle\n");
    assert!(rt.rect_of("agent-tool-1-2-row").is_some());
    assert!(rt.rect_of("agent-tool-1-2-detail-0").is_none());
    assert!(rt.rect_of("agent-approve-4").is_some(), "approval inline");
    pictures(&mut rt, "approval");
    let tool = rt.rect_of("agent-tool-1-2-row").unwrap();
    rt.press_at(tool.x + tool.w / 2.0, tool.y + tool.h / 2.0);
    step(&mut rt, &shots, "tick 300\nsettle\n");
    assert!(
        rt.rect_of("agent-tool-1-2-detail-0").is_some(),
        "pressing a tool call shows its input"
    );
    pictures(&mut rt, "tool-open");

    // A reply streaming in.
    rt.update(|app, _| {
        let mut entries = conversation();
        entries.truncate(2);
        seed_chat(app, "Streaming", entries, true, &REPLY[..120]);
    });
    step(&mut rt, &shots, "tick 300\nsettle\n");
    assert!(rt.rect_of("agent-stop").is_some(), "Stop while running");
    assert!(rt.rect_of("agent-send").is_none());
    pictures(&mut rt, "streaming");

    // A run with specialists: the tree shows each agent, only a running one has a note field
    // and Stop, and a tool call opens its request in the manual tools.
    rt.update(|app, _| {
        let node = |id: u32, parent: Option<u32>, specialist: &str, status: agent::AgentStatus| {
            agent::AgentNode {
                id: agent::AgentId(id),
                parent: parent.map(agent::AgentId),
                specialist: specialist.into(),
                task: agent::TaskSpec {
                    objective: format!("Look at the {specialist} surface"),
                    ..agent::TaskSpec::default()
                },
                status,
                model: "m".into(),
                tokens: 1200,
                started_ms: 1,
            }
        };
        let mut entries = conversation();
        entries.truncate(1);
        entries.push(AgentEntry::Tool {
            at_ms: 3,
            call_id: "a1:h1".into(),
            name: "http_request".into(),
            target: "a1 web · GET shop.lab".into(),
            arguments: json!({"url": "https://shop.lab/api/invoices/101", "method": "GET"}),
            status: ToolStatus::Done,
            result: Some("HTTP 200".into()),
        });
        entries.push(AgentEntry::Agents {
            at_ms: 7,
            nodes: vec![
                node(0, None, "coordinator", agent::AgentStatus::Waiting),
                node(1, Some(0), "web", agent::AgentStatus::Running),
                node(2, Some(0), "code", agent::AgentStatus::Done),
            ],
        });
        seed_chat(app, "Agents", entries, true, "");
    });
    step(&mut rt, &shots, "tick 300\nsettle\n");
    assert!(
        rt.rect_of("agent-tree-2-a1").is_some(),
        "the web agent has a row"
    );
    assert!(
        rt.rect_of("agent-stop-2-a1").is_some(),
        "a running agent can be stopped"
    );
    assert!(rt.rect_of("agent-steer-2-a1").is_some(), "and given a note");
    assert!(
        rt.rect_of("agent-stop-2-a2").is_none(),
        "a finished agent has no controls"
    );
    // With no run behind the tree (it is seeded), a note is refused and kept for another try.
    let chat = rt.state().agent.autonomous.selected_id.unwrap();
    rt.update(|app, _| {
        app.agent
            .autonomous
            .steer_inputs
            .insert((chat, agent::AgentId(1)), "Skip the login page".into());
    });
    step(
        &mut rt,
        &shots,
        "press agent-steer-send-2-a1\ntick 100\nsettle\n",
    );
    assert_eq!(
        rt.state()
            .agent
            .autonomous
            .steer_inputs
            .get(&(chat, agent::AgentId(1)))
            .map(String::as_str),
        Some("Skip the login page")
    );
    let tool = rt.rect_of("agent-tool-1-3-row").unwrap();
    rt.press_at(tool.x + tool.w / 2.0, tool.y + tool.h / 2.0);
    step(&mut rt, &shots, "tick 300\nsettle\n");
    assert!(
        rt.rect_of("agent-tool-1-3-open-Request-Repeater").is_some(),
        "an open request call offers the manual tools"
    );
    pictures(&mut rt, "agents");

    // A failed turn: the error and Retry.
    rt.update(|app, _| {
        let mut entries = conversation();
        entries.truncate(1);
        entries.push(AgentEntry::Finished {
            at_ms: 9,
            reason: FinishReason::Error,
            detail: "Ollama is not running at 127.0.0.1:11434. Start it or pick another provider."
                .into(),
        });
        seed_chat(app, "Failed", entries, false, "");
    });
    step(&mut rt, &shots, "tick 300\nsettle\n");
    assert!(
        rt.rect_of("agent-retry").is_some(),
        "a failed turn offers Retry"
    );
    pictures(&mut rt, "error");

    // An ACP chat: the mode is Act and disabled, and says why.
    rt.update(|app, _| {
        let mut entries = conversation();
        entries.truncate(1);
        seed_chat(app, "On an agent", entries, false, "");
        let id = app.agent.autonomous.selected_id.unwrap();
        app.agent
            .autonomous
            .registry
            .lock()
            .get_mut(&id)
            .unwrap()
            .setup
            .backend = Some(Backend::Acp("omp".into()));
        sync(app);
    });
    step(
        &mut rt,
        &shots,
        "a11y on\ntick 300\nsettle\nexpect agent-mode disabled = true\n\
         expect agent-mode tooltip = This agent runs its own tools: only Act mode is available.\n\
         expect agent-effort disabled = true\nexpect agent-add disabled = true\n",
    );
    pictures(&mut rt, "acp-chat");

    // New chat goes back to the example prompts.
    step(&mut rt, &shots, "press agent-new-chat\ntick 100\nsettle\n");
    assert_eq!(rt.state().agent.autonomous.selected_id, None);
    assert!(rt.rect_of("agent-empty-prompt-0").is_some());
}
