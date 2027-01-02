//! The agent chat drawn over seeded conversations (no model is reachable in a test): a tool
//! call stays folded until pressed, an approval waits inline, a reply streams with Stop in the
//! composer, a failed turn offers Retry, New chat shows the example prompts and a prompt fills
//! the composer. With `PENTA_AGENT_SHOTS=<dir>` each state is
//! also pictured (and its tree written) at 1512x949, 1280x800 and 900x600, light and dark.

use std::path::{Path, PathBuf};

use agent::ModelRole;
use domain::init_workspace;
use serde_json::json;
use weft::Runtime;
use weft::script::{Options, run};

use super::autonomous::sync;
use super::live::{self, two_providers};
use super::model::{AgentEntry, Backend, FinishReason, PlanStep, Setup, ToolStatus};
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
    pictures_at(rt, state, &[(1512, 949), (1280, 800), (900, 600)]);
}

fn pictures_at(rt: &mut Runtime<App>, state: &str, sizes: &[(u32, u32)]) {
    let Some(dir) = std::env::var_os("PENTA_AGENT_SHOTS").map(PathBuf::from) else {
        return;
    };
    std::fs::create_dir_all(dir.join("trees")).unwrap();
    let mut s = String::new();
    for (w, h) in sizes {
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
    assert!(
        rt.rect_of("agent-tool-4-6-detail-0").is_some(),
        "a call that waits for an answer shows what it does"
    );
    pictures(&mut rt, "approval");
    rt.update(|_, act| act.scroll_into_view("agent-tool-1-2-row"));
    step(&mut rt, &shots, "tick 300\nsettle\n");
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

    // A long chat: a plan, reasoning, and calls that are done, failed and running.
    rt.update(|app, _| {
        let mut entries = conversation();
        entries.truncate(2);
        entries.insert(
            1,
            AgentEntry::Plan {
                at_ms: 2,
                steps: [
                    "Read what History saw",
                    "Replay as bob",
                    "Record the finding",
                ]
                .iter()
                .enumerate()
                .map(|(i, s)| PlanStep {
                    content: (*s).to_string(),
                    done: i == 0,
                })
                .collect(),
            },
        );
        entries.insert(
            2,
            AgentEntry::Thought {
                at_ms: 2,
                text: "Alice owns invoice 101, so bob reading it would be an IDOR.".into(),
            },
        );
        let call = |name: &str, arguments, status, result: Option<&str>| AgentEntry::Tool {
            at_ms: 10,
            call_id: name.into(),
            name: name.into(),
            target: String::new(),
            arguments,
            status,
            result: result.map(str::to_string),
        };
        entries.push(call(
            "edit",
            json!({"path": "poc.py", "old_string": "user = 'alice'", "new_string": "user = 'bob'"}),
            ToolStatus::Done,
            None,
        ));
        entries.push(call(
            "http_request",
            json!({"url": "https://shop.lab/api/invoices/101"}),
            ToolStatus::Failed,
            Some("connection refused"),
        ));
        entries.push(call(
            "execute",
            json!({"command": "curl -sk https://shop.lab/api/invoices/101"}),
            ToolStatus::Running,
            None,
        ));
        seed_chat(app, "A long look at invoices", entries, true, "");
        app.agent.expanded.insert("agent-thought-2-2".into());
        app.agent.expanded.insert("agent-tool-4-10".into());
    });
    step(&mut rt, &shots, "tick 300\nsettle\n");
    pictures(&mut rt, "long");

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

#[test]
fn a_model_set_for_plans_in_settings_is_the_one_a_plan_chat_names() {
    let sizes = &[(1280, 800), (900, 600)];
    // No request is sent: the port is never connected to.
    let linked = two_providers(([127, 0, 0, 1], 9).into());
    let folder = live::workspace("roles-settings", linked);
    let (mut rt, shots) = live::open(&folder);
    step(
        &mut rt,
        &shots,
        "key , cmd\ntick 300\nsettle\npress settings-nav-agents\ntick 300\nsettle\n\
         press settings-agent-role-reasoning\ntick 200\nsettle\n",
    );
    pictures_at(&mut rt, "roles-open", sizes);
    step(
        &mut rt,
        &shots,
        "press settings-agent-role-reasoning:list:2\ntick 100\n",
    );
    live::until(&mut rt, "the composer to know the choice", |a| {
        a.agent.linked.role_provider(ModelRole::Reasoning).is_some()
    });
    step(&mut rt, &shots, "tick 300\nsettle\n");
    pictures_at(&mut rt, "roles", sizes);

    rt.update(|app, _| {
        let mut entries = conversation();
        entries.truncate(3);
        seed_chat(app, "Invoice IDOR", entries, false, "");
    });
    step(
        &mut rt,
        &shots,
        "key k cmd\ntick 100\nsettle\ntype Agent\ntick 100\nkey Enter\ntick 300\nsettle\n\
         press agent-reply-2-4-fork\ntick 100\npress agent-mode\ntick 100\npress agent-mode:menu:1\n\
         a11y on\ntick 300\nsettle\nexpect agent-model disabled = true\n\
         expect agent-model tooltip = model-b (Fake p-b) answers in Plan mode. Change it in Settings › Agents, under “Plans and code review”.\n",
    );
    pictures_at(&mut rt, "forked-plan", sizes);
    let fork = rt.state().agent.autonomous.selected_id.unwrap();
    step(
        &mut rt,
        &shots,
        &format!("press agent-chat-menu-{fork}\ntick 200\nsettle\n"),
    );
    pictures_at(&mut rt, "chat-menu", sizes);
}

fn save_beside(rt: &Runtime<App>, s: super::settings::AgentSettings) {
    let host = rt.state().host.as_ref().unwrap();
    super::settings::save_settings(host, s, Default::default()).unwrap();
}

#[test]
fn pics_settings() {
    use crate::pics::{go, shot, view};
    let mut s = two_providers(([127, 0, 0, 1], 9).into());
    s.providers[1].fallback = true;
    let folder = live::workspace("pics-settings", s);
    let (mut rt, _) = live::open(&folder);
    go(
        &mut rt,
        "key , cmd\ntick 300\nsettle\npress settings-nav-agents\ntick 300\nsettle",
    );
    view(&mut rt, 1280, 800, false, false);
    shot(&mut rt, "set-closed-1280-light-en");
    go(&mut rt, "press settings-agent-role-small\ntick 300");
    shot(&mut rt, "set-open-1280-light-en");
    go(&mut rt, "press settings-agent-role-small:list:2\ntick 300");
    live::until(&mut rt, "chosen", |a| {
        a.agent.linked.role_provider(ModelRole::Small).is_some()
    });
    view(&mut rt, 1280, 800, true, true);
    go(&mut rt, "tick 6000");
    shot(&mut rt, "set-chosen-1280-dark-vi");
    view(&mut rt, 480, 820, false, true);
    shot(&mut rt, "set-chosen-480-light-vi");
    go(&mut rt, "press settings-agent-role-reasoning\ntick 300");
    shot(&mut rt, "set-open-480-light-vi");
}

#[test]
fn pics_chat() {
    use crate::pics::{go, shot, view};
    let mut s = two_providers(([127, 0, 0, 1], 9).into());
    s.providers[1].fallback = true;
    let folder = live::workspace("pics-chat", s.clone());
    let (mut rt, _) = live::open(&folder);
    rt.update(|app, _| {
        let mut entries = conversation();
        entries.truncate(3);
        seed_chat(
            app,
            "Invoice IDOR between alice and bob",
            entries,
            false,
            "",
        );
    });
    view(&mut rt, 1280, 800, false, false);
    go(&mut rt, "hover agent-reply-2-4-fork\ntick 1200");
    shot(&mut rt, "fork-hover-1280-light-en");
    rt.update(|app, _| app.agent.autonomous.chats_open = false);
    view(&mut rt, 480, 820, true, true);
    go(&mut rt, "hover agent-reply-2-4-fork\ntick 1200");
    shot(&mut rt, "fork-hover-480-dark-vi");
    rt.update(|app, _| app.agent.autonomous.chats_open = true);
    let id = rt.state().agent.autonomous.selected_id.unwrap();
    view(&mut rt, 1280, 800, true, true);
    go(&mut rt, &format!("press agent-chat-menu-{id}\ntick 400"));
    shot(&mut rt, "chat-menu-1280-dark-vi");
    go(&mut rt, "key Escape\ntick 200");
    view(&mut rt, 480, 820, false, false);
    go(&mut rt, &format!("press agent-chat-menu-{id}\ntick 400"));
    shot(&mut rt, "chat-menu-480-light-en");
    go(
        &mut rt,
        "key Escape\ntick 200\npress agent-reply-2-4-fork\ntick 600",
    );
    view(&mut rt, 1280, 800, false, true);
    shot(&mut rt, "forked-1280-light-vi");
    rt.update(|app, _| app.agent.autonomous.chats_open = false);
    view(&mut rt, 480, 820, true, false);
    shot(&mut rt, "forked-480-dark-en");

    view(&mut rt, 1280, 800, true, false);
    go(&mut rt, "tick 6000\nhover agent-model\ntick 1200");
    shot(&mut rt, "model-tip-1280-dark-en");
    s.roles.set(ModelRole::Small, Some("p-b".into()));
    s.providers[0].fallback = true;
    save_beside(&rt, s);
    rt.update(|app, _| super::load_agent_settings(app));
    live::until(&mut rt, "small", |a| {
        a.agent.linked.role_provider(ModelRole::Small).is_some()
    });
    view(&mut rt, 480, 820, false, true);
    go(&mut rt, "hover agent-model\ntick 1200");
    shot(&mut rt, "model-tip-480-light-vi");
}

#[test]
fn pics_side() {
    use crate::panes::message::{Agent, ask_agent};
    use crate::pics::{go, shot, view};
    let (addr, _seen) = live::provider();
    let mut s = two_providers(addr);
    s.providers[0].fallback = true;
    s.roles.set(ModelRole::Small, Some("p-b".into()));
    let folder = live::workspace("pics-side", s.clone());
    let (mut rt, _) = live::open(&folder);
    let id = live::recorded(&rt);
    rt.update(|app, _| ask_agent(app, id, Agent::Explain));
    live::until(&mut rt, "the question", |a| !a.agent.side.input.is_empty());
    view(&mut rt, 1280, 800, false, false);
    shot(&mut rt, "side-note-1280-light-en");
    view(&mut rt, 480, 820, true, true);
    shot(&mut rt, "side-note-480-dark-vi");
    for (i, (w, h, dark, vi, name)) in [
        (480, 820, false, true, "side-toast-480-light-vi"),
        (1280, 800, true, true, "side-toast-1280-dark-vi"),
    ]
    .into_iter()
    .enumerate()
    {
        view(&mut rt, w, h, dark, vi);
        s.providers[0].model = format!("model-new-{i}");
        save_beside(&rt, s.clone());
        go(&mut rt, "press agent-side-send\ntick 16");
        live::until(&mut rt, "the refusal", |a| !a.agent.side.busy);
        shot(&mut rt, name);
    }
}

fn long_names() -> super::settings::AgentSettings {
    let mut s = two_providers(([127, 0, 0, 1], 9).into());
    s.providers[0].model = "claude-sonnet-4-5-20250929-thinking".into();
    s.providers[1].name = "Company gateway, Frankfurt region".into();
    s.providers[1].fallback = true;
    s
}

const SHUT: &str = "key Escape\ntick 300";

#[test]
fn pics_m_settings() {
    use crate::pics::{go, matrix};
    let folder = live::workspace("pics-m-settings", long_names());
    let (mut rt, _) = live::open(&folder);
    go(
        &mut rt,
        "key , cmd\ntick 300\nsettle\npress settings-nav-agents\ntick 300\nsettle",
    );
    matrix(
        &mut rt,
        "settings",
        &[
            ("0rest", "", ""),
            (
                "1hover-small",
                "hover settings-agent-role-small\ntick 900",
                "",
            ),
            (
                "2open-small",
                "press settings-agent-role-small\ntick 400",
                SHUT,
            ),
            (
                "3hover-plan",
                "hover settings-agent-role-reasoning\ntick 900",
                "",
            ),
            (
                "4open-plan",
                "press settings-agent-role-reasoning\ntick 400\nhover settings-agent-role-reasoning:list:2\ntick 300",
                SHUT,
            ),
        ],
    );
}

#[test]
fn pics_m_chat() {
    use crate::pics::matrix;
    let folder = live::workspace("pics-m-chat", long_names());
    let (mut rt, _) = live::open(&folder);
    rt.update(|app, _| {
        let mut entries = conversation();
        entries.truncate(3);
        seed_chat(
            app,
            "Invoice IDOR between alice and bob",
            entries,
            false,
            "",
        );
    });
    let id = rt.state().agent.autonomous.selected_id.unwrap();
    let hover = format!("hover agent-chat-menu-{id}\ntick 900");
    let open = format!("press agent-chat-menu-{id}\ntick 400");
    let item = format!("{open}\nhover agent-chat-menu-{id}:menu:2\ntick 300");
    let states = [
        ("1hover", hover.as_str(), ""),
        ("2open", open.as_str(), SHUT),
        ("3item", item.as_str(), SHUT),
    ];
    matrix(&mut rt, "chatmenu", &states);
    rt.update(|app, _| app.agent.autonomous.chats_open = false);
    matrix(
        &mut rt,
        "chat",
        &[
            ("0rest", "", ""),
            ("1fork-hover", "hover agent-reply-2-4-fork\ntick 1200", ""),
            ("2model-hover", "hover agent-model\ntick 1200", ""),
            ("3model-open", "press agent-model\ntick 400", SHUT),
        ],
    );
}

#[test]
fn pics_m_side() {
    use crate::panes::message::{Agent, ask_agent};
    let mut s = long_names();
    s.providers[0].fallback = true;
    s.roles.set(ModelRole::Small, Some("p-b".into()));
    let folder = live::workspace("pics-m-side", s);
    let (mut rt, _) = live::open(&folder);
    let id = live::recorded(&rt);
    rt.update(|app, _| ask_agent(app, id, Agent::Explain));
    live::until(&mut rt, "the question", |a| !a.agent.side.input.is_empty());
    crate::pics::matrix(
        &mut rt,
        "side",
        &[
            ("0rest", "", ""),
            ("1chip-hover", "hover agent-side-chip\ntick 900", ""),
            ("2ask-hover", "hover agent-side-send\ntick 900", ""),
        ],
    );
}
