//! The Plugins sub-tab driven as a person would, over a real shell: Run in terminal puts the
//! previewed command at the Terminal prompt (it is told to the Mentor Lens as a command waiting
//! to be read, never as one that ran), an install command goes the same way, and the states the
//! registry in the repo cannot show (a tool that is installed, a guide that does not read).
//! With `PENTA_TOOLS_SHOTS=<dir>` each state also writes its picture there.

use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use domain::{EventKind, WorkspaceStore, init_workspace};
use weft::Runtime;
use weft::script::{Options, run};

use crate::App;

/// A workspace whose Settings › Terminal › Shell is `/bin/sh`, in a folder removed with the guard.
pub(crate) fn workspace() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("lab");
    let layout = init_workspace(&folder.join(".penta/workspace"), "lab", &[]).unwrap();
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
    let prefs = serde_json::json!({ "shell": "/bin/sh" }).to_string();
    store.set_kv("weft_terminal_prefs", &prefs, 1).unwrap();
    (dir, folder)
}

pub(crate) fn runtime(folder: &Path) -> Runtime<App> {
    let mut rt = Runtime::new(
        App::new(folder, true),
        crate::view,
        (1280.0, 800.0),
        1.0,
        false,
    );
    crate::setup(&mut rt, true);
    rt
}

pub(crate) fn step(rt: &mut Runtime<App>, folder: &Path, source: &str) {
    step_with(rt, folder, source, false);
}

pub(crate) fn step_with(rt: &mut Runtime<App>, folder: &Path, source: &str, pictures: bool) {
    let mut opts = Options::new("tools-live", folder);
    opts.pictures = pictures;
    if let Err(e) = run(rt, source, &opts) {
        panic!("{e}\nin:\n{source}");
    }
}

/// Runs until `done`, at most 10 s.
pub(crate) fn until(rt: &mut Runtime<App>, what: &str, mut done: impl FnMut(&App) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        rt.run_proxied();
        if done(rt.state()) {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(10));
    }
}

/// The Tools pane open on its Plugins sub-tab, the registry read, `httpx` chosen.
fn open_tools(folder: &Path) -> Runtime<App> {
    let mut rt = runtime(folder);
    step(
        &mut rt,
        folder,
        "size 1280 800\nsettle\nkey k cmd\ntick 100\nsettle\ntype Tools\ntick 100\nkey Enter\ntick 300\nsettle\n",
    );
    until(&mut rt, "the registry", |app| !app.tools.catalog.is_empty());
    step(
        &mut rt,
        folder,
        "tick 100\nsettle\npress tools-plugin-row-httpx\ntick 100\nsettle\nexpect tools-run w > 100\n",
    );
    rt
}

/// A picture of the state, when `PENTA_TOOLS_SHOTS` names a folder: at 1280x800 and 900x600,
/// in both themes.
fn shots(rt: &mut Runtime<App>, folder: &Path, name: &str) {
    let Some(dir) = std::env::var_os("PENTA_TOOLS_SHOTS").map(PathBuf::from) else {
        return;
    };
    std::fs::create_dir_all(&dir).unwrap();
    for (w, h) in [(1280, 800), (900, 600)] {
        for dark in ["off", "on"] {
            let file = dir.join(format!("{name}-{w}x{h}-{dark}.png"));
            step_with(
                rt,
                folder,
                &format!(
                    "dark {dark}\nsize {w} {h}\nsettle\nshot {}\n",
                    file.display()
                ),
                true,
            );
        }
    }
    step(rt, folder, "dark off\nsize 1280 800\nsettle\n");
}

/// The commands the Terminal has been told wait at its prompt, oldest first.
pub(crate) fn pasted(app: &App) -> Vec<String> {
    app.host
        .as_ref()
        .unwrap()
        .bus()
        .snapshot()
        .iter()
        .filter(|e| e.kind == EventKind::MentorExplanationReady)
        .filter(|e| e.payload["auto_executed"] == false)
        .filter_map(|e| e.payload["command"].as_str().map(str::to_string))
        .collect()
}

#[test]
fn run_in_terminal_puts_exactly_the_previewed_command_at_the_prompt() {
    let (_guard, folder) = workspace();
    let mut rt = open_tools(&folder);
    // A value that a shell would split and run: it stays one quoted argument.
    step(
        &mut rt,
        &folder,
        "focus tools-opt-target_url:input\ntype a b;id\ntick 100\nsettle\n",
    );
    let preview = {
        let app = rt.state();
        let tool = app.tools.shown_tool().unwrap();
        app.tools.command(tool).unwrap()
    };
    assert_eq!(
        preview,
        "httpx -silent -json -title -tech-detect -status-code -disable-update-check -no-fallback-scheme -u 'a b;id'"
    );
    step(
        &mut rt,
        &folder,
        &format!("expect tools-cmd-preview:input value = {preview}\npress tools-run-terminal\n"),
    );
    until(&mut rt, "the command at the prompt", |app| {
        !pasted(app).is_empty()
    });
    assert_eq!(pasted(rt.state()), vec![preview]);
}

#[test]
fn a_tool_that_is_not_installed_offers_its_install_command_at_the_prompt() {
    let (_guard, folder) = workspace();
    let mut rt = open_tools(&folder);
    rt.update(|app, _| {
        for t in &mut app.tools.catalog {
            t.plugin.installed_on_path = false;
        }
    });
    step(
        &mut rt,
        &folder,
        "tick 100\nsettle\nexpect tools-install w > 50\nexpect tools-install-command w > 100\n",
    );
    shots(&mut rt, &folder, "not-installed");
    let install = rt.state().tools.shown_tool().unwrap().install.clone();
    step(&mut rt, &folder, "press tools-install\n");
    until(&mut rt, "the install command at the prompt", |app| {
        !pasted(app).is_empty()
    });
    assert_eq!(pasted(rt.state()), vec![install]);
}

#[test]
fn an_installed_tool_has_no_install_section() {
    let (_guard, folder) = workspace();
    let mut rt = open_tools(&folder);
    rt.update(|app, _| {
        for t in &mut app.tools.catalog {
            t.plugin.installed_on_path = true;
        }
    });
    step(
        &mut rt,
        &folder,
        "tick 100\nsettle\nexpect-missing tools-install\nexpect tools-run w > 100\n",
    );
    shots(&mut rt, &folder, "installed");
}

#[test]
fn a_guide_that_does_not_read_says_so_and_the_form_still_works() {
    let (_guard, folder) = workspace();
    let mut rt = open_tools(&folder);
    rt.update(|app, _| {
        for t in &mut app.tools.catalog {
            t.guide_error = Some("GUIDE.md is missing".to_string());
        }
    });
    step(
        &mut rt,
        &folder,
        "tick 100\nsettle\nexpect tools-guide-missing w > 100\nexpect-missing tools-guide-md-section\n\
         expect tools-guide-reload w > 50\nexpect tools-run w > 100\n",
    );
    shots(&mut rt, &folder, "guide-missing");
}

#[test]
fn a_command_with_an_invisible_character_is_shown_written_out_and_not_offered() {
    let (_guard, folder) = workspace();
    let mut rt = open_tools(&folder);
    // A guide example (or a pasted line) whose text hides a right-to-left override.
    rt.update(|app, _| app.tools.run.custom = Some("httpx -u \u{202e}evil".to_string()));
    step(
        &mut rt,
        &folder,
        "a11y on\ntick 100\nsettle\n\
         expect tools-cmd-preview:input value = httpx -u \\u{202e}evil\n\
         expect tools-run-problem text contains U+202E\n\
         expect-a11y tools-run-terminal states contains disabled\n\
         expect-a11y tools-copy states contains disabled\n",
    );
    shots(&mut rt, &folder, "invisible-character");
    assert!(
        pasted(rt.state()).is_empty(),
        "nothing was put at the prompt"
    );
}

#[test]
fn a_second_press_while_the_server_list_is_being_written_does_nothing() {
    let (_guard, folder) = workspace();
    let mut rt = open_tools(&folder);
    step(
        &mut rt,
        &folder,
        "press tools-subtab:2\ntick 100\nsettle\nfocus tools-mcp-url:input\ntype https://mcp.example.com/mcp\n\
         tick 100\nsettle\n",
    );
    rt.update(|app, _| app.tools.mcp_saving = true);
    step(
        &mut rt,
        &folder,
        "press tools-mcp-add-btn\ntick 100\nsettle\n",
    );
    rt.run_proxied();
    assert!(rt.state().tools.mcp_servers.is_empty(), "the press waited");
    rt.update(|app, _| app.tools.mcp_saving = false);
    step(&mut rt, &folder, "press tools-mcp-add-btn\n");
    until(&mut rt, "the server saved", |app| {
        !app.tools.mcp_servers.is_empty() && !app.tools.mcp_saving
    });
    assert_eq!(rt.state().tools.mcp_servers.len(), 1);
}

#[test]
fn the_call_goes_to_the_selected_server_or_to_none() {
    let (_guard, folder) = workspace();
    let mut rt = open_tools(&folder);
    rt.update(|app, _| {
        app.tools.mcp_servers = vec![plugins::RemoteMcpServerConfig {
            id: "mcp-1".into(),
            name: "s".into(),
            endpoint_url: "https://mcp.example.com/mcp".into(),
            auth_header: None,
            allow_local: false,
            enabled: true,
        }];
        app.tools.mcp_selected_id = Some("mcp-gone".into());
        app.tools.mcp_call_tool_name = "t".into();
        super::mcp::call_selected_mcp_tool(app);
    });
    assert!(
        !rt.state().tools.mcp_call_busy,
        "a server that is gone is not replaced by the first one"
    );
}

#[test]
fn the_install_and_the_curl_paste_refuse_a_command_with_a_tag_character() {
    let (_guard, folder) = workspace();
    let mut rt = open_tools(&folder);
    // A lab whose address holds a tag character (U+E0041, an invisible "A"): Paste curl is
    // refused by the Terminal's paste, so nothing reaches the prompt.
    rt.update(|app, _| {
        app.tools.lab_running_url = Some("http://127.0.0.1:9\u{e0041}".to_string());
    });
    step(
        &mut rt,
        &folder,
        "press tools-subtab:3\ntick 100\nsettle\npress tools-lab-curl-lab-01-idor\n",
    );
    rt.run_proxied();
    assert!(pasted(rt.state()).is_empty(), "the curl paste was refused");

    // The install line of a tool that is not installed holds one too.
    rt.update(|app, _| {
        for t in &mut app.tools.catalog {
            t.plugin.installed_on_path = false;
            t.install = "which httpx\u{e0041}".to_string();
        }
    });
    step(
        &mut rt,
        &folder,
        "press tools-subtab:0\ntick 100\nsettle\npress tools-install\n",
    );
    rt.run_proxied();
    assert!(
        pasted(rt.state()).is_empty(),
        "the install paste was refused"
    );

    // The same button pastes a clean line.
    rt.update(|app, _| {
        for t in &mut app.tools.catalog {
            t.install = "which httpx".to_string();
        }
    });
    step(&mut rt, &folder, "press tools-install\n");
    until(&mut rt, "the clean install line", |app| {
        pasted(app) == ["which httpx".to_string()]
    });
}
