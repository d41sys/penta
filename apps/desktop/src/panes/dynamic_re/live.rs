//! The pane driven as a person would, over a real shell: Run in terminal puts exactly the
//! previewed command at the Terminal prompt; results are read from a workspace file off the
//! UI thread and bounded; a crash is parsed and promoted to a finding.

use std::path::Path;

use weft::Runtime;

use super::results::{self, Source};
use super::{build, trace};
use crate::App;
use crate::panes::tools::live::{pasted, runtime, step, until, workspace};

/// The pane open on Sessions with the tools looked up.
fn open_pane(folder: &Path) -> Runtime<App> {
    let mut rt = runtime(folder);
    step(
        &mut rt,
        folder,
        "size 1280 800\nsettle\nkey k cmd\ntick 100\nsettle\ntype Dynamic RE\ntick 100\nkey Enter\ntick 300\nsettle\n",
    );
    until(&mut rt, "the tools looked up", |app| {
        app.dynamic_re.installed.of("lldb").is_some()
    });
    step(
        &mut rt,
        folder,
        "tick 100\nsettle\nexpect dynamic-re-builder w > 100\n",
    );
    rt
}

fn workspace_dir(rt: &Runtime<App>) -> std::path::PathBuf {
    rt.state().host.as_ref().unwrap().workspace_dir.clone()
}

#[test]
fn run_in_terminal_puts_exactly_the_previewed_command_at_the_prompt() {
    let (_guard, folder) = workspace();
    let mut rt = open_pane(&folder);
    // A value that a shell would split and run stays one quoted argument.
    step(
        &mut rt,
        &folder,
        "focus dynamic-re-opt-program-input:input\ntype a b;id\ntick 100\nsettle\n",
    );
    let words = crate::i18n::catalogs().unwrap().strings_for(&["en"]);
    let preview = rt
        .state()
        .dynamic_re
        .session
        .command(&|key, args| words.format(key, args))
        .unwrap();
    assert_eq!(
        preview,
        "lldb --batch --no-lldbinit -o run -o bt -- 'a b;id'"
    );
    step(
        &mut rt,
        &folder,
        "expect dynamic-re-cmd-preview w > 100\npress dynamic-re-run\n",
    );
    until(&mut rt, "the command at the prompt", |app| {
        !pasted(app).is_empty()
    });
    assert_eq!(pasted(rt.state()), vec![preview]);
}

#[test]
fn a_command_the_paste_would_refuse_is_not_offered() {
    let (_guard, folder) = workspace();
    let mut rt = open_pane(&folder);
    rt.update(|app, _| {
        app.dynamic_re.session.form = build::Form {
            target: "./hello\u{202e}".into(),
            ..build::Form::default()
        };
    });
    step(
        &mut rt,
        &folder,
        "a11y on\ntick 100\nsettle\nexpect dynamic-re-run-problem text contains U+202E\n\
         expect-a11y dynamic-re-run states contains disabled\n",
    );
    assert!(pasted(rt.state()).is_empty());
}

#[test]
fn a_tool_that_is_not_installed_cannot_be_run_and_says_how_to_get_it() {
    let (_guard, folder) = workspace();
    let mut rt = open_pane(&folder);
    // `frida` is not in the table the tests are told about.
    rt.update(|app, _| {
        app.dynamic_re.session.form = build::Form {
            kind: build::Kind::Frida,
            target: "./hello".into(),
            script: "hooks.js".into(),
            ..build::Form::default()
        };
    });
    step(
        &mut rt,
        &folder,
        "a11y on\ntick 100\nsettle\nexpect dynamic-re-run-problem text contains pip install frida-tools\n\
         expect-a11y dynamic-re-run states contains disabled\n",
    );
    assert!(pasted(rt.state()).is_empty());
}

#[test]
fn a_trace_file_in_the_workspace_is_read_off_the_ui_thread_into_a_filtered_table() {
    let (_guard, folder) = workspace();
    let mut rt = open_pane(&folder);
    let text = "           /* TID 0x103 */\n  6045 ms  open(path=\"/etc/hosts\", oflag=0x0)\n  6046 ms     | read(fd=3, buf=0x7ff0, count=4096) => 512\n";
    std::fs::write(workspace_dir(&rt).join("trace.txt"), text).unwrap();
    step(
        &mut rt,
        &folder,
        "press dynamic-re-tabs:1\ntick 100\nsettle\n",
    );
    rt.update(|app, _| results::list_files(app));
    until(&mut rt, "the file list", |app| {
        app.dynamic_re
            .results
            .files
            .iter()
            .any(|f| f == "trace.txt")
    });
    let at = rt
        .state()
        .dynamic_re
        .results
        .files
        .iter()
        .position(|f| f == "trace.txt")
        .unwrap();
    step(
        &mut rt,
        &folder,
        &format!(
            "press dynamic-re-results-file\ntick 100\npress dynamic-re-results-file:list:{at}\ntick 100\n"
        ),
    );
    until(&mut rt, "the trace read", |app| {
        app.dynamic_re.results.parsed().is_some()
    });
    step(
        &mut rt,
        &folder,
        "tick 100\nsettle\nexpect dynamic-re-call-0 w > 200\nexpect dynamic-re-call-1 w > 200\n",
    );
    assert_eq!(
        rt.state().dynamic_re.results.parsed().unwrap().rows.len(),
        2
    );
    // The filter keeps the rows that match, worked out off the UI thread.
    step(
        &mut rt,
        &folder,
        "focus dynamic-re-results-filter:input\ntype read\n",
    );
    until(&mut rt, "the filter applied", |app| {
        app.dynamic_re.results.shown_calls() == [1]
    });
    step(
        &mut rt,
        &folder,
        "tick 100\nsettle\nexpect dynamic-re-call-1 w > 200\nexpect-missing dynamic-re-call-0\n",
    );
}

#[test]
fn a_50_mb_trace_is_bounded_and_read_off_the_ui_thread() {
    let (_guard, folder) = workspace();
    let mut rt = open_pane(&folder);
    let line = "  4242/0x1f2:  open(\"/etc/hosts\\0\", 0x0, 0x0)\t\t = 3 0\n";
    let big = line.repeat(50 * 1024 * 1024 / line.len());
    std::fs::write(workspace_dir(&rt).join("big.txt"), &big).unwrap();
    drop(big);
    rt.update(|app, _| results::start(app, Source::File("big.txt".into())));
    until(&mut rt, "the big trace read", |app| {
        app.dynamic_re.results.parsed().is_some()
    });
    let parsed = rt.state().dynamic_re.results.parsed().unwrap().clone();
    assert!(parsed.truncated);
    assert_eq!(parsed.rows.len(), trace::MAX_ROWS);
    assert_eq!(
        rt.state().dynamic_re.results.shown_calls().len(),
        trace::MAX_ROWS
    );
    // A frame of 100 000 rows builds the rows in sight only.
    let frame = std::time::Instant::now();
    step(
        &mut rt,
        &folder,
        "press dynamic-re-tabs:1\ntick 100\nsettle\nexpect dynamic-re-call-0 w > 200\n",
    );
    assert!(
        frame.elapsed() < std::time::Duration::from_secs(10),
        "{:?}",
        frame.elapsed()
    );
}

#[test]
fn a_crash_trace_is_parsed_listed_and_promoted_to_a_finding() {
    let (_guard, folder) = workspace();
    let mut rt = open_pane(&folder);
    step(
        &mut rt,
        &folder,
        "press dynamic-re-tabs:2\ntick 100\nsettle\npress dynamic-re-crash-example\ntick 100\n\
         press dynamic-re-crash-example:list:0\ntick 100\npress dynamic-re-crash-parse\n",
    );
    until(&mut rt, "the crash listed", |app| {
        app.dynamic_re.crash.crashes().len() == 1
    });
    step(
        &mut rt,
        &folder,
        "tick 100\nsettle\nexpect dynamic-re-crash-row-0 w > 200\nexpect dynamic-re-crash-frames w > 200\npress dynamic-re-crash-promote\n",
    );
    until(&mut rt, "the finding filed", |app| {
        !app.dynamic_re.crash.promoted.is_empty()
    });
    step(
        &mut rt,
        &folder,
        "tick 100\nsettle\nexpect dynamic-re-crash-promoted-banner w > 120\n",
    );
    let findings = rt
        .state()
        .host
        .as_ref()
        .unwrap()
        .store
        .list_findings()
        .unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].vuln_class, "CWE-416");
    // The same trace again is the same crash.
    step(&mut rt, &folder, "press dynamic-re-crash-parse\n");
    until(&mut rt, "the parse done", |app| {
        !app.dynamic_re.crash.working
    });
    assert_eq!(rt.state().dynamic_re.crash.crashes().len(), 1);
}

#[test]
fn the_observer_saves_its_script_and_pastes_the_frida_command_that_loads_it() {
    let (_guard, folder) = workspace();
    let mut rt = open_pane(&folder);
    // frida is not in the tests' table: tell the pane it is installed.
    rt.update(|app, _| app.dynamic_re.installed.set(vec![("frida", true)]));
    step(
        &mut rt,
        &folder,
        "press dynamic-re-tabs:3\ntick 100\nsettle\nfocus dynamic-re-observer-program:input\ntype ./hello\n\
         press dynamic-re-observer-render\ntick 100\nsettle\nexpect dynamic-re-observer-editor:area w > 200\n",
    );
    let path = workspace_dir(&rt).join("dynamic-re/observer-tls_pinning_audit.js");
    let expected = format!("frida -f ./hello -l {} --no-pause", path.display());
    assert_eq!(super::observer::command(rt.state()).unwrap(), expected);
    step(&mut rt, &folder, "press dynamic-re-observer-run\n");
    until(&mut rt, "the command at the prompt", |app| {
        !pasted(app).is_empty()
    });
    assert_eq!(pasted(rt.state()), vec![expected]);
    let saved = std::fs::read_to_string(&path).unwrap();
    assert_eq!(saved, rt.state().dynamic_re.observer.script());
    assert!(saved.contains("read_only_audit"));
}
