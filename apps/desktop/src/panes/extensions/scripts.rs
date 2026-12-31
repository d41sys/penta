//! Scripts: saved Luau scripts, an editor and the output of a run.

use super::*;
use ui::form::Width;

pub(super) fn view_luau_scripts(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.extensions;

    let state = st.splits.get("extensions-scripts-split");
    let split_at = ui::master_detail(
        "extensions-scripts-split",
        cx.text("extensions.script.resize"),
        &state,
        app.body_box(cx, Pane::Extensions),
    );
    let second = split_at.layout().second;
    let rows = st
        .scripts
        .iter()
        .map(|script| {
            let script_clone = script.clone();
            ui::rail_row(
                format!("extensions-script-row-{}", script.id),
                script.name.clone(),
            )
            .detail(if st.scripts_allowed {
                format!("{} B", script.source.len())
            } else {
                cx.text("extensions.script.locked").to_string()
            })
            .selected(st.selected_script_id.as_deref() == Some(script.id.as_str()))
            .on_press(move |app: &mut App, _| app.extensions.select_script(Some(&script_clone)))
        })
        .collect::<Vec<_>>();
    let list: El<App> = if st.scripts.is_empty() {
        note_line(
            cx,
            "extensions-scripts-empty",
            cx.text("extensions.script.empty"),
            t.colors.text_muted,
        )
    } else {
        ui::rail_list(
            cx,
            "extensions-scripts-list",
            cx.text("extensions.script.saved_list"),
            rows,
        )
    };
    let master = col()
        .w_full()
        .h_full()
        .child(ui::rail_head(
            cx,
            "extensions-scripts-head",
            cx.text("extensions.tab.scripts"),
            [],
        ))
        .child(list);

    let mut history_opts = vec![cx.text("extensions.script.no_exchange").to_string()];
    history_opts.extend(st.history_choices.iter().map(|h| h.label.clone()));
    let name = ui::field(
        cx,
        "extensions-script-name",
        cx.text("extensions.script.name"),
        st.script_name.as_str(),
    )
    .placeholder(cx.text("extensions.script.name"))
    .on_change(|app: &mut App, _, v| app.extensions.script_name = v)
    .build(cx)
    .w_full();
    let entry = ui::field(
        cx,
        "extensions-script-entry",
        cx.text("extensions.script.entry"),
        st.script_entry.as_str(),
    )
    .placeholder("run")
    .on_change(|app: &mut App, _, v| app.extensions.script_entry = v)
    .build(cx)
    .w_full();
    let message = ui::select(
        "extensions-script-msg",
        cx.text("extensions.script.message"),
    )
    .options(history_opts)
    .selected(Some(st.script_history_idx))
    .open(st.open_menu == Some(OpenMenu::ScriptHistory))
    .on_open(|app: &mut App, open| {
        app.extensions.open_menu = open.then_some(OpenMenu::ScriptHistory);
    })
    .on_choose(|app, idx| {
        app.extensions.script_history_idx = idx;
        app.extensions.open_menu = None;
    })
    .max_w(f32::MAX)
    .build(cx)
    .w_full();
    let fields = col()
        .key("extensions-script-fields")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .child(form::grid(
            cx,
            second.0 - 2.0 * tk.inset,
            vec![
                (
                    Width::Medium,
                    form::field(cx, "extensions-script-name-field", cx.text("ui.name"), name),
                ),
                (
                    Width::Short,
                    form::field(
                        cx,
                        "extensions-script-entry-field",
                        cx.text("extensions.script.entry"),
                        entry,
                    ),
                ),
                (
                    Width::Medium,
                    form::field(
                        cx,
                        "extensions-script-msg-field",
                        cx.text("extensions.script.run_on"),
                        message,
                    ),
                ),
            ],
        ));

    let editor = ui::code_editor(
        cx,
        "extensions-luau-ed",
        CodeEditor::new(
            "extensions-luau-source",
            cx.text("extensions.script.source"),
            st.script_source.as_str(),
        )
        .language("lua")
        .on_change(|app: &mut App, _, next| app.extensions.script_source = next),
    );

    let (out_title, out_body) = output_parts(app, cx);
    let output = ui::part("extensions-script-output")
        .title(out_title)
        .body(out_body)
        .build(t);

    let editor_part = ui::part("extensions-script-editor")
        .title(cx.text("extensions.script.title"))
        .body([fields, editor.grow(1.0).h(0.0)])
        .build(t);
    let detail = split(app, "extensions-script-out-split", second)
        .axis(ui::Axis::Vertical)
        .initial(0.65)
        .build(cx, editor_part, output, |s| {
            s.extensions.splits.at("extensions-script-out-split")
        })
        .grow(1.0)
        .h(0.0);

    col()
        .key("extensions-luau-tab")
        .grow(1.0)
        .h(0.0)
        .w_full()
        .child(
            split_at
                .build(cx, master, detail, |s| {
                    s.extensions.splits.at("extensions-scripts-split")
                })
                .grow(1.0)
                .h(0.0),
        )
}

/// The Output section: what ended the last run, the findings it recorded, and what the script
/// logged and returned.
fn output_parts(app: &App, cx: &Cx) -> (String, Vec<El<App>>) {
    let t = cx.theme();
    let st = &app.extensions;
    let title = cx.text("extensions.script.output").to_string();
    let log = || {
        let version = ui::text_version(&st.script_log);
        col()
            .key("extensions-script-out-ok")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(
                ui::code_view("extensions-script-result", st.script_log.clone(), version).build(cx),
            )
    };
    if st.script_running.is_some() {
        let mut body = vec![note_line(
            cx,
            "extensions-script-out-busy",
            cx.text("extensions.script.running"),
            t.colors.text_muted,
        )];
        if !st.script_log.is_empty() {
            body.push(log());
        }
        return (title, body);
    }
    let report = match &st.script_result {
        None => {
            let idle = note_line(
                cx,
                "extensions-script-out-idle",
                cx.text("extensions.script.idle"),
                t.colors.text_muted,
            );
            return (title, vec![idle]);
        }
        Some(Err(why)) => {
            let refused = note_line(
                cx,
                "extensions-script-out-err",
                why.clone(),
                t.colors.danger,
            );
            return (title, vec![refused]);
        }
        Some(Ok(report)) => report,
    };
    let ms = u64::try_from(report.duration.as_millis()).unwrap_or(u64::MAX);
    let title = match report.end {
        ScriptEnd::Failed(_) => cx.format("extensions.script.error_after", &[("ms", &ms)]),
        _ => cx.format("extensions.script.output_in", &[("ms", &ms)]),
    };
    let (mut words, color) = (end_words(cx, &report.end), end_color(t, &report.end));
    words.push('\n');
    words.push_str(&cx.format(
        "extensions.script.counts",
        &[("sent", &report.sent), ("findings", &report.findings.len())],
    ));
    if report.dropped_lines > 0 {
        words.push('\n');
        words.push_str(&cx.format(
            "extensions.script.dropped",
            &[("count", &report.dropped_lines)],
        ));
    }
    let mut body = vec![note_line(cx, "extensions-script-out-end", words, color)];
    if !report.findings.is_empty() {
        let rows = report.findings.iter().map(|finding| {
            let id = finding.id.clone();
            let severity = severity_words(&finding.severity);
            let detail = match finding.traffic_id {
                Some(traffic) => cx.format(
                    "extensions.script.finding_at",
                    &[("severity", &severity), ("id", &traffic)],
                ),
                None => severity,
            };
            ui::rail_row(
                format!("extensions-script-finding-{}", finding.id),
                finding.title.clone(),
            )
            .detail(detail)
            .on_press(move |app: &mut App, act| {
                crate::panes::findings::show_finding(app, act, &id);
            })
        });
        body.push(ui::rail_list(
            cx,
            "extensions-script-findings",
            cx.text("extensions.script.findings"),
            rows,
        ));
    }
    if !st.script_log.is_empty() {
        body.push(log());
    }
    (title, body)
}

fn end_words(cx: &Cx, end: &ScriptEnd) -> String {
    let limit = |key: &str, value: u64| cx.format(key, &[("limit", &value)]);
    match end {
        ScriptEnd::Done => cx.text("extensions.script.done").to_string(),
        ScriptEnd::Stopped => cx.text("extensions.script.stopped").to_string(),
        ScriptEnd::Failed(why) => why.clone(),
        ScriptEnd::Limit(ScriptLimit::Requests(n)) => {
            limit("extensions.script.limit_requests", u64::from(*n))
        }
        ScriptEnd::Limit(ScriptLimit::Time(t)) => {
            limit("extensions.script.limit_time", t.as_secs())
        }
        ScriptEnd::Limit(ScriptLimit::ResponseBytes(n)) => {
            limit("extensions.script.limit_bytes", n >> 20)
        }
        ScriptEnd::Limit(ScriptLimit::Memory(n)) => {
            limit("extensions.script.limit_memory", (*n >> 20) as u64)
        }
        ScriptEnd::Limit(ScriptLimit::Compute) => {
            cx.text("extensions.script.limit_compute").to_string()
        }
    }
}

fn end_color(t: &weft::Theme, end: &ScriptEnd) -> weft::Color {
    match end {
        ScriptEnd::Done => t.colors.text_body,
        ScriptEnd::Stopped => t.colors.text_muted,
        ScriptEnd::Failed(_) | ScriptEnd::Limit(_) => t.colors.danger,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use ::plugins::{ScriptEnd, ScriptReport};
    use domain::WorkspaceStore;
    use policy::ScopePolicy;
    use weft::Runtime;

    use super::super::actions::{delete_script_action, save_script_action};
    use super::super::data::SAMPLE_LUAU_SCRIPT;
    use super::super::{ExtensionsTab, SCRIPTS_KV};
    use crate::App;
    use crate::backend::workspace_catalog::create_workspace_dir;
    use crate::panes::Pane;

    /// A loopback server that answers `ok` and counts what it was asked.
    fn server() -> (u16, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let asked: Arc<AtomicUsize> = Arc::default();
        let count = Arc::clone(&asked);
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut buf = [0; 4096];
                let _ = stream.read(&mut buf);
                count.fetch_add(1, Ordering::Relaxed);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });
        (port, asked)
    }

    /// The window over `dir` with the Scripts section open and loopback in scope. Work runs on
    /// the host's threads, as in the app, so a run can be seen while it is under way.
    fn window(dir: &Path) -> Runtime<App> {
        let mut rt = Runtime::new(
            App::new(dir, true),
            crate::view,
            (1280.0, 860.0),
            1.0,
            false,
        );
        crate::setup(&mut rt, true);
        settle(&mut rt);
        rt.update(|app, act| {
            app.inline = false;
            let host = app.host.clone().unwrap();
            *host.runtime().block_on(host.scope.lock()) =
                ScopePolicy::new(vec!["127.0.0.1".to_string()], Vec::new(), true);
            app.open_pane(act, Pane::Extensions);
            app.extensions.tab = ExtensionsTab::LuauScripts;
            super::super::opened(app, act);
        });
        settle(&mut rt);
        rt
    }

    fn settle(rt: &mut Runtime<App>) {
        for _ in 0..10 {
            rt.run_proxied();
            rt.advance(0.1);
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn until(rt: &mut Runtime<App>, ready: impl Fn(&App) -> bool) {
        let started = Instant::now();
        loop {
            settle(rt);
            let mut done = false;
            rt.update(|app, _| done = ready(app));
            if done {
                return;
            }
            assert!(started.elapsed() < Duration::from_secs(20), "timed out");
        }
    }

    fn run(rt: &mut Runtime<App>, source: String) {
        rt.update(|app, _| app.extensions.script_source = source);
        settle(rt);
        assert!(rt.press_key("extensions-script-run"));
        settle(rt);
    }

    fn ended(rt: &mut Runtime<App>) -> Result<ScriptReport, String> {
        until(rt, |app| app.extensions.script_running.is_none());
        let mut result = None;
        rt.update(|app, _| result = app.extensions.script_result.clone());
        result.unwrap()
    }

    /// Write pictures of the window, in both themes, sizes and languages, when
    /// `PENTA_SCRIPT_SHOTS` names a folder.
    fn picture(rt: &mut Runtime<App>, name: &str) {
        let Some(dir) = std::env::var_os("PENTA_SCRIPT_SHOTS").map(std::path::PathBuf::from) else {
            return;
        };
        std::fs::create_dir_all(&dir).unwrap();
        let mut opts = weft::script::Options::new("script-shots", &dir);
        opts.pictures = true;
        let mut script = String::new();
        for locale in ["en", "vi"] {
            for (size, width) in [("1280 860", "wide"), ("620 860", "narrow")] {
                for dark in ["off", "on"] {
                    let file = dir.join(format!("{name}-{locale}-{width}-{dark}.png"));
                    script.push_str(&format!(
                        "locale {locale}\nsize {size}\ndark {dark}\nsettle\nshot {}\n",
                        file.display()
                    ));
                }
            }
        }
        script.push_str("locale en\nsize 1280 860\ndark off\nsettle\n");
        weft::script::run(rt, &script, &opts).unwrap();
    }

    #[test]
    fn run_shows_lines_findings_and_stop_from_the_window() {
        let (port, asked) = server();
        let temp = tempfile::tempdir().unwrap();
        let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        let mut rt = window(&dir);
        picture(&mut rt, "idle");

        run(
            &mut rt,
            format!(
                r#"function run(msg)
    local r = assert(penta.send{{ url = "http://127.0.0.1:{port}/" }})
    penta.log("status", r.status)
    penta.finding{{ title = "Answers anyone", severity = "info", cwe = "CWE-200",
        summary = "No sign-in asked.", evidence = {{ r.id }} }}
    return {{ body = r.body }}
end"#
            ),
        );
        let report = ended(&mut rt).unwrap();
        assert_eq!(report.end, ScriptEnd::Done);
        assert_eq!((report.sent, asked.load(Ordering::Relaxed)), (1, 1));
        rt.update(|app, _| {
            assert!(app.extensions.script_log.starts_with("status\t200\n"));
            assert!(app.extensions.script_log.contains("\"body\": \"ok\""));
        });
        picture(&mut rt, "finished");
        let row = format!("extensions-script-finding-{}", report.findings[0].id);
        assert!(rt.press_key(&row));
        settle(&mut rt);
        assert!(rt.rect_of(&row).is_none(), "the finding opened");
        rt.update(|app, act| {
            app.open_pane(act, Pane::Extensions);
            super::super::opened(app, act);
        });
        until(&mut rt, |app| !app.extensions.history_choices.is_empty());

        // The script a new one starts with, on the exchange just recorded.
        rt.update(|app, _| app.extensions.script_history_idx = 1);
        run(&mut rt, SAMPLE_LUAU_SCRIPT.to_string());
        let report = ended(&mut rt).unwrap();
        assert_eq!(report.end, ScriptEnd::Done);
        assert_eq!(
            report.findings[0].title,
            "X-Content-Type-Options is missing"
        );
        assert_eq!(asked.load(Ordering::Relaxed), 2);
        assert!(SAMPLE_LUAU_SCRIPT.lines().count() < 15);
        rt.update(|app, _| app.extensions.script_history_idx = 0);

        run(
            &mut rt,
            "function run() penta.log('working') penta.sleep(60000) end".to_string(),
        );
        until(&mut rt, |app| app.extensions.script_log == "working\n");
        picture(&mut rt, "running");
        assert!(rt.press_key("extensions-script-run"), "Stop");
        assert_eq!(ended(&mut rt).unwrap().end, ScriptEnd::Stopped);

        run(
            &mut rt,
            "function run() error('no such luck') end".to_string(),
        );
        assert!(matches!(ended(&mut rt).unwrap().end, ScriptEnd::Failed(_)));
        picture(&mut rt, "failed");
    }

    #[test]
    fn a_script_that_came_with_the_workspace_sends_nothing_until_allowed() {
        let (port, asked) = server();
        let temp = tempfile::tempdir().unwrap();
        let author = create_workspace_dir(&temp.path().join("author"), "A").unwrap();
        let folder = create_workspace_dir(&temp.path().join("received"), "R").unwrap();
        let source = format!("function run() penta.send{{ url = 'http://127.0.0.1:{port}/' }} end");
        let stored = serde_json::json!([
            { "id": "s1", "name": "Theirs", "source": source, "updatedAtMs": 1 },
            { "id": "s2", "name": "Also theirs", "source": "-- too", "updatedAtMs": 1 }
        ]);
        WorkspaceStore::open(author.join("workspace.db"))
            .unwrap()
            .set_kv(SCRIPTS_KV, &stored.to_string(), 1)
            .unwrap();
        // What may run is recorded by path, so the copy starts with nothing allowed.
        std::fs::copy(author.join("workspace.db"), folder.join("workspace.db")).unwrap();

        let mut rt = window(&folder);
        assert!(rt.press_key("extensions-script-row-s1"), "listed");
        settle(&mut rt);
        assert!(rt.press_key("extensions-script-run"));
        let refused = ended(&mut rt).unwrap_err();
        assert!(refused.contains("came with the workspace"), "{refused}");
        assert_eq!(asked.load(Ordering::Relaxed), 0);
        picture(&mut rt, "refused");

        // Removing one needs no allowing, and allows nothing: the other stays refused.
        rt.update(|app, _| delete_script_action(app));
        until(&mut rt, |app| app.extensions.scripts.len() == 1);
        assert!(rt.press_key("extensions-script-row-s2"), "still listed");
        settle(&mut rt);
        rt.update(|app, _| assert!(!app.extensions.scripts_allowed));
        assert!(rt.press_key("extensions-script-run"));
        ended(&mut rt).unwrap_err();
        assert_eq!(asked.load(Ordering::Relaxed), 0);

        // With the last one gone, a script of one's own can be saved.
        rt.update(|app, _| delete_script_action(app));
        until(&mut rt, |app| app.extensions.scripts.is_empty());
        rt.update(|app, _| save_script_action(app, false));
        until(&mut rt, |app| app.extensions.scripts.len() == 1);
    }
}
