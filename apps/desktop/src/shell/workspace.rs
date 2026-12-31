//! The Workspace dialog: one list of workspaces (the current one marked, the recent ones under
//! it, each to open or forget), Open folder beside the list's heading, and one compact row to
//! create a new workspace. An error stands under the field it is about.

use weft::kit::{Dialog, Tone};
use weft::motion::{Motion, Transition};
use weft::{Align, Builtin, Cx, El, Icon, OpenOptions, col, el, icon, row};

use super::footer::fit_middle;
use super::{icons, now_ms, topbar::ago};
use crate::App;
use ui::{self, FadeScroll, Kind, Tokens, space, text};

/// The dialog's width.
const DIALOG_W: f32 = 640.0;
/// The list's tallest before it scrolls.
const LIST_MAX_H: f32 = 264.0;

/// Where a workspace lives. Only a folder on this computer opens today.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WorkspaceKind {
    #[default]
    Local,
    Remote,
    Cloud,
}

impl WorkspaceKind {
    const ALL: [WorkspaceKind; 3] = [
        WorkspaceKind::Local,
        WorkspaceKind::Remote,
        WorkspaceKind::Cloud,
    ];

    fn label(self) -> &'static str {
        match self {
            WorkspaceKind::Local => "shell.workspace.kind_local",
            WorkspaceKind::Remote => "shell.workspace.kind_remote",
            WorkspaceKind::Cloud => "shell.workspace.kind_cloud",
        }
    }

    /// The icon of the kind's button, and of a workspace of that kind in a list.
    pub fn icon(self) -> Icon {
        match self {
            WorkspaceKind::Local => Builtin::Monitor.icon(),
            WorkspaceKind::Remote => Builtin::SquareTerminal.icon(),
            WorkspaceKind::Cloud => Builtin::Cloud.icon(),
        }
    }

    /// What the dialog says in place of the list for a kind that has no backend.
    fn unavailable(self) -> Option<&'static str> {
        match self {
            WorkspaceKind::Local => None,
            WorkspaceKind::Remote => Some("shell.workspace.remote_unavailable"),
            WorkspaceKind::Cloud => Some("shell.workspace.cloud_unavailable"),
        }
    }
}

/// How many tabs the workspace at `folder` saved, read from its own store; `None` when it has
/// no store yet or saved none.
pub(super) fn saved_tab_count(folder: &std::path::Path) -> Option<usize> {
    let data = [
        folder.join(".penta").join("workspace"),
        folder.to_path_buf(),
    ]
    .into_iter()
    .find(|d| domain::WorkspaceLayout::from_root(d).db_file.is_file())?;
    let layout = domain::WorkspaceLayout::from_root(data);
    let raw = domain::WorkspaceStore::peek_kv(&layout.db_file, super::host::TABS_KV)
        .ok()
        .flatten()?;
    let saved: serde_json::Value = serde_json::from_str(&raw).ok()?;
    Some(saved.get("tabs")?.as_array()?.len()).filter(|n| *n > 0)
}

/// Which part of the dialog an error is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateField {
    /// Opening a workspace from the list or a folder.
    Open,
    /// The new workspace's folder.
    Path,
    /// The new workspace's name.
    Name,
}

/// Why the last open or create failed, and the field it is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateError {
    pub field: GateField,
    pub message: String,
}

fn error_line(cx: &Cx, key: &str, err: Option<&GateError>, field: GateField) -> Option<El<App>> {
    let t = cx.theme();
    err.filter(|e| e.field == field).map(|e| {
        text::caption(t, e.message.as_str())
            .key(key)
            .color(t.colors.danger)
            .min_w(0.0)
    })
}

/// One workspace of the list: its tile, name and path, when it was last opened, and Open and
/// Forget (or "Current").
#[allow(clippy::too_many_arguments)]
fn workspace_row(
    app: &App,
    cx: &Cx,
    key: &str,
    name: &str,
    path: &std::path::Path,
    opened: Option<i64>,
    current: bool,
    path_w: f32,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let shown = super::footer::shown_path(app, path);
    let mut r = row()
        .key(key)
        .w_full()
        .pad_xy(space::SM, space::SM)
        .gap(space::MD)
        .radius(tk.radius.control)
        .align(Align::Center)
        .animate(Motion::ease(t.motion.fast))
        .enter(Transition::fade(Motion::ease(t.motion.normal)))
        .exit(Transition::fade(Motion::ease(t.motion.fast)))
        .label(format!("{name}, {}", cx.text(WorkspaceKind::Local.label())))
        .child(
            el().size(tk.chrome_h, tk.chrome_h)
                .shrink(0.0)
                .radius(tk.radius.control)
                .fill(if current {
                    ui::color::selection(t)
                } else {
                    ui::color::hover(t)
                })
                .center()
                .child(
                    icon(WorkspaceKind::Local.icon())
                        .size(tk.icon)
                        .color(if current {
                            t.colors.accent
                        } else {
                            t.colors.text_muted
                        })
                        .el(),
                ),
        )
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(space::XXS)
                .child(
                    text::body_strong(t, name)
                        .max_lines(1)
                        .min_w(0.0)
                        .tooltip(name),
                )
                .child(
                    text::caption(t, fit_middle(&shown, tk.text.caption.size, path_w))
                        .max_lines(1)
                        .min_w(0.0)
                        .tooltip(shown.as_str()),
                ),
        );
    if let Some(at) = opened {
        let at = u64::try_from(at).unwrap_or(0);
        r = r.child(
            text::caption(
                t,
                cx.format(
                    "shell.workspace.opened",
                    &[("at", &(ago(cx.strings(), at, now_ms())))],
                ),
            )
            .shrink(0.0),
        );
    }
    if current {
        r = r.child(ui::tag(
            cx,
            cx.text("shell.workspace.current"),
            Tone::Accent,
        ));
    }
    r
}

/// The Workspace dialog, while `workspace_gate_open`.
pub fn workspace_gate(app: &App, cx: &Cx) -> Vec<El<App>> {
    if !app.shell.workspace_gate_open {
        return Vec::new();
    }
    let t = cx.theme();
    let tk = Tokens::of(t);
    // The body is as wide as the dialog, which a narrow window makes narrower.
    let width = DIALOG_W.min(cx.size().0 - 32.0);
    let inner = width - 2.0 * t.spacing.s5;
    // The path beside the tile, the time and the buttons.
    let path_w = (inner - 2.0 * space::SM - tk.chrome_h - 3.0 * space::MD - 200.0).max(80.0);
    let err = app.shell.workspace_gate_error.as_ref();

    let mut list = col()
        .w_full()
        .max_h(LIST_MAX_H)
        .pad(space::XS)
        .gap(space::XXS)
        .radius(tk.radius.control)
        .fill(ui::color::well(t))
        .fade_scroll_y(cx, "shell-gate-list", ui::Surface::Well);
    let current = app.host.as_ref().map(|h| h.folder.as_path());
    if let Some(h) = &app.host {
        let opened = app
            .shell
            .workspace_recent
            .iter()
            .find(|e| e.path == h.folder)
            .map(|e| e.opened_at_ms);
        list = list.child(workspace_row(
            app,
            cx,
            "shell-gate-current",
            h.name(),
            &h.folder,
            opened,
            true,
            path_w,
        ));
    }
    let mut any = app.host.is_some();
    for (i, entry) in app.shell.workspace_recent.iter().enumerate() {
        if current.is_some_and(|c| c == entry.path.as_path()) {
            continue;
        }
        any = true;
        let open = entry.path.clone();
        let forget = entry.path.clone();
        list = list.child(
            workspace_row(
                app,
                cx,
                &format!("shell-gate-row-{i}"),
                entry.title(),
                &entry.path,
                Some(entry.opened_at_ms),
                false,
                path_w,
            )
            // No fill under the pointer: the row itself does nothing, and a fill there is the
            // grey of the Open button on it.
            .child(
                ui::button(
                    cx,
                    &format!("shell-gate-open-{i}"),
                    cx.text("shell.workspace.open"),
                    Kind::Quiet,
                )
                .on_press(move |s: &mut App, a| s.switch_workspace(a, open.clone()))
                .build(cx),
            )
            .child(
                ui::icon_button(
                    cx,
                    &format!("shell-gate-forget-{i}"),
                    &cx.format("shell.workspace.forget", &[("name", &entry.name)]),
                    icons::close(),
                )
                .on_press(move |s: &mut App, _| s.forget_recent_workspace(&forget))
                .build(cx),
            ),
        );
    }
    if !any {
        let words = match &app.open_error {
            Some(_) => cx.text("shell.workspace.no_workspace_is_open_and"),
            None => cx.text("shell.workspace.no_recent_workspaces_yet_open"),
        };
        list = list.child(
            text::body(t, words)
                .key("shell-gate-empty")
                .color(t.colors.text_muted)
                .pad_xy(space::SM, space::MD),
        );
    }

    let kind = app.shell.chrome.gate_kind;
    let heading = || {
        let mut heading = row()
            .w_full()
            .gap(space::XS)
            .align(Align::Center)
            .child(text::label(t, cx.text("shell.workspace.workspaces")).color(t.colors.text_body))
            .child(el().grow(1.0));
        // The three kinds are one choice.
        let kinds = ui::segmented(
            "shell-gate-kind",
            cx.text("shell.workspace.kind_of_workspace"),
            WorkspaceKind::ALL.map(|k| cx.text(k.label())),
        )
        .selected(WorkspaceKind::ALL.iter().position(|k| *k == kind))
        .on_select(|s: &mut App, _, i| {
            if let Some(k) = WorkspaceKind::ALL.get(i) {
                s.shell.chrome.gate_kind = *k;
            }
        })
        .build(cx);
        heading = heading
            .child(kinds)
            .child(el().w(space::SM).shrink(0.0))
            .child(
                ui::icon_button(
                    cx,
                    "shell-gate-open-folder",
                    cx.text("shell.workspace.open_folder"),
                    icons::folder_2(),
                )
                .disabled(kind != WorkspaceKind::Local)
                .on_press(|app: &mut App, act| {
                    act.open_panel(
                        "shell-workspace-pick",
                        OpenOptions::default()
                            .directories(true)
                            .title(app.text("shell.workspace.open_workspace_folder")),
                    );
                })
                .build(cx),
            );
        heading
    };
    let mut open_block = col().w_full().gap(space::SM).child(heading()).child(list);
    let open_error = match (&app.host, &app.open_error) {
        (None, Some(e)) if err.is_none_or(|e| e.field != GateField::Open) => Some(GateError {
            field: GateField::Open,
            message: e.clone(),
        }),
        _ => None,
    };
    if let Some(line) =
        error_line(cx, "shell-gate-open-error", err, GateField::Open).or_else(|| {
            error_line(
                cx,
                "shell-gate-open-error",
                open_error.as_ref(),
                GateField::Open,
            )
        })
    {
        open_block = open_block.child(line);
    }

    let can_create = !app.shell.workspace_create_path.trim().is_empty()
        && !app.shell.workspace_create_name.trim().is_empty();
    let path_col = col()
        .w_full()
        .gap(space::XS)
        .child(text::label(
            t,
            cx.text("shell.workspace.new_workspace_folder"),
        ))
        .child(
            row()
                .w_full()
                .gap(space::XS)
                .align(Align::Center)
                .child(
                    ui::field(
                        cx,
                        "shell-gate-path",
                        cx.text("shell.workspace.new_workspace_folder"),
                        app.shell.workspace_create_path.clone(),
                    )
                    .placeholder("/path/to/empty-folder")
                    .on_change(|s: &mut App, _, v| s.set_new_workspace_path(v))
                    .build(cx)
                    .grow(1.0)
                    .min_w(0.0),
                )
                .child(
                    ui::icon_button(
                        cx,
                        "shell-gate-browse",
                        cx.text("shell.workspace.choose_folder"),
                        icons::folder_2(),
                    )
                    .on_press(|app: &mut App, act| {
                        act.open_panel(
                            "shell-workspace-create-dir",
                            OpenOptions::default()
                                .directories(true)
                                .title(app.text("shell.workspace.choose_empty_folder_for_new")),
                        );
                    })
                    .build(cx),
                ),
        )
        .children(error_line(
            cx,
            "shell-gate-path-error",
            err,
            GateField::Path,
        ));
    let name_col = col()
        .w_full()
        .gap(space::XS)
        .child(text::label(
            t,
            cx.text("shell.workspace.new_workspace_name"),
        ))
        .child(
            ui::field(
                cx,
                "shell-gate-name",
                cx.text("shell.workspace.new_workspace_name"),
                app.shell.workspace_create_name.clone(),
            )
            .placeholder(cx.text("shell.workspace.name"))
            .on_change(|s: &mut App, _, v| s.set_new_workspace_name(v))
            .on_submit(|s: &mut App, act| s.create_and_open_workspace(act))
            .build(cx)
            .w_full(),
        )
        .children(error_line(
            cx,
            "shell-gate-name-error",
            err,
            GateField::Name,
        ));
    let create = col()
        .w_full()
        .gap(space::SM)
        .child(text::label(t, cx.text("shell.workspace.new_workspace")).color(t.colors.text_body))
        .child(
            col()
                .key("shell-gate-create")
                .w_full()
                .gap(space::SM)
                .child(name_col)
                .child(path_col)
                .child(
                    row().w_full().justify(weft::Justify::End).child(
                        ui::button(
                            cx,
                            "shell-gate-create-submit",
                            cx.text("shell.workspace.create_and_open"),
                            Kind::Primary,
                        )
                        .disabled(!can_create)
                        .on_press(|s: &mut App, act| s.create_and_open_workspace(act))
                        .build(cx),
                    ),
                ),
        );

    // A body of the panel's full inner width: the kit's dialog body is as wide as its widest
    // child, and its header (with the close button) is as wide as the body.
    let body = col().key("shell-gate-body").w(inner).gap(t.spacing.s4);
    let body = match kind.unavailable() {
        Some(words) => body.child(heading()).child(
            ui::empty_state(cx, "shell-gate-unavailable", cx.text(words), None, None)
                .pad_xy(0.0, space::XL),
        ),
        None => body.child(open_block).child(ui::divider(t)).child(create),
    };
    Dialog::new("shell-workspace-gate", cx.text("shell.workspace.workspace"))
        .close_label(cx.text("shell.workspace.close"))
        .size(width)
        .on_dismiss(|s: &mut App, _| s.close_workspace_gate())
        .child(body)
        .build(cx)
        .into_iter()
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::io::{Seek, SeekFrom, Write};

    use super::saved_tab_count;

    #[test]
    fn counting_a_recent_workspaces_tabs_checks_no_integrity() {
        let folder = tempfile::tempdir().unwrap();
        let db = domain::WorkspaceLayout::from_root(folder.path()).db_file;
        let store = domain::WorkspaceStore::open(&db).unwrap();
        store
            .set_kv(super::super::host::TABS_KV, r#"{"tabs":[1,2]}"#, 1)
            .unwrap();
        for n in 0..400 {
            store
                .set_kv(&format!("filler-{n}"), &"x".repeat(400), n)
                .unwrap();
        }
        drop(store);
        // Damage the end of the file, where the filler is, however large the schema before it
        // grows: a full check sees it, one lookup of the tab row does not.
        let mut file = std::fs::OpenOptions::new().write(true).open(&db).unwrap();
        file.seek(SeekFrom::End(-32 * 1024)).unwrap();
        file.write_all(&vec![0x5a; 16 * 1024]).unwrap();
        drop(file);
        assert!(
            domain::WorkspaceStore::open_read_only(&db).is_err(),
            "opening still checks"
        );
        assert_eq!(saved_tab_count(folder.path()), Some(2));
    }

    #[test]
    #[allow(clippy::unwrap_used, clippy::expect_used)]
    fn a_first_run_has_a_browser_button_and_a_new_workspace_needs_only_a_name() {
        let temp = tempfile::tempdir().unwrap();
        let dir =
            crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
                .unwrap();
        let mut rt = weft::Runtime::new(
            crate::App::new(&dir, true),
            crate::view,
            (480.0, 820.0),
            1.0,
            false,
        );
        crate::setup(&mut rt, true);
        let mut opts = weft::script::Options::new("first-run", temp.path());
        opts.pictures = false;
        let run = |rt: &mut weft::Runtime<crate::App>, script: &str| {
            weft::script::run(rt, script, &opts).unwrap();
        };
        run(&mut rt, "size 480 820\ntick 100\nsettle");
        // Nothing was captured: History, which opens first, offers the browser, and so does
        // Intercept.
        assert!(rt.rect_of("history-empty-browser").is_some());
        run(&mut rt, "key 2 cmd\ntick 100\nsettle");
        assert!(rt.rect_of("intercept-open-browser").is_some());

        rt.update(|app, _| {
            app.open_workspace_gate();
            app.set_new_workspace_name("Acme web".into());
        });
        run(&mut rt, "tick 500\nsettle");
        let folder = rt.state().shell.workspace_create_path.clone();
        assert!(
            std::path::Path::new(&folder).ends_with("Penta/Acme web"),
            "{folder}"
        );
        let create = rt
            .rect_of("shell-gate-create-submit")
            .expect("the create button");
        assert!(create.x + create.w <= 480.0, "{create:?} is off the window");

        // A folder the person chose stays; an emptied one is proposed again.
        rt.update(|app, _| {
            app.set_new_workspace_path("/chosen".into());
            app.set_new_workspace_name("Other".into());
        });
        assert_eq!(rt.state().shell.workspace_create_path, "/chosen");
        rt.update(|app, _| {
            app.set_new_workspace_path(String::new());
            app.set_new_workspace_name("Other".into());
        });
        assert!(rt.state().shell.workspace_create_path.ends_with("Other"));
        rt.update(|app, _| app.set_new_workspace_name("a".repeat(300)));
        assert!(rt.state().shell.workspace_create_path.is_empty());
        assert!(rt.state().shell.workspace_gate_error.is_some());
    }
}
