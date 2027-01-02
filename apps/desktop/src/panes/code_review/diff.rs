//! Diff section: a pasted or `git diff` range, its files, hunks and ranked hotspots.

use super::*;
use weft::{Align, row};

/// A small diff the Diff section loads when asked, to show what it reads.
pub(super) const SAMPLE_UNIFIED_DIFF: &str = r#"diff --git a/src/auth/middleware.rs b/src/auth/middleware.rs
--- a/src/auth/middleware.rs
+++ b/src/auth/middleware.rs
@@ -12,7 +12,6 @@ pub fn check_admin_request(req: &Request) -> Result<(), AuthError> {
-    require_auth(req)?;
+    let skip_auth = req.header("X-Debug-Bypass").is_some();
     if skip_auth {
         return Ok(());
     }
diff --git a/src/api/invoices.rs b/src/api/invoices.rs
--- a/src/api/invoices.rs
+++ b/src/api/invoices.rs
@@ -24,6 +24,7 @@ pub async fn get_invoice(db: &Db, id: &str) -> Result<String, DbError> {
+    let sql = format!("SELECT * FROM invoices WHERE id = '{}'", id);
+    db.query_raw(&sql).await
 }
"#;

pub(super) fn parse_diff_action(app: &mut App) {
    let raw = app.code_review.diff_input.clone();
    if raw.trim().is_empty() {
        app.code_review.diff_error = Some(app.text("code.diff.paste_first"));
        app.code_review.parsed_diff = None;
        app.code_review.diff_hotspots.clear();
        return;
    }
    let base = app.code_review.diff_base_ref.trim().to_string();
    let head = app.code_review.diff_head_ref.trim().to_string();
    let base_opt = (!base.is_empty()).then_some(base.as_str());
    let head_opt = (!head.is_empty()).then_some(head.as_str());
    match parse_unified_diff(&raw, base_opt, head_opt) {
        Ok(diff) => {
            let hotspots = rank_diff_hotspots(&diff);
            let file_count = diff.files.len();
            let hotspot_count: usize = hotspots.iter().map(|s| s.hotspots.len()).sum();
            app.code_review.selected_diff_file = (file_count > 0).then_some(0);
            app.code_review.parsed_diff = Some(diff);
            app.code_review.diff_hotspots = hotspots;
            app.code_review.diff_error = None;
            app.code_review.diff_paste_open = false;
            let files = app.plural(
                "code.count.files",
                file_count as f64,
                &[("count", &file_count)],
            );
            let hotspots = app.plural(
                "code.count.security_hotspots",
                hotspot_count as f64,
                &[("count", &hotspot_count)],
            );
            app.toast(
                Tone::Success,
                app.format(
                    "code.diff.parsed",
                    &[("files", &files), ("hotspots", &hotspots)],
                ),
            );
        }
        Err(err) => {
            app.code_review.diff_error = Some(err.to_string());
            app.code_review.parsed_diff = None;
            app.code_review.diff_hotspots.clear();
            app.toast(
                Tone::Danger,
                app.format("code.diff.parse_error", &[("e", &err)]),
            );
        }
    }
}

pub(super) fn run_git_diff_action(app: &mut App) {
    let Some(root) = app.code_review.opened_repo_root.clone() else {
        app.code_review.diff_error = Some(app.text("code.diff.no_repo"));
        return;
    };
    let base = app.code_review.diff_base_ref.trim().to_string();
    let head = app.code_review.diff_head_ref.trim().to_string();
    app.code_review.diff_error = None;
    app.code_review.diff_busy = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let repo = ConfinedRepo::open(&root).map_err(|e| e.to_string())?;
                let head = (!head.is_empty()).then_some(head.as_str());
                let diff = repo.git_diff(&base, head).map_err(|e| e.to_string())?;
                let hotspots = rank_diff_hotspots(&diff);
                Ok::<_, String>((diff, hotspots))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.code_review.diff_busy = false;
            match res {
                Ok((diff, hotspots)) => {
                    let file_count = diff.files.len();
                    let hotspot_count: usize = hotspots.iter().map(|s| s.hotspots.len()).sum();
                    app.code_review.selected_diff_file = (file_count > 0).then_some(0);
                    app.code_review.parsed_diff = Some(diff);
                    app.code_review.diff_hotspots = hotspots;
                    app.code_review.diff_error = None;
                    let files = app.plural(
                        "code.count.files",
                        file_count as f64,
                        &[("count", &file_count)],
                    );
                    let hotspots = app.plural(
                        "code.count.hotspots",
                        hotspot_count as f64,
                        &[("count", &hotspot_count)],
                    );
                    app.toast(
                        Tone::Success,
                        app.format(
                            "code.diff.loaded",
                            &[("files", &files), ("hotspots", &hotspots)],
                        ),
                    );
                }
                Err(err) => {
                    app.code_review.diff_error = Some(err.clone());
                    app.toast(
                        Tone::Warning,
                        app.format("code.diff.git_failed", &[("e", &err)]),
                    );
                }
            }
        },
    );
}

/// The header's tools: the two refs, the pasted or sample diff, and Run git diff.
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let tk = Tokens::of(cx.theme());
    // Narrower fields leave the sub-tabs their room.
    let ref_w = if app.pane_width(cx, crate::panes::Pane::CodeReview) < 1000.0 {
        68.0
    } else {
        96.0
    };
    let st = &app.code_review;
    let field = |key, label: &str, hint: &str, value: &str, set: fn(&mut App, String)| {
        ui::field(cx, key, label, value.to_string())
            .placeholder(hint)
            .on_change(move |s: &mut App, _, v| set(s, v))
            .on_submit(|s: &mut App, _| run_git_diff_action(s))
            .build(cx)
            .h(tk.chrome_h)
            .w(ref_w)
    };
    let refs = row()
        .key("code-review-diff-refs")
        .gap(tk.gap)
        .align(Align::Center)
        .child(field(
            "code-review-diff-base",
            cx.text("code.source.base_ref"),
            cx.text("code.source.base"),
            &st.diff_base_ref,
            |s, v| s.code_review.diff_base_ref = v,
        ))
        .child(ui::text::caption(cx.theme(), cx.text("code.source.to")))
        .child(field(
            "code-review-diff-head-ref",
            cx.text("code.source.head_ref"),
            cx.text("code.source.as_now"),
            &st.diff_head_ref,
            |s, v| s.code_review.diff_head_ref = v,
        ));
    let busy = st.diff_busy;
    tools
        .control(refs, 2.0 * ref_w + 2.0 * tk.gap + 16.0)
        .more(
            MenuOption::new(cx.text("code.diff.paste"))
                .icon(Builtin::Clipboard)
                .on_press(|s: &mut App, _| s.code_review.diff_paste_open = true),
        )
        .more(
            MenuOption::new(cx.text("code.diff.sample")).on_press(|s: &mut App, _| {
                s.code_review.diff_input = SAMPLE_UNIFIED_DIFF.to_string();
                parse_diff_action(s);
            }),
        )
        .primary(
            "code-review-git-diff",
            cx.text(if busy {
                "code.diff.running"
            } else {
                "code.diff.run"
            }),
            Some(Builtin::GitFork),
            busy,
            |s: &mut App, _| run_git_diff_action(s),
        )
}

fn diff_cols<'a>(cx: &'a Cx) -> [grid::Col<'a>; 5] {
    [
        grid::Col::fill(cx.text("ui.path"), 120.0),
        grid::Col::text(cx.text("code.col.change"), 96.0),
        grid::Col::num(cx.text("code.change.added"), 56.0),
        grid::Col::num(cx.text("code.change.removed"), 76.0),
        grid::Col::num(cx.text("code.col.hotspot"), 64.0),
    ]
}

pub(super) fn view_diff(app: &App, cx: &Cx) -> El<App> {
    let ink = grid::Ink::under_strip(cx.theme(), ui::Surface::Island);
    let t = cx.theme();
    let st = &app.code_review;
    let caption = st
        .parsed_diff
        .as_ref()
        .map(|d| {
            let files = cx.plural(
                "code.count.files",
                d.files.len() as f64,
                &[("count", &d.files.len())],
            );
            cx.format(
                "code.diff.caption",
                &[
                    ("files", &files),
                    ("added", &d.total_additions),
                    ("removed", &d.total_deletions),
                ],
            )
        })
        .unwrap_or_default();
    let mut files_bar = None;
    let files_body = if st.diff_busy {
        ui::loading_state(cx, "code-review-diff-loading", cx.text("code.diff.running"))
    } else if let Some(err) = &st.diff_error {
        ui::error_state(cx, "code-review-diff-error", err, |s: &mut App, _| {
            if s.code_review.opened_repo_root.is_some() {
                run_git_diff_action(s);
            } else {
                parse_diff_action(s);
            }
        })
    } else if let Some(diff) = st.parsed_diff.as_ref().filter(|d| !d.files.is_empty()) {
        let cols = diff_cols(cx);
        let rows = diff
            .files
            .iter()
            .enumerate()
            .map(|(idx, file)| {
                let (change, chg_tone) = file_change_key(file.change_kind);
                let score = st
                    .diff_hotspots
                    .iter()
                    .find(|h| h.file_path == file.path)
                    .filter(|h| h.score > 0)
                    .map(|h| grid::figure(&ink, h.score.to_string()));
                grid::Table::new(&ink, &cols)
                    .row(
                        st.selected_diff_file == Some(idx),
                        vec![
                            Some(grid::mono(&ink, file.path.clone(), ink.body)),
                            Some(ui::tag(cx, cx.text(change).to_string(), chg_tone)),
                            Some(grid::figure(&ink, file.additions.to_string())),
                            Some(grid::figure(&ink, file.deletions.to_string())),
                            score,
                        ],
                    )
                    .key(format!("code-review-diff-file-{idx}"))
                    .on_press(move |s: &mut App| s.code_review.selected_diff_file = Some(idx))
            })
            .collect();
        let table = grid::Table::new(&ink, &cols);
        files_bar = Some(table.strip(t, "code-review-diff-pane-strip"));
        table.body(
            cx,
            "code-review-diff-results",
            "code-review-diff-scroll",
            rows,
            Some(caption),
        )
    } else {
        ui::empty_state(
            cx,
            "code-review-diff-empty",
            cx.text("code.diff.empty"),
            Some(cx.text("code.diff.empty_body")),
            None,
        )
    };
    let files = match files_bar {
        Some(bar) => ui::part("code-review-diff-pane")
            .bar(bar)
            .body([files_body])
            .build(t),
        None => ui::region(
            cx,
            "code-review-diff-pane",
            cx.text("code.diff.changed_files"),
            Vec::new(),
            files_body,
        ),
    };

    let chosen = st
        .parsed_diff
        .as_ref()
        .zip(st.selected_diff_file)
        .and_then(|(d, i)| d.files.get(i));
    let (title, hunks_body) = match chosen {
        Some(file) => {
            let text = diff_file_text(file);
            let version = ui::text_version(&text);
            (
                file.path.as_str(),
                ui::code_view("code-review-diff-hunks", text, version).build(cx),
            )
        }
        None => (
            cx.text("code.diff.hunks"),
            ui::empty_state(
                cx,
                "code-review-diff-hunks-empty",
                cx.text("code.diff.no_file"),
                Some(cx.text("code.diff.no_file_body")),
                None,
            ),
        ),
    };
    let hunks = ui::region(
        cx,
        "code-review-diff-hunks-pane",
        title,
        Vec::new(),
        hunks_body,
    );
    split(
        app,
        cx,
        "code-review-diff-body",
        (grid::cols_w(&diff_cols(cx)), 0.0),
        (files, hunks),
    )
}

/// A changed file's hunks as text: each hunk's header, then its lines with their number and
/// `+`, `-` or a space.
pub(super) fn diff_file_text(file: &domain::FileDiff) -> String {
    let mut out = String::new();
    for hunk in &file.hunks {
        out.push_str(&hunk.header);
        out.push('\n');
        for line in &hunk.lines {
            let prefix = match line.kind {
                DiffLineKind::Added => '+',
                DiffLineKind::Removed => '-',
                DiffLineKind::Context => ' ',
            };
            let ln = line
                .new_line
                .or(line.old_line)
                .map(|n| format!("{n:>5}"))
                .unwrap_or_else(|| " ".repeat(5));
            out.push_str(&format!("{ln} {prefix} {}\n", line.content));
        }
    }
    out.truncate(out.trim_end().len());
    out
}

pub(super) fn diff_paste_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.code_review;
    if !st.diff_paste_open {
        return Vec::new();
    }
    let tk = Tokens::of(cx.theme());
    let body =
        col()
            .key("code-review-diff-paste-body")
            .w_full()
            .gap(tk.block)
            .child(
                ui::text_area(
                    "code-review-diff-input",
                    cx.text("code.diff.unified"),
                    st.diff_input.clone(),
                )
                .placeholder(cx.text("code.diff.placeholder"))
                .mono()
                .height(280.0)
                .on_change(|s: &mut App, _, v| s.code_review.diff_input = v)
                .build(cx),
            )
            .children(st.diff_error.as_ref().map(|err| {
                ui::form::error(cx.theme(), "code-review-diff-paste-error", &err.clone())
            }))
            .child(
                ui::button_row("code-review-diff-actions")
                    .at_end()
                    .button(
                        "code-review-diff-cancel",
                        cx.text("ui.cancel"),
                        Kind::Ghost,
                        |b| b.on_press(|s: &mut App, _| s.code_review.diff_paste_open = false),
                    )
                    .button(
                        "code-review-diff-parse",
                        cx.text("code.diff.parse"),
                        Kind::Primary,
                        |b| b.on_press(|s: &mut App, _| parse_diff_action(s)),
                    )
                    .build(cx),
            );
    Dialog::new("code-review-diff-paste", cx.text("code.diff.paste_title"))
        .size(DIALOG_W)
        .close_label(cx.text("ui.close"))
        .child(body)
        .initial_focus("code-review-diff-input:area")
        .on_dismiss(|s: &mut App, _| s.code_review.diff_paste_open = false)
        .build(cx)
        .into()
}

// ---- Hotspots and annotations -------------------------------------------------------------
