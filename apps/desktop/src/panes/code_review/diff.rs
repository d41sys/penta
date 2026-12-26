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
        app.code_review.diff_error =
            Some("Paste a unified diff or run Git Diff first.".to_string());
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
            app.toast(
                Tone::Success,
                format!(
                    "Parsed diff: {}, {}.",
                    ui::count_label(file_count, "file", "files"),
                    ui::count_label(hotspot_count, "security hotspot", "security hotspots")
                ),
            );
        }
        Err(err) => {
            app.code_review.diff_error = Some(err.to_string());
            app.code_review.parsed_diff = None;
            app.code_review.diff_hotspots.clear();
            app.toast(Tone::Danger, format!("Diff parse error: {err}"));
        }
    }
}

pub(super) fn run_git_diff_action(app: &mut App) {
    let Some(root) = app.code_review.opened_repo_root.clone() else {
        app.code_review.diff_error =
            Some("Open a local Git repository first before running git diff.".to_string());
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
                let diff = repo.git_diff(&base, &head).map_err(|e| e.to_string())?;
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
                    app.toast(
                        Tone::Success,
                        format!(
                            "Git diff loaded: {}, {}.",
                            ui::count_label(file_count, "file", "files"),
                            ui::count_label(hotspot_count, "hotspot", "hotspots")
                        ),
                    );
                }
                Err(err) => {
                    app.code_review.diff_error = Some(err.clone());
                    app.toast(Tone::Warning, format!("Git diff failed: {err}"));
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
    let field = |key, label: &str, value: &str, set: fn(&mut App, String)| {
        ui::field(cx, key, label, value.to_string())
            .placeholder(label)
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
            "Base ref",
            &st.diff_base_ref,
            |s, v| s.code_review.diff_base_ref = v,
        ))
        .child(ui::text::caption(cx.theme(), "to"))
        .child(field(
            "code-review-diff-head-ref",
            "Head ref",
            &st.diff_head_ref,
            |s, v| s.code_review.diff_head_ref = v,
        ));
    let busy = st.diff_busy;
    tools
        .control(refs, 2.0 * ref_w + 2.0 * tk.gap + 16.0)
        .more(
            MenuOption::new("Paste a diff…")
                .icon(Builtin::Clipboard)
                .on_press(|s: &mut App, _| s.code_review.diff_paste_open = true),
        )
        .more(
            MenuOption::new("Load sample diff").on_press(|s: &mut App, _| {
                s.code_review.diff_input = SAMPLE_UNIFIED_DIFF.to_string();
                parse_diff_action(s);
            }),
        )
        .primary(
            "code-review-git-diff",
            if busy {
                "Running git diff…"
            } else {
                "Run git diff"
            },
            Some(Builtin::GitFork),
            busy,
            |s: &mut App, _| run_git_diff_action(s),
        )
}

pub(super) const DIFF_COLS: [grid::Col<'static>; 5] = [
    grid::Col::fill("Path", 120.0),
    grid::Col::text("Change", 96.0),
    grid::Col::num("Added", 56.0),
    grid::Col::num("Removed", 76.0),
    grid::Col::num("Hotspot", 64.0),
];

pub(super) fn view_diff(app: &App, cx: &Cx) -> El<App> {
    let ink = grid::Ink::under_strip(cx.theme(), ui::Surface::Island);
    let t = cx.theme();
    let st = &app.code_review;
    let caption = st
        .parsed_diff
        .as_ref()
        .map(|d| {
            format!(
                "{}, {} added, {} removed",
                ui::count_label(d.files.len(), "file", "files"),
                d.total_additions,
                d.total_deletions
            )
        })
        .unwrap_or_default();
    let mut files_bar = None;
    let files_body = if st.diff_busy {
        ui::loading_state(cx, "code-review-diff-loading", "Running git diff…")
    } else if let Some(err) = &st.diff_error {
        ui::error_state(cx, "code-review-diff-error", err, |s: &mut App, _| {
            if s.code_review.opened_repo_root.is_some() {
                run_git_diff_action(s);
            } else {
                parse_diff_action(s);
            }
        })
    } else if let Some(diff) = st.parsed_diff.as_ref().filter(|d| !d.files.is_empty()) {
        let rows = diff
            .files
            .iter()
            .enumerate()
            .map(|(idx, file)| {
                let (chg_label, chg_tone) = file_change_label(file.change_kind);
                let score = st
                    .diff_hotspots
                    .iter()
                    .find(|h| h.file_path == file.path)
                    .filter(|h| h.score > 0)
                    .map(|h| grid::figure(&ink, h.score.to_string()));
                grid::Table::new(&ink, &DIFF_COLS)
                    .row(
                        st.selected_diff_file == Some(idx),
                        vec![
                            Some(grid::mono(&ink, file.path.clone(), ink.body)),
                            Some(ui::tag(cx, chg_label.to_string(), chg_tone)),
                            Some(grid::figure(&ink, file.additions.to_string())),
                            Some(grid::figure(&ink, file.deletions.to_string())),
                            score,
                        ],
                    )
                    .key(format!("code-review-diff-file-{idx}"))
                    .on_press(move |s: &mut App| s.code_review.selected_diff_file = Some(idx))
            })
            .collect();
        let table = grid::Table::new(&ink, &DIFF_COLS);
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
            "No diff yet",
            Some("Run git diff from the header, or paste a diff from More."),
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
            "Changed files",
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
            "Hunks",
            ui::empty_state(
                cx,
                "code-review-diff-hunks-empty",
                "No file chosen",
                Some("Pick a changed file to read its hunks."),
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
        (grid::cols_w(&DIFF_COLS), 0.0),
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
                    "Unified diff",
                    st.diff_input.clone(),
                )
                .placeholder("Paste a unified diff…")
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
                    .button("code-review-diff-cancel", "Cancel", Kind::Ghost, |b| {
                        b.on_press(|s: &mut App, _| s.code_review.diff_paste_open = false)
                    })
                    .button("code-review-diff-parse", "Parse diff", Kind::Primary, |b| {
                        b.on_press(|s: &mut App, _| parse_diff_action(s))
                    })
                    .build(cx),
            );
    Dialog::new("code-review-diff-paste", "Paste a diff")
        .size(DIALOG_W)
        .close_label("Close")
        .child(body)
        .initial_focus("code-review-diff-input:area")
        .on_dismiss(|s: &mut App, _| s.code_review.diff_paste_open = false)
        .build(cx)
        .into()
}

// ---- Hotspots and annotations -------------------------------------------------------------
