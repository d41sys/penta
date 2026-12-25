//! The Review section assembled: its toolbar (what is reviewed), the files and findings on
//! the left, the code over the chosen finding on the right, and the dialogs.

use domain::review::DismissReason;
use weft::kit::CodeEditor;
use weft::{Align, col, row};

use super::state::{Job, Modal, Source};
use super::*;

const SPLIT_FILES: &str = "code-review-review-split";
const SPLIT_CODE: &str = "code-review-code-split";
/// The least height the code keeps over the finding (and the finding under the code), so a
/// short window still shows a screenful of lines.
const MIN_CODE_H: f32 = 300.0;
const MIN_FINDING_H: f32 = 140.0;
const COMPACT_FINDING_H: f32 = 220.0;

/// The header's actions for this section: scan, import and export.
pub(super) fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    let busy = app.code_review.review.job;
    let scan_label = busy.map_or("Scan with the built-in rules", Job::label);
    vec![
        ui::chrome_button("code-review-scan", scan_label, Builtin::Play)
            .disabled(busy.is_some())
            .on_press(|s: &mut App, _| scan::scan_action(s))
            .build(cx),
        ui::chrome_button(
            "code-review-import",
            "Import a SARIF report",
            Builtin::Upload,
        )
        .disabled(busy.is_some())
        .on_press(|s: &mut App, _| scan::ask_import(s))
        .build(cx),
        ui::chrome_button(
            "code-review-export",
            "Export findings as SARIF",
            Builtin::Download,
        )
        .disabled(busy.is_some() || app.code_review.review.items.is_empty())
        .on_press(|s: &mut App, _| scan::ask_export(s))
        .build(cx),
    ]
}

/// What is reviewed: the source, the folder, the range, and Open.
pub(super) fn toolbar(app: &App, cx: &Cx, pane_w: f32, size: Size) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let st = &app.code_review;
    let r = &st.review;
    let range = r.source == Source::Range;
    // A git range needs two more fields: the source folds into a menu and Open into an icon.
    let slim = size == Size::Compact || (range && size == Size::Regular);
    let slim_size = if slim { Size::Compact } else { size };
    let source = ui::segmented(
        "code-review-source",
        "What to review",
        ["Folder", "Git range"],
    )
    .selected(Some(match r.source {
        Source::Folder => 0,
        Source::Range => 1,
    }))
    .on_select(|s, _, i| {
        scan::set_source(
            s,
            if i == 1 {
                Source::Range
            } else {
                Source::Folder
            },
        );
    })
    .fold(slim_size, false, |_, _| {})
    .build(cx);
    let source_w = if slim { 140.0 } else { 196.0 };
    let ref_w = if slim { 80.0 } else { 120.0 };
    let open_w = if slim { tk.control_h } else { 104.0 };
    let path_min = if slim { 96.0 } else { 160.0 };
    let path = ui::field(
        cx,
        "code-review-repo-path",
        "Folder to review",
        st.repo_path.clone(),
    )
    .placeholder(if slim { "Folder" } else { "Folder to review" })
    .leading_icon(Builtin::Folder)
    .on_change(|s: &mut App, _, v| {
        s.code_review.repo_path = v;
        // Another folder than the one read: what is shown is not it.
        s.code_review.opened_repo_root = None;
    })
    .on_submit(|s: &mut App, _| open_folder(s))
    .build(cx);
    let opening = r.job == Some(Job::Load);
    let open = if slim {
        ui::icon_button(
            cx,
            "code-review-open-repo",
            if opening { "Opening…" } else { "Open" },
            Builtin::Folder,
        )
        .disabled(r.job.is_some())
        .on_press(|s: &mut App, _| open_folder(s))
        .build(cx)
    } else {
        ui::button(
            cx,
            "code-review-open-repo",
            if opening { "Opening…" } else { "Open" },
            Kind::Quiet,
        )
        .icon(Builtin::Folder)
        .disabled(r.job.is_some())
        .on_press(|s: &mut App, _| open_folder(s))
        .build(cx)
    };
    let mut bar = ui::toolbar("code-review-toolbar", pane_w)
        .start(Item::new(source, source_w))
        .start(Item::fill(path, path_min));
    if range {
        let base = ui::field(
            cx,
            "code-review-range-base",
            "Base ref",
            st.diff_base_ref.clone(),
        )
        .placeholder("Base")
        .on_change(|s: &mut App, _, v| s.code_review.diff_base_ref = v)
        .on_submit(|s: &mut App, _| open_folder(s))
        .build(cx)
        .w(ref_w);
        let head = ui::field(
            cx,
            "code-review-range-head",
            "Head ref",
            st.diff_head_ref.clone(),
        )
        .placeholder("Head")
        .on_change(|s: &mut App, _, v| s.code_review.diff_head_ref = v)
        .on_submit(|s: &mut App, _| open_folder(s))
        .build(cx)
        .w(ref_w);
        bar = bar
            .start(Item::new(base, ref_w))
            .start(Item::new(ui::text::caption(cx.theme(), "to"), 16.0))
            .start(Item::new(head, ref_w));
    }
    bar.end(Item::new(open, open_w)).build(app, cx)
}

/// Opens the folder typed: what is kept for it is read, its files listed.
fn open_folder(app: &mut App) {
    scan::reset_view(app);
    app.code_review.opened_repo_root = None;
    scan::load_action(app);
}

/// The files, the code and the finding, in two splits.
pub(super) fn body(app: &App, cx: &Cx) -> El<App> {
    let span = (
        app.pane_width(cx, Pane::CodeReview),
        app.below_toolbar(cx, Pane::CodeReview),
    );
    let r = &app.code_review.review;
    let compact = app.pane_size(cx, Pane::CodeReview) == Size::Compact;
    let outer = ui::split(
        SPLIT_FILES,
        "Resize the files and the code",
        &r.splits.get(SPLIT_FILES),
        span,
    )
    .list_detail(280.0, 400.0)
    .stack(compact);
    let room = outer.layout();
    let inner = ui::split(
        SPLIT_CODE,
        "Resize the code and the finding",
        &r.splits.get(SPLIT_CODE),
        room.second,
    )
    // In a short span the finding keeps room for its decision buttons.
    .over(if compact { 0.45 } else { 0.62 })
    .min(
        if compact { MIN_FINDING_H } else { MIN_CODE_H },
        if compact {
            COMPACT_FINDING_H
        } else {
            MIN_FINDING_H
        },
    )
    .build(cx, viewer::view(app, cx), detail::view(app, cx), |s| {
        s.code_review.review.splits.at(SPLIT_CODE)
    });
    outer
        .build(cx, tree::view(app, cx), inner, |s| {
            s.code_review.review.splits.at(SPLIT_FILES)
        })
        .grow(1.0)
        .h(0.0)
}

/// The dialog that is open, if any.
pub(super) fn dialogs(app: &App, cx: &Cx) -> Vec<El<App>> {
    match &app.code_review.review.dialog {
        None => Vec::new(),
        Some(Modal::Dismiss(_)) => dismiss_dialog(app, cx),
        Some(Modal::Link(_)) => link_dialog(app, cx),
        Some(Modal::ImportSarif) => sarif_dialog(app, cx, true),
        Some(Modal::ExportSarif) => sarif_dialog(app, cx, false),
        Some(Modal::Agent) => agent_dialog(app, cx),
    }
}

fn close(s: &mut App, _: &mut Act) {
    s.code_review.review.dialog = None;
}

fn dismiss_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let r = &app.code_review.review;
    let reasons = ui::select("code-review-dismiss-reason", "Reason")
        .options(DismissReason::ALL.map(DismissReason::label))
        .selected(Some(r.reason))
        .open(r.reason_open)
        .on_open(|s: &mut App, open| s.code_review.review.reason_open = open)
        .on_choose(|s, i| s.code_review.review.reason = i)
        .build(cx);
    let note = ui::text_area("code-review-dismiss-note", "Note", r.note.clone())
        .placeholder("Why, for whoever reads this later (optional)")
        .min_height(88.0)
        .on_change(|s: &mut App, _, v| s.code_review.review.note = v)
        .build(cx);
    let mut d = ui::dialog("code-review-dismiss-dialog", "Dismiss finding")
        .width(480.0)
        .field(ui::form::field(
            cx,
            "code-review-dismiss-reason-field",
            "Reason",
            reasons,
        ))
        .field(ui::form::field(
            cx,
            "code-review-dismiss-note-field",
            "Note",
            note,
        ))
        .focus("code-review-dismiss-note:area");
    if let Some(e) = &r.note_error {
        d = d.field(ui::form::error(
            cx.theme(),
            "code-review-dismiss-error",
            &e.clone(),
        ));
    }
    d.primary("Dismiss", |s: &mut App, _| scan::submit_dismiss(s))
        .on_dismiss(close)
        .build(cx)
}

fn link_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let r = &app.code_review.review;
    let control = if r.link_choices.is_empty() {
        ui::text::caption(
            cx.theme(),
            "No Penta finding exists yet. Use Create finding to make one from this finding.",
        )
        .max_lines(3)
    } else {
        ui::select("code-review-link-pick", "Penta finding")
            .options(r.link_choices.iter().map(|c| c.1.clone()))
            .selected(r.link_pick)
            .open(r.link_open)
            .on_open(|s: &mut App, open| s.code_review.review.link_open = open)
            .on_choose(|s, i| s.code_review.review.link_pick = Some(i))
            .build(cx)
    };
    let mut d = ui::dialog("code-review-link-dialog", "Link to a Penta finding")
        .width(520.0)
        .field(ui::form::field(
            cx,
            "code-review-link-field",
            "Penta finding",
            control,
        ));
    if let Some(e) = &r.note_error {
        d = d.field(ui::form::error(
            cx.theme(),
            "code-review-link-error",
            &e.clone(),
        ));
    }
    d.primary("Link", |s: &mut App, _| scan::submit_link(s))
        .primary_enabled(r.link_pick.is_some())
        .on_dismiss(close)
        .build(cx)
}

fn sarif_dialog(app: &App, cx: &Cx, import: bool) -> Vec<El<App>> {
    let r = &app.code_review.review;
    let path = ui::field(
        cx,
        "code-review-sarif-path",
        "Report path",
        r.sarif_path.clone(),
    )
    .placeholder(if import {
        "reports/scan.sarif"
    } else {
        scan::DEFAULT_SARIF
    })
    .on_change(|s: &mut App, _, v| s.code_review.review.sarif_path = v)
    .on_submit(move |s: &mut App, _| {
        if import {
            scan::import_action(s);
        } else {
            scan::export_action(s);
        }
    })
    .build(cx)
    .w_full();
    let help = if import {
        "A SARIF 2.1.0 file inside the folder under review. Paths in it must stay inside the folder. At most 10 MiB and 25,000 results are read."
    } else {
        "Where to write the report, inside the folder under review. Dismissed findings are written as suppressions, confirmed ones as properties."
    };
    let mut d = ui::dialog(
        "code-review-sarif-dialog",
        if import {
            "Import SARIF"
        } else {
            "Export SARIF"
        },
    )
    .width(520.0)
    .field(ui::form::field(
        cx,
        "code-review-sarif-field",
        "Report path",
        path,
    ))
    .field(ui::text::caption(cx.theme(), help).max_lines(4))
    .focus("code-review-sarif-path:input");
    if let Some(e) = &r.sarif_error {
        d = d.field(ui::form::error(
            cx.theme(),
            "code-review-sarif-error",
            &e.clone(),
        ));
    }
    d.primary(
        if import { "Import" } else { "Export" },
        move |s: &mut App, _| {
            if import {
                scan::import_action(s);
            } else {
                scan::export_action(s);
            }
        },
    )
    .primary_enabled(r.job.is_none())
    .on_dismiss(close)
    .build(cx)
}

fn agent_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let a = &app.code_review.review.agent;
    let mut d = ui::dialog("code-review-agent-dialog", "Review lines with the agent")
        .width(680.0)
        .on_dismiss(close);
    if let Some(e) = &a.error {
        d = d.field(ui::form::error(
            cx.theme(),
            "code-review-agent-error",
            &e.clone(),
        ));
    }
    if a.preparing {
        d = d.field(ui::text::caption(t, "Preparing the request…"));
    }
    if let Some(p) = &a.preview {
        let what = format!(
            "Sends lines {} to {} of {} to {} ({}). About {} tokens, {} KiB. It has no tools: the model reads only the words below. Files you keep from the agent are never sent.",
            p.lines.0,
            p.lines.1,
            ident(&p.file),
            p.model,
            p.provider,
            p.tokens,
            p.bytes.div_ceil(1024).max(1)
        );
        d = d.field(ui::text::caption(t, what).max_lines(5));
        let editor = CodeEditor::new(
            "code-review-agent-request-view",
            "The request that will be sent",
            p.shown.clone(),
        )
        .language("text")
        .read_only(true);
        d = d.field(
            col()
                .key("code-review-agent-request")
                .w_full()
                .h(220.0)
                .child(ui::code_editor(
                    cx,
                    "code-review-agent-request-code",
                    editor,
                )),
        );
    }
    if a.running {
        d = d.field(ui::text::caption(t, "Waiting for the model…"));
    }
    if let Some(reply) = &a.reply {
        d = d.field(
            col()
                .key("code-review-agent-reply")
                .w_full()
                .gap(space::XS)
                .child(ui::text::label(t, "Reply"))
                .child(ui::text::body(t, reply.clone()).max_lines(14)),
        );
        for (i, s) in a.suggestions.iter().enumerate() {
            d = d.field(
                row()
                    .key(format!("code-review-agent-suggestion-{i}"))
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(
                        ui::text::label(t, format!("Line {}: {}", s.line, s.title))
                            .grow(1.0)
                            .min_w(0.0)
                            .max_lines(2),
                    )
                    .child(
                        ui::button(
                            cx,
                            &format!("code-review-agent-add-{i}"),
                            "Add as finding",
                            Kind::Quiet,
                        )
                        .on_press(move |s: &mut App, _| agent::add_suggestion(s, i))
                        .build(cx),
                    ),
            );
        }
    }
    d.primary(
        if a.reply.is_some() {
            "Send again"
        } else {
            "Send"
        },
        |s: &mut App, _| agent::send(s),
    )
    .primary_enabled(a.preview.is_some() && !a.running && !a.preparing)
    .build(cx)
}
