//! The Review section assembled: its header tools and what is reviewed, the files and findings on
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

/// The header's tools for this section: what is reviewed, import, export and scan.
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let t = cx.theme();
    let r = &app.code_review.review;
    let busy = r.job;
    let labels = [cx.text("code.source.folder"), cx.text("code.source.range")];
    let source = ui::segmented("code-review-source", cx.text("code.source.label"), labels)
        .chrome()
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
        .build(cx);
    let source_w = crate::panes::intercept::table::segmented_w(t, &labels);
    tools
        .control(source, source_w)
        .tool(
            "code-review-import",
            cx.text("code.head.import"),
            Builtin::Upload,
            busy.is_some(),
            |s: &mut App, _| scan::ask_import(s),
        )
        .tool(
            "code-review-export",
            cx.text("code.head.export"),
            Builtin::Download,
            busy.is_some() || r.items.is_empty(),
            |s: &mut App, _| scan::ask_export(s),
        )
        .primary(
            "code-review-scan",
            cx.text(busy.map_or("code.head.scan", Job::key)),
            Some(Builtin::Play),
            busy.is_some(),
            |s: &mut App, _| scan::scan_action(s),
        )
}

/// What is reviewed, over the files: the folder and Open, and a git range's two refs.
pub(super) fn source_form(app: &App, cx: &Cx) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let st = &app.code_review;
    let r = &st.review;
    let path = ui::field(
        cx,
        "code-review-repo-path",
        cx.text("code.source.folder_field"),
        st.repo_path.clone(),
    )
    .placeholder(cx.text("code.source.folder_field"))
    .leading_icon(Builtin::Folder)
    .on_change(|s: &mut App, _, v| {
        s.code_review.repo_path = v;
        // Another folder than the one read: what is shown is not it.
        s.code_review.opened_repo_root = None;
    })
    .on_submit(|s: &mut App, _| open_folder(s))
    .build(cx)
    .grow(1.0)
    .min_w(80.0);
    let opening = r.job == Some(Job::Load);
    let open = ui::button(
        cx,
        "code-review-open-repo",
        cx.text(if opening {
            "code.source.opening"
        } else {
            "ui.open"
        }),
        Kind::Quiet,
    )
    .disabled(r.job.is_some())
    .on_press(|s: &mut App, _| open_folder(s))
    .build(cx);
    let mut form = col()
        .key("code-review-source-form")
        .w_full()
        .shrink(0.0)
        .gap(tk.gap)
        .pad_xy(tk.inset, tk.gap)
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(path)
                .child(open),
        );
    if r.source == Source::Range {
        let base = ui::field(
            cx,
            "code-review-range-base",
            cx.text("code.source.base_ref"),
            st.diff_base_ref.clone(),
        )
        .placeholder(cx.text("code.source.base"))
        .on_change(|s: &mut App, _, v| s.code_review.diff_base_ref = v)
        .on_submit(|s: &mut App, _| open_folder(s))
        .build(cx)
        .grow(1.0)
        .min_w(0.0);
        let head = ui::field(
            cx,
            "code-review-range-head",
            cx.text("code.source.head_ref"),
            st.diff_head_ref.clone(),
        )
        .placeholder(cx.text("code.source.as_now"))
        .on_change(|s: &mut App, _, v| s.code_review.diff_head_ref = v)
        .on_submit(|s: &mut App, _| open_folder(s))
        .build(cx)
        .grow(1.0)
        .min_w(0.0);
        form = form.child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(base)
                .child(ui::text::caption(cx.theme(), cx.text("code.source.to")))
                .child(head),
        );
    }
    form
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
        app.body_box(cx, Pane::CodeReview).1,
    );
    let r = &app.code_review.review;
    let compact = app.pane_size(cx, Pane::CodeReview) == Size::Compact;
    let split = r.splits.get(SPLIT_FILES);
    let outer = ui::split(SPLIT_FILES, cx.text("code.split.files"), &split, span);
    // Stacked, the code and the finding under it need more height than the files.
    // Too narrow for the two side by side (280 + 400 and the split's slack).
    let outer = if compact || span.0 < 728.0 {
        outer.over(0.36)
    } else {
        outer.list_detail(280.0, 400.0)
    };
    let room = outer.layout();
    let inner = ui::split(
        SPLIT_CODE,
        cx.text("code.split.code"),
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
    let reasons = ui::select("code-review-dismiss-reason", cx.text("code.dismiss.reason"))
        .options(DismissReason::ALL.map(|reason| cx.text(dismiss_reason_key(reason))))
        .selected(Some(r.reason))
        .open(r.reason_open)
        .on_open(|s: &mut App, open| s.code_review.review.reason_open = open)
        .on_choose(|s, i| s.code_review.review.reason = i)
        .build(cx);
    let note = ui::text_area(
        "code-review-dismiss-note",
        cx.text("ui.note"),
        r.note.clone(),
    )
    .placeholder(cx.text("code.dismiss.why"))
    .min_height(88.0)
    .on_change(|s: &mut App, _, v| s.code_review.review.note = v)
    .build(cx);
    let mut d = ui::dialog("code-review-dismiss-dialog", cx.text("code.dismiss.title"))
        .width(480.0)
        .field(ui::form::field(
            cx,
            "code-review-dismiss-reason-field",
            cx.text("code.dismiss.reason"),
            reasons,
        ))
        .field(ui::form::field(
            cx,
            "code-review-dismiss-note-field",
            cx.text("ui.note"),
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
    d.primary(cx.text("code.dismiss.submit"), |s: &mut App, _| {
        scan::submit_dismiss(s)
    })
    .on_dismiss(close)
    .build(cx)
}

fn link_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let r = &app.code_review.review;
    let control = if r.link_choices.is_empty() {
        ui::text::caption(cx.theme(), cx.text("code.link.none")).max_lines(3)
    } else {
        ui::select("code-review-link-pick", cx.text("code.link.finding"))
            .options(r.link_choices.iter().map(|c| c.1.clone()))
            .selected(r.link_pick)
            .open(r.link_open)
            .on_open(|s: &mut App, open| s.code_review.review.link_open = open)
            .on_choose(|s, i| s.code_review.review.link_pick = Some(i))
            .build(cx)
    };
    let mut d = ui::dialog("code-review-link-dialog", cx.text("code.link.title"))
        .width(520.0)
        .field(ui::form::field(
            cx,
            "code-review-link-field",
            cx.text("code.link.finding"),
            control,
        ));
    if let Some(e) = &r.note_error {
        d = d.field(ui::form::error(
            cx.theme(),
            "code-review-link-error",
            &e.clone(),
        ));
    }
    d.primary(cx.text("code.link.submit"), |s: &mut App, _| {
        scan::submit_link(s)
    })
    .primary_enabled(r.link_pick.is_some())
    .on_dismiss(close)
    .build(cx)
}

fn sarif_dialog(app: &App, cx: &Cx, import: bool) -> Vec<El<App>> {
    let r = &app.code_review.review;
    let path = ui::field(
        cx,
        "code-review-sarif-path",
        cx.text("code.sarif.path"),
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
    let help = cx.text(if import {
        "code.sarif.import_help"
    } else {
        "code.sarif.export_help"
    });
    let mut d = ui::dialog(
        "code-review-sarif-dialog",
        cx.text(if import {
            "code.sarif.import_title"
        } else {
            "code.sarif.export_title"
        }),
    )
    .width(520.0)
    .field(ui::form::field(
        cx,
        "code-review-sarif-field",
        cx.text("code.sarif.path"),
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
        cx.text(if import { "ui.import" } else { "ui.export" }),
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
    let mut d = ui::dialog("code-review-agent-dialog", cx.text("code.agent.title"))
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
        d = d.field(ui::text::caption(t, cx.text("code.agent.preparing")));
    }
    if let Some(p) = &a.preview {
        let what = cx.format(
            "code.agent.sends",
            &[
                ("from", &p.lines.0),
                ("to", &p.lines.1),
                ("file", &ident(&p.file)),
                ("model", &p.model),
                ("provider", &p.provider),
                ("tokens", &p.tokens),
                ("kib", &p.bytes.div_ceil(1024).max(1)),
            ],
        );
        d = d.field(ui::text::caption(t, what).max_lines(5));
        if !p.others.is_empty() {
            let what = cx.format("code.agent.sends_or", &[("others", &p.others)]);
            d = d.field(ui::text::caption(t, what).max_lines(20));
        }
        let editor = CodeEditor::new(
            "code-review-agent-request-view",
            cx.text("code.agent.request"),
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
        d = d.field(ui::text::caption(t, cx.text("code.agent.waiting")));
    }
    if let Some(reply) = &a.reply {
        d = d.field(
            col()
                .key("code-review-agent-reply")
                .w_full()
                .gap(space::XS)
                .child(ui::text::label(t, cx.text("code.agent.reply")))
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
                        ui::text::label(
                            t,
                            cx.format("code.agent.line", &[("line", &s.line), ("title", &s.title)]),
                        )
                        .grow(1.0)
                        .min_w(0.0)
                        .max_lines(2),
                    )
                    .child(
                        ui::button(
                            cx,
                            &format!("code-review-agent-add-{i}"),
                            cx.text("code.agent.add"),
                            Kind::Quiet,
                        )
                        .on_press(move |s: &mut App, _| agent::add_suggestion(s, i))
                        .build(cx),
                    ),
            );
        }
    }
    d.primary(
        cx.text(if a.reply.is_some() {
            "code.agent.send_again"
        } else {
            "code.agent.send"
        }),
        |s: &mut App, _| agent::send(s),
    )
    .primary_enabled(a.preview.is_some() && !a.running && !a.preparing)
    .build(cx)
}
