//! Export: the posture as OSCAL assessment results, CSV or a Markdown report, previewed, copied
//! or saved under the workspace's reports through the Findings report writer.

use std::sync::Arc;

use penta_core::grc::{export, posture::Posture};
use weft::kit::{MenuOption, Tone};
use weft::{Act, Builtin, Cx, El, col};

use super::model::{self, Format, Preview, Tab};
use crate::App;
use crate::host::now_ms;
use crate::ui::{self, Item, Kind, Size, Tokens, space, text as role, text_w};

fn button_w(t: &weft::Theme, label: &str, icon: bool) -> f32 {
    let tk = Tokens::of(t);
    text_w(tk.text.label.size, label)
        + 2.0 * space::MD
        + space::XS
        + if icon { tk.icon + space::XS } else { 0.0 }
}

/// What a format is, in a sentence: why this model for OSCAL.
const fn about(f: Format) -> &'static str {
    match f {
        Format::Oscal => {
            "OSCAL assessment results hold what was assessed and found: a finding per control with its status, and an observation per linked piece of evidence. A component definition would describe what a product implements, which is not what this workspace records."
        }
        Format::Csv => {
            "One row per control: framework, id, family, title, status, owner, review date, evidence and note. Cells that start like a formula are prefixed so a spreadsheet does not run them."
        }
        Format::Markdown => {
            "A readable report: counts by status, the gaps, then each control with a status."
        }
    }
}

/// Renders the open posture in the chosen format.
pub(super) fn render(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let st = &mut app.policy_grc;
    let Some(open) = st.open.as_ref() else {
        return;
    };
    let (format, cat, posture) = (st.format, Arc::clone(&open.cat), open.posture.clone());
    let dangling = st.dangling.clone();
    let workspace = host.name.clone();
    st.preview_busy = true;
    st.preview_error = None;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let now = now_ms();
                let today = model::today();
                render_text(format, &cat, &posture, &workspace, now, &today, &dangling)
            })
            .await
            .map_err(|e| e.to_string())
        },
        move |app, _, text| {
            let st = &mut app.policy_grc;
            st.preview_busy = false;
            if st.format != format {
                return;
            }
            match text {
                Ok(text) => {
                    st.preview = Some(Preview {
                        format,
                        version: ui::text_version(&text),
                        text: Arc::from(text),
                    });
                }
                Err(e) => st.preview_error = Some(e),
            }
        },
    );
}

pub(super) fn render_text(
    format: Format,
    cat: &penta_core::grc::catalogue::Catalogue,
    posture: &Posture,
    workspace: &str,
    now: i64,
    today: &str,
    dangling: &std::collections::HashSet<penta_core::grc::posture::EvidenceLink>,
) -> String {
    match format {
        Format::Oscal => export::oscal_results(cat, posture, workspace, now),
        Format::Csv => export::csv(cat, posture),
        Format::Markdown => export::markdown_report(cat, posture, workspace, today, dangling),
    }
}

fn choose_format(app: &mut App, format: Format) {
    let st = &mut app.policy_grc;
    if st.format == format {
        return;
    }
    let was_default = !st.filename_edited || st.filename == st.default_filename(st.format);
    st.format = format;
    if was_default {
        st.filename = st.default_filename(format);
        st.filename_edited = false;
    }
    st.preview = None;
    render(app);
}

fn filename(app: &App) -> String {
    let st = &app.policy_grc;
    if st.filename.is_empty() {
        st.default_filename(st.format)
    } else {
        st.filename.clone()
    }
}

fn copy(app: &mut App, act: &mut Act) {
    let Some(p) = &app.policy_grc.preview else {
        return;
    };
    act.copy(p.text.to_string());
    let msg = format!("Copied the export ({} bytes).", p.text.len());
    app.toast(Tone::Success, msg);
}

/// Save pressed: a report of that name already saved asks first; else it is written.
fn save(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if app.policy_grc.preview.is_none() {
        return;
    }
    let name = filename(app).trim().to_string();
    app.spawn(
        host.findings_report_exists(name.clone()),
        move |app, _, r| match r {
            Ok(false) => write(app, name),
            Ok(true) => app.policy_grc.overwrite = Some(name),
            Err(e) => app.toast(Tone::Danger, format!("Save failed: {e}")),
        },
    );
}

fn write(app: &mut App, name: String) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(p) = &app.policy_grc.preview else {
        return;
    };
    let content = p.text.to_string();
    app.spawn(
        host.findings_save_report(name, content),
        |app, _, r| match r {
            Ok(path) => {
                app.policy_grc.last_saved = Some(path.clone());
                app.toast(Tone::Success, format!("Saved the report to {path}"));
            }
            Err(e) => app.toast(Tone::Danger, format!("Save failed: {e}")),
        },
    );
}

pub(super) fn overwrite_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let t = cx.theme();
    let name = app.policy_grc.overwrite.clone().unwrap_or_default();
    ui::dialog("policy-grc-overwrite-dialog", "Replace this report?")
        .field(role::body(
            t,
            format!(
                "A report named {name} is already saved in this workspace. Saving replaces it."
            ),
        ))
        .danger(true)
        .primary("Replace", |app: &mut App, _| {
            if let Some(name) = app.policy_grc.overwrite.take() {
                write(app, name);
            }
        })
        .on_dismiss(|app: &mut App, _| app.policy_grc.overwrite = None)
        .build(cx)
}

pub(super) fn view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let st = &app.policy_grc;
    if st.open.is_none() {
        return ui::empty_state(
            cx,
            "policy-grc-export-none",
            "No framework chosen",
            Some(
                "Choose a framework in Controls and record its controls. Export writes that posture.",
            ),
            Some(
                ui::button(
                    cx,
                    "policy-grc-export-to-controls",
                    "Go to Controls",
                    Kind::Quiet,
                )
                .on_press(|s: &mut App, _| model::select_tab(s, Tab::Controls))
                .build(cx),
            ),
        );
    }
    let labels = Format::ALL.map(Format::label);
    let select = ui::select("policy-grc-export-format", "Export format")
        .options(labels)
        .selected(Format::ALL.iter().position(|f| *f == st.format))
        .open(st.format_open)
        .on_open(|s: &mut App, o| s.policy_grc.format_open = o)
        .on_choose(|s: &mut App, i| {
            if let Some(&f) = Format::ALL.get(i) {
                choose_format(s, f);
            }
        })
        .build(cx);
    let select_w = crate::ui::tool::select_w(t, &labels, 280.0);
    let file_w = match size {
        Size::Compact => 184.0,
        Size::Regular => 240.0,
        Size::Wide => 320.0,
    };
    let file = ui::field(
        cx,
        "policy-grc-export-filename",
        "Report file name",
        filename(app),
    )
    .placeholder("posture.json")
    .on_change(|s: &mut App, _, v| {
        s.policy_grc.filename = v;
        s.policy_grc.filename_edited = true;
    })
    .build(cx)
    .w(file_w);
    let busy = st.preview_busy;
    let has_preview = st.preview.is_some();
    let save_off = !has_preview || filename(app).trim().is_empty();
    let render_label = if busy { "Rendering…" } else { "Render" };
    let actions = ui::button_row("policy-grc-export-actions")
        .button(
            "policy-grc-export-render",
            render_label,
            Kind::Quiet,
            move |b| b.disabled(busy).on_press(|s: &mut App, _| render(s)),
        )
        .button("policy-grc-export-copy", "Copy", Kind::Quiet, move |b| {
            b.icon(Builtin::Copy).disabled(!has_preview).on_press(copy)
        })
        .button(
            "policy-grc-export-save",
            "Save to reports",
            Kind::Primary,
            move |b| b.disabled(save_off).on_press(|s: &mut App, _| save(s)),
        )
        .build(cx);
    let actions_w = button_w(t, "Rendering…", false)
        + button_w(t, "Copy", true)
        + button_w(t, "Save to reports", false)
        + 2.0 * Tokens::of(t).gap;
    let bar = ui::toolbar("policy-grc-export-bar", width)
        .start(Item::new(select, select_w))
        .start(Item::new(file, file_w))
        .end(Item::new(actions, actions_w))
        .more(
            MenuOption::new("Render")
                .disabled(busy)
                .on_press(|s: &mut App, _| render(s)),
        )
        .build(app, cx);
    let notice = ui::strip(cx, "policy-grc-export-notice").child(
        role::label(t, about(st.format))
            .color(t.colors.text_muted)
            .w_full()
            .max_lines(3),
    );

    let mut actions: Vec<El<App>> = Vec::new();
    if let Some(path) = &st.last_saved {
        actions.push(
            role::data_muted(t, path.clone())
                .tooltip(format!("Saved to {path}"))
                .min_w(0.0),
        );
    }
    let count = st
        .preview
        .as_ref()
        .map(|p| format!("{} bytes", p.text.len()));
    let strip = ui::part::title_strip(
        t,
        "policy-grc-export-strip",
        Some("Preview"),
        count.as_deref(),
        None,
        actions,
    );
    let part = ui::part("policy-grc-export-preview-part").bar(strip);
    let part = match (&st.preview, &st.preview_error) {
        (Some(p), _) => part.well(
            ui::code_view("policy-grc-export-preview", Arc::clone(&p.text), p.version).build(cx),
        ),
        (None, Some(e)) => part.well(ui::error_state(
            cx,
            "policy-grc-export-error",
            e,
            |s: &mut App, _| render(s),
        )),
        (None, None) if busy => part.well(ui::loading_state(
            cx,
            "policy-grc-export-rendering",
            "Rendering the export…",
        )),
        (None, None) => part.well(ui::empty_state(
            cx,
            "policy-grc-export-empty",
            "No preview yet",
            Some("Render shows the export in the chosen format."),
            None,
        )),
    }
    .build(t);
    let mut root = col()
        .w_full()
        .h_full()
        .child(bar)
        .child(notice)
        .child(part.w_full().grow(1.0).h(0.0));
    if st.overwrite.is_some() {
        root = root.children(overwrite_dialog(app, cx));
    }
    root
}
