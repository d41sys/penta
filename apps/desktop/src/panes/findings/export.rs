//! Export: the report in the chosen format with its secrets redacted, rendered into a preview
//! to copy or save under the workspace's reports.

use weft::kit::{CodeEditor, Tone};
use weft::{Act, Builtin, Cx, El, col};

use super::host::asset_dir;
use super::model::{ExportFormat, FindingsTab, ReportContent};
use super::{OpenMenu, Panel};
use crate::App;
use crate::host::now_ms;
use domain::ReportFormat;
use ui::{self, Tokens, space, text as role};

fn generate_export(app: &mut App, format: ExportFormat) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let seq = app.findings.begin_export(format, now_ms());
    app.spawn(
        host.findings_generate_export(format),
        move |app, _, result| {
            let result = result.map_err(|e| e.to_string());
            if let Err(e) = app.findings.finish_export(seq, result) {
                app.toast(Tone::Danger, format!("Export failed: {e}"));
            }
        },
    );
}

pub(super) fn open(app: &mut App) {
    app.findings.tab = FindingsTab::Export;
    if app.findings.current_export().is_none() {
        let fmt = app.findings.export_format;
        generate_export(app, fmt);
    }
}

fn copy_export(app: &mut App, act: &mut Act) {
    let Some(preview) = app.findings.current_export() else {
        return;
    };
    let (copied, pictures) = match &preview.content {
        ReportContent::Linked(report) if report.format() == ReportFormat::Html => {
            (report.inline(), 0)
        }
        ReportContent::Linked(report) => {
            let name = std::path::Path::new(app.findings.export_filename.trim());
            (report.linked(&asset_dir(name)), report.screenshot_count())
        }
        ReportContent::Text(_) | ReportContent::Pdf(_) => (preview.content.readable(), 0),
    };
    let msg = if pictures > 0 {
        "Copied. Save to reports to write the screenshot files it links.".to_string()
    } else {
        format!("Copied redacted export ({} bytes).", copied.len())
    };
    act.copy(copied);
    app.toast(Tone::Success, msg);
}

/// Save pressed: a report of that name already saved asks first; else it is written.
fn save_export_file(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if app.findings.current_export().is_none() {
        app.toast(Tone::Warning, "Generate an export preview first.");
        return;
    }
    let file_name = app.findings.export_filename.trim().to_string();
    app.spawn(
        host.findings_report_exists(file_name.clone()),
        move |app, _, result| match result {
            Ok(false) => write_report(app, file_name),
            Ok(true) => {
                app.findings.overwrite = Some(file_name);
                app.findings.panel = Some(Panel::Overwrite);
            }
            Err(e) => app.toast(Tone::Danger, format!("Save report failed: {e}")),
        },
    );
}

/// Writes the preview shown to the report `file_name`, a report of that name replaced.
fn write_report(app: &mut App, file_name: String) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(preview) = app.findings.current_export() else {
        app.toast(Tone::Warning, "Generate an export preview first.");
        return;
    };
    let content = preview.content.clone();
    app.spawn(
        host.findings_save_report(file_name, content),
        |app, _, result| match result {
            Ok(path) => {
                app.findings.last_saved_path = Some(path.clone());
                app.toast(Tone::Success, format!("Saved redacted report to {path}"));
            }
            Err(e) => app.toast(Tone::Danger, format!("Save report failed: {e}")),
        },
    );
}

fn close_overwrite(app: &mut App) {
    app.findings.overwrite = None;
    app.findings.panel = None;
}

/// The question a save of a name already saved asks: replace that report?
pub(super) fn overwrite_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let t = cx.theme();
    let name = app.findings.overwrite.clone().unwrap_or_default();
    ui::dialog("findings-overwrite-dialog", "Replace this report?")
        .field(role::body(
            t,
            format!(
                "A report named {name} is already saved in this workspace. Saving replaces it."
            ),
        ))
        .danger(true)
        .primary("Replace", |app: &mut App, _| {
            if let Some(name) = app.findings.overwrite.take() {
                write_report(app, name);
            }
            close_overwrite(app);
        })
        .on_dismiss(|app: &mut App, _| close_overwrite(app))
        .build(cx)
}

/// The header's tools of Export: Render, Copy and Save to reports.
pub(super) fn header_tools(app: &App) -> ui::HeaderTools<App> {
    let f = &app.findings;
    ui::header_tools("findings-export-bar")
        .tool(
            "findings-export-render",
            if f.export_busy {
                "Rendering…"
            } else {
                "Render"
            },
            Builtin::Refresh,
            f.export_busy,
            |app: &mut App, _| {
                let fmt = app.findings.export_format;
                generate_export(app, fmt);
            },
        )
        .tool(
            "findings-export-copy",
            "Copy",
            Builtin::Copy,
            f.current_export().is_none(),
            copy_export,
        )
        .primary(
            "findings-export-save",
            "Save to reports",
            None,
            f.current_export().is_none() || f.export_filename.trim().is_empty(),
            |app: &mut App, _| save_export_file(app),
        )
}

pub(super) fn view(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let f = &app.findings;

    let fmt_idx = ExportFormat::ALL
        .iter()
        .position(|&x| x == f.export_format)
        .unwrap_or(0);
    let fmt_select = ui::select("findings-export-format", "Export format")
        .options(ExportFormat::ALL.map(ExportFormat::label))
        .selected(Some(fmt_idx))
        .open(f.open_menu == Some(OpenMenu::ExportFormat))
        .on_open(|app: &mut App, open| {
            app.findings.open_menu = open.then_some(OpenMenu::ExportFormat);
        })
        .on_choose(|app: &mut App, i| {
            if let Some(&fmt) = ExportFormat::ALL.get(i) {
                generate_export(app, fmt);
            }
        })
        .build(cx);
    let file_field = ui::field(
        cx,
        "findings-export-filename",
        "Report file name",
        f.export_filename.clone(),
    )
    .placeholder("penta-findings.html")
    .on_change(|app: &mut App, _, v| app.findings.export_filename = v)
    .build(cx)
    .w_full();
    let inner = (width.min(ui::form::COLUMN_W) - 2.0 * tk.inset - 2.0 * space::LG).max(0.0);
    let grid = ui::form::grid(
        cx,
        inner,
        vec![
            (
                ui::form::Width::Medium,
                ui::form::field(cx, "findings-export-format-field", "Format", fmt_select),
            ),
            (
                ui::form::Width::Medium,
                ui::form::field(cx, "findings-export-name-field", "File name", file_field),
            ),
        ],
    );
    let form = ui::form::group(
        cx,
        "findings-export-form",
        "Report",
        Some(ui::info(
            cx,
            "findings-export-notice",
            "Secrets are redacted before anything is shown or saved.",
        )),
        [grid],
    );

    let mut actions: Vec<El<App>> = Vec::new();
    if let Some(path) = &f.last_saved_path {
        let name = std::path::Path::new(path)
            .file_name()
            .map_or_else(|| path.clone(), |n| n.to_string_lossy().into_owned());
        actions.push(
            role::data_muted(t, name)
                .key("findings-export-saved")
                .tooltip(format!("Saved to {path}"))
                .min_w(0.0),
        );
    }
    let (count, status) = match f.current_export() {
        Some(p) => (
            Some(match &p.content {
                ReportContent::Linked(report) if report.screenshot_count() > 0 => format!(
                    "{}, {}",
                    ui::count_label(p.findings_count, "finding", "findings"),
                    ui::count_label(report.screenshot_count(), "screenshot", "screenshots"),
                ),
                ReportContent::Linked(_) | ReportContent::Text(_) | ReportContent::Pdf(_) => {
                    format!(
                        "{}, {} bytes",
                        ui::count_label(p.findings_count, "finding", "findings"),
                        p.content.len()
                    )
                }
            }),
            (p.secrets_redacted > 0).then(|| {
                (
                    ui::count_label(p.secrets_redacted, "secret redacted", "secrets redacted"),
                    Tone::Warning,
                )
            }),
        ),
        None => (None, None),
    };
    let strip = ui::part::title_strip(
        t,
        "findings-export-strip",
        Some("Redacted preview"),
        count.as_deref(),
        status,
        actions,
    );

    let part = ui::part("findings-export-preview-part").bar(strip);
    let part = match f.current_export() {
        Some(preview) => {
            let editor = CodeEditor::new(
                "findings-export-preview",
                "Redacted export preview",
                preview.content.readable(),
            )
            .language(preview.format.code_language())
            .read_only(true);
            part.body([ui::code_editor(cx, "findings-export-preview", editor)])
        }
        None if f.export_busy => part.well(ui::loading_state(
            cx,
            "findings-export-rendering",
            "Rendering the report…",
        )),
        None => part.well(ui::empty_state(
            cx,
            "findings-export-empty",
            "No preview yet",
            Some("Choose a format above to render the secret-redacted report."),
            None,
        )),
    }
    .build(t);
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(
            col()
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, tk.block)
                .child(ui::form::column("findings-export-column", form)),
        )
        .child(part.w_full().grow(1.0).h(0.0))
}
