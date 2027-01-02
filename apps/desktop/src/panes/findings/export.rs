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
use ui::{self, Tokens, text as role};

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
                app.toast(
                    Tone::Danger,
                    app.format("findings.export.failed", &[("error", &e)]),
                );
            }
        },
    );
}

/// Makes the preview from what is stored now: one from before may show what has since been
/// masked on a screenshot, or a finding as it was. A typed file name stays.
fn render_again(app: &mut App) {
    let name = std::mem::take(&mut app.findings.export_filename);
    let format = app.findings.export_format;
    generate_export(app, format);
    if !name.is_empty() {
        app.findings.export_filename = name;
    }
}

/// A finding or a picture of one has been stored: a preview on screen is made again.
pub(super) fn changed(app: &mut App) {
    if app.findings.tab == FindingsTab::Export {
        render_again(app);
    }
}

pub(super) fn open(app: &mut App) {
    app.findings.tab = FindingsTab::Export;
    render_again(app);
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
        app.text("findings.export.copied_linked")
    } else {
        app.format("findings.export.copied", &[("bytes", &copied.len())])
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
        app.toast(Tone::Warning, app.text("findings.export.preview_first"));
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
            Err(e) => app.toast(
                Tone::Danger,
                app.format("findings.export.save_failed", &[("error", &e)]),
            ),
        },
    );
}

/// Writes the preview shown to the report `file_name`, a report of that name replaced.
fn write_report(app: &mut App, file_name: String) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(preview) = app.findings.current_export() else {
        app.toast(Tone::Warning, app.text("findings.export.preview_first"));
        return;
    };
    let content = preview.content.clone();
    app.spawn(
        host.findings_save_report(file_name, content),
        |app, _, result| match result {
            Ok(path) => {
                app.findings.last_saved_path = Some(path.clone());
                app.toast(
                    Tone::Success,
                    app.format("findings.export.saved", &[("path", &path)]),
                );
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("findings.export.save_failed", &[("error", &e)]),
            ),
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
    ui::dialog(
        "findings-overwrite-dialog",
        cx.text("findings.export.replace_title"),
    )
    .field(role::body(
        t,
        cx.format("findings.export.replace_help", &[("name", &name)]),
    ))
    .danger(true)
    .primary(cx.text("findings.export.replace"), |app: &mut App, _| {
        if let Some(name) = app.findings.overwrite.take() {
            write_report(app, name);
        }
        close_overwrite(app);
    })
    .on_dismiss(|app: &mut App, _| close_overwrite(app))
    .build(cx)
}

/// The header's tools of Export: Render, Copy and Save to reports.
pub(super) fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let f = &app.findings;
    ui::header_tools("findings-export-bar")
        .tool(
            "findings-export-render",
            if f.export_busy {
                cx.text("findings.export.rendering_short")
            } else {
                cx.text("findings.export.render")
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
            cx.text("ui.copy"),
            Builtin::Copy,
            f.current_export().is_none(),
            copy_export,
        )
        .primary(
            "findings-export-save",
            cx.text("findings.export.save_to_reports"),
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
    let fmt_select = ui::select(
        "findings-export-format",
        cx.text("findings.export.format_label"),
    )
    .options(ExportFormat::ALL.map(|format| format.title(cx.strings())))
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
        cx.text("findings.export.name_label"),
        f.export_filename.clone(),
    )
    .placeholder("penta-findings.html")
    .on_change(|app: &mut App, _, v| app.findings.export_filename = v)
    .build(cx)
    .w_full();
    let inner = ui::form::group_w(cx.theme(), width);
    let grid = ui::form::grid(
        cx,
        inner,
        vec![
            (
                ui::form::Width::Medium,
                ui::form::field(
                    cx,
                    "findings-export-format-field",
                    cx.text("findings.export.format"),
                    fmt_select,
                ),
            ),
            (
                ui::form::Width::Medium,
                ui::form::field(
                    cx,
                    "findings-export-name-field",
                    cx.text("findings.export.file_name"),
                    file_field,
                ),
            ),
        ],
    );
    let form = ui::form::group(
        cx,
        "findings-export-form",
        cx.text("findings.export.report"),
        Some(ui::info(
            cx,
            "findings-export-notice",
            cx.text("findings.export.notice"),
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
                .tooltip(cx.format("findings.export.saved_to", &[("path", path)]))
                .min_w(0.0),
        );
    }
    let count_of = |key: &str, n: usize| cx.plural(key, n as f64, &[("count", &n)]);
    let (count, status) = match f.current_export() {
        Some(p) => (
            Some(match &p.content {
                ReportContent::Linked(report) if report.screenshot_count() > 0 => format!(
                    "{}, {}",
                    count_of("findings.count.findings", p.findings_count),
                    count_of("findings.count.screenshots", report.screenshot_count()),
                ),
                ReportContent::Linked(_) | ReportContent::Text(_) | ReportContent::Pdf(_) => cx
                    .format(
                        "findings.export.count_and_bytes",
                        &[
                            (
                                "findings",
                                &count_of("findings.count.findings", p.findings_count),
                            ),
                            ("bytes", &p.content.len()),
                        ],
                    ),
            }),
            (p.secrets_redacted > 0).then(|| {
                (
                    count_of("findings.count.secrets", p.secrets_redacted),
                    Tone::Warning,
                )
            }),
        ),
        None => (None, None),
    };
    let strip = ui::part::title_strip(
        t,
        "findings-export-strip",
        Some(cx.text("findings.export.preview")),
        count.as_deref(),
        status,
        actions,
    );

    let part = ui::part("findings-export-preview-part").bar(strip);
    let part = match f.current_export() {
        Some(preview) => {
            let editor = CodeEditor::new(
                "findings-export-preview",
                cx.text("findings.export.preview_label"),
                preview.content.readable(),
            )
            .language(preview.format.code_language())
            .read_only(true);
            part.body([ui::code_editor(cx, "findings-export-preview", editor)])
        }
        None if f.export_busy => part.well(ui::loading_state(
            cx,
            "findings-export-rendering",
            cx.text("findings.export.rendering"),
        )),
        None => part.well(ui::empty_state(
            cx,
            "findings-export-empty",
            cx.text("findings.export.no_preview"),
            Some(cx.text("findings.export.no_preview_help")),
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
