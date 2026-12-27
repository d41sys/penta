//! Export: the posture as OSCAL assessment results, CSV or a Markdown report, previewed, copied
//! or saved under the workspace's reports through the Findings report writer.

use protect::SecretScanner;
use std::collections::HashSet;
use std::future::Future;
use std::sync::Arc;

use domain::grc::{export, posture::Posture};
use weft::kit::Tone;
use weft::{Act, Builtin, Cx, El, col};

use super::model::{self, Format, Preview, Tab};
use crate::App;
use crate::host::now_ms;
use ui::{self, Kind, text as role};

/// What a format is, in a sentence: why this model for OSCAL.
const fn about_key(f: Format) -> &'static str {
    match f {
        Format::Oscal => "policy.export.about_oscal",
        Format::Csv => "policy.export.about_csv",
        Format::Markdown => "policy.export.about_markdown",
    }
}

/// Why an export could not be built.
enum ExportError {
    /// The evidence links could not be checked.
    Links(String),
    Other(String),
}

impl ExportError {
    fn words(self, app: &App) -> String {
        match self {
            Self::Links(e) => app.format("policy.links_unchecked", &[("e", &e)]),
            Self::Other(e) => e,
        }
    }
}

/// The export of the open posture as it is now: the links are checked first, and the text is
/// built from that answer, never from an earlier one. `None` when nothing is open.
fn fresh_export(
    app: &App,
) -> Option<impl Future<Output = Result<Arc<str>, ExportError>> + Send + 'static> {
    let host = app.host.clone()?;
    let st = &app.policy_grc;
    let open = st.open.as_ref()?;
    let links: Vec<_> = open.posture.link_counts().into_keys().collect();
    let check = host.grc_dangling(links);
    let (format, cat, posture) = (st.format, Arc::clone(&open.cat), open.posture.clone());
    let workspace = host.name.clone();
    Some(async move {
        let dangling: HashSet<_> = check
            .await
            .map_err(ExportError::Links)?
            .into_iter()
            .collect();
        tokio::task::spawn_blocking(move || {
            let text = render_text(
                format,
                &cat,
                &posture,
                &workspace,
                now_ms(),
                &model::today(),
                &dangling,
            );
            Arc::from(text)
        })
        .await
        .map_err(|e| ExportError::Other(e.to_string()))
    })
}

/// Renders the open posture in the chosen format. Until the answer arrives there is no preview
/// to copy or save.
pub(super) fn render(app: &mut App) {
    let Some(fut) = fresh_export(app) else {
        return;
    };
    let st = &mut app.policy_grc;
    let Some(open) = st.open.as_ref() else {
        return;
    };
    let (format, posture) = (st.format, open.posture.clone());
    st.preview = None;
    st.preview_busy = true;
    st.preview_error = None;
    app.spawn(fut, move |app, _, text| {
        let st = &mut app.policy_grc;
        if st.format != format || st.open.as_ref().is_none_or(|o| o.posture != posture) {
            return;
        }
        st.preview_busy = false;
        match text {
            Ok(text) => st.preview = Some(preview(format, text)),
            Err(e) => {
                let e = e.words(app);
                app.policy_grc.preview_error = Some(e);
            }
        }
    });
}

fn preview(format: Format, text: Arc<str>) -> Preview {
    Preview {
        format,
        version: ui::text_version(&text),
        text,
    }
}

pub(super) fn render_text(
    format: Format,
    cat: &domain::grc::catalogue::Catalogue,
    posture: &Posture,
    workspace: &str,
    now: i64,
    today: &str,
    dangling: &std::collections::HashSet<domain::grc::posture::EvidenceLink>,
) -> String {
    // Notes and evidence are typed by a person. A posture that cannot be masked is exported empty.
    let posture = &SecretScanner::new()
        .redact_safe_strings(posture)
        .map_or_else(|_| Posture::new(&posture.catalogue_id), |(safe, _)| safe);
    // OSCAL and CSV have no way to mark a reference unresolved, so a link to something gone is
    // left out of them rather than read back as live evidence; the Markdown report lists it.
    let live;
    let machine = if dangling.is_empty() {
        posture
    } else {
        let mut copy = posture.clone();
        for state in copy.states.values_mut() {
            state.evidence.retain(|e| !dangling.contains(&e.link));
        }
        live = copy;
        &live
    };
    match format {
        Format::Oscal => export::oscal_results(cat, machine, workspace, now),
        Format::Csv => export::csv(cat, machine),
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
    let msg = app.format("policy.export.copied", &[("bytes", &p.text.len())]);
    app.toast(Tone::Success, msg);
}

/// Save pressed: the export is built again from the links as they are now; a report of that
/// name already saved asks first, else it is written.
fn save(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(fresh) = fresh_export(app) else {
        return;
    };
    let name = filename(app).trim().to_string();
    let exists = host.findings_report_exists(name.clone());
    let format = app.policy_grc.format;
    app.spawn(
        async move {
            let text = fresh.await?;
            let exists = exists.await.map_err(ExportError::Other)?;
            Ok::<_, ExportError>((text, exists))
        },
        move |app, _, r| match r {
            Err(e) => {
                let e = e.words(app);
                save_failed(app, &e);
            }
            Ok((text, exists)) => {
                if app.policy_grc.format == format {
                    app.policy_grc.preview = Some(preview(format, Arc::clone(&text)));
                }
                if exists {
                    app.policy_grc.overwrite = Some(name);
                } else {
                    store(app, name, text);
                }
            }
        },
    );
}

/// Replace confirmed: built again, then written.
fn write(app: &mut App, name: String) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(fresh) = fresh_export(app) else {
        return;
    };
    app.spawn(
        async move {
            let text = fresh.await?;
            host.findings_save_report(name, text.to_string())
                .await
                .map_err(ExportError::Other)
        },
        |app, act, r| {
            let r = r.map_err(|e| e.words(app));
            saved(app, act, r);
        },
    );
}

fn save_failed(app: &mut App, e: &str) {
    app.toast(
        Tone::Danger,
        app.format("policy.export.save_failed", &[("e", &e)]),
    );
}

fn store(app: &mut App, name: String, text: Arc<str>) {
    let Some(host) = app.host.clone() else {
        return;
    };
    app.spawn(host.findings_save_report(name, text.to_string()), saved);
}

fn saved(app: &mut App, _: &mut Act, r: Result<String, String>) {
    match r {
        Ok(path) => {
            app.policy_grc.last_saved = Some(path.clone());
            app.toast(
                Tone::Success,
                app.format("policy.export.saved_report", &[("path", &path)]),
            );
        }
        Err(e) => save_failed(app, &e),
    }
}

pub(super) fn overwrite_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let t = cx.theme();
    let name = app.policy_grc.overwrite.clone().unwrap_or_default();
    ui::dialog(
        "policy-grc-overwrite-dialog",
        cx.text("policy.export.replace_title"),
    )
    .field(role::body(
        t,
        cx.format("policy.export.replace_body", &[("name", &name)]),
    ))
    .danger(true)
    .primary(cx.text("policy.export.replace"), |app: &mut App, _| {
        if let Some(name) = app.policy_grc.overwrite.take() {
            write(app, name);
        }
    })
    .on_dismiss(|app: &mut App, _| app.policy_grc.overwrite = None)
    .build(cx)
}

/// The header's tools: the format, Render and Save to reports.
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let st = &app.policy_grc;
    if st.open.is_none() {
        return tools;
    }
    let labels = Format::ALL.map(|f| cx.text(f.key()));
    let select = ui::select("policy-grc-export-format", cx.text("policy.export.format"))
        .options(labels)
        .selected(Format::ALL.iter().position(|f| *f == st.format))
        .open(st.format_open)
        .on_open(|s: &mut App, o| s.policy_grc.format_open = o)
        .on_choose(|s: &mut App, i| {
            if let Some(&f) = Format::ALL.get(i) {
                choose_format(s, f);
            }
        });
    let w = ui::tool::select_w(cx.theme(), &labels, 280.0);
    let select = select.max_w(w).chrome().build(cx);
    let busy = st.preview_busy;
    tools
        .control(select, w)
        .tool(
            "policy-grc-export-render",
            cx.text(if busy {
                "policy.export.rendering"
            } else {
                "policy.export.render"
            }),
            Builtin::Play,
            busy,
            |s: &mut App, _| render(s),
        )
        .primary(
            "policy-grc-export-save",
            cx.text("policy.export.save"),
            Some(Builtin::Save),
            st.preview.is_none() || filename(app).trim().is_empty(),
            |s: &mut App, _| save(s),
        )
}

pub(super) fn view(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let st = &app.policy_grc;
    if st.open.is_none() {
        return ui::empty_state(
            cx,
            "policy-grc-export-none",
            cx.text("policy.no_framework"),
            Some(cx.text("policy.export.none_body")),
            Some(
                ui::button(
                    cx,
                    "policy-grc-export-to-controls",
                    cx.text("policy.go_to_controls"),
                    Kind::Quiet,
                )
                .on_press(|s: &mut App, _| model::select_tab(s, Tab::Controls))
                .build(cx),
            ),
        );
    }
    let file = ui::field(
        cx,
        "policy-grc-export-filename",
        cx.text("policy.export.file_name"),
        filename(app),
    )
    .placeholder("posture.json")
    .on_change(|s: &mut App, _, v| {
        s.policy_grc.filename = v;
        s.policy_grc.filename_edited = true;
    })
    .build(cx)
    .w((width * 0.3).clamp(160.0, 280.0));
    let has_preview = st.preview.is_some();
    let busy = st.preview_busy;
    let copy_btn = ui::icon_button(
        cx,
        "policy-grc-export-copy",
        cx.text("ui.copy"),
        Builtin::Copy,
    )
    .disabled(!has_preview)
    .on_press(copy)
    .build(cx);
    let notice = ui::strip(cx, "policy-grc-export-notice").child(
        role::label(t, cx.text(about_key(st.format)))
            .color(t.colors.text_muted)
            .w_full()
            .max_lines(3),
    );

    let mut actions: Vec<El<App>> = Vec::new();
    if let Some(path) = &st.last_saved
        && width >= 700.0
    {
        actions.push(
            role::data_muted(t, path.clone())
                .tooltip(cx.format("policy.export.saved_to", &[("path", path)]))
                .min_w(0.0),
        );
    }
    actions.push(file);
    actions.push(copy_btn);
    let count = st
        .preview
        .as_ref()
        .map(|p| cx.format("policy.export.bytes", &[("bytes", &p.text.len())]));
    let strip = ui::part::title_strip(
        t,
        "policy-grc-export-strip",
        Some(cx.text("policy.export.preview")),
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
            cx.text("policy.export.rendering_export"),
        )),
        (None, None) => part.well(ui::empty_state(
            cx,
            "policy-grc-export-empty",
            cx.text("policy.export.no_preview"),
            Some(cx.text("policy.export.no_preview_body")),
            None,
        )),
    }
    .build(t);
    let mut root = col()
        .w_full()
        .h_full()
        .child(notice)
        .child(part.w_full().grow(1.0).h(0.0));
    if st.overwrite.is_some() {
        root = root.children(overwrite_dialog(app, cx));
    }
    root
}
