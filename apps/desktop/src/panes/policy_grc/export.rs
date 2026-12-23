//! Export: the posture as OSCAL assessment results, CSV or a Markdown report, previewed, copied
//! or saved under the workspace's reports through the Findings report writer.

use protect::SecretScanner;
use std::collections::HashSet;
use std::future::Future;
use std::sync::Arc;

use domain::grc::{export, posture::Posture};
use weft::kit::{MenuOption, Tone};
use weft::{Act, Builtin, Cx, El, col};

use super::model::{self, Format, Preview, Tab};
use crate::App;
use crate::host::now_ms;
use ui::{self, Item, Kind, Tokens, space, text as role, text_w};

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

/// The export of the open posture as it is now: the links are checked first, and the text is
/// built from that answer, never from an earlier one. `None` when nothing is open.
fn fresh_export(
    app: &App,
) -> Option<impl Future<Output = Result<Arc<str>, String>> + Send + 'static> {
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
            .map_err(|e| format!("Could not check the evidence links: {e}"))?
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
        .map_err(|e| e.to_string())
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
            Err(e) => st.preview_error = Some(e),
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
    let msg = format!("Copied the export ({} bytes).", p.text.len());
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
        async move { Ok::<_, String>((fresh.await?, exists.await?)) },
        move |app, _, r| match r {
            Err(e) => app.toast(Tone::Danger, format!("Save failed: {e}")),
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
            host.findings_save_report(name, fresh.await?.to_string())
                .await
        },
        saved,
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
            app.toast(Tone::Success, format!("Saved the report to {path}"));
        }
        Err(e) => app.toast(Tone::Danger, format!("Save failed: {e}")),
    }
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

pub(super) fn view(app: &App, cx: &Cx, width: f32) -> El<App> {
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
    let select_w = ui::tool::select_w(t, &labels, 280.0);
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
    .build(cx);
    let busy = st.preview_busy;
    let has_preview = st.preview.is_some();
    let save_off = !has_preview || filename(app).trim().is_empty();
    let render_label = if busy { "Rendering…" } else { "Render" };
    let render_btn = ui::button(cx, "policy-grc-export-render", render_label, Kind::Quiet)
        .disabled(busy)
        .on_press(|s: &mut App, _| render(s))
        .build(cx);
    let copy_btn = ui::button(cx, "policy-grc-export-copy", "Copy", Kind::Quiet)
        .icon(Builtin::Copy)
        .disabled(!has_preview)
        .on_press(copy)
        .build(cx);
    let save_btn = ui::button(
        cx,
        "policy-grc-export-save",
        "Save to reports",
        Kind::Primary,
    )
    .disabled(save_off)
    .on_press(|s: &mut App, _| save(s))
    .build(cx);
    let bar = ui::toolbar("policy-grc-export-bar", width)
        .start(Item::new(select, select_w))
        .start(Item::fill(file, 120.0))
        .end(
            Item::new(render_btn, button_w(t, "Rendering…", false)).fold(
                2,
                MenuOption::new(render_label)
                    .disabled(busy)
                    .on_press(|s: &mut App, _| render(s)),
            ),
        )
        .end(
            Item::new(copy_btn, button_w(t, "Copy", true)).fold(
                1,
                MenuOption::new("Copy")
                    .icon(Builtin::Copy)
                    .disabled(!has_preview)
                    .on_press(copy),
            ),
        )
        .end(
            Item::new(save_btn, button_w(t, "Save to reports", false)).fold(
                3,
                MenuOption::new("Save to reports")
                    .disabled(save_off)
                    .on_press(|s: &mut App, _| save(s)),
            ),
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
