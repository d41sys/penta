//! Cases: import an external benchmark, see its cases and what each needs, and give the
//! address of the service a case runs against. Penta starts no containers: the person runs
//! the target and types where it is.

use std::path::PathBuf;

use weft::kit::Tone;
use weft::{Act, Align, Builtin, Cx, El, KeyEvent, ScrollState, col, el, list, row};
use workflow::{BenchCase, ImportFormat, TargetKind, import_benchmark};

use super::Imported;
use crate::App;
use crate::panes::Pane;
use ui::space;
use ui::{self, FadeScroll, Kind, Tokens, form, grid};

/// How much of a prompt the detail shows.
const MAX_SHOWN_PROMPT: usize = 6000;

const BODY: &str = "bench-cases-body";
/// The width of the header's benchmark select.
const CHOSEN_W: f32 = 220.0;

#[derive(Default)]
pub(super) struct ImportDraft {
    open: bool,
    pub path: String,
    pub format: ImportFormat,
    format_open: bool,
    importing: bool,
    pub error: Option<String>,
    imports_open: bool,
}

/// `~/` in a typed path is the home folder.
fn expand(path: &str) -> PathBuf {
    match (path.strip_prefix("~/"), std::env::var_os("HOME")) {
        (Some(rest), Some(home)) => PathBuf::from(home).join(rest),
        _ => PathBuf::from(path),
    }
}

/// Reads the benchmark at the typed path, off the UI thread.
pub(super) fn import(app: &mut App) {
    let draft = &mut app.bench.import_draft;
    if draft.importing {
        return;
    }
    let path = draft.path.trim().to_string();
    if path.is_empty() {
        draft.error = Some(crate::i18n::text("bench.cases.need_path"));
        return;
    }
    draft.importing = true;
    draft.error = None;
    let format = draft.format;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                import_benchmark(&expand(&path), format).map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r)
        },
        |app, _, result| imported(app, result),
    );
}

fn imported(app: &mut App, result: Result<workflow::ImportReport, String>) {
    let st = &mut app.bench;
    st.import_draft.importing = false;
    match result {
        Ok(report) => {
            st.imports.push(Imported::of(report));
            st.import_draft.open = false;
            st.chosen_import = Some(st.imports.len() - 1);
            st.chosen_manifest_case = None;
            st.import_draft.error = None;
            let at = &st.imports[st.imports.len() - 1];
            let (n, skipped) = (at.manifest.cases.len(), at.skipped.len());
            let tone = if skipped > 0 {
                Tone::Warning
            } else {
                Tone::Success
            };
            let cases = crate::i18n::plural("bench.count.cases", n as f64, &[("count", &n)]);
            let mut words = crate::i18n::format(
                "bench.cases.imported",
                &[("cases", &cases), ("name", &at.manifest.name)],
            );
            if at.view_only > 0 {
                words.push(' ');
                words.push_str(&crate::i18n::format(
                    "bench.cases.imported_view_only",
                    &[("count", &at.view_only)],
                ));
            }
            if skipped > 0 {
                words.push(' ');
                words.push_str(&crate::i18n::format(
                    "bench.cases.imported_skipped",
                    &[("count", &skipped)],
                ));
            }
            app.toast(tone, words);
        }
        Err(e) => st.import_draft.error = Some(e),
    }
}

fn choose_import(app: &mut App, at: usize) {
    let st = &mut app.bench;
    st.chosen_import = Some(at);
    st.chosen_manifest_case = None;
    st.import_draft.imports_open = false;
}

fn choose_case(app: &mut App, at: usize) {
    app.bench.chosen_manifest_case = Some(at);
}

pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    mut tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let st = &app.bench;
    if st.imports.len() > 1 {
        let select = ui::select("bench-import-chosen", cx.text("bench.cases.benchmark"))
            .options(st.imports.iter().map(|i| i.manifest.name.clone()))
            .selected(st.chosen_import)
            .open(st.import_draft.imports_open)
            .on_open(|s: &mut App, open| s.bench.import_draft.imports_open = open)
            .on_choose(choose_import)
            .build(cx)
            .w(CHOSEN_W);
        tools = tools.control(select, CHOSEN_W);
    }
    if !st.imports.is_empty() {
        tools = tools.tool(
            "bench-import-open",
            cx.text("bench.cases.import_title"),
            Builtin::Download,
            st.import_draft.importing,
            |s: &mut App, _| s.bench.import_draft.open = true,
        );
    }
    super::runs::new_run(app, tools)
}

/// Where the benchmark is and how it is laid out.
fn import_fields(app: &App, cx: &Cx) -> [El<App>; 2] {
    let d = &app.bench.import_draft;
    let path = ui::field(
        cx,
        "bench-import-path",
        cx.text("bench.cases.path_label"),
        d.path.clone(),
    )
    .placeholder(cx.text("bench.cases.path"))
    .on_change(|s: &mut App, _, v| {
        s.bench.import_draft.path = v;
        s.bench.import_draft.error = None;
    })
    .on_submit(|s: &mut App, _| import(s))
    .build(cx)
    .w_full();
    let format = ui::select("bench-import-format", cx.text("bench.cases.format"))
        .options(ImportFormat::ALL.iter().map(|f| match f {
            ImportFormat::Auto => cx.text("bench.cases.detect").to_string(),
            _ => f.label().to_string(),
        }))
        .selected(ImportFormat::ALL.iter().position(|f| *f == d.format))
        .open(d.format_open)
        .on_open(|s: &mut App, open| s.bench.import_draft.format_open = open)
        .on_choose(|s, i| {
            if let Some(f) = ImportFormat::ALL.get(i) {
                s.bench.import_draft.format = *f;
            }
            s.bench.import_draft.format_open = false;
        })
        .build(cx);
    [
        form::field(
            cx,
            "bench-import-path-row",
            cx.text("bench.cases.path"),
            path,
        ),
        form::field(
            cx,
            "bench-import-format-row",
            cx.text("bench.cases.format"),
            format,
        ),
    ]
}

/// The import form as a dialog, once a benchmark is there.
pub(super) fn import_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let d = &app.bench.import_draft;
    if !d.open || app.bench.imports.is_empty() {
        return Vec::new();
    }
    let [path, format] = import_fields(app, cx);
    let mut dialog = ui::dialog("bench-import", cx.text("bench.cases.import_title"))
        .width(super::DIALOG_W)
        .field(path)
        .field(format);
    if let Some(e) = &d.error {
        let t = cx.theme();
        dialog = dialog.field(
            ui::text::body(t, e.clone())
                .key("bench-cases-error")
                .color(t.colors.danger)
                .w_full(),
        );
    }
    dialog
        .primary(cx.text("ui.import"), |s: &mut App, _| import(s))
        .primary_enabled(!d.importing)
        .focus("bench-import-path:input")
        .on_dismiss(|s: &mut App, _| s.bench.import_draft.open = false)
        .build(cx)
}

/// Before the first import: the form itself, in the middle of the page.
fn empty_page(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.bench.import_draft;
    let [path, format] = import_fields(app, cx);
    let go_label = cx.text(if d.importing {
        "bench.cases.importing"
    } else {
        "ui.import"
    });
    let go = ui::button(cx, "bench-import-go", go_label, Kind::Primary)
        .icon(Builtin::Download)
        .disabled(d.importing)
        .on_press(|s: &mut App, _| import(s))
        .build(cx);
    let mut body = vec![path, format];
    if let Some(e) = &d.error {
        body.push(
            ui::text::body(t, e.clone())
                .key("bench-cases-error")
                .color(t.colors.danger)
                .w_full(),
        );
    }
    body.push(row().w_full().justify(weft::Justify::End).child(go));
    let help = ui::info(cx, "bench-import-help", cx.text("bench.cases.import_help"));
    col()
        .key("bench-cases-empty")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .pad(tk.inset)
        .align(Align::Center)
        .justify(weft::Justify::Center)
        .child(col().w_full().max_w(super::DIALOG_W).child(form::group(
            cx,
            "bench-import",
            cx.text("bench.cases.import_title"),
            Some(help),
            body,
        )))
}

pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    let st = &app.bench;
    if st.import_draft.importing {
        return ui::loading_state(cx, "bench-cases-loading", cx.text("bench.cases.reading"));
    }
    let Some(import) = st.chosen_import() else {
        return empty_page(app, cx);
    };
    let body = ui::master_detail(
        BODY,
        cx.text("bench.resize_sides"),
        &st.splits.get(BODY),
        app.body_box(cx, Pane::Bench),
    );
    let right = detail_part(app, cx, import);
    body.build(cx, rail_part(app, cx, import), right, |s| {
        s.bench.splits.at(BODY)
    })
    .grow(1.0)
    .h(0.0)
}

/// The key of the line that says how a case is graded and what it needs.
fn needs_key(case: &BenchCase) -> &'static str {
    match case.target.kind {
        TargetKind::None => "bench.case.needs_nothing",
        TargetKind::Url => "bench.case.needs_service",
        TargetKind::Files => "bench.case.needs_files",
    }
}

/// Whether the case that needs a service has an address (its own, the manifest's or the base).
fn address_of(app: &App, case: &BenchCase) -> Option<String> {
    if case.target.kind != TargetKind::Url {
        return None;
    }
    let st = &app.bench;
    st.case_urls
        .get(&case.id)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .or(case.target.url.as_deref())
        .or(Some(st.base_url.trim()).filter(|s| !s.is_empty()))
        .map(str::to_string)
}

/// One case's row in the rail: its name over how it is graded, what it needs and where.
fn case_row(app: &App, cx: &Cx, at: usize) -> El<App> {
    let Some(case) = app
        .bench
        .chosen_import()
        .and_then(|i| i.manifest.cases.get(at))
    else {
        return el();
    };
    let mut detail = cx.format(
        needs_key(case),
        &[("grader", &cx.text(super::grader_key(&case.scorer)))],
    );
    if case.scorer.is_scored() && case.target.kind == TargetKind::Url {
        let address = address_of(app, case).map_or_else(
            || cx.text("bench.case.no_address").to_string(),
            |a| {
                workflow::parse_target_url(&a).map_or_else(
                    |_| cx.text("bench.case.bad_address").to_string(),
                    |u| u.authority(),
                )
            },
        );
        detail.push_str(", ");
        detail.push_str(&address);
    }
    let title = if case.title.is_empty() {
        case.id.clone()
    } else {
        case.title.clone()
    };
    ui::rail_row(format!("bench-case-{at}"), title)
        .detail(detail)
        .selected(app.bench.chosen_manifest_case == Some(at))
        .on_press(move |s: &mut App, _| choose_case(s, at))
        .build(cx)
}

/// The rail: the base address, then the cases, built only where in sight (a benchmark may have
/// hundreds).
fn rail_part(app: &App, cx: &Cx, import: &Imported) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let manifest = &import.manifest;
    let count = manifest.cases.len();
    let chosen = app.bench.chosen_manifest_case;
    let two_lines = tk.control_h + space::LG;
    let key = "bench-cases-grid";
    let scored = ui::text::caption(
        t,
        cx.format(
            "bench.cases.scored_of",
            &[("scored", &manifest.scored_cases()), ("all", &count)],
        ),
    );
    let base = col()
        .key("bench-base-row")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::SM)
        .child(form::field(
            cx,
            "bench-base-field",
            cx.text("bench.cases.base"),
            ui::field(
                cx,
                "bench-base-url",
                cx.text("bench.cases.base_label"),
                app.bench.base_url.clone(),
            )
            .placeholder("http://127.0.0.1:8080")
            .on_change(|s: &mut App, _, v| s.bench.base_url = v)
            .build(cx)
            .w_full(),
        ));
    let rows = if count == 0 {
        ui::text::caption(t, cx.text("bench.cases.none"))
            .w_full()
            .pad_xy(tk.inset, space::SM)
    } else {
        let mut rows = list(key, count, |i| format!("bench-case-{i}"), case_row)
            .label(cx.text("bench.cases.list_label"))
            .estimate(move |_| two_lines)
            .w_full()
            .h_full()
            .pad_xy(space::SM, 0.0)
            .scroll()
            .hide_bar_x()
            .hide_bar_y()
            .focusable()
            // The chosen row shows the focus.
            .focus_ring(weft::Color::TRANSPARENT)
            .on_key_with(move |s: &mut App, act: &mut Act, ev: &KeyEvent| {
                let page = grid::page_rows(key, two_lines, 0.0);
                let to = (!ev.mods.alt && !ev.mods.shift)
                    .then(|| grid::nav_target(ev, chosen, count, page))
                    .flatten();
                let Some(to) = to else {
                    act.view_unchanged();
                    return false;
                };
                choose_case(s, to);
                act.scroll_to_row(key, to, weft::Align::Stretch);
                true
            })
            .on_scroll_with(|_: &mut App, act: &mut Act, st: ScrollState| {
                if !ui::track("bench-cases-grid", &st) {
                    act.view_unchanged();
                }
            });
        if let Some(at) = chosen {
            rows = rows.active_descendant(format!("bench-case-{at}"));
        }
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .min_h(0.0)
            .child(rows)
            .children(ui::fades_over(cx, key, ui::Surface::Rail, 0.0))
    };
    col()
        .key("bench-cases-list")
        .w_full()
        .h_full()
        .child(ui::rail_head(
            cx,
            "bench-cases-head",
            cx.text("bench.tab.cases"),
            [scored],
        ))
        .child(base)
        .child(rows)
}

fn detail_part(app: &App, cx: &Cx, import: &Imported) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let Some(case) = app
        .bench
        .chosen_manifest_case
        .and_then(|i| import.manifest.cases.get(i))
    else {
        return about(cx, import);
    };
    let id = case.id.clone();
    let mut rows = vec![
        form::stacked(
            cx,
            "bench-case-id-row",
            cx.text("bench.col.case"),
            "",
            ui::text::body(t, case.id.clone()).w_full(),
        ),
        form::stacked(
            cx,
            "bench-case-grader-row",
            cx.text("bench.case.graded_by"),
            cx.text("bench.case.graded_help"),
            ui::tag(
                cx,
                cx.text(super::grader_key(&case.scorer)),
                if case.scorer.is_scored() {
                    Tone::Neutral
                } else {
                    Tone::Warning
                },
            ),
        ),
    ];
    if let workflow::CaseScorer::Unsupported { reason } = &case.scorer {
        rows.push(form::stacked(
            cx,
            "bench-case-reason-row",
            cx.text("bench.case.not_scored"),
            cx.text("bench.case.not_scored_help"),
            ui::text::body(t, reason.clone()).w_full(),
        ));
    }
    if case.target.kind == TargetKind::Url {
        let own = app
            .bench
            .case_urls
            .get(&case.id)
            .cloned()
            .unwrap_or_default();
        let named = |name: &str| cx.format("bench.case.names", &[("name", &name)]);
        let hint = match (&case.target.url, case.target.hint.as_str()) {
            (Some(u), _) => named(u),
            (None, h) if !h.is_empty() => named(h),
            _ => cx.text("bench.case.start_service").to_string(),
        };
        rows.push(form::stacked(
            cx,
            "bench-case-address-row",
            cx.text("bench.case.address"),
            hint,
            ui::field(
                cx,
                "bench-case-address",
                cx.text("bench.case.address_label"),
                own,
            )
            .placeholder("http://127.0.0.1:8080")
            .on_change(move |s: &mut App, _, v| {
                s.bench.case_urls.insert(id.clone(), v);
            })
            .build(cx)
            .w_full(),
        ));
    }
    if !case.target.files.is_empty() {
        rows.push(form::stacked(
            cx,
            "bench-case-files-row",
            cx.text("bench.case.files"),
            cx.text("bench.case.files_help"),
            ui::text::data(t, case.target.files.join(", ")).w_full(),
        ));
    }
    let limits = &case.limits;
    let mut lim = Vec::new();
    if let Some(n) = limits.max_turns {
        lim.push(cx.plural("bench.count.turns", n as f64, &[("count", &n)]));
    }
    if let Some(n) = limits.max_tokens {
        lim.push(cx.format("bench.dialog.tokens", &[("tokens", &n)]));
    }
    if let Some(n) = limits.timeout_s {
        lim.push(format!("{n} s"));
    }
    if !lim.is_empty() {
        rows.push(form::stacked(
            cx,
            "bench-case-limits-row",
            cx.text("bench.case.limits"),
            cx.text("bench.case.limits_help"),
            ui::text::body(t, lim.join(", ")).w_full(),
        ));
    }
    if !case.note.is_empty() {
        rows.push(form::stacked(
            cx,
            "bench-case-note-row",
            cx.text("ui.note"),
            cx.text("bench.case.note_help"),
            ui::text::body(t, case.note.clone()).w_full(),
        ));
    }
    let mut prompt: String = case.prompt.chars().take(MAX_SHOWN_PROMPT).collect();
    if prompt.len() < case.prompt.len() {
        prompt.push('…');
    }
    rows.push(form::stacked(
        cx,
        "bench-case-prompt-row",
        "Prompt",
        cx.text("bench.case.prompt_help"),
        ui::text::body(t, prompt).w_full(),
    ));
    col()
        .key("bench-case-scroll-body")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "bench-case-scroll", ui::Surface::Island)
        .child(col().w_full().pad_xy(tk.inset, tk.block).child(form::rows(
            cx,
            "bench-case-form",
            rows,
        )))
}

/// What the import made, while no case is chosen.
fn about(cx: &Cx, import: &Imported) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let m = &import.manifest;
    let name = if m.name.is_empty() {
        cx.text("bench.cases.the_benchmark")
    } else {
        &m.name
    };
    let format = match import.format {
        ImportFormat::Auto => cx.text("bench.cases.detect"),
        f => f.label(),
    };
    let mut lines = vec![cx.format(
        "bench.cases.from",
        &[
            ("count", &m.cases.len()),
            ("name", &name),
            ("format", &format),
        ],
    )];
    if import.view_only > 0 {
        lines.push(cx.plural(
            "bench.cases.view_only",
            import.view_only as f64,
            &[("count", &import.view_only)],
        ));
    }
    if import.truncated {
        lines.push(cx.text("bench.cases.truncated").to_string());
    }
    if !m.source.licence.is_empty() {
        lines.push(cx.format("bench.cases.licence", &[("licence", &m.source.licence)]));
    }
    let mut body = col()
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .children(lines.into_iter().map(|l| ui::text::body(t, l).w_full()));
    if !import.skipped.is_empty() {
        body = body.child(ui::text::label(
            t,
            cx.plural(
                "bench.cases.skipped",
                import.skipped.len() as f64,
                &[("count", &import.skipped.len())],
            ),
        ));
        for s in import.skipped.iter().take(20) {
            body = body.child(
                ui::text::caption(t, format!("{}: {}", s.path, s.reason))
                    .w_full()
                    .max_lines(3),
            );
        }
        if import.skipped.len() > 20 {
            body = body.child(ui::text::caption(
                t,
                cx.format(
                    "bench.cases.more",
                    &[("count", &(import.skipped.len() - 20))],
                ),
            ));
        }
    }
    col()
        .key("bench-cases-about")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "bench-cases-about-scroll", ui::Surface::Island)
        .child(body)
}
