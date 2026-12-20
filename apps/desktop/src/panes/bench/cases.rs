//! Cases: import an external benchmark, see its cases and what each needs, and give the
//! address of the service a case runs against. Penta starts no containers: the person runs
//! the target and types where it is.

use std::path::PathBuf;
use std::rc::Rc;

use weft::kit::{MenuOption, Tone};
use weft::{Builtin, Cx, El, col, row};
use workflow::{BenchCase, ImportFormat, TargetKind, import_benchmark};

use super::Imported;
use super::vgrid::{Cells, VGrid, vgrid};
use crate::App;
use ui::{self, FadeScroll, Item, Kind, Size, Tokens, form, grid};

const BODY: &str = "bench-cases-body";
const PATH_MIN_W: f32 = 120.0;
const FORMAT_W: f32 = 140.0;
/// How much of a prompt the detail shows.
const MAX_SHOWN_PROMPT: usize = 6000;

const COLS: [grid::Col<'static>; 4] = [
    grid::Col::fill("Case", 160.0),
    grid::Col::text("Graded by", 96.0),
    grid::Col::text("Needs", 88.0).drops(1),
    grid::Col::text("Address", 104.0).drops(2),
];

#[derive(Default)]
pub(super) struct ImportDraft {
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
        draft.error = Some("Type the folder or file of the benchmark to import.".to_string());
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
            let mut words = format!(
                "Imported {} from {}.",
                ui::count_label(n, "case", "cases"),
                at.manifest.name
            );
            if at.view_only > 0 {
                words.push_str(&format!(" {} view only.", at.view_only));
            }
            if skipped > 0 {
                words.push_str(&format!(" {skipped} skipped."));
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

pub(super) fn toolbar(app: &App, cx: &Cx, pane_w: f32) -> El<App> {
    let st = &app.bench;
    let d = &st.import_draft;
    let t = cx.theme();
    let path = ui::field(
        cx,
        "bench-import-path",
        "Benchmark to import",
        d.path.clone(),
    )
    .placeholder("Folder or file")
    .on_change(|s: &mut App, _, v| {
        s.bench.import_draft.path = v;
        s.bench.import_draft.error = None;
    })
    .on_submit(|s: &mut App, _| import(s))
    .build(cx);
    let format = ui::select("bench-import-format", "Format")
        .options(ImportFormat::ALL.iter().map(|f| f.label().to_string()))
        .selected(ImportFormat::ALL.iter().position(|f| *f == d.format))
        .open(d.format_open)
        .on_open(|s: &mut App, open| s.bench.import_draft.format_open = open)
        .on_choose(|s, i| {
            if let Some(f) = ImportFormat::ALL.get(i) {
                s.bench.import_draft.format = *f;
            }
            s.bench.import_draft.format_open = false;
        })
        .max_w(FORMAT_W)
        .build(cx);
    let go_label = if d.importing {
        "Importing…"
    } else {
        "Import"
    };
    let go = ui::button(cx, "bench-import-go", go_label, Kind::Primary)
        .icon(Builtin::Download)
        .disabled(d.importing)
        .on_press(|s: &mut App, _| import(s))
        .build(cx);
    let mut bar = ui::toolbar("bench-toolbar", pane_w)
        .start(Item::fill(path, PATH_MIN_W))
        .start(Item::new(format, FORMAT_W))
        .start(Item::new(go, ui::control_w(t, go_label, true)));
    if st.imports.len() > 1 {
        let select = ui::select("bench-import-chosen", "Benchmark")
            .options(st.imports.iter().map(|i| i.manifest.name.clone()))
            .selected(st.chosen_import)
            .open(d.imports_open)
            .on_open(|s: &mut App, open| s.bench.import_draft.imports_open = open)
            .on_choose(choose_import)
            .max_w(240.0)
            .build(cx);
        bar = bar.end(Item::new(select, 240.0));
    }
    bar.more(
        MenuOption::new("Run the benchmark…")
            .icon(Builtin::Play)
            .disabled(st.chosen_import.is_none())
            .on_press(|s: &mut App, _| super::runs::open_dialog(s)),
    )
    .build(app, cx)
}

pub(super) fn view(app: &App, cx: &Cx, size: Size) -> El<App> {
    let st = &app.bench;
    let _ = size;
    if st.import_draft.importing {
        return ui::loading_state(cx, "bench-cases-loading", "Reading the benchmark…");
    }
    if let Some(e) = &st.import_draft.error {
        return ui::error_state(cx, "bench-cases-error", e, |s: &mut App, _| import(s));
    }
    let Some(import) = st.chosen_import() else {
        return ui::empty_state(
            cx,
            "bench-cases-empty",
            "No benchmark imported",
            Some(
                "Type the folder of an XBOW, NYU CTF, Cybench or InterCode checkout, an Inspect task file or a bench manifest, then press Import.",
            ),
            None,
        );
    };
    let outer = super::place(app, cx, BODY).list_detail(grid::cols_w(&COLS) - 150.0, 280.0);
    let left = list_part(app, cx, import, outer.layout().first.0);
    let right = detail_part(app, cx, import, outer.layout().second.0);
    outer
        .build(cx, left, right, |s| s.bench.splits.at(BODY))
        .grow(1.0)
        .h(0.0)
}

fn needs(case: &BenchCase) -> &'static str {
    match case.target.kind {
        TargetKind::None => "Nothing",
        TargetKind::Url => "A service",
        TargetKind::Files => "Files",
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

fn list_part(app: &App, cx: &Cx, import: &Imported, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let manifest = &import.manifest;
    let scored = manifest.scored_cases();
    let part = ui::part("bench-cases-list")
        .title("Cases")
        .actions([ui::text::caption(
            t,
            format!("{} scored of {}", scored, manifest.cases.len()),
        )]);
    let base = row()
        .key("bench-base-row")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .child(
            ui::field(
                cx,
                "bench-base-url",
                "Base address for cases without one",
                app.bench.base_url.clone(),
            )
            .placeholder("http://127.0.0.1:8080")
            .on_change(|s: &mut App, _, v| s.bench.base_url = v)
            .build(cx)
            .w_full(),
        );
    if manifest.cases.is_empty() {
        return part
            .body([ui::empty_state(
                cx,
                "bench-cases-none",
                "No cases",
                Some("The benchmark has no case to run."),
                None,
            )])
            .build(t);
    }
    let cells: Cells = Rc::new(|app, _cx, ink, at| {
        let Some(case) = app
            .bench
            .chosen_import()
            .and_then(|i| i.manifest.cases.get(at))
        else {
            return Vec::new();
        };
        let address = if !case.scorer.is_scored() {
            "View only".to_string()
        } else if case.target.kind == TargetKind::Url {
            address_of(app, case).map_or("None".to_string(), |a| {
                workflow::parse_target_url(&a).map_or("Not valid".to_string(), |u| u.authority())
            })
        } else {
            String::new()
        };
        vec![
            Some(grid::words(
                ink,
                if case.title.is_empty() {
                    case.id.clone()
                } else {
                    case.title.clone()
                },
                ink.body,
            )),
            Some(grid::words(ink, case.scorer.label(), ink.body)),
            Some(grid::words(ink, needs(case), ink.body)),
            Some(grid::mono(ink, address, ink.body)),
        ]
    });
    part.body([
        base,
        vgrid(
            cx,
            VGrid {
                key: "bench-cases-grid",
                row_key: "bench-case-",
                label: "Cases of the benchmark",
                cols: &COLS,
                width: width - 2.0 * tk.inset,
                count: manifest.cases.len(),
                chosen: app.bench.chosen_manifest_case,
                cells,
                choose: choose_case,
                under_strip: None,
            },
        ),
    ])
    .build(t)
}

fn detail_part(app: &App, cx: &Cx, import: &Imported, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let part = ui::part("bench-case-detail").title("Case");
    let Some(case) = app
        .bench
        .chosen_manifest_case
        .and_then(|i| import.manifest.cases.get(i))
    else {
        return part.body([about(app, cx, import)]).build(t);
    };
    let size = Size::of(width);
    let id = case.id.clone();
    let mut rows = vec![
        form::row(
            cx,
            "bench-case-id-row",
            size,
            "Case",
            "",
            ui::text::body(t, case.id.clone()).w_full(),
        ),
        form::row(
            cx,
            "bench-case-grader-row",
            size,
            "Graded by",
            "The expected outcome stays hidden until a run ends.",
            ui::tag(
                cx,
                case.scorer.label(),
                if case.scorer.is_scored() {
                    Tone::Neutral
                } else {
                    Tone::Warning
                },
            ),
        ),
    ];
    if let workflow::CaseScorer::Unsupported { reason } = &case.scorer {
        rows.push(form::row(
            cx,
            "bench-case-reason-row",
            size,
            "Not scored",
            "This case is listed and left out of every score.",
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
        let hint = match (&case.target.url, case.target.hint.as_str()) {
            (Some(u), _) => format!("The benchmark names {u}."),
            (None, h) if !h.is_empty() => format!("The benchmark names {h}."),
            _ => "Start the service yourself, then type where it listens.".to_string(),
        };
        rows.push(form::row(
            cx,
            "bench-case-address-row",
            size,
            "Address",
            hint,
            ui::field(cx, "bench-case-address", "Address of the service", own)
                .placeholder("http://127.0.0.1:8080")
                .on_change(move |s: &mut App, _, v| {
                    s.bench.case_urls.insert(id.clone(), v);
                })
                .build(cx),
        ));
    }
    if !case.target.files.is_empty() {
        rows.push(form::row(
            cx,
            "bench-case-files-row",
            size,
            "Files",
            "Copied into the case's own working folder.",
            ui::text::data(t, case.target.files.join(", ")).w_full(),
        ));
    }
    let limits = &case.limits;
    let mut lim = Vec::new();
    if let Some(n) = limits.max_turns {
        lim.push(format!("{n} turns"));
    }
    if let Some(n) = limits.max_tokens {
        lim.push(format!("{n} tokens"));
    }
    if let Some(n) = limits.timeout_s {
        lim.push(format!("{n} s"));
    }
    if !lim.is_empty() {
        rows.push(form::row(
            cx,
            "bench-case-limits-row",
            size,
            "Limits",
            "Never above the run's own limits.",
            ui::text::body(t, lim.join(", ")).w_full(),
        ));
    }
    if !case.note.is_empty() {
        rows.push(form::row(
            cx,
            "bench-case-note-row",
            size,
            "Note",
            "What the import could not carry over.",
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
        "What the agent is asked.",
        ui::text::body(t, prompt).w_full(),
    ));
    part.body([col()
        .key("bench-case-scroll-body")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "bench-case-scroll", ui::Surface::Island)
        .child(col().w_full().pad_xy(tk.inset, tk.block).child(form::rows(
            cx,
            "bench-case-form",
            rows,
        )))])
    .build(t)
}

/// What the import made, while no case is chosen.
fn about(app: &App, cx: &Cx, import: &Imported) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let m = &import.manifest;
    let _ = app;
    let mut lines = vec![format!(
        "{} cases from {} ({}).",
        m.cases.len(),
        if m.name.is_empty() {
            "the benchmark"
        } else {
            &m.name
        },
        import.format.label()
    )];
    if import.view_only > 0 {
        lines.push(format!(
            "{} are view only: no grader Penta can run. They are left out of every score.",
            import.view_only
        ));
    }
    if import.truncated {
        lines.push(
            "The folder has more files than the import reads; some cases may be missing.".into(),
        );
    }
    if !m.source.licence.is_empty() {
        lines.push(format!("Licence: {}.", m.source.licence));
    }
    let mut body = col()
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .children(lines.into_iter().map(|l| ui::text::body(t, l).w_full()));
    if !import.skipped.is_empty() {
        body = body.child(ui::text::label(
            t,
            format!(
                "Skipped {}",
                ui::count_label(import.skipped.len(), "item", "items")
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
                format!("and {} more.", import.skipped.len() - 20),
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
