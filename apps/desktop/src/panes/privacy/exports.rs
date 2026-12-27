//! Exports: the records of processing and the request log as CSV or JSON, and the evidence
//! packs (ROPA, DPIA, regulatory JSON, safe HTML) rendered from a pack's JSON. Everything is
//! built from masked values and redacted free text; a file is saved as a report of the
//! workspace through the policy-checked writer, and a name already saved asks before it is
//! replaced.

use std::cell::RefCell;
use std::rc::Rc;

use domain::{
    PrivacyEvidencePackInput, RegulatoryControlMapping, build_regulatory_control_mappings,
};
use weft::kit::{CodeEditor, MenuOption, Tone};
use weft::{Act, Builtin, Cx, El, col};
use workflow::{WorkflowSpec, find_builtin_workflow};

use super::evidence::{
    ExportPreviewFormat, control_status_key, control_status_tone, render_privacy_export,
    workflow_kind_key, workflow_risk_key, workflow_risk_tone,
};
use super::model::{inventory, log_csv, log_json, log_records, ropa_csv, ropa_json, ropa_records};
use super::samples::sample_evidence_pack_json;
use super::table::stamp;
use crate::App;
use crate::host::now_ms;
use crate::panes::Pane;
use ui::grid::{self as cells, Col, Ink, Table};
use ui::tool::{region, result_scroll, summary, tone_ink};
use ui::{self, Held, Kind};

const W18_WORKFLOW_ID: &str = "privacy-lineage-dsar-audit";

/// The most lines of a file the preview draws; the saved file has all of it.
const PREVIEW_LINES: usize = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Export {
    RecordsCsv,
    RecordsJson,
    RequestsCsv,
    RequestsJson,
    Pack(ExportPreviewFormat),
}

const ALL: [Export; 8] = [
    Export::RecordsCsv,
    Export::RecordsJson,
    Export::RequestsCsv,
    Export::RequestsJson,
    Export::Pack(ExportPreviewFormat::RopaMarkdown),
    Export::Pack(ExportPreviewFormat::DpiaMarkdown),
    Export::Pack(ExportPreviewFormat::RegulatoryJson),
    Export::Pack(ExportPreviewFormat::SafeHtml),
];

impl Export {
    fn label(self, cx: &Cx) -> String {
        let key = match self {
            Export::RecordsCsv => "privacy.exports.records_csv",
            Export::RecordsJson => "privacy.exports.records_json",
            Export::RequestsCsv => "privacy.exports.requests_csv",
            Export::RequestsJson => "privacy.exports.requests_json",
            Export::Pack(f) => {
                return cx.format("privacy.exports.pack", &[("format", &cx.text(f.key()))]);
            }
        };
        cx.text(key).to_string()
    }

    fn file_name(self) -> &'static str {
        match self {
            Export::RecordsCsv => "privacy-records.csv",
            Export::RecordsJson => "privacy-records.json",
            Export::RequestsCsv => "privacy-requests.csv",
            Export::RequestsJson => "privacy-requests.json",
            Export::Pack(ExportPreviewFormat::RopaMarkdown) => "privacy-ropa.md",
            Export::Pack(ExportPreviewFormat::DpiaMarkdown) => "privacy-dpia.md",
            Export::Pack(ExportPreviewFormat::RegulatoryJson) => "privacy-evidence-pack.json",
            Export::Pack(ExportPreviewFormat::SafeHtml) => "privacy-evidence-pack.html",
        }
    }
}

/// A fact's value: a figure or a name, or the key of a word.
enum Value {
    Text(String),
    Word(&'static str),
}

/// Why a pack does not render.
pub(super) enum BuildError {
    NotAPack(String),
    Render(String),
}

/// A file made from what the pane holds, with what to say about it.
pub(super) struct Built {
    pub(super) content: String,
    /// What the file holds, for the summary line: each fact's name is a key.
    facts: Vec<(&'static str, Value, Tone)>,
    /// Why there is no file.
    pub(super) error: Option<BuildError>,
    /// Nothing to put in a file yet.
    pub(super) empty: bool,
    controls: Vec<RegulatoryControlMapping>,
    workflow: Option<WorkflowSpec>,
}

impl Built {
    fn error(error: BuildError) -> Built {
        Built {
            content: String::new(),
            facts: Vec::new(),
            error: Some(error),
            empty: false,
            controls: Vec::new(),
            workflow: None,
        }
    }

    fn empty() -> Built {
        Built {
            content: String::new(),
            facts: Vec::new(),
            error: None,
            empty: true,
            controls: Vec::new(),
            workflow: None,
        }
    }
}

pub(super) struct State {
    which: usize,
    which_open: bool,
    file_name: String,
    /// The evidence pack's JSON, as pasted.
    pack: String,
    /// The name a save is waiting on a decision to replace.
    overwrite: Option<String>,
    built: RefCell<Option<(u64, Rc<Held<Built>>)>>,
    split: ui::SplitState,
}

impl Default for State {
    fn default() -> State {
        State {
            which: 0,
            which_open: false,
            file_name: ALL[0].file_name().to_string(),
            pack: String::new(),
            overwrite: None,
            built: RefCell::new(None),
            split: ui::SplitState::default(),
        }
    }
}

impl State {
    /// The evidence pack's JSON as it is in the editor.
    pub(super) fn pack_text(&self) -> &str {
        &self.pack
    }

    pub(super) fn set_pack(&mut self, json: String) {
        self.pack = json;
    }
}

fn build(app: &App, export: Export) -> Built {
    let st = &app.privacy;
    match export {
        Export::RecordsCsv | Export::RecordsJson => {
            let rows = inventory(
                st.traffic
                    .results
                    .groups
                    .iter()
                    .filter(|g| st.saved.enabled(g.category) && !st.saved.ignored(g)),
            );
            if rows.is_empty() {
                return Built::empty();
            }
            let records = ropa_records(&rows, &st.saved.notes);
            let content = if export == Export::RecordsCsv {
                ropa_csv(&records)
            } else {
                ropa_json(&records, now_ms())
            };
            let annotated = records.iter().filter(|r| !r.purpose.is_empty()).count();
            Built {
                content,
                facts: vec![
                    (
                        "privacy.records",
                        Value::Text(records.len().to_string()),
                        Tone::Neutral,
                    ),
                    (
                        "privacy.exports.with_purpose",
                        Value::Text(annotated.to_string()),
                        Tone::Neutral,
                    ),
                    (
                        "privacy.exports.values",
                        Value::Word("privacy.exports.masked"),
                        Tone::Success,
                    ),
                ],
                error: None,
                empty: false,
                controls: Vec::new(),
                workflow: None,
            }
        }
        Export::RequestsCsv | Export::RequestsJson => {
            if st.saved.requests.is_empty() {
                return Built::empty();
            }
            let records = log_records(&st.saved.requests);
            let content = if export == Export::RequestsCsv {
                log_csv(&records)
            } else {
                log_json(&records, now_ms())
            };
            Built {
                content,
                facts: vec![
                    (
                        "privacy.tab.requests",
                        Value::Text(records.len().to_string()),
                        Tone::Neutral,
                    ),
                    (
                        "privacy.exports.free_text",
                        Value::Word("privacy.exports.redacted"),
                        Tone::Success,
                    ),
                ],
                error: None,
                empty: false,
                controls: Vec::new(),
                workflow: None,
            }
        }
        Export::Pack(format) => {
            if st.exports.pack.trim().is_empty() {
                return Built::empty();
            }
            let parsed = match serde_json::from_str::<PrivacyEvidencePackInput>(&st.exports.pack) {
                Ok(p) => p,
                Err(e) => return Built::error(BuildError::NotAPack(e.to_string())),
            };
            let controls = build_regulatory_control_mappings(&parsed);
            match render_privacy_export(&parsed, format) {
                Ok(a) => Built {
                    facts: vec![
                        (
                            "privacy.exports.redactions",
                            Value::Text(a.redaction_count.to_string()),
                            Tone::Neutral,
                        ),
                        (
                            "privacy.exports.schema",
                            Value::Text(a.schema_version.clone()),
                            Tone::Neutral,
                        ),
                        (
                            "privacy.exports.blake3",
                            Value::Text(a.content_blake3.clone()),
                            Tone::Neutral,
                        ),
                        (
                            "privacy.exports.frameworks",
                            Value::Text(
                                a.frameworks_covered
                                    .iter()
                                    .map(|f| f.display_name())
                                    .collect::<Vec<_>>()
                                    .join(", "),
                            ),
                            Tone::Neutral,
                        ),
                    ],
                    content: a.content,
                    error: None,
                    empty: false,
                    controls,
                    workflow: find_builtin_workflow(W18_WORKFLOW_ID),
                },
                Err(e) => Built::error(BuildError::Render(e)),
            }
        }
    }
}

/// The file the chosen export makes, made again only when what it is made from changes.
pub(super) fn built(app: &App) -> Rc<Held<Built>> {
    let st = &app.privacy;
    let export = ALL[st.exports.which.min(ALL.len() - 1)];
    let at = stamp((
        st.exports.which,
        st.saved_rev,
        st.traffic.results.rev,
        &st.exports.pack,
    ));
    if let Some((held, b)) = &*st.exports.built.borrow()
        && *held == at
    {
        return Rc::clone(b);
    }
    let b = Held::new(build(app, export));
    *st.exports.built.borrow_mut() = Some((at, Rc::clone(&b)));
    b
}

// ---- Saving -------------------------------------------------------------------------------

fn choose(app: &mut App, i: usize) {
    let st = &mut app.privacy.exports;
    st.which = i.min(ALL.len() - 1);
    st.which_open = false;
    st.file_name = ALL[st.which].file_name().to_string();
}

/// Saves the chosen export under the typed name, asking first when the name is taken.
fn save(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let name = app.privacy.exports.file_name.trim().to_string();
    if built(app).content.is_empty() {
        return;
    }
    app.spawn(
        host.findings_report_exists(name.clone()),
        move |app, _, result| match result {
            Ok(true) => app.privacy.exports.overwrite = Some(name),
            Ok(false) => write(app, name),
            Err(e) => app.toast(
                Tone::Danger,
                app.format("privacy.exports.save_failed", &[("e", &e)]),
            ),
        },
    );
}

fn write(app: &mut App, name: String) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let content = built(app).content.clone();
    app.spawn(
        host.findings_save_report(name, content),
        |app, _, result| match result {
            Ok(path) => app.toast(
                Tone::Success,
                app.format("privacy.exports.saved_to", &[("path", &path)]),
            ),
            Err(e) => app.toast(
                Tone::Danger,
                app.format("privacy.exports.save_failed", &[("e", &e)]),
            ),
        },
    );
}

/// The question a save of a name already saved asks.
pub(super) fn overwrite_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let Some(name) = app.privacy.exports.overwrite.clone() else {
        return Vec::new();
    };
    ui::dialog(
        "privacy-overwrite-dialog",
        cx.text("privacy.exports.replace_title"),
    )
    .field(ui::text::body(
        cx.theme(),
        cx.format("privacy.exports.replace_body", &[("name", &name)]),
    ))
    .danger(true)
    .primary(cx.text("privacy.exports.replace"), |app: &mut App, _| {
        if let Some(name) = app.privacy.exports.overwrite.take() {
            write(app, name);
        }
    })
    .on_dismiss(|app: &mut App, _| app.privacy.exports.overwrite = None)
    .build(cx)
}

// ---- The tab ------------------------------------------------------------------------------

fn controls_table(cx: &Cx, width: f32, controls: &[RegulatoryControlMapping]) -> El<App> {
    let t = cx.theme();
    let ink = Ink::under_strip(t, ui::Surface::Island);
    let lines = controls
        .iter()
        .enumerate()
        .map(|(i, c)| {
            cells::Line::new(
                format!("privacy-ctrl-{i}"),
                vec![
                    cells::mono(&ink, c.citation.as_str(), ink.body),
                    cells::words(&ink, c.control_title.as_str(), ink.body),
                    cells::words(&ink, c.evidence_summary.as_str(), ink.body),
                    cells::words(
                        &ink,
                        control_status_key(&c.status).map_or(c.status.as_str(), |k| cx.text(k)),
                        tone_ink(t, control_status_tone(&c.status)),
                    ),
                ],
            )
        })
        .collect();
    let cols = [
        Col::text(cx.text("privacy.exports.citation"), 140.0),
        Col::fill(cx.text("privacy.exports.control"), 160.0),
        Col::fill(cx.text("privacy.exports.evidence"), 160.0).drops(1),
        Col::text(cx.text("ui.status"), 120.0),
    ];
    col()
        .w_full()
        .shrink(0.0)
        .child(ui::section_header(
            cx,
            "privacy-export-controls-title",
            cx.text("privacy.exports.coverage"),
            [],
        ))
        .child(
            Table::new(&ink, &cols)
                .fit(width)
                .block("privacy-export-controls", lines),
        )
}

fn workflow_table(cx: &Cx, width: f32, wf: &WorkflowSpec) -> El<App> {
    let t = cx.theme();
    let ink = Ink::of(t);
    let lines = wf
        .nodes
        .iter()
        .enumerate()
        .map(|(i, n)| {
            cells::Line::new(
                format!("privacy-w18-node-{i}"),
                vec![
                    cells::mono(&ink, n.id.as_str(), ink.body),
                    cells::words(&ink, cx.text(workflow_kind_key(n.kind)), ink.body),
                    cells::words(
                        &ink,
                        cx.text(workflow_risk_key(n.risk)),
                        tone_ink(t, workflow_risk_tone(n.risk)),
                    ),
                    cells::words(&ink, n.title.as_str(), ink.body),
                    cells::mono(
                        &ink,
                        if n.next.is_empty() {
                            cx.text("privacy.exports.end").to_string()
                        } else {
                            n.next.join(", ")
                        },
                        ink.body,
                    ),
                ],
            )
        })
        .collect();
    let cols = [
        Col::text(cx.text("privacy.stage.other"), 140.0),
        Col::text(cx.text("ui.kind"), 132.0).drops(2),
        Col::text(cx.text("privacy.risk_word"), 80.0),
        Col::fill(cx.text("privacy.step_word"), 160.0),
        Col::text(cx.text("privacy.exports.next"), 140.0).drops(1),
    ];
    col()
        .w_full()
        .shrink(0.0)
        .child(ui::section_header(
            cx,
            "privacy-export-workflow-title",
            &wf.name,
            [],
        ))
        .child(summary(
            cx,
            "privacy-w18-facts",
            [
                (
                    cx.text("privacy.exports.workflow"),
                    wf.id.clone(),
                    Tone::Neutral,
                ),
                (
                    cx.text("privacy.exports.stages"),
                    wf.nodes.len().to_string(),
                    Tone::Neutral,
                ),
                (
                    cx.text("privacy.exports.standards"),
                    wf.standards.join(", "),
                    Tone::Neutral,
                ),
            ],
        ))
        .child(
            Table::new(&ink, &cols)
                .fit(width)
                .block("privacy-w18-dag", lines),
        )
}

fn preview_text(content: &str) -> (String, Option<usize>) {
    let total = content.lines().count();
    if total <= PREVIEW_LINES {
        return (content.to_string(), None);
    }
    (
        content
            .lines()
            .take(PREVIEW_LINES)
            .collect::<Vec<_>>()
            .join("\n"),
        Some(total),
    )
}

fn result(app: &App, cx: &Cx, width: f32, b: &Built, pack: bool) -> El<App> {
    let t = cx.theme();
    let mut scroll = result_scroll(cx, "privacy-export-scroll");
    if let Some(e) = &b.error {
        let words = match e {
            BuildError::NotAPack(e) => cx.format("privacy.exports.not_a_pack", &[("e", e)]),
            BuildError::Render(e) => e.clone(),
        };
        scroll = scroll.child(ui::tool::note(cx, "privacy-export-error", &words, None));
    } else if b.empty {
        let words = cx.text(if pack {
            "privacy.exports.empty_pack"
        } else {
            "privacy.exports.empty_files"
        });
        let action = if pack {
            Some(
                ui::button(
                    cx,
                    "privacy-pack-sample",
                    cx.text("privacy.load_demo"),
                    Kind::Ghost,
                )
                .on_press(|app: &mut App, _| {
                    app.privacy.exports.pack = sample_evidence_pack_json(false);
                })
                .build(cx),
            )
        } else {
            Some(
                ui::button(
                    cx,
                    "privacy-demo-load",
                    cx.text("privacy.load_demo"),
                    Kind::Ghost,
                )
                .on_press(|app: &mut App, _| super::load_demo(app))
                .build(cx),
            )
        };
        return region(
            "privacy-export-result",
            t,
            ui::part::title_strip(
                t,
                "privacy-export-strip",
                Some(cx.text("privacy.exports.preview")),
                None,
                None,
                [],
            ),
            [ui::empty_state(
                cx,
                "privacy-export-empty",
                cx.text("privacy.exports.nothing"),
                Some(words),
                action,
            )],
        );
    } else {
        scroll = scroll.child(summary(
            cx,
            "privacy-export-facts",
            b.facts.iter().map(|(label, value, tone)| {
                let value = match value {
                    Value::Text(text) => text.clone(),
                    Value::Word(key) => cx.text(key).to_string(),
                };
                (cx.text(label), value, *tone)
            }),
        ));
        let (text, total) = preview_text(&b.content);
        if let Some(total) = total {
            scroll = scroll.child(ui::tool::note(
                cx,
                "privacy-export-cut",
                &cx.format(
                    "privacy.exports.cut",
                    &[("shown", &PREVIEW_LINES), ("total", &total)],
                ),
                None,
            ));
        }
        scroll = scroll.child(ui::tool::preview(cx, "privacy-export-preview", &text));
        if !b.controls.is_empty() {
            scroll = scroll.child(controls_table(cx, width, &b.controls));
        }
        if let Some(wf) = &b.workflow {
            scroll = scroll.child(workflow_table(cx, width, wf));
        }
    }
    let actions = (b.error.is_none() && !b.empty).then(|| save_actions(app, cx, &b.content));
    region(
        "privacy-export-result",
        t,
        ui::part::title_strip(
            t,
            "privacy-export-strip",
            Some(cx.text("privacy.exports.preview")),
            None,
            None,
            actions.into_iter().flatten(),
        ),
        [scroll],
    )
}

/// The header's tools: which export, the samples in More, and Save as report.
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    mut tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let t = cx.theme();
    let st = &app.privacy.exports;
    let which = st.which.min(ALL.len() - 1);
    let b = built(app);
    let labels: Vec<String> = ALL.iter().map(|e| e.label(cx)).collect();
    let label_refs: Vec<&str> = labels.iter().map(String::as_str).collect();
    let select_w = ui::tool::select_w(t, &label_refs, 240.0);
    let format = ui::select("privacy-export-format", cx.text("ui.export"))
        .options(labels.iter().cloned())
        .selected(Some(which))
        .open(st.which_open)
        .on_open(|app: &mut App, open| app.privacy.exports.which_open = open)
        .on_choose(choose)
        .max_w(select_w)
        .chrome()
        .build(cx);
    tools = tools.control(format, select_w);
    if matches!(ALL[which], Export::Pack(_)) {
        tools = tools
            .more(
                MenuOption::new(cx.text("privacy.load_demo")).on_press(|app: &mut App, _| {
                    app.privacy.exports.pack = sample_evidence_pack_json(false);
                }),
            )
            .more(
                MenuOption::new(cx.text("privacy.exports.load_demo_secrets")).on_press(
                    |app: &mut App, _| app.privacy.exports.pack = sample_evidence_pack_json(true),
                ),
            );
    }
    if b.content.is_empty() || b.error.is_some() {
        return tools;
    }
    tools.primary(
        "privacy-export-save",
        cx.text("privacy.exports.save_report"),
        Some(Builtin::Save),
        false,
        |app: &mut App, _| save(app),
    )
}

/// The file's name and Copy, in the preview's strip.
fn save_actions(app: &App, cx: &Cx, content: &str) -> [El<App>; 2] {
    let name = ui::field(
        cx,
        "privacy-export-name",
        cx.text("privacy.exports.file_name"),
        app.privacy.exports.file_name.clone(),
    )
    .placeholder(cx.text("privacy.exports.file_name"))
    .on_change(|app: &mut App, _, v| app.privacy.exports.file_name = v)
    .on_submit(|app: &mut App, _| save(app))
    .build(cx)
    .w(240.0);
    let content = content.to_string();
    let copy = ui::icon_button(
        cx,
        "privacy-export-copy",
        cx.text("privacy.exports.copy"),
        Builtin::Copy,
    )
    .on_press(move |app: &mut App, act: &mut Act| {
        act.copy(content.clone());
        app.toast(Tone::Success, app.text("privacy.exports.copied"));
    })
    .build(cx);
    [name, copy]
}

pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let st = &app.privacy;
    let width = app.pane_width(cx, Pane::Privacy);
    let which = st.exports.which.min(ALL.len() - 1);
    let b = built(app);
    let pack = matches!(ALL[which], Export::Pack(_));
    let mut out = col().key("privacy-export-root").w_full().h_full();
    if st.demo {
        out = out.child(super::demo_line(cx));
    }
    let split = pack.then(|| {
        ui::split(
            "privacy-export-split",
            cx.text("privacy.exports.resize"),
            &st.exports.split,
            (width, app.body_box(cx, Pane::Privacy).1),
        )
        .list_detail(280.0, 440.0)
    });
    let rw = split.as_ref().map_or(width, |s| s.layout().second.0);
    let result = result(app, cx, rw, &b, pack);
    let body = if let Some(split) = split {
        let input = region(
            "privacy-export-input",
            t,
            ui::part::title_strip(
                t,
                "privacy-export-input-strip",
                Some(cx.text("privacy.exports.pack_json")),
                None,
                None,
                [],
            ),
            [ui::code_editor(
                cx,
                "privacy-export-input-code",
                CodeEditor::new(
                    "privacy-pack-editor",
                    cx.text("privacy.exports.pack_editor"),
                    st.exports.pack.as_str(),
                )
                .language("json")
                .on_change(|app: &mut App, _, v| app.privacy.exports.pack = v),
            )],
        );
        split
            .build(cx, input, result, |s| &mut s.privacy.exports.split)
            .w_full()
            .grow(1.0)
            .h(0.0)
    } else {
        result.w_full().grow(1.0).h(0.0)
    };
    out.child(body)
}
