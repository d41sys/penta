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
    ExportPreviewFormat, control_status_label, control_status_tone, render_privacy_export,
    workflow_kind_label, workflow_risk_label, workflow_risk_tone,
};
use super::model::{inventory, log_csv, log_json, log_records, ropa_csv, ropa_json, ropa_records};
use super::samples::sample_evidence_pack_json;
use super::table::stamp;
use crate::App;
use crate::host::now_ms;
use crate::panes::Pane;
use ui::grid::{self as cells, Col, Ink, Table};
use ui::tool::{region, result_scroll, summary, tone_ink};
use ui::{self, Held, Item, Kind};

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
    fn label(self) -> String {
        match self {
            Export::RecordsCsv => "Records of processing, CSV".to_string(),
            Export::RecordsJson => "Records of processing, JSON".to_string(),
            Export::RequestsCsv => "Request log, CSV".to_string(),
            Export::RequestsJson => "Request log, JSON".to_string(),
            Export::Pack(f) => format!("Evidence pack: {}", f.label()),
        }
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

/// A file made from what the pane holds, with what to say about it.
pub(super) struct Built {
    pub(super) content: String,
    /// What the file holds, for the summary line.
    facts: Vec<(&'static str, String, Tone)>,
    /// Why there is no file.
    pub(super) error: Option<String>,
    /// Nothing to put in a file yet.
    pub(super) empty: bool,
    controls: Vec<RegulatoryControlMapping>,
    workflow: Option<WorkflowSpec>,
}

impl Built {
    fn error(message: String) -> Built {
        Built {
            content: String::new(),
            facts: Vec::new(),
            error: Some(message),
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
                    ("Records", records.len().to_string(), Tone::Neutral),
                    ("With a purpose", annotated.to_string(), Tone::Neutral),
                    ("Values", "masked".to_string(), Tone::Success),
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
                    ("Requests", records.len().to_string(), Tone::Neutral),
                    ("Free text", "redacted".to_string(), Tone::Success),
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
                Err(e) => return Built::error(format!("This is not an evidence pack: {e}")),
            };
            let controls = build_regulatory_control_mappings(&parsed);
            match render_privacy_export(&parsed, format) {
                Ok(a) => Built {
                    facts: vec![
                        ("Redactions", a.redaction_count.to_string(), Tone::Neutral),
                        ("Schema", a.schema_version.clone(), Tone::Neutral),
                        ("BLAKE3", a.content_blake3.clone(), Tone::Neutral),
                        (
                            "Frameworks",
                            a.frameworks_covered
                                .iter()
                                .map(|f| f.display_name())
                                .collect::<Vec<_>>()
                                .join(", "),
                            Tone::Neutral,
                        ),
                    ],
                    content: a.content,
                    error: None,
                    empty: false,
                    controls,
                    workflow: find_builtin_workflow(W18_WORKFLOW_ID),
                },
                Err(e) => Built::error(e),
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
            Err(e) => app.toast(Tone::Danger, format!("Save failed: {e}")),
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
            Ok(path) => app.toast(Tone::Success, format!("Saved to {path}")),
            Err(e) => app.toast(Tone::Danger, format!("Save failed: {e}")),
        },
    );
}

/// The question a save of a name already saved asks.
pub(super) fn overwrite_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let Some(name) = app.privacy.exports.overwrite.clone() else {
        return Vec::new();
    };
    ui::dialog("privacy-overwrite-dialog", "Replace this report?")
        .field(ui::text::body(
            cx.theme(),
            format!(
                "A report named {name} is already saved in this workspace. Saving replaces it."
            ),
        ))
        .danger(true)
        .primary("Replace", |app: &mut App, _| {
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
                        control_status_label(&c.status),
                        tone_ink(t, control_status_tone(&c.status)),
                    ),
                ],
            )
        })
        .collect();
    let cols = [
        Col::text("Citation", 140.0),
        Col::fill("Control", 160.0),
        Col::fill("Evidence", 160.0).drops(1),
        Col::text("Status", 120.0),
    ];
    col()
        .w_full()
        .shrink(0.0)
        .child(ui::section_header(
            cx,
            "privacy-export-controls-title",
            "Control coverage",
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
                    cells::words(&ink, workflow_kind_label(n.kind), ink.body),
                    cells::words(
                        &ink,
                        workflow_risk_label(n.risk),
                        tone_ink(t, workflow_risk_tone(n.risk)),
                    ),
                    cells::words(&ink, n.title.as_str(), ink.body),
                    cells::mono(
                        &ink,
                        if n.next.is_empty() {
                            "End".to_string()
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
        Col::text("Stage", 140.0),
        Col::text("Kind", 132.0).drops(2),
        Col::text("Risk", 80.0),
        Col::fill("Step", 160.0),
        Col::text("Next", 140.0).drops(1),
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
                ("Workflow", wf.id.clone(), Tone::Neutral),
                ("Stages", wf.nodes.len().to_string(), Tone::Neutral),
                ("Standards", wf.standards.join(", "), Tone::Neutral),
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

fn result(cx: &Cx, width: f32, b: &Built, pack: bool) -> El<App> {
    let t = cx.theme();
    let mut scroll = result_scroll(cx, "privacy-export-scroll");
    if let Some(e) = &b.error {
        scroll = scroll.child(ui::tool::note(cx, "privacy-export-error", e, None));
    } else if b.empty {
        let words = if pack {
            "Paste an evidence pack as JSON on the left, or insert a sample, to render it here with its secrets redacted."
        } else {
            "Nothing to export yet. Scan traffic, or add requests, and the file is built from them."
        };
        let action = if pack {
            Some(
                ui::button(cx, "privacy-pack-sample", "Insert sample pack", Kind::Ghost)
                    .on_press(|app: &mut App, _| {
                        app.privacy.exports.pack = sample_evidence_pack_json(false);
                    })
                    .build(cx),
            )
        } else {
            Some(
                ui::button(cx, "privacy-demo-load", "Load demo data", Kind::Ghost)
                    .on_press(|app: &mut App, _| super::load_demo(app))
                    .build(cx),
            )
        };
        return region(
            "privacy-export-result",
            t,
            ui::part::title_strip(t, "privacy-export-strip", Some("Preview"), None, None, []),
            [ui::empty_state(
                cx,
                "privacy-export-empty",
                "Nothing to preview",
                Some(words),
                action,
            )],
        );
    } else {
        scroll = scroll.child(summary(
            cx,
            "privacy-export-facts",
            b.facts.iter().map(|(l, v, tone)| (*l, v.clone(), *tone)),
        ));
        let (text, total) = preview_text(&b.content);
        if let Some(total) = total {
            scroll = scroll.child(ui::tool::note(
                cx,
                "privacy-export-cut",
                &format!("The preview shows the first {PREVIEW_LINES} of {total} lines. The saved file has all of them."),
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
    region(
        "privacy-export-result",
        t,
        ui::part::title_strip(t, "privacy-export-strip", Some("Preview"), None, None, []),
        [scroll],
    )
}

pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let st = &app.privacy;
    let width = app.pane_width(cx, Pane::Privacy);
    let which = st.exports.which.min(ALL.len() - 1);
    let export = ALL[which];
    let b = built(app);
    let pack = matches!(export, Export::Pack(_));

    let labels: Vec<String> = ALL.iter().map(|e| e.label()).collect();
    let label_refs: Vec<&str> = labels.iter().map(String::as_str).collect();
    let select_w = ui::tool::select_w(t, &label_refs, 300.0);
    let format = ui::select("privacy-export-format", "Export")
        .options(labels.iter().cloned())
        .selected(Some(which))
        .open(st.exports.which_open)
        .on_open(|app: &mut App, open| app.privacy.exports.which_open = open)
        .on_choose(choose)
        .max_w(select_w)
        .build(cx);
    let name = ui::field(
        cx,
        "privacy-export-name",
        "File name",
        st.exports.file_name.clone(),
    )
    .placeholder("File name")
    .on_change(|app: &mut App, _, v| app.privacy.exports.file_name = v)
    .on_submit(|app: &mut App, _| save(app))
    .build(cx);
    let can_save = !b.content.is_empty() && b.error.is_none();
    let save_button = ui::button(cx, "privacy-export-save", "Save as report", Kind::Primary)
        .icon(Builtin::Save)
        .disabled(!can_save)
        .on_press(|app: &mut App, _| save(app))
        .build(cx);
    let copied = b.content.clone();
    let copy = {
        let content = b.content.clone();
        ui::icon_button(cx, "privacy-export-copy", "Copy export", Builtin::Copy)
            .disabled(!can_save)
            .on_press(move |app: &mut App, act: &mut Act| {
                act.copy(content.clone());
                app.toast(Tone::Success, "Copied the masked export.");
            })
            .build(cx)
    };
    let mut bar = ui::toolbar("privacy-export-bar", width)
        .start(Item::new(format, select_w))
        .start(Item::fill(name, 140.0))
        .end(
            Item::new(copy, ui::Tokens::of(t).control_h).fold(
                1,
                MenuOption::new("Copy export")
                    .icon(Builtin::Copy)
                    .disabled(!can_save)
                    .on_press(move |app: &mut App, act: &mut Act| {
                        act.copy(copied.clone());
                        app.toast(Tone::Success, "Copied the masked export.");
                    }),
            ),
        )
        .end(
            Item::new(save_button, ui::control_w(t, "Save as report", true)).fold(
                2,
                MenuOption::new("Save as report")
                    .icon(Builtin::Save)
                    .disabled(!can_save)
                    .on_press(|app: &mut App, _| save(app)),
            ),
        );
    if pack {
        bar = bar
            .more(
                MenuOption::new("Insert sample pack").on_press(|app: &mut App, _| {
                    app.privacy.exports.pack = sample_evidence_pack_json(false);
                }),
            )
            .more(
                MenuOption::new("Insert sample pack with secrets to redact").on_press(
                    |app: &mut App, _| app.privacy.exports.pack = sample_evidence_pack_json(true),
                ),
            );
    }
    let mut out = col()
        .key("privacy-export-root")
        .w_full()
        .h_full()
        .child(bar.build(app, cx));
    if st.demo {
        out = out.child(super::demo_banner(cx));
    }
    let split = pack.then(|| {
        ui::split(
            "privacy-export-split",
            "Resize the pack and the preview",
            &st.exports.split,
            (width, app.below_toolbar(cx, Pane::Privacy)),
        )
        .list_detail(280.0, 440.0)
    });
    let rw = split.as_ref().map_or(width, |s| s.layout().second.0);
    let result = result(cx, rw, &b, pack);
    let body = if let Some(split) = split {
        let input = region(
            "privacy-export-input",
            t,
            ui::part::title_strip(
                t,
                "privacy-export-input-strip",
                Some("Evidence pack JSON"),
                None,
                None,
                [],
            ),
            [ui::code_editor(
                cx,
                "privacy-export-input-code",
                CodeEditor::new(
                    "privacy-pack-editor",
                    "Privacy evidence pack JSON",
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
