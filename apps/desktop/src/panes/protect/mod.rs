//! Protect, Posture Review, Blue Incidents & Static RE pane:
//! - 3-stage Secret & PII scanner + mandatory export redaction gate (`protect::SecretScanner`)
//! - SQLite-persisted Honeytokens / Canaries (`protect::HoneytokenRegistry` + `WorkspaceStore`)
//! - Living Remediation Library (`domain::lookup_living_remediation`)
//! - Structured Posture Review checklist & snapshot evaluator
//! - Blue Incidents triage queue (create, filter, update, IOCs, containment notes, timeline, JSON import)
//! - Pure-Rust Static RE binary triage + YARA-X rule generator + SQLite report persistence

mod honeytokens;
mod incidents;
mod posture;
mod remediation;
mod secrets;
mod static_re;
mod vault;

use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;
use std::sync::{Arc, Mutex};

use domain::static_re::{
    BinaryFormat, EvidenceKind, HIGH_ENTROPY_THRESHOLD, MAX_FILE_BYTES, StaticTriageReport,
    TriageAnomaly, YaraCartItem, generate_yara_x_rule, triage_binary,
};
use domain::{
    EventKind, HoneytokenRow, LivingRemediation, StoredBinaryTriageRecord, WorkspaceEvent,
    lookup_living_remediation,
};
use protect::{HoneytokenKind, HoneytokenRegistry, ScanSurface, SecretScanHit, SecretScanner};
use serde::{Deserialize, Serialize};
use weft::kit::{ButtonVariant, MenuOption, Tone};
use weft::{Act, Align, Builtin, Cursor, Cx, El, FileChoice, OpenOptions, TextAlign, col, el, row};

use self::honeytokens::*;
use self::incidents::*;
use self::posture::*;
use self::remediation::*;
use self::secrets::*;
use self::static_re::*;
use crate::App;
use crate::host::now_ms;
use crate::panes::Pane;
use ui::grid::Col;
use ui::{self, FadeScroll, Item, Kind, Size, Tokens, form, grid, space};

const DEFAULT_SCAN_INPUT: &str = "DATABASE_URL=\"postgres://app:Sup3rS3cretPass!@db.internal:5432/prod\"\n\
API_KEY=YOUR_API_KEY_PLACEHOLDER_1234\n\
GITHUB_TOKEN=ghp_1234567890abcdef1234567890abcdef1234";

const TAB_KEYS: [&str; 7] = [
    "protect.tab.vault",
    "protect.tab.scanner",
    "protect.tab.honeytokens",
    "protect.tab.remediation",
    "protect.tab.posture",
    "protect.tab.incidents",
    "protect.tab.static_re",
];

/// Why a file the operator picked was not taken. Said on the UI thread by [`FileError::say`];
/// the file is read off it.
#[derive(Debug)]
pub enum FileError {
    /// A catalog key that says it all.
    Said(&'static str),
    Row(usize),
    HexByte(String),
    Open {
        path: String,
        why: String,
    },
    Read {
        path: String,
        why: String,
    },
    TooLarge {
        path: String,
        limit: u64,
    },
    Other(String),
}

impl std::fmt::Display for FileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for FileError {}

impl FileError {
    fn say(&self, app: &App) -> String {
        match self {
            Self::Said(key) => app.text(key),
            Self::Row(row) => app.format("protect.file.bad_row", &[("row", row)]),
            Self::HexByte(byte) => app.format("protect.re.err.byte", &[("byte", byte)]),
            Self::Open { path, why } => app.format(
                "protect.file.open_failed",
                &[("path", path), ("error", why)],
            ),
            Self::Read { path, why } => app.format(
                "protect.file.read_failed",
                &[("path", path), ("error", why)],
            ),
            Self::TooLarge { path, limit } => app.format(
                "protect.file.over_limit",
                &[("path", path), ("limit", limit)],
            ),
            Self::Other(why) => why.clone(),
        }
    }
}

/// Why the saved incidents could not be read.
#[derive(Debug, PartialEq, Eq)]
enum LoadError {
    /// The store's own error.
    Read(String),
    /// The saved list is not the JSON it should be.
    Invalid(String),
}

impl LoadError {
    /// The reason in words; `invalid` says that the saved list is not valid.
    fn say(&self, invalid: impl FnOnce(&String) -> String) -> String {
        match self {
            Self::Read(why) => why.clone(),
            Self::Invalid(why) => invalid(why),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProtectTab {
    #[default]
    Vault,
    Secrets,
    Honeytokens,
    Remediation,
    Posture,
    BlueIncidents,
    StaticRe,
}

impl ProtectTab {
    fn index(self) -> usize {
        match self {
            Self::Vault => 0,
            Self::Secrets => 1,
            Self::Honeytokens => 2,
            Self::Remediation => 3,
            Self::Posture => 4,
            Self::BlueIncidents => 5,
            Self::StaticRe => 6,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::Secrets,
            2 => Self::Honeytokens,
            3 => Self::Remediation,
            4 => Self::Posture,
            5 => Self::BlueIncidents,
            6 => Self::StaticRe,
            _ => Self::Vault,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenMenu {
    HoneytokenKind,
    NewIncidentSeverity,
    NewIncidentStatus,
    EditIncidentSeverity,
    EditIncidentStatus,
    ReDetailTab,
    PostureFilter,
    IncidentFilter,
}

pub struct State {
    loaded: bool,
    tab: ProtectTab,
    vault: vault::State,
    open: Option<OpenMenu>,
    // Secrets & Redact
    scan_location: String,
    scan_input: String,
    scan_hits: Vec<SecretScanHit>,
    has_scanned: bool,
    redacted_output: Option<String>,
    redacted_count: usize,
    /// Which result the Secrets result well shows.
    secrets_view: SecretsView,
    // Honeytokens
    ht_label: String,
    ht_kind_idx: usize,
    ht_placement: String,
    ht_oast_url: String,
    ht_rows: Vec<HoneytokenRow>,
    ht_busy: bool,
    /// The New canary dialog is open.
    ht_new: bool,
    /// The honeytokens whose decoy value is shown; every other value is masked.
    ht_revealed: BTreeSet<String>,
    // Living Remediation
    rem_query: String,
    rem_result: LivingRemediation,
    // Posture Review
    posture_checks: Vec<PostureCheck>,
    posture_filter: PostureFilter,
    /// The check the editor under the table shows.
    posture_selected: usize,
    // Blue Incidents
    incidents: Vec<BlueIncident>,
    /// Why the saved incidents could not be read; while set, nothing is written over them.
    incidents_error: Option<LoadError>,
    /// The operator pressed "Discard saved list…" and has not yet confirmed or cancelled.
    incidents_discard_confirm: bool,
    /// The incident the operator pressed Delete on and has not yet confirmed.
    incident_delete: Option<String>,
    /// The honeytoken the operator pressed Delete on and has not yet confirmed.
    ht_delete: Option<String>,
    /// Number of the last edit sent to the store, and of the last one written.
    incidents_seq: u64,
    incidents_written: Arc<Mutex<u64>>,
    incident_filter_sev: Option<String>,
    incident_search: String,
    selected_incident_id: Option<String>,
    /// The detail shows the new-incident form instead of the chosen incident.
    inc_creating: bool,
    new_inc_title: String,
    new_inc_sev_idx: usize,
    new_inc_status_idx: usize,
    new_inc_iocs: String,
    new_inc_notes: String,
    timeline_draft: String,
    // Static RE
    re_sample_mode: SampleInputMode,
    re_sample_name: String,
    re_sample_input: String,
    re_rule_name: String,
    re_report: Option<StaticTriageReport>,
    re_yara_rule: Option<String>,
    re_error: Option<String>,
    re_busy: bool,
    re_detail_tab: ReDetailTab,
    re_hide_chaff: bool,
    re_string_query: String,
    re_saved_reports: Vec<StoredBinaryTriageRecord>,
    splits: ui::Splits,
}

impl Default for State {
    fn default() -> Self {
        let rem_query = "idor".to_string();
        let rem_result = lookup_living_remediation(&rem_query);
        Self {
            loaded: false,
            tab: ProtectTab::Vault,
            vault: vault::State::default(),
            open: None,
            scan_location: "captured-response.txt".to_string(),
            scan_input: DEFAULT_SCAN_INPUT.to_string(),
            scan_hits: Vec::new(),
            has_scanned: false,
            redacted_output: None,
            redacted_count: 0,
            secrets_view: SecretsView::Findings,
            ht_label: "staging-rag-canary".to_string(),
            ht_kind_idx: 0,
            ht_placement: "staging/.env".to_string(),
            ht_oast_url: "http://127.0.0.1:49999".to_string(),
            ht_rows: Vec::new(),
            ht_busy: false,
            ht_new: false,
            ht_revealed: BTreeSet::new(),
            rem_query,
            rem_result,
            posture_checks: default_posture_checklist(),
            posture_filter: PostureFilter::All,
            posture_selected: 0,
            incidents: Vec::new(),
            incidents_error: None,
            incidents_discard_confirm: false,
            incident_delete: None,
            ht_delete: None,
            incidents_seq: 0,
            incidents_written: Arc::new(Mutex::new(0)),
            incident_filter_sev: None,
            incident_search: String::new(),
            selected_incident_id: None,
            inc_creating: false,
            new_inc_title: String::new(),
            new_inc_sev_idx: 1,
            new_inc_status_idx: 0,
            new_inc_iocs: String::new(),
            new_inc_notes: String::new(),
            timeline_draft: String::new(),
            re_sample_mode: SampleInputMode::Hex,
            re_sample_name: "sample.elf".to_string(),
            re_sample_input: String::new(),
            re_rule_name: "penta_sample_elf".to_string(),
            re_report: None,
            re_yara_rule: None,
            re_error: None,
            re_busy: false,
            re_detail_tab: ReDetailTab::Overview,
            re_hide_chaff: true,
            re_string_query: String::new(),
            re_saved_reports: Vec::new(),
            splits: ui::Splits::default(),
        }
    }
}

impl State {
    /// Takes what the store holds under [`BLUE_INCIDENTS_KV`]: the list replaces the one
    /// shown and saving resumes; a read or parse error blocks saving so nothing is written
    /// over a list that could not be read.
    fn take_loaded_incidents(&mut self, res: Result<Option<String>, String>) -> Result<(), ()> {
        let parsed = res.map_err(LoadError::Read).and_then(|raw| {
            raw.map_or(Ok(Vec::new()), |raw| {
                serde_json::from_str::<Vec<BlueIncident>>(&raw)
                    .map_err(|e| LoadError::Invalid(e.to_string()))
            })
        });
        match parsed {
            Ok(list) => {
                self.incidents = list;
                self.incidents_error = None;
                self.incidents_discard_confirm = false;
                let keep = self
                    .selected_incident_id
                    .as_ref()
                    .is_some_and(|id| self.incidents.iter().any(|i| &i.id == id));
                if !keep {
                    self.selected_incident_id = self.incidents.first().map(|i| i.id.clone());
                }
                Ok(())
            }
            Err(e) => {
                self.incidents_error = Some(e);
                Err(())
            }
        }
    }

    /// Why incidents may not be saved now, if they may not.
    fn incidents_save_blocked(&self) -> Option<&LoadError> {
        self.incidents_error.as_ref()
    }

    /// The operator confirmed giving up the list that could not be read: the next save
    /// writes the list shown over it.
    fn discard_saved_incidents(&mut self) {
        self.incidents_error = None;
        self.incidents_discard_confirm = false;
    }
}

pub fn opened(app: &mut App, _act: &mut Act) {
    if app.protect.loaded {
        return;
    }
    app.protect.loaded = true;
    vault::load_settings(app);
    vault::check(app);
    load_honeytokens(app);
    load_blue_incidents(app);
    load_saved_re_reports(app);
}

/// A canary caught while the app runs: show its new hit count.
pub fn on_event(app: &mut App, _act: &mut Act, ev: &WorkspaceEvent) {
    if app.protect.loaded && ev.kind == EventKind::HoneytokenTriggered {
        load_honeytokens(app);
    }
}

/// The vault's clock, for the shell to keep in its view while a vault is unlocked.
pub fn vault_clock(app: &App) -> Option<weft::El<App>> {
    vault::clock(app)
}

pub fn on_file_choice(app: &mut App, _act: &mut Act, choice: &FileChoice) {
    let Some(path) = choice.paths.first().cloned() else {
        return;
    };
    if choice.tag == "protect-re-binary" {
        let file_name = ui::text::sanitize_display(
            path.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "binary.bin".to_string()),
        );
        app.protect.re_busy = true;
        app.protect.re_error = None;
        app.protect.re_sample_name = file_name.clone();
        app.protect.re_rule_name = sanitize_yara_rule_name(&format!("penta_{file_name}"));
        let rule_name = app.protect.re_rule_name.clone();
        let store = app.host.as_ref().map(|h| h.store.clone());

        app.spawn(
            async move {
                tokio::task::spawn_blocking(move || {
                    let bytes = read_file_bounded(&path, MAX_FILE_BYTES as u64)?;
                    let report =
                        triage_binary(&bytes).map_err(|e| FileError::Other(e.to_string()))?;
                    let yara = build_auto_yara_rule(&rule_name, &report).ok();
                    let saved = store.map(|store| {
                        store
                            .save_binary_triage_report(&file_name, &report, yara.as_deref())
                            .and_then(|_| store.list_binary_triage_reports(MAX_RE_REPORT_LIST))
                            .map_err(|e| e.to_string())
                    });
                    Ok::<_, FileError>((file_name, report, yara, saved))
                })
                .await
                .map_err(|e| FileError::Other(e.to_string()))?
            },
            |app, _, result| {
                app.protect.re_busy = false;
                match result {
                    Ok((file_name, report, yara, saved)) => {
                        let words = app.format(
                            "protect.re.triaged_file",
                            &[
                                ("name", &file_name),
                                ("format", &format_name(app, report.format)),
                                ("entropy", &format!("{:.2}", report.overall_entropy)),
                            ],
                        );
                        app.toast(Tone::Success, words);
                        app.protect.re_sample_name = file_name;
                        app.protect.re_report = Some(report);
                        app.protect.re_yara_rule = yara;
                        match saved {
                            Some(Ok(rows)) => app.protect.re_saved_reports = rows,
                            Some(Err(e)) => {
                                let words = app.format("protect.re.save_failed", &[("error", &e)]);
                                app.toast(Tone::Danger, words);
                            }
                            None => {}
                        }
                    }
                    Err(err) => {
                        let err = err.say(app);
                        let words = app.format("protect.re.failed", &[("error", &err)]);
                        app.protect.re_error = Some(err);
                        app.toast(Tone::Danger, words);
                    }
                }
            },
        );
    } else if choice.tag == "protect-blue-incidents" {
        app.spawn(
            async move {
                tokio::task::spawn_blocking(move || {
                    let bytes = read_file_bounded(&path, MAX_BLUE_INCIDENT_BYTES)?;
                    let text = ui::text::sanitize_display(
                        String::from_utf8(bytes)
                            .map_err(|_| FileError::Said("protect.blue.not_utf8"))?,
                    );
                    parse_blue_incidents_json(&text)
                })
                .await
                .map_err(|e| FileError::Other(e.to_string()))?
            },
            |app, _, result| match result {
                Ok(imported) => {
                    let mut count = 0usize;
                    for inc in imported {
                        if !app.protect.incidents.iter().any(|x| x.id == inc.id) {
                            app.protect.incidents.insert(0, inc);
                            count += 1;
                        }
                    }
                    if app.protect.selected_incident_id.is_none() {
                        app.protect.selected_incident_id =
                            app.protect.incidents.first().map(|i| i.id.clone());
                    }
                    persist_blue_incidents(app);
                    let words =
                        app.plural("protect.blue.imported", count as f64, &[("count", &count)]);
                    app.toast(Tone::Success, words);
                }
                Err(err) => {
                    let err = err.say(app);
                    let words = app.format("protect.blue.import_failed", &[("error", &err)]);
                    app.toast(Tone::Danger, words);
                }
            },
        );
    }
}

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<ui::SubTab> {
    let labels = TAB_KEYS.map(|key| app.text(key));
    super::sections(
        "protect-tabs",
        labels.iter().map(String::as_str),
        app.protect.tab.index(),
    )
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.protect.tab = ProtectTab::from_index(index);
    app.protect.open = None;
    app.protect.ht_new = false;
    if app.protect.tab != ProtectTab::Vault {
        vault::leave(app);
    }
}

/// The island header's tools (`panes::header_actions`): each section's search, filter and
/// actions, and its one primary.
pub fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let st = &app.protect;
    let tools = ui::header_tools("protect-tools");
    // A running vault step says so where the header's words are.
    let tools =
        if st.tab == ProtectTab::Vault && st.vault.busy && st.vault.phase != vault::Phase::Checking
        {
            tools.count(cx.text("protect.working"))
        } else {
            tools
        };
    match st.tab {
        ProtectTab::Vault => match st.vault.phase {
            vault::Phase::Unlocked => tools
                .tool(
                    "protect-vault-lock",
                    cx.text("protect.lock"),
                    Builtin::Lock,
                    false,
                    |s, _| vault::lock(s),
                )
                .primary(
                    "protect-vault-add",
                    cx.text("protect.add_secret"),
                    Some(Builtin::Plus),
                    false,
                    |s, _| s.protect.vault.dialog = Some(vault::Dialog::Add),
                ),
            _ => tools,
        },
        ProtectTab::Secrets => secrets::header_tools(app, cx, tools),
        ProtectTab::Honeytokens => {
            let tools = tools.tool(
                "protect-ht-refresh",
                cx.text("protect.ht.refresh"),
                Builtin::Refresh,
                false,
                |s, _| s.refreshing(load_honeytokens),
            );
            let tools = if st.ht_rows.is_empty() {
                tools
            } else {
                tools.count(cx.plural(
                    "protect.count.canary",
                    st.ht_rows.len() as f64,
                    &[("count", &st.ht_rows.len())],
                ))
            };
            tools.primary(
                "protect-ht-mint",
                cx.text("protect.ht.new"),
                Some(Builtin::Plus),
                false,
                |s, _| s.protect.ht_new = true,
            )
        }
        ProtectTab::Remediation => {
            let bundle = remediation_bundle(&st.rem_result);
            tools
                .search(
                    "protect-rem-query",
                    cx.text("protect.rem.class_or_cwe"),
                    &st.rem_query,
                    |s: &mut App, v| {
                        s.protect.rem_result = lookup_living_remediation(&v);
                        s.protect.rem_query = v;
                    },
                )
                .tool(
                    "protect-rem-copy",
                    cx.text("protect.rem.copy"),
                    Builtin::Copy,
                    false,
                    move |s, act| {
                        act.copy(bundle.clone());
                        s.toast(Tone::Success, s.text("protect.rem.copied"));
                    },
                )
        }
        ProtectTab::Posture => posture::header_tools(app, cx, tools),
        ProtectTab::BlueIncidents => incidents::header_tools(app, cx, tools),
        ProtectTab::StaticRe => tools
            .tool(
                "protect-re-load-elf",
                cx.text("protect.re.load_elf"),
                Builtin::File,
                st.re_busy,
                |s, _| load_sample_elf(s),
            )
            .primary(
                "protect-re-pick",
                cx.text("protect.re.open_binary"),
                Some(Builtin::Folder),
                st.re_busy,
                |s, act| {
                    act.open_panel(
                        "protect-re-binary",
                        OpenOptions::new().title(s.text("protect.re.pick_title")),
                    );
                },
            ),
    }
}

/// A region's one-line note: what failed or what will appear, on the inset.
fn note_line(cx: &Cx, key: &str, words: impl Into<String>, danger: bool) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    row().key(key).w_full().pad_xy(tk.inset, tk.block).child(
        ui::text::body(t, words)
            .color(if danger {
                t.colors.danger
            } else {
                t.colors.text_muted
            })
            .min_w(0.0)
            .grow(1.0),
    )
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let size = app.pane_size(cx, Pane::Protect);
    let body = match app.protect.tab {
        ProtectTab::Vault => vault::view(app, cx),
        ProtectTab::Secrets => view_secrets(app, cx, size),
        ProtectTab::Honeytokens => view_honeytokens(app, cx),
        ProtectTab::Remediation => view_remediation(app, cx),
        ProtectTab::Posture => view_posture(app, cx),
        ProtectTab::BlueIncidents => view_blue_incidents(app, cx),
        ProtectTab::StaticRe => view_static_re(app, cx, size),
    };
    col()
        .key("protect-root")
        .w_full()
        .h_full()
        .child(body)
        .children(vault::dialogs(app, cx))
        .children(honeytoken_dialog(app, cx))
        .children(honeytoken_delete_dialog(app, cx))
}

#[cfg(test)]
mod tests;
