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
    HoneytokenRow, LivingRemediation, StoredBinaryTriageRecord, lookup_living_remediation,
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

const TAB_LABELS: [&str; 7] = [
    "Vault",
    "Scanner",
    "Honeytokens",
    "Remediation",
    "Posture",
    "Incidents",
    "Static RE",
];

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
    incidents_error: Option<String>,
    /// The operator pressed "Discard saved list…" and has not yet confirmed or cancelled.
    incidents_discard_confirm: bool,
    /// The incident the operator pressed Delete on and has not yet confirmed.
    incident_delete: Option<String>,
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
    fn take_loaded_incidents(&mut self, res: Result<Option<String>, String>) -> Result<(), String> {
        let parsed = res.and_then(|raw| {
            raw.map_or(Ok(Vec::new()), |raw| {
                serde_json::from_str::<Vec<BlueIncident>>(&raw)
                    .map_err(|e| format!("the saved list is not valid: {e}"))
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
                self.incidents_error = Some(e.clone());
                Err(e)
            }
        }
    }

    /// Why incidents may not be saved now, if they may not.
    fn incidents_save_blocked(&self) -> Option<&str> {
        self.incidents_error.as_deref()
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
                    let report = triage_binary(&bytes).map_err(|e| e.to_string())?;
                    let yara = build_auto_yara_rule(&rule_name, &report).ok();
                    let saved = store.map(|store| {
                        store
                            .save_binary_triage_report(&file_name, &report, yara.as_deref())
                            .and_then(|_| store.list_binary_triage_reports(MAX_RE_REPORT_LIST))
                            .map_err(|e| e.to_string())
                    });
                    Ok::<_, String>((file_name, report, yara, saved))
                })
                .await
                .map_err(|e| e.to_string())?
            },
            |app, _, result| {
                app.protect.re_busy = false;
                match result {
                    Ok((file_name, report, yara, saved)) => {
                        app.toast(
                            Tone::Success,
                            format!(
                                "Triaged {file_name}: {}, entropy {:.2}.",
                                format_display_name(report.format),
                                report.overall_entropy
                            ),
                        );
                        app.protect.re_sample_name = file_name;
                        app.protect.re_report = Some(report);
                        app.protect.re_yara_rule = yara;
                        match saved {
                            Some(Ok(rows)) => app.protect.re_saved_reports = rows,
                            Some(Err(e)) => {
                                app.toast(Tone::Danger, format!("Failed to save the report: {e}"));
                            }
                            None => {}
                        }
                    }
                    Err(err) => {
                        app.protect.re_error = Some(err.clone());
                        app.toast(Tone::Danger, format!("Static RE triage failed: {err}"));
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
                            .map_err(|_| "Incident file is not valid UTF-8.".to_string())?,
                    );
                    parse_blue_incidents_json(&text)
                })
                .await
                .map_err(|e| e.to_string())?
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
                    app.toast(
                        Tone::Success,
                        format!("Imported {count} Blue incident(s) (metadata only)."),
                    );
                }
                Err(err) => app.toast(Tone::Danger, format!("Incident import failed: {err}")),
            },
        );
    }
}

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<ui::SubTab> {
    super::sections("protect-tabs", TAB_LABELS, app.protect.tab.index())
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.protect.tab = ProtectTab::from_index(index);
    app.protect.open = None;
    if app.protect.tab != ProtectTab::Vault {
        vault::leave(app);
    }
}

/// The island header's actions (`panes::header_actions`): the section's primary actions.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.protect;
    let action = |key: &str, label: &'static str, glyph: Builtin| {
        (ui::chrome_button(key, label, glyph), label)
    };
    let done = |(b, _): (ui::IconBtn<App>, &'static str)| b.build(cx);
    match st.tab {
        ProtectTab::Secrets | ProtectTab::Posture => Vec::new(),
        ProtectTab::Vault => {
            let (add, label) = action("protect-vault-add", "Add secret", Builtin::Plus);
            vec![done((
                add.disabled(st.vault.phase != vault::Phase::Unlocked)
                    .on_press(|s: &mut App, _| s.protect.vault.dialog = Some(vault::Dialog::Add)),
                label,
            ))]
        }
        ProtectTab::Honeytokens => {
            let (refresh, l1) = action(
                "protect-ht-refresh",
                "Refresh honeytokens",
                Builtin::Refresh,
            );
            let (mint, l2) = action("protect-ht-mint", "Mint canary", Builtin::Plus);
            vec![
                done((
                    refresh.on_press(|s: &mut App, _| {
                        s.ask_refresh(Pane::Protect);
                        load_honeytokens(s);
                    }),
                    l1,
                )),
                done((
                    mint.disabled(st.ht_busy)
                        .on_press(|s: &mut App, _| mint_and_persist_honeytoken(s)),
                    l2,
                )),
            ]
        }
        ProtectTab::Remediation => {
            let bundle = remediation_bundle(&st.rem_result);
            let (copy, l) = action("protect-rem-copy", "Copy guidance", Builtin::Copy);
            vec![done((
                copy.on_press(move |s: &mut App, act: &mut Act| {
                    act.copy(bundle.clone());
                    s.toast(Tone::Success, "Copied the remediation guidance.");
                }),
                l,
            ))]
        }
        ProtectTab::BlueIncidents => {
            let (new, l1) = action("protect-blue-new", "New incident", Builtin::Plus);
            let (import, l2) = action(
                "protect-blue-import",
                "Import incidents JSON",
                Builtin::Upload,
            );
            vec![
                done((
                    new.selected(st.inc_creating)
                        .on_press(|s: &mut App, _| s.protect.inc_creating = true),
                    l1,
                )),
                done((
                    import.on_press(|_s: &mut App, act: &mut Act| open_incidents_panel(act)),
                    l2,
                )),
            ]
        }
        ProtectTab::StaticRe => {
            let (sample, l1) = action("protect-re-load-elf", "Load sample ELF", Builtin::File);
            let (pick, l2) = action("protect-re-pick", "Open binary", Builtin::Folder);
            vec![
                done((
                    sample
                        .disabled(st.re_busy)
                        .on_press(|s: &mut App, _| load_sample_elf(s)),
                    l1,
                )),
                done((
                    pick.disabled(st.re_busy)
                        .on_press(|_s: &mut App, act: &mut Act| {
                            act.open_panel(
                                "protect-re-binary",
                                OpenOptions::new().title("Select binary for static triage"),
                            );
                        }),
                    l2,
                )),
            ]
        }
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
    let pane_w = app.pane_width(cx, Pane::Protect);
    let size = app.pane_size(cx, Pane::Protect);
    let body = match app.protect.tab {
        ProtectTab::Vault => vault::view(app, cx, size, pane_w),
        ProtectTab::Secrets => view_secrets(app, cx, size, pane_w),
        ProtectTab::Honeytokens => view_honeytokens(app, cx, size, pane_w),
        ProtectTab::Remediation => view_remediation(app, cx, size, pane_w),
        ProtectTab::Posture => view_posture(app, cx, size, pane_w),
        ProtectTab::BlueIncidents => view_blue_incidents(app, cx, size, pane_w),
        ProtectTab::StaticRe => view_static_re(app, cx, size),
    };
    col()
        .key("protect-root")
        .w_full()
        .h_full()
        .child(body)
        .children(vault::dialogs(app, cx))
}

#[cfg(test)]
mod tests;
