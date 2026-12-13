//! Findings pane: verified & candidate issues with PoE evidence, inline/bulk triage, one-click
//! HTTP retest, live Passive Security Scanner alerts with promotion, Coverage Ledger, and
//! secret-redacted multi-format report export (`HTML`, `Markdown`, `JSON`, `CSV`, `SARIF`).
//!
//! Issue triage, evidence inspection, retests, coverage, passive alerts, and redacted exports.

mod host;
mod model;

use std::collections::HashSet;

use penta_agent::CANONICAL_COVERAGE_OUTCOMES;
use penta_core::{
    CoverageEntryRecord, EventKind, PassiveAlertRecord, WorkspaceEvent, lookup_living_remediation,
};
use weft::kit::{Checkbox, CodeEditor, MenuOption, Tone};
use weft::{Act, Align, Builtin, Cx, El, col, el, row, wrap_row};

use crate::App;
use crate::host::now_ms;
use crate::panes::Pane;
use crate::ui::{self, Item, Kind, Size, Tokens, color, space, text as role, text_w};

use model::{
    ExportFormat, FindingsTab, IssueRow, POE_LEVELS, RedactedExport, SeverityFilter, TRIAGE_STATES,
    TriageFilter, extract_request_from_poc, filter_issues, filter_passive_alerts, triage_label,
    validate_coverage_entry,
};
#[cfg(test)]
use model::{
    load_issue_rows, promote_passive_alert_in_store, render_redacted_export, validated_report_path,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpenMenu {
    Tab,
    SevFilter,
    TriageFilter,
    DetailTriage,
    DetailPoe,
    BindPoe,
    CovOutcome,
    ExportFormat,
}

pub struct State {
    tab: FindingsTab,
    open_menu: Option<OpenMenu>,
    issues: Vec<IssueRow>,
    passive_alerts: Vec<PassiveAlertRecord>,
    coverage: Vec<CoverageEntryRecord>,
    sev_filter: SeverityFilter,
    triage_filter: TriageFilter,
    issues_search: String,
    passive_search: String,
    selected_id: Option<String>,
    checked: HashSet<String>,
    // Detail triage draft synced to selected issue
    triage_draft_for: Option<String>,
    triage_status_draft: String,
    triage_poe_draft: String,
    triage_note_draft: String,
    // Evidence binding draft
    bind_traffic_id: String,
    bind_poe_level: String,
    bind_note: String,
    retest_busy: bool,
    // Coverage ledger draft
    cov_surface: String,
    cov_risk: String,
    cov_outcome: String,
    cov_reason: String,
    // Export state
    export_format: ExportFormat,
    export_preview: Option<RedactedExport>,
    export_filename: String,
    export_busy: bool,
    /// Number of the last render asked for; only its result is shown.
    export_seq: u64,
    last_saved_path: Option<String>,
    // Lifecycle
    next_seq: u64,
    loaded: bool,
    loading: bool,
    pending_reload: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            tab: FindingsTab::Issues,
            open_menu: None,
            issues: Vec::new(),
            passive_alerts: Vec::new(),
            coverage: Vec::new(),
            sev_filter: SeverityFilter::All,
            triage_filter: TriageFilter::All,
            issues_search: String::new(),
            passive_search: String::new(),
            selected_id: None,
            checked: HashSet::new(),
            triage_draft_for: None,
            triage_status_draft: "pending".to_string(),
            triage_poe_draft: "L1".to_string(),
            triage_note_draft: String::new(),
            bind_traffic_id: "1".to_string(),
            bind_poe_level: "L2".to_string(),
            bind_note: String::new(),
            retest_busy: false,
            cov_surface: String::new(),
            cov_risk: "Authorization (IDOR)".to_string(),
            cov_outcome: "no_issue_found".to_string(),
            cov_reason: String::new(),
            export_format: ExportFormat::Html,
            export_preview: None,
            export_filename: ExportFormat::Html.default_filename(now_ms()),
            export_busy: false,
            export_seq: 0,
            last_saved_path: None,
            next_seq: 0,
            loaded: false,
            loading: false,
            pending_reload: false,
        }
    }
}

impl State {
    /// Starts a render of `format`; returns the number its result must carry.
    fn begin_export(&mut self, format: ExportFormat, now: i64) -> u64 {
        if self.export_format != format {
            // Another format's preview must not be copied or saved under this one's name.
            self.export_preview = None;
        }
        self.export_format = format;
        self.export_filename = format.default_filename(now);
        self.export_busy = true;
        self.export_seq += 1;
        self.export_seq
    }

    /// Takes the result of render `seq`; a render asked for since makes it stale.
    fn finish_export(
        &mut self,
        seq: u64,
        result: Result<RedactedExport, String>,
    ) -> Result<(), String> {
        if seq != self.export_seq {
            return Ok(());
        }
        self.export_busy = false;
        self.export_preview = Some(result?);
        Ok(())
    }

    /// The preview of the format chosen now, the only one Copy and Save may use.
    fn current_export(&self) -> Option<&RedactedExport> {
        self.export_preview
            .as_ref()
            .filter(|p| p.format == self.export_format)
    }

    fn sync_triage_draft(&mut self) {
        let Some(sel_id) = self.selected_id.clone() else {
            self.triage_draft_for = None;
            return;
        };
        if self.triage_draft_for.as_deref() == Some(sel_id.as_str()) {
            return;
        }
        if let Some(issue) = self.issues.iter().find(|i| i.finding.id == sel_id) {
            self.triage_draft_for = Some(sel_id);
            self.triage_status_draft = issue.triage_state.clone();
            self.triage_poe_draft = issue.poe_level.clone();
            self.triage_note_draft = issue.verification_note.clone();
        }
    }

    fn selected_issue(&self) -> Option<&IssueRow> {
        let id = self.selected_id.as_deref()?;
        self.issues.iter().find(|i| i.finding.id == id)
    }

    fn next_id(&mut self, prefix: &str) -> String {
        self.next_seq = self.next_seq.saturating_add(1);
        format!("{prefix}-{}-{}", now_ms(), self.next_seq)
    }
}

// ---- Lifecycle & live events -------------------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    if !app.findings.loaded && !app.findings.loading {
        reload(app);
    }
}

pub fn on_event(app: &mut App, _act: &mut Act, ev: &WorkspaceEvent) {
    if matches!(
        ev.kind,
        EventKind::FindingCandidate
            | EventKind::FindingVerified
            | EventKind::TrafficExchangeCaptured
            | EventKind::SecretLeakDetected
    ) {
        on_lag(app);
    }
}

/// Read the findings again once they have been opened, after the load in flight if there is one.
pub fn on_lag(app: &mut App) {
    if !app.findings.loaded {
        return;
    }
    if app.findings.loading {
        app.findings.pending_reload = true;
    } else {
        reload(app);
    }
}

pub fn reload(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    app.findings.loading = true;
    app.findings.pending_reload = false;
    app.spawn(host.findings_load(), |app, _, result| {
        app.findings.loading = false;
        app.findings.loaded = true;
        match result {
            Ok(snap) => {
                let f = &mut app.findings;
                f.issues = snap.issues;
                f.passive_alerts = snap.passive_alerts;
                f.coverage = snap.coverage;
                let valid_ids: HashSet<&str> =
                    f.issues.iter().map(|i| i.finding.id.as_str()).collect();
                f.checked.retain(|id| valid_ids.contains(id.as_str()));
                let keep_sel = f
                    .selected_id
                    .as_deref()
                    .is_some_and(|id| valid_ids.contains(id));
                if !keep_sel {
                    f.selected_id = f.issues.first().map(|i| i.finding.id.clone());
                    f.triage_draft_for = None;
                }
                f.sync_triage_draft();
            }
            Err(e) => app.toast(Tone::Danger, format!("Findings failed to load: {e}")),
        }
        if app.findings.pending_reload {
            reload(app);
        }
    });
}

// ---- Actions -----------------------------------------------------------------------------

fn select_issue(app: &mut App, id: String) {
    app.findings.selected_id = Some(id);
    app.findings.triage_draft_for = None;
    app.findings.sync_triage_draft();
}

fn bulk_triage(app: &mut App, state: &'static str) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let ids: Vec<String> = app.findings.checked.iter().cloned().collect();
    if ids.is_empty() {
        return;
    }
    app.spawn(
        host.findings_set_triage_state(ids, state.to_string()),
        move |app, _, result| match result {
            Ok(changed) => {
                app.toast(
                    Tone::Success,
                    format!("Marked {changed} issue(s) as {}.", triage_label(state)),
                );
                app.findings.triage_draft_for = None;
                reload(app);
            }
            Err(e) => app.toast(Tone::Danger, format!("Bulk triage failed: {e}")),
        },
    );
}

fn bulk_delete(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let ids: Vec<String> = app.findings.checked.iter().cloned().collect();
    if ids.is_empty() {
        return;
    }
    app.spawn(host.findings_delete(ids), |app, _, result| match result {
        Ok(deleted) => {
            app.findings.checked.clear();
            app.findings.triage_draft_for = None;
            app.toast(Tone::Success, format!("Deleted {deleted} issue(s)."));
            reload(app);
        }
        Err(e) => app.toast(Tone::Danger, format!("Delete failed: {e}")),
    });
}

fn save_inline_triage(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(finding_id) = app.findings.selected_id.clone() else {
        return;
    };
    let poe = app.findings.triage_poe_draft.clone();
    let status = app.findings.triage_status_draft.clone();
    let note = app.findings.triage_note_draft.clone();
    app.spawn(
        host.findings_upsert_triage(finding_id, poe.clone(), status.clone(), note),
        move |app, _, result| match result {
            Ok(_) => {
                app.toast(
                    Tone::Success,
                    format!("Updated triage to {} ({poe}).", triage_label(&status)),
                );
                app.findings.triage_draft_for = None;
                reload(app);
            }
            Err(e) => app.toast(Tone::Danger, format!("Failed to update triage: {e}")),
        },
    );
}

fn bind_evidence(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(finding_id) = app.findings.selected_id.clone() else {
        return;
    };
    let Ok(tid) = app.findings.bind_traffic_id.trim().parse::<i64>() else {
        app.toast(Tone::Warning, "Enter a valid numeric traffic ID.");
        return;
    };
    if tid <= 0 {
        app.toast(Tone::Warning, "Traffic ID must be a positive integer.");
        return;
    }
    let poe = app.findings.bind_poe_level.clone();
    let note = {
        let trimmed = app.findings.bind_note.trim();
        if trimmed.is_empty() {
            "Captured traffic proof".to_string()
        } else {
            trimmed.to_string()
        }
    };
    app.spawn(
        host.findings_bind_evidence(finding_id, tid, poe, note),
        |app, _, result| match result {
            Ok(rec) => {
                app.findings.bind_note.clear();
                app.toast(
                    Tone::Success,
                    format!(
                        "Bound traffic #{} ({}) as evidence.",
                        rec.traffic_id, rec.poe_level
                    ),
                );
                reload(app);
            }
            Err(e) => app.toast(Tone::Danger, format!("Failed to bind evidence: {e}")),
        },
    );
}

fn retest_selected(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if app.findings.retest_busy {
        return;
    }
    let Some(finding_id) = app.findings.selected_id.clone() else {
        return;
    };
    app.findings.retest_busy = true;
    app.spawn(host.findings_retest(finding_id), |app, _, result| {
        app.findings.retest_busy = false;
        match result {
            Ok(rt) => {
                let tone = match rt.verdict.as_str() {
                    "fixed" => Tone::Success,
                    "reproduced" => Tone::Danger,
                    _ => Tone::Warning,
                };
                app.toast(
                    tone,
                    format!("Retest {}: {}", rt.verdict.to_uppercase(), rt.summary),
                );
                reload(app);
            }
            Err(e) => app.toast(Tone::Danger, format!("Retest failed: {e}")),
        }
    });
}

fn promote_passive(app: &mut App, alert_id: i64) {
    let Some(host) = app.host.clone() else {
        return;
    };
    app.spawn(
        host.findings_promote_passive(alert_id),
        |app, _, result| match result {
            Ok((rec, created)) => {
                app.toast(
                    Tone::Success,
                    if created {
                        format!("Promoted '{}' to Findings ({}).", rec.title, rec.id)
                    } else {
                        format!("Linked passive alert to existing finding {}.", rec.id)
                    },
                );
                reload(app);
            }
            Err(e) => app.toast(Tone::Danger, format!("Promote failed: {e}")),
        },
    );
}

fn add_coverage(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let id = app.findings.next_id("cov");
    let entry = match validate_coverage_entry(
        id,
        app.findings.cov_surface.clone(),
        app.findings.cov_risk.clone(),
        &app.findings.cov_outcome,
        String::new(),
        if app.findings.cov_reason.trim().is_empty() {
            "Verified manually".to_string()
        } else {
            app.findings.cov_reason.clone()
        },
    ) {
        Ok(rec) => rec,
        Err(err) => {
            app.toast(Tone::Warning, err);
            return;
        }
    };
    app.spawn(
        host.findings_upsert_coverage(entry),
        |app, _, result| match result {
            Ok(saved) => {
                app.findings.cov_surface.clear();
                app.findings.cov_reason.clear();
                app.toast(
                    Tone::Success,
                    format!("Recorded coverage for '{}'.", saved.surface),
                );
                reload(app);
            }
            Err(e) => app.toast(Tone::Danger, format!("Coverage save failed: {e}")),
        },
    );
}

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

fn copy_export(app: &mut App, act: &mut Act) {
    let Some(preview) = app.findings.current_export() else {
        return;
    };
    act.copy(preview.content.clone());
    let msg = format!("Copied redacted export ({} bytes).", preview.content.len());
    app.toast(Tone::Success, msg);
}

fn save_export_file(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(preview) = app.findings.current_export() else {
        app.toast(Tone::Warning, "Generate an export preview first.");
        return;
    };
    let file_name = app.findings.export_filename.trim().to_string();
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

// ---- Helpers -----------------------------------------------------------------------------

fn severity_tone(sev: &str) -> Tone {
    match sev.trim().to_ascii_lowercase().as_str() {
        "critical" | "crit" | "high" => Tone::Danger,
        "medium" | "med" => Tone::Warning,
        "low" => Tone::Accent,
        _ => Tone::Neutral,
    }
}

fn triage_tone(state: &str) -> Tone {
    match state.trim().to_ascii_lowercase().as_str() {
        "confirmed" => Tone::Danger,
        "fixed" => Tone::Success,
        "false_positive" | "duplicate" => Tone::Neutral,
        _ => Tone::Accent,
    }
}

fn coverage_tone(outcome: &str) -> Tone {
    match outcome.trim().to_ascii_lowercase().as_str() {
        "reported" => Tone::Danger,
        "needs_followup" => Tone::Warning,
        "no_issue_found" => Tone::Success,
        _ => Tone::Neutral,
    }
}

fn button_w(t: &weft::Theme, label: &str) -> f32 {
    let tk = Tokens::of(t);
    text_w(tk.text.label.size, label) + 2.0 * space::MD + space::XS
}

fn segmented_w(t: &weft::Theme, labels: &[&str], size: Size) -> f32 {
    if size == Size::Compact {
        return 144.0;
    }
    let tk = Tokens::of(t);
    labels
        .iter()
        .map(|l| text_w(tk.text.label.size, l) + 2.0 * space::MD + space::XXS)
        .sum::<f32>()
        + space::SM
}

// ---- View --------------------------------------------------------------------------------

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let width = app.pane_width(cx, Pane::Findings);
    let size = Size::of(width);
    let f = &app.findings;

    let tab_labels = FindingsTab::ALL.map(FindingsTab::label);
    let tab_idx = FindingsTab::ALL
        .iter()
        .position(|&x| x == f.tab)
        .unwrap_or(0);
    let tab_seg = ui::segmented("findings-tabs", "Findings section", tab_labels)
        .selected(Some(tab_idx))
        .on_select(|app: &mut App, _, i| {
            app.findings.open_menu = None;
            if let Some(&tab) = FindingsTab::ALL.get(i) {
                app.findings.tab = tab;
                if tab == FindingsTab::Export && app.findings.current_export().is_none() {
                    let fmt = app.findings.export_format;
                    generate_export(app, fmt);
                }
            }
        })
        .fold(
            size,
            f.open_menu == Some(OpenMenu::Tab),
            |app: &mut App, open| {
                app.findings.open_menu = open.then_some(OpenMenu::Tab);
            },
        )
        .build(cx);

    let refresh_btn = ui::button(cx, "findings-refresh", "Refresh", Kind::Quiet)
        .icon(Builtin::Refresh)
        .disabled(f.loading)
        .on_press(|app: &mut App, _| reload(app))
        .build(cx);

    let toolbar = ui::toolbar("findings-toolbar", width)
        .start(Item::new(tab_seg, segmented_w(t, &tab_labels, size)))
        .end(
            Item::new(refresh_btn, button_w(t, "Refresh") + tk.icon + space::XS).fold(
                1,
                MenuOption::new("Refresh").on_press(|app: &mut App, _| reload(app)),
            ),
        )
        .build(app, cx);

    let body = match f.tab {
        FindingsTab::Issues => issues_view(app, cx, size, width),
        FindingsTab::PassiveAlerts => passive_view(app, cx, size),
        FindingsTab::Coverage => coverage_view(app, cx, size),
        FindingsTab::Export => export_view(app, cx, size, width),
    };

    col()
        .key("findings-pane")
        .w_full()
        .h_full()
        .child(toolbar)
        .child(ui::divider(t))
        .child(body)
}

fn issues_view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let f = &app.findings;
    let visible = filter_issues(&f.issues, f.sev_filter, f.triage_filter, &f.issues_search);

    let sev_idx = SeverityFilter::ALL
        .iter()
        .position(|&s| s == f.sev_filter)
        .unwrap_or(0);
    let sev_select = ui::select("findings-sev-filter", "Severity")
        .options(SeverityFilter::ALL.map(|s| {
            let count = f
                .issues
                .iter()
                .filter(|i| s.matches(&i.finding.severity))
                .count();
            format!("{} ({count})", s.label())
        }))
        .selected(Some(sev_idx))
        .open(f.open_menu == Some(OpenMenu::SevFilter))
        .on_open(|app: &mut App, open| {
            app.findings.open_menu = open.then_some(OpenMenu::SevFilter);
        })
        .on_choose(|app: &mut App, i| {
            if let Some(&s) = SeverityFilter::ALL.get(i) {
                app.findings.sev_filter = s;
            }
        })
        .build(cx);

    let triage_idx = TriageFilter::ALL
        .iter()
        .position(|&s| s == f.triage_filter)
        .unwrap_or(0);
    let triage_select = ui::select("findings-triage-filter", "Triage")
        .options(TriageFilter::ALL.map(TriageFilter::label))
        .selected(Some(triage_idx))
        .open(f.open_menu == Some(OpenMenu::TriageFilter))
        .on_open(|app: &mut App, open| {
            app.findings.open_menu = open.then_some(OpenMenu::TriageFilter);
        })
        .on_choose(|app: &mut App, i| {
            if let Some(&s) = TriageFilter::ALL.get(i) {
                app.findings.triage_filter = s;
            }
        })
        .build(cx);

    let checked_n = f.checked.len();
    let confirm_btn = ui::button(cx, "findings-bulk-confirm", "Confirm", Kind::Quiet)
        .disabled(checked_n == 0)
        .on_press(|app: &mut App, _| bulk_triage(app, "confirmed"))
        .build(cx);
    let fp_btn = ui::button(cx, "findings-bulk-fp", "False Positive", Kind::Quiet)
        .disabled(checked_n == 0)
        .on_press(|app: &mut App, _| bulk_triage(app, "false_positive"))
        .build(cx);
    let fixed_btn = ui::button(cx, "findings-bulk-fixed", "Fixed", Kind::Quiet)
        .disabled(checked_n == 0)
        .on_press(|app: &mut App, _| bulk_triage(app, "fixed"))
        .build(cx);
    let del_btn = ui::button(cx, "findings-bulk-delete", "Delete", Kind::Danger)
        .disabled(checked_n == 0)
        .on_press(|app: &mut App, _| bulk_delete(app))
        .build(cx);

    let filter_bar = ui::toolbar("findings-issues-bar", width)
        .start(Item::new(sev_select, 124.0))
        .start(Item::new(triage_select, 124.0))
        .end(
            Item::new(confirm_btn, button_w(t, "Confirm")).fold(
                3,
                MenuOption::new("Mark Confirmed")
                    .disabled(checked_n == 0)
                    .on_press(|app: &mut App, _| bulk_triage(app, "confirmed")),
            ),
        )
        .end(
            Item::new(fp_btn, button_w(t, "False Positive")).fold(
                2,
                MenuOption::new("Mark False Positive")
                    .disabled(checked_n == 0)
                    .on_press(|app: &mut App, _| bulk_triage(app, "false_positive")),
            ),
        )
        .end(
            Item::new(fixed_btn, button_w(t, "Fixed")).fold(
                1,
                MenuOption::new("Mark Fixed")
                    .disabled(checked_n == 0)
                    .on_press(|app: &mut App, _| bulk_triage(app, "fixed")),
            ),
        )
        .end(
            Item::new(del_btn, button_w(t, "Delete")).fold(
                4,
                MenuOption::new("Delete Selected")
                    .disabled(checked_n == 0)
                    .on_press(|app: &mut App, _| bulk_delete(app)),
            ),
        )
        .build(app, cx);

    if f.issues.is_empty() {
        return col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(filter_bar)
            .child(ui::divider(t))
            .child(ui::empty_state(
                cx,
                "findings-issues-empty",
                "No findings in this workspace",
                Some("Findings appear after scanner verification, autonomous PoC replay, scan ingestion, or promoting a passive alert."),
                None,
            ));
    }

    let all_visible_ids: Vec<String> = visible.iter().map(|r| r.finding.id.clone()).collect();
    let all_checked =
        !all_visible_ids.is_empty() && all_visible_ids.iter().all(|id| f.checked.contains(id));

    let list_header = ui::section_header(
        cx,
        "findings-list-head",
        &format!("Issues ({} / {})", visible.len(), f.issues.len()),
        [
            Checkbox::new("findings-select-all", "Select all")
                .state(all_checked)
                .on_change(move |app: &mut App, _, c| {
                    let on = c.is_on();
                    for id in &all_visible_ids {
                        if on {
                            app.findings.checked.insert(id.clone());
                        } else {
                            app.findings.checked.remove(id);
                        }
                    }
                })
                .build(cx),
            role::caption(t, format!("{checked_n} selected")),
        ],
    );

    let mut list_rows = col()
        .key("findings-issue-rows")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y();

    if visible.is_empty() {
        list_rows = list_rows.child(ui::empty_state(
            cx,
            "findings-filtered-empty",
            "No matching issues",
            Some("Adjust severity, triage state, or search filters."),
            None,
        ));
    } else {
        for issue in &visible {
            let id = issue.finding.id.clone();
            let id_check = id.clone();
            let selected = f.selected_id.as_deref() == Some(id.as_str());
            let is_checked = f.checked.contains(&id);
            let loc = issue.location_label();
            let meta = format!("{} · {}", issue.finding.vuln_class, loc);

            let mut item = row()
                .key(format!("findings-row-{id}"))
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, space::SM)
                .gap(space::SM)
                .align(Align::Center)
                .hover_fill(if selected {
                    color::selection(t)
                } else {
                    color::hover(t)
                })
                .on_press(move |app: &mut App| select_issue(app, id.clone()))
                .child(
                    Checkbox::new(format!("findings-chk-{id_check}"), "")
                        .state(is_checked)
                        .on_change(move |app: &mut App, _, c| {
                            if c.is_on() {
                                app.findings.checked.insert(id_check.clone());
                            } else {
                                app.findings.checked.remove(&id_check);
                            }
                        })
                        .build(cx),
                )
                .child(
                    col()
                        .min_w(0.0)
                        .grow(1.0)
                        .gap(space::XXS)
                        .child(
                            row()
                                .w_full()
                                .gap(space::XS)
                                .align(Align::Center)
                                .child(ui::tag(
                                    cx,
                                    issue.finding.severity.clone(),
                                    severity_tone(&issue.finding.severity),
                                ))
                                .child(
                                    role::body_strong(t, issue.finding.title.clone())
                                        .tooltip(issue.finding.title.clone())
                                        .min_w(0.0),
                                )
                                .child(el().grow(1.0))
                                .child(ui::tag(
                                    cx,
                                    triage_label(&issue.triage_state),
                                    triage_tone(&issue.triage_state),
                                )),
                        )
                        .child(role::caption(t, meta.clone()).tooltip(meta).min_w(0.0)),
                );
            if selected {
                item = item.fill(color::selection(t));
            }
            list_rows = list_rows.child(item).child(ui::divider(t));
        }
    }

    let search_bar = row()
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::SM)
        .child(
            ui::field(
                cx,
                "findings-search",
                "Filter issues",
                f.issues_search.clone(),
            )
            .placeholder("Search title, CWE, host, path…")
            .on_change(|app: &mut App, _, v| app.findings.issues_search = v)
            .build(cx)
            .w_full(),
        );

    let left_panel = col()
        .w_full()
        .grow(1.0)
        .h_full()
        .child(list_header)
        .child(search_bar)
        .child(ui::divider(t))
        .child(list_rows);

    let right_panel = issue_detail_panel(app, cx, size);

    let list_w = match size {
        Size::Compact => width,
        Size::Regular => 320.0,
        Size::Wide => 400.0,
    };

    let split = if size == Size::Compact {
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(col().w_full().grow(1.0).h(0.0).child(left_panel))
            .child(ui::divider(t))
            .child(col().w_full().grow(2.0).h(0.0).child(right_panel))
    } else {
        row()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(col().w(list_w).shrink(0.0).h_full().child(left_panel))
            .child(ui::vdivider(t))
            .child(col().w(0.0).grow(1.0).h_full().child(right_panel))
    };

    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(filter_bar)
        .child(ui::divider(t))
        .child(split)
}

fn issue_detail_panel(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let f = &app.findings;

    let Some(issue) = f.selected_issue() else {
        return ui::empty_state(
            cx,
            "findings-detail-empty",
            "Select an issue",
            Some(
                "Choose a finding from the list to inspect its fingerprint, PoE evidence, remediation, triage controls, and live retest history.",
            ),
            None,
        );
    };

    let rem = lookup_living_remediation(&issue.finding.vuln_class);
    let can_retest = issue
        .finding
        .poc_script
        .as_deref()
        .and_then(extract_request_from_poc)
        .is_some()
        || issue.finding.traffic_id.is_some();

    let retest_btn = ui::button(
        cx,
        "findings-retest-btn",
        if f.retest_busy {
            "Retesting…"
        } else {
            "Retest"
        },
        Kind::Primary,
    )
    .icon(Builtin::Refresh)
    .disabled(!can_retest || f.retest_busy)
    .on_press(|app: &mut App, _| retest_selected(app))
    .build(cx);

    let head = ui::section_header(cx, "findings-detail-head", "Issue Detail", [retest_btn]);

    let badges = wrap_row()
        .w_full()
        .gap(space::XS)
        .align(Align::Center)
        .child(ui::tag(
            cx,
            issue.finding.severity.clone(),
            severity_tone(&issue.finding.severity),
        ))
        .child(ui::tag(cx, issue.finding.vuln_class.clone(), Tone::Neutral))
        .child(ui::tag(
            cx,
            format!("CVSS {:.1}", issue.cvss_score),
            Tone::Warning,
        ))
        .child(ui::tag(
            cx,
            format!("PoE {}", issue.poe_level),
            Tone::Accent,
        ))
        .child(ui::tag(
            cx,
            triage_label(&issue.triage_state),
            triage_tone(&issue.triage_state),
        ))
        .child(ui::tag(
            cx,
            format!("status: {}", issue.finding.status),
            if issue.finding.status.eq_ignore_ascii_case("verified") {
                Tone::Success
            } else {
                Tone::Neutral
            },
        ));

    let fp_short: String = issue.fingerprint.chars().take(16).collect();
    let meta_line = format!(
        "{} · {} · fp:{fp_short}",
        issue.finding.id,
        issue.location_label()
    );

    // Inline triage controls
    let triage_idx = TRIAGE_STATES
        .iter()
        .position(|&s| s == f.triage_status_draft.as_str())
        .unwrap_or(0);
    let triage_select = ui::select("findings-detail-triage", "Triage state")
        .options(TRIAGE_STATES.map(triage_label))
        .selected(Some(triage_idx))
        .open(f.open_menu == Some(OpenMenu::DetailTriage))
        .on_open(|app: &mut App, open| {
            app.findings.open_menu = open.then_some(OpenMenu::DetailTriage);
        })
        .on_choose(|app: &mut App, i| {
            if let Some(&s) = TRIAGE_STATES.get(i) {
                app.findings.triage_status_draft = s.to_string();
            }
        })
        .build(cx);

    let poe_idx = POE_LEVELS
        .iter()
        .position(|&p| p == f.triage_poe_draft.as_str())
        .unwrap_or(1);
    let poe_select = ui::select("findings-detail-poe", "PoE level")
        .options(POE_LEVELS.map(|p| format!("PoE {p}")))
        .selected(Some(poe_idx))
        .open(f.open_menu == Some(OpenMenu::DetailPoe))
        .on_open(|app: &mut App, open| {
            app.findings.open_menu = open.then_some(OpenMenu::DetailPoe);
        })
        .on_choose(|app: &mut App, i| {
            if let Some(&p) = POE_LEVELS.get(i) {
                app.findings.triage_poe_draft = p.to_string();
            }
        })
        .build(cx);

    let note_field = ui::field(
        cx,
        "findings-detail-note",
        "Verification note",
        f.triage_note_draft.clone(),
    )
    .placeholder("Verification note…")
    .on_change(|app: &mut App, _, v| app.findings.triage_note_draft = v)
    .build(cx);

    let save_triage_btn = ui::button(
        cx,
        "findings-detail-save-triage",
        "Save Triage",
        Kind::Quiet,
    )
    .on_press(|app: &mut App, _| save_inline_triage(app))
    .build(cx);

    let triage_row = if size == Size::Compact {
        col()
            .w_full()
            .gap(space::SM)
            .child(
                row()
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(triage_select)
                    .child(poe_select),
            )
            .child(note_field.w_full())
            .child(save_triage_btn)
    } else {
        row()
            .w_full()
            .gap(space::SM)
            .align(Align::Center)
            .child(triage_select)
            .child(poe_select)
            .child(note_field.min_w(0.0).grow(1.0))
            .child(save_triage_btn)
    };

    // Evidence bind controls
    let bind_poe_idx = POE_LEVELS
        .iter()
        .position(|&p| p == f.bind_poe_level.as_str())
        .unwrap_or(2);
    let bind_tid_field = ui::field(
        cx,
        "findings-bind-tid",
        "Traffic ID",
        f.bind_traffic_id.clone(),
    )
    .placeholder("#ID")
    .on_change(|app: &mut App, _, v| app.findings.bind_traffic_id = v)
    .build(cx)
    .w(88.0);
    let bind_poe_select = ui::select("findings-bind-poe", "Evidence PoE")
        .options(POE_LEVELS)
        .selected(Some(bind_poe_idx))
        .open(f.open_menu == Some(OpenMenu::BindPoe))
        .on_open(|app: &mut App, open| {
            app.findings.open_menu = open.then_some(OpenMenu::BindPoe);
        })
        .on_choose(|app: &mut App, i| {
            if let Some(&p) = POE_LEVELS.get(i) {
                app.findings.bind_poe_level = p.to_string();
            }
        })
        .build(cx);
    let bind_note_field = ui::field(
        cx,
        "findings-bind-note",
        "Evidence note",
        f.bind_note.clone(),
    )
    .placeholder("Evidence note for traffic binding…")
    .on_change(|app: &mut App, _, v| app.findings.bind_note = v)
    .build(cx);
    let bind_btn = ui::button(cx, "findings-bind-btn", "Bind", Kind::Quiet)
        .on_press(|app: &mut App, _| bind_evidence(app))
        .build(cx);

    let bind_row = if size == Size::Compact {
        col()
            .w_full()
            .gap(space::SM)
            .child(
                row()
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(bind_tid_field)
                    .child(bind_poe_select),
            )
            .child(bind_note_field.w_full())
            .child(bind_btn)
    } else {
        row()
            .w_full()
            .gap(space::SM)
            .align(Align::Center)
            .child(bind_tid_field)
            .child(bind_poe_select)
            .child(bind_note_field.min_w(0.0).grow(1.0))
            .child(bind_btn)
    };

    let section = || col().w_full().pad_xy(tk.inset, tk.block).gap(space::SM);

    let mut content = col()
        .key("findings-detail-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .child(
            col()
                .w_full()
                .pad(tk.inset)
                .gap(space::SM)
                .child(badges)
                .child(
                    role::title(t, issue.finding.title.clone())
                        .tooltip(issue.finding.title.clone())
                        .min_w(0.0),
                )
                .child(
                    role::data_muted(t, meta_line.clone())
                        .tooltip(format!(
                            "{} · fingerprint {} · {}",
                            issue.finding.id, issue.fingerprint, issue.cvss_vector
                        ))
                        .min_w(0.0),
                )
                .child(role::body(t, issue.finding.summary.clone())),
        )
        .child(ui::divider(t))
        .child(
            section()
                .child(role::body_strong(
                    t,
                    format!("Living Remediation · {}", rem.vuln_class),
                ))
                .children((!rem.standard_refs.is_empty()).then(|| {
                    let refs = rem.standard_refs.join(" · ");
                    role::caption(t, refs.clone()).tooltip(refs).min_w(0.0)
                }))
                .child(role::body(t, rem.remediation))
                .children((!rem.verification_step.trim().is_empty()).then(|| {
                    let verify = format!("Verify: {}", rem.verification_step);
                    role::caption(t, verify.clone()).tooltip(verify).min_w(0.0)
                })),
        );

    if let Some(poc) = issue
        .finding
        .poc_script
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        let poc_copy = poc.to_string();
        content = content
            .child(ui::divider(t))
            .child(ui::section_header(
                cx,
                "findings-poc-head",
                "Replayable PoC",
                [ui::button(cx, "findings-copy-poc", "Copy PoC", Kind::Ghost)
                    .icon(Builtin::Copy)
                    .on_press(move |app: &mut App, act| {
                        act.copy(poc_copy.clone());
                        app.toast(Tone::Success, "Copied PoC script to clipboard.");
                    })
                    .build(cx)],
            ))
            .child(
                col()
                    .w_full()
                    .pad_xy(tk.inset, tk.block)
                    .fill(color::well(t))
                    .child(
                        role::data(t, poc.to_string())
                            .max_lines(8)
                            .tooltip(poc.to_string())
                            .min_w(0.0),
                    ),
            );
    }

    // Triage & PoE Evidence section
    let mut ev_section = section()
        .child(role::body_strong(t, "Triage & Proof-of-Evidence (PoE)"))
        .child(triage_row)
        .child(bind_row);
    for ev in &issue.evidence {
        let traffic = format!("Traffic #{}", ev.traffic_id);
        ev_section = ev_section.child(
            row()
                .key(format!("findings-evidence-{}", ev.id))
                .w_full()
                .gap(space::SM)
                .align(Align::Center)
                .child(role::data(t, traffic.clone()).tooltip(traffic).shrink(0.0))
                .child(ui::tag(cx, ev.poe_level.clone(), Tone::Neutral))
                .child(
                    role::caption(t, ev.note.clone())
                        .tooltip(ev.note.clone())
                        .min_w(0.0),
                ),
        );
    }
    content = content.child(ui::divider(t)).child(ev_section);

    // Retest history section
    let mut rt_section = section().child(role::body_strong(
        t,
        format!("Retest History ({})", issue.retests.len()),
    ));
    if issue.retests.is_empty() {
        rt_section = rt_section.child(
            role::caption(
                t,
                "No retests recorded yet. Click Retest to replay this finding under scope policy.",
            )
            .min_w(0.0),
        );
    } else {
        for rt in &issue.retests {
            let tone = match rt.verdict.as_str() {
                "fixed" => Tone::Success,
                "reproduced" => Tone::Danger,
                _ => Tone::Warning,
            };
            rt_section = rt_section.child(
                row()
                    .key(format!("findings-retest-{}", rt.id))
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(ui::tag(cx, rt.verdict.clone(), tone))
                    .child(
                        role::caption(t, rt.summary.clone())
                            .tooltip(rt.summary.clone())
                            .min_w(0.0),
                    ),
            );
        }
    }
    content = content.child(ui::divider(t)).child(rt_section);

    col().w_full().grow(1.0).h_full().child(head).child(content)
}

fn passive_view(app: &App, cx: &Cx, _size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let f = &app.findings;
    let visible = filter_passive_alerts(&f.passive_alerts, &f.passive_search);

    let search_bar = row()
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::SM)
        .gap(space::SM)
        .align(Align::Center)
        .child(
            ui::field(
                cx,
                "findings-passive-search",
                "Filter passive alerts",
                f.passive_search.clone(),
            )
            .placeholder("Filter by rule, host, path, severity…")
            .on_change(|app: &mut App, _, v| app.findings.passive_search = v)
            .build(cx)
            .min_w(0.0)
            .grow(1.0),
        )
        .child(role::caption(
            t,
            format!("{} / {} alerts", visible.len(), f.passive_alerts.len()),
        ));

    if visible.is_empty() {
        return col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(search_bar)
            .child(ui::divider(t))
            .child(ui::empty_state(
                cx,
                "findings-passive-empty",
                if f.passive_alerts.is_empty() {
                    "No passive security alerts yet"
                } else {
                    "No matching passive alerts"
                },
                Some("Proxied or replayed HTTP exchanges are automatically checked for missing security headers, permissive CORS, insecure cookies, stack traces, and exposed tokens."),
                None,
            ));
    }

    let mut rows = col()
        .key("findings-passive-list")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y();

    for alert in visible {
        let aid = alert.id;
        let loc = format!("{}{}", alert.host, alert.path);
        let action = if let Some(fid) = &alert.promoted_finding_id {
            ui::tag(cx, format!("Promoted ({fid})"), Tone::Success)
        } else {
            ui::button(
                cx,
                &format!("findings-promote-{aid}"),
                "Promote to Finding",
                Kind::Quiet,
            )
            .on_press(move |app: &mut App, _| promote_passive(app, aid))
            .build(cx)
        };

        rows = rows
            .child(
                row()
                    .key(format!("findings-passive-row-{aid}"))
                    .w_full()
                    .shrink(0.0)
                    .pad_xy(tk.inset, space::SM)
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(ui::tag(
                        cx,
                        alert.severity.clone(),
                        severity_tone(&alert.severity),
                    ))
                    .child(ui::tag(cx, alert.rule_id.clone(), Tone::Neutral))
                    .child(
                        col()
                            .min_w(0.0)
                            .grow(1.0)
                            .gap(space::XXS)
                            .child(
                                role::body_strong(t, alert.title.clone())
                                    .tooltip(alert.title.clone())
                                    .min_w(0.0),
                            )
                            .child(role::data_muted(t, loc.clone()).tooltip(loc).min_w(0.0))
                            .child(
                                role::caption(t, alert.evidence.clone())
                                    .tooltip(alert.evidence.clone())
                                    .min_w(0.0),
                            ),
                    )
                    .child(action),
            )
            .child(ui::divider(t));
    }

    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(search_bar)
        .child(ui::divider(t))
        .child(rows)
}

fn coverage_view(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let f = &app.findings;

    let surface_field = ui::field(
        cx,
        "findings-cov-surface",
        "Tested surface",
        f.cov_surface.clone(),
    )
    .placeholder("/api/v1/orders/{id}")
    .on_change(|app: &mut App, _, v| app.findings.cov_surface = v)
    .build(cx);

    let risk_field = ui::field(cx, "findings-cov-risk", "Risk area", f.cov_risk.clone())
        .placeholder("Authorization (IDOR)")
        .on_change(|app: &mut App, _, v| app.findings.cov_risk = v)
        .build(cx);

    let outcome_idx = CANONICAL_COVERAGE_OUTCOMES
        .iter()
        .position(|&o| o == f.cov_outcome.as_str())
        .unwrap_or(1);
    let outcome_select = ui::select("findings-cov-outcome", "Outcome")
        .options(
            CANONICAL_COVERAGE_OUTCOMES
                .iter()
                .map(|o| o.replace('_', " ")),
        )
        .selected(Some(outcome_idx))
        .open(f.open_menu == Some(OpenMenu::CovOutcome))
        .on_open(|app: &mut App, open| {
            app.findings.open_menu = open.then_some(OpenMenu::CovOutcome);
        })
        .on_choose(|app: &mut App, i| {
            if let Some(&o) = CANONICAL_COVERAGE_OUTCOMES.get(i) {
                app.findings.cov_outcome = o.to_string();
            }
        })
        .build(cx);

    let reason_field = ui::field(cx, "findings-cov-reason", "Note", f.cov_reason.clone())
        .placeholder("Evidence / note…")
        .on_change(|app: &mut App, _, v| app.findings.cov_reason = v)
        .build(cx);

    let record_btn = ui::button(cx, "findings-cov-record", "Record", Kind::Primary)
        .disabled(f.cov_surface.trim().is_empty())
        .on_press(|app: &mut App, _| add_coverage(app))
        .build(cx);

    let form = if size != Size::Wide {
        col()
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, space::MD)
            .gap(space::SM)
            .child(
                row()
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(surface_field.min_w(0.0).grow(1.0))
                    .child(risk_field.min_w(0.0).grow(1.0)),
            )
            .child(
                row()
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(outcome_select)
                    .child(reason_field.min_w(0.0).grow(1.0))
                    .child(record_btn),
            )
    } else {
        row()
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, space::MD)
            .gap(space::SM)
            .align(Align::Center)
            .child(surface_field.min_w(0.0).grow(1.0))
            .child(risk_field.w(180.0).shrink(0.0))
            .child(outcome_select)
            .child(reason_field.min_w(0.0).grow(1.0))
            .child(record_btn)
    };

    let list = if f.coverage.is_empty() {
        ui::empty_state(
            cx,
            "findings-cov-empty",
            "No coverage ledger entries yet",
            Some(
                "Record negative test outcomes and ruled-out surfaces so untested gaps stay visible in final reports.",
            ),
            None,
        )
    } else {
        let mut rows = col()
            .key("findings-cov-list")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .scroll_y();
        for c in &f.coverage {
            rows = rows
                .child(
                    row()
                        .key(format!("findings-cov-row-{}", c.id))
                        .w_full()
                        .shrink(0.0)
                        .pad_xy(tk.inset, space::SM)
                        .gap(space::SM)
                        .align(Align::Center)
                        .child(ui::tag(
                            cx,
                            c.outcome.replace('_', " "),
                            coverage_tone(&c.outcome),
                        ))
                        .child(
                            col()
                                .min_w(0.0)
                                .grow(1.0)
                                .gap(space::XXS)
                                .child(
                                    role::data(t, c.surface.clone())
                                        .tooltip(c.surface.clone())
                                        .min_w(0.0),
                                )
                                .child(
                                    role::caption(t, format!("{} · {}", c.risk_area, c.reason))
                                        .tooltip(format!("{} · {}", c.risk_area, c.reason))
                                        .min_w(0.0),
                                ),
                        ),
                )
                .child(ui::divider(t));
        }
        rows
    };

    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(form)
        .child(ui::divider(t))
        .child(list)
}

fn export_view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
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
        "Report filename",
        f.export_filename.clone(),
    )
    .placeholder("penta-findings.html")
    .on_change(|app: &mut App, _, v| app.findings.export_filename = v)
    .build(cx);

    let render_btn = ui::button(
        cx,
        "findings-export-render",
        if f.export_busy {
            "Rendering…"
        } else {
            "Render"
        },
        Kind::Quiet,
    )
    .disabled(f.export_busy)
    .on_press(|app: &mut App, _| {
        let fmt = app.findings.export_format;
        generate_export(app, fmt);
    })
    .build(cx);

    let copy_btn = ui::button(cx, "findings-export-copy", "Copy", Kind::Quiet)
        .icon(Builtin::Copy)
        .disabled(f.current_export().is_none())
        .on_press(copy_export)
        .build(cx);

    let save_btn = ui::button(
        cx,
        "findings-export-save",
        "Save to reports/",
        Kind::Primary,
    )
    .disabled(f.current_export().is_none() || f.export_filename.trim().is_empty())
    .on_press(|app: &mut App, _| save_export_file(app))
    .build(cx);

    let file_w = match size {
        Size::Compact => 160.0,
        Size::Regular => 220.0,
        Size::Wide => 320.0,
    };
    let fmt_w = ExportFormat::ALL
        .iter()
        .map(|f| text_w(tk.text.label.size, f.label()))
        .fold(0.0, f32::max)
        + 50.0;
    let controls_bar = ui::toolbar("findings-export-bar", width)
        .start(Item::new(fmt_select, fmt_w))
        .start(Item::new(file_field.w(file_w), file_w))
        .end(
            Item::new(render_btn, button_w(t, "Rendering…")).fold(
                2,
                MenuOption::new("Render")
                    .disabled(f.export_busy)
                    .on_press(|app: &mut App, _| {
                        let fmt = app.findings.export_format;
                        generate_export(app, fmt);
                    }),
            ),
        )
        .end(
            Item::new(copy_btn, button_w(t, "Copy") + tk.icon + space::XS).fold(
                1,
                MenuOption::new("Copy")
                    .disabled(f.current_export().is_none())
                    .on_press(copy_export),
            ),
        )
        .end(Item::new(save_btn, button_w(t, "Save to reports/")))
        .build(app, cx);

    let status_strip = {
        let mut strip = row()
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, space::SM)
            .gap(space::SM)
            .align(Align::Center)
            .child(ui::tag(cx, "Secret Redaction Gate: Active", Tone::Success));
        if let Some(preview) = f.current_export() {
            strip = strip
                .child(ui::tag(
                    cx,
                    format!("{} findings", preview.findings_count),
                    Tone::Neutral,
                ))
                .child(ui::tag(
                    cx,
                    format!("{} bytes", preview.content.len()),
                    Tone::Neutral,
                ));
            if preview.secrets_redacted > 0 {
                strip = strip.child(ui::tag(
                    cx,
                    format!("{} secret(s) redacted", preview.secrets_redacted),
                    Tone::Warning,
                ));
            }
        }
        if let Some(path) = &f.last_saved_path {
            strip = strip.child(
                role::caption(t, format!("Saved: {path}"))
                    .tooltip(path.clone())
                    .min_w(0.0)
                    .grow(1.0),
            );
        }
        strip
    };

    let preview_area = match f.current_export() {
        Some(preview) => {
            let editor = CodeEditor::new(
                "findings-export-preview",
                "Redacted export preview",
                preview.content.clone(),
            )
            .language(preview.format.code_language())
            .read_only(true);
            ui::code_editor(cx, "findings-export-preview", editor)
        }
        None => ui::empty_state(
            cx,
            "findings-export-empty",
            "Ready to export",
            Some("Choose a format and click Render to preview the secret-redacted report."),
            None,
        ),
    };

    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(controls_bar)
        .child(ui::divider(t))
        .child(status_strip)
        .child(ui::divider(t))
        .child(preview_area)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::path::Path;

    use penta_core::{
        FindingEvidenceRecord, FindingRecord, FindingTriageRecord, PassiveAlertRecord,
        TrafficRecord, WorkspaceStore,
    };

    use super::*;

    fn rendered(format: ExportFormat, content: &str) -> Result<RedactedExport, String> {
        Ok(RedactedExport {
            format,
            content: content.to_string(),
            secrets_redacted: 0,
            findings_count: 0,
        })
    }

    #[test]
    fn a_superseded_render_of_the_same_format_is_not_shown() {
        let mut s = State::default();
        let first = s.begin_export(ExportFormat::Html, 0);
        s.begin_export(ExportFormat::Markdown, 0);
        s.begin_export(ExportFormat::Html, 0);
        s.finish_export(first, rendered(ExportFormat::Html, "old"))
            .unwrap();
        assert!(s.export_busy, "the third render is still running");
        assert!(s.current_export().is_none());
    }

    #[test]
    fn changing_format_leaves_nothing_to_save_until_its_render_lands() {
        let mut s = State::default();
        let html = s.begin_export(ExportFormat::Html, 0);
        s.finish_export(html, rendered(ExportFormat::Html, "<h1>"))
            .unwrap();
        let md = s.begin_export(ExportFormat::Markdown, 0);
        assert!(s.current_export().is_none(), "pending Markdown render");
        assert!(s.finish_export(md, Err("boom".into())).is_err());
        assert!(s.current_export().is_none(), "failed Markdown render");
        assert!(s.export_filename.ends_with(".md"));
    }

    #[test]
    fn findings_enrichment_joins_triage_evidence_retests_and_location() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let tid = store
            .record_traffic(&TrafficRecord {
                id: 0,
                timestamp_ms: 1000,
                method: "GET".into(),
                host: "127.0.0.1:3000".into(),
                path: "/api/invoices/102".into(),
                status_code: 200,
                ..TrafficRecord::default()
            })
            .unwrap();

        let finding = FindingRecord {
            id: "F-IDOR-1".into(),
            title: "IDOR on /api/invoices/{id}".into(),
            severity: "high".into(),
            vuln_class: "CWE-639".into(),
            status: "verified".into(),
            asset_id: Some("origin:127.0.0.1:3000".into()),
            traffic_id: Some(tid),
            summary: "Cross-tenant invoice read.".into(),
            poc_script: Some("curl -s http://127.0.0.1:3000/api/invoices/102".into()),
            created_at_ms: 1001,
        };
        store.upsert_finding(&finding).unwrap();
        store
            .upsert_finding_triage(&FindingTriageRecord {
                finding_id: "F-IDOR-1".into(),
                fingerprint: "fp-custom-123".into(),
                poe_level: "L3".into(),
                triage_status: "confirmed".into(),
                verification_note: "Replayed with UserA token".into(),
                updated_at_ms: 1002,
            })
            .unwrap();
        store
            .bind_finding_evidence(&FindingEvidenceRecord {
                id: 0,
                finding_id: "F-IDOR-1".into(),
                traffic_id: tid,
                poe_level: "L3".into(),
                note: "Invoice response".into(),
                created_at_ms: 1003,
            })
            .unwrap();
        store
            .record_finding_retest(
                "F-IDOR-1",
                1004,
                "reproduced",
                Some(200),
                "Still 200 OK",
                None,
            )
            .unwrap();

        let rows = load_issue_rows(&store).unwrap();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.triage_state, "confirmed");
        assert_eq!(row.poe_level, "L3");
        assert_eq!(row.fingerprint, "fp-custom-123");
        assert_eq!(row.location_label(), "127.0.0.1:3000/api/invoices/102");
        assert_eq!(row.evidence.len(), 1);
        assert_eq!(row.retests.len(), 1);
        assert!(row.cvss_score > 0.0);
        assert_eq!(
            extract_request_from_poc(row.finding.poc_script.as_deref().unwrap()),
            Some((
                "GET".to_string(),
                "http://127.0.0.1:3000/api/invoices/102".to_string()
            ))
        );
    }

    #[test]
    fn issues_list_most_severe_first() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        for (id, sev, at) in [
            ("F-low", "low", 1),
            ("F-odd", "Unknown", 2),
            ("F-crit", "CRITICAL", 3),
            ("F-med", "medium", 4),
            ("F-high", "high", 5),
        ] {
            store
                .upsert_finding(&FindingRecord {
                    id: id.into(),
                    title: id.into(),
                    severity: sev.into(),
                    vuln_class: "CWE-1".into(),
                    status: "candidate".into(),
                    asset_id: None,
                    traffic_id: None,
                    summary: String::new(),
                    poc_script: None,
                    created_at_ms: at,
                })
                .unwrap();
        }
        let ids: Vec<String> = load_issue_rows(&store)
            .unwrap()
            .into_iter()
            .map(|r| r.finding.id)
            .collect();
        assert_eq!(ids, ["F-crit", "F-high", "F-med", "F-low", "F-odd"]);
    }

    #[test]
    fn redacted_export_scrubs_secrets_across_all_formats() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let leaked_token = format!("ghp_{}", "a9K2mP7xQ4vR8wN1zB6cT3yF5hJ0dL9sE2uV");
        store
            .upsert_finding(&FindingRecord {
                id: "F-SEC-1".into(),
                title: "Exposed GitHub Token".into(),
                severity: "critical".into(),
                vuln_class: "CWE-798".into(),
                status: "verified".into(),
                asset_id: Some("origin:api.example.test".into()),
                traffic_id: None,
                summary: format!("Response body leaked token {leaked_token} in JSON."),
                poc_script: Some(format!(
                    "curl -H 'Authorization: Bearer {leaked_token}' https://api.example.test/me"
                )),
                created_at_ms: 2000,
            })
            .unwrap();

        for fmt in ExportFormat::ALL {
            let exported = render_redacted_export(&store, "demo-ws", fmt).unwrap();
            assert_eq!(exported.findings_count, 1);
            assert!(
                !exported.content.contains(&leaked_token),
                "format {:?} failed to redact secret",
                fmt
            );
            assert!(
                exported.secrets_redacted > 0,
                "format {:?} should report redacted secret count > 0",
                fmt
            );
        }

        // Report path traversal guard
        let ws = Path::new("/tmp/ws");
        assert!(validated_report_path(ws, "penta-report.html").is_ok());
        assert!(validated_report_path(ws, "penta-report.sarif").is_ok());
        assert!(validated_report_path(ws, "../escape.html").is_err());
        assert!(validated_report_path(ws, "bad.exe").is_err());
    }

    #[test]
    fn passive_alert_promotion_creates_finding_evidence_and_deduplicates() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let tid = store
            .record_traffic(&TrafficRecord {
                id: 0,
                timestamp_ms: 3000,
                method: "GET".into(),
                host: "app.example.test".into(),
                path: "/users/101".into(),
                status_code: 200,
                ..TrafficRecord::default()
            })
            .unwrap();

        store
            .record_passive_alert(&PassiveAlertRecord {
                id: 0,
                traffic_id: Some(tid),
                rule_id: "missing-csp".into(),
                severity: "medium".into(),
                title: "Missing Content-Security-Policy Header".into(),
                host: "app.example.test".into(),
                path: "/users/101".into(),
                evidence: "Response lacked Content-Security-Policy header".into(),
                promoted_finding_id: None,
                created_at_ms: 3001,
            })
            .unwrap();
        let alert_id = store.list_passive_alerts(10).unwrap()[0].id;

        let (finding, created) = promote_passive_alert_in_store(&store, alert_id).unwrap();
        assert!(created);
        assert_eq!(finding.vuln_class, "missing-csp");
        assert_eq!(store.list_findings().unwrap().len(), 1);
        assert_eq!(
            store
                .list_finding_evidence(Some(&finding.id))
                .unwrap()
                .len(),
            1
        );
        let alerts = store.list_passive_alerts(10).unwrap();
        assert_eq!(
            alerts[0].promoted_finding_id.as_deref(),
            Some(finding.id.as_str())
        );

        // A second passive alert on a sibling numeric ID path (/users/202) produces a distinct
        // alert row but collapses to the exact same normalized finding fingerprint (/users/{id}).
        let tid2 = store
            .record_traffic(&TrafficRecord {
                id: 0,
                timestamp_ms: 3001,
                method: "GET".into(),
                host: "app.example.test".into(),
                path: "/users/202".into(),
                status_code: 200,
                ..TrafficRecord::default()
            })
            .unwrap();
        store
            .record_passive_alert(&PassiveAlertRecord {
                id: 0,
                traffic_id: Some(tid2),
                rule_id: "missing-csp".into(),
                severity: "medium".into(),
                title: "Missing Content-Security-Policy Header".into(),
                host: "app.example.test".into(),
                path: "/users/202".into(),
                evidence: "Duplicate alert on sibling user ID".into(),
                promoted_finding_id: None,
                created_at_ms: 3002,
            })
            .unwrap();
        let dup_alert_id = store
            .list_passive_alerts(10)
            .unwrap()
            .into_iter()
            .find(|a| a.id != alert_id)
            .unwrap()
            .id;
        let (reused, created_second) =
            promote_passive_alert_in_store(&store, dup_alert_id).unwrap();
        assert!(!created_second);
        assert_eq!(reused.id, finding.id);
        assert_eq!(store.list_findings().unwrap().len(), 1);
    }

    #[test]
    fn coverage_entry_validation_enforces_canonical_outcomes() {
        let ok = validate_coverage_entry(
            "cov-1".into(),
            "/api/orders".into(),
            "IDOR".into(),
            "no_issue_found",
            String::new(),
            "Verified 403".into(),
        );
        assert!(ok.is_ok());

        let bad_outcome = validate_coverage_entry(
            "cov-2".into(),
            "/api/orders".into(),
            "IDOR".into(),
            "made_up_outcome",
            String::new(),
            String::new(),
        );
        assert!(bad_outcome.is_err());

        let empty_surface = validate_coverage_entry(
            "cov-3".into(),
            "   ".into(),
            "IDOR".into(),
            "ruled_out",
            String::new(),
            String::new(),
        );
        assert!(empty_surface.is_err());
    }
}
