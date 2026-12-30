//! What the Review section does: reads the saved findings of a folder or a range, scans it,
//! imports and exports SARIF, runs Opengrep, opens a file, and records what the reviewer
//! decides about a finding. Reads, scans and writes run off the UI thread; a result is applied
//! only if nothing changed what it was made for in the meantime.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use domain::review::{
    self as engine, DismissReason, MAX_SARIF_BYTES, ReviewFinding, Triage, TriageState,
};
use domain::{FileChangeKind, FindingRecord, VerdictSource};
use policy::WorkspaceRoot;

use super::state::{Item, Job, Load, Modal, Source, Summary};
use super::syntax;
use super::*;

/// The most bytes of a file the viewer reads, and the most lines it shows.
pub(super) const MAX_VIEW_BYTES: u64 = 2 * 1024 * 1024;
pub(super) const MAX_VIEW_LINES: usize = 50_000;
/// The most files a folder is listed to (the confined listing's own bound is lower or equal).
const MAX_LIST_FILES: usize = 10_000;
/// The default name of an exported report.
pub(super) const DEFAULT_SARIF: &str = "penta-review.sarif";
/// The longest triage note kept, in characters (the store's own limit is 16 KiB of bytes).
pub(super) const MAX_NOTE_CHARS: usize = 4000;

/// The folder under review: the one that was opened, else the one typed.
pub(super) fn root_of(st: &State) -> Option<PathBuf> {
    st.opened_repo_root.clone().or_else(|| {
        let t = st.repo_path.trim();
        (!t.is_empty()).then(|| PathBuf::from(t))
    })
}

/// The range being reviewed, when the source is one.
fn range_of(st: &State) -> Result<Option<(String, String)>, String> {
    if st.review.source == Source::Folder {
        return Ok(None);
    }
    let (b, h) = (
        st.diff_base_ref.trim().to_string(),
        st.diff_head_ref.trim().to_string(),
    );
    if b.is_empty() || h.is_empty() {
        return Err(crate::i18n::text("code.scan.both_ends"));
    }
    Ok(Some((b, h)))
}

/// Everything a read or a scan brings back.
pub(super) struct Loaded {
    pub(super) root: PathBuf,
    pub(super) files: Vec<String>,
    pub(super) items: Vec<Item>,
    pub(super) triage: HashMap<String, Triage>,
    pub(super) excluded: HashSet<String>,
    pub(super) summary: Option<Summary>,
}

/// The key the findings of a folder (or of a range in it) are stored under. Every save and
/// every load of the current source takes it from here.
fn scope_key(root_key: &str, range: Option<&(String, String)>) -> String {
    match range {
        None => root_key.to_string(),
        Some((b, h)) => format!("{root_key}#{b}..{h}"),
    }
}

/// [`scope_key`] for `root` as the confined repository reports it, the way a load names it.
fn scope_of(root: &Path, range: Option<&(String, String)>) -> Result<String, String> {
    let repo = ConfinedRepo::open(root).map_err(|e| e.to_string())?;
    Ok(scope_key(&repo.root_path().display().to_string(), range))
}

/// Reads the folder's (or the range's) files and the findings kept for it, scanning first when
/// `scan`. Run off the UI thread.
pub(super) fn load_blocking(
    root: &Path,
    range: Option<(String, String)>,
    store: Option<&domain::WorkspaceStore>,
    scan: bool,
    cancel: &AtomicBool,
    now_ms: i64,
) -> Result<Loaded, String> {
    let repo = ConfinedRepo::open(root).map_err(|e| e.to_string())?;
    let root = repo.root_path().to_path_buf();
    let root_key = root.display().to_string();
    let (files, diff) = match &range {
        None => (
            repo.list_files(MAX_LIST_FILES).map_err(|e| e.to_string())?,
            None,
        ),
        Some((base, head)) => {
            let diff = repo.git_diff(base, head).map_err(|e| e.to_string())?;
            let files = diff
                .files
                .iter()
                .filter(|f| !f.is_binary && f.change_kind != FileChangeKind::Deleted)
                .map(|f| f.path.clone())
                .collect();
            (files, Some(diff))
        }
    };
    let scope = scope_key(&root_key, range.as_ref());
    let mut summary = None;
    if scan {
        let report = engine::scan_files(&repo, &files, cancel);
        let mut found = report.findings;
        if let Some(d) = &diff {
            engine::mark_in_diff(&mut found, &engine::changed_lines(d));
            found.extend(engine::removed_guard_findings(d));
        }
        if report.cancelled {
            return Err("The scan was cancelled.".to_string());
        }
        let fixed = match store {
            Some(s) => s
                .save_review_scan(&scope, "builtin", &found, now_ms, &|file| {
                    // In a range only its files are asked for; in a folder, every file that
                    // is there.
                    !report.read.contains(file)
                        && match &diff {
                            // Also a file git calls binary, which is not among those scanned.
                            Some(diff) => diff.files.iter().any(|changed| {
                                changed.change_kind != FileChangeKind::Deleted
                                    && changed.path == file
                            }),
                            None => repo.holds(file),
                        }
                })
                .map_err(|e| e.to_string())?,
            None => 0,
        };
        summary = Some(Summary {
            scanned: report.scanned,
            skipped_total: report.skipped_total,
            skipped: report.skipped,
            truncated: report.truncated,
            fixed,
            changed_files: diff.as_ref().map(|d| d.files.len()),
            left_out: None,
        });
    }
    let (items, triage, excluded) = match store {
        Some(s) => (
            s.list_review_findings(&scope, true)
                .map_err(|e| e.to_string())?
                .into_iter()
                .map(|(f, fixed)| Item { f, fixed })
                .collect(),
            s.list_review_triage(&root_key).map_err(|e| e.to_string())?,
            s.list_review_excluded_files(&root_key)
                .map_err(|e| e.to_string())?
                .into_iter()
                .collect(),
        ),
        None => (Vec::new(), HashMap::new(), HashSet::new()),
    };
    Ok(Loaded {
        root,
        files,
        items,
        triage,
        excluded,
        summary,
    })
}

/// Puts a read or a scan into the section. `keep_summary` leaves the last scan's summary
/// (a plain read, a triage change).
pub(super) fn apply(app: &mut App, loaded: Loaded) {
    let st = &mut app.code_review;
    st.opened_repo_root = Some(loaded.root);
    if let Some(sum) = loaded.summary {
        st.review.summary = Some(sum);
    }
    st.review
        .apply(loaded.files, loaded.items, loaded.triage, loaded.excluded);
}

/// Reads what is kept for the folder or range, and its files (no scan).
pub(super) fn load_action(app: &mut App) {
    start(app, false);
}

/// Scans the folder or range with the built-in rules.
pub(super) fn scan_action(app: &mut App) {
    start(app, true);
}

fn start(app: &mut App, scan: bool) {
    if app.code_review.review.job.is_some() {
        return;
    }
    let Some(root) = root_of(&app.code_review) else {
        app.code_review.review.error = Some(app.text("code.scan.no_folder"));
        return;
    };
    let range = match range_of(&app.code_review) {
        Ok(r) => r,
        Err(e) => {
            app.code_review.review.error = Some(e);
            return;
        }
    };
    let store = app.host.as_ref().map(|h| h.store.clone());
    let r = &mut app.code_review.review;
    r.gen_ += 1;
    let gen_ = r.gen_;
    r.job = Some(if scan { Job::Scan } else { Job::Load });
    r.error = None;
    let now = now_ms();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                load_blocking(
                    &root,
                    range,
                    store.as_ref(),
                    scan,
                    &AtomicBool::new(false),
                    now,
                )
            })
            .await
            .map_err(|e| e.to_string())?
        },
        move |app, act, res| {
            if app.code_review.review.gen_ != gen_ {
                return;
            }
            app.code_review.review.job = None;
            match res {
                Ok(loaded) => {
                    let (n, fixed) = (
                        loaded.items.iter().filter(|i| !i.fixed).count(),
                        loaded.summary.as_ref().map_or(0, |s| s.fixed),
                    );
                    apply(app, loaded);
                    if scan {
                        let findings =
                            app.plural("code.count.findings", n as f64, &[("count", &n)]);
                        let done = if fixed > 0 {
                            app.format(
                                "code.scan.done_fixed",
                                &[("findings", &findings), ("fixed", &fixed)],
                            )
                        } else {
                            app.format("code.scan.done", &[("findings", &findings)])
                        };
                        app.toast(Tone::Success, done);
                    }
                    if let Some((file, line)) = app.code_review.review.pending_file.take() {
                        open_file(app, act, file, line);
                    }
                }
                Err(e) => {
                    app.code_review.review.pending_file = None;
                    app.code_review.review.error = Some(e);
                }
            }
        },
    );
}

/// The source changed (Folder or Range): what was shown is not what is reviewed now.
pub(super) fn set_source(app: &mut App, source: Source) {
    let r = &mut app.code_review.review;
    if r.source == source {
        return;
    }
    r.source = source;
    reset_view(app);
    load_action(app);
}

/// Forgets the selection and the open file, ahead of reading another folder or range.
pub(super) fn reset_view(app: &mut App) {
    let r = &mut app.code_review.review;
    r.gen_ += 1;
    r.job = None;
    r.selected = None;
    r.step = None;
    r.viewer = Default::default();
    r.error = None;
    r.summary = None;
}

/// Opens `file` in the viewer with `line` in view: at once when it is shown, else once read.
pub(super) fn open_file(app: &mut App, act: &mut Act, file: String, line: Option<u32>) {
    let v = &app.code_review.review.viewer;
    if v.file.as_deref() == Some(file.as_str()) && v.load == Load::Ready {
        if let Some(line) = line {
            scroll_to_line(app, act, line);
        }
        return;
    }
    let Some(root) = root_of(&app.code_review) else {
        return;
    };
    let r = &mut app.code_review.review;
    r.viewer.gen_ += 1;
    let gen_ = r.viewer.gen_;
    r.viewer.file = Some(file.clone());
    r.viewer.load = Load::Loading;
    r.viewer.doc = None;
    r.viewer.pending = line;
    r.viewer.selection = None;
    r.rebuild_rows();
    app.code_review.ann_file_path = file.clone();
    let path = file.clone();
    let words = crate::i18n::words();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || read_doc(&root, &path, &words))
                .await
                .map_err(|e| e.to_string())?
        },
        move |app, act, res| {
            let r = &mut app.code_review.review;
            if r.viewer.gen_ != gen_ {
                return;
            }
            match res {
                Ok(doc) => {
                    r.viewer.doc = Some(Arc::new(doc));
                    r.viewer.load = Load::Ready;
                    r.rebuild_rows();
                    if let Some(line) = app.code_review.review.viewer.pending.take() {
                        scroll_to_line(app, act, line);
                    }
                }
                Err(e) => {
                    r.viewer.load = Load::Failed(e);
                    r.viewer.pending = None;
                    r.rebuild_rows();
                }
            }
        },
    );
}

/// Reads `file` under `root` for the viewer, coloured. Run off the UI thread.
pub(super) fn read_doc(root: &Path, file: &str, words: &weft::Strings) -> Result<Doc, String> {
    let repo = ConfinedRepo::open(root).map_err(|e| e.to_string())?;
    let bytes = repo
        .read_file_bytes_with_limit(file, MAX_VIEW_BYTES)
        .map_err(|e| match e {
            domain::CodeReviewError::FileTooLarge { .. } => words.format(
                "code.viewer.too_large",
                &[("file", &file), ("mib", &(MAX_VIEW_BYTES / (1024 * 1024)))],
            ),
            other => other.to_string(),
        })?;
    let text = String::from_utf8(bytes)
        .map_err(|_| words.format("code.viewer.not_utf8", &[("file", &file)]))?;
    let mut text = ui::text::sanitize_display(text);
    let mut cut = false;
    if let Some((at, _)) = text.match_indices('\n').nth(MAX_VIEW_LINES) {
        text.truncate(at);
        cut = true;
    }
    let runs = syntax::highlight(file, &text);
    Ok(Doc::new(file.to_string(), text, runs, cut))
}

/// Brings `line` of the open file into the middle of the viewer.
pub(super) fn scroll_to_line(app: &App, act: &mut Act, line: u32) {
    let v = &app.code_review.review.viewer;
    if let Some(&row) = v.line_row.get(line.saturating_sub(1) as usize) {
        act.scroll_center_row(viewer::LIST_KEY, row as usize);
    }
}

// ---- Choosing -----------------------------------------------------------------------------

/// Chooses finding `fingerprint`: its file opens with its line in view.
pub(super) fn select_finding(app: &mut App, act: &mut Act, fingerprint: String) {
    let r = &mut app.code_review.review;
    let Some((file, line)) = r.item(&fingerprint).map(|i| (i.f.file.clone(), i.f.line)) else {
        return;
    };
    r.selected = Some(fingerprint);
    r.step = None;
    r.rebuild_rows();
    open_file(app, act, file, Some(line));
}

/// Goes to step `step` of the chosen finding's trace, in whatever file it is.
pub(super) fn select_step(app: &mut App, act: &mut Act, step: usize) {
    let r = &mut app.code_review.review;
    let Some(t) = r
        .selected_item()
        .and_then(|i| i.f.trace.get(step))
        .map(|t| (t.file.clone(), t.line))
    else {
        return;
    };
    r.step = Some(step);
    r.rebuild_rows();
    open_file(app, act, t.0, Some(t.1));
}

/// Opens or folds a folder of the tree.
pub(super) fn toggle_fold(app: &mut App, path: &str) {
    let r = &mut app.code_review.review;
    if !r.folds.remove(path) {
        r.folds.insert(path.to_string());
    }
    r.rebuild_tree();
}

/// The filters or the text filter changed.
pub(super) fn refilter(app: &mut App) {
    app.code_review.review.refresh();
}

// ---- Deciding -----------------------------------------------------------------------------

/// Records what the reviewer decided about `fingerprint`; the screen follows at once, the store
/// next. A failed write is said in the pane.
pub(super) fn set_triage(
    app: &mut App,
    fingerprint: &str,
    state: TriageState,
    reason: Option<DismissReason>,
    note: &str,
) {
    let Some(root) = root_of(&app.code_review) else {
        return;
    };
    let r = &mut app.code_review.review;
    let linked = r.linked(fingerprint).map(str::to_string);
    let note: String = note.chars().take(MAX_NOTE_CHARS).collect();
    let triage = Triage {
        state,
        reason: (state == TriageState::Dismissed)
            .then_some(reason)
            .flatten(),
        note,
        linked_finding_id: linked,
        updated_at_ms: now_ms(),
    };
    r.triage.insert(fingerprint.to_string(), triage.clone());
    r.refresh();
    persist(app, root, fingerprint.to_string(), triage);
}

fn persist(app: &mut App, root: PathBuf, fingerprint: String, triage: Triage) {
    let Some(store) = app.host.as_ref().map(|h| h.store.clone()) else {
        return;
    };
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                store
                    .set_review_triage(&root.display().to_string(), &fingerprint, &triage)
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res: Result<(), String>| {
            if let Err(e) = res {
                app.code_review.review.error =
                    Some(app.format("code.scan.decision_lost", &[("e", &e)]));
            }
        },
    );
}

pub(super) fn confirm(app: &mut App, fingerprint: &str) {
    let (note, reason) = existing(app, fingerprint);
    set_triage(app, fingerprint, TriageState::Confirmed, reason, &note);
}

pub(super) fn reopen(app: &mut App, fingerprint: &str) {
    set_triage(app, fingerprint, TriageState::Open, None, "");
}

fn existing(app: &App, fingerprint: &str) -> (String, Option<DismissReason>) {
    app.code_review
        .review
        .triage
        .get(fingerprint)
        .map_or((String::new(), None), |t| (t.note.clone(), t.reason))
}

/// Opens the dismiss dialog on `fingerprint`.
pub(super) fn ask_dismiss(app: &mut App, fingerprint: &str) {
    let (note, reason) = existing(app, fingerprint);
    let r = &mut app.code_review.review;
    r.reason = reason
        .and_then(|x| DismissReason::ALL.iter().position(|y| *y == x))
        .unwrap_or(0);
    r.reason_open = false;
    r.note = note;
    r.note_error = None;
    r.dialog = Some(Modal::Dismiss(fingerprint.to_string()));
}

pub(super) fn submit_dismiss(app: &mut App) {
    let Some(Modal::Dismiss(fp)) = app.code_review.review.dialog.clone() else {
        return;
    };
    let (reason, note) = {
        let r = &app.code_review.review;
        (r.reason(), r.note.clone())
    };
    if note.chars().count() > MAX_NOTE_CHARS {
        app.code_review.review.note_error =
            Some(app.format("code.scan.note_long", &[("max", &MAX_NOTE_CHARS)]));
        return;
    }
    set_triage(app, &fp, TriageState::Dismissed, Some(reason), &note);
    app.code_review.review.dialog = None;
}

// ---- Linking a Penta finding --------------------------------------------------------------

/// The id the Penta finding made from `fingerprint` has: the same finding always gets the same.
pub(super) fn penta_finding_id(fingerprint: &str) -> String {
    format!("CR-{}", fingerprint.chars().take(12).collect::<String>())
}

/// A Penta finding for `f`.
pub(super) fn penta_finding(f: &ReviewFinding, at_ms: i64) -> FindingRecord {
    let title = engine::rule_info(&f.rule_id).map_or(f.rule_id.as_str(), |r| r.title);
    let mut summary = format!("{}\n\n{}:{}:{}", f.message, f.file, f.line, f.col);
    for (i, s) in f.trace.iter().enumerate() {
        summary.push_str(&format!("\n{}. {}:{} {}", i + 1, s.file, s.line, s.message));
    }
    FindingRecord {
        id: penta_finding_id(&f.fingerprint),
        title: format!("{title} in {}:{}", f.file, f.line),
        severity: match f.level {
            engine::Level::Error => "high",
            engine::Level::Warning => "medium",
            engine::Level::Note => "low",
        }
        .to_string(),
        vuln_class: f.cwe.clone().unwrap_or_else(|| f.rule_id.clone()),
        status: "candidate".to_string(),
        asset_id: None,
        traffic_id: None,
        summary,
        poc_script: None,
        created_at_ms: at_ms,
    }
}

/// Creates the Penta finding for `fingerprint` (once: pressing again finds it made) and links it.
pub(super) fn create_penta_finding(app: &mut App, fingerprint: &str) {
    let Some(item) = app.code_review.review.item(fingerprint).cloned() else {
        return;
    };
    let Some(store) = app.host.as_ref().map(|h| h.store.clone()) else {
        return;
    };
    let record = penta_finding(&item.f, now_ms());
    let fp = fingerprint.to_string();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                // A finding already made (and perhaps since edited) is kept as it is.
                if store
                    .get_finding(&record.id)
                    .map_err(|e| e.to_string())?
                    .is_none()
                {
                    store
                        .upsert_finding(&record, VerdictSource::Scan)
                        .map_err(|e| e.to_string())?;
                }
                Ok::<_, String>(record.id)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        move |app, _, res| match res {
            Ok(id) => {
                link(app, &fp, &id);
                app.toast(
                    Tone::Success,
                    app.format("code.scan.finding_made", &[("id", &id)]),
                );
            }
            Err(e) => {
                app.code_review.review.error =
                    Some(app.format("code.scan.finding_lost", &[("e", &e)]));
            }
        },
    );
}

/// Records that `fingerprint` is the Penta finding `id`.
pub(super) fn link(app: &mut App, fingerprint: &str, id: &str) {
    let Some(root) = root_of(&app.code_review) else {
        return;
    };
    let r = &mut app.code_review.review;
    let mut triage = r
        .triage
        .get(fingerprint)
        .cloned()
        .unwrap_or_else(|| Triage::open(now_ms()));
    triage.linked_finding_id = Some(id.to_string());
    triage.updated_at_ms = now_ms();
    r.triage.insert(fingerprint.to_string(), triage.clone());
    r.refresh();
    persist(app, root, fingerprint.to_string(), triage);
}

/// Opens the Link dialog: the Penta findings to choose from.
pub(super) fn ask_link(app: &mut App, fingerprint: &str) {
    let Some(store) = app.host.as_ref().map(|h| h.store.clone()) else {
        return;
    };
    let r = &mut app.code_review.review;
    r.dialog = Some(Modal::Link(fingerprint.to_string()));
    r.link_choices.clear();
    r.link_pick = None;
    r.link_open = false;
    r.note_error = None;
    let fp = fingerprint.to_string();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || store.list_findings().map_err(|e| e.to_string()))
                .await
                .map_err(|e| e.to_string())?
        },
        move |app, _, res| {
            let r = &mut app.code_review.review;
            if r.dialog != Some(Modal::Link(fp)) {
                return;
            }
            match res {
                Ok(all) => {
                    r.link_choices = all
                        .into_iter()
                        .take(500)
                        .map(|f| {
                            let words = format!("{} · {}", f.id, truncate_chars(&f.title, 60));
                            (f.id, words)
                        })
                        .collect();
                }
                Err(e) => r.note_error = Some(e),
            }
        },
    );
}

pub(super) fn submit_link(app: &mut App) {
    let Some(Modal::Link(fp)) = app.code_review.review.dialog.clone() else {
        return;
    };
    let pick = {
        let r = &app.code_review.review;
        r.link_pick
            .and_then(|i| r.link_choices.get(i))
            .map(|c| c.0.clone())
    };
    match pick {
        Some(id) => {
            link(app, &fp, &id);
            app.code_review.review.dialog = None;
        }
        None => app.code_review.review.note_error = Some(app.text("code.scan.pick_link")),
    }
}

// ---- Keeping a file from the model --------------------------------------------------------

pub(super) fn toggle_excluded(app: &mut App, file: &str) {
    let Some(root) = root_of(&app.code_review) else {
        return;
    };
    let Some(store) = app.host.as_ref().map(|h| h.store.clone()) else {
        return;
    };
    // A file whose name says it holds secrets is kept from the model whatever is chosen.
    let r = &mut app.code_review.review;
    let now_excluded = !r.excluded.contains(file);
    if now_excluded {
        r.excluded.insert(file.to_string());
    } else {
        r.excluded.remove(file);
    }
    r.viewer.rev = r.viewer.rev.wrapping_add(1);
    let file = file.to_string();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                store
                    .set_review_file_excluded(&root.display().to_string(), &file, now_excluded)
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res: Result<(), String>| {
            if let Err(e) = res {
                app.code_review.review.error =
                    Some(app.format("code.scan.mark_lost", &[("e", &e)]));
            }
        },
    );
}

// ---- SARIF --------------------------------------------------------------------------------

pub(super) fn ask_import(app: &mut App) {
    let r = &mut app.code_review.review;
    r.sarif_error = None;
    if r.sarif_path.trim().is_empty() {
        r.sarif_path = String::new();
    }
    r.dialog = Some(Modal::ImportSarif);
}

pub(super) fn ask_export(app: &mut App) {
    let r = &mut app.code_review.review;
    r.sarif_error = None;
    if r.sarif_path.trim().is_empty() {
        r.sarif_path = DEFAULT_SARIF.to_string();
    }
    r.dialog = Some(Modal::ExportSarif);
}

/// Imports the SARIF file named in the dialog (a path inside the folder under review).
pub(super) fn import_action(app: &mut App) {
    let Some(root) = root_of(&app.code_review) else {
        app.code_review.review.sarif_error = Some(app.text("code.scan.open_first"));
        return;
    };
    let rel = app.code_review.review.sarif_path.trim().to_string();
    if rel.is_empty() {
        app.code_review.review.sarif_error = Some(app.text("code.sarif.enter_path"));
        return;
    }
    if app.code_review.review.job.is_some() {
        return;
    }
    let store = app.host.as_ref().map(|h| h.store.clone());
    let range = match range_of(&app.code_review) {
        Ok(r) => r,
        Err(e) => {
            app.code_review.review.sarif_error = Some(e);
            return;
        }
    };
    let r = &mut app.code_review.review;
    r.job = Some(Job::Import);
    r.sarif_error = None;
    r.gen_ += 1;
    let gen_ = r.gen_;
    let now = now_ms();
    let words = crate::i18n::words();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let jail = WorkspaceRoot::open(&root).map_err(|e| e.to_string())?;
                let bytes = jail
                    .read_bytes(&rel, MAX_SARIF_BYTES as u64)
                    .map_err(|e| format!("{rel}: {e}"))?;
                let text = String::from_utf8(bytes)
                    .map_err(|_| words.format("code.sarif.not_utf8", &[("file", &rel)]))?;
                let import = engine::parse_sarif(&text, Some(&root)).map_err(|e| e.to_string())?;
                let loaded = persist_import(
                    &root,
                    range,
                    store.as_ref(),
                    &sarif_source(&import.tool, &rel),
                    &import,
                    now,
                )?;
                Ok::<_, String>((loaded, import.tool, import.left_out))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        move |app, _, res| {
            if app.code_review.review.gen_ != gen_ {
                return;
            }
            app.code_review.review.job = None;
            match res {
                Ok((loaded, tool, left_out)) => {
                    let tool = ident(&tool);
                    let n = loaded.items.iter().filter(|i| !i.fixed).count();
                    apply(app, loaded);
                    let r = &mut app.code_review.review;
                    r.dialog = None;
                    if left_out > 0
                        && let Some(sum) = r.summary.as_mut()
                    {
                        sum.left_out = Some((left_out, tool.clone()));
                    }
                    app.toast(
                        Tone::Success,
                        app.format("code.sarif.imported", &[("tool", &tool), ("count", &n)]),
                    );
                }
                Err(e) => app.code_review.review.sarif_error = Some(e),
            }
        },
    );
}

/// The source an imported SARIF file is kept as: its tool and its path in the folder, so a
/// second file naming the same tool never replaces the first, and importing a file again
/// replaces only its own findings.
fn sarif_source(tool: &str, rel: &str) -> String {
    let rel = rel.trim().trim_start_matches("./");
    format!("sarif:{tool}:{rel}")
}

/// Keeps an imported report's findings as the source `source_key`, with fingerprints that are
/// that source's own, and reads the whole section back. The report's suppressions are shown,
/// never applied as a decision.
fn persist_import(
    root: &Path,
    range: Option<(String, String)>,
    store: Option<&domain::WorkspaceStore>,
    source_key: &str,
    import: &engine::SarifImport,
    now: i64,
) -> Result<Loaded, String> {
    // The report's own words never decide what we hold: its results are told apart by the
    // file they came from, and its suppressions are shown as what it says, not applied.
    let mut findings = import.findings.clone();
    // Every Opengrep rule has a source of its own and they share one qualifier, so that
    // decisions taken before stay.
    let opengrep = source_key.starts_with("opengrep:");
    let qualifier = if opengrep { "opengrep" } else { source_key };
    for f in &mut findings {
        engine::qualify_fingerprint(qualifier, f);
    }
    if let Some(store) = store {
        let repo = ConfinedRepo::open(root).map_err(|e| e.to_string())?;
        let scope = scope_of(root, range.as_ref())?;
        store
            .save_review_scan(&scope, source_key, &findings, now, &|file| {
                // A report from a file does not say what its tool read.
                opengrep && engine::unreadable(&repo, file)
            })
            .map_err(|e| e.to_string())?;
    }
    load_blocking(root, range, store, false, &AtomicBool::new(false), now)
}

/// The SARIF report as it is written. A finding's words can quote a request, so they are
/// masked before the report escapes them; findings that cannot be masked are not written.
fn sarif_report(findings: &[ReviewFinding], triage: &HashMap<String, Triage>) -> String {
    let scanner = protect::SecretScanner::new();
    let findings = scanner
        .redact_safe_strings(&findings.to_vec())
        .map_or_else(|_| Vec::new(), |(safe, _)| safe);
    let triage = scanner
        .redact_safe_strings(triage)
        .map_or_else(|_| HashMap::new(), |(safe, _)| safe);
    scanner
        .redact_safe(&engine::export_sarif(&findings, &triage))
        .0
}

/// Writes the report of the findings that are still reported to the path in the dialog.
pub(super) fn export_action(app: &mut App) {
    let Some(root) = root_of(&app.code_review) else {
        app.code_review.review.sarif_error = Some(app.text("code.scan.open_first"));
        return;
    };
    let rel = app.code_review.review.sarif_path.trim().to_string();
    if rel.is_empty() {
        app.code_review.review.sarif_error = Some(app.text("code.sarif.enter_target"));
        return;
    }
    let r = &mut app.code_review.review;
    let findings: Vec<ReviewFinding> = r
        .items
        .iter()
        .filter(|i| !i.fixed)
        .map(|i| i.f.clone())
        .collect();
    let triage = r.triage.clone();
    r.job = Some(Job::Export);
    r.sarif_error = None;
    r.gen_ += 1;
    let gen_ = r.gen_;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let text = sarif_report(&findings, &triage);
                let jail = WorkspaceRoot::open(&root).map_err(|e| e.to_string())?;
                jail.write_bytes_atomic(&rel, text.as_bytes())
                    .map_err(|e| format!("{rel}: {e}"))?;
                Ok::<_, String>((rel, findings.len()))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        move |app, _, res| {
            if app.code_review.review.gen_ != gen_ {
                return;
            }
            app.code_review.review.job = None;
            match res {
                Ok((rel, n)) => {
                    app.code_review.review.dialog = None;
                    let findings = app.plural("code.count.findings", n as f64, &[("count", &n)]);
                    app.toast(
                        Tone::Success,
                        app.format(
                            "code.sarif.wrote",
                            &[("findings", &findings), ("file", &rel)],
                        ),
                    );
                }
                Err(e) => app.code_review.review.sarif_error = Some(e),
            }
        },
    );
}

// ---- Opengrep -----------------------------------------------------------------------------

/// Runs the rule in the Rules section with Opengrep or Semgrep, if either is installed, and
/// adds what it reports to the findings.
pub(super) fn run_opengrep_action(app: &mut App) {
    let Some((rule, source_key)) = app
        .code_review
        .generated_rule
        .as_ref()
        .map(|r| (r.yaml.clone(), format!("opengrep:{}", r.rule_id)))
    else {
        app.code_review.variant_error = Some(app.text("code.opengrep.no_rule"));
        return;
    };
    let Some(root) = root_of(&app.code_review) else {
        app.code_review.variant_error = Some(app.text("code.scan.open_first"));
        return;
    };
    if app.code_review.review.job.is_some() {
        return;
    }
    let store = app.host.as_ref().map(|h| h.store.clone());
    let range = match range_of(&app.code_review) {
        Ok(r) => r,
        Err(e) => {
            app.code_review.variant_error = Some(e);
            return;
        }
    };
    let r = &mut app.code_review.review;
    r.job = Some(Job::Opengrep);
    r.opengrep_hint = None;
    app.code_review.variant_error = None;
    app.code_review.review.gen_ += 1;
    let gen_ = app.code_review.review.gen_;
    let now = now_ms();
    let data_dir = app.host.as_ref().map(|h| h.workspace_dir.clone());
    let words = crate::i18n::words();
    app.spawn(
        async move {
            let found = tokio::task::spawn_blocking(opengrep::find)
                .await
                .map_err(|e| e.to_string())?;
            let Some((name, program)) = found else {
                return Err(words.get("code.opengrep.install").to_string());
            };
            let canon = root.canonicalize().unwrap_or_else(|_| root.clone());
            let deny = opengrep::denied_folders(&canon, data_dir.as_deref());
            let import = opengrep::run(&program, &canon, &rule, &deny, &words).await?;
            let n = import.findings.len();
            let loaded = tokio::task::spawn_blocking(move || {
                persist_import(&canon, range, store.as_ref(), &source_key, &import, now)
            })
            .await
            .map_err(|e| e.to_string())??;
            Ok((loaded, name, n))
        },
        move |app, _, res| {
            if app.code_review.review.gen_ != gen_ {
                return;
            }
            app.code_review.review.job = None;
            match res {
                Ok((loaded, name, n)) => {
                    apply(app, loaded);
                    let findings = app.plural("code.count.findings", n as f64, &[("count", &n)]);
                    app.toast(
                        Tone::Success,
                        app.format(
                            "code.opengrep.reported",
                            &[("name", &name), ("findings", &findings)],
                        ),
                    );
                }
                Err(e) => {
                    app.code_review.variant_error = Some(e.clone());
                    app.code_review.review.opengrep_hint = Some(e);
                }
            }
        },
    );
}

/// Keeps `findings` as the whole of what the source `source_key` reports for this folder or
/// range, and reads the section back.
pub(super) fn save_source(app: &mut App, source_key: &'static str, findings: Vec<ReviewFinding>) {
    let Some(root) = root_of(&app.code_review) else {
        return;
    };
    let Some(store) = app.host.as_ref().map(|h| h.store.clone()) else {
        return;
    };
    let range = range_of(&app.code_review).ok().flatten();
    let now = now_ms();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let scope = scope_of(&root, range.as_ref())?;
                store
                    .save_review_scan(&scope, source_key, &findings, now, &|_| false)
                    .map_err(|e| e.to_string())?;
                load_blocking(
                    &root,
                    range,
                    Some(&store),
                    false,
                    &AtomicBool::new(false),
                    now,
                )
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok(loaded) => apply(app, loaded),
            Err(e) => app.code_review.review.error = Some(e),
        },
    );
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn the_sarif_report_masks_a_credential_header_quoted_by_a_finding() {
        let text = sarif("t", "a.js", "r").replace(
            r#""text":"m""#,
            r#""text":"sent Authorization: Bearer opaquecredentialvalue""#,
        );
        let findings = engine::parse_sarif(&text, None).unwrap().findings;
        let report = sarif_report(&findings, &HashMap::new());
        assert!(
            report.contains("sent Authorization: Bearer [REDACTED]"),
            "{report}"
        );
        assert!(!report.contains("opaquecredential"), "{report}");
    }

    #[test]
    fn the_sarif_report_masks_a_quoted_member_the_file_would_escape() {
        let text = sarif("t", "a.js", "r").replace(
            r#""text":"m""#,
            r#""text":"body {\"password\": \"Zq7Lm2Xa4Kp9\"} returned""#,
        );
        let findings = engine::parse_sarif(&text, None).unwrap().findings;
        let report = sarif_report(&findings, &HashMap::new());
        serde_json::from_str::<serde_json::Value>(&report).unwrap();
        assert!(!report.contains("Zq7Lm2Xa4Kp9"), "{report}");
    }

    fn sarif(tool: &str, file: &str, rule: &str) -> String {
        format!(
            r#"{{"version":"2.1.0","runs":[{{"tool":{{"driver":{{"name":"{tool}","rules":[]}}}},"results":[{{"ruleId":"{rule}","level":"warning","message":{{"text":"m"}},"locations":[{{"physicalLocation":{{"artifactLocation":{{"uri":"{file}"}},"region":{{"startLine":1}}}}}}]}}]}}]}}"#
        )
    }

    fn import(
        root: &Path,
        range: Option<(String, String)>,
        store: &domain::WorkspaceStore,
        rel: &str,
        text: &str,
    ) -> Loaded {
        let import = engine::parse_sarif(text, Some(root)).unwrap();
        persist_import(
            root,
            range,
            Some(store),
            &sarif_source(&import.tool, rel),
            &import,
            1,
        )
        .unwrap()
    }

    fn live(l: &Loaded) -> Vec<String> {
        let mut v: Vec<String> = l
            .items
            .iter()
            .filter(|i| !i.fixed)
            .map(|i| i.f.rule_id.clone())
            .collect();
        v.sort();
        v
    }

    fn repo(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("penta-scan-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
                .args(["-c", "commit.gpgsign=false", "-C"])
                .arg(&dir)
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success());
        };
        git(&["init", "-q"]);
        std::fs::write(dir.join("a.js"), "const a = 1;\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "one"]);
        std::fs::write(dir.join("a.js"), "const a = 2;\n").unwrap();
        git(&["commit", "-q", "-am", "two"]);
        dir
    }

    #[test]
    fn a_report_imported_with_a_range_chosen_before_any_scan_shows_and_survives_a_reload() {
        let dir = repo("range");
        let db = tempfile::tempdir().unwrap();
        let store = domain::WorkspaceStore::open(db.path().join("w.db")).unwrap();
        let range = Some(("HEAD~1".to_string(), "HEAD".to_string()));
        let loaded = import(
            &dir,
            range.clone(),
            &store,
            "r.sarif",
            &sarif("T", "a.js", "R1"),
        );
        assert_eq!(live(&loaded), ["R1"]);
        let again =
            load_blocking(&dir, range, Some(&store), false, &AtomicBool::new(false), 2).unwrap();
        assert_eq!(live(&again), ["R1"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn two_files_naming_one_tool_both_stay_and_a_re_import_replaces_only_its_own() {
        let dir = repo("two");
        let db = tempfile::tempdir().unwrap();
        let store = domain::WorkspaceStore::open(db.path().join("w.db")).unwrap();
        let first = import(&dir, None, &store, "a.sarif", &sarif("T", "a.js", "A1"));
        assert_eq!(live(&first), ["A1"]);
        let both = import(&dir, None, &store, "b.sarif", &sarif("T", "a.js", "B1"));
        assert_eq!(live(&both), ["A1", "B1"]);
        let redone = import(&dir, None, &store, "a.sarif", &sarif("T", "a.js", "A2"));
        assert_eq!(live(&redone), ["A2", "B1"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_the_scan_cannot_read_keeps_its_findings_and_a_deleted_one_loses_them() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("app.js");
        let flawed = "app.get('/a', (req, res) => {\n  el.innerHTML = req.body.html;\n});\n";
        std::fs::write(&file, flawed).unwrap();
        let store = domain::WorkspaceStore::open_in_memory().unwrap();
        let scan = |at| {
            load_blocking(
                dir.path(),
                None,
                Some(&store),
                true,
                &AtomicBool::new(false),
                at,
            )
            .unwrap()
        };
        assert!(!scan(1).items[0].fixed);

        let mut bytes = flawed.as_bytes().to_vec();
        bytes.push(0xFF);
        std::fs::write(&file, bytes).unwrap();
        let again = scan(2);
        assert!(!again.items[0].fixed);
        assert_eq!(again.summary.unwrap().fixed, 0);

        std::fs::remove_file(&file).unwrap();
        assert!(scan(3).items[0].fixed);
    }

    #[test]
    fn a_range_scan_keeps_the_findings_of_a_file_git_calls_binary() {
        let dir = tempfile::tempdir().unwrap();
        let git = |args: &[&str]| {
            let done = std::process::Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.test"])
                .args(["-c", "commit.gpgsign=false"])
                .args(args)
                .current_dir(dir.path())
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .output()
                .unwrap();
            assert!(done.status.success(), "{args:?}");
        };
        let file = dir.path().join("app.js");
        let flawed = "app.get('/a', (req, res) => {\n  el.innerHTML = req.body.html;\n});\n";
        git(&["init", "-q"]);
        git(&["commit", "-q", "--allow-empty", "-m", "one"]);
        git(&["branch", "start"]);
        std::fs::write(&file, flawed).unwrap();
        git(&["add", "app.js"]);
        git(&["commit", "-q", "-m", "two"]);
        let store = domain::WorkspaceStore::open_in_memory().unwrap();
        let scan = |at| {
            load_blocking(
                dir.path(),
                Some(("start".into(), "HEAD".into())),
                Some(&store),
                true,
                &AtomicBool::new(false),
                at,
            )
            .unwrap()
        };
        assert!(!scan(1).items[0].fixed);

        std::fs::write(&file, format!("{flawed}\0")).unwrap();
        git(&["commit", "-q", "-am", "three"]);
        assert!(!scan(2).items[0].fixed);
    }
}
