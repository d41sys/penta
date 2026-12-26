//! Requests: the tracker for data-subject requests (access, erasure, rectification,
//! portability, objection): each with its regime's deadline and the days left, the steps it
//! goes through, whether the requester's identity was checked, an extension with its reason,
//! notes, and, for an erasure, the erasure check as a step.
//!
//! A request names its subject by a reference the person chose (a ticket number), never by
//! name or email: the form refuses text that looks like personal data. Deadlines are calendar
//! dates; weekends and public holidays are not adjusted.

use std::rc::Rc;
use std::sync::Arc;
use ui::form::Width;

use proxy::{DsarVerificationReport, verify_dsar_erasure};
use weft::kit::Tone;
use weft::{Align, Builtin, Cursor, Cx, El, col, row, wrap_row};

use super::evidence::{
    DsarFormDraft, build_dsar_verify_config, dsar_verdict_label, dsar_verdict_tone,
    endpoint_status_line,
};
use super::model::{
    Date, Due, ErasureCheck, Kind, Regime, Request, Step, check_free_text, holds_pii, redact,
};
use super::table::{Cache, Grid, Listing, grid, stamp};
use super::{saved_changed, today};
use crate::App;
use crate::panes::Pane;
use ui::grid::{self as cells, Col, Ink, Table};
use ui::{self, FadeScroll, Kind as Btn};

const METHODS: [&str; 4] = ["DELETE", "POST", "PUT", "PATCH"];

/// The new-request form.
struct Draft {
    kind: Kind,
    regime: Regime,
    subject: String,
    received: String,
    error: Option<String>,
    kind_open: bool,
    regime_open: bool,
}

/// The erasure check's form; none of it is kept.
struct Check {
    method: usize,
    method_open: bool,
    url: String,
    verify_urls: String,
    canary: String,
    extra: String,
    pre_check: bool,
    case_insensitive: bool,
    running: bool,
    error: Option<String>,
    /// The last report, and the request it was for.
    report: Option<(u32, DsarVerificationReport)>,
}

impl Default for Check {
    fn default() -> Check {
        Check {
            method: 0,
            method_open: false,
            url: String::new(),
            verify_urls: String::new(),
            canary: String::new(),
            extra: String::new(),
            pre_check: true,
            case_insensitive: true,
            running: false,
            error: None,
            report: None,
        }
    }
}

#[derive(Default)]
pub(super) struct State {
    chosen: Option<u32>,
    draft: Option<Draft>,
    delete: Option<u32>,
    /// The request whose erasure check waits on a yes: it changes data on the target.
    confirm_check: Option<u32>,
    reason: String,
    /// Why the last action on the chosen request was refused.
    error: Option<String>,
    check: Check,
    split: ui::SplitState,
    cache: Cache,
}

impl State {
    pub(super) fn reset_choice(&mut self) {
        self.chosen = None;
        self.error = None;
        self.reason.clear();
    }
}

impl Default for Draft {
    fn default() -> Draft {
        Draft {
            kind: Kind::Access,
            regime: Regime::Gdpr,
            subject: String::new(),
            received: today().to_string(),
            error: None,
            kind_open: false,
            regime_open: false,
        }
    }
}

// ---- Actions ------------------------------------------------------------------------------

fn request_mut(app: &mut App, id: u32) -> Option<&mut Request> {
    app.privacy.saved.requests.iter_mut().find(|r| r.id == id)
}

/// Applies `f` to request `id`: what it refuses is shown, what it changes is saved.
fn change(app: &mut App, id: u32, f: impl FnOnce(&mut Request, Date) -> Result<(), String>) {
    let today = today();
    let Some(r) = request_mut(app, id) else {
        return;
    };
    match f(r, today) {
        Ok(()) => {
            app.privacy.requests.error = None;
            saved_changed(app);
        }
        Err(e) => app.privacy.requests.error = Some(e),
    }
}

fn create(app: &mut App) {
    let Some(draft) = app.privacy.requests.draft.as_mut() else {
        return;
    };
    let subject = draft.subject.trim().to_string();
    let made = if subject.is_empty() {
        Err("Give the request a reference, such as a ticket number.".to_string())
    } else {
        check_free_text(&subject, "The reference")
            .and_then(|()| {
                Date::parse(draft.received.trim()).ok_or_else(|| {
                    "The received date is not a date. Write it as 2026-01-31.".to_string()
                })
            })
            .map(|received| (subject, received))
    };
    match made {
        Err(e) => draft.error = Some(e),
        Ok((subject_ref, received)) => {
            let (kind, regime) = (draft.kind, draft.regime);
            let st = &mut app.privacy;
            let id = st
                .saved
                .requests
                .iter()
                .map(|r| r.id)
                .max()
                .unwrap_or(0)
                .max(st.saved.next_id.saturating_sub(1))
                + 1;
            st.saved.next_id = id + 1;
            st.saved.requests.push(Request {
                id,
                kind,
                regime,
                subject_ref,
                received,
                step: Step::Received,
                identity_verified: false,
                extension: None,
                closed_on: None,
                notes: String::new(),
                erasure: None,
            });
            st.requests.draft = None;
            st.requests.chosen = Some(id);
            st.requests.error = None;
            saved_changed(app);
        }
    }
}

fn delete(app: &mut App, id: u32) {
    app.privacy.saved.requests.retain(|r| r.id != id);
    let st = &mut app.privacy.requests;
    st.delete = None;
    if st.chosen == Some(id) {
        st.chosen = None;
    }
    saved_changed(app);
}

fn choose(app: &mut App, id: usize) {
    let st = &mut app.privacy.requests;
    st.chosen = u32::try_from(id).ok();
    st.error = None;
    st.reason.clear();
}

/// Checks the form, then asks before the call: the method changes data on the target.
fn ask_check(app: &mut App, id: u32) {
    let c = &app.privacy.requests.check;
    if c.running {
        return;
    }
    let draft = DsarFormDraft {
        subject_id: "check",
        canary_marker: &c.canary,
        extra_canaries_raw: &c.extra,
        erasure_method: METHODS.get(c.method).copied().unwrap_or("DELETE"),
        erasure_url: &c.url,
        verify_urls_raw: &c.verify_urls,
        run_pre_check: c.pre_check,
        case_insensitive_match: c.case_insensitive,
    };
    match build_dsar_verify_config(&draft) {
        Ok(_) => {
            app.privacy.requests.check.error = None;
            app.privacy.requests.confirm_check = Some(id);
        }
        Err(e) => app.privacy.requests.check.error = Some(e),
    }
}

/// Runs the erasure check for request `id` through the workspace scope, off the UI thread.
fn run_check(app: &mut App, id: u32) {
    app.privacy.requests.confirm_check = None;
    let c = &app.privacy.requests.check;
    if c.running {
        return;
    }
    let Some(subject) = app
        .privacy
        .saved
        .requests
        .iter()
        .find(|r| r.id == id)
        .map(|r| r.subject_ref.clone())
    else {
        return;
    };
    let config = build_dsar_verify_config(&DsarFormDraft {
        subject_id: &subject,
        canary_marker: &c.canary,
        extra_canaries_raw: &c.extra,
        erasure_method: METHODS.get(c.method).copied().unwrap_or("DELETE"),
        erasure_url: &c.url,
        verify_urls_raw: &c.verify_urls,
        run_pre_check: c.pre_check,
        case_insensitive_match: c.case_insensitive,
    });
    let config = match config {
        Ok(config) => config,
        Err(e) => {
            app.privacy.requests.check.error = Some(e);
            return;
        }
    };
    let Some(host) = app.host.clone() else {
        app.privacy.requests.check.error =
            Some("Open a workspace before running the erasure check.".to_string());
        return;
    };
    app.privacy.requests.check.running = true;
    app.privacy.requests.check.error = None;
    let (store, blobs, bus, scope) = (
        host.store.clone(),
        host.blobs.clone(),
        host.bus.clone(),
        Arc::clone(&host.scope),
    );
    app.spawn(
        async move {
            // The workspace's own scope, as the scanners get it: nothing outside it is called.
            let policy = scope.lock().await.clone();
            verify_dsar_erasure(&config, &policy, &store, Some(&blobs), Some(&bus))
                .await
                .map_err(|e| e.to_string())
        },
        move |app, _, outcome| {
            app.privacy.requests.check.running = false;
            match outcome {
                Ok(report) => {
                    let (on, tone) = (today(), dsar_verdict_tone(report.verdict));
                    let check = ErasureCheck {
                        on,
                        verdict: report.verdict,
                        receipt: report.verification_receipt.clone(),
                        retained: u32::try_from(report.retained_locations.len())
                            .unwrap_or(u32::MAX),
                    };
                    let words = format!(
                        "Erasure check: {} ({} retained).",
                        dsar_verdict_label(check.verdict),
                        check.retained
                    );
                    if let Some(r) = request_mut(app, id) {
                        r.erasure = Some(check);
                    }
                    app.privacy.requests.check.report = Some((id, report));
                    saved_changed(app);
                    app.toast(tone, words);
                }
                Err(e) => app.privacy.requests.check.error = Some(e),
            }
        },
    );
}

// ---- The table ----------------------------------------------------------------------------

const COLS: [Col<'static>; 9] = [
    Col::text("Request", 96.0),
    Col::text("Type", 108.0).drops(1),
    Col::text("Regime", 68.0).drops(5),
    Col::fill("Reference", 120.0).drops(2),
    Col::text("Received", 112.0).drops(4),
    Col::text("Due", 184.0),
    Col::text("Time left", 120.0),
    Col::text("Step", 148.0).drops(3),
    Col::text("Identity", 96.0).drops(6),
];

/// What the days left say: words and the tone they are drawn in.
fn standing_words(r: &Request, today: Date) -> (String, Tone) {
    match r.standing(today) {
        Due::Done => ("Closed".to_string(), Tone::Neutral),
        Due::Overdue(n) => (
            format!("{} overdue", ui::count_label(n as usize, "day", "days")),
            Tone::Danger,
        ),
        Due::Today => ("Due today".to_string(), Tone::Warning),
        Due::Left(n) if n <= 7 => (
            format!("{} left", ui::count_label(n as usize, "day", "days")),
            Tone::Warning,
        ),
        Due::Left(n) => (
            format!("{} left", ui::count_label(n as usize, "day", "days")),
            Tone::Neutral,
        ),
    }
}

/// Open requests by deadline, then the closed ones, the latest first.
fn listing(app: &App) -> Rc<ui::Held<Listing>> {
    let st = &app.privacy;
    st.requests.cache.get(stamp(st.saved_rev), || {
        let reqs = &st.saved.requests;
        let mut rows: Vec<usize> = (0..reqs.len()).collect();
        rows.sort_by(|&a, &b| {
            let (ra, rb) = (&reqs[a], &reqs[b]);
            ra.closed_on
                .is_some()
                .cmp(&rb.closed_on.is_some())
                .then_with(|| {
                    if ra.closed_on.is_some() {
                        rb.closed_on.cmp(&ra.closed_on)
                    } else {
                        ra.due().cmp(&rb.due())
                    }
                })
                .then(ra.id.cmp(&rb.id))
        });
        // A row's "place" is the request's id, so a choice survives a re-sort.
        Listing {
            rows: rows.into_iter().map(|i| reqs[i].id as usize).collect(),
        }
    })
}

fn row_of(app: &App, cx: &Cx, width: f32, listing: &Listing, row: usize) -> El<App> {
    let t = cx.theme();
    let ink = Ink::of(t);
    let Some(&id) = listing.rows.get(row) else {
        return col();
    };
    let Some(r) = app
        .privacy
        .saved
        .requests
        .iter()
        .find(|r| r.id as usize == id)
    else {
        return col();
    };
    let (words, tone) = standing_words(r, today());
    let due = if r.extension_in_force() {
        format!("{} (extended)", r.due())
    } else {
        r.due().to_string()
    };
    let cell = vec![
        Some(cells::mono(&ink, r.code(), ink.strong)),
        Some(cells::words(&ink, r.kind.label(), ink.body)),
        Some(cells::words(&ink, r.regime.label(), ink.muted)),
        Some(cells::mono(&ink, redact(&r.subject_ref), ink.body)),
        Some(cells::data(&ink, r.received.to_string(), ink.muted)),
        Some(cells::data(&ink, due, ink.body)),
        Some(cells::words(&ink, words, ui::tool::tone_ink(t, tone))),
        Some(cells::words(&ink, r.step.label(), ink.body)),
        Some(cells::words(
            &ink,
            if r.identity_verified {
                "Checked"
            } else {
                "Not checked"
            },
            if r.identity_verified {
                ink.body
            } else {
                ink.muted
            },
        )),
    ];
    Table::new(&ink, &COLS)
        .fit(width)
        .row(app.privacy.requests.chosen == Some(r.id), cell)
        .key(format!("privacy-req-row-{id}"))
        .cursor(Cursor::Pointer)
        .on_press(move |app: &mut App| choose(app, id))
}

fn table(app: &App, cx: &Cx, width: f32) -> El<App> {
    let list = listing(app);
    let held = Rc::clone(&list);
    let t = today();
    let reqs = &app.privacy.saved.requests;
    let open = reqs.iter().filter(|r| r.closed_on.is_none()).count();
    let late = reqs
        .iter()
        .filter(|r| matches!(r.standing(t), Due::Overdue(_)))
        .count();
    let mut count = format!("{} open", open);
    if late > 0 {
        count.push_str(&format!(", {late} overdue"));
    }
    let body = grid(
        cx,
        Grid {
            key: "privacy-req-grid",
            row_key: "privacy-req-row-",
            label: "Data-subject requests",
            listing: list,
            columns: COLS.len(),
            row: Rc::new(move |a, c, r| row_of(a, c, width, &held, r)),
            chosen: app.privacy.requests.chosen.map(|c| c as usize),
            choose,
            note: count,
        },
    );
    let strip = Table::new(&Ink::under_strip(cx.theme(), ui::Surface::Island), &COLS)
        .fit(width)
        .strip(cx.theme(), "privacy-req-strip");
    ui::part("privacy-req")
        .bar(strip)
        .body([body])
        .build(cx.theme())
}

// ---- The detail ---------------------------------------------------------------------------

fn steps(cx: &Cx, r: &Request) -> El<App> {
    let mut line = wrap_row()
        .key("privacy-req-steps")
        .w_full()
        .gap(ui::space::XS);
    for s in Step::ALL {
        let tone = match (s.cmp(&r.step), s == r.step) {
            (_, true) => Tone::Accent,
            (std::cmp::Ordering::Less, _) => Tone::Success,
            _ => Tone::Neutral,
        };
        line = line.child(ui::tag(cx, s.label(), tone));
    }
    line
}

fn detail(app: &App, cx: &Cx, width: f32, r: &Request) -> El<App> {
    let t = cx.theme();
    let id = r.id;
    let today = today();
    let (words, _) = standing_words(r, today);
    let closed = r.closed_on.is_some();
    let st = &app.privacy.requests;

    let mut facts = col()
        .key("privacy-req-facts")
        .w_full()
        .gap(ui::space::XS)
        .child(ui::form::fact(
            t,
            "Request",
            format!("{} · {} · {}", r.code(), r.kind.label(), r.regime.label()),
        ))
        .child(ui::form::fact(t, "Reference", redact(&r.subject_ref)))
        .child(ui::form::fact(t, "Received", r.received.to_string()))
        .child(ui::form::fact(
            t,
            "Due",
            format!(
                "{}{} · {words}",
                r.due(),
                if r.extension_in_force() {
                    " (extended)"
                } else {
                    ""
                }
            ),
        ));
    if let Some(on) = r.closed_on {
        facts = facts.child(ui::form::fact(t, "Closed", on.to_string()));
    }

    let mut status = col()
        .key("privacy-req-status")
        .w_full()
        .align(Align::Start)
        .gap(ui::space::SM)
        .child(steps(cx, r));
    if let Some(next) = r.step.next() {
        status = status.child(
            ui::button(
                cx,
                "privacy-req-advance",
                &format!("Move to: {}", next.label()),
                Btn::Primary,
            )
            .on_press(move |app: &mut App, _| change(app, id, |r, today| r.advance(today)))
            .build(cx),
        );
    }
    if let Some(e) = &st.error {
        status = status.child(ui::form::error(cx.theme(), "privacy-req-error", e));
    }

    let identity = ui::form::inline(
        cx,
        "privacy-req-identity-row",
        "Identity checked",
        "Confirm who is asking before you respond. Responding is blocked until this is on.",
        ui::switch("privacy-req-identity", "Identity checked")
            .on(r.identity_verified)
            .disabled(closed)
            .on_change(move |app: &mut App, _, on| {
                change(app, id, |r, _| {
                    r.identity_verified = on;
                    Ok(())
                });
            })
            .hide_label()
            .build(cx),
    );

    let extension = match &r.extension {
        Some(e) => ui::form::helped(
            cx,
            "privacy-req-extension-row",
            "Extension",
            &format!(
                "Recorded {}.{}",
                e.recorded_on,
                if r.extension_in_force() {
                    ""
                } else {
                    " It does not count: it came outside the first period or has no reason."
                }
            ),
            ui::form::value(t, e.reason.clone()),
        ),
        None => ui::form::helped(
            cx,
            "privacy-req-extension-row",
            "Extend the deadline",
            r.regime.rule(),
            row()
                .w_full()
                .gap(ui::space::SM)
                .align(Align::Center)
                .child(
                    ui::field(
                        cx,
                        "privacy-req-reason",
                        "Reason for the extension",
                        st.reason.clone(),
                    )
                    .placeholder("Reason, without personal data")
                    .on_change(|app: &mut App, _, v| app.privacy.requests.reason = v)
                    .build(cx)
                    .w(0.0)
                    .grow(1.0),
                )
                .child(
                    ui::button(cx, "privacy-req-extend", "Record extension", Btn::Quiet)
                        .disabled(closed)
                        .on_press(move |app: &mut App, _| {
                            let reason = app.privacy.requests.reason.clone();
                            change(app, id, |r, today| r.record_extension(today, &reason));
                            if app.privacy.requests.error.is_none() {
                                app.privacy.requests.reason.clear();
                            }
                        })
                        .build(cx),
                ),
        ),
    };

    let notes_warning = holds_pii(&r.notes).then(|| {
        ui::text::label(t, "These notes look like they hold personal data. They are masked in exports; a ticket number is safer.")
            .color(t.colors.text_muted)
            .max_lines(3)
    });
    let notes = ui::form::helped(
        cx,
        "privacy-req-notes-row",
        "Notes",
        "Decisions and where the evidence is kept. Not for names or contact details.",
        col()
            .w_full()
            .gap(ui::space::XS)
            .child(
                ui::text_area("privacy-req-notes", "Notes", r.notes.clone())
                    .min_height(3.0 * ui::Tokens::of(t).control_h)
                    .on_change(move |app: &mut App, _, v| {
                        change(app, id, |r, _| {
                            r.notes = v;
                            Ok(())
                        });
                    })
                    .build(cx),
            )
            .children(notes_warning),
    );

    let mut sections = vec![
        facts,
        ui::form::group(cx, "privacy-req-progress", "Progress", None, [status]),
        ui::form::group(
            cx,
            "privacy-req-handling",
            "Handling",
            Some(ui::info(
                cx,
                "privacy-req-handling-help",
                "Calendar dates only; weekends and public holidays are not adjusted.",
            )),
            [identity, extension, notes],
        ),
    ];
    if r.kind == Kind::Erasure {
        sections.push(erasure(app, cx, width, r));
    }
    sections.push(
        row().key("privacy-req-actions").w_full().child(
            ui::button(cx, "privacy-req-delete", "Delete request", Btn::Danger)
                .icon(Builtin::Trash)
                .on_press(move |app: &mut App, _| app.privacy.requests.delete = Some(id))
                .build(cx),
        ),
    );
    let tk = ui::Tokens::of(t);
    let body = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .pad_xy(tk.inset, tk.block)
        .fade_scroll_y(cx, "privacy-req-detail-scroll", ui::Surface::Island)
        .child(ui::form::column(
            "privacy-req-column",
            ui::form::sections("privacy-req-sections", sections),
        ));
    let strip = ui::part::title_strip(
        t,
        "privacy-req-detail-strip",
        Some(&format!("{} · {}", r.code(), r.kind.label())),
        None,
        Some((words, standing_words(r, today).1)),
        [],
    );
    ui::part("privacy-req-detail")
        .bar(strip)
        .body([body])
        .build(t)
}

/// The room inside a group of the detail's form, in a pane `width` wide.
fn group_w(cx: &Cx, width: f32) -> f32 {
    let inset = ui::Tokens::of(cx.theme()).inset;
    (width - 2.0 * inset).min(ui::form::COLUMN_W) - 2.0 * inset
}

/// The erasure check as a step of an erasure request: the form, the last result kept with
/// the request, and the full report of this run.
fn erasure(app: &App, cx: &Cx, width: f32, r: &Request) -> El<App> {
    let t = cx.theme();
    let c = &app.privacy.requests.check;
    let id = r.id;
    let field = |key: &'static str,
                 label: &str,
                 help: &str,
                 value: String,
                 hint: &str,
                 set: fn(&mut Check, String)| {
        ui::form::helped(
            cx,
            &format!("{key}-row"),
            label,
            help,
            ui::field(cx, key, label, value)
                .placeholder(hint)
                .on_change(move |app: &mut App, _, v| set(&mut app.privacy.requests.check, v))
                .build(cx)
                .w_full(),
        )
    };
    let method = ui::select("privacy-check-method", "Erasure HTTP method")
        .options(METHODS)
        .selected(Some(c.method))
        .open(c.method_open)
        .on_open(|app: &mut App, open| app.privacy.requests.check.method_open = open)
        .on_choose(|app: &mut App, i| {
            let c = &mut app.privacy.requests.check;
            c.method = i;
            c.method_open = false;
        })
        .max_w(140.0)
        .build(cx);
    let cells = vec![
        (
            Width::Short,
            ui::form::helped(
                cx,
                "privacy-check-method-row",
                "Erasure method",
                "The HTTP method of the erasure call.",
                method,
            ),
        ),
        (
            Width::Full,
            field(
                "privacy-check-url",
                "Erasure URL",
                "The in-scope endpoint that erases the subject.",
                c.url.clone(),
                "https://app.example/api/erase",
                |c, v| c.url = v,
            ),
        ),
        (
            Width::Full,
            ui::form::helped(
                cx,
                "privacy-check-verify-row",
                "URLs to check afterwards",
                "One per line. Each must be in scope.",
                ui::text_area(
                    "privacy-check-verify",
                    "URLs to check afterwards",
                    c.verify_urls.clone(),
                )
                .min_height(2.0 * ui::Tokens::of(t).control_h)
                .on_change(|app: &mut App, _, v| app.privacy.requests.check.verify_urls = v)
                .build(cx),
            ),
        ),
        (
            Width::Medium,
            field(
                "privacy-check-canary",
                "Canary marker",
                "A synthetic value planted for this subject. Never a real person's data.",
                c.canary.clone(),
                "a made-up marker",
                |c, v| c.canary = v,
            ),
        ),
        (
            Width::Medium,
            field(
                "privacy-check-extra",
                "More markers",
                "Optional, separated by commas.",
                c.extra.clone(),
                "optional",
                |c, v| c.extra = v,
            ),
        ),
        (
            Width::Full,
            ui::form::field(
                cx,
                "privacy-check-options-row",
                "Options",
                weft::wrap_row()
                    .w_full()
                    .gap(ui::space::SM)
                    .child(
                        ui::chip_toggle(
                            cx,
                            "privacy-check-pre",
                            "Look before erasing",
                            c.pre_check,
                        )
                        .on_change(|app: &mut App, _, on| app.privacy.requests.check.pre_check = on)
                        .build(cx),
                    )
                    .child(
                        ui::chip_toggle(
                            cx,
                            "privacy-check-nocase",
                            "Ignore case",
                            c.case_insensitive,
                        )
                        .on_change(|app: &mut App, _, on| {
                            app.privacy.requests.check.case_insensitive = on
                        })
                        .build(cx),
                    ),
            ),
        ),
    ];
    let mut tail = col()
        .key("privacy-check-tail")
        .w_full()
        .align(Align::Start)
        .gap(ui::space::SM)
        .child(
            ui::button(
                cx,
                "privacy-check-run",
                if c.running {
                    "Checking…"
                } else {
                    "Run erasure check"
                },
                Btn::Primary,
            )
            .disabled(c.running)
            .on_press(move |app: &mut App, _| ask_check(app, id))
            .build(cx),
        );
    if let Some(e) = &c.error {
        tail = tail.child(ui::error_line(
            cx,
            "privacy-check-error",
            e.clone(),
            move |app: &mut App, _| ask_check(app, id),
        ));
    }
    if let Some(done) = &r.erasure {
        tail = tail.child(
            row()
                .key("privacy-check-saved")
                .w_full()
                .gap(ui::space::SM)
                .align(Align::Center)
                .child(ui::tag(
                    cx,
                    dsar_verdict_label(done.verdict),
                    dsar_verdict_tone(done.verdict),
                ))
                .child(
                    ui::text::label(
                        t,
                        format!(
                            "{}: {} retained. Receipt {}",
                            done.on, done.retained, done.receipt
                        ),
                    )
                    .max_lines(2)
                    .min_w(0.0),
                ),
        );
    }
    if let Some((rid, report)) = &c.report
        && *rid == id
    {
        for (i, surface) in report.endpoint_statuses.iter().enumerate() {
            let line = endpoint_status_line(surface);
            tail = tail.child(
                ui::text::label(t, line.clone())
                    .key(format!("privacy-check-url-{i}"))
                    .max_lines(4)
                    .min_w(0.0)
                    .tooltip(line),
            );
        }
    }
    // The run and what it found end the form under its rows, parted by a gap, not a rule.
    col()
        .w_full()
        .gap(ui::space::LG)
        .child(ui::form::group(
            cx,
            "privacy-check",
            "Erasure check",
            Some(ui::info(
                cx,
                "privacy-check-help",
                "Calls the erasure endpoint through the workspace scope, then looks for the canary in the checked URLs. Only the verdict and receipt are kept with the request.",
            )),
            [ui::form::grid(cx, group_w(cx, width), cells)],
        ))
        .child(tail)
}

// ---- The tab ------------------------------------------------------------------------------

/// The header's tools: New request, once there are requests (the empty page holds its own).
pub(super) fn header_tools(app: &App, tools: ui::HeaderTools<App>) -> ui::HeaderTools<App> {
    if app.privacy.saved.requests.is_empty() {
        return tools;
    }
    tools.primary(
        "privacy-req-new",
        "New request",
        Some(Builtin::Plus),
        false,
        |app: &mut App, _| app.privacy.requests.draft = Some(Draft::default()),
    )
}

pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    let st = &app.privacy;
    let width = app.pane_width(cx, Pane::Privacy);
    let mut out = col().key("privacy-req-root").w_full().h_full();
    if st.demo {
        out = out.child(super::demo_line(cx));
    }
    if st.saved.requests.is_empty() {
        let action = ui::button_row("privacy-req-actions-empty")
            .button("privacy-req-new-empty", "New request", Btn::Primary, |b| {
                b.on_press(|app: &mut App, _| app.privacy.requests.draft = Some(Draft::default()))
            })
            .button("privacy-demo-load", "Load demo data", Btn::Ghost, |b| {
                b.on_press(|app: &mut App, _| super::load_demo(app))
            })
            .build(cx);
        return out.child(ui::empty_state(
            cx,
            "privacy-req-empty",
            "No requests tracked",
            Some("Record each access, erasure, rectification, portability or objection request when it arrives. The pane works out the deadline under GDPR or CCPA and counts the days left."),
            Some(action),
        ));
    }
    let table = table(app, cx, width);
    let chosen = st
        .requests
        .chosen
        .and_then(|id| st.saved.requests.iter().find(|r| r.id == id));
    let body = match chosen {
        Some(r) => ui::split(
            "privacy-req-split",
            "Resize the requests and the chosen request",
            &st.requests.split,
            (width, app.body_box(cx, Pane::Privacy).1),
        )
        .over(0.4)
        .build(cx, table, detail(app, cx, width, r), |s| {
            &mut s.privacy.requests.split
        })
        .w_full()
        .grow(1.0)
        .h(0.0),
        None => table.w_full().grow(1.0).h(0.0),
    };
    out.child(body)
}

/// The new-request dialog or the delete confirmation, while one is open.
pub(super) fn dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.privacy.requests;
    if let Some(id) = st.delete {
        let code = app
            .privacy
            .saved
            .requests
            .iter()
            .find(|r| r.id == id)
            .map_or_else(|| "this request".to_string(), Request::code);
        return ui::dialog("privacy-req-delete-dialog", format!("Delete {code}?"))
            .field(ui::text::body(
                cx.theme(),
                "The request and its notes are removed from this workspace. This cannot be undone.",
            ))
            .danger(true)
            .primary("Delete", move |app: &mut App, _| delete(app, id))
            .on_dismiss(|app: &mut App, _| app.privacy.requests.delete = None)
            .build(cx);
    }
    if let Some(id) = st.confirm_check {
        let c = &st.check;
        let method = METHODS.get(c.method).copied().unwrap_or("DELETE");
        return ui::dialog("privacy-check-dialog", "Send the erasure request?")
            .field(ui::text::body(
                cx.theme(),
                format!(
                    "{method} {}\nThis changes data on the target. The call is made only if the URL is inside this workspace's scope.",
                    c.url.trim()
                ),
            ))
            .danger(true)
            .primary("Send", move |app: &mut App, _| run_check(app, id))
            .on_dismiss(|app: &mut App, _| app.privacy.requests.confirm_check = None)
            .build(cx);
    }
    let Some(d) = &st.draft else {
        return Vec::new();
    };
    let kinds: Vec<&str> = Kind::ALL.iter().map(|k| k.label()).collect();
    let regimes: Vec<&str> = Regime::ALL.iter().map(|r| r.label()).collect();
    let kind = ui::select("privacy-new-kind", "Type")
        .options(kinds)
        .selected(Kind::ALL.iter().position(|&k| k == d.kind))
        .open(d.kind_open)
        .on_open(|app: &mut App, open| {
            if let Some(d) = app.privacy.requests.draft.as_mut() {
                d.kind_open = open;
            }
        })
        .on_choose(|app: &mut App, i| {
            if let (Some(d), Some(&k)) = (app.privacy.requests.draft.as_mut(), Kind::ALL.get(i)) {
                d.kind = k;
                d.kind_open = false;
            }
        })
        .build(cx);
    let regime = ui::select("privacy-new-regime", "Regime")
        .options(regimes)
        .selected(Regime::ALL.iter().position(|&r| r == d.regime))
        .open(d.regime_open)
        .on_open(|app: &mut App, open| {
            if let Some(d) = app.privacy.requests.draft.as_mut() {
                d.regime_open = open;
            }
        })
        .on_choose(|app: &mut App, i| {
            if let (Some(d), Some(&r)) = (app.privacy.requests.draft.as_mut(), Regime::ALL.get(i)) {
                d.regime = r;
                d.regime_open = false;
            }
        })
        .build(cx);
    let t = cx.theme();
    let mut dialog = ui::dialog("privacy-new", "New request")
        .field(ui::form::field(cx, "privacy-new-kind-field", "Type", kind))
        .field(ui::form::field(
            cx,
            "privacy-new-regime-field",
            "Regime",
            regime,
        ))
        .field(ui::form::field(
            cx,
            "privacy-new-subject-field",
            "Reference",
            ui::field(cx, "privacy-new-subject", "Reference", d.subject.clone())
                .placeholder("Ticket or case number")
                .on_change(|app: &mut App, _, v| {
                    if let Some(d) = app.privacy.requests.draft.as_mut() {
                        d.subject = v;
                        d.error = None;
                    }
                })
                .on_submit(|app: &mut App, _| create(app))
                .build(cx)
                .w_full(),
        ))
        .field(ui::form::field(
            cx,
            "privacy-new-received-field",
            "Received on",
            ui::field(
                cx,
                "privacy-new-received",
                "Received on",
                d.received.clone(),
            )
            .placeholder("2026-01-31")
            .on_change(|app: &mut App, _, v| {
                if let Some(d) = app.privacy.requests.draft.as_mut() {
                    d.received = v;
                    d.error = None;
                }
            })
            .on_submit(|app: &mut App, _| create(app))
            .build(cx)
            .w_full(),
        ))
        .field(
            ui::text::label(t, "Use your case number, not a name or address.")
                .color(t.colors.text_muted),
        )
        .field(
            ui::text::label(t, d.regime.rule())
                .color(t.colors.text_muted)
                .max_lines(4),
        )
        .focus("privacy-new-subject")
        .primary("Create", |app: &mut App, _| create(app))
        .on_dismiss(|app: &mut App, _| app.privacy.requests.draft = None);
    if let Some(e) = &d.error {
        dialog = dialog.field(ui::form::error(cx.theme(), "privacy-new-error", e));
    }
    dialog.build(cx)
}
