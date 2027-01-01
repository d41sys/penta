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
    DsarFormDraft, build_dsar_verify_config, dsar_verdict_key, dsar_verdict_tone,
    endpoint_status_line,
};
use super::model::{
    Date, Due, ErasureCheck, Kind, Refusal, Regime, Request, Step, check_free_text, holds_pii,
    redact,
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
fn change(app: &mut App, id: u32, f: impl FnOnce(&mut Request, Date) -> Result<(), Refusal>) {
    let today = today();
    let Some(r) = request_mut(app, id) else {
        return;
    };
    match f(r, today) {
        Ok(()) => {
            app.privacy.requests.error = None;
            saved_changed(app);
        }
        Err(e) => app.privacy.requests.error = Some(refusal_words(app, e)),
    }
}

fn refusal_words(app: &App, refusal: Refusal) -> String {
    match refusal {
        Refusal::Closed => app.text("privacy.requests.is_closed"),
        Refusal::Extended => app.text("privacy.requests.already_extended"),
        Refusal::NoReason => app.text("privacy.requests.no_reason"),
        Refusal::PersonalReason => app.text("privacy.requests.personal_reason"),
        Refusal::PeriodEnded(date) => {
            app.format("privacy.requests.period_ended", &[("date", &date)])
        }
        Refusal::Unchecked => app.text("privacy.requests.check_identity_first"),
        Refusal::PersonalReference => app.text("privacy.requests.personal_reference"),
    }
}

fn create(app: &mut App) {
    let Some(draft) = app.privacy.requests.draft.as_mut() else {
        return;
    };
    let subject = draft.subject.trim().to_string();
    let made = if subject.is_empty() {
        Err("privacy.requests.no_reference")
    } else {
        check_free_text(&subject)
            .map_err(|_| "privacy.requests.personal_reference")
            .and_then(|()| Date::parse(draft.received.trim()).ok_or("privacy.requests.bad_date"))
            .map(|received| (subject, received))
    };
    match made {
        Err(key) => {
            let words = app.text(key);
            if let Some(draft) = app.privacy.requests.draft.as_mut() {
                draft.error = Some(words);
            }
        }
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
        Err(e) => app.privacy.requests.check.error = Some(app.text(e.key())),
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
            app.privacy.requests.check.error = Some(app.text(e.key()));
            return;
        }
    };
    let Some(host) = app.host.clone() else {
        app.privacy.requests.check.error = Some(app.text("privacy.check.no_workspace"));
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
                        unseen_markers: report.unseen_markers.clone(),
                    };
                    let words = app.format(
                        "privacy.check.done",
                        &[
                            ("verdict", &app.text(dsar_verdict_key(check.verdict))),
                            ("count", &check.retained),
                        ],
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

fn cols<'a>(cx: &'a Cx) -> [Col<'a>; 9] {
    [
        Col::text(cx.text("privacy.requests.request"), 96.0),
        Col::text(cx.text("ui.type"), 108.0).drops(1),
        Col::text(cx.text("privacy.requests.col_regime"), 68.0).drops(5),
        Col::fill(cx.text("privacy.requests.reference"), 120.0).drops(2),
        Col::text(cx.text("privacy.requests.received"), 112.0).drops(4),
        Col::text(cx.text("privacy.requests.due"), 184.0),
        Col::text(cx.text("privacy.requests.time_left"), 120.0),
        Col::text(cx.text("privacy.step_word"), 148.0).drops(3),
        Col::text(cx.text("privacy.requests.identity"), 112.0).drops(6),
    ]
}

/// What the days left say: words and the tone they are drawn in.
fn standing_words(cx: &Cx, r: &Request, today: Date) -> (String, Tone) {
    let days = |key: &str, n: i64| cx.plural(key, n as f64, &[("count", &n)]);
    match r.standing(today) {
        Due::Done => (cx.text("privacy.step.closed").to_string(), Tone::Neutral),
        Due::Overdue(n) => (days("privacy.requests.days_overdue", n), Tone::Danger),
        Due::Today => (
            cx.text("privacy.requests.due_today").to_string(),
            Tone::Warning,
        ),
        Due::Left(n) if n <= 7 => (days("privacy.requests.days_left", n), Tone::Warning),
        Due::Left(n) => (days("privacy.requests.days_left", n), Tone::Neutral),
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
    let (words, tone) = standing_words(cx, r, today());
    let due = if r.extension_in_force() {
        cx.format("privacy.requests.extended", &[("date", &r.due())])
    } else {
        r.due().to_string()
    };
    let cell = vec![
        Some(cells::mono(&ink, r.code(), ink.strong)),
        Some(cells::words(&ink, cx.text(r.kind.key()), ink.body)),
        Some(cells::words(&ink, r.regime.label(), ink.muted)),
        Some(cells::mono(&ink, redact(&r.subject_ref), ink.body)),
        Some(cells::data(&ink, r.received.to_string(), ink.muted)),
        Some(cells::data(&ink, due, ink.body)),
        Some(cells::words(&ink, words, ui::tool::tone_ink(t, tone))),
        Some(cells::words(&ink, cx.text(r.step.key()), ink.body)),
        Some(cells::words(
            &ink,
            cx.text(if r.identity_verified {
                "privacy.requests.checked"
            } else {
                "privacy.requests.not_checked"
            }),
            if r.identity_verified {
                ink.body
            } else {
                ink.muted
            },
        )),
    ];
    Table::new(&ink, &cols(cx))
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
    let count = if late > 0 {
        cx.format(
            "privacy.requests.open_and_overdue",
            &[("open", &open), ("late", &late)],
        )
    } else {
        cx.format("privacy.requests.open", &[("open", &open)])
    };
    let columns = cols(cx);
    let body = grid(
        cx,
        Grid {
            key: "privacy-req-grid",
            row_key: "privacy-req-row-",
            label: cx.text("privacy.requests.list"),
            listing: list,
            columns: columns.len(),
            row: Rc::new(move |a, c, r| row_of(a, c, width, &held, r)),
            chosen: app.privacy.requests.chosen.map(|c| c as usize),
            choose,
            note: count,
        },
    );
    let strip = Table::new(&Ink::under_strip(cx.theme(), ui::Surface::Island), &columns)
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
        line = line.child(ui::tag(cx, cx.text(s.key()), tone));
    }
    line
}

fn detail(app: &App, cx: &Cx, width: f32, r: &Request) -> El<App> {
    let t = cx.theme();
    let id = r.id;
    let today = today();
    let (words, tone) = standing_words(cx, r, today);
    let closed = r.closed_on.is_some();
    let st = &app.privacy.requests;

    let mut facts = col()
        .key("privacy-req-facts")
        .w_full()
        .gap(ui::space::XS)
        .child(ui::form::fact(
            t,
            cx.text("privacy.requests.request"),
            format!(
                "{} · {} · {}",
                r.code(),
                cx.text(r.kind.key()),
                r.regime.label()
            ),
        ))
        .child(ui::form::fact(
            t,
            cx.text("privacy.requests.reference"),
            redact(&r.subject_ref),
        ))
        .child(ui::form::fact(
            t,
            cx.text("privacy.requests.received"),
            r.received.to_string(),
        ))
        .child(ui::form::fact(
            t,
            cx.text("privacy.requests.due"),
            if r.extension_in_force() {
                let date = cx.format("privacy.requests.extended", &[("date", &r.due())]);
                format!("{date} · {words}")
            } else {
                format!("{} · {words}", r.due())
            },
        ));
    if let Some(on) = r.closed_on {
        facts = facts.child(ui::form::fact(
            t,
            cx.text("privacy.step.closed"),
            on.to_string(),
        ));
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
                &cx.format(
                    "privacy.requests.move_to",
                    &[("step", &cx.text(next.key()))],
                ),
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
        cx.text("privacy.requests.identity_checked"),
        cx.text("privacy.requests.identity_help"),
        ui::switch(
            "privacy-req-identity",
            cx.text("privacy.requests.identity_checked"),
        )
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
            cx.text("privacy.requests.extension"),
            &cx.format(
                if r.extension_in_force() {
                    "privacy.requests.recorded"
                } else {
                    "privacy.requests.recorded_void"
                },
                &[("date", &e.recorded_on)],
            ),
            ui::form::value(t, e.reason.clone()),
        ),
        None => ui::form::helped(
            cx,
            "privacy-req-extension-row",
            cx.text("privacy.requests.extend"),
            cx.text(r.regime.rule_key()),
            row()
                .w_full()
                .gap(ui::space::SM)
                .align(Align::Center)
                .child(
                    ui::field(
                        cx,
                        "privacy-req-reason",
                        cx.text("privacy.requests.reason"),
                        st.reason.clone(),
                    )
                    .placeholder(cx.text("privacy.requests.reason_placeholder"))
                    .on_change(|app: &mut App, _, v| app.privacy.requests.reason = v)
                    .build(cx)
                    .w(0.0)
                    .grow(1.0),
                )
                .child(
                    ui::button(
                        cx,
                        "privacy-req-extend",
                        cx.text("privacy.requests.record_extension"),
                        Btn::Quiet,
                    )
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
        ui::text::label(t, cx.text("privacy.requests.notes_warning"))
            .color(t.colors.text_muted)
            .max_lines(3)
    });
    let notes = ui::form::helped(
        cx,
        "privacy-req-notes-row",
        cx.text("privacy.requests.notes"),
        cx.text("privacy.requests.notes_help"),
        col()
            .w_full()
            .gap(ui::space::XS)
            .child(
                ui::text_area(
                    "privacy-req-notes",
                    cx.text("privacy.requests.notes"),
                    r.notes.clone(),
                )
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
        ui::form::group(
            cx,
            "privacy-req-progress",
            cx.text("privacy.requests.progress"),
            None,
            [status],
        ),
        ui::form::group(
            cx,
            "privacy-req-handling",
            cx.text("privacy.requests.handling"),
            Some(ui::info(
                cx,
                "privacy-req-handling-help",
                cx.text("privacy.requests.handling_help"),
            )),
            [identity, extension, notes],
        ),
    ];
    if r.kind == Kind::Erasure {
        sections.push(erasure(app, cx, width, r));
    }
    sections.push(
        row().key("privacy-req-actions").w_full().child(
            ui::button(
                cx,
                "privacy-req-delete",
                cx.text("privacy.requests.delete"),
                Btn::Danger,
            )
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
        Some(&format!("{} · {}", r.code(), cx.text(r.kind.key()))),
        None,
        Some((words, tone)),
        [],
    );
    ui::part("privacy-req-detail")
        .bar(strip)
        .body([body])
        .build(t)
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
    let method = ui::select("privacy-check-method", cx.text("privacy.check.http_method"))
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
                cx.text("privacy.check.method"),
                cx.text("privacy.check.method_help"),
                method,
            ),
        ),
        (
            Width::Full,
            field(
                "privacy-check-url",
                cx.text("privacy.check.url"),
                cx.text("privacy.check.url_help"),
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
                cx.text("privacy.check.verify_urls"),
                cx.text("privacy.check.verify_urls_help"),
                ui::text_area(
                    "privacy-check-verify",
                    cx.text("privacy.check.verify_urls"),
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
                cx.text("privacy.check.canary"),
                cx.text("privacy.check.canary_help"),
                c.canary.clone(),
                cx.text("privacy.check.canary_placeholder"),
                |c, v| c.canary = v,
            ),
        ),
        (
            Width::Medium,
            field(
                "privacy-check-extra",
                cx.text("privacy.check.more_markers"),
                cx.text("privacy.check.more_markers_help"),
                c.extra.clone(),
                cx.text("privacy.check.optional"),
                |c, v| c.extra = v,
            ),
        ),
        (
            Width::Full,
            ui::form::field(
                cx,
                "privacy-check-options-row",
                cx.text("privacy.check.options"),
                weft::wrap_row()
                    .w_full()
                    .gap(ui::space::SM)
                    .child(
                        ui::chip_toggle(
                            cx,
                            "privacy-check-pre",
                            cx.text("privacy.check.pre_check"),
                            c.pre_check,
                        )
                        .on_change(|app: &mut App, _, on| app.privacy.requests.check.pre_check = on)
                        .build(cx),
                    )
                    .child(
                        ui::chip_toggle(
                            cx,
                            "privacy-check-nocase",
                            cx.text("privacy.check.ignore_case"),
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
                cx.text(if c.running {
                    "privacy.check.checking"
                } else {
                    "privacy.check.run"
                }),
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
                    cx.text(dsar_verdict_key(done.verdict)),
                    dsar_verdict_tone(done.verdict),
                ))
                .child(
                    ui::text::label(
                        t,
                        cx.format(
                            "privacy.check.receipt",
                            &[
                                ("date", &done.on),
                                ("count", &done.retained),
                                ("receipt", &done.receipt),
                            ],
                        ),
                    )
                    .max_lines(2)
                    .min_w(0.0),
                ),
        );
        if !done.unseen_markers.is_empty() {
            let positions: Vec<String> = done.unseen_markers.iter().map(usize::to_string).collect();
            tail = tail.child(
                ui::text::label(
                    t,
                    cx.format(
                        "privacy.check.unseen",
                        &[("markers", &positions.join(", "))],
                    ),
                )
                .key("privacy-check-unseen")
                .max_lines(2),
            );
        }
    }
    if let Some((rid, report)) = &c.report
        && *rid == id
    {
        for (i, surface) in report.endpoint_statuses.iter().enumerate() {
            let line = endpoint_status_line(app, surface);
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
            cx.text("privacy.erasure_check"),
            Some(ui::info(
                cx,
                "privacy-check-help",
                cx.text("privacy.check.help"),
            )),
            [ui::form::grid(
                cx,
                ui::form::group_w(cx.theme(), width),
                cells,
            )],
        ))
        .child(tail)
}

// ---- The tab ------------------------------------------------------------------------------

/// The header's tools: New request, once there are requests (the empty page holds its own).
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    if app.privacy.saved.requests.is_empty() {
        return tools;
    }
    tools.primary(
        "privacy-req-new",
        cx.text("privacy.requests.new"),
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
            .button(
                "privacy-req-new-empty",
                cx.text("privacy.requests.new"),
                Btn::Primary,
                |b| {
                    b.on_press(|app: &mut App, _| {
                        app.privacy.requests.draft = Some(Draft::default());
                    })
                },
            )
            .button(
                "privacy-demo-load",
                cx.text("privacy.load_demo"),
                Btn::Ghost,
                |b| b.on_press(|app: &mut App, _| super::load_demo(app)),
            )
            .build(cx);
        return out.child(ui::empty_state(
            cx,
            "privacy-req-empty",
            cx.text("privacy.requests.empty_title"),
            Some(cx.text("privacy.requests.empty_body")),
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
            cx.text("privacy.requests.resize"),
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
        let title = app
            .privacy
            .saved
            .requests
            .iter()
            .find(|r| r.id == id)
            .map_or_else(
                || cx.text("privacy.requests.delete_this").to_string(),
                |r| cx.format("privacy.requests.delete_code", &[("code", &r.code())]),
            );
        return ui::dialog("privacy-req-delete-dialog", title)
            .field(ui::text::body(
                cx.theme(),
                cx.text("privacy.requests.delete_body"),
            ))
            .danger(true)
            .primary(cx.text("ui.delete"), move |app: &mut App, _| {
                delete(app, id)
            })
            .on_dismiss(|app: &mut App, _| app.privacy.requests.delete = None)
            .build(cx);
    }
    if let Some(id) = st.confirm_check {
        let c = &st.check;
        let method = METHODS.get(c.method).copied().unwrap_or("DELETE");
        return ui::dialog("privacy-check-dialog", cx.text("privacy.check.send_title"))
            .field(ui::text::body(
                cx.theme(),
                cx.format(
                    "privacy.check.send_body",
                    &[("method", &method), ("url", &c.url.trim())],
                ),
            ))
            .danger(true)
            .primary(cx.text("privacy.check.send"), move |app: &mut App, _| {
                run_check(app, id)
            })
            .on_dismiss(|app: &mut App, _| app.privacy.requests.confirm_check = None)
            .build(cx);
    }
    let Some(d) = &st.draft else {
        return Vec::new();
    };
    let kinds: Vec<&str> = Kind::ALL.iter().map(|k| cx.text(k.key())).collect();
    let regimes: Vec<&str> = Regime::ALL.iter().map(|r| r.label()).collect();
    let kind = ui::select("privacy-new-kind", cx.text("ui.type"))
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
    let regime = ui::select("privacy-new-regime", cx.text("privacy.requests.regime"))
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
    let mut dialog = ui::dialog("privacy-new", cx.text("privacy.requests.new"))
        .field(ui::form::field(
            cx,
            "privacy-new-kind-field",
            cx.text("ui.type"),
            kind,
        ))
        .field(ui::form::field(
            cx,
            "privacy-new-regime-field",
            cx.text("privacy.requests.regime"),
            regime,
        ))
        .field(ui::form::field(
            cx,
            "privacy-new-subject-field",
            cx.text("privacy.requests.reference"),
            ui::field(
                cx,
                "privacy-new-subject",
                cx.text("privacy.requests.reference"),
                d.subject.clone(),
            )
            .placeholder(cx.text("privacy.requests.reference_placeholder"))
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
            cx.text("privacy.requests.received_on"),
            ui::field(
                cx,
                "privacy-new-received",
                cx.text("privacy.requests.received_on"),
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
            ui::text::label(t, cx.text("privacy.requests.use_case_number"))
                .color(t.colors.text_muted),
        )
        .field(
            ui::text::label(t, cx.text(d.regime.rule_key()))
                .color(t.colors.text_muted)
                .max_lines(4),
        )
        .focus("privacy-new-subject:input")
        .primary(cx.text("privacy.requests.create"), |app: &mut App, _| {
            create(app)
        })
        .on_dismiss(|app: &mut App, _| app.privacy.requests.draft = None);
    if let Some(e) = &d.error {
        dialog = dialog.field(ui::form::error(cx.theme(), "privacy-new-error", e));
    }
    dialog.build(cx)
}
