//! Replay and fuzz: the form that edits the chosen message, the buttons that send it, and the
//! rows of what came back. The sending itself is `replay`; this is the state and the view.
//!
//! Nothing is sent until a button is pressed, and a run is one press.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use domain::protocols::fields::{self, Edit, Field, Kind};
use domain::protocols::framing::write_uint;
use domain::protocols::fuzz;
use policy::{ActionRisk, PolicyDecision, ScopePolicy};
use weft::kit::Tone;
use weft::{Builtin, Cx, El, col, row};

use super::Say;
use super::model::{dir_index, edit_schema};
use super::replay::{self, Case, Egress, MAX_SEQUENCE, Outcome, Target};
use crate::App;
use ui::{self, FadeScroll, Kind as Look, Tokens, form, grid};

/// How long a send waits for the first reply bytes.
const REPLY_WAIT: Duration = Duration::from_millis(800);

#[derive(Default)]
pub(super) struct State {
    pub(super) host: String,
    pub(super) port: String,
    /// What the field-value input holds.
    pub(super) value: String,
    pub(super) value_error: Option<String>,
    /// The edits of the chosen message, by offset in the original bytes.
    pub(super) edits: Vec<Edit>,
    pub(super) count: String,
    pub(super) cases: String,
    pub(super) rows: Vec<replay::Row>,
    pub(super) chosen: Option<usize>,
    pub(super) busy: Option<Busy>,
    pub(super) error: Option<String>,
    /// A fuzz run the policy wants the operator to approve first.
    pub(super) confirm: Option<Confirm>,
    id: u64,
}

/// A fuzz run held for the operator's yes.
pub(super) struct Confirm {
    plan: Plan,
    field: String,
    host_port: String,
    reason: String,
}

pub(super) struct Busy {
    id: u64,
    cancel: Arc<AtomicBool>,
}

impl State {
    pub(super) fn new() -> State {
        State {
            count: "1".to_string(),
            cases: "32".to_string(),
            ..State::default()
        }
    }

    /// The edit of the field at `offset`, if any.
    pub(super) fn edit_at(&self, offset: usize) -> Option<&Edit> {
        self.edits.iter().find(|e| e.offset == offset)
    }

    /// Another message was chosen: its edits and the value being typed no longer apply.
    pub(super) fn reset_for_message(&mut self) {
        self.edits.clear();
        self.value.clear();
        self.value_error = None;
    }

    pub(super) fn clear_rows(&mut self) {
        self.rows.clear();
        self.chosen = None;
        self.error = None;
    }
}

/// What the value input says for `field`: a quoted string, hex bytes, or a number.
pub(super) fn parse_value(input: &str, field: &Field, say: &Say<'_>) -> Result<Vec<u8>, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err(say("dynamic_re.protocols.value_first", &[]));
    }
    if let Some(quoted) = s.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
        return Ok(quoted.as_bytes().to_vec());
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        let v: u64 = s
            .parse()
            .map_err(|_| say("dynamic_re.protocols.too_large", &[]))?;
        if !matches!(field.len, 1 | 2 | 4 | 8) {
            return Err(say(
                "dynamic_re.protocols.not_number",
                &[("len", &field.len)],
            ));
        }
        let big = !field.type_guess.contains("little");
        return write_uint(v, field.len as u8, big).ok_or_else(|| {
            say(
                "dynamic_re.protocols.does_not_fit",
                &[("value", &v), ("len", &field.len)],
            )
        });
    }
    let hex: String = s
        .split(|c: char| c.is_whitespace() || c == ',')
        .map(|t| t.strip_prefix("0x").unwrap_or(t))
        .collect();
    if hex.is_empty() || !hex.len().is_multiple_of(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(say("dynamic_re.protocols.value_forms", &[]));
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

/// Puts the value input into the chosen field as an edit.
pub(super) fn set_edit(app: &mut App) {
    let st = &app.dynamic_re.protocols;
    let Some(field) = st
        .field
        .and_then(|i| st.view.as_ref()?.fields.get(i).cloned())
    else {
        let why = app.text("dynamic_re.protocols.field_first");
        app.dynamic_re.protocols.run.value_error = Some(why);
        return;
    };
    let parsed = parse_value(&st.run.value, &field, &|key, args| app.format(key, args));
    let st = &mut app.dynamic_re.protocols;
    match parsed {
        Ok(with) => {
            st.run.edits.retain(|e| e.offset != field.offset);
            st.run.edits.push(Edit {
                offset: field.offset,
                len: field.len,
                with,
            });
            st.run.value.clear();
            st.run.value_error = None;
        }
        Err(e) => st.run.value_error = Some(e),
    }
}

/// The bytes of the chosen message with its edits and the length fields put right, and what
/// was fixed, in words.
pub(super) fn outgoing(app: &App) -> Result<(Vec<u8>, String), String> {
    let st = &app.dynamic_re.protocols;
    let (Some(a), Some(at)) = (&st.analysis, st.selected) else {
        return Err(app.text("dynamic_re.protocols.message_first"));
    };
    let msg = &a.messages[at];
    let schema = edit_schema(a, at);
    let bytes = fields::apply_edits(&msg.data, &st.run.edits, &schema, true)?;
    let fixed: Vec<&str> = schema
        .specs
        .iter()
        .filter(|s| {
            matches!(s.kind, Kind::Length { .. })
                && !st.run.edits.iter().any(|e| {
                    s.range(msg.data.len())
                        .is_some_and(|r| e.offset < r.end && r.start < e.offset + e.len.max(1))
                })
        })
        .map(|_| "length")
        .collect();
    let (size, edits) = (bytes.len(), st.run.edits.len());
    let note = if st.run.edits.is_empty() {
        app.format("dynamic_re.protocols.sends_captured", &[("size", &size)])
    } else if fixed.is_empty() {
        app.format(
            "dynamic_re.protocols.sends_edited",
            &[("size", &size), ("edits", &edits)],
        )
    } else {
        app.format(
            "dynamic_re.protocols.sends_fixed",
            &[("size", &size), ("edits", &edits)],
        )
    };
    Ok((bytes, note))
}

fn target(app: &App) -> Result<Target, String> {
    let run = &app.dynamic_re.protocols.run;
    let host = run.host.trim().to_string();
    if host.is_empty() {
        return Err(app.text("dynamic_re.protocols.host_first"));
    }
    let port = run
        .port
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|p| *p != 0)
        .ok_or_else(|| app.text("dynamic_re.protocols.port_range"))?;
    Ok(Target { host, port })
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    One,
    Sequence,
    Fuzz,
}

/// Proof that a fuzz run was approved: the policy allowed it outright ([`gate`]), or the
/// operator confirmed what it asked about ([`confirmed`]). `replay::fuzz` takes one by value.
/// The field and both constructors are private to this module, so nothing else can make one.
#[derive(Debug, PartialEq, Eq)]
pub struct FuzzApproval(());

impl FuzzApproval {
    const fn allowed_outright() -> Self {
        Self(())
    }

    const fn confirmed_by_operator() -> Self {
        Self(())
    }

    /// For tests of `replay::fuzz`, which have no gate to ask.
    #[cfg(test)]
    pub(super) const fn for_test() -> Self {
        Self(())
    }
}

/// What the policy says of fuzzing a target.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Gate {
    Go(FuzzApproval),
    /// The operator must say yes first; why. No approval exists until they do.
    Ask(String),
    Refuse(String),
}

/// Fuzzing sends malformed data: the policy rates it intrusive.
pub(super) fn gate(policy: &ScopePolicy, target: &Target) -> Gate {
    match policy.evaluate_host(
        &format!("{}:{}", target.host, target.port),
        ActionRisk::Intrusive,
    ) {
        PolicyDecision::Allow => Gate::Go(FuzzApproval::allowed_outright()),
        PolicyDecision::RequireApproval { reason } => Gate::Ask(reason),
        PolicyDecision::Deny { reason } => Gate::Refuse(reason),
    }
}

/// Starts a run of `mode` on the chosen message. A fuzz run first asks the policy: a hard
/// deny is a refusal, and "requires approval" waits for the operator's confirmation.
pub(super) fn go(app: &mut App, mode: Mode) {
    let run = &app.dynamic_re.protocols.run;
    if run.busy.is_some() || run.confirm.is_some() {
        return;
    }
    let plan = match plan(app, mode) {
        Ok(p) => p,
        Err(e) => {
            app.dynamic_re.protocols.run.error = Some(e);
            return;
        }
    };
    if mode != Mode::Fuzz {
        start(app, Launch::Replay, plan);
        return;
    }
    let Some(host) = app.host.clone() else {
        let why = app.text("dynamic_re.observer.no_workspace");
        app.dynamic_re.protocols.run.error = Some(why);
        return;
    };
    let st = &app.dynamic_re.protocols;
    let field = st
        .field
        .and_then(|i| st.view.as_ref()?.fields.get(i))
        .map_or_else(String::new, |f| f.name.clone());
    let target = plan.0.clone();
    app.spawn(
        async move {
            let policy = host.scope.lock().await.clone();
            gate(&policy, &target)
        },
        move |app, _, g| match g {
            Gate::Go(approval) => start(app, Launch::Fuzz(approval), plan),
            Gate::Ask(reason) => {
                app.dynamic_re.protocols.run.confirm = Some(Confirm {
                    host_port: format!("{}:{}", plan.0.host, plan.0.port),
                    field,
                    reason,
                    plan,
                });
            }
            Gate::Refuse(reason) => {
                let why = app.format("dynamic_re.protocols.fuzz_refused", &[("reason", &reason)]);
                app.dynamic_re.protocols.run.error = Some(why);
            }
        },
    );
}

/// The operator said yes to the held fuzz run.
fn confirmed(app: &mut App) {
    if let Some(c) = app.dynamic_re.protocols.run.confirm.take() {
        start(
            app,
            Launch::Fuzz(FuzzApproval::confirmed_by_operator()),
            c.plan,
        );
    }
}

/// The confirmation of a fuzz run, when one is held.
pub(super) fn confirm_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let Some(c) = &app.dynamic_re.protocols.run.confirm else {
        return Vec::new();
    };
    let t = cx.theme();
    let body = col()
        .w_full()
        .gap(8.0)
        .child(ui::text::body(
            t,
            cx.format(
                "dynamic_re.protocols.confirm_target",
                &[("target", &c.host_port)],
            ),
        ))
        .child(ui::text::body(
            t,
            cx.format("dynamic_re.protocols.confirm_field", &[("field", &c.field)]),
        ))
        .child(ui::text::body(
            t,
            cx.plural(
                "dynamic_re.protocols.confirm_cases",
                c.plan.2.len() as f64,
                &[("count", &c.plan.2.len())],
            ),
        ))
        .child(ui::text::body_strong(
            t,
            cx.text("dynamic_re.protocols.confirm_warning"),
        ))
        .child(ui::text::caption(t, c.reason.clone()).max_lines(3));
    ui::dialog(
        "protocols-fuzz-confirm",
        cx.text("dynamic_re.protocols.confirm_title"),
    )
    .width(480.0)
    .field(body)
    .primary("Fuzz", |s: &mut App, _| confirmed(s))
    .on_dismiss(|s: &mut App, _| s.dynamic_re.protocols.run.confirm = None)
    .build(cx)
}

/// What `start` runs: a replay needs no approval, a fuzz run carries its proof.
enum Launch {
    Replay,
    Fuzz(FuzzApproval),
}

/// Runs `plan`: the target has been through the gates the launch needs.
fn start(app: &mut App, launch: Launch, plan: Plan) {
    let (target, payloads, cases) = plan;
    let Some(host) = app.host.clone() else {
        let why = app.text("dynamic_re.observer.no_workspace");
        app.dynamic_re.protocols.run.error = Some(why);
        return;
    };
    let words = replay::Words::new(|key| app.text(key));
    let run = &mut app.dynamic_re.protocols.run;
    run.id += 1;
    let id = run.id;
    let cancel = Arc::new(AtomicBool::new(false));
    run.busy = Some(Busy {
        id,
        cancel: Arc::clone(&cancel),
    });
    run.error = None;
    run.rows.clear();
    run.chosen = None;
    let ui = app.ui.clone();
    let on_row = move |row: replay::Row| {
        if let Some(ui) = &ui {
            ui.send(move |app: &mut App, _| {
                let run = &mut app.dynamic_re.protocols.run;
                if run.busy.as_ref().is_some_and(|b| b.id == id) {
                    run.rows.push(row);
                }
            });
        }
    };
    let work = policy::stop::begin(policy::stop::WorkKind::Replay);
    work.sets(Arc::clone(&cancel));
    app.spawn(
        async move {
            let _work = work;
            let egress = Egress {
                policy: host.scope.lock().await.clone(),
                pacer: host.pacer.lock().await.clone(),
                upstream: proxy::Upstream::load(&host.store)?,
                words,
            };
            match launch {
                Launch::Fuzz(approval) => {
                    let mut it = payloads.into_iter();
                    let baseline = it.next().unwrap_or_default();
                    let _ = it;
                    replay::fuzz(
                        approval,
                        &egress,
                        &target,
                        replay::series(baseline, cases),
                        REPLY_WAIT,
                        cancel,
                        on_row,
                    )
                    .await
                }
                Launch::Replay => {
                    replay::replay(&egress, &target, &payloads, REPLY_WAIT, &cancel, on_row).await
                }
            }
        },
        move |app, _, result| {
            let run = &mut app.dynamic_re.protocols.run;
            if !run.busy.as_ref().is_some_and(|b| b.id == id) {
                return;
            }
            run.busy = None;
            if let Err(e) = result {
                run.error = Some(e);
            }
        },
    );
}

type Plan = (Target, Vec<Vec<u8>>, Vec<Case>);

fn plan(app: &App, mode: Mode) -> Result<Plan, String> {
    let target = target(app)?;
    let st = &app.dynamic_re.protocols;
    let (Some(a), Some(at)) = (&st.analysis, st.selected) else {
        return Err(app.text("dynamic_re.protocols.message_first"));
    };
    let (first, _) = outgoing(app)?;
    match mode {
        Mode::One => Ok((target, vec![first], Vec::new())),
        Mode::Sequence => {
            let n: usize = st
                .run
                .count
                .trim()
                .parse()
                .ok()
                .filter(|n| (1..=MAX_SEQUENCE).contains(n))
                .ok_or_else(|| {
                    app.format(
                        "dynamic_re.protocols.sequence_range",
                        &[("max", &MAX_SEQUENCE)],
                    )
                })?;
            let chosen = &a.messages[at];
            let mut payloads = vec![first];
            payloads.extend(
                a.messages[at + 1..]
                    .iter()
                    .filter(|m| m.flow == chosen.flow && m.dir == chosen.dir)
                    .take(n - 1)
                    .map(|m| m.data.clone()),
            );
            Ok((target, payloads, Vec::new()))
        }
        Mode::Fuzz => {
            let field = st
                .field
                .and_then(|i| st.view.as_ref()?.fields.get(i).cloned())
                .ok_or_else(|| app.text("dynamic_re.protocols.fuzz_field_first"))?;
            let limit: usize = st
                .run
                .cases
                .trim()
                .parse()
                .ok()
                .filter(|n| (1..=fuzz::MAX_CASES).contains(n))
                .ok_or_else(|| {
                    app.format(
                        "dynamic_re.protocols.cases_range",
                        &[("max", &fuzz::MAX_CASES)],
                    )
                })?;
            let msg = &a.messages[at];
            let schema = edit_schema(a, at);
            let original = msg.data.get(field.range()).unwrap_or(&[]);
            let others: Vec<Edit> = st
                .run
                .edits
                .iter()
                .filter(|e| e.offset != field.offset)
                .cloned()
                .collect();
            let cases: Vec<Case> = fuzz::cases(original)
                .into_iter()
                .filter_map(|c| {
                    let mut edits = others.clone();
                    edits.push(Edit {
                        offset: field.offset,
                        len: field.len,
                        with: c.value,
                    });
                    fields::apply_edits(&msg.data, &edits, &schema, true)
                        .ok()
                        .map(|payload| Case {
                            label: c.label,
                            payload,
                        })
                })
                .take(limit)
                .collect();
            if cases.is_empty() {
                return Err(app.text("dynamic_re.protocols.no_value_fits"));
            }
            let _ = dir_index(msg.dir);
            Ok((target, vec![first], cases))
        }
    }
}

pub(super) fn stop(app: &mut App) {
    if let Some(b) = &app.dynamic_re.protocols.run.busy {
        b.cancel.store(true, Ordering::Relaxed);
    }
}

// ---- View ------------------------------------------------------------------------------

/// The send form: target, field edit, and the three buttons.
pub(super) fn form_view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.dynamic_re.protocols;
    let run = &st.run;
    let busy = run.busy.is_some();
    let field = st.field.and_then(|i| st.view.as_ref()?.fields.get(i));
    let host = ui::field(cx, "protocols-host", cx.text("ui.host"), run.host.clone())
        .placeholder(cx.text("dynamic_re.protocols.host_hint"))
        .on_change(|s: &mut App, _, v| s.dynamic_re.protocols.run.host = v)
        .build(cx)
        .w_full();
    let port = ui::field(cx, "protocols-port", cx.text("ui.port"), run.port.clone())
        .placeholder("port")
        .on_change(|s: &mut App, _, v| s.dynamic_re.protocols.run.port = v)
        .build(cx)
        .w(96.0);
    let value_label = match field {
        Some(f) => cx.format(
            "dynamic_re.protocols.new_value",
            &[("name", &f.name), ("offset", &f.offset), ("len", &f.len)],
        ),
        None => cx.text("dynamic_re.protocols.new_value_chosen").to_string(),
    };
    let value = ui::field(cx, "protocols-value", &value_label, run.value.clone())
        .placeholder(cx.text("dynamic_re.protocols.value_hint"))
        .on_change(|s: &mut App, _, v| s.dynamic_re.protocols.run.value = v)
        .on_submit(|s: &mut App, _| set_edit(s))
        .build(cx)
        .w_full();
    let set = ui::button(
        cx,
        "protocols-set-edit",
        cx.text("dynamic_re.protocols.set"),
        Look::Quiet,
    )
    .disabled(field.is_none() || run.value.trim().is_empty())
    .on_press(|s: &mut App, _| set_edit(s))
    .build(cx);
    let reset = ui::button(
        cx,
        "protocols-reset-edits",
        cx.text("dynamic_re.protocols.reset_edits"),
        Look::Ghost,
    )
    .disabled(run.edits.is_empty())
    .on_press(|s: &mut App, _| {
        let run = &mut s.dynamic_re.protocols.run;
        run.edits.clear();
        run.value_error = None;
    })
    .build(cx);
    let preview = match outgoing(app) {
        Ok((_, note)) => ui::text::caption(t, note.clone()).tooltip(note),
        Err(e) => ui::text::caption(t, e.clone())
            .color(t.colors.danger)
            .tooltip(e),
    };
    let send = ui::button(
        cx,
        "protocols-send",
        cx.text("dynamic_re.protocols.send"),
        Look::Primary,
    )
    .icon(Builtin::Send)
    .disabled(busy)
    .on_press(|s: &mut App, _| go(s, Mode::One))
    .build(cx);
    let count = ui::field(
        cx,
        "protocols-count",
        cx.text("dynamic_re.protocols.in_sequence"),
        run.count.clone(),
    )
    .on_change(|s: &mut App, _, v| s.dynamic_re.protocols.run.count = v)
    .build(cx)
    .w(96.0);
    let seq = ui::button(
        cx,
        "protocols-send-sequence",
        cx.text("dynamic_re.protocols.send_sequence"),
        Look::Quiet,
    )
    .disabled(busy)
    .on_press(|s: &mut App, _| go(s, Mode::Sequence))
    .build(cx);
    let cases = ui::field(
        cx,
        "protocols-cases",
        cx.text("dynamic_re.protocols.fuzz_cases"),
        run.cases.clone(),
    )
    .on_change(|s: &mut App, _, v| s.dynamic_re.protocols.run.cases = v)
    .build(cx)
    .w(96.0);
    let fuzz_button = ui::button(
        cx,
        "protocols-fuzz",
        cx.text("dynamic_re.protocols.fuzz_chosen"),
        Look::Quiet,
    )
    .icon(Builtin::Bug)
    .disabled(busy || field.is_none())
    .on_press(|s: &mut App, _| go(s, Mode::Fuzz))
    .build(cx);
    let stop_button = ui::button(cx, "protocols-stop", cx.text("ui.stop"), Look::Danger)
        .icon(Builtin::Stop)
        .disabled(!busy)
        .on_press(|s: &mut App, _| stop(s))
        .build(cx);
    let mut c = col()
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(weft::Align::End)
                .child(form::field(cx, "protocols-host-field", cx.text("ui.host"), host).grow(1.0))
                .child(form::field(
                    cx,
                    "protocols-port-field",
                    cx.text("ui.port"),
                    port,
                )),
        )
        .child(form::field(
            cx,
            "protocols-count-field",
            cx.text("dynamic_re.protocols.messages"),
            count,
        ))
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(weft::Align::Center)
                .child(send)
                .child(seq),
        )
        .child(form::field(
            cx,
            "protocols-cases-field",
            cx.text("dynamic_re.protocols.cases"),
            cases,
        ))
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(weft::Align::Center)
                .child(fuzz_button)
                .child(stop_button),
        )
        .child(form::field(
            cx,
            "protocols-value-field",
            &value_label,
            value,
        ))
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(weft::Align::Center)
                .child(set)
                .child(reset),
        );
    if let Some(e) = &run.value_error {
        c = c.child(
            ui::text::caption(t, e.clone())
                .color(t.colors.danger)
                .tooltip(e.clone()),
        );
    }
    c = c
        .child(preview)
        .child(ui::text::caption(t, cx.text("dynamic_re.protocols.send_note")).max_lines(3));
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "protocols-send-scroll", ui::Surface::Island)
        .child(c)
}

/// A row's case as the window says it; a fuzz case's own name stays as it is.
fn case_name(cx: &Cx, label: &str) -> String {
    if label == replay::BASELINE {
        return cx.text("dynamic_re.protocols.original").to_string();
    }
    match label.strip_prefix(replay::MESSAGE) {
        Some(n) => cx.format("dynamic_re.protocols.message_n", &[("n", &n)]),
        None => label.to_string(),
    }
}

/// What a run sent and what came back, a row each, and the chosen row's reply as bytes.
pub(super) fn results_view(app: &App, cx: &Cx, span: (f32, f32)) -> El<App> {
    let t = cx.theme();
    let run = &app.dynamic_re.protocols.run;
    if let Some(e) = &run.error {
        let dismiss = ui::button(
            cx,
            "protocols-run-dismiss",
            cx.text("dynamic_re.protocols.dismiss"),
            Look::Quiet,
        )
        .on_press(|s: &mut App, _| s.dynamic_re.protocols.run.error = None)
        .build(cx);
        return ui::empty_state(
            cx,
            "protocols-run-error",
            cx.text("dynamic_re.protocols.nothing_sent"),
            Some(e),
            Some(dismiss),
        );
    }
    if run.rows.is_empty() {
        let words = if run.busy.is_some() {
            cx.text("dynamic_re.protocols.waiting")
        } else {
            cx.text("dynamic_re.protocols.send_hint")
        };
        return ui::empty_state(
            cx,
            "protocols-run-empty",
            cx.text("dynamic_re.protocols.nothing_yet"),
            Some(words),
            None,
        );
    }
    let ink = grid::Ink::of(t);
    let cols = [
        grid::Col::fill(cx.text("dynamic_re.protocols.case"), 120.0),
        grid::Col::num(cx.text("dynamic_re.protocols.sent"), 64.0),
        grid::Col::num(cx.text("dynamic_re.protocols.reply"), 64.0),
        grid::Col::num(cx.text("ui.time"), 72.0).drops(2),
        grid::Col::text(cx.text("dynamic_re.results.result"), 100.0).drops(1),
        grid::Col::text(cx.text("dynamic_re.protocols.differs_head"), 72.0),
        grid::Col::num("#", 40.0).drops(3),
    ];
    let table = grid::Table::new(&ink, &cols);
    let rows: Vec<El<App>> = run
        .rows
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let tone = match (&r.outcome, r.differs) {
                (Outcome::Failed(_), _) => ink.body,
                (_, true) => ink.strong,
                _ => ink.muted,
            };
            table
                .row(
                    run.chosen == Some(i),
                    vec![
                        Some(grid::words(&ink, case_name(cx, &r.label), ink.body)),
                        Some(grid::figure(&ink, r.sent.len().to_string())),
                        Some(grid::figure(&ink, r.reply.len().to_string())),
                        Some(grid::figure(&ink, format!("{} ms", r.ms))),
                        Some(grid::words(&ink, r.outcome.label(cx), tone)),
                        Some(grid::words(
                            &ink,
                            cx.text(if r.differs {
                                "dynamic_re.protocols.differs"
                            } else {
                                "dynamic_re.protocols.same"
                            })
                            .to_string(),
                            tone,
                        )),
                        Some(grid::figure(&ink, (i + 1).to_string())),
                    ],
                )
                .key(format!("protocols-result-{i}"))
                .on_press(move |s: &mut App| s.dynamic_re.protocols.run.chosen = Some(i))
        })
        .collect();
    let note = run.busy.is_some().then(|| {
        cx.format(
            "dynamic_re.protocols.sent_so_far",
            &[("count", &run.rows.len())],
        )
    });
    let table = table.list(
        cx,
        "protocols-results",
        "protocols-results-scroll",
        rows,
        note,
    );
    let Some(r) = run.chosen.and_then(|i| run.rows.get(i)) else {
        return table;
    };
    let dump = hex_dump(&r.reply, cx.text("dynamic_re.protocols.no_bytes"));
    let version = ui::text_version(&dump);
    let reply = col()
        .w_full()
        .h_full()
        .child(
            ui::strip(cx, "protocols-reply-strip").child(ui::text::body_strong(
                t,
                cx.format(
                    "dynamic_re.protocols.reply_to",
                    &[
                        ("case", &case_name(cx, &r.label)),
                        (
                            "size",
                            &cx.plural(
                                "dynamic_re.protocols.bytes_wide",
                                r.reply.len() as f64,
                                &[("count", &r.reply.len())],
                            ),
                        ),
                    ],
                ),
            )),
        )
        .child(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .child(ui::code_view("protocols-reply", dump, version).build(cx)),
        );
    // The results over the chosen reply, the divider moving the share.
    ui::split(
        "protocols-reply-split",
        cx.text("dynamic_re.protocols.resize_reply"),
        &app.dynamic_re.protocols.splits.get("protocols-reply-split"),
        span,
    )
    .over(0.6)
    .build(cx, table, reply, |s| {
        s.dynamic_re.protocols.splits.at("protocols-reply-split")
    })
    .grow(1.0)
    .h(0.0)
}

/// `bytes` as a dump, 16 to a line: offset, hex, text.
fn hex_dump(bytes: &[u8], empty: &str) -> String {
    let mut out = String::new();
    for (i, chunk) in bytes.chunks(16).enumerate().take(4096) {
        let text: String = chunk
            .iter()
            .map(|&b| {
                if (0x20..0x7f).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        out.push_str(&format!(
            "{:06x}  {:<47}  {text}\n",
            i * 16,
            fields::hex(chunk)
        ));
    }
    if out.is_empty() {
        out.push_str(empty);
        out.push('\n');
    }
    out
}

pub(super) fn tone_of(cx: &Cx, app: &App) -> Option<(String, Tone)> {
    app.dynamic_re.protocols.run.busy.as_ref().map(|_| {
        (
            cx.text("dynamic_re.protocols.sending").to_string(),
            Tone::Accent,
        )
    })
}
