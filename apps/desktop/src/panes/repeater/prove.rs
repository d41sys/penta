//! Prove…: a finding proven from a tab, by the same gate an agent's proof goes through. The tab
//! is the attack; the dialog asks for the control and for what shows the problem. Only a proof
//! that holds writes a finding ([`agent::proof_gate::person`]).

use std::collections::BTreeMap;

use agent::proof_gate::person::{self, Claim, Seen, Shows, Unproven};
use agent::verifier::PocRequest;
use proxy::ReplayRequest;
use proxy::authz::roles::ANONYMOUS;
use proxy::tags::{Piece, check};
use tokio::sync::oneshot;
use weft::kit::Tone;
use weft::{Cx, El};

use super::wire::{Draft, origin_of};
use super::{Busy, Restored, Sent, Tab};
use crate::App;
use crate::panes::findings::words::severity_key;
use ui::{self, Tokens, form};

const SEVERITIES: [&str; 5] = ["critical", "high", "medium", "low", "info"];
/// The choices of what shows the problem, in the order of [`Form::shows`].
const SHOWS: [&str; 6] = [
    "repeater.prove.shows.text",
    "repeater.prove.shows.pattern",
    "repeater.prove.shows.header",
    "repeater.prove.shows.computed",
    "repeater.prove.shows.delay",
    "repeater.prove.shows.script",
];
const TEXT: usize = 0;
const PATTERN: usize = 1;
const HEADER: usize = 2;

/// What the control can be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Control {
    /// What another tab holds, by id.
    Tab(String),
    /// A send of this tab, by its time.
    Send(i64),
    /// The attack with its sign-in left out.
    NoLogin,
    /// The attack sent as a saved role.
    Role(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Pick {
    Control,
    Shows,
    Attacker,
    Victim,
    Severity,
}

/// What the dialog shows.
pub(super) enum Step {
    Ask,
    /// The proof changes data: waiting for a yes.
    Confirm(Box<person::Ready>),
    Running,
    /// Proven: the finding and what to say about it.
    Done {
        id: String,
        words: String,
    },
}

pub struct Form {
    /// The tab that is the attack.
    pub(super) tab: String,
    pub(super) controls: Vec<Control>,
    pub(super) control: usize,
    pub(super) shows: usize,
    pub(super) value: String,
    pub(super) status: String,
    pub(super) control_status: String,
    pub(super) title: String,
    pub(super) cwe: String,
    pub(super) severity: usize,
    pub(super) roles: Vec<String>,
    /// Who sends the attack: 0 is not said, 1 without a login, `n` is `roles[n - 2]`.
    pub(super) attacker: usize,
    /// 0 is none; `n` is `roles[n - 1]`.
    pub(super) victim: usize,
    pub(super) open: Option<Pick>,
    pub(super) error: Option<String>,
    pub(super) step: Step,
    /// Which run the answer on its way belongs to.
    run: u64,
}

/// The control offered first: a tab of the same group, else an earlier send that differs, else
/// another tab, else the first there is. One with a tag that makes a new value each time is never
/// it, since a proof refuses it.
fn first_control(tabs: &[Tab], tab: &Tab, controls: &[Control]) -> usize {
    let other_tab = |id: &String| tabs.iter().find(|t| t.id == *id);
    let fixed = |text: &str, tags: bool| !tags || matches!(check(&[Piece::Text(text)]), Ok(None));
    let offered = |control: &Control| match control {
        Control::Tab(id) => other_tab(id).is_some_and(|t| fixed(&t.text, t.tags)),
        Control::Send(at) => tab
            .sends
            .iter()
            .find(|sent| sent.sent_at_ms == *at)
            .is_some_and(|sent| fixed(&sent.raw, sent.tags)),
        Control::NoLogin | Control::Role(_) => true,
    };
    let at =
        |wanted: &dyn Fn(&Control) -> bool| controls.iter().position(|c| wanted(c) && offered(c));
    at(&|c| {
        matches!(c, Control::Tab(id)
            if tab.group.is_some() && other_tab(id).is_some_and(|t| t.group == tab.group))
    })
    .or_else(|| {
        // The newest first.
        tab.sends
            .iter()
            .rev()
            .filter(|sent| sent.raw != tab.text || sent.tags != tab.tags)
            .find_map(|sent| at(&|c| *c == Control::Send(sent.sent_at_ms)))
    })
    .or_else(|| at(&|c| matches!(c, Control::Tab(_))))
    .or_else(|| at(&|_| true))
    .unwrap_or(0)
}

/// Open the dialog for the active tab, with `text` as what shows the problem.
pub(super) fn open(app: &mut App, text: &str) {
    open_with(app, TEXT, text.trim().to_string());
}

/// Open the dialog on text selected in the response: a part of the body is what shows the
/// problem, a part of a header asks about that header, and anything else proves nothing.
pub(super) fn from_selection(app: &mut App, selected: &str) {
    let selected = selected.trim();
    if selected.contains(['\n', '\r']) {
        app.toast(Tone::Warning, app.text("repeater.prove.select.line"));
        return;
    }
    let Some(hop) = app.repeater.tab().and_then(Tab::shown_hop) else {
        return;
    };
    if hop.body_text.contains(selected) {
        open_with(app, TEXT, selected.to_string());
        return;
    }
    let header = hop
        .headers
        .iter()
        .find_map(|(name, value)| header_pattern(name, value, selected));
    match header {
        Some(pattern) => open_with(app, HEADER, pattern),
        None => app.toast(Tone::Warning, app.text("repeater.prove.select.elsewhere")),
    }
}

/// `name: pattern` for a selection within one header, as `Name: value` or a part of either.
fn header_pattern(name: &str, value: &str, selected: &str) -> Option<String> {
    let after = selected
        .get(..name.len())
        .filter(|head| head.eq_ignore_ascii_case(name))
        .map(|_| &selected[name.len()..]);
    let part = match after {
        Some(after) if after.is_empty() || after.starts_with(char::is_whitespace) => after.trim(),
        Some(after) => after.strip_prefix(':')?.trim(),
        None => selected,
    };
    let part = match part {
        "" => value,
        part if value.contains(part) => part,
        _ => return None,
    };
    Some(format!("{name}: {}", regex::escape(part)))
}

fn open_with(app: &mut App, shows: usize, value: String) {
    if app.repeater.busy.is_some() {
        app.toast(Tone::Warning, app.text("repeater.prove.busy"));
        return;
    }
    let Some(host) = app.host.clone() else { return };
    let Some(tab) = app.repeater.tab() else {
        return;
    };
    let id = tab.id.clone();
    let request = tab.draft().prepare().and_then(|sent| poc(sent.request));
    let roles = host.proof_roles(request.ok());
    app.spawn(roles, move |app, _, read| {
        let (roles, held) = read.unwrap_or_default();
        // Only where it was asked for, and never over a dialog the person already fills in.
        let r = &app.repeater;
        let free = r.prove.is_none()
            && r.curl.is_none()
            && app.tag_preview.is_none()
            && app.decoded.is_none();
        if free && r.busy.is_none() && r.tab().is_some_and(|tab| tab.id == id) {
            show(app, shows, value, roles, held);
        }
    });
}

/// Show the dialog for the active tab; `held` is the one of `roles` its own credential is of.
fn show(app: &mut App, shows: usize, value: String, roles: Vec<String>, held: Option<String>) {
    let r = &app.repeater;
    let Some(tab) = r.tab() else { return };
    let controls: Vec<Control> = r
        .tabs
        .iter()
        .filter(|t| t.id != tab.id)
        .map(|t| Control::Tab(t.id.clone()))
        .chain(
            tab.sends
                .iter()
                .rev()
                .filter(|sent| !sent.hops.is_empty())
                .map(|sent| Control::Send(sent.sent_at_ms)),
        )
        .chain([Control::NoLogin])
        .chain(roles.iter().cloned().map(Control::Role))
        .collect();
    let control = first_control(&r.tabs, tab, &controls);
    let attacker = held
        .and_then(|name| roles.iter().position(|role| *role == name))
        .map_or(0, |at| at + 2);
    let form = Form {
        tab: tab.id.clone(),
        control,
        controls,
        shows,
        value,
        status: String::new(),
        control_status: String::new(),
        title: String::new(),
        cwe: String::new(),
        severity: 2,
        roles,
        attacker,
        victim: 0,
        open: None,
        error: None,
        step: Step::Ask,
        run: 0,
    };
    app.repeater.open = None;
    app.repeater.prove = Some(form);
}

/// Close the dialog, stopping a run.
pub(super) fn close(app: &mut App) {
    if app.repeater.busy == Some(Busy::Prove) {
        super::cancel(app);
        app.repeater.busy = None;
    }
    app.repeater.prove = None;
}

/// The request a proof sends for `request`, as the gate takes one.
fn poc(request: ReplayRequest) -> Result<PocRequest, String> {
    let body = match String::from_utf8(request.body) {
        Ok(body) => Some(body).filter(|body| !body.is_empty()),
        Err(_) => return Err(crate::i18n::text("repeater.prove.error.binary")),
    };
    let mut headers = BTreeMap::<String, String>::new();
    for (name, value) in request.headers.iter() {
        if name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        if name.eq_ignore_ascii_case("host") {
            // A proof goes to the URL's host, and says so.
            let own = origin_of(&request.url)
                .split_once("://")
                .map(|(_, host)| host.eq_ignore_ascii_case(value.trim()));
            if own != Some(true) {
                return Err(crate::i18n::text("repeater.prove.error.host"));
            }
            continue;
        }
        // One header of each name: repeats are joined as a server reads them.
        let joint = if name.eq_ignore_ascii_case("cookie") {
            "; "
        } else {
            ", "
        };
        let key = headers
            .keys()
            .find(|k| k.eq_ignore_ascii_case(name))
            .map_or_else(|| name.to_string(), String::clone);
        headers
            .entry(key)
            .and_modify(|held| {
                held.push_str(joint);
                held.push_str(value);
            })
            .or_insert_with(|| value.to_string());
    }
    Ok(PocRequest {
        method: request.method,
        url: request.url,
        headers,
        body,
        account: None,
    })
}

/// The refusals of a tag that makes a new value each time, for the attack and for the control.
const ATTACK_VARIES: &str = "repeater.prove.error.varies";
const CONTROL_VARIES: &str = "repeater.prove.error.control_varies";

/// The request `draft` is sent as. A proof sends the same request again, so one with a tag that
/// makes a new value each time proves nothing: `varies` says so.
fn request_of(draft: Draft, varies: &str) -> Result<PocRequest, String> {
    let prepared = draft.prepare()?;
    match prepared.varies {
        Some(tag) => Err(crate::i18n::format(varies, &[("tag", &tag)])),
        None => poc(prepared.request),
    }
}

/// The answer `sent` got, when all of it is held.
fn answer(sent: &Sent) -> Option<Seen> {
    let hop = sent
        .hops
        .first()
        .filter(|hop| hop.restored == Restored::Live && hop.cut.is_none())?;
    Some(Seen {
        status: hop.status,
        headers: hop
            .headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        body: hop.body.to_vec(),
    })
}

fn status(field: &str) -> Result<Option<u16>, String> {
    let field = field.trim();
    if field.is_empty() {
        return Ok(None);
    }
    field
        .parse()
        .ok()
        .filter(|n| (100..600).contains(n))
        .map(Some)
        .ok_or_else(|| crate::i18n::text("repeater.prove.error.status"))
}

/// The claim the dialog states, or why it states none.
fn claim(app: &App, form: &Form) -> Result<Claim, String> {
    let tabs = &app.repeater.tabs;
    let tab = tabs
        .iter()
        .find(|t| t.id == form.tab)
        .ok_or_else(|| crate::i18n::text("repeater.prove.error.gone"))?;
    let attack = request_of(tab.draft(), ATTACK_VARIES)?;
    let mut control_role = None;
    let mut control_seen = None;
    let control = match form.controls.get(form.control) {
        Some(Control::Tab(id)) => {
            let other = tabs
                .iter()
                .find(|t| t.id == *id)
                .ok_or_else(|| crate::i18n::text("repeater.prove.error.gone"))?;
            // An earlier answer is this request's only when it was the same request.
            control_seen = other
                .shown()
                .filter(|sent| other.holds(sent))
                .and_then(answer);
            request_of(other.draft(), CONTROL_VARIES)?
        }
        Some(Control::Send(at)) => {
            let sent = tab
                .sends
                .iter()
                .find(|sent| sent.sent_at_ms == *at)
                .ok_or_else(|| crate::i18n::text("repeater.prove.error.gone"))?;
            control_seen = answer(sent);
            let draft = Draft {
                text: &sent.raw,
                target: &sent.target,
                tags: sent.tags,
                ..tab.draft()
            };
            request_of(draft, CONTROL_VARIES)?
        }
        Some(Control::NoLogin) => {
            control_role = Some(ANONYMOUS.to_string());
            attack.clone()
        }
        Some(Control::Role(name)) => {
            control_role = Some(name.clone());
            attack.clone()
        }
        None => return Err(crate::i18n::text("repeater.prove.error.gone")),
    };
    let value = form.value.clone();
    let shows = match form.shows {
        TEXT => Shows::Text(value),
        PATTERN => Shows::Pattern(value),
        HEADER => Shows::Header(value),
        3 => Shows::Computed,
        4 => Shows::Delay,
        _ => Shows::Script,
    };
    Ok(Claim {
        title: form.title.clone(),
        cwe: form.cwe.clone(),
        severity: SEVERITIES[form.severity.min(SEVERITIES.len() - 1)].to_string(),
        attack,
        control,
        control_role,
        attack_as: match form.attacker {
            0 => None,
            1 => Some(ANONYMOUS.to_string()),
            n => form.roles.get(n - 2).cloned(),
        },
        victim_role: form
            .victim
            .checked_sub(1)
            .and_then(|i| form.roles.get(i))
            .cloned(),
        shows,
        status: status(&form.status)?,
        control_status: status(&form.control_status)?,
        control_seen,
    })
}

/// Why nothing is proven, and what to change.
pub(super) fn why(why: &Unproven) -> String {
    let t = |key: &str| crate::i18n::text(key);
    let f = |key: &str, e: &dyn std::fmt::Display| crate::i18n::format(key, &[("e", e)]);
    match why {
        Unproven::NoTitle => t("repeater.prove.why.title"),
        Unproven::BadCwe => t("repeater.prove.why.cwe"),
        Unproven::TextTooShort => t("repeater.prove.why.short"),
        Unproven::TextIsInput => t("repeater.prove.why.input"),
        Unproven::ControlShows => t("repeater.prove.why.control_shows"),
        Unproven::SameRequest => t("repeater.prove.why.same"),
        Unproven::OtherRequest(parts) => f("repeater.prove.why.other", parts),
        Unproven::NeedsScript => t("repeater.prove.why.script"),
        Unproven::NeedsServerWork => t("repeater.prove.why.server_work"),
        Unproven::NeedsLocation => t("repeater.prove.why.location"),
        Unproven::Destroys => t("repeater.prove.why.destroys"),
        Unproven::WritesNotCompared => t("repeater.prove.why.writes"),
        Unproven::OutOfScope(e) => f("repeater.prove.why.scope", e),
        Unproven::Role(e) => f("repeater.prove.why.role", e),
        Unproven::Invalid(e) => f("repeater.prove.why.invalid", e),
        Unproven::AttackMissed => t("repeater.prove.why.missed"),
        Unproven::ControlHolds => t("repeater.prove.why.control_holds"),
        Unproven::RepeatMissed => t("repeater.prove.why.repeat"),
        Unproven::Cached => t("repeater.prove.why.cached"),
        Unproven::ControlAnswered(status) => f("repeater.prove.why.control_status", status),
        Unproven::AttackAnswered(status) => f("repeater.prove.why.attack_status", status),
        Unproven::WhoAttacks => t("repeater.prove.why.who"),
        Unproven::OwnData => t("repeater.prove.why.own"),
        Unproven::SignIn(e) => f("repeater.prove.why.sign_in", e),
        Unproven::ControlSignIn(e) => f("repeater.prove.why.control_sign_in", e),
        Unproven::Unreadable => t("repeater.prove.why.unreadable"),
        Unproven::RedirectEchoed => t("repeater.prove.why.redirect"),
        Unproven::StatusOnly => t("repeater.prove.why.status_only"),
        Unproven::Echoed => t("repeater.prove.why.echoed"),
        Unproven::NoBrowser => t("repeater.prove.why.no_browser"),
        Unproven::Slow => t("repeater.prove.why.slow"),
        Unproven::Whose => t("repeater.prove.why.whose"),
        Unproven::Anyone => t("repeater.prove.why.anyone"),
        Unproven::Held(e) => f("repeater.prove.why.held", e),
    }
}

/// Start `job`, keeping Stop and "one at a time" as a send does, and hand its answer to `done`
/// unless the dialog has moved on.
fn run<T: Send + 'static>(
    app: &mut App,
    job: impl Future<Output = Result<T, String>> + Send + 'static,
    done: impl FnOnce(&mut App, Result<T, String>) + Send + 'static,
) {
    let Some(form) = app.repeater.prove.as_mut() else {
        return;
    };
    form.step = Step::Running;
    form.error = None;
    form.open = None;
    form.run += 1;
    let number = form.run;
    let (cancel, cancelled) = oneshot::channel::<()>();
    app.repeater.cancel = Some(cancel);
    app.repeater.busy = Some(Busy::Prove);
    let job = async move {
        tokio::select! {
            result = job => result,
            _ = cancelled => Err("Request cancelled".to_string()),
        }
    };
    app.spawn(job, move |app, _, result| {
        if app.repeater.prove.as_ref().is_none_or(|f| f.run != number) {
            return;
        }
        app.repeater.busy = None;
        app.repeater.cancel = None;
        done(app, result);
    });
}

fn refused(app: &mut App, error: String) {
    if let Some(form) = app.repeater.prove.as_mut() {
        form.step = Step::Ask;
        form.error = Some(error);
    }
}

/// The dialog's Prove: check what can be checked without sending, ask when it changes data,
/// else send.
pub(super) fn start(app: &mut App) {
    if app.repeater.busy.is_some() {
        app.toast(Tone::Warning, app.text("repeater.prove.busy"));
        return;
    }
    let Some(host) = app.host.clone() else { return };
    let Some(form) = app.repeater.prove.as_ref() else {
        return;
    };
    let claim = match claim(app, form) {
        Ok(claim) => claim,
        Err(e) => return refused(app, e),
    };
    run(app, host.proof_ready(claim), |app, result| match result {
        Ok(Ok(ready)) if ready.writes().is_some() => {
            if let Some(form) = app.repeater.prove.as_mut() {
                form.step = Step::Confirm(Box::new(ready));
            }
        }
        Ok(Ok(ready)) => send(app, ready),
        Ok(Err(unproven)) => refused(app, why(&unproven)),
        Err(e) => refused(app, e),
    });
}

/// The yes to a proof that changes data.
fn confirmed(app: &mut App) {
    if app.repeater.busy.is_some() {
        return;
    }
    let Some(form) = app.repeater.prove.as_mut() else {
        return;
    };
    match std::mem::replace(&mut form.step, Step::Ask) {
        Step::Confirm(ready) => send(app, *ready),
        step => form.step = step,
    }
}

fn send(app: &mut App, ready: person::Ready) {
    let Some(host) = app.host.clone() else { return };
    run(app, host.proof_run(ready), |app, result| match result {
        Ok(Ok(proven)) => {
            let words = done_words(&proven);
            if let Some(form) = app.repeater.prove.as_mut() {
                form.step = Step::Done {
                    id: proven.finding.id,
                    words,
                };
            }
        }
        Ok(Err(unproven)) => refused(app, why(&unproven)),
        Err(e) => refused(
            app,
            crate::i18n::format("repeater.prove.failed", &[("e", &e)]),
        ),
    });
}

/// What a proof that held came to.
fn done_words(proven: &person::Proven) -> String {
    let title = [("title", &proven.finding.title as &dyn std::fmt::Display)];
    let key = match (proven.joined, &proven.person) {
        (false, _) => "repeater.prove.proven",
        (true, None) => "repeater.prove.joined",
        (true, Some(_)) => "repeater.prove.joined_judged",
    };
    let mut words = vec![crate::i18n::format(key, &title)];
    // A person's own verdict on the finding stands.
    words.extend(proven.person.clone());
    if proven.joined {
        words.push(crate::i18n::text(if proven.retest_kept {
            "repeater.prove.retest.kept"
        } else {
            "repeater.prove.retest.new"
        }));
    }
    if proven.typed_secret {
        words.push(crate::i18n::text("repeater.prove.typed_secret"));
    }
    words.join("\n")
}

fn form_mut(app: &mut App, change: impl FnOnce(&mut Form)) {
    if let Some(form) = app.repeater.prove.as_mut() {
        change(form);
        form.error = None;
    }
}

fn control_label(app: &App, form: &Form, control: &Control) -> String {
    match control {
        Control::Tab(id) => {
            let name = app
                .repeater
                .tabs
                .iter()
                .find(|t| t.id == *id)
                .map_or_else(String::new, |t| t.name.clone());
            crate::i18n::format("repeater.prove.control.tab", &[("name", &name)])
        }
        Control::Send(at) => {
            let found = app
                .repeater
                .tabs
                .iter()
                .find(|t| t.id == form.tab)
                .and_then(|tab| {
                    let n = tab.sends.iter().position(|s| s.sent_at_ms == *at)?;
                    Some((n + 1, tab.sends[n].hops.first()?.status))
                });
            let (n, status) = found.unwrap_or_default();
            crate::i18n::format(
                "repeater.prove.control.send",
                &[("n", &n), ("status", &status)],
            )
        }
        Control::NoLogin => crate::i18n::text("repeater.prove.control.no_login"),
        Control::Role(name) => {
            crate::i18n::format("repeater.prove.control.role", &[("name", name)])
        }
    }
}

struct Choice<'a> {
    key: &'a str,
    label: &'a str,
    options: Vec<String>,
    selected: usize,
    pick: Pick,
    choose: fn(&mut Form, usize),
}

fn choice(cx: &Cx, form: &Form, choice: Choice<'_>) -> El<App> {
    let Choice {
        key,
        label,
        options,
        selected,
        pick,
        choose,
    } = choice;
    let select = ui::select(key, label)
        .options(options)
        .selected(Some(selected))
        .open(form.open == Some(pick))
        .on_open(move |s: &mut App, open| {
            if let Some(form) = s.repeater.prove.as_mut() {
                form.open = open.then_some(pick);
            }
        })
        .on_choose(move |s: &mut App, at| {
            form_mut(s, |form| {
                form.open = None;
                choose(form, at);
            });
        })
        .build(cx)
        .w_full();
    form::field(cx, &format!("{key}-field"), label, select)
}

fn input(
    cx: &Cx,
    key: &str,
    label: &str,
    value: &str,
    placeholder: &str,
    set: fn(&mut Form, String),
) -> El<App> {
    let field = ui::field(cx, key, label, value.to_string())
        .placeholder(placeholder)
        .on_change(move |s: &mut App, _, v| form_mut(s, |form| set(form, v)))
        .on_submit(|s: &mut App, _| start(s))
        .build(cx)
        .w_full();
    form::field(cx, &format!("{key}-field"), label, field)
}

/// Words of any length, whole in the tooltip.
fn words_block(cx: &Cx, key: &str, words: &str) -> El<App> {
    ui::text::body(cx.theme(), words.to_string())
        .key(key)
        .w_full()
        .wrap(true)
        .break_words(true)
        .max_lines(12)
        .tooltip(words.to_string())
}

pub(super) fn dialog(app: &App, form: &Form, cx: &Cx) -> Vec<El<App>> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    match &form.step {
        Step::Confirm(ready) => {
            let (method, url) = ready.attack();
            let (count, most) = ready.writes().unwrap_or_default();
            let (title, body) = if most {
                (
                    "repeater.prove.confirm.title_most",
                    "repeater.prove.confirm.body_most",
                )
            } else {
                (
                    "repeater.prove.confirm.title",
                    "repeater.prove.confirm.body",
                )
            };
            ui::dialog(
                "repeater-prove-send",
                cx.format(title, &[("count", &count)]),
            )
            .field(words_block(
                cx,
                "repeater-prove-send-text",
                &cx.format(
                    body,
                    &[("method", &method), ("url", &url), ("count", &count)],
                ),
            ))
            .danger(true)
            .primary(cx.text("repeater.send"), |s: &mut App, _| confirmed(s))
            .on_dismiss(|s: &mut App, _| {
                if let Some(form) = s.repeater.prove.as_mut() {
                    form.step = Step::Ask;
                }
            })
            .build(cx)
        }
        Step::Done { id, words } => {
            let id = id.clone();
            ui::dialog("repeater-prove-done", cx.text("repeater.prove.done_title"))
                .field(words_block(cx, "repeater-prove-done-text", words))
                .primary(
                    cx.text("repeater.prove.open_finding"),
                    move |s: &mut App, act| {
                        s.repeater.prove = None;
                        crate::panes::findings::show_finding(s, act, &id);
                    },
                )
                .dismiss_label(cx.text("ui.close"))
                .on_dismiss(|s: &mut App, _| close(s))
                .build(cx)
        }
        Step::Ask | Step::Running => {
            let running = matches!(form.step, Step::Running);
            let control_label_text = cx.text("repeater.prove.control");
            let mut dialog = ui::dialog("repeater-prove", cx.text("repeater.prove.title"))
                .width(tk.control_h * 20.0)
                .scroll_fields()
                .on_dismiss(|s: &mut App, _| close(s))
                .focus(if form.value.is_empty() {
                    "repeater-prove-value"
                } else {
                    "repeater-prove-name"
                })
                .field(choice(
                    cx,
                    form,
                    Choice {
                        key: "repeater-prove-control",
                        label: control_label_text,
                        options: form
                            .controls
                            .iter()
                            .map(|c| control_label(app, form, c))
                            .collect(),
                        selected: form.control,
                        pick: Pick::Control,
                        choose: |form, at| form.control = at,
                    },
                ))
                .field(choice(
                    cx,
                    form,
                    Choice {
                        key: "repeater-prove-shows",
                        label: cx.text("repeater.prove.shows"),
                        options: SHOWS.iter().map(|key| cx.text(key).to_string()).collect(),
                        selected: form.shows,
                        pick: Pick::Shows,
                        choose: |form, at| form.shows = at,
                    },
                ));
            dialog = match form.shows {
                TEXT | PATTERN | HEADER => dialog.field(input(
                    cx,
                    "repeater-prove-value",
                    cx.text(match form.shows {
                        TEXT => "repeater.prove.value.text",
                        PATTERN => "repeater.prove.value.pattern",
                        _ => "repeater.prove.value.header",
                    }),
                    &form.value,
                    if form.shows == HEADER {
                        "location: ^https://"
                    } else {
                        ""
                    },
                    |form, v| form.value = v,
                )),
                kind => {
                    let marker = cx.text(match kind {
                        3 => "repeater.prove.marker.computed",
                        4 => "repeater.prove.marker.delay",
                        _ => "repeater.prove.marker.script",
                    });
                    dialog.field(
                        ui::text::label(t, marker)
                            .key("repeater-prove-marker")
                            .max_lines(3)
                            .w_full(),
                    )
                }
            };
            dialog = dialog
                .field(input(
                    cx,
                    "repeater-prove-status",
                    cx.text("repeater.prove.status"),
                    &form.status,
                    "200",
                    |form, v| form.status = v,
                ))
                .field(input(
                    cx,
                    "repeater-prove-control-status",
                    cx.text("repeater.prove.control_status"),
                    &form.control_status,
                    "403",
                    |form, v| form.control_status = v,
                ))
                .field(input(
                    cx,
                    "repeater-prove-name",
                    cx.text("repeater.prove.name"),
                    &form.title,
                    "",
                    |form, v| form.title = v,
                ))
                .field(input(
                    cx,
                    "repeater-prove-cwe",
                    "CWE",
                    &form.cwe,
                    "CWE-639",
                    |form, v| form.cwe = v,
                ))
                .field(choice(
                    cx,
                    form,
                    Choice {
                        key: "repeater-prove-severity",
                        label: cx.text("repeater.prove.severity"),
                        options: SEVERITIES
                            .iter()
                            .map(|s| cx.text(severity_key(s)).to_string())
                            .collect(),
                        selected: form.severity,
                        pick: Pick::Severity,
                        choose: |form, at| form.severity = at,
                    },
                ));
            if person::about_access(&form.cwe) {
                dialog = dialog.field(choice(
                    cx,
                    form,
                    Choice {
                        key: "repeater-prove-attacker",
                        label: cx.text("repeater.prove.attacker"),
                        options: [
                            cx.text("repeater.prove.attacker.choose"),
                            cx.text("repeater.prove.attacker.no_login"),
                        ]
                        .into_iter()
                        .map(str::to_string)
                        .chain(form.roles.iter().cloned())
                        .collect(),
                        selected: form.attacker,
                        pick: Pick::Attacker,
                        choose: |form, at| form.attacker = at,
                    },
                ));
                dialog = dialog.field(choice(
                    cx,
                    form,
                    Choice {
                        key: "repeater-prove-victim",
                        label: cx.text("repeater.prove.victim"),
                        options: std::iter::once(cx.text("repeater.prove.victim.none").to_string())
                            .chain(form.roles.iter().cloned())
                            .collect(),
                        selected: form.victim,
                        pick: Pick::Victim,
                        choose: |form, at| form.victim = at,
                    },
                ));
            }
            if let Some(error) = &form.error {
                dialog = dialog.notice(
                    form::error(t, "repeater-prove-error", error)
                        .max_lines(8)
                        .tooltip(error.clone())
                        .w_full(),
                );
            }
            let label = if running {
                "repeater.prove.running"
            } else {
                "repeater.prove.run"
            };
            dialog
                .primary(cx.text(label), |s: &mut App, _| start(s))
                .primary_enabled(!running)
                .build(cx)
        }
    }
}

#[cfg(test)]
#[path = "prove_tests.rs"]
mod tests;
