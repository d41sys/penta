//! A rule's login in the editor: where it stands, "Test login" with what each step and the
//! check page did, the account and hosts it signs in, when its session counts as lost, and the
//! passwords of its steps, which are shown as sealed and replaced, never read back.

use std::collections::HashMap;

use domain::WorkspaceStore;
use protect::AgentVaultBroker;
use proxy::authz::roles;
use proxy::session_rules::{CheckPage, LoginStep, SessionAction, SessionCheck, SessionRule};
use proxy::{
    CheckResult, LoginContext, LoginState, Proof, SessionRegistry, SignInWhy, TestReport,
    login_state, missing_login_secrets,
};
use tokio::sync::oneshot;
use weft::kit::{Disclosure, Spinner, Tone};
use weft::motion::Motion;
use weft::{Align, Builtin, Cx, El, col, icon, row};

use super::editor::{labelled, text_field};
use super::{edit_macro, refresh_logins, save_rules, steps};
use crate::App;
use crate::host::Host;
use ui::form::{self, Width};
use ui::{self, Kind, Tokens, space};

/// What the store says of one saved rule's login.
pub(super) struct LoginInfo {
    state: LoginState,
    /// Its secrets were saved for this workspace at another place.
    elsewhere: bool,
    /// The secrets with no value here: step (from 0) and name.
    missing: Vec<(usize, String)>,
    /// The saved steps' secrets that have one.
    held: Vec<(LoginStep, String)>,
}

#[cfg(test)]
impl LoginInfo {
    pub(super) fn state(&self) -> LoginState {
        self.state
    }
}

#[cfg(test)]
impl Test {
    pub(super) fn report(&self) -> Option<&TestReport> {
        self.report.as_ref()
    }

    pub(super) fn was_stopped(&self) -> bool {
        self.stopped
    }
}

/// The rules as stored, with what the store says of their logins.
pub(super) struct Read {
    pub rules: Vec<SessionRule>,
    pub logins: HashMap<String, LoginInfo>,
    /// The saved identities and Vault roles a login can sign in.
    pub accounts: Vec<String>,
}

/// The last "Test login".
pub(super) struct Test {
    pub rule_id: String,
    /// Ends the run; dropping it ends it too.
    stop: Option<oneshot::Sender<()>>,
    pub running: bool,
    stopped: bool,
    report: Option<TestReport>,
}

/// The secret being typed again.
pub(super) struct Replace {
    step: usize,
    name: String,
    value: String,
}

/// The login of `rule`: the first, which is the one that runs.
fn login_of(rule: &SessionRule) -> Option<(usize, &[LoginStep])> {
    rule.actions.iter().enumerate().find_map(|(i, a)| match a {
        SessionAction::LoginMacro { steps, .. } => Some((i, steps.as_slice())),
        _ => None,
    })
}

/// The names of the `{{secret:name}}` placeholders of a step, in the order they are sent.
pub(super) fn secret_names(step: &LoginStep) -> Vec<&str> {
    let mut out = Vec::new();
    let texts = std::iter::once(step.url.as_str())
        .chain(step.headers.iter().map(|(_, value)| value.as_str()))
        .chain([step.body.as_str()]);
    for mut rest in texts {
        while let Some((_, after)) = rest.split_once("{{secret:") {
            let Some((name, after)) = after.split_once("}}") else {
                break;
            };
            if !out.contains(&name) {
                out.push(name);
            }
            rest = after;
        }
    }
    out
}

/// The names a save took out of the steps: placeholders `saved` holds and `sent` did not.
pub(super) fn sealed_names(sent: &[SessionRule], saved: &[SessionRule]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for rule in saved {
        let before = sent.iter().find(|r| r.id == rule.id).and_then(login_of);
        let (Some((_, now)), Some((_, before))) = (login_of(rule), before) else {
            continue;
        };
        for (step, old) in now.iter().zip(before) {
            let held = secret_names(old);
            for name in secret_names(step) {
                if !held.contains(&name) && !out.iter().any(|n| n == name) {
                    out.push(name.to_string());
                }
            }
        }
    }
    out
}

/// Whether two steps send the same: what a stored password is bound to.
fn sends_the_same(a: &LoginStep, b: &LoginStep) -> bool {
    a.method == b.method && a.url == b.url && a.headers == b.headers && a.body == b.body
}

/// The stored `rules` with what is known of their logins.
pub(super) fn read_logins(
    store: &WorkspaceStore,
    vault: &AgentVaultBroker,
    sessions: &SessionRegistry,
    rules: Vec<SessionRule>,
) -> Read {
    let mut logins = HashMap::new();
    for rule in &rules {
        let Some((_, steps)) = login_of(rule) else {
            continue;
        };
        let missing = missing_login_secrets(store, rule);
        let mut held = Vec::new();
        for (i, step) in steps.iter().enumerate() {
            for name in secret_names(step) {
                if !missing.iter().any(|(at, n)| *at == i && n == name) {
                    held.push((step.clone(), name.to_string()));
                }
            }
        }
        let state = login_state(store, sessions, rule);
        let elsewhere = !missing.is_empty() && proxy::secrets_saved_elsewhere(store);
        logins.insert(
            rule.id.clone(),
            LoginInfo {
                state,
                elsewhere,
                missing,
                held,
            },
        );
    }
    let accounts = roles::list(store, vault, sessions)
        .map(|roles| roles.into_iter().map(|role| role.name).collect())
        .unwrap_or_default();
    Read {
        rules,
        logins,
        accounts,
    }
}

impl Host {
    /// Run the login of the saved rule `rule_id` for the person; `None` when stopped.
    pub(super) fn test_login(
        &self,
        rule_id: String,
        stop: oneshot::Receiver<()>,
    ) -> impl Future<Output = Result<Option<TestReport>, String>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        let bus = self.bus.clone();
        let scope = std::sync::Arc::clone(&self.scope);
        let vault = self.vault.for_operator();
        let sessions = std::sync::Arc::clone(&self.sessions);
        crate::host::stoppable(policy::stop::WorkKind::Replay, async move {
            let policy = scope.lock().await.for_operator();
            let ctx = LoginContext {
                policy: &policy,
                store: &store,
                blobs: Some(&blobs),
                bus: Some(&bus),
                vault_broker: Some(&vault),
            };
            tokio::select! {
                report = Box::pin(proxy::test_login(&ctx, &sessions, &rule_id)) => {
                    Ok(Some(report))
                }
                _ = stop => Ok(None),
            }
        })
    }

    pub(super) fn set_login_secret(
        &self,
        rule_id: String,
        name: String,
        value: String,
    ) -> impl Future<Output = Result<(), String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                proxy::set_login_secret(&store, &rule_id, &name, &value)
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }
}

// ---- Actions -------------------------------------------------------------------------------

/// "Test login": saves first if there is something to save.
fn test(app: &mut App, rule_id: String) {
    if app.sessions.dirty {
        save_rules(app, move |app| run_test(app, rule_id));
    } else {
        run_test(app, rule_id);
    }
}

fn run_test(app: &mut App, rule_id: String) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let (stop, stopped) = oneshot::channel();
    app.sessions.test = Some(Test {
        rule_id: rule_id.clone(),
        stop: Some(stop),
        running: true,
        stopped: false,
        report: None,
    });
    app.spawn(
        host.test_login(rule_id.clone(), stopped),
        move |app, _, result| {
            let said = match &result {
                Ok(Some(report)) => match &report.outcome {
                    Ok(Proof::Proven) => (Tone::Success, app.text("sessions.test.passed")),
                    Ok(Proof::NotProven) => (Tone::Warning, app.text("sessions.test.not_proven")),
                    Err(why) => {
                        let reason = why_words(app, why, report.check);
                        let words = app.format("sessions.test.failed", &[("reason", &reason)]);
                        (Tone::Danger, words)
                    }
                },
                Ok(None) => (Tone::Neutral, app.text("sessions.test.stopped")),
                Err(err) => (Tone::Danger, err.clone()),
            };
            // Also after an edit dropped the test: its password may have been sent.
            refresh_logins(app);
            let Some(test) = app.sessions.test.as_mut().filter(|t| t.rule_id == rule_id) else {
                return;
            };
            test.running = false;
            test.stop = None;
            match result {
                Ok(Some(report)) => test.report = Some(report),
                Ok(None) => test.stopped = true,
                Err(_) => app.sessions.test = None,
            }
            app.toast(said.0, said.1);
        },
    );
}

fn stop(app: &mut App) {
    if let Some(stop) = app.sessions.test.as_mut().and_then(|t| t.stop.take()) {
        // The run may have ended on its own.
        let _ = stop.send(());
    }
}

/// Stores the typed value, saving the rule first so the step it belongs to is the stored one.
fn keep_secret(app: &mut App) {
    let Some(typed) = app.sessions.replace.take() else {
        return;
    };
    let Some(rule_id) = app.sessions.selected_id.clone() else {
        return;
    };
    if typed.value.is_empty() {
        app.sessions.replace = Some(typed);
        return;
    }
    let keep = move |app: &mut App| {
        let Some(host) = app.host.clone() else {
            return;
        };
        let name = typed.name.clone();
        app.spawn(
            host.set_login_secret(rule_id, typed.name, typed.value),
            move |app, _, result| {
                match result {
                    Ok(()) => app.toast(
                        Tone::Success,
                        app.format("sessions.secret.saved", &[("name", &name)]),
                    ),
                    Err(err) => app.toast(Tone::Danger, err),
                }
                refresh_logins(app);
            },
        );
    };
    if app.sessions.dirty {
        save_rules(app, keep);
    } else {
        keep(app);
    }
}

// ---- Words ---------------------------------------------------------------------------------

fn state_words(cx: &Cx, info: Option<&LoginInfo>) -> (String, Tone) {
    login_words(cx, info.map(|i| i.state))
}

/// Where an account's login stands, in words.
pub(crate) fn login_words(cx: &Cx, state: Option<LoginState>) -> (String, Tone) {
    let at = |key: &str, ms: i64| {
        let time = format!("{} UTC", ui::utc_stamp(ms));
        cx.format(key, &[("time", &time)])
    };
    match state {
        None | Some(LoginState::Never) => {
            (cx.text("sessions.state.never").to_string(), Tone::Neutral)
        }
        Some(LoginState::SignedIn {
            at_ms,
            proven: true,
        }) => (at("sessions.state.signed_in", at_ms), Tone::Success),
        Some(LoginState::SignedIn { proven: false, .. }) => (
            cx.text("sessions.state.unproven").to_string(),
            Tone::Warning,
        ),
        Some(LoginState::Stopped) => (cx.text("sessions.state.stopped").to_string(), Tone::Danger),
        Some(LoginState::Waiting { until_ms }) => {
            (at("sessions.state.waiting", until_ms), Tone::Warning)
        }
        Some(LoginState::NeedsSecret) => (
            cx.text("sessions.state.needs_secret").to_string(),
            Tone::Warning,
        ),
    }
}

/// The state of the rule's login for the rail; `None` for a rule without one.
pub(super) fn rail_state(app: &App, cx: &Cx, rule: &SessionRule) -> Option<String> {
    login_of(rule)?;
    Some(state_words(cx, app.sessions.logins.get(&rule.id)).0)
}

fn why_words(app: &App, why: &SignInWhy, check: CheckResult) -> String {
    match why {
        SignInWhy::Stopped => app.text("sessions.why.stopped"),
        SignInWhy::HourlyLimit { until_ms } => {
            let time = format!("{} UTC", ui::utc_stamp(*until_ms));
            app.format("sessions.why.hourly", &[("time", &time)])
        }
        SignInWhy::NeedsSecret => app.text("sessions.why.needs_secret"),
        SignInWhy::Policy => app.text("sessions.why.policy"),
        SignInWhy::NoAnswer { step } => app.format("sessions.why.no_answer", &[("step", step)]),
        SignInWhy::Status { step, status } => {
            app.format("sessions.why.status", &[("step", step), ("status", status)])
        }
        SignInWhy::NoToken { step } => app.format("sessions.why.no_token", &[("step", step)]),
        SignInWhy::StillSignedOut if check == CheckResult::Unknown => {
            app.text("sessions.why.no_verdict")
        }
        SignInWhy::StillSignedOut => app.text("sessions.why.signed_out"),
        SignInWhy::PageProvesNothing => app.text("sessions.why.page_proves_nothing"),
        SignInWhy::NeedsVault => app.text("sessions.why.needs_vault"),
        SignInWhy::RunLimit => app.text("sessions.why.run_limit"),
        SignInWhy::NotSignedIn => app.text("sessions.why.not_signed_in"),
    }
}

// ---- Views ---------------------------------------------------------------------------------

/// Where the login stands, the button that tests it, and what the last test did.
pub(super) fn status(app: &App, cx: &Cx, rule: &SessionRule) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.sessions;
    let info = s.logins.get(&rule.id);
    let (mut words, tone) = state_words(cx, info);
    if let Some(info) = info
        && info.state == LoginState::NeedsSecret
    {
        let mut at: Vec<usize> = info.missing.iter().map(|(step, _)| step + 1).collect();
        at.dedup();
        let at = at
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        words = cx.format("sessions.state.needs_secret_at", &[("steps", &at)]);
    }
    let elsewhere =
        info.is_some_and(|info| info.elsewhere && info.state == LoginState::NeedsSecret);
    let test = s.test.as_ref();
    let mine = test.filter(|test| test.rule_id == rule.id);
    let running = mine.is_some_and(|test| test.running);
    let button = if running {
        ui::button(
            cx,
            "sessions-test-stop",
            cx.text("sessions.test.stop"),
            Kind::Quiet,
        )
        .icon(Builtin::Stop)
        .on_press(|app: &mut App, _| stop(app))
        .build(cx)
    } else {
        let id = rule.id.clone();
        ui::button(cx, "sessions-test", cx.text("sessions.test"), Kind::Quiet)
            .icon(Builtin::Play)
            .disabled(!rule.enabled || s.busy || test.is_some_and(|t| t.running))
            .on_press(move |app: &mut App, _| self::test(app, id.clone()))
            .build(cx)
    };
    // On two lines: a time in either language and the button do not share a narrow editor.
    let mut out =
        col()
            .key("sessions-login-status")
            .w_full()
            .gap(tk.gap)
            .child(
                row().w_full().child(
                    ui::tag(cx, words.clone(), tone)
                        .key("sessions-login-state")
                        .tooltip(words),
                ),
            )
            .children(elsewhere.then(|| {
                ui::text::body(t, cx.text("secrets.elsewhere"))
                    .key("sessions-login-elsewhere")
                    .color(t.colors.text_muted)
                    .w_full()
                    .wrap(true)
            }))
            .child(
                row()
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(button)
                    .children((!rule.enabled).then(|| {
                        ui::info(cx, "sessions-test-off", cx.text("sessions.test.disabled"))
                    })),
            );
    if running {
        out = out.child(
            row()
                .key("sessions-test-running")
                .w_full()
                .gap(space::SM)
                .align(Align::Center)
                .child(
                    Spinner::new("sessions-test-spin", cx.text("sessions.test.running")).build(cx),
                )
                .child(
                    ui::text::body(t, cx.text("sessions.test.running")).color(t.colors.text_muted),
                ),
        );
    } else if let Some(test) = mine {
        if test.stopped {
            out = out.child(
                ui::text::body(t, cx.text("sessions.test.stopped")).color(t.colors.text_muted),
            );
        } else if let Some(report) = &test.report {
            out = out.child(report_view(app, cx, rule, report));
        }
    }
    out
}

/// One line of a test: its mark, what was tried and how it went.
fn result_line(
    cx: &Cx,
    key: String,
    what: String,
    passed: Option<bool>,
    result: String,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let (glyph, color) = match passed {
        Some(true) => (Builtin::Check, t.colors.success),
        Some(false) => (Builtin::Close, t.colors.danger),
        None => (Builtin::Minus, t.colors.text_muted),
    };
    row()
        .key(key)
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .child(icon(glyph).size(tk.icon).color(color).el().shrink(0.0))
        .child(
            ui::text::data(t, what.as_str())
                .grow(1.0)
                .min_w(0.0)
                .max_lines(1)
                .tooltip(what.as_str()),
        )
        .child(ui::text::body(t, result).color(color).shrink(0.0))
}

fn report_view(app: &App, cx: &Cx, rule: &SessionRule, report: &TestReport) -> El<App> {
    let t = cx.theme();
    let steps = login_of(rule).map_or(&[][..], |(_, steps)| steps);
    let mut lines = col().key("sessions-test-report").w_full().gap(space::XS);
    for (i, step) in steps.iter().enumerate() {
        let (what, passed, result) = match report.steps.get(i) {
            Some(ran) => {
                let word = cx.text(if ran.passed {
                    "sessions.result.passed"
                } else {
                    "sessions.result.failed"
                });
                let result = match ran.status {
                    Some(status) => format!("{word} · {status}"),
                    None => word.to_string(),
                };
                (
                    format!("{}. {} {}", i + 1, ran.method, ran.url),
                    Some(ran.passed),
                    result,
                )
            }
            None => (
                format!("{}. {} {}", i + 1, step.method, step.url),
                None,
                cx.text("sessions.result.not_run").to_string(),
            ),
        };
        lines = lines.child(result_line(
            cx,
            format!("sessions-test-step-{i}"),
            what,
            passed,
            result,
        ));
    }
    let (passed, word) = match report.check {
        CheckResult::Passed => (Some(true), "sessions.result.passed"),
        CheckResult::Failed => (Some(false), "sessions.result.failed"),
        CheckResult::Unknown => (None, "sessions.result.unknown"),
        CheckResult::NotRun => (None, "sessions.result.not_run"),
        CheckResult::NotProven => (None, "sessions.result.no_page"),
    };
    lines = lines.child(result_line(
        cx,
        "sessions-test-check".to_string(),
        cx.text("sessions.page_url").to_string(),
        passed,
        cx.text(word).to_string(),
    ));
    let said = match &report.outcome {
        Ok(Proof::Proven) => None,
        Ok(Proof::NotProven) => Some((
            cx.text("sessions.test.not_proven").to_string(),
            t.colors.warning,
        )),
        Err(why) => Some((why_words(app, why, report.check), t.colors.danger)),
    };
    if let Some((words, color)) = said {
        lines = lines.child(
            ui::text::body(t, words)
                .key("sessions-test-why")
                .color(color)
                .w_full()
                .wrap(true),
        );
    }
    lines
}

/// The account the login signs in and the hosts its session may go to.
pub(super) fn who(
    app: &App,
    cx: &Cx,
    width: f32,
    rule: &SessionRule,
    idx: usize,
    account: Option<&str>,
    hosts: &[String],
) -> El<App> {
    let s = &app.sessions;
    let mut names: Vec<String> = s.accounts.clone();
    if let Some(account) = account
        && !names.iter().any(|n| n == account)
    {
        names.push(account.to_string());
    }
    let chosen = account
        .and_then(|a| names.iter().position(|n| n == a))
        .map_or(0, |at| at + 1);
    let mut options = vec![cx.text("sessions.account_none").to_string()];
    options.extend(names.iter().cloned());
    let select = ui::select(
        &format!("sessions-act-{idx}-account"),
        cx.text("sessions.account"),
    )
    .options(options)
    .selected(Some(chosen))
    .open(s.account_open)
    .on_open(|app: &mut App, open| app.sessions.account_open = open)
    .on_choose(move |app: &mut App, at| {
        app.sessions.account_open = false;
        let name = at.checked_sub(1).and_then(|i| names.get(i).cloned());
        super::edit_action(app, idx, |a| {
            if let SessionAction::LoginMacro { account, .. } = a {
                *account = name;
            }
        });
    })
    .build(cx);
    let hosts_key = format!("sessions-act-{idx}-hosts");
    let draft = format!("{}/{hosts_key}", rule.id);
    let text = s
        .drafts
        .get(&draft)
        .cloned()
        .unwrap_or_else(|| hosts.join(", "));
    let field = ui::field(cx, &hosts_key, cx.text("sessions.hosts"), text)
        .placeholder("app.example.test")
        .on_change(move |app: &mut App, _, v: String| {
            let parsed = crate::panes::authz::parse_hosts(&v);
            app.sessions.drafts.insert(draft.clone(), v);
            super::edit_action(app, idx, |a| {
                if let SessionAction::LoginMacro { hosts, .. } = a {
                    *hosts = parsed;
                }
            });
        })
        .build(cx)
        .w_full();
    form::grid(
        cx,
        width,
        vec![
            (
                Width::Medium,
                labelled(
                    cx,
                    &format!("sessions-act-{idx}-account"),
                    cx.text("sessions.account"),
                    cx.text("sessions.account_help"),
                    row().w_full().child(select),
                ),
            ),
            (
                Width::Medium,
                labelled(
                    cx,
                    &hosts_key,
                    cx.text("sessions.hosts"),
                    cx.text("sessions.hosts_help"),
                    field,
                ),
            ),
        ],
    )
}

/// What says the session is gone, and the page that shows whether it still works.
pub(super) fn lost(
    app: &App,
    cx: &Cx,
    width: f32,
    rule: &SessionRule,
    idx: usize,
    check: &SessionCheck,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let key = format!("sessions-act-{idx}-statuses");
    let draft = format!("{}/{key}", rule.id);
    let statuses = app
        .sessions
        .drafts
        .get(&draft)
        .cloned()
        .unwrap_or_else(|| super::format_status_codes(&check.invalid_statuses));
    let page = check.page.clone().unwrap_or_default();
    let set_page = move |app: &mut App, f: &dyn Fn(&mut CheckPage)| {
        edit_macro(app, idx, |_, check| {
            let mut page = check.page.take().unwrap_or_default();
            f(&mut page);
            check.page = (page != CheckPage::default()).then_some(page);
        });
    };
    col()
        .key(format!("sessions-act-{idx}-lost"))
        .w_full()
        .gap(tk.gap)
        .child(ui::text::body_strong(t, cx.text("sessions.lost_title")))
        .child(form::grid(
            cx,
            width,
            vec![
                (
                    Width::Medium,
                    text_field(
                        cx,
                        &key,
                        cx.text("sessions.lost_status"),
                        &statuses,
                        "401, 403",
                        move |app, v| {
                            let parsed = super::parse_status_codes(&v);
                            app.sessions.drafts.insert(draft.clone(), v);
                            edit_macro(app, idx, |_, check| check.invalid_statuses = parsed);
                        },
                    ),
                ),
                (
                    Width::Medium,
                    text_field(
                        cx,
                        &format!("sessions-act-{idx}-body-regex"),
                        cx.text("sessions.body_matches"),
                        &check.invalid_body_regex,
                        "Please log in|session expired",
                        move |app, v| {
                            edit_macro(app, idx, |_, check| check.invalid_body_regex = v);
                        },
                    ),
                ),
            ],
        ))
        .child(
            row()
                .w_full()
                .min_h(tk.control_h)
                .align(Align::Center)
                .child(
                    ui::checkbox(
                        format!("sessions-act-{idx}-redirect"),
                        cx.text("sessions.sign_in_redirect"),
                    )
                    .state(check.sign_in_redirect)
                    .on_change(move |app: &mut App, _, _| {
                        edit_macro(app, idx, |_, check| {
                            check.sign_in_redirect = !check.sign_in_redirect;
                        });
                    })
                    .build(cx),
                ),
        )
        .child(form::grid(
            cx,
            width,
            vec![
                (
                    Width::Medium,
                    text_field(
                        cx,
                        &format!("sessions-act-{idx}-page-url"),
                        cx.text("sessions.page_url"),
                        &page.url,
                        "https://app.example/account",
                        move |app, v| set_page(app, &|page| page.url.clone_from(&v)),
                    ),
                ),
                (
                    Width::Medium,
                    text_field(
                        cx,
                        &format!("sessions-act-{idx}-page-holds"),
                        cx.text("sessions.page_holds"),
                        &page.holds,
                        "Sign out",
                        move |app, v| set_page(app, &|page| page.holds.clone_from(&v)),
                    ),
                ),
            ],
        ))
}

/// The settings few change, folded.
pub(super) fn advanced(
    app: &App,
    cx: &Cx,
    width: f32,
    rule: &SessionRule,
    idx: usize,
    max_per_hour: u32,
) -> El<App> {
    let open = app.sessions.advanced_open;
    let key = format!("sessions-act-{idx}-max-hour");
    let draft = format!("{}/{key}", rule.id);
    let text = app
        .sessions
        .drafts
        .get(&draft)
        .cloned()
        .unwrap_or_else(|| max_per_hour.to_string());
    let body = open.then(|| {
        form::grid(
            cx,
            width,
            vec![(
                Width::Medium,
                text_field(
                    cx,
                    &key,
                    cx.text("sessions.max_per_hour"),
                    &text,
                    "10",
                    move |app, v| {
                        // Out of 1 to 60, the rule says so and is not saved.
                        let parsed = v.trim().parse().unwrap_or(0);
                        app.sessions.drafts.insert(draft.clone(), v);
                        super::edit_action(app, idx, |a| {
                            if let SessionAction::LoginMacro { max_per_hour, .. } = a {
                                *max_per_hour = parsed;
                            }
                        });
                    },
                ),
            )],
        )
        .key("sessions-advanced-body")
    });
    let head = Disclosure::new("sessions-advanced", cx.text("sessions.advanced"), open)
        .on_press(|app: &mut App, _| app.sessions.advanced_open = !app.sessions.advanced_open)
        .build(cx)
        .h(Tokens::of(cx.theme()).control_h)
        .min_h(Tokens::of(cx.theme()).control_h)
        .radius(Tokens::of(cx.theme()).radius.control);
    col()
        .key(format!("sessions-act-{idx}-advanced"))
        .w_full()
        .gap(if open {
            Tokens::of(cx.theme()).gap
        } else {
            0.0
        })
        .child(head)
        .child(
            col()
                .key("sessions-advanced-wrap")
                .w_full()
                .clip()
                .ease_height(Motion::spring_bouncy(0.24, 0.0))
                .children(body),
        )
}

/// The secrets of step `i`, each sealed or to be typed, and where they are kept.
pub(super) fn secrets(
    app: &App,
    cx: &Cx,
    rule: &SessionRule,
    i: usize,
    step: &LoginStep,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.sessions;
    let info = s.logins.get(&rule.id);
    let mut out = col().key("sessions-secrets").w_full().gap(space::XS);
    for (n, name) in secret_names(step).into_iter().enumerate() {
        let sealed = info.is_some_and(|info| {
            info.held
                .iter()
                .any(|(held, held_name)| held_name == name && sends_the_same(held, step))
        });
        let key = format!("sessions-secret-{n}");
        let typed = s.replace.as_ref().filter(|r| r.step == i && r.name == name);
        let line = row()
            .key(key.as_str())
            .w_full()
            .min_h(tk.control_h)
            .gap(tk.gap)
            .align(Align::Center);
        out = out.child(match typed {
            Some(typed) => {
                let label = cx.format("sessions.secret.value", &[("name", &name)]);
                line.child(
                    ui::field(cx, &format!("{key}-input"), &label, typed.value.clone())
                        .password(true)
                        .placeholder(label.as_str())
                        .on_change(|app: &mut App, _, v: String| {
                            if let Some(r) = app.sessions.replace.as_mut() {
                                r.value = v;
                            }
                        })
                        .on_submit(|app: &mut App, _| keep_secret(app))
                        .build(cx)
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    ui::button(
                        cx,
                        &format!("{key}-save"),
                        cx.text("ui.save"),
                        Kind::Primary,
                    )
                    .disabled(typed.value.is_empty())
                    .on_press(|app: &mut App, _| keep_secret(app))
                    .build(cx)
                    .shrink(0.0),
                )
                .child(
                    ui::button(
                        cx,
                        &format!("{key}-cancel"),
                        cx.text("ui.cancel"),
                        Kind::Quiet,
                    )
                    .on_press(|app: &mut App, _| app.sessions.replace = None)
                    .build(cx)
                    .shrink(0.0),
                )
            }
            None => {
                let (word, color, action) = if sealed {
                    (
                        "sessions.secret.sealed",
                        t.colors.text_muted,
                        "sessions.secret.replace",
                    )
                } else {
                    (
                        "sessions.state.needs_secret",
                        t.colors.warning,
                        "sessions.secret.type",
                    )
                };
                let name = name.to_string();
                line.child(
                    ui::text::data(t, name.as_str())
                        .grow(1.0)
                        .min_w(0.0)
                        .max_lines(1)
                        .tooltip(name.as_str()),
                )
                .child(ui::text::body(t, cx.text(word)).color(color).shrink(0.0))
                .child(
                    ui::button(cx, &format!("{key}-replace"), cx.text(action), Kind::Quiet)
                        .on_press(move |app: &mut App, _| {
                            app.sessions.replace = Some(Replace {
                                step: i,
                                name: name.clone(),
                                value: String::new(),
                            });
                        })
                        .build(cx)
                        .shrink(0.0),
                )
            }
        });
    }
    out.child(
        ui::text::caption(t, cx.text("sessions.secret.note"))
            .key("sessions-secret-note")
            .color(t.colors.text_muted)
            .w_full()
            .max_lines(3)
            .wrap(true),
    )
}

/// The steps of the login: their title, the button that adds one, and their table.
pub(super) fn step_list(app: &App, cx: &Cx, width: f32, idx: usize, list: &[LoginStep]) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    col()
        .key(format!("sessions-act-{idx}-steps"))
        .w_full()
        .gap(tk.gap)
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .child(ui::text::body_strong(t, cx.text("sessions.login_steps")))
                        .child(
                            ui::text::caption(t, cx.text("sessions.steps_help"))
                                .color(t.colors.text_muted)
                                .w_full()
                                .max_lines(3)
                                .wrap(true),
                        ),
                )
                .child(
                    ui::button(
                        cx,
                        &format!("sessions-act-{idx}-add-step"),
                        cx.text("sessions.add_step"),
                        Kind::Quiet,
                    )
                    .icon(Builtin::Plus)
                    .disabled(list.len() >= proxy::MAX_AUTH_MACRO_STEPS)
                    .on_press(move |app: &mut App, _| super::add_step(app, idx))
                    .build(cx),
                ),
        )
        .child(steps::list(app, cx, idx, list, width))
}
