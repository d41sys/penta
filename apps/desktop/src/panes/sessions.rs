//! Session rules pane: ordered, workspace-persisted session handling rules applied to
//! Scanner, Intruder, Repeater and Sequencer requests, persisted through
//! `proxy::session_rules::{load_session_rules, save_session_rules}`. The header holds the
//! tools; under it the rail of rules (`rules`) beside the chosen rule's editor (`editor`), whose
//! login (`login`) has its steps as a list of their own (`steps`) with a panel per step.

mod editor;
mod login;
pub(crate) use login::login_words;
#[cfg(test)]
mod login_tests;
mod rules;
mod steps;

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};

use proxy::session_rules::{
    DEFAULT_LOGINS_PER_HOUR, LoginStep, SessionAction, SessionCheck, SessionRule, SessionRuleTool,
    load_session_rules, save_session_rules,
};
use proxy::{MAX_AUTH_MACRO_STEPS, TokenExtractor};
use weft::kit::{MenuOption, Tone};
use weft::{Act, Builtin, Cx, El, col};

use crate::App;
use crate::host::Host;
use crate::panes::Pane;
use ui::{self, Kind};

static NEXT_RULE_SEQ: AtomicU64 = AtomicU64::new(1);

pub const ALL_TOOLS: [SessionRuleTool; 4] = [
    SessionRuleTool::Scanner,
    SessionRuleTool::Intruder,
    SessionRuleTool::Repeater,
    SessionRuleTool::Sequencer,
];

const EXTRACTOR_KEYS: [&str; 5] = [
    "sessions.extractor.cookies",
    "sessions.extractor.json",
    "sessions.extractor.delimiters",
    "sessions.extractor.regex",
    "sessions.extractor.header",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    UseCookieJar,
    SetHeader,
    SetCookie,
    LoginMacro,
}

const ALL_ACTION_KINDS: [ActionKind; 4] = [
    ActionKind::UseCookieJar,
    ActionKind::SetHeader,
    ActionKind::SetCookie,
    ActionKind::LoginMacro,
];

/// Session Rules pane state.
#[derive(Default)]
pub struct State {
    rules: Vec<SessionRule>,
    selected_id: Option<String>,
    dirty: bool,
    loaded: bool,
    busy: bool,
    last_error: Option<String>,
    /// The login step whose panel is open: the action and the step in it.
    step: Option<(usize, usize)>,
    /// The step panel's token-source select is open.
    extractor_open: bool,
    /// The rail's search text.
    search: String,
    /// Where the divider between the rail and the editor stands.
    split: ui::SplitState,
    /// What was typed in the fields that are parsed (codes, hosts, headers, a number), keyed
    /// by `rule_id/field`, so typing commas or spaces is never eaten mid-edit.
    drafts: HashMap<String, String>,
    /// What the store says of the saved rules' logins, by rule id.
    logins: HashMap<String, login::LoginInfo>,
    /// The identities and roles a login can sign in.
    accounts: Vec<String>,
    account_open: bool,
    /// The login's Advanced part is open.
    advanced_open: bool,
    replace: Option<login::Replace>,
    test: Option<login::Test>,
}

impl State {
    /// Closes the step panel (and its select): what its indices pointed at has changed.
    fn close_step(&mut self) {
        self.step = None;
        self.extractor_open = false;
        self.account_open = false;
        self.replace = None;
    }

    fn clear_drafts(&mut self) {
        self.drafts.clear();
    }

    fn selected_index(&self) -> Option<usize> {
        let id = self.selected_id.as_deref()?;
        self.rules.iter().position(|r| r.id == id)
    }

    fn selected_rule(&self) -> Option<&SessionRule> {
        self.selected_index().and_then(|i| self.rules.get(i))
    }

    fn selected_rule_mut(&mut self) -> Option<&mut SessionRule> {
        let idx = self.selected_index()?;
        self.rules.get_mut(idx)
    }
}

// ---- Host backend wiring -------------------------------------------------------------------

impl Host {
    /// The workspace's session rules in order, after saving `rules` in their place if given.
    fn session_rules(
        &self,
        rules: Option<Vec<SessionRule>>,
    ) -> impl Future<Output = Result<login::Read, String>> + Send + 'static {
        let store = self.store.clone();
        let vault = self.vault.clone();
        let sessions = std::sync::Arc::clone(&self.sessions);
        async move {
            tokio::task::spawn_blocking(move || {
                if let Some(rules) = rules {
                    save_session_rules(&store, &rules)?;
                }
                let rules = load_session_rules(&store)?;
                Ok(login::read_logins(&store, &vault, &sessions, rules))
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }
}

// ---- Pure helpers --------------------------------------------------------------------------

pub fn tool_label(tool: SessionRuleTool) -> &'static str {
    match tool {
        SessionRuleTool::Scanner => "Scanner",
        SessionRuleTool::Intruder => "Intruder",
        SessionRuleTool::Repeater => "Repeater",
        SessionRuleTool::Sequencer => "Sequencer",
    }
}

pub fn action_kind_key(kind: ActionKind) -> &'static str {
    match kind {
        ActionKind::UseCookieJar => "sessions.action.cookie_jar",
        ActionKind::SetHeader => "sessions.action.set_header",
        ActionKind::SetCookie => "sessions.action.set_cookie",
        ActionKind::LoginMacro => "sessions.action.login_macro",
    }
}

/// The part of an add button's key that names its kind.
fn action_kind_id(kind: ActionKind) -> &'static str {
    match kind {
        ActionKind::UseCookieJar => "use-cookie-jar",
        ActionKind::SetHeader => "set-header",
        ActionKind::SetCookie => "set-cookie",
        ActionKind::LoginMacro => "login-macro",
    }
}

pub fn action_key(action: &SessionAction) -> &'static str {
    action_kind_key(match action {
        SessionAction::UseCookieJar => ActionKind::UseCookieJar,
        SessionAction::SetHeader { .. } => ActionKind::SetHeader,
        SessionAction::SetCookie { .. } => ActionKind::SetCookie,
        SessionAction::LoginMacro { .. } => ActionKind::LoginMacro,
    })
}

fn next_rule_id() -> String {
    let seq = NEXT_RULE_SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    format!("rule-{ts}-{seq}")
}

pub fn new_login_step() -> LoginStep {
    LoginStep {
        method: "POST".to_string(),
        url: String::new(),
        headers: vec![("Content-Type".to_string(), "application/json".to_string())],
        body: String::new(),
        extractor: TokenExtractor::SetCookieOnly,
        accept_statuses: Vec::new(),
    }
}

pub fn new_action(kind: ActionKind) -> SessionAction {
    match kind {
        ActionKind::UseCookieJar => SessionAction::UseCookieJar,
        ActionKind::SetHeader => SessionAction::SetHeader {
            name: String::new(),
            value: String::new(),
        },
        ActionKind::SetCookie => SessionAction::SetCookie {
            name: String::new(),
            value: String::new(),
        },
        ActionKind::LoginMacro => SessionAction::LoginMacro {
            steps: vec![new_login_step()],
            check: SessionCheck {
                invalid_statuses: vec![401, 403],
                invalid_body_regex: String::new(),
                sign_in_redirect: true,
                page: None,
            },
            account: None,
            hosts: Vec::new(),
            max_per_hour: DEFAULT_LOGINS_PER_HOUR,
        },
    }
}

pub fn new_rule(number: usize, id: String) -> SessionRule {
    SessionRule {
        id,
        name: format!("Rule {number}"),
        enabled: true,
        tools: vec![SessionRuleTool::Scanner, SessionRuleTool::Intruder],
        url_scope: String::new(),
        actions: vec![SessionAction::UseCookieJar],
    }
}

pub fn duplicate_rule(source: &SessionRule, new_id: String) -> SessionRule {
    let mut copy = source.clone();
    copy.id = new_id;
    let base = source.name.trim();
    copy.name = if base.is_empty() {
        "Rule copy".to_string()
    } else {
        format!("{base} (copy)")
    };
    copy
}

/// A new rule, under a name none of `rules` has: a login's marker is its rule's name.
fn next_rule(rules: &[SessionRule], id: String) -> SessionRule {
    let mut number = rules.len() + 1;
    loop {
        let rule = new_rule(number, id.clone());
        if !rules.iter().any(|other| other.name == rule.name) {
            return rule;
        }
        number += 1;
    }
}

/// [`duplicate_rule`], under a name none of `rules` has.
fn copy_among(rules: &[SessionRule], source: &SessionRule, id: String) -> SessionRule {
    let mut copy = duplicate_rule(source, id);
    let base = copy.name.clone();
    let mut number = 1;
    while rules.iter().any(|other| other.name == copy.name) {
        number += 1;
        copy.name = format!("{base} {number}");
    }
    copy
}

/// Move element at `idx` by `delta` (`-1` up, `+1` down), returning its new index if moved.
pub fn move_item<T>(items: &mut [T], idx: usize, delta: isize) -> Option<usize> {
    if idx >= items.len() {
        return None;
    }
    let target = idx.checked_add_signed(delta)?;
    if target >= items.len() || target == idx {
        return None;
    }
    if target < idx {
        items[target..=idx].rotate_right(1);
    } else {
        items[idx..=target].rotate_left(1);
    }
    Some(target)
}

/// Parse comma/whitespace-separated HTTP status codes (`100..=599`), preserving order without dupes.
pub fn parse_status_codes(text: &str) -> Vec<u16> {
    let mut out = Vec::new();
    for part in text.split([',', ' ', '\t', '\n']) {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(code) = trimmed.parse::<u16>()
            && (100..=599).contains(&code)
            && !out.contains(&code)
        {
            out.push(code);
        }
    }
    out
}

pub fn format_status_codes(codes: &[u16]) -> String {
    codes
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Parse `"Name: value"` header lines for a login step, skipping blank or separator-free lines.
pub fn parse_step_headers(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            let (name, value) = trimmed.split_once(':')?;
            let name = name.trim();
            if name.is_empty() {
                return None;
            }
            Some((name.to_string(), value.trim().to_string()))
        })
        .collect()
}

pub fn format_step_headers(headers: &[(String, String)]) -> String {
    headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Toggle `tool` membership while keeping canonical [`ALL_TOOLS`] order.
pub fn toggle_tool(tools: &mut Vec<SessionRuleTool>, tool: SessionRuleTool) {
    if let Some(pos) = tools.iter().position(|t| *t == tool) {
        tools.remove(pos);
    } else {
        tools.push(tool);
        tools.sort_by_key(|t| {
            ALL_TOOLS
                .iter()
                .position(|known| known == t)
                .unwrap_or(ALL_TOOLS.len())
        });
    }
}

fn extractor_index(extractor: &TokenExtractor) -> usize {
    match extractor {
        TokenExtractor::SetCookieOnly => 0,
        TokenExtractor::JsonPointer { .. } => 1,
        TokenExtractor::PrefixSuffix { .. } => 2,
        TokenExtractor::Regex { .. } => 3,
        TokenExtractor::Header { .. } => 4,
    }
}

fn switch_extractor(current: &TokenExtractor, kind_idx: usize) -> TokenExtractor {
    let (header_name, value_prefix) = current.injects().map_or_else(
        || ("Authorization".to_string(), "Bearer ".to_string()),
        |(name, prefix)| (name.to_string(), prefix.to_string()),
    );
    match kind_idx {
        1 => TokenExtractor::JsonPointer {
            pointer: "/token".to_string(),
            header_name,
            value_prefix,
        },
        2 => TokenExtractor::PrefixSuffix {
            prefix: String::new(),
            suffix: String::new(),
            header_name,
            value_prefix,
        },
        3 => TokenExtractor::Regex {
            pattern: String::new(),
            header_name,
            value_prefix,
        },
        4 => TokenExtractor::Header {
            name: String::new(),
            header_name,
            value_prefix,
        },
        _ => TokenExtractor::SetCookieOnly,
    }
}

// ---- Lifecycle & mutations -----------------------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    if app.sessions.loaded {
        refresh_logins(app);
    } else if !app.sessions.busy {
        reload_rules(app);
    }
}

/// Reads again where the logins stand, leaving the rules in the editor as they are.
fn refresh_logins(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    app.spawn(host.session_rules(None), |app, _, result| match result {
        Ok(read) => {
            app.sessions.logins = read.logins;
            app.sessions.accounts = read.accounts;
        }
        Err(err) => app.toast(Tone::Danger, err),
    });
}

fn reload_rules(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    app.sessions.busy = true;
    app.sessions.last_error = None;
    app.spawn(host.session_rules(None), |app, _, result| {
        app.sessions.busy = false;
        match result {
            Ok(read) => {
                let loaded = read.rules;
                app.sessions.logins = read.logins;
                app.sessions.accounts = read.accounts;
                if app.sessions.test.as_ref().is_some_and(|t| !t.running) {
                    app.sessions.test = None;
                }
                app.sessions.loaded = true;
                let keep = app
                    .sessions
                    .selected_id
                    .as_ref()
                    .filter(|id| loaded.iter().any(|r| &r.id == *id))
                    .cloned();
                app.sessions.selected_id = keep.or_else(|| loaded.first().map(|r| r.id.clone()));
                app.sessions.rules = loaded;
                app.sessions.dirty = false;
                app.sessions.last_error = None;
                app.sessions.clear_drafts();
                app.sessions.close_step();
            }
            Err(err) => {
                if app.sessions.loaded {
                    app.toast(Tone::Danger, err);
                } else {
                    app.sessions.last_error = Some(err);
                }
                app.read_failed();
            }
        }
    });
}

/// What the store answered to a save of `sent`: the rules in the editor become the saved ones
/// only while they still are what was sent. Edits made while the save ran stay, and the pane
/// stays unsaved; says whether the editor now matches the store.
fn adopt_saved(
    sent: &[SessionRule],
    current: &mut Vec<SessionRule>,
    saved: Vec<SessionRule>,
) -> bool {
    if current.as_slice() == sent {
        *current = saved;
        true
    } else {
        false
    }
}

/// Saves the rules in the editor, then runs `then` if the editor matches what was stored.
fn save_rules(app: &mut App, then: impl FnOnce(&mut App) + Send + 'static) {
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, app.text("sessions.no_workspace"));
        return;
    };
    // The editor says what is wrong beside the rule, so show the first one that is.
    if let Some(rule) = app.sessions.rules.iter().find(|r| r.validate().is_err()) {
        let (id, name) = (rule.id.clone(), rule.name.clone());
        app.sessions.selected_id = Some(id);
        app.toast(
            Tone::Warning,
            app.format("sessions.cannot_save", &[("name", &name)]),
        );
        return;
    }
    let rules = app.sessions.rules.clone();
    let sent = rules.clone();
    app.sessions.busy = true;
    app.sessions.last_error = None;
    app.spawn(host.session_rules(Some(rules)), move |app, _, result| {
        app.sessions.busy = false;
        match result {
            Ok(read) => {
                let saved = read.rules;
                app.sessions.logins = read.logins;
                app.sessions.accounts = read.accounts;
                crate::shell::refresh_accounts(app);
                let count = saved.len();
                let keep = app
                    .sessions
                    .selected_id
                    .as_ref()
                    .filter(|id| saved.iter().any(|r| &r.id == *id))
                    .cloned();
                app.sessions.selected_id = keep.or_else(|| saved.first().map(|r| r.id.clone()));
                let sealed = login::sealed_names(&sent, &saved);
                let mut said =
                    app.plural("sessions.saved_count", count as f64, &[("count", &count)]);
                if !sealed.is_empty() {
                    said.push(' ');
                    said.push_str(
                        &app.format("sessions.sealed_on_save", &[("names", &sealed.join(", "))]),
                    );
                }
                app.toast(Tone::Success, said);
                if adopt_saved(&sent, &mut app.sessions.rules, saved) {
                    app.sessions.dirty = false;
                    app.sessions.clear_drafts();
                    then(app);
                }
            }
            Err(err) => app.toast(Tone::Danger, err),
        }
    });
}

fn add_rule(app: &mut App) {
    let rule = next_rule(&app.sessions.rules, next_rule_id());
    let id = rule.id.clone();
    app.sessions.rules.push(rule);
    app.sessions.selected_id = Some(id);
    app.sessions.dirty = true;
    app.sessions.close_step();
}

fn select_rule(app: &mut App, id: String) {
    app.sessions.selected_id = Some(id);
    app.sessions.close_step();
}

/// Go to the rule `id` in Sessions.
pub(crate) fn show_rule(app: &mut App, act: &mut Act, id: String) {
    select_rule(app, id);
    app.open_pane(act, Pane::Sessions);
}

fn move_rule(app: &mut App, idx: usize, delta: isize) {
    if move_item(&mut app.sessions.rules, idx, delta).is_some() {
        app.sessions.dirty = true;
        app.sessions.close_step();
    }
}

fn duplicate_rule_at(app: &mut App, idx: usize) {
    let Some(source) = app.sessions.rules.get(idx).cloned() else {
        return;
    };
    let copy = copy_among(&app.sessions.rules, &source, next_rule_id());
    let id = copy.id.clone();
    let insert_at = (idx + 1).min(app.sessions.rules.len());
    app.sessions.rules.insert(insert_at, copy);
    app.sessions.selected_id = Some(id);
    app.sessions.dirty = true;
    app.sessions.close_step();
}

fn delete_rule_at(app: &mut App, idx: usize) {
    if idx >= app.sessions.rules.len() {
        return;
    }
    let removed = app.sessions.rules.remove(idx);
    if app.sessions.selected_id.as_deref() == Some(removed.id.as_str()) {
        let next = app
            .sessions
            .rules
            .get(idx)
            .or_else(|| idx.checked_sub(1).and_then(|p| app.sessions.rules.get(p)))
            .map(|r| r.id.clone());
        app.sessions.selected_id = next;
    }
    app.sessions.dirty = true;
    app.sessions.clear_drafts();
    app.sessions.close_step();
}

fn set_rule_enabled(app: &mut App, idx: usize, enabled: bool) {
    if let Some(rule) = app.sessions.rules.get_mut(idx) {
        rule.enabled = enabled;
        app.sessions.dirty = true;
    }
}

fn edit_selected(app: &mut App, f: impl FnOnce(&mut SessionRule)) {
    let s = &mut app.sessions;
    if let Some(rule) = s.selected_rule_mut() {
        f(rule);
        let id = rule.id.clone();
        s.dirty = true;
        s.last_error = None;
        // What a test shows is of the rule as it was; dropping one that runs ends it.
        if s.test.as_ref().is_some_and(|t| t.rule_id == id) {
            s.test = None;
        }
    }
}

/// Edits action `action` of the chosen rule.
fn edit_action(app: &mut App, action: usize, f: impl FnOnce(&mut SessionAction)) {
    edit_selected(app, |r| {
        if let Some(a) = r.actions.get_mut(action) {
            f(a);
        }
    });
}

/// Edits the steps and the session check of login macro `action` of the chosen rule.
fn edit_macro(
    app: &mut App,
    action: usize,
    f: impl FnOnce(&mut Vec<LoginStep>, &mut SessionCheck),
) {
    edit_action(app, action, |a| {
        if let SessionAction::LoginMacro { steps, check, .. } = a {
            f(steps, check);
        }
    });
}

/// Edits step `step` of login macro `action` of the chosen rule.
fn edit_step(app: &mut App, action: usize, step: usize, f: impl FnOnce(&mut LoginStep)) {
    edit_macro(app, action, |steps, _| {
        if let Some(s) = steps.get_mut(step) {
            f(s);
        }
    });
}

/// Moves action `idx` of the chosen rule by `delta`.
fn move_action(app: &mut App, idx: usize, delta: isize) {
    edit_selected(app, |r| {
        move_item(&mut r.actions, idx, delta);
    });
    app.sessions.clear_drafts();
    app.sessions.close_step();
}

/// Removes action `idx` of the chosen rule.
fn remove_action(app: &mut App, idx: usize) {
    edit_selected(app, |r| {
        if idx < r.actions.len() {
            r.actions.remove(idx);
        }
    });
    app.sessions.clear_drafts();
    app.sessions.close_step();
}

/// Moves step `step` of login macro `action` by `delta`.
fn move_step(app: &mut App, action: usize, step: usize, delta: isize) {
    edit_macro(app, action, |steps, _| {
        move_item(steps, step, delta);
    });
    app.sessions.clear_drafts();
    app.sessions.close_step();
}

/// Removes step `step` of login macro `action`; a macro keeps at least one step.
fn remove_step(app: &mut App, action: usize, step: usize) {
    edit_macro(app, action, |steps, _| {
        if steps.len() > 1 && step < steps.len() {
            steps.remove(step);
        }
    });
    app.sessions.clear_drafts();
    app.sessions.close_step();
}

/// Adds a login step at the end of macro `action`, up to the most a macro holds.
fn add_step(app: &mut App, action: usize) {
    let mut added = None;
    edit_macro(app, action, |steps, _| {
        if steps.len() < MAX_AUTH_MACRO_STEPS {
            steps.push(new_login_step());
            added = Some(steps.len() - 1);
        }
    });
    if let Some(step) = added {
        app.sessions.step = Some((action, step));
        app.sessions.extractor_open = false;
    }
}

// ---- View ----------------------------------------------------------------------------------

/// The rules whose name or scope holds the search text, with their place in the order.
fn visible_rules<'a>(rules: &'a [SessionRule], query: &str) -> Vec<(usize, &'a SessionRule)> {
    let needle = query.trim().to_ascii_lowercase();
    rules
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            needle.is_empty()
                || r.name.to_ascii_lowercase().contains(&needle)
                || r.url_scope.to_ascii_lowercase().contains(&needle)
        })
        .collect()
}

/// The header's sub-tabs (`panes::subtabs`): the pane has one view.
pub fn subtabs(_app: &App) -> Vec<ui::SubTab> {
    Vec::new()
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(_app: &mut App, _index: usize) {}

/// The island header's tools (`panes::header_actions`): search and count over the rules, Reload,
/// the chosen rule's moves under More, and Save changes. With no rule, only Reload.
pub fn header_tools(app: &App) -> ui::HeaderTools<App> {
    let s = &app.sessions;
    let mut tools = ui::header_tools("sessions-toolbar").tool(
        "sessions-reload",
        &app.text("sessions.reload"),
        Builtin::Refresh,
        s.busy,
        |app: &mut App, _| app.refreshing(reload_rules),
    );
    if !s.loaded || (s.rules.is_empty() && !s.dirty) {
        return tools;
    }
    let total = s.rules.len();
    let shown = visible_rules(&s.rules, &s.search).len();
    let idx = s.selected_index();
    let on_rule = |label: &str, enabled: bool, f: fn(&mut App, usize)| {
        MenuOption::new(label)
            .disabled(!enabled)
            .on_press(move |app: &mut App, _| {
                if let Some(i) = app.sessions.selected_index() {
                    f(app, i);
                }
            })
    };
    tools = tools
        .search(
            "sessions-search",
            &app.text("sessions.search"),
            &s.search,
            |app: &mut App, v| app.sessions.search = v,
        )
        .count(if shown == total {
            app.plural("sessions.count.rules", total as f64, &[("count", &total)])
        } else {
            app.format("sessions.shown_of", &[("shown", &shown), ("all", &total)])
        })
        .more(on_rule(
            &app.text("sessions.rule.up"),
            idx.is_some_and(|i| i > 0),
            |app, i| move_rule(app, i, -1),
        ))
        .more(on_rule(
            &app.text("sessions.rule.down"),
            idx.is_some_and(|i| i + 1 < total),
            |app, i| move_rule(app, i, 1),
        ))
        .more(on_rule(
            &app.text("sessions.rule.duplicate"),
            idx.is_some(),
            duplicate_rule_at,
        ))
        .more(MenuOption::separator())
        .more(
            on_rule(
                &app.text("sessions.rule.delete"),
                idx.is_some(),
                delete_rule_at,
            )
            .icon(Builtin::Trash)
            .danger(true),
        );
    tools.primary(
        "sessions-save",
        &app.text(if s.dirty {
            "sessions.save_changes"
        } else {
            "sessions.saved"
        }),
        None,
        !s.dirty || s.busy,
        |app: &mut App, _| save_rules(app, |_| {}),
    )
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let s = &app.sessions;
    let root = col().key("sessions-pane").w_full().h_full();

    if !s.loaded {
        return root.child(match &s.last_error {
            Some(err) => ui::error_state(
                cx,
                "sessions-load-error",
                &cx.format("sessions.load_failed", &[("error", err)]),
                |app: &mut App, _| app.refreshing(reload_rules),
            ),
            None => ui::loading_state(cx, "sessions-loading", cx.text("sessions.loading")),
        });
    }

    if s.rules.is_empty() && !s.dirty {
        let add = ui::button(
            cx,
            "sessions-empty-add",
            cx.text("sessions.rule.add"),
            Kind::Primary,
        )
        .icon(Builtin::Plus)
        .on_press(|app: &mut App, _| add_rule(app))
        .build(cx);
        return root.child(ui::empty_state(
            cx,
            "sessions-empty",
            cx.text("sessions.empty"),
            Some(cx.text("sessions.empty_body")),
            Some(add),
        ));
    }

    let split = ui::master_detail(
        "sessions-split",
        cx.text("sessions.resize"),
        &s.split,
        app.body_box(cx, Pane::Sessions),
    );
    let detail_w = split.layout().second.0;
    let add = ui::icon_button(
        cx,
        "sessions-add",
        cx.text("sessions.rule.add"),
        Builtin::Plus,
    )
    .on_press(|app: &mut App, _| add_rule(app))
    .build(cx);
    let rows = rules::rows(app, cx);
    let list = if rows.is_empty() && !s.search.trim().is_empty() {
        ui::empty_scene(
            cx,
            "sessions-filtered-empty",
            ui::Art::NoResults,
            cx.text("sessions.none_match"),
            Some(cx.text("sessions.none_match_body")),
            None,
        )
    } else {
        ui::rail_list(cx, "sessions-rules", cx.text("sessions.list"), rows)
    };
    let rail = col()
        .w_full()
        .h_full()
        .child(ui::rail_head(
            cx,
            "sessions-rules-head",
            cx.text("sessions.rules"),
            [add],
        ))
        .child(list);
    let body = split.build(cx, rail, editor::editor(app, cx, detail_w), |s| {
        &mut s.sessions.split
    });
    let mut root = root.child(body.w_full().grow(1.0).h(0.0));
    if let Some(panel) = steps::panel(app, cx) {
        root = root.child(panel);
    }
    root
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn no_two_rules_are_given_one_name() {
        let mut rules = vec![new_rule(1, "a".into()), new_rule(2, "b".into())];
        rules.remove(0);
        let added = next_rule(&rules, "c".into());
        assert_eq!(added.name, "Rule 3");
        rules.push(copy_among(&rules, &added, "d".into()));
        let again = copy_among(&rules, &added, "e".into());
        assert_ne!(again.name, rules[1].name);
    }
    use domain::WorkspaceStore;

    fn sample_macro_rule() -> SessionRule {
        SessionRule {
            id: "rule-login".to_string(),
            name: "Re-authenticate API".to_string(),
            enabled: true,
            tools: vec![SessionRuleTool::Scanner, SessionRuleTool::Repeater],
            url_scope: r"^https://api\.example\.test/".to_string(),
            actions: vec![
                SessionAction::UseCookieJar,
                SessionAction::SetHeader {
                    name: "X-Client".to_string(),
                    value: "penta".to_string(),
                },
                SessionAction::SetCookie {
                    name: "csrf".to_string(),
                    value: "abc123".to_string(),
                },
                SessionAction::LoginMacro {
                    steps: vec![
                        LoginStep {
                            method: "POST".to_string(),
                            url: "https://api.example.test/auth/login".to_string(),
                            headers: vec![(
                                "Content-Type".to_string(),
                                "application/json".to_string(),
                            )],
                            body: r#"{"user":"alice"}"#.to_string(),
                            extractor: TokenExtractor::JsonPointer {
                                pointer: "/token".to_string(),
                                header_name: "Authorization".to_string(),
                                value_prefix: "Bearer ".to_string(),
                            },
                            accept_statuses: Vec::new(),
                        },
                        LoginStep {
                            method: "GET".to_string(),
                            url: "https://api.example.test/auth/csrf".to_string(),
                            headers: Vec::new(),
                            body: String::new(),
                            extractor: TokenExtractor::PrefixSuffix {
                                prefix: "csrf=\"".to_string(),
                                suffix: "\"".to_string(),
                                header_name: "X-CSRF-Token".to_string(),
                                value_prefix: String::new(),
                            },
                            accept_statuses: Vec::new(),
                        },
                    ],
                    check: SessionCheck {
                        invalid_statuses: vec![401, 403],
                        invalid_body_regex: "session expired".to_string(),
                        sign_in_redirect: true,
                        page: None,
                    },
                    account: None,
                    hosts: Vec::new(),
                    max_per_hour: DEFAULT_LOGINS_PER_HOUR,
                },
            ],
        }
    }

    #[test]
    fn rule_serialization_and_validation_round_trip() {
        let rule = sample_macro_rule();
        assert!(rule.validate().is_ok());

        let json = serde_json::to_string(&rule).unwrap();
        let decoded: SessionRule = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, rule);

        let mut bad_scope = rule.clone();
        bad_scope.url_scope = "[unclosed".to_string();
        assert!(bad_scope.validate().is_err());

        let mut bad_header = rule.clone();
        bad_header.actions = vec![SessionAction::SetHeader {
            name: "X-Bad".to_string(),
            value: "bad\r\nvalue".to_string(),
        }];
        assert!(bad_header.validate().is_err());

        let mut no_tools = rule;
        no_tools.tools.clear();
        assert!(no_tools.validate().is_err());
    }

    #[test]
    fn reordering_and_duplicating_rules_and_actions() {
        let r1 = new_rule(1, "r1".to_string());
        let r2 = new_rule(2, "r2".to_string());
        let r3 = new_rule(3, "r3".to_string());
        let mut rules = vec![r1, r2, r3];

        assert_eq!(move_item(&mut rules, 0, -1), None);
        assert_eq!(move_item(&mut rules, 2, 1), None);
        assert_eq!(move_item(&mut rules, 2, -1), Some(1));
        assert_eq!(
            rules.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            vec!["r1", "r3", "r2"]
        );
        assert_eq!(move_item(&mut rules, 0, 1), Some(1));
        assert_eq!(
            rules.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            vec!["r3", "r1", "r2"]
        );

        let dup = duplicate_rule(&rules[0], "r3-copy".to_string());
        assert_eq!(dup.id, "r3-copy");
        assert_eq!(dup.name, "Rule 3 (copy)");
        assert_eq!(dup.tools, rules[0].tools);
        assert_eq!(dup.actions, rules[0].actions);
    }

    #[test]
    fn status_codes_headers_and_tool_toggles_parse_cleanly() {
        assert_eq!(
            parse_status_codes("401, 403, 999, abc, 401, 302"),
            vec![401, 403, 302]
        );
        assert_eq!(format_status_codes(&[401, 403]), "401, 403");

        let headers =
            parse_step_headers("Content-Type: application/json\n\nX-Api-Key: secret:123\ninvalid");
        assert_eq!(
            headers,
            vec![
                ("Content-Type".to_string(), "application/json".to_string()),
                ("X-Api-Key".to_string(), "secret:123".to_string()),
            ]
        );
        assert_eq!(
            format_step_headers(&headers),
            "Content-Type: application/json\nX-Api-Key: secret:123"
        );

        let mut tools = vec![SessionRuleTool::Repeater];
        toggle_tool(&mut tools, SessionRuleTool::Scanner);
        assert_eq!(
            tools,
            vec![SessionRuleTool::Scanner, SessionRuleTool::Repeater]
        );
        toggle_tool(&mut tools, SessionRuleTool::Repeater);
        assert_eq!(tools, vec![SessionRuleTool::Scanner]);
    }

    #[test]
    fn store_persistence_round_trip_preserves_order_and_all_actions() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let first = sample_macro_rule();
        let mut second = new_rule(2, "rule-cookies".to_string());
        second.enabled = false;
        second.tools = vec![SessionRuleTool::Intruder, SessionRuleTool::Sequencer];

        save_session_rules(&store, &[first.clone(), second.clone()]).unwrap();
        let loaded = load_session_rules(&store).unwrap();
        assert_eq!(loaded, vec![first, second.clone()]);

        // Reorder and persist again: stored order must reflect the update.
        let mut reordered = loaded;
        assert_eq!(move_item(&mut reordered, 1, -1), Some(0));
        save_session_rules(&store, &reordered).unwrap();
        let reloaded = load_session_rules(&store).unwrap();
        assert_eq!(reloaded[0].id, second.id);
        assert_eq!(reloaded[1].id, "rule-login");
    }

    #[test]
    fn switching_token_extractors_preserves_header_and_prefix() {
        let jp = switch_extractor(&TokenExtractor::SetCookieOnly, 1);
        assert_eq!(
            jp,
            TokenExtractor::JsonPointer {
                pointer: "/token".to_string(),
                header_name: "Authorization".to_string(),
                value_prefix: "Bearer ".to_string(),
            }
        );
        let custom = TokenExtractor::JsonPointer {
            pointer: "/data/jwt".to_string(),
            header_name: "X-Auth".to_string(),
            value_prefix: "Token ".to_string(),
        };
        let ps = switch_extractor(&custom, 2);
        assert_eq!(
            ps,
            TokenExtractor::PrefixSuffix {
                prefix: String::new(),
                suffix: String::new(),
                header_name: "X-Auth".to_string(),
                value_prefix: "Token ".to_string(),
            }
        );
        assert_eq!(switch_extractor(&ps, 0), TokenExtractor::SetCookieOnly);
    }

    #[test]
    fn edits_made_while_a_save_runs_are_kept_and_stay_unsaved() {
        let sent = vec![new_rule(1, "a".to_string())];
        let mut saved = sent.clone();
        saved[0].name = "As the store wrote it".to_string();

        // Nothing changed meanwhile: the editor takes what the store holds.
        let mut current = sent.clone();
        assert!(adopt_saved(&sent, &mut current, saved.clone()));
        assert_eq!(current, saved);

        // A name typed while the save was held is not replaced.
        let mut current = sent.clone();
        current[0].name = "Typed during the save".to_string();
        assert!(!adopt_saved(&sent, &mut current, saved));
        assert_eq!(current[0].name, "Typed during the save");
    }
}
