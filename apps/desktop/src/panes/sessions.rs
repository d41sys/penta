//! Session rules pane: ordered, workspace-persisted session handling rules applied to
//! Scanner, Intruder, Repeater and Sequencer requests, persisted through
//! `proxy::session_rules::{load_session_rules, save_session_rules}`. One toolbar row, then
//! two parts: the rule list (`rules`) and the chosen rule's editor (`editor`), whose login
//! macro steps are a list of their own (`steps`) with a panel per step.

mod editor;
mod rules;
mod steps;

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};

use proxy::session_rules::{
    LoginStep, SessionAction, SessionCheck, SessionRule, SessionRuleTool, load_session_rules,
    save_session_rules,
};
use proxy::{MAX_AUTH_MACRO_STEPS, TokenExtractor};
use weft::kit::{MenuOption, Tone};
use weft::{Act, Builtin, Cx, El, col, row};

use crate::App;
use crate::host::Host;
use crate::panes::Pane;
use ui::{self, Item, Kind, Size, Tokens, space};

static NEXT_RULE_SEQ: AtomicU64 = AtomicU64::new(1);

pub const ALL_TOOLS: [SessionRuleTool; 4] = [
    SessionRuleTool::Scanner,
    SessionRuleTool::Intruder,
    SessionRuleTool::Repeater,
    SessionRuleTool::Sequencer,
];

const EXTRACTOR_LABELS: [&str; 3] = [
    "Cookies only (Set-Cookie)",
    "JSON pointer",
    "Text between delimiters",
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
    /// The table's search text.
    search: String,
    /// The rule table's share of the body beside (or over) the editor.
    split: ui::SplitState,
    /// Uncommitted status-code input strings keyed by `(rule_id, action_idx)` so typing commas
    /// or spaces is never eaten mid-edit.
    statuses_draft: HashMap<(String, usize), String>,
    /// Uncommitted login-step header text keyed by `(rule_id, action_idx, step_idx)`.
    headers_draft: HashMap<(String, usize, usize), String>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            selected_id: None,
            dirty: false,
            loaded: false,
            busy: false,
            last_error: None,
            step: None,
            extractor_open: false,
            search: String::new(),
            split: ui::SplitState::new(0.4),
            statuses_draft: HashMap::new(),
            headers_draft: HashMap::new(),
        }
    }
}

impl State {
    /// Closes the step panel (and its select): what its indices pointed at has changed.
    fn close_step(&mut self) {
        self.step = None;
        self.extractor_open = false;
    }

    fn clear_drafts(&mut self) {
        self.statuses_draft.clear();
        self.headers_draft.clear();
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
    /// Load workspace session rules in order.
    pub fn load_session_rules(
        &self,
    ) -> impl Future<Output = Result<Vec<SessionRule>, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || load_session_rules(&store))
                .await
                .map_err(|e| e.to_string())?
        }
    }

    /// Validate and save ordered session rules to the workspace store, returning the saved list.
    pub fn save_session_rules(
        &self,
        rules: Vec<SessionRule>,
    ) -> impl Future<Output = Result<Vec<SessionRule>, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                save_session_rules(&store, &rules)?;
                load_session_rules(&store)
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

pub fn action_kind_label(kind: ActionKind) -> &'static str {
    match kind {
        ActionKind::UseCookieJar => "Use cookie jar",
        ActionKind::SetHeader => "Set header",
        ActionKind::SetCookie => "Set cookie",
        ActionKind::LoginMacro => "Login macro",
    }
}

pub fn action_label(action: &SessionAction) -> &'static str {
    match action {
        SessionAction::UseCookieJar => action_kind_label(ActionKind::UseCookieJar),
        SessionAction::SetHeader { .. } => action_kind_label(ActionKind::SetHeader),
        SessionAction::SetCookie { .. } => action_kind_label(ActionKind::SetCookie),
        SessionAction::LoginMacro { .. } => action_kind_label(ActionKind::LoginMacro),
    }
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
            },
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

/// Validate every rule in order, returning the first error message if any rule is invalid.
pub fn validate_all_rules(rules: &[SessionRule]) -> Result<(), String> {
    for rule in rules {
        rule.validate()?;
    }
    Ok(())
}

fn extractor_index(extractor: &TokenExtractor) -> usize {
    match extractor {
        TokenExtractor::SetCookieOnly => 0,
        TokenExtractor::JsonPointer { .. } => 1,
        TokenExtractor::PrefixSuffix { .. } => 2,
    }
}

fn switch_extractor(current: &TokenExtractor, kind_idx: usize) -> TokenExtractor {
    let (header_name, value_prefix) = match current {
        TokenExtractor::SetCookieOnly => ("Authorization".to_string(), "Bearer ".to_string()),
        TokenExtractor::JsonPointer {
            header_name,
            value_prefix,
            ..
        }
        | TokenExtractor::PrefixSuffix {
            header_name,
            value_prefix,
            ..
        } => (header_name.clone(), value_prefix.clone()),
    };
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
        _ => TokenExtractor::SetCookieOnly,
    }
}

// ---- Lifecycle & mutations -----------------------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    if !app.sessions.loaded && !app.sessions.busy {
        reload_rules(app);
    }
}

fn reload_rules(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    app.sessions.busy = true;
    app.sessions.last_error = None;
    app.spawn(host.load_session_rules(), |app, _, result| {
        app.sessions.busy = false;
        match result {
            Ok(loaded) => {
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
                app.refresh_ended(Pane::Sessions, true);
            }
            Err(err) => {
                app.sessions.last_error = Some(err);
                app.refresh_ended(Pane::Sessions, false);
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

fn save_rules(app: &mut App) {
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "No workspace open.");
        return;
    };
    if let Err(err) = validate_all_rules(&app.sessions.rules) {
        app.sessions.last_error = Some(err.clone());
        app.toast(Tone::Warning, err);
        return;
    }
    let rules = app.sessions.rules.clone();
    let sent = rules.clone();
    app.sessions.busy = true;
    app.sessions.last_error = None;
    app.spawn(host.save_session_rules(rules), move |app, _, result| {
        app.sessions.busy = false;
        match result {
            Ok(saved) => {
                let count = saved.len();
                let keep = app
                    .sessions
                    .selected_id
                    .as_ref()
                    .filter(|id| saved.iter().any(|r| &r.id == *id))
                    .cloned();
                app.sessions.selected_id = keep.or_else(|| saved.first().map(|r| r.id.clone()));
                if adopt_saved(&sent, &mut app.sessions.rules, saved) {
                    app.sessions.dirty = false;
                    app.sessions.clear_drafts();
                }
                app.sessions.last_error = None;
                app.toast(
                    Tone::Success,
                    format!(
                        "Saved {}.",
                        ui::count_label(count, "session rule", "session rules")
                    ),
                );
            }
            Err(err) => {
                app.sessions.last_error = Some(err.clone());
                app.toast(Tone::Danger, err);
            }
        }
    });
}

fn add_rule(app: &mut App) {
    let number = app.sessions.rules.len() + 1;
    let rule = new_rule(number, next_rule_id());
    let id = rule.id.clone();
    app.sessions.rules.push(rule);
    app.sessions.selected_id = Some(id);
    app.sessions.dirty = true;
    app.sessions.last_error = None;
    app.sessions.close_step();
}

fn select_rule(app: &mut App, id: String) {
    app.sessions.selected_id = Some(id);
    app.sessions.close_step();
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
    let copy = duplicate_rule(&source, next_rule_id());
    let id = copy.id.clone();
    let insert_at = (idx + 1).min(app.sessions.rules.len());
    app.sessions.rules.insert(insert_at, copy);
    app.sessions.selected_id = Some(id);
    app.sessions.dirty = true;
    app.sessions.last_error = None;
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
    app.sessions.last_error = None;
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
    if let Some(rule) = app.sessions.selected_rule_mut() {
        f(rule);
        app.sessions.dirty = true;
        app.sessions.last_error = None;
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
        if let SessionAction::LoginMacro { steps, check } = a {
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

/// The island header's actions (`panes::header_actions`): Add rule and Reload.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    let s = &app.sessions;
    vec![
        ui::chrome_button("sessions-add", "Add rule", Builtin::Plus)
            .disabled(!s.loaded)
            .on_press(|app: &mut App, _| add_rule(app))
            .build(cx),
        ui::chrome_button("sessions-reload", "Reload rules", Builtin::Refresh)
            .disabled(s.busy)
            .on_press(|app: &mut App, _| {
                app.ask_refresh(Pane::Sessions);
                reload_rules(app);
            })
            .build(cx),
    ]
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let width = app.pane_width(cx, Pane::Sessions);
    let size = Size::of(width);
    let s = &app.sessions;

    let mut root = col().key("sessions-pane").w_full().h_full();

    if !s.loaded {
        let content = match &s.last_error {
            Some(err) => ui::empty_state(
                cx,
                "sessions-load-error",
                "Session rules did not load",
                Some(err.as_str()),
                Some(
                    ui::button(cx, "sessions-retry", "Try again", Kind::Quiet)
                        .icon(Builtin::Refresh)
                        .on_press(|app: &mut App, _| reload_rules(app))
                        .build(cx),
                ),
            ),
            None => ui::empty_state(cx, "sessions-loading", "Loading session rules…", None, None),
        };
        return root.child(content);
    }

    if s.rules.is_empty() && !s.dirty {
        let add_btn = ui::button(cx, "sessions-empty-add", "Add rule", Kind::Quiet)
            .icon(Builtin::Plus)
            .on_press(|app: &mut App, _| add_rule(app))
            .build(cx);
        return root.child(ui::empty_state(
            cx,
            "sessions-empty",
            "No session rules",
            Some(
                "A rule keeps Scanner, Intruder, Repeater and Sequencer requests signed in: it adds recorded cookies, sets a header or cookie, or runs a login macro when the session is lost.",
            ),
            Some(add_btn),
        ));
    }

    root = root.child(toolbar(app, width, cx));
    if let Some(err) = &s.last_error {
        root = root.child(
            row()
                .key("sessions-error")
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, space::SM)
                .child(
                    ui::text::label(t, err.clone())
                        .color(t.colors.danger)
                        .tooltip(err.clone())
                        .min_w(0.0),
                ),
        );
    }

    // Side by side when wide, the list over the editor otherwise; the divider resizes.
    // Less the error strip, when one shows.
    let error_h = if s.last_error.is_some() {
        tk.row_h
    } else {
        0.0
    };
    let split = ui::split(
        "sessions-split",
        "Resize the rule list and the editor",
        &s.split,
        (width, app.below_toolbar(cx, Pane::Sessions) - error_h),
    )
    .stack(size != Size::Wide)
    .bounds(0.2, 0.8);
    let layout = split.layout();
    let body = split.build(
        cx,
        rules::list(app, cx, layout.first.0),
        editor::editor(app, cx, layout.second.0),
        |s| &mut s.sessions.split,
    );
    root = root.child(body.w_full().grow(1.0).h(0.0));
    if let Some(panel) = steps::panel(app, cx) {
        root = root.child(panel);
    }
    root
}

fn toolbar(app: &App, width: f32, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.sessions;

    let search_w = (width * 0.36).clamp(200.0, 320.0);
    let search = ui::field(cx, "sessions-search", "Search rules", s.search.clone())
        .placeholder("Search name or scope…")
        .on_change(|app: &mut App, _, v| app.sessions.search = v)
        .build(cx)
        .w(search_w);
    let save_label = if s.dirty { "Save changes" } else { "Saved" };
    let save_btn = ui::button(cx, "sessions-save", save_label, Kind::Primary)
        .disabled(!s.dirty || s.busy)
        .on_press(|app: &mut App, _| save_rules(app))
        .build(cx);
    let shown = visible_rules(&s.rules, &s.search).len();
    let count = if shown == s.rules.len() {
        ui::count_label(shown, "rule", "rules")
    } else {
        format!("{shown} of {}", s.rules.len())
    };
    let count_w = ui::text_w(tk.text.label.size, &count) + space::XS;
    let idx = s.selected_index();
    let total = s.rules.len();
    let on_rule = |label: &str, enabled: bool, f: fn(&mut App, usize)| {
        MenuOption::new(label)
            .disabled(!enabled)
            .on_press(move |app: &mut App, _| {
                if let Some(i) = app.sessions.selected_index() {
                    f(app, i);
                }
            })
    };
    ui::toolbar("sessions-toolbar", width)
        .start(Item::new(search, search_w))
        .end(Item::new(
            ui::text::label(t, count)
                .key("sessions-count")
                .tabular_nums(),
            count_w,
        ))
        .end(Item::new(
            save_btn,
            ui::text_w(tk.text.label.size, "Save changes") + 2.0 * space::MD + space::XS,
        ))
        .more(on_rule(
            "Move rule up",
            idx.is_some_and(|i| i > 0),
            |app, i| move_rule(app, i, -1),
        ))
        .more(on_rule(
            "Move rule down",
            idx.is_some_and(|i| i + 1 < total),
            |app, i| move_rule(app, i, 1),
        ))
        .more(on_rule("Duplicate rule", idx.is_some(), duplicate_rule_at))
        .more(MenuOption::separator())
        .more(
            on_rule("Delete rule", idx.is_some(), delete_rule_at)
                .icon(Builtin::Trash)
                .danger(true),
        )
        .build(app, cx)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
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
                        },
                    ],
                    check: SessionCheck {
                        invalid_statuses: vec![401, 403],
                        invalid_body_regex: "session expired".to_string(),
                    },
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
        assert!(validate_all_rules(&[bad_scope]).is_err());

        let mut bad_header = rule.clone();
        bad_header.actions = vec![SessionAction::SetHeader {
            name: "X-Bad".to_string(),
            value: "bad\r\nvalue".to_string(),
        }];
        assert!(validate_all_rules(&[bad_header]).is_err());

        let mut no_tools = rule;
        no_tools.tools.clear();
        assert!(validate_all_rules(&[no_tools]).is_err());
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
