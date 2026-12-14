//! Session rules pane: ordered, workspace-persisted session handling rules applied to
//! Scanner, Intruder, Repeater and Sequencer requests, persisted through
//! `penta_proxy::session_rules::{load_session_rules, save_session_rules}`. One toolbar row, the
//! rule table, then the chosen rule's editor.

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};

use penta_proxy::session_rules::{
    LoginStep, SessionAction, SessionCheck, SessionRule, SessionRuleTool, load_session_rules,
    save_session_rules,
};
use penta_proxy::{MAX_AUTH_MACRO_STEPS, TokenExtractor};
use weft::kit::{MenuOption, Switch, SwitchSize, Tone};
use weft::{Act, Align, Builtin, Cx, El, col, el, row, wrap_row};

use crate::App;
use crate::host::Host;
use crate::panes::Pane;
use crate::ui::{self, FadeScroll, Item, Kind, Size, Tokens, form, grid, space};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Open {
    Extractor(usize, usize),
}

/// Session Rules pane state.
pub struct State {
    rules: Vec<SessionRule>,
    selected_id: Option<String>,
    dirty: bool,
    loaded: bool,
    busy: bool,
    last_error: Option<String>,
    open: Option<Open>,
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
            open: None,
            search: String::new(),
            split: ui::SplitState::new(0.4),
            statuses_draft: HashMap::new(),
            headers_draft: HashMap::new(),
        }
    }
}

impl State {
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
                app.sessions.open = None;
            }
            Err(err) => app.sessions.last_error = Some(err),
        }
    });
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
    app.sessions.busy = true;
    app.sessions.last_error = None;
    app.spawn(host.save_session_rules(rules), |app, _, result| {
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
                app.sessions.rules = saved;
                app.sessions.dirty = false;
                app.sessions.last_error = None;
                app.sessions.clear_drafts();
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
    app.sessions.open = None;
}

fn select_rule(app: &mut App, id: String) {
    app.sessions.selected_id = Some(id);
    app.sessions.open = None;
}

fn move_rule(app: &mut App, idx: usize, delta: isize) {
    if move_item(&mut app.sessions.rules, idx, delta).is_some() {
        app.sessions.dirty = true;
        app.sessions.open = None;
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
    app.sessions.open = None;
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
    app.sessions.open = None;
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
pub fn subtabs(_app: &App) -> Vec<super::SubTab> {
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
            .build(cx)
            .tooltip("Add rule"),
        ui::chrome_button("sessions-reload", "Reload rules", Builtin::Refresh)
            .disabled(s.busy)
            .on_press(|app: &mut App, _| reload_rules(app))
            .build(cx)
            .tooltip("Reload rules"),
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

    root = root.child(toolbar(app, width, cx)).child(ui::divider(t));
    if let Some(err) = &s.last_error {
        root = root
            .child(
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
            )
            .child(ui::divider(t));
    }

    // Side by side when wide, the table over the editor otherwise; the divider resizes.
    // Less the error strip, when one shows.
    let error_h = if s.last_error.is_some() {
        tk.row_h + 1.0
    } else {
        0.0
    };
    let split = ui::split(
        "sessions-split",
        "Resize the rule table and the editor",
        &s.split,
        (width, app.below_toolbar(cx, Pane::Sessions) - error_h),
    )
    .stack(size != Size::Wide)
    .bounds(0.2, 0.8);
    let list_w = split.layout().first.0;
    let body = col().w_full().grow(1.0).h(0.0).child(split.build(
        cx,
        rules_table(app, cx, list_w),
        rule_editor(app, size, cx),
        |s| &mut s.sessions.split,
    ));

    root.child(body)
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

const NUM_W: f32 = 48.0;
const ON_W: f32 = 64.0;
const SCOPE_W: f32 = 200.0;
const TOOLS_W: f32 = 200.0;
const ACTIONS_W: f32 = 88.0;
const NAME_MIN_W: f32 = 160.0;

fn rules_table(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let s = &app.sessions;
    let fixed = NUM_W + ON_W + ACTIONS_W;
    let show_scope = width - fixed - SCOPE_W >= NAME_MIN_W;
    let show_tools = show_scope && width - fixed - SCOPE_W - TOOLS_W >= NAME_MIN_W;
    let name_w = (width
        - fixed
        - if show_scope { SCOPE_W } else { 0.0 }
        - if show_tools { TOOLS_W } else { 0.0 })
    .max(NAME_MIN_W);
    let mut heads: Vec<(&str, f32, bool)> = vec![
        ("#", NUM_W, true),
        ("On", ON_W, false),
        ("Name", name_w, false),
    ];
    if show_scope {
        heads.push(("Scope", SCOPE_W, false));
    }
    if show_tools {
        heads.push(("Tools", TOOLS_W, false));
    }
    heads.push(("Actions", ACTIONS_W, true));

    let mut head = row()
        .role(weft::Role::Row)
        .w_full()
        .h(ink.row_h)
        .shrink(0.0)
        .align(Align::Center);
    for (d, (label, w, numeric)) in heads.iter().enumerate() {
        head = head.child(grid::header_cell(&ink, d, *w, label, *numeric));
    }
    let head = head.child(
        el().absolute()
            .left(0.0)
            .right(0.0)
            .bottom(0.0)
            .h(1.0)
            .fill(ink.line),
    );

    let mut body = col().w_full().grow(1.0).h(0.0).fade_scroll_y(
        cx,
        "sessions-rules-scroll",
        ui::Surface::Island,
    );
    let visible = visible_rules(&s.rules, &s.search);
    if visible.is_empty() {
        body = body.child(ui::empty_state(
            cx,
            "sessions-filtered-empty",
            "No rules match",
            Some("Clear the search to see every rule."),
            None,
        ));
    }
    for (idx, rule) in visible {
        let chosen = s.selected_id.as_deref() == Some(rule.id.as_str());
        let name = if rule.name.trim().is_empty() {
            "Untitled rule".to_string()
        } else {
            rule.name.clone()
        };
        let toggle = Switch::new(format!("sessions-rule-{idx}-on"), format!("Enable {name}"))
            .size(SwitchSize::Small)
            .hide_label()
            .on(rule.enabled)
            .on_change(move |app: &mut App, _, on| set_rule_enabled(app, idx, on))
            .build(cx);
        let mut cells = vec![
            grid::data(&ink, (idx + 1).to_string(), ink.muted).text_align(weft::TextAlign::End),
            toggle,
            ui::text::label(t, name.clone())
                .color(t.colors.text_body)
                .tooltip(name)
                .w(0.0)
                .grow(1.0),
        ];
        if show_scope {
            let scope = if rule.url_scope.trim().is_empty() {
                "All URLs".to_string()
            } else {
                rule.url_scope.clone()
            };
            cells.push(grid::data(&ink, scope.clone(), ink.body).tooltip(scope));
        }
        if show_tools {
            let tools = if rule.tools.is_empty() {
                "None".to_string()
            } else {
                rule.tools
                    .iter()
                    .map(|&tool| tool_label(tool))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            cells.push(
                ui::text::label(t, tools.clone())
                    .color(t.colors.text_body)
                    .tooltip(tools)
                    .w(0.0)
                    .grow(1.0),
            );
        }
        cells.push(
            grid::data(&ink, rule.actions.len().to_string(), ink.body)
                .text_align(weft::TextAlign::End),
        );
        let id = rule.id.clone();
        body = body.child(
            grid::row_of(
                &ink,
                chosen,
                None,
                0.0,
                cells
                    .into_iter()
                    .zip(&heads)
                    .enumerate()
                    .map(|(d, (inner, (_, w, _)))| grid::cell(&ink, d, *w, Some(inner))),
            )
            .key(format!("sessions-rule-row-{idx}"))
            .cursor(weft::Cursor::Pointer)
            .on_press(move |app: &mut App| select_rule(app, id.clone())),
        );
    }

    col()
        .key("sessions-rules-table")
        .role(weft::Role::Grid)
        .w_full()
        .h_full()
        .child(head)
        .child(body)
}

fn rule_editor(app: &App, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.sessions;

    let (Some(rule_idx), Some(rule)) = (s.selected_index(), s.selected_rule()) else {
        return ui::empty_state(
            cx,
            "sessions-editor-empty",
            "Choose a rule",
            Some("Its scope, tools and actions show here."),
            None,
        );
    };

    let title = if rule.name.trim().is_empty() {
        "Untitled rule".to_string()
    } else {
        rule.name.clone()
    };
    let head = row()
        .key("sessions-editor-head")
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            ui::text::title(t, title.clone())
                .role(weft::Role::Heading)
                .tooltip(title)
                .min_w(0.0)
                .grow(1.0),
        )
        .child(
            ui::button(cx, "sessions-edit-dup", "Duplicate", Kind::Ghost)
                .icon(Builtin::Copy)
                .on_press(move |app: &mut App, _| duplicate_rule_at(app, rule_idx))
                .build(cx),
        )
        .child(
            ui::button(cx, "sessions-edit-del", "Delete", Kind::Ghost)
                .icon(Builtin::Trash)
                .on_press(move |app: &mut App, _| delete_rule_at(app, rule_idx))
                .build(cx),
        );

    let field_w = match size {
        Size::Compact => 0.0,
        Size::Regular => 280.0,
        Size::Wide => 320.0,
    };
    let sized = |el: El<App>| {
        if size == Size::Compact {
            el.w_full()
        } else {
            el.w(field_w)
        }
    };
    let mut tool_chips = wrap_row().gap(space::SM);
    for tool in ALL_TOOLS {
        let on = rule.tools.contains(&tool);
        let label = tool_label(tool);
        tool_chips = tool_chips.child(
            ui::chip_toggle(cx, &format!("sessions-tool-{label}"), label, on)
                .on_change(move |app: &mut App, _, _| {
                    edit_selected(app, |r| toggle_tool(&mut r.tools, tool));
                })
                .build(cx),
        );
    }
    let general = form::section(
        cx,
        "sessions-general",
        "Rule",
        Some("Rules apply in the table's order."),
        rule.validate()
            .err()
            .map(|err| {
                row()
                    .key("sessions-rule-validation")
                    .w_full()
                    .pad_xy(0.0, tk.block)
                    .child(
                        ui::text::label(t, format!("Cannot be saved yet: {err}"))
                            .color(t.colors.warning)
                            .max_lines(2)
                            .min_w(0.0),
                    )
            })
            .into_iter()
            .chain([
                form::row(
                    cx,
                    "sessions-edit-name-field",
                    size,
                    "Name",
                    "",
                    sized(
                        ui::field(cx, "sessions-edit-name", "Rule name", &rule.name)
                            .placeholder("Authenticated API session")
                            .on_change(|app: &mut App, _, val| edit_selected(app, |r| r.name = val))
                            .build(cx),
                    ),
                ),
                form::row(
                    cx,
                    "sessions-edit-enabled-row",
                    size,
                    "Enabled",
                    "A disabled rule is kept but not applied.",
                    Switch::new("sessions-edit-enabled", "Enabled")
                        .hide_label()
                        .on(rule.enabled)
                        .on_change(|app: &mut App, _, on| edit_selected(app, |r| r.enabled = on))
                        .build(cx),
                ),
                form::row(
                    cx,
                    "sessions-edit-scope-field",
                    size,
                    "URL scope",
                    "A regular expression; empty matches every URL.",
                    sized(
                        ui::field(
                            cx,
                            "sessions-edit-scope",
                            "URL scope regex",
                            &rule.url_scope,
                        )
                        .placeholder("^https://app\\.example/")
                        .on_change(|app: &mut App, _, val| {
                            edit_selected(app, |r| r.url_scope = val)
                        })
                        .build(cx),
                    ),
                ),
                form::stacked(
                    cx,
                    "sessions-edit-tools",
                    "Tools",
                    "The rule applies to requests these tools send.",
                    tool_chips,
                ),
            ]),
    );

    let action_count = rule.actions.len();
    let mut add_action_row = wrap_row().gap(space::SM);
    for kind in ALL_ACTION_KINDS {
        let label = action_kind_label(kind);
        add_action_row = add_action_row.child(
            ui::button(
                cx,
                &format!(
                    "sessions-add-action-{}",
                    label.to_ascii_lowercase().replace(' ', "-")
                ),
                label,
                Kind::Quiet,
            )
            .icon(Builtin::Plus)
            .on_press(move |app: &mut App, _| {
                edit_selected(app, |r| r.actions.push(new_action(kind)));
                app.sessions.open = None;
            })
            .build(cx),
        );
    }
    let mut action_rows = Vec::with_capacity(action_count + 1);
    if rule.actions.is_empty() {
        action_rows.push(
            row().w_full().pad_xy(0.0, tk.block).child(
                ui::text::body(
                    t,
                    "No actions yet. Add one below; a rule needs at least one.",
                )
                .color(t.colors.text_muted),
            ),
        );
    }
    for (action_idx, action) in rule.actions.iter().enumerate() {
        action_rows.push(action_block(
            app,
            rule,
            action_idx,
            action,
            action_count,
            size,
            cx,
        ));
    }
    action_rows.push(
        col()
            .key("sessions-add-actions")
            .w_full()
            .pad_xy(0.0, tk.block)
            .child(add_action_row),
    );
    let actions_note = format!(
        "{}, run in order.",
        ui::count_label(action_count, "action", "actions")
    );
    let actions = form::section(
        cx,
        "sessions-actions",
        "Actions",
        Some(actions_note.as_str()),
        action_rows,
    );

    col()
        .w_full()
        .h_full()
        .child(head)
        .child(ui::divider(t))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "sessions-editor-scroll", ui::Surface::Island)
                .child(
                    col()
                        .w_full()
                        .pad_xy(tk.inset, space::XL)
                        .child(form::sections("sessions-editor", [general, actions])),
                ),
        )
}

fn action_block(
    app: &App,
    rule: &SessionRule,
    action_idx: usize,
    action: &SessionAction,
    total_actions: usize,
    size: Size,
    cx: &Cx,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);

    let up_btn = ui::icon_button(
        cx,
        &format!("sessions-act-{action_idx}-up"),
        "Move action up",
        Builtin::ArrowUp,
    )
    .disabled(action_idx == 0)
    .on_press(move |app: &mut App, _| {
        edit_selected(app, |r| {
            move_item(&mut r.actions, action_idx, -1);
        });
        app.sessions.clear_drafts();
        app.sessions.open = None;
    })
    .build(cx);

    let down_btn = ui::icon_button(
        cx,
        &format!("sessions-act-{action_idx}-down"),
        "Move action down",
        Builtin::ArrowDown,
    )
    .disabled(action_idx + 1 >= total_actions)
    .on_press(move |app: &mut App, _| {
        edit_selected(app, |r| {
            move_item(&mut r.actions, action_idx, 1);
        });
        app.sessions.clear_drafts();
        app.sessions.open = None;
    })
    .build(cx);

    let remove_btn = ui::icon_button(
        cx,
        &format!("sessions-act-{action_idx}-remove"),
        "Remove action",
        Builtin::Trash,
    )
    .on_press(move |app: &mut App, _| {
        edit_selected(app, |r| {
            if action_idx < r.actions.len() {
                r.actions.remove(action_idx);
            }
        });
        app.sessions.clear_drafts();
        app.sessions.open = None;
    })
    .build(cx);

    let head = row()
        .gap(space::SM)
        .align(Align::Center)
        .child(ui::text::data_muted(t, format!("#{}", action_idx + 1)))
        .child(ui::tag(cx, action_label(action), Tone::Neutral))
        .child(el().grow(1.0))
        .child(up_btn)
        .child(down_btn)
        .child(remove_btn);

    let mut block = col()
        .key(format!("sessions-action-{action_idx}"))
        .w_full()
        .pad_xy(0.0, tk.block)
        .gap(space::SM)
        .child(head);

    match action {
        SessionAction::UseCookieJar => {
            block = block.child(
                ui::text::body(
                    t,
                    "Adds the latest cookies set by recorded responses from the request's host.",
                )
                .color(t.colors.text_muted),
            );
        }
        SessionAction::SetHeader { name, value } => {
            let name_el = ui::form::field(
                cx,
                &format!("sessions-act-{action_idx}-hdr-name-field"),
                "Header name",
                ui::field(
                    cx,
                    &format!("sessions-act-{action_idx}-hdr-name"),
                    "Header name",
                    name,
                )
                .placeholder("Authorization")
                .on_change(move |app: &mut App, _, val| {
                    edit_selected(app, |r| {
                        if let Some(SessionAction::SetHeader { name, .. }) =
                            r.actions.get_mut(action_idx)
                        {
                            *name = val;
                        }
                    });
                })
                .build(cx),
            );
            let val_el = ui::form::field(
                cx,
                &format!("sessions-act-{action_idx}-hdr-val-field"),
                "Header value",
                ui::field(
                    cx,
                    &format!("sessions-act-{action_idx}-hdr-val"),
                    "Header value",
                    value,
                )
                .placeholder("Bearer token")
                .on_change(move |app: &mut App, _, val| {
                    edit_selected(app, |r| {
                        if let Some(SessionAction::SetHeader { value, .. }) =
                            r.actions.get_mut(action_idx)
                        {
                            *value = val;
                        }
                    });
                })
                .build(cx),
            );
            block = block.child(pair_layout(size, name_el, val_el));
        }
        SessionAction::SetCookie { name, value } => {
            let name_el = ui::form::field(
                cx,
                &format!("sessions-act-{action_idx}-ck-name-field"),
                "Cookie name",
                ui::field(
                    cx,
                    &format!("sessions-act-{action_idx}-ck-name"),
                    "Cookie name",
                    name,
                )
                .placeholder("session_id")
                .on_change(move |app: &mut App, _, val| {
                    edit_selected(app, |r| {
                        if let Some(SessionAction::SetCookie { name, .. }) =
                            r.actions.get_mut(action_idx)
                        {
                            *name = val;
                        }
                    });
                })
                .build(cx),
            );
            let val_el = ui::form::field(
                cx,
                &format!("sessions-act-{action_idx}-ck-val-field"),
                "Cookie value",
                ui::field(
                    cx,
                    &format!("sessions-act-{action_idx}-ck-val"),
                    "Cookie value",
                    value,
                )
                .placeholder("value")
                .on_change(move |app: &mut App, _, val| {
                    edit_selected(app, |r| {
                        if let Some(SessionAction::SetCookie { value, .. }) =
                            r.actions.get_mut(action_idx)
                        {
                            *value = val;
                        }
                    });
                })
                .build(cx),
            );
            block = block.child(pair_layout(size, name_el, val_el));
        }
        SessionAction::LoginMacro { steps, check } => {
            let status_key = (rule.id.clone(), action_idx);
            let status_text = app
                .sessions
                .statuses_draft
                .get(&status_key)
                .cloned()
                .unwrap_or_else(|| format_status_codes(&check.invalid_statuses));

            let rule_id_for_status = rule.id.clone();
            let statuses_el = ui::form::field(
                cx,
                &format!("sessions-act-{action_idx}-statuses-field"),
                "Session lost on status codes (comma-separated)",
                ui::field(
                    cx,
                    &format!("sessions-act-{action_idx}-statuses"),
                    "Invalid status codes",
                    status_text,
                )
                .placeholder("401, 403")
                .on_change(move |app: &mut App, _, val| {
                    let parsed = parse_status_codes(&val);
                    app.sessions
                        .statuses_draft
                        .insert((rule_id_for_status.clone(), action_idx), val);
                    edit_selected(app, |r| {
                        if let Some(SessionAction::LoginMacro { check, .. }) =
                            r.actions.get_mut(action_idx)
                        {
                            check.invalid_statuses = parsed;
                        }
                    });
                })
                .build(cx),
            );

            let regex_el = ui::form::field(
                cx,
                &format!("sessions-act-{action_idx}-body-regex-field"),
                "Or response body matches regex",
                ui::field(
                    cx,
                    &format!("sessions-act-{action_idx}-body-regex"),
                    "Invalid body regex",
                    &check.invalid_body_regex,
                )
                .placeholder("Please log in|session expired")
                .on_change(move |app: &mut App, _, val| {
                    edit_selected(app, |r| {
                        if let Some(SessionAction::LoginMacro { check, .. }) =
                            r.actions.get_mut(action_idx)
                        {
                            check.invalid_body_regex = val;
                        }
                    });
                })
                .build(cx),
            );

            block = block.child(pair_layout(size, statuses_el, regex_el));

            let step_count = steps.len();
            for (step_idx, step) in steps.iter().enumerate() {
                let step_ctx = StepViewCtx {
                    rule_id: &rule.id,
                    action_idx,
                    step_idx,
                    step_count,
                    size,
                };
                block = block
                    .child(ui::divider(t))
                    .child(login_step_block(app, step_ctx, step, cx));
            }

            let add_step_btn = ui::button(
                cx,
                &format!("sessions-act-{action_idx}-add-step"),
                "Add login step",
                Kind::Quiet,
            )
            .icon(Builtin::Plus)
            .disabled(step_count >= MAX_AUTH_MACRO_STEPS)
            .on_press(move |app: &mut App, _| {
                edit_selected(app, |r| {
                    if let Some(SessionAction::LoginMacro { steps, .. }) =
                        r.actions.get_mut(action_idx)
                        && steps.len() < MAX_AUTH_MACRO_STEPS
                    {
                        steps.push(new_login_step());
                    }
                });
            })
            .build(cx);

            block = block.child(row().child(add_step_btn));
        }
    }

    block
}

#[derive(Clone, Copy)]
struct StepViewCtx<'a> {
    rule_id: &'a str,
    action_idx: usize,
    step_idx: usize,
    step_count: usize,
    size: Size,
}

fn login_step_block(app: &App, ctx: StepViewCtx<'_>, step: &LoginStep, cx: &Cx) -> El<App> {
    let StepViewCtx {
        rule_id,
        action_idx,
        step_idx,
        step_count,
        size,
    } = ctx;
    let t = cx.theme();

    let step_up = ui::icon_button(
        cx,
        &format!("sessions-act-{action_idx}-step-{step_idx}-up"),
        "Move step up",
        Builtin::ArrowUp,
    )
    .disabled(step_idx == 0)
    .on_press(move |app: &mut App, _| {
        edit_selected(app, |r| {
            if let Some(SessionAction::LoginMacro { steps, .. }) = r.actions.get_mut(action_idx) {
                move_item(steps, step_idx, -1);
            }
        });
        app.sessions.clear_drafts();
        app.sessions.open = None;
    })
    .build(cx);

    let step_down = ui::icon_button(
        cx,
        &format!("sessions-act-{action_idx}-step-{step_idx}-down"),
        "Move step down",
        Builtin::ArrowDown,
    )
    .disabled(step_idx + 1 >= step_count)
    .on_press(move |app: &mut App, _| {
        edit_selected(app, |r| {
            if let Some(SessionAction::LoginMacro { steps, .. }) = r.actions.get_mut(action_idx) {
                move_item(steps, step_idx, 1);
            }
        });
        app.sessions.clear_drafts();
        app.sessions.open = None;
    })
    .build(cx);

    let step_del = ui::icon_button(
        cx,
        &format!("sessions-act-{action_idx}-step-{step_idx}-del"),
        "Remove step",
        Builtin::Trash,
    )
    .disabled(step_count <= 1)
    .on_press(move |app: &mut App, _| {
        edit_selected(app, |r| {
            if let Some(SessionAction::LoginMacro { steps, .. }) = r.actions.get_mut(action_idx)
                && steps.len() > 1
                && step_idx < steps.len()
            {
                steps.remove(step_idx);
            }
        });
        app.sessions.clear_drafts();
        app.sessions.open = None;
    })
    .build(cx);

    let step_head = row()
        .gap(space::SM)
        .align(Align::Center)
        .child(ui::text::body_strong(t, format!("Step {}", step_idx + 1)))
        .child(el().grow(1.0))
        .child(step_up)
        .child(step_down)
        .child(step_del);

    let method_el = ui::form::field(
        cx,
        &format!("sessions-act-{action_idx}-step-{step_idx}-method-field"),
        "Method",
        ui::field(
            cx,
            &format!("sessions-act-{action_idx}-step-{step_idx}-method"),
            "HTTP method",
            &step.method,
        )
        .placeholder("POST")
        .on_change(move |app: &mut App, _, val| {
            edit_selected(app, |r| {
                if let Some(SessionAction::LoginMacro { steps, .. }) = r.actions.get_mut(action_idx)
                    && let Some(step) = steps.get_mut(step_idx)
                {
                    step.method = val;
                }
            });
        })
        .build(cx),
    );

    let url_el = ui::form::field(
        cx,
        &format!("sessions-act-{action_idx}-step-{step_idx}-url-field"),
        "URL",
        ui::field(
            cx,
            &format!("sessions-act-{action_idx}-step-{step_idx}-url"),
            "Login step URL",
            &step.url,
        )
        .placeholder("https://app.example/login")
        .on_change(move |app: &mut App, _, val| {
            edit_selected(app, |r| {
                if let Some(SessionAction::LoginMacro { steps, .. }) = r.actions.get_mut(action_idx)
                    && let Some(step) = steps.get_mut(step_idx)
                {
                    step.url = val;
                }
            });
        })
        .build(cx),
    );

    let req_line = if size == Size::Compact {
        col().gap(space::SM).child(method_el).child(url_el)
    } else {
        row()
            .gap(space::SM)
            .align(Align::End)
            .child(method_el.w(96.0).shrink(0.0))
            .child(url_el.grow(1.0).min_w(0.0))
    };

    let hdr_key = (rule_id.to_string(), action_idx, step_idx);
    let headers_text = app
        .sessions
        .headers_draft
        .get(&hdr_key)
        .cloned()
        .unwrap_or_else(|| format_step_headers(&step.headers));

    let rule_id_for_hdr = rule_id.to_string();
    let headers_el = ui::form::field(
        cx,
        &format!("sessions-act-{action_idx}-step-{step_idx}-headers-field"),
        "Headers (one \"Name: value\" per line)",
        ui::text_area(
            format!("sessions-act-{action_idx}-step-{step_idx}-headers"),
            "Login step headers",
            headers_text,
        )
        .placeholder("Content-Type: application/json")
        .min_height(72.0)
        .on_change(move |app: &mut App, _, val| {
            let parsed = parse_step_headers(&val);
            app.sessions
                .headers_draft
                .insert((rule_id_for_hdr.clone(), action_idx, step_idx), val);
            edit_selected(app, |r| {
                if let Some(SessionAction::LoginMacro { steps, .. }) = r.actions.get_mut(action_idx)
                    && let Some(step) = steps.get_mut(step_idx)
                {
                    step.headers = parsed;
                }
            });
        })
        .build(cx),
    );

    let body_el = ui::form::field(
        cx,
        &format!("sessions-act-{action_idx}-step-{step_idx}-body-field"),
        "Body",
        ui::text_area(
            format!("sessions-act-{action_idx}-step-{step_idx}-body"),
            "Login step body",
            &step.body,
        )
        .placeholder("{\"username\":\"admin\",\"password\":\"secret\"}")
        .min_height(72.0)
        .on_change(move |app: &mut App, _, val| {
            edit_selected(app, |r| {
                if let Some(SessionAction::LoginMacro { steps, .. }) = r.actions.get_mut(action_idx)
                    && let Some(step) = steps.get_mut(step_idx)
                {
                    step.body = val;
                }
            });
        })
        .build(cx),
    );

    let payload_row = if size == Size::Wide {
        row()
            .gap(space::SM)
            .child(headers_el.grow(1.0).min_w(0.0))
            .child(body_el.grow(1.0).min_w(0.0))
    } else {
        col().gap(space::SM).child(headers_el).child(body_el)
    };

    let extractor_ui = extractor_editor(app, action_idx, step_idx, &step.extractor, size, cx);

    col()
        .key(format!("sessions-act-{action_idx}-step-{step_idx}"))
        .gap(space::SM)
        .child(step_head)
        .child(req_line)
        .child(payload_row)
        .child(extractor_ui)
}

fn extractor_editor(
    app: &App,
    action_idx: usize,
    step_idx: usize,
    extractor: &TokenExtractor,
    size: Size,
    cx: &Cx,
) -> El<App> {
    let open_key = Open::Extractor(action_idx, step_idx);
    let is_open = app.sessions.open == Some(open_key);
    let selected = extractor_index(extractor);

    // The select keeps its own width (its longest option) instead of the column's.
    let selector = ui::form::field(
        cx,
        &format!("sessions-act-{action_idx}-step-{step_idx}-ext-field"),
        "Token from response",
        row().child(
            ui::select(
                &format!("sessions-act-{action_idx}-step-{step_idx}-ext"),
                "Token from response",
            )
            .options(EXTRACTOR_LABELS)
            .selected(Some(selected))
            .open(is_open)
            .on_open(move |app: &mut App, open| {
                app.sessions.open = open.then_some(open_key);
            })
            .on_choose(move |app: &mut App, chosen| {
                app.sessions.open = None;
                edit_selected(app, |r| {
                    if let Some(SessionAction::LoginMacro { steps, .. }) =
                        r.actions.get_mut(action_idx)
                        && let Some(step) = steps.get_mut(step_idx)
                    {
                        step.extractor = switch_extractor(&step.extractor, chosen);
                    }
                });
            })
            .max_w(260.0)
            .build(cx),
        ),
    );

    let mut out = col().gap(space::SM).child(selector);

    match extractor {
        TokenExtractor::SetCookieOnly => {}
        TokenExtractor::JsonPointer {
            pointer,
            header_name,
            value_prefix,
        } => {
            let ptr_el = ui::form::field(
                cx,
                &format!("sessions-act-{action_idx}-step-{step_idx}-ptr-field"),
                "JSON pointer",
                ui::field(
                    cx,
                    &format!("sessions-act-{action_idx}-step-{step_idx}-ptr"),
                    "JSON pointer",
                    pointer,
                )
                .placeholder("/access_token")
                .on_change(move |app: &mut App, _, val| {
                    edit_selected(app, |r| {
                        if let Some(SessionAction::LoginMacro { steps, .. }) =
                            r.actions.get_mut(action_idx)
                            && let Some(step) = steps.get_mut(step_idx)
                            && let TokenExtractor::JsonPointer { pointer, .. } = &mut step.extractor
                        {
                            *pointer = val;
                        }
                    });
                })
                .build(cx),
            );
            let hdr_el = ui::form::field(
                cx,
                &format!("sessions-act-{action_idx}-step-{step_idx}-ext-hdr-field"),
                "Send in header",
                ui::field(
                    cx,
                    &format!("sessions-act-{action_idx}-step-{step_idx}-ext-hdr"),
                    "Send in header",
                    header_name,
                )
                .placeholder("Authorization")
                .on_change(move |app: &mut App, _, val| {
                    edit_selected(app, |r| {
                        if let Some(SessionAction::LoginMacro { steps, .. }) =
                            r.actions.get_mut(action_idx)
                            && let Some(step) = steps.get_mut(step_idx)
                            && let TokenExtractor::JsonPointer { header_name, .. } =
                                &mut step.extractor
                        {
                            *header_name = val;
                        }
                    });
                })
                .build(cx),
            );
            let pref_el = ui::form::field(
                cx,
                &format!("sessions-act-{action_idx}-step-{step_idx}-ext-pref-field"),
                "Value prefix",
                ui::field(
                    cx,
                    &format!("sessions-act-{action_idx}-step-{step_idx}-ext-pref"),
                    "Value prefix",
                    value_prefix,
                )
                .placeholder("Bearer ")
                .on_change(move |app: &mut App, _, val| {
                    edit_selected(app, |r| {
                        if let Some(SessionAction::LoginMacro { steps, .. }) =
                            r.actions.get_mut(action_idx)
                            && let Some(step) = steps.get_mut(step_idx)
                            && let TokenExtractor::JsonPointer { value_prefix, .. } =
                                &mut step.extractor
                        {
                            *value_prefix = val;
                        }
                    });
                })
                .build(cx),
            );
            out = out.child(ptr_el).child(pair_layout(size, hdr_el, pref_el));
        }
        TokenExtractor::PrefixSuffix {
            prefix,
            suffix,
            header_name,
            value_prefix,
        } => {
            let start_el = ui::form::field(
                cx,
                &format!("sessions-act-{action_idx}-step-{step_idx}-ps-pre-field"),
                "Starts after",
                ui::field(
                    cx,
                    &format!("sessions-act-{action_idx}-step-{step_idx}-ps-pre"),
                    "Starts after",
                    prefix,
                )
                .placeholder("token\":\"")
                .on_change(move |app: &mut App, _, val| {
                    edit_selected(app, |r| {
                        if let Some(SessionAction::LoginMacro { steps, .. }) =
                            r.actions.get_mut(action_idx)
                            && let Some(step) = steps.get_mut(step_idx)
                            && let TokenExtractor::PrefixSuffix { prefix, .. } = &mut step.extractor
                        {
                            *prefix = val;
                        }
                    });
                })
                .build(cx),
            );
            let end_el = ui::form::field(
                cx,
                &format!("sessions-act-{action_idx}-step-{step_idx}-ps-suf-field"),
                "Ends before",
                ui::field(
                    cx,
                    &format!("sessions-act-{action_idx}-step-{step_idx}-ps-suf"),
                    "Ends before",
                    suffix,
                )
                .placeholder("\"")
                .on_change(move |app: &mut App, _, val| {
                    edit_selected(app, |r| {
                        if let Some(SessionAction::LoginMacro { steps, .. }) =
                            r.actions.get_mut(action_idx)
                            && let Some(step) = steps.get_mut(step_idx)
                            && let TokenExtractor::PrefixSuffix { suffix, .. } = &mut step.extractor
                        {
                            *suffix = val;
                        }
                    });
                })
                .build(cx),
            );
            let hdr_el = ui::form::field(
                cx,
                &format!("sessions-act-{action_idx}-step-{step_idx}-ext-hdr-field"),
                "Send in header",
                ui::field(
                    cx,
                    &format!("sessions-act-{action_idx}-step-{step_idx}-ext-hdr"),
                    "Send in header",
                    header_name,
                )
                .placeholder("Authorization")
                .on_change(move |app: &mut App, _, val| {
                    edit_selected(app, |r| {
                        if let Some(SessionAction::LoginMacro { steps, .. }) =
                            r.actions.get_mut(action_idx)
                            && let Some(step) = steps.get_mut(step_idx)
                            && let TokenExtractor::PrefixSuffix { header_name, .. } =
                                &mut step.extractor
                        {
                            *header_name = val;
                        }
                    });
                })
                .build(cx),
            );
            let pref_el = ui::form::field(
                cx,
                &format!("sessions-act-{action_idx}-step-{step_idx}-ext-pref-field"),
                "Value prefix",
                ui::field(
                    cx,
                    &format!("sessions-act-{action_idx}-step-{step_idx}-ext-pref"),
                    "Value prefix",
                    value_prefix,
                )
                .placeholder("Bearer ")
                .on_change(move |app: &mut App, _, val| {
                    edit_selected(app, |r| {
                        if let Some(SessionAction::LoginMacro { steps, .. }) =
                            r.actions.get_mut(action_idx)
                            && let Some(step) = steps.get_mut(step_idx)
                            && let TokenExtractor::PrefixSuffix { value_prefix, .. } =
                                &mut step.extractor
                        {
                            *value_prefix = val;
                        }
                    });
                })
                .build(cx),
            );
            out = out
                .child(pair_layout(size, start_el, end_el))
                .child(pair_layout(size, hdr_el, pref_el));
        }
    }

    out
}

fn pair_layout(size: Size, left: El<App>, right: El<App>) -> El<App> {
    if size == Size::Compact {
        col().gap(space::SM).child(left).child(right)
    } else {
        row()
            .gap(space::SM)
            .child(left.grow(1.0).min_w(0.0))
            .child(right.grow(1.0).min_w(0.0))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use penta_core::WorkspaceStore;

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
}
