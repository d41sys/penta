//! Intercept's Rules dialog (`InterceptRulesTab`): what the proxy holds (requests, responses,
//! in scope only, WebSocket frames each way), then the rule form and the ordered rules with
//! their switches, moves, edit and delete. Rules are saved to `intercept-rules.json` and applied
//! to the running proxy, so the Penta app reads the same list.

use penta_proxy::{
    InterceptPhase, InterceptRule, InterceptRuleAction, InterceptRuleScope, STATIC_FILE_EXTENSIONS,
    STATIC_FILES_RULE_ID, WsDirection,
};
use weft::kit::{Checkbox, Dialog, Switch, SwitchSize, Tone};
use weft::{Align, Builtin, Cx, El, col, el, row, wrap_row};

use super::table::{W, cell, control_w, data, empty, fit, head, row_of, words};
use crate::App;
use crate::ui::{self, FadeScroll, Kind, Size, Tokens, form, grid, space, text as role};

/// The editable text form of a rule; lists are comma-separated (`InterceptRuleDraft`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Draft {
    action: InterceptRuleAction,
    applies_to: InterceptRuleScope,
    host_regex: String,
    methods: String,
    path_regex: String,
    extensions: String,
    has_params: Option<bool>,
    content_type_regex: String,
    status_codes: String,
    only_in_scope: bool,
    request_intercepted: Option<bool>,
}

impl Default for Draft {
    fn default() -> Self {
        Draft {
            action: InterceptRuleAction::Include,
            applies_to: InterceptRuleScope::Both,
            host_regex: String::new(),
            methods: String::new(),
            path_regex: String::new(),
            extensions: String::new(),
            has_params: None,
            content_type_regex: String::new(),
            status_codes: String::new(),
            only_in_scope: false,
            request_intercepted: None,
        }
    }
}

#[derive(Default)]
pub struct Form {
    draft: Draft,
    /// The rule the form edits; `None` adds a new one.
    editing: Option<String>,
    /// The select whose menu is open.
    open: Option<&'static str>,
    /// Ids handed out this session, so two rules added in one millisecond differ.
    next_id: u64,
    /// The draft and `editing` of the submit being saved: no second submit runs meanwhile.
    saving: Option<(Draft, Option<String>)>,
}

impl Form {
    /// The rules with the draft applied, or `None` while a submit is being saved. `stamp` is
    /// the time in ms, for a new rule's id.
    fn begin_submit(&mut self, rules: &[InterceptRule], stamp: u128) -> Option<Vec<InterceptRule>> {
        if self.saving.is_some() {
            return None;
        }
        let next = match &self.editing {
            Some(id) => rules
                .iter()
                .map(|r| {
                    if &r.id == id {
                        rule_from_draft(&self.draft, r.id.clone(), r.enabled)
                    } else {
                        r.clone()
                    }
                })
                .collect(),
            None => {
                self.next_id += 1;
                let mut next = rules.to_vec();
                next.push(rule_from_draft(
                    &self.draft,
                    format!("rule-{stamp}-{}", self.next_id),
                    true,
                ));
                next
            }
        };
        self.saving = Some((self.draft.clone(), self.editing.clone()));
        Some(next)
    }

    /// The submit's save landed. A saved rule clears the form, unless it holds something else
    /// by now (another rule's Edit); a refused one stays in it to be fixed.
    fn end_submit(&mut self, saved: bool) {
        let Some(submitted) = self.saving.take() else {
            return;
        };
        if saved && (&self.draft, &self.editing) == (&submitted.0, &submitted.1) {
            self.editing = None;
            self.draft = Draft::default();
        }
    }
}

fn blank_to_none(value: &str) -> Option<String> {
    let v = value.trim();
    (!v.is_empty()).then(|| v.to_string())
}

fn split_list(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

/// `ruleFromDraft`. A rule for requests keeps no response condition: the form hides those
/// fields for it, and the proxy never matches a request against one.
pub fn rule_from_draft(draft: &Draft, id: String, enabled: bool) -> InterceptRule {
    let responses = draft.applies_to != InterceptRuleScope::Request;
    InterceptRule {
        id,
        enabled,
        action: draft.action,
        applies_to: draft.applies_to,
        host_regex: blank_to_none(&draft.host_regex),
        methods: split_list(&draft.methods)
            .map(str::to_ascii_uppercase)
            .collect(),
        path_regex: blank_to_none(&draft.path_regex),
        extensions: split_list(&draft.extensions)
            .map(|e| e.trim_start_matches('.').to_ascii_lowercase())
            .collect(),
        has_params: draft.has_params,
        content_type_regex: blank_to_none(&draft.content_type_regex).filter(|_| responses),
        status_codes: blank_to_none(&draft.status_codes).filter(|_| responses),
        only_in_scope: draft.only_in_scope,
        request_intercepted: draft.request_intercepted.filter(|_| responses),
    }
}

/// `draftFromRule`.
pub fn draft_from_rule(rule: &InterceptRule) -> Draft {
    Draft {
        action: rule.action,
        applies_to: rule.applies_to,
        host_regex: rule.host_regex.clone().unwrap_or_default(),
        methods: rule.methods.join(", "),
        path_regex: rule.path_regex.clone().unwrap_or_default(),
        extensions: rule.extensions.join(", "),
        has_params: rule.has_params,
        content_type_regex: rule.content_type_regex.clone().unwrap_or_default(),
        status_codes: rule.status_codes.clone().unwrap_or_default(),
        only_in_scope: rule.only_in_scope,
        request_intercepted: rule.request_intercepted,
    }
}

/// One-line description of what a rule matches (`describeRule`).
pub fn describe(rule: &InterceptRule) -> String {
    let mut parts = Vec::new();
    if let Some(h) = &rule.host_regex {
        parts.push(format!("host ~ {h}"));
    }
    if !rule.methods.is_empty() {
        parts.push(rule.methods.join("/"));
    }
    if let Some(p) = &rule.path_regex {
        parts.push(format!("path ~ {p}"));
    }
    if !rule.extensions.is_empty() {
        parts.push(format!(".{}", rule.extensions.join(" .")));
    }
    if let Some(p) = rule.has_params {
        parts.push(if p { "has parameters" } else { "no parameters" }.to_string());
    }
    if let Some(ct) = &rule.content_type_regex {
        parts.push(format!("type ~ {ct}"));
    }
    if let Some(s) = &rule.status_codes {
        parts.push(format!("status {s}"));
    }
    if rule.only_in_scope {
        parts.push("in scope".to_string());
    }
    if let Some(r) = rule.request_intercepted {
        parts.push(
            if r {
                "request was intercepted"
            } else {
                "request not intercepted"
            }
            .to_string(),
        );
    }
    if parts.is_empty() {
        "every message".to_string()
    } else {
        parts.join(", ")
    }
}

/// Move the rule at `index` by `delta` places; out-of-range moves leave the list as it is.
pub fn move_rule<T: Clone>(rules: &[T], index: usize, delta: isize) -> Vec<T> {
    let mut next = rules.to_vec();
    if let Some(target) = index.checked_add_signed(delta)
        && index < next.len()
        && target < next.len()
    {
        let r = next.remove(index);
        next.insert(target, r);
    }
    next
}

/// The list with the default static-files exclude rule back on top (`withStaticFilesRule`).
pub fn with_static_files_rule(rules: &[InterceptRule]) -> Vec<InterceptRule> {
    if rules.iter().any(|r| r.id == STATIC_FILES_RULE_ID) {
        return rules.to_vec();
    }
    let draft = Draft {
        action: InterceptRuleAction::Exclude,
        extensions: STATIC_FILE_EXTENSIONS.join(", "),
        ..Draft::default()
    };
    let mut next = vec![rule_from_draft(
        &draft,
        STATIC_FILES_RULE_ID.to_string(),
        true,
    )];
    next.extend_from_slice(rules);
    next
}

fn scope_word(scope: InterceptRuleScope) -> &'static str {
    match scope {
        InterceptRuleScope::Request => "request",
        InterceptRuleScope::Response => "response",
        InterceptRuleScope::Both => "both",
    }
}

/// Save and apply `rules`; the list shows them at once and is read again after. `done` runs
/// when the save lands, with whether it was saved.
fn save(app: &mut App, rules: Vec<InterceptRule>, done: fn(&mut App, bool)) {
    let Some(host) = app.host.clone() else { return };
    app.intercept.rules.clone_from(&rules);
    app.spawn(host.save_intercept_rules(rules), move |app, _, result| {
        let saved = result.is_ok();
        if let Err(e) = result {
            app.toast(Tone::Danger, e);
        }
        done(app, saved);
        super::refresh(app);
    });
}

fn nothing(_: &mut App, _: bool) {}

fn reset_form(app: &mut App) {
    let f = &mut app.intercept.rule_form;
    f.editing = None;
    f.draft = Draft::default();
}

fn submit(app: &mut App) {
    if app.host.is_none() {
        return;
    }
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let Some(next) = app
        .intercept
        .rule_form
        .begin_submit(&app.intercept.rules, stamp)
    else {
        return;
    };
    save(app, next, |app, saved| {
        app.intercept.rule_form.end_submit(saved)
    });
}

/// A select of `options` bound to one draft field, as wide as its longest option.
fn select<T: Copy + PartialEq + 'static>(
    app: &App,
    cx: &Cx,
    key: &'static str,
    label: &str,
    options: &'static [(T, &'static str)],
    value: T,
    set: fn(&mut Draft, T),
) -> El<App> {
    let control = ui::select(key, label)
        .options(options.iter().map(|(_, words)| *words))
        .selected(options.iter().position(|(v, _)| *v == value))
        .open(app.intercept.rule_form.open == Some(key))
        .on_open(move |s: &mut App, open| {
            s.intercept.rule_form.open = open.then_some(key);
        })
        .on_choose(move |s: &mut App, i| {
            if let Some((v, _)) = options.get(i) {
                set(&mut s.intercept.rule_form.draft, *v);
            }
        })
        .build(cx);
    form::field(cx, &format!("{key}-field"), label, control)
}

/// A labelled text field as wide as its placeholder.
fn input(
    cx: &Cx,
    key: &'static str,
    label: &str,
    placeholder: &str,
    value: &str,
    set: fn(&mut Draft, String),
) -> El<App> {
    let control = ui::field(cx, key, label, value.to_string())
        .placeholder(placeholder.to_string())
        .on_change(move |s: &mut App, _, v| set(&mut s.intercept.rule_form.draft, v))
        .on_submit(|s: &mut App, _| submit(s))
        .build(cx)
        .w(control_w(cx.theme(), placeholder, false).max(FIELD_MIN_W))
        .shrink(0.0);
    form::field(cx, &format!("{key}-field"), label, control)
}

const ACTIONS: &[(InterceptRuleAction, &str)] = &[
    (InterceptRuleAction::Include, "Hold (include)"),
    (InterceptRuleAction::Exclude, "Pass (exclude)"),
];
const SCOPES: &[(InterceptRuleScope, &str)] = &[
    (InterceptRuleScope::Both, "Requests and responses"),
    (InterceptRuleScope::Request, "Requests"),
    (InterceptRuleScope::Response, "Responses"),
];
const PARAMS: &[(Option<bool>, &str)] = &[
    (None, "Parameters: any"),
    (Some(true), "Has parameters"),
    (Some(false), "No parameters"),
];
const HELD: &[(Option<bool>, &str)] = &[
    (None, "Request held: any"),
    (Some(true), "Request was intercepted"),
    (Some(false), "Request was not intercepted"),
];

fn form(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let f = &app.intercept.rule_form;
    let d = &f.draft;
    let mut fields = vec![
        select(
            app,
            cx,
            "intercept-rule-action",
            "Rule action",
            ACTIONS,
            d.action,
            |d, v| d.action = v,
        ),
        select(
            app,
            cx,
            "intercept-rule-applies",
            "Rule applies to",
            SCOPES,
            d.applies_to,
            |d, v| d.applies_to = v,
        ),
        input(
            cx,
            "intercept-rule-host",
            "Host regex",
            "api\\.example",
            &d.host_regex,
            |d, v| d.host_regex = v,
        ),
        input(
            cx,
            "intercept-rule-methods",
            "Methods",
            "GET, POST",
            &d.methods,
            |d, v| d.methods = v,
        ),
        input(
            cx,
            "intercept-rule-path",
            "Path regex",
            "^/api",
            &d.path_regex,
            |d, v| d.path_regex = v,
        ),
        input(
            cx,
            "intercept-rule-extensions",
            "File extensions",
            "png, css",
            &d.extensions,
            |d, v| d.extensions = v,
        ),
        select(
            app,
            cx,
            "intercept-rule-params",
            "Request parameters",
            PARAMS,
            d.has_params,
            |d, v| d.has_params = v,
        ),
    ];
    if d.applies_to != InterceptRuleScope::Request {
        fields.push(input(
            cx,
            "intercept-rule-content-type",
            "Content type regex",
            "json",
            &d.content_type_regex,
            |d, v| d.content_type_regex = v,
        ));
        fields.push(input(
            cx,
            "intercept-rule-status",
            "Status codes",
            "302, 4xx, 500-599",
            &d.status_codes,
            |d, v| d.status_codes = v,
        ));
        fields.push(select(
            app,
            cx,
            "intercept-rule-held",
            "Request was intercepted",
            HELD,
            d.request_intercepted,
            |d, v| d.request_intercepted = v,
        ));
    }
    fields.push(form::field(
        cx,
        "intercept-rule-in-scope-field",
        "Scope",
        row().h(tk.control_h).align(Align::Center).child(
            Checkbox::new("intercept-rule-in-scope", "Only in scope")
                .state(d.only_in_scope)
                .on_change(|s: &mut App, _, c| {
                    s.intercept.rule_form.draft.only_in_scope = c.is_on();
                })
                .build(cx),
        ),
    ));

    let editing = f.editing.is_some();
    let mut buttons = Vec::new();
    buttons.push(
        ui::button(
            cx,
            "intercept-rule-submit",
            if editing { "Save rule" } else { "Add rule" },
            Kind::Primary,
        )
        .icon(if editing {
            Builtin::Check
        } else {
            Builtin::Plus
        })
        .disabled(f.saving.is_some())
        .on_press(|s: &mut App, _| submit(s))
        .build(cx),
    );
    if editing {
        buttons.push(
            ui::button(cx, "intercept-rule-cancel", "Cancel", Kind::Quiet)
                .icon(Builtin::Close)
                .on_press(|s: &mut App, _| reset_form(s))
                .build(cx),
        );
    }
    if !app
        .intercept
        .rules
        .iter()
        .any(|r| r.id == STATIC_FILES_RULE_ID)
    {
        buttons.push(
            ui::button(cx, "intercept-rule-static", "Restore static-files rule", Kind::Quiet)
                .icon(Builtin::Plus)
                .on_press(|s: &mut App, _| {
                    let next = with_static_files_rule(&s.intercept.rules);
                    save(s, next, nothing);
                })
                .build(cx)
                .tooltip("Put the default rule that passes images, fonts, scripts, styles and media back on top"),
        );
    }
    col()
        .key("intercept-rules-top")
        .w_full()
        .shrink(0.0)
        .gap(tk.block)
        .child(
            role::body(
                t,
                "Rules run top to bottom; the first enabled match decides. With no match, a message is held unless an include rule exists for its phase.",
            )
            .key("intercept-rules-hint")
            .color(t.colors.text_muted),
        )
        .child(
            wrap_row()
                .key("intercept-rule-form")
                .w_full()
                .gap(tk.gap)
                .align(Align::End)
                .children(fields),
        )
        .child(ui::controls(cx, buttons))
}

/// The columns for a pane of `size`: # and Applies to leave a compact pane.
fn columns(t: &weft::Theme, ink: &grid::Ink, size: Size) -> Vec<(&'static str, &'static str, W)> {
    let tk = Tokens::of(t);
    let mut cols = Vec::new();
    if size != Size::Compact {
        cols.push(("num", "#", "99"));
    }
    cols.extend([("on", "On", "Switch"), ("action", "Action", "Exclude")]);
    if size != Size::Compact {
        cols.push(("applies", "Applies to", "Applies to"));
    }
    let mut out: Vec<(&str, &str, W)> = cols
        .into_iter()
        .enumerate()
        .map(|(i, (id, title, widest))| (id, title, fit(ink, i, widest)))
        .collect();
    out.push(("match", "Match", W::Share(1.0)));
    out.push((
        "tools",
        "",
        W::Px(3.0 * tk.control_h + control_w(t, "Edit", false) + 3.0 * space::XS + 2.0 * ink.pad),
    ));
    out
}

fn rule_row(app: &App, cx: &Cx, index: usize, rule: &InterceptRule, size: Size) -> El<App> {
    let t = cx.theme();
    let c = &t.colors;
    let ink = grid::Ink::of(t);
    let n = index + 1;
    let last = app.intercept.rules.len().saturating_sub(1);
    let id = rule.id.clone();
    let on = rule.enabled;
    let toggle_id = id.clone();
    let edit_id = id.clone();
    let tools = row()
        .gap(space::XS)
        .align(Align::Center)
        .child(
            ui::icon_button(
                cx,
                &format!("intercept-rule-{n}-up"),
                &format!("Move rule {n} up"),
                Builtin::ArrowUp,
            )
            .disabled(index == 0)
            .on_press(move |s: &mut App, _| {
                let next = move_rule(&s.intercept.rules, index, -1);
                save(s, next, nothing);
            })
            .build(cx),
        )
        .child(
            ui::icon_button(
                cx,
                &format!("intercept-rule-{n}-down"),
                &format!("Move rule {n} down"),
                Builtin::ArrowDown,
            )
            .disabled(index == last)
            .on_press(move |s: &mut App, _| {
                let next = move_rule(&s.intercept.rules, index, 1);
                save(s, next, nothing);
            })
            .build(cx),
        )
        .child(
            ui::button(cx, &format!("intercept-rule-{n}-edit"), "Edit", Kind::Ghost)
                .on_press(move |s: &mut App, _| {
                    if let Some(r) = s.intercept.rules.iter().find(|r| r.id == edit_id) {
                        s.intercept.rule_form.draft = draft_from_rule(r);
                        s.intercept.rule_form.editing = Some(edit_id.clone());
                    }
                })
                .build(cx),
        )
        .child(
            ui::icon_button(
                cx,
                &format!("intercept-rule-{n}-delete"),
                &format!("Delete rule {n}"),
                Builtin::Trash,
            )
            .on_press(move |s: &mut App, _| {
                if s.intercept.rule_form.editing.as_deref() == Some(id.as_str()) {
                    reset_form(s);
                }
                let next = s
                    .intercept
                    .rules
                    .iter()
                    .filter(|r| r.id != id)
                    .cloned()
                    .collect();
                save(s, next, nothing);
            })
            .build(cx),
        );
    let action = match rule.action {
        InterceptRuleAction::Include => "Hold",
        InterceptRuleAction::Exclude => "Pass",
    };
    let mut tools = Some(tools);
    let cells = columns(t, &ink, size)
        .into_iter()
        .enumerate()
        .map(|(i, (col, _, w))| {
            let inner = match col {
                "num" => data(&ink, n.to_string(), c.text_muted),
                "on" => Switch::new(format!("intercept-rule-{n}-on"), format!("Enable rule {n}"))
                    .on(on)
                    .size(SwitchSize::Small)
                    .hide_label()
                    .on_change({
                        let toggle_id = toggle_id.clone();
                        move |s: &mut App, _, _| {
                            let next = s
                                .intercept
                                .rules
                                .iter()
                                .map(|r| {
                                    let mut r = r.clone();
                                    if r.id == toggle_id {
                                        r.enabled = !r.enabled;
                                    }
                                    r
                                })
                                .collect();
                            save(s, next, nothing);
                        }
                    })
                    .build(cx),
                "action" => words(&ink, action, c.text_body),
                "applies" => words(&ink, scope_word(rule.applies_to), c.text_body),
                "match" => {
                    data(&ink, describe(rule), c.text_body).key(format!("intercept-rule-{n}-match"))
                }
                _ => tools.take().unwrap_or_else(el),
            };
            cell(&ink, i, w, inner)
        })
        .collect::<Vec<_>>();
    row_of(format!("intercept-rule-{n}"), &ink, false, cells).opacity(if on { 1.0 } else { 0.55 })
}

/// The narrowest a rule field is drawn, so a short placeholder still leaves room to type.
const FIELD_MIN_W: f32 = 140.0;

/// The dialog's width (the old Rules sub-tab's form wrapped in four columns at this width).
const DIALOG_W: f32 = 760.0;

/// The room the dialog keeps above and below its body: its title, its padding, the window's
/// margin.
const DIALOG_CHROME_H: f32 = 160.0;

/// The holding options: what the proxy holds, each way.
fn hold_options(app: &App, cx: &Cx) -> El<App> {
    let st = app.intercept.settings;
    let ws = &app.intercept.ws;
    ui::option_list("intercept-hold", "Hold")
        .option(
            "intercept-requests",
            "Requests",
            "Requests on their way to the server",
            st.requests,
        )
        .option(
            "intercept-responses",
            "Responses",
            "Responses on their way back to the client",
            st.responses,
        )
        .option(
            "intercept-in-scope",
            "Only in scope",
            "Pass everything outside the target scope",
            st.in_scope_only,
        )
        .option(
            "intercept-ws-c2s",
            "WebSocket frames to the server",
            "Whole text and binary messages from the client",
            ws.to_server,
        )
        .option(
            "intercept-ws-s2c",
            "WebSocket frames to the client",
            "Whole text and binary messages from the server",
            ws.to_client,
        )
        .two_columns(true)
        .on_toggle(|s: &mut App, _, i, on| match i {
            0 => super::set_phase(s, InterceptPhase::Request, on),
            1 => super::set_phase(s, InterceptPhase::Response, on),
            2 => super::set_in_scope_only(s, on),
            3 => super::ws::set_direction(s, WsDirection::ClientToServer, on),
            _ => super::ws::set_direction(s, WsDirection::ServerToClient, on),
        })
        .build(cx)
}

fn table(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let rules = &app.intercept.rules;
    if rules.is_empty() {
        return empty(
            "intercept-rules-empty",
            "No intercept rules",
            "Every proxied message pauses while its phase is held. Add a rule above to hold or pass only some.",
            cx,
            None,
        );
    }
    let cols: Vec<(&str, W)> = columns(t, &ink, size)
        .into_iter()
        .map(|(_, title, w)| (title, w))
        .collect();
    let mut body = col().key("intercept-rules-rows").w_full().child(head(
        "intercept-rules-head",
        cx,
        &ink,
        &cols,
    ));
    for (i, rule) in rules.iter().enumerate() {
        body = body.child(rule_row(app, cx, i, rule, size));
    }
    body
}

pub fn close(app: &mut App) {
    app.intercept.rules_open = false;
    app.intercept.rule_form.open = None;
}

/// The Rules dialog, as the two overlays the shell puts last; nothing while it is closed.
pub fn dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    if !app.intercept.rules_open {
        return Vec::new();
    }
    let t = cx.theme();
    let tk = Tokens::of(t);
    let (win_w, win_h) = cx.size();
    let width = DIALOG_W.min(win_w - 2.0 * tk.inset);
    // A narrow dialog keeps the rule table to its # and Applies to-less columns.
    let size = Size::of(width - 2.0 * tk.inset);
    let body = col()
        .key("intercept-rules")
        .w_full()
        .gap(tk.block)
        .pad_xy(0.0, space::XS)
        .child(hold_options(app, cx))
        .child(ui::divider(t))
        .child(form(app, cx))
        .child(table(app, cx, size));
    Dialog::new("intercept-rules-dialog", "Intercept rules")
        .size(width)
        .close_label("Close intercept rules")
        .child(
            col()
                .w_full()
                .h((win_h - DIALOG_CHROME_H).max(tk.row_h * 6.0))
                .fade_scroll_y(cx, "intercept-rules-scroll", ui::Surface::Raised)
                .child(body),
        )
        .initial_focus("intercept-rule-host")
        .on_dismiss(|s: &mut App, _| close(s))
        .build(cx)
        .into()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_draft_becomes_the_rule_react_saves_and_back() {
        let draft = Draft {
            action: InterceptRuleAction::Exclude,
            applies_to: InterceptRuleScope::Response,
            host_regex: "  ".to_string(),
            methods: "get, post put".to_string(),
            path_regex: "^/api".to_string(),
            extensions: ".PNG, css".to_string(),
            has_params: Some(false),
            content_type_regex: "json".to_string(),
            status_codes: "4xx".to_string(),
            only_in_scope: true,
            request_intercepted: Some(true),
        };
        let rule = rule_from_draft(&draft, "r".to_string(), false);
        assert_eq!(rule.host_regex, None);
        assert_eq!(rule.methods, ["GET", "POST", "PUT"]);
        assert_eq!(rule.extensions, ["png", "css"]);
        assert!(!rule.enabled);
        assert_eq!(
            describe(&rule),
            "GET/POST/PUT, path ~ ^/api, .png .css, no parameters, type ~ json, status 4xx, in scope, request was intercepted"
        );
        let back = draft_from_rule(&rule);
        assert_eq!(back.methods, "GET, POST, PUT");
        assert_eq!(rule_from_draft(&back, "r".to_string(), false), rule);
        assert_eq!(
            describe(&rule_from_draft(&Draft::default(), "x".to_string(), true)),
            "every message"
        );
    }

    #[test]
    fn a_rule_for_requests_drops_the_hidden_response_conditions() {
        // Typed while the rule applied to responses, then switched to requests: the fields
        // are hidden, and a request never matches a response condition.
        let draft = Draft {
            applies_to: InterceptRuleScope::Request,
            host_regex: "api".to_string(),
            content_type_regex: "json".to_string(),
            status_codes: "500".to_string(),
            request_intercepted: Some(true),
            ..Draft::default()
        };
        let rule = rule_from_draft(&draft, "r".to_string(), true);
        assert_eq!(rule.content_type_regex, None);
        assert_eq!(rule.status_codes, None);
        assert_eq!(rule.request_intercepted, None);
        assert_eq!(describe(&rule), "host ~ api");
    }

    fn form(host: &str) -> Form {
        Form {
            draft: Draft {
                host_regex: host.to_string(),
                ..Draft::default()
            },
            ..Form::default()
        }
    }

    #[test]
    fn a_submit_being_saved_is_not_sent_again() {
        let mut f = form("api");
        let first = f.begin_submit(&[], 1).unwrap();
        assert_eq!(first.len(), 1);
        // Add pressed again (or Enter) before the save lands.
        assert_eq!(f.begin_submit(&first, 2), None);
        f.end_submit(true);
        assert_eq!(f.draft, Draft::default());
        assert!(f.begin_submit(&first, 3).is_some());
    }

    #[test]
    fn a_saved_submit_clears_only_the_draft_it_sent() {
        let mut f = form("api");
        let rules = f.begin_submit(&[], 1).unwrap();
        // Edit pressed on another rule while the save is in flight.
        f.draft = draft_from_rule(&rules[0]);
        f.draft.host_regex = "other".to_string();
        f.editing = Some(rules[0].id.clone());
        f.end_submit(true);
        assert_eq!(f.draft.host_regex, "other");
        assert_eq!(f.editing.as_deref(), Some(rules[0].id.as_str()));
    }

    #[test]
    fn a_refused_submit_stays_in_the_form_to_fix() {
        let mut f = form("(");
        f.begin_submit(&[], 1).unwrap();
        f.end_submit(false);
        assert_eq!(f.draft.host_regex, "(");
        assert!(f.begin_submit(&[], 2).is_some());
    }

    #[test]
    fn moves_stay_in_range_and_the_static_rule_goes_on_top_once() {
        assert_eq!(move_rule(&[1, 2, 3], 0, -1), [1, 2, 3]);
        assert_eq!(move_rule(&[1, 2, 3], 0, 1), [2, 1, 3]);
        assert_eq!(move_rule(&[1, 2, 3], 2, 1), [1, 2, 3]);
        let mine = rule_from_draft(&Draft::default(), "mine".to_string(), true);
        let with = with_static_files_rule(std::slice::from_ref(&mine));
        assert_eq!(with[0].id, STATIC_FILES_RULE_ID);
        assert_eq!(with[0], penta_proxy::default_intercept_rules()[0]);
        assert_eq!(with_static_files_rule(&with), with);
    }
}
