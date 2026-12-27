//! Intercept's Rules panel (`InterceptRulesTab`), on the shared rules panel and hung under the
//! Rules button: what the proxy holds (requests, responses, in scope only, WebSocket frames each
//! way), then the rule form and the ordered rules with their switches, moves, edit and delete.
//! Rules are saved to `intercept-rules.json` and applied to the running proxy, so the Penta app
//! reads the same list.

use proxy::{
    InterceptPhase, InterceptRule, InterceptRuleAction, InterceptRuleScope, STATIC_FILE_EXTENSIONS,
    STATIC_FILES_RULE_ID, WsDirection,
};
use weft::kit::{SwitchSize, Tone};
use weft::{Align, Builtin, Cx, El, col, row};

use crate::App;
use crate::panes::Pane;
use crate::panes::filter_form as ff;
use ui::{self, Kind, Tokens, form, space, text as role};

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
    /// Why the last submit was refused, shown under the form.
    error: Option<String>,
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
        self.error = None;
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
        parts.push(crate::i18n::text(if p {
            "intercept.rules.desc.params"
        } else {
            "intercept.rules.desc.no_params"
        }));
    }
    if let Some(ct) = &rule.content_type_regex {
        parts.push(format!("type ~ {ct}"));
    }
    if let Some(s) = &rule.status_codes {
        parts.push(format!("status {s}"));
    }
    if rule.only_in_scope {
        parts.push(crate::i18n::text("intercept.rules.desc.in_scope"));
    }
    if let Some(r) = rule.request_intercepted {
        parts.push(crate::i18n::text(if r {
            "intercept.rules.desc.was_held"
        } else {
            "intercept.rules.desc.not_held"
        }));
    }
    if parts.is_empty() {
        crate::i18n::text("intercept.rules.desc.every")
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

fn scope_word<'a>(cx: &'a Cx, scope: InterceptRuleScope) -> &'a str {
    match scope {
        InterceptRuleScope::Request => "request",
        InterceptRuleScope::Response => "response",
        InterceptRuleScope::Both => cx.text("intercept.rules.both"),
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
            // A refused submit is told at its form, which the toast would hide behind.
            if app.intercept.rules_open && app.intercept.rule_form.saving.is_some() {
                app.intercept.rule_form.error = Some(e);
            } else {
                app.toast(Tone::Danger, e);
            }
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
    f.error = None;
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

/// The panel's width: wide enough for a label column beside the fields.
const PANEL_W: f32 = 640.0;

/// A select of `options` bound to one draft field, as wide as its longest option.
fn select<T: Copy + PartialEq + 'static>(
    app: &App,
    cx: &Cx,
    key: &'static str,
    label: &str,
    (options, value): (&'static [(T, &'static str)], T),
    set: fn(&mut Draft, T),
) -> El<App> {
    ui::select(key, label)
        .max_w(PANEL_W)
        .options(options.iter().map(|(_, words)| cx.text(words)))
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
        .build(cx)
        .w_full()
}

/// A labelled select of the rule form.
fn select_field<T: Copy + PartialEq + 'static>(
    app: &App,
    cx: &Cx,
    key: &'static str,
    label: &str,
    (options, value): (&'static [(T, &'static str)], T),
    set: fn(&mut Draft, T),
) -> (form::Width, El<App>) {
    let control = select(app, cx, key, label, (options, value), set);
    let field = form::field(cx, &format!("{key}-field"), label, control);
    (form::Width::Medium, field)
}

/// A labelled text field of the rule form, marked when the refusal names it.
fn input_field(
    app: &App,
    cx: &Cx,
    key: &'static str,
    label: &str,
    placeholder: &str,
    value: &str,
    // What the engine's refusal says when it is about this field.
    refusal: Option<&str>,
    set: fn(&mut Draft, String),
) -> (form::Width, El<App>) {
    let refused = refusal.is_some_and(|named| {
        app.intercept
            .rule_form
            .error
            .as_deref()
            .is_some_and(|e| e.contains(named))
    });
    let control = ui::field(cx, key, label, value.to_string())
        .placeholder(placeholder.to_string())
        .invalid(refused)
        .on_change(move |s: &mut App, _, v| {
            s.intercept.rule_form.error = None;
            set(&mut s.intercept.rule_form.draft, v);
        })
        .on_submit(|s: &mut App, _| submit(s))
        .build(cx)
        .w_full();
    let field = form::field(cx, &format!("{key}-field"), label, control);
    (form::Width::Medium, field)
}

// The options of the rule form's selects: a value and the key of its words.
const ACTIONS: &[(InterceptRuleAction, &str)] = &[
    (InterceptRuleAction::Include, "intercept.rules.hold"),
    (InterceptRuleAction::Exclude, "intercept.rules.pass"),
];
const SCOPES: &[(InterceptRuleScope, &str)] = &[
    (InterceptRuleScope::Both, "intercept.rules.both_long"),
    (InterceptRuleScope::Request, "intercept.rules.requests"),
    (InterceptRuleScope::Response, "intercept.rules.responses"),
];
const PARAMS: &[(Option<bool>, &str)] = &[
    (None, "ui.any"),
    (Some(true), "intercept.rules.has_params"),
    (Some(false), "intercept.rules.no_params"),
];
const HELD: &[(Option<bool>, &str)] = &[
    (None, "ui.any"),
    (Some(true), "intercept.rules.was_held"),
    (Some(false), "intercept.rules.was_not_held"),
];

/// What the proxy holds: requests, responses, scope and WebSocket frames each way.
fn hold_options(app: &App, cx: &Cx, fm: ff::Form) -> El<App> {
    let st = app.intercept.settings;
    let ws = &app.intercept.ws;
    let check = |key: &str, label: &str, on: bool, f: fn(&mut App, bool)| {
        (
            ff::check(cx, key, label, on, move |s| f(s, !on)),
            ff::check_w(cx, label),
        )
    };
    let items = vec![
        check(
            "intercept-requests",
            cx.text("intercept.rules.requests"),
            st.requests,
            |s, on| super::set_phase(s, InterceptPhase::Request, on),
        ),
        check(
            "intercept-responses",
            cx.text("intercept.rules.responses"),
            st.responses,
            |s, on| super::set_phase(s, InterceptPhase::Response, on),
        ),
        check(
            "intercept-in-scope",
            cx.text("intercept.rules.in_scope_only"),
            st.in_scope_only,
            super::set_in_scope_only,
        ),
        check(
            "intercept-ws-c2s",
            cx.text("intercept.rules.ws_to_server"),
            ws.to_server,
            |s, on| super::ws::set_direction(s, WsDirection::ClientToServer, on),
        ),
        check(
            "intercept-ws-s2c",
            cx.text("intercept.rules.ws_to_client"),
            ws.to_client,
            |s, on| super::ws::set_direction(s, WsDirection::ServerToClient, on),
        ),
    ];
    ff::line(
        cx,
        fm,
        "intercept-hold-row",
        cx.text("intercept.rules.hold"),
        ff::checks(cx, fm, items, 2),
    )
}

/// The rule form, `width` px wide: its conditions two to a line, then Add or Save, Cancel and
/// the static-files rule.
fn rule_form(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let f = &app.intercept.rule_form;
    let d = &f.draft;
    let mut cells = vec![
        select_field(
            app,
            cx,
            "intercept-rule-action",
            cx.text("intercept.action"),
            (ACTIONS, d.action),
            |d, v| d.action = v,
        ),
        select_field(
            app,
            cx,
            "intercept-rule-applies",
            cx.text("intercept.rules.applies_to"),
            (SCOPES, d.applies_to),
            |d, v| d.applies_to = v,
        ),
        input_field(
            app,
            cx,
            "intercept-rule-host",
            cx.text("intercept.rules.host_regex"),
            "api\\.example",
            &d.host_regex,
            Some("invalid host regex"),
            |d, v| d.host_regex = v,
        ),
        input_field(
            app,
            cx,
            "intercept-rule-methods",
            cx.text("intercept.rules.methods"),
            "GET, POST",
            &d.methods,
            None,
            |d, v| d.methods = v,
        ),
        input_field(
            app,
            cx,
            "intercept-rule-path",
            cx.text("intercept.rules.path_regex"),
            "^/api",
            &d.path_regex,
            Some("invalid path regex"),
            |d, v| d.path_regex = v,
        ),
        input_field(
            app,
            cx,
            "intercept-rule-extensions",
            cx.text("intercept.rules.extensions"),
            "png, css",
            &d.extensions,
            None,
            |d, v| d.extensions = v,
        ),
        select_field(
            app,
            cx,
            "intercept-rule-params",
            cx.text("intercept.rules.parameters"),
            (PARAMS, d.has_params),
            |d, v| d.has_params = v,
        ),
    ];
    if d.applies_to != InterceptRuleScope::Request {
        cells.push(input_field(
            app,
            cx,
            "intercept-rule-content-type",
            cx.text("intercept.rules.content_type"),
            "json",
            &d.content_type_regex,
            Some("invalid content_type regex"),
            |d, v| d.content_type_regex = v,
        ));
        cells.push(input_field(
            app,
            cx,
            "intercept-rule-status",
            cx.text("intercept.rules.status_codes"),
            "302, 4xx, 500-599",
            &d.status_codes,
            Some("status pattern"),
            |d, v| d.status_codes = v,
        ));
        cells.push(select_field(
            app,
            cx,
            "intercept-rule-held",
            cx.text("intercept.rules.its_request"),
            (HELD, d.request_intercepted),
            |d, v| d.request_intercepted = v,
        ));
    }
    let in_scope = ff::check(
        cx,
        "intercept-rule-in-scope",
        cx.text("intercept.rules.in_scope_only"),
        d.only_in_scope,
        |s| {
            let d = &mut s.intercept.rule_form.draft;
            d.only_in_scope = !d.only_in_scope;
        },
    );

    let editing = f.editing.is_some();
    let saving = f.saving.is_some();
    let mut buttons = ui::button_row("intercept-rule-actions").button(
        "intercept-rule-submit",
        cx.text(if editing {
            "intercept.rules.save"
        } else {
            "intercept.rules.add"
        }),
        Kind::Primary,
        move |b| {
            b.icon(if editing {
                Builtin::Check
            } else {
                Builtin::Plus
            })
            .disabled(saving)
            .on_press(|s: &mut App, _| submit(s))
        },
    );
    if editing {
        buttons = buttons.button(
            "intercept-rule-cancel",
            cx.text("ui.cancel"),
            Kind::Quiet,
            |b| {
                b.icon(Builtin::Close)
                    .on_press(|s: &mut App, _| reset_form(s))
            },
        );
    }
    if !app
        .intercept
        .rules
        .iter()
        .any(|r| r.id == STATIC_FILES_RULE_ID)
    {
        buttons = buttons
            .button(
                "intercept-rule-static",
                cx.text("intercept.rules.restore_static"),
                Kind::Quiet,
                |b| {
                    b.icon(Builtin::Plus).on_press(|s: &mut App, _| {
                        let next = with_static_files_rule(&s.intercept.rules);
                        save(s, next, nothing);
                    })
                },
            )
            .tooltip(cx.text("intercept.rules.restore_static_tip"));
    }
    col()
        .key("intercept-rule-form")
        .w_full()
        .gap(tk.block)
        .child(
            role::body_strong(
                t,
                cx.text(if editing {
                    "intercept.rules.edit_title"
                } else {
                    "intercept.rules.add_title"
                }),
            )
            .key("intercept-rule-form-title"),
        )
        .child(form::grid(cx, width, cells))
        .child(in_scope)
        .children(
            f.error
                .as_deref()
                .map(|why| form::error(t, "intercept-rule-error", why).w_full()),
        )
        .child(buttons.build(cx))
}

/// One rule: its switch, what it does and matches, then move, edit and delete.
fn rule_row(app: &App, cx: &Cx, index: usize, rule: &InterceptRule) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let c = &t.colors;
    let n = index + 1;
    let last = app.intercept.rules.len().saturating_sub(1);
    let id = rule.id.clone();
    let on = rule.enabled;
    let toggle_id = id.clone();
    let edit_id = id.clone();
    let action = cx.text(match rule.action {
        InterceptRuleAction::Include => "intercept.rules.hold",
        InterceptRuleAction::Exclude => "intercept.rules.pass",
    });
    let switch = ui::switch(
        format!("intercept-rule-{n}-on"),
        cx.format("intercept.rules.enable", &[("n", &n)]),
    )
    .on(on)
    .size(SwitchSize::Small)
    .hide_label()
    .on_change(move |s: &mut App, _, _| {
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
    })
    .build(cx);
    let words = describe(rule);
    let text = col()
        .grow(1.0)
        .w(0.0)
        .min_w(0.0)
        .child(
            role::body(t, words.clone())
                .key(format!("intercept-rule-{n}-match"))
                .tooltip(words)
                .max_lines(1),
        )
        .child(
            role::caption(t, format!("{action}, {}", scope_word(cx, rule.applies_to)))
                .key(format!("intercept-rule-{n}-kind"))
                .color(c.text_muted),
        );
    let tools = row()
        .gap(space::XS)
        .align(Align::Center)
        .shrink(0.0)
        .child(
            ui::icon_button(
                cx,
                &format!("intercept-rule-{n}-up"),
                &cx.format("intercept.rules.move_up", &[("n", &n)]),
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
                &cx.format("intercept.rules.move_down", &[("n", &n)]),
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
            ui::button(
                cx,
                &format!("intercept-rule-{n}-edit"),
                cx.text("ui.edit"),
                Kind::Ghost,
            )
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
                &cx.format("intercept.rules.delete", &[("n", &n)]),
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
    row()
        .key(format!("intercept-rule-{n}"))
        .w_full()
        .min_h(tk.control_h + space::SM)
        .gap(tk.gap)
        .pad_xy(0.0, space::XS)
        .align(Align::Center)
        .opacity(if on { 1.0 } else { 0.55 })
        .child(switch)
        .child(text)
        .child(tools)
}

/// The ordered rules, or what to do when there are none.
fn rule_list(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let rules = &app.intercept.rules;
    let mut list = col().key("intercept-rules-rows").w_full();
    if rules.is_empty() {
        list = list.child(
            role::body(t, cx.text("intercept.rules.empty"))
                .key("intercept-rules-empty")
                .color(t.colors.text_muted),
        );
    }
    for (i, rule) in rules.iter().enumerate() {
        if i > 0 {
            list = list.child(ui::divider(t));
        }
        list = list.child(rule_row(app, cx, i, rule));
    }
    col()
        .key("intercept-rules")
        .w_full()
        .gap(tk.block)
        .child(role::body_strong(t, cx.text("intercept.rules.list")).key("intercept-rules-title"))
        .child(
            role::body(t, cx.text("intercept.rules.hint"))
                .key("intercept-rules-hint")
                .color(t.colors.text_muted),
        )
        .child(list)
}

pub fn close(app: &mut App) {
    app.intercept.rules_open = false;
    app.intercept.rule_form.open = None;
}

/// The Rules panel, hung under the Rules button while it is open: what the proxy holds, the
/// rule form and the ordered rules, on the shared rules panel.
pub fn panel(app: &App, cx: &Cx) -> Option<El<App>> {
    if !app.intercept.rules_open {
        return None;
    }
    let width =
        PANEL_W.min(app.pane_width(cx, Pane::Intercept) - 2.0 * Tokens::of(cx.theme()).inset);
    let fm = ff::Form::of(cx, width);
    let inner = width - 2.0 * Tokens::of(cx.theme()).inset;
    Some(
        ui::popover_panel(
            "intercept-rules-panel",
            super::RULES_KEY,
            cx.text("intercept.rules.title"),
        )
        .width(width)
        .child(
            col()
                .w_full()
                .gap(space::XL)
                .child(hold_options(app, cx, fm))
                .child(rule_list(app, cx))
                .child(rule_form(app, cx, inner)),
        )
        .on_close(|s: &mut App, _| close(s))
        .build(cx),
    )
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
        assert_eq!(with[0], proxy::default_intercept_rules()[0]);
        assert_eq!(with_static_files_rule(&with), with);
    }
}
