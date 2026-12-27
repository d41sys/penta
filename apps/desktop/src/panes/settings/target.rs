//! The Target scope section: the hosts the proxy and the tools may reach, and how requests
//! outside them are handled. The rules themselves are edited in the Scope pane.

use policy::ScopeRuleKind;
use weft::kit::Tone;
use weft::{Act, Align, Cx, El, col, el, icon, row};

use crate::App;
use crate::panes::{Pane, scope};
use crate::shell::icons;
use settings_ui::page::{self, Group, Row};
use ui::{self, Kind, Size, Tokens, space, text};

/// The saved advanced rules, read-only: Target › Scope edits them.
fn rules(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut list = col().w_full().gap(space::SM);
    for (i, spec) in app.target_scope.saved_rules().iter().enumerate() {
        let (kind, tone) = match spec.kind {
            ScopeRuleKind::Include => (cx.text("settings.target.include"), Tone::Success),
            ScopeRuleKind::Exclude => (cx.text("settings.target.exclude"), Tone::Danger),
        };
        let pattern = scope::rule_pattern(spec);
        list = list.child(
            row()
                .key(format!("settings-scope-rule-{i}"))
                .w_full()
                .gap(tk.block)
                .align(Align::Center)
                .child(
                    el().w(space::XXL + space::XL + space::SM)
                        .shrink(0.0)
                        .child(ui::tag(cx, kind, tone)),
                )
                .child(
                    text::data(t, pattern.clone())
                        .color(if spec.enabled {
                            t.colors.text_body
                        } else {
                            t.colors.text_faint
                        })
                        .tooltip(pattern)
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(text::label(
                    t,
                    if spec.enabled {
                        cx.text("settings.target.enabled")
                    } else {
                        cx.text("settings.target.disabled")
                    },
                )),
        );
    }
    list
}

/// Open Target › Scope, where the rules are edited.
fn open_scope_pane(app: &mut App, act: &mut Act) {
    app.open_pane(act, Pane::Scope);
}

pub(super) fn groups(app: &App, cx: &Cx, size: Size) -> Vec<Group<App>> {
    let s = &app.target_scope;
    let mut hosts = Vec::new();
    if s.passive_only_lock() {
        hosts.push(Row::auto(
            cx,
            size,
            "settings-scope-lock",
            cx.text(scope::LOCK_LABEL),
            cx.text(scope::LOCK_HELP),
            ui::tag(cx, cx.text("settings.target.locked"), Tone::Warning),
        ));
    }
    hosts.push(Row::stacked(
        cx,
        "settings-row-allow",
        cx.text(scope::ALLOW_LABEL),
        cx.text(scope::ALLOW_HELP),
        scope::hosts_field(app, cx, "settings-scope-allow", false),
    ));
    hosts.push(Row::stacked(
        cx,
        "settings-row-deny",
        cx.text(scope::DENY_LABEL),
        cx.text(scope::DENY_HELP),
        scope::hosts_field(app, cx, "settings-scope-deny", true),
    ));
    let behaviour = vec![
        Row::inline(
            cx,
            "settings-row-loopback",
            cx.text(scope::LOOPBACK_LABEL),
            cx.text(scope::LOOPBACK_HELP),
            scope::loopback_switch(app, cx, "settings-scope-loopback"),
        ),
        Row::inline(
            cx,
            "settings-row-record",
            cx.text(scope::RECORD_LABEL),
            cx.text(scope::RECORD_HELP),
            scope::record_switch(app, cx, "settings-record-out-of-scope"),
        ),
    ];
    let rules_control = if s.saved_rules().is_empty() {
        ui::button(
            cx,
            "settings-scope-rules-open",
            cx.text("settings.target.add_rules_in_scope"),
            Kind::Quiet,
        )
        .on_press(open_scope_pane)
        .build(cx)
    } else {
        col().w_full().gap(space::SM).child(rules(app, cx)).child(
            ui::button(
                cx,
                "settings-scope-rules-open",
                cx.text("settings.target.edit_rules_in_scope"),
                Kind::Quiet,
            )
            .on_press(open_scope_pane)
            .build(cx),
        )
    };
    let rules = vec![Row::stacked(
        cx,
        "settings-row-rules",
        cx.text(scope::RULES_LABEL),
        cx.text(scope::RULES_HELP),
        rules_control,
    )];
    vec![
        Group::new(cx.text("settings.target.hosts"), hosts),
        Group::new(cx.text("settings.target.requests"), behaviour),
        Group::new(cx.text("settings.target.rules"), rules)
            .notes([cx.text("settings.target.saving_here_keeps_rules_edit")]),
    ]
}

pub(super) fn load(app: &mut App) {
    scope::ensure_loaded(app);
}

pub(super) fn actions(app: &App, cx: &Cx) -> Option<El<App>> {
    let t = cx.theme();
    let s = &app.target_scope;
    let dirty = s.dirty();
    let saving = s.saving();
    Some(page::footer(
        cx,
        row()
            .gap(space::SM)
            .min_w(0.0)
            .align(Align::Center)
            .child(
                icon(icons::shield_warning())
                    .size(Tokens::of(t).icon)
                    .color(t.colors.text_muted)
                    .el(),
            )
            .child(page::status_text(
                cx,
                "settings-scope-count",
                s.count_words(cx.strings()),
            )),
        vec![
            ui::button_row("settings-scope-actions")
                .button(
                    "settings-scope-revert",
                    cx.text("settings.target.revert"),
                    Kind::Ghost,
                    move |b| {
                        b.disabled(!dirty)
                            .on_press(|s: &mut App, _| scope::revert(s))
                    },
                )
                .button(
                    "settings-scope-save",
                    cx.text("settings.target.save_scope"),
                    Kind::Primary,
                    move |b| b.loading(saving).on_press(|s: &mut App, _| scope::save(s)),
                )
                .build(cx),
        ],
    ))
}
