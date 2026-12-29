//! Host rules (Settings, Proxy and TLS): hosts and addresses inside the scope that no request
//! may reach.

use domain::AssetInterceptRuleRecord;
use weft::kit::{SwitchSize, Tone};
use weft::{Align, Builtin, Cx, col, row};

use crate::App;
use crate::host::now_ms;
use settings_ui::page::{Row, controls};
use ui::{self, Kind, Tokens, space, text};

const KINDS: [(&str, &str); 4] = [
    ("host", "settings.host_rules.kind_host"),
    ("domain_suffix", "settings.host_rules.kind_domain"),
    ("ip", "settings.host_rules.kind_ip"),
    ("cidr", "settings.host_rules.kind_cidr"),
];

#[derive(Debug, Default)]
pub(super) struct State {
    rules: Vec<AssetInterceptRuleRecord>,
    name: String,
    pattern: String,
    kind: usize,
    kind_open: bool,
    busy: bool,
}

fn state(app: &mut App) -> &mut State {
    &mut app.scope.workspace_page.host_rules
}

pub(super) fn load(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.asset_rules(), |app, _, res| match res {
        Ok(rules) => state(app).rules = rules,
        Err(e) => app.toast(Tone::Danger, e),
    });
}

/// Run a change, one at a time; `done` says what a successful one did.
fn change(
    app: &mut App,
    work: impl Future<Output = Result<Vec<AssetInterceptRuleRecord>, String>> + Send + 'static,
    done: Option<&'static str>,
    then: fn(&mut State),
) {
    state(app).busy = true;
    app.spawn(work, move |app, _, res| {
        let s = state(app);
        s.busy = false;
        match res {
            Ok(rules) => {
                s.rules = rules;
                then(s);
                if let Some(key) = done {
                    app.toast(Tone::Success, app.text(key));
                }
            }
            Err(e) => {
                app.toast(Tone::Danger, e);
                // It may be saved all the same.
                load(app);
            }
        }
    });
}

fn add(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let s = state(app);
    if s.busy {
        return;
    }
    let now = now_ms();
    let rule = AssetInterceptRuleRecord {
        id: format!("host-rule-{now}"),
        name: s.name.trim().to_string(),
        enabled: true,
        match_kind: KINDS[s.kind].0.to_string(),
        pattern: s.pattern.trim().to_string(),
        action: "block".to_string(),
        created_at_ms: now,
    };
    let work = host.save_asset_rule(rule);
    change(app, work, Some("settings.host_rules.saved"), |s| {
        s.name.clear();
        s.pattern.clear();
    });
}

fn switch(app: &mut App, id: String, on: bool) {
    let Some(host) = app.host.clone() else { return };
    if !state(app).busy {
        change(app, host.switch_asset_rule(id, on), None, |_| {});
    }
}

fn delete(app: &mut App, id: String) {
    let Some(host) = app.host.clone() else { return };
    if !state(app).busy {
        let done = Some("settings.host_rules.deleted");
        change(app, host.delete_asset_rule(id), done, |_| {});
    }
}

pub(super) fn rules_row(app: &App, cx: &Cx) -> Row<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.scope.workspace_page.host_rules;

    let mut body = col().w_full().gap(space::SM);
    if s.rules.is_empty() {
        body = body.child(text::label(t, cx.text("settings.host_rules.none")));
    }
    for (i, rule) in s.rules.iter().enumerate() {
        let (on_id, del_id) = (rule.id.clone(), rule.id.clone());
        let kind = KINDS
            .iter()
            .find(|(k, _)| *k == rule.match_kind)
            .map_or(rule.match_kind.as_str(), |(_, words)| cx.text(words));
        let detail = format!("{kind} · {}", rule.pattern);
        body = body.child(
            row()
                .key(format!("settings-host-rule-{i}"))
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    ui::switch(
                        format!("settings-host-rule-on-{i}"),
                        cx.format("match_replace.enable_rule", &[("name", &rule.name)]),
                    )
                    .on(rule.enabled)
                    .size(SwitchSize::Small)
                    .hide_label()
                    .on_change(move |app: &mut App, _, on| switch(app, on_id.clone(), on))
                    .build(cx),
                )
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(space::XXS)
                        .child(text::body_strong(t, &rule.name).tooltip(&rule.name))
                        .child(text::data_muted(t, detail.clone()).tooltip(detail)),
                )
                .child(
                    ui::icon_button(
                        cx,
                        &format!("settings-host-rule-del-{i}"),
                        cx.text("match_replace.delete_rule"),
                        Builtin::Trash,
                    )
                    .on_press(move |app: &mut App, _| delete(app, del_id.clone()))
                    .build(cx),
                ),
        );
    }

    body = body
        .child(
            controls(cx)
                .child(
                    ui::field(
                        cx,
                        "settings-host-rule-name",
                        cx.text("settings.workspace_page.rule_name"),
                        s.name.clone(),
                    )
                    .placeholder(cx.text("settings.workspace_page.rule_name"))
                    .on_change(|app: &mut App, _, v| state(app).name = v)
                    .build(cx)
                    .w(150.0),
                )
                .child(
                    ui::select(
                        "settings-host-rule-kind",
                        cx.text("settings.workspace_page.match_kind"),
                    )
                    .options(KINDS.iter().map(|(_, l)| cx.text(l)))
                    .selected(Some(s.kind))
                    .open(s.kind_open)
                    .on_open(|app: &mut App, open| state(app).kind_open = open)
                    .on_choose(|app: &mut App, i| state(app).kind = i.min(KINDS.len() - 1))
                    .build(cx),
                ),
        )
        .child(
            controls(cx)
                .child(
                    ui::field(
                        cx,
                        "settings-host-rule-pattern",
                        cx.text("settings.workspace_page.pattern"),
                        s.pattern.clone(),
                    )
                    .placeholder(match KINDS[s.kind].0 {
                        "ip" => "10.0.0.5",
                        "cidr" => "10.0.0.0/8",
                        "domain_suffix" => "example.com",
                        _ => "admin.example.com",
                    })
                    .on_change(|app: &mut App, _, v| state(app).pattern = v)
                    .on_submit(|app: &mut App, _| add(app))
                    .build(cx)
                    .grow(1.0)
                    .min_w(200.0),
                )
                .child(
                    ui::button(
                        cx,
                        "settings-host-rule-add",
                        cx.text("settings.workspace_page.add_rule"),
                        Kind::Quiet,
                    )
                    .icon(Builtin::Plus)
                    .loading(s.busy)
                    .on_press(|app: &mut App, _| add(app))
                    .build(cx),
                ),
        );

    Row::stacked(
        cx,
        "settings-row-host-rules",
        cx.text("settings.host_rules.row"),
        cx.text("settings.host_rules.hint"),
        body,
    )
}
