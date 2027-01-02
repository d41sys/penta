//! Alerts for new findings (Settings, General): the channels told of them, and how the last
//! messages went.

use std::fmt;

use domain::{AlertChannelConfig, AlertChannelKind, AlertDeliveryRecord, AlertOutcome};
use proxy::alerts::{ALERT_SEVERITIES, NewAlertChannel};
use weft::kit::{SwitchSize, Tone};
use weft::{Align, Builtin, Cx, El, col, row};
use zeroize::Zeroizing;

use crate::App;
use crate::host::{AlertChange, AlertsView};
use crate::panes::findings::words::severity_key;
use settings_ui::page::{Group, Row, controls};
use ui::{self, Kind, Tokens, form, space, text};

/// High and worse: what most people want to be told of.
const FIRST_SEVERITY: usize = 1;

pub(super) struct State {
    view: Option<AlertsView>,
    name: String,
    address: Zeroizing<String>,
    kind: usize,
    severity: usize,
    /// The select that is open.
    open: Option<String>,
    busy: bool,
    /// The channel a test message is on its way to.
    testing: Option<String>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            view: None,
            name: String::new(),
            address: Zeroizing::default(),
            kind: 0,
            severity: FIRST_SEVERITY,
            open: None,
            busy: false,
            testing: None,
        }
    }
}

/// Without the address that is being typed.
impl fmt::Debug for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("State").field("name", &self.name).finish()
    }
}

fn state(app: &mut App) -> &mut State {
    &mut app.scope.alerts
}

pub(super) fn load(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.alerts(), |app, _, res| match res {
        Ok(view) => state(app).view = Some(view),
        Err(e) => app.toast(Tone::Danger, e),
    });
}

/// Make one change at a time; `done` says what a successful one did.
fn change(app: &mut App, change: AlertChange, done: Option<String>, then: fn(&mut State)) {
    let Some(host) = app.host.clone() else { return };
    if std::mem::replace(&mut state(app).busy, true) {
        return;
    }
    app.spawn(host.change_alerts(change), move |app, _, res| {
        let s = state(app);
        s.busy = false;
        match res {
            Ok(view) => {
                s.view = Some(view);
                then(s);
                if let Some(words) = done {
                    app.toast(Tone::Success, words);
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
    let s = state(app);
    let name = s.name.trim().to_string();
    let new = NewAlertChannel {
        name: name.clone(),
        kind: AlertChannelKind::ALL[s.kind],
        address: s.address.clone(),
        min_severity: ALERT_SEVERITIES[s.severity].to_string(),
        only: Vec::new(),
        except: Vec::new(),
    };
    let done = app.format("settings.alerts.added", &[("name", &name)]);
    change(app, AlertChange::Add(new), Some(done), |s| {
        s.name.clear();
        s.address = Zeroizing::default();
    });
}

fn test(app: &mut App, id: String) {
    let Some(host) = app.host.clone() else { return };
    let s = state(app);
    if s.testing.is_some() {
        return;
    }
    s.testing = Some(id.clone());
    app.spawn(host.test_alert(id), |app, _, res| {
        state(app).testing = None;
        match res {
            Ok((sent, view)) => {
                state(app).view = Some(view);
                let name = ui::text::sanitize_display(&sent.channel_name);
                if sent.status == AlertOutcome::Sent {
                    let words = app.format("settings.alerts.test_sent", &[("name", &name)]);
                    app.toast(Tone::Success, words);
                } else {
                    app.toast(Tone::Danger, sent.error_text);
                }
            }
            Err(e) => app.toast(Tone::Danger, e),
        }
    });
}

/// The severities a channel can start at, in words.
fn severities(cx: &Cx) -> [String; 5] {
    ALERT_SEVERITIES.map(|severity| {
        let word = cx.text(severity_key(severity));
        if severity == ALERT_SEVERITIES[0] {
            word.to_string()
        } else {
            cx.format("settings.alerts.and_worse", &[("severity", &word)])
        }
    })
}

fn severity_select(
    cx: &Cx,
    s: &State,
    key: String,
    selected: Option<usize>,
    choose: impl Fn(&mut App, usize) + 'static,
) -> El<App> {
    let open = s.open.as_deref() == Some(key.as_str());
    let menu = key.clone();
    ui::select(&key, cx.text("settings.alerts.severity"))
        .options(severities(cx))
        .selected(selected)
        .open(open)
        .on_open(move |app: &mut App, open| state(app).open = open.then(|| menu.clone()))
        .on_choose(choose)
        .build(cx)
}

fn channel_row(cx: &Cx, s: &State, i: usize, channel: &AlertChannelConfig) -> El<App> {
    let t = cx.theme();
    let name = ui::text::sanitize_display(&channel.name);
    let mut detail = format!("{} · {}", channel.kind.name(), channel.masked_target());
    // Chosen on the command line.
    for (key, words) in [
        ("settings.alerts.only", &channel.vulnclass_include),
        ("settings.alerts.except", &channel.vulnclass_exclude),
    ] {
        if !words.is_empty() {
            let words = ui::text::sanitize_display(words.join(", "));
            detail = format!("{detail} · {}", cx.format(key, &[("words", &words)]));
        }
    }
    let [on_id, severity_id, test_id, del_id] = std::array::from_fn(|_| channel.id.clone());
    let chosen = ALERT_SEVERITIES
        .iter()
        .position(|severity| *severity == channel.min_severity);
    let words = row()
        .gap(Tokens::of(t).gap)
        .align(Align::Center)
        .grow(1.0)
        .min_w(200.0)
        .child(
            ui::switch(
                format!("settings-alert-on-{i}"),
                cx.format("settings.alerts.turn_on", &[("name", &name)]),
            )
            .on(channel.enabled)
            .size(SwitchSize::Small)
            .hide_label()
            .on_change(move |app: &mut App, _, on| {
                change(app, AlertChange::Switch(on_id.clone(), on), None, |_| {});
            })
            .build(cx),
        )
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(space::XXS)
                .child(text::body_strong(t, &name).tooltip(&name))
                .child(text::data_muted(t, detail.clone()).tooltip(detail)),
        );
    controls(cx)
        .key(format!("settings-alert-{i}"))
        .child(words)
        .child(severity_select(
            cx,
            s,
            format!("settings-alert-severity-{i}"),
            chosen,
            move |app, at| {
                if let Some(severity) = ALERT_SEVERITIES.get(at) {
                    let severity = AlertChange::Severity(severity_id.clone(), severity);
                    change(app, severity, None, |_| {});
                }
            },
        ))
        .child(
            ui::button(
                cx,
                &format!("settings-alert-test-{i}"),
                cx.text("settings.alerts.test"),
                Kind::Quiet,
            )
            .loading(s.testing.as_ref() == Some(&channel.id))
            .on_press(move |app: &mut App, _| test(app, test_id.clone()))
            .build(cx),
        )
        .child(
            ui::icon_button(
                cx,
                &format!("settings-alert-del-{i}"),
                &cx.format("settings.alerts.remove", &[("name", &name)]),
                Builtin::Trash,
            )
            .on_press(move |app: &mut App, _| {
                let done = app.text("settings.alerts.removed");
                change(app, AlertChange::Remove(del_id.clone()), Some(done), |_| {});
            })
            .build(cx),
        )
}

fn add_form(cx: &Cx, s: &State) -> [El<App>; 2] {
    let kind = AlertChannelKind::ALL[s.kind];
    [
        controls(cx)
            .child(
                ui::field(
                    cx,
                    "settings-alert-name",
                    cx.text("settings.alerts.name"),
                    s.name.clone(),
                )
                .placeholder(cx.text("settings.alerts.name"))
                .on_change(|app: &mut App, _, v| state(app).name = v)
                .build(cx)
                .w(150.0),
            )
            .child(
                ui::select("settings-alert-kind", cx.text("settings.alerts.service"))
                    .options(AlertChannelKind::ALL.map(AlertChannelKind::name))
                    .selected(Some(s.kind))
                    .open(s.open.as_deref() == Some("settings-alert-kind"))
                    .on_open(|app: &mut App, open| {
                        state(app).open = open.then(|| "settings-alert-kind".to_string());
                    })
                    .on_choose(|app: &mut App, i| {
                        state(app).kind = i.min(AlertChannelKind::ALL.len() - 1);
                    })
                    .build(cx),
            )
            .child(severity_select(
                cx,
                s,
                "settings-alert-severity".to_string(),
                Some(s.severity),
                |app, i| state(app).severity = i.min(ALERT_SEVERITIES.len() - 1),
            )),
        controls(cx)
            .child(
                ui::field(
                    cx,
                    "settings-alert-address",
                    cx.text("settings.alerts.address"),
                    s.address.to_string(),
                )
                .placeholder(kind.address_example())
                .password(true)
                .on_change(|app: &mut App, _, v| state(app).address = Zeroizing::new(v))
                .on_submit(|app: &mut App, _| add(app))
                .build(cx)
                .grow(1.0)
                .min_w(200.0),
            )
            .child(
                ui::button(
                    cx,
                    "settings-alert-add",
                    cx.text("settings.alerts.add"),
                    Kind::Quiet,
                )
                .icon(Builtin::Plus)
                .loading(s.busy)
                .disabled(s.name.trim().is_empty() || s.address.trim().is_empty())
                .on_press(|app: &mut App, _| add(app))
                .build(cx),
            ),
    ]
}

fn delivery_row(cx: &Cx, i: usize, sent: &AlertDeliveryRecord) -> El<App> {
    let t = cx.theme();
    let (key, tone) = match &sent.status {
        AlertOutcome::Sent => ("settings.alerts.sent", Tone::Success),
        AlertOutcome::Held => ("settings.alerts.held", Tone::Neutral),
        AlertOutcome::Stopped => ("settings.alerts.stopped", Tone::Neutral),
        AlertOutcome::Sending => ("settings.alerts.sending", Tone::Neutral),
        AlertOutcome::Unsure => ("settings.alerts.unsure", Tone::Warning),
        _ => ("settings.word.failed", Tone::Danger),
    };
    let line = format!(
        "{} · {}",
        ui::utc_stamp(sent.timestamp_ms),
        ui::text::sanitize_display(&sent.channel_name)
    );
    let mut words = col()
        .grow(1.0)
        .min_w(0.0)
        .gap(space::XXS)
        .child(text::label(t, line.clone()).tooltip(line));
    if !sent.error_text.is_empty() {
        let why = ui::text::sanitize_display(&sent.error_text);
        words = words.child(text::caption(t, why).max_lines(3));
    }
    row()
        .key(format!("settings-alert-sent-{i}"))
        .w_full()
        .gap(Tokens::of(t).gap)
        .child(words)
        .child(ui::tag(cx, cx.text(key), tone))
}

pub(super) fn group(app: &App, cx: &Cx) -> Group<App> {
    let t = cx.theme();
    let s = &app.scope.alerts;
    let mut body = col().w_full().gap(space::SM);
    let view = s.view.as_ref();
    if view.is_some_and(|view| view.held) {
        body = body.child(form::warning(
            t,
            "settings-alerts-held",
            cx.text("settings.alerts.held_words"),
        ));
    }
    let damaged = view.is_some_and(|view| view.damaged);
    if view.is_some_and(|view| view.left_behind) {
        body = body
            .child(form::warning(
                t,
                "settings-alerts-left",
                cx.text("settings.alerts.left_behind"),
            ))
            .child(
                row().child(
                    ui::button(
                        cx,
                        "settings-alerts-forget",
                        cx.text("settings.alerts.forget"),
                        Kind::Quiet,
                    )
                    .on_press(|app: &mut App, _| change(app, AlertChange::Forget, None, |_| {}))
                    .build(cx),
                ),
            );
    }
    if damaged {
        body = body
            .child(form::warning(
                t,
                "settings-alerts-damaged",
                cx.text("settings.alerts.damaged"),
            ))
            .child(
                row().child(
                    ui::button(
                        cx,
                        "settings-alerts-reset",
                        cx.text("settings.alerts.reset"),
                        Kind::Quiet,
                    )
                    .on_press(|app: &mut App, _| {
                        let done = app.text("settings.alerts.reset_done");
                        change(app, AlertChange::Reset, Some(done), |_| {});
                    })
                    .build(cx),
                ),
            );
    }
    let channels = view.map_or(&[][..], |view| &view.channels);
    if channels.is_empty() && !damaged {
        body = body.child(text::label(t, cx.text("settings.alerts.none")));
    }
    for (i, channel) in channels.iter().enumerate() {
        body = body.child(channel_row(cx, s, i, channel));
    }
    // Nothing can be added to a file that does not read.
    if !damaged {
        body = body.children(add_form(cx, s));
    }
    let mut rows = vec![
        Row::stacked(
            cx,
            "settings-row-alerts",
            cx.text("settings.alerts.channels"),
            cx.text("settings.alerts.channels_help"),
            body,
        )
        .also("slack discord telegram dingtalk feishu lark wecom webhook notify"),
    ];
    let deliveries = view.map_or(&[][..], |view| &view.deliveries);
    if !deliveries.is_empty() {
        let list = deliveries
            .iter()
            .enumerate()
            .map(|(i, sent)| delivery_row(cx, i, sent));
        rows.push(Row::stacked(
            cx,
            "settings-row-alerts-sent",
            cx.text("settings.alerts.last"),
            cx.text("settings.alerts.last_help"),
            col().w_full().gap(space::SM).children(list),
        ));
    }
    let passive_only = view.is_some_and(|view| view.passive_only);
    let notes = [cx.text("settings.alerts.carries")]
        .into_iter()
        .chain(passive_only.then(|| cx.text("settings.alerts.passive_only")));
    Group::new(cx.text("settings.alerts.title"), rows).notes(notes)
}
