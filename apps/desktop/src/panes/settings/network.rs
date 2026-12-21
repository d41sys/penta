//! The Proxy and TLS section: the recording proxy's listener and CA certificate, SOCKS5, the
//! assessment identity, and the listener fields only the Penta app can change.

use weft::kit::Tone;
use weft::{Act, Align, Cx, El, FileChoice, SaveOptions, col, row};

use super::workspace_page;
use crate::App;
use crate::shell::host::ProxyPage;
use crate::shell::icons;
use settings_ui::page::{self, Group, Row, controls};
use ui::{self, Kind, Size, Tokens, space, text};

const LOOPBACK: &str = "127.0.0.1";
const ALL_INTERFACES: &str = "0.0.0.0";

pub(super) fn load(app: &mut App) {
    if app.scope.proxy.is_none() {
        load_proxy(app);
    }
    workspace_page::load(app);
}

pub(super) fn load_proxy(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.scope.proxy_error = None;
    app.spawn(host.proxy_page(), |app, _, result| match result {
        Ok(page) => {
            app.scope.bind_input = page.settings.bind_address.clone();
            app.scope.port_input = page.settings.port.to_string();
            app.scope.proxy = Some(page);
        }
        Err(e) => app.scope.proxy_error = Some(e.to_string()),
    });
}

fn save_listener(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let Ok(port) = app.scope.port_input.trim().parse::<u16>() else {
        app.toast(
            Tone::Danger,
            app.text("settings.network.listener_not_saved_port_must"),
        );
        return;
    };
    let bind = app.scope.bind_input.clone();
    app.spawn(
        host.save_listener(bind, port),
        |app, _, result| match result {
            Ok(addr) => {
                if let Some(p) = &mut app.scope.proxy {
                    p.settings.bind_address = addr.ip().to_string();
                    p.settings.port = addr.port();
                }
                app.scope.bind_input = addr.ip().to_string();
                app.scope.port_input = addr.port().to_string();
                let msg = if app.proxy_addr.is_some() {
                    app.format(
                        "settings.network.listener_saved_restart_proxy_to",
                        &[("addr", &addr)],
                    )
                } else {
                    app.format(
                        "settings.network.listener_saved_proxy_will_listen",
                        &[("addr", &addr)],
                    )
                };
                app.toast(Tone::Success, msg);
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("settings.network.listener_not_saved", &[("e", &e)]),
            ),
        },
    );
}

/// Advanced › Export CA: the save panel's answer.
pub fn on_file_choice(app: &mut App, _act: &mut Act, choice: &FileChoice) {
    let Some(path) = choice.paths.first().cloned() else {
        return;
    };
    let der = choice.tag == "settings-export-ca-der";
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.export_ca(path, der), |app, _, result| match result {
        Ok(path) => app.toast(
            Tone::Success,
            app.format(
                "settings.network.exported_ca_certificate_to",
                &[("display", &(path.display()))],
            ),
        ),
        Err(e) => app.toast(
            Tone::Danger,
            app.format("settings.network.ca_certificate_not_exported", &[("e", &e)]),
        ),
    });
}

fn listener_row(app: &App, cx: &Cx, page: &ProxyPage) -> Row<App> {
    let s = &app.scope;
    let mut binds = vec![
        (
            LOOPBACK.to_string(),
            cx.text("settings.network.loopback_only_127_0_0")
                .to_string(),
        ),
        (
            ALL_INTERFACES.to_string(),
            cx.text("settings.network.all_interfaces_0_0_0").to_string(),
        ),
    ];
    let bind = s.bind_input.trim().to_string();
    if bind != LOOPBACK && bind != ALL_INTERFACES {
        binds.push((bind.clone(), bind.clone()));
    }
    let values: Vec<String> = binds.iter().map(|(v, _)| v.clone()).collect();
    let select = ui::select(
        "settings-bind",
        cx.text("settings.network.proxy_bind_address"),
    )
    .options(binds.into_iter().map(|(_, label)| label))
    .selected(values.iter().position(|v| *v == bind))
    .open(s.bind_open)
    .on_open(|s: &mut App, open| s.scope.bind_open = open)
    .on_choose(move |s: &mut App, i| {
        if let Some(v) = values.get(i) {
            s.scope.bind_input = v.clone();
        }
    });
    let running = app.proxy_addr.is_some();
    let mut fields = controls(cx).children([
        select.build(cx),
        ui::field(
            cx,
            "settings-port",
            cx.text("settings.network.proxy_port"),
            s.port_input.clone(),
        )
        .placeholder("8788")
        .on_change(|s: &mut App, _, v| s.scope.port_input = v.trim().to_string())
        .on_submit(|s: &mut App, _| save_listener(s))
        .build(cx)
        .w(space::XXL * 2.0 + space::LG),
        ui::tag(
            cx,
            if running { "running" } else { "stopped" },
            if running {
                Tone::Success
            } else {
                Tone::Neutral
            },
        )
        .key("settings-proxy-state"),
    ]);
    if bind != LOOPBACK && bind != "::1" {
        fields = fields.child(ui::tag(cx, "network", Tone::Warning));
    }
    let restart = running
        && app.proxy_addr.as_deref()
            != Some(&format!(
                "{}:{}",
                page.settings.bind_address, page.settings.port
            ));
    if restart {
        fields = fields.child(ui::tag(
            cx,
            cx.text("settings.network.restart_to_apply"),
            Tone::Warning,
        ));
    }
    let hint = match &app.proxy_addr {
        Some(addr) => cx.format("settings.network.running_on", &[("addr", &addr)]),
        None => cx
            .text("settings.network.not_running_used_next_time")
            .to_string(),
    };
    Row::stacked(
        cx,
        "settings-row-listener",
        cx.text("settings.network.listener"),
        format!(
            "{hint} Keep it on loopback unless another device must send traffic through Penta."
        ),
        fields,
    )
}

fn ca_row(cx: &Cx, page: &ProxyPage) -> Row<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let fingerprint = page.fingerprint.clone();
    let file = page.settings.ca_file.clone();
    let save_options = |der: bool| SaveOptions {
        title: Some(
            cx.text("settings.network.export_ca_certificate")
                .to_string(),
        ),
        name: Some(if der {
            "penta-proxy-ca.der".to_string()
        } else {
            "penta-proxy-ca.pem".to_string()
        }),
        extensions: vec![if der { "der" } else { "pem" }.to_string()],
        ..SaveOptions::default()
    };
    let pem = save_options(false);
    let der = save_options(true);
    let body = col()
        .w_full()
        .gap(tk.gap)
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(ui::tag(
                    cx,
                    cx.text("settings.network.sha_256"),
                    Tone::Neutral,
                ))
                .child(
                    text::data(t, page.fingerprint.as_str())
                        .key("settings-ca-fingerprint")
                        .tooltip(page.fingerprint.as_str())
                        .selectable()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    ui::icon_button(
                        cx,
                        "settings-ca-copy",
                        cx.text("settings.network.copy_fingerprint"),
                        icons::copy(),
                    )
                    .on_press(move |s: &mut App, a| {
                        a.copy(fingerprint.clone());
                        s.toast(
                            Tone::Success,
                            s.text("settings.network.copied_ca_fingerprint"),
                        );
                    })
                    .build(cx),
                ),
        )
        .child(
            controls(cx).children([
                ui::button(
                    cx,
                    "settings-ca-show",
                    cx.text("settings.network.show_certificate_file"),
                    Kind::Quiet,
                )
                .icon(icons::folder_2())
                .on_press(move |_: &mut App, a| a.reveal_in_file_manager(file.clone()))
                .build(cx),
                ui::button(
                    cx,
                    "settings-export-pem",
                    cx.text("settings.network.export_pem"),
                    Kind::Ghost,
                )
                .icon(icons::download())
                .on_press(move |_: &mut App, act| {
                    act.save_panel("settings-export-ca-pem", pem.clone())
                })
                .build(cx),
                ui::button(
                    cx,
                    "settings-export-der",
                    cx.text("settings.network.export_der"),
                    Kind::Ghost,
                )
                .icon(icons::download())
                .on_press(move |_: &mut App, act| {
                    act.save_panel("settings-export-ca-der", der.clone())
                })
                .build(cx),
            ]),
        );
    Row::stacked(
        cx,
        "settings-row-ca",
        cx.text("settings.network.ca_certificate"),
        cx.text("settings.network.browsers_and_devices_must_trust"),
        body,
    )
}

pub(super) fn groups(app: &App, cx: &Cx, _size: Size) -> Vec<Group<App>> {
    let t = cx.theme();
    let s = &app.scope;
    let listener = match (&s.proxy, &s.proxy_error) {
        (Some(page), _) => vec![listener_row(app, cx, page), ca_row(cx, page)],
        (None, Some(err)) => vec![Row::stacked(
            cx,
            "settings-row-listener",
            cx.text("settings.network.listener"),
            LISTENER_HELP,
            row()
                .w_full()
                .gap(Tokens::of(t).gap)
                .align(Align::Center)
                .child(
                    text::label(
                        t,
                        cx.format(
                            "settings.network.proxy_settings_could_not_be",
                            &[("err", &err)],
                        ),
                    )
                    .key("settings-proxy-error")
                    .color(t.colors.danger)
                    .max_lines(3)
                    .grow(1.0)
                    .min_w(0.0),
                )
                .child(
                    ui::button(
                        cx,
                        "settings-proxy-retry",
                        cx.text("settings.network.try_again"),
                        Kind::Quiet,
                    )
                    .on_press(|s: &mut App, _| load_proxy(s))
                    .build(cx),
                ),
        )],
        (None, None) => vec![Row::stacked(
            cx,
            "settings-row-listener",
            cx.text("settings.network.listener"),
            LISTENER_HELP,
            text::label(t, cx.text("settings.network.reading_proxy_settings"))
                .key("settings-proxy-loading"),
        )],
    };
    let mut groups = vec![
        Group::new(cx.text("settings.network.recording_proxy"), listener),
        Group::new(
            cx.text("settings.network.socks5_proxy"),
            vec![workspace_page::socks5_row(app, cx)],
        ),
        Group::new(
            cx.text("settings.network.assessment_identity"),
            vec![workspace_page::identity_row(app, cx)],
        ),
    ];
    if let Some(page) = s.proxy.as_ref().filter(|p| blocks_start(&p.advanced)) {
        groups.push(Group::new(
            cx.text("settings.network.saved_by_penta_app"),
            penta_app_rows(cx, page),
        ));
    }
    groups
}

/// What the listener row says it is for.
const LISTENER_HELP: &str = "The address the recording proxy listens on. Keep it on loopback unless another device must send traffic through Penta.";

/// Whether a saved listener field this app does not apply keeps it from starting the proxy
/// (`host::unapplied_settings`).
fn blocks_start(a: &crate::shell::host::Advanced) -> bool {
    !a.tls_passthrough.is_empty()
        || a.invisible_tls_port != 443
        || a.upstream_rules.iter().any(|r| r.starts_with("on"))
}

/// The listener fields the Penta app saved and this app cannot apply, read-only: while one is
/// set, start the proxy from the Penta app or change it there.
fn penta_app_rows(cx: &Cx, page: &ProxyPage) -> Vec<Row<App>> {
    let t = cx.theme();
    let a = &page.advanced;
    let value = |key: &str, words: String| text::data(t, words).key(key).max_lines(8).selectable();
    let list_of = |items: &[String]| {
        if items.is_empty() {
            cx.text("settings.network.none").to_string()
        } else {
            items.join("\n")
        }
    };
    let why = cx.text("settings.network.this_app_cannot_apply_it");
    vec![
        Row::stacked(
            cx,
            "settings-adv-passthrough",
            cx.text("settings.network.tls_pass_through"),
            cx.format(
                "settings.network.hosts_tunneled_without_interception",
                &[("why", &why)],
            ),
            value(
                "settings-adv-passthrough-value",
                list_of(&a.tls_passthrough),
            ),
        ),
        Row::stacked(
            cx,
            "settings-adv-invisible",
            cx.text("settings.network.invisible_tls_target_port"),
            format!(
                "Where a TLS client that connects straight to the listener goes; 443 is the default. {why}"
            ),
            value(
                "settings-adv-invisible-value",
                a.invisible_tls_port.to_string(),
            ),
        ),
        Row::stacked(
            cx,
            "settings-adv-upstream",
            cx.text("settings.network.upstream_proxy_rules"),
            format!(
                "The first enabled rule whose destination matches routes the connection. {why}"
            ),
            value("settings-adv-upstream-value", list_of(&a.upstream_rules)),
        ),
    ]
}

/// One Save for the listener (applies at the next proxy start) and the Assessment identity.
pub(super) fn actions(app: &App, cx: &Cx) -> Option<El<App>> {
    let s = &app.scope;
    let listener = s.listener_dirty();
    let identity = s.workspace_page.identity_dirty();
    let dirty = listener || identity;
    Some(page::footer(
        cx,
        page::status_text(
            cx,
            "settings-proxy-status",
            if dirty {
                cx.text("settings.network.unsaved_changes")
            } else {
                cx.text("settings.network.saved")
            }
            .to_string(),
        ),
        vec![
            ui::button(
                cx,
                "settings-proxy-save",
                cx.text("settings.network.save"),
                Kind::Primary,
            )
            .disabled(!dirty)
            .loading(s.workspace_page.identity_saving)
            .on_press(|s: &mut App, _| {
                if s.scope.listener_dirty() {
                    save_listener(s);
                }
                workspace_page::save_identity(s);
            })
            .build(cx),
        ],
    ))
}
