//! The Proxy and TLS section: the recording proxy's listener and CA certificate, SOCKS5, the
//! assessment identity, and how targets are reached ([`upstream`]).

use weft::kit::Tone;
use weft::{Act, Align, Cx, El, FileChoice, OpenOptions, SaveOptions, col, row};

use super::{reach, upstream, workspace_page};
use crate::App;
use crate::shell::host::ProxyPage;
use crate::shell::{icons, system_proxy};
use settings_ui::page::{self, Group, Row, controls};
use ui::{self, Kind, Size, Tokens, space, text};

/// The file choice that names the folder for a phone's certificate files.
const MOBILE_FILES: &str = "settings-export-ca-mobile";

/// Where a device behind the proxy gets the certificate itself (DER).
const CA_ADDRESS: &str = "http://penta/cert";

const LOOPBACK: &str = "127.0.0.1";

pub(super) fn load(app: &mut App) {
    if app.scope.proxy.is_none() {
        load_proxy(app);
    }
    workspace_page::load(app);
    crate::shell::phone::read_addresses(app);
    crate::shell::phone::refresh(app);
}

pub(super) fn load_proxy(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.scope.proxy_error = None;
    app.spawn(host.proxy_page(), |app, _, result| match result {
        Ok(page) => {
            // Read again under a person who is typing, it leaves what they typed.
            let typing = app.scope.proxy.as_ref().is_some_and(|was| {
                app.scope.port_input != was.settings.port.to_string()
                    || app.scope.bind_input != shown_address(&was.settings.bind_address)
            });
            if !typing {
                app.scope.bind_input = shown_address(&page.settings.bind_address);
                app.scope.port_input = page.settings.port.to_string();
            }
            app.scope.proxy = Some(page);
        }
        Err(e) => {
            app.scope.proxy = None;
            app.scope.proxy_error = Some(e.to_string());
        }
    });
}

/// The listener takes loopback only: a saved address that is not is replaced on Save.
fn shown_address(saved: &str) -> String {
    match saved.parse::<std::net::IpAddr>() {
        Ok(ip) if ip.is_loopback() => saved.to_string(),
        _ => LOOPBACK.to_string(),
    }
}

/// The saved network settings, or what is allowed of them, changed other than through this
/// page: the running proxy takes them, and the page shows them if it was read.
pub(crate) fn network_changed(app: &mut App) {
    let Some(host) = app.host.as_ref() else {
        return;
    };
    let traffic = host.traffic();
    app.spawn(async move { traffic.reapply().await }, |app, _, res| {
        if let Err(e) = res {
            app.toast(Tone::Danger, e);
        }
    });
    if app.scope.proxy.is_some() || app.scope.proxy_error.is_some() {
        load_proxy(app);
    }
}

/// Put proxy settings that cannot be read back to the defaults.
fn reset_proxy(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.reset_listener(), |app, _, result| match result {
        Ok(()) => {
            app.toast(
                Tone::Success,
                app.text("settings.network.proxy_settings_were_reset"),
            );
            network_changed(app);
        }
        Err(e) => app.toast(Tone::Danger, e),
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
                // The phone steps name the listener's port.
                load_proxy(app);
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
    if upstream::on_file_choice(app, choice) {
        return;
    }
    let Some(path) = choice.paths.first().cloned() else {
        return;
    };
    let Some(host) = app.host.clone() else { return };
    if choice.tag == MOBILE_FILES {
        app.spawn(host.export_mobile_ca(path), |app, _, result| match result {
            Ok(files) => app.toast(
                Tone::Success,
                app.format(
                    "settings.network.exported_phone_files_to",
                    &[(
                        "dir",
                        &files.der_path.parent().unwrap_or(&files.der_path).display(),
                    )],
                ),
            ),
            Err(e) => app.toast(
                Tone::Danger,
                app.format("settings.network.phone_files_not_exported", &[("e", &e)]),
            ),
        });
        return;
    }
    let der = choice.tag == "settings-export-ca-der";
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
    let t = cx.theme();
    let running = app.proxy_addr.is_some();
    let mut fields = controls(cx).children([
        text::data(t, s.bind_input.clone()).key("settings-bind"),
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
            cx.text(if running {
                "settings.network.running"
            } else {
                "settings.network.stopped"
            }),
            if running {
                Tone::Success
            } else {
                Tone::Neutral
            },
        )
        .key("settings-proxy-state"),
    ]);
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
        cx.format("settings.network.listener_row_help", &[("hint", &hint)]),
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
                    // Wrapped, so the whole of it can be compared by eye.
                    text::data(t, two_lines(&page.fingerprint))
                        .key("settings-ca-fingerprint")
                        .max_lines(2)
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

/// A colon-separated fingerprint on two lines of equal length.
fn two_lines(print: &str) -> String {
    let pairs: Vec<&str> = print.split(':').collect();
    let (first, rest) = pairs.split_at(pairs.len().div_ceil(2));
    match rest {
        [] => first.join(":"),
        _ => format!("{}:\n{}", first.join(":"), rest.join(":")),
    }
}

/// Numbered instructions, one under another.
fn steps(cx: &Cx, key: &str, lines: impl IntoIterator<Item = String>) -> El<App> {
    let t = cx.theme();
    col()
        .key(key)
        .w_full()
        .gap(space::XS)
        .children(lines.into_iter().enumerate().map(|(i, line)| {
            // The setup guide is written for a document: a window has no code marks.
            let line = line.replace('`', "").replace("->", "→");
            text::label(t, format!("{}. {line}", i + 1))
                .selectable()
                .max_lines(8)
                .w_full()
                .min_w(0.0)
        }))
}

/// How to make a browser or a phone trust the CA.
fn trust_rows(cx: &Cx, page: &ProxyPage) -> Vec<Row<App>> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let say = |key: &str| cx.text(key).to_string();
    let download = row()
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            text::data(t, CA_ADDRESS)
                .key("settings-ca-url")
                .selectable()
                .min_w(0.0),
        )
        .child(
            ui::icon_button(
                cx,
                "settings-ca-url-copy",
                cx.text("settings.network.copy_address"),
                icons::copy(),
            )
            .on_press(|s: &mut App, a| {
                a.copy(CA_ADDRESS.to_string());
                s.toast(Tone::Success, s.text("settings.network.copied_address"));
            })
            .build(cx),
        );
    let mut rows = Vec::new();
    if system_proxy::offered() {
        rows.push(Row::stacked(
            cx,
            "settings-ca-mac",
            cx.text("settings.network.this_mac"),
            cx.text("settings.network.mac_keychain"),
            steps(
                cx,
                "settings-ca-mac-steps",
                [
                    say("settings.network.mac_open_file"),
                    say("settings.network.mac_find_certificate"),
                    say("settings.network.mac_always_trust"),
                ],
            ),
        ));
    }
    rows.extend([
        Row::stacked(
            cx,
            "settings-ca-download",
            cx.text("settings.network.download_on_the_device"),
            cx.text("settings.network.with_the_proxy_set_on"),
            download,
        ),
        Row::stacked(
            cx,
            "settings-ca-firefox",
            "Firefox",
            cx.text("settings.network.firefox_keeps_its_own_store"),
            steps(
                cx,
                "settings-ca-firefox-steps",
                [
                    say("settings.network.firefox_export"),
                    say("settings.network.firefox_open_certificates"),
                    say("settings.network.firefox_trust"),
                ],
            ),
        ),
    ]);
    match &page.mobile {
        Ok(wizard) => {
            rows.push(Row::stacked(
                cx,
                "settings-ca-ios",
                cx.text("settings.network.iphone_and_ipad"),
                "",
                steps(cx, "settings-ca-ios-steps", wizard.ios.steps.clone()),
            ));
            rows.push(Row::stacked(
                cx,
                "settings-ca-android",
                "Android",
                "",
                steps(
                    cx,
                    "settings-ca-android-steps",
                    wizard.android.steps.clone(),
                ),
            ));
            rows.push(Row::stacked(
                cx,
                "settings-ca-phone-files",
                cx.text("settings.network.phone_files"),
                cx.text("settings.network.phone_files_hold"),
                controls(cx).child(
                    ui::button(
                        cx,
                        "settings-ca-export-phone",
                        cx.text("settings.network.export_phone_files"),
                        Kind::Ghost,
                    )
                    .icon(icons::download())
                    .on_press(|s: &mut App, act| {
                        let options = OpenOptions {
                            title: Some(s.text("settings.network.export_phone_files_to")),
                            directories: true,
                            ..OpenOptions::default()
                        };
                        act.open_panel(MOBILE_FILES, options);
                    })
                    .build(cx),
                ),
            ));
        }
        Err(e) => rows.push(Row::stacked(
            cx,
            "settings-ca-phone-error",
            cx.text("settings.network.iphone_and_android"),
            "",
            text::label(
                t,
                cx.format("settings.network.phone_steps_unavailable", &[("e", &e)]),
            )
            .color(t.colors.danger)
            .max_lines(3)
            .min_w(0.0),
        )),
    }
    rows
}

pub(super) fn groups(app: &App, cx: &Cx, size: Size) -> Vec<Group<App>> {
    let t = cx.theme();
    let s = &app.scope;
    let listener = match (&s.proxy, &s.proxy_error) {
        (Some(page), _) => {
            let mut rows = vec![listener_row(app, cx, page)];
            if system_proxy::offered() {
                rows.push(page::switch(
                    cx,
                    "mac-proxy",
                    cx.text("shell.mac_proxy.use"),
                    cx.text(if app.mac_proxy.is_on() {
                        "settings.network.mac_proxy_help_on"
                    } else {
                        "settings.network.mac_proxy_help"
                    }),
                    app.mac_proxy.is_on(),
                    |s: &mut App, _, _| s.toggle_mac_proxy(),
                ));
            }
            rows.push(ca_row(cx, page));
            rows
        }
        (None, Some(err)) => vec![Row::stacked(
            cx,
            "settings-row-listener",
            cx.text("settings.network.listener"),
            cx.text(LISTENER_HELP),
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
                    .max_lines(6)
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
                )
                .child(
                    ui::button(
                        cx,
                        "settings-proxy-reset",
                        cx.text("settings.network.reset_proxy_settings"),
                        Kind::Quiet,
                    )
                    .on_press(|s: &mut App, _| reset_proxy(s))
                    .build(cx),
                ),
        )],
        (None, None) => vec![Row::stacked(
            cx,
            "settings-row-listener",
            cx.text("settings.network.listener"),
            cx.text(LISTENER_HELP),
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
        Group::new(
            cx.text("settings.host_rules.title"),
            vec![super::host_rules::rules_row(app, cx)],
        ),
    ];
    if let Some(page) = &s.proxy {
        groups.insert(
            1,
            Group::new(
                cx.text("settings.network.trust_the_ca_certificate"),
                trust_rows(cx, page),
            ),
        );
        groups.insert(2, super::phone::group(app, cx, page));
    }
    // After the listener and its certificate, before SOCKS5.
    let at = groups.len() - 2;
    groups.splice(at..at, upstream::groups(app, cx, size));
    groups
}

/// What the listener row says it is for.
const LISTENER_HELP: &str = "settings.network.listener_help";

/// One Save for the listener (applies at the next proxy start) and the Assessment identity.
pub(super) fn actions(app: &App, cx: &Cx) -> Option<El<App>> {
    let s = &app.scope;
    let listener = s.listener_dirty();
    let identity = s.workspace_page.identity_dirty();
    let dirty = listener || identity || upstream::port_dirty(app) || reach::limits_dirty(app);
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
                upstream::save_port(s);
                reach::save_limits(s);
                workspace_page::save_identity(s);
            })
            .build(cx),
        ],
    ))
}
