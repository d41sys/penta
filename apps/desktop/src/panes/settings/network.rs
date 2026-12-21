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
            "Listener not saved: the port must be a number from 1 to 65535.",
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
                    format!("Listener saved. Restart the proxy to listen on {addr}.")
                } else {
                    format!("Listener saved: the proxy will listen on {addr}.")
                };
                app.toast(Tone::Success, msg);
            }
            Err(e) => app.toast(Tone::Danger, format!("Listener not saved: {e}")),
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
            format!("Exported the CA certificate to {}.", path.display()),
        ),
        Err(e) => app.toast(Tone::Danger, format!("CA certificate not exported: {e}")),
    });
}

fn listener_row(app: &App, cx: &Cx, page: &ProxyPage) -> Row<App> {
    let s = &app.scope;
    let mut binds = vec![
        (
            LOOPBACK.to_string(),
            "Loopback only (127.0.0.1)".to_string(),
        ),
        (
            ALL_INTERFACES.to_string(),
            "All interfaces (0.0.0.0)".to_string(),
        ),
    ];
    let bind = s.bind_input.trim().to_string();
    if bind != LOOPBACK && bind != ALL_INTERFACES {
        binds.push((bind.clone(), bind.clone()));
    }
    let values: Vec<String> = binds.iter().map(|(v, _)| v.clone()).collect();
    let select = ui::select("settings-bind", "Proxy bind address")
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
    let mut fields = ui::controls(
        cx,
        [
            select.build(cx),
            ui::field(cx, "settings-port", "Proxy port", s.port_input.clone())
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
        ],
    );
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
        fields = fields.child(ui::tag(cx, "restart to apply", Tone::Warning));
    }
    let controls = controls(cx).child(fields);
    let hint = match &app.proxy_addr {
        Some(addr) => format!("Running on {addr}."),
        None => "Not running. Used the next time the proxy or testing browser starts.".to_string(),
    };
    Row::stacked(
        cx,
        "settings-row-listener",
        "Listener",
        format!(
            "{hint} Keep it on loopback unless another device must send traffic through Penta."
        ),
        controls,
    )
}

fn ca_row(cx: &Cx, page: &ProxyPage) -> Row<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let fingerprint = page.fingerprint.clone();
    let file = page.settings.ca_file.clone();
    let save_options = |der: bool| SaveOptions {
        title: Some("Export CA certificate".to_string()),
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
                .child(ui::tag(cx, "SHA-256", Tone::Neutral))
                .child(
                    text::data(t, page.fingerprint.as_str())
                        .key("settings-ca-fingerprint")
                        .tooltip(page.fingerprint.as_str())
                        .selectable()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    ui::icon_button(cx, "settings-ca-copy", "Copy fingerprint", icons::copy())
                        .on_press(move |s: &mut App, a| {
                            a.copy(fingerprint.clone());
                            s.toast(Tone::Success, "Copied the CA fingerprint.");
                        })
                        .build(cx),
                ),
        )
        .child(ui::controls(
            cx,
            [
                ui::button(cx, "settings-ca-show", "Show certificate file", Kind::Quiet)
                    .icon(icons::folder_2())
                    .on_press(move |_: &mut App, a| a.reveal_in_file_manager(file.clone()))
                    .build(cx),
                ui::button(cx, "settings-export-pem", "Export PEM…", Kind::Ghost)
                    .icon(icons::download())
                    .on_press(move |_: &mut App, act| {
                        act.save_panel("settings-export-ca-pem", pem.clone())
                    })
                    .build(cx),
                ui::button(cx, "settings-export-der", "Export DER…", Kind::Ghost)
                    .icon(icons::download())
                    .on_press(move |_: &mut App, act| {
                        act.save_panel("settings-export-ca-der", der.clone())
                    })
                    .build(cx),
            ],
        ));
    Row::stacked(
        cx,
        "settings-row-ca",
        "CA certificate",
        "Browsers and devices must trust this certificate before Penta can intercept HTTPS. The testing browser trusts it already. Through the proxy, open http://penta/ to download it on any device.",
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
            "Listener",
            LISTENER_HELP,
            row()
                .w_full()
                .gap(Tokens::of(t).gap)
                .align(Align::Center)
                .child(
                    text::label(t, format!("The proxy settings could not be read: {err}"))
                        .key("settings-proxy-error")
                        .color(t.colors.danger)
                        .max_lines(3)
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    ui::button(cx, "settings-proxy-retry", "Try again", Kind::Quiet)
                        .on_press(|s: &mut App, _| load_proxy(s))
                        .build(cx),
                ),
        )],
        (None, None) => vec![Row::stacked(
            cx,
            "settings-row-listener",
            "Listener",
            LISTENER_HELP,
            text::label(t, "Reading the proxy settings…").key("settings-proxy-loading"),
        )],
    };
    let mut groups = vec![
        Group::new("Recording proxy", listener),
        Group::new("SOCKS5 proxy", vec![workspace_page::socks5_row(app, cx)]),
        Group::new(
            "Assessment identity",
            vec![workspace_page::identity_row(app, cx)],
        ),
    ];
    if let Some(page) = s.proxy.as_ref().filter(|p| blocks_start(&p.advanced)) {
        groups.push(Group::new(
            "Saved by the Penta app",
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
            "None".to_string()
        } else {
            items.join("\n")
        }
    };
    let why = "This app cannot apply it, so it will not start the proxy while it is set. Change it in the Penta app.";
    vec![
        Row::stacked(
            cx,
            "settings-adv-passthrough",
            "TLS pass-through",
            format!("Hosts tunneled without interception or recording. {why}"),
            value(
                "settings-adv-passthrough-value",
                list_of(&a.tls_passthrough),
            ),
        ),
        Row::stacked(
            cx,
            "settings-adv-invisible",
            "Invisible TLS target port",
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
            "Upstream proxy rules",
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
            if dirty { "Unsaved changes" } else { "Saved" }.to_string(),
        ),
        vec![
            ui::button(cx, "settings-proxy-save", "Save", Kind::Primary)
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
