//! Settings › Proxy and TLS: the person's phone on the same network. Opening the port, the
//! code the phone scans, what waits to be allowed and what is paired.

use settings_ui::page::{Group, Row, controls};
use weft::kit::Tone;
use weft::{Align, Color, Cx, El, col, el, row};

use crate::App;
use crate::shell::host::ProxyPage;
use crate::shell::{icons, phone};
use ui::{self, Kind, Tokens, space, text};

/// The side of the code, and the white round it that a camera needs.
const QR_W: f32 = 176.0;
const QR_PAD: f32 = 20.0;

pub(super) fn group(app: &App, cx: &Cx, page: &ProxyPage) -> Group<App> {
    let mut rows = vec![port_row(app, cx)];
    if let Some(status) = &app.phone.status {
        rows.push(pairing_row(app, cx, page));
        rows.extend(status.waiting.iter().map(|w| waiting_row(app, cx, w)));
        rows.extend(status.devices.iter().map(|d| device_row(cx, d)));
    }
    Group::new(cx.text("phone.title"), rows).notes([
        cx.text("phone.strength"),
        cx.text("phone.reaches"),
        cx.text("phone.firewall"),
    ])
}

fn words(cx: &Cx, key: &str, words: impl Into<String>) -> El<App> {
    text::label(cx.theme(), words.into())
        .key(key)
        .max_lines(6)
        .w_full()
        .min_w(0.0)
}

/// Whether the port is open, where, and the button that opens or closes it.
fn port_row(app: &App, cx: &Cx) -> Row<App> {
    let s = &app.phone;
    let control = match &s.status {
        Some(status) => controls(cx)
            .child(
                text::data(cx.theme(), status.addr.to_string())
                    .key("settings-phone-address")
                    .selectable(),
            )
            .child(ui::tag(
                cx,
                cx.format("phone.closes_unused", &[("n", &status.idle_left)]),
                Tone::Warning,
            ))
            .child(
                ui::button(
                    cx,
                    "settings-phone-close",
                    cx.text("phone.close"),
                    Kind::Quiet,
                )
                .on_press(|app: &mut App, _| phone::close(app))
                .build(cx),
            )
            .children(
                status
                    .full
                    .then(|| words(cx, "settings-phone-full", cx.text("phone.full"))),
            ),
        None if s.addresses.is_empty() => controls(cx)
            .child(
                text::label(cx.theme(), cx.text("phone.no_network"))
                    .key("settings-phone-none")
                    .max_lines(3)
                    .min_w(0.0)
                    .shrink(1.0),
            )
            .child(
                ui::button(
                    cx,
                    "settings-phone-look",
                    cx.text("phone.look_again"),
                    Kind::Quiet,
                )
                .on_press(|app: &mut App, _| phone::read_addresses(app))
                .build(cx),
            ),
        None => {
            let choices: Vec<String> = s
                .addresses
                .iter()
                .map(|a| format!("{} ({})", a.ip, a.interface))
                .collect();
            controls(cx)
                .child(
                    ui::select("settings-phone-interface", cx.text("phone.address"))
                        .options(choices.iter().map(String::as_str))
                        .selected(s.address)
                        .open(s.address_open)
                        .on_open(|app: &mut App, open| app.phone.address_open = open)
                        .on_choose(|app: &mut App, i| app.phone.address = Some(i))
                        .build(cx),
                )
                .child(
                    ui::button(
                        cx,
                        "settings-phone-open",
                        cx.text("phone.open"),
                        Kind::Quiet,
                    )
                    .loading(s.opening)
                    .disabled(s.address.is_none())
                    .on_press(|app: &mut App, _| phone::open(app))
                    .build(cx),
                )
        }
    };
    Row::stacked(
        cx,
        "settings-row-phone",
        cx.text("phone.port_title"),
        cx.text("phone.port_help"),
        control,
    )
}

/// The code, the address it stands for and the certificate's fingerprint.
fn pairing_row(app: &App, cx: &Cx, page: &ProxyPage) -> Row<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let pairing = app.phone.status.as_ref().and_then(|s| s.pairing.as_ref());
    let mut beside = col().min_w(0.0).grow(1.0).shrink(1.0).gap(tk.gap);
    match pairing {
        Some((url, left)) => {
            let copied = url.clone();
            beside = beside
                .child(
                    text::data(t, url.clone())
                        .key("settings-phone-url")
                        .selectable()
                        .max_lines(3)
                        .w_full()
                        .min_w(0.0),
                )
                .child(words(
                    cx,
                    "settings-phone-code-left",
                    cx.format("phone.code_works", &[("n", left)]),
                ))
                .child(
                    controls(cx)
                        .child(
                            ui::button(
                                cx,
                                "settings-phone-copy",
                                cx.text("phone.copy"),
                                Kind::Ghost,
                            )
                            .icon(icons::copy())
                            .on_press(move |app: &mut App, a| {
                                a.copy(copied.clone());
                                app.toast(Tone::Success, app.text("phone.copied"));
                            })
                            .build(cx),
                        )
                        .child(new_code(cx)),
                );
        }
        None => {
            let withdrawn = app.phone.status.as_ref().is_some_and(|s| s.withdrawn);
            let why = if withdrawn {
                "phone.code_withdrawn"
            } else {
                "phone.no_code"
            };
            beside = beside
                .child(words(cx, "settings-phone-code-left", cx.text(why)))
                .child(controls(cx).child(new_code(cx)));
        }
    }
    let beside = beside.child(
        col()
            .w_full()
            .gap(space::XS)
            .child(text::label(t, cx.text("phone.page.fingerprint")))
            .child(
                text::data(t, proxy::grouped_fingerprint(&page.fingerprint))
                    .key("settings-phone-fingerprint")
                    .max_lines(4)
                    .selectable()
                    .w_full()
                    .min_w(0.0),
            )
            .child(
                text::label(t, cx.text("phone.compare"))
                    .color(t.colors.text_muted)
                    .max_lines(10)
                    .w_full()
                    .min_w(0.0),
            ),
    );
    let mut body = weft::wrap_row()
        .w_full()
        .gap(tk.gap * 2.0)
        .align(Align::Start);
    if let Some(code) = app.phone.qr.clone().filter(|_| pairing.is_some()) {
        body = body.child(
            el().key("settings-phone-qr")
                .label(cx.text("phone.code_label"))
                .pad(QR_PAD)
                .shrink(0.0)
                .radius(tk.radius.control)
                .fill(Color::WHITE)
                .child(weft::icon(code).size(QR_W).color(Color::BLACK).el()),
        );
    }
    Row::stacked(
        cx,
        "settings-row-phone-pair",
        cx.text("phone.pair_title"),
        cx.text("phone.pair_help"),
        body.child(beside.w(QR_W + 2.0 * QR_PAD)),
    )
}

fn new_code(cx: &Cx) -> El<App> {
    ui::button(
        cx,
        "settings-phone-code",
        cx.text("phone.new_code"),
        Kind::Ghost,
    )
    .on_press(|app: &mut App, _| phone::new_code(app))
    .build(cx)
}

fn waiting_row(app: &App, cx: &Cx, waiting: &proxy::WaitingPhone) -> Row<App> {
    let id = waiting.id;
    let name = app.phone.names.get(&id).cloned().unwrap_or_default();
    let agent = if waiting.agent.is_empty() {
        cx.text("phone.says_nothing").to_string()
    } else {
        cx.format("phone.says_it_is", &[("agent", &waiting.agent)])
    };
    let control = controls(cx)
        .child(
            ui::field(
                cx,
                &format!("settings-phone-name-{id}"),
                cx.text("phone.name"),
                name,
            )
            .placeholder(cx.text("phone.name"))
            .on_change(move |app: &mut App, _, v| {
                app.phone.names.insert(id, v);
            })
            .build(cx)
            .w(space::XXL * 6.0),
        )
        .child(
            ui::button(
                cx,
                &format!("settings-phone-allow-{id}"),
                cx.text("phone.allow"),
                Kind::Primary,
            )
            .on_press(move |app: &mut App, _| phone::allow(app, id))
            .build(cx),
        )
        .child(
            ui::button(
                cx,
                &format!("settings-phone-refuse-{id}"),
                cx.text("phone.refuse"),
                Kind::Ghost,
            )
            .on_press(move |app: &mut App, _| phone::change(app, |p| p.refuse(id)))
            .build(cx),
        );
    Row::stacked(
        cx,
        &format!("settings-row-phone-waiting-{id}"),
        &cx.format("phone.waiting_title", &[("ip", &waiting.ip.to_string())]),
        agent,
        control,
    )
}

/// A paired device: how it signs in and what it may reach.
fn device_row(cx: &Cx, device: &proxy::PairedPhone) -> Row<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let id = device.id;
    let password = device.password.clone();
    let ip = device.ip;
    let state = cx.format(
        if device.seen {
            "phone.device_seen"
        } else {
            "phone.device_not_seen"
        },
        &[("ip", &ip.to_string())],
    );
    let switch = |key: &str,
                  label: &str,
                  help: String,
                  on: bool,
                  set: fn(&proxy::PhoneCapture, u32, bool)| {
        row()
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                col()
                    .grow(1.0)
                    .shrink(1.0)
                    .min_w(0.0)
                    .child(text::label(t, label).max_lines(3).w_full().min_w(0.0))
                    .child(
                        text::label(t, help)
                            .color(t.colors.text_muted)
                            .max_lines(6)
                            .w_full()
                            .min_w(0.0),
                    ),
            )
            .child(
                ui::switch(format!("settings-phone-{key}-{id}"), label)
                    .hide_label()
                    .on(on)
                    .on_change(move |app: &mut App, _, on| {
                        phone::change(app, |p| set(p, id, on));
                    })
                    .build(cx),
            )
    };
    let body = col()
        .w_full()
        .gap(tk.gap)
        .child(
            controls(cx)
                .child(text::label(t, cx.text("phone.sign_in")))
                .child(
                    text::data(t, format!("penta / {password}"))
                        .key(format!("settings-phone-password-{id}"))
                        .selectable(),
                )
                .child(
                    ui::icon_button(
                        cx,
                        &format!("settings-phone-password-copy-{id}"),
                        cx.text("phone.copy_password"),
                        icons::copy(),
                    )
                    .on_press(move |app: &mut App, a| {
                        a.copy(password.clone());
                        app.toast(Tone::Success, app.text("phone.copied"));
                    })
                    .build(cx),
                ),
        )
        .child(switch(
            "address-only",
            cx.text("phone.address_only"),
            cx.format(
                "phone.address_only_help",
                &[("ip", &device.address_only.unwrap_or(ip).to_string())],
            ),
            device.address_only.is_some(),
            proxy::PhoneCapture::set_address_only,
        ))
        .child(switch(
            "sessions",
            cx.text("phone.sessions"),
            cx.text("phone.sessions_help").to_string(),
            device.sessions,
            proxy::PhoneCapture::set_sessions,
        ))
        .child(switch(
            "reach",
            cx.text("phone.reach"),
            cx.text("phone.reach_help").to_string(),
            device.reaches_this_computer,
            proxy::PhoneCapture::set_reaches_this_computer,
        ))
        .child(
            controls(cx).child(
                ui::button(
                    cx,
                    &format!("settings-phone-remove-{id}"),
                    cx.text("phone.remove"),
                    Kind::Danger,
                )
                .on_press(move |app: &mut App, _| phone::change(app, |p| p.remove(id)))
                .build(cx),
            ),
        );
    Row::stacked(
        cx,
        &format!("settings-row-phone-device-{id}"),
        &device.name,
        state,
        body,
    )
}
