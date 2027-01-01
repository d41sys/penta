//! The callback server block of the listener settings: a server on the Internet, the person's
//! own or one they chose, that catches what cannot reach this computer.

use domain::WorkspaceEvent;
use proxy::oast_server::{CallbackServer, ServerStanding, ServerStatus, ServerTrouble};
use weft::kit::Tone;
use weft::{Align, Cx, El, Strings, col, row};

use super::{heading, poll, question, show_confirm, shown};
use crate::App;
use ui::{self, Kind, Tokens, form};

/// What the block asks before it goes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asks {
    Connect,
    /// The server could not be told that its session ends.
    Forget,
}

/// The token is the person's secret: it is gone from here once the server took it.
#[derive(Default)]
pub(super) struct Form {
    url: String,
    token: String,
    asks: Option<Asks>,
}

impl Form {
    pub(super) fn asks(&self) -> bool {
        self.asks.is_some()
    }
}

fn why(words: &Strings, trouble: &ServerTrouble) -> String {
    let plain = |key| words.get(key).to_string();
    match trouble {
        ServerTrouble::Address => plain("collaborator.server.error.address"),
        ServerTrouble::AlreadySet => plain("collaborator.server.error.already_set"),
        ServerTrouble::NotSet => plain("collaborator.server.none"),
        ServerTrouble::Unreachable(why) => {
            words.format("collaborator.server.error.unreachable", &[("error", why)])
        }
        ServerTrouble::Token => plain("collaborator.server.error.token"),
        ServerTrouble::Private => plain("collaborator.server.error.private"),
        ServerTrouble::Refused(why) => {
            words.format("collaborator.server.error.refused", &[("error", why)])
        }
        ServerTrouble::Status { status, said } => words.format(
            "collaborator.server.error.status",
            &[("status", status), ("said", said)],
        ),
        ServerTrouble::Malformed => plain("collaborator.server.error.malformed"),
        ServerTrouble::BrokenOff => plain("collaborator.server.error.broken_off"),
        ServerTrouble::Unwritten(n) => words.plural(
            "collaborator.server.error.unwritten",
            *n as f64,
            &[("n", n)],
        ),
        ServerTrouble::Stopped => plain("collaborator.server.error.stopped"),
        ServerTrouble::Session(why) => {
            words.format("collaborator.server.error.session", &[("error", why)])
        }
    }
}

/// How the server stands, in a sentence.
fn standing(words: &Strings, server: &ServerStatus) -> String {
    let host = &server.zone.host;
    match &server.standing {
        ServerStanding::Starting => words.format("collaborator.server.starting", &[("host", host)]),
        ServerStanding::Listening => {
            words.format("collaborator.server.listening", &[("host", host)])
        }
        ServerStanding::Paused => words.format("collaborator.server.paused", &[("host", host)]),
        ServerStanding::Trouble { what, retry_at_ms } => {
            let why = why(words, what);
            match retry_at_ms {
                Some(at) => words.format(
                    "collaborator.server.trouble",
                    &[
                        ("host", host),
                        ("error", &why),
                        ("time", &ui::clock_or(*at, "—")),
                    ],
                ),
                None => format!("{host}: {why}"),
            }
        }
    }
}

fn failed(app: &mut App, key: &str, trouble: &ServerTrouble) {
    let why = why(&crate::i18n::words(), trouble);
    let words = app.format(key, &[("error", &why)]);
    app.toast(Tone::Danger, words);
}

/// Do `what` with the callback server, off the UI thread; `done` tells of it.
fn with_server<F>(
    app: &mut App,
    what: impl FnOnce(CallbackServer) -> F,
    done: impl FnOnce(&mut App, Result<(), ServerTrouble>) + Send + 'static,
) where
    F: Future<Output = Result<(), ServerTrouble>> + Send + 'static,
{
    let Some(host) = app.host.clone() else { return };
    if app.collaborator.busy {
        return;
    }
    app.collaborator.busy = true;
    app.spawn(what(host.callback_server.clone()), |app, _, res| {
        app.collaborator.busy = false;
        done(app, res);
        poll(app, false, false);
    });
}

fn connect(app: &mut App) {
    let form = &mut app.collaborator.server;
    form.asks = None;
    let (url, token) = (form.url.clone(), form.token.clone());
    with_server(
        app,
        |server| async move { server.connect(&url, &token).await },
        |app, res| match res {
            Ok(()) => {
                app.collaborator.server = Form::default();
                app.toast(Tone::Success, app.text("collaborator.toast.server_set"));
            }
            Err(e) => failed(app, "collaborator.toast.server_not_set", &e),
        },
    );
}

fn save_token(app: &mut App) {
    let token = app.collaborator.server.token.clone();
    with_server(
        app,
        |server| async move { server.set_token(&token) },
        |app, res| match res {
            Ok(()) => {
                app.collaborator.server.token.clear();
                app.toast(Tone::Success, app.text("collaborator.toast.token_saved"));
            }
            Err(e) => failed(app, "collaborator.toast.server_failed", &e),
        },
    );
}

fn pause(app: &mut App, paused: bool) {
    with_server(
        app,
        move |server| async move { server.set_paused(paused) },
        move |app, res| match res {
            Ok(()) => app.toast(
                Tone::Neutral,
                app.text(if paused {
                    "collaborator.toast.server_paused"
                } else {
                    "collaborator.toast.server_resumed"
                }),
            ),
            Err(e) => failed(app, "collaborator.toast.server_failed", &e),
        },
    );
}

fn remove(app: &mut App, anyway: bool) {
    app.collaborator.server.asks = None;
    with_server(
        app,
        move |server| async move { server.remove(anyway).await },
        |app, res| match res {
            Ok(()) => app.toast(Tone::Success, app.text("collaborator.toast.server_removed")),
            Err(e) => {
                failed(app, "collaborator.toast.server_failed", &e);
                if e != ServerTrouble::Stopped {
                    app.collaborator.server.asks = Some(Asks::Forget);
                }
            }
        },
    );
}

/// What the callback server has to say that no list shows.
pub(super) fn heard(app: &mut App, ev: &WorkspaceEvent) {
    if ev.payload["renewed"] == true {
        app.toast(Tone::Warning, app.text("collaborator.toast.server_renewed"));
    }
    if ev.payload["lost"] == true {
        app.toast(Tone::Warning, app.text("collaborator.toast.server_lost"));
    }
    if let Some(n) = ev.payload["unreadable"].as_u64() {
        let words = app.plural("collaborator.toast.unreadable", n as f64, &[("n", &n)]);
        app.toast(Tone::Warning, words);
    }
}

fn token_field(cx: &Cx, s: &Form, submit: fn(&mut App)) -> El<App> {
    form::field(
        cx,
        "collaborator-server-token-field",
        "Token",
        ui::field(
            cx,
            "collaborator-server-token",
            cx.text("collaborator.server.token"),
            &s.token,
        )
        .placeholder(cx.text("collaborator.server.token_hint"))
        .password(true)
        .on_change(|app: &mut App, _, v| app.collaborator.server.token = v)
        .on_submit(move |app: &mut App, _| submit(app))
        .build(cx)
        .w_full(),
    )
    .w(0.0)
    .grow(1.0)
}

fn press(cx: &Cx, key: &str, label: &str, kind: Kind, off: bool, act: fn(&mut App)) -> El<App> {
    ui::button(cx, key, label, kind)
        .disabled(off)
        .on_press(move |app: &mut App, _| act(app))
        .build(cx)
}

/// The block: a form until a server is set, then how it stands and what can be done with it.
pub(super) fn controls(app: &App, cx: &Cx, inner_w: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let (s, busy) = (&app.collaborator.server, app.collaborator.busy);
    let set = app
        .collaborator
        .snapshot
        .as_ref()
        .map_or(&Ok(None), |snapshot| &snapshot.status.server);
    let state = match set {
        Ok(None) => cx.text("collaborator.server.none").to_string(),
        Ok(Some(server)) => standing(cx.strings(), server),
        Err(e) => why(cx.strings(), e),
    };
    let block = col()
        .key("collaborator-server-controls")
        .w(inner_w)
        .gap(tk.gap)
        .child(heading(cx, cx.text("collaborator.server.title"), state));
    if s.asks == Some(Asks::Forget) {
        return block.child(question(
            cx,
            "server",
            (
                cx.text("collaborator.server.forget_title"),
                cx.text("collaborator.server.forget"),
            ),
            cx.text("collaborator.server.forget_words").to_string(),
            |app| remove(app, true),
            |app| app.collaborator.server.asks = None,
        ));
    }
    let server = match set {
        Ok(Some(server)) => server,
        // What is saved cannot be read: it can only be taken away.
        Err(_) => {
            return block.child(ui::controls(
                cx,
                [press(
                    cx,
                    "collaborator-server-remove",
                    cx.text("collaborator.server.remove"),
                    Kind::Quiet,
                    busy,
                    |app| remove(app, true),
                )],
            ));
        }
        Ok(None) => return chooser(app, cx, block),
    };

    let refused = matches!(
        &server.standing,
        ServerStanding::Trouble {
            what: ServerTrouble::Token,
            ..
        }
    );
    let paused = server.standing == ServerStanding::Paused;
    block
        .children(refused.then(|| {
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::End)
                .child(token_field(cx, s, save_token))
                .child(press(
                    cx,
                    "collaborator-server-save-token",
                    cx.text("ui.save"),
                    Kind::Quiet,
                    busy,
                    save_token,
                ))
        }))
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    ui::checkbox(
                        "collaborator-server-new",
                        cx.text("collaborator.server.new_payloads"),
                    )
                    .state(server.new_payloads)
                    .on_change(|app: &mut App, _, c| {
                        let on = c.is_on();
                        with_server(
                            app,
                            move |server| async move { server.set_new_payloads(on) },
                            |app, res| {
                                if let Err(e) = res {
                                    failed(app, "collaborator.toast.server_failed", &e);
                                }
                            },
                        );
                    })
                    .build(cx),
                )
                .child(weft::el().grow(1.0))
                .child(press(
                    cx,
                    "collaborator-server-pause",
                    cx.text(if paused {
                        "collaborator.server.resume"
                    } else {
                        "collaborator.server.pause"
                    }),
                    Kind::Quiet,
                    busy,
                    if paused {
                        |app| pause(app, false)
                    } else {
                        |app| pause(app, true)
                    },
                ))
                .child(press(
                    cx,
                    "collaborator-server-remove",
                    cx.text("collaborator.server.remove"),
                    Kind::Ghost,
                    busy,
                    |app| remove(app, false),
                )),
        )
}

/// The form that sets a server, and what the person is told before it is used.
fn chooser(app: &App, cx: &Cx, block: El<App>) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let (s, busy) = (&app.collaborator.server, app.collaborator.busy);
    let ask = |app: &mut App| app.collaborator.server.asks = Some(Asks::Connect);
    let block = block
        .child(
            form::field(
                cx,
                "collaborator-server-url-field",
                cx.text("collaborator.field.address"),
                ui::field(
                    cx,
                    "collaborator-server-url",
                    cx.text("collaborator.server.address"),
                    &s.url,
                )
                .placeholder("https://callbacks.example.com")
                .on_change(|app: &mut App, _, v: String| {
                    app.collaborator.server.url = v.trim().to_string();
                    app.collaborator.server.asks = None;
                })
                .build(cx)
                .w_full(),
            )
            .w_full(),
        )
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::End)
                .child(token_field(cx, s, ask))
                .child(
                    ui::button(
                        cx,
                        "collaborator-server-connect",
                        cx.text("collaborator.server.connect"),
                        Kind::Quiet,
                    )
                    .disabled(busy || s.url.is_empty())
                    .on_press(move |app: &mut App, act| {
                        ask(app);
                        show_confirm(true, "server", act);
                    })
                    .build(cx),
                ),
        );
    if s.asks != Some(Asks::Connect) {
        return block;
    }
    block.child(question(
        cx,
        "server",
        (
            cx.text("collaborator.server.confirm_title"),
            cx.text("collaborator.server.connect"),
        ),
        cx.format("collaborator.server.confirm", &[("server", &shown(&s.url))]),
        connect,
        |app| app.collaborator.server.asks = None,
    ))
}
