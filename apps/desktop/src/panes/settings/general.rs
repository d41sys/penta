//! The General section: the testing browser, and what the window does at start-up.

use weft::kit::Tone;
use weft::{Align, Cx, col, row};

use super::change;
use crate::App;
use crate::shell::browser::{BrowserPrefs, ProfileMode};
use settings_ui::page::{self, Group, Row};
use ui::{self, Size, Tokens, text};
use weft::kit::Choice;

pub(super) fn load(app: &mut App) {
    if app.scope.browsers.is_none() {
        load_browsers(app);
    }
}

pub(super) fn groups(app: &App, cx: &Cx, size: Size) -> Vec<Group<App>> {
    vec![
        browser_group(app, cx, size),
        Group::new(
            "Start-up",
            vec![page::switch(
                cx,
                "restore-tabs",
                "Reopen tabs",
                "Open the tabs the workspace had when you closed it. Off starts with one HTTP History tab.",
                app.shell.appearance.restore_tabs,
                |s: &mut App, act, on| change(s, act, |ap| ap.restore_tabs = on),
            )],
        ),
    ]
}

pub(super) fn load_browsers(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.testing_browsers(), |app, _, result| match result {
        Ok(view) => app.scope.browsers = Some(view),
        Err(e) => app.toast(Tone::Danger, format!("Browsers could not be listed: {e}")),
    });
}

fn save_browser_prefs(app: &mut App, prefs: BrowserPrefs) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        host.save_testing_browser_prefs(prefs),
        |app, _, result| match result {
            Ok(view) => app.scope.browsers = Some(view),
            Err(e) => app.toast(Tone::Danger, e),
        },
    );
}

/// What the testing browser rows say about it.
const BROWSER_NOTE: &str = "Open browser starts it through the proxy with the Penta CA trusted. Chrome for Testing and Chromium do not update themselves or ask you to sign in, so runs stay repeatable.";

fn browser_group(app: &App, cx: &Cx, size: Size) -> Group<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let Some(view) = &app.scope.browsers else {
        return Group::new(
            "Testing browser",
            vec![Row::inline(
                cx,
                "settings-row-browser",
                "Browser",
                "The browser Open browser starts.",
                text::label(t, "Looking for browsers…"),
            )],
        )
        .notes([BROWSER_NOTE]);
    };
    if view.browsers.is_empty() {
        return Group::new(
            "Testing browser",
            vec![Row::stacked(
                cx,
                "settings-row-browser",
                "Browser",
                "The browser Open browser starts.",
                text::label(
                    t,
                    "No Chrome, Chromium, Edge or Brave found. Install one, or point another browser at the proxy and trust the CA certificate.",
                )
                .key("settings-browser-none")
                .max_lines(3),
            )],
        )
        .notes([BROWSER_NOTE]);
    }
    let prefs = view.prefs.clone();
    let chosen = view.chosen().cloned();
    let ids: Vec<String> = std::iter::once(String::new())
        .chain(view.browsers.iter().map(|b| b.id.clone()))
        .collect();
    let first = view.browsers.first().map_or("none", |b| b.name.as_str());
    let p = prefs.clone();
    let choose_ids = ids.clone();
    let select = ui::select("settings-browser", "Testing browser")
        .max_w(240.0)
        .option(format!("Automatic ({first})"))
        .options(view.browsers.iter().map(|b| {
            if b.for_testing {
                format!("{} (testing build)", b.name)
            } else {
                b.name.clone()
            }
        }))
        .selected(ids.iter().position(|id| *id == prefs.browser))
        .open(app.scope.browser_open)
        .on_open(|s: &mut App, open| s.scope.browser_open = open)
        .on_choose(move |s: &mut App, i| {
            let Some(id) = choose_ids.get(i) else { return };
            let has_profile = s
                .scope
                .browsers
                .as_ref()
                .and_then(|v| {
                    v.browsers
                        .iter()
                        .find(|b| b.id == *id)
                        .or_else(|| v.browsers.first())
                })
                .is_some_and(|b| b.user_data_dir.is_some());
            save_browser_prefs(
                s,
                BrowserPrefs {
                    browser: id.clone(),
                    profile_mode: if has_profile {
                        p.profile_mode
                    } else {
                        ProfileMode::Isolated
                    },
                    profile_directory: String::new(),
                },
            );
        });
    let pick = row()
        .gap(tk.gap)
        .align(Align::Center)
        .child(select.build(cx))
        .child(
            ui::icon_button(
                cx,
                "settings-browser-refresh",
                "Look for browsers again",
                weft::Builtin::Refresh,
            )
            .on_press(|s: &mut App, _| load_browsers(s))
            .build(cx),
        );
    let name = chosen.as_ref().map_or("browser", |b| b.name.as_str());
    let personal_ok = chosen.as_ref().is_some_and(|b| b.user_data_dir.is_some());
    let p = prefs.clone();
    let radio = ui::radio_group(
        "settings-profile",
        "Browser profile",
        [
            Choice::new("Isolated testing profile (recommended)"),
            Choice::new(format!("My {name} profile (logins, cookies, extensions)"))
                .disabled(!personal_ok),
        ],
    )
    .selected(Some(match prefs.profile_mode {
        ProfileMode::Isolated => 0,
        ProfileMode::Personal => 1,
    }))
    .on_select(move |s: &mut App, _, i| {
        let mut next = p.clone();
        next.profile_mode = if i == 1 {
            ProfileMode::Personal
        } else {
            ProfileMode::Isolated
        };
        save_browser_prefs(s, next);
    })
    .build(cx);
    let mut profile = col().w_full().gap(tk.block).child(radio);
    let mut notes = vec![BROWSER_NOTE.to_string()];
    if let Some(b) = &chosen {
        notes.push(format!("Found at {}.", b.path));
    }
    if prefs.profile_mode == ProfileMode::Personal
        && let Some(b) = &chosen
    {
        let mut line = row().w_full().gap(tk.gap).align(Align::Center);
        if b.profiles.len() > 1 {
            let dirs: Vec<String> = b.profiles.iter().map(|p| p.directory.clone()).collect();
            let now = if prefs.profile_directory.is_empty() {
                "Default".to_string()
            } else {
                prefs.profile_directory.clone()
            };
            let p = prefs.clone();
            let at = dirs.iter().position(|d| *d == now);
            line = line.child(
                ui::select("settings-profile-dir", "Profile")
                    .options(b.profiles.iter().map(|p| p.name.clone()))
                    .selected(at)
                    .open(app.scope.profile_open)
                    .on_open(|s: &mut App, open| s.scope.profile_open = open)
                    .on_choose(move |s: &mut App, i| {
                        if let Some(dir) = dirs.get(i) {
                            let mut next = p.clone();
                            next.profile_directory = dir.clone();
                            save_browser_prefs(s, next);
                        }
                    })
                    .build(cx),
            );
        }
        if b.running {
            line = line.child(ui::tag(cx, "running", Tone::Warning));
            notes.push(format!(
                "Quit {0} completely (⌘Q) before opening the testing browser: a running {0} ignores the proxy settings.",
                b.name
            ));
        } else {
            notes.push(format!(
                "Your real profile sends its own background traffic (sync, extensions) through the proxy too. Quit {} before each launch.",
                b.name
            ));
        }
        profile = profile.child(line);
    }
    Group::new(
        "Testing browser",
        vec![
            Row::auto(
                cx,
                size,
                "settings-row-browser",
                "Browser",
                "The browser Open browser starts.",
                pick,
            ),
            Row::stacked(
                cx,
                "settings-row-profile",
                "Browser profile",
                "Whether the browser uses a clean profile of its own or yours.",
                profile,
            ),
        ],
    )
    .notes(notes)
}
