//! The General section: the testing browser, what the window does at start-up, and the alerts for
//! new findings.

use settings::profile::WorkspaceProfile;
use weft::kit::Tone;
use weft::{Align, Cx, El, col, row};

use super::change;
use crate::App;
use crate::panes::Pane;
use crate::shell::appearance::Language;
use crate::shell::browser::{BrowserPrefs, ProfileMode};
use crate::shell::profile;
use settings_ui::page::{self, Group, Row};
use ui::{self, Size, Tokens, text};
use weft::kit::Choice;

pub(super) fn load(app: &mut App) {
    if app.scope.browsers.is_none() {
        load_browsers(app);
    }
    // Opening a browser elsewhere makes one, so they are read each time.
    load_profiles(app);
    super::alerts::load(app);
}

fn load_profiles(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let epoch = app.workspace_epoch;
    app.spawn(host.account_profiles(), move |app, _, result| {
        if app.workspace_epoch != epoch {
            return;
        }
        match result {
            Ok(profiles) => app.scope.account_profiles = profiles,
            Err(e) => app.toast(
                Tone::Danger,
                app.format("settings.general.profiles_not_listed", &[("e", &e)]),
            ),
        }
    });
}

fn delete_profile(app: &mut App) {
    let Some(profile) = app.scope.delete_profile.take() else {
        return;
    };
    let Some(host) = app.host.clone() else { return };
    let account = profile.account;
    app.spawn(
        host.delete_account_profile(profile.folder),
        move |app, _, result| {
            match result {
                Ok(()) => app.toast(
                    Tone::Success,
                    app.format("settings.general.profile_deleted", &[("account", &account)]),
                ),
                Err(e) => app.toast(
                    Tone::Danger,
                    app.format("settings.general.profile_not_deleted", &[("e", &e)]),
                ),
            }
            load_profiles(app);
        },
    );
}

/// The question before a profile and its sign-in are deleted.
pub(super) fn dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let Some(profile) = &app.scope.delete_profile else {
        return Vec::new();
    };
    let account = ui::text::sanitize_display(&profile.account);
    let title = cx.format(
        "settings.general.delete_profile_of",
        &[("account", &account)],
    );
    ui::dialog("settings-profile-delete", title)
        .field(
            text::body(cx.theme(), cx.text("settings.general.delete_profile_words")).max_lines(8),
        )
        .primary(
            cx.text("settings.general.delete_profile"),
            |app: &mut App, _| {
                delete_profile(app);
            },
        )
        .danger(true)
        .on_dismiss(|app: &mut App, _| app.scope.delete_profile = None)
        .build(cx)
}

/// The account profiles of this workspace on this computer, each with its Delete.
fn profile_list(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut list = col().w_full().gap(tk.gap);
    for (i, profile) in app.scope.account_profiles.iter().enumerate() {
        let name = ui::text::sanitize_display(&profile.account);
        let asked = profile.clone();
        list = list.child(
            row()
                .key(format!("settings-account-profile-{i}"))
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    text::body(t, name.clone())
                        .max_lines(1)
                        .tooltip(name.clone())
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    ui::icon_button(
                        cx,
                        &format!("settings-account-profile-del-{i}"),
                        &cx.format("settings.general.delete_profile_of", &[("account", &name)]),
                        weft::Builtin::Trash,
                    )
                    .on_press(move |app: &mut App, _| {
                        app.scope.delete_profile = Some(asked.clone());
                    })
                    .build(cx),
                ),
        );
    }
    list
}

pub(super) fn groups(app: &App, cx: &Cx, size: Size) -> Vec<Group<App>> {
    vec![
        language_group(app, cx),
        panes_group(app, cx, size),
        browser_group(app, cx, size),
        Group::new(
            cx.text("settings.general.start_up"),
            vec![page::switch(
                cx,
                "restore-tabs",
                cx.text("settings.general.reopen_tabs"),
                cx.text("settings.general.open_tabs_workspace_had_when"),
                app.shell.appearance.restore_tabs,
                |s: &mut App, act, on| change(s, act, |ap| ap.restore_tabs = on),
            )],
        ),
        Group::new(
            cx.text("settings.general.notifications"),
            vec![page::switch(
                cx,
                "notify-jobs",
                cx.text("settings.general.notify_jobs"),
                cx.text("settings.general.notify_jobs_words"),
                app.shell.appearance.notify_jobs,
                |s: &mut App, act, on| change(s, act, |ap| ap.notify_jobs = on),
            )],
        )
        .notes(app.shell.job_ended.refusal(cx)),
        super::alerts::group(app, cx),
    ]
}

/// The workspace's profile, and a way to any pane it leaves out.
fn panes_group(app: &App, cx: &Cx, size: Size) -> Group<App> {
    let now = app.shell.profile;
    let select = ui::select("settings-pane-profile", cx.text("settings.profile.name"))
        .max_w(240.0)
        .options(WorkspaceProfile::ALL.map(|p| cx.text(profile::label_key(p))))
        .selected(WorkspaceProfile::ALL.iter().position(|p| *p == now))
        .open(app.scope.profile_select_open)
        .on_open(|s: &mut App, open| s.scope.profile_select_open = open)
        .on_choose(|s: &mut App, i| {
            if let Some(&chosen) = WorkspaceProfile::ALL.get(i) {
                s.set_profile(chosen);
            }
        });
    let mut rows = vec![Row::auto(
        cx,
        size,
        "settings-row-profile",
        cx.text("settings.profile.name"),
        cx.text("settings.profile.help"),
        select.build(cx),
    )];
    let hidden: Vec<Pane> = Pane::ALL
        .into_iter()
        .filter(|p| !matches!(p, Pane::File | Pane::Note) && !p.in_profile(now))
        .collect();
    if !hidden.is_empty() {
        let names: Vec<&str> = hidden.iter().map(|p| cx.text(p.title_key())).collect();
        let open = ui::select("settings-profile-open", cx.text("settings.profile.open"))
            .max_w(240.0)
            .options(names)
            .open(app.scope.hidden_pane_open)
            .on_open(|s: &mut App, open| s.scope.hidden_pane_open = open)
            .on_choose_with(move |s: &mut App, act, i| {
                if let Some(&pane) = hidden.get(i) {
                    super::close(s);
                    s.open_pane(act, pane);
                }
            });
        rows.push(Row::auto(
            cx,
            size,
            "settings-row-hidden-pane",
            cx.text("settings.profile.open"),
            cx.text("settings.profile.open_help"),
            open.build(cx),
        ));
    }
    Group::new(cx.text("settings.profile.panes"), rows)
}

/// The language of the window's words: the system's, or one chosen here.
fn language_group(app: &App, cx: &Cx) -> Group<App> {
    let now = app.shell.appearance.language;
    let select = ui::select("settings-language", cx.text("settings.general.language"))
        .max_w(240.0)
        .options(Language::ALL.map(|l| cx.text(l.label())))
        .selected(Language::ALL.iter().position(|l| *l == now))
        .open(app.scope.language_open)
        .on_open(|s: &mut App, open| s.scope.language_open = open)
        .on_choose_with(|s: &mut App, act, i| {
            if let Some(&language) = Language::ALL.get(i) {
                change(s, act, |ap| ap.language = language);
            }
        });
    Group::new(
        cx.text("settings.general.language"),
        vec![Row::inline(
            cx,
            "settings-row-language",
            cx.text("settings.general.display_language"),
            cx.text("settings.general.language_help"),
            select.build(cx),
        )],
    )
}

pub(super) fn load_browsers(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.testing_browsers(), |app, _, result| match result {
        Ok(view) => app.scope.browsers = Some(view),
        Err(e) => {
            app.toast(
                Tone::Danger,
                app.format(
                    "settings.general.browsers_could_not_be_listed",
                    &[("e", &e)],
                ),
            );
            app.read_failed();
        }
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
const BROWSER_NOTE: &str = "settings.general.browser_note";

fn browser_group(app: &App, cx: &Cx, size: Size) -> Group<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let Some(view) = &app.scope.browsers else {
        return Group::new(
            cx.text("settings.general.testing_browser"),
            vec![Row::inline(
                cx,
                "settings-row-browser",
                cx.text("settings.general.browser"),
                cx.text("settings.general.browser_open_browser_starts"),
                text::label(t, cx.text("settings.general.looking_for_browsers")),
            )],
        )
        .notes([cx.text(BROWSER_NOTE)]);
    };
    if view.browsers.is_empty() {
        return Group::new(
            cx.text("settings.general.testing_browser"),
            vec![Row::stacked(
                cx,
                "settings-row-browser",
                cx.text("settings.general.browser"),
                cx.text("settings.general.browser_open_browser_starts"),
                text::label(t, cx.text("settings.general.no_chrome_chromium_edge_or"))
                    .key("settings-browser-none")
                    .max_lines(3),
            )],
        )
        .notes([cx.text(BROWSER_NOTE)]);
    }
    let prefs = view.prefs.clone();
    let chosen = view.chosen().cloned();
    let ids: Vec<String> = std::iter::once(String::new())
        .chain(view.browsers.iter().map(|b| b.id.clone()))
        .collect();
    let first = view.browsers.first().map_or("none", |b| b.name.as_str());
    let p = prefs.clone();
    let choose_ids = ids.clone();
    let select = ui::select(
        "settings-browser",
        cx.text("settings.general.testing_browser"),
    )
    .max_w(240.0)
    .option(cx.format("settings.general.automatic", &[("first", &first)]))
    .options(view.browsers.iter().map(|b| {
        if b.for_testing {
            cx.format("settings.general.testing_build", &[("name", &b.name)])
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
                cx.text("settings.general.look_for_browsers_again"),
                weft::Builtin::Refresh,
            )
            .on_press(|s: &mut App, _| s.refreshing(load_browsers))
            .build(cx),
        );
    let name = chosen.as_ref().map_or("browser", |b| b.name.as_str());
    let personal_ok = chosen.as_ref().is_some_and(|b| b.user_data_dir.is_some());
    let p = prefs.clone();
    let radio = ui::radio_group(
        "settings-profile",
        cx.text("settings.general.browser_profile"),
        [
            Choice::new(cx.text("settings.general.isolated_testing_profile_recommended")),
            Choice::new(cx.format(
                "settings.general.my_profile_logins_cookies_extensions",
                &[("name", &name)],
            ))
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
    let mut notes = vec![cx.text(BROWSER_NOTE).to_string()];
    if let Some(b) = &chosen {
        notes.push(cx.format("settings.general.found_at", &[("path", &b.path)]));
    }
    if prefs.profile_mode == ProfileMode::Personal
        && let Some(b) = &chosen
    {
        let mut line = row().w_full().gap(tk.gap).align(Align::Center);
        if b.profiles.len() > 1 {
            let dirs: Vec<String> = b.profiles.iter().map(|p| p.directory.clone()).collect();
            let now = if prefs.profile_directory.is_empty() {
                cx.text("settings.general.default").to_string()
            } else {
                prefs.profile_directory.clone()
            };
            let p = prefs.clone();
            let at = dirs.iter().position(|d| *d == now);
            line = line.child(
                ui::select("settings-profile-dir", cx.text("settings.general.profile"))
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
            notes.push(cx.format("settings.general.quit_before_testing", &[("name", &b.name)]));
        } else {
            notes.push(cx.format(
                "settings.general.your_real_profile_sends_its_2",
                &[("name", &b.name)],
            ));
        }
        profile = profile.child(line);
    }
    let mut group = vec![
        Row::auto(
            cx,
            size,
            "settings-row-browser",
            cx.text("settings.general.browser"),
            cx.text("settings.general.browser_open_browser_starts"),
            pick,
        ),
        Row::stacked(
            cx,
            "settings-row-profile",
            cx.text("settings.general.browser_profile"),
            cx.text("settings.general.whether_browser_uses_clean_profile"),
            profile,
        ),
    ];
    if !app.scope.account_profiles.is_empty() {
        group.push(Row::stacked(
            cx,
            "settings-row-account-profiles",
            cx.text("settings.general.account_profiles"),
            cx.text("settings.general.account_profiles_help"),
            profile_list(app, cx),
        ));
    }
    Group::new(cx.text("settings.general.testing_browser"), group).notes(notes)
}
