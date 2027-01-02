#![allow(clippy::unwrap_used, clippy::expect_used)]

use weft::{KeyEvent, Runtime};

use crate::App;
use crate::testing;
use ui::Parts;

fn window() -> (tempfile::TempDir, Runtime<App>) {
    let (temp, mut rt) = testing::window(crate::view, (1280.0, 800.0), true, Parts::default());
    let kb = rt.state().shell.keyboard_prefs.clone();
    rt.state().shell.keys_bound(&kb);
    rt.set_shortcuts(crate::shell::shortcuts_for(&kb));
    rt.set_menu_bar(crate::shell::menu_bar);
    settle(&mut rt);
    (temp, rt)
}

fn settle(rt: &mut Runtime<App>) {
    for _ in 0..4 {
        rt.run_proxied();
        rt.advance(0.5);
    }
}

#[test]
fn a_menu_command_does_what_its_chord_does() {
    let open: fn() -> KeyEvent = || KeyEvent::new("t").cmd();
    let cases: [(&[&str], KeyEvent); 5] = [
        (&["View", "Repeater"], KeyEvent::new("3").cmd()),
        (&["View", "Zoom pane"], KeyEvent::new("Enter").cmd().shift()),
        (&["View", "Command palette"], KeyEvent::new("k").cmd()),
        (&["Penta", "Settings…"], KeyEvent::new(",").cmd()),
        (&["File", "Close pane"], KeyEvent::new("w").cmd()),
    ];
    for (path, chord) in cases {
        let (_a, mut by_key) = window();
        let (_b, mut by_menu) = window();
        for rt in [&mut by_key, &mut by_menu] {
            rt.key_down(&open());
            settle(rt);
        }
        by_key.key_down(&chord);
        assert!(by_menu.press_menu(path), "{path:?} cannot be chosen");
        settle(&mut by_key);
        settle(&mut by_menu);
        let layout = |rt: &Runtime<App>| {
            let s = &rt.state().shell;
            (
                s.tabs.iter().map(|t| t.panes()).collect::<Vec<_>>(),
                s.active_tab().map(|t| t.focus),
                s.zoomed,
                rt.state().palette.is_open(),
            )
        };
        assert_eq!(layout(&by_menu), layout(&by_key), "{path:?}");
        assert_eq!(
            testing::node(&mut by_menu, "settings-frame").is_some(),
            testing::node(&mut by_key, "settings-frame").is_some(),
            "{path:?}"
        );
    }
}

#[test]
fn cmd_w_closes_the_pane_and_nothing_else_has_it() {
    let (_temp, mut rt) = window();
    assert_eq!(
        rt.menu_item_chord(&["File", "Close pane"]).as_deref(),
        Some("⌘W")
    );
    let with_w = rt
        .menu_bar()
        .unwrap()
        .menus
        .iter()
        .map(|m| format!("{m:?}"))
        .collect::<String>();
    assert!(!with_w.contains("CloseWindow"));
    rt.key_down(&KeyEvent::new("t").cmd());
    settle(&mut rt);
    let tabs = rt.state().shell.tabs.len();
    assert!(rt.press_menu(&["File", "Close pane"]));
    settle(&mut rt);
    assert_eq!(rt.state().shell.tabs.len(), tabs - 1);
}

/// Stop all is the emergency stop: no dialog of the window keeps it from working.
#[test]
fn stop_all_works_over_every_dialog() {
    type Step = fn(&mut Runtime<App>);
    let covers: [(&str, Step); 2] = [
        ("settings", |rt| rt.update(crate::panes::settings::open)),
        ("crash notice", |rt| {
            rt.update(|app, _| app.crash_report = Some("crash.txt".into()));
        }),
    ];
    let routes: [(&str, Step); 3] = [
        ("menu", |rt| {
            assert!(rt.press_menu(&["Tools", "Stop everything Penta is doing"]));
        }),
        ("shortcut", |rt| {
            rt.key_down(&KeyEvent::new("s").cmd().alt());
        }),
        ("palette", |rt| {
            rt.key_down(&KeyEvent::new("k").cmd());
            settle(rt);
            rt.type_text("stop everything");
            settle(rt);
            rt.key_down(&KeyEvent::new("Enter"));
        }),
    ];
    for (cover, open) in covers {
        for (route, stop) in routes {
            let temp = tempfile::tempdir().unwrap();
            let dir = crate::backend::workspace_catalog::create_workspace_dir(
                &temp.path().join("w"),
                "W",
            )
            .unwrap();
            let app = App::new(&dir, true);
            let mut rt = Runtime::new(app, crate::view, (1280.0, 800.0), 1.0, false);
            crate::setup(&mut rt, true);
            settle(&mut rt);
            open(&mut rt);
            settle(&mut rt);
            assert!(super::palette::covered(rt.state()), "{cover}");
            let said = |rt: &Runtime<App>| {
                let shown = rt.state().toasts.shown();
                shown
                    .iter()
                    .any(|t| t.text.contains("othing was running") || t.text.contains("topped"))
            };
            assert!(!said(&rt), "{cover}");
            stop(&mut rt);
            settle(&mut rt);
            assert!(said(&rt), "{route} over {cover}");
        }
    }
}
