//! Tests of what floats: a menu's rows hold still under the pointer, and a select's list stays
//! inside the window, scrolls inside its panel and never covers its trigger.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::Cell;

use weft::kit::MenuOption;
use weft::{Builtin, Cx, El, KeyEvent, Rect, col, el};

use crate::App;
use crate::testing::{node, scene, window};
use ui::{Item, Parts, icon_button, select, toolbar};

const SIZE: (f32, f32) = (900.0, 600.0);

fn menu_view(app: &App, cx: &Cx) -> El<App> {
    let btn = icon_button(cx, "tb-filter", "Filter", Builtin::Filter)
        .build(cx)
        .shrink(0.0);
    col().child(
        toolbar("tb", SIZE.0)
            .end(Item::new(btn, 32.0))
            .more(
                MenuOption::new("Export HAR")
                    .icon(Builtin::Download)
                    .on_press(|_: &mut App, _| {}),
            )
            .more(
                MenuOption::new("Purge host…")
                    .icon(Builtin::Trash)
                    .danger(true)
                    .on_press(|_: &mut App, _| {}),
            )
            .more(
                MenuOption::new("Purge all…")
                    .icon(Builtin::Trash)
                    .danger(true)
                    .on_press(|_: &mut App, _| {}),
            )
            .build(app, cx),
    )
}

#[test]
fn hovering_a_menu_row_moves_no_row_icon_label_or_the_menu() {
    for dark in [true, false] {
        let (_dir, mut rt) = window(menu_view, SIZE, dark, Parts::Lines);
        assert!(rt.press_key("tb-more"), "the menu opens");
        rt.advance(0.5);
        let rows: Vec<String> = (0..3).map(|i| format!("tb-more:menu:{i}")).collect();
        let menu = rt.rect_of("tb-more:menu").expect("the menu");
        let before = scene(&mut rt);
        for key in &rows {
            let r = rt.rect_of(key).expect("a row");
            rt.pointer_move(r.x + r.w / 2.0, r.y + r.h / 2.0);
            for step in 0..20 {
                rt.advance(0.016);
                assert_eq!(rt.rect_of("tb-more:menu"), Some(menu), "the menu moved");
                assert_eq!(
                    scene(&mut rt),
                    before,
                    "dark {dark}: hovering {key} moved something in frame {step}"
                );
            }
        }
    }
}

thread_local! {
    static OPEN: Cell<bool> = const { Cell::new(false) };
    static TOP: Cell<f32> = const { Cell::new(0.0) };
    static CHOSEN: Cell<Option<usize>> = const { Cell::new(None) };
}

const OPTIONS: usize = 60;

fn select_view(_: &App, cx: &Cx) -> El<App> {
    col().child(el().h(TOP.get()).shrink(0.0)).child(
        select("sel", "Add step")
            .options((0..OPTIONS).map(|i| format!("Option {i}")))
            .selected(CHOSEN.get())
            .open(OPEN.get())
            .on_open(|_, open| OPEN.set(open))
            .on_choose(|_, i| CHOSEN.set(Some(i)))
            .build(cx)
            .w(260.0),
    )
}

fn within(inner: Rect, outer: Rect) -> bool {
    inner.x >= outer.x - 0.5
        && inner.y >= outer.y - 0.5
        && inner.x + inner.w <= outer.x + outer.w + 0.5
        && inner.y + inner.h <= outer.y + outer.h + 0.5
}

#[test]
fn a_select_of_sixty_options_stays_in_the_window_scrolls_and_leaves_its_trigger_alone() {
    for dark in [true, false] {
        for size in [(900.0, 600.0), (1280.0, 800.0)] {
            for top in [8.0, size.1 / 2.0, size.1 - 40.0] {
                OPEN.set(false);
                CHOSEN.set(None);
                TOP.set(top);
                let (_dir, mut rt) = window(select_view, size, dark, Parts::Lines);
                assert!(rt.press_key("sel"), "the trigger opens the list");
                rt.advance(0.5);
                let at = format!("{size:?} top {top} dark {dark}");
                let win = Rect::new(0.0, 0.0, size.0, size.1);
                let trigger = rt.rect_of("sel").expect("the trigger");
                let popup = rt.rect_of("sel:list").expect("the list");
                let scroll = rt.rect_of("sel:list-scroll").expect("its scroll view");
                assert!(
                    within(popup, win),
                    "{at}: the list {popup:?} leaves the window"
                );
                assert!(
                    popup.y >= trigger.y + trigger.h - 0.5 || popup.y + popup.h <= trigger.y + 0.5,
                    "{at}: the list {popup:?} covers its trigger {trigger:?}"
                );
                assert!(
                    within(scroll, popup),
                    "{at}: the scroll view leaves the list"
                );
                let row = rt.rect_of("sel:list:0").expect("a row").h;
                assert!(
                    scroll.h >= 4.0 * row - 0.5,
                    "{at}: room for fewer than 4 rows ({} px)",
                    scroll.h
                );
                let sc = node(&mut rt, "sel:list-scroll").expect("the scroll view");
                assert!(
                    sc["scroll"]["max_y"].as_f64().unwrap_or(0.0) > 0.0,
                    "{at}: sixty rows scroll inside the list"
                );
                // The list clips what is past its edge (inside its 1 px line).
                let clip = format!(
                    "rect: {:?}",
                    Rect::new(popup.x + 1.0, popup.y + 1.0, popup.w - 2.0, popup.h - 2.0)
                );
                let clips: Vec<String> = rt
                    .frame()
                    .cmds
                    .iter()
                    .map(|c| format!("{c:?}"))
                    .filter(|c| c.starts_with("PushClip"))
                    .collect();
                assert!(
                    clips.iter().any(|c| c.contains(&clip)),
                    "{at}: the list {clip} is not clipped: {clips:#?}"
                );
                // The arrow keys walk the options and the one reached stays in view.
                for _ in 0..40 {
                    rt.key_down(&KeyEvent::new("ArrowDown"));
                    rt.advance(0.2);
                }
                let reached = rt.focused().expect("a row has the focus");
                let reached = reached.as_str().to_string();
                assert!(
                    reached.starts_with("sel:list:"),
                    "{at}: focus is on {reached}"
                );
                let rect = rt.rect_of(&reached).expect("the focused row");
                let scroll = rt.rect_of("sel:list-scroll").expect("its scroll view");
                assert!(
                    within(rect, scroll),
                    "{at}: {reached} {rect:?} is out of view in {scroll:?}"
                );
                // The wheel scrolls it too.
                let first = rt.rect_of("sel:list:0").map(|r| r.y);
                let (cx, cy) = (popup.x + popup.w / 2.0, popup.y + popup.h / 2.0);
                rt.pointer_move(cx, cy);
                rt.advance(0.1);
                let took = rt.wheel(cx, cy, 0.0, -120.0);
                rt.advance(0.5);
                let sc = node(&mut rt, "sel:list-scroll").expect("the scroll view");
                assert!(took, "{at}: the wheel is taken: {sc}");
                assert_ne!(
                    rt.rect_of("sel:list:0").map(|r| r.y),
                    first,
                    "{at}: the wheel"
                );
            }
        }
    }
}

/// The app on History with exchanges, in the dark or light theme, at `scale` and `size`.
fn history(dark: bool, scale: f32, size: (f32, f32)) -> (tempfile::TempDir, weft::Runtime<App>) {
    let temp = tempfile::tempdir().unwrap();
    let dir = crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
        .unwrap();
    super::perf::seed_store(&dir, 50, 0);
    let mut rt = weft::Runtime::new(App::new(&dir, true), crate::view, size, scale, false);
    crate::setup(&mut rt, true);
    rt.set_dark(dark);
    for _ in 0..60 {
        let ran = rt.run_proxied();
        rt.advance(0.05);
        rt.finish_rows();
        rt.frame();
        if ran == 0 && !rt.is_settling() {
            break;
        }
    }
    (temp, rt)
}

/// Drives History's "…" menu as a user does, pointer only: onto the trigger, a press, then down
/// into the first row and across the rows in 3 px steps, a frame every 16 ms. Nothing that is
/// drawn may move in any frame, in device pixels, at scale 1, 1.5 and 2 and on a window that is
/// not a whole number of pixels.
#[test]
fn a_user_hovering_historys_more_menu_from_the_trigger_down_moves_nothing_in_any_frame() {
    const MENU: &str = "history-search-row-more:menu";
    for (dark, scale, size) in [
        (true, 1.0, (1280.0, 800.0)),
        (false, 2.0, (1280.0, 800.0)),
        (true, 2.0, (1279.5, 799.5)),
        (false, 1.5, (1366.3, 801.7)),
    ] {
        let (_dir, mut rt) = history(dark, scale, size);
        let frame = |rt: &mut weft::Runtime<App>| {
            rt.advance(0.016);
            rt.frame();
        };
        let trigger = rt.rect_of("history-search-row-more").expect("the trigger");
        let (tx, ty) = (trigger.x + trigger.w / 2.0, trigger.y + trigger.h / 2.0);
        // From well away, onto the trigger.
        for i in 0..=8 {
            rt.pointer_move(tx - 60.0 + 7.5 * i as f32, ty + 20.0 - 2.5 * i as f32);
            frame(&mut rt);
        }
        rt.pointer_move(tx, ty);
        for _ in 0..30 {
            frame(&mut rt);
        }
        rt.pointer_down(tx, ty);
        frame(&mut rt);
        rt.pointer_up(tx, ty);
        for _ in 0..40 {
            frame(&mut rt);
        }
        let at = format!("dark {dark} scale {scale} size {size:?}");
        let menu = rt
            .rect_of(MENU)
            .unwrap_or_else(|| panic!("{at}: the menu opens"));
        let rows: Vec<(String, weft::Rect)> = (0..4)
            .map(|i| format!("{MENU}:{i}"))
            .filter_map(|k| rt.rect_of(&k).filter(|r| r.h > 4.0).map(|r| (k, r)))
            .collect();
        assert_eq!(rows.len(), 3, "{at}: export, purge host, purge all");
        let before = scene(&mut rt);
        let still = |rt: &mut weft::Runtime<App>, what: &str| {
            assert_eq!(rt.rect_of(MENU), Some(menu), "{at}: the menu moved {what}");
            assert_eq!(
                rt.rect_of("history-search-row-more"),
                Some(trigger),
                "{at}: the trigger moved {what}"
            );
            for (k, r) in &rows {
                assert_eq!(rt.rect_of(k), Some(*r), "{at}: {k} moved {what}");
            }
            let now = scene(rt);
            let moved: Vec<_> = before
                .iter()
                .zip(&now)
                .filter(|(a, b)| a != b)
                .take(6)
                .collect();
            assert!(
                before.len() == now.len() && moved.is_empty(),
                "{at}: {what}: {moved:#?} ({} vs {} items)",
                before.len(),
                now.len()
            );
        };
        // Down from the trigger into the first row, then across the rows.
        let first = rows[0].1;
        let (mut x, mut y) = (tx, ty);
        let (gx, gy) = (first.x + first.w / 2.0, first.y + first.h / 2.0);
        while (x - gx).abs() > 0.5 || (y - gy).abs() > 0.5 {
            x += (gx - x).clamp(-3.0, 3.0);
            y += (gy - y).clamp(-3.0, 3.0);
            rt.pointer_move(x, y);
            frame(&mut rt);
            still(&mut rt, &format!("on the way to the first row at {x},{y}"));
        }
        for (k, r) in &rows {
            let gy = r.y + r.h / 2.0;
            while (y - gy).abs() > 0.5 {
                y += (gy - y).clamp(-3.0, 3.0);
                rt.pointer_move(x, y);
                frame(&mut rt);
                still(&mut rt, &format!("crossing to {k} at {y}"));
            }
            for step in 0..40 {
                frame(&mut rt);
                still(&mut rt, &format!("resting on {k}, frame {step}"));
            }
        }
    }
}

/// What only the kit builds: every menu opened by a trigger the app builds goes through
/// `ui::dropdown`, which asks for the runs of the view that place it where it stays, and every
/// dialog goes through `ui::dialog`. `OLD_DIALOGS` are the files that still build a bare
/// `weft::kit::Dialog`; it only ever shrinks. `PANELS` are not small dialogs: a panel with a
/// body of its own (Settings), which `ui::dialog`'s title, fields and buttons do not make.
#[test]
fn dropdowns_and_dialogs_are_built_only_inside_the_kit() {
    const OLD_DIALOGS: [&str; 8] = [
        "panes/bench/stats.rs",
        "panes/code_review/diff.rs",
        "panes/code_review/hotspots.rs",
        "panes/code_review/rules.rs",
        "panes/match_replace/http.rs",
        "panes/message.rs",
        "shell/menus.rs",
        "shell/workspace.rs",
    ];
    const PANELS: [&str; 1] = ["panes/settings.rs"];
    fn walk(dir: &std::path::Path, found: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, found);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                for (what, needle) in [
                    ("dropdown", concat!("Dropdown", "::custom(")),
                    ("dialog", concat!("Dialog", "::new(")),
                ] {
                    // `RunDialog::new(` is another type.
                    let own = text.match_indices(needle).any(|(at, _)| {
                        !text[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_')
                    });
                    if own {
                        found.push((what.to_string(), path.display().to_string()));
                    }
                }
            }
        }
    }
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = Vec::new();
    walk(&src, &mut found);
    let outside: Vec<_> = found
        .iter()
        .filter(|(what, p)| {
            !p.contains("/src/ui/")
                && !(what == "dialog"
                    && OLD_DIALOGS
                        .iter()
                        .chain(&PANELS)
                        .any(|old| p.ends_with(old)))
        })
        .collect();
    assert!(
        outside.is_empty(),
        "use ui::dropdown and ui::dialog, not the kit's own, in {outside:#?}"
    );
}

thread_local! {
    static TYPED: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

fn field_view(_: &App, cx: &weft::Cx) -> weft::El<App> {
    let value = TYPED.with(|t| t.borrow().clone());
    weft::col().size(400.0, 100.0).child(
        ui::field(cx, "typed", "Typed", value)
            .on_change(|_: &mut App, _, v| TYPED.with(|t| *t.borrow_mut() = v))
            .build(cx),
    )
}

/// What a user types into a kit text field stays as typed, whatever it holds: emoji with a
/// variation selector, a ZWJ sequence, a Persian word with a ZWNJ, and a bidi override.
#[test]
fn typing_into_a_kit_field_keeps_every_character() {
    let typed = "✔️ ❤️ 👩\u{200d}💻 \u{0645}\u{06cc}\u{200c}\u{062e} \u{202e}x";
    TYPED.with(|t| t.borrow_mut().clear());
    let (_dir, mut rt) = window(field_view, (400.0, 100.0), true, Parts::Lines);
    assert!(rt.focus("typed:input"));
    assert!(rt.type_text(typed));
    for _ in 0..3 {
        rt.advance(0.1);
        rt.frame();
    }
    assert_eq!(TYPED.with(|t| t.borrow().clone()), typed);
    rt.type_text("!");
    rt.advance(0.1);
    rt.frame();
    assert_eq!(TYPED.with(|t| t.borrow().clone()), format!("{typed}!"));
}
