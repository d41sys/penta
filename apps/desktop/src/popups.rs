//! Tests of what floats: a menu's rows hold still under the pointer, and a select's list stays
//! inside the window, scrolls inside its panel and never covers its trigger.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::Cell;

use weft::{Cx, El, KeyEvent, Rect, col, el};

use crate::App;
use crate::testing::{node, window};
use ui::{Parts, select};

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
