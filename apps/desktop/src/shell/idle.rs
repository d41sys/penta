//! What the app does while nobody touches it, counted in the headless window with Weft's own
//! counters: for each pane open in turn, [`SECONDS`] of simulated time at 60 steps a second with
//! no input. Nothing may run the app's view or lay the screen out again unless state changed,
//! and a still screen draws no frame at all. Counts, never time.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, Instant};

use weft::Runtime;

use crate::App;
use crate::backend::workspace_catalog::create_workspace_dir;
use crate::panes::Pane;

const SECONDS: usize = 20;
const STEPS_PER_SECOND: usize = 60;
/// The most view runs, layouts and frames a quiet window may spend in [`SECONDS`]: none, once
/// what opening a pane says (its toasts) is gone.
const MOST_VIEWS: u64 = 0;
const MOST_LAYOUTS: u64 = 0;
const MOST_FRAMES: u64 = 0;
/// The most steps spent waiting for an opened pane to go quiet (a notice stays 9 s at most), and
/// how long, on the wall clock, nothing may draw for it to count as quiet.
const WARM_STEPS: usize = 15 * STEPS_PER_SECOND;
/// Simulated steps without a frame before a pane counts as quiet.
const QUIET_STEPS: usize = 2 * STEPS_PER_SECOND;
const QUIET_FOR: Duration = Duration::from_millis(250);
/// The terminal starts a real shell, which runs the user's startup files before its prompt.
const SHELL_QUIET_FOR: Duration = Duration::from_secs(4);

const PANES: [Pane; 35] = [
    Pane::History,
    Pane::Intercept,
    Pane::Repeater,
    Pane::SiteMap,
    Pane::WebSockets,
    Pane::Intruder,
    Pane::Decoder,
    Pane::Comparer,
    Pane::Sequencer,
    Pane::Organizer,
    Pane::Sessions,
    Pane::Authz,
    Pane::Collaborator,
    Pane::Poc,
    Pane::Scans,
    Pane::Dashboard,
    Pane::Findings,
    Pane::Graph,
    Pane::Workflows,
    Pane::Protect,
    Pane::Agent,
    Pane::Tools,
    Pane::Extensions,
    Pane::Notes,
    Pane::Terminal,
    Pane::CodeReview,
    Pane::Bench,
    Pane::DynamicRe,
    Pane::BlueCrypto,
    Pane::Privacy,
    Pane::PolicyGrc,
    Pane::MatchReplace,
    Pane::Scope,
    Pane::Issues,
    Pane::Reverse,
];

/// Steps the window as a real one is stepped: input from other threads first, then time, then a
/// frame when something asks for one. Returns whether a frame was drawn.
fn step(rt: &mut Runtime<App>, dt: f32) -> bool {
    rt.run_proxied();
    rt.advance(dt);
    rt.finish_rows();
    let wanted = rt.is_dirty() || rt.is_animating();
    if wanted {
        rt.frame();
    }
    wanted
}

#[test]
fn an_idle_window_runs_no_view_and_draws_no_frame_with_any_pane_open() {
    let temp = tempfile::tempdir().unwrap();
    let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
    let mut rt = Runtime::new(
        App::new(&dir, true),
        crate::view,
        (1280.0, 800.0),
        1.0,
        false,
    );
    crate::setup(&mut rt, true);
    let dt = 1.0 / STEPS_PER_SECOND as f32;
    let mut noisy = Vec::new();
    for pane in PANES {
        rt.update(|app, act| app.open_pane(act, pane));
        // What opening a pane asks for (loads on other threads, row building, the first
        // layouts, its notices) is not idle work: wait until nothing has drawn for a while.
        let quiet_for = if pane == Pane::Terminal {
            SHELL_QUIET_FOR
        } else {
            QUIET_FOR
        };
        let mut last = Instant::now();
        let mut still = 0;
        for _ in 0..WARM_STEPS {
            // A pane may open with the cursor in a field, where it blinks for as long as it is
            // there: that is the caret's, and it would hide what the pane itself does.
            if rt.blink_delay().is_some() {
                rt.blur();
            }
            if step(&mut rt, dt) || !rt.state().toasts.shown().is_empty() {
                last = Instant::now();
                still = 0;
            } else {
                still += 1;
            }
            // Quiet is: no timer waits (a one-shot, like Repeater's save, is run out, not
            // guessed at), nothing drew for a few simulated seconds, and no thread called back
            // for a while of the wall clock.
            if rt.timer_delay().is_none() && still >= QUIET_STEPS && last.elapsed() > quiet_for {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        let before = rt.stats();
        let mut frames = 0;
        for _ in 0..(SECONDS * STEPS_PER_SECOND) {
            frames += u64::from(step(&mut rt, dt));
        }
        let after = rt.stats();
        let views = after.views_run - before.views_run;
        let layouts = after.layouts_run - before.layouts_run;
        println!("{pane:?}: {views} views, {layouts} layouts, {frames} frames in {SECONDS} s");
        if views > MOST_VIEWS || layouts > MOST_LAYOUTS || frames > MOST_FRAMES {
            noisy.push(format!(
                "{pane:?}: {views} views, {layouts} layouts, {frames} frames"
            ));
        }
    }
    assert!(
        noisy.is_empty(),
        "idle for {SECONDS} s with a pane open, but:\n{}",
        noisy.join("\n")
    );
}
