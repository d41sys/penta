//! Regions stacked one over the other keep a divider the operator drags: the Collaborator's
//! payload over its interactions, and the narrow Repeater's request over its response.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use domain::init_workspace;
use weft::Runtime;
use weft::script::{Options, run};

use crate::App;

fn step(rt: &mut Runtime<App>, dir: &Path, source: &str) {
    let mut opts = Options::new("dividers", dir);
    opts.pictures = false;
    if let Err(e) = run(rt, source, &opts) {
        panic!("{e}\nin:\n{source}");
    }
}

/// Opens `pane` in a window `w` x `h` and drags `divider` down by `dy`; returns the divider's
/// top before and after, and the height of `region` before and after.
fn drag_down(
    pane: &str,
    size: (u32, u32),
    divider: &str,
    region: &str,
    dy: f32,
) -> ((f32, f32), (f32, f32)) {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("lab");
    init_workspace(&folder.join(".penta/workspace"), "lab", &[]).unwrap();
    let mut rt = Runtime::new(
        App::new(&folder, true),
        crate::view,
        (size.0 as f32, size.1 as f32),
        1.0,
        false,
    );
    crate::setup(&mut rt, true);
    step(
        &mut rt,
        dir.path(),
        &format!(
            "size {} {}\nkey k cmd\ntick 100\nsettle\ntype {pane}\ntick 100\nkey Enter\ntick 300\nsettle\n",
            size.0, size.1
        ),
    );
    let bar = rt.rect_of(divider).unwrap_or_else(|| panic!("{divider}"));
    let before = (bar.y, rt.rect_of(region).unwrap().h);
    let (x, y) = (bar.x + bar.w / 2.0, bar.y + bar.h / 2.0);
    step(
        &mut rt,
        dir.path(),
        &format!(
            "down {x} {y}\nmove {x} {}\nup {x} {}\ntick 100\nsettle\n",
            y + dy,
            y + dy
        ),
    );
    let bar = rt.rect_of(divider).unwrap();
    (before, (bar.y, rt.rect_of(region).unwrap().h))
}

#[test]
fn the_collaborator_payload_height_follows_its_divider() {
    let (before, after) = drag_down(
        "Collaborator",
        (1280, 800),
        "collaborator-top-split:divider",
        "collaborator-payload",
        40.0,
    );
    assert!(
        after.0 > before.0 + 30.0,
        "the divider moved: {before:?} {after:?}"
    );
    assert!(
        after.1 > before.1 + 30.0,
        "the payload grew: {before:?} {after:?}"
    );
}

#[test]
fn the_narrow_repeater_request_height_follows_its_divider() {
    let (before, after) = drag_down(
        "Repeater",
        (520, 800),
        "repeater-split:divider",
        "repeater-request",
        40.0,
    );
    assert!(
        after.0 > before.0 + 30.0,
        "the divider moved: {before:?} {after:?}"
    );
    assert!(
        after.1 > before.1 + 30.0,
        "the request grew: {before:?} {after:?}"
    );
}
