//! Workflows & Suites pane (Wave 3 scaffold).
use crate::{App, ui};
use weft::{Act, Cx, El};

#[derive(Default)]
pub struct State;

pub fn opened(_app: &mut App, _act: &mut Act) {}
pub fn view(_app: &App, cx: &Cx) -> El<App> {
    ui::empty_state(cx, "workflows-empty", "Workflows & Suites", None, None)
}
