//! Sequencer pane (Wave 1 scaffold).
use crate::{App, ui};
use weft::{Act, Cx, El};

#[derive(Default)]
pub struct State;

pub fn opened(_app: &mut App, _act: &mut Act) {}
pub fn view(_app: &App, cx: &Cx) -> El<App> {
    ui::empty_state(cx, "sequencer-empty", "Sequencer", None, None)
}
