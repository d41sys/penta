//! Dashboard (Analytics & Logs) pane (Wave 3 scaffold).
use crate::{App, ui};
use penta_core::WorkspaceEvent;
use weft::{Act, Cx, El};

#[derive(Default)]
pub struct State;

pub fn opened(_app: &mut App, _act: &mut Act) {}
pub fn on_event(_app: &mut App, _act: &mut Act, _ev: &WorkspaceEvent) {}
pub fn view(_app: &App, cx: &Cx) -> El<App> {
    ui::empty_state(cx, "dashboard-empty", "Analytics & Logs", None, None)
}
