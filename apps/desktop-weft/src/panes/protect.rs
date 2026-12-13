//! Protection, Posture, Blue Incidents & Static RE pane (Wave 3 scaffold).
use crate::{App, ui};
use weft::{Act, Cx, El, FileChoice};

#[derive(Default)]
pub struct State;

pub fn opened(_app: &mut App, _act: &mut Act) {}
pub fn on_file_choice(_app: &mut App, _act: &mut Act, _choice: &FileChoice) {}
pub fn view(_app: &App, cx: &Cx) -> El<App> {
    ui::empty_state(cx, "protect-empty", "Protect & Vault", None, None)
}
