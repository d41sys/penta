//! Policy & GRC: record, per workspace, what is in place for each control of a framework, link
//! the evidence, see the gaps and export the result. Checks keeps the audit, abuse-control,
//! drift, vendor, maturity and attestation tools.
//!
//! - Controls: the open framework's catalogue beside the chosen control's status, owner,
//!   review date, note and evidence.
//! - Evidence: what can be linked (findings, scans, History exchanges, workspace files).
//! - Gaps: applicable controls that fall short, filtered by framework family and kind of gap.
//! - Export: OSCAL assessment results, CSV and a Markdown report, saved to the workspace's
//!   reports.
//! - Checks: the engines the pane had before it knew a catalogue.
//!
//! The catalogues are in `domain::grc`; the workspace's answers are stored in its
//! key-value table, so another workspace starts empty.

mod checks;
mod controls;
mod evidence;
mod export;
mod gaps;
mod host;
mod model;
#[cfg(test)]
mod tests;

use weft::{Act, Cx, El, col};

pub use model::State;
pub(super) use model::today;

use self::model::Tab;
use crate::App;
use crate::panes::Pane;
use ui::{self, Size};

pub(super) const PANE: Pane = Pane::PolicyGrc;

pub fn subtabs(app: &App) -> Vec<ui::SubTab> {
    let labels = Tab::ALL.map(|tab| app.text(tab.key()));
    super::sections(
        "policy-grc-tabs",
        labels.iter().map(String::as_str),
        app.policy_grc.tab.index(),
    )
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    if let Some(&tab) = Tab::ALL.get(index) {
        model::select_tab(app, tab);
    }
}

/// The island header's tools: what the chosen section finds, filters and does.
pub fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let tools = ui::header_tools("policy-grc-toolbar");
    let st = &app.policy_grc;
    // Checks read pasted input, not the workspace.
    if st.tab != Tab::Checks && st.load != model::Load::Ready {
        return tools;
    }
    match st.tab {
        Tab::Controls => controls::header_tools(app, cx, tools),
        Tab::Evidence => evidence::header_tools(app, cx, tools),
        Tab::Gaps => gaps::header_tools(app, cx, tools),
        Tab::Export => export::header_tools(app, cx, tools),
        Tab::Checks => checks::header_tools(app, cx, tools),
    }
}

/// The tag of the native open panel Import asks for.
pub(super) const FILE_TAG: &str = "grc-open-file";

/// The file the open panel chose is imported; no file (cancelled) changes nothing.
pub fn on_file_choice(app: &mut App, _act: &mut Act, choice: &weft::FileChoice) {
    if choice.tag != FILE_TAG {
        return;
    }
    if let Some(path) = choice.paths.first() {
        app.policy_grc.import = Some(model::Import {
            path: path.display().to_string(),
            ..model::Import::default()
        });
        model::import(app);
    }
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let width = app.pane_width(cx, PANE);
    let size: Size = app.pane_size(cx, PANE);
    let body = match app.policy_grc.tab {
        Tab::Controls => controls::view(app, cx, size, width),
        Tab::Evidence => evidence::view(app, cx, size, width),
        Tab::Gaps => gaps::view(app, cx, width),
        Tab::Export => export::view(app, cx, width),
        Tab::Checks => checks::view(app, cx),
    };
    col().key("policy-grc-root").w_full().h_full().child(body)
}

pub fn opened(app: &mut App, _act: &mut Act) {
    model::opened(app);
}
