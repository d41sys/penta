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

use ui::{Tokens, space};
use weft::{Act, Builtin, Cx, El, col};

pub use model::State;
pub(super) use model::today;

use self::model::Tab;
use crate::App;
use crate::panes::Pane;
use ui::{self, Size};

pub(super) const PANE: Pane = Pane::PolicyGrc;

pub fn subtabs(app: &App) -> Vec<ui::SubTab> {
    super::sections(
        "policy-grc-tabs",
        Tab::ALL.map(Tab::label),
        app.policy_grc.tab.index(),
    )
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    if let Some(&tab) = Tab::ALL.get(index) {
        model::select_tab(app, tab);
    }
}

/// The island header's actions.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    match app.policy_grc.tab {
        Tab::Controls => vec![
            ui::chrome_button("policy-grc-import", "Import catalogue", Builtin::Plus)
                .on_press(|s: &mut App, _| controls::open_import(s))
                .build(cx),
        ],
        Tab::Checks => checks::header_actions(app, cx),
        _ => Vec::new(),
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

/// Under this width a toolbar of selects and a search field takes two rows.
const TWO_ROWS_BELOW: f32 = 800.0;

fn two_rows(width: f32) -> bool {
    width < TWO_ROWS_BELOW
}

/// What the second toolbar row takes from the body when [`two_rows`].
fn extra_bar_h(cx: &Cx, width: f32) -> f32 {
    if two_rows(width) {
        let tk = Tokens::of(cx.theme());
        tk.control_h + 2.0 * space::SM
    } else {
        0.0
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
