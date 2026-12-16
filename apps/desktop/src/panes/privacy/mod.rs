//! Privacy & DSAR: where personal data sits in the traffic this workspace has captured, the
//! records of processing built from it, the data-subject requests and their deadlines, and
//! the files that report them.
//!
//! - **Inventory**: data categories by host, from the scan, with the purpose, lawful basis,
//!   retention and recipient the person adds; and the lineage analyzer for data surfaces.
//! - **PII in traffic**: a scan of the stored exchanges, off the UI thread, resumable and
//!   cancellable, listing where each kind of personal data sits, with the match marked in its
//!   exchange; and the pre-consent tracker audit.
//! - **Requests**: a tracker for access, erasure, rectification, portability and objection
//!   requests, with the deadline each regime sets and the erasure check as a step.
//! - **Exports**: records of processing and the request log as CSV or JSON, and the evidence
//!   packs, saved as reports.
//!
//! Nothing is seeded: a pane with nothing in it says so and offers demo data, which lives in
//! memory only and is never saved. A personal value is never kept: matches are masked
//! ([`model::mask`]) in the table, in what is saved, and in every file.

mod evidence;
mod exports;
mod inventory;
mod lineage;
mod model;
mod requests;
mod samples;
mod scan;
mod store;
mod table;
mod traffic;

#[cfg(test)]
mod tests;

use weft::{Act, Cx, El, col};

use self::model::{Date, Saved};
use self::store::{SAVED_KEY, Writer};
use crate::App;
use crate::host::now_ms;
use crate::panes::editor;
use crate::ui::{self, Kind};

const TAB_LABELS: [&str; 4] = ["Inventory", "PII in traffic", "Requests", "Exports"];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Tab {
    #[default]
    Inventory,
    Traffic,
    Requests,
    Exports,
}

impl Tab {
    fn index(self) -> usize {
        self as usize
    }

    fn from_index(i: usize) -> Tab {
        match i {
            1 => Tab::Traffic,
            2 => Tab::Requests,
            3 => Tab::Exports,
            _ => Tab::Inventory,
        }
    }
}

/// Whether the saved rules and the last scan have been read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
enum Ready {
    #[default]
    No,
    Loading,
    Yes,
    Failed(String),
}

#[derive(Default)]
pub struct State {
    ready: Ready,
    wrap_read: bool,
    tab: Tab,
    /// Demo data is on: what shows is not from this workspace and is not saved.
    demo: bool,
    /// What was there before the demo, put back when it is cleared.
    backup: Option<Box<(Saved, traffic::Results)>>,
    saved: Saved,
    /// Moves with every change of `saved`, for what is built from it.
    saved_rev: u64,
    saved_writer: Writer,
    traffic: traffic::State,
    inventory: inventory::State,
    requests: requests::State,
    exports: exports::State,
    lineage: lineage::State,
}

/// Today's date in UTC, which is what a request's deadline counts from.
fn today() -> Date {
    Date::from_ms(now_ms())
}

/// `saved` changed: what is built from it is made again, and it is written to the workspace
/// (unless it is demo data).
fn saved_changed(app: &mut App) {
    app.privacy.saved_rev += 1;
    if !app.privacy.demo {
        app.privacy
            .saved_writer
            .write(app, SAVED_KEY, &app.privacy.saved);
    }
}

// ---- Demo data ----------------------------------------------------------------------------

/// Fills the pane with demo data: scan results and requests in memory, flagged so the pane
/// says what they are, and put away again by [`clear_demo`].
fn load_demo(app: &mut App) {
    let st = &mut app.privacy;
    if st.demo || st.traffic.phase() != traffic::Phase::Idle {
        return;
    }
    let now = now_ms();
    let today = today();
    let before = (
        std::mem::take(&mut st.saved),
        std::mem::take(&mut st.traffic.results),
    );
    st.backup = Some(Box::new(before));
    st.demo = true;
    st.saved.requests = samples::demo_requests(today);
    st.saved.next_id = u32::try_from(st.saved.requests.len()).unwrap_or(0) + 1;
    st.traffic.results = traffic::Results::demo(samples::demo_groups(now));
    st.traffic.reset_choice();
    st.requests.reset_choice();
    st.saved_rev += 1;
}

/// Puts back what was there before the demo.
fn clear_demo(app: &mut App) {
    let st = &mut app.privacy;
    if !st.demo {
        return;
    }
    st.demo = false;
    if let Some(before) = st.backup.take() {
        let (saved, mut results) = *before;
        results.rev = st.traffic.results.rev + 1;
        st.saved = saved;
        st.traffic.results = results;
    }
    st.traffic.reset_choice();
    st.requests.reset_choice();
    st.inventory.reset_choice();
    st.saved_rev += 1;
}

/// The strip that says the pane shows demo data, with the way out.
fn demo_banner(cx: &Cx) -> El<App> {
    ui::tool::note(
        cx,
        "privacy-demo",
        "Demo data. None of it comes from your traffic, and none of it is saved.",
        Some(
            ui::button(cx, "privacy-demo-clear", "Clear demo data", Kind::Quiet)
                .on_press(|app: &mut App, _| clear_demo(app))
                .build(cx),
        ),
    )
}

// ---- Loading ------------------------------------------------------------------------------

fn load(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    app.privacy.ready = Ready::Loading;
    app.spawn(host.privacy_load(), |app, _, result| {
        let st = &mut app.privacy;
        match result {
            Ok((saved, scan)) => {
                st.saved = saved;
                st.traffic.results = traffic::Results::from_saved(scan);
                st.saved_rev += 1;
                st.ready = Ready::Yes;
            }
            Err(e) => st.ready = Ready::Failed(e),
        }
    });
}

// ---- Entry points -------------------------------------------------------------------------

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<super::SubTab> {
    let mut tabs = super::sections("privacy-tabs", TAB_LABELS, app.privacy.tab.index());
    let open = app
        .privacy
        .saved
        .requests
        .iter()
        .filter(|r| r.closed_on.is_none())
        .count();
    if let Some(tab) = tabs.get_mut(Tab::Requests.index()) {
        tab.count = (open > 0).then_some(open);
    }
    tabs
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.privacy.tab = Tab::from_index(index);
}

/// The island header's actions: every tab has its own toolbar, so the header has none.
pub fn header_actions(_app: &App, _cx: &Cx) -> Vec<El<App>> {
    Vec::new()
}

/// The pane was shown: read what it keeps, once.
pub fn opened(app: &mut App, _act: &mut Act) {
    if !app.privacy.wrap_read {
        app.privacy.wrap_read = true;
        editor::pair::load_wrap(app, |s| &mut s.privacy.traffic.pair);
    }
    if app.privacy.ready == Ready::No {
        load(app);
    }
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let st = &app.privacy;
    let body = match &st.ready {
        Ready::Yes => match st.tab {
            Tab::Inventory => inventory::view(app, cx),
            Tab::Traffic => traffic::view(app, cx),
            Tab::Requests => requests::view(app, cx),
            Tab::Exports => exports::view(app, cx),
        },
        Ready::Failed(e) => ui::error_state(cx, "privacy-load", e, |app: &mut App, _| load(app)),
        Ready::No | Ready::Loading => {
            ui::loading_state(cx, "privacy-loading", "Reading the privacy records…")
        }
    };
    col()
        .key("privacy-root")
        .w_full()
        .h_full()
        .child(body)
        .children(requests::dialog(app, cx))
        .children(exports::overwrite_dialog(app, cx))
}
