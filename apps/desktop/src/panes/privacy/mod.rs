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

use weft::kit::MenuOption;
use weft::{Act, Builtin, Cx, El, col};

pub(crate) use self::model::Date;
use self::model::Saved;
use self::store::{SAVED_KEY, Writer};
use crate::App;
use crate::host::now_ms;
use crate::panes::editor;
use ui::{self};

const TAB_KEYS: [&str; 4] = [
    "privacy.tab.inventory",
    "privacy.tab.traffic",
    "privacy.tab.requests",
    "privacy.tab.exports",
];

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
    /// The folded view choice of a narrow header is open.
    view_menu: bool,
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

/// The quiet line that says the pane shows demo data; the way out is in the header's More.
fn demo_line(cx: &Cx) -> El<App> {
    ui::tool::note(cx, "privacy-demo", cx.text("privacy.demo_note"), None)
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
pub fn subtabs(app: &App) -> Vec<ui::SubTab> {
    let labels = TAB_KEYS.map(|key| app.text(key));
    let mut tabs = super::sections(
        "privacy-tabs",
        labels.iter().map(String::as_str),
        app.privacy.tab.index(),
    );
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

/// The island header's tools: what the chosen tab searches, filters and runs.
pub fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let st = &app.privacy;
    let tools = ui::header_tools("privacy-toolbar");
    if st.ready != Ready::Yes {
        return tools;
    }
    let mut tools = match st.tab {
        Tab::Inventory => inventory::header_tools(app, cx, tools),
        Tab::Traffic => traffic::header_tools(app, cx, tools),
        Tab::Requests => requests::header_tools(app, cx, tools),
        Tab::Exports => exports::header_tools(app, cx, tools),
    };
    if st.demo {
        tools = tools.more(
            MenuOption::new(cx.text("privacy.clear_demo"))
                .icon(Builtin::Trash)
                .on_press(|app: &mut App, _| clear_demo(app)),
        );
    }
    tools
}

/// The two-way choice of a tab that has two views, as a header control with its width.
fn view_switch(
    app: &App,
    cx: &Cx,
    key: &str,
    labels: [&str; 2],
    second: bool,
    choose: fn(&mut App, bool),
) -> (El<App>, f32) {
    let t = cx.theme();
    // Beside the sub-tabs, the search and the primary, two segments do not fit a narrow pane.
    let narrow = app.pane_width(cx, super::Pane::Privacy) < 1100.0;
    let widths = labels.iter().map(|l| ui::control_w(t, l, false));
    let width = if narrow {
        widths.fold(0.0, f32::max) + ui::Tokens::of(t).icon
    } else {
        widths.sum::<f32>() + ui::space::SM
    };
    let size = if narrow {
        ui::Size::Compact
    } else {
        ui::Size::Regular
    };
    let seg = ui::segmented(key, cx.text("privacy.what_to_show"), labels)
        .chrome()
        .selected(Some(usize::from(second)))
        .on_select(move |app: &mut App, _, i| {
            app.privacy.view_menu = false;
            choose(app, i == 1);
        })
        .fold(size, app.privacy.view_menu, |app: &mut App, open| {
            app.privacy.view_menu = open;
        })
        .build(cx);
    (seg, width)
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
            ui::loading_state(cx, "privacy-loading", cx.text("privacy.reading"))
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
