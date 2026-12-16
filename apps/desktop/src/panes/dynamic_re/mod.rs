//! Dynamic RE & Protocols.
//!
//! Dynamic analysis from an app that is not root, has no Apple entitlement and leaves SIP on:
//! the capability table says what works and what does not, the session builder makes the exact
//! command for a tool that is installed and puts it at the Terminal prompt (Penta never runs or
//! attaches itself), and the output comes back through Results as a table. Crash triage and
//! the Observer's scripts work from what the user pastes. Protocols is its own module.

mod build;
mod caps;
mod crash;
mod firmware;
mod observer;
mod results;
mod session;
mod toolchain;
mod trace;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod live;

use weft::{Act, Cx, El, col};

use crate::App;
use crate::panes::{Pane, protocols};
use crate::ui::{self, Size};

const TAB_LABELS: [&str; 7] = [
    "Sessions",
    "Results",
    "Crash triage",
    "Observer",
    "Protocols",
    "Firmware",
    "Toolchain",
];

/// The least width that keeps a form row's label and a 208-wide control on one line, with the
/// gap and the side insets.
const FORM_MIN_W: f32 = ui::form::LABEL_MIN_W + 208.0 + 48.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Tab {
    #[default]
    Sessions,
    Results,
    Crashes,
    Observer,
    Protocols,
    Firmware,
    Toolchain,
}

impl Tab {
    const ALL: [Tab; 7] = [
        Tab::Sessions,
        Tab::Results,
        Tab::Crashes,
        Tab::Observer,
        Tab::Protocols,
        Tab::Firmware,
        Tab::Toolchain,
    ];

    fn index(self) -> usize {
        Self::ALL.iter().position(|t| *t == self).unwrap_or(0)
    }

    fn from_index(i: usize) -> Self {
        Self::ALL.get(i).copied().unwrap_or_default()
    }
}

#[derive(Default)]
pub struct State {
    loaded: bool,
    tab: Tab,
    pub protocols: protocols::State,
    installed: caps::Installed,
    session: session::State,
    results: results::State,
    crash: crash::State,
    observer: observer::State,
    firmware: firmware::State,
    toolchain: toolchain::State,
    /// Where each split's divider was left.
    splits: ui::Splits,
}

/// Looks the tools up on PATH, off the UI thread.
fn probe_tools(app: &mut App) {
    app.dynamic_re.installed.clear();
    app.spawn(
        async {
            tokio::task::spawn_blocking(caps::Installed::probe)
                .await
                .unwrap_or_default()
        },
        |app, _, found| app.dynamic_re.installed.set(found),
    );
}

pub fn opened(app: &mut App, act: &mut Act) {
    protocols::opened(app, act);
    if app.dynamic_re.loaded {
        return;
    }
    app.dynamic_re.loaded = true;
    probe_tools(app);
    toolchain::refresh(app);
    results::list_files(app);
}

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<super::SubTab> {
    super::sections("dynamic-re-tabs", TAB_LABELS, app.dynamic_re.tab.index())
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.dynamic_re.tab = Tab::from_index(index);
}

/// The island header's actions (`panes::header_actions`).
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    match app.dynamic_re.tab {
        Tab::Protocols => protocols::header_actions(app, cx),
        _ => Vec::new(),
    }
}

/// A split of this pane filling `span` (stacked when compact), its divider kept in the pane's
/// state.
fn place(app: &App, cx: &Cx, key: &'static str, span: (f32, f32)) -> ui::Split {
    ui::split(
        key,
        "Resize the two sides",
        &app.dynamic_re.splits.get(key),
        span,
    )
    .stack(app.pane_size(cx, Pane::DynamicRe) == Size::Compact)
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let pane_w = app.pane_width(cx, Pane::DynamicRe);
    let under_bar = app.body_span(cx, Pane::DynamicRe);
    // A tab with no toolbar gives its split the toolbar's room too.
    let tk = ui::Tokens::of(cx.theme());
    let whole = (
        under_bar.0,
        under_bar.1 + tk.control_h + 2.0 * ui::space::SM,
    );
    let (bar, body) = match app.dynamic_re.tab {
        Tab::Sessions => (None, session::view(app, cx, whole)),
        Tab::Results => (
            Some(results::toolbar(app, cx, pane_w)),
            results::view(app, cx, under_bar),
        ),
        Tab::Crashes => (
            Some(crash::toolbar(app, cx, pane_w)),
            crash::view(app, cx, under_bar),
        ),
        Tab::Observer => (None, observer::view(app, cx, whole)),
        Tab::Protocols => (None, protocols::view(app, cx, pane_w)),
        Tab::Firmware => (None, firmware::view(app, cx, whole)),
        Tab::Toolchain => (None, toolchain::view(app, cx, whole)),
    };
    let mut root = col().key("dynamic-re-root").w_full().h_full();
    if let Some(bar) = bar {
        root = root.child(bar);
    }
    root.child(body)
}
