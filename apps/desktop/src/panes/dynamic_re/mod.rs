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
use ui::{self, Size};

const TAB_KEYS: [&str; 7] = [
    "dynamic_re.tab.sessions",
    "dynamic_re.tab.results",
    "dynamic_re.tab.crashes",
    "dynamic_re.tab.observer",
    "dynamic_re.tab.protocols",
    "dynamic_re.tab.firmware",
    "dynamic_re.tab.toolchain",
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
pub fn subtabs(app: &App) -> Vec<ui::SubTab> {
    let labels = TAB_KEYS.map(|key| app.text(key));
    super::sections(
        "dynamic-re-tabs",
        labels.iter().map(String::as_str),
        app.dynamic_re.tab.index(),
    )
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.dynamic_re.tab = Tab::from_index(index);
}

/// The island header's tools (`panes::header_actions`).
pub fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let tools = ui::header_tools("dynamic-re-tools");
    match app.dynamic_re.tab {
        Tab::Results => results::header_tools(app, cx, tools),
        Tab::Crashes => crash::header_tools(app, cx, tools),
        Tab::Protocols => protocols::header_tools(app, cx, tools),
        _ => tools,
    }
}

/// A split of this pane filling `span` (stacked when compact), its divider kept in the pane's
/// state.
fn place(app: &App, cx: &Cx, key: &'static str, span: (f32, f32)) -> ui::Split {
    ui::split(
        key,
        cx.text("dynamic_re.resize"),
        &app.dynamic_re.splits.get(key),
        span,
    )
    .stack(app.pane_size(cx, Pane::DynamicRe) == Size::Compact)
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let span = app.body_box(cx, Pane::DynamicRe);
    let body = match app.dynamic_re.tab {
        Tab::Sessions => session::view(app, cx, span),
        Tab::Results => results::view(app, cx, span),
        Tab::Crashes => crash::view(app, cx, span),
        Tab::Observer => observer::view(app, cx, span),
        Tab::Protocols => protocols::view(app, cx),
        Tab::Firmware => firmware::view(app, cx, span),
        Tab::Toolchain => toolchain::view(app, cx, span),
    };
    col().key("dynamic-re-root").w_full().h_full().child(body)
}
