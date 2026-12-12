//! The panes a tab can hold, and dispatch from the shell to each pane's module.

pub mod history;
pub mod intercept;
pub mod repeater;
pub mod settings;

use weft::{Act, Cx, El, FileChoice, Icon};

use crate::App;
use crate::shell::icons;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Pane {
    History,
    Intercept,
    Repeater,
    Settings,
}

impl Pane {
    /// React's `PANE_CATALOG` order, as the + menu and the palette list them.
    pub const ALL: [Pane; 4] = [
        Pane::History,
        Pane::Intercept,
        Pane::Repeater,
        Pane::Settings,
    ];

    /// Stable id: element keys (`shell-island-<id>`) and palette command ids.
    pub fn id(self) -> &'static str {
        match self {
            Pane::History => "history",
            Pane::Intercept => "intercept",
            Pane::Repeater => "repeater",
            Pane::Settings => "settings",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Pane::History => "HTTP History",
            Pane::Intercept => "Intercept",
            Pane::Repeater => "Repeater",
            Pane::Settings => "Settings",
        }
    }

    /// React's `PANE_ICONS`.
    pub fn icon(self) -> Icon {
        match self {
            Pane::History => icons::pulse_2(),
            Pane::Intercept => icons::pause_circle(),
            Pane::Repeater => icons::repeat(),
            Pane::Settings => icons::settings(),
        }
    }

    /// The chord that opens it, as shown in menus.
    pub fn shortcut(self) -> &'static str {
        match self {
            Pane::History => "⌘1",
            Pane::Intercept => "⌘2",
            Pane::Repeater => "⌘3",
            Pane::Settings => "⌘,",
        }
    }

    /// The pane with this [`Pane::id`].
    pub fn from_id(id: &str) -> Option<Pane> {
        Pane::ALL.into_iter().find(|p| p.id() == id)
    }
}

/// The pane's body: the shell draws its island and header around it.
pub fn view(pane: Pane, app: &App, cx: &Cx) -> El<App> {
    match pane {
        Pane::History => history::view(app, cx),
        Pane::Intercept => intercept::view(app, cx),
        Pane::Repeater => repeater::view(app, cx),
        Pane::Settings => settings::view(app, cx),
    }
}

/// Runs when the pane comes into view: its tab becomes active, or it is split into one.
pub fn opened(pane: Pane, app: &mut App, act: &mut Act) {
    match pane {
        Pane::History => history::opened(app, act),
        Pane::Intercept => intercept::opened(app, act),
        Pane::Repeater => repeater::opened(app, act),
        Pane::Settings => settings::opened(app, act),
    }
}

/// A file panel answered; its tag starts with the key prefix of the pane that asked.
pub fn on_file_choice(app: &mut App, act: &mut Act, choice: &FileChoice) {
    if choice.tag.starts_with("settings-") {
        settings::on_file_choice(app, act, choice);
    }
}
