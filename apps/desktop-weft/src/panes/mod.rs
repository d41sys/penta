//! The panes a tab can hold, and dispatch from the shell to each pane's module.

pub mod comparer;
pub mod decoder;
pub mod history;
pub mod intercept;
pub mod intruder;
pub mod logger;
pub mod organizer;
pub mod repeater;
pub mod sequencer;
pub mod settings;
pub mod sitemap;
pub mod websockets;

use penta_core::WorkspaceEvent;
use weft::{Act, Builtin, Cx, El, FileChoice, Icon};

use crate::App;
use crate::shell::icons;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Pane {
    History,
    Intercept,
    Repeater,
    SiteMap,
    WebSockets,
    Intruder,
    Decoder,
    Comparer,
    Sequencer,
    Logger,
    Organizer,
    Settings,
}

impl Pane {
    /// Stable catalog order for the + menu and palette.
    /// History (0), Intercept (1), Repeater (2) stay first to keep existing shortcut/menu indices stable.
    pub const ALL: [Pane; 12] = [
        Pane::History,
        Pane::Intercept,
        Pane::Repeater,
        Pane::SiteMap,
        Pane::WebSockets,
        Pane::Intruder,
        Pane::Decoder,
        Pane::Comparer,
        Pane::Sequencer,
        Pane::Logger,
        Pane::Organizer,
        Pane::Settings,
    ];

    /// Stable id: element keys (`shell-island-<id>`) and palette command ids.
    pub fn id(self) -> &'static str {
        match self {
            Pane::History => "history",
            Pane::Intercept => "intercept",
            Pane::Repeater => "repeater",
            Pane::SiteMap => "sitemap",
            Pane::WebSockets => "websockets",
            Pane::Intruder => "intruder",
            Pane::Decoder => "decoder",
            Pane::Comparer => "comparer",
            Pane::Sequencer => "sequencer",
            Pane::Logger => "logger",
            Pane::Organizer => "organizer",
            Pane::Settings => "settings",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Pane::History => "HTTP History",
            Pane::Intercept => "Intercept",
            Pane::Repeater => "Repeater",
            Pane::SiteMap => "Site Map",
            Pane::WebSockets => "WebSockets",
            Pane::Intruder => "Intruder",
            Pane::Decoder => "Decoder & JWT",
            Pane::Comparer => "Comparer",
            Pane::Sequencer => "Sequencer",
            Pane::Logger => "Logger",
            Pane::Organizer => "Organizer",
            Pane::Settings => "Settings",
        }
    }

    /// Icon shown in island headers and menus.
    pub fn icon(self) -> Icon {
        match self {
            Pane::History => icons::pulse_2(),
            Pane::Intercept => icons::pause_circle(),
            Pane::Repeater => icons::repeat(),
            Pane::SiteMap => icons::global(),
            Pane::WebSockets => icons::radio(),
            Pane::Intruder => icons::target(),
            Pane::Decoder => Builtin::CodeXml.icon(),
            Pane::Comparer => Builtin::GitFork.icon(),
            Pane::Sequencer => Builtin::TrendingUp.icon(),
            Pane::Logger => Builtin::List.icon(),
            Pane::Organizer => icons::folder_2(),
            Pane::Settings => icons::settings(),
        }
    }

    /// The chord that opens it, as shown in menus.
    pub fn shortcut(self) -> Option<&'static str> {
        match self {
            Pane::History => Some("⌘1"),
            Pane::Intercept => Some("⌘2"),
            Pane::Repeater => Some("⌘3"),
            Pane::Settings => Some("⌘,"),
            _ => None,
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
        Pane::SiteMap => sitemap::view(app, cx),
        Pane::WebSockets => websockets::view(app, cx),
        Pane::Intruder => intruder::view(app, cx),
        Pane::Decoder => decoder::view(app, cx),
        Pane::Comparer => comparer::view(app, cx),
        Pane::Sequencer => sequencer::view(app, cx),
        Pane::Logger => logger::view(app, cx),
        Pane::Organizer => organizer::view(app, cx),
        Pane::Settings => settings::view(app, cx),
    }
}

/// Runs when the pane comes into view: its tab becomes active, or it is split into one.
pub fn opened(pane: Pane, app: &mut App, act: &mut Act) {
    match pane {
        Pane::History => history::opened(app, act),
        Pane::Intercept => intercept::opened(app, act),
        Pane::Repeater => repeater::opened(app, act),
        Pane::SiteMap => sitemap::opened(app, act),
        Pane::WebSockets => websockets::opened(app, act),
        Pane::Intruder => intruder::opened(app, act),
        Pane::Decoder => decoder::opened(app, act),
        Pane::Comparer => comparer::opened(app, act),
        Pane::Sequencer => sequencer::opened(app, act),
        Pane::Logger => logger::opened(app, act),
        Pane::Organizer => organizer::opened(app, act),
        Pane::Settings => settings::opened(app, act),
    }
}

/// Dispatches workspace bus events to every pane that listens for live updates.
pub fn on_event(app: &mut App, act: &mut Act, ev: &WorkspaceEvent) {
    history::on_event(app, act, ev);
    intercept::on_event(app, act, ev);
    sitemap::on_event(app, act, ev);
    websockets::on_event(app, act, ev);
    logger::on_event(app, act, ev);
    settings::on_event(app, act, ev);
}

/// A file panel answered; its tag starts with the key prefix of the pane that asked.
pub fn on_file_choice(app: &mut App, act: &mut Act, choice: &FileChoice) {
    if choice.tag.starts_with("settings-") {
        settings::on_file_choice(app, act, choice);
    }
}
