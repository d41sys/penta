//! The panes a tab can hold, and dispatch from the shell to each pane's module.

pub mod agent;
pub mod authz;
pub mod bench;
pub mod blue_crypto;
pub mod code_review;
pub mod collaborator;
pub mod comparer;
pub mod dashboard;
pub mod decoder;
pub mod dynamic_re;
pub mod extensions;
pub mod findings;
pub mod graph;
pub mod history;
pub mod intercept;
pub mod intruder;
pub mod logger;
pub mod notes;
pub mod organizer;
pub mod poc;
pub mod policy_grc;
pub mod privacy;
pub mod protect;
pub mod repeater;
pub mod scans;
pub mod sequencer;
pub mod sessions;
pub mod settings;
pub mod sitemap;
pub mod terminal;
pub mod tools;
pub mod websockets;
pub mod workflows;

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
    Sessions,
    Authz,
    Collaborator,
    Poc,
    Scans,
    Dashboard,
    Findings,
    Graph,
    Workflows,
    Protect,
    Agent,
    Tools,
    Extensions,
    Notes,
    Terminal,
    Settings,
    CodeReview,
    Bench,
    DynamicRe,
    BlueCrypto,
    Privacy,
    PolicyGrc,
}

impl Pane {
    /// Stable catalog order for the + menu and palette.
    /// History (0), Intercept (1), Repeater (2) stay first to keep existing shortcut/menu indices stable.
    pub const ALL: [Pane; 33] = [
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
        Pane::Sessions,
        Pane::Authz,
        Pane::Collaborator,
        Pane::Poc,
        Pane::Scans,
        Pane::Dashboard,
        Pane::Findings,
        Pane::Graph,
        Pane::Workflows,
        Pane::Protect,
        Pane::Agent,
        Pane::Tools,
        Pane::Extensions,
        Pane::Notes,
        Pane::Terminal,
        Pane::Settings,
        Pane::CodeReview,
        Pane::Bench,
        Pane::DynamicRe,
        Pane::BlueCrypto,
        Pane::Privacy,
        Pane::PolicyGrc,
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
            Pane::Sessions => "sessions",
            Pane::Authz => "authz",
            Pane::Collaborator => "collaborator",
            Pane::Poc => "poc",
            Pane::Scans => "scans",
            Pane::Dashboard => "dashboard",
            Pane::Findings => "findings",
            Pane::Graph => "graph",
            Pane::Workflows => "workflows",
            Pane::Protect => "protect",
            Pane::Agent => "agent",
            Pane::Tools => "tools",
            Pane::Extensions => "extensions",
            Pane::Notes => "notes",
            Pane::Terminal => "terminal",
            Pane::Settings => "settings",
            Pane::CodeReview => "code-review",
            Pane::Bench => "bench",
            Pane::DynamicRe => "dynamic-re",
            Pane::BlueCrypto => "blue-crypto",
            Pane::Privacy => "privacy",
            Pane::PolicyGrc => "policy-grc",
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
            Pane::Sessions => "Session Rules",
            Pane::Authz => "Authorization",
            Pane::Collaborator => "Collaborator",
            Pane::Poc => "CSRF & Clickjacking PoC",
            Pane::Scans => "Scans",
            Pane::Dashboard => "Analytics & Logs",
            Pane::Findings => "Findings",
            Pane::Graph => "Attack Graph",
            Pane::Workflows => "Workflows & Suites",
            Pane::Protect => "Protect & Vault",
            Pane::Agent => "Agent & Mentor",
            Pane::Tools => "Tools & Guides",
            Pane::Extensions => "Extensions",
            Pane::Notes => "Notes & Files",
            Pane::Terminal => "Terminal",
            Pane::Settings => "Settings",
            Pane::CodeReview => "Code Review",
            Pane::Bench => "Bench & Eval",
            Pane::DynamicRe => "Dynamic RE & Protocols",
            Pane::BlueCrypto => "Crypto & Blue Ops",
            Pane::Privacy => "Privacy & DSAR",
            Pane::PolicyGrc => "Policy & GRC",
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
            Pane::Sessions => Builtin::KeyRound.icon(),
            Pane::Authz => Builtin::Lock.icon(),
            Pane::Collaborator => Builtin::Zap.icon(),
            Pane::Poc => Builtin::FlaskConical.icon(),
            Pane::Scans => Builtin::Compass.icon(),
            Pane::Dashboard => Builtin::ChartLine.icon(),
            Pane::Findings => Builtin::Bug.icon(),
            Pane::Graph => Builtin::Layers.icon(),
            Pane::Workflows => Builtin::ListChecks.icon(),
            Pane::Protect => Builtin::Shield.icon(),
            Pane::Agent => Builtin::Bot.icon(),
            Pane::Tools => Builtin::Wrench.icon(),
            Pane::Extensions => Builtin::Blocks.icon(),
            Pane::Notes => Builtin::BookOpen.icon(),
            Pane::Terminal => Builtin::SquareTerminal.icon(),
            Pane::Settings => icons::settings(),
            Pane::CodeReview => Builtin::CodeXml.icon(),
            Pane::Bench => Builtin::ChartLine.icon(),
            Pane::DynamicRe => Builtin::Cube.icon(),
            Pane::BlueCrypto => Builtin::Shield.icon(),
            Pane::Privacy => Builtin::Lock.icon(),
            Pane::PolicyGrc => Builtin::ListChecks.icon(),
        }
    }

    /// The chord that opens it, as shown in menus.
    pub fn shortcut(self) -> Option<&'static str> {
        match self {
            Pane::History => Some("⌘1"),
            Pane::Intercept => Some("⌘2"),
            Pane::Repeater => Some("⌘3"),
            Pane::Findings => Some("⌘4"),
            Pane::Graph => Some("⌘5"),
            Pane::Agent => Some("⌘6"),
            Pane::Tools => Some("⌘7"),
            Pane::Notes => Some("⌘8"),
            Pane::Terminal => Some("⌘T"),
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
        Pane::Sessions => sessions::view(app, cx),
        Pane::Authz => authz::view(app, cx),
        Pane::Collaborator => collaborator::view(app, cx),
        Pane::Poc => poc::view(app, cx),
        Pane::Scans => scans::view(app, cx),
        Pane::Dashboard => dashboard::view(app, cx),
        Pane::Findings => findings::view(app, cx),
        Pane::Graph => graph::view(app, cx),
        Pane::Workflows => workflows::view(app, cx),
        Pane::Protect => protect::view(app, cx),
        Pane::Agent => agent::view(app, cx),
        Pane::Tools => tools::view(app, cx),
        Pane::Extensions => extensions::view(app, cx),
        Pane::Notes => notes::view(app, cx),
        Pane::Terminal => terminal::view(app, cx),
        Pane::Settings => settings::view(app, cx),
        Pane::CodeReview => code_review::view(app, cx),
        Pane::Bench => bench::view(app, cx),
        Pane::DynamicRe => dynamic_re::view(app, cx),
        Pane::BlueCrypto => blue_crypto::view(app, cx),
        Pane::Privacy => privacy::view(app, cx),
        Pane::PolicyGrc => policy_grc::view(app, cx),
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
        Pane::Sessions => sessions::opened(app, act),
        Pane::Authz => authz::opened(app, act),
        Pane::Collaborator => collaborator::opened(app, act),
        Pane::Poc => poc::opened(app, act),
        Pane::Scans => scans::opened(app, act),
        Pane::Dashboard => dashboard::opened(app, act),
        Pane::Findings => findings::opened(app, act),
        Pane::Graph => graph::opened(app, act),
        Pane::Workflows => workflows::opened(app, act),
        Pane::Protect => protect::opened(app, act),
        Pane::Agent => agent::opened(app, act),
        Pane::Tools => tools::opened(app, act),
        Pane::Extensions => extensions::opened(app, act),
        Pane::Notes => notes::opened(app, act),
        Pane::Terminal => terminal::opened(app, act),
        Pane::Settings => settings::opened(app, act),
        Pane::CodeReview => code_review::opened(app, act),
        Pane::Bench => bench::opened(app, act),
        Pane::DynamicRe => dynamic_re::opened(app, act),
        Pane::BlueCrypto => blue_crypto::opened(app, act),
        Pane::Privacy => privacy::opened(app, act),
        Pane::PolicyGrc => policy_grc::opened(app, act),
    }
}

/// Dispatches workspace bus events to every pane that listens for live updates.
pub fn on_event(app: &mut App, act: &mut Act, ev: &WorkspaceEvent) {
    history::on_event(app, act, ev);
    intercept::on_event(app, act, ev);
    sitemap::on_event(app, act, ev);
    websockets::on_event(app, act, ev);
    logger::on_event(app, act, ev);
    authz::on_event(app, act, ev);
    collaborator::on_event(app, act, ev);
    dashboard::on_event(app, act, ev);
    findings::on_event(app, act, ev);
    agent::on_event(app, act, ev);
    settings::on_event(app, act, ev);
}

/// The event bus dropped events before the UI read them: what the panes keep live from it is
/// read again, so no row or count stays as the dropped events left it.
pub fn on_lag(app: &mut App) {
    history::on_lag(app);
    logger::on_lag(app);
    sitemap::on_lag(app);
    intercept::refresh(app);
    findings::on_lag(app);
    dashboard::on_lag(app);
    settings::on_lag(app);
}

/// A file panel answered; its tag starts with the key prefix of the pane that asked.
pub fn on_file_choice(app: &mut App, act: &mut Act, choice: &FileChoice) {
    if choice.tag.starts_with("settings-") {
        settings::on_file_choice(app, act, choice);
    } else if choice.tag.starts_with("protect-") {
        protect::on_file_choice(app, act, choice);
    }
}
