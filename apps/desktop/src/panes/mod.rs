//! The panes a tab can hold, and dispatch from the shell to each pane's module.

pub mod agent;
pub(crate) mod api_file;
pub mod authz;
pub mod bench;
pub mod blue_crypto;
pub mod code_review;
pub mod collaborator;
pub mod comparer;
pub mod dashboard;
pub mod decoder;
#[cfg(test)]
mod dividers;
pub mod dynamic_re;
pub mod editor;
pub mod extensions;
pub mod files;
mod filter_form;
pub mod findings;
pub mod graph;
pub mod history;
pub mod intercept;
pub mod intruder;
pub mod issues;
pub mod logger;
pub mod match_replace;
pub mod message;
pub mod note;
pub mod notes;
pub mod organizer;
pub mod poc;
pub mod policy_grc;
pub mod privacy;
pub mod protect;
pub mod protocols;
mod refresh;
pub mod repeater;
pub mod reverse;
pub mod scans;
pub mod scope;
pub mod sequencer;
pub mod sessions;
pub mod settings;
pub mod sitemap;
pub mod terminal;
pub mod tools;
pub mod websockets;
pub mod workflows;

use domain::WorkspaceEvent;
use ui::SubTab;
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
    CodeReview,
    Bench,
    DynamicRe,
    BlueCrypto,
    Privacy,
    PolicyGrc,
    MatchReplace,
    Scope,
    Issues,
    Reverse,
    File,
    Note,
}

impl ::workspace::Kind for Pane {
    fn id(&self) -> &'static str {
        Pane::id(*self)
    }

    /// The kinds whose state is held per instance; the rest hold one state for the app.
    fn many(&self) -> bool {
        matches!(self, Pane::Terminal)
    }
}

/// One open pane: its kind and which of that kind it is. Most kinds have one.
pub type Block = ::workspace::BlockId<Pane>;

/// Tools that share one header: a pane of a group shows the group's title and its members as
/// sub-tabs, and choosing one puts that member in the island.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Group {
    Proxy,
    Target,
}

impl Group {
    pub fn id(self) -> &'static str {
        match self {
            Group::Proxy => "proxy",
            Group::Target => "target",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Group::Proxy => "Proxy",
            Group::Target => "Target",
        }
    }

    /// The key of the name `title` says in English, for `Cx::text`.
    pub fn title_key(self) -> &'static str {
        match self {
            Group::Proxy => "pane.group_proxy",
            Group::Target => "pane.group_target",
        }
    }

    pub fn icon(self) -> Icon {
        match self {
            Group::Proxy => icons::radio(),
            Group::Target => icons::target(),
        }
    }

    /// The members in the order their sub-tabs stand.
    pub fn members(self) -> &'static [Pane] {
        match self {
            Group::Proxy => &[
                Pane::Intercept,
                Pane::History,
                Pane::WebSockets,
                Pane::MatchReplace,
            ],
            Group::Target => &[Pane::SiteMap, Pane::Scope, Pane::Issues],
        }
    }
}

impl Pane {
    /// Stable catalog order for the + menu and palette.
    /// History (0), Intercept (1), Repeater (2) stay first to keep existing shortcut/menu indices stable.
    pub const ALL: [Pane; 37] = [
        Pane::History,
        Pane::Intercept,
        Pane::Repeater,
        Pane::SiteMap,
        Pane::WebSockets,
        Pane::Intruder,
        Pane::Decoder,
        Pane::Comparer,
        Pane::Sequencer,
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
        Pane::CodeReview,
        Pane::Bench,
        Pane::DynamicRe,
        Pane::BlueCrypto,
        Pane::Privacy,
        Pane::PolicyGrc,
        Pane::MatchReplace,
        Pane::Scope,
        Pane::Issues,
        Pane::Reverse,
        Pane::File,
        Pane::Note,
    ];

    /// Stable id: element keys (`shell-island-<id>`) and palette command ids.
    pub fn id(self) -> &'static str {
        match self {
            Pane::History => "history",
            Pane::Intercept => "intercept",
            Pane::Repeater => "repeater",
            Pane::SiteMap => "sitemap",
            Pane::WebSockets => "websockets",
            Pane::MatchReplace => "match-replace",
            Pane::Intruder => "intruder",
            Pane::Decoder => "decoder",
            Pane::Comparer => "comparer",
            Pane::Sequencer => "sequencer",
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
            Pane::CodeReview => "code-review",
            Pane::Bench => "bench",
            Pane::DynamicRe => "dynamic-re",
            Pane::BlueCrypto => "blue-crypto",
            Pane::Privacy => "privacy",
            Pane::PolicyGrc => "policy-grc",
            Pane::Scope => "scope",
            Pane::Issues => "issues",
            Pane::Reverse => "reverse",
            Pane::File => "file",
            Pane::Note => "note",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Pane::History => "HTTP History",
            Pane::Intercept => "Intercept",
            Pane::Repeater => "Repeater",
            Pane::SiteMap => "Site map",
            Pane::WebSockets => "WebSockets",
            Pane::MatchReplace => "Match and replace",
            Pane::Intruder => "Intruder",
            Pane::Decoder => "Decoder & JWT",
            Pane::Comparer => "Comparer",
            Pane::Sequencer => "Sequencer",
            Pane::Organizer => "Organizer",
            Pane::Sessions => "Session rules",
            Pane::Authz => "Authorization",
            Pane::Collaborator => "Collaborator",
            Pane::Poc => "CSRF & Clickjacking PoC",
            Pane::Scans => "Scans",
            Pane::Dashboard => "Analytics & Logs",
            Pane::Findings => "Findings",
            Pane::Graph => "Attack graph",
            Pane::Workflows => "Workflows & Suites",
            Pane::Protect => "Protect & Vault",
            Pane::Agent => "Agent",
            Pane::Tools => "Tools & Guides",
            Pane::Extensions => "Extensions",
            Pane::Notes => "Knowledge & playbooks",
            Pane::Terminal => "Terminal",
            Pane::CodeReview => "Code review",
            Pane::Bench => "Bench & Eval",
            Pane::DynamicRe => "Dynamic RE & Protocols",
            Pane::BlueCrypto => "Crypto & Blue Ops",
            Pane::Privacy => "Privacy & DSAR",
            Pane::PolicyGrc => "Policy & GRC",
            Pane::Scope => "Scope",
            Pane::Issues => "Issues",
            Pane::Reverse => "Reverse engineering",
            Pane::File => "File",
            Pane::Note => "Note",
        }
    }

    /// The key of the name `title` says in English, for `Cx::text`.
    pub fn title_key(self) -> &'static str {
        match self {
            Pane::History => "pane.history",
            Pane::Intercept => "pane.intercept",
            Pane::Repeater => "pane.repeater",
            Pane::SiteMap => "pane.site_map",
            Pane::WebSockets => "pane.web_sockets",
            Pane::MatchReplace => "pane.match_replace",
            Pane::Intruder => "pane.intruder",
            Pane::Decoder => "pane.decoder",
            Pane::Comparer => "pane.comparer",
            Pane::Sequencer => "pane.sequencer",
            Pane::Organizer => "pane.organizer",
            Pane::Sessions => "pane.sessions",
            Pane::Authz => "pane.authz",
            Pane::Collaborator => "pane.collaborator",
            Pane::Poc => "pane.poc",
            Pane::Scans => "pane.scans",
            Pane::Dashboard => "pane.dashboard",
            Pane::Findings => "pane.findings",
            Pane::Graph => "pane.graph",
            Pane::Workflows => "pane.workflows",
            Pane::Protect => "pane.protect",
            Pane::Agent => "pane.agent",
            Pane::Tools => "pane.tools",
            Pane::Extensions => "pane.extensions",
            Pane::Notes => "pane.notes",
            Pane::Terminal => "pane.terminal",
            Pane::CodeReview => "pane.code_review",
            Pane::Bench => "pane.bench",
            Pane::DynamicRe => "pane.dynamic_re",
            Pane::BlueCrypto => "pane.blue_crypto",
            Pane::Privacy => "pane.privacy",
            Pane::PolicyGrc => "pane.policy_grc",
            Pane::Scope => "pane.scope",
            Pane::Issues => "pane.issues",
            Pane::Reverse => "pane.reverse",
            Pane::File => "pane.file",
            Pane::Note => "pane.note",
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
            Pane::MatchReplace => icons::transfer_horizontal(),
            Pane::Intruder => icons::target(),
            Pane::Decoder => Builtin::CodeXml.icon(),
            Pane::Comparer => Builtin::GitFork.icon(),
            Pane::Sequencer => Builtin::TrendingUp.icon(),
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
            Pane::CodeReview => Builtin::CodeXml.icon(),
            Pane::Bench => Builtin::ChartLine.icon(),
            Pane::DynamicRe => Builtin::Cube.icon(),
            Pane::BlueCrypto => Builtin::Shield.icon(),
            Pane::Privacy => Builtin::Lock.icon(),
            Pane::PolicyGrc => Builtin::ListChecks.icon(),
            Pane::Scope => icons::target(),
            Pane::Issues => Builtin::Bug.icon(),
            Pane::Reverse => Builtin::Cube.icon(),
            Pane::File => Builtin::File.icon(),
            Pane::Note => Builtin::PenLine.icon(),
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
            _ => None,
        }
    }

    /// The pane with this [`Pane::id`].
    pub fn group(self) -> Option<Group> {
        [Group::Proxy, Group::Target]
            .into_iter()
            .find(|g| g.members().contains(&self))
    }

    pub fn from_id(id: &str) -> Option<Pane> {
        Pane::ALL.into_iter().find(|p| p.id() == id)
    }
}

/// Sub-tabs keyed `<key>:<i>` from `labels`, the one at `active` open.
fn sections<'a>(
    key: &str,
    labels: impl IntoIterator<Item = &'a str>,
    active: usize,
) -> Vec<SubTab> {
    labels
        .into_iter()
        .enumerate()
        .map(|(i, label)| SubTab {
            key: format!("{key}:{i}"),
            label: label.to_string(),
            count: None,
            active: i == active,
        })
        .collect()
}

/// What a pane is called where another of its kind may be open beside it: `Terminal`, then
/// `Terminal 2`.
pub fn label(words: &weft::Strings, block: Block) -> String {
    let title = words.get(block.kind.title_key());
    match block.instance {
        0 => title.to_string(),
        n => format!("{title} {}", n + 1),
    }
}

/// A group island's sub-tabs are keyed by where the island stands among the active tab's
/// islands of its group (`shell-island-proxy-tabs`, then `shell-island-proxy-2-tabs`, ...):
/// they keep their keys while members swap in and out, and two islands never share one. The
/// floating pane's and a docked pane's have a key of their own.
fn group_tabs_key(app: &App, pane: Block, group: Group) -> String {
    if app.shell.floating() == Some(pane) {
        return format!("shell-float-{}-tabs", group.id());
    }
    if let Some(edge) = app.shell.layout_runtime.docks.edge_of(pane) {
        return format!("shell-dock-{}-{}-tabs", edge.id(), group.id());
    }
    let nth = app.shell.active_tab().map_or(0, |t| {
        t.panes()
            .into_iter()
            .filter(|p| p.group() == Some(group))
            .position(|p| p == pane)
            .unwrap_or(0)
    });
    match nth {
        0 => format!("shell-island-{}-tabs", group.id()),
        n => format!("shell-island-{}-{}-tabs", group.id(), n + 1),
    }
}

/// The members of `group` a header over `open` has as tabs, with their places in the group:
/// those the workspace's profile lists, and the open one.
fn shown_members(app: &App, open: Pane, group: Group) -> impl Iterator<Item = (usize, Pane)> {
    let profile = app.shell.profile;
    group
        .members()
        .iter()
        .copied()
        .enumerate()
        .filter(move |&(_, m)| m == open || m.in_profile(profile))
}

/// The sections `pane`'s header shows: a grouped pane's are the group's members (keyed by
/// [`group_tabs_key`]), the others' their own; none for a pane of one view.
pub fn subtabs(app: &App, pane: impl Into<Block>) -> Vec<SubTab> {
    let block = pane.into();
    let pane = block.kind;
    if let Some(group) = pane.group() {
        // A tab is keyed by its member's place in the group, listed or not.
        let key = group_tabs_key(app, block, group);
        return shown_members(app, pane, group)
            .map(|(i, member)| SubTab {
                key: format!("{key}:{i}"),
                label: app.text(member.title_key()),
                // Intercept's tab counts the messages it holds.
                count: (member == Pane::Intercept && app.intercept.held > 0)
                    .then_some(app.intercept.held),
                active: member == pane,
            })
            .collect();
    }
    match pane {
        Pane::Authz => authz::subtabs(app),
        Pane::Bench => bench::subtabs(app),
        Pane::BlueCrypto => blue_crypto::subtabs(app),
        Pane::CodeReview => code_review::subtabs(app),
        Pane::Dashboard => dashboard::subtabs(app),
        Pane::Decoder => decoder::subtabs(app),
        Pane::DynamicRe => dynamic_re::subtabs(app),
        Pane::Extensions => extensions::subtabs(app),
        Pane::Findings => findings::subtabs(app),
        Pane::Graph => graph::subtabs(app),
        Pane::Intruder => intruder::subtabs(app),
        Pane::Notes => notes::subtabs(app),
        Pane::Poc => poc::subtabs(app),
        Pane::PolicyGrc => policy_grc::subtabs(app),
        Pane::Privacy => privacy::subtabs(app),
        Pane::Protect => protect::subtabs(app),
        Pane::Sequencer => sequencer::subtabs(app),
        Pane::Tools => tools::subtabs(app),
        Pane::Workflows => workflows::subtabs(app),
        Pane::Collaborator => collaborator::subtabs(app),
        Pane::Comparer => comparer::subtabs(app),
        Pane::Organizer => organizer::subtabs(app),
        Pane::Repeater => repeater::subtabs(app),
        Pane::Scans => scans::subtabs(app),
        Pane::Sessions => sessions::subtabs(app),
        Pane::Terminal => terminal::subtabs(app, block.instance),
        Pane::Reverse => reverse::subtabs(app),
        Pane::File => files::subtabs(app),
        // Members of a group: the group's members are their header's tabs.
        Pane::History
        | Pane::Intercept
        | Pane::WebSockets
        | Pane::MatchReplace
        | Pane::SiteMap
        | Pane::Scope
        | Pane::Issues
        | Pane::Agent
        | Pane::Note => Vec::new(),
    }
}

/// The tools `pane` puts in its island's header, after its sub-tabs and before the grip
/// ([`ui::HeaderTools`] keeps their order and what folds when the island is narrow). A pane
/// that has only buttons gives them as they are.
pub fn header_actions(app: &App, cx: &Cx, pane: impl Into<Block>) -> ui::HeaderTools<App> {
    let block = pane.into();
    let buttons = match block.kind {
        Pane::History => return history::header_actions(app, cx, history::Log::History),
        Pane::Intercept => return intercept::header_actions(app, cx),
        Pane::Repeater => return repeater::header_actions(app, cx),
        Pane::SiteMap => return sitemap::header_actions(app, cx),
        Pane::WebSockets => return websockets::header_actions(app, cx),
        Pane::MatchReplace => return match_replace::header_tools(app, cx),
        Pane::Intruder => return intruder::header_tools(app, cx),
        Pane::Decoder => return decoder::header_tools(app, cx),
        Pane::Comparer => return comparer::header_actions(app, cx),
        Pane::Sequencer => return sequencer::header_actions(app, cx),
        Pane::Organizer => return organizer::header_tools(app, cx),
        Pane::Sessions => return sessions::header_tools(app),
        Pane::Authz => return authz::header_tools(app, cx),
        Pane::Collaborator => return collaborator::header_actions(app, cx),
        Pane::Poc => return poc::header_tools(app, cx),
        Pane::Scans => return scans::header_actions(app, cx),
        Pane::Dashboard => return dashboard::header_tools(app, cx),
        Pane::Findings => return findings::header_tools(app, cx),
        Pane::Graph => return graph::header_tools(app, cx),
        Pane::Workflows => return workflows::header_tools(app, cx),
        Pane::Protect => return protect::header_tools(app, cx),
        Pane::Agent => return agent::header_tools(app, cx),
        Pane::Tools => return tools::header_tools(app, cx),
        Pane::Extensions => return extensions::header_tools(app),
        Pane::File => return files::header_tools(app, cx),
        Pane::Notes => return notes::header_tools(app, cx),
        Pane::Terminal => return terminal::header_tools(app, block.instance),
        Pane::CodeReview => return code_review::header_tools(app, cx),
        Pane::Bench => return bench::header_tools(app, cx),
        Pane::DynamicRe => return dynamic_re::header_tools(app, cx),
        Pane::BlueCrypto => return blue_crypto::header_tools(app, cx),
        Pane::Privacy => return privacy::header_tools(app, cx),
        Pane::PolicyGrc => return policy_grc::header_tools(app, cx),
        Pane::Scope => scope::header_actions(app, cx),
        Pane::Issues => return issues::header_tools(app, cx),
        Pane::Reverse => return reverse::header_tools(app, cx),
        Pane::Note => return note::header_tools(app, cx),
    };
    buttons.into()
}

/// The sub-tab at `index` of `pane`'s header was chosen.
pub fn select_subtab(app: &mut App, act: &mut Act, pane: impl Into<Block>, index: usize) {
    let block = pane.into();
    if let Some(group) = block.group() {
        let member = shown_members(app, block.kind, group).nth(index);
        if let Some((_, member)) = member {
            app.show_member(act, block, member);
        }
        return;
    }
    match block.kind {
        Pane::Authz => authz::select_section(app, index),
        Pane::Bench => bench::select_section(app, index),
        Pane::BlueCrypto => blue_crypto::select_section(app, index),
        Pane::CodeReview => code_review::select_section(app, index),
        Pane::Dashboard => dashboard::select_section(app, index),
        Pane::Decoder => decoder::select_section(app, index),
        Pane::DynamicRe => dynamic_re::select_section(app, index),
        Pane::Extensions => extensions::select_section(app, index),
        Pane::Findings => findings::select_section(app, index),
        Pane::Graph => graph::select_section(app, index),
        Pane::Intruder => intruder::select_section(app, index),
        Pane::Notes => notes::select_section(app, index),
        Pane::Poc => poc::select_section(app, index),
        Pane::PolicyGrc => policy_grc::select_section(app, index),
        Pane::Privacy => privacy::select_section(app, index),
        Pane::Protect => protect::select_section(app, index),
        Pane::Sequencer => sequencer::select_section(app, index),
        Pane::Tools => tools::select_section(app, index),
        Pane::Workflows => workflows::select_section(app, index),
        Pane::Collaborator => collaborator::select_section(app, index),
        Pane::Comparer => comparer::select_section(app, index),
        Pane::Organizer => organizer::select_section(app, index),
        Pane::Repeater => repeater::select_section(app, index),
        Pane::Scans => scans::select_section(app, index),
        Pane::Sessions => sessions::select_section(app, index),
        Pane::Terminal => terminal::select_section(app, block.instance, index),
        Pane::Reverse => reverse::select_section(app, index),
        Pane::File => files::select_section(app, index),
        Pane::History
        | Pane::Intercept
        | Pane::WebSockets
        | Pane::MatchReplace
        | Pane::SiteMap
        | Pane::Scope
        | Pane::Issues
        | Pane::Agent
        | Pane::Note => {}
    }
}

/// The pane's body: the shell draws its island and header around it.
pub fn view(pane: impl Into<Block>, app: &App, cx: &Cx) -> El<App> {
    let block = pane.into();
    match block.kind {
        Pane::History => history::view(app, cx, history::Log::History),
        Pane::Intercept => intercept::view(app, cx),
        Pane::Repeater => repeater::view(app, cx),
        Pane::SiteMap => sitemap::view(app, cx),
        Pane::WebSockets => websockets::view(app, cx),
        Pane::MatchReplace => match_replace::view(app, cx),
        Pane::Intruder => intruder::view(app, cx),
        Pane::Decoder => decoder::view(app, cx),
        Pane::Comparer => comparer::view(app, cx),
        Pane::Sequencer => sequencer::view(app, cx),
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
        Pane::Terminal => terminal::view(app, cx, block.instance),
        Pane::CodeReview => code_review::view(app, cx),
        Pane::Bench => bench::view(app, cx),
        Pane::DynamicRe => dynamic_re::view(app, cx),
        Pane::BlueCrypto => blue_crypto::view(app, cx),
        Pane::Privacy => privacy::view(app, cx),
        Pane::PolicyGrc => policy_grc::view(app, cx),
        Pane::Scope => scope::view(app, cx),
        Pane::Issues => issues::view(app, cx),
        Pane::Reverse => reverse::view(app, cx),
        Pane::File => files::view(app, cx),
        Pane::Note => note::view(app, cx),
    }
}

/// Runs when the pane comes into view: its tab becomes active, or it is split into one.
pub fn opened(pane: impl Into<Block>, app: &mut App, act: &mut Act) {
    let block = pane.into();
    match block.kind {
        Pane::History => history::opened(app, act, history::Log::History),
        Pane::Intercept => intercept::opened(app, act),
        Pane::Repeater => repeater::opened(app, act),
        Pane::SiteMap => sitemap::opened(app, act),
        Pane::WebSockets => websockets::opened(app, act),
        Pane::MatchReplace => match_replace::opened(app, act),
        Pane::Intruder => intruder::opened(app, act),
        Pane::Decoder => decoder::opened(app, act),
        Pane::Comparer => comparer::opened(app, act),
        Pane::Sequencer => sequencer::opened(app, act),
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
        Pane::Terminal => terminal::opened(app, act, block.instance),
        Pane::CodeReview => code_review::opened(app, act),
        Pane::Bench => bench::opened(app, act),
        Pane::DynamicRe => dynamic_re::opened(app, act),
        Pane::BlueCrypto => blue_crypto::opened(app, act),
        Pane::Privacy => privacy::opened(app, act),
        Pane::PolicyGrc => policy_grc::opened(app, act),
        Pane::Scope => scope::opened(app, act),
        Pane::Issues => issues::opened(app, act),
        Pane::Reverse => reverse::opened(app, act),
        Pane::File => files::opened(app, act),
        Pane::Note => note::opened(app, act),
    }
}

/// Dispatches workspace bus events to every pane that listens for live updates.
pub fn on_event(app: &mut App, act: &mut Act, ev: &WorkspaceEvent) {
    history::on_event(app, act, ev);
    intercept::on_event(app, act, ev);
    sitemap::on_event(app, act, ev);
    websockets::on_event(app, act, ev);
    collaborator::on_event(app, act, ev);
    protect::on_event(app, act, ev);
    dashboard::on_event(app, act, ev);
    findings::on_event(app, act, ev);
    agent::on_event(app, act, ev);
    scope::on_event(app, act, ev);
    issues::on_event(app, act, ev);
}

/// The event bus dropped events before the UI read them: what the panes keep live from it is
/// read again, so no row or count stays as the dropped events left it.
pub fn on_lag(app: &mut App) {
    on_changed_elsewhere(app);
    intercept::refresh(app);
    scope::on_lag(app);
}

/// Another process wrote to the workspace: what mirrors the store reads it again. The queue of
/// Intercept and the scope are this process's own.
pub fn on_changed_elsewhere(app: &mut App) {
    history::on_lag(app);
    sitemap::on_lag(app);
    findings::on_lag(app);
    dashboard::on_lag(app);
    issues::on_lag(app);
    editor::extra::hooks_changed(app);
}

/// A file panel answered; its tag starts with the key prefix of the pane that asked.
pub fn on_file_choice(app: &mut App, act: &mut Act, choice: &FileChoice) {
    if choice.tag.starts_with("settings-") {
        settings::on_file_choice(app, act, choice);
    } else if choice.tag.starts_with("protect-") {
        protect::on_file_choice(app, act, choice);
    } else if choice.tag.starts_with("reverse-") {
        reverse::on_file_choice(app, act, choice);
    } else if choice.tag.starts_with("protocols-") {
        protocols::on_file_choice(app, act, choice);
    } else if choice.tag.starts_with("history-import-") {
        history::on_file_choice(app, act, choice);
    } else if choice.tag.starts_with("findings-") {
        findings::on_file_choice(app, choice);
    } else if choice.tag.starts_with("scope-") {
        scope::on_file_choice(app, act, choice);
    } else if choice.tag.starts_with("grc-") {
        policy_grc::on_file_choice(app, act, choice);
    } else if choice.tag.starts_with("api-file-") {
        api_file::on_file_choice(app, choice);
    } else if choice.tag.starts_with("scans-") {
        scans::on_file_choice(app, choice);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Each pane's English name in the catalog is the one `title` gives, which scripts, the
    /// saved workspace and the search words go by.
    #[test]
    fn pane_names_in_the_catalog_are_their_titles() {
        let words = crate::i18n::catalogs().unwrap().strings_for::<&str>(&[]);
        for pane in Pane::ALL {
            assert_eq!(words.get(pane.title_key()), pane.title(), "{pane:?}");
        }
        for group in [Group::Proxy, Group::Target] {
            assert_eq!(words.get(group.title_key()), group.title(), "{group:?}");
        }
    }
}
