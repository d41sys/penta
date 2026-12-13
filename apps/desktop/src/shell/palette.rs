//! The command palette (⌘K) and the window's shortcuts.

use weft::kit::{Command, CommandGroup, CommandItem, CommandPalette};
use weft::{Act, Builtin, Cx, El, Shortcuts};

fn builtin(p: Pane) -> Builtin {
    match p {
        Pane::History => Builtin::ChartLine,
        Pane::Intercept => Builtin::Pause,
        Pane::Repeater => Builtin::Refresh,
        Pane::SiteMap => Builtin::Globe,
        Pane::WebSockets => Builtin::Wifi,
        Pane::Intruder => Builtin::Target,
        Pane::Decoder => Builtin::CodeXml,
        Pane::Comparer => Builtin::GitFork,
        Pane::Sequencer => Builtin::TrendingUp,
        Pane::Logger => Builtin::List,
        Pane::Organizer => Builtin::Folder,
        Pane::Sessions => Builtin::KeyRound,
        Pane::Authz => Builtin::Lock,
        Pane::Collaborator => Builtin::Zap,
        Pane::Poc => Builtin::FlaskConical,
        Pane::Scans => Builtin::Compass,
        Pane::Dashboard => Builtin::ChartLine,
        Pane::Findings => Builtin::Bug,
        Pane::Graph => Builtin::Layers,
        Pane::Workflows => Builtin::ListChecks,
        Pane::Protect => Builtin::Shield,
        Pane::Agent => Builtin::Bot,
        Pane::Tools => Builtin::Wrench,
        Pane::Extensions => Builtin::Blocks,
        Pane::Notes => Builtin::BookOpen,
        Pane::Terminal => Builtin::SquareTerminal,
        Pane::Settings => Builtin::Settings,
        Pane::CodeReview => Builtin::CodeXml,
        Pane::Bench => Builtin::ChartLine,
        Pane::DynamicRe => Builtin::Cube,
        Pane::BlueCrypto => Builtin::Shield,
        Pane::Privacy => Builtin::Lock,
        Pane::PolicyGrc => Builtin::ListChecks,
    }
}

use super::Axis;
use crate::App;
use crate::panes::{Pane, history, intercept};

impl App {
    fn run_command(&mut self, act: &mut Act, id: &str) {
        self.palette.close();
        match id {
            "proxy-toggle" => self.toggle_proxy(),
            "open-browser" => self.open_browser(),
            _ => {
                if let Some(pane) = id.strip_prefix("split-right-").and_then(Pane::from_id) {
                    self.split(act, Axis::Right, pane);
                } else if let Some(pane) = id.strip_prefix("split-down-").and_then(Pane::from_id) {
                    self.split(act, Axis::Down, pane);
                } else if let Some(pane) = Pane::from_id(id) {
                    self.open_pane(act, pane);
                }
            }
        }
    }
}

pub fn palette(app: &App, cx: &Cx) -> Vec<El<App>> {
    if !app.palette.is_open() {
        return Vec::new();
    }
    let panes = CommandGroup::new(
        "Panes",
        Pane::ALL.into_iter().map(|p| {
            let mut item = CommandItem::new(p.id(), p.title()).icon(builtin(p));
            if p == Pane::PolicyGrc {
                item = item.keywords([
                    "w19",
                    "grc",
                    "sspm",
                    "opa",
                    "kyverno",
                    "terraform",
                    "ace",
                    "compliance",
                    "attestation",
                ]);
            }
            match p.shortcut() {
                Some(sc) => item.shortcut([sc]),
                None => item,
            }
        }),
    );
    let splits = CommandGroup::new(
        "Split",
        Pane::ALL.into_iter().flat_map(|p| {
            [
                CommandItem::new(
                    format!("split-right-{}", p.id()),
                    format!("Split {} right", p.title()),
                )
                .icon(Builtin::Layout),
                CommandItem::new(
                    format!("split-down-{}", p.id()),
                    format!("Split {} down", p.title()),
                )
                .icon(Builtin::Layout),
            ]
        }),
    );
    let proxy_label = if app.proxy_addr.is_some() {
        "Stop proxy"
    } else {
        "Start proxy"
    };
    let actions = CommandGroup::new(
        "Proxy",
        [
            CommandItem::new("proxy-toggle", proxy_label)
                .icon(Builtin::Wifi)
                .keywords(["listener", "mitm"]),
            CommandItem::new("open-browser", "Open browser")
                .icon(Builtin::Globe)
                .keywords(["chrome", "testing"]),
        ],
    );
    let [scrim, dialog] = CommandPalette::new(
        "shell-palette",
        Command::new("shell-palette:cmd", &app.palette, |s: &mut App| {
            &mut s.palette
        })
        .placeholder("Open a pane or run a command…")
        .empty_text("No command matches.")
        .group(panes)
        .group(splits)
        .group(actions)
        .on_select(|s: &mut App, a, id| s.run_command(a, &id)),
    )
    .on_dismiss(|s: &mut App, _| s.palette.close())
    .build(cx);
    vec![scrim, dialog]
}

pub fn shortcuts() -> Shortcuts<App> {
    let mut table = Shortcuts::new();
    for pane in Pane::ALL {
        let Some(chord) = (match pane {
            Pane::History => Some("mod+1"),
            Pane::Intercept => Some("mod+2"),
            Pane::Repeater => Some("mod+3"),
            Pane::Findings => Some("mod+4"),
            Pane::Graph => Some("mod+5"),
            Pane::Agent => Some("mod+6"),
            Pane::Tools => Some("mod+7"),
            Pane::Notes => Some("mod+8"),
            Pane::Terminal => Some("mod+t"),
            Pane::Settings => Some("mod+,"),
            _ => None,
        }) else {
            continue;
        };
        table = table.bind(
            chord,
            &format!("shell-pane-{}", pane.id()),
            move |s: &mut App, a| s.open_pane(a, pane),
        );
    }
    table
        .bind("mod+w", "shell-close-pane", |s: &mut App, a| {
            if let Some(pane) = s.shell.active_tab().map(|t| t.focus) {
                s.close_pane(a, pane);
            }
        })
        .bind("mod+k", "shell-palette", |s: &mut App, _| {
            if s.palette.is_open() {
                s.palette.close();
            } else {
                s.palette.open();
            }
        })
        .bind("mod+f", "history-search", |s: &mut App, a| {
            if s.shell.visible(Pane::History) {
                history::focus_search(s, a);
            }
        })
        .bind("mod+shift+f", "intercept-forward", |s: &mut App, _| {
            intercept::shortcut(s, false);
        })
        .bind("mod+shift+x", "intercept-drop", |s: &mut App, _| {
            intercept::shortcut(s, true);
        })
}
