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
    fn run_command(&mut self, act: &mut Act, id: &str, dark: bool) {
        self.palette.close();
        match id {
            "proxy-toggle" => self.toggle_proxy(),
            "open-browser" => self.open_browser(),
            "theme-toggle" => self.toggle_theme(act, dark),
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

fn pane_keywords(p: Pane) -> &'static [&'static str] {
    match p {
        Pane::History => &["traffic", "http", "requests", "httpql"],
        Pane::Intercept => &["proxy", "mitm", "breakpoints", "rewrite", "luau"],
        Pane::Repeater => &["replay", "http2", "race", "curl"],
        Pane::SiteMap => &["target", "scope", "tree", "hosts"],
        Pane::WebSockets => &["ws", "frames", "realtime"],
        Pane::Intruder => &["fuzz", "payloads", "sniper", "pitchfork"],
        Pane::Decoder => &["encode", "base64", "jwt", "hash"],
        Pane::Comparer => &["diff", "compare"],
        Pane::Sequencer => &["entropy", "tokens", "fips", "randomness"],
        Pane::Logger => &["stream", "all tools"],
        Pane::Organizer => &["collections", "bookmarks", "triage"],
        Pane::Sessions => &["macros", "cookies", "auth"],
        Pane::Authz => &["bola", "idor", "rbac", "roles", "matrix"],
        Pane::Collaborator => &["oast", "oob", "ssrf", "dns", "callback"],
        Pane::Poc => &["csrf", "clickjacking", "html"],
        Pane::Scans => &["crawl", "spider", "desync", "openapi", "params", "active"],
        Pane::Dashboard => &[
            "dashboard",
            "overview",
            "metrics",
            "lessons",
            "rsi",
            "telemetry",
            "analytics",
        ],
        Pane::Findings => &["issues", "vulns", "retest", "sarif", "export"],
        Pane::Graph => &["dual graph", "assets", "exploration", "hypotheses"],
        Pane::Workflows => &["dag", "suites", "cbom", "pqc", "w01"],
        Pane::Protect => &[
            "secrets",
            "vault",
            "honeytoken",
            "redactor",
            "posture",
            "static re",
        ],
        Pane::Agent => &["mentor", "acp", "autonomous", "ai", "approvals"],
        Pane::Tools => &["plugins", "mcp", "labs", "guides"],
        Pane::Extensions => &["luau", "yaml", "custom checks"],
        Pane::Notes => &["docs", "markdown", "files", "playbooks"],
        Pane::Terminal => &["pty", "shell", "cli"],
        Pane::Settings => &["preferences", "theme", "appearance", "rest api"],
        Pane::CodeReview => &["w13", "w14", "variant", "opengrep", "stride", "atlas"],
        Pane::Bench => &["w20", "eval", "asr", "inspect", "garak", "pyrit", "gate"],
        Pane::DynamicRe => &[
            "w15", "pcap", "ble", "can", "modbus", "crash", "fuzz", "frida", "firmware",
        ],
        Pane::BlueCrypto => &[
            "w16", "w17", "yara", "sigma", "falco", "cti", "dfir", "tabletop", "oauth", "saml",
        ],
        Pane::Privacy => &["w18", "pii", "dsar", "linddun", "gdpr", "ropa", "dpia"],
        Pane::PolicyGrc => &[
            "w19",
            "grc",
            "sspm",
            "opa",
            "kyverno",
            "terraform",
            "ace",
            "compliance",
            "attestation",
        ],
    }
}

pub fn palette(app: &App, cx: &Cx) -> Vec<El<App>> {
    if !app.palette.is_open() {
        return Vec::new();
    }
    let panes = CommandGroup::new(
        "Panes",
        Pane::ALL.into_iter().map(|p| {
            let item = CommandItem::new(p.id(), p.title())
                .icon(builtin(p))
                .keywords(pane_keywords(p).iter().copied());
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
    let dark = cx.is_dark();
    let theme_label = if dark {
        "Switch to light theme"
    } else {
        "Switch to dark theme"
    };
    let actions = CommandGroup::new(
        "Actions",
        [
            CommandItem::new("proxy-toggle", proxy_label)
                .icon(Builtin::Wifi)
                .keywords(["listener", "mitm"]),
            CommandItem::new("open-browser", "Open browser")
                .icon(Builtin::Globe)
                .keywords(["chrome", "testing"]),
            CommandItem::new("theme-toggle", theme_label)
                .icon(Builtin::Settings)
                .keywords(["theme", "dark", "light", "appearance", "kami"]),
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
        .on_select(move |s: &mut App, a, id| s.run_command(a, &id, dark)),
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
