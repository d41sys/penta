//! The workspace's profile (`settings::profile`): which panes the + menu and the group tabs
//! list. It only hides from those lists. The command palette, shortcuts and links still open any
//! pane, and a pane that is open stays open.

use settings::profile::WorkspaceProfile;
use weft::kit::Tone;

use crate::App;
use crate::panes::Pane;

impl Pane {
    /// Whether `profile` lists this pane. File and Note open from the files panel and the note
    /// actions, so no profile but All has them.
    pub fn in_profile(self, profile: WorkspaceProfile) -> bool {
        use Pane as P;
        let panes: &[Pane] = match profile {
            WorkspaceProfile::WebApi => &[
                P::History,
                P::Intercept,
                P::Repeater,
                P::Intruder,
                P::MatchReplace,
                P::Authz,
                P::Scope,
                P::Findings,
                P::Notes,
                P::Terminal,
                P::Agent,
            ],
            WorkspaceProfile::ReverseEngineering => &[
                P::Reverse,
                P::DynamicRe,
                P::Decoder,
                P::Comparer,
                P::Tools,
                P::Findings,
                P::Notes,
                P::Terminal,
                P::Agent,
            ],
            WorkspaceProfile::BlueOps => &[
                P::BlueCrypto,
                P::History,
                P::Dashboard,
                P::Graph,
                P::Workflows,
                P::Protect,
                P::Findings,
                P::Notes,
                P::Terminal,
                P::Agent,
            ],
            WorkspaceProfile::GrcPrivacy => &[
                P::PolicyGrc,
                P::Privacy,
                P::Protect,
                P::Dashboard,
                P::Findings,
                P::Notes,
                P::Agent,
            ],
            WorkspaceProfile::All => return true,
        };
        panes.contains(&self)
    }
}

/// The name of `profile` in the catalog.
pub fn label_key(profile: WorkspaceProfile) -> &'static str {
    match profile {
        WorkspaceProfile::WebApi => "settings.profile.web_api",
        WorkspaceProfile::ReverseEngineering => "settings.profile.reverse_engineering",
        WorkspaceProfile::BlueOps => "settings.profile.blue_ops",
        WorkspaceProfile::GrcPrivacy => "settings.profile.grc_privacy",
        WorkspaceProfile::All => "settings.profile.all",
    }
}

impl App {
    /// Take the open workspace's profile into the window. Called before the tabs are first
    /// saved: a workspace with no saved tabs is a new one.
    pub(crate) fn load_profile(&mut self) {
        let Some(host) = &self.host else { return };
        match host.profile() {
            Ok(profile) => self.shell.profile = profile,
            Err(e) => {
                // Nothing is hidden on a guess.
                self.shell.profile = WorkspaceProfile::All;
                self.toast(
                    Tone::Danger,
                    self.format("shell.profile.not_read", &[("e", &e)]),
                );
            }
        }
    }

    /// Show the panes of `profile` from now on and keep the choice with the workspace.
    pub fn set_profile(&mut self, profile: WorkspaceProfile) {
        self.shell.profile = profile;
        if let Some(host) = &self.host
            && let Err(e) = host.save_profile(profile)
        {
            self.toast(
                Tone::Danger,
                self.format("shell.profile.not_saved", &[("e", &e)]),
            );
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use domain::WorkspaceStore;
    use settings::profile::WorkspaceProfile;
    use weft::Runtime;

    use crate::App;
    use crate::backend::workspace_catalog::create_workspace_dir;
    use crate::panes::Pane;
    use crate::shell::host::{TABS_KV, UNREAD_TABS_KV};

    const BEFORE: &str = include_str!("../../tests/fixtures/layout-before-0.1.0.json");

    fn window(folder: &std::path::Path) -> Runtime<App> {
        let mut rt = Runtime::new(
            App::new(folder, true),
            crate::view,
            (1280.0, 800.0),
            1.0,
            false,
        );
        crate::setup(&mut rt, true);
        for _ in 0..8 {
            if rt.run_proxied() == 0 {
                break;
            }
        }
        rt
    }

    fn workspace() -> (tempfile::TempDir, std::path::PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        (temp, dir)
    }

    fn kv(rt: &Runtime<App>, key: &str) -> Option<String> {
        let host = rt.state().host.as_ref().unwrap();
        host.store.get_kv(key).unwrap()
    }

    /// The layout of a workspace from before the profile, written where the desktop keeps it.
    fn save_old_layout(folder: &std::path::Path) {
        let host = crate::host::Host::open(folder).unwrap();
        let store: &WorkspaceStore = &host.store;
        store.set_kv(TABS_KV, BEFORE, 1).unwrap();
    }

    #[test]
    fn a_layout_saved_before_the_profile_opens_with_nothing_lost() {
        let (_temp, dir) = workspace();
        save_old_layout(&dir);
        let rt = window(&dir);
        let app = rt.state();
        assert_eq!(
            app.shell.profile,
            WorkspaceProfile::All,
            "nothing is hidden"
        );
        let tabs: Vec<Vec<String>> = app
            .shell
            .tabs
            .iter()
            .map(|t| t.panes().iter().map(|p| p.id().to_string()).collect())
            .collect();
        assert_eq!(
            tabs,
            [
                vec!["history".to_string(), "decoder".to_string()],
                vec!["reverse".to_string(), "terminal-2".to_string()],
                vec!["websockets".to_string()],
            ]
        );
        assert_eq!(app.shell.active, 1);
        assert_eq!(app.shell.groups.len(), 1);
        assert_eq!(app.shell.tabs[1].group, Some(app.shell.groups[0].id));
        assert_eq!(app.shell.tabs[0].focus, Pane::Decoder.into());
        let docks: Vec<Pane> = app
            .shell
            .layout_runtime
            .docks
            .panes()
            .into_iter()
            .map(|p| p.kind)
            .collect();
        assert_eq!(docks, [Pane::Graph, Pane::Bench]);
        // The pane this version does not know is told, and the layout that names it is kept.
        assert!(
            app.shell
                .notes
                .iter()
                .any(|n| n.text.contains("from-a-later-version")),
            "{:?}",
            app.shell.notes
        );
        assert_eq!(kv(&rt, UNREAD_TABS_KV).as_deref(), Some(BEFORE));
    }

    #[test]
    fn the_profile_is_kept_with_the_workspace() {
        let (_temp, dir) = workspace();
        let mut rt = window(&dir);
        assert_eq!(rt.state().shell.profile, WorkspaceProfile::WebApi);
        rt.update(|app, _| app.set_profile(WorkspaceProfile::BlueOps));
        drop(rt);
        assert_eq!(
            window(&dir).state().shell.profile,
            WorkspaceProfile::BlueOps
        );
    }

    #[test]
    fn a_profile_this_version_does_not_know_hides_nothing_and_is_not_overwritten() {
        let (_temp, dir) = workspace();
        let host = crate::host::Host::open(&dir).unwrap();
        host.store.set_kv("weft_profile", "from_later", 1).unwrap();
        drop(host);
        let rt = window(&dir);
        assert_eq!(rt.state().shell.profile, WorkspaceProfile::All);
        assert_eq!(kv(&rt, "weft_profile").as_deref(), Some("from_later"));
    }

    #[test]
    fn switching_the_profile_closes_nothing() {
        let (_temp, dir) = workspace();
        let mut rt = window(&dir);
        rt.update(|app, act| {
            app.open_in_new_tab(act, Pane::Decoder);
            app.open_in_new_tab(act, Pane::WebSockets);
        });
        let before = rt.state().shell.tabs.clone();
        rt.update(|app, _| app.set_profile(WorkspaceProfile::GrcPrivacy));
        rt.advance(0.5);
        assert_eq!(rt.state().shell.tabs, before);
        assert!(rt.rect_of("shell-island-websockets").is_some());
    }

    /// The panes each profile lists, by name: WebApi is the eleven of the v0.1.0 spec.
    #[test]
    fn each_profile_lists_its_panes() {
        let listed = |profile| {
            Pane::ALL
                .into_iter()
                .filter(|p| p.in_profile(profile))
                .map(Pane::id)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            listed(WorkspaceProfile::WebApi),
            [
                "history",
                "intercept",
                "repeater",
                "intruder",
                "authz",
                "findings",
                "agent",
                "notes",
                "terminal",
                "match-replace",
                "scope",
            ]
        );
        assert_eq!(listed(WorkspaceProfile::All).len(), 37);
    }
}
