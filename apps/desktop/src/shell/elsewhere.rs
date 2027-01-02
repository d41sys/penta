//! Showing what other processes write into the open workspace: an agent beside the app announces
//! nothing on the app's event bus.

use std::time::Duration;

use tokio::time::MissedTickBehavior;
use weft::Proxy;

use crate::App;
use crate::host::Host;

/// How often the store is asked.
const EVERY: Duration = Duration::from_secs(1);

/// Watches `host`'s store for the window of workspace `epoch`; ends with the host's runtime.
pub(crate) fn watch(host: &Host, ui: &Proxy<App>, epoch: u64) {
    let store = host.store.clone();
    // Before asking what changed: a change that lands between the two is then seen as one.
    let mut network = proxy::ListenerSettings::load(&store);
    let mut last = store.seen().ok();
    // `penta-cli trust` writes no row, only the record of what may run.
    let mut trusted = domain::trust_stamp();
    let ui = ui.clone();
    host.runtime().spawn(async move {
        let mut tick = tokio::time::interval(EVERY);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let asked = store.clone();
            let read = tokio::task::spawn_blocking(move || {
                // Each time, as the app's own saves are no change from elsewhere. Read first, so
                // that a change landing after it is left for the next tick.
                let network = proxy::ListenerSettings::load(&asked);
                // A store that cannot be read now is asked again at the next tick.
                let changed = match &mut last {
                    Some(last) => asked.changed_elsewhere(last).unwrap_or(false),
                    None => {
                        last = asked.seen().ok();
                        last.is_some()
                    }
                };
                let network = match changed {
                    true => proxy::ListenerSettings::load(&asked),
                    false => network,
                };
                (last, changed, domain::trust_stamp(), network)
            });
            let Ok((seen, changed, stamp, now)) = read.await else {
                return;
            };
            last = seen;
            let allowed = stamp != trusted;
            trusted = stamp;
            // What was allowed may also be a hook the proxy runs.
            let reaches_proxy = allowed || changed && now != network;
            network = now;
            if changed || allowed {
                ui.send(move |app: &mut App, _| {
                    if app.workspace_epoch != epoch {
                        return;
                    }
                    if changed {
                        crate::panes::on_changed_elsewhere(app);
                    } else {
                        crate::panes::editor::extra::hooks_changed(app);
                    }
                    if reaches_proxy {
                        crate::panes::settings::network_changed(app);
                    }
                });
            }
        }
    });
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use std::time::Instant;

    use domain::{FindingRecord, TrafficRecord, VerdictSource, WorkspaceStore};
    use weft::Runtime;

    use super::*;
    use crate::backend::workspace_catalog::create_workspace_dir;
    use crate::panes::Pane;

    fn until(rt: &mut Runtime<App>, what: &str, done: impl Fn(&mut Runtime<App>) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !done(rt) {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            rt.run_proxied();
            rt.advance(0.05);
            rt.frame();
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// `penta-cli trust` changes the record of what may run and no row of the workspace.
    #[test]
    fn a_view_hook_allowed_in_another_process_is_read_again() {
        let temp = tempfile::tempdir().unwrap();
        // A workspace from elsewhere: its hook is on, and nothing here has allowed it.
        let author = temp.path().join("author.db");
        {
            let store = WorkspaceStore::open(&author).unwrap();
            let hook = domain::LuauHookRecord {
                id: "a".into(),
                name: "Mine".into(),
                phase: "view".into(),
                enabled: false,
                version: 1,
                script: "function on_view() return 'ran' end".into(),
                updated_at_ms: 1,
            };
            plugins::save_hook(&store, &hook).unwrap();
            plugins::switch_hook(&store, "a", true).unwrap();
        }
        let folder = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        let db = domain::WorkspaceLayout::from_root(&folder).db_file;
        std::fs::copy(&author, db).unwrap();
        let app = App::new(&folder, true);
        let mut rt = Runtime::new(app, crate::view, (1280.0, 800.0), 1.0, false);
        crate::setup(&mut rt, true);
        let host = rt.state().host.clone().unwrap();
        let there = WorkspaceStore::open(host.workspace_dir.join("workspace.sqlite")).unwrap();
        rt.update(|app, _| crate::panes::editor::extra::hooks_changed(app));
        until(&mut rt, "the hooks as they are", |rt| {
            rt.state().view_hooks_rev != 0
        });
        let before = rt.state().view_hooks_rev;
        let ui = rt.proxy();
        watch(&host, &ui, rt.state().workspace_epoch);
        let grants = there.inactive_grants().unwrap();
        let hook = grants.iter().find(|g| g.what.contains("Mine")).unwrap();
        assert!(there.accept_grant(&hook.digest).unwrap());
        until(&mut rt, "the hook allowed", |rt| {
            rt.state().view_hooks_rev != before
        });
    }

    /// Each pane is open, read and empty when another process writes; nothing is pressed.
    #[test]
    fn what_another_process_writes_shows_by_itself() {
        let temp = tempfile::tempdir().unwrap();
        let folder = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        let app = App::new(&folder, true);
        let mut rt = Runtime::new(app, crate::view, (1280.0, 800.0), 1.0, false);
        crate::setup(&mut rt, true);
        let host = rt.state().host.clone().unwrap();
        let ui = rt.proxy();
        watch(&host, &ui, rt.state().workspace_epoch);
        let there = WorkspaceStore::open(host.workspace_dir.join("workspace.sqlite")).unwrap();

        for (pane, words) in [
            (Pane::History, "history.agent.test"),
            (Pane::SiteMap, "map.agent.test"),
            (Pane::Issues, "Found by the agent (issues)"),
            (Pane::Findings, "Found by the agent (findings)"),
        ] {
            rt.update(|app, act| app.open_pane(act, pane));
            let quiet = Instant::now() + Duration::from_millis(500);
            until(&mut rt, "the first read", |_| Instant::now() > quiet);
            assert!(!rt.tree().to_string().contains(words), "{pane:?}");
            let host = words.ends_with(".test").then_some(words);
            let id = there
                .record_traffic(&TrafficRecord {
                    method: "GET".into(),
                    host: host.unwrap_or("other.test").into(),
                    path: "/".into(),
                    status_code: 200,
                    request_headers_json: "[]".into(),
                    response_headers_json: "[]".into(),
                    ..TrafficRecord::default()
                })
                .unwrap();
            if host.is_none() {
                let finding = FindingRecord {
                    id: words.into(),
                    title: words.into(),
                    severity: "high".into(),
                    vuln_class: "CWE-200".into(),
                    status: "candidate".into(),
                    asset_id: None,
                    traffic_id: Some(id),
                    summary: "s".into(),
                    poc_script: None,
                    created_at_ms: 1,
                };
                there
                    .upsert_finding(&finding, VerdictSource::Agent)
                    .unwrap();
            }
            until(&mut rt, words, |rt| rt.tree().to_string().contains(words));
        }
    }
}
