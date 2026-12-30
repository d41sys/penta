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
    let mut last = store.seen().ok();
    let ui = ui.clone();
    host.runtime().spawn(async move {
        let mut tick = tokio::time::interval(EVERY);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let asked = store.clone();
            let read = tokio::task::spawn_blocking(move || {
                // A store that cannot be read now is asked again at the next tick.
                let changed = match &mut last {
                    Some(last) => asked.changed_elsewhere(last).unwrap_or(false),
                    None => {
                        last = asked.seen().ok();
                        last.is_some()
                    }
                };
                (last, changed)
            });
            let Ok((seen, changed)) = read.await else {
                return;
            };
            last = seen;
            if changed {
                ui.send(move |app: &mut App, _| {
                    if app.workspace_epoch == epoch {
                        crate::panes::on_changed_elsewhere(app);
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
