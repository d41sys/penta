//! Tab groups and the actions on several tabs at once: make a group, put a tab in or out of
//! one, rename, colour, fold; close tabs to a side or all of them and reopen the last closed;
//! and send a group (or every tab) in sequence over one connection, in sequence over a
//! connection each, or in parallel through the race engine, which says how it released them.

use std::sync::Arc;

use proxy::group_send::{GroupRequest, GroupSendMode, GroupSendOutcome};
use weft::Act;
use weft::kit::Tone;

use super::wire::Draft;
use super::{Busy, Hop, MAX_SENDS, Restored, Sent, State, Tab, changed, flush, now_ms};
use crate::App;
use ui::theme::HIGHLIGHTS;

/// Closed tabs kept for Reopen closed tab.
pub const MAX_CLOSED: usize = 20;

/// A named, coloured set of tabs that sit together in the strip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TabGroup {
    pub id: String,
    pub name: String,
    /// One of [`HIGHLIGHTS`].
    pub color: String,
    /// Its tabs are hidden from the strip (the active one stays).
    pub collapsed: bool,
}

/// Keep each group's tabs together where its first tab is, and drop groups with no tabs and
/// tabs' references to groups that are gone. The active tab stays active.
pub fn normalize(r: &mut State) {
    let active = r.tab().map(|t| t.id.clone());
    for tab in &mut r.tabs {
        if tab
            .group
            .as_ref()
            .is_some_and(|g| !r.groups.iter().any(|x| &x.id == g))
        {
            tab.group = None;
        }
    }
    let mut rest: Vec<Option<Tab>> = std::mem::take(&mut r.tabs).into_iter().map(Some).collect();
    let mut out = Vec::with_capacity(rest.len());
    for i in 0..rest.len() {
        let Some(tab) = rest[i].take() else { continue };
        let group = tab.group.clone();
        out.push(tab);
        if let Some(group) = group {
            for slot in rest.iter_mut().skip(i + 1) {
                if slot
                    .as_ref()
                    .is_some_and(|t| t.group.as_ref() == Some(&group))
                {
                    out.extend(slot.take());
                }
            }
        }
    }
    r.tabs = out;
    let tabs = &r.tabs;
    r.groups
        .retain(|g| tabs.iter().any(|t| t.group.as_deref() == Some(&g.id)));
    r.active = active
        .and_then(|id| r.tabs.iter().position(|t| t.id == id))
        .unwrap_or(0)
        .min(r.tabs.len().saturating_sub(1));
}

fn next_group_n(r: &State) -> u64 {
    r.groups
        .iter()
        .filter_map(|g| g.id.strip_prefix("grp-")?.parse::<u64>().ok())
        .max()
        .unwrap_or(0)
        + 1
}

/// Put tab `id` in a new group of its own.
pub fn new_group(app: &mut App, id: &str) {
    app.repeater.new_group(id);
    changed(app);
}

/// Put tab `id` in group `group` (after its tabs), or out of any group.
pub fn set_group(app: &mut App, id: &str, group: Option<String>) {
    app.repeater.set_group(id, group);
    changed(app);
}

impl State {
    fn new_group(&mut self, id: &str) {
        let r = self;
        let n = next_group_n(r);
        let group = TabGroup {
            id: format!("grp-{n}"),
            name: format!("Group {n}"),
            color: HIGHLIGHTS[usize::try_from(n - 1).unwrap_or(0) % HIGHLIGHTS.len()].to_string(),
            collapsed: false,
        };
        let gid = group.id.clone();
        r.groups.push(group);
        r.set_group(id, Some(gid));
    }

    fn set_group(&mut self, id: &str, group: Option<String>) {
        let r = self;
        let Some(at) = r.tabs.iter().position(|t| t.id == id) else {
            return;
        };
        let active = r.tab().map(|t| t.id.clone());
        let mut tab = r.tabs.remove(at);
        let old = tab.group.take();
        tab.group = group.clone();
        // In: after the group's last tab. Out: after the old group's last tab, so it stays whole.
        let anchor = group.as_ref().or(old.as_ref());
        let to = anchor
            .and_then(|g| r.tabs.iter().rposition(|t| t.group.as_ref() == Some(g)))
            .map_or(at.min(r.tabs.len()), |i| i + 1);
        r.tabs.insert(to, tab);
        r.active = active
            .and_then(|a| r.tabs.iter().position(|t| t.id == a))
            .unwrap_or(0);
        normalize(r);
    }
}

fn group_mut<'a>(r: &'a mut State, gid: &str) -> Option<&'a mut TabGroup> {
    r.groups.iter_mut().find(|g| g.id == gid)
}

pub fn set_color(app: &mut App, gid: &str, color: &str) {
    if let Some(g) = group_mut(&mut app.repeater, gid) {
        g.color = color.to_string();
    }
    changed(app);
}

pub fn toggle_collapsed(app: &mut App, gid: &str) {
    if let Some(g) = group_mut(&mut app.repeater, gid) {
        g.collapsed = !g.collapsed;
    }
    changed(app);
}

/// Take every tab out of group `gid`; the group goes.
pub fn ungroup(app: &mut App, gid: &str) {
    let r = &mut app.repeater;
    for tab in &mut r.tabs {
        if tab.group.as_deref() == Some(gid) {
            tab.group = None;
        }
    }
    normalize(r);
    changed(app);
}

/// Show the name field of group `gid`, with the focus in it.
pub fn start_rename(app: &mut App, act: &mut Act, gid: &str) {
    let Some(g) = app.repeater.groups.iter().find(|g| g.id == gid) else {
        return;
    };
    app.repeater.renaming_group = Some((g.id.clone(), g.name.clone()));
    act.focus("repeater-group-rename:input");
}

pub fn commit_rename(app: &mut App) {
    let Some((gid, name)) = app.repeater.renaming_group.take() else {
        return;
    };
    let name = name.trim();
    if name.is_empty() {
        return;
    }
    if let Some(g) = group_mut(&mut app.repeater, &gid) {
        g.name = name.to_string();
    }
    changed(app);
}

/// Close the tabs `which` picks, keeping them for Reopen closed tab. Closing them all leaves
/// one new tab.
pub fn close_tabs(app: &mut App, which: impl Fn(&Tab) -> bool) {
    if app.repeater.close_where(which) {
        flush(app);
        changed(app);
    }
}

impl State {
    /// [`close_tabs`] on the state; `false` when none matched.
    fn close_where(&mut self, which: impl Fn(&Tab) -> bool) -> bool {
        let r = self;
        let active = r.tab().map(|t| t.id.clone());
        let active_at = r.active;
        let (gone, kept): (Vec<Tab>, Vec<Tab>) = std::mem::take(&mut r.tabs)
            .into_iter()
            .partition(|t| which(t));
        if gone.is_empty() {
            r.tabs = kept;
            return false;
        }
        r.tabs = kept;
        // A closed tab keeps no connection; reopened, it starts on a new one.
        for tab in &gone {
            tab.connection.clear();
        }
        r.closed.extend(gone);
        if r.closed.len() > MAX_CLOSED {
            let extra = r.closed.len() - MAX_CLOSED;
            r.closed.drain(..extra);
        }
        if r.tabs.is_empty() {
            let tab = Tab::blank(r.next_n_with_closed(), &r.default_target);
            r.tabs.push(tab);
        }
        r.active = active
            .and_then(|a| r.tabs.iter().position(|t| t.id == a))
            .unwrap_or_else(|| active_at.min(r.tabs.len() - 1));
        normalize(r);
        true
    }
}

pub fn close_left(app: &mut App, id: &str) {
    let left = app.repeater.side_ids(id, true);
    close_tabs(app, |t| left.contains(&t.id));
}

pub fn close_right(app: &mut App, id: &str) {
    let right = app.repeater.side_ids(id, false);
    close_tabs(app, |t| right.contains(&t.id));
}

pub fn close_all(app: &mut App) {
    close_tabs(app, |_| true);
}

/// Bring back the last closed tab, after the active one. Its group comes back with it when the
/// group still exists; a tab of the same id open meanwhile gives it a new id.
pub fn reopen_closed(app: &mut App) {
    if app.repeater.reopen() {
        changed(app);
    }
}

impl State {
    fn reopen(&mut self) -> bool {
        let r = self;
        let Some(mut tab) = r.closed.pop() else {
            return false;
        };
        if r.tabs.iter().any(|t| t.id == tab.id) {
            tab.id = format!("rep-{}", r.next_n_with_closed());
        }
        let at = (r.active + 1).min(r.tabs.len());
        r.tabs.insert(at, tab);
        r.active = at;
        normalize(r);
        true
    }
}

impl State {
    /// The ids of the tabs left (or right) of tab `id`.
    fn side_ids(&self, id: &str, left: bool) -> Vec<String> {
        let Some(at) = self.tabs.iter().position(|t| t.id == id) else {
            return Vec::new();
        };
        let side = if left {
            &self.tabs[..at]
        } else {
            &self.tabs[at + 1..]
        };
        side.iter().map(|t| t.id.clone()).collect()
    }

    /// The number after the highest `rep-N` id, open or closed, so a reopened tab never
    /// takes the id of a new one.
    fn next_n_with_closed(&self) -> u64 {
        self.tabs
            .iter()
            .chain(&self.closed)
            .filter_map(|t| t.id.strip_prefix("rep-")?.parse::<u64>().ok())
            .max()
            .unwrap_or(0)
            + 1
    }
}

/// The ids of group `gid`'s tabs, in strip order.
pub fn group_tabs(r: &State, gid: &str) -> Vec<String> {
    r.tabs
        .iter()
        .filter(|t| t.group.as_deref() == Some(gid))
        .map(|t| t.id.clone())
        .collect()
}

pub fn all_tabs(r: &State) -> Vec<String> {
    r.tabs.iter().map(|t| t.id.clone()).collect()
}

/// A group send's request of one tab, framed from its editor. Exact-bytes tabs (Update
/// Content-Length off) go framed too: a group shares connections and timing, which needs
/// whole requests the engine can frame.
struct Prepared {
    id: String,
    target: String,
    raw: String,
    tags: bool,
    request: GroupRequest,
}

/// Send tabs `ids` together as `mode` says; each tab gets the send in its history.
pub fn send_tabs(app: &mut App, ids: Vec<String>, mode: GroupSendMode) {
    if app.repeater.busy.is_some() || ids.is_empty() {
        return;
    }
    let Some(host) = app.host.clone() else { return };
    let mut prepared = Vec::with_capacity(ids.len());
    for id in &ids {
        let Some(tab) = app.repeater.tabs.iter().find(|t| &t.id == id) else {
            continue;
        };
        let draft = Draft {
            auto_length: true,
            ..tab.draft()
        };
        match draft.prepare() {
            Ok(p) => prepared.push(Prepared {
                id: tab.id.clone(),
                target: tab.target.clone(),
                raw: tab.text.clone(),
                tags: tab.tags,
                request: GroupRequest {
                    request: p.request,
                    redirect: tab.redirect,
                    redirect_cookies: tab.redirect_cookies,
                },
            }),
            Err(e) => {
                let name = tab.name.clone();
                app.toast(Tone::Danger, format!("{name}: {e}"));
                return;
            }
        }
    }
    let requests = prepared.iter().map(|p| p.request.clone()).collect();
    app.repeater.busy = Some(Busy::Group);
    flush(app);
    let sent_at = now_ms();
    app.spawn(
        super::host::caught(host.send_group(requests, mode)),
        move |app, _, result| {
            app.repeater.busy = None;
            let outcomes = match result {
                Ok(outcomes) => outcomes,
                Err(e) => {
                    app.toast(
                        Tone::Danger,
                        app.format("repeater.group.send_failed", &[("error", &e)]),
                    );
                    return;
                }
            };
            if let Some(release) = outcomes.iter().find_map(|o| o.release.as_ref()) {
                let words = super::race::summary(release, &raced_statuses(&outcomes));
                app.toast(Tone::Neutral, words);
            }
            for (p, outcome) in prepared.into_iter().zip(outcomes) {
                let sent = sent_of(sent_at, &p, outcome);
                if let Some(tab) = app.repeater.tab_by_id(&p.id) {
                    tab.sends.push(sent);
                    if tab.sends.len() > MAX_SENDS {
                        tab.sends.remove(0);
                    }
                    tab.cursor = Some(tab.sends.len() - 1);
                    tab.hop = None;
                }
            }
            changed(app);
            flush(app);
        },
    );
}

/// What the race itself got for each request, not where a redirect after it ended.
fn raced_statuses(outcomes: &[GroupSendOutcome]) -> Vec<Option<u16>> {
    outcomes
        .iter()
        .map(|o| o.hops.first().map(|h| h.status_code))
        .collect()
}

/// One tab's part of a group send, a hop per exchange of its redirect chain. The responses
/// are read back from History when shown.
fn sent_of(sent_at_ms: i64, p: &Prepared, o: GroupSendOutcome) -> Sent {
    let hops = o
        .hops
        .into_iter()
        .map(|h| {
            Arc::new(Hop {
                method: h.method,
                url: h.url,
                traffic_id: h.traffic_id,
                status: h.status_code,
                headers: Default::default(),
                body_text: String::new(),
                body: Arc::default(),
                body_len: 0,
                duration_ms: h.duration_ms,
                version: Some(h.http_version),
                reused: None,
                restored: Restored::Pending,
            })
        })
        .collect();
    Sent {
        sent_at_ms,
        target: p.target.clone(),
        raw: p.raw.clone(),
        tags: p.tags,
        stop: o.stop,
        hops,
        error: if o.http1_may_work {
            o.error
                .map(|e| format!("{e}. {}", crate::i18n::text("repeater.group.use_http1")))
        } else {
            o.error
        },
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use proxy::group_send::GroupHop;
    use proxy::replay::{HttpVersion, RedirectMode, RedirectStop};

    use super::*;

    fn state(groups: &[(&str, Option<&str>)]) -> State {
        let mut r = State {
            tabs: groups
                .iter()
                .map(|(id, g)| {
                    let mut t = Tab::new((*id).to_string(), (*id).to_string());
                    t.group = g.map(str::to_string);
                    t
                })
                .collect(),
            ..State::default()
        };
        for g in groups.iter().filter_map(|(_, g)| *g) {
            if !r.groups.iter().any(|x| x.id == g) {
                r.groups.push(TabGroup {
                    id: g.to_string(),
                    name: g.to_string(),
                    color: "red".into(),
                    collapsed: false,
                });
            }
        }
        r
    }

    fn ids(r: &State) -> Vec<&str> {
        r.tabs.iter().map(|t| t.id.as_str()).collect()
    }

    #[test]
    fn a_groups_tabs_are_kept_together_and_empty_groups_go() {
        let mut r = state(&[
            ("rep-1", Some("g")),
            ("rep-2", None),
            ("rep-3", Some("g")),
            ("rep-4", Some("h")),
        ]);
        r.active = 2;
        normalize(&mut r);
        assert_eq!(ids(&r), ["rep-1", "rep-3", "rep-2", "rep-4"]);
        assert_eq!(r.tab().unwrap().id, "rep-3", "the active tab stays active");
        r.tabs[3].group = None;
        normalize(&mut r);
        assert_eq!(
            r.groups.iter().map(|g| g.id.as_str()).collect::<Vec<_>>(),
            ["g"]
        );
        r.tabs[2].group = Some("gone".into());
        normalize(&mut r);
        assert_eq!(r.tabs[2].group, None);
    }

    #[test]
    fn closed_tabs_reopen_newest_first_with_fresh_ids_when_taken() {
        let mut r = state(&[("rep-1", None), ("rep-2", None), ("rep-3", None)]);
        r.active = 1;
        let right = r.side_ids("rep-2", false);
        assert!(r.close_where(|t| right.contains(&t.id)));
        let left = r.side_ids("rep-2", true);
        assert!(r.close_where(|t| left.contains(&t.id)));
        assert_eq!(ids(&r), ["rep-2"]);
        assert!(!r.close_where(|_| false));
        assert!(r.close_where(|_| true));
        assert_eq!(ids(&r), ["rep-4"], "closing all leaves a new tab");
        for _ in 0..3 {
            assert!(r.reopen());
        }
        assert_eq!(ids(&r), ["rep-4", "rep-2", "rep-1", "rep-3"]);
        assert!(!r.reopen(), "nothing left to reopen");
    }

    #[test]
    fn a_tab_joins_after_its_group_and_leaves_it_whole() {
        let mut r = state(&[("rep-1", None), ("rep-2", None), ("rep-3", None)]);
        r.new_group("rep-1");
        let gid = r.groups[0].id.clone();
        assert_eq!(
            (r.groups[0].name.as_str(), r.groups[0].color.as_str()),
            ("Group 1", "red")
        );
        r.set_group("rep-3", Some(gid.clone()));
        assert_eq!(ids(&r), ["rep-1", "rep-3", "rep-2"]);
        r.set_group("rep-1", None);
        assert_eq!(ids(&r), ["rep-3", "rep-1", "rep-2"]);
        assert_eq!(group_tabs(&r, &gid), ["rep-3"]);
        r.set_group("rep-3", None);
        assert!(r.groups.is_empty(), "a group with no tabs goes");
    }

    #[test]
    fn a_group_send_outcome_becomes_pending_hops_or_a_failure() {
        let p = Prepared {
            id: "rep-1".into(),
            target: "http://a.test".into(),
            raw: "GET / HTTP/1.1\n\n".into(),
            tags: false,
            request: GroupRequest {
                request: proxy::ReplayRequest {
                    method: "GET".into(),
                    url: "http://a.test/".into(),
                    headers: Default::default(),
                    body: Vec::new(),
                },
                redirect: RedirectMode::Always,
                redirect_cookies: true,
            },
        };
        let hop = |url: &str, status_code, traffic_id| GroupHop {
            method: "GET".into(),
            url: url.into(),
            status_code,
            traffic_id,
            duration_ms: 3,
            http_version: HttpVersion::Http2,
        };
        let ok = sent_of(
            1,
            &p,
            GroupSendOutcome {
                index: 0,
                hops: vec![
                    hop("http://a.test/", 302, 8),
                    hop("http://b.test/landing", 204, 9),
                ],
                stop: RedirectStop::Final,
                error: None,
                release: None,
                http1_may_work: false,
            },
        );
        assert_eq!(ok.stop, RedirectStop::Final);
        assert_eq!(
            ok.hops
                .iter()
                .map(|h| (h.url.as_str(), h.traffic_id, h.status))
                .collect::<Vec<_>>(),
            [
                ("http://a.test/", 8, 302),
                ("http://b.test/landing", 9, 204)
            ]
        );
        assert!(ok.hops.iter().all(|h| h.restored == Restored::Pending));
        let failed = sent_of(
            1,
            &p,
            GroupSendOutcome {
                index: 0,
                hops: Vec::new(),
                stop: RedirectStop::Failed,
                error: Some("closed".into()),
                release: None,
                http1_may_work: false,
            },
        );
        assert!(
            ok.hops
                .iter()
                .all(|h| h.version == Some(HttpVersion::Http2))
        );
        assert_eq!(failed.stop, RedirectStop::Failed);
        assert_eq!(failed.error.as_deref(), Some("closed"));

        let redirected = GroupSendOutcome {
            index: 0,
            hops: vec![
                hop("http://a.test/", 302, 8),
                hop("http://a.test/done", 200, 9),
            ],
            stop: RedirectStop::Final,
            error: None,
            release: None,
            http1_may_work: false,
        };
        assert_eq!(raced_statuses(&[redirected]), [Some(302)]);

        let unfit = sent_of(
            1,
            &p,
            GroupSendOutcome {
                index: 0,
                hops: Vec::new(),
                stop: RedirectStop::Failed,
                error: Some("HTTP/2: too many".into()),
                release: None,
                http1_may_work: true,
            },
        );
        assert_eq!(
            unfit.error.as_deref(),
            Some("HTTP/2: too many. You can send it in parallel over HTTP/1.1 from the same menu.")
        );
    }
}
