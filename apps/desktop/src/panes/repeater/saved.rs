//! The workspace's saved Repeater tabs, under the KV key `repeater_tabs_v2`. Version 2 is the
//! JSON React wrote (`serializeRepeaterTabs` in `lib/repeater.ts`); version 3 adds tab groups
//! (`groups`, and each tab's `group`), `processCookies` and `unpack`, and reads version 2 as
//! ungrouped tabs with both on. Responses are kept as History traffic ids and read back when
//! shown.

use std::sync::Arc;

use domain::HeaderList;
use proxy::replay::{HttpVersion, RedirectMode, RedirectStop};
use proxy::{decode_body_b64, encode_body_b64};
use serde_json::{Map, Value, json};

use super::compare::{Compare, With};
use super::groups::TabGroup;
use super::wire::{HeldBody, body_text_unedited, draft_from_request};
use super::{Hop, MAX_SENDS, Restored, Sent, Tab};
use crate::http_text::head_and_body;
use crate::panes::comparer::MaskSet;

/// The format [`serialize`] writes.
const VERSION: u64 = 3;
/// Held exact bodies above this much base64 are not saved.
const HELD_BODY_SAVE_CAP: usize = 256 * 1024;

/// A tab as the workspace keeps it.
#[derive(Debug, PartialEq)]
pub struct SavedTab {
    pub id: String,
    pub name: String,
    pub target: String,
    pub raw: String,
    pub tags: bool,
    pub held: Option<HeldBody>,
    pub redirect: RedirectMode,
    pub redirect_cookies: bool,
    pub unpack: bool,
    pub group: Option<String>,
    pub auto_length: bool,
    pub http2: bool,
    pub reuse_connection: bool,
    pub race_http1: bool,
    pub sends: Vec<Sent>,
    pub cursor: Option<usize>,
    pub(super) compare: Compare,
}

/// What [`deserialize`] reads.
#[derive(Debug, Default, PartialEq)]
pub struct SavedTabs {
    pub tabs: Vec<SavedTab>,
    pub groups: Vec<TabGroup>,
    pub active: Option<String>,
}

/// The held body worth saving: small enough, and still what the editor's body says.
fn saved_held(raw: &str, held: Option<&HeldBody>) -> Option<Value> {
    let held = held?;
    if held.bytes.len().div_ceil(3) * 4 > HELD_BODY_SAVE_CAP {
        return None;
    }
    body_text_unedited(head_and_body(raw).1, &held.text)
        .then(|| json!({ "text": held.text, "b64": encode_body_b64(&held.bytes) }))
}

fn mode_name(mode: RedirectMode) -> &'static str {
    match mode {
        RedirectMode::Never => "never",
        RedirectMode::SameHost => "same_host",
        RedirectMode::InScope => "in_scope",
        RedirectMode::Always => "always",
    }
}

fn stop_name(stop: RedirectStop) -> &'static str {
    match stop {
        RedirectStop::Final => "final",
        RedirectStop::NotFollowed => "not_followed",
        RedirectStop::CrossHost => "cross_host",
        RedirectStop::OutOfScope => "out_of_scope",
        RedirectStop::HopLimit => "hop_limit",
        RedirectStop::InvalidLocation => "invalid_location",
        RedirectStop::Failed => "failed",
    }
}

fn version_name(v: HttpVersion) -> &'static str {
    match v {
        HttpVersion::Http11 => "HTTP/1.1",
        HttpVersion::Http2 => "HTTP/2",
    }
}

/// The tabs and groups as version 3: React's keys, in its order, then the group keys.
pub fn serialize(tabs: &[Tab], groups: &[TabGroup], active: Option<&str>) -> String {
    let tabs: Vec<Value> = tabs.iter().map(tab_json).collect();
    let groups: Vec<Value> = groups
        .iter()
        .map(|g| json!({ "id": g.id, "name": g.name, "color": g.color, "collapsed": g.collapsed }))
        .collect();
    let mut root = Map::new();
    root.insert("version".into(), json!(VERSION));
    root.insert("activeTabId".into(), json!(active));
    root.insert("tabs".into(), Value::Array(tabs));
    root.insert("groups".into(), Value::Array(groups));
    Value::Object(root).to_string()
}

fn tab_json(tab: &Tab) -> Value {
    let entries: Vec<Value> = tab
        .sends
        .iter()
        .map(|sent| {
            let hops: Vec<Value> = sent
                .hops
                .iter()
                .map(|hop| {
                    let mut h = Map::new();
                    h.insert("method".into(), json!(hop.method));
                    h.insert("url".into(), json!(hop.url));
                    h.insert("trafficId".into(), json!(hop.traffic_id));
                    h.insert("statusCode".into(), json!(hop.status));
                    h.insert("bodyLen".into(), json!(hop.body_len));
                    h.insert("durationMs".into(), json!(hop.duration_ms));
                    if let Some(v) = hop.version {
                        h.insert("httpVersion".into(), json!(version_name(v)));
                    }
                    if let Some(reused) = hop.reused {
                        h.insert("connectionReused".into(), json!(reused));
                    }
                    Value::Object(h)
                })
                .collect();
            let mut e = Map::new();
            e.insert("sentAt".into(), json!(sent.sent_at_ms));
            e.insert("target".into(), json!(sent.target));
            e.insert("raw".into(), json!(sent.raw));
            if sent.tags {
                e.insert("tags".into(), json!(true));
            }
            e.insert("stop".into(), json!(stop_name(sent.stop)));
            e.insert("error".into(), json!(sent.error));
            e.insert("hops".into(), Value::Array(hops));
            Value::Object(e)
        })
        .collect();
    let cursor = tab.cursor.and_then(|c| i64::try_from(c).ok()).unwrap_or(-1);
    let mut t = Map::new();
    t.insert("id".into(), json!(tab.id));
    t.insert("name".into(), json!(tab.name));
    t.insert("target".into(), json!(tab.target));
    t.insert("raw".into(), json!(tab.text));
    if tab.tags {
        t.insert("tags".into(), json!(true));
    }
    if let Some(held) = saved_held(&tab.text, tab.held.as_ref()) {
        t.insert("heldBody".into(), held);
    }
    t.insert("redirectMode".into(), json!(mode_name(tab.redirect)));
    t.insert("autoContentLength".into(), json!(tab.auto_length));
    t.insert("http2".into(), json!(tab.http2));
    t.insert("reuseConnection".into(), json!(tab.reuse_connection));
    t.insert(
        "history".into(),
        json!({ "cursor": cursor, "entries": entries }),
    );
    t.insert("processCookies".into(), json!(tab.redirect_cookies));
    t.insert("unpack".into(), json!(tab.unpack));
    if tab.race_http1 {
        t.insert("raceHttp1".into(), json!(true));
    }
    if tab.compare != Compare::default() {
        let Compare { on, with, masks } = &tab.compare;
        let sent_at = match with {
            With::Previous => None,
            With::Send(at) => Some(at),
        };
        t.insert(
            "compare".into(),
            json!({ "on": on, "sentAt": sent_at, "masks": masks.text() }),
        );
    }
    t.insert("group".into(), json!(tab.group));
    Value::Object(t)
}

fn str_of<'a>(row: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    row.get(key).and_then(Value::as_str)
}

fn held_of(value: Option<&Value>) -> Option<HeldBody> {
    let row = value?.as_object()?;
    let text = str_of(row, "text")?;
    let bytes = decode_body_b64(str_of(row, "b64")?).ok()?;
    Some(HeldBody {
        text: text.to_string(),
        bytes,
    })
}

fn read_compare(value: Option<&Value>) -> Compare {
    let Some(row) = value.and_then(Value::as_object) else {
        return Compare::default();
    };
    Compare {
        on: row.get("on") == Some(&Value::Bool(true)),
        with: (row.get("sentAt").and_then(Value::as_i64)).map_or(With::Previous, With::Send),
        masks: MaskSet::new(str_of(row, "masks").unwrap_or_default().to_string()),
    }
}

/// A saved draft; also reads the older `url`/`method` rows of the first Repeater.
fn read_draft(row: &Map<String, Value>) -> Option<SavedTab> {
    let id = str_of(row, "id")?.to_string();
    let name = str_of(row, "name")?.to_string();
    let (target, raw, held) = match (str_of(row, "target"), str_of(row, "raw")) {
        (Some(target), Some(raw)) => (
            target.to_string(),
            raw.to_string(),
            held_of(row.get("heldBody")),
        ),
        _ => {
            let url = str_of(row, "url")?;
            let method = str_of(row, "method")?;
            let auth = str_of(row, "authHeader").map_or("", str::trim);
            let headers = if auth.is_empty() {
                Vec::new()
            } else {
                vec![("Authorization".to_string(), auth.to_string())]
            };
            let body = str_of(row, "body").unwrap_or("");
            let (target, raw) = draft_from_request(method, url, &headers, body);
            (target, raw, None)
        }
    };
    let redirect = match str_of(row, "redirectMode") {
        Some("same_host") => RedirectMode::SameHost,
        Some("in_scope") => RedirectMode::InScope,
        Some("always") => RedirectMode::Always,
        _ => RedirectMode::Never,
    };
    let (sends, cursor) = read_history(row.get("history"));
    Some(SavedTab {
        id,
        name,
        target,
        raw,
        tags: row.get("tags") == Some(&Value::Bool(true)),
        held,
        redirect,
        redirect_cookies: row.get("processCookies") != Some(&Value::Bool(false)),
        unpack: row.get("unpack") != Some(&Value::Bool(false)),
        group: str_of(row, "group").map(str::to_string),
        http2: row.get("http2") == Some(&Value::Bool(true)),
        reuse_connection: row.get("reuseConnection") != Some(&Value::Bool(false)),
        race_http1: row.get("raceHttp1") == Some(&Value::Bool(true)),
        auto_length: row.get("autoContentLength") != Some(&Value::Bool(false)),
        sends,
        cursor,
        compare: read_compare(row.get("compare")),
    })
}

fn read_hop(value: &Value) -> Option<Hop> {
    let row = value.as_object()?;
    let num = |key: &str| row.get(key).and_then(Value::as_f64);
    let version = match str_of(row, "httpVersion") {
        Some("HTTP/1.1") => Some(HttpVersion::Http11),
        Some("HTTP/2") => Some(HttpVersion::Http2),
        _ => None,
    };
    Some(Hop {
        method: str_of(row, "method")?.to_string(),
        url: str_of(row, "url")?.to_string(),
        traffic_id: num("trafficId")? as i64,
        status: num("statusCode")? as u16,
        headers: HeaderList::new(),
        body_text: String::new(),
        body: Arc::default(),
        body_len: num("bodyLen").unwrap_or(0.0) as usize,
        duration_ms: num("durationMs").unwrap_or(0.0) as u64,
        version,
        reused: row.get("connectionReused").and_then(Value::as_bool),
        cut: None,
        restored: Restored::Pending,
    })
}

fn read_send(value: &Value) -> Option<Sent> {
    let row = value.as_object()?;
    let stop = match str_of(row, "stop") {
        Some("final") => RedirectStop::Final,
        Some("not_followed") => RedirectStop::NotFollowed,
        Some("cross_host") => RedirectStop::CrossHost,
        Some("out_of_scope") => RedirectStop::OutOfScope,
        Some("hop_limit") => RedirectStop::HopLimit,
        Some("invalid_location") => RedirectStop::InvalidLocation,
        _ => RedirectStop::Failed,
    };
    Some(Sent {
        sent_at_ms: row.get("sentAt").and_then(Value::as_f64)? as i64,
        target: str_of(row, "target")?.to_string(),
        raw: str_of(row, "raw")?.to_string(),
        tags: row.get("tags") == Some(&Value::Bool(true)),
        hops: row
            .get("hops")?
            .as_array()?
            .iter()
            .filter_map(read_hop)
            .map(Arc::new)
            .collect(),
        stop,
        error: str_of(row, "error").map(str::to_string),
    })
}

fn read_history(value: Option<&Value>) -> (Vec<Sent>, Option<usize>) {
    let Some(row) = value.and_then(Value::as_object) else {
        return (Vec::new(), None);
    };
    let Some(entries) = row.get("entries").and_then(Value::as_array) else {
        return (Vec::new(), None);
    };
    let mut sends: Vec<Sent> = entries.iter().filter_map(read_send).collect();
    if sends.len() > MAX_SENDS {
        sends.drain(..sends.len() - MAX_SENDS);
    }
    if sends.is_empty() {
        return (sends, None);
    }
    let last = sends.len() - 1;
    let cursor = match row.get("cursor").and_then(Value::as_f64) {
        Some(c) if c.fract() == 0.0 => (c.max(0.0) as usize).min(last),
        _ => last,
    };
    (sends, Some(cursor))
}

fn read_group(value: &Value) -> Option<TabGroup> {
    let row = value.as_object()?;
    let color = str_of(row, "color").filter(|c| ui::theme::HIGHLIGHTS.contains(c));
    Some(TabGroup {
        id: str_of(row, "id")?.to_string(),
        name: str_of(row, "name")?.to_string(),
        color: color.unwrap_or(ui::theme::HIGHLIGHTS[0]).to_string(),
        collapsed: row.get("collapsed") == Some(&Value::Bool(true)),
    })
}

/// Tabs saved by [`serialize`] (version 3) or by React (version 2, no groups); unreadable
/// tabs, groups and sends are skipped.
pub fn deserialize(json: &str) -> SavedTabs {
    let Ok(value) = serde_json::from_str::<Value>(json) else {
        return SavedTabs::default();
    };
    let Some(tabs) = value.get("tabs").and_then(Value::as_array) else {
        return SavedTabs::default();
    };
    let tabs: Vec<SavedTab> = tabs
        .iter()
        .filter_map(|row| read_draft(row.as_object()?))
        .collect();
    let active = value
        .get("activeTabId")
        .and_then(Value::as_str)
        .filter(|id| tabs.iter().any(|t| t.id == *id))
        .map(str::to_string);
    let groups = value
        .get("groups")
        .and_then(Value::as_array)
        .map(|g| g.iter().filter_map(read_group).collect())
        .unwrap_or_default();
    SavedTabs {
        tabs,
        groups,
        active,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A tab React saved: drafts, a held body, a failed and a followed send.
    const REACT: &str = r#"{"version":2,"activeTabId":"rep-2","tabs":[{"id":"rep-1","name":"Request 1","target":"http://127.0.0.1:3000","raw":"GET / HTTP/1.1\nHost: 127.0.0.1:3000\n\n","redirectMode":"never","autoContentLength":true,"http2":false,"history":{"cursor":-1,"entries":[]}},{"id":"rep-2","name":"Login","target":"https://a.test","raw":"POST /l HTTP/1.1\nHost: a.test\nContent-Length: 2\n\nhi","heldBody":{"text":"hi","b64":"AAE="},"redirectMode":"same_host","autoContentLength":false,"http2":true,"history":{"cursor":0,"entries":[{"sentAt":1796119200000,"target":"https://a.test","raw":"POST /l HTTP/1.1\n\nhi","stop":"failed","error":"policy denied replay","hops":[]},{"sentAt":1796119201000,"target":"https://a.test","raw":"POST /l HTTP/1.1\n\nhi","stop":"final","error":null,"hops":[{"method":"POST","url":"https://a.test/l","trafficId":7,"statusCode":302,"bodyLen":0,"durationMs":3,"httpVersion":"HTTP/2"},{"method":"GET","url":"https://a.test/home","trafficId":8,"statusCode":200,"bodyLen":12,"durationMs":4}]}]}},{"name":"no id"}]}"#;

    fn tab_of(saved: SavedTab) -> Tab {
        let mut tab = Tab::new(saved.id, saved.name);
        tab.target = saved.target;
        tab.text = saved.raw;
        tab.tags = saved.tags;
        tab.held = saved.held;
        tab.redirect = saved.redirect;
        tab.redirect_cookies = saved.redirect_cookies;
        tab.unpack = saved.unpack;
        tab.group = saved.group;
        tab.auto_length = saved.auto_length;
        tab.http2 = saved.http2;
        tab.reuse_connection = saved.reuse_connection;
        tab.race_http1 = saved.race_http1;
        tab.sends = saved.sends;
        tab.cursor = saved.cursor;
        tab.compare = saved.compare;
        tab
    }

    #[test]
    fn version_2_tabs_migrate_to_version_3_ungrouped() {
        let saved = deserialize(REACT);
        assert_eq!(saved.active.as_deref(), Some("rep-2"));
        assert!(saved.groups.is_empty());
        let tabs = saved.tabs;
        assert_eq!(tabs.len(), 2);
        let login = &tabs[1];
        assert_eq!(login.redirect, RedirectMode::SameHost);
        assert!(login.http2 && !login.auto_length);
        assert!(login.redirect_cookies && login.unpack && login.group.is_none());
        assert_eq!(login.held.as_ref().unwrap().bytes, [0, 1]);
        assert_eq!(login.cursor, Some(0));
        assert_eq!(
            login.sends[0].error.as_deref(),
            Some("policy denied replay")
        );
        let hops = &login.sends[1].hops;
        assert_eq!((hops[0].traffic_id, hops[0].status), (7, 302));
        assert_eq!(hops[0].version, Some(HttpVersion::Http2));
        assert_eq!(hops[1].version, None);
        assert_eq!(hops[1].restored, Restored::Pending);
        let tabs: Vec<Tab> = tabs.into_iter().map(tab_of).collect();
        let written = serialize(&tabs, &[], saved.active.as_deref());
        let have: Value = serde_json::from_str(&written).unwrap();
        assert_eq!(have["version"], 3);
        assert_eq!(have["groups"], json!([]));
        // Every version 2 key is written as it was read; version 3 adds its own.
        let want: Value = serde_json::from_str(REACT).unwrap();
        for (old, new) in want["tabs"]
            .as_array()
            .unwrap()
            .iter()
            .zip(have["tabs"].as_array().unwrap())
        {
            for (key, value) in old.as_object().unwrap() {
                assert_eq!(&new[key], value, "{key}");
            }
            assert_eq!(new["processCookies"], true);
            assert_eq!(new["unpack"], true);
            assert_eq!(new["group"], Value::Null);
        }
        assert_eq!(have["activeTabId"], "rep-2");
    }

    #[test]
    fn version_3_groups_and_settings_round_trip() {
        let saved = deserialize(REACT);
        let mut tabs: Vec<Tab> = saved.tabs.into_iter().map(tab_of).collect();
        tabs[0].group = Some("grp-1".into());
        tabs[1].redirect = RedirectMode::InScope;
        tabs[1].redirect_cookies = false;
        tabs[1].unpack = false;
        tabs[1].reuse_connection = false;
        tabs[1].race_http1 = true;
        tabs[1].tags = true;
        tabs[1].sends[0].tags = true;
        tabs[1].compare = Compare {
            on: true,
            with: With::Send(tabs[1].sends[0].sent_at_ms),
            masks: MaskSet::new("^Date: .*$".into()),
        };
        Arc::make_mut(&mut tabs[1].sends[1].hops[0]).reused = Some(true);
        let groups = vec![TabGroup {
            id: "grp-1".into(),
            name: "Checkout".into(),
            color: "blue".into(),
            collapsed: true,
        }];
        let again = deserialize(&serialize(&tabs, &groups, Some("rep-1")));
        assert_eq!(again.groups, groups);
        assert_eq!(again.tabs[0].group.as_deref(), Some("grp-1"));
        let login = &again.tabs[1];
        assert_eq!(login.redirect, RedirectMode::InScope);
        assert!(!login.redirect_cookies && !login.unpack);
        assert!(!login.reuse_connection && again.tabs[0].reuse_connection);
        assert!(login.race_http1 && !again.tabs[0].race_http1);
        assert!(login.tags && !again.tabs[0].tags);
        assert!(login.sends[0].tags && !login.sends[1].tags);
        assert_eq!(login.compare, tabs[1].compare);
        assert!(!again.tabs[0].compare.on);
        let hops = &login.sends[1].hops;
        assert_eq!((hops[0].reused, hops[1].reused), (Some(true), None));
        let junk = deserialize(
            r#"{"version":3,"tabs":[],"groups":[{"id":"g","name":"G","color":"plaid"},{"name":"no id"}]}"#,
        );
        assert_eq!(junk.groups.len(), 1);
        assert_eq!(junk.groups[0].color, "red", "an unknown colour falls back");
    }

    #[test]
    fn an_edited_held_body_is_not_saved() {
        let tabs = deserialize(REACT).tabs;
        let mut tab = tab_of(tabs.into_iter().nth(1).unwrap());
        tab.text.push('!');
        let have: Value = serde_json::from_str(&serialize(&[tab], &[], None)).unwrap();
        assert!(have["tabs"][0].get("heldBody").is_none());
        assert_eq!(have["activeTabId"], Value::Null);
    }

    #[test]
    fn legacy_rows_and_junk() {
        let saved = deserialize(
            r#"{"tabs":[{"id":"rep-1","name":"Old","method":"PUT","url":"https://a.test/x","authHeader":" Bearer t ","body":"b"}],"activeTabId":"gone"}"#,
        );
        assert_eq!(saved.active, None);
        let tabs = saved.tabs;
        assert_eq!(tabs[0].target, "https://a.test");
        assert_eq!(
            tabs[0].raw,
            "PUT /x HTTP/1.1\nHost: a.test\nAuthorization: Bearer t\n\nb"
        );
        assert!(deserialize("not json").tabs.is_empty());
        assert!(deserialize("[]").tabs.is_empty());
    }
}
