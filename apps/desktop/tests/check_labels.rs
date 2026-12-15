//! A check control's words are the body size: the same 13 px as the text round it.
//!
//! Weft's own checkbox, switch and radio set their label in the theme's `md` step, which is this
//! app's 15 px title role. A pane that builds one of them directly (instead of `ui::checkbox`,
//! `ui::switch`, `ui::radio_group`) shows its label larger than the body text. This walks every
//! pane's pages (those that need no server port), one headless run per pane, dumps the tree,
//! and fails on any checkbox, switch or radio that holds a text taller than the body line, and
//! on a run that found no check control with its words at all.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
#[path = "common/fill.rs"]
mod fill;
mod net;

use std::path::Path;
use std::sync::LazyLock;

use common::{app, seed_history};
use serde_json::Value;

/// The line heights at the default 13 px UI font of the body role (18) and the label role (16,
/// a segmented control's cells, which also carry the radio role). A text of either is a whole
/// number of its lines high; Weft's `md` label (the title role, 20 px a line) is neither.
const BODY_LINE: f64 = 18.0;
const LABEL_LINE: f64 = 16.0;

fn whole_lines(h: f64) -> bool {
    [BODY_LINE, LABEL_LINE]
        .iter()
        .any(|l| ((h / l) - (h / l).round()).abs() * l <= 0.5)
}

static ECHO: LazyLock<u16> = LazyLock::new(net::echo_server);

fn pane_titles() -> Vec<(String, String)> {
    let src = std::fs::read_to_string("src/panes/mod.rs").unwrap();
    let src = src.split("impl Pane {").nth(1).unwrap();
    let table = |func: &str| -> Vec<(String, String)> {
        let body = src.split(func).nth(1).unwrap();
        body[..body.find("\n    }\n").unwrap()]
            .lines()
            .filter_map(|l| {
                let (variant, value) = l.trim().strip_prefix("Pane::")?.split_once(" => \"")?;
                Some((variant.to_string(), value.strip_suffix("\",")?.to_string()))
            })
            .collect()
    };
    let titles: std::collections::HashMap<String, String> =
        table("pub fn title(self)").into_iter().collect();
    table("pub fn id(self)")
        .into_iter()
        .map(|(variant, id)| (id, titles[&variant].clone()))
        .collect()
}

/// The steps of each page of `id`, with the ports and the fixtures path filled in.
fn pages(id: &str) -> Vec<String> {
    let file = Path::new("tests/layout_pages").join(format!("{id}.pages"));
    let steps = std::fs::read_to_string(file)
        .unwrap_or_default()
        .replace("{echo}", &ECHO.to_string())
        .replace("{jwt}", &fill::lab_jwt())
        .replace("{free1}", &net::free_port().to_string())
        .replace("{free2}", &net::free_port().to_string())
        .replace(
            "{fixtures}",
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .display()
                .to_string(),
        );
    let mut out = vec![String::new()];
    for line in steps.lines() {
        match line.strip_prefix("== ") {
            Some(_) => out.push(String::new()),
            None if out.len() > 1 => {
                let last = out.last_mut().unwrap();
                last.push_str(line);
                last.push('\n');
            }
            None => {}
        }
    }
    out
}

struct Seen {
    words: usize,
    big: Vec<String>,
}

fn walk(n: &Value, inside: Option<&str>, at: &str, seen: &mut Seen) {
    let role = n["role"].as_str().unwrap_or_default();
    let key = n["key"].as_str().unwrap_or_default();
    let inside = if matches!(role, "checkbox" | "switch" | "radio") {
        Some(key)
    } else {
        inside
    };
    if role == "text" && n["text"].as_str().is_some_and(|t| !t.is_empty()) {
        let h = n["bounds"]["h"].as_f64().unwrap_or(0.0);
        if let Some(control) = inside
            && !whole_lines(h)
        {
            seen.big.push(format!(
                "{at}: {control}: label {:?} is {h} px high, not a whole number of {BODY_LINE} px body lines",
                n["text"].as_str().unwrap_or_default()
            ));
        }
        if key.ends_with(":label") && whole_lines(h) {
            seen.words += 1;
        }
    }
    for k in n["children"].as_array().into_iter().flatten() {
        walk(k, inside, at, seen);
    }
}

/// Two Repeater tabs, as the layout lint seeds them, for the pages that press them.
fn seed_repeater(folder: &Path) {
    let layout = penta_core::WorkspaceLayout::from_root(folder.join(".penta").join("workspace"));
    let store = penta_core::WorkspaceStore::open(&layout.db_file).unwrap();
    let tab = |id: &str, name: &str, raw: &str| {
        serde_json::json!({
            "id": id, "name": name, "target": "https://shop.example", "raw": raw,
            "redirectMode": "never", "autoContentLength": true, "http2": false,
            "history": { "cursor": -1, "entries": [] },
        })
    };
    let tabs = serde_json::json!({
        "version": 2,
        "activeTabId": "rep-1",
        "tabs": [
            tab("rep-1", "Request 1", "GET /api/products?q=apple HTTP/1.1\nHost: shop.example\n\n"),
            tab("rep-2", "Request 2", "POST /rest/user/login HTTP/1.1\nHost: shop.example\n\n{}\n"),
        ],
    });
    store
        .set_kv("repeater_tabs_v2", &tabs.to_string(), common::T0)
        .unwrap();
}

/// Opens `title`, walks `id`'s pages and reads each page's tree.
fn trees(id: &str, title: &str) -> Result<Vec<(String, Value)>, String> {
    let folder = seed_history(&format!("check-labels-{id}"));
    seed_repeater(&folder);
    let dir = folder.parent().unwrap().join("trees");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut script = String::from("size 1512 949\na11y on\ndark on\nsettle\n");
    let mut files = Vec::new();
    // WebSockets' pages press a connection the layout lint seeds, and Terminal's wait on a
    // real shell whose speed is the machine's; neither pane has a check control.
    let take = if matches!(id, "websockets" | "terminal") {
        1
    } else {
        usize::MAX
    };
    for (i, steps) in pages(id).iter().take(take).enumerate() {
        if i == 0 {
            script.push_str(&format!(
                "key k cmd\ntick 100\nsettle\ntype {title}\ntick 100\nkey Enter\ntick 200\n"
            ));
        }
        script.push_str(steps);
        let file = dir.join(format!("{i}.json"));
        script.push_str(&format!("tick 100\nsettle\ntree {}\n", file.display()));
        files.push((format!("{id}/{i}"), file));
    }
    let path = dir.join("run.weft");
    std::fs::write(&path, script).unwrap();
    let out = app(&folder)
        .env("HOME", folder.parent().unwrap())
        .args(["--script", &path.display().to_string()])
        .output()
        .expect("the app starts");
    if !out.status.success() {
        return Err(format!("{id}: {}", String::from_utf8_lossy(&out.stderr)));
    }
    let trees = files
        .into_iter()
        .map(|(at, f)| {
            let raw = std::fs::read_to_string(f).unwrap();
            (at, serde_json::from_str(&raw).unwrap())
        })
        .collect();
    let _ = std::fs::remove_dir_all(folder.parent().unwrap());
    Ok(trees)
}

#[test]
fn every_check_control_label_is_body_size() {
    // `CHECK_LABELS_PANE=<id>` walks one pane.
    let only = std::env::var("CHECK_LABELS_PANE").ok();
    let mut seen = Seen {
        words: 0,
        big: Vec::new(),
    };
    for (id, title) in pane_titles() {
        if only.as_deref().is_some_and(|o| o != id) {
            continue;
        }
        match trees(&id, &title) {
            Ok(all) => {
                for (at, tree) in all {
                    walk(&tree, None, &at, &mut seen);
                }
            }
            Err(e) => seen.big.push(e),
        }
    }
    assert!(seen.big.is_empty(), "{}", seen.big.join("\n"));
    assert!(
        only.is_some() || seen.words >= 5,
        "only {} check control labels found: the walk reaches none of them",
        seen.words
    );
}
