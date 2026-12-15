//! Target's three members at 1280x800 and 1512x949 over a seeded workspace: Site map (tree,
//! requests and the message pair as distinct parts), Scope (one centred column, its Save bar in
//! it) and Issue definitions (the table fills the pane, the detail is a part). The test reads the
//! element tree (script step `tree`) and checks where each region lies; the lint
//! (`tests/layout_lint.rs`) judges what is inside each.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::HashMap;

use common::{app, seed_history};
use serde_json::Value;

const SIZES: [(u32, u32); 2] = [(1280, 800), (1512, 949)];
/// The gutter between two parts of a split.
const DIVIDER: f32 = 10.0;
/// What a pane keeps between its edge and a form column.
const INSET: f32 = 16.0;
/// The widest a form column is.
const COLUMN_W: f32 = 880.0;
const EPS: f32 = 1.0;

#[derive(Clone, Copy, Debug)]
struct Rect {
    x: f32,
    y: f32,
    w: f32,
    h: f32,
}

impl Rect {
    fn right(&self) -> f32 {
        self.x + self.w
    }
    fn bottom(&self) -> f32 {
        self.y + self.h
    }
}

/// The first box of each key in a tree file.
fn boxes(file: &str) -> HashMap<String, Rect> {
    fn walk(v: &Value, out: &mut HashMap<String, Rect>) {
        if let Some(key) = v.get("key").and_then(Value::as_str) {
            let b = &v["bounds"];
            let f = |k: &str| b.get(k).and_then(Value::as_f64).unwrap_or(0.0) as f32;
            out.entry(key.to_string()).or_insert(Rect {
                x: f("x"),
                y: f("y"),
                w: f("w"),
                h: f("h"),
            });
        }
        if let Some(kids) = v.get("children").and_then(Value::as_array) {
            kids.iter().for_each(|k| walk(k, out));
        }
    }
    let raw = std::fs::read_to_string(file).unwrap_or_else(|e| panic!("{file}: {e}"));
    let mut out = HashMap::new();
    walk(&serde_json::from_str(&raw).unwrap(), &mut out);
    out
}

fn at<'a>(b: &'a HashMap<String, Rect>, key: &str, case: &str) -> &'a Rect {
    b.get(key)
        .unwrap_or_else(|| panic!("{case}: {key} is not drawn"))
}

fn near(a: f32, b: f32, what: &str, case: &str) {
    assert!((a - b).abs() <= EPS, "{case}: {what}: {a} is not {b}");
}

#[test]
fn target_regions_fill_their_panes() {
    let folder = seed_history("target-layout");
    let dir = folder.parent().unwrap().join("trees");
    std::fs::create_dir_all(&dir).unwrap();
    let tree = |name: &str, w: u32, h: u32| {
        format!(
            "size {w} {h}\nsettle\ntree {}\n",
            dir.join(format!("{name}-{w}x{h}.json")).display()
        )
    };
    let each = |name: &str| {
        SIZES
            .iter()
            .map(|&(w, h)| tree(name, w, h))
            .collect::<String>()
    };
    let mut script = String::from(
        "size 1280 800\na11y on\nsettle\nkey k cmd\ntick 100\nsettle\ntype Site map\ntick 100\nkey Enter\ntick 300\nsettle\n",
    );
    // Site map: the tree and the requests, then a chosen request with its pair.
    script.push_str("press sitemap-node-https://shop.example:443/\ntick 300\nsettle\n");
    script.push_str(&each("sitemap"));
    script.push_str("press sitemap-req-1\ntick 300\nsettle\n");
    script.push_str(&each("sitemap-pair"));
    // Scope, with a rule and its panel open, then closed.
    script.push_str("press shell-island-target-tabs:1\ntick 300\nsettle\n");
    script.push_str(&each("scope"));
    script.push_str("press scope-rule-add\ntick 100\nsettle\n");
    script.push_str(&each("scope-rule"));
    script.push_str("press scope-rule-done\ntick 100\nsettle\n");
    // Issue definitions.
    script.push_str(
        "press shell-island-target-tabs:2\ntick 300\nsettle\npress issues-mode:1\ntick 300\nsettle\n",
    );
    script.push_str(&each("issues"));
    let path = dir.join("target.weft");
    std::fs::write(&path, script).unwrap();
    let out = app(&folder)
        .args(["--script", &path.display().to_string()])
        .output()
        .expect("the app starts");
    assert!(
        out.status.success(),
        "the script did not run:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    for (w, h) in SIZES {
        let file = |name: &str| {
            dir.join(format!("{name}-{w}x{h}.json"))
                .display()
                .to_string()
        };

        // Site map: the tree and the requests share the pane's height, a gutter apart.
        let case = format!("sitemap@{w}x{h}");
        let b = boxes(&file("sitemap"));
        let (pane, tree, requests) = (
            at(&b, "sitemap-pane", &case),
            at(&b, "sitemap-tree", &case),
            at(&b, "sitemap-requests", &case),
        );
        near(tree.x, pane.x, "tree starts at the pane's edge", &case);
        near(
            requests.right(),
            pane.right(),
            "requests reach the edge",
            &case,
        );
        near(
            tree.bottom(),
            pane.bottom(),
            "tree reaches the bottom",
            &case,
        );
        near(
            requests.bottom(),
            pane.bottom(),
            "requests reach the bottom",
            &case,
        );
        near(
            tree.y,
            requests.y,
            "tree and requests start together",
            &case,
        );
        assert!(
            requests.x - tree.right() <= DIVIDER + EPS,
            "{case}: a {} px gap between tree and requests",
            requests.x - tree.right()
        );
        assert!(
            !b.contains_key("sitemap-pair"),
            "{case}: the pair shows before a request is chosen"
        );

        // A chosen request: the pair under the requests, the two a gutter apart.
        let case = format!("sitemap-pair@{w}x{h}");
        let b = boxes(&file("sitemap-pair"));
        let (pane, requests, pair) = (
            at(&b, "sitemap-pane", &case),
            at(&b, "sitemap-requests", &case),
            at(&b, "sitemap-pair", &case),
        );
        near(
            pair.bottom(),
            pane.bottom(),
            "pair reaches the bottom",
            &case,
        );
        near(pair.right(), pane.right(), "pair reaches the edge", &case);
        near(
            pair.x,
            requests.x,
            "pair and requests share a column",
            &case,
        );
        assert!(
            pair.y - requests.bottom() <= DIVIDER + EPS,
            "{case}: a {} px gap between requests and pair",
            pair.y - requests.bottom()
        );
        at(&b, "sitemap-hide", &case);

        // Scope: the column is centred, the Save bar is in it, nothing else is empty.
        for name in ["scope", "scope-rule"] {
            let case = format!("{name}@{w}x{h}");
            let b = boxes(&file(name));
            let (pane, sections, footer) = (
                at(&b, "scope-pane", &case),
                at(&b, "scope-sections", &case),
                at(&b, "scope-footer", &case),
            );
            let (left, right) = (sections.x - pane.x, pane.right() - sections.right());
            near(left, right, "equal room each side of the column", &case);
            let margin = INSET.max((pane.w - COLUMN_W) / 2.0);
            assert!(
                left <= margin + EPS,
                "{case}: {left} px empty at the side, {margin} allowed"
            );
            near(
                footer.x,
                sections.x,
                "the Save bar starts with the column",
                &case,
            );
            near(
                footer.right(),
                sections.right(),
                "the Save bar ends with the column",
                &case,
            );
        }
        let case = format!("scope-rule@{w}x{h}");
        let b = boxes(&file("scope-rule"));
        let panel = at(&b, "scope-rule", &case);
        let row = at(&b, "scope-rule-0", &case);
        assert!(
            panel.y >= row.bottom() - EPS || panel.bottom() <= row.y + EPS,
            "{case}: the rule's panel covers its row"
        );

        // Issue definitions: the list and the detail fill the pane, a gutter apart.
        let case = format!("issues@{w}x{h}");
        let b = boxes(&file("issues"));
        let (pane, list, table, detail) = (
            at(&b, "issues-pane", &case),
            at(&b, "issues-defs-list", &case),
            at(&b, "issues-defs", &case),
            at(&b, "issues-def-detail", &case),
        );
        near(
            table.bottom(),
            pane.bottom(),
            "the table reaches the pane's bottom",
            &case,
        );
        near(
            list.bottom(),
            pane.bottom(),
            "the list part reaches the bottom",
            &case,
        );
        near(
            detail.bottom(),
            pane.bottom(),
            "the detail part reaches the bottom",
            &case,
        );
        near(
            detail.right(),
            pane.right(),
            "the detail reaches the edge",
            &case,
        );
        assert!(
            detail.x - list.right() <= DIVIDER + EPS,
            "{case}: a {} px gap between list and detail",
            detail.x - list.right()
        );
    }
}
