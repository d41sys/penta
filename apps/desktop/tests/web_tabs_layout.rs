//! Scan and Collaborator at 1280x800 and 1512x949: Scan's form is one centred column with its
//! run bar in it (and, once scans exist, its results part under the form in the same column);
//! Collaborator's payload, interactions and chosen interaction are distinct parts, the detail
//! hidden until a row is chosen. The test reads the element tree (script step `tree`) and checks
//! where each region lies; the lint (`tests/layout_lint.rs`) judges what is inside each.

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

/// Runs `script` (with `tree` steps writing into the returned folder) over a seeded workspace.
fn run(name: &str, script: String) -> std::path::PathBuf {
    let folder = seed_history(name);
    let dir = folder.parent().unwrap().join("trees");
    std::fs::create_dir_all(&dir).unwrap();
    let script = script.replace("{dir}", &dir.display().to_string());
    let path = dir.join(format!("{name}.weft"));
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
    dir
}

/// A `tree` step at each size, named `<name>-<w>x<h>.json`.
fn each(name: &str) -> String {
    SIZES
        .iter()
        .map(|&(w, h)| format!("size {w} {h}\nsettle\ntree {{dir}}/{name}-{w}x{h}.json\n"))
        .collect()
}

const OPEN: &str = "size 1280 800\na11y on\nsettle\nkey k cmd\ntick 100\nsettle\n";

#[test]
fn scan_form_is_one_centred_column_with_its_run_bar() {
    let mut script = String::from(OPEN);
    script.push_str("type Scans\ntick 100\nkey Enter\ntick 300\nsettle\n");
    script.push_str("press scans-empty-new\ntick 100\nsettle\n");
    script.push_str(&each("form"));
    script.push_str(
        "focus scans-wizard-seeds:area\nkey a cmd\ntype https://shop.example/\npress scans-wizard-start\ntick 500\nsettle\n",
    );
    script.push_str(&each("results"));
    script.push_str("press scans-new\ntick 100\nsettle\n");
    script.push_str(&each("form-results"));
    let dir = run("scan-layout", script);

    for (w, h) in SIZES {
        let file = |name: &str| {
            dir.join(format!("{name}-{w}x{h}.json"))
                .display()
                .to_string()
        };
        for name in ["form", "form-results"] {
            let case = format!("{name}@{w}x{h}");
            let b = boxes(&file(name));
            let (pane, column, footer) = (
                at(&b, "scans-pane", &case),
                at(&b, "scans-wizard-sections", &case),
                at(&b, "scans-wizard-footer", &case),
            );
            let (left, right) = (column.x - pane.x, pane.right() - column.right());
            near(left, right, "equal room each side of the column", &case);
            assert!(
                column.w <= COLUMN_W + EPS,
                "{case}: column {} wide",
                column.w
            );
            let margin = INSET.max((pane.w - COLUMN_W) / 2.0);
            assert!(
                left <= margin + EPS,
                "{case}: {left} px empty at the side, {margin} allowed"
            );
            near(
                footer.x,
                column.x,
                "the run bar starts with the column",
                &case,
            );
            near(
                footer.right(),
                column.right(),
                "the run bar ends with the column",
                &case,
            );
            at(&b, "scans-wizard-start", &case);
        }

        // Scans below the form share its column.
        let case = format!("form-results@{w}x{h}");
        let b = boxes(&file("form-results"));
        let (column, results) = (
            at(&b, "scans-wizard-sections", &case),
            at(&b, "scans-results", &case),
        );
        near(results.x, column.x, "results start with the column", &case);
        near(
            results.right(),
            column.right(),
            "results end with the column",
            &case,
        );
        assert!(results.y >= column.y, "{case}: results above the form");

        // The results over the chosen scan fill the pane, a gutter apart.
        let case = format!("results@{w}x{h}");
        let b = boxes(&file("results"));
        let (pane, results, detail) = (
            at(&b, "scans-pane", &case),
            at(&b, "scans-results", &case),
            at(&b, "scans-detail", &case),
        );
        near(results.x, pane.x, "results start at the pane's edge", &case);
        near(
            results.right(),
            pane.right(),
            "results reach the edge",
            &case,
        );
        near(detail.x, pane.x, "detail starts at the pane's edge", &case);
        near(
            detail.right(),
            pane.right(),
            "detail reaches the edge",
            &case,
        );
        near(
            detail.bottom(),
            pane.bottom(),
            "detail reaches the bottom",
            &case,
        );
        let gap = detail.y - results.bottom();
        assert!(
            (0.0..=DIVIDER + EPS).contains(&gap),
            "{case}: a {gap} px gap between results and detail"
        );
    }
}

#[test]
fn collaborator_parts_and_the_detail_shown_on_choosing() {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut script = String::from(OPEN);
    script.push_str("type Collaborator\ntick 100\nkey Enter\ntick 300\nsettle\n");
    script.push_str(&each("empty"));
    script.push_str(&format!(
        "press collaborator-settings\ntick 100\nsettle\nfocus collaborator-http-bind:input\nkey a cmd\ntype 127.0.0.1\nfocus collaborator-http-port:input\nkey a cmd\ntype {port}\npress collaborator-http-start\ntick 300\nsettle\nkey Escape\ntick 100\nsettle\n"
    ));
    script.push_str(&format!(
        "key , cmd\ntick 100\nsettle\npress settings-nav-scope\ntick 100\nsettle\npress settings-scope-loopback\npress settings-scope-save\ntick 200\nsettle\nkey Escape\ntick 300\nsettle\nkey 3 cmd\ntick 300\nsettle\nfocus repeater-target:input\nkey a cmd\ntype http://127.0.0.1:{port}\nfocus repeater-request-edit:area\nkey a cmd\ntype GET /cb/manualprobe?x=1 HTTP/1.1\nkey Enter\ntype Host: 127.0.0.1:{port}\nkey Enter\nkey Enter\npress repeater-send\ntick 500\nsettle\nkey k cmd\ntick 100\nsettle\ntype Collaborator\ntick 100\nkey Enter\ntick 200\nsettle\npress collaborator-poll\ntick 300\nsettle\n"
    ));
    script.push_str(&each("listed"));
    script.push_str("press collaborator-hit-row-1\ntick 200\nsettle\n");
    script.push_str(&each("chosen"));
    script.push_str("press collaborator-detail-hide\ntick 100\nsettle\n");
    script.push_str(&each("hidden"));
    let dir = run("collaborator-layout", script);

    for (w, h) in SIZES {
        let file = |name: &str| {
            dir.join(format!("{name}-{w}x{h}.json"))
                .display()
                .to_string()
        };
        let case = format!("empty@{w}x{h}");
        let b = boxes(&file("empty"));
        let (pane, payload, rest) = (
            at(&b, "collaborator-pane", &case),
            at(&b, "collaborator-payload", &case),
            at(&b, "collaborator-interactions", &case),
        );
        near(
            payload.x,
            pane.x,
            "payload starts at the pane's edge",
            &case,
        );
        near(
            payload.right(),
            pane.right(),
            "payload reaches the edge",
            &case,
        );
        near(
            rest.bottom(),
            pane.bottom(),
            "interactions reach the bottom",
            &case,
        );
        assert!(
            rest.y - payload.bottom() <= DIVIDER + EPS && rest.y >= payload.bottom(),
            "{case}: {} px between payload and interactions",
            rest.y - payload.bottom()
        );

        for name in ["listed", "hidden"] {
            let case = format!("{name}@{w}x{h}");
            let b = boxes(&file(name));
            assert!(
                !b.contains_key("collaborator-detail"),
                "{case}: the detail shows before a row is chosen"
            );
            let (pane, table) = (
                at(&b, "collaborator-pane", &case),
                at(&b, "collaborator-interactions", &case),
            );
            near(
                table.right(),
                pane.right(),
                "the table reaches the edge",
                &case,
            );
            near(
                table.bottom(),
                pane.bottom(),
                "the table reaches the bottom",
                &case,
            );
        }

        let case = format!("chosen@{w}x{h}");
        let b = boxes(&file("chosen"));
        let (pane, table, detail, pair) = (
            at(&b, "collaborator-pane", &case),
            at(&b, "collaborator-interactions", &case),
            at(&b, "collaborator-detail", &case),
            at(&b, "collaborator-pair", &case),
        );
        near(
            detail.bottom(),
            pane.bottom(),
            "detail reaches the bottom",
            &case,
        );
        near(
            pair.right(),
            pane.right(),
            "the request reaches the edge",
            &case,
        );
        near(table.x, pane.x, "the table starts at the edge", &case);
        let gap = |a: f32, b: f32| b - a;
        let below = detail.y - table.bottom();
        let beside = detail.x - table.right();
        assert!(
            (0.0..=DIVIDER + EPS).contains(&gap(0.0, below))
                || (0.0..=DIVIDER + EPS).contains(&beside),
            "{case}: detail is neither a gutter below nor beside the table"
        );
        assert!(
            pair.x >= detail.right() - EPS || pair.y >= detail.bottom() - EPS,
            "{case}: the request overlaps the facts"
        );
    }
}
