//! Headless viewport and clip audit across all 6 Phase 2 panes (`Code Review`, `Bench & Eval`,
//! `Dynamic RE & Protocols`, `Crypto & Blue Ops`, `Privacy & DSAR`, `Policy & GRC`).
//!
//! Opens each pane via the Command Palette, steps through every top-level tab, resizes to
//! narrow (`900x600`), standard (`1280x800`), and wide (`1512x949`) viewports in light and dark
//! themes, dumps the rendered Weft element tree, and asserts:
//! - Every pane mounts non-empty interactive content inside its island bounds.
//! - Zero interactive controls (buttons, tabs, radios, selects, inputs, toggles) have zero width
//!   or height (`w <= 0 || h <= 0`).
//! - Zero non-scrolled controls or chrome/header elements extend outside the window viewport or
//!   clip horizontally outside their island/container bounds.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::PathBuf;

use common::{app, seed_history};
use serde_json::Value;

const SIZES: [(u32, u32); 3] = [(900, 600), (1280, 800), (1512, 949)];
const EPS: f32 = 1.0;

struct PaneSpec {
    test_id: &'static str,
    island_slug: &'static str,
    root_key: &'static str,
    tabs_key: &'static str,
    palette_query: &'static str,
    tab_count: usize,
    extra_views: &'static [(&'static str, &'static str)],
}

const CODE_REVIEW: PaneSpec = PaneSpec {
    test_id: "code_review",
    island_slug: "code-review",
    root_key: "code-review-root",
    tabs_key: "code-review-tabs",
    palette_query: "Code Review",
    tab_count: 4,
    extra_views: &[("threat-model", "press code-review-w14-subtab:1\n")],
};

const BENCH: PaneSpec = PaneSpec {
    test_id: "bench",
    island_slug: "bench",
    root_key: "bench-root",
    tabs_key: "bench-tabs",
    palette_query: "Bench & Eval",
    tab_count: 3,
    extra_views: &[],
};

const DYNAMIC_RE: PaneSpec = PaneSpec {
    test_id: "dynamic_re",
    island_slug: "dynamic-re",
    root_key: "dynamic-re-root",
    tabs_key: "dynamic-re-tabs",
    palette_query: "Dynamic RE & Protocols",
    tab_count: 3,
    extra_views: &[],
};

const BLUE_CRYPTO: PaneSpec = PaneSpec {
    test_id: "blue_crypto",
    island_slug: "blue-crypto",
    root_key: "blue-crypto-root",
    tabs_key: "blue-crypto-tabs",
    palette_query: "Crypto & Blue Ops",
    tab_count: 4,
    extra_views: &[],
};

const PRIVACY: PaneSpec = PaneSpec {
    test_id: "privacy",
    island_slug: "privacy",
    root_key: "privacy-root",
    tabs_key: "privacy-tabs",
    palette_query: "Privacy & DSAR",
    tab_count: 3,
    extra_views: &[],
};

const POLICY_GRC: PaneSpec = PaneSpec {
    test_id: "policy_grc",
    island_slug: "policy-grc",
    root_key: "policy-grc-root",
    tabs_key: "policy-grc-tabs",
    palette_query: "Policy & GRC",
    tab_count: 4,
    extra_views: &[],
};

#[derive(Clone, Copy, Debug, Default)]
struct Rect {
    x: f32,
    y: f32,
    w: f32,
    h: f32,
}

impl Rect {
    fn right(self) -> f32 {
        self.x + self.w
    }

    fn bottom(self) -> f32 {
        self.y + self.h
    }

    fn empty(self) -> bool {
        self.w <= 0.0 || self.h <= 0.0
    }

    fn intersect(self, other: Rect) -> Rect {
        let x = self.x.max(other.x);
        let y = self.y.max(other.y);
        Rect {
            x,
            y,
            w: (self.right().min(other.right()) - x).max(0.0),
            h: (self.bottom().min(other.bottom()) - y).max(0.0),
        }
    }
}

#[derive(Debug)]
struct Node {
    role: String,
    key: String,
    text: Option<String>,
    label: Option<String>,
    overlay: bool,
    leaving: bool,
    scroll: Option<(f32, f32)>,
    b: Rect,
    kids: Vec<Node>,
}

impl Node {
    fn from_value(v: &Value) -> Self {
        let str_field = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
        let num_field = |o: &Value, k: &str| o.get(k).and_then(Value::as_f64).unwrap_or(0.0) as f32;
        let b = &v["bounds"];
        Self {
            role: str_field("role").unwrap_or_default(),
            key: str_field("key").unwrap_or_default(),
            text: str_field("text"),
            label: str_field("label"),
            overlay: v.get("overlay").and_then(Value::as_bool) == Some(true),
            leaving: v.get("leaving").and_then(Value::as_bool) == Some(true),
            scroll: v
                .get("scroll")
                .map(|sc| (num_field(sc, "max_x"), num_field(sc, "max_y"))),
            b: Rect {
                x: num_field(b, "x"),
                y: num_field(b, "y"),
                w: num_field(b, "w"),
                h: num_field(b, "h"),
            },
            kids: v
                .get("children")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().map(Self::from_value).collect())
                .unwrap_or_default(),
        }
    }

    fn is_interactive(&self) -> bool {
        matches!(
            self.role.as_str(),
            "button"
                | "tab"
                | "radio"
                | "combobox"
                | "textbox"
                | "switch"
                | "checkbox"
                | "spinbutton"
                | "slider"
                | "radiogroup"
                | "tablist"
        )
    }

    fn describe(&self) -> String {
        if !self.key.is_empty() {
            return format!("{}({})", self.role, self.key);
        }
        let words = self.label.as_deref().or(self.text.as_deref());
        match words {
            Some(w) => {
                let short: String = w.chars().take(32).collect();
                format!("{}({short:?})", self.role)
            }
            None => self.role.clone(),
        }
    }
}

fn find_by_key<'a>(node: &'a Node, key: &str) -> Option<&'a Node> {
    if node.key == key {
        return Some(node);
    }
    for kid in &node.kids {
        if let Some(found) = find_by_key(kid, key) {
            return Some(found);
        }
    }
    None
}

#[derive(Clone, Copy)]
struct AuditCtx {
    win_w: f32,
    win_h: f32,
    clip: Rect,
    scrolled_x: bool,
    scrolled_y: bool,
    in_body: bool,
}

#[derive(Default)]
struct AuditStats {
    body_interactive_count: usize,
    body_text_count: usize,
    findings: Vec<String>,
}

fn walk_island(node: &Node, ctx: AuditCtx, place: &str, stats: &mut AuditStats) {
    if node.leaving || node.overlay {
        return;
    }

    let in_body = ctx.in_body || node.key.ends_with("-body");

    if node.is_interactive() {
        if node.b.empty() {
            stats.findings.push(format!(
                "{place}: zero-size interactive control {} bounds=({:.1}, {:.1}, {:.1}x{:.1})",
                node.describe(),
                node.b.x,
                node.b.y,
                node.b.w,
                node.b.h
            ));
        } else {
            if in_body {
                stats.body_interactive_count += 1;
            }
            // Horizontal bounds: unless inside an explicit horizontal scroll container, controls
            // must stay within both the window viewport and the island/clip bounds.
            if !ctx.scrolled_x {
                if node.b.x < -EPS || node.b.right() > ctx.win_w + EPS {
                    stats.findings.push(format!(
                        "{place}: interactive control {} extends outside window horizontally: x={:.1}..{:.1} (win_w={:.0})",
                        node.describe(),
                        node.b.x,
                        node.b.right(),
                        ctx.win_w
                    ));
                } else if node.b.x < ctx.clip.x - EPS || node.b.right() > ctx.clip.right() + EPS {
                    stats.findings.push(format!(
                        "{place}: interactive control {} clipped horizontally by container: x={:.1}..{:.1} vs clip={:.1}..{:.1}",
                        node.describe(),
                        node.b.x,
                        node.b.right(),
                        ctx.clip.x,
                        ctx.clip.right()
                    ));
                }
            }
            // Vertical bounds: outside vertical scroll containers (chrome, headers, toolbars,
            // fixed panes), controls must stay within window and container bounds.
            if !ctx.scrolled_y {
                if node.b.y < -EPS || node.b.bottom() > ctx.win_h + EPS {
                    stats.findings.push(format!(
                        "{place}: non-scrolled interactive control {} extends outside window vertically: y={:.1}..{:.1} (win_h={:.0})",
                        node.describe(),
                        node.b.y,
                        node.b.bottom(),
                        ctx.win_h
                    ));
                } else if node.b.y < ctx.clip.y - EPS || node.b.bottom() > ctx.clip.bottom() + EPS {
                    stats.findings.push(format!(
                        "{place}: non-scrolled interactive control {} clipped vertically by container: y={:.1}..{:.1} vs clip={:.1}..{:.1}",
                        node.describe(),
                        node.b.y,
                        node.b.bottom(),
                        ctx.clip.y,
                        ctx.clip.bottom()
                    ));
                }
            }
        }
    } else if in_body
        && node.role == "text"
        && node.text.as_deref().is_some_and(|t| !t.trim().is_empty())
        && !node.b.empty()
    {
        stats.body_text_count += 1;
    }

    // Detect scroll panes collapsed to zero width or height (e.g., crushed by an overflowing sibling).
    if in_body && node.scroll.is_some() && node.role != "textbox" && node.b.empty() {
        stats.findings.push(format!(
            "{place}: scroll container {} collapsed to zero area ({:.1}x{:.1})",
            node.describe(),
            node.b.w,
            node.b.h
        ));
        return;
    }

    // Do not recurse into hidden non-interactive zero-size sizers/collapsed boxes.
    if !node.is_interactive() && node.b.empty() && !node.kids.is_empty() {
        return;
    }

    let mut next_ctx = AuditCtx { in_body, ..ctx };
    if let Some((max_x, max_y)) = node.scroll
        && node.role != "textbox"
    {
        if max_x > 0.5 {
            next_ctx.scrolled_x = true;
        }
        if max_y > 0.5 {
            next_ctx.scrolled_y = true;
        }
        if !node.b.empty() {
            next_ctx.clip = next_ctx.clip.intersect(node.b);
        }
    }

    for kid in &node.kids {
        walk_island(kid, next_ctx, place, stats);
    }
}

struct Shot {
    view_name: String,
    dark: bool,
    size: (u32, u32),
    tree: Node,
}

fn capture_pane_shots(spec: &PaneSpec) -> Vec<Shot> {
    let folder = seed_history(&format!("phase2-audit-{}", spec.test_id));
    let dir = folder.parent().unwrap().join("trees");
    if dir.exists() {
        std::fs::remove_dir_all(&dir).unwrap();
    }
    std::fs::create_dir_all(&dir).unwrap();
    let home = folder.parent().unwrap().join("home");
    std::fs::create_dir_all(&home).unwrap();

    let mut script = format!(
        "size 1280 800\na11y on\nsettle\n\
         key k cmd\ntick 100\nsettle\n\
         type {}\ntick 100\nkey Enter\ntick 200\nsettle\n",
        spec.palette_query
    );

    let mut wanted: Vec<(String, bool, (u32, u32), PathBuf)> = Vec::new();
    for tab_idx in 0..spec.tab_count {
        let view_name = format!("tab{tab_idx}");
        if tab_idx > 0 {
            script.push_str(&format!(
                "size 1280 800\nsettle\npress {}:{tab_idx}\ntick 100\nsettle\n",
                spec.tabs_key
            ));
        }
        for dark in [false, true] {
            let theme = if dark { "dark" } else { "light" };
            script.push_str(if dark { "dark on\n" } else { "dark off\n" });
            for &(w, h) in &SIZES {
                let file = dir.join(format!("{}-{view_name}-{w}x{h}-{theme}.json", spec.test_id));
                script.push_str(&format!(
                    "size {w} {h}\ntick 50\nsettle\ntree {}\n",
                    file.display()
                ));
                wanted.push((view_name.clone(), dark, (w, h), file));
            }
        }
    }

    for &(extra_name, extra_steps) in spec.extra_views {
        script.push_str(&format!(
            "size 1280 800\nsettle\n{extra_steps}tick 100\nsettle\n"
        ));
        for dark in [false, true] {
            let theme = if dark { "dark" } else { "light" };
            script.push_str(if dark { "dark on\n" } else { "dark off\n" });
            for &(w, h) in &SIZES {
                let file = dir.join(format!(
                    "{}-{extra_name}-{w}x{h}-{theme}.json",
                    spec.test_id
                ));
                script.push_str(&format!(
                    "size {w} {h}\ntick 50\nsettle\ntree {}\n",
                    file.display()
                ));
                wanted.push((extra_name.to_string(), dark, (w, h), file));
            }
        }
    }

    let script_path = dir.join(format!("{}.weft", spec.test_id));
    std::fs::write(&script_path, &script).unwrap();

    let out = app(&folder)
        .env("HOME", &home)
        .args(["--script", &script_path.display().to_string()])
        .output()
        .expect("penta-weft starts");
    assert!(
        out.status.success(),
        "phase2 audit script for {} failed:\n{}",
        spec.test_id,
        String::from_utf8_lossy(&out.stderr)
    );

    wanted
        .into_iter()
        .map(|(view_name, dark, size, file)| {
            let raw = std::fs::read_to_string(&file).unwrap();
            let json: Value = serde_json::from_str(&raw).unwrap();
            Shot {
                view_name,
                dark,
                size,
                tree: Node::from_value(&json),
            }
        })
        .collect()
}

fn audit_pane(spec: &PaneSpec) {
    let shots = capture_pane_shots(spec);
    let island_key = format!("shell-island-{}", spec.island_slug);
    let body_key = format!("shell-island-{}-body", spec.island_slug);
    let mut all_findings: Vec<String> = Vec::new();

    for shot in &shots {
        let theme = if shot.dark { "dark" } else { "light" };
        let (win_w, win_h) = (shot.size.0 as f32, shot.size.1 as f32);
        let place = format!(
            "{} {} {}x{} {theme}",
            spec.test_id, shot.view_name, shot.size.0, shot.size.1
        );

        // Verify shell topbar chrome stays in viewport.
        if let Some(topbar) = find_by_key(&shot.tree, "shell-topbar") {
            let mut top_stats = AuditStats::default();
            walk_island(
                topbar,
                AuditCtx {
                    win_w,
                    win_h,
                    clip: Rect {
                        x: 0.0,
                        y: 0.0,
                        w: win_w,
                        h: win_h,
                    },
                    scrolled_x: false,
                    scrolled_y: false,
                    in_body: false,
                },
                &format!("{place} [topbar]"),
                &mut top_stats,
            );
            all_findings.extend(top_stats.findings);
        }

        let Some(island) = find_by_key(&shot.tree, &island_key) else {
            all_findings.push(format!("{place}: missing island `{island_key}`"));
            continue;
        };
        if island.b.w <= 300.0 || island.b.h <= 200.0 {
            all_findings.push(format!(
                "{place}: island `{island_key}` too small ({:.1}x{:.1})",
                island.b.w, island.b.h
            ));
        }
        if island.b.x < -EPS
            || island.b.y < -EPS
            || island.b.right() > win_w + EPS
            || island.b.bottom() > win_h + EPS
        {
            all_findings.push(format!(
                "{place}: island `{island_key}` exceeds window bounds ({:.1},{:.1},{:.1}x{:.1}) vs {win_w:.0}x{win_h:.0}",
                island.b.x, island.b.y, island.b.w, island.b.h
            ));
        }

        let Some(body) = find_by_key(island, &body_key) else {
            all_findings.push(format!("{place}: missing island body `{body_key}`"));
            continue;
        };
        if body.b.w <= 200.0 || body.b.h <= 150.0 {
            all_findings.push(format!(
                "{place}: island body `{body_key}` too small ({:.1}x{:.1})",
                body.b.w, body.b.h
            ));
        }

        let Some(root) = find_by_key(body, spec.root_key) else {
            all_findings.push(format!("{place}: missing pane root `{}`", spec.root_key));
            continue;
        };
        if root.b.empty() {
            all_findings.push(format!(
                "{place}: pane root `{}` has empty bounds ({:.1}x{:.1})",
                spec.root_key, root.b.w, root.b.h
            ));
        }

        let mut stats = AuditStats::default();
        walk_island(
            island,
            AuditCtx {
                win_w,
                win_h,
                clip: island.b,
                scrolled_x: false,
                scrolled_y: false,
                in_body: false,
            },
            &place,
            &mut stats,
        );
        if stats.body_interactive_count == 0 {
            all_findings.push(format!(
                "{place}: pane mounted zero interactive controls inside `{body_key}`"
            ));
        }
        if stats.body_text_count == 0 {
            all_findings.push(format!(
                "{place}: pane mounted zero visible text nodes inside `{body_key}`"
            ));
        }
        all_findings.extend(stats.findings);
    }

    assert!(
        all_findings.is_empty(),
        "Phase 2 viewport/clip audit failed for {} ({} findings):\n{}",
        spec.test_id,
        all_findings.len(),
        all_findings.join("\n")
    );
}

#[test]
fn audit_code_review() {
    audit_pane(&CODE_REVIEW);
}

#[test]
fn audit_bench() {
    audit_pane(&BENCH);
}

#[test]
fn audit_dynamic_re() {
    audit_pane(&DYNAMIC_RE);
}

#[test]
fn audit_blue_crypto() {
    audit_pane(&BLUE_CRYPTO);
}

#[test]
fn audit_privacy() {
    audit_pane(&PRIVACY);
}

#[test]
fn audit_policy_grc() {
    audit_pane(&POLICY_GRC);
}
