//! The layout lint: Hallmark's rules for this app, checked on the element tree.
//!
//! Each case opens panes in the headless app at 900x600, 1280x800 and 1512x949, light and dark,
//! dumps the tree (script step `tree`) and checks it. One test per owner, so one pane runs alone:
//! `cargo test --test layout_lint -- history`. Findings print as
//! `pane@size theme case: rule: element: detail`.
//!
//! The tree has bounds, roles, keys, labels, texts, tooltips, scroll extents and field values; it
//! has no font size, weight, family, padding or clip. Those are inferred:
//! - a text's size and weight from its width and height, measured with Weft's own text engine
//!   at every candidate size, weight and family (a text whose box is wider or narrower than its
//!   glyphs, or sits under a tooltip, is only checked by its line height);
//! - a clip from the window, the island and every scroll view in an axis it does not scroll.
//!
//! The rules, numbered as `local://penta-weft-hallmark.md` § 6:
//! 1. `control-size`: a control is 32 high in a pane body, 28 in the top bar and an island
//!    header; a control in a row is centred on the row within 0.5 px.
//! 2. `type`: a text's size is on the scale (11, 12, 13, 15, 17, 22) and its weight is 400 or 600.
//! 3. `spacing`: gaps between siblings, and a row's leading inset, are on the scale
//!    (0, 2, 4, 8, 12, 16, 24, 40).
//! 4. `inset`: what starts within 28 px of a region's left edge (the island's inside edge, or a
//!    vertical hairline in it) starts on the 16 px inset line.
//! 5. `clip`: nothing is cut off by the window, its island or a scroll view; a text that does
//!    not fit truncates under a tooltip; no text in a control wraps; no grid or field scrolls
//!    sideways at rest (a clipped placeholder, a half-cut column).
//! 6. `stretch`: a segmented control's segments and a select hug their labels.
//!
//! 7. `rules`: a boundary has one device. Two parallel rules within 24 px of each other with
//!    nothing but padding between them are one too many, and a rule directly under a section or
//!    region title (a heading, or 15+ px at 600) draws a line under a name for the content it
//!    names. The island header's rule is the one structural rule and is exempt from the second.
//!    The tree has no fill or border field (Weft's `tree` step is outside this repo), so a rule is
//!    a childless box at most 1.5 px high and 24 px wide, and "a rule plus a surface step" is not
//!    detected.
//!
//! § 6's rule 7 (copy: middle dots, eyebrows) is waived: the owner keeps React's words.
//!
//! Pane cases still waiting for their restyle are listed in `tests/layout_lint.allow`: their
//! findings print but do not fail. A listed pane with no findings fails, so the line goes.
//! `LAYOUT_LINT_SHOTS=<dir>` also writes a picture of each case (`<case>-<W>x<H>-<theme>.png`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
mod net;

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};

use common::{T0, app, seed_history};
use penta_core::{BlobStore, TrafficTool, WebSocketFrameRecord, WorkspaceStore};
use serde_json::Value;
use weft_text::{FontFeatures, FontSystem, LayoutOptions, TextRun, TextStyle};

// ---- The system's numbers ----------------------------------------------------------------

/// The type scale, px.
const TYPE_SCALE: [f32; 6] = [11.0, 12.0, 13.0, 15.0, 17.0, 22.0];
/// The line heights `ui::text` gives its roles, px.
const ROLE_LINES: [f32; 6] = [14.0, 16.0, 18.0, 20.0, 24.0, 28.0];
const WEIGHTS: [u16; 2] = [400, 600];
const SPACE_SCALE: [f32; 8] = [0.0, 2.0, 4.0, 8.0, 12.0, 16.0, 24.0, 40.0];
const INSET: f32 = 16.0;
const CONTROL_H: f32 = 32.0;
const CHROME_CONTROL_H: f32 = 28.0;
/// A segment's room each side of its label.
const SEGMENT_PAD: f32 = 12.0;
/// How much wider than its shown label a select may be: room for a longer option.
const SELECT_SLACK: f32 = 160.0;
const SIZES: [(u32, u32); 3] = [(900, 600), (1280, 800), (1512, 949)];
const EPS: f32 = 0.5;
/// A grid cell's padding at its end.
const CELL_PAD: f32 = 8.0;
/// The longest thing a label calls a word.
const DATA_TOKEN: usize = 32;
/// The panes, by the prefix of their keys.
static PANES: LazyLock<Vec<String>> = LazyLock::new(|| {
    panes()
        .into_iter()
        .map(|(id, _)| id)
        .chain(["settings".to_string()])
        .collect()
});
/// One echo server for every page that sends a request.
static ECHO: LazyLock<u16> = LazyLock::new(net::echo_server);

// ---- Cases -------------------------------------------------------------------------------

/// A way to put panes on screen, and the pages to look at once there.
struct Case {
    name: &'static str,
    setup: &'static str,
    /// (name, steps): each page is reached from the last at the widest size.
    pages: &'static [(&'static str, &'static str)],
}

const ONE_PAGE: &[(&str, &str)] = &[("", "")];
const HISTORY_PAGES: &[(&str, &str)] = &[
    ("", ""),
    ("filter", "press history-chip-filter\n"),
    ("columns", "press history-chip-columns\n"),
];
/// Intercept with the proxy off: the held and handled lists, and the rules panel.
const INTERCEPT_PAGES: &[(&str, &str)] = &[
    ("queue", "press intercept-mode:0\n"),
    ("rules", "press intercept-rules-open\ntick 100\nsettle\n"),
    (
        "history",
        "key Escape\ntick 100\nsettle\npress intercept-mode:1\n",
    ),
];

const CASES: [Case; 4] = [
    Case {
        name: "history",
        setup: "",
        pages: HISTORY_PAGES,
    },
    Case {
        name: "intercept",
        setup: "key 2 cmd\n",
        pages: INTERCEPT_PAGES,
    },
    Case {
        name: "repeater",
        setup: "key 3 cmd\n",
        pages: ONE_PAGE,
    },
    Case {
        name: "split",
        setup: "press shell-add\ntick 100\nsettle\npress shell-add:right-repeater\n",
        pages: ONE_PAGE,
    },
];

/// One dumped tree and where it came from.
struct Shot {
    case: String,
    page: String,
    size: (u32, u32),
    dark: bool,
    tree: Node,
}

impl Shot {
    fn place(&self) -> String {
        let theme = if self.dark { "dark" } else { "light" };
        let mut s = format!("{}x{} {theme} {}", self.size.0, self.size.1, self.case);
        if !self.page.is_empty() {
            s.push('/');
            s.push_str(&self.page);
        }
        s
    }
}

/// The seeded workspace a case runs over: History's exchanges and two Repeater tabs.
fn workspace(case: &str) -> PathBuf {
    let folder = seed_history(&format!("lint-{case}"));
    seed_ws(&folder);
    let layout = penta_core::WorkspaceLayout::from_root(folder.join(".penta").join("workspace"));
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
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
            tab("rep-1", "Request 1", "GET /api/products?q=apple HTTP/1.1\nHost: shop.example\nAccept: application/json\n\n"),
            tab("rep-2", "Request 2", "POST /rest/user/login HTTP/1.1\nHost: shop.example\nContent-Type: application/json\n\n{\"email\":\"alice@shop.example\"}\n"),
        ],
    });
    store
        .set_kv("repeater_tabs_v2", &tabs.to_string(), T0)
        .unwrap();
    // The proxy on a port of the case's own: the default one may be the owner's running app's.
    let listener = format!(
        r#"{{"bind_address":"127.0.0.1","port":{}}}"#,
        net::free_port()
    );
    store.set_kv("proxy_listener_json", &listener, T0).unwrap();
    folder
}

/// One `wss://` connection (#1) with three frames (#1-#3, #2 noted and highlighted) and one
/// frame (#4) that belongs to no connection, for the WebSockets pages. Only the lint seeds it,
/// so the script snapshots stay as they are.
fn seed_ws(folder: &Path) {
    let layout = penta_core::WorkspaceLayout::from_root(folder.join(".penta").join("workspace"));
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
    let blobs = BlobStore::open(&layout.blobs_dir).unwrap();
    let conn = store
        .open_ws_connection(&penta_core::store::NewWsConnection {
            traffic_id: None,
            url: "wss://shop.example/socket".to_string(),
            tool: TrafficTool::Proxy,
            source_connection_id: None,
            opened_ms: T0,
            request_headers_json: r#"[["Host","shop.example"]]"#.to_string(),
        })
        .unwrap();
    let frames: [(Option<i64>, &str, &str); 4] = [
        (
            Some(conn),
            "client_to_server",
            r#"{"op":"hello","user":"alice"}"#,
        ),
        (
            Some(conn),
            "server_to_client",
            r#"{"op":"welcome","id":42}"#,
        ),
        (Some(conn), "client_to_server", r#"{"op":"cart","items":3}"#),
        (None, "server_to_client", "legacy frame"),
    ];
    for (i, (connection_id, direction, payload)) in frames.into_iter().enumerate() {
        let hash = blobs
            .put(payload.as_bytes(), &penta_core::blobs::pin())
            .unwrap();
        store
            .record_ws_frame(&WebSocketFrameRecord {
                id: 0,
                traffic_id: None,
                timestamp_ms: T0 + 1_000 * i as i64,
                direction: direction.to_string(),
                opcode: "text".to_string(),
                payload_preview: payload.to_string(),
                payload_blob_hash: Some(hash),
                connection_id,
                payload_len: Some(payload.len() as i64),
                edited: i == 2,
            })
            .unwrap();
    }
    store
        .patch_ws_frame_annotations(&[2], Some("welcome id"), Some("yellow"), T0)
        .unwrap();
}

fn run_case(case: &'static Case) -> Vec<Shot> {
    run(case.name, case.name, case.setup, case.pages, false)
}

/// Runs `setup` then each page's steps once, in the light theme, over a fresh seeded workspace
/// named for `slot`, and reads back the trees: one per page, theme and size. Shots are reported
/// under `case`.
fn run(slot: &str, case: &str, setup: &str, pages: &[(&str, &str)], unreadable: bool) -> Vec<Shot> {
    let folder = workspace(slot);
    if unreadable {
        // What a pane keeps in the store, saved as something it cannot read.
        let layout =
            penta_core::WorkspaceLayout::from_root(folder.join(".penta").join("workspace"));
        let store = WorkspaceStore::open(&layout.db_file).unwrap();
        for kv in ["blue_incidents_v1", "remote_mcp_servers_json"] {
            store.set_kv(kv, "{ not json", T0).unwrap();
        }
    }
    let dir = folder.parent().unwrap().join("trees");
    if dir.exists() {
        std::fs::remove_dir_all(&dir).unwrap();
    }
    std::fs::create_dir_all(&dir).unwrap();
    let home = folder.parent().unwrap().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let shots = std::env::var_os("LAYOUT_LINT_SHOTS").map(PathBuf::from);
    if let Some(s) = &shots {
        std::fs::create_dir_all(s).unwrap();
    }
    let (widest_w, widest_h) = SIZES[SIZES.len() - 1];
    let mut script =
        format!("size {widest_w} {widest_h}\na11y on\nsettle\n{setup}tick 100\nsettle\n");
    let mut wanted = Vec::new();
    for (page, steps) in pages {
        script.push_str(&format!(
            "dark off\nsize {widest_w} {widest_h}\nsettle\n{steps}tick 100\nsettle\n"
        ));
        for dark in [false, true] {
            script.push_str(if dark { "dark on\n" } else { "dark off\n" });
            let theme = if dark { "dark" } else { "light" };
            for (w, h) in SIZES {
                let name = if page.is_empty() {
                    format!("{case}-{w}x{h}-{theme}")
                } else {
                    format!("{case}-{page}-{w}x{h}-{theme}")
                };
                let file = dir.join(format!("{name}.json"));
                script.push_str(&format!("size {w} {h}\nsettle\ntree {}\n", file.display()));
                if let Some(s) = &shots {
                    script.push_str(&format!(
                        "shot {}\n",
                        s.join(format!("{name}.png")).display()
                    ));
                }
                wanted.push((*page, (w, h), dark, file));
            }
        }
    }
    let path = dir.join(format!("{case}.weft"));
    std::fs::write(&path, script).unwrap();
    let out = app(&folder)
        .env("HOME", &home)
        .args(["--script", &path.display().to_string()])
        .output()
        .expect("the app starts");
    assert!(
        out.status.success(),
        "the {case} case did not run:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let shots = wanted
        .into_iter()
        .map(|(page, size, dark, file)| {
            let raw = std::fs::read_to_string(&file).unwrap();
            let json: Value = serde_json::from_str(&raw).unwrap();
            Shot {
                case: case.to_string(),
                page: page.to_string(),
                size,
                dark,
                tree: Node::from(&json),
            }
        })
        .collect();
    // A case that ran leaves nothing behind: its workspace, home and trees are tens of
    // megabytes, and there is one per pane. One that failed above keeps them to be read.
    std::fs::remove_dir_all(folder.parent().unwrap()).unwrap();
    shots
}

/// Every pane the app has, as (id, title), read from the `Pane` enum's own tables so a new pane
/// is linted the day it is added.
fn panes() -> Vec<(String, String)> {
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
    let titles: HashMap<String, String> = table("pub fn title(self)").into_iter().collect();
    table("pub fn id(self)")
        .into_iter()
        .map(|(variant, id)| (id, titles[&variant].clone()))
        .collect()
}

/// A pane's pages beyond the one it opens on: `tests/layout_pages/<id>.pages`, blocks of
/// `== name` over the script steps that reach the page from the one before. In the steps,
/// `{echo}` is the port of a server that answers every request, and `{free1}` and `{free2}` are
/// ports nothing listens on: a page never names a port of its own. `{fixtures}` is the
/// absolute path of `tests/fixtures`: a page never names a path of the machine it was written on.
fn pane_pages(id: &str) -> Vec<(String, String)> {
    let mut pages = vec![(String::new(), String::new())];
    let file = Path::new("tests/layout_pages").join(format!("{id}.pages"));
    let steps = std::fs::read_to_string(file).unwrap_or_default();
    assert!(
        !steps.contains("/Users/") && !steps.contains("/home/"),
        "{id}.pages names a path of one machine; use {{fixtures}} or the workspace"
    );
    let steps = if steps.contains('{') {
        steps
            .replace("{echo}", &ECHO.to_string())
            .replace("{free1}", &net::free_port().to_string())
            .replace("{free2}", &net::free_port().to_string())
            .replace(
                "{fixtures}",
                &Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures")
                    .display()
                    .to_string(),
            )
    } else {
        steps
    };
    for line in steps.lines() {
        match line.strip_prefix("== ") {
            Some(name) => pages.push((name.trim().to_string(), String::new())),
            None if pages.len() > 1 => {
                let steps = &mut pages.last_mut().unwrap().1;
                steps.push_str(line);
                steps.push('\n');
            }
            None => {}
        }
    }
    pages
}

/// Opens `title` from the command palette, walks the pages of `id` (a pane, or `shell` for the
/// chrome's own menus, palette and tab strip) and lints them for what `id` draws. A pane with a
/// `<id>.unreadable.pages` file is walked a second time, over a workspace whose stored lists do
/// not parse, for the notices only that state shows.
fn pane_findings(id: &str, title: &str) -> Vec<Finding> {
    let setup =
        format!("key k cmd\ntick 100\nsettle\ntype {title}\ntick 100\nkey Enter\ntick 200\n");
    let mut typer = Typer::new();
    let mut found = Vec::new();
    for (name, unreadable) in [(id.to_string(), false), (format!("{id}.unreadable"), true)] {
        let pages = pane_pages(&name);
        if unreadable && pages.len() == 1 {
            continue;
        }
        let pages: Vec<(&str, &str)> = pages.iter().map(|(n, s)| (&**n, &**s)).collect();
        found.extend(
            run(&format!("pane-{name}"), &name, &setup, &pages, unreadable)
                .iter()
                .flat_map(|shot| lint_shot(&mut typer, shot))
                .filter(|f| f.owner == id),
        );
    }
    found
}

/// Each case runs once however many tests read it.
static RUNS: [LazyLock<Vec<Shot>>; 4] = [
    LazyLock::new(|| run_case(&CASES[0])),
    LazyLock::new(|| run_case(&CASES[1])),
    LazyLock::new(|| run_case(&CASES[2])),
    LazyLock::new(|| run_case(&CASES[3])),
];

fn shots(name: &str) -> &'static [Shot] {
    let at = CASES.iter().position(|c| c.name == name).unwrap();
    &RUNS[at]
}

// ---- The tree ----------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default)]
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
    fn cy(&self) -> f32 {
        self.y + self.h / 2.0
    }
    fn empty(&self) -> bool {
        self.w <= 0.0 || self.h <= 0.0
    }
    /// Not even a spacer: no width and no height.
    fn nothing(&self) -> bool {
        self.w <= 0.0 && self.h <= 0.0
    }
    fn overlaps_y(&self, o: &Rect) -> bool {
        self.y < o.bottom() - EPS && o.y < self.bottom() - EPS
    }
    fn overlaps_x(&self, o: &Rect) -> bool {
        self.x < o.right() - EPS && o.x < self.right() - EPS
    }
    fn clip(&self, o: &Rect) -> Rect {
        let x = self.x.max(o.x);
        let y = self.y.max(o.y);
        Rect {
            x,
            y,
            w: self.right().min(o.right()) - x,
            h: self.bottom().min(o.bottom()) - y,
        }
    }
}

#[derive(Debug)]
struct Node {
    role: String,
    key: String,
    text: Option<String>,
    label: Option<String>,
    tooltip: Option<String>,
    placeholder: Option<String>,
    value: Option<String>,
    multiline: bool,
    overlay: bool,
    leaving: bool,
    /// The scroll's (max_x, max_y), for a scroll view.
    scroll: Option<(f32, f32)>,
    b: Rect,
    kids: Vec<Node>,
}

impl Node {
    fn from(v: &Value) -> Node {
        let s = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
        let f = |o: &Value, k: &str| o.get(k).and_then(Value::as_f64).unwrap_or(0.0) as f32;
        let b = &v["bounds"];
        Node {
            role: s("role").unwrap_or_default(),
            key: s("key").unwrap_or_default(),
            text: s("text"),
            label: s("label"),
            tooltip: s("tooltip"),
            placeholder: s("placeholder"),
            value: s("value"),
            multiline: v.get("multiline").and_then(Value::as_bool) == Some(true),
            overlay: v.get("overlay").and_then(Value::as_bool) == Some(true),
            leaving: v.get("leaving").and_then(Value::as_bool) == Some(true),
            scroll: v.get("scroll").map(|sc| (f(sc, "max_x"), f(sc, "max_y"))),
            b: Rect {
                x: f(b, "x"),
                y: f(b, "y"),
                w: f(b, "w"),
                h: f(b, "h"),
            },
            kids: v
                .get("children")
                .and_then(Value::as_array)
                .map(|a| a.iter().map(Node::from).collect())
                .unwrap_or_default(),
        }
    }

    /// A control a person operates: measured as one box, not looked inside.
    fn control(&self) -> bool {
        matches!(
            self.role.as_str(),
            "button" | "combobox" | "textbox" | "switch" | "checkbox" | "spinbutton" | "slider"
        ) || self.composite()
    }

    /// A row of segments or tabs, measured as one control.
    fn composite(&self) -> bool {
        matches!(self.role.as_str(), "radiogroup" | "tablist") && self.horizontal_kids()
    }

    /// A kit component's parts are keyed `<key>:<part>`; the component is one thing here.
    fn kit(&self) -> bool {
        !self.key.is_empty()
            && self
                .kids
                .iter()
                .any(|k| k.key.starts_with(&format!("{}:", self.key)))
    }

    fn horizontal_kids(&self) -> bool {
        let kids: Vec<&Node> = self.kids.iter().filter(|k| !k.b.nothing()).collect();
        kids.len() >= 2 && kids.windows(2).all(|p| p[0].b.overlaps_y(&p[1].b))
    }

    fn vertical_kids(&self) -> bool {
        let kids: Vec<&Node> = self.kids.iter().filter(|k| !k.b.nothing()).collect();
        kids.len() >= 2 && kids.windows(2).all(|p| p[0].b.overlaps_x(&p[1].b))
    }

    /// A hairline: a box with nothing in it, one pixel across.
    fn vline(&self) -> bool {
        self.kids.is_empty() && self.b.w <= 1.5 && self.b.w > 0.0 && self.b.h >= 24.0
    }

    fn content(&self) -> bool {
        self.control()
            || (self.role == "text" && self.text.as_deref().is_some_and(|t| !t.trim().is_empty()))
            || self.role == "image"
    }

    fn name(&self) -> String {
        if !self.key.is_empty() {
            return self.key.clone();
        }
        let words = self.text.as_ref().or(self.label.as_ref());
        match words {
            Some(w) => {
                let short: String = w.chars().take(28).collect();
                format!("{}\"{short}\"", self.role)
            }
            None => self.role.clone(),
        }
    }
}

// ---- Text ---------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
struct Face {
    size: f32,
    weight: u16,
    mono: bool,
}

enum Ident {
    /// Measured: the face it is drawn in.
    Known(Face),
    /// The box is not the text's own width: only the line height says anything.
    Unknown,
}

/// A text, its size and weight (as bits), family, tabular figures and spacing (as bits).
type MeasureKey = (String, u32, u16, bool, bool, u32);

struct Typer {
    fonts: FontSystem,
    cache: HashMap<MeasureKey, (f32, f32)>,
}

impl Typer {
    fn new() -> Typer {
        Typer {
            fonts: FontSystem::new(),
            cache: HashMap::new(),
        }
    }

    fn measure(&mut self, s: &str, f: Face, tabular: bool, spacing: f32) -> (f32, f32) {
        let key = (
            s.to_string(),
            (f.size * 100.0) as u32,
            f.weight,
            f.mono,
            tabular,
            (spacing * 100.0) as u32,
        );
        if let Some(hit) = self.cache.get(&key) {
            return *hit;
        }
        let family = if f.mono { "ui-monospace" } else { "system-ui" };
        let style = TextStyle {
            families: Arc::new(vec![family.to_string()]),
            size: f.size,
            weight: f.weight,
            letter_spacing: spacing,
            features: FontFeatures {
                tabular_nums: tabular,
                ..FontFeatures::NONE
            },
            ..TextStyle::default()
        };
        let size = self.fonts.measure(
            s,
            &[TextRun {
                range: 0..s.len(),
                style,
            }],
            &LayoutOptions::default(),
        );
        let out = (size.w, size.h);
        self.cache.insert(key, out);
        out
    }

    /// The face whose glyphs are exactly `b` wide, on the scale first.
    fn identify(&mut self, s: &str, b: Rect) -> Ident {
        if s.contains('\n') {
            return Ident::Unknown;
        }
        let fits = |nw: f32, nh: f32, size: f32| (nw - b.w).abs() <= 0.35 && line_ok(b.h, nh, size);
        // A box up to a pixel wider than a scale face's glyphs was given their width rounded up.
        let mut stretched = false;
        for size in TYPE_SCALE {
            for weight in WEIGHTS {
                for mono in [false, true] {
                    for tabular in [false, true] {
                        let face = Face { size, weight, mono };
                        let (nw, nh) = self.measure(s, face, tabular, 0.0);
                        if line_ok(b.h, nh, size) && (-0.35..=1.0).contains(&(b.w - nw)) {
                            return Ident::Known(face);
                        }
                        stretched |= line_ok(b.h, nh, size) && nw < b.w;
                    }
                }
            }
        }
        // A text wider than its box at every scale size its line fits is cut, not small; one
        // whose box has room for a scale face on its line may be that face, stretched by its
        // column (a wrapping paragraph's last measure), not a larger one.
        if stretched || self.narrowest(s, b.h).is_some_and(|n| n > b.w + EPS) {
            return Ident::Unknown;
        }
        for weight in [400, 500, 600, 700] {
            for mono in [false, true] {
                for tabular in [false, true] {
                    let base = Face {
                        size: 13.0,
                        weight,
                        mono,
                    };
                    let (w13, _) = self.measure(s, base, tabular, 0.0);
                    if w13 <= 0.0 {
                        continue;
                    }
                    let guess = (13.0 * b.w / w13 * 2.0).round() / 2.0;
                    if !(8.0..=32.0).contains(&guess) {
                        continue;
                    }
                    for size in [guess - 0.5, guess, guess + 0.5] {
                        let face = Face { size, weight, mono };
                        let (nw, nh) = self.measure(s, face, tabular, 0.0);
                        if fits(nw, nh, size) {
                            return Ident::Known(face);
                        }
                    }
                }
            }
        }
        Ident::Unknown
    }

    /// The narrowest the text can be at a scale size whose line is `h` high.
    fn narrowest(&mut self, s: &str, h: f32) -> Option<f32> {
        let mut best: Option<f32> = None;
        for size in TYPE_SCALE {
            for mono in [false, true] {
                let face = Face {
                    size,
                    weight: 400,
                    mono,
                };
                let (nw, nh) = self.measure(s, face, false, 0.0);
                if line_ok(h, nh, size) {
                    best = Some(best.map_or(nw, |b| b.min(nw)));
                }
            }
        }
        best
    }
}

/// A line `h` high is the font's own at `size`, or the role's line height for it.
fn line_ok(h: f32, natural: f32, size: f32) -> bool {
    if (h - natural).abs() <= EPS {
        return true;
    }
    TYPE_SCALE
        .iter()
        .position(|s| *s == size)
        .is_some_and(|i| (h - ROLE_LINES[i]).abs() <= EPS)
}

/// Every height one line of a scale size can have.
fn single_lines(typer: &mut Typer) -> Vec<f32> {
    let mut out: Vec<f32> = ROLE_LINES.to_vec();
    for size in TYPE_SCALE {
        let (_, h) = typer.measure(
            "Hg",
            Face {
                size,
                weight: 400,
                mono: false,
            },
            false,
            0.0,
        );
        out.push(h);
    }
    out
}

fn on_scale(v: f32, scale: &[f32]) -> bool {
    scale.iter().any(|s| (v - s).abs() <= EPS)
}

// ---- The rules ----------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Rule {
    ControlSize = 1,
    Type,
    Spacing,
    Inset,
    Clip,
    Stretch,
    Rules,
}

impl Rule {
    const ALL: [Rule; 7] = [
        Rule::ControlSize,
        Rule::Type,
        Rule::Spacing,
        Rule::Inset,
        Rule::Clip,
        Rule::Stretch,
        Rule::Rules,
    ];

    fn name(self) -> &'static str {
        match self {
            Rule::ControlSize => "1 control-size",
            Rule::Type => "2 type",
            Rule::Spacing => "3 spacing",
            Rule::Inset => "4 inset",
            Rule::Clip => "5 clip",
            Rule::Stretch => "6 stretch",
            Rule::Rules => "7 rules",
        }
    }
}

struct Finding {
    owner: String,
    place: String,
    rule: Rule,
    element: String,
    detail: String,
}

/// Which part of the window a node is in.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Zone {
    /// The top bar and an island's header: 28 px controls.
    Chrome,
    /// A pane's body: 32 px controls.
    Body,
    /// Anything else (the stage, toasts, the palette).
    Other,
}

#[derive(Clone)]
struct Ctx {
    owner: String,
    zone: Zone,
    clip: Rect,
    clip_by: String,
    in_control: Option<Rect>,
    /// In a select, whose shown option sits in a box as wide as its longest option.
    in_select: bool,
    tip: bool,
    /// How many levels up the nearest tooltip is (0: the node's own).
    tip_dist: Option<u8>,
    overlay: bool,
    in_cell: bool,
    /// The grid cell a node is in.
    cell: Option<Rect>,
    /// Inside a kit component's parts: its spacing is the kit's.
    in_kit: bool,
    /// A field's frame, the parent of its `:input`, while visiting the input.
    frame: Option<Rect>,
}

struct Lint<'a> {
    typer: &'a mut Typer,
    lines: Vec<f32>,
    place: String,
    window: Rect,
    out: Vec<Finding>,
}

impl Lint<'_> {
    fn report(&mut self, ctx: &Ctx, rule: Rule, node: &Node, detail: String) {
        self.out.push(Finding {
            owner: ctx.owner.clone(),
            place: self.place.clone(),
            rule,
            element: node.name(),
            detail,
        });
    }

    /// Rule 5, an open menu: its panel is inside the window and every item of its own inside
    /// the panel (a menu the kit cut to the room beside the pointer draws its last items past
    /// its edge).
    fn menu(&mut self, menu: &Node, ctx: &Ctx) {
        fn items<'a>(n: &'a Node, out: &mut Vec<&'a Node>) {
            for k in &n.kids {
                // A submenu is a menu of its own.
                if k.role == "menu" || k.leaving {
                    continue;
                }
                if k.role == "menuitem" && !k.b.empty() {
                    out.push(k);
                }
                items(k, out);
            }
        }
        let inside = |inner: &Rect, outer: &Rect| {
            inner.x >= outer.x - EPS
                && inner.y >= outer.y - EPS
                && inner.right() <= outer.right() + EPS
                && inner.bottom() <= outer.bottom() + EPS
        };
        if !inside(&menu.b, &self.window) {
            self.report(ctx, Rule::Clip, menu, "leaves the window".to_string());
        }
        let mut own = Vec::new();
        items(menu, &mut own);
        for item in own {
            if !inside(&item.b, &menu.b) {
                self.report(
                    ctx,
                    Rule::Clip,
                    item,
                    "drawn past its menu's panel".to_string(),
                );
            }
        }
    }

    fn walk(&mut self, n: &Node, ctx: &Ctx) {
        // A box of no size that holds things hides them (a sizer, a folded part).
        if n.leaving || (n.b.empty() && !n.kids.is_empty()) {
            return;
        }
        let mut ctx = ctx.clone();
        if let Some(pane) = n
            .key
            .strip_prefix("shell-island-")
            .and_then(|k| k.strip_suffix("-body"))
        {
            ctx.owner = pane.to_string();
            ctx.zone = Zone::Body;
        } else if n.key == "shell-topbar"
            || (n.key.starts_with("shell-island-") && n.key.ends_with("-bar"))
        {
            ctx.zone = Zone::Chrome;
        }
        // A pane's dialog or menu is drawn above the shell, but the pane drew it.
        if ctx.owner == "shell"
            && let Some(pane) = PANES
                .iter()
                .filter(|p| {
                    n.key
                        .strip_prefix(p.as_str())
                        .is_some_and(|k| k.starts_with('-'))
                })
                .max_by_key(|p| p.len())
        {
            ctx.owner = pane.clone();
        }
        if n.key.starts_with("shell-island-")
            && !n.key.contains("-bar")
            && !n.key.ends_with("-body")
            && !n.key.ends_with("-close")
        {
            ctx.clip = ctx.clip.clip(&n.b);
            ctx.clip_by = n.key.clone();
        }
        if n.overlay {
            ctx.overlay = true;
            ctx.clip = Rect {
                x: 0.0,
                y: 0.0,
                w: f32::MAX / 4.0,
                h: f32::MAX / 4.0,
            };
            ctx.clip_by = "window".to_string();
        }
        if n.role == "menu" {
            self.menu(n, &ctx);
        }
        // Rule 5, a scroll fade: it is drawn from a point of the view it fades, in that view's
        // own layer. One lifted to the window is drawn under the popup that holds its view,
        // and over whatever lies beside a view scrolled out of sight.
        for fade in n.kids.iter().filter(|k| k.key.contains("-fade-")) {
            let b = &fade.b;
            let inside = b.x >= n.b.x - EPS
                && b.y >= n.b.y - EPS
                && b.x <= n.b.right() + EPS
                && b.y <= n.b.bottom() + EPS;
            if fade.overlay {
                self.report(
                    &ctx,
                    Rule::Clip,
                    fade,
                    "a fade lifted out of its scroll view's layer".to_string(),
                );
            } else if !inside {
                self.report(
                    &ctx,
                    Rule::Clip,
                    fade,
                    format!("a fade drawn outside the view it fades ({})", n.key),
                );
            }
        }
        // The Settings popup is a page of its own: its panel is judged as a pane's body is.
        if n.key == "settings-popup" {
            ctx.overlay = false;
            ctx.zone = Zone::Body;
            ctx.clip = n.b;
            ctx.clip_by = n.key.clone();
        } else if n.key == "settings-head" {
            ctx.zone = Zone::Chrome;
        }
        // The words a tooltip repeats are its element's own or that element's one child.
        ctx.tip_dist = match n.tooltip {
            Some(_) => Some(0),
            None => ctx.tip_dist.map(|d| d.saturating_add(1)),
        };
        if n.tooltip.is_some() {
            ctx.tip = true;
        }
        if n.role == "cell" || n.role == "columnheader" {
            ctx.in_cell = true;
            ctx.cell = Some(n.b);
        }

        if n.role == "text" {
            self.text(n, &ctx);
        }
        if n.content() && !n.b.empty() {
            self.clipped(n, &ctx);
        }
        if n.control() && ctx.in_control.is_none() {
            self.control(n, &ctx);
        }
        if ctx.in_control.is_none() && !ctx.in_kit {
            self.spacing(n, &ctx);
        }
        self.stretch(n, &ctx);

        if n.role == "combobox" {
            ctx.in_select = true;
        }
        if n.control() && ctx.in_control.is_none() {
            ctx.in_control = Some(ctx.frame.unwrap_or(n.b));
        }
        if n.kit() {
            ctx.in_kit = true;
        }
        // A scroll view clips what is in it in the axis it does not scroll.
        let mut inner = ctx.clone();
        if let Some((max_x, max_y)) = n.scroll
            && n.role != "textbox"
        {
            let mut c = n.b;
            // A grid is laid out to show its columns: one that scrolls sideways at rest cuts the
            // column at its edge in half.
            let max_x = if n.role == "grid" { 0.0 } else { max_x };
            if max_x > EPS {
                c.x = -f32::MAX / 4.0;
                c.w = f32::MAX / 2.0;
            }
            if max_y > EPS {
                c.y = -f32::MAX / 4.0;
                c.h = f32::MAX / 2.0;
            }
            inner.clip = ctx.clip.clip(&c);
            // What scrolls past the view's edge (and the island's, there) is scrolled, not cut.
            if max_x > EPS {
                inner.clip.x = c.x;
                inner.clip.w = c.w;
            }
            if max_y > EPS {
                inner.clip.y = c.y;
                inner.clip.h = c.h;
            }
            inner.clip_by = n.name();
        }
        // A field's frame, not its inner box, is the control: through its parts (`<key>:body`).
        // A wrapper with no key of its own is still inside the frame.
        if field(n) {
            inner.frame = Some(n.b);
        } else if !n.key.is_empty() && !n.key.contains(':') {
            inner.frame = None;
        }
        // A kit code editor (`ui::code_editor`) is checked as one well: its gutter, line
        // paragraphs, header strip and the field laid over its lines are the kit's.
        // Rendered Markdown is its content's typography and a pan-and-zoom canvas its own
        // space: the kit lays both out, the pane only places them.
        if code_editor(n) || markdown(n) || canvas(n) {
            return;
        }
        for k in &n.kids {
            self.walk(k, &inner);
        }
    }

    // Rules 2 and 5 (wraps, truncation).
    fn text(&mut self, n: &Node, ctx: &Ctx) {
        let Some(t) = n.text.as_deref().filter(|t| !t.trim().is_empty()) else {
            return;
        };
        if n.b.empty() {
            return;
        }
        // A select's shown option is drawn in a box sized for its longest one, a cell's words that
        // fill it in a box the column's width: only the line tells their size.
        // A cell's words that grow to its padding (to truncate) are as wide as the column.
        let fills_cell = ctx
            .cell
            .is_some_and(|c| c.right() - n.b.right() <= CELL_PAD + EPS);
        // Words under a tooltip are meant to be cut: their box is the room they were given.
        let ident = if ctx.in_select || fills_cell || ctx.tip_dist.is_some_and(|d| d <= 1) {
            Ident::Unknown
        } else {
            self.typer.identify(t, n.b)
        };
        match ident {
            Ident::Known(face) => {
                if !TYPE_SCALE.contains(&face.size) {
                    self.report(
                        ctx,
                        Rule::Type,
                        n,
                        format!(
                            "{} px {} is off the scale",
                            face.size,
                            if face.mono { "mono" } else { "sans" }
                        ),
                    );
                } else if !WEIGHTS.contains(&face.weight) {
                    self.report(
                        ctx,
                        Rule::Type,
                        n,
                        format!("weight {} at {} px", face.weight, face.size),
                    );
                }
            }
            Ident::Unknown => {
                let single = self.lines.iter().any(|l| (n.b.h - l).abs() <= EPS);
                let multi = self.lines.iter().any(|l| {
                    let k = (n.b.h / l).round();
                    k >= 2.0 && (n.b.h - k * l).abs() <= EPS
                });
                if multi && !single && self.breaks_a_word(t, n.b.w) {
                    self.report(
                        ctx,
                        Rule::Clip,
                        n,
                        format!("too narrow ({:.0} px) for its longest word", n.b.w),
                    );
                }
                if !single && !multi {
                    self.report(
                        ctx,
                        Rule::Type,
                        n,
                        format!("a {} px line is no scale size's", n.b.h),
                    );
                } else if single
                    // A height that is also a whole number of smaller lines may be a wrapped
                    // text, which is not cut.
                    && !multi
                    && !t.contains('\n')
                    && let Some(narrow) = self.typer.narrowest(t, n.b.h)
                    && narrow > n.b.w + EPS
                    && !ctx.tip
                {
                    self.report(
                        ctx,
                        Rule::Clip,
                        n,
                        format!(
                            "truncated ({:.0} of {:.0} px) with no tooltip",
                            n.b.w, narrow
                        ),
                    );
                }
            }
        }
        if let Some(c) = ctx.in_control {
            let wrapped = n.b.h > c.h + EPS
                || (!self
                    .lines
                    .iter()
                    .filter(|l| **l < 26.0)
                    .any(|l| (n.b.h - l).abs() <= EPS)
                    && n.b.h >= 26.0);
            if wrapped {
                self.report(
                    ctx,
                    Rule::Clip,
                    n,
                    format!("wraps inside its control ({} px high)", n.b.h),
                );
            }
        }
    }

    // Rule 5: cut off.
    fn clipped(&mut self, n: &Node, ctx: &Ctx) {
        let b = if n.control() {
            ctx.frame.unwrap_or(n.b)
        } else {
            n.b
        };
        let c = ctx.clip;
        let over = [
            c.x - b.x,
            b.right() - c.right(),
            c.y - b.y,
            b.bottom() - c.bottom(),
        ];
        let worst = over.iter().cloned().fold(0.0f32, f32::max);
        // Wholly outside is scrolled away (or a hidden part), not cut.
        let outside =
            b.right() <= c.x || b.x >= c.right() || b.bottom() <= c.y || b.y >= c.bottom();
        if worst > EPS && !outside {
            self.report(
                ctx,
                Rule::Clip,
                n,
                format!("cut off by {} ({worst:.1} px)", ctx.clip_by),
            );
        }
        if n.role == "textbox"
            && !n.multiline
            && n.value.as_deref().is_some_and(str::is_empty)
            && n.placeholder.is_some()
            && n.scroll.is_some_and(|(x, _)| x > EPS)
        {
            self.report(ctx, Rule::Clip, n, "its placeholder is cut off".to_string());
        }
    }

    // Rule 1.
    fn control(&mut self, n: &Node, ctx: &Ctx) {
        if ctx.overlay || ctx.in_cell {
            return;
        }
        let want = match ctx.zone {
            Zone::Chrome => CHROME_CONTROL_H,
            Zone::Body => CONTROL_H,
            Zone::Other => return,
        };
        // Switches, checkboxes and multi-line fields have heights of their own.
        if matches!(n.role.as_str(), "switch" | "checkbox" | "slider") || n.multiline {
            return;
        }
        // A part of a field (its input, a toggle in it) is as high as the field's frame.
        let b = match ctx.frame {
            Some(frame) if n.key.contains(':') => frame,
            _ => n.b,
        };
        if (b.h - want).abs() > EPS {
            self.report(
                ctx,
                Rule::ControlSize,
                n,
                format!("{} px high, not {want}", b.h),
            );
        }
    }

    // Rules 1 (centres), 3 (gaps, leading inset).
    fn spacing(&mut self, n: &Node, ctx: &Ctx) {
        if ctx.overlay
            || n.kids.len() < 2
            || n.role == "row"
            || n.role == "grid"
            || n.control()
            || n.kit()
        {
            return;
        }
        let kids: Vec<&Node> = n.kids.iter().filter(|k| !k.leaving && !k.overlay).collect();
        if n.horizontal_kids() {
            let mut sorted = kids.clone();
            sorted.sort_by(|a, b| a.b.x.total_cmp(&b.b.x));
            for p in sorted.windows(2) {
                let gap = p[1].b.x - p[0].b.right();
                if gap >= -EPS
                    && !on_scale(gap, &SPACE_SCALE)
                    && !p[0].b.nothing()
                    && !p[1].b.nothing()
                {
                    self.report(
                        ctx,
                        Rule::Spacing,
                        p[1],
                        format!("{gap:.1} px after {}", p[0].name()),
                    );
                }
            }
            if let Some(first) = sorted.iter().find(|k| !k.b.nothing()) {
                // A bordered box adds its 1 px line to the inset.
                let lead = first.b.x - n.b.x;
                if lead > EPS
                    && !on_scale(lead, &SPACE_SCALE)
                    && !on_scale(lead - 1.0, &SPACE_SCALE)
                    && !n.b.empty()
                {
                    self.report(
                        ctx,
                        Rule::Spacing,
                        first,
                        format!("{lead:.1} px inset in {}", n.name()),
                    );
                }
            }
            // Centres: the controls and texts of a row that has a control in it.
            let has_control = kids.iter().any(|k| unwrap_control(k).is_some());
            // A form row of fields under their labels: its button sits on the fields' line, the
            // row's bottom.
            let stacked = kids.iter().any(|k| {
                unwrap_control(k).is_none() && k.vertical_kids() && k.kids.iter().any(field)
            });
            if has_control && matches!(ctx.zone, Zone::Body | Zone::Chrome) && !ctx.in_cell {
                for k in &kids {
                    let control = unwrap_control(k).map(|c| c.b);
                    let on_fields_line = stacked
                        && control.is_some_and(|b| {
                            b.h <= CONTROL_H + EPS && (b.bottom() - n.b.bottom()).abs() <= EPS
                        });
                    let item =
                        control.or_else(|| (k.role == "text" && !k.b.empty()).then_some(k.b));
                    if let Some(b) = item
                        && (b.cy() - n.b.cy()).abs() > EPS
                        && !on_fields_line
                    {
                        self.report(
                            ctx,
                            Rule::ControlSize,
                            k,
                            format!(
                                "centre {:.1} px off its row ({})",
                                b.cy() - n.b.cy(),
                                n.name()
                            ),
                        );
                    }
                }
            }
        } else if n.vertical_kids() {
            let mut sorted = kids.clone();
            sorted.sort_by(|a, b| a.b.y.total_cmp(&b.b.y));
            for p in sorted.windows(2) {
                let gap = p[1].b.y - p[0].b.bottom();
                if gap >= -EPS && !on_scale(gap, &SPACE_SCALE) && !p[0].b.empty() && !p[1].b.empty()
                {
                    self.report(
                        ctx,
                        Rule::Spacing,
                        p[1],
                        format!("{gap:.1} px below {}", p[0].name()),
                    );
                }
            }
        }
    }

    // Rule 6.
    fn stretch(&mut self, n: &Node, ctx: &Ctx) {
        if n.role == "radiogroup" && n.horizontal_kids() {
            for seg in &n.kids {
                let Some(label) = first_text(seg) else {
                    continue;
                };
                let words = label.text.as_deref().unwrap_or("");
                let content = self.content_width(label, words);
                let room = seg.b.w - content;
                // Sub-pixel tolerance (`0.01` px) avoids f32 ULP drift on SegmentTrack's exact 26 px padding.
                if room > 2.0 * SEGMENT_PAD + 2.0 + 0.01 {
                    self.report(
                        ctx,
                        Rule::Stretch,
                        seg,
                        format!("segment {:.0} px for a {:.0} px label", seg.b.w, content),
                    );
                    return;
                }
            }
        }
        if n.role == "combobox" {
            let Some(body) = n.kids.iter().find(|k| k.key.ends_with(":body")) else {
                return;
            };
            let Some(label) = first_text(body) else {
                return;
            };
            let words = label.text.as_deref().unwrap_or("");
            let content = self.content_width(label, words);
            let slack = body.b.w - content;
            if slack > SELECT_SLACK {
                self.report(
                    ctx,
                    Rule::Stretch,
                    n,
                    format!("{:.0} px wide for a {content:.0} px label", n.b.w),
                );
            }
        }
    }

    /// The box is narrower than the text's longest word at the smallest scale size. A run of
    /// [`DATA_TOKEN`] characters or more is data (a URL, a hash, minified JSON), which a box is
    /// right to break.
    fn breaks_a_word(&mut self, t: &str, w: f32) -> bool {
        let Some(word) = t.split_whitespace().max_by_key(|w| w.chars().count()) else {
            return false;
        };
        if word.chars().count() >= DATA_TOKEN {
            return false;
        }
        let face = Face {
            size: TYPE_SCALE[0],
            weight: 400,
            mono: false,
        };
        let (nw, _) = self.typer.measure(word, face, false, 0.0);
        nw > w + EPS
    }

    fn content_width(&mut self, label: &Node, words: &str) -> f32 {
        match self.typer.identify(words, label.b) {
            Ident::Known(..) => label.b.w,
            Ident::Unknown => self.typer.narrowest(words, label.b.h).unwrap_or(label.b.w),
        }
    }
}

fn first_text(n: &Node) -> Option<&Node> {
    if n.role == "text" && n.text.as_deref().is_some_and(|t| !t.is_empty()) {
        return Some(n);
    }
    n.kids.iter().find_map(first_text)
}

/// The control a child of a row is, through wrappers that hold only it.
fn unwrap_control(n: &Node) -> Option<&Node> {
    if n.control() {
        return Some(n);
    }
    if n.kit() {
        return n.kids.iter().find(|k| k.control()).map(|_| n);
    }
    match n.kids.as_slice() {
        [only] => unwrap_control(only),
        _ => None,
    }
}

/// Rule 4 over one pane body: what starts near a region's left edge starts on the inset.
fn insets(lint: &mut Lint, body: &Node, owner: &str) {
    let mut edges = vec![(body.b.x, body.b.y, body.b.bottom())];
    collect_vlines(body, &mut edges);
    // Only what shows: a virtual list's overscan rows lie past its clip.
    let mut leaves = Vec::new();
    collect_seen(body, body.b, owner, &mut leaves);
    let ctx = Ctx {
        owner: owner.to_string(),
        zone: Zone::Body,
        clip: body.b,
        clip_by: String::new(),
        in_control: None,
        tip: false,
        tip_dist: None,
        overlay: false,
        in_cell: false,
        cell: None,
        in_kit: false,
        in_select: false,
        frame: None,
    };
    let mut centred = Vec::new();
    collect_centred(body, &mut centred);
    for (shown, leaf, _) in leaves {
        // What is centred lands where its width puts it, not on the inset.
        if centred.iter().any(|c| std::ptr::eq(*c, leaf)) {
            continue;
        }
        let b = leaf.b;
        for (edge, top, bottom) in &edges {
            // A leaf a scroll view cuts is in the region its shown part is in.
            if shown.cy() < *top || shown.cy() > *bottom {
                continue;
            }
            let off = b.x - edge;
            if !(-EPS..28.0).contains(&off) {
                continue;
            }
            // A well and a pan-and-zoom canvas may fill their region edge to edge.
            let flush_well =
                (leaf.multiline || code_editor(leaf) || canvas(leaf)) && off.abs() <= EPS;
            if !flush_well && (off - INSET).abs() > EPS {
                lint.report(
                    &ctx,
                    Rule::Inset,
                    leaf,
                    format!("starts {off:.1} px from its region's edge, not {INSET}"),
                );
            }
        }
    }
}

/// The children of every column that centres them (an empty state's title over its message).
fn collect_centred<'a>(n: &'a Node, out: &mut Vec<&'a Node>) {
    let kids: Vec<&Node> = n.kids.iter().filter(|k| !k.b.empty()).collect();
    let cx = |k: &Node| k.b.x + k.b.w / 2.0;
    if n.vertical_kids()
        && kids.windows(2).all(|p| (cx(p[0]) - cx(p[1])).abs() <= EPS)
        && kids.windows(2).any(|p| (p[0].b.w - p[1].b.w).abs() > EPS)
    {
        out.extend(kids.iter().copied());
    }
    for k in &n.kids {
        collect_centred(k, out);
    }
}

fn collect_vlines(n: &Node, out: &mut Vec<(f32, f32, f32)>) {
    if n.overlay || n.leaving {
        return;
    }
    for k in &n.kids {
        // An editor's parts (its one-pixel source node, its caret) are not rules of the pane.
        if code_editor(k) || markdown(k) || canvas(k) {
            continue;
        }
        // A split's divider is a bar with its rule in the middle: the region on its far side
        // starts where the bar ends, as the one before it ends where the bar starts.
        if k.role == "splitter" {
            if k.b.h > k.b.w {
                out.push((k.b.right(), k.b.y, k.b.bottom()));
            }
            continue;
        }
        if k.vline() || k.role == "separator" && k.b.h > k.b.w {
            out.push((k.b.right(), k.b.y, k.b.bottom()));
        }
        collect_vlines(k, out);
    }
}

/// A text field's frame: what holds `<key>:input` with its icons and affixes.
fn field(n: &Node) -> bool {
    fn has(n: &Node, key: &str) -> bool {
        n.kids.iter().any(|k| k.key == key || has(k, key))
    }
    n.kit() && has(n, &format!("{}:input", n.key))
}

/// A kit code editor: its source for assistive tech and its Copy button are parts of it.
fn code_editor(n: &Node) -> bool {
    fn has(n: &Node, key: &str) -> bool {
        n.kids.iter().any(|k| k.key == key || has(k, key))
    }
    // Its parts sit below its frame's own wrappers, not on its children: Copy, and the source
    // for assistive tech (read-only) or the field over its lines (editable).
    let part = |p: &str| has(n, &format!("{}:{p}", n.key));
    !n.key.is_empty() && part("copy") && (part("source") || part("input"))
}

/// A kit Markdown view: its blocks are keyed `<key>/b<n>`.
fn markdown(n: &Node) -> bool {
    !n.key.is_empty()
        && n.kids.iter().any(|k| {
            k.key
                .strip_prefix(&n.key)
                .is_some_and(|rest| rest.starts_with("/b"))
        })
}

/// A kit pan-and-zoom view: it holds its canvas and its `<key>:reset` button.
fn canvas(n: &Node) -> bool {
    fn holds(n: &Node, key: &str) -> bool {
        n.kids.iter().any(|k| k.key == key || holds(k, key))
    }
    !n.key.is_empty() && !n.key.contains(':') && holds(n, &format!("{}:reset", n.key))
}

/// A tag or a badge: a small box hugging one text, which starts where the box does. A full-width
/// row holding one text (an editor's line) is not one.
fn pill(n: &Node) -> bool {
    matches!(n.kids.as_slice(), [only] if only.role == "text")
        && n.b.h <= 24.0
        && n.b.h > n.kids[0].b.h + 2.0
        && n.b.w <= n.kids[0].b.w + 2.0 * SEGMENT_PAD + EPS
}

fn find<'a>(n: &'a Node, pred: &dyn Fn(&Node) -> bool, out: &mut Vec<&'a Node>) {
    if pred(n) {
        out.push(n);
    }
    for k in &n.kids {
        find(k, pred, out);
    }
}

fn lint_shot(typer: &mut Typer, shot: &Shot) -> Vec<Finding> {
    let lines = single_lines(typer);
    let window = Rect {
        x: 0.0,
        y: 0.0,
        w: shot.size.0 as f32,
        h: shot.size.1 as f32,
    };
    let mut lint = Lint {
        typer,
        lines,
        place: shot.place(),
        window,
        out: Vec::new(),
    };
    let ctx = Ctx {
        owner: "shell".to_string(),
        zone: Zone::Other,
        clip: window,
        clip_by: "window".to_string(),
        in_control: None,
        tip: false,
        tip_dist: None,
        overlay: false,
        in_cell: false,
        cell: None,
        in_kit: false,
        in_select: false,
        frame: None,
    };
    lint.walk(&shot.tree, &ctx);
    let mut bodies = Vec::new();
    find(
        &shot.tree,
        &|n| n.key.starts_with("shell-island-") && n.key.ends_with("-body"),
        &mut bodies,
    );
    for body in bodies {
        let owner = body
            .key
            .trim_start_matches("shell-island-")
            .trim_end_matches("-body")
            .to_string();
        insets(&mut lint, body, &owner);
    }
    overlaps(&mut lint, &shot.tree, window);
    let mut scopes = Vec::new();
    rule_scopes(&shot.tree, "shell", &mut scopes);
    for (scope, owner) in scopes {
        rules(&mut lint, scope, &owner);
    }
    lint.out
}

/// What rule 7 looks at as one piece: an island (its header, toolbar and body) or an overlay (a
/// popover, a dialog, a menu), with its owner. Overlays are scopes of their own and are not part
/// of what they open from.
fn rule_scopes<'a>(n: &'a Node, owner: &str, out: &mut Vec<(&'a Node, String)>) {
    if n.leaving {
        return;
    }
    let body = n
        .kids
        .iter()
        .find(|k| k.key.starts_with("shell-island-") && k.key.ends_with("-body"));
    let mut owner = owner.to_string();
    if let Some(body) = body {
        owner = body
            .key
            .trim_start_matches("shell-island-")
            .trim_end_matches("-body")
            .to_string();
        out.push((n, owner.clone()));
    } else if n.overlay {
        let pane = PANES
            .iter()
            .filter(|p| {
                n.key
                    .strip_prefix(p.as_str())
                    .is_some_and(|k| k.starts_with('-'))
            })
            .max_by_key(|p| p.len());
        owner = pane.cloned().unwrap_or_else(|| "shell".to_string());
        out.push((n, owner.clone()));
    }
    for k in &n.kids {
        rule_scopes(k, &owner, out);
    }
}

/// A rule: a box with nothing in it, at most 1.5 px high and 24 px wide.
fn hline(n: &Node) -> bool {
    n.kids.is_empty()
        && n.b.h > 0.0
        && n.b.h <= 1.5
        && n.b.w >= 24.0
        && n.role != "splitter"
        && !n.key.contains("-fade")
}

/// What a rule sits among: its rules and what shows between them.
#[derive(Default)]
struct Drawn {
    rules: Vec<(Rect, String)>,
    content: Vec<Rect>,
}

fn collect_rules(n: &Node, anchor: &str, root: bool, out: &mut Drawn) {
    if n.leaving || n.b.empty() && !n.kids.is_empty() || (n.overlay && !root) {
        return;
    }
    if code_editor(n) || markdown(n) || canvas(n) {
        out.content.push(n.b);
        return;
    }
    let anchor = if n.key.is_empty() { anchor } else { &n.key };
    if hline(n) {
        out.rules
            .push((n.b, format!("{anchor}/rule@y{:.0}", n.b.y)));
        return;
    }
    if n.content()
        || matches!(
            n.role.as_str(),
            "menuitem" | "row" | "cell" | "gridcell" | "listitem" | "option" | "tab" | "image"
        )
    {
        out.content.push(n.b);
    }
    for k in &n.kids {
        collect_rules(k, anchor, false, out);
    }
}

/// Rule 7. See the module comment.
fn rules(lint: &mut Lint, scope: &Node, owner: &str) {
    let mut seen = Drawn::default();
    collect_rules(scope, &scope.key, true, &mut seen);
    let mut sorted: Vec<&(Rect, String)> = seen.rules.iter().collect();
    sorted.sort_by(|a, b| a.0.y.total_cmp(&b.0.y).then(a.0.x.total_cmp(&b.0.x)));
    let ctx = Ctx {
        owner: owner.to_string(),
        zone: Zone::Other,
        clip: lint.window,
        clip_by: "window".to_string(),
        in_control: None,
        tip: false,
        tip_dist: None,
        overlay: false,
        in_cell: false,
        cell: None,
        in_kit: false,
        in_select: false,
        frame: None,
    };
    for (i, (a, an)) in sorted.iter().enumerate() {
        for (b, bn) in &sorted[i + 1..] {
            let dy = (b.y - a.bottom()).max(0.0);
            if dy >= 24.0 {
                break;
            }
            let shared = a.right().min(b.right()) - a.x.max(b.x);
            if shared < 0.5 * a.w.min(b.w) {
                continue;
            }
            let (lo, hi) = (a.x.max(b.x), a.right().min(b.right()));
            let between = seen.content.iter().any(|c| {
                c.bottom() > a.bottom() + EPS
                    && c.y < b.y - EPS
                    && c.x < hi - EPS
                    && c.right() > lo + EPS
                    && !c.nothing()
            });
            if between {
                continue;
            }
            lint.out.push(Finding {
                owner: ctx.owner.clone(),
                place: lint.place.clone(),
                rule: Rule::Rules,
                element: an.clone(),
                detail: format!(
                    "parallel rules {dy:.0} px apart with only padding between them: {an} and {bn}"
                ),
            });
        }
    }
    title_rules(lint, scope, &ctx);
}

/// A title in `n` that ends within 24 px above `y`: a heading, or text of 15+ px at 600.
fn title_above(lint: &mut Lint, n: &Node, y: f32) -> Option<String> {
    if n.leaving || n.overlay || n.b.empty() && !n.kids.is_empty() {
        return None;
    }
    let near = n.b.bottom() <= y + EPS && y - n.b.bottom() <= 24.0;
    if near && n.role == "heading" {
        return Some(n.name());
    }
    if near
        && n.role == "text"
        && let Some(t) = n.text.as_deref().filter(|t| !t.trim().is_empty())
        && let Ident::Known(face) = lint.typer.identify(t, n.b)
        && face.size >= 15.0
        && face.weight >= 600
    {
        return Some(n.name());
    }
    n.kids.iter().find_map(|k| title_above(lint, k, y))
}

fn title_rules(lint: &mut Lint, n: &Node, ctx: &Ctx) {
    if n.leaving || n.b.empty() && !n.kids.is_empty() {
        return;
    }
    if code_editor(n) || markdown(n) || canvas(n) {
        return;
    }
    // The rule under an island's header is its one structural rule.
    let tile = n
        .kids
        .iter()
        .any(|k| k.key.starts_with("shell-island-") && k.key.ends_with("-body"));
    if !tile {
        let mut before: Option<&Node> = None;
        for k in &n.kids {
            if k.b.nothing() {
                continue;
            }
            if hline(k)
                && let Some(p) = before
                && !hline(p)
                && let Some(title) = title_above(lint, p, k.b.y)
            {
                let anchor = if n.key.is_empty() { "row" } else { &n.key };
                lint.out.push(Finding {
                    owner: ctx.owner.clone(),
                    place: lint.place.clone(),
                    rule: Rule::Rules,
                    element: format!("{anchor}/rule@y{:.0}", k.b.y),
                    detail: format!("a rule directly under the title {title}"),
                });
            }
            before = Some(k);
        }
    }
    for k in &n.kids {
        if !(k.overlay && !n.overlay) {
            title_rules(lint, k, ctx);
        }
    }
}

/// Rule 5, drawn over: two things that show do not cover one another (a segment's words over
/// the next region's title).
fn overlaps(lint: &mut Lint, tree: &Node, window: Rect) {
    let mut seen = Vec::new();
    collect_seen(tree, window, "shell", &mut seen);
    seen.sort_by(|a, b| a.0.x.total_cmp(&b.0.x));
    for i in 0..seen.len() {
        let (a, an, _) = &seen[i];
        for (b, bn, owner) in &seen[i + 1..] {
            if b.x >= a.right() - 1.0 {
                break;
            }
            let w = a.right().min(b.right()) - b.x;
            let h = a.bottom().min(b.bottom()) - a.y.max(b.y);
            if w > 1.0 && h > 1.0 {
                let ctx = Ctx {
                    owner: owner.clone(),
                    zone: Zone::Other,
                    clip: window,
                    clip_by: String::new(),
                    in_control: None,
                    tip: false,
                    tip_dist: None,
                    overlay: false,
                    in_cell: false,
                    cell: None,
                    in_kit: false,
                    in_select: false,
                    frame: None,
                };
                lint.report(&ctx, Rule::Clip, bn, format!("drawn over {}", an.name()));
            }
        }
    }
}

/// What shows: each text, picture and control, cut to the scroll views and the island it is in.
fn collect_seen<'a>(n: &'a Node, clip: Rect, owner: &str, out: &mut Vec<(Rect, &'a Node, String)>) {
    if n.overlay || n.leaving || n.b.empty() {
        return;
    }
    let owner = n
        .key
        .strip_prefix("shell-island-")
        .and_then(|k| k.strip_suffix("-body"))
        .unwrap_or(owner);
    let island = n.key.strip_prefix("shell-island-").is_some_and(|id| {
        !id.ends_with("-bar") && !id.ends_with("-body") && !id.ends_with("-close")
    });
    let clip = if n.scroll.is_some() || island {
        clip.clip(&n.b)
    } else {
        clip
    };
    let unit = n.control()
        || field(n)
        || code_editor(n)
        || markdown(n)
        || canvas(n)
        || (n.kit() && unwrap_control(n).is_some())
        || pill(n);
    if unit || n.content() {
        let shown = n.b.clip(&clip);
        if !shown.empty() {
            out.push((shown, n, owner.to_string()));
        }
        if unit {
            return;
        }
    }
    for k in &n.kids {
        collect_seen(k, clip, owner, out);
    }
}

// ---- The tests ----------------------------------------------------------------------------

fn allowed() -> Vec<String> {
    std::fs::read_to_string(Path::new("tests/layout_lint.allow"))
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

/// Lints `cases` for what `owner` draws; fails unless clean or allow-listed.
fn check(owner: &str, cases: &[&str]) {
    let mut typer = Typer::new();
    let mut found = Vec::new();
    for case in cases {
        for shot in shots(case) {
            found.extend(
                lint_shot(&mut typer, shot)
                    .into_iter()
                    .filter(|f| f.owner == owner),
            );
        }
    }
    verdict(owner, &found);
}

/// Prints `owner`'s findings; fails unless they are none or the owner is allow-listed.
fn verdict(owner: &str, found: &[Finding]) {
    let mut counts: BTreeMap<Rule, usize> = BTreeMap::new();
    for f in found {
        *counts.entry(f.rule).or_default() += 1;
    }
    let summary: Vec<String> = Rule::ALL
        .iter()
        .map(|r| format!("{}={}", r.name(), counts.get(r).copied().unwrap_or(0)))
        .collect();
    println!("{owner}: {} findings: {}", found.len(), summary.join(", "));
    for f in found {
        println!(
            "{}@{}: {}: {}: {}",
            f.owner,
            f.place,
            f.rule.name(),
            f.element,
            f.detail
        );
    }
    let listed = allowed().iter().any(|a| a == owner);
    if listed {
        assert!(
            !found.is_empty(),
            "{owner} is clean: delete its line from tests/layout_lint.allow"
        );
    } else {
        assert!(found.is_empty(), "{owner}: {} layout findings", found.len());
    }
}

#[test]
fn shell() {
    check("shell", &["history", "intercept", "repeater", "split"]);
}

#[test]
fn history() {
    check("history", &["history", "split"]);
}

#[test]
fn intercept() {
    check("intercept", &["intercept"]);
}

#[test]
fn repeater() {
    check("repeater", &["repeater", "split"]);
}

/// Every pane, every page it lists, at every size and theme: `LAYOUT_LINT_PANE=<id>` runs one.
#[test]
fn every_pane() {
    let only = std::env::var("LAYOUT_LINT_PANE").ok();
    // The shell's own pages are walked over HTTP History; Settings is the popup the palette's
    // Settings row opens.
    let panes: Vec<(String, String)> = panes()
        .into_iter()
        .chain([
            ("shell".to_string(), "HTTP History".to_string()),
            ("settings".to_string(), "Settings".to_string()),
        ])
        .filter(|(id, _)| only.as_deref().is_none_or(|o| o == id))
        .collect();
    assert!(!panes.is_empty(), "no pane is named {only:?}");
    let workers = std::thread::available_parallelism().map_or(4, |n| n.get());
    let next = std::sync::atomic::AtomicUsize::new(0);
    let found = std::sync::Mutex::new(BTreeMap::new());
    let broken = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..workers.min(panes.len()) {
            s.spawn(|| {
                while let Some((id, title)) =
                    panes.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
                {
                    // A pane whose script cannot run is reported with the rest, not instead of them.
                    match std::panic::catch_unwind(|| pane_findings(id, title)) {
                        Ok(list) => {
                            found.lock().unwrap().insert(id.clone(), list);
                        }
                        Err(_) => broken.lock().unwrap().push(id.clone()),
                    }
                }
            });
        }
    });
    let found = found.into_inner().unwrap();
    let failed: Vec<&String> = found
        .iter()
        .filter(|(owner, list)| std::panic::catch_unwind(|| verdict(owner, list)).is_err())
        .map(|(owner, _)| owner)
        .collect();
    let broken = broken.into_inner().unwrap();
    assert!(
        broken.is_empty(),
        "the script of {broken:?} did not run (layout findings in {failed:?})"
    );
    assert!(failed.is_empty(), "layout findings in {failed:?}");
}

/// Lints tree files another test wrote (the `tree` step's JSON, named
/// `<state>-<W>x<H>-<light|dark>.json`) for states a script cannot reach, such as a live proxy's
/// held rows: `LAYOUT_LINT_TREES=<dir> [LAYOUT_LINT_OWNER=<owner>] cargo test --test layout_lint
/// trees -- --ignored`. Without an owner, every owner found is judged.
#[test]
#[ignore = "lints the trees in LAYOUT_LINT_TREES"]
fn trees() {
    let dir = std::env::var_os("LAYOUT_LINT_TREES").expect("LAYOUT_LINT_TREES names a directory");
    let only = std::env::var("LAYOUT_LINT_OWNER").ok();
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    assert!(
        !files.is_empty(),
        "no tree files in {}",
        Path::new(&dir).display()
    );
    let mut typer = Typer::new();
    let mut found: BTreeMap<String, Vec<Finding>> = BTreeMap::new();
    for file in files {
        let stem = file.file_stem().unwrap().to_string_lossy().into_owned();
        let (rest, theme) = stem.rsplit_once('-').expect("<state>-<W>x<H>-<theme>.json");
        let (state, size) = rest.rsplit_once('-').expect("<state>-<W>x<H>-<theme>.json");
        let (w, h) = size.split_once('x').expect("a <W>x<H> size");
        let dark = match theme {
            "dark" => true,
            "light" => false,
            other => panic!(
                "{}: theme {other} is neither light nor dark",
                file.display()
            ),
        };
        let json: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        let shot = Shot {
            case: state.to_string(),
            page: String::new(),
            size: (w.parse().unwrap(), h.parse().unwrap()),
            dark,
            tree: Node::from(&json),
        };
        for f in lint_shot(&mut typer, &shot) {
            if only.as_deref().is_none_or(|o| o == f.owner) {
                found.entry(f.owner.clone()).or_default().push(f);
            }
        }
    }
    if let Some(owner) = &only {
        found.entry(owner.clone()).or_default();
    }
    // Every owner prints before any fails, so one run shows the whole app.
    let failed: Vec<&String> = found
        .iter()
        .filter(|(owner, list)| std::panic::catch_unwind(|| verdict(owner, list)).is_err())
        .map(|(owner, _)| owner)
        .collect();
    assert!(failed.is_empty(), "layout findings in {failed:?}");
}
