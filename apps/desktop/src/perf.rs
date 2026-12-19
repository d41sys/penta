//! What a frame of scrolling costs, per surface, measured in the headless window with Weft's
//! own frame trace (`Runtime::trace_frames`): for every frame the time of each phase and how
//! many views ran, layouts were made, texts shaped and list rows built.
//!
//! `cargo test -p penta perf -- --nocapture` prints the table. The tests assert
//! counts, never time: scrolling must not run the app's view (the offset is not state), must
//! not read the store again, and must build no more rows than come into sight.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::RefCell;
use std::io::Write;
use std::path::Path;
use std::rc::Rc;

use domain::{
    BlobStore, HeaderList, TrafficRecord, TrafficScheme, TrafficState, TrafficTool,
    WorkspaceLayout, WorkspaceStore,
};
use serde_json::Value;
use weft::Runtime;

use crate::App;
use crate::backend::workspace_catalog::create_workspace_dir;
use crate::panes::Pane;

const T0: i64 = 1_796_119_200_000;
/// The phases a trace line times, in the order the line gives them.
const PHASES: [&str; 9] = [
    "advance", "view", "rows", "place", "solve", "collect", "settle", "targets", "paint",
];
/// The exchanges a grid is measured over: many times what a window shows, so a cost that
/// follows the store's size and not the rows in sight is seen in the counts.
const ROWS: usize = 2_000;
/// The window the surfaces are measured in.
pub const WINDOW: (f32, f32) = (1280.0, 800.0);

// ---- The workspace -----------------------------------------------------------------------

const METHODS: [&str; 6] = ["GET", "GET", "GET", "POST", "PUT", "DELETE"];
const STATUSES: [u16; 8] = [200, 200, 200, 204, 301, 304, 404, 500];
const TOOLS: [TrafficTool; 5] = [
    TrafficTool::Proxy,
    TrafficTool::Proxy,
    TrafficTool::Proxy,
    TrafficTool::Repeater,
    TrafficTool::Scanner,
];
const SEGMENTS: [&str; 8] = [
    "api", "v1", "users", "orders", "assets", "static", "rest", "admin",
];

/// `n` exchanges over 60 hosts with paths of one to four segments and a query, then one whose
/// response is a `big`-byte JSON document, newest id last. Bodies are a few lines so the store
/// stays small; the big one is for the message editor.
pub fn seed_store(dir: &Path, n: usize, big: usize) {
    let layout = WorkspaceLayout::from_root(dir);
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
    let blobs = BlobStore::open(&layout.blobs_dir).unwrap();
    let pin = domain::blobs::pin();
    let small = blobs
        .put(br#"{"items":[{"id":1,"name":"apple"}]}"#, &pin)
        .unwrap();
    for i in 0..n {
        let mut request_headers = HeaderList::new();
        request_headers.push("Host", format!("h{}.example", i % 60));
        request_headers.push("User-Agent", "Mozilla/5.0");
        request_headers.push("Cookie", format!("session={i:08x}; theme=dark"));
        let mut response_headers = HeaderList::new();
        response_headers.push("Content-Type", "application/json");
        response_headers.push("Set-Cookie", format!("sid={i:x}; Path=/; HttpOnly"));
        let depth = 1 + i % 4;
        let path: String = (0..depth)
            .map(|d| format!("/{}", SEGMENTS[(i / (d + 1) + d) % SEGMENTS.len()]))
            .collect::<String>()
            + &format!("/{}?page={}", i % 97, i % 13);
        let record = TrafficRecord {
            timestamp_ms: T0 + i as i64 * 1000,
            method: METHODS[i % METHODS.len()].to_string(),
            host: format!("h{}.example:443", i % 60),
            path,
            status_code: STATUSES[i % STATUSES.len()],
            request_blob_hash: None,
            response_blob_hash: Some(small.clone()),
            request_headers_json: request_headers.to_json(),
            response_headers_json: response_headers.to_json(),
            scheme: TrafficScheme::Https,
            tool: TOOLS[i % TOOLS.len()],
            http_version: "HTTP/1.1".to_string(),
            state: TrafficState::Complete,
            ..TrafficRecord::default()
        };
        store
            .record_traffic_timed(&record, "", "{\"items\":[]}", Some(12 + (i % 400) as u64))
            .unwrap();
    }
    if big > 0 {
        let mut body = String::from("{\"rows\":[\n");
        let mut k = 0;
        while body.len() < big {
            body.push_str(&format!(
                "  {{\"id\":{k},\"name\":\"item {k}\",\"tags\":[\"a\",\"b\",\"c\"],\"price\":{}.99}},\n",
                k % 500
            ));
            k += 1;
        }
        body.push_str("  {}\n]}\n");
        let hash = blobs.put(body.as_bytes(), &pin).unwrap();
        let mut response_headers = HeaderList::new();
        response_headers.push("Content-Type", "application/json");
        let record = TrafficRecord {
            timestamp_ms: T0 + n as i64 * 1000,
            method: "GET".to_string(),
            host: "big.example:443".to_string(),
            path: "/export".to_string(),
            status_code: 200,
            response_blob_hash: Some(hash),
            response_headers_json: response_headers.to_json(),
            scheme: TrafficScheme::Https,
            tool: TrafficTool::Proxy,
            http_version: "HTTP/1.1".to_string(),
            state: TrafficState::Complete,
            ..TrafficRecord::default()
        };
        store
            .record_traffic_timed(&record, "", &body, Some(30))
            .unwrap();
    }
}

// ---- The window --------------------------------------------------------------------------

/// A trace sink the test can read back.
#[derive(Clone, Default)]
struct Sink(Rc<RefCell<Vec<u8>>>);

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Sink {
    /// The frames written since the last call.
    fn take(&self) -> Vec<Value> {
        let bytes = std::mem::take(&mut *self.0.borrow_mut());
        String::from_utf8(bytes)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }
}

struct Bench {
    _temp: tempfile::TempDir,
    rt: Runtime<App>,
    sink: Sink,
}

fn bench(n: usize, big: usize) -> Bench {
    let temp = tempfile::tempdir().unwrap();
    let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
    seed_store(&dir, n, big);
    let mut rt = Runtime::new(App::new(&dir, true), crate::view, WINDOW, 1.0, false);
    crate::setup(&mut rt, true);
    let sink = Sink::default();
    rt.trace_frames(Some(Box::new(sink.clone())));
    let mut b = Bench {
        _temp: temp,
        rt,
        sink,
    };
    b.settle();
    b
}

impl Bench {
    /// Runs what the store and the runtime owe until nothing moves.
    fn settle(&mut self) {
        for _ in 0..60 {
            let ran = self.rt.run_proxied();
            self.rt.advance(0.05);
            self.rt.finish_rows();
            self.rt.frame();
            if ran == 0 && !self.rt.is_settling() {
                break;
            }
        }
    }

    fn open(&mut self, pane: Pane) {
        self.rt.update(|app, act| app.open_pane(act, pane));
        self.settle();
    }

    /// The Logger: Dashboard's sub-tab.
    fn open_logger(&mut self) {
        self.open(Pane::Dashboard);
        self.rt
            .update(|app, _| crate::panes::dashboard::show_logger(app));
        self.settle();
        // A window focuses its pane on the press that starts a drag, before the press itself;
        // the first press here would instead make the pane focused and drop the grid's focus.
        assert!(self.rt.focus("dashboard-logger-grid"));
        self.settle();
    }

    fn press(&mut self, key: &str) {
        assert!(self.rt.press_key(key), "{key} is not on screen");
        self.settle();
    }

    /// `frames` frames of the wheel at the middle of `key`, `dy` px each (negative reads on),
    /// the input, the proxied work and the frame in each, as a window does them.
    fn scroll(&mut self, key: &str, dy: f32, frames: usize) -> Run {
        let r = self
            .rt
            .rect_of(key)
            .unwrap_or_else(|| panic!("{key} is on screen"));
        let (x, y) = (r.x + r.w / 2.0, r.y + r.h / 2.0);
        let at = |rt: &mut Runtime<App>| rt.scroll_state(key).map_or(0.0, |s| s.offset.y);
        let before = at(&mut self.rt);
        self.sink.take();
        for _ in 0..frames {
            self.rt.wheel(x, y, 0.0, dy);
            self.rt.run_proxied();
            self.rt.advance(1.0 / 60.0);
            self.rt.frame();
        }
        let run = Run::of(&self.sink.take());
        assert!(
            at(&mut self.rt) > before,
            "{key} did not scroll: the run measured nothing"
        );
        run
    }
}

/// What a run of frames cost: sums of the trace's counters, means and the worst of the times.
#[derive(Debug, Default)]
struct Run {
    frames: usize,
    views: u64,
    layouts: u64,
    shaped: u64,
    rows_built: u64,
    mean_ms: f64,
    worst_ms: f64,
    /// Wall time of the whole interaction per event, input and proxied work included, ms.
    wall_ms: f64,
    phases_ms: [f64; PHASES.len()],
}

impl Run {
    fn of(frames: &[Value]) -> Run {
        let mut run = Run {
            frames: frames.len(),
            ..Run::default()
        };
        let sum = |f: &Value, k: &str| f[k].as_u64().unwrap_or(0);
        for f in frames {
            run.views += sum(f, "views");
            run.layouts += sum(f, "layouts");
            run.shaped += sum(f, "texts_shaped");
            run.rows_built += sum(f, "rows_built");
            let total = f["total_ms"].as_f64().unwrap_or(0.0);
            run.mean_ms += total;
            run.worst_ms = run.worst_ms.max(total);
            for (i, p) in PHASES.iter().enumerate() {
                run.phases_ms[i] += f[*p].as_f64().unwrap_or(0.0);
            }
        }
        let n = frames.len().max(1) as f64;
        run.mean_ms /= n;
        for p in &mut run.phases_ms {
            *p /= n;
        }
        run
    }

    fn print(&self, surface: &str) {
        let p = &self.phases_ms;
        println!(
            "{surface:<22} frames {:>3}  views {:>3}  layouts {:>3}  shaped {:>5}  rows {:>4}  \
             mean {:>7.2} ms (view {:.2} rows {:.2} place {:.2} solve {:.2} collect {:.2} \
             settle {:.2} paint {:.2})  worst {:>7.2} ms",
            self.frames,
            self.views,
            self.layouts,
            self.shaped,
            self.rows_built,
            self.mean_ms,
            p[1],
            p[2],
            p[3],
            p[4],
            p[5],
            p[6],
            p[8],
            self.worst_ms,
        );
    }
}

// ---- The surfaces ------------------------------------------------------------------------

/// Frames of each run, and the px a frame scrolls: a trackpad's flick.
const FRAMES: usize = 60;
const STEP: f32 = -30.0;

/// The most rows a frame builds on a flick: the rows that come into sight at 30 px a frame
/// are one or two, so a frame that builds a dozen is rebuilding what it already had.
const ROWS_PER_FRAME: u64 = 12;

/// A scroll must not run the app's view: the offset is not state. The fade of an edge that
/// comes or goes is the one run it may ask for, at either end of the run.
const VIEWS_PER_RUN: u64 = 3;

fn assert_cheap(surface: &str, run: &Run) {
    run.print(surface);
    assert!(
        run.views <= VIEWS_PER_RUN,
        "{surface}: the view ran {} times in {} frames of scrolling",
        run.views,
        run.frames
    );
    assert!(
        run.rows_built <= ROWS_PER_FRAME * run.frames as u64,
        "{surface}: {} rows built in {} frames of scrolling",
        run.rows_built,
        run.frames
    );
    assert!(
        run.layouts <= run.frames as u64,
        "{surface}: {} layouts in {} frames of scrolling",
        run.layouts,
        run.frames
    );
}

#[test]
fn history_scrolls_without_running_the_view() {
    let mut b = bench(ROWS, 0);
    b.open(Pane::History);
    let first = b.rt.state().history.rows.first().map(Rc::as_ptr);
    assert!(first.is_some(), "History loaded its first page");
    let run = b.scroll("history-grid", STEP, FRAMES);
    assert_cheap("history", &run);
    // The rows the first page read are the rows still held: no query, no sort.
    assert_eq!(b.rt.state().history.rows.first().map(Rc::as_ptr), first);
}

#[test]
fn logger_scrolls_without_running_the_view() {
    let mut b = bench(ROWS, 0);
    b.open_logger();
    let run = b.scroll("dashboard-logger-grid", STEP, FRAMES);
    assert_cheap("logger", &run);
}

#[test]
fn the_site_map_tree_scrolls_without_running_the_view() {
    let mut b = bench(ROWS, 0);
    b.open(Pane::SiteMap);
    let run = b.scroll("sitemap-tree-scroll", STEP, FRAMES);
    assert_cheap("site map", &run);
}

#[test]
fn a_one_mebibyte_message_scrolls_without_running_the_view() {
    let mut b = bench(200, 1 << 20);
    b.open(Pane::History);
    // The newest exchange is the big one: the grid is newest first, so it is the first row.
    let id = b.rt.state().history.rows[0].data.record.id;
    b.press(&format!("history-grid:r{id}"));
    let run = b.scroll("history-response-view-scroll", STEP, FRAMES);
    assert_cheap("1 MiB message", &run);
}

/// An attack with `n` results on screen: the Results tab of Intruder.
fn seed_intruder(b: &mut Bench, n: usize) {
    b.rt.update(|app, _| {
        app.intruder.tab = crate::panes::intruder::Tab::Results;
        app.intruder
            .rows
            .replace((0..n).map(intruder_row).collect());
    });
}

fn intruder_row(i: usize) -> proxy::IntruderRow {
    proxy::IntruderRow {
        index: i + 1,
        payloads: vec![format!("payload-{i}")],
        url: format!("http://127.0.0.1:3000/api/invoices/{i}"),
        status_code: Some(200 + (i % 3) as u16),
        response_bytes: 400 + i,
        duration_ms: 10 + (i % 90) as u64,
        traffic_id: None,
        anomaly: i.is_multiple_of(40),
        error: None,
        matches: Vec::new(),
        extracts: Vec::new(),
        reflected: false,
        chain_stop: None,
    }
}

#[test]
fn intruder_results_scroll_without_running_the_view() {
    let mut b = bench(10, 0);
    seed_intruder(&mut b, 5000);
    b.open(Pane::Intruder);
    let run = b.scroll("intruder-results-scroll", STEP, FRAMES);
    assert_cheap("intruder results", &run);
}

#[test]
fn a_long_settings_page_scrolls_without_running_the_view() {
    use crate::panes::settings::{Section, open_section};
    let mut b = bench(10, 0);
    b.rt.update(|app, act| open_section(app, act, Section::Agents));
    b.settle();
    let run = b.scroll("settings-scroll", STEP, FRAMES);
    assert_cheap("settings (agents)", &run);
}

// ---- Keys --------------------------------------------------------------------------------

/// Moves the choice with `key` and says where the chosen row (`row_key(id)`) stands in the
/// grid `grid_key`, as (row's top - the grid's top, row's bottom - the grid's top).
fn chosen_row(b: &mut Bench, grid_key: &str, row_key: impl Fn(&Bench) -> String) -> (f32, f32) {
    b.settle();
    let grid = b.rt.rect_of(grid_key).expect("the grid is on screen");
    let name = row_key(b);
    let row =
        b.rt.rect_of(&name)
            .expect("the chosen row is built and on screen");
    (row.y - grid.y, row.y + row.h - grid.y)
}

fn key(b: &mut Bench, name: &str) {
    b.rt.key_down(&weft::KeyEvent::new(name));
    b.settle();
}

#[test]
fn the_keys_of_history_keep_the_chosen_row_in_sight_under_the_header() {
    let mut b = bench(2_000, 0);
    b.open(Pane::History);
    let first = b.rt.state().history.rows[0].data.record.id;
    b.press(&format!("history-grid:r{first}"));
    let grid = b.rt.rect_of("history-grid").unwrap();
    // The header is a row of the table: the page is the rows its view shows under it, less one.
    let row_h = b.rt.rect_of(&format!("history-grid:r{first}")).unwrap().h;
    let head = row_h;
    let chosen = |b: &Bench| {
        format!(
            "history-grid:r{}",
            b.rt.state().history.selected().expect("a row is chosen")
        )
    };
    for name in [
        "PageDown",
        "PageDown",
        "PageDown",
        "ArrowDown",
        "PageUp",
        "ArrowUp",
        "ArrowUp",
    ] {
        key(&mut b, name);
        let (top, bottom) = chosen_row(&mut b, "history-grid", chosen);
        assert!(
            top >= head - 0.5 && bottom <= grid.h + 0.5,
            "{name}: the chosen row is at {top}..{bottom} of a grid {} high with a {head} px header",
            grid.h
        );
    }
    // Page moves by the rows the view shows, not by a fixed few.
    let before = b.rt.state().history.selected().unwrap();
    key(&mut b, "PageDown");
    let after = b.rt.state().history.selected().unwrap();
    let rows = ((grid.h - head) / row_h) as i64 - 1;
    assert!(
        before - after >= rows,
        "a page moved {} rows",
        before - after
    );
    // End goes to the last row read; reading the next page then adds rows after it.
    let last = b.rt.state().history.rows.last().unwrap().data.record.id;
    key(&mut b, "End");
    assert_eq!(b.rt.state().history.selected(), Some(last));
    let (top, bottom) = chosen_row(&mut b, "history-grid", chosen);
    assert!(
        top >= head - 0.5 && bottom <= grid.h + 0.5,
        "End shows the last row"
    );
}

/// The Logger is History's grid under Dashboard: the keys keep its chosen row in sight under
/// the header, a page moves by the rows the view shows, and End reaches the last row.
#[test]
fn the_keys_of_the_logger_keep_the_chosen_row_in_sight_under_the_header() {
    let mut b = bench(2_000, 0);
    b.open_logger();
    // The Logger opens with its first row chosen; a press on the chosen row moves no focus.
    let second = b.rt.state().logger.rows[1].data.record.id;
    b.press(&format!("dashboard-logger-grid:r{second}"));
    let grid = b.rt.rect_of("dashboard-logger-grid").unwrap();
    let row_h =
        b.rt.rect_of(&format!("dashboard-logger-grid:r{second}"))
            .unwrap()
            .h;
    let head = row_h;
    let chosen = |b: &Bench| {
        format!(
            "dashboard-logger-grid:r{}",
            b.rt.state().logger.selected().expect("a row is chosen")
        )
    };
    for name in [
        "PageDown",
        "PageDown",
        "PageDown",
        "ArrowDown",
        "PageUp",
        "ArrowUp",
        "ArrowUp",
    ] {
        key(&mut b, name);
        let (top, bottom) = chosen_row(&mut b, "dashboard-logger-grid", chosen);
        assert!(
            top >= head - 0.5 && bottom <= grid.h + 0.5,
            "{name}: the chosen row is at {top}..{bottom} of a grid {} high with a {head} px header",
            grid.h
        );
    }
    let before = b.rt.state().logger.selected().unwrap();
    key(&mut b, "PageDown");
    let after = b.rt.state().logger.selected().unwrap();
    let rows = ((grid.h - head) / row_h) as i64 - 1;
    assert!(
        before - after >= rows,
        "a page moved {} rows",
        before - after
    );
    let last = b.rt.state().logger.rows.last().unwrap().data.record.id;
    key(&mut b, "End");
    assert_eq!(b.rt.state().logger.selected(), Some(last));
    let (top, bottom) = chosen_row(&mut b, "dashboard-logger-grid", chosen);
    assert!(
        top >= head - 0.5 && bottom <= grid.h + 0.5,
        "End shows the last row"
    );
}

// ---- Everyday interactions, every pane -----------------------------------------------------

/// Settling frames a measured interaction may add after its last input.
const TAIL_FRAMES: usize = 30;

impl Bench {
    /// One frame of a window: `input`, the proxied work, a sixtieth of a second, the frame.
    fn tick(&mut self, input: impl FnOnce(&mut Runtime<App>)) {
        input(&mut self.rt);
        self.rt.run_proxied();
        self.rt.advance(1.0 / 60.0);
        self.rt.frame();
    }

    /// `events` calls of `each`, a frame after each, then the frames the animations they started
    /// still take. What the trace says of all of them.
    fn measure(&mut self, events: usize, mut each: impl FnMut(&mut Bench, usize)) -> Run {
        self.sink.take();
        let start = std::time::Instant::now();
        for i in 0..events {
            each(self, i);
        }
        let wall = start.elapsed().as_secs_f64() * 1000.0 / events.max(1) as f64;
        for _ in 0..TAIL_FRAMES {
            if !self.rt.is_settling() {
                break;
            }
            self.tick(|_| {});
        }
        let frames = self.sink.take();
        if std::env::var_os("PERF_DUMP").is_some() {
            for f in frames.iter().take(8) {
                println!("{f}");
            }
        }
        Run {
            wall_ms: wall,
            ..Run::of(&frames)
        }
    }

    /// The first field a person can type in: the key of the first editable field in the tree.
    fn first_field(&mut self) -> Option<String> {
        fn find(node: &Value) -> Option<String> {
            let key = node["key"].as_str().unwrap_or("");
            let editable = node.get("caret").is_some()
                && node["read_only"] != Value::Bool(true)
                && node["disabled"] != Value::Bool(true)
                && !key.is_empty()
                && !key.starts_with("shell-palette");
            if editable {
                return Some(key.to_string());
            }
            node["children"].as_array()?.iter().find_map(find)
        }
        find(&self.rt.tree())
    }

    fn elements(&self) -> u64 {
        self.rt.stats().elements_alive
    }
}

/// The wheel-free pointer path of a hover run: `n` points over the window, none twice in a row.
fn hover_points(n: usize) -> impl Iterator<Item = (f32, f32)> {
    (0..n).map(|i| {
        (
            40.0 + ((i * 97) % 1200) as f32,
            60.0 + ((i * 131) % 700) as f32,
        )
    })
}

struct Cell {
    pane: &'static str,
    what: &'static str,
    events: usize,
    elements: u64,
    run: Run,
}

impl Cell {
    fn print(&self) {
        let r = &self.run;
        println!(
            "{:<13} {:<9} ev {:>3} frames {:>3}  views {:>3}  layouts {:>3}  shaped {:>5}  \
             rows {:>4}  elements {:>6}  mean {:>7.2} ms (view {:.2} place {:.2} solve {:.2} \
             paint {:.2})  worst {:>7.2} ms  wall/ev {:>7.2} ms",
            self.pane,
            self.what,
            self.events,
            r.frames,
            r.views,
            r.layouts,
            r.shaped,
            r.rows_built,
            self.elements,
            r.mean_ms,
            r.phases_ms[1],
            r.phases_ms[3],
            r.phases_ms[4],
            r.phases_ms[8],
            r.worst_ms,
            r.wall_ms,
        );
    }
}

const HOVERS: usize = 40;
const KEYS: usize = 20;
const RESIZES: usize = 10;

/// Every interaction that needs nothing pane-specific, on `pane`: the pointer crossing the
/// window, typing in the first field, switching to another sub-tab and back, resizing the
/// window, opening the palette and typing in it.
fn interactions(pane: Pane) -> Vec<Cell> {
    let mut b = bench(2_000, 0);
    b.open(pane);
    let id = pane.id();
    let mut cells = Vec::new();
    let mut cell = |b: &mut Bench, what: &'static str, events: usize, run: Run| {
        cells.push(Cell {
            pane: id,
            what,
            events,
            elements: b.elements(),
            run,
        });
    };
    let run = b.measure(HOVERS, |b, i| {
        let (x, y) = hover_points(HOVERS).nth(i).unwrap();
        b.tick(|rt| rt.pointer_move(x, y));
    });
    cell(&mut b, "hover", HOVERS, run);
    if let Some(field) = b.first_field() {
        b.rt.focus(&field);
        b.settle();
        let run = b.measure(KEYS, |b, _| {
            b.tick(|rt| {
                rt.key_down(&weft::KeyEvent::new("a"));
            })
        });
        cell(&mut b, "type", KEYS, run);
        b.rt.blur();
        b.settle();
    }
    let tabs = crate::panes::subtabs(b.rt.state(), pane);
    if let (Some(other), Some(home)) = (
        tabs.iter().find(|t| !t.active).map(|t| t.key.clone()),
        tabs.iter().find(|t| t.active).map(|t| t.key.clone()),
    ) {
        let run = b.measure(2, |b, i| {
            let key = if i == 0 { &other } else { &home };
            b.tick(|rt| {
                rt.press_key(key);
            });
        });
        cell(&mut b, "subtab", 2, run);
    }
    let run = b.measure(RESIZES, |b, i| {
        let size = if i % 2 == 0 { (1200.0, 760.0) } else { WINDOW };
        b.tick(|rt| rt.resize(size, 1.0));
    });
    cell(&mut b, "resize", RESIZES, run);
    let run = b.measure(5, |b, i| match i {
        0 => b.tick(|rt| rt.update(|app, _| app.open_palette())),
        1..=3 => b.tick(|rt| {
            rt.key_down(&weft::KeyEvent::new("s"));
        }),
        _ => b.tick(|rt| {
            rt.key_down(&weft::KeyEvent::new("Escape"));
        }),
    });
    cell(&mut b, "palette", 5, run);
    cells
}

/// Prints the table of every pane's everyday interactions:
/// `cargo test -p penta perf -- --ignored --nocapture every_pane`.
#[test]
#[ignore = "prints a table, asserts nothing"]
fn every_pane_interactions_table() {
    for pane in Pane::ALL {
        for cell in interactions(pane) {
            cell.print();
        }
    }
}

// ---- Interactions that need data -----------------------------------------------------------

fn press(b: &mut Bench, key: &str) {
    b.tick(|rt| {
        assert!(rt.press_key(key), "{key} is not on screen");
    });
}

fn press_named(b: &mut Bench, name: &str) {
    b.tick(|rt| {
        rt.key_down(&weft::KeyEvent::new(name));
    });
}

/// One exchange as the proxy would store and announce it.
fn capture(app: &mut App, act: &mut weft::Act, i: usize) {
    let Some(host) = app.host.clone() else { return };
    let mut response_headers = HeaderList::new();
    response_headers.push("Content-Type", "application/json");
    let record = TrafficRecord {
        timestamp_ms: T0 + 10_000_000 + i as i64,
        method: "GET".to_string(),
        host: format!("live{}.example:443", i % 7),
        path: format!("/live/{}?n={i}", i % 31),
        status_code: 200,
        response_headers_json: response_headers.to_json(),
        scheme: TrafficScheme::Https,
        tool: TrafficTool::Proxy,
        http_version: "HTTP/1.1".to_string(),
        state: TrafficState::Complete,
        ..TrafficRecord::default()
    };
    let id = host
        .store
        .record_traffic_timed(&record, "", "{\"live\":true}", Some(9))
        .unwrap();
    let ev = domain::WorkspaceEvent {
        id: i as u64,
        timestamp_ms: record.timestamp_ms as u64,
        actor: domain::Actor::System,
        kind: domain::EventKind::TrafficExchangeCaptured,
        summary: String::new(),
        payload: serde_json::json!({ "traffic_id": id, "status": 200 }),
    };
    app.on_event(act, ev);
}

/// 60 frames of the proxy recording 200 exchanges a second (3 or 4 a frame), `pane` on screen
/// and `loaded` panes opened before it, as a person leaves them.
/// `logger`: the Logger sub-tab of Dashboard, which `pane` then is.
fn live_traffic(pane: Pane, logger: bool, loaded: &[Pane]) -> Cell {
    let mut b = bench(ROWS, 0);
    for p in loaded {
        b.open(*p);
    }
    if logger {
        b.open_logger();
    } else {
        b.open(pane);
    }
    let mut next = 0;
    let run = b.measure(FRAMES, |b, f| {
        let n = if f % 3 == 2 { 4 } else { 3 };
        b.tick(|rt| {
            for _ in 0..n {
                rt.update(|app, act| capture(app, act, next));
                next += 1;
            }
            // The queries the exchanges asked for answer before the frame, as they do in a
            // window, where the frame runs after everything that is waiting.
            while rt.run_proxied() > 0 {}
        });
    });
    Cell {
        pane: if logger { "logger" } else { pane.id() },
        what: if loaded.is_empty() {
            "live"
        } else {
            "live+open"
        },
        events: FRAMES,
        elements: b.elements(),
        run,
    }
}

fn history_selection() -> Vec<Cell> {
    let mut b = bench(ROWS, 0);
    b.open(Pane::History);
    let ids: Vec<i64> =
        b.rt.state()
            .history
            .rows
            .iter()
            .take(12)
            .map(|r| r.data.record.id)
            .collect();
    let run = b.measure(ids.len(), |b, i| {
        press(b, &format!("history-grid:r{}", ids[i]))
    });
    let mut cells = vec![Cell {
        pane: "history",
        what: "select",
        events: ids.len(),
        elements: b.elements(),
        run,
    }];
    let run = b.measure(KEYS, |b, _| press_named(b, "ArrowDown"));
    cells.push(Cell {
        pane: "history",
        what: "arrows",
        events: KEYS,
        elements: b.elements(),
        run,
    });
    cells
}

fn history_big_message() -> Vec<Cell> {
    let mut b = bench(200, 1 << 20);
    b.open(Pane::History);
    let id = b.rt.state().history.rows[0].data.record.id;
    let mut cells = Vec::new();
    let run = b.measure(1, |b, _| press(b, &format!("history-grid:r{id}")));
    cells.push(Cell {
        pane: "history-1MiB",
        what: "select",
        events: 1,
        elements: b.elements(),
        run,
    });
    let run = b.measure(HOVERS, |b, i| {
        let (x, y) = hover_points(HOVERS).nth(i).unwrap();
        b.tick(|rt| rt.pointer_move(x, y));
    });
    cells.push(Cell {
        pane: "history-1MiB",
        what: "hover",
        events: HOVERS,
        elements: b.elements(),
        run,
    });
    let run = b.measure(4, |b, i| press(b, &format!("history-response-mode:{i}")));
    cells.push(Cell {
        pane: "history-1MiB",
        what: "modes",
        events: 4,
        elements: b.elements(),
        run,
    });
    cells
}

fn intruder_results() -> Vec<Cell> {
    let mut b = bench(10, 0);
    seed_intruder(&mut b, 5000);
    b.open(Pane::Intruder);
    let mut cells = Vec::new();
    let mut cell = |b: &mut Bench, what: &'static str, events: usize, run: Run| {
        cells.push(Cell {
            pane: "intruder-5k",
            what,
            events,
            elements: b.elements(),
            run,
        });
    };
    let run = b.measure(HOVERS, |b, i| {
        let (x, y) = hover_points(HOVERS).nth(i).unwrap();
        b.tick(|rt| rt.pointer_move(x, y));
    });
    cell(&mut b, "hover", HOVERS, run);
    let run = b.measure(6, |b, i| press(b, &format!("intruder-row-{}", i + 1)));
    cell(&mut b, "select", 6, run);
    let field = b.first_field().expect("the filter field is on screen");
    assert!(b.rt.focus(&field));
    let run = b.measure(KEYS, |b, _| {
        b.tick(|rt| {
            rt.key_down(&weft::KeyEvent::new("1"));
        })
    });
    cell(&mut b, "filter", KEYS, run);
    b.rt.update(|app, _| app.intruder.filter_text.clear());
    b.settle();
    // Results arriving: 50 a frame, a second of a fast attack.
    let run = b.measure(FRAMES, |b, _| {
        b.tick(|rt| {
            rt.update(|app, _| {
                let from = app.intruder.rows.len();
                for i in from..from + 50 {
                    app.intruder.rows.push(intruder_row(i));
                }
            })
        });
    });
    cell(&mut b, "stream", FRAMES, run);
    cells
}

/// A request with a `size`-byte JSON body in Repeater, and typing at the end of it.
/// A bench with a Repeater tab holding a JSON request of about `size` bytes.
fn big_repeater(size: usize) -> Bench {
    let mut b = bench(10, 0);
    let mut body = String::from("{\"rows\":[\n");
    while body.len() < size {
        body.push_str("  {\"id\":1,\"name\":\"item\",\"tags\":[\"a\",\"b\"]},\n");
    }
    body.push_str("  {}\n]}\n");
    let msg = crate::panes::message::Message {
        method: "POST".into(),
        url: "https://big.example/api".into(),
        host: "big.example:443".into(),
        request: format!(
            "POST /api HTTP/1.1\r\nHost: big.example\r\nContent-Type: application/json\r\n\r\n{body}"
        ),
        request_body: None,
        response: None,
        record: None,
        source: "Proxy".into(),
    };
    b.rt.update(|app, act| {
        crate::panes::message::send_read(
            app,
            act,
            Pane::Repeater,
            &msg,
            crate::panes::message::Part::Request,
        )
    });
    b.settle();
    b
}

fn repeater_editor(size: usize) -> Vec<Cell> {
    let mut b = big_repeater(size);
    let what = if size >= 1 << 20 {
        "repeater-1MiB"
    } else {
        "repeater-64KiB"
    };
    let mut cells = Vec::new();
    b.open(Pane::Repeater);
    assert!(
        b.rt.focus("repeater-request-edit:area"),
        "the raw request editor is on screen"
    );
    b.settle();
    let run = b.measure(KEYS, |b, _| {
        b.tick(|rt| {
            rt.key_down(&weft::KeyEvent::new("x"));
        })
    });
    cells.push(Cell {
        pane: what,
        what: "type",
        events: KEYS,
        elements: b.elements(),
        run,
    });
    let run = b.measure(HOVERS, |b, i| {
        let (x, y) = hover_points(HOVERS).nth(i).unwrap();
        b.tick(|rt| rt.pointer_move(x, y));
    });
    cells.push(Cell {
        pane: what,
        what: "hover",
        events: HOVERS,
        elements: b.elements(),
        run,
    });
    let run = b.measure(KEYS, |b, _| press_named(b, "ArrowDown"));
    cells.push(Cell {
        pane: what,
        what: "caret",
        events: KEYS,
        elements: b.elements(),
        run,
    });
    cells
}

/// Prints the table of the interactions that need data: 10 000 exchanges, a 1 MiB message, a
/// 5 000-row attack, live traffic. Same command, `interaction_scenarios`.
#[test]
#[ignore = "prints a table, asserts nothing"]
fn interaction_scenarios_table() {
    let mut cells = repeater_editor(64 << 10);
    cells.extend(repeater_editor(1 << 20));
    cells.extend(history_selection());
    cells.extend(history_big_message());
    cells.extend(intruder_results());
    for (pane, logger, loaded) in [
        (Pane::History, false, vec![]),
        (Pane::Dashboard, true, vec![]),
        (
            Pane::History,
            false,
            vec![Pane::SiteMap, Pane::Dashboard, Pane::Findings, Pane::Issues],
        ),
    ] {
        cells.push(live_traffic(pane, logger, &loaded));
    }
    for cell in &cells {
        cell.print();
    }
}

// ---- What the fixes hold ---------------------------------------------------------------------

/// The Intruder results table keeps the order it worked out while nothing that orders it
/// changes: a hover, a chosen row, a key typed in the filter that keeps every row. It works the
/// order out once more for the rows that streamed in, once a frame however many came.
#[test]
fn intruder_results_are_ordered_once_per_change() {
    let mut b = bench(10, 0);
    seed_intruder(&mut b, 3000);
    b.open(Pane::Intruder);
    let order = |b: &Bench| {
        let s = &b.rt.state().intruder;
        std::rc::Rc::as_ptr(
            &s.rows
                .shown(&s.filter_text, s.flagged_only, s.sort_key, s.sort_desc),
        )
    };
    let first = order(&b);
    let run = b.measure(HOVERS, |b, i| {
        let (x, y) = hover_points(HOVERS).nth(i).unwrap();
        b.tick(|rt| rt.pointer_move(x, y));
    });
    assert!(
        run.views <= VIEWS_PER_RUN,
        "hover ran the view {} times",
        run.views
    );
    for i in 1..=4 {
        press(&mut b, &format!("intruder-row-{i}"));
        // The chosen row opens the pair under the table: the list is rebuilt, and its rows
        // are placeholders for a frame.
        b.settle();
    }
    assert_eq!(
        order(&b),
        first,
        "a hover and a chosen row worked the order out again"
    );
    let run = b.measure(FRAMES, |b, _| {
        b.tick(|rt| {
            rt.update(|app, _| {
                let from = app.intruder.rows.len();
                for i in from..from + 50 {
                    app.intruder.rows.push(intruder_row(i));
                }
            })
        });
    });
    assert_eq!(
        run.views, FRAMES as u64,
        "one view run a frame of 50 results, no more"
    );
    // The rows in sight, built once a view run: not the 3 000 the attack holds.
    assert!(
        run.rows_built <= 40 * run.views,
        "{} rows built in {} view runs of results arriving",
        run.rows_built,
        run.views
    );
    assert_ne!(order(&b), first, "the new results are in the order");
}

/// The panes that read the whole store again when an exchange is stored do so only while they
/// are on screen, and read once when they come back.
#[test]
fn events_do_not_make_panes_off_screen_read_the_store() {
    let mut b = bench(200, 0);
    let panes = [Pane::SiteMap, Pane::Dashboard, Pane::Findings, Pane::Issues];
    for p in panes {
        b.open(p);
    }
    b.open(Pane::History);
    let reads = |b: &Bench| {
        let a = b.rt.state();
        [
            a.sitemap.refresh.reads(),
            a.dashboard.refresh.reads(),
            a.findings.refresh.reads(),
            a.issues.refresh.reads(),
        ]
    };
    let mut before = reads(&b);
    assert_eq!(before, [1; 4], "each pane read once, when it was opened");
    for i in 0..30 {
        b.tick(|rt| rt.update(|app, act| capture(app, act, i)));
    }
    assert_eq!(
        reads(&b),
        before,
        "30 exchanges made a pane off screen read the store"
    );
    for (n, p) in panes.into_iter().enumerate() {
        b.open(p);
        before[n] += 1;
        assert_eq!(reads(&b), before, "{} came back and read once", p.id());
        b.open(Pane::History);
    }
}

/// History and Logger keep up with new exchanges only while they are on screen; coming back,
/// they read what arrived in one read.
#[test]
fn history_and_logger_tail_only_while_on_screen() {
    let mut b = bench(200, 0);
    b.open(Pane::History);
    b.open_logger();
    b.open(Pane::Repeater);
    let held = |b: &Bench| {
        let a = b.rt.state();
        (a.history.rows.len(), a.logger.rows.len())
    };
    let before = held(&b);
    for i in 0..20 {
        b.tick(|rt| rt.update(|app, act| capture(app, act, i)));
    }
    b.settle();
    assert_eq!(held(&b), before, "20 exchanges moved a grid nobody sees");
    b.open(Pane::History);
    assert_eq!(held(&b).0, before.0 + 20, "History came back and read them");
    b.open_logger();
    assert_eq!(held(&b).1, before.1 + 20, "Logger came back and read them");
}

/// A request of 1 MiB is edited by its head: the field holds no more than the cap, an edit
/// leaves the rest of the request byte for byte, and the whole request is what is kept.
#[test]
fn a_long_request_is_edited_by_its_head() {
    let mut b = big_repeater(1 << 20);
    b.open(Pane::Repeater);
    assert!(b.rt.focus("repeater-request-edit:area"));
    b.settle();
    let whole = |b: &Bench| {
        b.rt.state()
            .repeater
            .tab()
            .map(|t| t.text.clone())
            .unwrap_or_default()
    };
    let before = whole(&b);
    assert!(before.len() > 1 << 20);
    let tail = before[ui::bounded::CAP + 8192..].to_string();
    for _ in 0..5 {
        b.tick(|rt| {
            rt.key_down(&weft::KeyEvent::new("x"));
        });
    }
    let after = whole(&b);
    // Five bytes typed and a Content-Length line the edit adds, as in a small request.
    assert!(
        (5..=64).contains(&(after.len() - before.len())),
        "{} bytes more",
        after.len() - before.len()
    );
    assert!(
        after.contains("Content-Length: 1048"),
        "the length follows the whole body"
    );
    assert!(after.ends_with(&tail), "the tail is not touched");
    assert!(after.contains("xxxxx"), "the keys went in");
    let tree = b.rt.tree().to_string();
    assert!(
        tree.len() < 2 * ui::bounded::CAP,
        "the field holds {} bytes of the tree",
        tree.len()
    );
    assert!(
        tree.contains("repeater-request-edit:area-capped"),
        "the strip says the body is cut"
    );
}

/// The palette builds the rows in sight, not its whole index, and the arrow keys bring the
/// chosen row into view.
#[test]
fn the_palette_builds_only_the_rows_in_sight() {
    let mut b = bench(10, 0);
    b.open(Pane::History);
    let run = b.measure(1, |b, _| {
        b.tick(|rt| rt.update(|app, _| app.open_palette()));
        b.settle();
    });
    assert!(
        run.rows_built <= 60,
        "{} rows built on open",
        run.rows_built
    );
    assert!(run.shaped <= 220, "{} texts shaped on open", run.shaped);
    for _ in 0..30 {
        press_named(&mut b, "ArrowDown");
    }
    b.settle();
    let at = b.rt.state().palette.active();
    assert_eq!(at, 30);
    let key = format!("shell-palette-row-{}", Pane::ALL[at].id());
    let rect = b.rt.rect_of(&key);
    assert!(
        rect.is_some_and(|r| r.y >= 0.0 && r.y + r.h <= 760.0),
        "{key} is in sight: {rect:?}"
    );
}

/// New exchanges at 200 a second change the grid of History and of the Logger by one view run
/// a frame, and shape the text of the new rows only.
#[test]
fn live_traffic_runs_one_view_a_frame_and_shapes_only_new_rows() {
    for (pane, logger) in [(Pane::History, false), (Pane::Dashboard, true)] {
        let cell = live_traffic(pane, logger, &[]);
        let run = &cell.run;
        assert!(
            run.views <= run.frames as u64 + 2,
            "{}: {} view runs in {} frames",
            cell.pane,
            run.views,
            run.frames
        );
        // 3 or 4 new rows a frame: a row is a dozen texts, and nothing else is shaped again.
        assert!(
            run.shaped <= 60 * 4 * 24,
            "{}: {} texts shaped in 60 frames of new rows",
            cell.pane,
            run.shaped
        );
    }
}

/// A code editor's region scrolls without running the view: it reads its height from what the
/// fades last said, not from the window's scroll state.
#[test]
fn a_code_editor_scrolls_without_running_the_view() {
    let mut b = bench(10, 0);
    b.open(Pane::Privacy);
    b.press("privacy-inv-view:1");
    // The editor starts empty: a long document gives it something to scroll.
    assert!(b.rt.focus("privacy-lineage-editor:input"));
    b.settle();
    let doc = format!(
        "[{}]",
        (0..200)
            .map(|i| format!("{{\"surface\": \"service-{i}\", \"fields\": [\"email\"]}}"))
            .collect::<Vec<_>>()
            .join(",\n")
    );
    b.tick(|rt| {
        assert!(rt.ime_insert(&doc, None));
    });
    b.settle();
    let run = b.scroll("privacy-lineage-input-code-scroll", STEP, FRAMES);
    assert_cheap("a code editor", &run);
}

// ---- A long message is edited by its head, and every byte of it stays --------------------

/// `a` is `b`, said with where they part when not.
fn same_bytes(a: &[u8], b: &[u8], what: &str) {
    let at = a.iter().zip(b).position(|(x, y)| x != y);
    assert!(
        at.is_none() && a.len() == b.len(),
        "{what}: {} and {} bytes, first differ at {at:?}: {:?} vs {:?}",
        a.len(),
        b.len(),
        at.map(|i| &a[i.saturating_sub(4)..(i + 8).min(a.len())]),
        at.map(|i| &b[i.saturating_sub(4)..(i + 8).min(b.len())]),
    );
}

fn repeater_text(b: &Bench) -> String {
    b.rt.state()
        .repeater
        .tab()
        .map(|t| t.text.clone())
        .unwrap_or_default()
}

/// What Send would put on the wire for the active Repeater tab, verbatim and with the length
/// kept: the request as `prepare` makes it.
fn outgoing(b: &Bench, auto_length: bool) -> crate::panes::repeater::wire::Prepared {
    let tab = b.rt.state().repeater.tab().expect("a tab");
    crate::panes::repeater::wire::prepare(
        &tab.text,
        "https://big.example",
        auto_length,
        tab.held.as_ref(),
    )
    .expect("the request is sendable")
}

/// Types `text` into the Repeater editor: where the caret starts (the end of what it shows)
/// or, with `at_start`, at the start of the request.
fn type_in_repeater(b: &mut Bench, at_start: bool, text: &str) {
    assert!(b.rt.focus("repeater-request-edit:area"));
    b.settle();
    if at_start {
        b.tick(|rt| {
            rt.key_down(&weft::KeyEvent::new("ArrowUp").cmd());
        });
        // The request line, then the start of the Host line.
        b.tick(|rt| {
            rt.key_down(&weft::KeyEvent::new("ArrowDown"));
        });
    }
    b.tick(|rt| {
        assert!(rt.ime_insert(text, None));
    });
    b.settle();
}

/// A 1 MiB body edited in the visible head goes out byte for byte: the same body, the same
/// bytes after the edit, with or without the length kept.
#[test]
fn a_long_body_edited_in_its_head_is_sent_exactly() {
    let mut b = big_repeater(1 << 20);
    b.open(Pane::Repeater);
    let before = outgoing(&b, false);
    let before_auto = outgoing(&b, true);
    let raw = before.raw.clone().expect("a verbatim send");
    assert!(raw.len() > 1 << 20);
    type_in_repeater(&mut b, true, "X-Edit: 1\r\n");
    let after = outgoing(&b, false);
    same_bytes(&after.request.body, &before.request.body, "the body bytes");
    assert!(
        after.request.headers.get("x-edit").is_some(),
        "the edit went in"
    );
    let sent = after.raw.expect("a verbatim send");
    let edit = sent.len() - raw.len();
    assert!((11..=40).contains(&edit), "{edit} bytes more on the wire");
    assert_eq!(sent[sent.len() - 900_000..], raw[raw.len() - 900_000..]);
    // The length follows the whole body, not the head.
    let auto = outgoing(&b, true);
    assert_eq!(auto.request.body, before_auto.request.body);
    assert_eq!(
        auto.request.headers.get("content-length"),
        before_auto.request.headers.get("content-length")
    );
}

/// A request that is not text goes out as it was held while its body is not edited, whatever
/// is typed in the head; the editor shows it as text, as it does a short one.
#[test]
fn a_long_binary_body_is_held_exactly_while_the_head_is_edited() {
    let mut b = bench(10, 0);
    let mut body = Vec::new();
    while body.len() < 1 << 20 {
        body.extend_from_slice(b"\xff\x00\x80row\r\n\xc3\r\n\xe2\x82");
    }
    let text = format!(
        "POST /api HTTP/1.1\r\nHost: big.example\r\n\r\n{}",
        String::from_utf8_lossy(&body)
    );
    let sent_body = body.clone();
    b.rt.update(|app, act| {
        crate::panes::repeater::load_request(app, act, "https://big.example/api", text, body)
    });
    b.open(Pane::Repeater);
    let (before, _) = (outgoing(&b, false), ());
    assert_eq!(before.request.body, sent_body, "held bytes, untouched");
    type_in_repeater(&mut b, true, "X-Edit: 1\r\n");
    let after = outgoing(&b, false);
    same_bytes(&after.request.body, &sent_body, "held bytes after an edit");
    assert!(after.request.headers.get("x-edit").is_some());
    let wire = after.raw.expect("a verbatim send");
    assert!(wire.ends_with(&sent_body), "on the wire as held");
}

/// Two Repeater tabs with long messages, one edited after the other: each keeps its own text,
/// and what is typed into one does not reach the other.
#[test]
fn a_tail_stays_with_its_own_tab() {
    let mut b = bench(10, 0);
    let long = |mark: &str| {
        let body = format!("{}{mark}\n", format!("{mark}-row\n").repeat(40_000));
        (
            format!("POST /api HTTP/1.1\r\nHost: big.example\r\n\r\n{body}"),
            body.into_bytes(),
        )
    };
    for mark in ["AAA", "BBB"] {
        let (text, body) = long(mark);
        b.rt.update(|app, act| {
            crate::panes::repeater::load_request(app, act, "https://big.example/api", text, body)
        });
    }
    b.open(Pane::Repeater);
    let texts = |b: &Bench| {
        b.rt.state()
            .repeater
            .tabs
            .iter()
            .map(|t| t.text.clone())
            .collect::<Vec<_>>()
    };
    let before = texts(&b);
    assert_eq!(before.len(), 2);
    for (tab, put) in [
        (1, "X-One: 1\r\n"),
        (0, "X-Two: 2\r\n"),
        (1, "X-Three: 3\r\n"),
    ] {
        b.rt.update(|app, _| app.repeater.active = tab);
        b.settle();
        type_in_repeater(&mut b, true, put);
    }
    let after = texts(&b);
    for (i, mark) in ["AAA", "BBB"].into_iter().enumerate() {
        let other = if mark == "AAA" { "BBB" } else { "AAA" };
        assert!(!after[i].contains(other), "tab {i} holds the other message");
        let at = before[i].len() - 200_000;
        assert!(after[i].ends_with(&before[i][at..]), "tab {i}: the tail");
        assert!(after[i].ends_with(&format!("{mark}\n")));
    }
    assert!(after[1].contains("X-One") && after[1].contains("X-Three"));
    assert!(after[0].contains("X-Two") && !after[0].contains("X-One"));
}

/// Lines selected back from the end of what the field shows and deleted: the rest of the
/// message is the one that was there, and the text typed next joins it where the head ended.
#[test]
fn deleting_the_end_of_the_head_joins_the_head_to_the_tail() {
    let mut b = big_repeater(1 << 20);
    b.open(Pane::Repeater);
    let before = repeater_text(&b);
    assert!(b.rt.focus("repeater-request-edit:area"));
    b.settle();
    for _ in 0..3 {
        b.tick(|rt| {
            rt.key_down(&weft::KeyEvent::new("ArrowUp").shift());
        });
    }
    b.tick(|rt| {
        rt.key_down(&weft::KeyEvent::new("Backspace"));
    });
    b.settle();
    let cut = repeater_text(&b);
    assert!(cut.len() < before.len(), "something was deleted");
    assert!(cut.len() + 200 > before.len(), "no more than three lines");
    let tail = &before[before.len() - 900_000..];
    assert!(cut.ends_with(tail), "the tail is as it was");
    b.tick(|rt| {
        assert!(rt.ime_insert("JOIN", None));
    });
    b.settle();
    let joined = repeater_text(&b);
    assert_eq!(joined.len(), cut.len() + 4);
    assert!(joined.ends_with(tail));
    let at = joined.find("JOIN").expect("typed");
    assert!(
        at > 60_000 && at < 70_000,
        "typed at the end of the head, at {at}"
    );
}
