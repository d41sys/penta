//! What a frame of scrolling costs, per surface, measured in the headless window with Weft's
//! own frame trace (`Runtime::trace_frames`): for every frame the time of each phase and how
//! many views ran, layouts were made, texts shaped and list rows built.
//!
//! `cargo test --bin penta-weft ui::perf -- --nocapture` prints the table. The tests assert
//! counts, never time: scrolling must not run the app's view (the offset is not state), must
//! not read the store again, and must build no more rows than come into sight.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::RefCell;
use std::io::Write;
use std::path::Path;
use std::rc::Rc;

use penta_core::{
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
/// The window the surfaces are measured in.
const WINDOW: (f32, f32) = (1280.0, 800.0);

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
fn seed_store(dir: &Path, n: usize, big: usize) {
    let layout = WorkspaceLayout::from_root(dir);
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
    let blobs = BlobStore::open(&layout.blobs_dir).unwrap();
    let pin = penta_core::blobs::pin();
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
    let mut b = bench(10_000, 0);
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
    let mut b = bench(10_000, 0);
    b.open(Pane::Logger);
    let run = b.scroll("logger-grid-scroll", STEP, FRAMES);
    assert_cheap("logger", &run);
}

#[test]
fn the_site_map_tree_scrolls_without_running_the_view() {
    let mut b = bench(10_000, 0);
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

#[test]
fn intruder_results_scroll_without_running_the_view() {
    let mut b = bench(10, 0);
    b.rt.update(|app, _| {
        app.intruder.tab = crate::panes::intruder::Tab::Results;
        app.intruder.rows = (0..5000)
            .map(|i| penta_proxy::IntruderRow {
                index: i + 1,
                payloads: vec![format!("payload-{i}")],
                url: format!("http://127.0.0.1:3000/api/invoices/{i}"),
                status_code: Some(200 + (i % 3) as u16),
                response_bytes: 400 + i,
                duration_ms: 10 + (i % 90) as u64,
                traffic_id: None,
                anomaly: i % 40 == 0,
                error: None,
                matches: Vec::new(),
                extracts: Vec::new(),
                reflected: false,
                chain_stop: None,
            })
            .collect();
    });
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
    let head = 32.0;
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
    let rows = (grid.h / 28.0) as i64 - 3;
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

#[test]
fn the_keys_of_the_logger_page_and_reach_the_ends() {
    let mut b = bench(2_000, 0);
    b.open(Pane::Logger);
    assert!(b.rt.press_key("logger-r-0"), "the first row is on screen");
    b.settle();
    let offset = |b: &mut Bench| b.rt.scroll_state("logger-grid-scroll").unwrap().offset.y;
    assert_eq!(offset(&mut b), 0.0);
    key(&mut b, "PageDown");
    key(&mut b, "PageDown");
    let paged = offset(&mut b);
    assert!(paged > 0.0, "two pages down moved the view");
    key(&mut b, "PageUp");
    key(&mut b, "PageUp");
    assert_eq!(offset(&mut b), 0.0, "two pages up are back at the top");
    key(&mut b, "End");
    let state = b.rt.scroll_state("logger-grid-scroll").unwrap();
    assert!(state.offset.y > paged, "End goes past the pages");
    key(&mut b, "Home");
    assert_eq!(offset(&mut b), 0.0, "Home shows the first row");
}
