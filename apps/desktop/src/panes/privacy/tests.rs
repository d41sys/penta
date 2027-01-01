//! The Privacy & DSAR pane: the scan over stored traffic, driven as a person drives it in the
//! headless window over a real workspace, and the dates and persistence it keeps.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::RefCell;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use domain::{
    BlobStore, HeaderList, TrafficRecord, TrafficScheme, TrafficState, TrafficTool,
    WorkspaceLayout, WorkspaceStore,
};
use protect::PiiCategory;
use weft::Runtime;

use super::model::{Date, Dir, Group, Kind, Part, Regime, Request, Saved, SavedScan, Step};
use super::scan::{End, Event, Job, Source, locate, run};
use super::traffic::{Phase, Results};
use super::*;
use crate::backend::workspace_catalog::create_workspace_dir;
use crate::panes::Pane;
use crate::panes::editor::pair::Which;

// ---- Values built at test time (no card or account number is written in the source) --------

/// `prefix` plus the digit that makes it pass the Luhn check.
fn luhn(prefix: &str) -> String {
    let sum = |s: &str| -> u32 {
        s.chars()
            .rev()
            .enumerate()
            .map(|(i, c)| {
                let d = c.to_digit(10).unwrap();
                if i % 2 == 1 {
                    let d = d * 2;
                    if d > 9 { d - 9 } else { d }
                } else {
                    d
                }
            })
            .sum()
    };
    (0..10)
        .map(|d| format!("{prefix}{d}"))
        .find(|c| sum(c) % 10 == 0)
        .unwrap()
}

/// `country` + check digits + `bban`, the check digits chosen so the number is valid.
fn iban(country: &str, bban: &str) -> String {
    let rem = |s: &str| -> u32 {
        s.chars().fold(0, |r, c| match c.to_digit(36) {
            Some(d) if d < 10 => (r * 10 + d) % 97,
            Some(d) => (r * 100 + d) % 97,
            None => r,
        })
    };
    let check = 98 - rem(&format!("{bban}{country}00"));
    format!("{country}{check:02}{bban}")
}

struct Values {
    card: String,
    /// Sixteen digits that fail the checksum.
    near_card: String,
    iban: String,
    /// The same number with a wrong check pair.
    near_iban: String,
    email: String,
}

fn values() -> Values {
    let card = luhn(&format!("4{}", "1".repeat(14)));
    let mut near = card.clone();
    let last = near.pop().unwrap().to_digit(10).unwrap();
    near.push(char::from_digit((last + 1) % 10, 10).unwrap());
    let good = iban("GB", "NWBK60161331926819");
    let bad = format!(
        "{}{:02}{}",
        "GB",
        99 - good[2..4].parse::<u32>().unwrap() % 90,
        &good[4..]
    );
    Values {
        card,
        near_card: near,
        iban: good,
        near_iban: bad,
        email: "ada.lovelace@corp.test".to_string(),
    }
}

// ---- A workspace ---------------------------------------------------------------------------

fn put(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    host: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    ts: i64,
) -> i64 {
    let mut headers = HeaderList::new();
    headers.push("Host", host);
    if body.is_some() {
        headers.push("Content-Type", "application/json");
    }
    let hash = body.map(|b| blobs.put(b.as_bytes(), &domain::blobs::pin()).unwrap());
    let record = TrafficRecord {
        timestamp_ms: ts,
        method: method.into(),
        host: host.into(),
        path: path.into(),
        status_code: 200,
        request_blob_hash: hash,
        request_headers_json: headers.to_json(),
        scheme: TrafficScheme::Https,
        tool: TrafficTool::Proxy,
        http_version: "HTTP/1.1".into(),
        state: TrafficState::Complete,
        ..TrafficRecord::default()
    };
    store
        .record_traffic_timed(&record, "", "", Some(5))
        .unwrap()
}

/// Four exchanges: values that must be found and look-alikes that must not.
fn seed_values(store: &WorkspaceStore, blobs: &BlobStore, v: &Values) {
    let t = crate::host::now_ms() - 3_600_000;
    let checkout = format!(
        r#"{{"card":"{}","order":"{}","contact":"{}"}}"#,
        v.card, v.near_card, v.email
    );
    put(
        store,
        blobs,
        "shop.example:443",
        "POST",
        "/api/checkout",
        Some(&checkout),
        t,
    );
    let payout = format!(r#"{{"iban":"{}","ref":"{}"}}"#, v.iban, v.near_iban);
    put(
        store,
        blobs,
        "bank.example:443",
        "POST",
        "/api/payout",
        Some(&payout),
        t + 1_000,
    );
    put(
        store,
        blobs,
        "shop.example:443",
        "GET",
        "/newsletter?mail=a%40example.com",
        None,
        t + 2_000,
    );
    put(
        store,
        blobs,
        "shop.example:443",
        "GET",
        &format!("/search?q={}", v.email.replace('@', "%40")),
        None,
        t + 3_000,
    );
}

struct Window {
    _temp: tempfile::TempDir,
    dir: PathBuf,
    rt: Runtime<App>,
}

fn layout_of(dir: &std::path::Path) -> WorkspaceLayout {
    WorkspaceLayout::from_root(dir)
}

fn open(dir: PathBuf, temp: tempfile::TempDir) -> Window {
    let mut rt = Runtime::new(
        App::new(&dir, true),
        crate::view,
        (1280.0, 800.0),
        1.0,
        false,
    );
    crate::setup(&mut rt, true);
    let mut w = Window {
        _temp: temp,
        dir,
        rt,
    };
    w.settle();
    w.rt.update(|app, act| app.open_pane(act, Pane::Privacy));
    w.settle();
    w
}

fn window(seed: impl FnOnce(&WorkspaceStore, &BlobStore)) -> Window {
    let temp = tempfile::tempdir().unwrap();
    let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
    let layout = layout_of(&dir);
    {
        let store = WorkspaceStore::open(&layout.db_file).unwrap();
        let blobs = BlobStore::open(&layout.blobs_dir).unwrap();
        seed(&store, &blobs);
    }
    open(dir, temp)
}

impl Window {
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

    fn press(&mut self, key: &str) {
        assert!(self.rt.press_key(key), "{key} is not on screen");
        self.rt.frame();
        self.settle();
    }

    fn on_screen(&mut self, key: &str) -> bool {
        self.rt.rect_of(key).is_some()
    }

    /// Replaces what the field `key` holds.
    fn fill(&mut self, key: &str, text: &str) {
        assert!(
            self.rt.focus(&format!("{key}:input")),
            "{key} is not on screen"
        );
        self.rt.select_all();
        assert!(self.rt.type_text(text));
        self.settle();
    }

    fn p(&self) -> &State {
        &self.rt.state().privacy
    }

    /// Waits for a scan the way a person does: frames until it is over.
    fn scanned(&mut self) {
        let end = Instant::now() + Duration::from_secs(120);
        loop {
            self.settle();
            if self.p().traffic.phase() == Phase::Idle {
                return;
            }
            assert!(Instant::now() < end, "the scan did not end");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn kv(&self, key: &str) -> Option<String> {
        WorkspaceStore::open(&layout_of(&self.dir).db_file)
            .unwrap()
            .get_kv(key)
            .unwrap()
    }
}

fn group_of(w: &Window, c: PiiCategory) -> Vec<(usize, &Group)> {
    w.p()
        .traffic
        .results
        .groups
        .iter()
        .enumerate()
        .filter(|(_, g)| g.category == c)
        .collect()
}

#[test]
fn an_extra_view_is_not_marked_where_the_message_was() {
    let v = values();
    let mut w = window(|s, b| seed_values(s, b, &v));
    w.press("privacy-tabs:1");
    w.press("privacy-scan-empty");
    w.scanned();
    let cards = group_of(&w, PiiCategory::CreditCard);
    let (at, card) = (cards[0].0, cards[0].1.clone());
    w.rt.update(|app, _| {
        let store = &app.host.as_ref().unwrap().store;
        let hook = domain::LuauHookRecord {
            id: "v".into(),
            name: "Mine".into(),
            phase: "view".into(),
            enabled: false,
            version: 1,
            script: "function on_view() return 'seen' end".into(),
            updated_at_ms: 1,
        };
        plugins::save_hook(store, &hook).unwrap();
        plugins::switch_hook(store, "v", true).unwrap();
        crate::panes::editor::extra::hooks_changed(app);
    });
    w.press(&format!("privacy-pii-row-{at}"));
    let marks = |w: &Window| super::traffic::marks_for(w.rt.state(), Which::Request, &card, at);
    assert!(marks(&w).is_some());
    if w.on_screen("privacy-request-mode:4") {
        w.press("privacy-request-mode:4");
    } else {
        w.press("privacy-request-mode");
        w.press("privacy-request-mode:menu:4");
    }
    assert!(w.p().traffic.pair.extra_view(Which::Request).is_some());
    assert!(marks(&w).is_none());
}

// ---- The scan, as a person runs it ---------------------------------------------------------

#[test]
fn a_scan_lists_checked_values_masked_and_leaves_the_look_alikes_out() {
    let v = values();
    let mut w = window(|s, b| seed_values(s, b, &v));
    // Inventory is where the pane opens: nothing is seeded, so it says so.
    assert!(w.p().saved.requests.is_empty());
    assert!(w.p().traffic.results.groups.is_empty());
    w.press("privacy-tabs:1");
    w.press("privacy-scan-empty");
    w.scanned();

    let cards = group_of(&w, PiiCategory::CreditCard);
    assert_eq!(cards.len(), 1, "{:?}", w.p().traffic.results.groups);
    assert_eq!(
        cards[0].1.count, 1,
        "the card that fails its checksum is not counted"
    );
    assert!(cards[0].1.validated);
    let ibans = group_of(&w, PiiCategory::Iban);
    assert_eq!(
        (ibans.len(), ibans[0].1.count),
        (1, 1),
        "the wrong check pair is not counted"
    );
    let emails = group_of(&w, PiiCategory::Email);
    assert_eq!(emails.len(), 2, "one in a body, one in a query: {emails:?}");
    assert!(emails.iter().any(|(_, g)| g.part == Part::Query));
    assert!(
        emails.iter().all(|(_, g)| g.count == 1 && !g.validated),
        "a.example.com is a placeholder"
    );
    // No value is held whole: only the end of it.
    for g in &w.p().traffic.results.groups {
        for raw in [&v.card, &v.iban, &v.email] {
            assert!(
                !g.sample.contains(raw.as_str()),
                "{} holds a value whole",
                g.sample
            );
        }
        assert!(g.sample.contains('*'));
    }
    assert!(w.p().traffic.results.finished);

    // A row opens the exchange with the value marked, and Reveal computes the value on demand.
    let (at, card) = (cards[0].0, cards[0].1.clone());
    assert!(w.on_screen(&format!("privacy-pii-row-{at}")));
    w.press(&format!("privacy-pii-row-{at}"));
    let marks = super::traffic::marks_for(w.rt.state(), Which::Request, &card, at).expect("marks");
    let text = {
        let d = w.p().traffic.detail.as_ref().expect("the exchange is open");
        d.view
            .request
            .find_text(w.p().traffic.pair.mode(Which::Request))
    };
    let marked: Vec<&str> = marks.ranges.iter().map(|r| &text[r.clone()]).collect();
    assert_eq!(marked, [v.card.as_str()], "the highlight sits on the value");
    assert!(w.p().traffic.revealed.is_none());
    w.press("privacy-reveal");
    assert_eq!(w.p().traffic.revealed.as_deref(), Some(v.card.as_str()));
    w.press("privacy-hide");
    assert!(w.p().traffic.revealed.is_none());

    // An ignore rule for the path takes the row away.
    let before = w.p().traffic.results.groups.len();
    w.press("privacy-ignore-path");
    assert_eq!(w.p().saved.ignores.len(), 1);
    assert!(
        w.kv(super::store::SAVED_KEY)
            .unwrap()
            .contains("/api/checkout")
    );
    let listed = |w: &Window| {
        let app = w.rt.state();
        let rows = super::inventory::rows(app);
        rows.iter()
            .map(|r| (r.host.clone(), r.category))
            .collect::<Vec<_>>()
    };
    assert!(
        !listed(&w).contains(&("shop.example:443".to_string(), PiiCategory::CreditCard)),
        "the ignored place is out of the inventory"
    );
    assert_eq!(
        w.p().traffic.results.groups.len(),
        before,
        "ignoring hides, it does not erase the scan"
    );
    w.press("privacy-tabs:0");
    assert!(listed(&w).contains(&("bank.example:443".to_string(), PiiCategory::Iban)));
    assert!(w.on_screen("privacy-inv-row-0"));

    // Nothing that is exported or stored holds a value whole.
    let mut haystack = vec![
        w.kv(super::store::SAVED_KEY).unwrap(),
        w.kv(super::store::SCAN_KEY).unwrap(),
    ];
    let mut request = dsar(Regime::Gdpr, "2026-01-31");
    request.notes = format!("Asked by {} about {}", v.email, v.card);
    w.rt.update(|app, _| {
        app.privacy.saved.requests.push(request);
        super::saved_changed(app);
    });
    w.settle();
    w.press("privacy-tabs:3");
    for which in [0usize, 1, 2, 3] {
        w.press("privacy-export-format");
        w.press(&format!("privacy-export-format:list:{which}"));
        let built = super::exports::built(w.rt.state());
        assert!(
            built.error.is_none() && !built.empty,
            "export {which} has a file"
        );
        haystack.push(built.content.clone());
    }
    for text in &haystack {
        for raw in [&v.card, &v.iban, &v.email, &v.near_card] {
            assert!(
                !text.contains(raw.as_str()),
                "a value is in the bytes: {}",
                &text[..text.len().min(80)]
            );
        }
    }
    assert!(
        haystack[2].starts_with("host,data_category"),
        "the records file has its header row"
    );
    assert!(haystack[2].contains("bank.example:443"));
}

#[test]
fn a_percent_encoded_value_is_marked_as_written() {
    let v = values();
    let encoded = v.email.replace('@', "%40");
    let text = format!("GET /search?q={encoded}&x=1 HTTP/1.1\r\n\r\n");
    let g = Group {
        category: PiiCategory::Email,
        host: "h".into(),
        path: "/search".into(),
        dir: Dir::Request,
        part: Part::Query,
        count: 1,
        validated: false,
        first_ms: 0,
        last_ms: 0,
        sample: model::mask(&v.email),
        exchange: Some(1),
    };
    let found = locate(&text, &g);
    assert_eq!(found.len(), 1);
    assert_eq!(&text[found[0].clone()], encoded);
}

// ---- Off the UI thread, bounded, resumable -------------------------------------------------

#[test]
fn a_large_store_scans_off_the_ui_thread_stops_on_cancel_and_resumes_without_a_gap() {
    // Several pages of the scan, so progress, a cancel partway and a resume are all seen.
    const N: usize = 15_000;
    let v = values();
    let seeded = Instant::now();
    let w = window(|store, blobs| {
        let t = 1_700_000_000_000;
        let body = format!(r#"{{"contact":"{}"}}"#, v.email);
        let hash = blobs.put(body.as_bytes(), &domain::blobs::pin()).unwrap();
        let mut headers = HeaderList::new();
        headers.push("Cookie", "theme=dark");
        for i in 0..N {
            let carrying = i % 100 == 0;
            let record = TrafficRecord {
                timestamp_ms: t + i as i64,
                method: "POST".into(),
                host: format!("h{}.example:443", i % 20),
                path: format!("/api/{}", i % 7),
                status_code: 200,
                request_blob_hash: carrying.then(|| hash.clone()),
                request_headers_json: headers.to_json(),
                scheme: TrafficScheme::Https,
                tool: TrafficTool::Proxy,
                http_version: "HTTP/1.1".into(),
                state: TrafficState::Complete,
                ..TrafficRecord::default()
            };
            store
                .record_traffic_timed(&record, "", "", Some(1))
                .unwrap();
        }
    });
    eprintln!("seeded {N} exchanges in {:?}", seeded.elapsed());
    let host = w.rt.state().host.clone().expect("a host");
    let job = |after| Job {
        filter: Default::default(),
        off: Default::default(),
        since: None,
        after,
    };
    let ui_thread = std::thread::current().id();

    // A whole run: how many it finds, and where it ran.
    let started = Instant::now();
    let (whole, pages) = {
        let sink = Arc::new(std::sync::Mutex::new((Vec::<Group>::new(), 0u32, false)));
        let inner = Arc::clone(&sink);
        let end = host.runtime().block_on(host.privacy_scan(
            job(0),
            Arc::new(AtomicBool::new(false)),
            move |event| {
                let mut s = inner.lock().unwrap();
                if let Event::Page(p) = event {
                    s.0.extend(p.groups);
                    s.1 += 1;
                }
                s.2 |= std::thread::current().id() != ui_thread;
            },
        ));
        assert_eq!(end, End::Finished);
        let s = sink.lock().unwrap();
        assert!(s.2, "the scan ran on a thread of its own");
        let n: u32 = s.0.iter().map(|g| g.count).sum();
        (n, s.1)
    };
    eprintln!("scanned {N} in {:?}, {pages} pages", started.elapsed());
    assert_eq!(
        whole,
        (N / 100) as u32,
        "every carrying exchange is counted once"
    );
    assert!(pages > 1, "progress came in pages, not at the end");

    // A run stopped partway, then resumed from its cursor: the same total.
    let cancel = Arc::new(AtomicBool::new(false));
    let first = Arc::new(std::sync::Mutex::new((0u32, 0i64, 0u64)));
    let (c, f) = (Arc::clone(&cancel), Arc::clone(&first));
    let end =
        host.runtime().block_on(
            host.privacy_scan(job(0), Arc::clone(&cancel), move |event| {
                if let Event::Page(p) = event {
                    let mut s = f.lock().unwrap();
                    s.0 += p.groups.iter().map(|g| g.count).sum::<u32>();
                    s.1 = p.last_id;
                    s.2 = p.scanned;
                    if s.2 >= (N / 5) as u64 {
                        c.store(true, Ordering::Relaxed);
                    }
                }
            }),
        );
    assert_eq!(end, End::Cancelled);
    let (found, cursor, read) = *first.lock().unwrap();
    assert!(
        ((N / 5) as u64..N as u64).contains(&read),
        "stopped partway: {read}"
    );
    let rest = Arc::new(std::sync::Mutex::new(0u32));
    let r = Arc::clone(&rest);
    let end = host.runtime().block_on(host.privacy_scan(
        job(cursor),
        Arc::new(AtomicBool::new(false)),
        move |event| {
            if let Event::Page(p) = event {
                *r.lock().unwrap() += p.groups.iter().map(|g| g.count).sum::<u32>();
            }
        },
    ));
    assert_eq!(end, End::Finished);
    assert_eq!(
        found + *rest.lock().unwrap(),
        whole,
        "no exchange is missed or counted twice"
    );
}

#[test]
fn the_pane_scans_a_large_store_with_progress_and_stops_on_cancel() {
    let v = values();
    let mut w = window(|store, blobs| {
        seed_values(store, blobs, &v);
        for i in 0..6_000 {
            put(
                store,
                blobs,
                "bulk.example:443",
                "GET",
                &format!("/p/{i}"),
                None,
                1_000 + i,
            );
        }
    });
    w.press("privacy-tabs:1");
    w.press("privacy-scan-empty");
    // While it runs the pane shows progress and can be stopped.
    let mut stopped = false;
    for _ in 0..200 {
        w.settle();
        if w.p().traffic.phase() == Phase::Running && w.on_screen("privacy-scan") {
            w.press("privacy-scan");
            stopped = true;
            break;
        }
        if w.p().traffic.phase() == Phase::Idle {
            break;
        }
    }
    w.scanned();
    let r = &w.p().traffic.results;
    if stopped {
        assert!(
            r.scanned > 0 && !r.finished,
            "a stopped scan keeps what it read and says it is not done"
        );
        assert!(r.cursor > 0);
        w.press("privacy-scan");
        w.scanned();
    }
    assert!(w.p().traffic.results.finished);
    assert_eq!(group_of(&w, PiiCategory::CreditCard).len(), 1);
}

// ---- Requests: deadlines and what is kept --------------------------------------------------

fn dsar(regime: Regime, received: &str) -> Request {
    Request {
        id: 1,
        kind: Kind::Access,
        regime,
        subject_ref: "CASE-1".into(),
        received: Date::parse(received).unwrap(),
        step: Step::Received,
        identity_verified: false,
        extension: None,
        closed_on: None,
        notes: String::new(),
        erasure: None,
    }
}

#[test]
fn a_request_received_on_the_31st_is_due_by_each_regimes_calendar() {
    let day = |s: &str| Date::parse(s).unwrap();
    let gdpr = dsar(Regime::Gdpr, "2026-01-31");
    assert_eq!(
        gdpr.due(),
        day("2026-02-28"),
        "one month from 31 January ends on the last day of February"
    );
    let mut extended = gdpr.clone();
    extended
        .record_extension(day("2026-02-10"), "Complex request")
        .unwrap();
    assert_eq!(
        extended.due(),
        day("2026-04-30"),
        "three months from 31 January"
    );
    let ccpa = dsar(Regime::Ccpa, "2026-01-31");
    assert_eq!(ccpa.due(), day("2026-03-17"));
    let mut more = ccpa.clone();
    more.record_extension(day("2026-02-10"), "Many systems")
        .unwrap();
    assert_eq!(more.due(), day("2026-05-01"));
    // A leap year ends February a day later.
    assert_eq!(dsar(Regime::Gdpr, "2028-01-31").due(), day("2028-02-29"));
    // An extension with no reason does not count.
    let mut bare = gdpr.clone();
    assert!(bare.record_extension(day("2026-02-10"), "  ").is_err());
    assert_eq!(bare.due(), day("2026-02-28"));
    assert_eq!(gdpr.days_left(day("2026-02-20")), 8);
    assert_eq!(gdpr.days_left(day("2026-03-02")), -2);
}

#[test]
fn rules_and_deadlines_persist_across_a_reload() {
    let mut w = window(|_, _| {});
    w.press("privacy-tabs:2");
    w.press("privacy-req-new-empty");
    assert_eq!(w.rt.focused(), Some("privacy-new-subject:input".into()));
    w.fill("privacy-new-subject", "CASE-1042");
    w.fill("privacy-new-received", "2026-01-31");
    w.press("privacy-new-primary");
    assert_eq!(w.p().saved.requests.len(), 1);
    let id = w.p().saved.requests[0].id;
    w.fill("privacy-req-reason", "Complex request, many systems");
    // The extension must fall inside the first period, which that date's is long past.
    w.press("privacy-req-extend");
    let due_before = w.p().saved.requests[0].due();
    assert_eq!(
        due_before,
        Date::parse("2026-02-28").unwrap(),
        "late: it does not extend"
    );
    w.rt.update(|app, _| {
        app.privacy.saved.ignores.push(model::IgnoreRule {
            host: "shop.example:443".into(),
            path: String::new(),
            category: Some(PiiCategory::Email),
        });
        super::saved_changed(app);
    });
    w.settle();
    let kept = w.kv(super::store::SAVED_KEY).unwrap();
    // Reopen the workspace in a new window.
    let Window { _temp, dir, rt } = w;
    drop(rt);
    let mut again = open(dir, _temp);
    assert_eq!(again.p().saved.requests.len(), 1);
    assert_eq!(again.p().saved.requests[0].id, id);
    assert_eq!(again.p().saved.requests[0].due(), due_before);
    assert_eq!(again.p().saved.ignores.len(), 1);
    assert_eq!(again.kv(super::store::SAVED_KEY).unwrap(), kept);
    assert_eq!(again.p().saved.requests[0].subject_ref, "CASE-1042");
    assert!(!again.p().demo);
    again.settle();
}

#[test]
fn a_reference_that_looks_like_personal_data_is_refused() {
    let mut w = window(|_, _| {});
    w.press("privacy-tabs:2");
    w.press("privacy-req-new-empty");
    w.fill("privacy-new-subject", "jane.doe@mail.test");
    w.press("privacy-new-primary");
    assert!(w.p().saved.requests.is_empty());
    assert!(w.on_screen("privacy-new-error"));
}

#[test]
fn demo_data_is_in_memory_and_leaves_the_real_state_as_it_was() {
    let mut w = window(|_, _| {});
    w.press("privacy-tabs:1");
    w.press("privacy-demo-load");
    assert!(w.p().demo);
    assert!(w.on_screen("privacy-demo"));
    assert!(!w.p().traffic.results.groups.is_empty());
    assert!(!w.p().saved.requests.is_empty());
    assert!(
        w.kv(super::store::SAVED_KEY).is_none(),
        "demo data is never written"
    );
    assert!(w.kv(super::store::SCAN_KEY).is_none());
    w.press("privacy-toolbar-more");
    w.press("privacy-toolbar-more:menu:2");
    assert!(!w.p().demo);
    assert!(w.p().traffic.results.groups.is_empty());
    assert!(w.p().saved.requests.is_empty());
}

#[test]
fn stored_state_that_cannot_be_read_is_an_error_and_is_not_replaced() {
    let temp = tempfile::tempdir().unwrap();
    let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
    WorkspaceStore::open(&layout_of(&dir).db_file)
        .unwrap()
        .set_kv(super::store::SAVED_KEY, "{ not json", 1)
        .unwrap();
    let mut w = open(dir, temp);
    assert!(matches!(w.p().ready, Ready::Failed(_)));
    assert_eq!(w.kv(super::store::SAVED_KEY).as_deref(), Some("{ not json"));
    w.settle();
}

#[test]
fn saved_state_round_trips_through_json() {
    let mut saved = Saved::default();
    saved.requests.push(dsar(Regime::Ccpa, "2026-01-31"));
    saved.next_id = 2;
    let back: Saved = serde_json::from_str(&serde_json::to_string(&saved).unwrap()).unwrap();
    assert_eq!(back, saved);
    let scan = SavedScan::default();
    let back: SavedScan = serde_json::from_str(&serde_json::to_string(&scan).unwrap()).unwrap();
    assert_eq!(Results::from_saved(back).groups.len(), 0);
}

// ---- What a frame costs --------------------------------------------------------------------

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
    /// (frames, views run, list rows built) since the last call.
    fn take(&self) -> (u64, u64, u64) {
        let bytes = std::mem::take(&mut *self.0.borrow_mut());
        let mut cost = (0, 0, 0);
        for line in String::from_utf8(bytes).unwrap().lines() {
            let frame: serde_json::Value = serde_json::from_str(line).unwrap();
            cost.0 += 1;
            cost.1 += frame["views"].as_u64().unwrap_or(0);
            cost.2 += frame["rows_built"].as_u64().unwrap_or(0);
        }
        cost
    }
}

fn many(n: usize) -> Vec<Group> {
    (0..n)
        .map(|i| Group {
            category: [
                PiiCategory::Email,
                PiiCategory::Phone,
                PiiCategory::IpAddress,
            ][i % 3],
            host: format!("h{}.example:443", i % 400),
            path: format!("/api/{i}"),
            dir: Dir::Request,
            part: Part::Body,
            count: 1 + (i % 9) as u32,
            validated: false,
            first_ms: i as i64,
            last_ms: i as i64 + 10,
            sample: format!("{}{:04}", "*".repeat(8), i % 10_000),
            exchange: None,
        })
        .collect()
}

#[test]
fn twenty_thousand_rows_cost_a_frame_only_the_rows_in_sight() {
    let mut w = window(|_, _| {});
    let sink = Sink::default();
    w.rt.trace_frames(Some(Box::new(sink.clone())));
    w.press("privacy-tabs:1");
    w.rt.update(|app, _| {
        app.privacy.traffic.results = Results::demo(many(20_000));
    });
    w.settle();
    assert!(w.on_screen("privacy-pii-row-0") || w.on_screen("privacy-pii-grid"));
    sink.take();
    for _ in 0..30 {
        w.rt.advance(0.5);
        w.rt.frame();
    }
    let (frames, views, built) = sink.take();
    assert_eq!(frames, 30);
    assert_eq!(views, 0, "the clock alone runs no view");
    assert!(
        built < 400,
        "{built} rows were built in 30 idle frames of 20 000 rows"
    );
}

// ---- Where a value is found ----------------------------------------------------------------

#[test]
fn a_value_is_found_in_the_path_query_header_cookie_and_body_of_either_side() {
    let v = values();
    let temp = tempfile::tempdir().unwrap();
    let layout = layout_of(&create_workspace_dir(&temp.path().join("w"), "W").unwrap());
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
    let blobs = BlobStore::open(&layout.blobs_dir).unwrap();
    let hash = blobs
        .put(
            format!(r#"{{"mail":"{}"}}"#, v.email).as_bytes(),
            &domain::blobs::pin(),
        )
        .unwrap();
    let mut request_headers = HeaderList::new();
    request_headers.push("X-User", &v.email);
    request_headers.push("Cookie", format!("uid={}", v.email));
    let record = TrafficRecord {
        timestamp_ms: 5,
        method: "POST".into(),
        host: "h.example:443".into(),
        path: format!("/by/{}/x?q={}", v.email, v.email),
        status_code: 200,
        request_blob_hash: Some(hash.clone()),
        response_blob_hash: Some(hash),
        request_headers_json: request_headers.to_json(),
        scheme: TrafficScheme::Https,
        tool: TrafficTool::Proxy,
        http_version: "HTTP/1.1".into(),
        state: TrafficState::Complete,
        ..TrafficRecord::default()
    };
    store
        .record_traffic_timed(&record, "", "", Some(1))
        .unwrap();
    let mut groups = Vec::new();
    let end = run(
        &Source {
            store: &store,
            blobs: &blobs,
            scope: None,
        },
        &Job {
            filter: Default::default(),
            off: Default::default(),
            since: None,
            after: 0,
        },
        &AtomicBool::new(false),
        &mut |event| {
            if let Event::Page(p) = event {
                groups.extend(p.groups);
            }
        },
    );
    assert_eq!(end, End::Finished);
    let places: std::collections::BTreeSet<_> = groups.iter().map(|g| (g.dir, g.part)).collect();
    for place in [
        (Dir::Request, Part::Path),
        (Dir::Request, Part::Query),
        (Dir::Request, Part::Header),
        (Dir::Request, Part::Cookie),
        (Dir::Request, Part::Body),
        (Dir::Response, Part::Body),
    ] {
        assert!(places.contains(&place), "{place:?} is read: {places:?}");
    }
    assert!(
        groups.iter().all(|g| !g.path.contains(&v.email)),
        "a value in the path is masked in the row"
    );
}

// ---- The erasure check changes data on the target -----------------------------------------

#[test]
fn the_erasure_check_asks_first_and_never_calls_outside_the_workspace_scope() {
    let mut w = window(|_, _| {});
    w.press("privacy-tabs:2");
    w.press("privacy-req-new-empty");
    w.press("privacy-new-kind");
    w.press("privacy-new-kind:list:1");
    w.fill("privacy-new-subject", "CASE-7");
    w.press("privacy-new-primary");
    w.fill("privacy-check-url", "http://127.0.0.1:9/erase");
    w.fill("privacy-check-canary", "made-up-marker");
    w.rt.focus("privacy-check-verify:area");
    assert!(w.rt.type_text("http://127.0.0.1:9/profile"));
    w.settle();
    w.press("privacy-check-run");
    assert!(
        w.on_screen("privacy-check-dialog-primary"),
        "it asks before it sends"
    );
    assert!(!w.on_screen("privacy-check-error"), "nothing was sent yet");
    w.press("privacy-check-dialog-dismiss");
    assert!(!w.on_screen("privacy-check-dialog-primary"));
    assert!(w.p().saved.requests[0].erasure.is_none());
    w.press("privacy-check-run");
    w.press("privacy-check-dialog-primary");
    assert!(
        w.p().saved.requests[0].erasure.is_none(),
        "outside the scope nothing is called or saved"
    );
    assert!(w.on_screen("privacy-check-error"));
}

/// Whoever deletes the account loses the session: the page answers 401 from then on, and that
/// is not erasure.
#[test]
fn a_page_that_refuses_after_the_deletion_shows_as_not_confirmed_with_the_reason() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut deleted = false;
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut buf = [0_u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            deleted |= buf[..n].starts_with(b"DELETE");
            let (status, body) = match (buf[..n].starts_with(b"DELETE"), deleted) {
                (true, _) => ("200 OK", "ok"),
                (false, true) => ("401 Unauthorized", "log in"),
                (false, false) => ("200 OK", "made-up-marker"),
            };
            write!(
                stream,
                "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    let mut w = window(|_, _| {});
    let host = w.rt.state().host.clone().unwrap();
    *host.scope.try_lock().unwrap() =
        policy::ScopePolicy::new(vec!["127.0.0.1".into()], vec![], true);
    w.press("privacy-tabs:2");
    w.press("privacy-req-new-empty");
    w.press("privacy-new-kind");
    w.press("privacy-new-kind:list:1");
    w.fill("privacy-new-subject", "CASE-8");
    w.press("privacy-new-primary");
    w.fill(
        "privacy-check-url",
        &format!("http://127.0.0.1:{port}/erase"),
    );
    w.fill("privacy-check-canary", "made-up-marker");
    w.fill("privacy-check-extra", "never-shown-marker");
    w.rt.focus("privacy-check-verify:area");
    assert!(w.rt.type_text(&format!("http://127.0.0.1:{port}/profile")));
    w.settle();
    w.press("privacy-check-run");
    w.press("privacy-check-dialog-primary");
    let end = Instant::now() + Duration::from_secs(20);
    while w.p().saved.requests[0].erasure.is_none() && Instant::now() < end {
        w.settle();
        std::thread::sleep(Duration::from_millis(10));
    }

    let check = w.p().saved.requests[0].erasure.clone().unwrap();
    assert_eq!(check.verdict, proxy::DsarVerdict::Unconfirmed);
    assert_eq!(
        super::evidence::dsar_verdict_tone(check.verdict),
        weft::kit::Tone::Warning
    );
    assert!(w.on_screen("privacy-check-saved"));
    assert!(w.on_screen("privacy-check-url-0"));
    // The second marker was never on the page, and the saved check says which one by position.
    assert_eq!(check.unseen_markers, [2]);
    assert!(w.on_screen("privacy-check-unseen"));
    let surface = proxy::DsarSurfaceStatus {
        url: "https://app.test/me".into(),
        pre_erasure_status: Some(200),
        pre_erasure_canary_found: Some(true),
        post_erasure_status: Some(401),
        post_erasure_canary_found: false,
        traffic_ids: vec![1, 2],
        result: Some(proxy::DsarSurfaceResult::Unconfirmed),
        reason: "answered 401; read it with another account".into(),
    };
    assert_eq!(
        super::evidence::endpoint_status_line(w.rt.state(), &surface),
        "https://app.test/me: Not confirmed, answered 401; read it with another account. Before: 200 with the marker. After: 401."
    );
}

#[test]
fn a_saved_check_keeps_the_verdict_it_was_given() {
    use super::model::ErasureCheck;
    for (words, verdict) in [
        ("Erased", proxy::DsarVerdict::Erased),
        ("Retained PII", proxy::DsarVerdict::RetainedPii),
        ("Erasure failed", proxy::DsarVerdict::ErasureRequestFailed),
        (
            "Canary not found first",
            proxy::DsarVerdict::PreCheckNotFound,
        ),
        ("Not confirmed", proxy::DsarVerdict::Unconfirmed),
    ] {
        let check = ErasureCheck {
            on: today(),
            verdict,
            receipt: "r".into(),
            retained: 0,
            unseen_markers: Vec::new(),
        };
        let saved = serde_json::to_value(&check).unwrap();
        assert_eq!(saved["verdict"], words);
        assert_eq!(
            serde_json::from_value::<ErasureCheck>(saved).unwrap(),
            check
        );
    }
}
