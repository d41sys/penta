//! The sub-tab as a person drives it, in the headless window over a real workspace: a capture
//! file made here loads into its messages, the fields and bytes answer each other, a 200 MB
//! file is refused, and a long capture builds only the rows in sight.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use domain::protocols::fields::Kind;
use domain::protocols::framing::Framing;
use weft::{FileChoice, PanelKind, Runtime};

use super::load::Load;
use super::*;
use crate::backend::workspace_catalog::create_workspace_dir;

// ---- A capture made here ---------------------------------------------------------------

/// One message of the test protocol: a big-endian length of what follows, a counter, a
/// command, and text.
fn message(seq: u16, cmd: u8, text: &str) -> Vec<u8> {
    let mut body = seq.to_be_bytes().to_vec();
    body.push(cmd);
    body.extend_from_slice(text.as_bytes());
    let mut out = (body.len() as u16).to_be_bytes().to_vec();
    out.extend(body);
    out
}

/// An Ethernet, IPv4 and TCP packet carrying `payload` from `src` to `dst`.
fn packet(src: (u8, u16), dst: (u8, u16), seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 12];
    p.extend([0x08, 0x00]);
    let total = (20 + 20 + payload.len()) as u16;
    p.extend([0x45, 0]);
    p.extend(total.to_be_bytes());
    p.extend([0, 0, 0, 0, 64, 6, 0, 0]);
    p.extend([10, 0, 0, src.0]);
    p.extend([10, 0, 0, dst.0]);
    p.extend(src.1.to_be_bytes());
    p.extend(dst.1.to_be_bytes());
    p.extend(seq.to_be_bytes());
    p.extend([0, 0, 0, 0, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
    p.extend_from_slice(payload);
    p
}

fn pcap(packets: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    out.extend(65_535u32.to_le_bytes());
    out.extend(1u32.to_le_bytes());
    for (i, p) in packets.iter().enumerate() {
        out.extend((1_700_000_000u32 + i as u32).to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend((p.len() as u32).to_le_bytes());
        out.extend((p.len() as u32).to_le_bytes());
        out.extend_from_slice(p);
    }
    out
}

/// Two conversations of the test protocol: each client sends `n` requests and the server
/// answers each.
fn conversations(n: u16) -> Vec<u8> {
    let mut packets = Vec::new();
    for (c, port) in [(1u8, 40_001u16), (2, 40_002)] {
        let (mut up, mut down) = (1u32, 1u32);
        for i in 0..n {
            let req = message(i + 1, 1 + (i % 2) as u8, &format!("get item {}", i * 7));
            packets.push(packet((c, port), (9, 7000), up, &req));
            up += req.len() as u32;
            let rep = message(i + 1, 0x81, "ok");
            packets.push(packet((9, 7000), (c, port), down, &rep));
            down += rep.len() as u32;
        }
    }
    pcap(&packets)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x} ")).collect()
}

// ---- The window ------------------------------------------------------------------------

struct Window {
    temp: tempfile::TempDir,
    rt: Runtime<App>,
}

fn window() -> Window {
    let temp = tempfile::tempdir().unwrap();
    let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
    let mut rt = Runtime::new(
        App::new(&dir, true),
        crate::view,
        (1280.0, 800.0),
        1.0,
        false,
    );
    crate::setup(&mut rt, true);
    let mut w = Window { temp, rt };
    w.settle();
    w.rt.update(|app, act| {
        app.open_pane(act, Pane::DynamicRe);
        crate::panes::dynamic_re::select_section(app, 4);
    });
    w.settle();
    w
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

    /// Settles until `done` holds, for at most ten seconds.
    fn until(&mut self, what: &str, done: impl Fn(&State) -> bool) {
        let end = Instant::now() + Duration::from_secs(10);
        while !done(self.p()) {
            assert!(Instant::now() < end, "timed out waiting for {what}");
            self.settle();
            std::thread::yield_now();
        }
    }

    fn p(&self) -> &State {
        &self.rt.state().dynamic_re.protocols
    }

    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.temp.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn pick(&mut self, path: &Path) {
        let choice = FileChoice {
            tag: FILE_TAG.into(),
            kind: PanelKind::Open,
            paths: vec![path.to_path_buf()],
        };
        self.rt
            .update(|app, act| crate::panes::on_file_choice(app, act, &choice));
        self.until("the capture to load", |s| {
            !matches!(s.load, Load::Running { .. })
        });
        self.settle();
    }

    fn paste(&mut self, text: &str) {
        let text = text.to_string();
        self.rt.update(move |app, _| {
            load::start(app, Source::Paste { text, format: 0 }, Choice::Auto);
        });
        self.until("the paste to load", |s| {
            !matches!(s.load, Load::Running { .. })
        });
        self.settle();
    }

    fn analysis(&self) -> &Analysis {
        self.p().analysis.as_ref().expect("a capture is loaded")
    }
}

// ---- Tests -----------------------------------------------------------------------------

#[test]
fn a_pcap_of_two_conversations_loads_with_its_framing_and_fields_found() {
    let mut w = window();
    let path = w.file("two.pcap", &conversations(6));
    w.pick(&path);
    assert!(
        matches!(w.p().load, Load::Idle),
        "{}",
        match &w.p().load {
            Load::Failed { message, .. } => message.clone(),
            _ => String::new(),
        }
    );
    let a = w.analysis();
    assert_eq!(
        a.messages.len(),
        24,
        "two conversations of six requests and six replies"
    );
    match &a.framing {
        Framing::LengthPrefix(lp) => {
            assert_eq!((lp.offset, lp.width, lp.big), (0, 2, true));
        }
        other => panic!("the framing was inferred as {other:?}"),
    }
    let words = crate::i18n::catalogs().unwrap().strings_for(&["en"]);
    let note = a.framing_note(&|key, args| words.format(key, args));
    assert!(note.contains("length"), "{note}");
    // The first message is chosen; its fields include the length and the counter.
    assert_eq!(w.p().selected, Some(0));
    let view = w.p().view.as_ref().unwrap();
    let names: Vec<&str> = view.fields.iter().map(|f| f.name.as_str()).collect();
    assert!(
        view.fields
            .iter()
            .any(|f| f.offset == 0 && f.len == 2 && matches!(f.kind, Kind::Length { .. })),
        "a length field at 0: {names:?}"
    );
    assert!(
        view.fields
            .iter()
            .any(|f| f.offset == 2 && f.len == 2 && matches!(f.kind, Kind::Counter { .. })),
        "a counter at 2: {names:?}"
    );
}

#[test]
fn a_two_hundred_megabyte_file_is_refused_before_it_is_read() {
    let mut w = window();
    let path = w.temp.path().join("huge.pcap");
    let f = std::fs::File::create(&path).unwrap();
    f.set_len(200 * 1024 * 1024).unwrap();
    drop(f);
    w.pick(&path);
    match &w.p().load {
        Load::Failed { message, .. } => assert!(!message.is_empty()),
        _ => panic!("a 200 MB capture must be refused"),
    }
    assert!(w.p().analysis.is_none());
}

#[test]
fn a_truncated_capture_loads_what_is_whole_and_says_it_was_cut() {
    let mut w = window();
    let mut bytes = conversations(4);
    bytes.truncate(bytes.len() - 7);
    let path = w.file("cut.pcap", &bytes);
    w.pick(&path);
    let a = w.analysis();
    assert!(!a.messages.is_empty());
    assert!(
        a.notes.iter().any(|n| n.to_lowercase().contains("cut")),
        "{:?}",
        a.notes
    );
}

#[test]
fn a_file_that_is_no_capture_is_an_error_the_pane_shows() {
    let mut w = window();
    let path = w.file("junk.pcap", &[0xa1, 0xb2, 0xc3, 0xd4, 0, 2]);
    w.pick(&path);
    assert!(matches!(w.p().load, Load::Failed { .. }));
    assert!(w.rt.rect_of("protocols-error").is_some());
}

// ---- Fuzz asks first -------------------------------------------------------------------

/// An echo server on a free port that counts the connections it gets.
fn counting_echo() -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = std::sync::Arc::new(AtomicUsize::new(0));
    let seen = std::sync::Arc::clone(&count);
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut s) = conn else { break };
            seen.fetch_add(1, Ordering::SeqCst);
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 || s.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    (port, count)
}

impl Window {
    /// A capture loaded, its first message's counter chosen, and the run aimed at `port` in a
    /// workspace whose scope is `policy`.
    fn aimed(&mut self, port: u16, policy: policy::ScopePolicy) {
        self.paste(
            &(1..=8)
                .map(|i| hex(&message(i, 1 + (i % 2) as u8, "hello")))
                .collect::<String>(),
        );
        let host = self.rt.state().host.clone().unwrap();
        *host.scope.try_lock().unwrap() = policy;
        self.rt.update(move |app, _| {
            select_field(app, 1);
            let run = &mut app.dynamic_re.protocols.run;
            run.host = "127.0.0.1".into();
            run.port = port.to_string();
            run.cases = "3".into();
        });
        self.settle();
    }

    fn fuzz(&mut self) {
        self.rt.update(|app, _| run::go(app, run::Mode::Fuzz));
        self.settle();
    }
}

#[test]
fn a_fuzz_run_the_policy_wants_approved_waits_for_the_operators_yes() {
    let mut w = window();
    let (port, connections) = counting_echo();
    w.aimed(
        port,
        policy::ScopePolicy::new(vec!["127.0.0.1".into()], vec![], true),
    );
    w.fuzz();
    w.until("the confirmation", |s| s.run.confirm.is_some());
    assert!(w.rt.rect_of("protocols-fuzz-confirm-primary").is_some());
    assert_eq!(
        connections.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "nothing is sent before the yes"
    );
    assert!(w.p().run.rows.is_empty());

    // No: the run is dropped and still nothing was sent.
    assert!(w.rt.press_key("protocols-fuzz-confirm-dismiss"));
    w.settle();
    assert!(w.p().run.confirm.is_none());
    assert_eq!(connections.load(std::sync::atomic::Ordering::SeqCst), 0);

    // Yes: the original and the three cases go out.
    w.fuzz();
    w.until("the confirmation", |s| s.run.confirm.is_some());
    assert!(w.rt.press_key("protocols-fuzz-confirm-primary"));
    w.until("the run to finish", |s| {
        s.run.busy.is_none() && s.run.rows.len() == 4
    });
    assert_eq!(connections.load(std::sync::atomic::Ordering::SeqCst), 4);
}

#[test]
fn a_fuzz_run_the_policy_denies_is_refused_without_a_question() {
    let mut w = window();
    let (port, connections) = counting_echo();
    w.aimed(
        port,
        policy::ScopePolicy::new(vec!["127.0.0.1".into()], vec![], true)
            .with_passive_only_lock(true),
    );
    w.fuzz();
    w.until("the refusal", |s| s.run.error.is_some());
    let words = w.p().run.error.clone().unwrap();
    assert!(words.contains("intrusive"), "{words}");
    assert!(w.p().run.confirm.is_none());
    assert_eq!(connections.load(std::sync::atomic::Ordering::SeqCst), 0);
}
