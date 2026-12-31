//! A script a person runs: what it sends and records, what it is refused, and what ends it.

#![allow(clippy::expect_used)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use domain::{
    BlobStore, EventBus, HeaderList, TrafficRecord, TrafficScheme, TrafficState, TrafficTool,
    WorkspaceStore,
};
use plugins::{
    ScriptCancel, ScriptEnd, ScriptHost, ScriptLimit, ScriptLimits, ScriptReport,
    run_luau_http_hook, run_script, script_message, workspace_view,
};
use policy::ScopePolicy;
use proxy::ProxyPipelineControls;
use serde_json::{Value, json};

/// Every request the server got, head and body as they arrived.
type Seen = Arc<Mutex<Vec<Vec<u8>>>>;

/// A loopback server: `/echo` answers with the request body, `/slow` answers late, anything
/// else says `hello`.
fn server() -> (u16, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("address").port();
    let seen: Seen = Arc::default();
    let record = Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let record = Arc::clone(&record);
            std::thread::spawn(move || serve(stream, &record));
        }
    });
    (port, seen)
}

fn serve(mut stream: TcpStream, seen: &Seen) {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let (head, length) = loop {
        let Ok(n @ 1..) = stream.read(&mut chunk) else {
            return;
        };
        raw.extend_from_slice(&chunk[..n]);
        if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            let length = String::from_utf8_lossy(&raw[..at])
                .to_ascii_lowercase()
                .lines()
                .find_map(|l| l.strip_prefix("content-length:")?.trim().parse().ok())
                .unwrap_or(0usize);
            break (at + 4, length);
        }
    };
    while raw.len() < head + length {
        let Ok(n @ 1..) = stream.read(&mut chunk) else {
            return;
        };
        raw.extend_from_slice(&chunk[..n]);
    }
    seen.lock().expect("seen").push(raw.clone());
    let path = String::from_utf8_lossy(&raw)
        .split(' ')
        .nth(1)
        .unwrap_or_default()
        .to_string();
    let body = match path.as_str() {
        "/echo" => raw[head..].to_vec(),
        "/slow" => {
            std::thread::sleep(Duration::from_secs(20));
            b"late".to_vec()
        }
        _ => b"hello".to_vec(),
    };
    let _ = stream.write_all(
        format!(
            "HTTP/1.1 200 OK\r\nX-Twice: a\r\nX-Twice: b\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .as_bytes(),
    );
    let _ = stream.write_all(&body);
}

struct Workspace {
    dir: tempfile::TempDir,
    store: WorkspaceStore,
    blobs: BlobStore,
}

impl Workspace {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("dir");
        let store = WorkspaceStore::open(dir.path().join("workspace.db")).expect("store");
        let blobs = BlobStore::open(dir.path().join("blobs")).expect("blobs");
        Self { dir, store, blobs }
    }

    fn host(&self, allow: &[&str], deny: &[&str]) -> ScriptHost {
        let words = |list: &[&str]| list.iter().map(ToString::to_string).collect();
        ScriptHost {
            store: self.store.clone(),
            blobs: self.blobs.clone(),
            bus: EventBus::new(),
            policy: ScopePolicy::new(words(allow), words(deny), true).for_operator(),
            pipeline: ProxyPipelineControls::default(),
            view: workspace_view(self.dir.path()),
        }
    }

    /// A POST as History holds it.
    fn record(&self, port: u16, body: &[u8], headers: &str, missing: bool) -> i64 {
        let hash =
            (!body.is_empty()).then(|| self.blobs.put(body, &domain::blobs::pin()).expect("blob"));
        self.store
            .record_traffic(&TrafficRecord {
                id: 0,
                timestamp_ms: 1,
                method: "POST".to_string(),
                host: format!("127.0.0.1:{port}"),
                path: "/echo".to_string(),
                status_code: 200,
                request_blob_hash: hash,
                response_blob_hash: None,
                request_headers_json: headers.to_string(),
                response_headers_json: "[]".to_string(),
                scheme: TrafficScheme::Http,
                tool: TrafficTool::Proxy,
                http_version: "HTTP/1.1".to_string(),
                state: TrafficState::Complete,
                state_reason: String::new(),
                request_body_missing: missing,
            })
            .expect("record")
    }

    /// Run `body` as `run(msg)` against loopback.
    async fn run(&self, body: &str, limits: ScriptLimits) -> (ScriptReport, Vec<String>) {
        self.run_in(self.host(&["127.0.0.1"], &[]), body, limits)
            .await
    }

    async fn run_in(
        &self,
        host: ScriptHost,
        body: &str,
        limits: ScriptLimits,
    ) -> (ScriptReport, Vec<String>) {
        let lines: Arc<Mutex<Vec<String>>> = Arc::default();
        let kept = Arc::clone(&lines);
        let report = run_script(
            host,
            format!("function run(msg)\n{body}\nend"),
            "run".to_string(),
            None,
            limits,
            ScriptCancel::default(),
            move |line| kept.lock().expect("lines").push(line.to_string()),
        )
        .await;
        let lines = lines.lock().expect("lines").clone();
        (report, lines)
    }
}

fn value(report: &ScriptReport) -> &Value {
    assert_eq!(report.end, ScriptEnd::Done);
    report.value.as_ref().expect("a value")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_send_lands_in_history_with_the_bytes_sent_and_received() {
    let (port, seen) = server();
    let ws = Workspace::new();
    let (report, lines) = ws
        .run(
            &format!(
                r#"local body = "\0\255\128 binary \r\n\0"
                local r = penta.send{{ method = "post", url = "http://127.0.0.1:{port}/echo",
                    headers = {{ {{"X-A", "1"}}, {{"X-A", "2"}} }}, body = body }}
                print("status", r.status)
                return {{ same = r.body == body, id = r.id, twice = r.headers["x-twice"] ~= nil,
                    headers = #r.headers }}"#
            ),
            ScriptLimits::default(),
        )
        .await;
    let out = value(&report);
    assert_eq!(out["same"], json!(true), "{out}");
    assert_eq!(out["twice"], json!(true));
    assert_eq!(out["headers"], json!(4));
    assert_eq!(lines, ["status\t200"]);
    assert_eq!(report.sent, 1);

    let sent_body: &[u8] = b"\0\xff\x80 binary \r\n\0";
    let arrived = seen.lock().expect("seen")[0].clone();
    assert!(arrived.starts_with(b"POST /echo HTTP/1.1\r\n"));
    assert!(arrived.ends_with(sent_body));
    let id = out["id"].as_i64().expect("id");
    let row = ws.store.get_traffic_by_id(id).expect("read").expect("row");
    assert_eq!(row.tool, TrafficTool::Script);
    assert_eq!(row.status_code, 200);
    let blob = |hash: Option<String>| ws.blobs.get(&hash.expect("hash")).expect("blob");
    assert_eq!(blob(row.request_blob_hash), sent_body);
    assert_eq!(blob(row.response_blob_hash), sent_body);
    let kept = HeaderList::from_json(&row.request_headers_json).expect("headers");
    let twice: Vec<&str> = kept
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("x-a"))
        .map(|(_, v)| v)
        .collect();
    assert_eq!(twice, ["1", "2"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_send_reaches_nothing_and_the_script_goes_on() {
    let (port, seen) = server();
    let ws = Workspace::new();
    let cases = [
        // Out of scope.
        (
            &["127.0.0.1"][..],
            &[][..],
            format!(r#"url = "http://localhost:{port}/""#),
        ),
        // Denied.
        (
            &["127.0.0.1", "localhost"][..],
            &["localhost"][..],
            format!(r#"url = "http://localhost:{port}/""#),
        ),
        // A Host header naming another host.
        (
            &["127.0.0.1"][..],
            &[][..],
            format!(r#"url = "http://127.0.0.1:{port}/", headers = {{ Host = "other.test" }}"#),
        ),
        // A vault handle.
        (
            &["127.0.0.1"][..],
            &[][..],
            format!(
                r#"url = "http://127.0.0.1:{port}/", headers = {{ Authorization = "{{{{vault:admin}}}}" }}"#
            ),
        ),
    ];
    for (allow, deny, request) in cases {
        let (report, _) = ws
            .run_in(
                ws.host(allow, deny),
                &format!("local r, why = penta.send{{ {request} }} return {{ r == nil, why }}"),
                ScriptLimits::default(),
            )
            .await;
        let out = value(&report);
        assert_eq!(out[0], json!(true), "{request}: {out}");
        assert!(out[1].as_str().is_some_and(|why| !why.is_empty()), "{out}");
        assert_eq!(report.sent, 0, "{request}");
    }
    assert!(seen.lock().expect("seen").is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn headers_that_share_one_long_string_are_not_copied_without_end() {
    let (port, seen) = server();
    let ws = Workspace::new();
    let (report, _) = ws
        .run(
            &format!(
                r#"local entry = {{ "X", string.rep("a", 100000) }}
                local ok, why = pcall(penta.send, {{ url = "http://127.0.0.1:{port}/",
                    headers = table.create(1000, entry) }})
                return {{ ok, tostring(why) }}"#
            ),
            ScriptLimits::default(),
        )
        .await;
    let out = value(&report);
    assert_eq!(out[0], json!(false), "{out}");
    assert!(
        out[1]
            .as_str()
            .is_some_and(|why| why.contains("penta.send's headers")),
        "{out}"
    );
    assert!(seen.lock().expect("seen").is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_request_limit_ends_a_run_that_catches_it() {
    let (port, seen) = server();
    let ws = Workspace::new();
    let (report, _) = ws
        .run(
            &format!(
                r#"for i = 1, 10 do pcall(penta.send, {{ url = "http://127.0.0.1:{port}/" }}) end
                return "went on""#
            ),
            ScriptLimits {
                requests: 2,
                ..ScriptLimits::default()
            },
        )
        .await;
    assert_eq!(report.end, ScriptEnd::Limit(ScriptLimit::Requests(2)));
    assert_eq!(report.sent, 2);
    assert_eq!(report.value, None);
    assert_eq!(seen.lock().expect("seen").len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_host_without_an_address_counts_towards_the_request_limit_and_not_as_sent() {
    let ws = Workspace::new();
    let (report, lines) = ws
        .run_in(
            ws.host(&["nowhere.invalid"], &[]),
            r#"for i = 1, 5 do
                local answer, why = penta.send{ url = "http://nowhere.invalid/" }
                penta.log(answer == nil, why)
            end"#,
            ScriptLimits {
                requests: 2,
                ..ScriptLimits::default()
            },
        )
        .await;
    assert_eq!(report.end, ScriptEnd::Limit(ScriptLimit::Requests(2)));
    assert_eq!(report.sent, 0, "{lines:?}");
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].contains("DNS"), "{lines:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_long_plain_search_ends_and_a_wrong_one_names_its_line() {
    let ws = Workspace::new();
    let started = Instant::now();
    let (report, _) = ws
        .run(
            r#"local text = string.rep("a", 8000000)
            local needle = string.rep("a", 4000000) .. "b"
            return { text:find(needle, 1, true) == nil, text:find(needle) == nil,
                     #text:split(needle) }"#,
            ScriptLimits::default(),
        )
        .await;
    assert_eq!(value(&report), &json!([true, true, 1]));
    assert!(started.elapsed() < Duration::from_secs(20));

    let (report, _) = ws
        .run("\nreturn string.find(nil, 'a')", ScriptLimits::default())
        .await;
    let ScriptEnd::Failed(why) = &report.end else {
        panic!("{:?}", report.end);
    };
    assert!(
        why.contains(":3: ") && why.contains("argument #1 to 'find'"),
        "{why}"
    );

    // Caught, it can be logged and told as text.
    let (report, lines) = ws
        .run(
            r#"local ok, why = pcall(string.find, "x", "[")
            penta.log(why)
            return { ok, tostring(why) }"#,
            ScriptLimits::default(),
        )
        .await;
    let told = value(&report);
    assert_eq!(told[0], false);
    assert!(told[1].to_string().contains("malformed pattern"), "{told}");
    assert!(lines[0].contains("malformed pattern"), "{lines:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn time_computing_and_response_limits_end_a_run() {
    let (port, _) = server();
    let ws = Workspace::new();
    let wall = Duration::from_millis(500);
    let started = Instant::now();
    let (report, _) = ws
        .run(
            &format!(r#"penta.send{{ url = "http://127.0.0.1:{port}/slow" }}"#),
            ScriptLimits {
                wall,
                ..ScriptLimits::default()
            },
        )
        .await;
    assert_eq!(report.end, ScriptEnd::Limit(ScriptLimit::Time(wall)));
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(report.sent, 1);

    let short = ScriptLimits {
        compute: 20_000,
        ..ScriptLimits::default()
    };
    let (report, _) = ws
        .run("while true do pcall(function() end) end", short)
        .await;
    assert_eq!(report.end, ScriptEnd::Limit(ScriptLimit::Compute));
    // What was sent pays for working through it.
    let (report, _) = ws
        .run(
            &format!(
                r#"penta.send{{ url = "http://127.0.0.1:{port}/" }}
                for i = 1, 100000 do end
                return true"#
            ),
            short,
        )
        .await;
    assert_eq!(report.end, ScriptEnd::Done);

    let (report, _) = ws
        .run(
            &format!(r#"penta.send{{ url = "http://127.0.0.1:{port}/" }}"#),
            ScriptLimits {
                response_bytes: 4,
                ..ScriptLimits::default()
            },
        )
        .await;
    assert_eq!(report.end, ScriptEnd::Limit(ScriptLimit::ResponseBytes(4)));

    let (report, lines) = ws
        .run(
            "for i = 1, 5 do penta.log(i) end",
            ScriptLimits {
                log_lines: 2,
                ..ScriptLimits::default()
            },
        )
        .await;
    assert_eq!(lines, ["1", "2"]);
    assert_eq!(report.dropped_lines, 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn stop_ends_a_run_waiting_for_an_answer_or_asleep() {
    let (port, _) = server();
    for waiting in [
        format!(r#"penta.send{{ url = "http://127.0.0.1:{port}/slow" }}"#),
        "penta.sleep(60000)".to_string(),
    ] {
        let ws = Workspace::new();
        let cancel = ScriptCancel::default();
        let (ready, waited) = mpsc::channel();
        let run = tokio::spawn(run_script(
            ws.host(&["127.0.0.1"], &[]),
            format!("function run() penta.log('go') {waiting} end"),
            "run".to_string(),
            None,
            ScriptLimits::default(),
            cancel.clone(),
            move |_| {
                let _ = ready.send(());
            },
        ));
        tokio::task::spawn_blocking(move || waited.recv())
            .await
            .expect("join")
            .expect("the script started");
        tokio::time::sleep(Duration::from_millis(100)).await;
        let asked = Instant::now();
        cancel.cancel();
        let report = run.await.expect("run");
        assert_eq!(report.end, ScriptEnd::Stopped, "{waiting}");
        assert!(asked.elapsed() < Duration::from_secs(5), "{waiting}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_finding_is_a_candidate_on_checked_evidence_reported_once() {
    let (port, _) = server();
    let ws = Workspace::new();
    let script = format!(
        r#"local r = penta.send{{ url = "http://127.0.0.1:{port}/item?id=1" }}
        local f = {{ title = "Open item", severity = "low", cwe = "CWE-639",
            summary = "Anyone reads it.", evidence = {{ r.id }}, parameter = "id" }}
        return {{ penta.finding(f), penta.finding(f),
            (pcall(penta.finding, {{ title = "No such row", severity = "low", cwe = "CWE-639",
                summary = "x", evidence = {{ 987654 }} }})) }}"#
    );
    let (report, _) = ws.run(&script, ScriptLimits::default()).await;
    let out = value(&report);
    assert_eq!(out[0], out[1], "{out}");
    assert_eq!(out[2], json!(false), "evidence that does not exist: {out}");
    assert_eq!(report.findings.len(), 1);
    let findings = ws.store.list_findings().expect("findings");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].status, "candidate");

    ws.store
        .set_findings_triage_state(&[findings[0].id.clone()], "false_positive")
        .expect("judge");
    let again = script.replace("Open item", "Another title");
    let (report, _) = ws.run(&again, ScriptLimits::default()).await;
    assert!(report.findings[0].person_verdict.is_some(), "{report:?}");
    let after = ws.store.list_findings().expect("findings");
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].title, "Open item");
    assert_eq!(after[0].status, "false_positive");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_recorded_body_is_sent_again_byte_for_byte() {
    let (port, seen) = server();
    let ws = Workspace::new();
    let mut multipart =
        b"--x\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\n\r\n".to_vec();
    multipart.extend_from_slice(b"\x00\xff\xfe\x80\x89PNG\r\n\x1a");
    multipart.extend_from_slice(b"\r\n--x--\r\n");
    // "hello hello hello hello", gzipped.
    let gzip: &[u8] = &[
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xcb, 0x48, 0xcd, 0xc9, 0xc9,
        0x57, 0xc8, 0x40, 0x27, 0x01, 0xe3, 0x51, 0x3d, 0x8d, 0x17, 0x00, 0x00, 0x00,
    ];
    let cases: [(&[u8], &str); 2] = [
        (
            &multipart,
            r#"[["Content-Type","multipart/form-data; boundary=x"]]"#,
        ),
        (gzip, r#"[["Content-Encoding","gzip"]]"#),
    ];
    for (body, headers) in cases {
        let id = ws.record(port, body, headers, false);
        let record = ws.store.get_traffic_by_id(id).expect("read").expect("row");
        let report = run_script(
            ws.host(&["127.0.0.1"], &[]),
            "function run(msg) penta.send{ method = msg.method, url = msg.url,
                headers = msg.headers, body = msg.requestBody } return msg end"
                .to_string(),
            "run".to_string(),
            Some(script_message(&record, &ws.blobs)),
            ScriptLimits::default(),
            ScriptCancel::default(),
            |_| {},
        )
        .await;
        // Returning the message, bytes and all, is only shown.
        value(&report);
        let arrived = seen.lock().expect("seen").pop().expect("arrived");
        let head = arrived
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("head");
        assert_eq!(&arrived[head + 4..], body);
    }

    let id = ws.record(port, b"", "[]", true);
    let record = ws.store.get_traffic_by_id(id).expect("read").expect("row");
    let report = run_script(
        ws.host(&["127.0.0.1"], &[]),
        "function run(msg) return { msg.requestBody == nil, msg.requestBodyMissing } end"
            .to_string(),
        "run".to_string(),
        Some(script_message(&record, &ws.blobs)),
        ScriptLimits::default(),
        ScriptCancel::default(),
        |_| {},
    )
    .await;
    assert_eq!(value(&report), &json!([true, true]));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_run_decodes_to_the_exact_bytes() {
    let ws = Workspace::new();
    let (report, _) = ws
        .run(
            r#"local raw = "\0\255\128"
            return { penta.base64_decode(penta.base64_encode(raw)) == raw,
                penta.hex_decode(penta.hex_encode(raw)) == raw,
                penta.url_decode("%00%FF%80") == raw }"#,
            ScriptLimits::default(),
        )
        .await;
    assert_eq!(value(&report), &json!([true, true, true]));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_returned_binary_string_is_shown_and_an_endless_table_fails() {
    let ws = Workspace::new();
    let run = |body: &'static str| ws.run(body, ScriptLimits::default());
    let (report, _) = run(r#"return "a\255""#).await;
    assert_eq!(value(&report), &json!("a\u{fffd}"));
    let (report, _) = run(r#"return { x = { "\255" } }"#).await;
    assert_eq!(value(&report), &json!({ "x": ["\u{fffd}"] }));
    let (report, _) = run(r#"return { ["\255"] = 1, ["\254"] = 2 }"#).await;
    assert_eq!(value(&report), &json!({ "\\xff": 1, "\\xfe": 2 }));
    let (report, _) = run(r#"return { nil, "why" }"#).await;
    assert_eq!(value(&report), &json!({ "2": "why" }));
    let (report, _) = run(r#"return { "a", "b" }"#).await;
    assert_eq!(value(&report), &json!(["a", "b"]));
    let (report, _) = run("return table.freeze({ ok = true })").await;
    assert_eq!(value(&report), &json!({ "ok": true }));
    let (report, _) = run(r#"return { a = penta.json_decode("[]") }"#).await;
    assert_eq!(value(&report), &json!({ "a": [] }));
    for (endless, said) in [
        ("local t = {} t.t = t return t", "depth"),
        // One string in the VM, eight gigabytes once each place that holds it is copied.
        (
            r#"local s = string.rep("a", 512 * 1024) local t = {}
               for i = 1, 16000 do t[i] = s end return t"#,
            "the returned value's text",
        ),
    ] {
        let (report, _) = run(endless).await;
        assert!(
            matches!(&report.end, ScriptEnd::Failed(why) if why.to_string().contains(said)),
            "{:?}",
            report.end
        );
    }
}

#[test]
fn a_traffic_hook_has_no_send() {
    let hook = r#"function run(msg) return penta.send{ url = "http://127.0.0.1:1/" } end"#;
    let failed = run_luau_http_hook(hook, "run", &json!({})).expect_err("no send");
    assert!(failed.to_string().contains("nil"), "{failed}");
}
