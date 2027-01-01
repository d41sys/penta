//! The `script_executed` oracle of the proof gate, against a local app: a page that reflects
//! the payload as HTML is verified at L3, one that escapes it is dismissed, and a proof without
//! the marker is refused before anything is sent. The browser checks need a Chromium-family
//! browser and return early when none is installed.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use agent::{
    DismissalReason, Oracle, PageScripts, PocProof, PocRequest, ProofLevel, ProxyRoute,
    RetestCheck, ScriptHistory, ServedScript, VerifyError, run_proof, run_retest,
};
use domain::{BlobStore, RetestVerdict, TrafficRecord, TrafficTool, WorkspaceStore};
use policy::ScopePolicy;
use proxy::browser::find_chromium;
use proxy::{ReplayRequest, Upstream, replay_request};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// `/reflect?q=` writes `q` into the page as HTML; `/safe?q=` escapes it first; `/packed?q=`
/// writes it as HTML and says the body is compressed.
async fn app() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let target = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                let url = url::Url::parse(&format!("http://app{target}"));
                let (path, q) = url.map_or_else(
                    |_| (String::new(), String::new()),
                    |u| {
                        let q = u
                            .query_pairs()
                            .find(|(k, _)| k == "q")
                            .map(|(_, v)| v.into_owned())
                            .unwrap_or_default();
                        (u.path().to_string(), q)
                    },
                );
                let shown = if path == "/safe" {
                    q.replace('&', "&amp;")
                        .replace('<', "&lt;")
                        .replace('>', "&gt;")
                } else {
                    q
                };
                let body = format!("<!doctype html><p>Results for {shown}</p>");
                let encoding = if path == "/packed" {
                    "Content-Encoding: br\r\n"
                } else {
                    ""
                };
                let _ = sock
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\n{encoding}Content-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    Ok(addr)
}

fn get(url: String) -> PocRequest {
    PocRequest {
        account: None,
        method: "GET".to_string(),
        url,
        headers: BTreeMap::new(),
        body: None,
    }
}

fn proof(addr: SocketAddr, path: &str) -> PocProof {
    PocProof {
        victim: None,
        attack: get(format!(
            "http://{addr}{path}?q=%3Cimg%20src%3Dx%20onerror%3D{{{{xss_marker}}}}()%3E"
        )),
        control: get(format!("http://{addr}{path}?q=shoes")),
        oracle: Oracle::ScriptExecuted,
        expected_control_status: None,
        sent_as: Default::default(),
    }
}

fn scope(addr: SocketAddr) -> ScopePolicy {
    ScopePolicy::new(vec![addr.to_string()], vec![], true)
}

#[tokio::test]
async fn a_reflected_payload_that_runs_is_verified_and_an_escaped_one_is_not() -> TestResult {
    if find_chromium().is_none() {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    }
    let addr = app().await?;

    let report = run_proof(
        &scope(addr),
        &proof(addr, "/reflect"),
        ProxyRoute::Direct(&Upstream::direct()),
        None,
        None,
    )
    .await?;
    assert_eq!(
        report.level,
        ProofLevel::L3Replayed,
        "{:?}",
        report.dismissal
    );
    assert_eq!(report.attack.script_ran, Some(true));
    assert_eq!(report.control.and_then(|c| c.script_ran), Some(false));

    // Each request calls a name of its own, so one response's name proves nothing in another.
    let name = |body: &[u8]| {
        let body = String::from_utf8_lossy(body);
        body.split_once("onerror=")
            .and_then(|(_, rest)| rest.split_once("()"))
            .map(|(name, _)| name.to_string())
    };
    let replay = report.replay.ok_or("no replay")?;
    assert_ne!(name(&report.attack.body), name(&replay.body));

    // The marker with its braces percent-encoded, as a client library would send it.
    let mut encoded = proof(addr, "/reflect");
    encoded.attack.url = encoded
        .attack
        .url
        .replace("{{xss_marker}}", "%7b%7bxss_marker%7D%7D");
    let report = run_proof(
        &scope(addr),
        &encoded,
        ProxyRoute::Direct(&Upstream::direct()),
        None,
        None,
    )
    .await?;
    assert_eq!(
        report.level,
        ProofLevel::L3Replayed,
        "{:?}",
        report.dismissal
    );

    let report = run_proof(
        &scope(addr),
        &proof(addr, "/safe"),
        ProxyRoute::Direct(&Upstream::direct()),
        None,
        None,
    )
    .await?;
    assert_eq!(report.level, ProofLevel::L1Claim);
    assert_eq!(
        report.dismissal,
        Some(DismissalReason::OracleFailedOnAttack)
    );
    // The escaped page still shows the payload: a body match alone would have passed.
    assert!(String::from_utf8_lossy(&report.attack.body).contains("onerror=x"));
    Ok(())
}

#[tokio::test]
async fn a_script_proof_without_the_marker_is_refused_before_sending() -> TestResult {
    let addr: SocketAddr = "127.0.0.1:9".parse()?;
    let mut bad = proof(addr, "/reflect");
    bad.attack = get(format!(
        "http://{addr}/reflect?q=%3Cscript%3Ealert(1)%3C/script%3E"
    ));
    let err = run_proof(
        &scope(addr),
        &bad,
        ProxyRoute::Direct(&Upstream::direct()),
        None,
        None,
    )
    .await;
    assert!(
        matches!(&err, Err(VerifyError::InvalidSpec(m)) if m.contains("{{xss_marker}}")),
        "{err:?}"
    );

    // Named but not called: a callback parameter would call it with nothing injected.
    let mut named = proof(addr, "/reflect");
    named.attack = get(format!("http://{addr}/jsonp?cb={{{{xss_marker}}}}"));
    let err = run_proof(
        &scope(addr),
        &named,
        ProxyRoute::Direct(&Upstream::direct()),
        None,
        None,
    )
    .await;
    assert!(matches!(err, Err(VerifyError::InvalidSpec(_))), "{err:?}");
    // A called marker elsewhere does not cover the bare one.
    named.attack = get(format!(
        "http://{addr}/jsonp?cb={{{{xss_marker}}}}&x={{{{xss_marker}}}}()"
    ));
    let err = run_proof(
        &scope(addr),
        &named,
        ProxyRoute::Direct(&Upstream::direct()),
        None,
        None,
    )
    .await;
    assert!(matches!(err, Err(VerifyError::InvalidSpec(_))), "{err:?}");

    let mut stray = proof(addr, "/reflect");
    stray.oracle = Oracle::Status { status: 200 };
    let err = run_proof(
        &scope(addr),
        &stray,
        ProxyRoute::Direct(&Upstream::direct()),
        None,
        None,
    )
    .await;
    assert!(matches!(err, Err(VerifyError::InvalidSpec(_))), "{err:?}");
    Ok(())
}

/// A compressed body is not the text a browser would run, so it proves nothing either way.
#[tokio::test]
async fn a_compressed_response_is_not_verified() -> TestResult {
    if find_chromium().is_none() {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    }
    let addr = app().await?;
    let result = run_proof(
        &scope(addr),
        &proof(addr, "/packed"),
        ProxyRoute::Direct(&Upstream::direct()),
        None,
        None,
    )
    .await;
    assert!(
        matches!(&result, Err(VerifyError::PolicyDenied(m)) if m.contains("compressed")),
        "{result:?}"
    );
    Ok(())
}

/// A page whose bug is in `/app.js`, which writes the query's `q` into the page as HTML.
/// `/app.js` counts how often it was sent, is gzipped, and is harmless once `fixed`.
struct DomApp {
    addr: SocketAddr,
    scripts_sent: Arc<AtomicUsize>,
    fixed: Arc<AtomicBool>,
}

async fn dom_app() -> Result<DomApp, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let app = DomApp {
        addr: listener.local_addr()?,
        scripts_sent: Arc::default(),
        fixed: Arc::default(),
    };
    let port = app.addr.port();
    let (sent, fixed) = (Arc::clone(&app.scripts_sent), Arc::clone(&app.fixed));
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = vec![0_u8; 8192];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let (kind, body) = if buf[..n].starts_with(b"GET /app.js ") {
                sent.fetch_add(1, Ordering::SeqCst);
                let write = if fixed.load(Ordering::SeqCst) {
                    "textContent"
                } else {
                    "innerHTML"
                };
                let script = format!(
                    "const d = document.createElement('div'); d.{write} = new URLSearchParams(location.search).get('q'); document.body.append(d);"
                );
                let mut gz =
                    flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                let _ = gz.write_all(script.as_bytes());
                (
                    "text/javascript\r\nContent-Encoding: gzip",
                    gz.finish().unwrap_or_default(),
                )
            } else {
                let from = if buf[..n].starts_with(b"GET /cross") {
                    format!("http://localhost:{port}")
                } else {
                    String::new()
                };
                (
                    "text/html",
                    format!("<!doctype html><body>Search<script src={from}/app.js></script>")
                        .into_bytes(),
                )
            };
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(&[head.as_bytes(), &body].concat()).await;
        }
    });
    Ok(app)
}

struct History {
    store: WorkspaceStore,
    blobs: BlobStore,
    dir: std::path::PathBuf,
}

impl History {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "penta-script-history-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        Ok(Self {
            store: WorkspaceStore::open_in_memory()?,
            blobs: BlobStore::open(dir.join("blobs"))?,
            dir,
        })
    }

    fn scripts(&self) -> Option<ScriptHistory<'_>> {
        Some(ScriptHistory {
            store: &self.store,
            blobs: &self.blobs,
        })
    }

    /// Fetch `/app.js` as Repeater does, into this History.
    async fn browse(&self, addr: SocketAddr) -> Result<i64, Box<dyn std::error::Error>> {
        let request = ReplayRequest {
            method: "GET".to_string(),
            url: format!("http://{addr}/app.js"),
            headers: Default::default(),
            body: Vec::new(),
        };
        let scope = scope(addr);
        let sent = replay_request(&request, &scope, &self.store, Some(&self.blobs), None);
        Ok(sent.await?.traffic_id)
    }

    /// A row for `/app.js` as `edit` leaves it, holding `body`.
    fn row(
        &self,
        addr: SocketAddr,
        body: &[u8],
        edit: impl FnOnce(&mut TrafficRecord),
    ) -> Result<i64, Box<dyn std::error::Error>> {
        let pin = domain::blobs::pin();
        let mut row = TrafficRecord {
            timestamp_ms: 1,
            method: "GET".to_string(),
            host: addr.to_string(),
            path: "/app.js".to_string(),
            status_code: 200,
            response_blob_hash: Some(self.blobs.put(body, &pin)?),
            request_headers_json: "[]".to_string(),
            response_headers_json: r#"[["content-type","text/javascript"]]"#.to_string(),
            scheme: domain::TrafficScheme::Http,
            tool: TrafficTool::Proxy,
            ..TrafficRecord::default()
        };
        edit(&mut row);
        Ok(self.store.record_traffic(&row)?)
    }
}

impl Drop for History {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

const SINK: &str = "const d = document.createElement('div'); d.innerHTML = new URLSearchParams(location.search).get('q'); document.body.append(d);";

#[tokio::test]
async fn a_dom_xss_in_a_recorded_script_is_verified_and_nothing_is_sent_for_it() -> TestResult {
    if find_chromium().is_none() {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    }
    let app = dom_app().await?;
    let (scope, proof) = (scope(app.addr), proof(app.addr, "/"));
    let history = History::new()?;
    let url = format!("http://{}/app.js", app.addr);

    // Never browsed: the script is refused, and the report says what to do.
    let report = run_proof(
        &scope,
        &proof,
        ProxyRoute::Direct(&Upstream::direct()),
        None,
        history.scripts(),
    )
    .await?;
    assert_eq!(
        report.dismissal,
        Some(DismissalReason::OracleFailedOnAttack)
    );
    assert_eq!(report.attack.scripts.refused, std::slice::from_ref(&url));
    assert!(
        report
            .scripts_note()
            .is_some_and(|note| note.contains("1 of the page's scripts"))
    );
    // Without a History it is as before.
    let report = run_proof(
        &scope,
        &proof,
        ProxyRoute::Direct(&Upstream::direct()),
        None,
        None,
    )
    .await?;
    assert_eq!(report.level, ProofLevel::L1Claim);
    assert_eq!(app.scripts_sent.load(Ordering::SeqCst), 0);

    let traffic_id = history.browse(app.addr).await?;
    for _ in 0..2 {
        let report = run_proof(
            &scope,
            &proof,
            ProxyRoute::Direct(&Upstream::direct()),
            None,
            history.scripts(),
        )
        .await?;
        assert_eq!(
            report.level,
            ProofLevel::L3Replayed,
            "{:?}",
            report.dismissal
        );
        let served = [ServedScript {
            url: url.clone(),
            traffic_id,
        }];
        let control = report.control.ok_or("no control")?;
        let replay = report.replay.ok_or("no replay")?;
        for seen in [&report.attack, &control, &replay] {
            assert_eq!(seen.scripts.served, served);
        }
        let kept: serde_json::Value = serde_json::from_slice(&replay.to_blob_json())?;
        assert_eq!(kept["scripts"]["served"][0]["url"], url);
        assert_eq!(kept["scripts"]["served"][0]["traffic_id"], traffic_id);
    }
    assert_eq!(
        app.scripts_sent.load(Ordering::SeqCst),
        1,
        "only the browse"
    );
    Ok(())
}

#[tokio::test]
async fn a_script_runs_only_as_the_target_sent_it() -> TestResult {
    if find_chromium().is_none() {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    }
    let app = dom_app().await?;
    let sink = SINK.as_bytes();
    let proof = proof(app.addr, "/");
    let withheld = b"[REDACTED: response body withheld, it could not be decoded after a vault secret was sent]";
    type Edit = fn(&mut TrafficRecord);
    let redacted = format!(
        "{SINK} window.cfg = {{ token: \"{}\" }};",
        protect::REDACTED_MARKER
    );
    let html: Edit = |r| {
        r.response_headers_json = r#"[["content-type","text/html; charset=utf-8"]]"#.to_string();
    };
    let elsewhere: Edit = |r| {
        r.request_headers_json = r#"[["Host","other.example"]]"#.to_string();
    };
    let refused: [(&str, &[u8], Edit); 14] = [
        (
            "a sign-in page",
            b"\n<!doctype html><title>Sign in</title>",
            html,
        ),
        (
            "a page that opens with a comment",
            b"<!-- app --><html></html>",
            html,
        ),
        ("an error in JSON", br#"{"error":"sign in"}"#, html),
        ("with a secret taken out", redacted.as_bytes(), |_| {}),
        ("imported", sink, |r| r.tool = TrafficTool::Import),
        ("made by the scanner", sink, |r| {
            r.tool = TrafficTool::Scanner
        }),
        ("another query", sink, |r| {
            r.path = "/app.js?v=2".to_string()
        }),
        ("a POST", sink, |r| r.method = "POST".to_string()),
        ("not a 200", sink, |r| r.status_code = 206),
        ("https", sink, |r| r.scheme = domain::TrafficScheme::Https),
        ("from another virtual host", sink, elsewhere),
        ("not kept", sink, |r| r.response_blob_hash = None),
        ("withheld", withheld, |_| {}),
        ("not finished", sink, |r| {
            r.state = domain::TrafficState::Interrupted
        }),
    ];
    for (name, body, edit) in refused {
        let history = History::new()?;
        history.row(app.addr, body, edit)?;
        let report = run_proof(
            &scope(app.addr),
            &proof,
            ProxyRoute::Direct(&Upstream::direct()),
            None,
            history.scripts(),
        )
        .await?;
        assert_eq!(report.level, ProofLevel::L1Claim, "{name}");
        assert_eq!(report.attack.scripts.refused.len(), 1, "{name}");
        assert!(report.attack.scripts.served.is_empty(), "{name}");
    }

    // One the operator or a rewrite rule changed is not what the target sent.
    let history = History::new()?;
    let changed = history.row(app.addr, sink, |_| {})?;
    history.store.set_traffic_provenance(
        changed,
        &domain::store::TrafficProvenance {
            edited: true,
            ..domain::store::TrafficProvenance::default()
        },
    )?;
    let report = run_proof(
        &scope(app.addr),
        &proof,
        ProxyRoute::Direct(&Upstream::direct()),
        None,
        history.scripts(),
    )
    .await?;
    assert_eq!(report.level, ProofLevel::L1Claim);

    // Some servers call a script HTML.
    let history = History::new()?;
    history.row(app.addr, sink, html)?;
    let report = run_proof(
        &scope(app.addr),
        &proof,
        ProxyRoute::Direct(&Upstream::direct()),
        None,
        history.scripts(),
    )
    .await?;
    assert_eq!(report.level, ProofLevel::L3Replayed);

    // The newest that counts is the one that runs.
    let history = History::new()?;
    history.row(app.addr, sink, |_| {})?;
    let newest = history.row(app.addr, b"/* harmless */", |_| {})?;
    history.row(app.addr, sink, |r| r.tool = TrafficTool::Import)?;
    let report = run_proof(
        &scope(app.addr),
        &proof,
        ProxyRoute::Direct(&Upstream::direct()),
        None,
        history.scripts(),
    )
    .await?;
    assert_eq!(report.level, ProofLevel::L1Claim);
    assert_eq!(report.attack.scripts.served[0].traffic_id, newest);

    // One another virtual host sent later does not hide it.
    let history = History::new()?;
    let own = format!(r#"[["host","{}"]]"#, app.addr);
    let sent = history.row(app.addr, sink, |r| r.request_headers_json.clone_from(&own))?;
    history.row(app.addr, b"/* harmless */", elsewhere)?;
    let report = run_proof(
        &scope(app.addr),
        &proof,
        ProxyRoute::Direct(&Upstream::direct()),
        None,
        history.scripts(),
    )
    .await?;
    assert_eq!(report.level, ProofLevel::L3Replayed);
    assert_eq!(report.attack.scripts.served[0].traffic_id, sent);

    // On another host: it runs when that host is in scope, and not when it is not.
    let proof = self::proof(app.addr, "/cross");
    let other = format!("localhost:{}", app.addr.port());
    let history = History::new()?;
    history.row(app.addr, sink, |r| r.host.clone_from(&other))?;
    for (allow, level) in [
        (vec![app.addr.to_string(), other], ProofLevel::L3Replayed),
        (vec![app.addr.to_string()], ProofLevel::L1Claim),
    ] {
        let scope = ScopePolicy::new(allow, vec![], true);
        let report = run_proof(
            &scope,
            &proof,
            ProxyRoute::Direct(&Upstream::direct()),
            None,
            history.scripts(),
        )
        .await?;
        assert_eq!(report.level, level, "{:?}", report.attack.scripts);
    }
    Ok(())
}

/// A retest must not call a finding fixed because the script that holds it is not there to run.
#[tokio::test]
async fn a_retest_without_the_scripts_of_the_proof_is_inconclusive() -> TestResult {
    if find_chromium().is_none() {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    }
    let app = dom_app().await?;
    let scope = scope(app.addr);
    let history = History::new()?;
    history.browse(app.addr).await?;
    let proof = proof(app.addr, "/");
    let report = run_proof(
        &scope,
        &proof,
        ProxyRoute::Direct(&Upstream::direct()),
        None,
        history.scripts(),
    )
    .await?;
    let control = report.control.ok_or("no control")?;
    let check = RetestCheck::new(proof, &control, &report.attack.scripts);
    let check: RetestCheck = serde_json::from_str(&serde_json::to_string(&check)?)?;

    let empty = History::new()?;
    let retest = run_retest(
        &scope,
        &check,
        ProxyRoute::Direct(&Upstream::direct()),
        None,
        empty.scripts(),
        &proxy::SessionRegistry::new(),
    )
    .await;
    assert_eq!(
        retest.verdict,
        RetestVerdict::Inconclusive,
        "{}",
        retest.summary
    );
    assert!(
        retest.summary.contains("not in History"),
        "{}",
        retest.summary
    );

    // The proof's own copy of the script shows neither that it is fixed nor that it is not.
    let retest = run_retest(
        &scope,
        &check,
        ProxyRoute::Direct(&Upstream::direct()),
        None,
        history.scripts(),
        &proxy::SessionRegistry::new(),
    )
    .await;
    assert_eq!(
        retest.verdict,
        RetestVerdict::Inconclusive,
        "{}",
        retest.summary
    );
    assert!(
        retest.summary.contains("at the proof"),
        "{}",
        retest.summary
    );

    history.browse(app.addr).await?;
    let retest = run_retest(
        &scope,
        &check,
        ProxyRoute::Direct(&Upstream::direct()),
        None,
        history.scripts(),
        &proxy::SessionRegistry::new(),
    )
    .await;
    assert_eq!(
        retest.verdict,
        RetestVerdict::StillVulnerable,
        "{}",
        retest.summary
    );

    // Asked for without the session, the script's address gives a sign-in page.
    history.row(app.addr, b"<!doctype html><title>Sign in</title>", |r| {
        r.response_headers_json = r#"[["content-type","text/html"]]"#.to_string();
    })?;
    let retest = run_retest(
        &scope,
        &check,
        ProxyRoute::Direct(&Upstream::direct()),
        None,
        history.scripts(),
        &proxy::SessionRegistry::new(),
    )
    .await;
    assert_eq!(
        retest.verdict,
        RetestVerdict::Inconclusive,
        "{}",
        retest.summary
    );

    app.fixed.store(true, Ordering::SeqCst);
    history.browse(app.addr).await?;
    let retest = run_retest(
        &scope,
        &check,
        ProxyRoute::Direct(&Upstream::direct()),
        None,
        history.scripts(),
        &proxy::SessionRegistry::new(),
    )
    .await;
    assert!(
        retest.summary.contains("History last recorded"),
        "{}",
        retest.summary
    );
    assert_eq!(retest.verdict, RetestVerdict::Fixed, "{}", retest.summary);
    Ok(())
}

/// A bug moved from the page into a script nobody recorded is not a fixed one.
#[tokio::test]
async fn a_retest_of_an_inline_bug_does_not_call_a_new_unseen_script_a_fix() -> TestResult {
    if find_chromium().is_none() {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    }
    let inline = app().await?;
    let moved = dom_app().await?;
    let empty = History::new()?;
    let report = run_proof(
        &scope(inline),
        &proof(inline, "/reflect"),
        ProxyRoute::Direct(&Upstream::direct()),
        None,
        empty.scripts(),
    )
    .await?;
    assert_eq!(report.level, ProofLevel::L3Replayed);
    assert_eq!(report.attack.scripts, PageScripts::default());

    // The page as it is after the move: its control still answers, its script is unknown.
    let after = proof(moved.addr, "/");
    let control = run_proof(
        &scope(moved.addr),
        &after,
        ProxyRoute::Direct(&Upstream::direct()),
        None,
        None,
    )
    .await?
    .attack;
    let check = RetestCheck::new(after, &control, &report.attack.scripts);
    let retest = run_retest(
        &scope(moved.addr),
        &check,
        ProxyRoute::Direct(&Upstream::direct()),
        None,
        empty.scripts(),
        &proxy::SessionRegistry::new(),
    )
    .await;
    assert_eq!(
        retest.verdict,
        RetestVerdict::Inconclusive,
        "{}",
        retest.summary
    );
    assert!(
        retest.summary.contains("not in History"),
        "{}",
        retest.summary
    );
    Ok(())
}
