//! The `script_executed` oracle of the proof gate, against a local app: a page that reflects
//! the payload as HTML is verified at L3, one that escapes it is dismissed, and a proof without
//! the marker is refused before anything is sent. The browser checks need a Chromium-family
//! browser and return early when none is installed.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use agent::{DismissalReason, Oracle, PocProof, PocRequest, ProofLevel, VerifyError, run_proof};
use policy::ScopePolicy;
use proxy::browser::find_chromium;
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
        method: "GET".to_string(),
        url,
        headers: BTreeMap::new(),
        body: None,
    }
}

fn proof(addr: SocketAddr, path: &str) -> PocProof {
    PocProof {
        attack: get(format!(
            "http://{addr}{path}?q=%3Cimg%20src%3Dx%20onerror%3D{{{{xss_marker}}}}()%3E"
        )),
        control: get(format!("http://{addr}{path}?q=shoes")),
        oracle: Oracle::ScriptExecuted,
        expected_control_status: None,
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

    let report = run_proof(&scope(addr), &proof(addr, "/reflect"), None, None).await?;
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
    let report = run_proof(&scope(addr), &encoded, None, None).await?;
    assert_eq!(
        report.level,
        ProofLevel::L3Replayed,
        "{:?}",
        report.dismissal
    );

    let report = run_proof(&scope(addr), &proof(addr, "/safe"), None, None).await?;
    assert_eq!(report.level, ProofLevel::L1Claim);
    assert_eq!(
        report.dismissal,
        Some(DismissalReason::OracleFailedOnAttack)
    );
    // The escaped page still shows the payload: a body match alone would have passed.
    assert!(String::from_utf8_lossy(&report.attack.body).contains("onerror=pnt_"));
    Ok(())
}

#[tokio::test]
async fn a_script_proof_without_the_marker_is_refused_before_sending() -> TestResult {
    let addr: SocketAddr = "127.0.0.1:9".parse()?;
    let mut bad = proof(addr, "/reflect");
    bad.attack = get(format!(
        "http://{addr}/reflect?q=%3Cscript%3Ealert(1)%3C/script%3E"
    ));
    let err = run_proof(&scope(addr), &bad, None, None).await;
    assert!(
        matches!(&err, Err(VerifyError::InvalidSpec(m)) if m.contains("{{xss_marker}}")),
        "{err:?}"
    );

    // Named but not called: a callback parameter would call it with nothing injected.
    let mut named = proof(addr, "/reflect");
    named.attack = get(format!("http://{addr}/jsonp?cb={{{{xss_marker}}}}"));
    let err = run_proof(&scope(addr), &named, None, None).await;
    assert!(matches!(err, Err(VerifyError::InvalidSpec(_))), "{err:?}");
    // A called marker elsewhere does not cover the bare one.
    named.attack = get(format!(
        "http://{addr}/jsonp?cb={{{{xss_marker}}}}&x={{{{xss_marker}}}}()"
    ));
    let err = run_proof(&scope(addr), &named, None, None).await;
    assert!(matches!(err, Err(VerifyError::InvalidSpec(_))), "{err:?}");

    let mut stray = proof(addr, "/reflect");
    stray.oracle = Oracle::Status { status: 200 };
    let err = run_proof(&scope(addr), &stray, None, None).await;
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
    let result = run_proof(&scope(addr), &proof(addr, "/packed"), None, None).await;
    assert!(
        matches!(&result, Err(VerifyError::PolicyDenied(m)) if m.contains("compressed")),
        "{result:?}"
    );
    Ok(())
}
