//! The offline browser behind the proof gate's `script_executed` oracle: it runs a recorded
//! page's own HTML, reports a call to the named function, and reaches no network at all.
//! Needs a Chromium-family browser; each test returns early when none is installed.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use proxy::browser::{OfflineRenderer, RecordedPage, find_chromium};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, UdpSocket};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const TIMEOUT: Duration = Duration::from_secs(10);

fn html() -> Vec<(String, String)> {
    vec![(
        "content-type".to_string(),
        "text/html; charset=utf-8".to_string(),
    )]
}

async fn calls(renderer: &OfflineRenderer, body: &str) -> Result<bool, Box<dyn std::error::Error>> {
    answer(renderer, 200, &html(), body).await
}

async fn answer(
    renderer: &OfflineRenderer,
    status: u16,
    headers: &[(String, String)],
    body: &str,
) -> Result<bool, Box<dyn std::error::Error>> {
    Ok(renderer
        .page_calls(
            RecordedPage {
                url: "http://victim.test/search?q=x",
                status,
                headers,
                body: body.as_bytes(),
            },
            "pnt_abc123",
            TIMEOUT,
        )
        .await?)
}

fn header(name: &str, value: &str) -> (String, String) {
    (name.to_string(), value.to_string())
}

#[tokio::test]
async fn script_outside_the_sites_origin_does_not_count() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let renderer = OfflineRenderer::launch(&chrome).await?;
    let data_frame = "<iframe src=\"data:text/html,<script>pnt_abc123()</script>\"></iframe>";
    assert!(!calls(&renderer, data_frame).await?);
    let sandboxed = [
        header("content-type", "text/html"),
        header("content-security-policy", "sandbox allow-scripts"),
    ];
    assert!(!answer(&renderer, 200, &sandboxed, "<script>pnt_abc123()</script>").await?);
    // The page cannot change the origin the call reports, either way.
    let own_origin =
        "<script>var origin = 'https://api.example';</script><script>pnt_abc123()</script>";
    assert!(calls(&renderer, own_origin).await?);
    let forged = "<iframe src=\"data:text/html,<script>self.origin='http://victim.test';pnt_abc123()</script>\"></iframe>";
    assert!(!calls(&renderer, forged).await?);
    renderer.close().await;
    Ok(())
}

#[tokio::test]
async fn answers_a_browser_does_not_render_are_false_at_once() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let renderer = OfflineRenderer::launch(&chrome).await?;
    let started = std::time::Instant::now();
    let payload = "<script>pnt_abc123()</script>";
    let redirect = [html()[0].clone(), header("location", "/elsewhere")];
    assert!(!answer(&renderer, 302, &redirect, payload).await?);
    assert!(!answer(&renderer, 204, &html(), payload).await?);
    let download = [
        html()[0].clone(),
        header("content-disposition", "attachment; filename=a.html"),
    ];
    assert!(!answer(&renderer, 200, &download, payload).await?);
    let json = [header("content-type", "application/json")];
    assert!(!answer(&renderer, 200, &json, payload).await?);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    // Types a browser may still render are loaded, and of two types the last one counts.
    for kind in ["text/xsl", "*/*", "html", "application/json, text/html"] {
        let headers = [header("content-type", kind)];
        assert!(answer(&renderer, 200, &headers, payload).await?, "{kind}");
    }
    let twice = [
        header("content-type", "application/json"),
        header("content-type", "text/html"),
    ];
    assert!(answer(&renderer, 200, &twice, payload).await?);
    renderer.close().await;
    Ok(())
}

#[tokio::test]
async fn a_page_that_never_finishes_loading_is_an_error_not_a_false() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let renderer = OfflineRenderer::launch(&chrome).await?;
    let busy = "<script>while (true) {}</script><img src=x onerror=pnt_abc123()>";
    let result = renderer
        .page_calls(
            RecordedPage {
                url: "http://victim.test/",
                status: 200,
                headers: &html(),
                body: busy.as_bytes(),
            },
            "pnt_abc123",
            Duration::from_secs(2),
        )
        .await;
    assert!(result.is_err(), "{result:?}");
    renderer.close().await;
    Ok(())
}

#[tokio::test]
async fn injected_script_is_seen_and_echoed_text_is_not() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let renderer = OfflineRenderer::launch(&chrome).await?;
    // The payload the oracle's guide shows: an image whose request is refused fires onerror.
    // It runs even with a status a browser still renders.
    assert!(answer(&renderer, 404, &html(), "<img src=x onerror=pnt_abc123()>").await?);
    assert!(calls(&renderer, "<p><img src=x onerror=pnt_abc123()></p>").await?);
    // A dialog before the call does not hold the page.
    assert!(calls(&renderer, "<script>alert(1); pnt_abc123()</script>").await?);
    // A callback handed data is the page's own call, not injected script.
    assert!(!calls(&renderer, "<script>pnt_abc123({\"items\": []})</script>").await?);
    // Escaped, the same payload is text.
    assert!(!calls(&renderer, "<p>&lt;img src=x onerror=pnt_abc123()&gt;</p>").await?);
    // Another name is not the one asked for.
    assert!(!calls(&renderer, "<script>pnt_other()</script>").await?);
    renderer.close().await;
    Ok(())
}

#[tokio::test]
async fn a_content_security_policy_on_the_response_is_kept() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let renderer = OfflineRenderer::launch(&chrome).await?;
    let mut headers = html();
    headers.push((
        "content-security-policy".to_string(),
        "script-src 'none'".to_string(),
    ));
    let ran = renderer
        .page_calls(
            RecordedPage {
                url: "http://victim.test/",
                status: 200,
                headers: &headers,
                body: b"<img src=x onerror=pnt_abc123()>",
            },
            "pnt_abc123",
            TIMEOUT,
        )
        .await?;
    assert!(
        !ran,
        "the CSP blocks inline handlers, so the payload must not run"
    );
    renderer.close().await;
    Ok(())
}

#[tokio::test]
async fn the_page_reaches_no_network() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let seen = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0_u8; 1024];
            let _ = stream.read(&mut buf).await;
        }
    });
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let udp_port = udp.local_addr()?.port();
    let datagrams = Arc::new(AtomicUsize::new(0));
    let udp_counter = Arc::clone(&datagrams);
    tokio::spawn(async move {
        let mut buf = [0_u8; 2048];
        while udp.recv_from(&mut buf).await.is_ok() {
            udp_counter.fetch_add(1, Ordering::SeqCst);
        }
    });
    let renderer = OfflineRenderer::launch(&chrome).await?;
    let body = format!(
        r#"<img src="http://{addr}/img">
<script src="http://{addr}/script.js"></script>
<link rel="stylesheet" href="http://{addr}/style.css">
<iframe src="http://{addr}/frame"></iframe>
<script>
  fetch("http://{addr}/fetch").catch(() => {{}});
  try {{ new WebSocket("ws://{addr}/ws"); }} catch (e) {{}}
  navigator.sendBeacon && navigator.sendBeacon("http://{addr}/beacon", "x");
  const pc = new RTCPeerConnection({{ iceServers: [
    {{ urls: "stun:127.0.0.1:{udp_port}" }},
    {{ urls: "turn:127.0.0.1:{udp_port}", username: "leak", credential: "x" }},
  ] }});
  pc.createDataChannel("x");
  pc.createOffer().then((o) => pc.setLocalDescription(o));
</script>"#
    );
    let ran = renderer
        .page_calls(
            RecordedPage {
                url: &format!("http://{addr}/page"),
                status: 200,
                headers: &html(),
                body: body.as_bytes(),
            },
            "pnt_abc123",
            TIMEOUT,
        )
        .await?;
    assert!(!ran);
    // Late connections would show up here.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        seen.load(Ordering::SeqCst),
        0,
        "the page reached the network"
    );
    assert_eq!(datagrams.load(Ordering::SeqCst), 0, "the page sent UDP");
    renderer.close().await;
    Ok(())
}
