//! The offline browser behind the proof gate's `script_executed` oracle: it runs a recorded
//! page's own HTML, reports a call to the named function, and reaches no network at all.
//! Needs a Chromium-family browser; each test returns early when none is installed.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use proxy::browser::{OfflineRenderer, RecordedPage, RecordedScript, ScriptSource, find_chromium};
use proxy::websocket::{WsFrameDecoder, encode_ws_frame};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const TIMEOUT: Duration = Duration::from_secs(10);

fn html() -> Vec<(String, String)> {
    vec![(
        "content-type".to_string(),
        "text/html; charset=utf-8".to_string(),
    )]
}

async fn calls(
    renderer: &mut OfflineRenderer,
    body: &str,
) -> Result<bool, Box<dyn std::error::Error>> {
    answer(renderer, 200, &html(), body).await
}

/// A stand-in for Chrome, as a shell script in `dir`: it runs `chrome` with `dir` as `HOME`,
/// after writing down its process id and arguments and running `edit` over them.
#[cfg(unix)]
fn stand_in(dir: &Path, chrome: &Path, edit: &str) -> std::io::Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(dir.join("home"))?;
    let script = dir.join("chrome");
    let (dir, chrome) = (dir.display(), chrome.display());
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\nexport HOME='{dir}/home' CFFIXED_USER_HOME='{dir}/home'\n\
             echo $$ > '{dir}/pid'\nprintf '%s\\n' \"$@\" > '{dir}/args'\n{edit}\n\
             exec '{chrome}' \"$@\"\n"
        ),
    )?;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700))?;
    Ok(script)
}

/// A folder of the test's own. Chrome's helpers outlive it briefly and may still write under the
/// `HOME` given to them, so removing it is tried more than once.
#[cfg(unix)]
struct Scratch(tempfile::TempDir);

#[cfg(unix)]
impl Scratch {
    fn new(name: &str) -> std::io::Result<Self> {
        Ok(Self(tempfile::Builder::new().prefix(name).tempdir()?))
    }
}

#[cfg(unix)]
impl std::ops::Deref for Scratch {
    type Target = Path;

    fn deref(&self) -> &Path {
        self.0.path()
    }
}

#[cfg(unix)]
impl Drop for Scratch {
    fn drop(&mut self) {
        for _ in 0..10 {
            let _ = std::fs::remove_dir_all(self.0.path());
            std::thread::sleep(Duration::from_millis(300));
            if !self.0.path().exists() {
                return;
            }
        }
    }
}

#[cfg(unix)]
fn files_named(dir: &Path, part: &str, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if entry.file_name().to_string_lossy().contains(part) {
            found.push(path.clone());
        }
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            files_named(&path, part, found);
        }
    }
}

async fn answer(
    renderer: &mut OfflineRenderer,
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
            None,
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
    let mut renderer = OfflineRenderer::launch(&chrome).await?;
    let data_frame = "<iframe src=\"data:text/html,<script>pnt_abc123()</script>\"></iframe>";
    assert!(!calls(&mut renderer, data_frame).await?);
    let boxed = "<iframe sandbox=\"allow-scripts\" srcdoc=\"<script>pnt_abc123();pnt_abc123_seen('http://victim.test')</script>\"></iframe>";
    assert!(!calls(&mut renderer, boxed).await?);
    let sandboxed = [
        header("content-type", "text/html"),
        header("content-security-policy", "sandbox allow-scripts"),
    ];
    assert!(
        !answer(
            &mut renderer,
            200,
            &sandboxed,
            "<script>pnt_abc123()</script>"
        )
        .await?
    );
    // The page cannot change the origin the call reports, either way.
    let own_origin =
        "<script>var origin = 'https://api.example';</script><script>pnt_abc123()</script>";
    assert!(calls(&mut renderer, own_origin).await?);
    // Frames that take the site's origin are the site's script.
    let srcdoc = "<iframe srcdoc=\"<script>pnt_abc123()</script>\"></iframe>";
    assert!(calls(&mut renderer, srcdoc).await?);
    let blank = "<iframe></iframe><script>const d = frames[0].document; const s = d.createElement('script'); s.textContent = 'pnt_abc123()'; d.body.append(s);</script>";
    assert!(calls(&mut renderer, blank).await?);
    let forged = "<iframe src=\"data:text/html,<script>self.origin='http://victim.test';pnt_abc123()</script>\"></iframe>";
    assert!(!calls(&mut renderer, forged).await?);
    // Nor can a frame name the site's origin to the binding itself.
    let direct = "<iframe src=\"data:text/html,<script>pnt_abc123_seen('http://victim.test')</script>\"></iframe>";
    assert!(!calls(&mut renderer, direct).await?);
    let named = "<script>pnt_abc123_seen('http://victim.test')</script>";
    assert!(!answer(&mut renderer, 200, &sandboxed, named).await?);
    renderer.close().await;
    Ok(())
}

#[tokio::test]
async fn answers_a_browser_does_not_render_are_false_at_once() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let mut renderer = OfflineRenderer::launch(&chrome).await?;
    let started = std::time::Instant::now();
    let payload = "<script>pnt_abc123()</script>";
    let redirect = [html()[0].clone(), header("location", "/elsewhere")];
    assert!(!answer(&mut renderer, 302, &redirect, payload).await?);
    assert!(!answer(&mut renderer, 204, &html(), payload).await?);
    let download = [
        html()[0].clone(),
        header("content-disposition", "attachment; filename=a.html"),
    ];
    assert!(!answer(&mut renderer, 200, &download, payload).await?);
    let json = [header("content-type", "application/json")];
    assert!(!answer(&mut renderer, 200, &json, payload).await?);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    // Types a browser may still render are loaded, and of two types the last one counts.
    for kind in ["text/xsl", "*/*", "html", "application/json, text/html"] {
        let headers = [header("content-type", kind)];
        assert!(
            answer(&mut renderer, 200, &headers, payload).await?,
            "{kind}"
        );
    }
    let twice = [
        header("content-type", "application/json"),
        header("content-type", "text/html"),
    ];
    assert!(answer(&mut renderer, 200, &twice, payload).await?);
    renderer.close().await;
    Ok(())
}

#[tokio::test]
async fn a_page_that_never_finishes_loading_is_an_error_not_a_false() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let mut renderer = OfflineRenderer::launch(&chrome).await?;
    let busy = "<script>while (true) {}</script><img src=x onerror=pnt_abc123()>";
    let result = renderer
        .page_calls(
            RecordedPage {
                url: "http://victim.test/",
                status: 200,
                headers: &html(),
                body: busy.as_bytes(),
            },
            None,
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
    let mut renderer = OfflineRenderer::launch(&chrome).await?;
    // The payload the oracle's guide shows: an image whose request is refused fires onerror.
    // It runs even with a status a browser still renders.
    assert!(
        answer(
            &mut renderer,
            404,
            &html(),
            "<img src=x onerror=pnt_abc123()>"
        )
        .await?
    );
    assert!(calls(&mut renderer, "<p><img src=x onerror=pnt_abc123()></p>").await?);
    // A dialog before the call does not hold the page.
    assert!(calls(&mut renderer, "<script>alert(1); pnt_abc123()</script>").await?);
    // A callback handed data is the page's own call, not injected script.
    assert!(
        !calls(
            &mut renderer,
            "<script>pnt_abc123({\"items\": []})</script>"
        )
        .await?
    );
    // Escaped, the same payload is text.
    assert!(
        !calls(
            &mut renderer,
            "<p>&lt;img src=x onerror=pnt_abc123()&gt;</p>"
        )
        .await?
    );
    // Another name is not the one asked for.
    assert!(!calls(&mut renderer, "<script>pnt_other()</script>").await?);
    renderer.close().await;
    Ok(())
}

#[tokio::test]
async fn a_content_security_policy_on_the_response_is_kept() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let mut renderer = OfflineRenderer::launch(&chrome).await?;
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
            None,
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
    let mut renderer = OfflineRenderer::launch(&chrome).await?;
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
            None,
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

/// Chrome upgrades an ordinary host name on port 80 to HTTPS unless told not to, which would
/// move the page out of the attack's origin.
#[tokio::test]
async fn a_port_80_host_keeps_its_http_origin() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let mut renderer = OfflineRenderer::launch(&chrome).await?;
    for url in [
        "http://app.example.com/a",
        "http://testphp.vulnweb.com/a",
        // A top-level domain browsers preload HSTS for.
        "http://app.example.dev/a",
    ] {
        let ran = renderer
            .page_calls(
                RecordedPage {
                    url,
                    status: 200,
                    headers: &html(),
                    body: b"<script>pnt_abc123()</script>",
                },
                None,
                "pnt_abc123",
                TIMEOUT,
            )
            .await?;
        assert!(ran, "{url}");
    }
    renderer.close().await;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn a_page_cannot_write_a_file_to_the_machine() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let dir = Scratch::new("download")?;
    let mut renderer = OfflineRenderer::launch(&stand_in(&dir, &chrome, "")?).await?;
    // From the page itself, from a window it opens and from a link into a new tab.
    let body = r#"<body><script>
      const save = (doc, name, target) => {
        const a = doc.createElement("a");
        a.href = URL.createObjectURL(new Blob(["echo owned"]));
        a.download = name;
        a.target = target;
        doc.body.append(a);
        a.click();
      };
      save(document, "penta_probe.command", "");
      save(document, "penta_probe.txt", "");
      save(document, "penta_probe_tab.command", "_blank");
      const opened = window.open("about:blank");
      if (opened) save(opened.document, "penta_probe_popup.command", "");
    </script>"#;
    assert!(!calls(&mut renderer, body).await?);
    // A download is written after the page settles; look while the browser is still running.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let mut written = Vec::new();
    files_named(&dir.join("home"), "penta_probe", &mut written);
    files_named(&dir.join("home"), ".crdownload", &mut written);
    renderer.close().await;
    assert!(written.is_empty(), "{written:?}");
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn the_deadline_holds_and_stops_the_browser_however_much_a_page_logs() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let dir = Scratch::new("flood")?;
    let script = stand_in(&dir, &chrome, "")?;
    // Before its load event and after it.
    for body in [
        "<script>for (;;) console.log('x')</script>",
        "<script>addEventListener('load', () => setTimeout(() => { for (;;) console.log('x') }, 10))</script>",
    ] {
        let mut renderer = OfflineRenderer::launch(&script).await?;
        let page = RecordedPage {
            url: "http://victim.test/",
            status: 200,
            headers: &html(),
            body: body.as_bytes(),
        };
        let started = std::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(20),
            renderer.page_calls(page, None, "pnt_abc123", Duration::from_secs(4)),
        )
        .await
        .map_err(|_| "the deadline did not hold")?;
        assert!(started.elapsed() < Duration::from_secs(8), "{body}");
        assert!(!matches!(result, Ok(true)), "{body}: {result:?}");
        if result.is_err() {
            let pid = std::fs::read_to_string(dir.join("pid"))?;
            let alive = std::process::Command::new("kill")
                .args(["-0", pid.trim()])
                .stderr(std::process::Stdio::null())
                .status()?
                .success();
            assert!(!alive, "the browser outlived the deadline");
        }
        renderer.close().await;
    }
    // More events than are kept: a call among the lost ones would be missed, so there is no "no".
    let mut renderer = OfflineRenderer::launch(&script).await?;
    let burst = "<script>const q = '?' + 'x'.repeat(1e6); for (let i = 0; i < 100; i++) fetch('/a' + q)</script>";
    let result = calls(&mut renderer, burst).await;
    assert!(result.is_err(), "{result:?}");
    renderer.close().await;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn closing_removes_the_browser_profile() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let dir = Scratch::new("profile")?;
    let renderer = OfflineRenderer::launch(&stand_in(&dir, &chrome, "")?).await?;
    let args = std::fs::read_to_string(dir.join("args"))?;
    let profile = args
        .lines()
        .find_map(|a| a.strip_prefix("--user-data-dir="))
        .map(PathBuf::from)
        .ok_or("no profile argument")?;
    assert!(profile.is_dir());
    renderer.close().await;
    assert!(!profile.exists(), "{}", profile.display());
    Ok(())
}

/// Run by the next test, which kills it: a renderer left open.
#[cfg(unix)]
#[tokio::test]
#[ignore = "the child of the test below"]
async fn renderer_left_open() -> TestResult {
    let dir = PathBuf::from(std::env::var("PENTA_RENDERER_TEST_DIR")?);
    let chrome = find_chromium().ok_or("no browser")?;
    let _renderer = OfflineRenderer::launch(&stand_in(&dir, &chrome, "")?).await?;
    std::fs::write(dir.join("open"), "")?;
    tokio::time::sleep(Duration::from_secs(60)).await;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn a_killed_process_leaves_no_browser_and_no_profile() -> TestResult {
    if find_chromium().is_none() {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    }
    let dir = Scratch::new("killed")?;
    let mut child = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", "offline_render::renderer_left_open", "--ignored"])
        .env("PENTA_RENDERER_TEST_DIR", &*dir)
        .stdout(std::process::Stdio::null())
        .spawn()?;
    let mut opened = false;
    for _ in 0..300 {
        opened = dir.join("open").exists();
        if opened || child.try_wait()?.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    child.kill()?;
    child.wait()?;
    assert!(opened, "the browser did not start");

    let args = std::fs::read_to_string(dir.join("args"))?;
    let profile = args
        .lines()
        .find_map(|a| a.strip_prefix("--user-data-dir="))
        .ok_or("no profile argument")?;
    let running = || -> std::io::Result<bool> {
        let ps = std::process::Command::new("ps")
            .args(["-axww", "-o", "args="])
            .output()?;
        Ok(String::from_utf8_lossy(&ps.stdout).contains(&format!("--user-data-dir={profile}")))
    };
    for _ in 0..100 {
        if !Path::new(profile).exists() && !running()? {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(format!(
        "10 s after the kill: browser running {}, {profile} there {}",
        running()?,
        Path::new(profile).exists()
    )
    .into())
}

/// The dead proxy is replaced by a listener the browser can reach, so only the refusal at the
/// DevTools layer stands between the page's requests and it.
#[cfg(unix)]
#[tokio::test]
async fn a_request_the_page_makes_is_refused_not_continued() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0_u8; 1024];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            if let Ok(mut log) = log.lock() {
                log.push(String::from_utf8_lossy(&buf[..n]).into_owned());
            }
        }
    });
    let dir = Scratch::new("refused")?;
    let edit = format!(
        "for a; do shift; case \"$a\" in --proxy-server=*) a=--proxy-server=http://127.0.0.1:{port};; \
         --host-resolver-rules=*) a=\"$a, EXCLUDE 127.0.0.1\";; esac; set -- \"$@\" \"$a\"; done"
    );
    let mut renderer = OfflineRenderer::launch(&stand_in(&dir, &chrome, &edit)?).await?;
    let body = r#"<img src="http://victim.test/leak-img"><iframe src="http://victim.test/leak-frame"></iframe>
      <script>fetch("/leak-fetch").catch(() => {})</script>"#;
    assert!(!calls(&mut renderer, body).await?);
    renderer.close().await;
    let leaked: Vec<String> = seen
        .lock()
        .map_err(|_| "poisoned")?
        .iter()
        .filter(|r| r.contains("leak"))
        .cloned()
        .collect();
    assert!(leaked.is_empty(), "{leaked:?}");
    Ok(())
}

/// The browser end of the DevTools protocol, played by the test so that what arrives, and when,
/// is fixed: a stand-in for Chrome only names `script`'s port as its own. `script` is asked about
/// each call, with the session of the page it belongs to, and returns the events to send before
/// the answer and how long to hold the answer.
#[cfg(unix)]
async fn scripted_browser(
    name: &str,
    mut script: impl FnMut(&str, &str) -> (Vec<Value>, Duration) + Send + 'static,
) -> Result<(OfflineRenderer, Scratch), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut buf = vec![0_u8; 64 * 1024];
        let _ = stream.read(&mut buf).await;
        let _ = stream.write_all(b"HTTP/1.1 101 Switching\r\n\r\n").await;
        let mut decoder = WsFrameDecoder::with_limits(1 << 20, 1 << 20);
        let mut pages = 0;
        while let Ok(n) = stream.read(&mut buf).await
            && n > 0
            && let Ok(frames) = decoder.push_and_drain(&buf[..n])
        {
            for frame in frames {
                let Ok(call) = serde_json::from_slice::<Value>(&frame.payload) else {
                    continue;
                };
                let method = call["method"].as_str().unwrap_or_default();
                let result = match method {
                    "Target.createTarget" => json!({ "targetId": "t" }),
                    "Target.attachToTarget" => {
                        pages += 1;
                        json!({ "sessionId": format!("s{pages}") })
                    }
                    _ => json!({}),
                };
                let (mut out, hold) = script(method, call["sessionId"].as_str().unwrap_or(""));
                if hold.is_zero() {
                    out.push(json!({ "id": call["id"], "result": result }));
                }
                let mut wire = Vec::new();
                for message in &out {
                    let text = message.to_string();
                    wire.extend(encode_ws_frame(true, 0, 0x1, None, text.as_bytes()));
                }
                let _ = stream.write_all(&wire).await;
                if !hold.is_zero() {
                    tokio::time::sleep(hold).await;
                    let text = json!({ "id": call["id"], "result": result }).to_string();
                    let answer = encode_ws_frame(true, 0, 0x1, None, text.as_bytes());
                    let _ = stream.write_all(&answer).await;
                }
            }
        }
    });
    let dir = Scratch::new(name)?;
    let chrome = dir.join("chrome");
    std::fs::write(
        &chrome,
        format!(
            "#!/bin/sh\nfor a; do case \"$a\" in --user-data-dir=*) \
             printf '{port}\\n/devtools\\n' > \"${{a#*=}}/DevToolsActivePort\";; esac; done\n\
             exec sleep 1\n"
        ),
    )?;
    std::fs::set_permissions(&chrome, std::fs::Permissions::from_mode(0o700))?;
    Ok((OfflineRenderer::launch(&chrome).await?, dir))
}

#[cfg(unix)]
fn event(session: &str, method: &str, params: Value) -> Value {
    json!({ "sessionId": session, "method": method, "params": params })
}

/// Script context 1 comes into being in `origin`.
#[cfg(unix)]
fn context(session: &str, origin: &str) -> Value {
    let params = json!({ "context": { "id": 1, "origin": origin } });
    event(session, "Runtime.executionContextCreated", params)
}

/// Context 1 calls the function, passing `padding` bytes.
#[cfg(unix)]
fn called(session: &str, padding: usize) -> Value {
    let params = json!({
        "name": "pnt_abc123_seen", "executionContextId": 1, "payload": "x".repeat(padding)
    });
    event(session, "Runtime.bindingCalled", params)
}

#[cfg(unix)]
fn loaded(session: &str) -> Value {
    event(session, "Page.loadEventFired", json!({}))
}

#[cfg(unix)]
fn noise(session: &str, padding: usize) -> Value {
    let params = json!({ "padding": "x".repeat(padding) });
    event(session, "Network.loadingFinished", params)
}

#[cfg(unix)]
const SITE: &str = "http://victim.test";

/// A page that loads and then opens a dialog, whose answer the browser holds for `hold` after
/// sending `then`: what arrives meanwhile waits to be handled.
#[cfg(unix)]
async fn stalled(
    name: &str,
    hold: Duration,
    then: Vec<Value>,
) -> Result<Result<bool, String>, Box<dyn std::error::Error>> {
    let mut then = Some(then);
    let (mut renderer, _dir) = scripted_browser(name, move |method, session| match method {
        "Page.navigate" => (
            vec![
                context(session, SITE),
                loaded(session),
                event(session, "Page.javascriptDialogOpening", json!({})),
            ],
            Duration::ZERO,
        ),
        "Page.handleJavaScriptDialog" => (then.take().unwrap_or_default(), hold),
        _ => (Vec::new(), Duration::ZERO),
    })
    .await?;
    let result = calls(&mut renderer, "").await.map_err(|e| e.to_string());
    renderer.close().await;
    Ok(result)
}

#[cfg(unix)]
#[tokio::test]
async fn a_call_waiting_to_be_handled_when_the_settling_time_ends_still_counts() -> TestResult {
    // The answer comes after the second the page is given; the call arrived within it.
    let result = stalled("settle", Duration::from_millis(1500), vec![called("s1", 0)]).await?;
    assert_eq!(result, Ok(true));
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn the_event_queue_holds_no_more_than_its_count() -> TestResult {
    let mut flood: Vec<Value> = (0..9000).map(|_| noise("s1", 0)).collect();
    flood.push(called("s1", 0));
    let result = stalled("count", Duration::from_millis(500), flood).await?;
    assert!(
        matches!(&result, Err(e) if e.contains("more events")),
        "{result:?}"
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn the_event_queue_holds_no_more_than_its_bytes() -> TestResult {
    let big = 22 << 20;
    let flood = vec![noise("s1", big), noise("s1", big), called("s1", big)];
    let result = stalled("bytes", Duration::from_millis(500), flood).await?;
    assert!(
        matches!(&result, Err(e) if e.contains("more events")),
        "{result:?}"
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn a_context_that_returns_in_another_origin_no_longer_counts() -> TestResult {
    let (mut renderer, _dir) = scripted_browser("context", |method, session| {
        let events = if method == "Page.navigate" {
            vec![
                context(session, SITE),
                context(session, "://"),
                called(session, 0),
                loaded(session),
            ]
        } else {
            Vec::new()
        };
        (events, Duration::ZERO)
    })
    .await?;
    assert!(!calls(&mut renderer, "").await?);
    renderer.close().await;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn what_one_page_left_queued_does_not_crowd_out_the_next() -> TestResult {
    let (mut renderer, _dir) = scripted_browser("leftover", |method, session| {
        let events = match (method, session) {
            // The first page answers at its call, with a full queue behind it.
            ("Page.navigate", "s1") => [context(session, SITE), called(session, 0)]
                .into_iter()
                .chain((0..9000).map(|_| noise(session, 0)))
                .collect(),
            // The second page's events arrive while it is still being set up.
            ("Fetch.enable", "s2") => vec![context(session, SITE), called(session, 0)],
            _ => Vec::new(),
        };
        (events, Duration::ZERO)
    })
    .await?;
    assert!(calls(&mut renderer, "").await?);
    assert!(calls(&mut renderer, "").await?);
    renderer.close().await;
    Ok(())
}

/// Scripts by address, and every address asked for.
#[derive(Default)]
struct Scripts {
    held: Vec<(String, String)>,
    asked: Mutex<Vec<String>>,
}

impl Scripts {
    fn asked(&self) -> Vec<String> {
        std::mem::take(&mut self.asked.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

impl ScriptSource for Scripts {
    fn script(&self, url: &str) -> Result<Option<RecordedScript>, String> {
        self.asked
            .lock()
            .map_err(|e| e.to_string())?
            .push(url.to_string());
        Ok(self
            .held
            .iter()
            .find(|(held, _)| held == url)
            .map(|(_, body)| RecordedScript {
                headers: vec![
                    header("content-type", "text/javascript"),
                    header("cache-control", "max-age=3600"),
                    header("content-encoding", "gzip"),
                ],
                body: body.clone().into_bytes(),
            }))
    }
}

/// A sink as a bundle has it: it writes the query's `q` into the page as HTML.
const SINK: &str = "const d = document.createElement('div'); d.innerHTML = new URLSearchParams(location.search).get('q'); document.body.append(d);";

async fn dom_page(
    renderer: &mut OfflineRenderer,
    origin: &str,
    headers: &[(String, String)],
    body: &str,
    scripts: Option<&Scripts>,
) -> Result<bool, Box<dyn std::error::Error>> {
    Ok(renderer
        .page_calls(
            RecordedPage {
                url: &format!("{origin}/?q=%3Cimg%20src%3Dx%20onerror%3Dpnt_abc123()%3E"),
                status: 200,
                headers,
                body: body.as_bytes(),
            },
            scripts.map(|scripts| scripts as &dyn ScriptSource),
            "pnt_abc123",
            TIMEOUT,
        )
        .await?)
}

#[tokio::test]
async fn a_page_runs_the_scripts_it_is_given_and_no_others() -> TestResult {
    let Some(chrome) = find_chromium() else {
        eprintln!("no Chromium-family browser installed; skipping");
        return Ok(());
    };
    // The page's own address is live, so a request that got out would be seen.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let seen = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&seen);
    tokio::spawn(async move {
        while listener.accept().await.is_ok() {
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });
    let app = format!("{origin}/app.js?v=1");
    let mut renderer = OfflineRenderer::launch(&chrome).await?;
    let page = "<body><script src=\"/app.js?v=1\"></script>";

    assert!(!dom_page(&mut renderer, &origin, &html(), page, None).await?);
    let other = Scripts {
        held: vec![(format!("{origin}/app.js?v=2"), SINK.to_string())],
        ..Scripts::default()
    };
    assert!(!dom_page(&mut renderer, &origin, &html(), page, Some(&other)).await?);
    assert_eq!(other.asked(), std::slice::from_ref(&app));

    let held = Scripts {
        held: vec![(app.clone(), SINK.to_string())],
        ..Scripts::default()
    };
    // Twice: the browser must not keep the script and run it unasked.
    for _ in 0..2 {
        assert!(dom_page(&mut renderer, &origin, &html(), page, Some(&held)).await?);
        assert_eq!(held.asked(), std::slice::from_ref(&app));
    }

    // The page's policy decides which scripts may load.
    let mut forbids = html();
    forbids.push(header(
        "content-security-policy",
        "script-src https://cdn.example 'unsafe-inline'",
    ));
    assert!(!dom_page(&mut renderer, &origin, &forbids, page, Some(&held)).await?);
    assert!(held.asked().is_empty());

    // Only scripts are asked for, whatever else the page or a script it was given loads.
    let loader =
        "for (const [tag, at] of [['link', '/style.css'], ['iframe', '/frame'], ['img', '/img']]) {
        const e = document.createElement(tag); e.rel = 'stylesheet';
        e[tag === 'link' ? 'href' : 'src'] = at; document.body.append(e);
      }
      fetch('/fetch').catch(() => {}); new Worker('/worker.js');
      navigator.serviceWorker && navigator.serviceWorker.register('/service.js').catch(() => {});
      fetch('/post.js', { method: 'POST' }).catch(() => {});
      const s = document.createElement('script'); s.src = '/second.js'; document.body.append(s);";
    let wide = Scripts {
        held: vec![
            (app.clone(), loader.to_string()),
            (
                format!("{origin}/frame"),
                "<script>parent.pnt_abc123()</script>".to_string(),
            ),
        ],
        ..Scripts::default()
    };
    assert!(!dom_page(&mut renderer, &origin, &html(), page, Some(&wide)).await?);
    assert_eq!(wide.asked(), [app, format!("{origin}/second.js")]);

    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        seen.load(Ordering::SeqCst),
        0,
        "the page reached the network"
    );
    renderer.close().await;
    Ok(())
}
