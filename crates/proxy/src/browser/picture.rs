//! A recorded page drawn as a picture, without a network.

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde_json::{Value, json};
use url::Url;

use super::{
    BrowserError, CDP_CALL_TIMEOUT, Cdp, OFFLINE_SETTLE, OfflineRenderer, RecordedPage,
    fulfilled_headers,
};
use crate::recorded::RecordedPart;

/// How long after its load event a page that runs no script still gets, for pictures and fonts
/// that are asked for late.
const STILL_SETTLE: Duration = Duration::from_millis(300);
/// The most pixels a picture has from top to bottom.
const MAX_HEIGHT_PX: f64 = 4096.0;
/// The widest page a phone shows by zooming out, in CSS px.
const MAX_PHONE_LAYOUT: f64 = 2000.0;
/// How many addresses are remembered to count what is missing: a page can make up any number.
const MAX_MISSING: usize = 1000;
/// How many addresses are looked up for one page; the rest count as missing.
const MAX_LOOKED_UP: usize = 2000;

/// What answers a page's GET of an address, or `None` when there is nothing.
pub type PartSource = dyn Fn(&str) -> Result<Option<RecordedPart>, String> + Send + Sync;

/// How a page is looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PictureView {
    /// On a phone's narrow screen instead of a desktop window.
    pub phone: bool,
    /// Whether the page's scripts run.
    pub scripts: bool,
}

impl PictureView {
    /// The screen: its width and height in CSS px, and how many pixels one of those has.
    const fn screen(self) -> (u32, u32, u32) {
        if self.phone {
            (390, 844, 2)
        } else {
            (1280, 800, 1)
        }
    }
}

/// A page as a browser draws it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PagePicture {
    pub png: Vec<u8>,
    /// How many addresses the page asked for and did not get.
    pub missing: usize,
    /// The page goes on below the picture.
    pub cut: bool,
    /// The page sent itself elsewhere before it had loaded, and the browser then read no more
    /// of it.
    pub left: bool,
}

/// Draw `page` in a headless browser (`executable`) that reaches no network. Style sheets,
/// scripts, pictures and frames come from `part`, which is asked for the exact address of each
/// GET; what it does not have is left out and counted. Frames of other origins are always left
/// out: the browser may run them where their own requests are not seen. The page stays where it
/// is, whatever its scripts or headers ask for. `part` may block: it runs on a thread for that.
///
/// A page that has not been drawn `timeout` after the browser started is
/// [`BrowserError::TooSlow`]. The browser is gone when this returns, and when it is dropped.
pub async fn page_picture(
    executable: &Path,
    page: RecordedPage<'_>,
    part: Arc<PartSource>,
    view: PictureView,
    timeout: Duration,
) -> Result<PagePicture, BrowserError> {
    // A sandboxed frame would run in a process of its own, where its scripts are not turned off
    // and its requests are not seen.
    let mut renderer =
        OfflineRenderer::launch_without(executable, ",IsolateSandboxedIframes").await?;
    let drawing = draw(&renderer.browser.cdp, page, &part, view);
    let drawn = tokio::time::timeout(timeout, drawing).await;
    match drawn {
        Ok(drawn) => {
            renderer.close().await;
            drawn
        }
        Err(_) => {
            renderer.stop().await;
            Err(BrowserError::TooSlow(timeout.as_secs()))
        }
    }
}

async fn draw(
    cdp: &Cdp,
    page: RecordedPage<'_>,
    part: &Arc<PartSource>,
    view: PictureView,
) -> Result<PagePicture, BrowserError> {
    let origin = Url::parse(page.url)
        .map_err(|e| BrowserError::Protocol(format!("bad page address: {e}")))?
        .origin();
    let target = cdp
        .call(None, "Target.createTarget", json!({ "url": "about:blank" }))
        .await?;
    // The main frame has the number of its tab.
    let main_frame = &target["targetId"];
    let attached = cdp
        .call(
            None,
            "Target.attachToTarget",
            json!({ "targetId": main_frame, "flatten": true }),
        )
        .await?;
    let session = attached["sessionId"]
        .as_str()
        .ok_or_else(|| BrowserError::Protocol("no session id".into()))?;
    let (width, height, density) = view.screen();
    for (method, params) in [
        ("Page.enable", json!({})),
        (
            "Emulation.setDeviceMetricsOverride",
            json!({
                "width": width,
                "height": height,
                "deviceScaleFactor": density,
                "mobile": view.phone,
            }),
        ),
        (
            "Emulation.setScriptExecutionDisabled",
            json!({ "value": !view.scripts }),
        ),
        (
            "Fetch.enable",
            json!({ "patterns": [{ "urlPattern": "*" }] }),
        ),
    ] {
        cdp.call(Some(session), method, params).await?;
    }
    let (missing, left) = load(cdp, session, main_frame, (page, &origin), part, view).await?;

    let layout = call_past_dialogs(cdp, session, "Page.getLayoutMetrics", json!({})).await?;
    let side = |name: &str| layout["cssContentSize"][name].as_f64().unwrap_or(0.0);
    let screen = f64::from(width);
    // A phone zooms out to show the whole of a page that is wider than it; a window does not.
    let shown = if view.phone {
        side("width").clamp(screen, MAX_PHONE_LAYOUT)
    } else {
        screen
    };
    let scale = screen / shown;
    let room = (MAX_HEIGHT_PX / (scale * f64::from(density))).floor();
    let tall = side("height").max(1.0);
    let clip = json!({
        "x": 0, "y": 0, "width": shown, "height": tall.min(room), "scale": scale,
    });
    let how = json!({ "format": "png", "captureBeyondViewport": true, "clip": clip });
    let shot = call_past_dialogs(cdp, session, "Page.captureScreenshot", how).await?;
    let png = base64::engine::general_purpose::STANDARD
        .decode(shot["data"].as_str().unwrap_or_default())
        .map_err(|e| BrowserError::Protocol(format!("the picture could not be read: {e}")))?;
    Ok(PagePicture {
        png,
        missing,
        cut: tall > room,
        left,
    })
}

/// Close the dialog the page opened, which holds the page until then. One that is gone already is
/// no error.
fn close_dialog(cdp: &Cdp, session: &str) -> Result<(), BrowserError> {
    cdp.start(
        Some(session),
        "Page.handleJavaScriptDialog",
        json!({ "accept": true }),
    )
    .map(drop)
}

/// Make a call that the page has to answer, and close the dialogs it opens meanwhile.
async fn call_past_dialogs(
    cdp: &Cdp,
    session: &str,
    method: &str,
    params: Value,
) -> Result<Value, BrowserError> {
    let call = cdp.call(Some(session), method, params);
    tokio::pin!(call);
    loop {
        tokio::select! {
            answer = &mut call => return answer,
            Some(event) = cdp.next_event(Instant::now() + CDP_CALL_TIMEOUT) => {
                if event.method == "Page.javascriptDialogOpening"
                    && event.session_id.as_deref() == Some(session)
                {
                    close_dialog(cdp, session)?;
                }
            }
        }
    }
}

/// The answer to a request the browser held. A page may cancel one while it is held, and then
/// needs no answer.
fn unless_cancelled(answered: Result<(), BrowserError>) -> Result<(), BrowserError> {
    match answered {
        Err(BrowserError::Protocol(e)) if e.contains("Invalid InterceptionId") => Ok(()),
        answered => answered,
    }
}

/// The headers a document or a part is given to the browser with. With scripts off they forbid
/// them too: a frame made from text or data takes that over from its page.
fn given_headers(headers: &[(String, String)], view: PictureView) -> Vec<Value> {
    let mut given = fulfilled_headers(headers);
    if !view.scripts {
        given.push(json!({ "name": "Content-Security-Policy", "value": "script-src 'none'" }));
    }
    given
}

/// Load the page and wait until it has settled; the answer is how many parts it did not get, and
/// whether it sent itself elsewhere before it had loaded.
async fn load(
    cdp: &Cdp,
    session: &str,
    main_frame: &Value,
    (page, origin): (RecordedPage<'_>, &url::Origin),
    part: &Arc<PartSource>,
    view: PictureView,
) -> Result<(usize, bool), BrowserError> {
    let settle = if view.scripts {
        OFFLINE_SETTLE
    } else {
        STILL_SETTLE
    };
    // The body is shown whatever the answer was: a redirect or a download has one too.
    let shown: Vec<_> = page
        .headers
        .iter()
        .filter(|(name, _)| {
            !["location", "content-disposition", "www-authenticate"]
                .iter()
                .any(|left_out| name.eq_ignore_ascii_case(left_out))
        })
        .cloned()
        .collect();
    let headers = given_headers(&shown, view);
    let mut missing = HashSet::new();
    let mut looked_up = 0;
    let navigate = cdp.call(Some(session), "Page.navigate", json!({ "url": page.url }));
    tokio::pin!(navigate);
    let mut navigated = false;
    let mut served = false;
    let mut left = false;
    let mut loaded_at: Option<Instant> = None;
    loop {
        // Before the load event only the caller's timeout ends the wait.
        let until = loaded_at.map_or_else(|| Instant::now() + CDP_CALL_TIMEOUT, |t| t + settle);
        let event = tokio::select! {
            answer = &mut navigate, if !navigated => {
                navigated = true;
                if let Some(err) = answer?["errorText"].as_str().filter(|e| !e.is_empty()) {
                    return Err(BrowserError::Protocol(format!("the page did not load: {err}")));
                }
                continue;
            }
            event = cdp.next_event(until) => event,
        };
        let Some(event) = event else {
            if Instant::now() < until {
                return Err(BrowserError::Protocol("the browser went away".into()));
            }
            if loaded_at.is_some() {
                break;
            }
            continue;
        };
        let of_page = event.session_id.as_deref() == Some(session);
        if of_page && event.method == "Page.javascriptDialogOpening" {
            // Before the wait may end: what comes after it needs a page that no dialog holds.
            close_dialog(cdp, session)?;
        }
        if loaded_at.is_some_and(|t| event.at > t + settle) {
            break;
        }
        if !of_page {
            continue;
        }
        let p = &event.params;
        match event.method.as_str() {
            "Fetch.requestPaused" => {
                let id = p["requestId"].as_str().unwrap_or_default();
                let request = &p["request"];
                let document = p["resourceType"] == "Document";
                if document && p["frameId"] == *main_frame {
                    if served {
                        // The page sends itself elsewhere; this way it stays as it is.
                        unless_cancelled(cdp.refuse(session, id, "Aborted").await)?;
                        // No load event comes after this when there was none yet.
                        if loaded_at.is_none() {
                            left = true;
                            loaded_at = Some(Instant::now());
                        }
                    } else {
                        served = true;
                        unless_cancelled(cdp.fulfil(session, id, 200, &headers, page.body).await)?;
                    }
                    continue;
                }
                let url = request["url"].as_str().unwrap_or_default();
                let asked = request["method"] == "GET"
                    && !(document && Url::parse(url).is_ok_and(|url| url.origin() != *origin));
                let found = if asked && looked_up < MAX_LOOKED_UP {
                    looked_up += 1;
                    let (part, url) = (Arc::clone(part), url.to_string());
                    tokio::task::spawn_blocking(move || part(&url))
                        .await
                        .map_err(|e| BrowserError::Protocol(e.to_string()))?
                        .map_err(BrowserError::Protocol)?
                } else {
                    None
                };
                if let Some(found) = found {
                    let headers = given_headers(&found.headers, view);
                    unless_cancelled(cdp.fulfil(session, id, 200, &headers, &found.body).await)?;
                } else {
                    // "Other" is not drawn: the site's icon, which the browser asks for itself.
                    if request["method"] == "GET"
                        && p["resourceType"] != "Other"
                        && missing.len() < MAX_MISSING
                    {
                        missing.insert(url.to_string());
                    }
                    unless_cancelled(cdp.refuse(session, id, "BlockedByClient").await)?;
                }
            }
            "Page.loadEventFired" => {
                loaded_at.get_or_insert_with(Instant::now);
            }
            _ => {}
        }
    }
    if cdp.dropped_events() > 0 {
        return Err(BrowserError::Protocol(
            "the page sent more events than can be followed".into(),
        ));
    }
    Ok((missing.len(), left))
}
