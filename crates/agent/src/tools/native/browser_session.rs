//! `browser_session`: one headless browser tab the agent drives a step at a time (navigate,
//! click, fill, run a script, read the text, take a screenshot).
//!
//! The browser is started like the one `browser_xss_check` uses: every request, loopback
//! included, goes through the Penta proxy (so it is recorded and scope-checked there), and the
//! only certificate authority it trusts beyond its own store is the proxy's, named by the hash
//! of its public key. The first navigation starts it; `close` (or dropping the tool host)
//! ends it.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use plugins::{
    JobEgress, TargetKind, TargetParam, ToolCx, ToolDescriptor, ToolEffect, ToolError, ToolFuture,
    ToolOrigin, ToolOutput,
};
use policy::{ActionRisk, EffectClass};
use proxy::browser::{Browser, BrowserError, BrowserPage, find_chromium};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use url::Url;

use super::browser_xss::{BrowserRoute, browser_flags, browser_route};
use super::{NativeEngine, clip, failed, invalid, now_ms, opt_str_arg, require_in_scope, str_arg};

const NAVIGATE_TIMEOUT: Duration = Duration::from_secs(30);
/// Most bytes of page text or script result a call returns.
const MAX_RESULT_TEXT_BYTES: usize = 256 * 1024;

/// The browser's profile folder, removed when the browser is gone.
struct ProfileDir(PathBuf);

impl Drop for ProfileDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The open tab. `page` is declared first so the browser ends before its route and its
/// profile go. `egress` and `ca_spki` say what it was started with: a run that brings other
/// ones gets a new browser.
struct Open {
    page: BrowserPage,
    _route: BrowserRoute,
    _profile: ProfileDir,
    egress: Arc<dyn JobEgress>,
    ca_spki: Option<String>,
}

impl Open {
    fn is_for(&self, egress: Option<&Arc<dyn JobEgress>>, ca_spki: Option<&str>) -> bool {
        egress.is_some_and(|e| Arc::ptr_eq(e, &self.egress)) && self.ca_spki.as_deref() == ca_spki
    }
}

#[derive(Default)]
pub(super) struct BrowserSession {
    open: Mutex<Option<Open>>,
}

fn protocol(e: BrowserError) -> ToolError {
    failed(e)
}

/// Cut `text` to [`MAX_RESULT_TEXT_BYTES`] on a character boundary.
fn bounded(mut text: String) -> String {
    if text.len() > MAX_RESULT_TEXT_BYTES {
        let mut end = MAX_RESULT_TEXT_BYTES;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push_str("\n[cut]");
    }
    text
}

/// What a step may leave the page at: an http(s) address in scope, or a page that holds no
/// network address (blank, a browser error page).
fn page_may_stay(cx: &ToolCx<'_>, url: &str) -> Result<(), ToolError> {
    let Ok(parsed) = Url::parse(url) else {
        return Err(ToolError::PolicyDenied(format!(
            "the page is at '{url}', which is not a web address"
        )));
    };
    match parsed.scheme() {
        "http" | "https" => require_in_scope(cx, url, ActionRisk::Active),
        "about" | "chrome-error" => Ok(()),
        other => Err(ToolError::PolicyDenied(format!(
            "the page moved to a '{other}:' address, which the browser tool does not follow"
        ))),
    }
}

/// If the page is somewhere it may not be, leave it; and shut any other tab (a popup or a
/// `target=_blank` link opens one). Run before a step acts on the page and after one that can
/// move it.
async fn keep_in_scope(page: &mut BrowserPage, cx: &ToolCx<'_>) -> Result<String, ToolError> {
    page.close_other_tabs().await.map_err(protocol)?;
    let url = page.url().await.map_err(protocol)?;
    match page_may_stay(cx, &url) {
        Ok(()) => Ok(url),
        Err(e) => {
            page.blank().await;
            Err(match e {
                ToolError::PolicyDenied(reason) => ToolError::PolicyDenied(format!(
                    "the page moved to {url}: {reason}. The browser was sent back to a blank page."
                )),
                ToolError::ApprovalRequired(reason) => ToolError::ApprovalRequired(format!(
                    "the page moved to {url}: {reason}. The browser was sent back to a blank page."
                )),
                other => other,
            })
        }
    }
}

async fn launch(cx: &ToolCx<'_>) -> Result<Open, ToolError> {
    let egress = cx.job_egress.clone().ok_or_else(|| {
        failed("this host gives agent tools no per-job proxy route, so the browser is not started")
    })?;
    let route = browser_route(cx, &format!("browser-session-{}", now_ms())).await?;
    let executable = find_chromium().ok_or_else(|| {
        failed("no Chrome, Chromium, Edge or Brave browser is installed on this machine")
    })?;
    let base = cx
        .workspace
        .map_or_else(std::env::temp_dir, std::path::Path::to_path_buf);
    let profile = ProfileDir(base.join(format!("browser-session-profile-{}", now_ms())));
    let _ = std::fs::remove_dir_all(&profile.0);
    let browser = Browser::launch(
        &executable,
        &profile.0,
        &browser_flags(&route.proxy_url, cx.proxy_ca_spki),
    )
    .await
    .map_err(protocol)?
    .via_penta_proxy();
    let page = BrowserPage::open(browser).await.map_err(protocol)?;
    Ok(Open {
        page,
        _route: route,
        _profile: profile,
        egress,
        ca_spki: cx.proxy_ca_spki.map(str::to_string),
    })
}

/// The width and height a PNG states in its header.
fn png_size(png: &[u8]) -> Option<(u32, u32)> {
    let dim = |at: usize| png.get(at..at + 4)?.try_into().ok().map(u32::from_be_bytes);
    (png.starts_with(b"\x89PNG\r\n\x1a\n")).then_some(())?;
    Some((dim(16)?, dim(20)?))
}

impl NativeEngine for BrowserSession {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            name: "browser_session".to_string(),
            description: "Drive one headless Chromium-family browser tab a step at a time. `action`: `navigate` (needs `url`, in scope; \
                          starts the browser), `click` (`selector`, a CSS selector), `fill` (`selector` and `value`), `eval` \
                          (`expression`, run in the page, returns its value: use it to read a token or a DOM value), `text` (the \
                          visible text), `screenshot` (a PNG stored in the workspace; returns its handle) and `close`. The page \
                          keeps its cookies and state between calls. All traffic goes through a route of its own to the Penta proxy, which refuses what is out of scope, and shows in \
                          History; a step that finds the page out of scope sends it back to blank, and extra tabs are closed. Needs the proxy running and \
                          Chrome, Chromium, Edge or Brave installed."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["navigate", "click", "fill", "eval", "text", "screenshot", "close"] },
                    "url": { "type": "string", "format": "uri" },
                    "selector": { "type": "string" },
                    "value": { "type": "string" },
                    "expression": { "type": "string" }
                },
                "required": ["action"],
                "additionalProperties": false
            }),
            effect: ToolEffect {
                risk: ActionRisk::Active,
                class: EffectClass::Mutate,
                reaches_target: true,
                writes_workspace: true,
            },
            origin: ToolOrigin::Native,
            tags: plugins::tags(["web"]),
            targets: vec![TargetParam {
                name: "url".to_string(),
                kind: TargetKind::Url,
            }],
        }
    }

    fn run<'a>(&'a self, args: &'a Value, cx: &'a ToolCx<'a>) -> ToolFuture<'a> {
        Box::pin(async move {
            let action = str_arg(args, "action")?;
            let mut slot = self.open.lock().await;
            if action == "close" {
                return Ok(match slot.take() {
                    Some(open) => {
                        open.page.close().await;
                        ToolOutput::text("browser closed")
                    }
                    None => ToolOutput::text("no browser was open"),
                });
            }
            if slot
                .as_ref()
                .is_some_and(|open| !open.is_for(cx.job_egress.as_ref(), cx.proxy_ca_spki))
                && let Some(stale) = slot.take()
            {
                // Another run or another proxy: its cookies and its route are not this one's.
                stale.page.close().await;
            }
            if action == "navigate" {
                let url = str_arg(args, "url")?;
                if !Url::parse(url).is_ok_and(|u| matches!(u.scheme(), "http" | "https")) {
                    return Err(invalid("'url' must be an http(s) address"));
                }
                require_in_scope(cx, url, ActionRisk::Active)?;
                if slot.is_none() {
                    *slot = Some(launch(cx).await?);
                }
            }
            let open = slot
                .as_mut()
                .ok_or_else(|| failed("no page is open; start with action 'navigate' and a url"))?;
            let page = &mut open.page;
            if action != "navigate" {
                keep_in_scope(page, cx).await?;
            }
            let text = match action {
                "navigate" => {
                    page.navigate(str_arg(args, "url")?, NAVIGATE_TIMEOUT)
                        .await
                        .map_err(protocol)?;
                    let url = keep_in_scope(page, cx).await?;
                    format!(
                        "at {url}\n{}",
                        clip(bounded(page.text().await.map_err(protocol)?))
                    )
                }
                "click" => {
                    let selector = str_arg(args, "selector")?;
                    if !page.click(selector).await.map_err(protocol)? {
                        return Err(failed(format!("nothing matches the selector '{selector}'")));
                    }
                    let url = keep_in_scope(page, cx).await?;
                    format!("clicked '{selector}'; the page is at {url}")
                }
                "fill" => {
                    let selector = str_arg(args, "selector")?;
                    let value = opt_str_arg(args, "value")?
                        .ok_or_else(|| invalid("'value' is required"))?;
                    if !page.fill(selector, value).await.map_err(protocol)? {
                        return Err(failed(format!("nothing matches the selector '{selector}'")));
                    }
                    keep_in_scope(page, cx).await?;
                    format!("filled '{selector}'")
                }
                "eval" => {
                    let value = page
                        .eval(str_arg(args, "expression")?)
                        .await
                        .map_err(protocol)?;
                    keep_in_scope(page, cx).await?;
                    match value {
                        Value::String(s) => bounded(s),
                        other => bounded(other.to_string()),
                    }
                }
                "text" => bounded(page.text().await.map_err(protocol)?),
                "screenshot" => {
                    let blobs = cx.blobs.ok_or_else(|| {
                        failed("this workspace has no blob store to keep a screenshot in")
                    })?;
                    let png = page.screenshot().await.map_err(protocol)?;
                    let pin = domain::blobs::pin();
                    let hash = blobs.put(&png, &pin).map_err(failed)?;
                    cx.store
                        .keep_agent_output(&hash, now_ms())
                        .map_err(failed)?;
                    drop(pin);
                    let size = png_size(&png).map_or(String::new(), |(w, h)| format!(", {w}x{h}"));
                    format!(
                        "screenshot stored as an image: PNG, {} bytes{size}, handle out-{hash}. It is a picture, not text: \
                         read_output cannot show its contents, so use `text` or `eval` to read the page.",
                        png.len()
                    )
                }
                other => {
                    return Err(invalid(format!(
                        "unknown action '{other}'; use navigate, click, fill, eval, text, screenshot or close"
                    )));
                }
            };
            Ok(ToolOutput::text(text))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::png_size;

    #[test]
    fn a_png_header_gives_its_size() {
        let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
        png.extend_from_slice(&640_u32.to_be_bytes());
        png.extend_from_slice(&480_u32.to_be_bytes());
        assert_eq!(png_size(&png), Some((640, 480)));
        assert_eq!(png_size(b"not a png at all, just text...."), None);
    }
}
