//! `browser_xss_check`: crawl in a headless browser with canaries planted in page sources and
//! report the DOM sinks they reach.

use plugins::{
    TargetKind, TargetParam, ToolCx, ToolDescriptor, ToolEffect, ToolError, ToolFuture, ToolOrigin,
    ToolOutput,
};
use policy::{ActionRisk, EffectClass};
use proxy::browser::{
    Browser, BrowserCrawlConfig, BrowserCrawlEvent, browser_crawl, find_chromium,
};
use serde_json::{Value, json};

use super::{
    NativeEngine, attack_ctx, clip, failed, int_arg, invalid, now_ms, require_in_scope,
    string_list, with_cancel,
};

const MAX_SEEDS: usize = 5;
const MAX_PAGES: usize = 20;
const HITS_LISTED: usize = 20;

pub(super) struct BrowserXssCheck;

/// A browser's way to the proxy: a route of its own, tagged with the job, on which the proxy
/// refuses what is out of scope (the shared listener may let it pass). Dropping it closes the
/// route.
pub(super) struct BrowserRoute {
    pub proxy_url: String,
    _guards: Vec<Box<dyn Send + Sync>>,
}

/// Stops a forwarding task when dropped.
struct StopOnDrop(tokio::task::JoinHandle<()>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Most connections the forwarder carries at once; more wait for one to finish.
#[cfg(unix)]
const MAX_FORWARDED_CONNECTIONS: usize = 64;

/// A loopback port the browser can use that forwards to the job's socket (Linux routes are
/// a Unix socket, which a browser cannot name).
///
/// Accepted exposure: the port (and, on macOS, the job's own proxy port) answers any local
/// process of the same user, not only the browser, and traffic through it is still tagged with
/// the job and judged by the scope like the browser's own. A per-run proxy credential would
/// close that, but Chromium takes one only through a CDP `Fetch.authRequired` handler on every
/// request and the job ports do not ask for one, so a local process of the operator's own user
/// is trusted here as it is for the proxy listener itself.
#[cfg(unix)]
async fn loopback_for(socket: std::path::PathBuf) -> Result<(String, StopOnDrop), ToolError> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(failed)?;
    let addr = listener.local_addr().map_err(failed)?;
    let permits = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_FORWARDED_CONNECTIONS));
    let task = tokio::spawn(async move {
        loop {
            let Ok(permit) = std::sync::Arc::clone(&permits).acquire_owned().await else {
                return;
            };
            let Ok((mut client, _)) = listener.accept().await else {
                return;
            };
            let socket = socket.clone();
            tokio::spawn(async move {
                if let Ok(mut upstream) = tokio::net::UnixStream::connect(&socket).await {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
                drop(permit);
            });
        }
    });
    Ok((format!("http://{addr}"), StopOnDrop(task)))
}

#[cfg(not(unix))]
async fn loopback_for(_socket: std::path::PathBuf) -> Result<(String, StopOnDrop), ToolError> {
    Err(failed("this host cannot give a browser a confined route"))
}

/// Make the browser's route for job `job_id`. A browser never uses the shared listener: it
/// follows redirects and loads subresources the agent never named, and only a route of its
/// own makes the proxy refuse those that leave the scope. Without one the browser does not
/// start.
pub(super) async fn browser_route(
    cx: &ToolCx<'_>,
    job_id: &str,
) -> Result<BrowserRoute, ToolError> {
    let egress = cx.job_egress.as_ref().ok_or_else(|| {
        failed(
            "this host gives agent tools no per-job proxy route, and the browser follows links and loads resources the scope check cannot see ahead of time, so it is not started",
        )
    })?;
    let route = egress.route(job_id).await.ok_or_else(|| {
        failed(
            "the Penta proxy could not make a route for the browser (is it running?), so it is not started",
        )
    })?;
    let mut guards = vec![route.guard];
    let socket = route
        .confinement
        .as_ref()
        .and_then(|c| c.host_socket.clone());
    let proxy_url = if let Some(socket) = socket {
        let (url, stop) = loopback_for(socket).await?;
        guards.push(Box::new(stop));
        url
    } else if route.proxy_url.is_empty() {
        return Err(failed("the proxy route has no address for the browser"));
    } else {
        route.proxy_url
    };
    Ok(BrowserRoute {
        proxy_url,
        _guards: guards,
    })
}

/// The browser's proxy flags: everything, loopback targets included, goes through the proxy.
/// The one certificate authority the browser trusts beyond its own store is the proxy's, named by
/// the hash of its public key; certificate errors are never ignored in general.
pub(super) fn browser_flags(proxy_url: &str, ca_spki: Option<&str>) -> Vec<String> {
    let mut flags = vec![
        format!("--proxy-server={proxy_url}"),
        "--proxy-bypass-list=<-loopback>".to_string(),
    ];
    if let Some(spki) = ca_spki {
        flags.push(format!("--ignore-certificate-errors-spki-list={spki}"));
    }
    flags
}

impl NativeEngine for BrowserXssCheck {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            name: "browser_xss_check".to_string(),
            description: format!(
                "Open in-scope pages in a headless Chromium-family browser, plant canaries in the URL query, fragment, \
                 window.name and postMessage, and report the DOM sinks they reach (innerHTML, document.write, eval, \
                 location, ...), with which of `<>\"'` arrived unencoded. This finds DOM XSS a plain request scan cannot. \
                 Needs Chrome, Chromium, Edge or Brave installed. At most {MAX_SEEDS} start URLs and {MAX_PAGES} pages."
            ),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "urls": { "type": "array", "items": { "type": "string", "format": "uri" } },
                    "max_pages": { "type": "integer" },
                    "max_depth": { "type": "integer", "description": "Link depth from the start URLs, at most 3." }
                },
                "required": ["urls"],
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
                name: "urls".to_string(),
                kind: TargetKind::Url,
            }],
        }
    }

    fn run<'a>(&'a self, args: &'a Value, cx: &'a ToolCx<'a>) -> ToolFuture<'a> {
        Box::pin(async move {
            let seeds = string_list(args, "urls", MAX_SEEDS)?;
            if seeds.is_empty() {
                return Err(invalid("'urls' needs at least one start URL"));
            }
            for seed in &seeds {
                require_in_scope(cx, seed, ActionRisk::Active)?;
            }
            let route = browser_route(cx, &format!("browser-xss-{}", now_ms())).await?;
            let executable = find_chromium().ok_or_else(|| {
                ToolError::Failed(
                    "no Chrome, Chromium, Edge or Brave browser is installed on this machine"
                        .into(),
                )
            })?;
            let config = BrowserCrawlConfig {
                max_pages: int_arg(args, "max_pages", 10, 1, MAX_PAGES)?,
                max_depth: int_arg(args, "max_depth", 2, 0, 3)?,
                dom_hooks: true,
                click_elements: false,
                ..BrowserCrawlConfig::default()
            };
            let base = cx
                .workspace
                .map_or_else(std::env::temp_dir, std::path::Path::to_path_buf);
            let profile = base.join(format!("browser-xss-profile-{}", now_ms()));
            let _ = std::fs::remove_dir_all(&profile);
            let browser = Browser::launch(
                &executable,
                &profile,
                &browser_flags(&route.proxy_url, cx.proxy_ca_spki),
            )
            .await
            .map_err(failed)?
            .via_penta_proxy();
            let control = proxy::AttackControl::default();
            let mut errors = Vec::new();
            let result = with_cancel(
                cx,
                &control,
                browser_crawl(
                    &browser,
                    &seeds,
                    &config,
                    attack_ctx(cx),
                    &control,
                    |event| {
                        if let BrowserCrawlEvent::Error { url, message } = event {
                            errors.push(format!("- {url}: {message}"));
                        }
                    },
                ),
            )
            .await;
            drop(browser);
            let _ = std::fs::remove_dir_all(&profile);
            let report = result.map_err(failed)?;
            let mut text = format!(
                "browser_xss_check: {} page(s) visited, {} script request(s) seen, {} DOM sink hit(s), {} link(s) out of scope skipped{}.",
                report.pages.len(),
                report.script_requests.len(),
                report.dom_hits.len(),
                report.skipped_out_of_scope,
                if report.truncated {
                    ", page limit reached"
                } else {
                    ""
                },
            );
            for hit in report.dom_hits.iter().take(HITS_LISTED) {
                text.push_str(&format!(
                    "\n- {} reaches {} on {}; unencoded: `{}`; value: {}",
                    hit.source, hit.sink, hit.page_url, hit.unencoded, hit.value
                ));
            }
            for line in errors.iter().take(HITS_LISTED) {
                text.push('\n');
                text.push_str(line);
            }
            if !report.dom_hits.is_empty() {
                text.push_str("\nEach hit is stored as a candidate finding.");
            }
            Ok(ToolOutput::text(clip(text)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_request_including_loopback_goes_through_the_proxy() {
        let flags = browser_flags("http://127.0.0.1:8080", None);
        assert!(flags.contains(&"--proxy-server=http://127.0.0.1:8080".to_string()));
        assert!(flags.contains(&"--proxy-bypass-list=<-loopback>".to_string()));
        assert!(!flags.iter().any(|f| f.contains("certificate")));
    }

    #[test]
    fn only_the_proxy_ca_is_trusted_never_all_certificates() {
        let flags = browser_flags("http://127.0.0.1:8080", Some("AbC+/9=="));
        assert!(flags.contains(&"--ignore-certificate-errors-spki-list=AbC+/9==".to_string()));
        assert!(!flags.iter().any(|f| f == "--ignore-certificate-errors"));
    }
}
