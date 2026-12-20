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
            let proxy = cx.proxy_url.ok_or_else(|| {
                ToolError::Failed(
                    "the Penta proxy is not running; the browser check sends all its traffic through it so every request is recorded and scope-checked, so start the proxy first"
                        .into(),
                )
            })?;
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
                &browser_flags(proxy, cx.proxy_ca_spki),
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
