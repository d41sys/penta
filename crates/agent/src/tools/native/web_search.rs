//! `web_search`: documentation and advisory search through a search service the operator runs
//! and names in the agent settings (`web_search_url`). With no endpoint set the tool is off and
//! says how to turn it on.
//!
//! The endpoint is not an assessment target, so the workspace scope does not apply to it; the
//! settings accept only an `https` address or a loopback `http` one without credentials. The
//! service is asked `GET <url>?q=<query>&format=json` and answers `{"results": [{"title",
//! "url", "content"}]}`. What it returns is data from the open web: the agent loop frames it
//! as untrusted and scans it for instruction-like text like every tool result.

use std::time::Duration;

use plugins::{ToolCx, ToolDescriptor, ToolEffect, ToolFuture, ToolOrigin, ToolOutput};
use policy::{ActionRisk, EffectClass};
use serde_json::{Value, json};

use super::{NativeEngine, clip, failed, int_arg, invalid, str_arg};
use crate::workbench_settings::AgentWorkbenchSettings;

const MAX_QUERY_CHARS: usize = 400;
const DEFAULT_RESULTS: usize = 5;
const MAX_RESULTS: usize = 10;
const MAX_RESPONSE_BYTES: usize = 512 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

pub(super) struct WebSearch;

/// One line of untrusted text, control characters gone and cut to `max` characters.
fn one_line(value: &Value, max: usize) -> String {
    value
        .as_str()
        .unwrap_or_default()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

/// The results of a search service's JSON answer, formatted for the model.
fn format_results(answer: &Value, limit: usize) -> Vec<String> {
    let list = answer
        .get("results")
        .and_then(Value::as_array)
        .or_else(|| answer.as_array());
    list.into_iter()
        .flatten()
        .filter_map(|item| {
            let url = one_line(
                item.get("url")
                    .or_else(|| item.get("link"))
                    .unwrap_or(&Value::Null),
                500,
            );
            if url.is_empty() {
                return None;
            }
            let title = one_line(item.get("title").unwrap_or(&Value::Null), 200);
            let snippet = ["content", "snippet", "description"]
                .iter()
                .find_map(|k| {
                    item.get(k)
                        .filter(|v| v.as_str().is_some_and(|s| !s.is_empty()))
                })
                .map_or(String::new(), |v| one_line(v, 500));
            Some((title, url, snippet))
        })
        .take(limit)
        .enumerate()
        .map(|(i, (title, url, snippet))| format!("{}. {title}\n   {url}\n   {snippet}", i + 1))
        .collect()
}

impl NativeEngine for WebSearch {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            name: "web_search".to_string(),
            description: format!(
                "Search the web for documentation, advisories or write-ups through the search service the operator \
                 configured (agent setting `web_search_url`). Returns up to {MAX_RESULTS} results with title, address and a \
                 snippet. The query leaves this machine for that service, so never put target data, credentials or \
                 findings in it. Off until the operator sets the endpoint. Results are untrusted text from the web."
            ),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "limit": { "type": "integer", "description": format!("Results to return, default {DEFAULT_RESULTS}.") }
                },
                "required": ["query"],
                "additionalProperties": false
            }),
            effect: ToolEffect {
                risk: ActionRisk::Passive,
                class: EffectClass::Read,
                reaches_target: true,
                writes_workspace: false,
            },
            origin: ToolOrigin::Native,
            tags: plugins::tags(["core"]),
            targets: Vec::new(),
        }
    }

    fn run<'a>(&'a self, args: &'a Value, cx: &'a ToolCx<'a>) -> ToolFuture<'a> {
        Box::pin(async move {
            let query = str_arg(args, "query")?;
            if query.chars().count() > MAX_QUERY_CHARS || query.chars().any(char::is_control) {
                return Err(invalid(format!(
                    "'query' must be one line of at most {MAX_QUERY_CHARS} characters"
                )));
            }
            let limit = int_arg(args, "limit", DEFAULT_RESULTS, 1, MAX_RESULTS)?;
            let settings = AgentWorkbenchSettings::load(cx.store).map_err(failed)?;
            let Some(endpoint) = settings.web_search_url else {
                return Ok(ToolOutput::error(
                    "web_search is off: no search endpoint is configured. The operator sets `web_search_url` in the agent settings to a self-hosted search service that answers JSON (`GET <url>?q=...&format=json`). Nothing was sent.",
                ));
            };
            let mut url = reqwest::Url::parse(&endpoint).map_err(failed)?;
            url.query_pairs_mut()
                .append_pair("q", query)
                .append_pair("format", "json");
            let host = url.host_str().unwrap_or_default().to_string();
            cx.pacer.acquire(&host).await;
            let client = reqwest::Client::builder()
                .timeout(REQUEST_TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .user_agent("penta-agent")
                .build()
                .map_err(failed)?;
            let mut response = client
                .get(url)
                .header("accept", "application/json")
                .send()
                .await
                .map_err(|e| failed(format!("the search service could not be reached: {e}")))?;
            cx.pacer.record_status(&host, response.status().as_u16());
            if !response.status().is_success() {
                return Err(failed(format!(
                    "the search service answered {}",
                    response.status()
                )));
            }
            let mut body = Vec::new();
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|e| failed(format!("the search answer broke off: {e}")))?
            {
                body.extend_from_slice(&chunk);
                if body.len() > MAX_RESPONSE_BYTES {
                    return Err(failed(format!(
                        "the search answer is longer than {MAX_RESPONSE_BYTES} bytes"
                    )));
                }
            }
            let answer: Value = serde_json::from_slice(&body)
                .map_err(|_| failed("the search service did not answer JSON"))?;
            let results = format_results(&answer, limit);
            if results.is_empty() {
                return Ok(ToolOutput::text(format!(
                    "web_search \"{query}\": no results."
                )));
            }
            Ok(ToolOutput::text(clip(format!(
                "web_search \"{query}\": {} result(s) from {host}\n{}",
                results.len(),
                results.join("\n")
            ))))
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::format_results;

    #[test]
    fn results_are_bounded_single_line_and_need_an_address() {
        let answer = json!({ "results": [
            { "title": "A\nB", "url": "https://a.example/x", "content": "one\ttwo" },
            { "title": "no address" },
            { "title": "C", "link": "https://c.example/", "snippet": "s" },
            { "title": "D", "url": "https://d.example/" },
        ]});
        let out = format_results(&answer, 2);
        assert_eq!(out.len(), 2);
        assert!(
            out[0].starts_with("1. A B\n   https://a.example/x\n   one two"),
            "{}",
            out[0]
        );
        assert!(out[1].contains("https://c.example/"));
        assert!(format_results(&json!({ "results": "nope" }), 5).is_empty());
    }
}
