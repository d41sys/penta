//! The `knowledge_lookup` and `exploit_search` agent tools over the offline index and the
//! online intel client.

use policy::frame_untrusted_output;
use serde_json::{Value, json};

use super::index::{KbSet, KnowledgeEntry, lookup_knowledge, search_knowledge};
use super::intel::{IntelClient, cve_intel, exploit_search, validate_cve_id};

const DEFAULT_LIMIT: usize = 5;
const MAX_LIMIT: usize = 20;

const OFFLINE_NOTICE: &str = "Online lookups are disabled for this run (no intel client), so only the offline index was searched.";

fn limit_of(args: &Value) -> usize {
    args["limit"]
        .as_u64()
        .and_then(|n| usize::try_from(n).ok())
        .filter(|n| *n > 0)
        .map_or(DEFAULT_LIMIT, |n| n.min(MAX_LIMIT))
}

fn without_relations(mut e: KnowledgeEntry) -> KnowledgeEntry {
    e.relations.clear();
    e
}

fn render(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".to_string())
}

/// Answer a `knowledge_lookup` call. An identifier returns its records with relations; other
/// text searches the offline index. With `online` and a CVE id the CVE record, KEV and EPSS are
/// added, framed as untrusted because they come from the network.
pub async fn knowledge_lookup_tool(
    args: &Value,
    intel: Option<&IntelClient>,
    nonce: &str,
) -> String {
    let query = args["query"].as_str().unwrap_or("").trim();
    let limit = limit_of(args);
    let online = args["online"].as_bool().unwrap_or(false);
    let set = match args["source"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(raw) => match KbSet::parse(raw) {
            Some(set) => Some(set),
            None => {
                let valid: Vec<&str> = KbSet::ALL.iter().map(|s| s.as_str()).collect();
                return format!(
                    "knowledge_lookup error: unknown source '{raw}'. Valid sources: {}.",
                    valid.join(", ")
                );
            }
        },
    };

    if online && let Ok(cve) = validate_cve_id(query) {
        let Some(client) = intel else {
            return render(&json!({
                "query": cve, "mode": "cve", "results": [], "notice": OFFLINE_NOTICE,
            }));
        };
        let body = match cve_intel(&cve, client).await {
            Ok(intel) => render(&json!(intel)),
            Err(e) => format!("cve lookup error: {e}"),
        };
        return format!(
            "{}\n{}",
            render(&json!({ "query": cve, "mode": "cve", "results": [] })),
            frame_untrusted_output(nonce, "cve_intel", &body)
        );
    }

    let found = lookup_knowledge(query, set);
    let (mode, results) = if found.is_empty() {
        let hits = search_knowledge(query, set, limit);
        ("search", hits.into_iter().map(without_relations).collect())
    } else {
        ("lookup", found)
    };
    let mut out = json!({ "query": query, "mode": mode, "results": results });
    if online {
        out["notice"] = json!(if intel.is_some() {
            "online lookups answer CVE ids only (CVE-YYYY-NNNN); showing the offline index."
        } else {
            OFFLINE_NOTICE
        });
    }
    render(&out)
}

/// Answer an `exploit_search` call. Everything it returns comes from the network and is framed
/// as untrusted.
pub async fn exploit_search_tool(args: &Value, intel: Option<&IntelClient>, nonce: &str) -> String {
    let Some(client) = intel else {
        return "exploit_search error: online intel is disabled for this run.".to_string();
    };
    let query = args["query"].as_str().unwrap_or("");
    match exploit_search(query, limit_of(args), client).await {
        Ok(hits) => frame_untrusted_output(
            nonce,
            "exploit_search",
            &render(&json!({ "query": query.trim(), "hits": hits })),
        ),
        Err(e) => format!("exploit_search error: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::super::intel::testing::{client, feeds};
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn parse(out: &str) -> Result<Value, serde_json::Error> {
        serde_json::from_str(out)
    }

    #[tokio::test]
    async fn id_lookup_returns_the_record_with_source_and_version() -> TestResult {
        let out = knowledge_lookup_tool(&json!({"query": "CWE-79"}), None, "n").await;
        let v = parse(&out)?;
        assert_eq!(v["mode"], "lookup");
        assert_eq!(v["results"][0]["id"], "CWE-79");
        assert!(!v["results"][0]["version"].as_str().unwrap_or("").is_empty());
        assert!(!v["results"][0]["source"].as_str().unwrap_or("").is_empty());
        assert!(
            v["results"][0]["relations"]
                .as_array()
                .is_some_and(|r| !r.is_empty())
        );
        assert!(v.get("notice").is_none());
        Ok(())
    }

    #[tokio::test]
    async fn source_filter_and_free_text_search() -> TestResult {
        let out = knowledge_lookup_tool(
            &json!({"query": "prompt injection", "source": "LLM", "limit": 3}),
            None,
            "n",
        )
        .await;
        let v = parse(&out)?;
        assert_eq!(v["mode"], "search");
        assert_eq!(v["results"][0]["id"], "LLM01:2025");
        assert_eq!(
            v["results"][0]["relations"].as_array().map(Vec::len),
            Some(0)
        );
        let bad = knowledge_lookup_tool(&json!({"query": "x", "source": "nope"}), None, "n").await;
        assert!(bad.contains("unknown source") && bad.contains("attack_enterprise"));
        Ok(())
    }

    #[tokio::test]
    async fn online_without_a_client_returns_the_offline_record_and_a_notice() -> TestResult {
        let out =
            knowledge_lookup_tool(&json!({"query": "CWE-79", "online": true}), None, "n").await;
        let v = parse(&out)?;
        assert_eq!(v["results"][0]["id"], "CWE-79");
        assert!(v["notice"].as_str().is_some_and(|n| n.contains("disabled")));
        let cve = knowledge_lookup_tool(
            &json!({"query": "CVE-2021-44228", "online": true}),
            None,
            "n",
        )
        .await;
        let v = parse(&cve)?;
        assert_eq!(v["results"].as_array().map(Vec::len), Some(0));
        assert!(v["notice"].as_str().is_some_and(|n| n.contains("disabled")));
        Ok(())
    }

    #[tokio::test]
    async fn online_cve_lookup_returns_kev_and_epss_framed_as_untrusted() -> TestResult {
        let (c, _) = client(feeds());
        let out = knowledge_lookup_tool(
            &json!({"query": "CVE-2021-44228", "online": true}),
            Some(&c),
            "abc123",
        )
        .await;
        assert!(
            out.contains("abc123"),
            "network text is framed with the run nonce"
        );
        assert!(out.contains("\"kev\"") && out.contains("\"epss\""));
        assert!(
            out.contains("2021-12-10") && out.contains("0.99999"),
            "{out}"
        );
        // Offline, the CVE id is not looked up at all.
        let offline =
            knowledge_lookup_tool(&json!({"query": "CVE-2021-44228"}), Some(&c), "abc123").await;
        assert!(!offline.contains("\"kev\""));
        Ok(())
    }

    #[tokio::test]
    async fn exploit_search_tool_frames_hits_and_reports_errors() -> TestResult {
        let (c, _) = client(feeds());
        let out =
            exploit_search_tool(&json!({"query": "log4j", "limit": 2}), Some(&c), "abc123").await;
        assert!(out.contains("abc123") && out.contains("exploits/50592"));
        let err = exploit_search_tool(&json!({"query": "x"}), Some(&c), "abc123").await;
        assert!(err.starts_with("exploit_search error"));
        let off = exploit_search_tool(&json!({"query": "log4j"}), None, "abc123").await;
        assert!(off.contains("disabled"));
        Ok(())
    }
}
