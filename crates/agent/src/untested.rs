//! The captured endpoints that no entry of the Coverage Ledger shows a test of, as a page of the
//! API map. It says that nothing on record tested them, not that nobody did.

use std::collections::HashSet;

use domain::{BlobStore, TrafficRecord, TrafficState, WorkspaceStore};
use policy::ScopePolicy;
use proxy::api_map::{ApiMapQuery, api_map, api_map_input_schema, api_map_of_untested};
use proxy::traffic_schema::{Sighting, record_url};
use serde_json::{Value, json};
use url::Url;

use crate::coverage_claim::{Tested, tested_by};
use crate::ledger::exchange_subjects;

const UNTESTED: &str = "untested";

/// The arguments of the loop's `api_map`. `penta-cli mcp serve` offers it without `untested`: it has
/// no tool that records coverage.
pub(crate) fn api_map_schema() -> Value {
    let mut schema = api_map_input_schema();
    schema["properties"][UNTESTED] = json!({
        "type": "boolean",
        "description": "Without `path`: only in-scope endpoints with no recorded test for any risk area."
    });
    schema
}

pub(crate) fn api_map_call(
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    policy: &ScopePolicy,
    arguments: &Value,
) -> Result<String, String> {
    let mut arguments = arguments.clone();
    let untested = arguments
        .as_object_mut()
        .and_then(|arguments| arguments.remove(UNTESTED));
    let query = ApiMapQuery::from_arguments(Some(&arguments))?;
    match untested {
        None | Some(Value::Null | Value::Bool(false)) => {
            api_map(store, blobs, &query).map_err(|e| e.to_string())
        }
        Some(Value::Bool(true)) if query.path.is_some() => {
            Err("`untested` lists endpoints; leave `path` out".to_string())
        }
        Some(Value::Bool(true)) => untested_endpoints(store, blobs, policy, &query),
        Some(_) => Err("`untested` must be true or false".to_string()),
    }
}

/// The page of the API map that `query` asks for, of the endpoints in the declared scope that no
/// coverage entry shows a test of. An endpoint is tested when a coverage entry counts for one of
/// its exchanges, or when the ledger of tries concluded on each of them.
pub(crate) fn untested_endpoints(
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    policy: &ScopePolicy,
    query: &ApiMapQuery,
) -> Result<String, String> {
    let entries = store.list_coverage_entries().map_err(|e| e.to_string())?;
    let mut tested: HashSet<(String, String)> = HashSet::new();
    let mut named = Vec::new();
    for entry in &entries {
        match tested_by(store, entry).map_err(|e| e.to_string())? {
            Tested::Nothing => {}
            Tested::Exchanges(exchanges) => {
                tested.extend(exchanges.iter().filter_map(request_line))
            }
            Tested::Named(surfaces) => named.extend(surfaces),
        }
    }
    let concluded = store.tested_subjects().map_err(|e| e.to_string())?;
    let in_ledger = |exchange: &TrafficRecord| {
        if concluded.is_empty() {
            return false;
        }
        // Each operation a batch asks for.
        let subjects = exchange_subjects(blobs, exchange);
        !subjects.is_empty() && subjects.iter().all(|s| concluded.contains(&s.key.id()))
    };
    let judge = |exchange: &TrafficRecord| {
        let Some(line) =
            request_line(exchange).filter(|(_, url)| policy.url_in_declared_scope(url))
        else {
            return Sighting::Ignored;
        };
        // Before the status: a guessed id that got 404 is a test of its endpoint.
        if tested.contains(&line) {
            Sighting::Tested
        } else if !is_endpoint(exchange) {
            Sighting::Ignored
        } else if named.iter().any(|surface| surface.names(exchange)) {
            Sighting::Tested
        } else if in_ledger(exchange) {
            Sighting::TestedSubject
        } else {
            Sighting::Untested
        }
    };
    api_map_of_untested(store, blobs, query, &judge).map_err(|e| e.to_string())
}

/// The method and the URL without its query.
fn request_line(exchange: &TrafficRecord) -> Option<(String, String)> {
    let mut url = Url::parse(&record_url(exchange)).ok()?;
    url.set_query(None);
    url.set_fragment(None);
    Some((exchange.method.to_ascii_uppercase(), url.into()))
}

/// Whether the target answered as if it had this endpoint. The map leaves static files out.
fn is_endpoint(exchange: &TrafficRecord) -> bool {
    exchange.state == TrafficState::Complete
        && exchange.status_code != 404
        && !["OPTIONS", "HEAD", "CONNECT"]
            .iter()
            .any(|method| exchange.method.eq_ignore_ascii_case(method))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autonomous::CoverageOutcome;
    use crate::coverage_claim::CoverageClaim;
    use crate::ledger::{Claimed, record_on};
    use domain::{CoverageEntryRecord, FindingRecord, TrafficScheme};
    use domain::{TryActor, TryReason, Verdict};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn capture(
        store: &WorkspaceStore,
        method: &str,
        url: &str,
        status_code: u16,
    ) -> Result<i64, Box<dyn std::error::Error>> {
        let (host, path) = url.split_once('/').ok_or("url")?;
        Ok(store.record_traffic(&TrafficRecord {
            method: method.into(),
            host: host.into(),
            path: format!("/{path}"),
            status_code,
            request_headers_json: "[]".into(),
            response_headers_json: "[]".into(),
            scheme: TrafficScheme::Https,
            ..TrafficRecord::default()
        })?)
    }

    fn cover(
        store: &WorkspaceStore,
        surface: &str,
        outcome: CoverageOutcome,
        evidence: &str,
    ) -> TestResult {
        store.upsert_coverage_entry(&CoverageEntryRecord {
            id: format!("{surface} {evidence}"),
            surface: surface.into(),
            risk_area: "IDOR".into(),
            outcome: outcome.as_str().into(),
            evidence: evidence.into(),
            reason: "a note".into(),
            updated_at_ms: 1,
        })?;
        Ok(())
    }

    /// As `record_coverage` writes it.
    fn cite(traffic_ids: &[i64], finding_id: &str) -> String {
        CoverageClaim {
            surface: "",
            outcome: CoverageOutcome::NoIssueFound,
            traffic_ids: traffic_ids.to_vec(),
            finding_id,
            reason: "",
        }
        .evidence("both accounts got 403; traffic_id=1")
    }

    fn left(store: &WorkspaceStore) -> Result<Vec<String>, Box<dyn std::error::Error>> {
        let scope = ScopePolicy::new(vec!["a.example".into(), "b.example".into()], vec![], true);
        let answer = api_map_call(store, None, &scope, &json!({ "untested": true }))?;
        let answer: Value = serde_json::from_str(&answer)?;
        let lines = answer["endpoints"].as_array().ok_or("endpoints")?;
        assert_eq!(answer["total"], lines.len());
        Ok(lines
            .iter()
            .map(|line| {
                let text = |key: &str| line[key].as_str().unwrap_or_default().to_string();
                let hosts = line["hosts"].as_array().map_or(String::new(), |hosts| {
                    hosts.iter().map(|h| format!(" {h}")).collect()
                });
                format!("{} {}{hosts}", text("method"), text("path"))
            })
            .collect())
    }

    #[test]
    fn an_entry_counts_for_the_endpoints_of_the_exchanges_it_cites() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let user = capture(&store, "GET", "a.example/api/users/7?full=1", 200)?;
        capture(&store, "GET", "a.example/api/users/8", 200)?;
        capture(&store, "DELETE", "a.example/api/users/7", 403)?;
        capture(&store, "GET", "a.example/api/users/settings", 200)?;
        capture(&store, "GET", "a.example/api/users/7/orders", 200)?;
        // None of these is an endpoint to test.
        capture(&store, "GET", "a.example/app.js", 200)?;
        capture(&store, "GET", "a.example/guess", 404)?;
        capture(&store, "OPTIONS", "a.example/api/users/7", 204)?;
        capture(&store, "GET", "elsewhere.example/track", 200)?;
        let all = [
            "GET /api/users/settings",
            "DELETE /api/users/{id}",
            "GET /api/users/{id}",
            "GET /api/users/{id}/orders",
        ];
        assert_eq!(left(&store)?, all);

        // Nothing was tested, or only an address was found.
        for (outcome, evidence) in [
            (CoverageOutcome::NeedsFollowup, cite(&[user], "")),
            (CoverageOutcome::NotApplicable, cite(&[user], "")),
            (CoverageOutcome::Reported, "ffuf status=200".to_string()),
        ] {
            cover(&store, "https://a.example/api/users/7", outcome, &evidence)?;
        }
        assert_eq!(left(&store)?, all);

        // The path stands for all below it, but only one endpoint there was asked.
        cover(
            &store,
            "/api",
            CoverageOutcome::NoIssueFound,
            &cite(&[user], ""),
        )?;
        assert_eq!(left(&store)?, [all[0], all[1], all[3]]);
        Ok(())
    }

    #[test]
    fn the_ledger_counts_when_it_concluded_on_every_exchange_of_an_endpoint() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        // One row of the map, two endpoints of the ledger: one for each server.
        let a = capture(&store, "GET", "a.example/api/users/7", 200)?;
        let b = capture(&store, "GET", "b.example/api/users/8", 200)?;
        let tried = |id, verdict: Verdict| -> Result<(), domain::StoreError> {
            let exchange = store.get_traffic_by_id(id)?;
            let claimed = Claimed {
                role: crate::ledger::TriedAs::Stated(&domain::Role::Unknown),
                check: "IDOR",
                actor: TryActor::Agent,
                verdict,
                finding: None,
            };
            record_on(&store, None, exchange.as_slice(), &[], &claimed)
        };
        tried(a, Verdict::NoIssue)?;
        tried(b, Verdict::NotRun(TryReason::NoAnswer))?;
        assert_eq!(left(&store)?.len(), 1);
        tried(b, Verdict::Issue)?;
        assert!(left(&store)?.is_empty());
        Ok(())
    }

    #[test]
    fn a_reported_finding_counts_for_its_own_exchange() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let login = capture(&store, "POST", "a.example/login", 200)?;
        capture(&store, "GET", "a.example/login", 200)?;
        capture(&store, "POST", "a.example/pay", 200)?;
        for (id, traffic_id) in [("F-1", Some(login)), ("F-import", None)] {
            store.upsert_finding(
                &FindingRecord {
                    id: id.into(),
                    title: "SQL injection".into(),
                    severity: "high".into(),
                    vuln_class: "CWE-89".into(),
                    status: "verified".into(),
                    asset_id: None,
                    traffic_id,
                    summary: String::new(),
                    poc_script: None,
                    created_at_ms: 1,
                },
                domain::VerdictSource::Scan,
            )?;
        }
        cover(
            &store,
            "Login form",
            CoverageOutcome::Reported,
            &cite(&[], "F-1"),
        )?;
        assert_eq!(left(&store)?, ["GET /login", "POST /pay"]);
        // No exchange to go by, so what the entry names counts.
        cover(
            &store,
            "POST /pay",
            CoverageOutcome::Reported,
            &cite(&[], "F-import"),
        )?;
        assert_eq!(left(&store)?, ["GET /login"]);
        Ok(())
    }

    #[test]
    fn an_entry_a_person_wrote_counts_for_what_it_names() -> TestResult {
        for (surface, expected) in [
            // The whole host is not each of its endpoints.
            (
                "https://a.example",
                vec![
                    r#"GET / "https://b.example""#,
                    "GET /api/users",
                    "POST /api/users",
                ],
            ),
            (
                "/api/users",
                vec![
                    r#"GET / "https://a.example" "https://b.example""#,
                    "POST /api/users",
                ],
            ),
            (
                "POST /api/*",
                vec![
                    r#"GET / "https://a.example" "https://b.example""#,
                    "GET /api/users",
                ],
            ),
        ] {
            let store = WorkspaceStore::open_in_memory()?;
            capture(&store, "GET", "a.example/", 200)?;
            capture(&store, "GET", "b.example/", 200)?;
            capture(&store, "GET", "a.example/api/users", 200)?;
            capture(&store, "POST", "a.example/api/users", 201)?;
            cover(&store, surface, CoverageOutcome::NoIssueFound, "")?;
            let left: Vec<String> = left(&store)?
                .into_iter()
                .map(|line| {
                    if line.starts_with("GET / ") {
                        line
                    } else {
                        line.split(" \"").next().unwrap_or_default().to_string()
                    }
                })
                .collect();
            assert_eq!(left, expected, "{surface}");
        }
        Ok(())
    }

    #[test]
    fn a_list_that_cannot_be_made_is_an_error_not_an_empty_one() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let id = capture(&store, "GET", "a.example/api", 200)?;
        let unscoped = ScopePolicy::new(vec![], vec![], true);
        let scoped = ScopePolicy::new(vec!["a.example".into()], vec![], true);
        let ask =
            |policy: &ScopePolicy, arguments: Value| api_map_call(&store, None, policy, &arguments);
        assert!(ask(&unscoped, json!({ "untested": true })).is_err());
        assert!(ask(&unscoped, json!({ "untested": false })).is_ok());
        assert!(ask(&scoped, json!({ "untested": "yes" })).is_err());
        assert!(ask(&scoped, json!({ "untested": true, "path": "/api" })).is_err());
        cover(&store, "/api", CoverageOutcome::RuledOut, &cite(&[id], ""))?;
        assert!(left(&store)?.is_empty());
        assert!(ask(&scoped, json!({ "untested": true, "host": "a.example" })).is_ok());
        assert!(ask(&scoped, json!({ "untested": true, "host": "typo.example" })).is_err());
        Ok(())
    }

    #[test]
    fn a_test_answered_with_404_counts_for_its_endpoint() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        capture(&store, "GET", "a.example/users/7", 200)?;
        let probe = capture(&store, "GET", "a.example/users/8", 404)?;
        assert_eq!(left(&store)?, ["GET /users/{id}"]);
        cover(
            &store,
            "/users/{id}",
            CoverageOutcome::NoIssueFound,
            &cite(&[probe], ""),
        )?;
        assert!(left(&store)?.is_empty());
        Ok(())
    }

    #[test]
    fn a_test_for_one_risk_area_takes_the_endpoint_off_the_list() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let id = capture(&store, "GET", "a.example/users/7", 200)?;
        // Tested for IDOR; the XSS that is still open does not bring it back.
        cover(
            &store,
            "/users/{id}",
            CoverageOutcome::NoIssueFound,
            &cite(&[id], ""),
        )?;
        store.upsert_coverage_entry(&CoverageEntryRecord {
            id: "cov-agent:/users/{id}:xss".into(),
            surface: "/users/{id}".into(),
            risk_area: "XSS".into(),
            outcome: "needs_followup".into(),
            evidence: String::new(),
            reason: String::new(),
            updated_at_ms: 1,
        })?;
        assert!(left(&store)?.is_empty());
        Ok(())
    }

    #[test]
    fn a_placeholder_in_an_entry_is_not_every_word_in_its_place() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        capture(&store, "GET", "a.example/users/7", 200)?;
        capture(&store, "GET", "a.example/users/settings", 200)?;
        cover(&store, "/users/{id}", CoverageOutcome::NoIssueFound, "")?;
        assert_eq!(left(&store)?, ["GET /users/settings"]);
        Ok(())
    }

    #[test]
    fn an_old_entry_of_the_agent_without_evidence_counts_for_nothing() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        capture(&store, "GET", "a.example/login", 200)?;
        store.upsert_coverage_entry(&CoverageEntryRecord {
            id: "cov-agent:/login:idor".into(),
            surface: "/login".into(),
            risk_area: "IDOR".into(),
            outcome: "no_issue_found".into(),
            evidence: String::new(),
            reason: String::new(),
            updated_at_ms: 1,
        })?;
        assert_eq!(left(&store)?, ["GET /login"]);
        Ok(())
    }

    #[test]
    fn what_is_not_listed_does_not_use_up_the_room_of_the_list() -> TestResult {
        // Another site, and paths that were tested.
        for host in ["ads.example", "b.example"] {
            let store = WorkspaceStore::open_in_memory()?;
            capture(&store, "GET", "a.example/admin/export", 200)?;
            for i in 0..proxy::traffic_schema::MAX_PATH_TEMPLATES {
                capture(&store, "GET", &format!("{host}/track/page-{i}x"), 200)?;
            }
            cover(&store, "/track/*", CoverageOutcome::NoIssueFound, "")?;
            assert_eq!(left(&store)?, ["GET /admin/export"], "{host}");
        }
        Ok(())
    }
}
