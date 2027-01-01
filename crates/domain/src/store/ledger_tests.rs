//! Subjects, tries and links as a person sees them.

use std::error::Error;
use std::path::Path;

use rusqlite::Connection;

use super::{
    Check, EvidenceRole, FindingRecord, FindingRetestInput, FindingTriageRecord, LinkId, NewTry,
    ParamLocation, ParamRef, ProvenFinding, Role, TrafficRecord, TrafficScheme, TryActor,
    TryReason, Verdict, VerdictBy, WorkspaceStore,
};
use crate::blobs::BlobStore;
use crate::endpoint::{EndpointKey, RouteSource, Server, SourceKind};
use crate::store::MIGRATIONS;

type Outcome = Result<(), Box<dyn Error>>;

fn endpoint(method: &str, url: &str) -> Result<EndpointKey, &'static str> {
    EndpointKey::observed(method, url).ok_or("url")
}

fn exchange(
    store: &WorkspaceStore,
    method: &str,
    host: &str,
    path: &str,
    at_ms: i64,
) -> Result<i64, Box<dyn Error>> {
    Ok(store.record_traffic(&TrafficRecord {
        timestamp_ms: at_ms,
        method: method.into(),
        host: host.into(),
        path: path.into(),
        status_code: 200,
        scheme: TrafficScheme::Https,
        request_headers_json: "[]".into(),
        response_headers_json: "[]".into(),
        ..TrafficRecord::default()
    })?)
}

fn tried(role: &str, verdict: Verdict, at_ms: i64, base: Option<i64>) -> NewTry {
    NewTry {
        param: ParamRef::named(ParamLocation::Query, "q"),
        check: Some(Check {
            name: "xss".into(),
            version: "1".into(),
        }),
        role: match role {
            "" => Role::Unknown,
            name => Role::Named(name.into()),
        },
        actor: TryActor::Scanner,
        verdict,
        supersedes: None,
        finding: None,
        run: "r".into(),
        at_ms,
        exchanges: base
            .into_iter()
            .map(|id| (EvidenceRole::Base, id))
            .collect(),
    }
}

/// One line for each cell of the ledger.
fn stands(store: &WorkspaceStore) -> Result<Vec<String>, Box<dyn Error>> {
    let mut lines = Vec::new();
    for entry in store.ledger(None)? {
        let endpoint = entry.subject.endpoint.ok_or("endpoint")?;
        for cell in entry.cells {
            let later = cell.later_no_issue.map_or("", |_| " then no_issue");
            lines.push(format!(
                "{} {} {} {}{later}",
                endpoint.method(),
                endpoint.template(),
                cell.role,
                cell.standing.verdict.outcome()
            ));
        }
    }
    Ok(lines)
}

#[test]
fn an_issue_stands_and_only_a_conclusion_replaces_one() -> Outcome {
    let store = WorkspaceStore::open_in_memory()?;
    let get = endpoint("GET", "https://a.test/found-then-clean")?;
    let other = endpoint("GET", "https://a.test/clean-then-found")?;
    let not_run = || Verdict::NotRun(TryReason::BudgetSpent);
    let ids = store.record_tries(
        &get,
        None,
        &[
            tried("", Verdict::Issue, 1, None),
            tried("", Verdict::NoIssue, 2, None),
            tried("", not_run(), 3, None),
        ],
    )?;
    store.record_tries(
        &other,
        None,
        &[
            tried("", Verdict::NoIssue, 1, None),
            tried("", Verdict::Issue, 2, None),
            tried("", not_run(), 3, None),
        ],
    )?;
    assert_eq!(
        stands(&store)?,
        [
            "GET /clean-then-found unknown role issue",
            "GET /found-then-clean unknown role issue then no_issue",
        ]
    );
    // A try that names it, as a retest that shows the fix, closes the issue.
    let mut fixed = tried("", Verdict::NoIssue, 4, None);
    fixed.supersedes = ids.first().cloned();
    store.record_tries(&get, None, &[fixed])?;
    assert_eq!(
        stands(&store)?.get(1).map(String::as_str),
        Some("GET /found-then-clean unknown role no_issue")
    );
    Ok(())
}

#[test]
fn a_role_a_method_and_an_unknown_role_each_stand_alone() -> Outcome {
    let store = WorkspaceStore::open_in_memory()?;
    let get = endpoint("GET", "https://a.test/o/1")?;
    let delete = endpoint("DELETE", "https://a.test/o/1")?;
    store.record_tries(
        &get,
        None,
        &[
            tried("admin", Verdict::Issue, 1, None),
            tried("guest", Verdict::NoIssue, 2, None),
            tried("", Verdict::NoIssue, 3, None),
        ],
    )?;
    store.record_tries(&delete, None, &[tried("admin", Verdict::NoIssue, 4, None)])?;
    assert_eq!(
        stands(&store)?,
        [
            "DELETE /o/{id} admin no_issue",
            "GET /o/{id} unknown role no_issue",
            "GET /o/{id} admin issue",
            "GET /o/{id} guest no_issue",
        ]
    );
    Ok(())
}

#[test]
fn deleted_evidence_stays_deleted_and_the_database_refuses_a_change() -> Outcome {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("workspace.sqlite");
    let blobs = BlobStore::open(dir.path().join("blobs"))?;
    let store = WorkspaceStore::open(&db)?;
    let id = exchange(&store, "GET", "a.test:443", "/u/7", 100)?;
    let key = endpoint("GET", "https://a.test/u/7")?;
    store.record_tries(&key, None, &[tried("", Verdict::NoIssue, 1, Some(id))])?;
    let elsewhere = endpoint("GET", "https://a.test/other")?;
    let refused = store.record_tries(&elsewhere, None, &[tried("", Verdict::Issue, 1, Some(id))]);
    assert!(refused.is_err(), "{refused:?}");
    assert_eq!(store.tries()?.len(), 1);

    let evidence = |store: &WorkspaceStore| -> Result<Vec<bool>, Box<dyn Error>> {
        Ok(store.tries()?[0]
            .exchanges
            .iter()
            .map(|e| e.deleted)
            .collect())
    };
    assert_eq!(evidence(&store)?, [false]);
    store.delete_traffic(&[id], &blobs)?;
    assert_eq!(evidence(&store)?, [true]);

    let conn = Connection::open(&db)?;
    for change in [
        "UPDATE tries SET outcome = 'issue'",
        "DELETE FROM tries",
        "INSERT OR REPLACE INTO tries SELECT * FROM tries",
        "UPDATE try_exchanges SET deleted = 0",
        "DELETE FROM try_exchanges",
        "DELETE FROM subjects",
        "UPDATE subjects SET host = 'b.test'",
    ] {
        assert!(conn.execute_batch(change).is_err(), "{change}");
    }

    // Salvage forgets which ids were used, so the next exchange gets the old one.
    drop(conn);
    drop(store);
    let new = dir.path().join("salvaged");
    super::salvage_workspace(dir.path(), &new)?;
    let salvaged = WorkspaceStore::open(crate::store::workspace_database(&new))?;
    assert_eq!(exchange(&salvaged, "GET", "a.test:443", "/u/8", 200)?, id);
    assert_eq!(evidence(&salvaged)?, [true]);
    Ok(())
}

fn spec(path: &str) -> EndpointKey {
    let source = RouteSource {
        kind: SourceKind::OpenApi,
        document: "d".into(),
    };
    EndpointKey::declared("GET", Server::of("https://a.test"), path, source)
}

/// The tries shown on each endpoint of the ledger.
fn shown(store: &WorkspaceStore) -> Result<Vec<(String, usize)>, Box<dyn Error>> {
    let mut shown = Vec::new();
    for entry in store.ledger(None)? {
        let endpoint = entry.subject.endpoint.ok_or("endpoint")?;
        shown.push((endpoint.template().to_string(), entry.cells.len()));
    }
    Ok(shown)
}

/// The number of the link the listing names for the endpoint `path`.
fn link_of(store: &WorkspaceStore, path: &str) -> Result<LinkId, Box<dyn Error>> {
    let ledger = store.ledger(None)?;
    let link = ledger
        .iter()
        .flat_map(|entry| &entry.linked)
        .find(|(joined, _)| {
            joined
                .endpoint
                .as_ref()
                .is_some_and(|e| e.template() == path)
        })
        .map(|(_, link)| *link);
    Ok(link.ok_or("no link")?)
}

#[test]
fn a_rejected_route_gives_way_to_the_next_and_no_import_brings_it_back() -> Outcome {
    let store = WorkspaceStore::open_in_memory()?;
    let alice = endpoint("GET", "https://a.test/users/alice")?;
    store.record_tries(&alice, None, &[tried("", Verdict::Issue, 1, None)])?;
    let file = [spec("/users/{name}"), spec("/{kind}/{name}")];
    assert_eq!(store.declare_routes(&file)?.links, 1);
    let narrow = link_of(&store, "/users/alice")?;
    let on = |template: &str| -> Result<usize, Box<dyn Error>> {
        let found = shown(&store)?.into_iter().find(|(t, _)| t == template);
        Ok(found.map_or(0, |(_, cells)| cells))
    };
    assert_eq!(on("/users/{name}")?, 1);
    store.judge_link(narrow, false)?;
    // The next route that covers it takes it at once, and no import brings the first back.
    assert_eq!(store.declare_routes(&file)?.links, 0);
    assert_eq!((on("/{kind}/{name}")?, on("/users/{name}")?), (1, 0));
    let wide = link_of(&store, "/users/alice")?;
    store.judge_link(wide, true)?;
    // A confirmed link does not give way to another.
    let why = store.judge_link(narrow, true).err().ok_or("confirmed")?;
    assert!(why.to_string().contains("Reject that one first"), "{why}");
    store.judge_link(wide, false)?;
    assert_eq!(store.declare_routes(&file)?.links, 0);
    store.judge_link(narrow, true)?;
    assert_eq!(on("/users/{name}")?, 1);
    Ok(())
}

#[test]
fn fixed_text_wins_over_a_parameter_when_a_route_is_declared_by_name() -> Outcome {
    let store = WorkspaceStore::open_in_memory()?;
    let export = endpoint("GET", "https://a.test/files/export")?;
    store.record_tries(&export, None, &[tried("", Verdict::Issue, 1, None)])?;
    store.declare_routes(&[spec("/files/{name}")])?;
    assert_eq!(shown(&store)?, [("/files/{name}".to_string(), 1)]);
    // Declared by name later, it is an endpoint of its own again.
    store.declare_routes(&[spec("/files/export")])?;
    assert_eq!(
        shown(&store)?,
        [
            ("/files/export".to_string(), 1),
            ("/files/{name}".to_string(), 0)
        ]
    );
    Ok(())
}

#[test]
fn a_purge_of_a_host_leaves_its_name_in_none_of_the_new_tables() -> Outcome {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("workspace.sqlite");
    let blobs = BlobStore::open(dir.path().join("blobs"))?;
    let store = WorkspaceStore::open(&db)?;
    let gone = exchange(&store, "GET", "client.example:443", "/users/alice", 1)?;
    let key = endpoint("GET", "https://client.example/users/alice")?;
    let mut found = tried("admin", Verdict::Issue, 1, Some(gone));
    found.finding = Some("f-1".into());
    store.record_tries(&key, None, &[found])?;
    let route = EndpointKey::declared(
        "GET",
        Server::of("https://client.example"),
        "/users/{name}",
        RouteSource {
            kind: SourceKind::OpenApi,
            document: "d".into(),
        },
    );
    store.declare_routes(std::slice::from_ref(&route))?;
    let kept = endpoint("GET", "https://other.test/users/alice2")?;
    let stays = exchange(&store, "GET", "other.test:443", "/users/alice2", 2)?;
    store.record_tries(&kept, None, &[tried("", Verdict::NoIssue, 2, Some(stays))])?;

    store.purge_traffic_by_host("client.example:443", &blobs)?;
    let conn = Connection::open(&db)?;
    for table in [
        "subjects",
        "tries",
        "try_exchanges",
        "links",
        "ledger_purge",
    ] {
        let mut stmt = conn.prepare(&format!("SELECT * FROM {table}"))?;
        let width = stmt.column_count();
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            for column in 0..width {
                let text = format!("{:?}", row.get_ref(column)?.as_str_or_null());
                assert!(!text.contains("client.example"), "{table}: {text}");
            }
        }
    }
    assert_eq!(store.subjects(None)?.len(), 1);
    assert_eq!(store.tries()?.len(), 1);
    store.purge_all_traffic(&blobs)?;
    assert!(store.subjects(None)?.is_empty() && store.tries()?.is_empty());
    Ok(())
}

/// The servers that still have a subject.
fn servers_kept(store: &WorkspaceStore) -> Result<Vec<String>, Box<dyn Error>> {
    let mut kept: Vec<String> = store
        .subjects(None)?
        .iter()
        .filter_map(|s| s.endpoint.as_ref()?.server().map(ToString::to_string))
        .collect();
    kept.sort();
    Ok(kept)
}

#[test]
fn a_purge_takes_the_ledger_of_only_the_servers_that_lose_their_last_exchange() -> Outcome {
    let dir = tempfile::tempdir()?;
    let blobs = BlobStore::open(dir.path().join("blobs"))?;
    let store = WorkspaceStore::open(dir.path().join("workspace.sqlite"))?;
    // As the proxy, an imported HAR without a port, and an IPv6 address are recorded.
    let rows = [
        ("a.test:443", "https"),
        ("a.test", "https"),
        ("a.test:8443", "https"),
        ("a.test:80", "http"),
        ("[::1]:8080", "http"),
        ("b.test:443", "https"),
    ];
    for (at, (host, name)) in rows.into_iter().enumerate() {
        let scheme = if name == "https" {
            TrafficScheme::Https
        } else {
            TrafficScheme::Http
        };
        let id = store.record_traffic(&TrafficRecord {
            timestamp_ms: 1,
            method: "GET".into(),
            host: host.into(),
            path: format!("/p{at}"),
            scheme,
            request_headers_json: "[]".into(),
            response_headers_json: "[]".into(),
            ..TrafficRecord::default()
        })?;
        let url = format!("{name}://{host}/p{at}");
        store.record_tries(
            &endpoint("GET", &url)?,
            None,
            &[tried("", Verdict::NoIssue, 1, Some(id))],
        )?;
    }
    let all = [
        "http://[::1]:8080",
        "http://a.test",
        "https://a.test",
        "https://a.test",
        "https://a.test:8443",
        "https://b.test",
    ];
    assert_eq!(servers_kept(&store)?, all);
    // The exchanges of `a.test:443` still stand behind what the portless one shares with them.
    store.purge_traffic_by_host("a.test", &blobs)?;
    assert_eq!(servers_kept(&store)?, all);
    // Nothing matches: nothing goes.
    store.purge_traffic_by_host("a.test:9", &blobs)?;
    assert_eq!(servers_kept(&store)?, all);
    store.purge_traffic_by_host("a.test:443", &blobs)?;
    assert_eq!(
        servers_kept(&store)?,
        [
            "http://[::1]:8080",
            "http://a.test",
            "https://a.test:8443",
            "https://b.test"
        ]
    );
    store.purge_traffic_by_origin("a.test:80", &["http"], &blobs)?;
    store.purge_traffic_by_host("[::1]:8080", &blobs)?;
    assert_eq!(
        servers_kept(&store)?,
        ["https://a.test:8443", "https://b.test"]
    );
    Ok(())
}

#[test]
fn a_verdict_on_the_finding_ends_the_issue_it_came_from_and_a_reopening_restores_it() -> Outcome {
    let store = WorkspaceStore::open_in_memory()?;
    store.upsert_finding(
        &FindingRecord {
            id: "f-1".into(),
            title: "XSS".into(),
            severity: "high".into(),
            vuln_class: "CWE-79".into(),
            status: "candidate".into(),
            asset_id: None,
            traffic_id: None,
            summary: String::new(),
            poc_script: None,
            created_at_ms: 1,
        },
        crate::VerdictSource::Scan,
    )?;
    let key = endpoint("GET", "https://a.test/x")?;
    let mut found = tried("", Verdict::Issue, 1, None);
    found.finding = Some("f-1".into());
    store.record_tries(&key, None, &[found])?;
    let stands = |store: &WorkspaceStore| -> Result<(String, TryActor), Box<dyn Error>> {
        let cell = store.ledger(None)?.remove(0).cells.remove(0);
        Ok((
            cell.standing.verdict.outcome().to_string(),
            cell.standing.actor,
        ))
    };
    let ids = ["f-1".to_string()];
    store.set_findings_triage_state(&ids, "false_positive")?;
    assert_eq!(stands(&store)?, ("no_issue".into(), TryActor::Person));
    store.set_findings_triage_state(&ids, "confirmed")?;
    assert_eq!(stands(&store)?, ("issue".into(), TryActor::Person));
    store.set_findings_lane(&ids, crate::FindingLane::Refuted)?;
    assert_eq!(stands(&store)?.0, "no_issue");
    store.set_findings_lane(&ids, crate::FindingLane::Candidate)?;
    assert_eq!(stands(&store)?.0, "issue");
    store.record_finding_retest("f-1", 5, "inconclusive", None, "?", None)?;
    assert_eq!(stands(&store)?.0, "issue");
    store.record_finding_retest("f-1", 6, "fixed", Some(403), "denied", None)?;
    assert_eq!(stands(&store)?, ("no_issue".into(), TryActor::Person));
    store.record_finding_retest("f-1", 7, "still_vulnerable", Some(200), "back", None)?;
    assert_eq!(stands(&store)?.0, "issue");
    // What a retest run shows, it says itself, once the finding is the machine's again.
    store.set_findings_triage_state(&ids, "pending")?;
    let run = FindingRetestInput {
        finding_id: "f-1",
        timestamp_ms: 8,
        verdict: "fixed",
        status_code: Some(403),
        summary: "denied",
        evidence_blob_hash: None,
        given_by: VerdictBy::Run,
    };
    store.record_finding_retest_with_events(&run, None)?;
    assert_eq!(stands(&store)?, ("no_issue".into(), TryActor::Retest));
    store.record_finding_retest("f-1", 9, "still_vulnerable", Some(200), "back", None)?;
    // A proof that did not hold is nobody's verdict: a note written on it ends no issue.
    let mut triage = FindingTriageRecord {
        finding_id: "f-1".into(),
        fingerprint: String::new(),
        poe_level: "L1".into(),
        triage_status: "pending".into(),
        verification_note: "Dismissed: the oracle did not match".into(),
        updated_at_ms: 10,
    };
    let finding = store.get_finding("f-1")?.ok_or("finding")?;
    store.record_proven_finding(&ProvenFinding {
        finding: &FindingRecord {
            status: "dismissed".into(),
            ..finding
        },
        cvss4_vector: Some("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"),
        lane: crate::FindingLane::Refuted,
        triage: &triage,
        evidence: &[],
        replay: None,
        retest_check: None,
    })?;
    triage.updated_at_ms = 11;
    store.upsert_finding_triage(&triage, crate::VerdictSource::Scan)?;
    assert_eq!(stands(&store)?.0, "issue");
    // The person who then calls it a false positive has judged it.
    store.set_findings_triage_state(&ids, "false_positive")?;
    assert_eq!(stands(&store)?.0, "no_issue");
    Ok(())
}

/// A finding with an issue recorded on `https://a.test/x`, as the scanner leaves them.
fn found_on_x(store: &WorkspaceStore, id: &str, at_ms: i64) -> Outcome {
    store.upsert_finding(&finding(id, "candidate"), crate::VerdictSource::Scan)?;
    let mut found = tried("", Verdict::Issue, at_ms, None);
    found.finding = Some(id.into());
    store.record_tries(&endpoint("GET", "https://a.test/x")?, None, &[found])?;
    Ok(())
}

fn finding(id: &str, status: &str) -> FindingRecord {
    FindingRecord {
        id: id.into(),
        title: "XSS".into(),
        severity: "high".into(),
        vuln_class: "CWE-79".into(),
        status: status.into(),
        asset_id: None,
        traffic_id: None,
        summary: String::new(),
        poc_script: None,
        created_at_ms: 1,
    }
}

/// The outcome, reason and actor of the one cell.
fn standing(store: &WorkspaceStore) -> Result<String, Box<dyn Error>> {
    let cell = store.ledger(None)?.remove(0).cells.remove(0);
    let verdict = cell.standing.verdict;
    let why = verdict.reason();
    Ok(format!(
        "{} {} {}",
        verdict.outcome(),
        why.as_ref().map_or("-", TryReason::as_str),
        cell.standing.actor
    ))
}

#[test]
fn a_write_that_changes_nothing_about_a_fixed_finding_leaves_what_was_found_since() -> Outcome {
    let store = WorkspaceStore::open_in_memory()?;
    found_on_x(&store, "f-1", 1)?;
    let ids = ["f-1".to_string()];
    store.set_findings_triage_state(&ids, "fixed")?;
    // A rescan finds it again; the finding stays fixed.
    found_on_x_again(&store)?;
    store.record_finding_retest("f-1", 2, "inconclusive", None, "?", None)?;
    store.set_finding_proof("f-1", None, Some("note"))?;
    assert_eq!(standing(&store)?, "issue - scanner");
    Ok(())
}

fn found_on_x_again(store: &WorkspaceStore) -> Outcome {
    let mut again = tried("", Verdict::Issue, 2, None);
    again.finding = Some("f-1".into());
    store.record_tries(&endpoint("GET", "https://a.test/x")?, None, &[again])?;
    Ok(())
}

#[test]
fn a_status_a_person_writes_on_a_finding_settles_its_tries() -> Outcome {
    let store = WorkspaceStore::open_in_memory()?;
    found_on_x(&store, "f-1", 1)?;
    store.set_findings_triage_state(&["f-1".to_string()], "false_positive")?;
    assert_eq!(standing(&store)?, "no_issue - person");
    Ok(())
}

#[test]
fn a_deleted_findings_issue_stands_as_unclear_over_older_clean_tries() -> Outcome {
    let store = WorkspaceStore::open_in_memory()?;
    let key = endpoint("GET", "https://a.test/x")?;
    store.record_tries(&key, None, &[tried("", Verdict::NoIssue, 1, None)])?;
    found_on_x(&store, "f-1", 2)?;
    assert_eq!(standing(&store)?, "issue - scanner");
    store.delete_findings(&["f-1".to_string()])?;
    assert_eq!(standing(&store)?, "unclear finding_deleted person");
    Ok(())
}

#[test]
fn a_lead_a_person_verifies_is_an_issue_by_that_person() -> Outcome {
    for verify in [true, false] {
        let store = WorkspaceStore::open_in_memory()?;
        store.upsert_finding(&finding("f-1", "candidate"), crate::VerdictSource::Scan)?;
        let mut lead = tried("", Verdict::Unclear(TryReason::LeadOnly), 1, None);
        lead.finding = Some("f-1".into());
        store.record_tries(&endpoint("GET", "https://a.test/x")?, None, &[lead])?;
        let ids = ["f-1".to_string()];
        if verify {
            store.set_findings_triage_state(&ids, "confirmed")?;
        } else {
            store.set_findings_lane(&ids, crate::FindingLane::Exploited)?;
        }
        assert_eq!(standing(&store)?, "issue - person");
    }
    Ok(())
}

#[test]
fn a_purge_of_a_host_history_no_longer_holds_still_takes_its_ledger() -> Outcome {
    let dir = tempfile::tempdir()?;
    let blobs = BlobStore::open(dir.path().join("blobs"))?;
    let store = WorkspaceStore::open(dir.path().join("workspace.sqlite"))?;
    let id = exchange(&store, "GET", "client.example:443", "/x", 1)?;
    let key = endpoint("GET", "https://client.example/x")?;
    store.record_tries(&key, None, &[tried("", Verdict::NoIssue, 1, Some(id))])?;
    store.delete_traffic(&[id], &blobs)?;
    assert_eq!(store.subjects(None)?.len(), 1);
    store.purge_traffic_by_host("client.example:443", &blobs)?;
    assert!(store.subjects(None)?.is_empty() && store.tries()?.is_empty());
    Ok(())
}

#[test]
fn a_link_confirmed_again_takes_the_place_of_the_one_made_since() -> Outcome {
    let store = WorkspaceStore::open_in_memory()?;
    let alice = endpoint("GET", "https://a.test/users/alice")?;
    store.record_tries(&alice, None, &[tried("", Verdict::Issue, 1, None)])?;
    store.declare_routes(&[spec("/users/{name}"), spec("/{kind}/{name}")])?;
    let narrow = link_of(&store, "/users/alice")?;
    store.judge_link(narrow, false)?;
    store.judge_link(narrow, true)?;
    assert_eq!(link_of(&store, "/users/alice")?, narrow);
    Ok(())
}

#[test]
fn a_proof_of_a_fixed_finding_brings_its_issue_back() -> Outcome {
    let store = WorkspaceStore::open_in_memory()?;
    found_on_x(&store, "f-1", 1)?;
    let run = FindingRetestInput {
        finding_id: "f-1",
        timestamp_ms: 2,
        verdict: "fixed",
        status_code: Some(403),
        summary: "denied",
        evidence_blob_hash: None,
        given_by: VerdictBy::Run,
    };
    store.record_finding_retest_with_events(&run, None)?;
    store.record_proven_finding(&ProvenFinding {
        finding: &finding("f-1", "verified"),
        cvss4_vector: Some("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"),
        lane: crate::FindingLane::Exploited,
        triage: &FindingTriageRecord {
            finding_id: "f-1".into(),
            fingerprint: String::new(),
            poe_level: "L3".into(),
            triage_status: "confirmed".into(),
            verification_note: String::new(),
            updated_at_ms: 2,
        },
        evidence: &[],
        replay: None,
        retest_check: None,
    })?;
    assert_eq!(standing(&store)?, "issue - proof");
    Ok(())
}

#[test]
fn a_fix_shown_after_a_finding_was_found_again_ends_the_new_issue() -> Outcome {
    let store = WorkspaceStore::open_in_memory()?;
    found_on_x(&store, "f-1", 1)?;
    store.record_finding_retest("f-1", 2, "fixed", Some(403), "denied", None)?;
    found_on_x_again(&store)?;
    store.record_finding_retest("f-1", 3, "inconclusive", None, "?", None)?;
    assert_eq!(standing(&store)?, "issue - scanner");
    store.record_finding_retest("f-1", 4, "fixed", Some(403), "denied", None)?;
    assert_eq!(standing(&store)?, "no_issue - person");
    Ok(())
}

#[test]
fn what_is_tested_follows_what_stands() -> Outcome {
    let store = WorkspaceStore::open_in_memory()?;
    let id = exchange(&store, "GET", "a.test:443", "/x", 1)?;
    let key = endpoint("GET", "https://a.test/x")?;
    store.upsert_finding(&finding("f-1", "candidate"), crate::VerdictSource::Scan)?;
    let mut lead = tried("", Verdict::Unclear(TryReason::LeadOnly), 1, Some(id));
    lead.finding = Some("f-1".into());
    store.record_tries(
        &key,
        None,
        &[tried("", Verdict::NoIssue, 1, Some(id)), lead],
    )?;
    store.set_findings_triage_state(&["f-1".to_string()], "confirmed")?;
    // The issue the lead became rests on the lead's exchange.
    assert_eq!(store.ledger(None)?[0].cells[0].standing.exchanges.len(), 1);
    assert!(store.tested_subjects()?.contains(&key.id()));
    store.delete_findings(&["f-1".to_string()])?;
    assert!(store.tested_subjects()?.is_empty());
    Ok(())
}

#[test]
fn a_purge_of_an_ipv6_address_without_brackets_is_refused() -> Outcome {
    let dir = tempfile::tempdir()?;
    let blobs = BlobStore::open(dir.path().join("blobs"))?;
    let store = WorkspaceStore::open(dir.path().join("workspace.sqlite"))?;
    exchange(&store, "GET", "[::1]:8080", "/x", 1)?;
    for refused in [
        store.purge_traffic_by_host("::1", &blobs),
        store.purge_traffic_by_origin("::1", &["https"], &blobs),
    ] {
        let why = refused.err().ok_or("purged")?.to_string();
        assert!(why.contains("[::1]:8080"), "{why}");
    }
    assert_eq!(
        store.purge_traffic_by_host("[::1]:8080", &blobs)?.deleted,
        1
    );
    Ok(())
}

/// Every row of the tables a database of the schema before this one had.
fn old_rows(db: &Path, tables: &[String]) -> Result<Vec<String>, Box<dyn Error>> {
    let conn = Connection::open(db)?;
    let mut out = Vec::new();
    for table in tables {
        let mut stmt = conn.prepare(&format!("SELECT * FROM \"{table}\""))?;
        let width = stmt.column_count();
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let values: Result<Vec<_>, _> = (0..width).map(|i| row.get_ref(i)).collect();
            out.push(format!("{table}: {:?}", values?));
        }
    }
    Ok(out)
}

#[test]
fn an_old_workspace_keeps_every_row_and_an_archive_carries_the_ledger() -> Outcome {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("workspace");
    std::fs::create_dir_all(&root)?;
    let db = crate::store::workspace_database(&root);
    let before: Vec<String> = MIGRATIONS
        .iter()
        .map(|(name, _)| (*name).to_string())
        .filter(|name| name != super::subjects::MIGRATION_0035_NAME)
        .collect();
    WorkspaceStore::create_with_migrations(&db, Some(&before))?;
    Connection::open(&db)?.execute_batch(
        "INSERT INTO assets (id, kind, label, created_at_ms) VALUES ('a', 'endpoint', 'GET /x', 1);
         INSERT INTO traffic_exchanges (timestamp_ms, method, host, path, status_code, scheme)
             VALUES (1, 'GET', 'a.test', '/x', 200, 'https');
         INSERT INTO coverage_entries (id, surface, risk_area, outcome, evidence, reason,
             updated_at_ms) VALUES ('c', '/x', 'XSS', 'no_issue_found', '', '', 1);",
    )?;
    let tables: Vec<String> = Connection::open(&db)?
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name <> 'schema_migrations'
                 AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY name",
        )?
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    let old = old_rows(&db, &tables)?;
    let store = WorkspaceStore::open(&db)?;
    assert_eq!(old_rows(&db, &tables)?, old);

    let key = endpoint("GET", "https://a.test/x")?;
    store.record_tries(&key, None, &[tried("", Verdict::NoIssue, 1, Some(1))])?;
    let (tries, ledger) = (store.tries()?, store.ledger(None)?);
    drop(store);
    let archive = dir.path().join("a.tar.gz");
    crate::archive::export_workspace_archive(&root, &archive, 1)?;
    let restored = dir.path().join("restored");
    crate::archive::restore_workspace_archive(&archive, &restored)?;
    let store = WorkspaceStore::open(crate::store::workspace_database(&restored))?;
    assert_eq!(store.tries()?, tries);
    assert_eq!(store.ledger(None)?, ledger);
    Ok(())
}

#[test]
fn a_report_lists_what_could_not_be_tried_and_why_masked() -> Outcome {
    let store = WorkspaceStore::open_in_memory()?;
    let key = endpoint("GET", "https://a.test/x")?;
    store.record_tries(&key, None, &[tried("", Verdict::NoIssue, 1, None)])?;
    let report = |store: &WorkspaceStore| -> Result<String, Box<dyn Error>> {
        let ledger = store.ledger(None)?;
        Ok(
            crate::export_executive_report_html_linked("lab", &[], &[], &[])
                .with_untried(&ledger, |text| text.replace("a.test", "[host]"))
                .inline(),
        )
    };
    assert!(!report(&store)?.contains("without a conclusion"));
    let dead = endpoint("GET", "https://a.test/<y>")?;
    let why = Verdict::NotRun(TryReason::NoAnswer);
    store.record_tries(&dead, None, &[tried("", why, 2, None)])?;
    let html = report(&store)?;
    assert!(html.contains("without a conclusion") && html.contains("no answer"));
    assert!(html.contains("https://[host]/%3Cy%3E"), "{html}");
    assert!(!html.contains("a.test"));
    Ok(())
}

#[test]
fn a_path_segment_is_shown_by_its_word_or_the_name_of_its_parameter() {
    for (template, position, shown, fixed) in [
        ("/gone", 1, "path segment 1 `gone`", true),
        ("/users/{id}", 2, "path segment 2 `{id}`", false),
        ("/a/{n}.json", 2, "path segment 2 `{n}.json`", false),
    ] {
        let segment = ParamRef::PathSegment(position);
        assert_eq!(segment.shown(template), shown);
        assert_eq!(segment.is_fixed_word(template), fixed);
    }
}

/// Two fields are two inputs: a clean result on one covers nothing of the other.
#[test]
fn parameter_names_with_numbers_in_them_stay_apart() {
    let name = |name| ParamRef::named(ParamLocation::Json, name).to_string();
    assert_eq!(name("billingAddressLine1"), "json billingAddressLine1");
    assert_eq!(name("by/bob@corp.example/age"), "json by/{}/age");
}

#[test]
fn a_value_in_a_parameters_name_is_not_kept() -> Outcome {
    let store = WorkspaceStore::open_in_memory()?;
    let mut named = tried("", Verdict::NoIssue, 1, None);
    named.param = ParamRef::named(ParamLocation::Json, "members/bob@client.example/role");
    store.record_tries(&endpoint("GET", "https://a.test/x")?, None, &[named])?;
    let kept = store.tries()?.remove(0).param.to_string();
    assert!(!kept.contains("bob@"), "{kept}");
    Ok(())
}
