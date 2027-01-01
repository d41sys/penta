//! Which reports are one finding, in a new workspace and in one an earlier Penta wrote.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use domain::{
    FindingEvidenceRecord, FindingRecord, FindingTriageRecord, Imported, TrafficRecord,
    VerdictSource, WorkspaceStore, compute_finding_fingerprint, fingerprint_id,
    lookup_living_remediation,
};

fn finding(id: &str, summary: &str, traffic_id: Option<i64>) -> FindingRecord {
    FindingRecord {
        id: id.into(),
        title: "Object level authorization".into(),
        severity: "high".into(),
        vuln_class: "cwe-639".into(),
        status: "candidate".into(),
        asset_id: Some("origin:h.lab".into()),
        traffic_id,
        summary: summary.into(),
        poc_script: None,
        created_at_ms: 1,
    }
}

fn fp(path: &str) -> String {
    compute_finding_fingerprint("cwe-639", "h.lab", path)
}

/// What an earlier Penta stored for `path`: the lowercased path and no method.
fn old_fp(path: &str) -> String {
    fp(&path.to_ascii_lowercase())
        .split(':')
        .next()
        .unwrap()
        .to_string()
}

fn import(store: &WorkspaceStore, key: &str, summary: &str) -> Imported {
    let id = format!("new-{}", fingerprint_id(key));
    let triage = FindingTriageRecord {
        finding_id: id.clone(),
        fingerprint: key.into(),
        poe_level: "L1".into(),
        triage_status: "pending".into(),
        verification_note: String::new(),
        updated_at_ms: 2,
    };
    store
        .import_finding(&finding(&id, summary, None), &triage, "seen")
        .unwrap()
}

fn store_old(store: &WorkspaceStore, record: &FindingRecord, key: &str) {
    store
        .upsert_finding_dedup_with_fingerprint(record, key, VerdictSource::Scan)
        .unwrap();
}

fn triage_of(store: &WorkspaceStore, id: &str) -> FindingTriageRecord {
    store
        .list_finding_triages()
        .unwrap()
        .into_iter()
        .find(|t| t.finding_id == id)
        .unwrap()
}

#[test]
fn a_method_and_a_path_case_make_two_findings_and_an_unknown_method_meets_either() {
    let store = WorkspaceStore::open_in_memory().unwrap();
    assert_eq!(import(&store, &fp("GET /a"), ""), Imported::Added);
    assert_eq!(import(&store, &fp("DELETE /a"), ""), Imported::Added);
    assert_eq!(import(&store, &fp("GET /A"), ""), Imported::Added);
    // A tool that does not say the method.
    assert_eq!(import(&store, &fp("/a"), ""), Imported::Known);
    assert_eq!(import(&store, &fp("GET /a"), ""), Imported::Known);
    assert_eq!(store.list_findings().unwrap().len(), 3);

    // And the other way round: its finding takes the first method reported.
    let store = WorkspaceStore::open_in_memory().unwrap();
    assert_eq!(import(&store, &fp("/b"), ""), Imported::Added);
    assert_eq!(import(&store, &fp("GET /b"), ""), Imported::Known);
    assert_eq!(import(&store, &fp("DELETE /b"), ""), Imported::Added);
}

#[test]
fn an_old_finding_is_taken_over_with_its_id_and_verdict_and_stays_one() {
    let store = WorkspaceStore::open_in_memory().unwrap();
    store_old(
        &store,
        &finding("F-old", "seen", None),
        &old_fp("/Api/Items"),
    );
    store
        .set_findings_triage_state(&["F-old".into()], "false_positive")
        .unwrap();

    for _ in 0..2 {
        assert_eq!(import(&store, &fp("GET /Api/Items"), ""), Imported::Known);
    }
    assert_eq!(store.list_findings().unwrap().len(), 1);
    let triage = triage_of(&store, "F-old");
    assert_eq!(triage.triage_status, "false_positive");
    assert_eq!(triage.fingerprint, fp("GET /Api/Items"));
}

#[test]
fn an_old_finding_does_not_take_in_what_its_record_says_is_another() {
    let store = WorkspaceStore::open_in_memory().unwrap();
    let traffic = store
        .record_traffic(&TrafficRecord {
            method: "GET".into(),
            host: "h.lab".into(),
            path: "/items?x=1".into(),
            ..TrafficRecord::default()
        })
        .unwrap();
    let record = finding("F-get", "seen", Some(traffic));
    store_old(&store, &record, &old_fp("/items?x=1"));
    store
        .bind_finding_evidence_once(&FindingEvidenceRecord {
            id: 0,
            finding_id: "F-get".into(),
            traffic_id: traffic,
            poe_level: "L2".into(),
            note: String::new(),
            created_at_ms: 1,
        })
        .unwrap();
    let other = finding("F-case", "Match at `http://h.lab/Users`.", None);
    store_old(&store, &other, &old_fp("/users"));

    assert_eq!(
        import(&store, &fp("DELETE /items?x=1"), ""),
        Imported::Added
    );
    assert_eq!(import(&store, &fp("GET /items?x=1"), ""), Imported::Known);
    assert_eq!(import(&store, &fp("/users"), ""), Imported::Added);
    assert_eq!(import(&store, &fp("/Users"), ""), Imported::Known);
    assert_eq!(store.list_findings().unwrap().len(), 4);
}

#[test]
fn asvs_references_name_version_five_chapters() {
    for (class, chapter) in [
        ("CWE-639", "V8"),
        ("CWE-89", "V1"),
        ("CWE-78", "V1"),
        ("CWE-502", "V1"),
        ("CWE-611", "V1"),
        ("CWE-94", "V1"),
        ("CWE-79", "V1/V3"),
        ("CWE-347", "V9"),
        ("CWE-22", "V5"),
        ("CWE-287", "V6"),
        ("CWE-362", "V2"),
        ("CWE-200", "V14/V16"),
    ] {
        let refs = lookup_living_remediation(class).standard_refs;
        let want = format!("OWASP ASVS v5.0 {chapter}");
        assert!(refs.contains(&want), "{class}: {refs:?}");
    }
}

/// An old finding of `/a` with what it recorded: its PoC, its own exchange and one bound to it.
fn old_with_record(poc: Option<&str>, own: Option<&str>, bound: Option<&str>) -> WorkspaceStore {
    let store = WorkspaceStore::open_in_memory().unwrap();
    let exchange = |method: &str| {
        store
            .record_traffic(&TrafficRecord {
                method: method.into(),
                host: "h.lab".into(),
                path: "/a".into(),
                ..TrafficRecord::default()
            })
            .unwrap()
    };
    let mut record = finding("F-old", "seen", own.map(exchange));
    record.poc_script = poc.map(Into::into);
    store_old(&store, &record, &old_fp("/a"));
    if let Some(method) = bound {
        store
            .bind_finding_evidence_once(&FindingEvidenceRecord {
                id: 0,
                finding_id: "F-old".into(),
                traffic_id: exchange(method),
                poe_level: "L2".into(),
                note: String::new(),
                created_at_ms: 1,
            })
            .unwrap();
    }
    store
}

#[test]
fn an_old_finding_keeps_the_method_of_its_own_poc_and_exchange() {
    const URL: &str = "http://h.lab/a";
    // PoC, own exchange, bound exchange; the method it has and one it has not.
    let poc = |options: &str| Some(format!("curl -sS {options} '{URL}'"));
    let cases = [
        (
            poc("-X 'DELETE'"),
            Some("DELETE"),
            Some("GET"),
            "DELETE",
            "GET",
        ),
        (poc("-X 'DELETE'"), None, Some("GET"), "DELETE", "GET"),
        (None, Some("DELETE"), Some("GET"), "DELETE", "GET"),
        (None, None, Some("PUT"), "PUT", "GET"),
        // It reads, then deletes: the exchange decides.
        (
            Some(format!("curl -s {URL}\ncurl -X DELETE {URL}")),
            Some("DELETE"),
            Some("GET"),
            "DELETE",
            "GET",
        ),
        (poc("-X POST"), None, None, "POST", "GET"),
        (poc("-XPOST"), None, None, "POST", "GET"),
        (poc("--request POST"), None, None, "POST", "GET"),
        (poc("--request=POST"), None, None, "POST", "GET"),
        (poc("-d 'a=1'"), None, None, "POST", "GET"),
        (poc("--data-raw='a=1'"), None, None, "POST", "GET"),
        (poc("-F f=@x"), None, None, "POST", "GET"),
        (poc("--json '{}'"), None, None, "POST", "GET"),
        (
            poc("-sSd a=1 \\\n -H 'Referer: http://h.lab/b'"),
            None,
            None,
            "POST",
            "GET",
        ),
        (poc("-G -d a=1"), None, None, "GET", "POST"),
        (poc("-I"), None, None, "HEAD", "GET"),
        (poc("-T file"), None, None, "PUT", "GET"),
    ];
    for (poc, own, bound, has, has_not) in cases {
        let store = old_with_record(poc.as_deref(), own, bound);
        let said = format!("{poc:?} {own:?} {bound:?}");
        assert_eq!(
            import(&store, &fp(&format!("{has_not} /a")), ""),
            Imported::Added,
            "{said}"
        );
        assert_eq!(
            import(&store, &fp(&format!("{has} /a")), ""),
            Imported::Known,
            "{said}"
        );
    }
}

#[test]
fn a_proof_stored_apart_leaves_the_key_of_the_finding_it_met() {
    let store = WorkspaceStore::open_in_memory().unwrap();
    store_old(&store, &finding("F-open", "seen", None), &fp("/a"));
    store
        .record_proven_finding(&domain::ProvenFinding {
            finding: &FindingRecord {
                status: "verified".into(),
                ..finding("F-proof", "proven", None)
            },
            cvss4_vector: Some("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"),
            lane: domain::FindingLane::Candidate,
            triage: &FindingTriageRecord {
                finding_id: "F-proof".into(),
                fingerprint: fp("DELETE /a"),
                poe_level: "L3".into(),
                triage_status: "confirmed".into(),
                verification_note: "proven".into(),
                updated_at_ms: 2,
            },
            evidence: &[],
            replay: None,
            retest_check: None,
        })
        .unwrap();
    assert_eq!(triage_of(&store, "F-open").fingerprint, fp("/a"));
}
