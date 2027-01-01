//! Which reports are one finding, in a new workspace and in one an earlier Penta wrote.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use domain::{
    FindingEvidenceRecord, FindingLane, FindingRecord, FindingTriageRecord, Imported,
    ProvenFinding, TrafficRecord, TrafficScheme, VerdictSource, WorkspaceStore,
    compute_finding_fingerprint, deduplicate_enriched_findings, enrich_findings,
    export_findings_csv, export_findings_json, export_findings_sarif_value, finding_origin,
    fingerprint_id, lookup_living_remediation, recorded_origin,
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
            cvss4_vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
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

/// The key of `GET /login?u=` on the server of `url`.
fn login(url: &str) -> String {
    compute_finding_fingerprint("cwe-639", &finding_origin(url), "GET /login?u=")
}

/// What an earlier Penta stored for it, whatever the port.
fn old_login() -> String {
    login("http://h.lab/")
}

fn exchange(store: &WorkspaceStore, host: &str) -> i64 {
    store
        .record_traffic(&TrafficRecord {
            method: "GET".into(),
            host: host.into(),
            path: "/login?u=1".into(),
            scheme: TrafficScheme::Http,
            ..TrafficRecord::default()
        })
        .unwrap()
}

fn bind(store: &WorkspaceStore, id: &str, traffic_id: i64) {
    store
        .bind_finding_evidence_once(&FindingEvidenceRecord {
            id: 0,
            finding_id: id.into(),
            traffic_id,
            poe_level: "L2".into(),
            note: String::new(),
            created_at_ms: 1,
        })
        .unwrap();
}

/// Reports the finding of `key` as a scan does, named after its key; the id it is kept under.
fn report(store: &WorkspaceStore, key: &str) -> String {
    let id = format!("scan-{}", fingerprint_id(key));
    store
        .upsert_finding_dedup_with_fingerprint(
            &finding(&id, "again", None),
            key,
            VerdictSource::Scan,
        )
        .unwrap()
        .0
}

#[test]
fn a_port_is_part_of_the_key_unless_it_is_the_default_of_the_scheme() {
    let plain = compute_finding_fingerprint("cwe-639", "h.lab", "GET /login?u=");
    for url in [
        "https://h.lab/",
        "https://h.lab:443/",
        "http://h.lab",
        "http://H.lab:80/x",
        "ws://h.lab:80/",
        "wss://h.lab:443/",
        "http://user:secret@h.lab/",
    ] {
        assert_eq!(login(url), plain, "{url}");
    }
    let ported = [
        "http://h.lab:3000/",
        "http://h.lab:8080/",
        "http://h.lab:443/",
        "https://h.lab:80/",
        "http://[::1]/",
        "http://[::1]:8080/",
    ]
    .map(login);
    for (at, key) in ported.iter().enumerate() {
        assert_ne!(*key, plain);
        assert!(!ported[..at].contains(key), "{key}");
    }
    assert_eq!(login("https://[::1]:443/"), login("http://[0:0::1]/"));
    // An old row without its scheme: 443 and 80 are taken for the default.
    for host in ["h.lab", "h.lab:80", "h.lab:443"] {
        let origin = recorded_origin(TrafficScheme::Unknown, host);
        assert_eq!(login(&origin), plain, "{host}");
    }
    assert_eq!(
        login(&recorded_origin(TrafficScheme::Http, "h.lab:443")),
        login("http://h.lab:443/")
    );
    // An import may name the host alone and the port in the URL only.
    assert_eq!(
        compute_finding_fingerprint("cwe-639", "h.lab", "GET http://h.lab:8080/login?u=1"),
        login("http://h.lab:8080/")
    );
}

#[test]
fn an_old_finding_stays_with_the_port_it_was_found_on() {
    for host in ["h.lab", "[::1]"] {
        let old_key = login(&format!("http://{host}/"));
        let at = |port: u16| login(&format!("http://{host}:{port}/"));
        let store = WorkspaceStore::open_in_memory().unwrap();
        let traffic = exchange(&store, &format!("{host}:8080"));
        // A scan of that time named it after that key, which is now the default port's.
        let old_id = format!("scan-{}", &blake3::hash(old_key.as_bytes()).to_hex()[..16]);
        let old_id = old_id.as_str();
        let record = finding(old_id, "seen", Some(traffic));
        store_old(&store, &record, &old_key);
        bind(&store, old_id, traffic);
        store
            .set_findings_triage_state(&[old_id.into()], "false_positive")
            .unwrap();
        let before = triage_of(&store, old_id);

        // Other ports first: none of them may take it.
        let default = report(&store, &old_key);
        let other = report(&store, &at(3000));
        assert!(default != old_id && other != old_id && default != other);
        for _ in 0..2 {
            assert_eq!(report(&store, &at(8080)), old_id);
            assert_eq!(report(&store, &at(3000)), other);
            assert_eq!(report(&store, &old_key), default);
        }
        assert_eq!(store.list_findings().unwrap().len(), 3);

        let triage = triage_of(&store, old_id);
        assert_eq!(triage.triage_status, "false_positive");
        assert_eq!(triage.verification_note, before.verification_note);
        assert_eq!(triage.fingerprint, at(8080));
        let evidence = store.list_finding_evidence(Some(old_id)).unwrap();
        assert_eq!(evidence.len(), 1);
        assert_eq!(triage_of(&store, &default).triage_status, "pending");
    }
}

#[test]
fn an_old_finding_says_its_port_by_its_poc_its_summary_or_the_page_it_was_seen_on() {
    let old = |change: &dyn Fn(&WorkspaceStore, &mut FindingRecord)| {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let mut record = finding("F-old", "seen", None);
        change(&store, &mut record);
        store_old(&store, &record, &old_login());
        store
    };
    let stores = [
        old(&|_, record| {
            record.poc_script = Some("curl -sS 'http://h.lab:8080/login?u=x'".into());
        }),
        old(&|_, record| {
            record.summary =
                "URL: GET http://h.lab:8080/login\nInsertion point: Query `u`\nPayload: x".into();
        }),
        // The parameter was in a body: no URL gives the key back.
        old(&|store, record| {
            let posted = TrafficRecord {
                method: "GET".into(),
                host: "h.lab:8080".into(),
                path: "/login".into(),
                ..TrafficRecord::default()
            };
            record.traffic_id = Some(store.record_traffic(&posted).unwrap());
        }),
        // Its exchange was purged.
        old(&|_, record| {
            record.asset_id = Some("host:h.lab:8080".into());
            record.summary = "http://h.lab/login?u=1 is not affected".into();
        }),
        // What it was proven by comes before what the proof was seen in, and that before text.
        old(&|store, record| {
            record.poc_script = Some("curl 'http://h.lab:8080/login?u=x'".into());
            record.traffic_id = Some(exchange(store, "h.lab:3000"));
        }),
        old(&|store, record| {
            record.traffic_id = Some(exchange(store, "h.lab:8080"));
            record.summary = "http://h.lab/login?u=1 is not affected".into();
        }),
    ];
    for (case, store) in stores.iter().enumerate() {
        assert_ne!(
            report(store, &login("http://h.lab:3000/")),
            "F-old",
            "{case}"
        );
        assert_eq!(
            report(store, &login("http://h.lab:8080/")),
            "F-old",
            "{case}"
        );
        assert_eq!(store.list_findings().unwrap().len(), 2, "{case}");
    }
}

#[test]
fn a_url_of_another_host_says_no_port_of_an_old_finding() {
    for (target, summary) in [
        (
            "GET /",
            "Reflects https://untrusted-origin.example, seen at http://h.lab:3000/",
        ),
        (
            "GET /?next=",
            "Insertion point: Query `next`\nPayload: https://penta.invalid/\n\
             Seen at http://h.lab:3000/?next=x",
        ),
    ] {
        let key = |url: &str| compute_finding_fingerprint("cwe-639", &finding_origin(url), target);
        let store = WorkspaceStore::open_in_memory().unwrap();
        store_old(
            &store,
            &finding("F-old", summary, None),
            &key("http://h.lab/"),
        );
        assert_ne!(report(&store, &key("http://h.lab/")), "F-old", "{target}");
        assert_eq!(
            report(&store, &key("http://h.lab:3000/")),
            "F-old",
            "{target}"
        );
    }
}

#[test]
fn an_old_finding_of_several_ports_keeps_its_verdict_on_the_one_of_its_own_exchange() {
    // The hosts of its evidence, its own exchange first, and the server it is then on.
    for (hosts, its) in [
        (&[][..], "http://h.lab/"),
        (&["h.lab:8080", "h.lab"][..], "http://h.lab:8080/"),
        (&["h.lab:8080", "h.lab:3000"][..], "http://h.lab:8080/"),
        (&["h.lab", "h.lab:8080"][..], "http://h.lab/"),
    ] {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let sent: Vec<i64> = hosts.iter().map(|host| exchange(&store, host)).collect();
        let record = finding("F-old", "seen", sent.first().copied());
        store_old(&store, &record, &old_login());
        for id in &sent {
            bind(&store, "F-old", *id);
        }
        store
            .set_findings_triage_state(&["F-old".into()], "false_positive")
            .unwrap();
        for _ in 0..2 {
            for server in ["http://h.lab:3000/", "http://h.lab/", "http://h.lab:8080/"] {
                let id = report(&store, &login(server));
                assert_eq!(id == "F-old", server == its, "{hosts:?} {server}");
                let status = if server == its {
                    "false_positive"
                } else {
                    "pending"
                };
                assert_eq!(triage_of(&store, &id).triage_status, status);
            }
        }
        assert_eq!(store.list_findings().unwrap().len(), 3, "{hosts:?}");
        let evidence = store.list_finding_evidence(Some("F-old")).unwrap();
        assert_eq!(evidence.len(), hosts.len());
    }
}

#[test]
fn only_the_start_of_a_long_summary_and_its_first_parameter_are_read() {
    let many = "http://other.lab/ ".repeat(50);
    for summary in [
        format!("{many}http://h.lab:8080/login?u=1"),
        "Insertion point: Header `X`\nInsertion point: Query `u`\nhttp://h.lab:8080/login".into(),
    ] {
        let store = WorkspaceStore::open_in_memory().unwrap();
        store_old(&store, &finding("F-old", &summary, None), &old_login());
        assert_eq!(report(&store, &old_login()), "F-old", "{summary}");
    }
}

#[test]
fn of_two_old_findings_of_one_flaw_the_judged_one_takes_the_reports() {
    let key = login("http://h.lab:8080/");
    // An import named the port in its key; a scan did not, and before that no method either.
    let imported = key.split(':').take(2).collect::<Vec<_>>().join(":");
    let bare = old_login().split(':').next().unwrap().to_string();
    for scanned in [old_login(), format!("{bare}:"), bare] {
        let store = WorkspaceStore::open_in_memory().unwrap();
        store_old(&store, &finding("F-import", "seen", None), &imported);
        let traffic = exchange(&store, "h.lab:8080");
        store_old(&store, &finding("F-scan", "seen", Some(traffic)), &scanned);
        store
            .set_findings_triage_state(&["F-scan".into()], "false_positive")
            .unwrap();
        // Reports of another port or another method in between do not change that.
        let delete = compute_finding_fingerprint(
            "cwe-639",
            &finding_origin("http://h.lab:8080/"),
            "DELETE /login?u=",
        );
        for other in [old_login(), delete] {
            assert_eq!(report(&store, &key), "F-scan", "{scanned}");
            assert_ne!(report(&store, &other), "F-scan", "{scanned}");
        }
        assert_eq!(report(&store, &key), "F-scan", "{scanned}");
        assert_eq!(store.list_findings().unwrap().len(), 4);
    }
}

/// Stores what the proof gate made of a flaw, under an id of its own.
fn proof(store: &WorkspaceStore, id: &str, status: &str, lane: FindingLane, key: &str) {
    store
        .record_proven_finding(&ProvenFinding {
            finding: &FindingRecord {
                status: status.into(),
                created_at_ms: 2,
                ..finding(id, "proof", Some(exchange(store, "h.lab:8080")))
            },
            cvss4_vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            lane,
            triage: &FindingTriageRecord {
                finding_id: id.into(),
                fingerprint: key.into(),
                poe_level: "L1".into(),
                triage_status: "pending".into(),
                verification_note: "proof".into(),
                updated_at_ms: 2,
            },
            evidence: &[],
            replay: None,
            retest_check: None,
        })
        .unwrap();
}

#[test]
fn a_failed_proof_does_not_take_the_reports_of_the_open_finding() {
    let key = login("http://h.lab:8080/");
    for status in ["candidate", "verified"] {
        for (failed_key, judged) in [(&key, false), (&key, true), (&old_login(), true)] {
            let store = WorkspaceStore::open_in_memory().unwrap();
            let open = FindingRecord {
                status: status.into(),
                ..finding("F-open", "seen", Some(exchange(&store, "h.lab:8080")))
            };
            store_old(&store, &open, &old_login());
            proof(
                &store,
                "F-failed",
                "dismissed",
                FindingLane::Refuted,
                failed_key,
            );
            if judged {
                store
                    .set_findings_triage_state(&["F-failed".into()], "false_positive")
                    .unwrap();
            }
            let failed = store.get_finding("F-failed").unwrap().unwrap();
            for _ in 0..2 {
                assert_eq!(report(&store, &key), "F-open", "{status} {judged}");
            }
            let after = store.get_finding("F-failed").unwrap().unwrap();
            assert_eq!(after.status, failed.status);
        }
    }
}

#[test]
fn a_verdict_on_a_finding_reported_again_after_its_proof_failed_counts() {
    let store = WorkspaceStore::open_in_memory().unwrap();
    let key = login("http://h.lab:8080/");
    proof(&store, "F-gate", "dismissed", FindingLane::Refuted, &key);
    assert_eq!(report(&store, &key), "F-gate");
    store
        .set_findings_triage_state(&["F-gate".into()], "false_positive")
        .unwrap();
    proof(&store, "F-open", "candidate", FindingLane::Candidate, &key);
    assert_eq!(report(&store, &key), "F-gate");
}

#[test]
fn an_older_lowercased_key_is_taken_over_by_its_port_only() {
    let store = WorkspaceStore::open_in_memory().unwrap();
    let old = finding("F-old", "Match at `http://h.lab:8080/Users`.", None);
    store_old(&store, &old, &old_fp("/users"));
    let users = |port: u16| {
        let origin = finding_origin(&format!("http://h.lab:{port}/"));
        compute_finding_fingerprint("cwe-639", &origin, "GET /Users")
    };
    assert_eq!(import(&store, &fp("GET /Users"), ""), Imported::Added);
    assert_eq!(import(&store, &users(3000), ""), Imported::Added);
    assert_eq!(import(&store, &users(8080), ""), Imported::Known);
    assert_eq!(triage_of(&store, "F-old").fingerprint, users(8080));
}

#[test]
fn a_report_lists_an_old_finding_of_another_port_apart() {
    let store = WorkspaceStore::open_in_memory().unwrap();
    let traffic = exchange(&store, "h.lab:8080");
    store_old(
        &store,
        &finding("F-old", "seen", Some(traffic)),
        &old_login(),
    );
    report(&store, &old_login());
    let items = || {
        let triages = store.list_finding_triages().unwrap();
        enrich_findings(&store.list_findings().unwrap(), &triages, &[], &[])
    };
    assert_eq!(deduplicate_enriched_findings(&items()).len(), 2);

    // What a code host tracks an alert by is one for each, and stays when the key is completed.
    let exported = || {
        let sarif = export_findings_sarif_value(&items());
        let results = sarif["runs"][0]["results"].as_array().unwrap();
        let mut prints: Vec<String> = results
            .iter()
            .map(|result| result["partialFingerprints"].to_string())
            .collect();
        prints.sort();
        prints
    };
    let before = exported();
    assert_eq!(before.len(), 2);
    assert_ne!(before[0], before[1]);
    for print in &before {
        let print: serde_json::Value = serde_json::from_str(print).unwrap();
        let print = print["pentaFindingFingerprint"].as_str().unwrap();
        let quoted = format!("\"{print}\"");
        assert!(export_findings_json(&items()).contains(&quoted));
        assert!(export_findings_csv(&items()).contains(&format!(",{print},")));
    }
    let stored = triage_of(&store, "F-old").fingerprint;
    assert_eq!(report(&store, &login("http://h.lab:8080/")), "F-old");
    assert_ne!(triage_of(&store, "F-old").fingerprint, stored);
    assert_eq!(exported(), before);
}
