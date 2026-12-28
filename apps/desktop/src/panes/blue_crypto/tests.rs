#![allow(clippy::unwrap_used, clippy::expect_used)]

use domain::PurpleSimulationEvent;

use super::audit::TimingVerdict;
use workflow::{DetectionRuleInput, export_detection_rule_pack, run_detection_test_suite};

use super::*;

use proxy::WELCH_SIGNIFICANCE_THRESHOLD;

#[test]
fn crypto_auditors_detect_real_flaws_and_all_nist_rfc_kats_pass()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. OAuth2/OIDC vulnerable vs hardened
    let vuln_oauth: OAuthFlowSample = serde_json::from_str(&sample_oauth_flow_json(false))?;
    let vuln_findings = audit_oauth_oidc_flow(&vuln_oauth);
    assert!(vuln_findings.len() >= 5);
    assert!(vuln_findings.iter().any(|f| f.id == "oauth-implicit-flow"));
    assert!(vuln_findings.iter().any(|f| f.id == "oauth-pkce-plain"));
    assert!(vuln_findings.iter().any(|f| f.id == "oauth-reused-state"));

    let safe_oauth: OAuthFlowSample = serde_json::from_str(&sample_oauth_flow_json(true))?;
    assert!(audit_oauth_oidc_flow(&safe_oauth).is_empty());

    // 2. SAML 2.0 XSW & SHA-1 vs hardened
    let saml_findings = audit_saml_assertion(&sample_saml_xml(false))?;
    assert!(
        saml_findings
            .iter()
            .any(|f| f.id == "saml-xsw-multiple-assertions")
    );
    assert!(
        saml_findings
            .iter()
            .any(|f| f.id == "saml-weak-sha1-digest")
    );
    assert!(audit_saml_assertion(&sample_saml_xml(true))?.is_empty());

    // 3. Nonce/IV reuse & Welch's t-test timing side-channel
    let nonces: Vec<NonceSample> = serde_json::from_str(&sample_nonce_samples_json())?;
    let nonce_findings = detect_nonce_iv_reuse(&nonces);
    assert!(
        nonce_findings
            .iter()
            .any(|f| f.cwe == "CWE-323" && f.severity == CryptoAuditSeverity::Critical)
    );
    assert!(nonce_findings.iter().any(|f| f.cwe == "CWE-329"));

    let (b_str, c_str) = sample_timing_series(true);
    let leaky_report =
        analyze_timing_side_channel(&parse_timing_csv(&b_str)?, &parse_timing_csv(&c_str)?);
    assert!(leaky_report.significant_leak);
    assert!(leaky_report.welch_t.abs() >= WELCH_SIGNIFICANCE_THRESHOLD);
    assert!(leaky_report.finding.is_some());

    let (b_ct, c_ct) = sample_timing_series(false);
    let ct_report =
        analyze_timing_side_channel(&parse_timing_csv(&b_ct)?, &parse_timing_csv(&c_ct)?);
    assert!(!ct_report.significant_leak);
    assert!(ct_report.finding.is_none());

    // 4. Key zeroization checker
    assert!(!audit_key_zeroization_source(&sample_zeroization_source(false)).is_empty());
    assert!(audit_key_zeroization_source(&sample_zeroization_source(true)).is_empty());

    // 5. NIST/RFC KAT suite
    let kat = run_crypto_test_vectors();
    assert!(kat.all_passed);
    assert!(kat.total >= 6);
    assert_eq!(kat.passed, kat.total);
    Ok(())
}

#[test]
fn detection_runner_evaluates_yara_sigma_falco_and_exports_packs()
-> Result<(), Box<dyn std::error::Error>> {
    for kind in [
        DetectionRuleKind::Yara,
        DetectionRuleKind::Sigma,
        DetectionRuleKind::Falco,
    ] {
        let (rule_src, fixtures_json) = sample_detection_bundle(kind);
        let rule = DetectionRuleInput {
            kind,
            source: rule_src,
        };
        let cases: Vec<DetectionTestCase> = serde_json::from_str(&fixtures_json)?;
        let report = run_detection_test_suite(&rule, &cases)?;
        assert_eq!(
            report.outcome,
            workflow::RuleOutcome::Passed,
            "built-in {kind:?} rule suite must pass"
        );
        assert_eq!(report.tp, 1);
        assert_eq!(report.fp, 0);
        assert_eq!(report.tn, 2);
        assert_eq!(report.fn_count, 0);
        assert_eq!(report.precision, Some(1.0));
        assert_eq!(report.recall, Some(1.0));

        let pack = export_detection_rule_pack(&rule)?;
        assert!(pack.sigma_yaml.contains("title:"));
        assert!(!pack.kql_query.trim().is_empty());
        assert!(!pack.spl_query.trim().is_empty());
    }
    Ok(())
}

#[test]
fn cti_correlation_compromise_assessment_and_purple_mttd_work_end_to_end()
-> Result<(), Box<dyn std::error::Error>> {
    // KEV + STIX + Asset/Finding correlation
    let kev = parse_kev_catalog(&sample_kev_json())?;
    assert_eq!(kev.len(), 2);
    let stix = parse_stix_bundle(&sample_stix_json())?;
    assert!(stix.iocs.len() >= 3);

    let mut graph = AssetGraph::new();
    let mut findings = Vec::new();
    augment_with_sample_cti_target(&mut graph, &mut findings);
    let corr = correlate_cti_with_assets(&graph, &findings, &kev, &stix);
    assert!(corr.kev_hit_count >= 1);
    assert!(corr.ransomware_kev_hit_count >= 1);
    assert!(corr.stix_ioc_hit_count >= 1);
    assert_eq!(corr.matched_findings.len(), 1);
    assert!(corr.matched_findings[0].in_kev);
    assert!(corr.matched_findings[0].priority_boost > 0);

    // Compromise assessment across Okta, Entra ID, GitHub
    for source in [
        AuditLogSource::Okta,
        AuditLogSource::EntraId,
        AuditLogSource::GitHub,
    ] {
        let timeline = ingest_audit_timeline(source, &sample_audit_log(source))?;
        assert!(!timeline.events.is_empty());
        let assessment = run_compromise_assessment(&timeline);
        assert!(
            !assessment.findings.is_empty(),
            "{source} sample must surface compromise findings"
        );
        assert!(assessment.risk_score > 0);
        assert!(!assessment.attack_techniques_observed.is_empty());
    }

    // Purple ATT&CK MTTD summary
    let sims: Vec<PurpleSimulationEvent> = serde_json::from_str(&sample_purple_simulations_json())?;
    let mttd = compute_purple_mttd(&sims);
    assert_eq!(mttd.total_simulations, 5);
    assert_eq!(mttd.detected_simulations, 4);
    assert_eq!(mttd.missed_simulations, 1);
    assert_eq!(mttd.blind_spots, vec!["T1528".to_string()]);
    assert!(mttd.median_mttd_secs.is_some());
    assert!(mttd.p95_mttd_secs.is_some());
    Ok(())
}

#[test]
fn ir_tabletop_simulator_progresses_scores_and_exports_markdown_aar()
-> Result<(), Box<dyn std::error::Error>> {
    let scenarios = builtin_tabletop_scenarios();
    assert!(scenarios.len() >= 4);

    let first = scenarios.first().ok_or("at least one scenario")?;
    let mut session = TabletopSession::start(&first.id)?;
    assert!(!session.is_complete());

    while let Some(inject) = session.current_inject() {
        let best_choice = inject
            .choices
            .first()
            .ok_or("inject must have choices")?
            .id
            .clone();
        let keywords: String = inject
            .rubric_criteria
            .iter()
            .filter_map(|c| c.keywords.first())
            .cloned()
            .collect::<Vec<_>>()
            .join(" ");
        let eval = session.advance(&best_choice, &keywords)?;
        assert!(eval.earned_points > 0);
    }

    assert!(session.is_complete());
    let live_phases = live_phase_breakdown(&session);
    assert_eq!(live_phases.len(), IrPhase::ALL.len());

    let aar = session.finalize()?;
    assert!(aar.score >= 85);
    let md = aar.export_markdown();
    assert!(md.contains("NIST SP 800-61r3"));
    assert!(md.contains(&first.title));
    assert!(md.contains("## Missed Controls"));
    Ok(())
}

#[test]
fn parsers_utf8_truncation_and_state_defaults_are_safe() -> Result<(), Box<dyn std::error::Error>> {
    assert!(parse_timing_csv("").is_err());
    assert!(parse_timing_csv("100, bad_val, 200").is_err());
    assert_eq!(parse_timing_csv("100, 200; 300")?, vec![100, 200, 300]);

    let multibyte = "αβγδεζηθικλμ";
    assert_eq!(truncate_chars(multibyte, 5), "αβγδε…");
    assert_eq!(truncate_chars("ok", 8), "ok");

    // Nothing is seeded: a pane that has not been asked for anything holds nothing.
    let st = State::default();
    assert!(st.audit.findings.is_empty() && !st.audit.ran);
    assert!(st.audit.timing_report.is_none() && st.audit.kat_report.is_none());
    assert!(st.cti.report.is_none() && st.cti.audit_report.is_none());
    assert!(st.cti.purple_report.is_none() && !st.cti.include_sample_target);
    assert!(st.tabletop.session.is_none() && st.tabletop.aar.is_none());
    assert!(st.detection.run.is_none());
    assert!(st.inventory.built.is_none());
    assert!(st.tls.latest.is_none());
    Ok(())
}

#[test]
fn timing_verdict_calls_an_undefined_t_inconclusive_not_constant_time()
-> Result<(), Box<dyn std::error::Error>> {
    let one_each = TimingVerdict::of(&analyze_timing_side_channel(&[100], &[900]));
    assert_eq!(one_each.tag, "Insufficient samples");
    assert_eq!(one_each.tone, Tone::Warning);

    let flat = TimingVerdict::of(&analyze_timing_side_channel(&[100, 100], &[100, 100]));
    assert_eq!(flat.tag, "Zero variance");
    assert_eq!(flat.tone, Tone::Warning);

    let (b, c) = sample_timing_series(false);
    let ct = analyze_timing_side_channel(&parse_timing_csv(&b)?, &parse_timing_csv(&c)?);
    assert_eq!(TimingVerdict::of(&ct).tag, "Constant-time OK");
    Ok(())
}

// ---- The pane driven as a person drives it -------------------------------------------------

mod ui_path {
    use std::sync::Arc;

    use domain::{
        BlobStore, HeaderList, TrafficRecord, TrafficScheme, TrafficTool, WorkspaceLayout,
        WorkspaceStore,
    };
    use policy::ScopePolicy;
    use rcgen::{CertificateParams, KeyPair, SanType};
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use tokio::io::AsyncWriteExt;
    use weft::Runtime;

    use crate::App;
    use crate::backend::workspace_catalog::create_workspace_dir;
    use crate::panes::Pane;

    /// A TLS server on port 0 on its own thread; returns its port. The certificate is made
    /// here and names 127.0.0.1.
    fn tls_server() -> u16 {
        let mut params = CertificateParams::default();
        params.subject_alt_names = vec![SanType::IpAddress("127.0.0.1".parse().unwrap())];
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let der = cert.der().clone();
        let key_der = PrivatePkcs8KeyDer::from(key.serialize_der());
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![der], key_der.into())
                .unwrap();
                config.alpn_protocols = vec![b"h2".to_vec()];
                let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                tx.send(listener.local_addr().unwrap().port()).unwrap();
                while let Ok((tcp, _)) = listener.accept().await {
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        if let Ok(mut tls) = acceptor.accept(tcp).await {
                            let _ = tls.shutdown().await;
                        }
                    });
                }
            });
        });
        rx.recv().unwrap()
    }

    struct Window {
        _temp: tempfile::TempDir,
        dir: std::path::PathBuf,
        rt: Runtime<App>,
    }

    impl Window {
        fn settle(&mut self) {
            for _ in 0..80 {
                let ran = self.rt.run_proxied();
                self.rt.advance(0.05);
                self.rt.finish_rows();
                self.rt.frame();
                if ran == 0 && !self.rt.is_settling() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }

        fn press(&mut self, key: &str) {
            assert!(self.rt.press_key(key), "{key} is not on screen");
            self.rt.frame();
            self.settle();
        }

        fn fill(&mut self, key: &str, text: &str) {
            assert!(
                self.rt.focus(&format!("{key}:input")),
                "{key} is not on screen"
            );
            self.rt.select_all();
            assert!(self.rt.type_text(text));
            self.settle();
        }
    }

    fn window(seed: impl FnOnce(&WorkspaceStore, &BlobStore)) -> Window {
        let temp = tempfile::tempdir().unwrap();
        let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        {
            let layout = WorkspaceLayout::from_root(&dir);
            let store = WorkspaceStore::open(&layout.db_file).unwrap();
            let blobs = BlobStore::open(&layout.blobs_dir).unwrap();
            seed(&store, &blobs);
        }
        let mut rt = Runtime::new(
            App::new(&dir, true),
            crate::view,
            (1280.0, 800.0),
            1.0,
            false,
        );
        crate::setup(&mut rt, true);
        let mut w = Window {
            _temp: temp,
            dir,
            rt,
        };
        w.settle();
        w.rt.update(|app, act| app.open_pane(act, Pane::BlueCrypto));
        w.settle();
        w
    }

    fn exchange(store: &WorkspaceStore, path: &str, agent: &str) -> i64 {
        let mut h = HeaderList::new();
        h.push("User-Agent", agent);
        store
            .record_traffic(&TrafficRecord {
                method: "GET".to_string(),
                host: "shop.test:80".to_string(),
                path: path.to_string(),
                status_code: 200,
                request_headers_json: h.to_json(),
                scheme: TrafficScheme::Http,
                tool: TrafficTool::Proxy,
                ..TrafficRecord::default()
            })
            .unwrap()
    }

    #[test]
    fn assessing_a_server_exporting_the_cbom_and_running_a_rule_work_from_the_pane() {
        let port = tls_server();
        let mut hit = 0;
        let mut w = window(|store, _| {
            hit = exchange(store, "/admin/users", "sqlmap/1.7.2");
            exchange(store, "/admin/users", "Mozilla/5.0");
            exchange(store, "/static/app.js", "sqlmap/1.7.2");
        });

        // Nothing is seeded: the pane starts empty.
        assert!(w.rt.rect_of("blue-crypto-tls-empty").is_some());

        // Scope is injected as the Scope pane would set it.
        w.rt.update(|app, _| {
            let host = app.host.clone().unwrap();
            *host.scope.try_lock().unwrap() =
                ScopePolicy::new(vec!["127.0.0.1".to_string()], Vec::new(), true);
        });

        // A host outside the scope is refused, with the reason on screen.
        w.fill("blue-crypto-tls-target", "192.0.2.1:443");
        w.press("blue-crypto-tls-run");
        assert!(w.rt.state().blue_crypto.tls.latest_assessments().is_empty());
        assert!(w.rt.rect_of("blue-crypto-tls-error").is_some());

        // The local server is assessed and its rows appear.
        w.fill("blue-crypto-tls-target", &format!("127.0.0.1:{port}"));
        w.press("blue-crypto-tls-run");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while w.rt.state().blue_crypto.tls.shown().is_none() {
            assert!(
                std::time::Instant::now() < deadline,
                "the assessment did not end"
            );
            w.settle();
        }
        let a = w.rt.state().blue_crypto.tls.shown().cloned().unwrap();
        assert_eq!(a.negotiated.version, "TLS 1.3");
        assert_eq!(a.negotiated.alpn_selected.as_deref(), Some("h2"));
        assert_eq!(a.chain.len(), 1);
        assert_eq!(
            a.grade.letter, "T",
            "a self-signed certificate is not trusted"
        );
        assert!(w.rt.rect_of("blue-crypto-tls-target-0").is_some());

        // Findings on request.
        w.press("blue-crypto-tools-more");
        w.press("blue-crypto-tools-more:menu:0");
        let stored = WorkspaceStore::open(&WorkspaceLayout::from_root(&w.dir).db_file)
            .unwrap()
            .list_findings()
            .unwrap();
        assert!(
            stored.iter().any(|f| f.id.starts_with("tls-")),
            "findings: {:?}",
            stored.iter().map(|f| &f.id).collect::<Vec<_>>()
        );

        // Inventory lists the server's protocols and certificate; the CBOM validates.
        w.press("blue-crypto-tabs:1");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while w.rt.rect_of("blue-crypto-inv-grid").is_none() {
            assert!(
                std::time::Instant::now() < deadline,
                "the inventory did not list"
            );
            w.settle();
        }
        let rows = w.rt.state().blue_crypto.inventory.rows().to_vec();
        assert!(rows.iter().any(|r| r.0.name == "TLS 1.3"));
        let cbom = super::super::inventory::cbom_json(&rows, "{error}").unwrap();
        let json: serde_json::Value = serde_json::from_str(&cbom).unwrap();
        workflow::crypto_inventory::validate_cbom(&json).unwrap();
        w.press("blue-crypto-inv-save");
        assert!(w.rt.state().blue_crypto.inventory.error.is_none());

        // Detection: the demo rule matches the scanner on /admin only; its row opens History.
        w.press("blue-crypto-tabs:2");
        w.press("blue-crypto-det-demo");
        w.press("blue-crypto-det-run");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while w.rt.state().blue_crypto.detection.run.is_none() {
            assert!(std::time::Instant::now() < deadline, "the run did not end");
            w.settle();
        }
        let run = w.rt.state().blue_crypto.detection.run.clone().unwrap();
        assert_eq!(run.matches.len(), 1);
        assert_eq!(run.matches[0].traffic_id, hit);
        assert!(run.cases.iter().all(|(c, o)| *o == Ok(c.expect_match)));
        w.press("blue-crypto-det-match-0");
        assert_eq!(
            w.rt.state().history.filter.expression,
            format!("id = {hit}")
        );
    }

    #[test]
    fn a_large_workspace_lists_once_builds_the_rows_in_sight_and_holds_them_through_idle_frames() {
        let mut w = window(|store, _| {
            for n in 0..3000 {
                let mut req = HeaderList::new();
                req.push(
                    "User-Agent",
                    if n % 50 == 0 {
                        "sqlmap/1.7"
                    } else {
                        "Mozilla/5.0"
                    },
                );
                let mut resp = HeaderList::new();
                resp.push("Set-Cookie", format!("sid{}={n:x}; Path=/", n % 40));
                store
                    .record_traffic(&TrafficRecord {
                        method: "GET".to_string(),
                        host: format!("h{}.test:80", n % 30),
                        path: format!("/admin/{n}"),
                        status_code: 200,
                        request_headers_json: req.to_json(),
                        response_headers_json: resp.to_json(),
                        scheme: TrafficScheme::Http,
                        tool: TrafficTool::Proxy,
                        ..TrafficRecord::default()
                    })
                    .unwrap();
            }
        });
        w.press("blue-crypto-tabs:1");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while w.rt.rect_of("blue-crypto-inv-grid").is_none() {
            assert!(
                std::time::Instant::now() < deadline,
                "the inventory did not list"
            );
            w.settle();
        }
        let rows = w.rt.state().blue_crypto.inventory.rows().len();
        assert!(rows >= 40, "{rows} cookie rows from 3 000 exchanges");
        let in_tree = |rt: &mut Runtime<App>| {
            rt.tree()
                .to_string()
                .matches("\"blue-crypto-inv-row-")
                .count()
        };
        // Only the rows in sight are built, however many there are.
        assert!(
            in_tree(&mut w.rt) <= 60,
            "{} rows built",
            in_tree(&mut w.rt)
        );

        // Idle frames neither read the workspace again nor remake the rows.
        let held = w.rt.state().blue_crypto.inventory.built.clone().unwrap();
        for _ in 0..30 {
            w.rt.advance(0.5);
            w.rt.frame();
        }
        assert!(std::rc::Rc::ptr_eq(
            &held,
            w.rt.state().blue_crypto.inventory.built.as_ref().unwrap()
        ));

        // The rule scans the newest exchanges off the UI thread and lists what matched.
        w.press("blue-crypto-tabs:2");
        w.press("blue-crypto-det-demo");
        w.press("blue-crypto-det-run");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while w.rt.state().blue_crypto.detection.run.is_none() {
            assert!(std::time::Instant::now() < deadline, "the run did not end");
            w.settle();
        }
        let run = w.rt.state().blue_crypto.detection.run.clone().unwrap();
        assert_eq!(run.scanned, 3000);
        assert_eq!(run.matches.len(), 60);
        assert!(!run.timed_out && !run.capped);
    }
}

#[test]
fn certificate_strings_are_cleaned_and_cut_before_they_are_shown() {
    use super::tls::{MAX_CERT_TEXT, shown};
    let hostile = format!("CN=a\u{202e}gpj.exe\u{7}\n\u{feff}b{}", "x".repeat(500));
    let out = shown(&hostile);
    assert!(
        !out.chars()
            .any(|c| c.is_control() || c == '\u{202e}' || c == '\u{feff}')
    );
    assert_eq!(out.chars().count(), MAX_CERT_TEXT + 1);
    assert!(out.ends_with('…'));
    assert_eq!(shown("CN=example.com"), "CN=example.com");
}

#[test]
fn an_untested_rule_reads_as_not_proven_and_says_what_to_add() {
    use super::detection::subset_summary;
    use weft::kit::Tone;
    let rule = DetectionRuleInput {
        kind: DetectionRuleKind::Yara,
        source: r#"rule Evil { strings: $a = "evil" condition: $a }"#.into(),
    };
    let said = |cases: &str| {
        let cases: Vec<DetectionTestCase> = serde_json::from_str(cases).unwrap();
        let report = run_detection_test_suite(&rule, &cases).unwrap();
        let words = crate::i18n::catalogs().unwrap().strings_for(&["en"]);
        subset_summary(&report, &|key, args| words.format(key, args))
    };
    let evil = r#"{"id":"a","expected_match":true,"payload":"evil"}"#;
    let good = r#"{"id":"b","expected_match":false,"payload":"good"}"#;
    let missed = r#"{"id":"c","expected_match":true,"payload":"good"}"#;
    for (cases, tone, words) in [
        (
            "[]".to_string(),
            Tone::Warning,
            "Not proven: add a case the rule should match and one it should not. Evil: 0 of 0 cases, precision —, recall —",
        ),
        (
            format!("[{good}]"),
            Tone::Warning,
            "Not proven: add a case the rule should match. Evil: 1 of 1 cases, precision —, recall —",
        ),
        (
            format!("[{evil}]"),
            Tone::Warning,
            "Not proven: add a case the rule should not match. Evil: 1 of 1 cases, precision 100%, recall 100%",
        ),
        (
            format!("[{evil},{good}]"),
            Tone::Success,
            "Evil: 2 of 2 cases, precision 100%, recall 100%",
        ),
        (
            format!("[{missed}]"),
            Tone::Danger,
            "Evil: 0 of 1 cases, precision —, recall 0%",
        ),
    ] {
        assert_eq!(said(&cases), (tone, words.to_string()));
    }
}
