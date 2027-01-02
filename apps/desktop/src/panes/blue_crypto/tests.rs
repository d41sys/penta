#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::audit::TimingVerdict;
use workflow::{DetectionRuleInput, run_detection_test_suite};

use super::*;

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

    #[test]
    fn a_techniques_outcome_is_still_there_when_the_workspace_is_opened_again() {
        use workflow::{Basis, DetectionOutcome};
        let mut w = window(|store, _| {
            let capa = r#"{"rules":{"inject thread":{"meta":{"name":"inject thread",
                "namespace":"host-interaction/process/inject",
                "attack":[{"technique":"Process Injection","id":"T1055"}]},"matches":{}}}}"#;
            agent::ingest_scan_output(agent::ScanFormat::CapaJson, capa, store).unwrap();
        });
        let technique = |w: &mut Window| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while w.rt.state().blue_crypto.coverage.chosen().is_none()
                || w.rt.state().blue_crypto.coverage.busy
            {
                assert!(
                    std::time::Instant::now() < deadline,
                    "coverage did not load"
                );
                w.settle();
            }
            w.rt.state().blue_crypto.coverage.chosen().cloned().unwrap()
        };
        w.press("blue-crypto-tabs:3");
        let found = technique(&mut w);
        assert_eq!(found.id, "T1055");
        assert_eq!(found.outcome, DetectionOutcome::BlindSpot);

        // The rule to start from is a file of the workspace.
        w.press("blue-crypto-cov-save");
        let toast = w.rt.state().toasts.shown().last().unwrap().text.clone();
        let saved = std::fs::read_dir(w.dir.join("reports"))
            .unwrap_or_else(|e| panic!("{toast}: {e}"))
            .map(|f| f.unwrap().path())
            .next()
            .unwrap();
        let rule = std::fs::read_to_string(saved).unwrap();
        assert!(rule.contains("attack.t1055"), "{rule}");

        w.press("blue-crypto-cov-verdict:2");
        assert_eq!(technique(&mut w).outcome, DetectionOutcome::Logged);

        w.rt = Runtime::new(
            App::new(&w.dir, true),
            crate::view,
            (1280.0, 800.0),
            1.0,
            false,
        );
        crate::setup(&mut w.rt, true);
        w.settle();
        w.rt.update(|app, act| app.open_pane(act, Pane::BlueCrypto));
        w.settle();
        w.press("blue-crypto-tabs:3");
        let kept = technique(&mut w);
        assert_eq!(
            (kept.outcome, kept.basis),
            (DetectionOutcome::Logged, Basis::Own)
        );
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
