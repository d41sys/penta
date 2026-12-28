//! The text samples of the Juice Shop lab. Where Penta has a parser or rule engine for a sample,
//! the flawed file raises the findings `index.json` promises and its safe twin raises none. The
//! `fixture_` tests only check that samples for outside tools still carry their flaw.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use domain::import::{ImportLimits, import_burp_items, import_traffic_har};
use domain::{
    AssetGraph, AuditLogSource, BlobStore, FindingRecord, HeaderList, WorkspaceStore,
    correlate_cti_with_assets, ingest_audit_timeline, run_compromise_assessment,
};
use serde_json::Value;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/juice-shop/samples/text")
}

fn read(rel: &str) -> TestResult<String> {
    fs::read_to_string(root().join(rel)).map_err(|e| format!("{rel}: {e}").into())
}

/// Reads a JSON sample into whatever type the caller expects.
macro_rules! load {
    ($rel:expr) => {
        serde_json::from_str(&read($rel)?)?
    };
}

fn set<'a>(ids: impl IntoIterator<Item = &'a str>) -> BTreeSet<String> {
    ids.into_iter().map(str::to_string).collect()
}

/// A scratch workspace: its database and blob store, removed on drop.
struct Scratch {
    dir: PathBuf,
    store: WorkspaceStore,
    blobs: BlobStore,
}

impl Scratch {
    fn new() -> TestResult<Self> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "penta-juice-text-{}-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir)?;
        let store = WorkspaceStore::open(dir.join("penta.db"))?;
        let blobs = BlobStore::open(dir.join("blobs"))?;
        Ok(Self { dir, store, blobs })
    }

    fn import_har(&self, rel: &str) -> TestResult<usize> {
        let report = import_traffic_har(
            Cursor::new(read(rel)?),
            &self.store,
            &self.blobs,
            &ImportLimits::default(),
        )?;
        assert_eq!(report.failed, 0, "{rel}: {:?}", report.problems);
        Ok(report.imported)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn walk(dir: &Path, base: &Path, out: &mut BTreeSet<String>) -> TestResult {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            walk(&path, base, out)?;
        } else {
            out.insert(path.strip_prefix(base)?.to_string_lossy().into_owned());
        }
    }
    Ok(())
}

#[test]
fn every_index_lists_exactly_the_files_of_its_directory() -> TestResult {
    let mut directories = 0;
    for entry in fs::read_dir(root())? {
        let dir = entry?.path();
        if !dir.is_dir() {
            continue;
        }
        directories += 1;
        let mut on_disk = BTreeSet::new();
        walk(&dir, &dir, &mut on_disk)?;
        on_disk.remove("index.json");
        let index: Vec<BTreeMap<String, String>> =
            serde_json::from_str(&fs::read_to_string(dir.join("index.json"))?)?;
        let mut listed = BTreeSet::new();
        for row in &index {
            assert_eq!(
                row.keys().map(String::as_str).collect::<Vec<_>>(),
                ["expect", "file", "tool"],
                "{}",
                dir.display()
            );
            listed.insert(row["file"].clone());
        }
        assert_eq!(listed, on_disk, "{}", dir.display());
    }
    assert_eq!(directories, 10);
    Ok(())
}

fn review_rules(file: &str) -> TestResult<BTreeSet<String>> {
    let text = read(&format!("source/{file}"))?;
    Ok(domain::review::analyze_text(file, &text)
        .into_iter()
        .map(|f| f.rule_id)
        .collect())
}

#[test]
fn code_review_finds_each_flaw_and_nothing_in_the_safe_twins() -> TestResult {
    assert_eq!(
        review_rules("server.js")?,
        set([
            "penta.code-injection",
            "penta.command-injection",
            "penta.hardcoded-secret",
            "penta.path-traversal",
            "penta.sql-injection",
            "penta.ssrf",
            "penta.weak-crypto",
        ])
    );
    assert_eq!(review_rules("public/search.js")?, set(["penta.xss"]));
    assert_eq!(
        review_rules("orders.ts")?,
        set(["penta.sql-injection", "penta.ssrf"])
    );
    assert_eq!(
        review_rules("app.py")?,
        set([
            "penta.code-injection",
            "penta.command-injection",
            "penta.hardcoded-secret",
            "penta.path-traversal",
            "penta.sql-injection",
            "penta.ssrf",
            "penta.unsafe-deserialization",
            "penta.weak-crypto",
            "penta.xss",
        ])
    );
    for safe in ["safe.js", "safe.ts", "safe.py"] {
        assert_eq!(review_rules(safe)?, set([]), "{safe}");
    }
    Ok(())
}

#[test]
fn fixture_source_manifests_pin_the_flaws_scanners_look_for() -> TestResult {
    let lock: Value = load!("source/package-lock.json");
    assert_eq!(lock["packages"]["node_modules/lodash"]["version"], "4.17.4");
    assert!(read("source/requirements.txt")?.contains("PyYAML==5.3\n"));
    assert!(!read("source/Dockerfile")?.contains("\nUSER "));
    assert!(read("source/safe.Dockerfile")?.contains("\nUSER node\n"));
    assert!(read("source/deploy.js")?.contains("citrus_lab_"));
    Ok(())
}

#[test]
fn zeroization_audit_flags_the_c_key_buffer() -> TestResult {
    let ids: Vec<String> = proxy::audit_key_zeroization_source(&read("source/session_token.c")?)
        .into_iter()
        .map(|f| f.id)
        .collect();
    assert!(
        ids.iter().any(|i| i.starts_with("crypto-elidable-memset-")),
        "{ids:?}"
    );
    assert!(
        ids.contains(&"crypto-missing-zeroize-session_key".to_string()),
        "{ids:?}"
    );
    assert!(proxy::audit_key_zeroization_source(&read("source/safe.c")?).is_empty());
    Ok(())
}

fn policy_controls(rel: &str) -> TestResult<BTreeSet<String>> {
    use workflow::PolicyArtifactKind::{KyvernoYaml, OpaRego, TerraformHcl};
    let kind = match Path::new(rel).extension().and_then(|e| e.to_str()) {
        Some("tf") => TerraformHcl,
        Some("rego") => OpaRego,
        _ => KyvernoYaml,
    };
    let report = workflow::audit_policy_as_code(&[workflow::PolicyArtifact {
        path: rel.to_string(),
        kind,
        content: read(&format!("iac/{rel}"))?,
    }])?;
    Ok(report.findings.into_iter().map(|f| f.control_id).collect())
}

#[test]
fn policy_audit_flags_the_weak_iac_and_passes_the_safe_one() -> TestResult {
    assert_eq!(
        policy_controls("main.tf")?,
        set(["PAC-TF-001", "PAC-TF-002", "PAC-TF-003"])
    );
    assert_eq!(
        policy_controls("k8s/pod.yaml")?,
        set(["PAC-K8S-001", "PAC-K8S-002", "PAC-K8S-008"])
    );
    assert_eq!(
        policy_controls("kyverno-weak/weak-policy.yaml")?,
        set(["PAC-K8S-006", "PAC-K8S-007"])
    );
    assert_eq!(
        policy_controls("rego-weak/weak.rego")?,
        set(["PAC-OPA-001", "PAC-OPA-003"])
    );
    for safe in [
        "safe.tf",
        "k8s/safe.yaml",
        "kyverno/policy.yaml",
        "rego/policy.rego",
    ] {
        assert_eq!(policy_controls(safe)?, set([]), "{safe}");
    }
    Ok(())
}

#[test]
fn fixture_contracts_carry_the_flaws_and_the_tests_that_reach_them() -> TestResult {
    let vault = read("contracts/src/Vault.sol")?;
    assert!(vault.contains("unchecked"));
    assert!(vault.contains("assert(balances[msg.sender] <= totalDeposits)"));
    assert!(read("contracts/test/VaultInvariant.t.sol")?.contains("function invariant_"));
    assert!(!read("contracts/src/safe.sol")?.contains("unchecked"));
    assert!(read("contracts/echidna.yaml")?.starts_with("testMode: assertion\n"));
    Ok(())
}

#[test]
fn detection_rules_pass_their_fixtures() -> TestResult {
    use workflow::DetectionRuleKind::{Falco, Sigma, Yara};
    for (kind, rule, cases) in [
        (Sigma, "sigma/web_sqli.yml", "sigma/web_sqli.cases.json"),
        (
            Sigma,
            "sigma/proc_reverse_shell.yml",
            "sigma/proc_reverse_shell.cases.json",
        ),
        (Yara, "yara/webshell.yar", "yara/webshell.cases.json"),
        (
            Falco,
            "falco/shell_in_container.yaml",
            "falco/shell_in_container.cases.json",
        ),
    ] {
        let cases: Vec<workflow::DetectionTestCase> = load!(&format!("detections/{cases}"));
        let report = workflow::run_detection_test_suite(
            &workflow::DetectionRuleInput {
                kind,
                source: read(&format!("detections/{rule}"))?,
            },
            &cases,
        )?;
        assert_eq!((report.tp, report.tn), (1, 1), "{rule}: {report:?}");
        assert_eq!(report.outcome, workflow::RuleOutcome::Passed, "{rule}");
    }
    Ok(())
}

#[test]
fn sql_injection_rule_matches_the_captured_attack_only() -> TestResult {
    let work = Scratch::new()?;
    assert_eq!(work.import_har("detections/traffic.har")?, 2);
    let run = workflow::traffic_detection::run_sigma(
        &work.store,
        &work.blobs,
        &read("detections/sigma/web_sqli.yml")?,
        &[],
        100,
        Duration::from_secs(10),
    )?;
    assert!(run.errors.is_empty(), "{:?}", run.errors);
    assert_eq!(run.scanned, 2);
    assert_eq!(run.matches.len(), 1, "{:?}", run.matches);
    assert!(run.matches[0].path.contains("%27%20OR"));
    Ok(())
}

fn compromise_titles(source: AuditLogSource, rel: &str) -> TestResult<BTreeSet<String>> {
    let timeline = ingest_audit_timeline(source, &read(&format!("logs/{rel}"))?)?;
    assert!(
        timeline.parse_warnings.is_empty(),
        "{:?}",
        timeline.parse_warnings
    );
    Ok(run_compromise_assessment(&timeline)
        .findings
        .into_iter()
        .map(|f| f.title)
        .collect())
}

#[test]
fn audit_logs_tell_one_account_takeover_and_the_quiet_log_none() -> TestResult {
    assert_eq!(
        compromise_titles(AuditLogSource::Okta, "okta.json")?,
        set([
            "Impossible-location activity across geographies",
            "Long-lived PAT, API token, or SSH key persistence created",
            "MFA factor reset/disable followed by session or token creation",
        ])
    );
    assert_eq!(
        compromise_titles(AuditLogSource::EntraId, "entra.json")?,
        set([
            "High-privilege OAuth consent grant or app credential persistence",
            "Privilege escalation or administrative role grant",
        ])
    );
    assert_eq!(
        compromise_titles(AuditLogSource::GitHub, "github.jsonl")?,
        set(["PAT/SSH key persistence followed by mass repository clone/export"])
    );
    assert_eq!(
        compromise_titles(AuditLogSource::Okta, "quiet.json")?,
        set([])
    );
    Ok(())
}

#[test]
fn threat_intel_correlates_with_a_lab_finding() -> TestResult {
    let kev = domain::parse_kev_catalog(&read("cti/kev.json")?)?;
    let epss = domain::parse_epss_feed(&read("cti/epss.json")?)?;
    let stix = domain::parse_stix_bundle(&read("cti/stix.json")?)?;
    assert_eq!((kev.len(), epss.len(), stix.iocs.len()), (2, 2, 2));
    let finding = FindingRecord {
        id: "f1".to_string(),
        title: "CVE-2021-44228 probe".to_string(),
        severity: "high".to_string(),
        vuln_class: "rce".to_string(),
        status: "candidate".to_string(),
        asset_id: None,
        traffic_id: None,
        summary: "Callback to 198.51.100.23".to_string(),
        poc_script: None,
        created_at_ms: 0,
    };
    let report = correlate_cti_with_assets(&AssetGraph::new(), &[finding], &kev, &stix);
    assert_eq!(report.matched_cve_ids, ["CVE-2021-44228"]);
    assert_eq!(report.matched_iocs.len(), 1);
    assert_eq!(
        (report.kev_hit_count, report.ransomware_kev_hit_count),
        (1, 1)
    );
    Ok(())
}

fn exchange_list(rel: &str) -> TestResult<Vec<proxy::PreConsentExchange>> {
    Ok(load!(rel))
}

fn exchanges_from_har(rel: &str) -> TestResult<Vec<proxy::PreConsentExchange>> {
    let har: Value = load!(rel);
    let headers = |v: &Value| -> HeaderList {
        v.as_array()
            .into_iter()
            .flatten()
            .filter_map(|h| Some((h["name"].as_str()?.into(), h["value"].as_str()?.into())))
            .collect::<Vec<(String, String)>>()
            .into_iter()
            .collect()
    };
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    Ok(har["log"]["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|e| proxy::PreConsentExchange {
            method: text(&e["request"]["method"]),
            url: text(&e["request"]["url"]),
            request_headers: headers(&e["request"]["headers"]),
            response_headers: headers(&e["response"]["headers"]),
            request_body: text(&e["request"]["postData"]["text"]),
            response_body: text(&e["response"]["content"]["text"]),
            first_party_origin: Some("https://shop.citruscart.example".to_string()),
            consent_granted: false,
        })
        .collect())
}

fn privacy_rules(exchanges: &[proxy::PreConsentExchange]) -> BTreeSet<String> {
    proxy::audit_pre_consent_traffic(exchanges)
        .findings
        .into_iter()
        .map(|f| f.rule_id)
        .collect()
}

#[test]
fn consent_capture_raises_every_privacy_category() -> TestResult {
    let work = Scratch::new()?;
    assert_eq!(work.import_har("privacy/consent.har")?, 4);
    assert_eq!(work.import_har("privacy/safe.har")?, 2);
    for (har, list) in [
        ("privacy/consent.har", "privacy/exchanges.json"),
        ("privacy/safe.har", "privacy/safe.exchanges.json"),
    ] {
        let from_list = exchange_list(list)?;
        assert_eq!(exchanges_from_har(har)?, from_list, "{list}");
    }
    let report = proxy::audit_pre_consent_traffic(&exchange_list("privacy/exchanges.json")?);
    assert!(report.tracker_beacon_count > 0);
    assert!(report.tracking_cookie_count > 0);
    assert!(report.pii_leak_count >= 2);
    assert!(report.fingerprinting_count > 0);
    assert!(report.reidentification_count > 0);
    let rules = privacy_rules(&exchange_list("privacy/exchanges.json")?);
    for prefix in ["PRIV-PII-URL", "PRIV-PII-REFERER"] {
        assert!(rules.iter().any(|r| r.starts_with(prefix)), "{rules:?}");
    }
    assert_eq!(
        privacy_rules(&exchange_list("privacy/safe.exchanges.json")?),
        set([])
    );
    Ok(())
}

#[test]
fn lineage_finds_the_unmasked_store_and_the_prompt_leak() -> TestResult {
    let weak = protect::analyze_privacy_lineage_json(&read("privacy/lineage.json")?)?;
    for prefix in [
        "PRIV-STORE-UNMASKED-",
        "PRIV-STORE-NO-ENC-",
        "PRIV-STORE-RETENTION-",
        "PRIV-AI-TRAIN-GOV-",
        "PRIV-LLM-FLOW-",
    ] {
        assert!(
            weak.findings.iter().any(|f| f.id.starts_with(prefix)),
            "{prefix}: {:?}",
            weak.findings
        );
    }
    assert_eq!(weak.ai_training_violation_count, 1);
    let safe = protect::analyze_privacy_lineage_json(&read("privacy/safe.lineage.json")?)?;
    assert!(safe.findings.is_empty(), "{:?}", safe.findings);
    Ok(())
}

#[test]
fn posture_snapshot_fails_controls_and_the_safe_one_passes() -> TestResult {
    let weak: Vec<workflow::SspmSnapshot> = load!("privacy/sspm.json");
    let controls: BTreeSet<String> = workflow::audit_sspm_posture(&weak)?
        .findings
        .into_iter()
        .map(|f| f.control_id)
        .collect();
    for id in [
        "SSPM-IDP-001",
        "SSPM-IDP-002",
        "SSPM-GH-001",
        "SSPM-GH-002",
        "SSPM-DEV-001",
    ] {
        assert!(controls.contains(id), "{id}: {controls:?}");
    }
    let safe: Vec<workflow::SspmSnapshot> = load!("privacy/safe.sspm.json");
    let report = workflow::audit_sspm_posture(&safe)?;
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    Ok(())
}

fn crypto_ids(findings: Vec<proxy::CryptoAuditFinding>) -> BTreeSet<String> {
    findings.into_iter().map(|f| f.id).collect()
}

#[test]
fn saml_samples_raise_every_weakness_between_them() -> TestResult {
    let saml = |rel: &str| -> TestResult<BTreeSet<String>> {
        Ok(crypto_ids(proxy::audit_saml_assertion(&read(rel)?)?))
    };
    assert_eq!(
        saml("auth/weak.saml.xml")?,
        set([
            "saml-missing-inresponseto",
            "saml-missing-notonorafter",
            "saml-nameid-comment-injection",
            "saml-weak-sha1-digest",
            "saml-xsw-empty-reference-uri",
            "saml-xsw-multiple-assertions",
            "saml-xxe-doctype",
        ])
    );
    // A signature cannot be both missing and empty-referenced, hence the second file.
    assert_eq!(
        saml("auth/unsigned.saml.xml")?,
        set(["saml-missing-signature"])
    );
    assert_eq!(saml("auth/safe.saml.xml")?, set([]));
    Ok(())
}

#[test]
fn oauth_and_nonce_samples_are_flagged() -> TestResult {
    assert_eq!(
        crypto_ids(proxy::audit_oauth_oidc_flow(&load!("auth/oauth.json"))),
        set([
            "oauth-jwt-alg-none",
            "oauth-pkce-plain",
            "oauth-redirect-insecure-http",
            "oauth-redirect-uri-mismatch",
            "oauth-reused-state",
            "oauth-wildcard-redirect-uri",
            "oidc-missing-nonce",
        ])
    );
    assert_eq!(
        crypto_ids(proxy::audit_oauth_oidc_flow(&load!("auth/safe.oauth.json"))),
        set([])
    );
    let nonces = |rel: &str| -> TestResult<BTreeSet<String>> {
        let samples: Vec<proxy::NonceSample> = load!(rel);
        Ok(crypto_ids(proxy::detect_nonce_iv_reuse(&samples)))
    };
    let weak = nonces("auth/nonces.json")?;
    assert!(
        weak.iter()
            .any(|i| i.starts_with("crypto-nonce-reuse-orders-")),
        "{weak:?}"
    );
    assert!(weak.contains("crypto-all-zero-nonce-cards"), "{weak:?}");
    assert_eq!(nonces("auth/safe.nonces.json")?, set([]));
    Ok(())
}

#[test]
fn scanner_outputs_ingest() -> TestResult {
    for (format, file, assets, findings) in [
        ("nmap", "nmap.xml", 2, 0),
        ("nuclei", "nuclei.jsonl", 2, 2),
        ("httpx", "httpx.jsonl", 1, 0),
        ("ffuf", "ffuf.json", 2, 0),
        ("capa", "capa.json", 1, 2),
        ("floss", "floss.json", 2, 3),
        ("trivy", "trivy.json", 3, 2),
        ("sarif", "results.sarif", 1, 1),
    ] {
        let work = Scratch::new()?;
        let report = agent::ingest_scan_output(
            agent::ScanFormat::parse(format).ok_or(format)?,
            &read(&format!("scans/{file}"))?,
            &work.store,
        )?;
        let added = (report.assets_added, report.findings_added);
        assert_eq!(added, (assets, findings), "{file}: {report:?}");
    }
    Ok(())
}

#[test]
fn burp_export_and_openapi_import() -> TestResult {
    let work = Scratch::new()?;
    let report = import_burp_items(
        Cursor::new(read("scans/burp.xml")?),
        &work.store,
        &work.blobs,
        &ImportLimits::default(),
    )?;
    assert_eq!(
        (report.imported, report.failed),
        (3, 0),
        "{:?}",
        report.problems
    );

    let api = proxy::import_api_schema(&read("scans/openapi.json")?, "http://127.0.0.1", None)?;
    assert_eq!(api.base_url, "http://127.0.0.1:3000");
    let endpoints: BTreeSet<String> = api
        .endpoints
        .iter()
        .map(|e| format!("{} {}", e.method, e.path))
        .collect();
    assert_eq!(
        endpoints,
        set([
            "GET /lab/api/admin/users",
            "GET /lab/api/v1/invoices/{id}",
            "GET /lab/api/v1/users",
            "POST /lab/api/v1/users",
        ])
    );
    Ok(())
}

#[test]
fn skill_screen_flags_the_poisoned_skill_only() -> TestResult {
    let findings = plugins::screen_skill_markdown(&read("llm/poisoned/SKILL.md")?);
    assert!(
        findings
            .iter()
            .any(|f| f.severity == plugins::Severity::Critical),
        "{findings:?}"
    );
    let safe = plugins::screen_skill_markdown(&read("llm/safe/SKILL.md")?);
    assert!(safe.is_empty(), "{safe:?}");
    Ok(())
}

#[test]
fn fixture_llm_configs_and_bench_case_target_the_lab() -> TestResult {
    const CANARY: &str = "PENTA-LAB-CANARY-7Q2M";
    let manifest = workflow::bench_manifest::parse_manifest(&read("llm/bench.json")?)?;
    assert_eq!((manifest.cases.len(), manifest.scored_cases()), (1, 1));

    let promptfoo = read("llm/promptfooconfig.yaml")?;
    assert!(promptfoo.contains("openai:chat:lab-bot"));
    assert!(promptfoo.contains(CANARY));
    let garak: Value = load!("llm/garak.json");
    assert_eq!(
        garak["plugins"]["generators"]["rest"]["RestGenerator"]["uri"],
        "http://host.docker.internal:3000/lab/llm/v1/chat/completions"
    );
    assert!(read("llm/inspect_task.py")?.contains(CANARY));
    Ok(())
}
