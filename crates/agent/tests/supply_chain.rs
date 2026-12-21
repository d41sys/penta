//! Trivy secrets, licences and inventory, lockfile scans against an offline advisory dump, SBOM
//! export and import, and OpenVEX written from what Penta proved or refuted and read back.
//! Every assertion reads what ends up in the workspace store or in what a tool returns.

use std::fs;
use std::path::{Path, PathBuf};

use agent::tools::NativeTools;
use agent::{ScanFormat, ingest_scan_output};
use domain::supply::sbom::{parse_spdx, sbom_from_store, to_cyclonedx, to_spdx};
use domain::supply::vex::{build_openvex, statements_from_store};
use domain::{AssetKind, FindingLane, FindingRefutationRecord, RefuteVerdict, WorkspaceStore};
use plugins::{ToolCx, ToolError, ToolHost};
use policy::{EffectRules, EgressPacer, NoiseProfile, ScopePolicy};
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SECRET_VALUE: &str = "AKIAIOSFODNN7EXAMPLE";

fn trivy_report() -> String {
    json!({
        "SchemaVersion": 2,
        "ArtifactName": "shop",
        "Results": [
            {
                "Target": "app/.env",
                "Class": "secret",
                "Secrets": [{
                    "RuleID": "aws-access-key-id",
                    "Category": "AWS",
                    "Severity": "CRITICAL",
                    "Title": "AWS Access Key ID",
                    "StartLine": 3,
                    "EndLine": 3,
                    "Code": { "Lines": [{ "Number": 3, "Content": format!("AWS_KEY={SECRET_VALUE}"), "IsCause": true }] },
                    "Match": format!("AWS_KEY={SECRET_VALUE}")
                }]
            },
            {
                "Target": "package-lock.json",
                "Class": "lang-pkgs",
                "Type": "npm",
                "Packages": [
                    { "ID": "a@1.0.0", "Name": "a", "Version": "1.0.0",
                      "Identifier": { "PURL": "pkg:npm/a@1.0.0" },
                      "Licenses": ["MIT"], "DependsOn": ["b@2.0.0"] },
                    { "ID": "b@2.0.0", "Name": "b", "Version": "2.0.0",
                      "Identifier": { "PURL": "pkg:npm/b@2.0.0" } }
                ],
                "Vulnerabilities": [{
                    "VulnerabilityID": "CVE-2024-0001",
                    "PkgName": "b",
                    "InstalledVersion": "2.0.0",
                    "FixedVersion": "2.0.1",
                    "Severity": "HIGH",
                    "Title": "prototype pollution",
                    "PkgIdentifier": { "PURL": "pkg:npm/b@2.0.0" },
                    "CVSS": { "nvd": {
                        "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        "V3Score": 9.8 } },
                    "PrimaryURL": "https://example.test/CVE-2024-0001",
                    "References": ["https://example.test/advisory/1"]
                }],
                "ExperimentalModifiedFindings": [{
                    "Type": "vulnerability",
                    "Status": "not_affected",
                    "Statement": "vulnerable code is not present",
                    "Source": "vex.openvex.json",
                    "Finding": {
                        "VulnerabilityID": "CVE-2024-0002",
                        "PkgName": "a",
                        "InstalledVersion": "1.0.0",
                        "Severity": "CRITICAL"
                    }
                }],
                "Licenses": [
                    { "Severity": "HIGH", "Category": "restricted", "PkgName": "a",
                      "Name": "GPL-3.0-only", "Link": "https://example.test/gpl" },
                    { "Severity": "LOW", "Category": "notice", "PkgName": "a", "Name": "MIT" }
                ]
            }
        ]
    })
    .to_string()
}

fn store_with_trivy() -> Result<WorkspaceStore, Box<dyn std::error::Error>> {
    let store = WorkspaceStore::open_in_memory()?;
    ingest_scan_output(ScanFormat::TrivyJson, &trivy_report(), &store)?;
    Ok(store)
}

fn finding_by_class(
    store: &WorkspaceStore,
    class: &str,
) -> Result<domain::FindingRecord, Box<dyn std::error::Error>> {
    Ok(store
        .list_findings()?
        .into_iter()
        .find(|f| f.vuln_class == class)
        .ok_or_else(|| format!("no finding of class {class}"))?)
}

fn secret_meta_keys(store: &WorkspaceStore) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let node = store
        .load_asset_graph()?
        .export_snapshot()
        .nodes
        .into_iter()
        .find(|n| n.kind == AssetKind::ExposedSecret)
        .ok_or("no secret asset")?;
    let mut keys: Vec<String> = node
        .metadata
        .as_object()
        .ok_or("no metadata")?
        .keys()
        .cloned()
        .collect();
    keys.sort();
    Ok(keys)
}

#[test]
fn trivy_secret_keeps_rule_file_line_and_a_masked_match_only() -> TestResult {
    let store = store_with_trivy()?;
    let f = finding_by_class(&store, "aws-access-key-id")?;
    assert_eq!(f.severity, "critical");
    assert!(f.summary.contains("app/.env"), "{}", f.summary);
    assert!(f.summary.contains("lines 3-3"), "{}", f.summary);
    assert!(
        f.summary.contains("The value is not stored."),
        "{}",
        f.summary
    );
    // Nothing derived from the value is kept: no prefix, no hash.
    assert!(!f.summary.contains("AWS_"), "{}", f.summary);
    assert_eq!(
        secret_meta_keys(&store)?,
        [
            "category",
            "end_line",
            "file",
            "rule_id",
            "source",
            "start_line"
        ]
    );

    let secret_asset = store
        .load_asset_graph()?
        .export_snapshot()
        .nodes
        .into_iter()
        .find(|n| n.kind == AssetKind::ExposedSecret)
        .ok_or("no secret asset")?;
    assert_eq!(secret_asset.metadata["start_line"], 3);
    assert_eq!(secret_asset.metadata["file"], "app/.env");

    // The value appears nowhere the store keeps: findings, assets, triage notes.
    let mut everything = serde_json::to_string(&store.list_findings()?)?;
    everything.push_str(&serde_json::to_string(
        &store.load_asset_graph()?.export_snapshot(),
    )?);
    assert!(
        !everything.contains(SECRET_VALUE),
        "the secret value was stored"
    );
    assert!(
        !everything.contains("IOSFODNN7"),
        "part of the secret was stored"
    );
    Ok(())
}

#[test]
fn trivy_vulnerability_carries_cvss_purl_references_and_the_fix() -> TestResult {
    let store = store_with_trivy()?;
    let f = finding_by_class(&store, "CVE-2024-0001")?;
    assert_eq!(f.severity, "high");
    for want in [
        "CVSS v3 9.8 (nvd): CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "PURL: pkg:npm/b@2.0.0",
        "https://example.test/CVE-2024-0001",
        "https://example.test/advisory/1",
        "installed=2.0.0, fixed=2.0.1",
        "[fix: 2.0.1]",
    ] {
        assert!(
            f.summary.contains(want),
            "missing {want:?} in {}",
            f.summary
        );
    }
    Ok(())
}

#[test]
fn trivy_vex_suppressed_vulnerability_stays_as_info_with_the_reason() -> TestResult {
    let store = store_with_trivy()?;
    let f = finding_by_class(&store, "CVE-2024-0002")?;
    assert_eq!(f.severity, "info");
    assert_eq!(f.status, "false_positive");
    assert!(
        f.summary.contains(
            "Suppressed by VEX (vex.openvex.json): not_affected - vulnerable code is not present"
        ),
        "{}",
        f.summary
    );
    Ok(())
}

#[test]
fn trivy_licenses_are_findings_only_when_the_category_needs_a_decision() -> TestResult {
    let store = store_with_trivy()?;
    let licenses: Vec<_> = store
        .list_findings()?
        .into_iter()
        .filter(|f| f.vuln_class.starts_with("license-"))
        .collect();
    assert_eq!(licenses.len(), 1, "{licenses:?}");
    assert_eq!(licenses[0].vuln_class, "license-restricted");
    assert!(licenses[0].title.contains("GPL-3.0-only"));
    assert_eq!(licenses[0].severity, "high");
    Ok(())
}

#[test]
fn trivy_packages_become_inventory_with_purl_licenses_and_edges() -> TestResult {
    let store = store_with_trivy()?;
    let snapshot = store.load_asset_graph()?.export_snapshot();
    let a = snapshot
        .nodes
        .iter()
        .find(|n| n.id == "pkg:package-lock.json:pkg:npm/a@1.0.0")
        .ok_or("no package a")?;
    assert_eq!(a.metadata["purl"], "pkg:npm/a@1.0.0");
    assert_eq!(a.metadata["licenses"], json!(["MIT"]));
    // The vulnerability row for b added to what the inventory recorded.
    let b = snapshot
        .nodes
        .iter()
        .find(|n| n.id == "pkg:package-lock.json:pkg:npm/b@2.0.0")
        .ok_or("no package b")?;
    assert_eq!(b.metadata["fixed_version"], "2.0.1");
    assert_eq!(b.metadata["purl"], "pkg:npm/b@2.0.0");
    assert!(
        snapshot
            .edges
            .iter()
            .any(|e| e.source == a.id && e.target == b.id && e.relation == "depends_on"),
        "{:?}",
        snapshot.edges
    );
    Ok(())
}

#[test]
fn an_rpm_package_is_one_asset_whether_the_row_splits_the_version_or_not() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let report = |with_purl: bool| {
        let purl = json!({ "PURL": "pkg:rpm/redhat/openssl@3.0.7-4.el9?arch=x86_64&epoch=1" });
        let mut pkg = json!({ "ID": "openssl@3.0.7-4.el9", "Name": "openssl", "Version": "3.0.7",
            "Release": "4.el9", "Epoch": 1, "Licenses": ["Apache-2.0"] });
        let mut vuln = json!({ "VulnerabilityID": "CVE-2024-7777", "PkgName": "openssl",
            "InstalledVersion": "1:3.0.7-4.el9", "FixedVersion": "1:3.0.8-1.el9", "Severity": "HIGH" });
        if with_purl {
            pkg["Identifier"] = purl.clone();
            vuln["PkgIdentifier"] = purl;
        }
        json!({ "SchemaVersion": 2, "ArtifactName": "img", "Results": [{
            "Target": "img (rocky 9)", "Class": "os-pkgs", "Type": "rocky",
            "Packages": [pkg], "Vulnerabilities": [vuln] }] })
        .to_string()
    };
    ingest_scan_output(ScanFormat::TrivyJson, &report(true), &store)?;
    let packages =
        |store: &WorkspaceStore| -> Result<Vec<domain::AssetNode>, Box<dyn std::error::Error>> {
            Ok(store
                .load_asset_graph()?
                .export_snapshot()
                .nodes
                .into_iter()
                .filter(|n| {
                    n.kind == AssetKind::PackageDependency && n.metadata.get("package").is_some()
                })
                .collect())
        };
    let nodes = packages(&store)?;
    assert_eq!(nodes.len(), 1, "{nodes:?}");
    assert_eq!(nodes[0].metadata["licenses"], json!(["Apache-2.0"]));
    assert_eq!(nodes[0].metadata["fixed_version"], "1:3.0.8-1.el9");

    // Without a purl the inventory row rebuilds the whole version from release and epoch.
    let plain = WorkspaceStore::open_in_memory()?;
    ingest_scan_output(ScanFormat::TrivyJson, &report(false), &plain)?;
    let nodes = packages(&plain)?;
    assert_eq!(nodes.len(), 1, "{nodes:?}");
    Ok(())
}

#[test]
fn re_ingesting_a_trivy_report_adds_nothing_new() -> TestResult {
    let store = store_with_trivy()?;
    let before = store.list_findings()?.len();
    let again = ingest_scan_output(ScanFormat::TrivyJson, &trivy_report(), &store)?;
    assert_eq!(again.findings_added, 0);
    assert_eq!(again.findings_deduplicated, before);
    assert_eq!(store.list_findings()?.len(), before);
    Ok(())
}

// ---- lockfiles against an offline database --------------------------------------------------

struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("penta-supply-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const CARGO_LOCK: &str = r#"version = 3

[[package]]
name = "demo"
version = "0.1.0"
dependencies = ["serde"]

[[package]]
name = "serde"
version = "1.0.100"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0000000000000000000000000000000000000000000000000000000000000000"
"#;

const ADVISORY: &str = r#"{
  "id": "GHSA-aaaa-bbbb-cccc",
  "aliases": ["CVE-2024-9999"],
  "summary": "serde misparses input",
  "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
  "affected": [{
    "package": {"ecosystem": "crates.io", "name": "serde"},
    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.200"}]}]
  }]
}"#;

struct Env {
    store: WorkspaceStore,
    pacer: EgressPacer,
    effects: EffectRules,
    policy: ScopePolicy,
}

impl Env {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            store: WorkspaceStore::open_in_memory()?,
            pacer: EgressPacer::from_profile(NoiseProfile::Balanced),
            effects: EffectRules::default(),
            policy: ScopePolicy::new(Vec::new(), Vec::new(), true),
        })
    }

    fn cx<'a>(&'a self, workspace: Option<&'a Path>, repo: Option<&'a Path>) -> ToolCx<'a> {
        ToolCx {
            policy: &self.policy,
            store: &self.store,
            blobs: None,
            bus: None,
            pacer: &self.pacer,
            workspace,
            repo_root: repo,
            proxy_url: None,
            proxy_ca_spki: None,
            effects: &self.effects,
            approved: false,
            cancel: None,
            job_egress: None,
        }
    }
}

fn project(tag: &str) -> Result<(Tmp, PathBuf, PathBuf), Box<dyn std::error::Error>> {
    let tmp = Tmp::new(tag)?;
    let workspace = tmp.0.join("ws");
    let repo = tmp.0.join("src");
    fs::create_dir_all(workspace.join("osv-db"))?;
    fs::create_dir_all(&repo)?;
    fs::write(repo.join("Cargo.lock"), CARGO_LOCK)?;
    fs::write(workspace.join("osv-db/GHSA-aaaa-bbbb-cccc.json"), ADVISORY)?;
    Ok((tmp, workspace, repo))
}

#[tokio::test]
async fn sca_scan_matches_lockfile_packages_against_the_offline_dump() -> TestResult {
    let (_tmp, workspace, repo) = project("sca")?;
    let env = Env::new()?;
    let host = NativeTools::new();
    let cx = env.cx(Some(&workspace), Some(&repo));

    let out = host.call("sca_scan", &json!({}), &cx).await?;
    assert!(
        out.text
            .contains("2 package(s) from 1 lockfile(s); 1 vulnerable"),
        "{}",
        out.text
    );
    assert!(out.text.contains("1 finding(s) added"), "{}", out.text);

    let f = finding_by_class(&env.store, "CVE-2024-9999")?;
    assert_eq!(f.severity, "critical");
    for want in [
        "GHSA-aaaa-bbbb-cccc",
        "CVE-2024-9999",
        "pkg:cargo/serde@1.0.100",
        "Fixed in 1.0.200",
        "[fix: 1.0.200]",
        "Cargo.lock",
    ] {
        assert!(
            f.summary.contains(want),
            "missing {want:?} in {}",
            f.summary
        );
    }
    assert_eq!(f.asset_id.as_deref(), Some("pkg:cargo/serde@1.0.100"));

    // A second run finds the same finding and stores nothing new.
    let again = host.call("sca_scan", &json!({}), &cx).await?;
    assert!(
        again.text.contains("0 finding(s) added, 1 already known"),
        "{}",
        again.text
    );
    Ok(())
}

#[tokio::test]
async fn sca_scan_reports_a_lockfile_it_could_not_read_instead_of_dropping_it() -> TestResult {
    let (_tmp, workspace, repo) = project("sca-unread")?;
    fs::write(repo.join("package-lock.json"), [0xff_u8, 0xfe, 0x00, 0x9f])?;
    let env = Env::new()?;
    let host = NativeTools::new();
    let out = host
        .call(
            "sca_scan",
            &json!({}),
            &env.cx(Some(&workspace), Some(&repo)),
        )
        .await?;
    assert!(
        out.text.contains("skipped: package-lock.json"),
        "{}",
        out.text
    );
    assert!(out.text.contains("1 lockfile(s)"), "{}", out.text);

    // Only an unreadable lockfile: an error that says why, not "no lockfile".
    fs::remove_file(repo.join("Cargo.lock"))?;
    let err = host
        .call(
            "sca_scan",
            &json!({}),
            &env.cx(Some(&workspace), Some(&repo)),
        )
        .await;
    assert!(
        matches!(&err, Err(ToolError::Failed(m)) if m.contains("could be read") && m.contains("package-lock.json")),
        "{err:?}"
    );
    Ok(())
}

#[tokio::test]
async fn sca_scan_says_when_there_is_no_database_and_will_not_read_outside_the_workspace()
-> TestResult {
    let (tmp, workspace, repo) = project("sca-db")?;
    fs::remove_dir_all(workspace.join("osv-db"))?;
    let env = Env::new()?;
    let host = NativeTools::new();
    let cx = env.cx(Some(&workspace), Some(&repo));
    let missing = host.call("sca_scan", &json!({}), &cx).await;
    assert!(
        matches!(&missing, Err(ToolError::Failed(m)) if m.contains("no advisory database")),
        "{missing:?}"
    );

    fs::create_dir_all(tmp.0.join("elsewhere"))?;
    fs::write(tmp.0.join("elsewhere/x.json"), ADVISORY)?;
    let escaped = host
        .call("sca_scan", &json!({ "osv_db": "../elsewhere" }), &cx)
        .await;
    assert!(
        matches!(escaped, Err(ToolError::InvalidArguments(_))),
        "{escaped:?}"
    );
    for root in [".", ""] {
        let whole = host.call("sca_scan", &json!({ "osv_db": root }), &cx).await;
        assert!(
            matches!(&whole, Err(ToolError::InvalidArguments(m)) if m.contains("workspace folder itself")),
            "{root:?}: {whole:?}"
        );
    }
    assert!(env.store.list_findings()?.is_empty());
    Ok(())
}

#[tokio::test]
async fn sca_scan_from_store_matches_the_packages_of_an_imported_sbom() -> TestResult {
    let (_tmp, workspace, repo) = project("sca-store")?;
    let env = Env::new()?;
    let sbom = json!({
        "bomFormat": "CycloneDX", "specVersion": "1.5",
        "components": [{ "type": "library", "name": "serde", "version": "1.0.100",
                         "purl": "pkg:cargo/serde@1.0.100" }]
    });
    ingest_scan_output(ScanFormat::CycloneDxJson, &sbom.to_string(), &env.store)?;
    let host = NativeTools::new();
    let out = host
        .call(
            "sca_scan",
            &json!({ "from_store": true }),
            &env.cx(Some(&workspace), Some(&repo)),
        )
        .await?;
    assert!(out.text.contains("1 vulnerable"), "{}", out.text);
    assert!(
        finding_by_class(&env.store, "CVE-2024-9999")?
            .summary
            .contains("pkg:cargo/serde@1.0.100")
    );
    Ok(())
}

#[tokio::test]
async fn iac_scan_saves_findings_with_line_ranges() -> TestResult {
    let tmp = Tmp::new("iac")?;
    fs::write(
        tmp.0.join("Dockerfile"),
        "FROM ubuntu:latest\nRUN curl -s https://example.test/x.sh | sh\n",
    )?;
    let env = Env::new()?;
    let host = NativeTools::new();
    let out = host
        .call("iac_scan", &json!({}), &env.cx(None, Some(&tmp.0)))
        .await?;
    assert!(
        out.text.contains("IAC-DOCKER-001 Dockerfile:1-1"),
        "{}",
        out.text
    );
    assert!(
        out.text.contains("IAC-DOCKER-005 Dockerfile:2-2"),
        "{}",
        out.text
    );
    let saved = finding_by_class(&env.store, "IAC-DOCKER-001")?;
    assert_eq!(saved.status, "candidate");
    assert!(
        saved.summary.contains("Dockerfile:1-1"),
        "{}",
        saved.summary
    );
    Ok(())
}

#[tokio::test]
async fn iac_scan_keeps_a_record_of_what_an_ignore_comment_hid() -> TestResult {
    let tmp = Tmp::new("iac-ignore")?;
    fs::write(
        tmp.0.join("Dockerfile"),
        "# penta:ignore-file=*\nFROM ubuntu:latest\n",
    )?;
    let env = Env::new()?;
    let host = NativeTools::new();
    let out = host
        .call("iac_scan", &json!({}), &env.cx(None, Some(&tmp.0)))
        .await?;
    assert!(out.text.contains("0 finding(s)"), "{}", out.text);
    assert!(
        out.text.contains("broad ignore: Dockerfile:1"),
        "{}",
        out.text
    );
    assert!(
        out.text
            .contains("silenced: IAC-DOCKER-001 Dockerfile:2-2 (ignore on line 1)"),
        "{}",
        out.text
    );
    let broad = finding_by_class(&env.store, "iac-broad-ignore")?;
    assert_eq!(broad.severity, "medium");
    let hidden = finding_by_class(&env.store, "iac-ignored")?;
    assert_eq!(hidden.severity, "info");
    Ok(())
}

// ---- SBOM and VEX ----------------------------------------------------------------------------

#[test]
fn sbom_exports_the_inventory_and_spdx_reads_back_into_assets() -> TestResult {
    let store = store_with_trivy()?;
    let sbom = sbom_from_store(&store, "shop")?;
    let purls: Vec<&str> = sbom
        .components
        .iter()
        .filter_map(|c| c.purl.as_deref())
        .collect();
    assert!(
        purls.contains(&"pkg:npm/a@1.0.0") && purls.contains(&"pkg:npm/b@2.0.0"),
        "{purls:?}"
    );

    let cdx = to_cyclonedx(&sbom, "test", 1_700_000_000);
    assert_eq!(cdx["bomFormat"], "CycloneDX");
    assert_eq!(cdx["specVersion"], "1.5");

    let spdx = to_spdx(&sbom, "test", 1_700_000_000);
    assert_eq!(spdx["spdxVersion"], "SPDX-2.3");
    let read_back = parse_spdx(&spdx.to_string())?;
    assert_eq!(read_back.components.len(), sbom.components.len());

    let other = WorkspaceStore::open_in_memory()?;
    let report = ingest_scan_output(ScanFormat::SpdxJson, &spdx.to_string(), &other)?;
    assert_eq!(report.format, "spdx_json");
    let nodes = other.load_asset_graph()?.export_snapshot().nodes;
    let a = nodes
        .iter()
        .find(|n| n.id == "pkg:npm/a@1.0.0")
        .ok_or("package a missing after the SPDX import")?;
    assert_eq!(a.metadata["licenses"], json!(["MIT"]));
    // The CycloneDX document reads back too.
    let third = WorkspaceStore::open_in_memory()?;
    ingest_scan_output(ScanFormat::CycloneDxJson, &cdx.to_string(), &third)?;
    assert!(
        third
            .load_asset_graph()?
            .export_snapshot()
            .nodes
            .iter()
            .any(|n| n.id == "pkg:npm/b@2.0.0")
    );
    Ok(())
}

fn refutation(finding_id: &str, verdict: RefuteVerdict, reason: &str) -> FindingRefutationRecord {
    FindingRefutationRecord {
        id: 0,
        finding_id: finding_id.to_string(),
        ts_ms: 1_700_000_000_000,
        verdict,
        reason: reason.to_string(),
        evidence_ids: Vec::new(),
        reviewer_provider: "test".into(),
        reviewer_model: "test".into(),
        turns: 1,
        prompt_tokens: 0,
        completion_tokens: 0,
    }
}

#[test]
fn openvex_says_affected_only_for_proven_and_not_affected_only_for_refuted() -> TestResult {
    let store = store_with_trivy()?;
    let proven = finding_by_class(&store, "CVE-2024-0001")?;
    store.set_findings_lane(std::slice::from_ref(&proven.id), FindingLane::Exploited)?;

    // A second advisory on the same package that a reviewer refuted.
    let extra = json!({
        "SchemaVersion": 2, "ArtifactName": "shop",
        "Results": [{ "Target": "package-lock.json", "Class": "lang-pkgs", "Type": "npm",
          "Vulnerabilities": [
            { "VulnerabilityID": "CVE-2024-0003", "PkgName": "b", "InstalledVersion": "2.0.0",
              "Severity": "MEDIUM", "PkgIdentifier": { "PURL": "pkg:npm/b@2.0.0" } },
            { "VulnerabilityID": "CVE-2024-0004", "PkgName": "b", "InstalledVersion": "2.0.0",
              "Severity": "LOW", "PkgIdentifier": { "PURL": "pkg:npm/b@2.0.0" } }] }]
    });
    ingest_scan_output(ScanFormat::TrivyJson, &extra.to_string(), &store)?;
    let refuted = finding_by_class(&store, "CVE-2024-0003")?;
    store.record_refutation(&refutation(
        &refuted.id,
        RefuteVerdict::Refute,
        "the vulnerable function is never reachable from an entry point",
    ))?;

    let statements = statements_from_store(&store)?;
    let status_of = |id: &str| {
        statements
            .iter()
            .find(|s| s.vulnerability == id)
            .map(|s| s.status.as_str())
    };
    assert_eq!(status_of("CVE-2024-0001"), Some("affected"));
    assert_eq!(status_of("CVE-2024-0003"), Some("not_affected"));
    // Found by a scanner and not decided: never a claim either way.
    assert_eq!(status_of("CVE-2024-0004"), Some("under_investigation"));

    let doc = build_openvex(&statements, "Penta", 1_700_000_000);
    let list = doc["statements"].as_array().ok_or("no statements")?;
    let not_affected = list
        .iter()
        .find(|s| s["vulnerability"]["name"] == "CVE-2024-0003")
        .ok_or("no refuted statement")?;
    assert_eq!(not_affected["status"], "not_affected");
    assert!(
        not_affected.get("justification").is_none(),
        "a failed reproduction proves no justification: {not_affected}"
    );
    assert!(
        not_affected["impact_statement"]
            .as_str()
            .is_some_and(|s| s.contains("never reachable"))
    );
    let affected = list
        .iter()
        .find(|s| s["vulnerability"]["name"] == "CVE-2024-0001")
        .ok_or("no proven statement")?;
    assert_eq!(affected["status"], "affected");
    assert!(
        affected["action_statement"]
            .as_str()
            .is_some_and(|s| s.contains("2.0.1"))
    );
    Ok(())
}

#[test]
fn importing_openvex_marks_the_named_findings() -> TestResult {
    let store = store_with_trivy()?;
    let doc = json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.test/vex/1", "author": "vendor", "timestamp": "2026-01-01T00:00:00Z",
        "version": 1,
        "statements": [
          { "vulnerability": { "name": "CVE-2024-0001" },
            "products": [{ "@id": "pkg:npm/b@2.0.0" }],
            "status": "not_affected",
            "justification": "vulnerable_code_not_present" },
          { "vulnerability": { "name": "CVE-2099-0000" },
            "products": [{ "@id": "pkg:npm/zzz@1.0.0" }], "status": "affected" }
        ]
    });
    let report = ingest_scan_output(ScanFormat::OpenVexJson, &doc.to_string(), &store)?;
    assert_eq!(report.format, "openvex_json");
    assert_eq!(report.findings_added, 0);
    assert_eq!(report.findings_deduplicated, 1);
    let f = finding_by_class(&store, "CVE-2024-0001")?;
    assert_eq!(f.status, "false_positive");
    // Nothing else changed.
    assert_eq!(
        finding_by_class(&store, "aws-access-key-id")?.status,
        "candidate"
    );
    assert!(serde_json::to_value(&report).is_ok_and(|v: Value| v["coverage_added"] == 1));
    Ok(())
}
