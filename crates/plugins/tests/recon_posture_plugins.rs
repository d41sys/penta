//! The recon, posture and supply-chain plugins: real pins, typed argv, the scope gate on the
//! target parameter, credentials only from the vault, and the recorded tool output they ingest.

use std::collections::BTreeMap;
use std::error::Error;
use std::path::{Path, PathBuf};

use domain::AssetKind;
use plugins::{ParamValue, PluginManifest, RunnerError, parse_asset_records, render_action_argv};
use policy::ScopePolicy;

type TestResult = Result<(), Box<dyn Error>>;

const NEW_PLUGINS: &[&str] = &[
    "subfinder",
    "amass",
    "prowler",
    "kube-bench",
    "checkov",
    "osv-scanner",
    "syft",
    "trivy",
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn example(id: &str) -> Result<PluginManifest, Box<dyn Error>> {
    Ok(PluginManifest::load_from_dir(root().join("examples/plugins").join(id))?.0)
}

fn policy() -> ScopePolicy {
    ScopePolicy::new(vec!["example.com".to_string()], vec![], false)
}

fn render(
    id: &str,
    action: &str,
    pairs: &[(&str, ParamValue)],
) -> Result<Vec<String>, RunnerError> {
    let m = example(id).map_err(|e| RunnerError::MissingParam(e.to_string()))?;
    let values: BTreeMap<String, ParamValue> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), v.clone()))
        .collect();
    render_action_argv(&m, action, &values, &BTreeMap::new(), &policy(), false)
}

fn text(s: &str) -> ParamValue {
    ParamValue::Text(s.to_string())
}

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn every_download_is_pinned_to_a_real_digest_not_a_placeholder() -> TestResult {
    for id in NEW_PLUGINS {
        let m = example(id)?;
        let Some(binary) = &m.runtime.binary else {
            continue;
        };
        assert!(!binary.artifacts.is_empty(), "{id} pins no artifact");
        for (platform, artifact) in &binary.artifacts {
            let sha = artifact.sha256.as_str();
            assert_eq!(sha.len(), 64, "{id} {platform}");
            assert!(
                sha.bytes().all(|b| b.is_ascii_hexdigit()),
                "{id} {platform}"
            );
            let first = sha.as_bytes()[0];
            assert!(
                sha.bytes().any(|b| b != first),
                "{id} {platform} digest is one repeated digit: {sha}"
            );
            assert!(
                artifact.url.contains(&m.version),
                "{id} {platform}: url must hold the manifest version {}",
                m.version
            );
        }
    }
    Ok(())
}

#[test]
fn subfinder_domain_is_scope_checked_and_output_goes_to_the_run_folder() -> TestResult {
    let argv = render("subfinder", "enumerate", &[("domain", text("example.com"))])?;
    assert_eq!(
        argv,
        strs(&[
            "-d",
            "example.com",
            "-silent",
            "-json",
            "-timeout",
            "30",
            "-o",
            "subfinder.jsonl"
        ])
    );
    assert!(matches!(
        render("subfinder", "enumerate", &[("domain", text("other.test"))]),
        Err(RunnerError::PolicyDenied(_) | RunnerError::ApprovalRequired(_))
    ));
    assert!(matches!(
        render("subfinder", "enumerate", &[]),
        Err(RunnerError::MissingParam(_))
    ));
    // A value that looks like a flag cannot smuggle an option in.
    assert!(render("subfinder", "enumerate", &[("domain", text("-o"))]).is_err());
    Ok(())
}

#[test]
fn subfinder_capture_becomes_host_assets() -> TestResult {
    let raw = std::fs::read_to_string(
        root().join("crates/agent/tests/fixtures/subfinder_example_com.jsonl"),
    )?;
    let nodes = parse_asset_records(&raw, true, AssetKind::Host, "subfinder")?;
    assert_eq!(nodes.len(), 12);
    assert!(nodes.iter().all(|n| n.kind == AssetKind::Host));
    assert!(nodes.iter().all(|n| n.id.starts_with("host:subfinder:")));
    Ok(())
}

#[test]
fn amass_takes_whole_minutes_only() -> TestResult {
    let argv = render(
        "amass",
        "enumerate",
        &[("domain", text("example.com")), ("minutes", text("2"))],
    )?;
    assert_eq!(
        argv[..5],
        strs(&["enum", "-d", "example.com", "-timeout", "2"])
    );
    assert_eq!(argv.last().map(String::as_str), Some("amass.txt"));
    assert!(
        render(
            "amass",
            "enumerate",
            &[("domain", text("example.com")), ("minutes", text("soon"))]
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn trivy_scans_read_a_cache_folder_and_never_update_it() -> TestResult {
    let argv = render(
        "trivy",
        "scan_iac_fs",
        &[
            ("repo_path", text("/work/infra")),
            ("cache_dir", text("/work/trivy-cache")),
        ],
    )?;
    let joined = argv.join(" ");
    assert!(joined.contains("--cache-dir /work/trivy-cache"), "{joined}");
    for flag in [
        "--skip-db-update",
        "--skip-java-db-update",
        "--skip-check-update",
        "--offline-scan",
    ] {
        assert!(argv.iter().any(|a| a == flag), "missing {flag}");
    }
    assert_eq!(argv.last().map(String::as_str), Some("/work/infra"));

    let image = render(
        "trivy",
        "scan_image",
        &[
            ("image_tar", text("/work/app.tar")),
            ("cache_dir", text("/work/trivy-cache")),
        ],
    )?;
    assert!(image.join(" ").contains("--input /work/app.tar"));
    assert!(
        render(
            "trivy",
            "scan_image",
            &[("image_tar", text("/work/app.tar"))]
        )
        .is_err(),
        "a scan without a database folder must not render"
    );
    Ok(())
}

#[test]
fn prowler_gets_credentials_only_from_the_vault_and_its_flag_only_when_asked() -> TestResult {
    let m = example("prowler")?;
    assert_eq!(m.runtime.tier, 3);
    assert!(!m.env.is_empty());
    for (name, var) in &m.env {
        assert_eq!(var.from, plugins::EnvSource::Vault, "{name}");
        assert!(var.value.is_none(), "{name} carries a value");
    }
    let aws = render("prowler", "scan", &[("provider", text("aws"))])?;
    assert_eq!(aws[0], "aws");
    assert!(!aws.iter().any(|a| a == "--sp-env-auth"));
    let azure = render(
        "prowler",
        "scan",
        &[
            ("provider", text("azure")),
            ("sp_env_auth", ParamValue::Bool(true)),
        ],
    )?;
    assert!(azure.iter().any(|a| a == "--sp-env-auth"));
    assert!(render("prowler", "scan", &[("provider", text("oracle"))]).is_err());
    Ok(())
}

#[test]
fn posture_and_sbom_tools_render_their_verified_flags() -> TestResult {
    assert_eq!(
        render("checkov", "scan_dir", &[("path", text("/work/infra"))])?,
        strs(&[
            "-d",
            "/work/infra",
            "-o",
            "json",
            "--quiet",
            "--soft-fail",
            "--output-file-path",
            "checkov-out"
        ])
    );
    assert_eq!(
        render(
            "kube-bench",
            "run_benchmark",
            &[
                ("targets", text("master,node")),
                ("benchmark", text("cis-1.9"))
            ]
        )?,
        strs(&[
            "run",
            "--targets",
            "master,node",
            "--benchmark",
            "cis-1.9",
            "--json",
            "--outputfile",
            "kube-bench.json"
        ])
    );
    let osv = render("osv-scanner", "scan", &[("path", text("/work/app"))])?;
    assert_eq!(osv[..2], strs(&["scan", "source"]));
    assert_eq!(osv.last().map(String::as_str), Some("/work/app"));
    let offline = render(
        "osv-scanner",
        "scan_offline",
        &[("path", text("/work/app"))],
    )?;
    assert!(offline.iter().any(|a| a == "--offline-vulnerabilities"));
    let syft = render("syft", "sbom_dir", &[("source", text("dir:/work/app"))])?;
    assert_eq!(syft[0], "dir:/work/app");
    assert!(syft.iter().any(|a| a == "cyclonedx-json@1.6=sbom.cdx.json"));
    Ok(())
}

#[test]
fn outputs_stay_inside_the_run_folder_and_name_one_ingest_each() -> TestResult {
    for id in NEW_PLUGINS {
        let m = example(id)?;
        for action in &m.actions {
            for out in &action.outputs {
                assert!(!out.path_glob.starts_with('/'), "{id}/{}", action.name);
                assert!(!out.path_glob.contains(".."), "{id}/{}", action.name);
            }
        }
    }
    Ok(())
}
