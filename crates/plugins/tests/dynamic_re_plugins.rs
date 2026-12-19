//! Integration and security tests for Sprint 5 Track 3 OCI plugins (`frida`, `ghidra`,
//! `aflpp`, `foundry`, `binwalk`, `qemu`) and `plugins::dynamic_re` defensive helpers.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use plugins::{
    DynamicReError, EphemeralPluginDir, HardeningCategory, MAX_SYMBOL_IDENTIFIER_LEN, ParamValue,
    PluginManifest, PluginRegistry, RunnerError, TelemetryObserverTemplate, build_tier2_run_argv,
    container_name_for, default_firmware_hardening_checklist, render_action_argv,
    render_and_gate_action_args, render_telemetry_observer, sha256_hex, validate_oci_image_digest,
    validate_symbol_identifier, verify_plugin_bundle, verify_plugin_collection,
};
use policy::{ActionRisk, ScopePolicy};

/// The container plugins; `frida` ships as a pinned-source tier 3 plugin.
const TRACK3_PLUGINS: [&str; 5] = ["ghidra", "aflpp", "foundry", "binwalk", "qemu"];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn sample_track3_action_params(plugin_id: &str) -> (&'static str, BTreeMap<String, String>) {
    let mut params = BTreeMap::new();
    match plugin_id {
        "frida" => {
            params.insert(
                "symbol_filter".to_string(),
                "SSL_CTX_set_verify".to_string(),
            );
            params.insert(
                "binary_path".to_string(),
                "/workspace/artifacts/qa-client".to_string(),
            );
            ("observe_api_telemetry", params)
        }
        "ghidra" => {
            params.insert("project_name".to_string(), "audit-session".to_string());
            params.insert(
                "artifact_path".to_string(),
                "/workspace/artifacts/service-bin".to_string(),
            );
            params.insert("timeout_secs".to_string(), "300".to_string());
            ("decompile_symbols", params)
        }
        "aflpp" => {
            params.insert(
                "corpus_dir".to_string(),
                "/workspace/corpus/seeds".to_string(),
            );
            params.insert("max_time_secs".to_string(), "120".to_string());
            params.insert("max_rss_mib".to_string(), "512".to_string());
            params.insert("max_corpus_inputs".to_string(), "10000".to_string());
            params.insert(
                "target_binary".to_string(),
                "/workspace/bin/parser_fuzz".to_string(),
            );
            ("fuzz_bounded", params)
        }
        "foundry" => {
            params.insert(
                "project_dir".to_string(),
                "/workspace/contracts".to_string(),
            );
            params.insert(
                "contract_pattern".to_string(),
                "InvariantVaultTest".to_string(),
            );
            params.insert("fuzz_runs".to_string(), "1000".to_string());
            params.insert("solc_path".to_string(), "/workspace/solc".to_string());
            ("run_invariant_suite", params)
        }
        "binwalk" => {
            params.insert(
                "image_path".to_string(),
                "/workspace/artifacts/device-image.bin".to_string(),
            );
            ("scan_signatures", params)
        }
        "qemu" => {
            params.insert(
                "sysroot_dir".to_string(),
                "/workspace/sysroot-arm64".to_string(),
            );
            params.insert(
                "binary_path".to_string(),
                "/workspace/sysroot-arm64/usr/bin/healthcheck".to_string(),
            );
            ("emulate_user_mode", params)
        }
        _ => ("", params),
    }
}

#[test]
fn track3_plugins_pass_conformance_digests_sandbox_and_passive_lock()
-> Result<(), Box<dyn std::error::Error>> {
    let root = repo_root();
    let examples_dir = root.join("examples/plugins");
    let registry_path = root.join("registry/registry.json");

    let registry = PluginRegistry::load(&registry_path)?;
    assert_eq!(registry.plugins.len(), 43);
    assert_eq!(registry.plugins_in_suite("client-binary").len(), 10);
    assert_eq!(registry.suggest_by_tech("mcp").len(), 1);
    assert_eq!(registry.suggest_by_tech("android").len(), 1);
    assert_eq!(registry.suggest_by_tech("firmware").len(), 1);

    let ws = EphemeralPluginDir::create(&std::env::temp_dir(), "track3-sandbox")?;
    let mut seen_oci_digests = BTreeSet::new();
    let active_policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
    let locked_policy =
        ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true).with_passive_only_lock(true);

    for plugin_id in TRACK3_PLUGINS {
        let bundle_dir = examples_dir.join(plugin_id);
        let report_a = verify_plugin_bundle(&bundle_dir);
        let report_b = verify_plugin_bundle(&bundle_dir);

        assert!(
            report_a.passed,
            "plugin '{plugin_id}' failed conformance: {:?}",
            report_a.issues
        );
        assert!(
            report_a.issues.is_empty(),
            "plugin '{plugin_id}' must have 0 errors and 0 warnings, got {:?}",
            report_a.issues
        );
        assert_eq!(report_a.plugin_id.as_deref(), Some(plugin_id));
        assert_eq!(report_a.bundle_sha256, report_b.bundle_sha256);

        let (manifest, guide) = PluginManifest::load_from_dir(&bundle_dir)?;
        assert_eq!(manifest.runtime.tier, 2);
        assert!(manifest.runtime.ephemeral_supported);
        assert_eq!(manifest.suite.as_deref(), Some("client-binary"));
        assert_eq!(manifest.runtime.network, "none");
        assert_eq!(manifest.runtime.filesystem, "workspace_ro");
        assert!(manifest.runtime.binary.is_none());
        assert!(manifest.runtime.mcp.is_none());

        let container = manifest
            .runtime
            .container
            .as_ref()
            .ok_or_else(|| format!("plugin '{plugin_id}' missing runtime.container"))?;
        assert!(
            !container.image.starts_with("ghcr.io/penta-plugins/"),
            "'{plugin_id}' pins an image nobody can pull: {}",
            container.image
        );
        validate_oci_image_digest(&container.image)?;
        assert!(
            seen_oci_digests.insert(container.image.clone()),
            "duplicate OCI digest detected for '{plugin_id}'"
        );

        let container_argv = build_tier2_run_argv(
            &manifest,
            &["--version".to_string()],
            ws.path(),
            ws.path(),
            &container_name_for(&manifest.id, "check"),
        )?;
        assert!(container_argv.contains(&"--rm".to_string()));
        assert!(container_argv.contains(&"--cap-drop=ALL".to_string()));
        assert!(container_argv.contains(&"--read-only".to_string()));
        assert!(container_argv.contains(&"--network=none".to_string()));
        assert!(container_argv.contains(&"--security-opt=no-new-privileges:true".to_string()));
        assert!(container_argv.contains(&"--ipc=none".to_string()));

        for marker in [
            "**Tier:**",
            "**Risk:**",
            "## What It Does",
            "## When to Use",
            "## Common Flags",
            "## Scoped Example",
            "```",
        ] {
            assert!(
                guide.contains(marker),
                "plugin '{plugin_id}' GUIDE.md missing marker '{marker}'"
            );
        }

        let reg_entry = registry
            .plugins
            .iter()
            .find(|p| p.id == plugin_id)
            .ok_or_else(|| format!("registry missing entry for '{plugin_id}'"))?;
        let manifest_bytes = fs::read(bundle_dir.join("plugin.yaml"))?;
        assert_eq!(
            reg_entry.manifest_sha256.as_deref(),
            Some(sha256_hex(&manifest_bytes).as_str())
        );
        assert_eq!(
            reg_entry.bundle_sha256.as_deref(),
            report_a.bundle_sha256.as_deref()
        );
        assert_eq!(reg_entry.suite, "client-binary");
        assert_eq!(reg_entry.tier, 2);

        let (action_name, params) = sample_track3_action_params(plugin_id);
        let rendered =
            render_and_gate_action_args(&manifest, action_name, &params, &active_policy, false)?;
        assert!(!rendered.is_empty());

        let locked_res =
            render_and_gate_action_args(&manifest, action_name, &params, &locked_policy, false);
        match manifest.risk {
            ActionRisk::Passive => assert!(
                locked_res.is_ok(),
                "passive plugin '{plugin_id}' should pass under passive_only_lock"
            ),
            ActionRisk::Active | ActionRisk::Intrusive => assert!(
                matches!(locked_res, Err(RunnerError::PolicyDenied(_))),
                "active plugin '{plugin_id}' must be denied under passive_only_lock"
            ),
        }
    }

    let collection = verify_plugin_collection(&examples_dir, Some(&registry_path));
    assert!(
        collection.passed,
        "plugin collection conformance failed: registry_issues={:?}",
        collection.registry_issues
    );
    assert_eq!(collection.plugin_reports.len(), 43);
    assert!(collection.duplicate_ids.is_empty());
    assert!(collection.registry_issues.is_empty());

    Ok(())
}

#[test]
fn frida_is_a_source_pinned_tier3_plugin_with_hash_locked_requirements()
-> Result<(), Box<dyn std::error::Error>> {
    let root = repo_root();
    let bundle_dir = root.join("examples/plugins/frida");
    let report = verify_plugin_bundle(&bundle_dir);
    assert!(
        report.passed && report.issues.is_empty(),
        "frida conformance: {:?}",
        report.issues
    );

    let (manifest, guide) = PluginManifest::load_from_dir(&bundle_dir)?;
    manifest.validate()?;
    assert_eq!(manifest.runtime.tier, 3);
    assert_eq!(manifest.risk, ActionRisk::Active);
    assert!(guide.contains("**Tier:** 3"));
    let source = manifest
        .source
        .as_ref()
        .ok_or("frida must pin a git source")?;
    assert_eq!(source.commit.len(), 40);

    // Every pinned wheel carries its SHA-256; an unhashed line would install unchecked code.
    let requirements = fs::read_to_string(bundle_dir.join("requirements.txt"))?;
    let pins = requirements
        .lines()
        .filter(|l| !l.starts_with(' ') && l.contains("=="))
        .count();
    let hashes = requirements.matches("--hash=sha256:").count();
    assert!(pins >= 2 && hashes >= pins, "{pins} pins, {hashes} hashes");

    let registry = PluginRegistry::load(&root.join("registry/registry.json"))?;
    let reg_entry = registry
        .plugins
        .iter()
        .find(|p| p.id == "frida")
        .ok_or("registry missing frida")?;
    assert_eq!(reg_entry.tier, 3);

    let (action_name, params) = sample_track3_action_params("frida");
    let values = params
        .into_iter()
        .map(|(k, v)| (k, ParamValue::Text(v)))
        .collect();
    let builtins = BTreeMap::from([
        ("run_dir", "/tmp/run".to_string()),
        ("plugin_dir", "/tmp/plugin".to_string()),
        ("source_dir", "/tmp/source".to_string()),
    ]);
    let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
    let argv = render_action_argv(&manifest, action_name, &values, &builtins, &policy, false)?;
    assert!(argv.contains(&"SSL_CTX_set_verify".to_string()));
    assert!(argv.contains(&"/tmp/run/frida-trace.log".to_string()));
    Ok(())
}

#[test]
fn telemetry_observer_validates_symbols_and_generates_read_only_templates()
-> Result<(), Box<dyn std::error::Error>> {
    for valid_sym in [
        "SSL_CTX_set_verify",
        "java.security.MessageDigest",
        "std::fs::File::open",
        "$s4main3foo",
        &"A".repeat(MAX_SYMBOL_IDENTIFIER_LEN),
    ] {
        assert_eq!(validate_symbol_identifier(valid_sym)?, valid_sym);
    }

    let overlong = "a".repeat(MAX_SYMBOL_IDENTIFIER_LEN + 1);
    let invalid_symbols = [
        "",
        " ",
        "foo bar",
        "foo;bar",
        "foo'bar",
        "foo\"bar",
        "foo`id`",
        "foo\nbar",
        "foo\rbar",
        "foo\0bar",
        "$(id)",
        "ssl_verify()",
        "path/to/sym",
        "sym\\esc",
        "café",
        overlong.as_str(),
    ];
    for bad in invalid_symbols {
        assert!(
            matches!(
                validate_symbol_identifier(bad),
                Err(DynamicReError::InvalidSymbolIdentifier { .. })
            ),
            "expected symbol '{bad}' to be rejected"
        );
    }

    for tpl in [
        TelemetryObserverTemplate::TlsPinningAudit,
        TelemetryObserverTemplate::CryptoApiInventory,
        TelemetryObserverTemplate::FileIoBoundaryAudit,
    ] {
        let rendered = tpl.render(None)?;
        assert!(rendered.read_only);
        assert!(rendered.observer_script.contains("read_only_audit"));
        assert!(!rendered.observer_script.contains("retval.replace"));
        assert!(!rendered.observer_script.contains("Memory.write"));
    }

    assert!(matches!(
        render_telemetry_observer(TelemetryObserverTemplate::SymbolCallObserver, None),
        Err(DynamicReError::MissingSymbolIdentifier(
            "symbol_call_observer"
        ))
    ));
    let custom = render_telemetry_observer(
        TelemetryObserverTemplate::SymbolCallObserver,
        Some("app::tls::verify_chain"),
    )?;
    assert!(custom.read_only);
    assert_eq!(custom.target_symbol, "app::tls::verify_chain");
    assert!(
        custom
            .observer_script
            .contains("const TARGET_SYMBOL = \"app::tls::verify_chain\";")
    );

    assert!(matches!(
        TelemetryObserverTemplate::TlsPinningAudit.render(Some("SSL_read\";alert(1)//")),
        Err(DynamicReError::InvalidSymbolIdentifier { .. })
    ));

    Ok(())
}

#[test]
fn default_firmware_hardening_checklist_is_deterministic_and_complete() {
    let first = default_firmware_hardening_checklist();
    let second = default_firmware_hardening_checklist();
    assert_eq!(first, second);
    assert_eq!(first.items.len(), 5);

    let mut seen_ids = BTreeSet::new();
    for item in &first.items {
        assert!(seen_ids.insert(item.id.as_str()));
        assert!(!item.title.trim().is_empty());
        assert!(!item.verification_goal.trim().is_empty());
        assert!(!item.standard_ref.trim().is_empty());
    }

    for category in [
        HardeningCategory::FilesystemIntegrity,
        HardeningCategory::CredentialHygiene,
        HardeningCategory::PrivilegeMinimization,
        HardeningCategory::SyscallConfinement,
        HardeningCategory::RootfsImmutability,
    ] {
        assert_eq!(first.items_by_category(category).len(), 1);
    }

    let combined_text = first
        .items
        .iter()
        .map(|i| format!("{} {}", i.title, i.verification_goal))
        .collect::<Vec<_>>()
        .join("\n")
        .to_ascii_lowercase();
    for required_topic in [
        "squashfs",
        "cramfs",
        "credential",
        "suid",
        "cap-drop=all",
        "seccomp",
        "apparmor",
        "read-only",
    ] {
        assert!(
            combined_text.contains(required_topic),
            "firmware hardening checklist missing topic '{required_topic}'"
        );
    }
}
