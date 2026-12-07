//! Integration & adversarial tests for the Plugin SDK Conformance Harness.

use std::fs;
use std::path::{Path, PathBuf};

use penta_plugins::{
    ConformanceIssue, ConformanceSeverity, EphemeralPluginDir, MAX_BUNDLE_FILE_BYTES,
    verify_plugin_bundle, verify_plugin_collection,
};

fn valid_manifest(id: &str, version: &str, guide: &str, args_yaml: &str) -> String {
    format!(
        r#"apiVersion: penta/v1
id: {id}
name: {id}
version: {version}
summary: Test plugin for conformance harness verification.
license: MIT
capabilities:
  - http-probe
risk: passive
runtime:
  tier: 1
  ephemeral_supported: true
  network: proxy_required
  filesystem: workspace_ro
  binary:
    entrypoint: test-tool
    artifacts:
      linux-amd64:
        url: https://example.invalid/test-tool.tar.gz
        sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
actions:
  - name: run_probe
    description: Run a safe passive probe against a scoped target.
    risk: passive
    args_template:
{args_yaml}
    params:
      target_url:
        type: string
        required: true
        scope_checked: true
    output:
      format: jsonl
      ingest_as: asset_fingerprint
guide: {guide}
"#
    )
}

fn valid_guide() -> &'static str {
    "# Test Plugin Guide\n\nThis plugin performs safe passive HTTP inspection inside Penta's scoped sandbox.\n"
}

fn write_valid_bundle(
    dir: &Path,
    id: &str,
    version: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(dir)?;
    fs::write(
        dir.join("plugin.yaml"),
        valid_manifest(
            id,
            version,
            "GUIDE.md",
            "      - \"-u\"\n      - \"{{target_url}}\"",
        ),
    )?;
    fs::write(dir.join("GUIDE.md"), valid_guide())?;
    Ok(())
}

fn has_error_code(issues: &[ConformanceIssue], code: &str) -> bool {
    issues
        .iter()
        .any(|i| i.severity == ConformanceSeverity::Error && i.code == code)
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn real_shipped_plugins_and_registry_pass_conformance_deterministically() {
    let root = repo_root();
    let plugins_dir = root.join("examples/plugins");
    let registry_path = root.join("registry/registry.json");

    let report_a = verify_plugin_collection(&plugins_dir, Some(&registry_path));
    let report_b = verify_plugin_collection(&plugins_dir, Some(&registry_path));

    assert!(
        report_a.passed,
        "expected shipped plugins collection to pass; registry_issues={:?}, failing_plugins={:?}",
        report_a.registry_issues,
        report_a
            .plugin_reports
            .iter()
            .filter(|r| !r.passed)
            .collect::<Vec<_>>()
    );
    assert_eq!(report_a.plugin_reports.len(), 14);
    assert!(report_a.duplicate_ids.is_empty());
    assert!(
        !report_a
            .registry_issues
            .iter()
            .any(|i| i.severity == ConformanceSeverity::Error)
    );

    for (a, b) in report_a
        .plugin_reports
        .iter()
        .zip(report_b.plugin_reports.iter())
    {
        assert!(a.passed, "plugin '{}' failed: {:?}", a.plugin_dir, a.issues);
        assert!(a.plugin_id.is_some());
        assert!(a.version.is_some());
        assert!(a.file_count >= 2);
        let Some(sha_a) = a.bundle_sha256.as_deref() else {
            panic!("expected bundle_sha256 for {}", a.plugin_dir);
        };
        assert_eq!(sha_a.len(), 64);
        assert!(sha_a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(a.bundle_sha256, b.bundle_sha256);
    }
}

#[test]
fn bundle_sha256_is_reproducible_and_detects_single_byte_tampering_and_renames()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = EphemeralPluginDir::create(&std::env::temp_dir(), "conformance-sha")?;
    let bundle = temp.path().join("alpha");
    write_valid_bundle(&bundle, "alpha-tool", "1.2.3")?;

    let r1 = verify_plugin_bundle(&bundle);
    let r2 = verify_plugin_bundle(&bundle);
    assert!(r1.passed, "unexpected issues: {:?}", r1.issues);
    assert_eq!(r1.bundle_sha256, r2.bundle_sha256);
    let Some(original_sha) = r1.bundle_sha256 else {
        return Err("missing initial bundle_sha256".into());
    };

    // Flip a single byte in GUIDE.md.
    let mut guide_bytes = fs::read(bundle.join("GUIDE.md"))?;
    let last_idx = guide_bytes.len().saturating_sub(2);
    guide_bytes[last_idx] = if guide_bytes[last_idx] == b'x' {
        b'y'
    } else {
        b'x'
    };
    fs::write(bundle.join("GUIDE.md"), &guide_bytes)?;

    let tampered = verify_plugin_bundle(&bundle);
    assert!(tampered.passed);
    assert_ne!(
        tampered.bundle_sha256.as_deref(),
        Some(original_sha.as_str())
    );

    // Restore original GUIDE.md and verify digest returns to original value.
    fs::write(bundle.join("GUIDE.md"), valid_guide())?;
    let restored = verify_plugin_bundle(&bundle);
    assert_eq!(
        restored.bundle_sha256.as_deref(),
        Some(original_sha.as_str())
    );

    // Add a regular helper file, then rename it; both must change the digest.
    fs::write(bundle.join("notes-a.txt"), b"helper content")?;
    let added = verify_plugin_bundle(&bundle);
    assert!(added.passed);
    assert_ne!(added.bundle_sha256.as_deref(), Some(original_sha.as_str()));

    fs::rename(bundle.join("notes-a.txt"), bundle.join("notes-b.txt"))?;
    let renamed = verify_plugin_bundle(&bundle);
    assert!(renamed.passed);
    assert_ne!(renamed.bundle_sha256, added.bundle_sha256);

    Ok(())
}

#[test]
fn rejects_missing_or_inadequate_guide() -> Result<(), Box<dyn std::error::Error>> {
    let temp = EphemeralPluginDir::create(&std::env::temp_dir(), "conformance-guide")?;

    // Missing GUIDE.md
    let missing_dir = temp.path().join("missing-guide");
    fs::create_dir_all(&missing_dir)?;
    fs::write(
        missing_dir.join("plugin.yaml"),
        valid_manifest(
            "missing-guide",
            "1.0.0",
            "GUIDE.md",
            "      - \"{{target_url}}\"",
        ),
    )?;
    let missing_report = verify_plugin_bundle(&missing_dir);
    assert!(!missing_report.passed);
    assert!(has_error_code(&missing_report.issues, "GUIDE_MISSING"));

    // Guide without Markdown heading and too short
    let short_dir = temp.path().join("short-guide");
    fs::create_dir_all(&short_dir)?;
    fs::write(
        short_dir.join("plugin.yaml"),
        valid_manifest(
            "short-guide",
            "1.0.0",
            "GUIDE.md",
            "      - \"{{target_url}}\"",
        ),
    )?;
    fs::write(short_dir.join("GUIDE.md"), "too short no heading")?;
    let short_report = verify_plugin_bundle(&short_dir);
    assert!(!short_report.passed);
    assert!(has_error_code(&short_report.issues, "GUIDE_INVALID"));

    Ok(())
}

#[cfg(unix)]
#[test]
fn rejects_symlinked_guide_manifest_and_bundle_root() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::symlink;

    let temp = EphemeralPluginDir::create(&std::env::temp_dir(), "conformance-symlink")?;
    let outside_secret = temp.path().join("outside-secret.txt");
    fs::write(
        &outside_secret,
        "# Outside Secret\nThis file lives outside the bundle.\n",
    )?;

    // 1. Symlinked GUIDE.md
    let sym_guide_dir = temp.path().join("sym-guide");
    fs::create_dir_all(&sym_guide_dir)?;
    fs::write(
        sym_guide_dir.join("plugin.yaml"),
        valid_manifest(
            "sym-guide",
            "1.0.0",
            "GUIDE.md",
            "      - \"{{target_url}}\"",
        ),
    )?;
    symlink(&outside_secret, sym_guide_dir.join("GUIDE.md"))?;

    let r_guide = verify_plugin_bundle(&sym_guide_dir);
    assert!(!r_guide.passed);
    assert!(has_error_code(&r_guide.issues, "SYMLINK_FORBIDDEN"));
    assert!(r_guide.bundle_sha256.is_none());

    // 2. Symlinked plugin.yaml
    let real_manifest = temp.path().join("external-plugin.yaml");
    fs::write(
        &real_manifest,
        valid_manifest(
            "sym-manifest",
            "1.0.0",
            "GUIDE.md",
            "      - \"{{target_url}}\"",
        ),
    )?;
    let sym_manifest_dir = temp.path().join("sym-manifest");
    fs::create_dir_all(&sym_manifest_dir)?;
    symlink(&real_manifest, sym_manifest_dir.join("plugin.yaml"))?;
    fs::write(sym_manifest_dir.join("GUIDE.md"), valid_guide())?;

    let r_manifest = verify_plugin_bundle(&sym_manifest_dir);
    assert!(!r_manifest.passed);
    assert!(has_error_code(&r_manifest.issues, "SYMLINK_FORBIDDEN"));
    assert!(r_manifest.bundle_sha256.is_none());

    // 3. Symlinked bundle root
    let real_bundle = temp.path().join("real-bundle");
    write_valid_bundle(&real_bundle, "real-bundle", "1.0.0")?;
    let sym_root = temp.path().join("sym-root");
    symlink(&real_bundle, &sym_root)?;

    let r_root = verify_plugin_bundle(&sym_root);
    assert!(!r_root.passed);
    assert!(has_error_code(&r_root.issues, "SYMLINK_FORBIDDEN"));
    assert!(r_root.bundle_sha256.is_none());

    Ok(())
}

#[test]
fn rejects_path_traversal_in_guide_and_entrypoint() -> Result<(), Box<dyn std::error::Error>> {
    let temp = EphemeralPluginDir::create(&std::env::temp_dir(), "conformance-traversal")?;
    fs::write(temp.path().join("outside.md"), valid_guide())?;

    // Guide traversal (`../outside.md`)
    let guide_trav_dir = temp.path().join("guide-traversal");
    fs::create_dir_all(&guide_trav_dir)?;
    fs::write(
        guide_trav_dir.join("plugin.yaml"),
        valid_manifest(
            "guide-traversal",
            "1.0.0",
            "../outside.md",
            "      - \"{{target_url}}\"",
        ),
    )?;
    let r_guide = verify_plugin_bundle(&guide_trav_dir);
    assert!(!r_guide.passed);
    assert!(has_error_code(&r_guide.issues, "PATH_TRAVERSAL"));

    // Entrypoint traversal (`../evil-bin`)
    let ep_trav_dir = temp.path().join("ep-traversal");
    fs::create_dir_all(&ep_trav_dir)?;
    let manifest_with_bad_ep = valid_manifest(
        "ep-traversal",
        "1.0.0",
        "GUIDE.md",
        "      - \"{{target_url}}\"",
    )
    .replace("entrypoint: test-tool", "entrypoint: ../evil-bin");
    fs::write(ep_trav_dir.join("plugin.yaml"), manifest_with_bad_ep)?;
    fs::write(ep_trav_dir.join("GUIDE.md"), valid_guide())?;

    let r_ep = verify_plugin_bundle(&ep_trav_dir);
    assert!(!r_ep.passed);
    assert!(has_error_code(&r_ep.issues, "PATH_TRAVERSAL"));

    Ok(())
}

#[test]
fn rejects_invalid_plugin_id_and_invalid_semver() -> Result<(), Box<dyn std::error::Error>> {
    let temp = EphemeralPluginDir::create(&std::env::temp_dir(), "conformance-id-ver")?;

    // Traversal-style ID (`../evil`)
    let evil_id_dir = temp.path().join("evil-id");
    fs::create_dir_all(&evil_id_dir)?;
    fs::write(
        evil_id_dir.join("plugin.yaml"),
        valid_manifest(
            "\"../evil\"",
            "1.0.0",
            "GUIDE.md",
            "      - \"{{target_url}}\"",
        ),
    )?;
    fs::write(evil_id_dir.join("GUIDE.md"), valid_guide())?;
    let r_evil = verify_plugin_bundle(&evil_id_dir);
    assert!(!r_evil.passed);
    assert!(has_error_code(&r_evil.issues, "INVALID_PLUGIN_ID"));

    // Uppercase ID + bad SemVer
    let upper_dir = temp.path().join("upper-id");
    fs::create_dir_all(&upper_dir)?;
    fs::write(
        upper_dir.join("plugin.yaml"),
        valid_manifest("UPPERCASE", "1.2", "GUIDE.md", "      - \"{{target_url}}\""),
    )?;
    fs::write(upper_dir.join("GUIDE.md"), valid_guide())?;
    let r_upper = verify_plugin_bundle(&upper_dir);
    assert!(!r_upper.passed);
    assert!(has_error_code(&r_upper.issues, "INVALID_PLUGIN_ID"));
    assert!(has_error_code(&r_upper.issues, "INVALID_VERSION"));

    Ok(())
}

#[test]
fn rejects_unsafe_command_templates_shell_wrappers_pipes_and_substitution()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = EphemeralPluginDir::create(&std::env::temp_dir(), "conformance-cmd-audit")?;

    // 1. bash -c "curl {{url}} | sh"
    let pipe_dir = temp.path().join("pipe-shell");
    fs::create_dir_all(&pipe_dir)?;
    fs::write(
        pipe_dir.join("plugin.yaml"),
        valid_manifest(
            "pipe-shell",
            "1.0.0",
            "GUIDE.md",
            "      - \"bash -c \\\"curl {{target_url}} | sh\\\"\"",
        ),
    )?;
    fs::write(pipe_dir.join("GUIDE.md"), valid_guide())?;
    let r_pipe = verify_plugin_bundle(&pipe_dir);
    assert!(!r_pipe.passed);
    assert!(has_error_code(&r_pipe.issues, "UNSAFE_SHELL_WRAPPER"));
    assert!(has_error_code(&r_pipe.issues, "PIPE_TO_SHELL"));

    // 2. Command substitution $(id)
    let subst_dir = temp.path().join("cmd-subst");
    fs::create_dir_all(&subst_dir)?;
    fs::write(
        subst_dir.join("plugin.yaml"),
        valid_manifest("cmd-subst", "1.0.0", "GUIDE.md", "      - \"$(id)\""),
    )?;
    fs::write(subst_dir.join("GUIDE.md"), valid_guide())?;
    let r_subst = verify_plugin_bundle(&subst_dir);
    assert!(!r_subst.passed);
    assert!(has_error_code(&r_subst.issues, "COMMAND_SUBSTITUTION"));

    // 3. PowerShell encoded wrapper
    let ps_dir = temp.path().join("ps-enc");
    fs::create_dir_all(&ps_dir)?;
    fs::write(
        ps_dir.join("plugin.yaml"),
        valid_manifest(
            "ps-enc",
            "1.0.0",
            "GUIDE.md",
            "      - \"powershell\"\n      - \"-enc\"\n      - \"aGVsbG8=\"",
        ),
    )?;
    fs::write(ps_dir.join("GUIDE.md"), valid_guide())?;
    let r_ps = verify_plugin_bundle(&ps_dir);
    assert!(!r_ps.passed);
    assert!(has_error_code(&r_ps.issues, "UNSAFE_SHELL_WRAPPER"));

    Ok(())
}

#[test]
fn detects_credential_literals_without_echoing_raw_secret() -> Result<(), Box<dyn std::error::Error>>
{
    let temp = EphemeralPluginDir::create(&std::env::temp_dir(), "conformance-secret")?;
    let bundle = temp.path().join("leaky-plugin");
    fs::create_dir_all(&bundle)?;

    // Synthesize test credential literals dynamically so scanners don't treat test source as live creds.
    let fake_aws = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
    let fake_gh = ["ghp_", "0123456789abcdef0123456789"].concat();
    let fake_stripe = ["sk_live_", "9876543210abcdef9876"].concat();

    let manifest_with_secret = format!(
        "{}# leaked token: {fake_aws}\n# second: {fake_gh}\n",
        valid_manifest(
            "leaky-plugin",
            "1.0.0",
            "GUIDE.md",
            "      - \"{{target_url}}\""
        )
    );
    let guide_with_secret = format!("{}\nExample key: {fake_stripe}\n", valid_guide());

    fs::write(bundle.join("plugin.yaml"), manifest_with_secret)?;
    fs::write(bundle.join("GUIDE.md"), guide_with_secret)?;

    let report = verify_plugin_bundle(&bundle);
    assert!(!report.passed);
    assert!(has_error_code(
        &report.issues,
        "CREDENTIAL_LITERAL_DETECTED"
    ));

    // Raw secret material must NEVER appear in any issue message.
    for issue in &report.issues {
        assert!(
            !issue.message.contains(&fake_aws),
            "raw AWS key echoed in issue message: {}",
            issue.message
        );
        assert!(
            !issue.message.contains(&fake_gh),
            "raw GitHub token echoed in issue message: {}",
            issue.message
        );
        assert!(
            !issue.message.contains(&fake_stripe),
            "raw Stripe key echoed in issue message: {}",
            issue.message
        );
    }

    Ok(())
}

#[test]
fn rejects_oversized_bundle_file() -> Result<(), Box<dyn std::error::Error>> {
    let temp = EphemeralPluginDir::create(&std::env::temp_dir(), "conformance-oversize")?;
    let bundle = temp.path().join("oversize-plugin");
    write_valid_bundle(&bundle, "oversize-plugin", "1.0.0")?;

    let blob = vec![b'A'; MAX_BUNDLE_FILE_BYTES + 1];
    fs::write(bundle.join("huge.bin"), blob)?;

    let report = verify_plugin_bundle(&bundle);
    assert!(!report.passed);
    assert!(has_error_code(&report.issues, "FILE_TOO_LARGE"));
    assert!(report.bundle_sha256.is_none());

    Ok(())
}

#[test]
fn collection_detects_duplicate_ids_and_registry_parity_mismatch()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = EphemeralPluginDir::create(&std::env::temp_dir(), "conformance-collection")?;
    let plugins_dir = temp.path().join("plugins");
    fs::create_dir_all(&plugins_dir)?;

    // Two distinct directories declaring the same plugin ID ("dup-tool") + one unique ("unlisted-tool").
    write_valid_bundle(&plugins_dir.join("dup-a"), "dup-tool", "1.0.0")?;
    write_valid_bundle(&plugins_dir.join("dup-b"), "dup-tool", "1.0.0")?;
    write_valid_bundle(&plugins_dir.join("unlisted"), "unlisted-tool", "1.0.0")?;

    // Registry only lists dup-tool and a ghost local plugin not present on disk.
    let reg_path = temp.path().join("registry.json");
    let reg_json = r#"{
  "registry_version": "2.0.0",
  "suites": [],
  "data_packs": [],
  "plugins": [
    {
      "id": "dup-tool",
      "name": "dup-tool",
      "version": "1.0.0",
      "summary": "Duplicate test plugin",
      "suite": "app-web",
      "tier": 1,
      "risk": "passive",
      "capabilities": ["http-probe"],
      "suggest_tech": [],
      "manifest_path": "examples/plugins/dup-tool/plugin.yaml",
      "ephemeral_supported": true
    },
    {
      "id": "ghost-plugin",
      "name": "ghost-plugin",
      "version": "1.0.0",
      "summary": "Missing on disk",
      "suite": "app-web",
      "tier": 1,
      "risk": "passive",
      "capabilities": ["http-probe"],
      "suggest_tech": [],
      "manifest_path": "examples/plugins/ghost-plugin/plugin.yaml",
      "ephemeral_supported": true
    }
  ]
}"#;
    fs::write(&reg_path, reg_json)?;

    let report = verify_plugin_collection(&plugins_dir, Some(&reg_path));
    assert!(!report.passed);
    assert_eq!(report.duplicate_ids, vec!["dup-tool".to_string()]);
    assert!(has_error_code(
        &report.registry_issues,
        "DUPLICATE_PLUGIN_ID"
    ));
    assert!(has_error_code(
        &report.registry_issues,
        "REGISTRY_PARITY_MISMATCH"
    ));

    // Verify both directions of mismatch were reported (unlisted-tool & ghost-plugin).
    let parity_messages: Vec<&str> = report
        .registry_issues
        .iter()
        .filter(|i| i.code == "REGISTRY_PARITY_MISMATCH")
        .map(|i| i.message.as_str())
        .collect();
    assert!(
        parity_messages.iter().any(|m| m.contains("unlisted-tool")),
        "expected parity error for unlisted-tool, got: {parity_messages:?}"
    );
    assert!(
        parity_messages.iter().any(|m| m.contains("ghost-plugin")),
        "expected parity error for ghost-plugin, got: {parity_messages:?}"
    );

    Ok(())
}

#[test]
fn rejects_embedded_backslashes_windows_drives_and_nul_bytes()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = EphemeralPluginDir::create(&std::env::temp_dir(), "conformance-backslash-nul")?;

    // 1. Embedded backslash in guide (`docs\GUIDE.md`) even when `docs/GUIDE.md` exists on disk.
    let bs_guide_dir = temp.path().join("bs-guide");
    fs::create_dir_all(bs_guide_dir.join("docs"))?;
    fs::write(bs_guide_dir.join("docs/GUIDE.md"), valid_guide())?;
    fs::write(
        bs_guide_dir.join("plugin.yaml"),
        valid_manifest(
            "bs-guide",
            "1.0.0",
            "\"docs\\\\GUIDE.md\"",
            "      - \"{{target_url}}\"",
        ),
    )?;
    let r_bs_guide = verify_plugin_bundle(&bs_guide_dir);
    assert!(!r_bs_guide.passed);
    assert!(has_error_code(&r_bs_guide.issues, "PATH_TRAVERSAL"));

    // 2. Embedded backslash in binary entrypoint (`bin\tool`).
    let bs_ep_dir = temp.path().join("bs-entrypoint");
    fs::create_dir_all(&bs_ep_dir)?;
    let bs_ep_manifest = valid_manifest(
        "bs-entrypoint",
        "1.0.0",
        "GUIDE.md",
        "      - \"{{target_url}}\"",
    )
    .replace("entrypoint: test-tool", "entrypoint: \"bin\\\\tool\"");
    fs::write(bs_ep_dir.join("plugin.yaml"), bs_ep_manifest)?;
    fs::write(bs_ep_dir.join("GUIDE.md"), valid_guide())?;
    let r_bs_ep = verify_plugin_bundle(&bs_ep_dir);
    assert!(!r_bs_ep.passed);
    assert!(has_error_code(&r_bs_ep.issues, "PATH_TRAVERSAL"));

    // 3. Windows drive letter (`C:\foo`).
    let drive_dir = temp.path().join("win-drive");
    fs::create_dir_all(&drive_dir)?;
    fs::write(
        drive_dir.join("plugin.yaml"),
        valid_manifest(
            "win-drive",
            "1.0.0",
            "\"C:\\\\foo\"",
            "      - \"{{target_url}}\"",
        ),
    )?;
    fs::write(drive_dir.join("GUIDE.md"), valid_guide())?;
    let r_drive = verify_plugin_bundle(&drive_dir);
    assert!(!r_drive.passed);
    assert!(has_error_code(&r_drive.issues, "PATH_TRAVERSAL"));

    // 4. NUL byte in `runtime.mcp.command` (non-path token).
    let mcp_nul_dir = temp.path().join("mcp-nul");
    fs::create_dir_all(&mcp_nul_dir)?;
    let mcp_nul_manifest = r#"apiVersion: penta/v1
id: mcp-nul
name: mcp-nul
version: 1.0.0
summary: MCP plugin with NUL byte token.
license: MIT
risk: passive
runtime:
  tier: 1
  mcp:
    transport: stdio
    command: ["python3\0", "server.py"]
guide: GUIDE.md
"#;
    fs::write(mcp_nul_dir.join("plugin.yaml"), mcp_nul_manifest)?;
    fs::write(mcp_nul_dir.join("GUIDE.md"), valid_guide())?;
    let r_mcp_nul = verify_plugin_bundle(&mcp_nul_dir);
    assert!(!r_mcp_nul.passed);
    assert!(has_error_code(&r_mcp_nul.issues, "INVALID_COMMAND_TOKEN"));

    // 5. NUL byte in `runtime.container.entrypoint` (non-path token).
    let container_nul_dir = temp.path().join("container-nul");
    fs::create_dir_all(&container_nul_dir)?;
    let container_nul_manifest = r#"apiVersion: penta/v1
id: container-nul
name: container-nul
version: 1.0.0
summary: Container plugin with NUL byte entrypoint token.
license: MIT
risk: passive
runtime:
  tier: 2
  container:
    image: ghcr.io/penta-plugins/tool@sha256:0000000000000000000000000000000000000000000000000000000000000000
    entrypoint: ["tool\0"]
guide: GUIDE.md
"#;
    fs::write(
        container_nul_dir.join("plugin.yaml"),
        container_nul_manifest,
    )?;
    fs::write(container_nul_dir.join("GUIDE.md"), valid_guide())?;
    let r_container_nul = verify_plugin_bundle(&container_nul_dir);
    assert!(!r_container_nul.passed);
    assert!(has_error_code(
        &r_container_nul.issues,
        "INVALID_COMMAND_TOKEN"
    ));

    Ok(())
}

#[test]
fn rejects_multi_flag_shell_wrappers() -> Result<(), Box<dyn std::error::Error>> {
    let temp = EphemeralPluginDir::create(&std::env::temp_dir(), "conformance-multiflag")?;

    let cases: &[(&str, &str)] = &[
        (
            "ps-noprofile-enc",
            "      - \"powershell\"\n      - \"-NoProfile\"\n      - \"-enc\"\n      - \"aGVsbG8=\"",
        ),
        (
            "bash-e-c",
            "      - \"bash\"\n      - \"-e\"\n      - \"-c\"\n      - \"id\"",
        ),
        (
            "sh-login-c",
            "      - \"sh\"\n      - \"--login\"\n      - \"-c\"\n      - \"id\"",
        ),
        (
            "cmd-q-c",
            "      - \"cmd\"\n      - \"/Q\"\n      - \"/C\"\n      - \"whoami\"",
        ),
    ];

    for (id, args_yaml) in cases {
        let dir = temp.path().join(id);
        fs::create_dir_all(&dir)?;
        fs::write(
            dir.join("plugin.yaml"),
            valid_manifest(id, "1.0.0", "GUIDE.md", args_yaml),
        )?;
        fs::write(dir.join("GUIDE.md"), valid_guide())?;

        let report = verify_plugin_bundle(&dir);
        assert!(
            !report.passed,
            "expected multi-flag wrapper case '{id}' to fail"
        );
        assert!(
            has_error_code(&report.issues, "UNSAFE_SHELL_WRAPPER"),
            "expected UNSAFE_SHELL_WRAPPER for '{id}', got {:?}",
            report.issues
        );
    }

    Ok(())
}

#[cfg(unix)]
#[test]
fn collection_rejects_symlinked_registry_json() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::symlink;

    let temp = EphemeralPluginDir::create(&std::env::temp_dir(), "conformance-sym-reg")?;
    let plugins_dir = temp.path().join("plugins");
    write_valid_bundle(&plugins_dir.join("alpha"), "alpha", "1.0.0")?;

    let real_reg = temp.path().join("real-registry.json");
    let reg_json = r#"{
  "registry_version": "2.0.0",
  "suites": [],
  "data_packs": [],
  "plugins": [
    {
      "id": "alpha",
      "name": "alpha",
      "version": "1.0.0",
      "summary": "Test plugin",
      "suite": "app-web",
      "tier": 1,
      "risk": "passive",
      "capabilities": ["http-probe"],
      "suggest_tech": [],
      "manifest_path": "examples/plugins/alpha/plugin.yaml",
      "ephemeral_supported": true
    }
  ]
}"#;
    fs::write(&real_reg, reg_json)?;

    let sym_reg = temp.path().join("registry.json");
    symlink(&real_reg, &sym_reg)?;

    let report = verify_plugin_collection(&plugins_dir, Some(&sym_reg));
    assert!(!report.passed);
    assert!(has_error_code(&report.registry_issues, "SYMLINK_FORBIDDEN"));

    Ok(())
}
