//! Security regression tests for `PluginManifest` guide containment and untrusted field validation (Issue #100).

use std::fs;
use std::path::{Path, PathBuf};

use penta_plugins::{EphemeralPluginDir, ManifestError, PluginManifest};

fn base_manifest_yaml(guide: &str) -> String {
    format!(
        r#"apiVersion: penta/v1
id: sample-tool
name: Sample Tool
version: 1.0.0
summary: Minimal test plugin manifest
license: MIT
risk: passive
runtime:
  tier: 1
  network: proxy_required
  filesystem: workspace_ro
  binary:
    entrypoint: sample-tool
    artifacts:
      linux-amd64:
        url: https://example.com/releases/sample-tool.tar.gz
        sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
guide: {guide}
"#
    )
}

fn valid_manifest() -> Result<PluginManifest, Box<dyn std::error::Error>> {
    let manifest: PluginManifest = serde_yaml_ng::from_str(&base_manifest_yaml("GUIDE.md"))?;
    manifest.validate()?;
    Ok(manifest)
}

fn write_plugin_dir(
    root: &Path,
    name: &str,
    yaml: &str,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let dir = root.join(name);
    fs::create_dir_all(&dir)?;
    fs::write(dir.join("plugin.yaml"), yaml)?;
    Ok(dir)
}

#[test]
fn load_from_dir_rejects_guide_traversal_and_absolute_paths()
-> Result<(), Box<dyn std::error::Error>> {
    let sandbox = EphemeralPluginDir::create(&std::env::temp_dir(), "manifest-guide-traversal")?;
    let secret = sandbox.path().join("secret.txt");
    fs::write(&secret, "TOP-SECRET-OUTSIDE-PLUGIN")?;

    let malicious_guides = [
        r#""/etc/passwd""#,
        r#""../secret.txt""#,
        r#""..\\secret.txt""#,
        r#""docs/../../secret.txt""#,
        r#""C:\\Windows\\win.ini""#,
        r#""C:secret.txt""#,
        r#"".""#,
        r#""""#,
        r#""   ""#,
        r#""GUIDE.md\u0000.txt""#,
        r#""GUIDE.md\n""#,
    ];

    for (idx, guide_literal) in malicious_guides.iter().enumerate() {
        let yaml = base_manifest_yaml(guide_literal);
        let plugin_dir = write_plugin_dir(sandbox.path(), &format!("bad-guide-{idx}"), &yaml)?;
        let res = PluginManifest::load_from_dir(&plugin_dir);
        assert!(
            matches!(res, Err(ManifestError::Invalid { .. })),
            "expected ManifestError::Invalid for guide {guide_literal}, got: {res:?}"
        );
    }

    // Positive check: regular file and nested subdirectory file strictly inside plugin dir succeed.
    let ok_dir = write_plugin_dir(sandbox.path(), "ok-direct", &base_manifest_yaml("GUIDE.md"))?;
    fs::write(ok_dir.join("GUIDE.md"), "# Safe Guide\n")?;
    let (_, guide) = PluginManifest::load_from_dir(&ok_dir)?;
    assert_eq!(guide, "# Safe Guide\n");

    let nested_dir = write_plugin_dir(
        sandbox.path(),
        "ok-nested",
        &base_manifest_yaml("docs/GUIDE.md"),
    )?;
    fs::create_dir_all(nested_dir.join("docs"))?;
    fs::write(nested_dir.join("docs/GUIDE.md"), "# Nested Safe Guide\n")?;
    let (_, nested_guide) = PluginManifest::load_from_dir(&nested_dir)?;
    assert_eq!(nested_guide, "# Nested Safe Guide\n");

    Ok(())
}

#[cfg(unix)]
#[test]
fn load_from_dir_rejects_guide_symlink_escape() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::symlink;

    let sandbox = EphemeralPluginDir::create(&std::env::temp_dir(), "manifest-guide-symlink")?;
    let outside_secret = sandbox.path().join("outside-secret.txt");
    fs::write(&outside_secret, "EXFILTRATED-SECRET")?;

    // Case 1: GUIDE.md is a direct symlink pointing outside the plugin directory.
    let plugin_dir = write_plugin_dir(
        sandbox.path(),
        "symlink-file-plugin",
        &base_manifest_yaml("GUIDE.md"),
    )?;
    symlink(&outside_secret, plugin_dir.join("GUIDE.md"))?;
    let res = PluginManifest::load_from_dir(&plugin_dir);
    assert!(
        matches!(res, Err(ManifestError::Invalid { .. })),
        "direct symlink GUIDE.md -> outside file must be rejected, got: {res:?}"
    );

    // Case 2: Intermediate directory symlink docs -> outside directory.
    let outside_dir = sandbox.path().join("outside-dir");
    fs::create_dir_all(&outside_dir)?;
    fs::write(outside_dir.join("GUIDE.md"), "OUTSIDE-DIR-SECRET")?;

    let nested_plugin_dir = write_plugin_dir(
        sandbox.path(),
        "symlink-dir-plugin",
        &base_manifest_yaml("docs/GUIDE.md"),
    )?;
    symlink(&outside_dir, nested_plugin_dir.join("docs"))?;
    let nested_res = PluginManifest::load_from_dir(&nested_plugin_dir);
    assert!(
        matches!(nested_res, Err(ManifestError::Invalid { .. })),
        "symlinked parent dir docs -> outside dir must be rejected, got: {nested_res:?}"
    );

    Ok(())
}

#[test]
fn validate_rejects_untrusted_plugin_ids_and_binary_entrypoints()
-> Result<(), Box<dyn std::error::Error>> {
    let base = valid_manifest()?;

    let invalid_ids = [
        "",
        "   ",
        "../../pwn",
        "/etc/x",
        "foo;bar",
        "foo bar",
        "-leading-dash",
        "_leading_underscore",
        "UpperCase",
        "foo.bar",
        "foo/bar",
        "foo\\bar",
        "foo\0bar",
    ];
    for bad_id in invalid_ids {
        let mut m = base.clone();
        m.id = bad_id.to_string();
        assert!(
            matches!(m.validate(), Err(ManifestError::Invalid { .. })),
            "expected id '{bad_id}' to be rejected"
        );
    }

    let mut overlong_id = base.clone();
    overlong_id.id = "a".repeat(65);
    assert!(matches!(
        overlong_id.validate(),
        Err(ManifestError::Invalid { .. })
    ));

    let mut max_len_id = base.clone();
    max_len_id.id = "a".repeat(64);
    assert!(max_len_id.validate().is_ok());

    let invalid_entrypoints = [
        "",
        "   ",
        "/bin/sh",
        "../evil",
        "bin/../../evil",
        r"a\b",
        r"..\evil",
        "C:evil",
        "C:/Windows/cmd.exe",
        ".",
        "tool/",
        "bin//tool",
        "tool;id",
        "tool && id",
        "$(id)",
        "`id`",
        "tool|cat",
        "tool arg",
        "tool\nid",
        "tool\0",
    ];
    for bad_ep in invalid_entrypoints {
        let mut m = base.clone();
        if let Some(bin) = m.runtime.binary.as_mut() {
            bin.entrypoint = bad_ep.to_string();
        }
        assert!(
            matches!(m.validate(), Err(ManifestError::Invalid { .. })),
            "expected entrypoint '{bad_ep}' to be rejected"
        );
    }

    for valid_ep in ["httpx", "jwt_tool", "bin/mock-tool", "tool.exe"] {
        let mut m = base.clone();
        if let Some(bin) = m.runtime.binary.as_mut() {
            bin.entrypoint = valid_ep.to_string();
        }
        assert!(
            m.validate().is_ok(),
            "expected valid entrypoint '{valid_ep}' to pass"
        );
    }

    Ok(())
}

#[test]
fn validate_rejects_insecure_or_credentialed_artifact_urls()
-> Result<(), Box<dyn std::error::Error>> {
    let base = valid_manifest()?;

    let invalid_urls = [
        "http://example.com/tool.tar.gz",
        "file:///etc/passwd",
        "https://user:pass@example.com/tool.tar.gz",
        "https://user@example.com/tool.tar.gz",
        "https://:pass@example.com/tool.tar.gz",
        "ftp://example.com/tool.tar.gz",
        "https:///missing-host.tar.gz",
        "not-a-url",
        " https://example.com/tool.tar.gz",
        "https://example.com/tool.tar.gz\n",
    ];

    for bad_url in invalid_urls {
        let mut m = base.clone();
        if let Some(bin) = m.runtime.binary.as_mut()
            && let Some(art) = bin.artifacts.get_mut("linux-amd64")
        {
            art.url = bad_url.to_string();
        }
        assert!(
            matches!(m.validate(), Err(ManifestError::Invalid { .. })),
            "expected artifact URL '{bad_url}' to be rejected"
        );
    }

    Ok(())
}

#[test]
fn validate_enforces_network_filesystem_and_mcp_transport_allowlists()
-> Result<(), Box<dyn std::error::Error>> {
    let base = valid_manifest()?;

    for good_net in ["proxy_required", "none"] {
        let mut m = base.clone();
        m.runtime.network = good_net.to_string();
        assert!(m.validate().is_ok(), "network '{good_net}' should pass");
    }
    for bad_net in [
        "",
        "direct",
        "direct_allowed",
        "unrestricted",
        "PROXY_REQUIRED",
    ] {
        let mut m = base.clone();
        m.runtime.network = bad_net.to_string();
        assert!(
            matches!(m.validate(), Err(ManifestError::Invalid { .. })),
            "network '{bad_net}' should be rejected"
        );
    }

    for good_fs in ["workspace_ro", "workspace_rw", "none"] {
        let mut m = base.clone();
        m.runtime.filesystem = good_fs.to_string();
        assert!(m.validate().is_ok(), "filesystem '{good_fs}' should pass");
    }
    for bad_fs in ["", "host_rw", "full", "root", "WORKSPACE_RO"] {
        let mut m = base.clone();
        m.runtime.filesystem = bad_fs.to_string();
        assert!(
            matches!(m.validate(), Err(ManifestError::Invalid { .. })),
            "filesystem '{bad_fs}' should be rejected"
        );
    }

    let mcp_yaml = |transport: &str| {
        format!(
            r#"apiVersion: penta/v1
id: mcp-sample
name: MCP Sample
version: 1.0.0
summary: Sample MCP plugin
license: MIT
risk: passive
runtime:
  tier: 1
  network: proxy_required
  filesystem: none
  mcp:
    transport: "{transport}"
    command: ["python3", "server.py"]
guide: GUIDE.md
"#
        )
    };

    for good_transport in ["stdio", "streamable-http", "sse"] {
        let m: PluginManifest = serde_yaml_ng::from_str(&mcp_yaml(good_transport))?;
        assert!(
            m.validate().is_ok(),
            "mcp transport '{good_transport}' should pass"
        );
    }
    for bad_transport in ["", "http", "streamable_http", "ws", "tcp", "STDIO"] {
        let m: PluginManifest = serde_yaml_ng::from_str(&mcp_yaml(bad_transport))?;
        assert!(
            matches!(m.validate(), Err(ManifestError::Invalid { .. })),
            "mcp transport '{bad_transport}' should be rejected"
        );
    }

    Ok(())
}

#[test]
fn all_shipped_example_plugins_load_and_validate() -> Result<(), Box<dyn std::error::Error>> {
    let examples_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/plugins");
    let mut loaded_ids = std::collections::BTreeSet::new();
    for entry in fs::read_dir(&examples_dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            let (manifest, guide) = PluginManifest::load_from_dir(entry.path())?;
            manifest.validate()?;
            assert!(
                !guide.trim().is_empty(),
                "plugin '{}' GUIDE.md must not be empty",
                manifest.id
            );
            loaded_ids.insert(manifest.id);
        }
    }
    assert_eq!(
        loaded_ids.len(),
        33,
        "expected all 33 shipped plugins to validate"
    );
    for required in [
        "kraftwerk",
        "floss",
        "capa",
        "playwright",
        "promptfoo",
        "garak",
        "pyrit",
        "inspect-ai",
        "frida",
        "ghidra",
        "aflpp",
        "foundry",
        "binwalk",
        "qemu",
        "sigma",
        "falco",
        "volatility",
        "suricata",
        "slither",
        "echidna",
        "opa",
        "kyverno",
        "terraform-sec",
    ] {
        assert!(
            loaded_ids.contains(required),
            "expected shipped plugin '{required}' to load and validate"
        );
    }
    Ok(())
}
