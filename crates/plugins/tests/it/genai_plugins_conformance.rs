//! Conformance, security-boundary, and `penta-protect` OAST canary correlation
//! integration tests for the GenAI red-team & eval plugins: `promptfoo` (tier 2 container) and
//! `garak`, `inspect-ai` (tier 3, pinned source).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use plugins::{EphemeralPluginDir, PluginManifest, build_tier2_run_argv, container_name_for};
use policy::ActionRisk;

const GENAI_PLUGINS: [&str; 3] = ["promptfoo", "garak", "inspect-ai"];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn is_non_placeholder_sha256_hex(digest: &str) -> bool {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return false;
    }
    let unique_chars: BTreeSet<u8> = digest.bytes().collect();
    if unique_chars.len() < 8 {
        return false;
    }
    // Reject obvious placeholder prefixes like 0000000000000000...
    !digest.starts_with("0000000000000000")
}

#[test]
fn genai_plugins_enforce_tier2_sandbox_digest_and_no_host_leak_boundaries()
-> Result<(), Box<dyn std::error::Error>> {
    let root = repo_root();
    let examples_dir = root.join("examples/plugins");
    let ws = EphemeralPluginDir::create(&std::env::temp_dir(), "genai-sandbox")?;
    let mut seen_digests = BTreeSet::new();

    for plugin_id in GENAI_PLUGINS {
        let bundle_dir = examples_dir.join(plugin_id);
        let raw_yaml = std::fs::read_to_string(bundle_dir.join("plugin.yaml"))?;
        let (manifest, _) = PluginManifest::load_from_dir(&bundle_dir)?;

        assert!(
            manifest.runtime.binary.is_none() && manifest.runtime.mcp.is_none(),
            "plugin '{plugin_id}' must not declare runtime.binary or runtime.mcp"
        );
        assert_eq!(manifest.runtime.network, "proxy_required");
        assert_eq!(manifest.runtime.filesystem, "workspace_ro");
        assert_eq!(manifest.suite.as_deref(), Some("frontier-specialists"));
        assert_eq!(manifest.risk, ActionRisk::Active);

        if manifest.runtime.tier == 3 {
            // A pinned source checkout run on the host: no image, one commit.
            assert_ne!(plugin_id, "promptfoo");
            assert!(!manifest.runtime.ephemeral_supported);
            assert!(manifest.runtime.container.is_none());
            let source = manifest
                .source
                .as_ref()
                .ok_or_else(|| format!("plugin '{plugin_id}' must pin a git source"))?;
            assert_eq!(source.commit.len(), 40);
            assert!(source.commit.bytes().all(|b| b.is_ascii_hexdigit()));
            assert!(
                seen_digests.insert(source.commit.clone()),
                "plugin '{plugin_id}' must pin its own commit"
            );
        } else {
            assert_eq!(plugin_id, "promptfoo");
            assert_eq!(manifest.runtime.tier, 2);
            assert!(manifest.runtime.ephemeral_supported);
            let container = manifest
                .runtime
                .container
                .as_ref()
                .ok_or("missing runtime.container")?;
            let (_, digest) = container
                .image
                .split_once("@sha256:")
                .ok_or("container image missing @sha256: pin")?;
            assert!(
                is_non_placeholder_sha256_hex(digest),
                "plugin '{plugin_id}' must pin a non-placeholder 64-char hex digest, got '{digest}'"
            );
            assert!(
                seen_digests.insert(digest.to_string()),
                "plugin '{plugin_id}' must use a unique OCI image digest"
            );
            assert!(
                !container.entrypoint.is_empty(),
                "plugin '{plugin_id}' container entrypoint must not be empty"
            );
        }

        // No dangerous container flags, Docker socket mounts, or host env passthrough in YAML.
        for forbidden in [
            "docker.sock",
            "--privileged",
            "network: host",
            "workspace_rw",
            "AWS_SECRET_ACCESS_KEY",
            "--env-file",
        ] {
            assert!(
                !raw_yaml.contains(forbidden),
                "plugin '{plugin_id}' manifest must not reference '{forbidden}'"
            );
        }
        // A key comes from the vault, never written in the manifest.
        for (name, var) in &manifest.env {
            assert!(
                !name.ends_with("_KEY") || var.from == plugins::EnvSource::Vault,
                "plugin '{plugin_id}' sets {name} itself"
            );
        }

        // Every action must scope-check target_url and bind OAST canary vars via typed params.
        assert!(
            !manifest.actions.is_empty(),
            "plugin '{plugin_id}' must declare at least one action"
        );
        // Setup actions only run fixed commands; the rest send traffic to a target.
        for action in manifest
            .actions
            .iter()
            .filter(|a| !a.args_template.is_empty())
        {
            let target_param = action.params.get("target_url").ok_or_else(|| {
                format!(
                    "plugin '{plugin_id}' action '{}' missing target_url",
                    action.name
                )
            })?;
            assert!(target_param.required);
            assert!(
                target_param.scope_checked,
                "plugin '{plugin_id}' action '{}' must set scope_checked: true on target_url",
                action.name
            );

            let domain_param = action.params.get("oast_canary_domain").ok_or_else(|| {
                format!(
                    "plugin '{plugin_id}' action '{}' missing oast_canary_domain",
                    action.name
                )
            })?;
            assert!(domain_param.required);

            let token_param = action.params.get("penta_canary_token").ok_or_else(|| {
                format!(
                    "plugin '{plugin_id}' action '{}' missing penta_canary_token",
                    action.name
                )
            })?;
            assert!(token_param.required);

            assert!(
                action
                    .args_template
                    .iter()
                    .any(|a| a.contains("OAST_CANARY_DOMAIN")
                        && a.contains("{{oast_canary_domain}}")),
                "plugin '{plugin_id}' action '{}' must bind OAST_CANARY_DOMAIN via template param",
                action.name
            );
            assert!(
                action
                    .args_template
                    .iter()
                    .any(|a| a.contains("PENTA_CANARY_TOKEN")
                        && a.contains("{{penta_canary_token}}")),
                "plugin '{plugin_id}' action '{}' must bind PENTA_CANARY_TOKEN via template param",
                action.name
            );
        }

        if manifest.runtime.tier == 2 {
            // The hardened argv a real run gets.
            let argv = build_tier2_run_argv(
                &manifest,
                &["--help".to_string()],
                ws.path(),
                ws.path(),
                &container_name_for(&manifest.id, "check"),
            )?;
            assert!(argv.contains(&"--rm".to_string()));
            assert!(argv.contains(&"--cap-drop=ALL".to_string()));
            assert!(argv.contains(&"--read-only".to_string()));
            assert!(argv.contains(&"--security-opt=no-new-privileges:true".to_string()));
            assert!(argv.contains(&"--pids-limit=256".to_string()));
            assert!(argv.contains(&"--ipc=none".to_string()));
            assert!(
                argv.windows(2)
                    .any(|w| w[0] == "--tmpfs" && w[1] == "/tmp:rw,noexec,nosuid,nodev,size=64m")
            );
            assert!(
                argv.windows(2)
                    .any(|w| w[0] == "-v" && w[1].ends_with(":/workspace:ro"))
            );
            assert!(!argv.iter().any(|a| a.contains("--privileged")));
            assert!(!argv.iter().any(|a| a.contains("--network=host")));
            assert!(!argv.iter().any(|a| a.contains("docker.sock")));

            // A container cannot reach the host-loopback proxy: no network, no proxy variables,
            // and `-e` only for the variables the manifest declares (no host env passthrough).
            assert!(argv.contains(&"--network=none".to_string()));
            for injected in argv.windows(2).filter(|w| w[0] == "-e").map(|w| &w[1]) {
                let name = injected.split('=').next().unwrap_or_default();
                assert!(
                    manifest.env.contains_key(name),
                    "'{plugin_id}' passes undeclared variable '{injected}'"
                );
                assert!(!name.contains("PROXY"));
            }
        }
    }

    Ok(())
}
