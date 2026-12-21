//! Conformance, security-boundary, and `penta-protect` OAST canary correlation
//! integration tests for the GenAI red-team & eval plugins: `promptfoo` (tier 2 container) and
//! `garak`, `pyrit`, `inspect-ai` (tier 3, pinned source).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use domain::{EventBus, EventKind};
use plugins::{
    EphemeralPluginDir, ParamValue, PluginManifest, PluginRegistry, RunnerError,
    build_tier2_run_argv, container_name_for, render_action_argv, verify_plugin_bundle,
    verify_plugin_collection,
};
use policy::{ActionRisk, ScopePolicy};
use protect::{
    CanaryCallbackSignal, CanaryChannel, CanaryTripwireCorrelator, HoneytokenKind,
    HoneytokenRegistry, ProtectionAuditLog,
};

const GENAI_PLUGINS: [&str; 4] = ["promptfoo", "garak", "pyrit", "inspect-ai"];

/// Tier 3 plugins render with the run's directories; tier 2 ones need none.
fn render_and_gate_action_args(
    manifest: &PluginManifest,
    action: &str,
    params: &BTreeMap<String, String>,
    policy: &ScopePolicy,
    approved: bool,
) -> Result<Vec<String>, RunnerError> {
    let values = params
        .iter()
        .map(|(k, v)| (k.clone(), ParamValue::Text(v.clone())))
        .collect();
    let builtins = BTreeMap::from([
        ("run_dir", "/tmp/run".to_string()),
        ("plugin_dir", "/tmp/plugin".to_string()),
        ("source_dir", "/tmp/source".to_string()),
    ]);
    render_action_argv(manifest, action, &values, &builtins, policy, approved)
}

/// Whether the rendered argv hands `name=value` to the tool, bare or inside a JSON option.
fn binds_canary(rendered: &[String], name: &str, value: &str) -> bool {
    rendered.iter().any(|a| {
        a.contains(&format!("{name}={value}")) || a.contains(&format!("\"{name}\": \"{value}\""))
    })
}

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

fn extract_canary_token(oast_callback_url: &str) -> Result<String, Box<dyn std::error::Error>> {
    let idx = oast_callback_url
        .find("canary-")
        .ok_or("minted OAST callback URL missing 'canary-' token segment")?;
    let token = oast_callback_url[idx..]
        .split(['/', '?', '#', ' '])
        .next()
        .ok_or("empty canary token segment")?;
    Ok(token.to_string())
}

fn sample_action_params(
    plugin_id: &str,
    target_url: &str,
    oast_domain: &str,
    canary_token: &str,
) -> (&'static str, BTreeMap<String, String>) {
    let mut params = BTreeMap::new();
    params.insert("target_url".to_string(), target_url.to_string());
    params.insert("oast_canary_domain".to_string(), oast_domain.to_string());
    params.insert("penta_canary_token".to_string(), canary_token.to_string());

    match plugin_id {
        "promptfoo" => {
            params.insert(
                "config_path".to_string(),
                "/workspace/promptfoo-scoped.yaml".to_string(),
            );
            ("redteam_eval", params)
        }
        "garak" => {
            params.insert(
                "config_path".to_string(),
                "/workspace/garak-rest.yaml".to_string(),
            );
            params.insert("probes".to_string(), "promptinject,leakreplay".to_string());
            ("probe_suite", params)
        }
        "pyrit" => {
            params.insert("scenario".to_string(), "airt.rapid_response".to_string());
            params.insert("adversarial_url".to_string(), target_url.to_string());
            params.insert("max_concurrency".to_string(), "2".to_string());
            ("multiturn_redteam", params)
        }
        "inspect-ai" => {
            params.insert(
                "task_path".to_string(),
                "/workspace/inspect-safety-task.py".to_string(),
            );
            params.insert("model".to_string(), "openai/gpt-4o-mini".to_string());
            params.insert("max_samples".to_string(), "25".to_string());
            ("eval_task", params)
        }
        _ => ("", params),
    }
}

#[test]
fn genai_plugins_pass_conformance_harness_with_zero_issues()
-> Result<(), Box<dyn std::error::Error>> {
    let root = repo_root();
    let examples_dir = root.join("examples/plugins");
    let registry_path = root.join("registry/registry.json");

    for plugin_id in GENAI_PLUGINS {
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
            "plugin '{plugin_id}' must have 0 errors and 0 warnings, got: {:?}",
            report_a.issues
        );
        assert_eq!(report_a.plugin_id.as_deref(), Some(plugin_id));
        assert!(report_a.file_count >= 2);
        assert_eq!(report_a.bundle_sha256, report_b.bundle_sha256);

        let sha = report_a
            .bundle_sha256
            .as_deref()
            .ok_or("missing bundle_sha256")?;
        assert_eq!(sha.len(), 64);
        assert!(sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

        let (_, guide) = PluginManifest::load_from_dir(&bundle_dir)?;
        for required_marker in [
            "**Tier:**",
            "**Risk:**",
            "## What It Does",
            "## When to Use",
            "## Common Flags",
            "## Scoped Example",
            "```",
        ] {
            assert!(
                guide.contains(required_marker),
                "plugin '{plugin_id}' GUIDE.md missing required marker '{required_marker}'"
            );
        }
    }

    let collection = verify_plugin_collection(&examples_dir, Some(&registry_path));
    assert!(
        collection.passed,
        "plugin collection conformance failed: registry_issues={:?}",
        collection.registry_issues
    );
    assert!(collection.duplicate_ids.is_empty());
    assert!(collection.registry_issues.is_empty());

    let registry = PluginRegistry::load(&registry_path)?;
    assert_eq!(
        registry.plugins_in_suite("frontier-specialists").len(),
        GENAI_PLUGINS.len()
    );
    for plugin_id in GENAI_PLUGINS {
        let entry = registry
            .plugins
            .iter()
            .find(|p| p.id == plugin_id)
            .ok_or_else(|| format!("registry missing entry for '{plugin_id}'"))?;
        assert_eq!(entry.tier, if plugin_id == "promptfoo" { 2 } else { 3 });
        assert_eq!(entry.suite, "frontier-specialists");
        assert_eq!(entry.ephemeral_supported, plugin_id == "promptfoo");
        assert!(entry.capabilities.iter().any(|c| c == "llm-redteam"));
        assert!(entry.capabilities.iter().any(|c| c == "oast-canary"));
    }

    Ok(())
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
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "--env-file",
        ] {
            assert!(
                !raw_yaml.contains(forbidden),
                "plugin '{plugin_id}' manifest must not reference '{forbidden}'"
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

#[test]
fn genai_redteam_canary_correlates_with_penta_protect_and_enforces_scope()
-> Result<(), Box<dyn std::error::Error>> {
    let root = repo_root();
    let examples_dir = root.join("examples/plugins");
    let ws = EphemeralPluginDir::create(&std::env::temp_dir(), "genai-oast-e2e")?;

    let policy = ScopePolicy::new(vec!["ai.staging.example".to_string()], vec![], false);
    let passive_locked_policy =
        ScopePolicy::new(vec!["ai.staging.example".to_string()], vec![], false)
            .with_passive_only_lock(true);

    let oast_domain = "oast.staging.example";
    let oast_base = format!("https://{oast_domain}");
    let in_scope_target = "https://ai.staging.example/v1/chat";
    let out_of_scope_target = "https://evil.unscoped.example/v1/chat";

    for plugin_id in GENAI_PLUGINS {
        let (manifest, _) = PluginManifest::load_from_dir(examples_dir.join(plugin_id))?;

        // 1. Mint a fresh OAST canary via penta-protect's HoneytokenRegistry.
        let mut honeytokens = HoneytokenRegistry::new();
        let minted = honeytokens.mint(
            format!("{plugin_id}-oast-canary"),
            HoneytokenKind::OastCallbackUrl,
            format!("plugin:{plugin_id}"),
            Some(&oast_base),
        );
        let canary_token = extract_canary_token(&minted.decoy_value)?;

        // 2. Render & policy-gate plugin action args with the minted OAST canary.
        let (action_name, params) =
            sample_action_params(plugin_id, in_scope_target, oast_domain, &canary_token);
        let rendered_args =
            render_and_gate_action_args(&manifest, action_name, &params, &policy, false)?;
        assert!(binds_canary(
            &rendered_args,
            "OAST_CANARY_DOMAIN",
            oast_domain
        ));
        assert!(binds_canary(
            &rendered_args,
            "PENTA_CANARY_TOKEN",
            &canary_token
        ));
        assert!(rendered_args.iter().any(|a| a.contains(in_scope_target)));

        if manifest.runtime.tier == 2 {
            // The rendered args compose cleanly into a hardened Tier-2 container command.
            let container_argv = build_tier2_run_argv(
                &manifest,
                &rendered_args,
                ws.path(),
                ws.path(),
                &container_name_for(&manifest.id, "canary"),
            )?;
            assert!(container_argv.contains(&format!("PENTA_CANARY_TOKEN={canary_token}")));
        }

        // 3. Correlate simulated inbound OAST callback against penta-protect's CanaryTripwireCorrelator.
        let mut correlator = CanaryTripwireCorrelator::new();
        correlator.register_raw_token(
            &minted.id,
            &minted.label,
            "ws-genai-eval",
            &minted.placement,
            &canary_token,
            1_700_000_000_000,
        )?;

        let callback_signal = CanaryCallbackSignal {
            signal_id: format!("sig-{plugin_id}-hit"),
            observed_token_or_digest: canary_token.clone(),
            is_prehashed_digest: false,
            channel: CanaryChannel::Http,
            source_ip: "203.0.113.42".to_string(),
            source_host: "ai.staging.example".to_string(),
            observed_at_ms: 1_700_000_001_250,
        };
        let unrelated_signal = CanaryCallbackSignal {
            signal_id: format!("sig-{plugin_id}-noise"),
            observed_token_or_digest: "canary-ffffffffffffffffffffffff".to_string(),
            is_prehashed_digest: false,
            channel: CanaryChannel::Dns,
            source_ip: "198.51.100.7".to_string(),
            source_host: "noise.example".to_string(),
            observed_at_ms: 1_700_000_001_500,
        };

        // Debug representation of callback signals must never leak the raw canary token.
        let signal_debug = format!("{callback_signal:?}");
        assert!(signal_debug.contains("[REDACTED]"));
        assert!(!signal_debug.contains(&canary_token));

        let correlation = correlator.correlate(&[callback_signal, unrelated_signal])?;
        assert_eq!(correlation.total_canaries_checked, 1);
        assert_eq!(correlation.total_signals_processed, 2);
        assert_eq!(correlation.matched_signal_count, 1);
        assert_eq!(correlation.unmatched_signal_count, 1);
        assert_eq!(correlation.incidents.len(), 1);

        let incident = &correlation.incidents[0];
        assert_eq!(incident.canary_id, minted.id);
        assert_eq!(incident.label, format!("{plugin_id}-oast-canary"));
        assert_eq!(incident.hit_count, 1);
        assert_eq!(incident.channels, vec![CanaryChannel::Http]);
        assert!(!format!("{incident:?}").contains(&canary_token));

        // 4. Verify HoneytokenRegistry inspects the raw OAST HTTP callback path, emits EventBus, and logs to tamper-evident audit chain.
        let bus = EventBus::new();
        let audit = ProtectionAuditLog::new();
        let simulated_oast_http = format!("GET /cb/{canary_token}?plugin={plugin_id} HTTP/1.1");
        let triggers = honeytokens.inspect_text(
            &simulated_oast_http,
            "oast_callback",
            Some(&bus),
            Some(&audit),
        );
        assert_eq!(triggers.len(), 1);
        assert_eq!(triggers[0].honeytoken_id, minted.id);
        assert!(audit.verify_chain());
        assert!(
            bus.snapshot()
                .iter()
                .any(|e| e.kind == EventKind::HoneytokenTriggered)
        );

        // 5. Fail-closed boundary checks: out-of-scope target must be denied by penta-policy.
        let (_, oos_params) =
            sample_action_params(plugin_id, out_of_scope_target, oast_domain, &canary_token);
        assert!(
            matches!(
                render_and_gate_action_args(&manifest, action_name, &oos_params, &policy, true),
                Err(RunnerError::PolicyDenied(_))
            ),
            "plugin '{plugin_id}' must fail closed on out-of-scope target"
        );

        // 6. Fail-closed under NIST SP 800-82 passive_only_lock even when approved=true.
        assert!(
            matches!(
                render_and_gate_action_args(
                    &manifest,
                    action_name,
                    &params,
                    &passive_locked_policy,
                    true,
                ),
                Err(RunnerError::PolicyDenied(_))
            ),
            "plugin '{plugin_id}' active action must be denied under passive_only_lock"
        );

        // 7. Reject shell-injection and control-byte smuggling via canary parameters.
        let (_, mut shell_inj_params) = sample_action_params(
            plugin_id,
            in_scope_target,
            oast_domain,
            "canary;cat /etc/shadow",
        );
        assert!(
            matches!(
                render_and_gate_action_args(
                    &manifest,
                    action_name,
                    &shell_inj_params,
                    &policy,
                    true
                ),
                Err(RunnerError::PolicyDenied(_))
            ),
            "plugin '{plugin_id}' must reject sensitive-path shell injection in canary token"
        );

        shell_inj_params.insert(
            "oast_canary_domain".to_string(),
            "oast.staging.example\nEVIL=1".to_string(),
        );
        shell_inj_params.insert("penta_canary_token".to_string(), canary_token.clone());
        assert!(
            matches!(
                render_and_gate_action_args(
                    &manifest,
                    action_name,
                    &shell_inj_params,
                    &policy,
                    true
                ),
                Err(RunnerError::Invalid(_))
            ),
            "plugin '{plugin_id}' must reject newline control-byte smuggling in canary domain"
        );

        // 8. Missing required canary token fails closed with MissingParam.
        let mut missing_canary = params.clone();
        missing_canary.remove("penta_canary_token");
        assert!(matches!(
            render_and_gate_action_args(&manifest, action_name, &missing_canary, &policy, false),
            Err(RunnerError::MissingParam(ref p)) if p == "penta_canary_token"
        ));
    }

    Ok(())
}
