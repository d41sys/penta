//! Zero-bloat JIT plugin host: `plugin.yaml`, SHA-256 verification, Tier 0/1/2 runtimes,
//! dual-direction MCP, and sandboxed Luau (`mlua`) scripting.

pub mod actions;
pub mod admission;
pub mod conformance;
pub mod custom_tool;
pub mod dynamic_re;
pub mod installer;
mod invisible;
pub mod lenses;
pub mod luau;
mod luau_run;
pub mod luau_runtime;
mod luau_search;
pub mod manifest;
pub mod mcp;
pub mod mcp_http;
pub mod mobile_wizard;
pub mod provenance;
mod record;
pub mod registry;
pub mod runner;
mod traffic_hooks;

pub use admission::{
    AdmissionError, AdmissionRecords, AdmissionStoreError, Admissions, ScreenFinding, Severity,
    admit, blocked_text, record_decision, screen_skill_markdown, screen_text, skill_digest,
};
pub use conformance::{
    CollectionConformanceReport, ConformanceIssue, ConformanceSeverity, MAX_BUNDLE_DEPTH,
    MAX_BUNDLE_FILE_BYTES, MAX_BUNDLE_FILES, MAX_COLLECTION_PLUGINS, PluginConformanceReport,
    verify_plugin_bundle, verify_plugin_collection,
};
pub use custom_tool::{
    CustomToolDryRunResult, CustomToolExecResult, CustomToolTemplate,
    DEFAULT_CUSTOM_TOOL_TIMEOUT_MS, MAX_CUSTOM_TOOL_OUTPUT_BYTES, MAX_CUSTOM_TOOL_TIMEOUT_MS,
    MAX_SCHEMA_DEPTH, dry_run_custom_tool, execute_custom_tool, validate_params_against_schema,
};
pub use dynamic_re::{
    DynamicReError, FirmwareAuditCheckItem, FirmwareAuditChecklist, HardeningCategory,
    HardeningSeverity, MAX_SYMBOL_IDENTIFIER_LEN, RenderedTelemetryObserver,
    TelemetryObserverTemplate, default_firmware_hardening_checklist, render_telemetry_observer,
    validate_symbol_identifier,
};
pub use installer::{
    ArtifactDownloadPolicy, Checkout, ExpectedArtifact, INSTALL_PROGRESS_EVENT_TYPE, InstallError,
    InstallProgressEvent, InstallProgressStage, InstalledArtifact, PluginExecutionReport,
    current_platform_key, emit_install_progress, execute_tier1_plugin_action, extract_tar_gz_safe,
    extract_zip_safe, install_artifact_bytes, install_artifact_bytes_with_progress,
    install_artifact_from_url, install_artifact_from_url_with_policy,
    install_artifact_from_url_with_progress, installed_program, verify_and_load_signed_registry,
};
pub use luau::{LuauError, run_luau_http_hook, run_sandboxed_parser, validate_luau_http_hook};
pub use luau_run::{
    RunFinding, ScriptCancel, ScriptEnd, ScriptHost, ScriptLimit, ScriptLimits, ScriptMessage,
    ScriptReport, run_script, script_message,
};
pub use manifest::{
    ActionOutputFile, ActionParam, EnvSource, EnvVar, GitSource, HostCwd, HostRuntime,
    IngestTarget, LicenseClass, ManifestError, OutputFormat, ParamKind, PluginAction,
    PluginManifest, PluginRuntime, RequiredTool, Requirement, SkillRuntime, asset_kind_for,
    classify_license, git_host_is_private, is_valid_plugin_id,
};
pub use mcp::{
    JsonRpcRequest, JsonRpcResponse, McpError, McpPinStore, McpServerIdentity, McpStdioClient,
    McpToolDescriptor, McpTraffic, McpWriteContext, PocFuture, PocSubmission, PocVerifier, ReEdit,
    ReProjectError, ReSession, ServerApproval, handle_mcp_server_request,
    handle_mcp_server_request_with_ctx, handle_mcp_server_request_with_re, is_read_tool,
    is_write_tool, load_approval_rules, load_re_project, mask_key, save_re_edit, workspace_view,
};
pub use mcp_http::{
    McpHttpError, RemoteMcpCall, RemoteMcpCallResult, RemoteMcpProbeResult, RemoteMcpServerConfig,
    call_remote_mcp_tool, probe_remote_mcp_tools,
};
pub use mobile_wizard::{
    AndroidSetupGuide, ExportedCaBundle, IosSetupGuide, MAX_CA_DER_BYTES, MAX_CA_PEM_BYTES,
    MAX_WORKSPACE_NAME_CHARS, MobileInterceptWizard, MobileWizardConfig, MobileWizardError,
    PlaywrightLaunchConfig, ProxyEndpoint, WorkspaceCaSummary, build_playwright_launch_args,
    escape_xml, export_mobile_ca_bundle, generate_mobile_intercept_wizard,
};
pub use provenance::{
    PluginSignature, Provenance, ProvenanceCheck, ProvenanceError, TrustRoots, TrustedKey, Unsigned,
};
pub use registry::{
    DataPackEntry, DomainSuiteMeta, PluginRegistry, REGISTRY_SIGNING_DOMAIN, RegistryEntry,
    RegistryError, names_tech, resolve_registry_path, sha256_hex, validate_oci_image_digest,
    validate_registry_digests, validate_sha256_digest_strict, verify_sha256,
};
pub use runner::{
    CONTAINER_OWNER_LABEL, CollectedOutput, CollectedOutputs, DockerClient, EphemeralPluginDir,
    HostPlan, ParamValue, RequirementCheck, RunDirs, RunLimits, RunnerError, Tier0ProbeResult,
    build_remote_ssh_argv, build_tier2_run_argv, check_proxy_enforceable, collect_outputs,
    confine_dir, container_mounts_workspace, container_name_for, container_owner, docker_kill_argv,
    finding_candidates_to_sarif, parse_asset_records, plan_host_action, probe_requirements,
    quote_command, read_output_file, remove_leftover_containers, render_action_argv,
    render_and_gate_action_args, render_tier1_argv, resolve_plugin_env, run_host_plan,
    run_tier0_http_probe, run_tier2_job, sandbox_read_rules, workspace_readable,
};
pub use traffic_hooks::{
    HOOK_PHASES, HookTrial, HookView, NOISE_PROFILE_KV, SavedHooks, hook_function,
    run_request_hook, run_response_hook, run_view_hook, save_asset_rule, save_hook, saved_pipeline,
    switch_asset_rule, switch_hook, try_hook, view_hooks, workspace_pacer,
};

#[cfg(test)]
mod tests {
    use super::*;

    use policy::ScopePolicy;
    use serde_json::json;
    use std::collections::BTreeMap;

    #[test]
    fn sandboxed_luau_parses_tool_output_and_blocks_infinite_loops_and_os_access()
    -> Result<(), Box<dyn std::error::Error>> {
        let parser = r#"
            function parse(raw)
                return { matched = string.find(raw, "GraphQL") ~= nil, len = #raw }
            end
        "#;
        let out = run_sandboxed_parser(parser, "Found GraphQL endpoint")?;
        assert_eq!(out["matched"], json!(true));
        assert_eq!(out["len"], json!(22));

        // Infinite loop must be terminated cleanly by tick budget
        let hang = "function parse(raw) while true do end end";
        assert!(matches!(
            run_sandboxed_parser(hang, "x"),
            Err(LuauError::BudgetExceeded)
        ));

        // Host OS access (`os.execute` / `io.open`) must not exist in Luau sandbox
        let escape = "function parse(raw) return io.open('/etc/passwd') end";
        assert!(run_sandboxed_parser(escape, "x").is_err());
        Ok(())
    }

    #[test]
    fn manifest_validation_rejects_placeholder_digests_undeclared_params_and_long_summaries()
    -> Result<(), Box<dyn std::error::Error>> {
        let base_yaml = r#"
apiVersion: penta/v1
id: sample
name: Sample Tool
version: 1.0.0
summary: Short summary
suite: app-web
license: MIT
risk: passive
runtime:
  tier: 1
  binary:
    entrypoint: sample
    artifacts:
      linux-amd64:
        url: https://example.com/sample.tar.gz
        sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
actions:
  - name: run
    description: Run tool
    risk: passive
    args_template: ["-u", "{{target_url}}"]
    params:
      target_url:
        type: string
        required: true
guide: GUIDE.md
"#;
        let valid: PluginManifest = serde_yaml_ng::from_str(base_yaml)?;
        assert!(valid.validate().is_ok());

        // Reject REPLACE_WITH_VERIFIED_SHA256 placeholder
        let mut bad_digest = valid.clone();
        if let Some(bin) = bad_digest.runtime.binary.as_mut()
            && let Some(art) = bin.artifacts.get_mut("linux-amd64")
        {
            art.sha256 = "REPLACE_WITH_VERIFIED_SHA256".to_string();
        }
        assert!(matches!(
            bad_digest.validate(),
            Err(ManifestError::Invalid { .. })
        ));

        // Reject uppercase hex in SHA-256
        let mut upper_digest = valid.clone();
        if let Some(bin) = upper_digest.runtime.binary.as_mut()
            && let Some(art) = bin.artifacts.get_mut("linux-amd64")
        {
            art.sha256 = "A".repeat(64);
        }
        assert!(matches!(
            upper_digest.validate(),
            Err(ManifestError::Invalid { .. })
        ));

        // Reject unsupported archive format (.dmg)
        let mut bad_archive = valid.clone();
        if let Some(bin) = bad_archive.runtime.binary.as_mut()
            && let Some(art) = bin.artifacts.get_mut("linux-amd64")
        {
            art.url = "https://example.com/sample.dmg".to_string();
        }
        assert!(matches!(
            bad_archive.validate(),
            Err(ManifestError::Invalid { .. })
        ));

        // Reject undeclared {{param}} in args_template
        let mut bad_param = valid.clone();
        bad_param.actions[0]
            .args_template
            .push("{{undeclared_flag}}".to_string());
        assert!(matches!(
            bad_param.validate(),
            Err(ManifestError::Invalid { .. })
        ));

        // Reject summary > 120 chars
        let mut long_summary = valid.clone();
        long_summary.summary = "x".repeat(121);
        assert!(matches!(
            long_summary.validate(),
            Err(ManifestError::Invalid { .. })
        ));

        // Reject unpinned or malformed Tier 2 image digest
        let bad_tier2_yaml = r#"
apiVersion: penta/v1
id: t2
name: Tier Two
version: 1.0.0
summary: Short summary
license: MIT
risk: active
runtime:
  tier: 2
  container:
    image: ghcr.io/penta-plugins/t2@sha256:not-a-valid-hex-digest
    entrypoint: ["t2"]
guide: GUIDE.md
"#;
        let bad_tier2: PluginManifest = serde_yaml_ng::from_str(bad_tier2_yaml)?;
        assert!(matches!(
            bad_tier2.validate(),
            Err(ManifestError::Invalid { .. })
        ));
        Ok(())
    }

    #[tokio::test]
    async fn live_tier1_sandboxed_execution_and_luau_parsing_work_end_to_end()
    -> Result<(), Box<dyn std::error::Error>> {
        let dest = EphemeralPluginDir::create(&std::env::temp_dir(), "live-exec")?;
        let manifest_yaml = r#"
apiVersion: penta/v1
id: mock-probe
name: Mock Probe
version: 1.0.0
summary: Mock Tier-1 tool for sandboxed execution test
license: Apache-2.0
risk: passive
runtime:
  tier: 1
  binary:
    entrypoint: mock-probe
actions:
  - name: probe
    description: Print target url
    risk: passive
    args_template: ["{{arg}}"]
    params:
      arg:
        type: string
        required: true
        scope_checked: false
guide: GUIDE.md
"#;
        let manifest: PluginManifest = serde_yaml_ng::from_str(manifest_yaml)?;
        let policy = ScopePolicy::new(vec!["127.0.0.1:3000".to_string()], vec![], true);
        let bus = domain::EventBus::new();
        let profile = policy::SandboxProfile::for_workspace(dest.path().to_path_buf(), None);

        #[cfg(windows)]
        let (manifest, prog, params) = {
            let mut m = manifest;
            m.actions[0].args_template =
                vec!["/C".to_string(), "echo".to_string(), "{{arg}}".to_string()];
            let mut p = BTreeMap::new();
            p.insert("arg".to_string(), "FOUND:http://127.0.0.1:3000".to_string());
            (m, Path::new("cmd.exe").to_path_buf(), p)
        };
        #[cfg(not(windows))]
        let (manifest, prog, params) = {
            let script_path = dest.path().join("mock-probe");
            std::fs::write(&script_path, "#!/bin/sh\necho \"FOUND:$1\"\n")?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut perms = std::fs::metadata(&script_path)?.permissions();
                perms.set_mode(0o755);
                std::fs::set_permissions(&script_path, perms)?;
            }
            let mut p = BTreeMap::new();
            p.insert("arg".to_string(), "http://127.0.0.1:3000".to_string());
            (manifest, script_path, p)
        };

        let luau = r#"
            function parse(raw)
                return { has_found = string.find(raw, "FOUND:") ~= nil }
            end
        "#;
        let report = execute_tier1_plugin_action(
            &manifest,
            &prog,
            "probe",
            &params,
            &policy,
            false,
            &profile,
            Some(luau),
            Some(&bus),
        )
        .await?;
        assert_eq!(report.exit_code, 0);
        assert!(report.stdout.contains("FOUND:http://127.0.0.1:3000"));
        assert_eq!(
            report
                .parsed_output
                .as_ref()
                .and_then(|v| v.get("has_found")),
            Some(&json!(true))
        );
        assert!(
            bus.snapshot()
                .iter()
                .any(|e| e.kind == domain::EventKind::PluginExecuted)
        );
        Ok(())
    }
}
