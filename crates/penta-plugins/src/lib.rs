//! Zero-bloat JIT plugin host: `plugin.yaml`, SHA-256 verification, Tier 0/1/2 runtimes,
//! dual-direction MCP, and sandboxed Luau (`mlua`) scripting.

pub mod conformance;
pub mod custom_tool;
pub mod installer;
pub mod luau;
pub mod manifest;
pub mod mcp;
pub mod mcp_http;
pub mod registry;
pub mod runner;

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
pub use installer::{
    InstallError, InstalledArtifact, PluginExecutionReport, current_platform_key,
    execute_tier1_plugin_action, extract_tar_gz_safe, extract_zip_safe, install_artifact_bytes,
    install_artifact_from_url, install_plugin_from_manifest, verify_and_load_signed_registry,
};
pub use luau::{LuauError, run_luau_http_hook, run_sandboxed_parser};
pub use manifest::{ManifestError, PluginAction, PluginManifest, PluginRuntime};
pub use mcp::{
    JsonRpcRequest, JsonRpcResponse, McpError, McpStdioClient, handle_mcp_server_request,
};
pub use mcp_http::{
    McpHttpError, RemoteMcpCallResult, RemoteMcpProbeResult, RemoteMcpServerConfig,
    RemoteMcpToolInfo, call_remote_mcp_tool, probe_remote_mcp_tools,
};
pub use registry::{
    DataPackEntry, DomainSuiteMeta, PluginRegistry, RegistryEntry, RegistryError, sha256_hex,
    verify_sha256,
};
pub use runner::{
    EphemeralPluginDir, RunnerError, Tier0ProbeResult, build_remote_ssh_argv,
    build_tier2_container_argv, render_and_gate_action_args, run_tier0_http_probe,
};

#[cfg(test)]
mod tests {
    use super::*;
    use penta_core::WorkspaceStore;
    use penta_policy::{ActionRisk, ScopePolicy};
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::path::Path;

    #[test]
    fn sha256_verification_accepts_valid_and_rejects_tampered() {
        let data = b"penta-verified-binary";
        let digest = sha256_hex(data);
        assert!(verify_sha256(data, &digest).is_ok());
        assert!(matches!(
            verify_sha256(b"tampered-binary", &digest),
            Err(RegistryError::ChecksumMismatch { .. })
        ));
    }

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
    fn mcp_server_lists_and_queries_workspace_tools() -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let list_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: json!(1),
            method: "tools/list".to_string(),
            params: json!({}),
        };
        let resp = handle_mcp_server_request(&list_req, &store);
        assert!(resp.error.is_none());
        let text = serde_json::to_string(&resp.result)?;
        assert!(text.contains("list_assets"));
        assert!(text.contains("query_traffic"));
        Ok(())
    }

    #[test]
    fn ephemeral_plugin_dir_auto_cleans_on_drop() -> Result<(), Box<dyn std::error::Error>> {
        let created_path = {
            let eph = EphemeralPluginDir::create(&std::env::temp_dir(), "httpx")?;
            let p = eph.path().to_path_buf();
            assert!(p.exists());
            p
        };
        assert!(!created_path.exists());
        Ok(())
    }

    #[test]
    fn all_example_plugins_and_registry_validate_cleanly() -> Result<(), Box<dyn std::error::Error>>
    {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let examples_dir = repo_root.join("examples/plugins");
        let mut count = 0;
        for entry in std::fs::read_dir(&examples_dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                let (manifest, guide) = PluginManifest::load_from_dir(entry.path())?;
                assert!(!guide.trim().is_empty());
                if manifest.runtime.tier == 2 {
                    let argv = build_tier2_container_argv(
                        &manifest,
                        &["--version".to_string()],
                        &repo_root,
                        Some("http://127.0.0.1:8788"),
                    )?;
                    assert!(argv.contains(&"--cap-drop=ALL".to_string()));
                    assert!(argv.contains(&"--read-only".to_string()));
                }
                count += 1;
            }
        }
        assert_eq!(count, 11);

        let reg = PluginRegistry::load(repo_root.join("registry/registry.json"))?;
        assert_eq!(reg.plugins.len(), 11);
        assert_eq!(reg.suggest_by_capability("sqli-test").len(), 1);
        assert_eq!(reg.suggest_by_tech("jwt").len(), 1);

        let policy = ScopePolicy::new(vec!["127.0.0.1:3000".to_string()], vec![], true);
        let (sqlmap, _) = PluginManifest::load_from_dir(examples_dir.join("sqlmap"))?;
        let mut params = BTreeMap::new();
        params.insert(
            "target_url".to_string(),
            "http://127.0.0.1:3000/api/products/search?q=a".to_string(),
        );
        params.insert("param".to_string(), "q".to_string());
        // Intrusive plugin must require explicit approval
        assert!(matches!(
            render_and_gate_action_args(&sqlmap, "detect_sqli", &params, &policy, false),
            Err(RunnerError::ApprovalRequired(_))
        ));
        assert!(
            render_and_gate_action_args(&sqlmap, "detect_sqli", &params, &policy, true).is_ok()
        );
        assert_eq!(sqlmap.risk, ActionRisk::Intrusive);
        Ok(())
    }

    #[test]
    fn signed_registry_and_zip_slip_protection_enforce_integrity()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::io::Write;
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let raw_reg = std::fs::read(repo_root.join("registry/registry.json"))?;
        let kp = penta_policy::SigningKeyPair::generate();
        let sig = kp.sign_hex(&raw_reg);

        let verified = verify_and_load_signed_registry(&raw_reg, &kp.public_key_hex(), &sig)?;
        assert_eq!(verified.plugins.len(), 11);
        assert!(matches!(
            verify_and_load_signed_registry(b"{}", &kp.public_key_hex(), &sig),
            Err(InstallError::Signature(_))
        ));

        // Craft a malicious zip-slip archive targeting ../../escape.txt
        let mut malicious_buf = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut malicious_buf);
            zw.start_file("../../escape.txt", zip::write::SimpleFileOptions::default())?;
            zw.write_all(b"pwned")?;
            zw.finish()?;
        }
        let dest = EphemeralPluginDir::create(&std::env::temp_dir(), "zipslip-test")?;
        assert!(matches!(
            extract_zip_safe(&malicious_buf.into_inner(), dest.path()),
            Err(InstallError::ArchiveEscape(_))
        ));

        // Craft a valid tar.gz archive and verify SHA-256 + safe extraction
        let mut tar_gz_bytes = Vec::new();
        {
            let enc =
                flate2::write::GzEncoder::new(&mut tar_gz_bytes, flate2::Compression::default());
            let mut tb = tar::Builder::new(enc);
            let data = b"#!/bin/sh\necho ok\n";
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            tb.append_data(&mut header, "bin/mock-tool", &data[..])?;
            tb.finish()?;
        }
        let digest = sha256_hex(&tar_gz_bytes);
        let installed = install_artifact_bytes(
            "mock-tool.tar.gz",
            &tar_gz_bytes,
            &digest,
            dest.path(),
            "mock-tool",
        )?;
        assert!(installed.entrypoint_path.is_file());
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
        let bus = penta_core::EventBus::new();
        let profile = penta_policy::SandboxProfile::for_workspace(dest.path().to_path_buf(), None);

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
                .any(|e| e.kind == penta_core::EventKind::PluginExecuted)
        );
        Ok(())
    }
}
