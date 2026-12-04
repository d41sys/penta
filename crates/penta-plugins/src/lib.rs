//! Zero-bloat JIT plugin host: `plugin.yaml`, SHA-256 verification, Tier 0/1/2 runtimes,
//! dual-direction MCP, and sandboxed Luau (`mlua`) scripting.

pub mod luau;
pub mod manifest;
pub mod mcp;
pub mod registry;
pub mod runner;

pub use luau::{LuauError, run_sandboxed_parser};
pub use manifest::{ManifestError, PluginAction, PluginManifest, PluginRuntime};
pub use mcp::{
    JsonRpcRequest, JsonRpcResponse, McpError, McpStdioClient, handle_mcp_server_request,
};
pub use registry::{PluginRegistry, RegistryEntry, RegistryError, sha256_hex, verify_sha256};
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
        assert_eq!(count, 6);

        let reg = PluginRegistry::load(repo_root.join("registry/registry.json"))?;
        assert_eq!(reg.plugins.len(), 6);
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
}
