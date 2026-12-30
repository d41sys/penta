//! Fail-closed plugin capability declarations and update capability-diff checks.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// Explicit capability a plugin must declare in `plugin.yaml` and the operator must grant.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum PluginCapability {
    /// Send HTTP requests strictly within the workspace's `ScopePolicy` and `EgressPacer`.
    HttpInScope,
    /// Send HTTP requests to one explicitly allowlisted third-party integration host (e.g. `api.shodan.io`).
    HttpIntegrationHost(String),
    /// Read files inside the `cap-std` confined workspace root.
    FsWorkspaceRo,
    /// Write files inside the `cap-std` confined workspace root.
    FsWorkspaceRw,
    /// Execute allowlisted non-shell binaries (argv-only, policy & approval-rule gated).
    ProcessAllowlist(Vec<String>),
    /// Access this plugin's own namespaced secrets in the OS keychain / vault.
    SecretsOwn,
    /// Read captured HTTP/WS traffic rows and blobs.
    TrafficRead,
    /// Mutate in-flight HTTP/WS traffic via proxy or Repeater hooks.
    TrafficMutate,
    /// Create or update findings in the workspace ledger.
    FindingsWrite,
    /// Add or enrich nodes and edges in the workspace Dual Graph.
    GraphWrite,
    /// Read static/dynamic reverse-engineering symbols, strings, and disassembly.
    ReRead,
    /// Rename symbols or annotate comments in the reverse-engineering store.
    ReWrite,
    /// Register tools callable by Penta's Agent and exposed via `penta-cli mcp serve`.
    AgentTools,
    /// Register custom native UI panes rendered from declarative `UiNode` trees.
    UiPane,
    /// Register Terminal Command Lenses claiming CLI command output.
    TerminalLens,
    /// Register Command Palette commands, keybinds, context menus, or status-bar widgets.
    WindowCommands,
    /// Register custom HTTP message inspector/decoder tabs in Repeater and HTTP History.
    EditorInspector,
    /// Register passive or active security scan checks.
    ScanCheck,
    /// Register custom Intruder payload processors or generators.
    IntruderProcessor,
}

/// Returns capabilities present in `requested` that were not previously granted in `approved`.
///
/// Any non-empty result requires pausing the plugin and prompting the operator before execution.
pub fn capability_diff(
    approved: &BTreeSet<PluginCapability>,
    requested: &BTreeSet<PluginCapability>,
) -> BTreeSet<PluginCapability> {
    requested.difference(approved).cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_diff_detects_newly_requested_privileges() {
        let approved = BTreeSet::from([
            PluginCapability::TrafficRead,
            PluginCapability::UiPane,
            PluginCapability::SecretsOwn,
        ]);
        let requested = BTreeSet::from([
            PluginCapability::TrafficRead,
            PluginCapability::UiPane,
            PluginCapability::HttpIntegrationHost("api.shodan.io".to_string()),
            PluginCapability::TrafficMutate,
        ]);

        let added = capability_diff(&approved, &requested);
        assert_eq!(
            added,
            BTreeSet::from([
                PluginCapability::HttpIntegrationHost("api.shodan.io".to_string()),
                PluginCapability::TrafficMutate,
            ])
        );
    }

    #[test]
    fn capability_round_trips_through_json() -> Result<(), serde_json::Error> {
        let caps = vec![
            PluginCapability::HttpInScope,
            PluginCapability::HttpIntegrationHost("defectdojo.local".to_string()),
            PluginCapability::ProcessAllowlist(vec!["nmap".to_string()]),
            PluginCapability::EditorInspector,
            PluginCapability::ScanCheck,
            PluginCapability::IntruderProcessor,
        ];
        let encoded = serde_json::to_string(&caps)?;
        let decoded: Vec<PluginCapability> = serde_json::from_str(&encoded)?;
        assert_eq!(decoded, caps);
        Ok(())
    }
}
