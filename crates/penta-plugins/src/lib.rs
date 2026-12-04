//! Zero-bloat JIT plugin host contracts for Penta (`docs/PLUGIN-SPEC.md`).

use penta_policy::ActionRisk;

/// Execution tier matching `docs/PLUGIN-SPEC.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginTier {
    /// Built-in Rust primitive (0 MB extra).
    Tier0Native,
    /// SHA-256 verified single binary, local MCP (`stdio`), or sandboxed Luau (`mlua`).
    Tier1Lightweight,
    /// Thin single-tool OCI container or remote SSH/`iroh` Linux runner (supports ephemeral mode).
    Tier2Isolated,
}

/// Core metadata parsed from a plugin's `plugin.yaml` manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginDescriptor {
    pub id: String,
    pub name: String,
    pub version: String,
    pub summary: String,
    pub tier: PluginTier,
    pub risk: ActionRisk,
    pub capabilities: Vec<String>,
    pub ephemeral_supported: bool,
}

/// Find plugins in a registry that supply a requested capability without installing all tools upfront.
#[must_use]
pub fn suggest_for_capability<'a>(
    registry: &'a [PluginDescriptor],
    capability: &str,
) -> Vec<&'a PluginDescriptor> {
    registry
        .iter()
        .filter(|p| {
            p.capabilities
                .iter()
                .any(|c| c.eq_ignore_ascii_case(capability))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jit_registry_matches_only_needed_capability() {
        let registry = vec![
            PluginDescriptor {
                id: "httpx".to_string(),
                name: "httpx".to_string(),
                version: "1.6.10".to_string(),
                summary: "HTTP prober".to_string(),
                tier: PluginTier::Tier1Lightweight,
                risk: ActionRisk::Passive,
                capabilities: vec!["http-probe".to_string(), "tech-detect".to_string()],
                ephemeral_supported: true,
            },
            PluginDescriptor {
                id: "sqlmap".to_string(),
                name: "sqlmap".to_string(),
                version: "1.8.12".to_string(),
                summary: "SQLi verifier".to_string(),
                tier: PluginTier::Tier2Isolated,
                risk: ActionRisk::Intrusive,
                capabilities: vec!["sqli-test".to_string()],
                ephemeral_supported: true,
            },
        ];

        let hits = suggest_for_capability(&registry, "sqli-test");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "sqlmap");
    }
}
