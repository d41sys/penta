//! Which model a background job talks to: the providers saved in Settings > Agents, read
//! without the desktop. The key of a provider lives in the owner-only secrets file next to the
//! settings, never in the job.

use std::collections::BTreeMap;
use std::path::Path;

use agent::{LlmPool, LlmPoolEntry, LlmProviderKind, ModelCapabilities, ModelLimits, ModelRole};
use serde::Deserialize;

const SETTINGS_FILE: &str = "agent-settings.json";
const SECRETS_FILE: &str = ".penta-vault-agent-secrets.json";
const FALLBACK_MODEL: &str = "llama3.1";

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Openai,
    Anthropic,
    Ollama,
}

impl From<Kind> for LlmProviderKind {
    fn from(kind: Kind) -> Self {
        match kind {
            Kind::Openai => Self::OpenAiCompatible,
            Kind::Anthropic => Self::Anthropic,
            Kind::Ollama => Self::Ollama,
        }
    }
}

#[derive(Debug, Deserialize)]
struct Provider {
    id: String,
    name: String,
    kind: Kind,
    base_url: String,
    model: String,
    #[serde(default)]
    fallback: bool,
    #[serde(default)]
    capabilities: ModelCapabilities,
    #[serde(default)]
    limits: Option<ModelLimits>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Settings {
    providers: Vec<Provider>,
    default_provider: String,
    refusal_failover: Option<bool>,
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Option<T>, String> {
    match std::fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str(&raw)
            .map(Some)
            .map_err(|e| format!("'{}' is unreadable: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read '{}': {e}", path.display())),
    }
}

/// The failover list for a job: the provider `id` (the default one for `None`), then every
/// provider marked as a fallback.
///
/// # Errors
/// The settings are unreadable, or `id` names a provider that is not saved.
pub fn provider_entries(config_dir: &Path, id: Option<&str>) -> Result<Vec<LlmPoolEntry>, String> {
    let settings: Settings = read_json(&config_dir.join(SETTINGS_FILE))?.unwrap_or_default();
    let secrets: BTreeMap<String, String> =
        read_json(&config_dir.join(SECRETS_FILE))?.unwrap_or_default();
    let entry = |p: &Provider, priority: u32| LlmPoolEntry {
        id: p.id.clone(),
        name: p.name.clone(),
        provider: p.kind.into(),
        base_url: p.base_url.clone(),
        model: p.model.clone(),
        api_key: secrets
            .get(&format!("llm:{}", p.id))
            .filter(|k| !k.trim().is_empty())
            .cloned(),
        enabled: true,
        priority,
        limits_override: p.limits,
        capabilities: p.capabilities,
    };
    let primary = match id {
        Some(id) => Some(
            settings
                .providers
                .iter()
                .find(|p| p.id == id)
                .ok_or_else(|| format!("provider '{id}' is not saved in Settings > Agents"))?,
        ),
        None => settings
            .providers
            .iter()
            .find(|p| p.id == settings.default_provider)
            .or_else(|| settings.providers.first()),
    };
    let Some(primary) = primary else {
        return Ok(vec![LlmPoolEntry {
            id: "ollama-local".to_string(),
            name: "Ollama".to_string(),
            provider: LlmProviderKind::Ollama,
            base_url: "http://127.0.0.1:11434/v1/chat/completions".to_string(),
            model: FALLBACK_MODEL.to_string(),
            api_key: None,
            enabled: true,
            priority: 0,
            limits_override: None,
            capabilities: agent::ModelCapabilities::default(),
        }]);
    };
    let fallbacks = settings
        .providers
        .iter()
        .filter(|p| p.fallback && p.id != primary.id)
        .zip(1_u32..)
        .map(|(p, priority)| entry(p, priority));
    Ok(std::iter::once(entry(primary, 0))
        .chain(fallbacks)
        .collect())
}

/// Whether a refused step goes to the next provider: only when Settings turned it on.
///
/// # Errors
/// The settings are unreadable.
pub fn refusal_failover(config_dir: &Path) -> Result<bool, String> {
    let settings: Settings = read_json(&config_dir.join(SETTINGS_FILE))?.unwrap_or_default();
    Ok(settings.refusal_failover.unwrap_or(false))
}

/// The model pool of a job.
///
/// # Errors
/// See [`provider_entries`].
pub fn provider_pool(
    config_dir: &Path,
    id: Option<&str>,
    breakers: agent::BreakerRegistry,
) -> Result<LlmPool, String> {
    Ok(LlmPool::new(provider_entries(config_dir, id)?, breakers)
        .with_role(ModelRole::Default)
        .with_refusal_failover(refusal_failover(config_dir)?))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn the_saved_provider_gets_its_key_and_fallbacks_follow() {
        let dir = std::env::temp_dir().join(format!("penta-prov-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(SETTINGS_FILE),
            r#"{"providers":[
                {"id":"a","name":"A","kind":"openai","base_url":"https://a.test/v1","model":"m1"},
                {"id":"b","name":"B","kind":"anthropic","base_url":"https://b.test","model":"m2","fallback":true,
                 "capabilities":{"offensive_suitable":true,"tool_calling":false},
                 "limits":{"context_tokens":64000,"max_output_tokens":4096}}],
               "default_provider":"a"}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join(SECRETS_FILE),
            r#"{"llm:a":"key-a","llm:b":"key-b"}"#,
        )
        .unwrap();
        let entries = provider_entries(&dir, None).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].api_key.as_deref(), Some("key-a"));
        assert_eq!(entries[1].id, "b");
        assert!(entries[1].capabilities.offensive_suitable);
        assert_eq!(entries[1].capabilities.tool_calling, Some(false));
        assert_eq!(entries[1].limits().context_tokens, 64_000);
        assert!(!entries[0].capabilities.offensive_suitable);
        assert!(provider_entries(&dir, Some("zzz")).is_err());
        assert!(!refusal_failover(&dir).unwrap());
        std::fs::write(
            dir.join(SETTINGS_FILE),
            r#"{"providers":[],"refusal_failover":true}"#,
        )
        .unwrap();
        assert!(refusal_failover(&dir).unwrap());
        std::fs::write(dir.join(SETTINGS_FILE), r#"{"providers":[]}"#).unwrap();
        assert!(
            !refusal_failover(&dir).unwrap(),
            "a file without the key is off"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
