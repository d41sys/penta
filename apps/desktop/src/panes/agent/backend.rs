//! The providers a chat can use, as the picker shows them, and what a provider's failure
//! means in words that say what to do.

use agent::{LlmProviderKind, ModelRole, ModelRoleRouting};
use weft::Strings;

use super::autonomous::{FALLBACK_MODEL, FALLBACK_URL};
use super::model::{Backend, Setup};
use super::settings::{AcpAgentConfig, AgentSettingsView, DetectedAgent, Endpoint, LlmKind};

/// A linked provider: what the picker lists and what a request needs to be counted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProviderView {
    pub id: String,
    pub name: String,
    pub kind: LlmKind,
    pub model: String,
    pub base_url: String,
    /// Whether an API key is stored for it (a local model needs none).
    pub key_set: bool,
    /// It answers when the model that was asked fails.
    pub fallback: bool,
}

impl ProviderView {
    pub fn profile_kind(&self) -> LlmProviderKind {
        self.kind.into()
    }
}

/// The agent settings as the chat reads them: loaded once, refreshed by Reload.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Linked {
    pub loaded: bool,
    /// The last read failed.
    pub failed: bool,
    pub providers: Vec<ProviderView>,
    pub default_provider: String,
    pub acp_agents: Vec<AcpAgentConfig>,
    pub detected: Vec<DetectedAgent>,
    pub roles: ModelRoleRouting,
}

/// Names the first of `all`, each a model and its provider's name, or words `key` with it as
/// `{model}` and the rest as `{others}`.
pub fn who<'a>(
    words: &Strings,
    key: &str,
    all: impl Iterator<Item = (&'a str, &'a str)>,
) -> String {
    let mut named = all.map(|(model, name)| format!("{model} ({name})"));
    let first = named.next().unwrap_or_default();
    let others = named.collect::<Vec<_>>().join(", ");
    if others.is_empty() {
        first
    } else {
        words.format(key, &[("model", &first), ("others", &others)])
    }
}

impl Linked {
    pub fn from_view(view: &AgentSettingsView) -> Self {
        Self {
            loaded: true,
            failed: false,
            providers: view
                .settings
                .providers
                .iter()
                .map(|p| ProviderView {
                    id: p.id.clone(),
                    name: p.name.clone(),
                    kind: p.kind,
                    model: p.model.clone(),
                    base_url: p.base_url.clone(),
                    key_set: view.secrets_set.contains(&format!("llm:{}", p.id)),
                    fallback: p.fallback,
                })
                .collect(),
            default_provider: view.settings.default_provider.clone(),
            acp_agents: view.settings.acp_agents.clone(),
            detected: view.detected.clone(),
            roles: view.settings.roles.clone(),
        }
    }

    /// The providers asked when the model at `url` does not answer, as
    /// [`llm_pool_entries`](super::settings::llm_pool_entries) picks them.
    fn others<'a>(
        &'a self,
        url: &'a str,
        model: &'a str,
    ) -> impl Iterator<Item = &'a ProviderView> {
        let first = move |p: &ProviderView| p.base_url == url && p.model == model;
        self.providers
            .iter()
            .filter(move |p| p.fallback && !first(p))
    }

    /// Everywhere a send to `first`, or to the model used when none is linked, can go as the
    /// window knows it; `None` while the settings are not read.
    pub fn endpoints(&self, first: Option<&ProviderView>) -> Option<Vec<Endpoint>> {
        let (url, model) = first.map_or((FALLBACK_URL, FALLBACK_MODEL), |p| {
            (p.base_url.as_str(), p.model.as_str())
        });
        let others = self.others(url, model);
        let others = others.map(|p| (p.base_url.clone(), p.model.clone()));
        let all = std::iter::once((url.to_string(), model.to_string())).chain(others);
        self.loaded.then(|| all.collect())
    }

    /// Names everyone a send to `first` can go to: that model alone, or `key` with the `{model}`
    /// and the `{others}` asked when it fails.
    pub fn who(&self, words: &Strings, key: &str, first: &ProviderView) -> String {
        let others = self.others(&first.base_url, &first.model);
        let all = std::iter::once(first).chain(others);
        who(words, key, all.map(|p| (p.model.as_str(), p.name.as_str())))
    }

    pub fn provider(&self, id: &str) -> Option<&ProviderView> {
        self.providers.iter().find(|p| p.id == id)
    }

    /// The provider `backend` names, or the default one for `None`.
    pub fn provider_for(&self, backend: Option<&Backend>) -> Option<&ProviderView> {
        match backend {
            Some(Backend::Provider(id)) => self.provider(id),
            Some(Backend::Acp(_)) => None,
            None => self
                .provider(&self.default_provider)
                .or_else(|| self.providers.first()),
        }
    }

    /// The provider set for `role`, when it is not the chat's own.
    pub fn role_provider(&self, role: ModelRole) -> Option<&ProviderView> {
        self.roles.get(role).and_then(|id| self.provider(id))
    }

    /// The provider that answers in a chat set up as `setup` because of its mode, whatever model
    /// the chat has.
    pub fn mode_provider(&self, setup: &Setup) -> Option<&ProviderView> {
        let role = setup.mode.run_mode().model_role()?;
        self.role_provider(role)
    }

    /// The provider that answers in a chat set up as `setup`; `None` for an external agent's.
    pub fn answering(&self, setup: &Setup) -> Option<&ProviderView> {
        self.mode_provider(setup)
            .or_else(|| self.provider_for(setup.backend.as_ref()))
    }

    pub fn acp_agent(&self, id: &str) -> Option<&AcpAgentConfig> {
        self.acp_agents.iter().find(|a| a.id == id)
    }

    /// What the picker shows for `backend`: the model, and who serves it.
    pub fn label(&self, words: &Strings, backend: Option<&Backend>) -> String {
        match backend {
            Some(Backend::Acp(id)) => self.acp_agent(id).map_or_else(
                || words.format("agent.models.not_set_up", &[("id", id)]),
                |a| a.name.clone(),
            ),
            other => self.provider_for(other).map_or_else(
                || {
                    words
                        .get(if self.loaded {
                            "agent.models.none_linked"
                        } else {
                            "agent.models.loading"
                        })
                        .to_string()
                },
                |p| p.model.clone(),
            ),
        }
    }
}

/// `host:port` of a provider's URL, for the sentence that names where it was looked for.
pub fn host_port(base_url: &str) -> String {
    let rest = base_url.split_once("://").map_or(base_url, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    authority
        .rsplit('@')
        .next()
        .unwrap_or(authority)
        .to_string()
}

/// What to tell the operator when a provider fails: what is wrong and what to do about it,
/// then the provider's own words.
pub fn provider_error_words(name: &str, kind: LlmKind, base_url: &str, cause: &str) -> String {
    let at = host_port(base_url);
    let lower = cause.to_ascii_lowercase();
    let has = |needles: &[&str]| needles.iter().any(|n| lower.contains(n));
    let action = if has(&[
        "error sending request",
        "connection refused",
        "tcp connect",
        "dns error",
        "failed to lookup",
        "connect error",
    ]) {
        if kind == LlmKind::Ollama {
            format!("Ollama is not running at {at}. Start it or pick another provider.")
        } else {
            format!(
                "{name} can't be reached at {at}. Check its endpoint in Settings › Agents or pick another provider."
            )
        }
    } else if has(&["401", "403", "unauthorized", "forbidden", "invalid api key"]) {
        format!(
            "{name} refused the API key. Update it in Settings › Agents or pick another provider."
        )
    } else if has(&["404", "not found"]) {
        format!(
            "{name} does not know this model or endpoint. Check them in Settings › Agents or pick another model."
        )
    } else if has(&["429", "rate limit"]) {
        format!("{name} is rate limiting requests. Wait a minute, or pick another provider.")
    } else if has(&["timed out", "timeout"]) {
        format!("{name} did not answer in time. Try again, or pick another provider.")
    } else {
        format!("{name} returned an error.")
    };
    let cause: String = cause.trim().chars().take(300).collect();
    if cause.is_empty() {
        action
    } else {
        format!("{action} Cause: {cause}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_provider_that_is_down_says_where_and_what_to_do() {
        let words = provider_error_words(
            "Ollama",
            LlmKind::Ollama,
            "http://127.0.0.1:11434/v1/chat/completions",
            "HTTP request error: error sending request for url (http://127.0.0.1:11434/v1/chat/completions)",
        );
        assert!(words.starts_with(
            "Ollama is not running at 127.0.0.1:11434. Start it or pick another provider."
        ));
        assert!(words.contains("Cause: HTTP request error"));
    }

    #[test]
    fn the_host_and_port_come_from_the_url() {
        assert_eq!(
            host_port("http://user:pw@127.0.0.1:9/v1/x?y"),
            "127.0.0.1:9"
        );
        assert_eq!(host_port("api.example.com/v1"), "api.example.com");
    }
}
