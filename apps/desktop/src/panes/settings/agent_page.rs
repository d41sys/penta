//! The Agents section's model rows: LLM providers, their circuit breakers, and ACP agents.

use std::collections::BTreeMap;

use agent::{BreakerStatus, ModelCapabilities, ModelLimits, RefutePolicy};
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, col, el, row};

use crate::App;
use crate::host::now_ms;
use crate::panes::agent::limits::RunLimits;
use crate::panes::agent::settings::{
    AcpAgentConfig, AgentSettings, AgentSettingsView, LlmKind, LlmProvider, get_settings_view,
    save_settings,
};
use ui::{self, Kind, Tokens, space, text};

use settings_ui::page::{Row, controls};

#[derive(Debug, Default)]
pub(super) struct AgentPageState {
    pub loaded: bool,
    pub view: Option<AgentSettingsView>,
    pub breakers: Vec<BreakerStatus>,
    pub saving: bool,
    /// The run limits, once read.
    pub limits: Option<RunLimits>,

    // Select dropdown open flags
    pub default_provider_open: bool,
    pub default_acp_open: bool,
    pub provider_kind_open: bool,
    pub reviewer_open: bool,
    pub reasoning_open: bool,
    pub smol_open: bool,
    pub review_policy_open: bool,
    /// What a reviewer's verdict does; saved in the workspace.
    pub review_policy: RefutePolicy,

    // Provider editor (inline)
    pub editing_provider: bool,
    pub edit_provider_id: Option<String>,
    pub prov_name: String,
    pub prov_kind: Option<LlmKind>,
    pub prov_base_url: String,
    pub prov_model: String,
    pub prov_api_key: String,
    pub prov_fallback: bool,
    pub prov_caps: ModelCapabilities,
    /// Context window and reply cap in tokens; blank keeps the built-in figures.
    pub prov_context: String,
    pub prov_max_output: String,

    // Custom ACP agent quick-add
    pub acp_form_open: bool,
    pub acp_name: String,
    pub acp_command: String,
    pub acp_model: String,
}

impl AgentPageState {
    fn reset_provider_editor(&mut self) {
        self.editing_provider = false;
        self.edit_provider_id = None;
        self.prov_name.clear();
        self.prov_kind = Some(LlmKind::Openai);
        self.prov_base_url = "https://api.openai.com/v1/chat/completions".to_string();
        self.prov_model = "gpt-4o-mini".to_string();
        self.prov_api_key.clear();
        self.prov_fallback = false;
        self.prov_caps = ModelCapabilities::default();
        self.prov_context.clear();
        self.prov_max_output.clear();
    }

    fn open_new_provider(&mut self) {
        self.reset_provider_editor();
        self.editing_provider = true;
    }

    fn open_edit_provider(&mut self, p: &LlmProvider) {
        self.editing_provider = true;
        self.edit_provider_id = Some(p.id.clone());
        self.prov_name = p.name.clone();
        self.prov_kind = Some(p.kind);
        self.prov_base_url = p.base_url.clone();
        self.prov_model = p.model.clone();
        self.prov_api_key.clear();
        self.prov_fallback = p.fallback;
        self.prov_caps = p.capabilities;
        self.prov_context = p
            .limits
            .map(|l| l.context_tokens.to_string())
            .unwrap_or_default();
        self.prov_max_output = p
            .limits
            .map(|l| l.max_output_tokens.to_string())
            .unwrap_or_default();
    }
}

fn slugify(raw: &str, fallback: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed
    }
}

fn unique_id(base: &str, existing: &[String]) -> String {
    if !existing.iter().any(|id| id == base) {
        return base.to_string();
    }
    for n in 2..1000 {
        let candidate = format!("{base}-{n}");
        if !existing.iter().any(|id| id == &candidate) {
            return candidate;
        }
    }
    format!("{base}-{}", now_ms())
}

// ---- Loaders & Mutations ------------------------------------------------------------------

pub(super) fn load_agent_page(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.scope.agent_page.loaded = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let view = get_settings_view(&host)?;
                let ids: Vec<String> = view
                    .settings
                    .providers
                    .iter()
                    .map(|p| p.id.clone())
                    .collect();
                let breakers = host.llm_breakers.snapshot(&ids, now_ms());
                let limits = RunLimits::load(&host.store).unwrap_or_default();
                let policy = RefutePolicy::load(&host.store).unwrap_or_default();
                Ok::<_, String>((view, breakers, limits, policy))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok((view, breakers, limits, policy)) => {
                let s = &mut app.scope.agent_page;
                s.view = Some(view);
                s.breakers = breakers;
                s.limits = Some(limits);
                s.review_policy = policy;
            }
            Err(e) => app.toast(Tone::Danger, format!("Agent settings: {e}")),
        },
    );
}

fn persist_agent_settings(
    app: &mut App,
    settings: AgentSettings,
    secrets: BTreeMap<String, String>,
    toast_msg: &'static str,
) {
    let Some(host) = app.host.clone() else { return };
    if app.scope.agent_page.saving {
        return;
    }
    app.scope.agent_page.saving = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let view = save_settings(&host, settings, secrets)?;
                let ids: Vec<String> = view
                    .settings
                    .providers
                    .iter()
                    .map(|p| p.id.clone())
                    .collect();
                let breakers = host.llm_breakers.snapshot(&ids, now_ms());
                Ok::<_, String>((view, breakers))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        move |app, _, res| {
            app.scope.agent_page.saving = false;
            match res {
                Ok((view, breakers)) => {
                    app.scope.agent_page.view = Some(view);
                    app.scope.agent_page.breakers = breakers;
                    app.toast(Tone::Success, toast_msg);
                }
                Err(e) => app.toast(Tone::Danger, format!("Agent settings not saved: {e}")),
            }
        },
    );
}

/// The limits typed into the provider form: blank fields take the built-in figure of the
/// model, and two blank fields leave the built-in limits alone.
fn provider_limits(kind: LlmKind, model: &str, context: &str, output: &str) -> Option<ModelLimits> {
    let context = context.trim().parse::<u64>().ok().filter(|n| *n > 0);
    let output = output.trim().parse::<u32>().ok().filter(|n| *n > 0);
    if context.is_none() && output.is_none() {
        return None;
    }
    let built_in = ModelLimits::for_model(kind.into(), model);
    Some(ModelLimits {
        context_tokens: context.unwrap_or(built_in.context_tokens),
        max_output_tokens: output.unwrap_or(built_in.max_output_tokens),
    })
}

fn save_provider_form(app: &mut App) {
    let Some(mut settings) = app
        .scope
        .agent_page
        .view
        .as_ref()
        .map(|v| v.settings.clone())
    else {
        return;
    };
    let s = &app.scope.agent_page;
    let name = s.prov_name.trim().to_string();
    let base_url = s.prov_base_url.trim().to_string();
    let model = s.prov_model.trim().to_string();
    let kind = s.prov_kind.unwrap_or(LlmKind::Openai);
    let fallback = s.prov_fallback;
    let capabilities = s.prov_caps;
    let limits = provider_limits(kind, &model, &s.prov_context, &s.prov_max_output);
    let api_key = s.prov_api_key.trim().to_string();

    let id = if let Some(existing_id) = s.edit_provider_id.clone() {
        if let Some(target) = settings.providers.iter_mut().find(|p| p.id == existing_id) {
            target.name = name;
            target.kind = kind;
            target.base_url = base_url;
            target.model = model;
            target.fallback = fallback;
            target.capabilities = capabilities;
            target.limits = limits;
        }
        existing_id
    } else {
        let existing_ids: Vec<String> = settings.providers.iter().map(|p| p.id.clone()).collect();
        let new_id = unique_id(&slugify(&name, kind.label()), &existing_ids);
        settings.providers.push(LlmProvider {
            id: new_id.clone(),
            name,
            kind,
            base_url,
            model,
            fallback,
            capabilities,
            limits,
        });
        if settings.default_provider.is_empty() {
            settings.default_provider = new_id.clone();
        }
        new_id
    };

    let mut secrets = BTreeMap::new();
    if !api_key.is_empty() {
        secrets.insert(format!("llm:{id}"), api_key);
    }
    app.scope.agent_page.reset_provider_editor();
    persist_agent_settings(app, settings, secrets, "LLM provider saved.");
}

fn delete_provider(app: &mut App, id: String) {
    let Some(mut settings) = app
        .scope
        .agent_page
        .view
        .as_ref()
        .map(|v| v.settings.clone())
    else {
        return;
    };
    settings.providers.retain(|p| p.id != id);
    for role in [
        &mut settings.reviewer_provider,
        &mut settings.reasoning_provider,
        &mut settings.smol_provider,
    ] {
        if *role == id {
            role.clear();
        }
    }
    if settings.default_provider == id {
        settings.default_provider = settings
            .providers
            .first()
            .map(|p| p.id.clone())
            .unwrap_or_default();
    }
    persist_agent_settings(app, settings, BTreeMap::new(), "LLM provider removed.");
}

fn clear_provider_key(app: &mut App, id: String) {
    let Some(settings) = app
        .scope
        .agent_page
        .view
        .as_ref()
        .map(|v| v.settings.clone())
    else {
        return;
    };
    let secrets = BTreeMap::from([(format!("llm:{id}"), String::new())]);
    persist_agent_settings(app, settings, secrets, "Provider API key cleared.");
}

fn reset_breakers(app: &mut App, profile_id: Option<String>) {
    let Some(host) = app.host.clone() else { return };
    let all_ids: Vec<String> = app
        .scope
        .agent_page
        .view
        .as_ref()
        .map(|v| v.settings.providers.iter().map(|p| p.id.clone()).collect())
        .unwrap_or_default();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                match &profile_id {
                    Some(id) => host.llm_breakers.reset(id),
                    None => {
                        for id in &all_ids {
                            host.llm_breakers.reset(id);
                        }
                    }
                }
                host.llm_breakers.save_to_store(&host.store);
                host.llm_breakers.snapshot(&all_ids, now_ms())
            })
            .await
            .map_err(|e| e.to_string())
        },
        |app, _, res| match res {
            Ok(breakers) => {
                app.scope.agent_page.breakers = breakers;
                app.toast(Tone::Success, "Circuit breakers reset.");
            }
            Err(e) => app.toast(Tone::Danger, format!("Circuit breaker reset failed: {e}")),
        },
    );
}

fn add_acp_agent(app: &mut App, id_hint: String, name: String, command: String, model: String) {
    let Some(mut settings) = app
        .scope
        .agent_page
        .view
        .as_ref()
        .map(|v| v.settings.clone())
    else {
        return;
    };
    let existing_ids: Vec<String> = settings.acp_agents.iter().map(|a| a.id.clone()).collect();
    let id = unique_id(&slugify(&id_hint, "agent"), &existing_ids);
    settings.acp_agents.push(AcpAgentConfig {
        id: id.clone(),
        name: name.trim().to_string(),
        command: command.trim().to_string(),
        env_names: Vec::new(),
        model: model.trim().to_string(),
        sandbox: true,
    });
    if settings.default_acp_agent.is_empty() {
        settings.default_acp_agent = id;
    }
    app.scope.agent_page.acp_form_open = false;
    app.scope.agent_page.acp_name.clear();
    app.scope.agent_page.acp_command.clear();
    app.scope.agent_page.acp_model.clear();
    persist_agent_settings(app, settings, BTreeMap::new(), "ACP agent saved.");
}

fn delete_acp_agent(app: &mut App, id: String) {
    let Some(mut settings) = app
        .scope
        .agent_page
        .view
        .as_ref()
        .map(|v| v.settings.clone())
    else {
        return;
    };
    settings.acp_agents.retain(|a| a.id != id);
    if settings.default_acp_agent == id {
        settings.default_acp_agent = settings
            .acp_agents
            .first()
            .map(|a| a.id.clone())
            .unwrap_or_default();
    }
    persist_agent_settings(app, settings, BTreeMap::new(), "ACP agent removed.");
}

fn set_acp_sandbox(app: &mut App, id: String, on: bool) {
    let Some(mut settings) = app
        .scope
        .agent_page
        .view
        .as_ref()
        .map(|v| v.settings.clone())
    else {
        return;
    };
    if let Some(agent) = settings.acp_agents.iter_mut().find(|a| a.id == id) {
        agent.sandbox = on;
    }
    let words = if on {
        "ACP agent will run in the sandbox."
    } else {
        "ACP agent will run without the sandbox."
    };
    persist_agent_settings(app, settings, BTreeMap::new(), words);
}

// ---- View ---------------------------------------------------------------------------------

const LLM_KINDS: [(LlmKind, &str); 3] = [
    (LlmKind::Openai, "OpenAI-compatible"),
    (LlmKind::Anthropic, "Anthropic"),
    (LlmKind::Ollama, "Ollama"),
];

fn providers_section(app: &App, cx: &Cx, view: &AgentSettingsView) -> Vec<Row<App>> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.scope.agent_page;
    let providers = &view.settings.providers;

    let provider_ids: Vec<String> = providers.iter().map(|p| p.id.clone()).collect();
    let selected_default = provider_ids
        .iter()
        .position(|id| *id == view.settings.default_provider);
    let default_picker = if providers.is_empty() {
        text::label(t, "No providers configured")
    } else {
        let ids_for_choose = provider_ids.clone();
        ui::select("settings-agent-default-provider", "Default provider")
            .max_w(260.0)
            .options(providers.iter().map(|p| p.name.clone()))
            .selected(selected_default)
            .open(s.default_provider_open)
            .on_open(|app: &mut App, open| app.scope.agent_page.default_provider_open = open)
            .on_choose(move |app: &mut App, i| {
                let Some(chosen) = ids_for_choose.get(i).cloned() else {
                    return;
                };
                let Some(mut next) = app
                    .scope
                    .agent_page
                    .view
                    .as_ref()
                    .map(|v| v.settings.clone())
                else {
                    return;
                };
                next.default_provider = chosen;
                persist_agent_settings(app, next, BTreeMap::new(), "Default provider updated.");
            })
            .build(cx)
    };

    let mut list_col = col().w_full().gap(space::SM);
    if providers.is_empty() {
        list_col = list_col.child(text::label(
            t,
            "No LLM providers configured yet. Add one below to run autonomous agent workflows.",
        ));
    } else {
        for (i, prov) in providers.iter().enumerate() {
            let key_slot = format!("llm:{}", prov.id);
            let has_key = view.secrets_set.contains(&key_slot);
            let is_default = view.settings.default_provider == prov.id;
            let prov_edit = prov.clone();
            let del_id = prov.id.clone();
            let clear_id = prov.id.clone();
            let detail = format!("{} at {}", prov.model, prov.base_url);

            let mut badges = controls(cx)
                .child(ui::tag(cx, prov.kind.label(), Tone::Neutral))
                .child(ui::tag(
                    cx,
                    if has_key { "Key set" } else { "No key" },
                    if has_key {
                        Tone::Success
                    } else {
                        Tone::Neutral
                    },
                ));
            if is_default {
                badges = badges.child(ui::tag(cx, "Default", Tone::Accent));
            }
            if prov.fallback {
                badges = badges.child(ui::tag(cx, "Fallback", Tone::Warning));
            }

            let mut actions = ui::controls(
                cx,
                [
                    ui::button(cx, &format!("settings-prov-edit-{i}"), "Edit", Kind::Ghost)
                        .on_press(move |app: &mut App, _| {
                            app.scope.agent_page.open_edit_provider(&prov_edit);
                        })
                        .build(cx),
                    ui::icon_button(
                        cx,
                        &format!("settings-prov-del-{i}"),
                        "Remove provider",
                        Builtin::Trash,
                    )
                    .on_press(move |app: &mut App, _| delete_provider(app, del_id.clone()))
                    .build(cx),
                ],
            );
            if has_key {
                actions = ui::controls(
                    cx,
                    [
                        ui::button(
                            cx,
                            &format!("settings-prov-clear-key-{i}"),
                            "Clear key",
                            Kind::Ghost,
                        )
                        .on_press(move |app: &mut App, _| clear_provider_key(app, clear_id.clone()))
                        .build(cx),
                        actions,
                    ],
                );
            }

            list_col = list_col.child(
                col()
                    .key(format!("settings-agent-provider-{i}"))
                    .w_full()
                    .gap(space::XS)
                    .child(
                        row()
                            .w_full()
                            .gap(tk.gap)
                            .align(Align::Center)
                            .child(
                                col()
                                    .grow(1.0)
                                    .min_w(0.0)
                                    .gap(space::XXS)
                                    .child(text::body_strong(t, &prov.name).tooltip(&prov.name))
                                    .child(text::data_muted(t, detail.clone()).tooltip(detail)),
                            )
                            .child(actions),
                    )
                    .child(badges),
            );
        }
    }

    if s.editing_provider {
        let kind_idx = LLM_KINDS
            .iter()
            .position(|(k, _)| Some(*k) == s.prov_kind)
            .unwrap_or(0);
        let provider_kind = agent::LlmProviderKind::from(s.prov_kind.unwrap_or(LlmKind::Openai));
        let editor = col()
            .key("settings-agent-provider-editor")
            .w_full()
            .pad(tk.block)
            .gap(tk.gap)
            .radius(tk.radius.control)
            .fill(ui::color::well(t))
            .child(text::body_strong(
                t,
                if s.edit_provider_id.is_some() {
                    "Edit provider"
                } else {
                    "Add LLM provider"
                },
            ))
            .child(
                controls(cx)
                    .child(
                        ui::field(
                            cx,
                            "settings-prov-name",
                            "Provider name",
                            s.prov_name.clone(),
                        )
                        .placeholder("OpenAI / Ollama")
                        .on_change(|app: &mut App, _, v| app.scope.agent_page.prov_name = v)
                        .build(cx)
                        .w(200.0),
                    )
                    .child(
                        ui::select("settings-prov-kind", "Provider API")
                            .options(LLM_KINDS.iter().map(|(_, l)| *l))
                            .selected(Some(kind_idx))
                            .open(s.provider_kind_open)
                            .on_open(|app: &mut App, open| {
                                app.scope.agent_page.provider_kind_open = open;
                            })
                            .on_choose(|app: &mut App, i| {
                                if let Some(&(kind, _)) = LLM_KINDS.get(i) {
                                    app.scope.agent_page.prov_kind = Some(kind);
                                }
                            })
                            .build(cx),
                    )
                    .child(
                        ui::field(cx, "settings-prov-model", "Model", s.prov_model.clone())
                            .placeholder("gpt-4o-mini")
                            .on_change(|app: &mut App, _, v| app.scope.agent_page.prov_model = v)
                            .build(cx)
                            .w(180.0),
                    ),
            )
            .child(
                ui::field(cx, "settings-prov-url", "Base URL", s.prov_base_url.clone())
                    .placeholder("https://api.openai.com/v1/chat/completions")
                    .on_change(|app: &mut App, _, v| app.scope.agent_page.prov_base_url = v)
                    .build(cx)
                    .w_full(),
            )
            .child(
                ui::field(cx, "settings-prov-key", "API key", s.prov_api_key.clone())
                    .placeholder("sk-… (saved owner-only 0600)")
                    .on_change(|app: &mut App, _, v| app.scope.agent_page.prov_api_key = v)
                    .on_submit(|app: &mut App, _| save_provider_form(app))
                    .build(cx)
                    .w_full(),
            )
            .child(
                controls(cx)
                    .child(
                        ui::field(
                            cx,
                            "settings-prov-context",
                            "Context window (tokens)",
                            s.prov_context.clone(),
                        )
                        .placeholder("built-in")
                        .on_change(|app: &mut App, _, v| app.scope.agent_page.prov_context = v)
                        .build(cx)
                        .w(180.0),
                    )
                    .child(
                        ui::field(
                            cx,
                            "settings-prov-max-output",
                            "Max reply (tokens)",
                            s.prov_max_output.clone(),
                        )
                        .placeholder("built-in")
                        .on_change(|app: &mut App, _, v| {
                            app.scope.agent_page.prov_max_output = v;
                        })
                        .build(cx)
                        .w(180.0),
                    ),
            )
            .child(
                controls(cx)
                    .child(
                        ui::switch("settings-prov-tools", "Tool calling")
                            .on(s.prov_caps.tool_calling(provider_kind, &s.prov_model))
                            .on_change(|app: &mut App, _, on| {
                                app.scope.agent_page.prov_caps.tool_calling = Some(on);
                            })
                            .build(cx),
                    )
                    .child(
                        ui::switch("settings-prov-vision", "Reads images")
                            .on(s.prov_caps.vision(&s.prov_model))
                            .on_change(|app: &mut App, _, on| {
                                app.scope.agent_page.prov_caps.vision = Some(on);
                            })
                            .build(cx),
                    )
                    .child(
                        ui::switch("settings-prov-local", "Runs locally")
                            .on(s.prov_caps.is_local(provider_kind, &s.prov_base_url))
                            .on_change(|app: &mut App, _, on| {
                                app.scope.agent_page.prov_caps.local = Some(on);
                            })
                            .build(cx),
                    )
                    .child(
                        ui::switch("settings-prov-offensive", "Does not refuse exploit work")
                            .on(s.prov_caps.offensive_suitable)
                            .on_change(|app: &mut App, _, on| {
                                app.scope.agent_page.prov_caps.offensive_suitable = on;
                            })
                            .build(cx),
                    ),
            )
            .child(
                controls(cx)
                    .child(
                        ui::switch("settings-prov-fallback", "Use as failover backup")
                            .on(s.prov_fallback)
                            .on_change(|app: &mut App, _, on| {
                                app.scope.agent_page.prov_fallback = on;
                            })
                            .build(cx),
                    )
                    .child(el().grow(1.0))
                    .child(
                        ui::button_row("settings-prov-actions")
                            .button("settings-prov-cancel", "Cancel", Kind::Ghost, |b| {
                                b.on_press(|app: &mut App, _| {
                                    app.scope.agent_page.reset_provider_editor();
                                })
                            })
                            .button("settings-prov-save", "Save provider", Kind::Primary, {
                                let saving = s.saving;
                                move |b| {
                                    b.loading(saving)
                                        .on_press(|app: &mut App, _| save_provider_form(app))
                                }
                            })
                            .build(cx),
                    ),
            );
        list_col = list_col.child(editor);
    } else {
        list_col = list_col.child(
            row().child(
                ui::button(cx, "settings-prov-add", "Add provider", Kind::Quiet)
                    .icon(Builtin::Plus)
                    .on_press(|app: &mut App, _| app.scope.agent_page.open_new_provider())
                    .build(cx),
            ),
        );
    }

    vec![
        Row::inline(
            cx,
            "settings-row-agent-default-provider",
            "Default provider",
            "The model the autonomous agent and side questions use.",
            default_picker,
        ),
        Row::stacked(
            cx,
            "settings-row-agent-providers",
            "Providers",
            "Where the models run. Settings are saved in ~/.penta/agent-settings.json; API keys are kept apart in owner-only storage.",
            list_col,
        )
        .also("LLM openai anthropic ollama api key base url model failover fallback"),
    ]
}

fn breakers_section(app: &App, cx: &Cx) -> Row<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let breakers = &app.scope.agent_page.breakers;

    let mut body = col().w_full().gap(space::SM);
    if breakers.is_empty() {
        body = body.child(text::label(t, "No provider circuit breakers tracked."));
    } else {
        for (i, b) in breakers.iter().enumerate() {
            let id_reset = b.profile_id.clone();
            let detail = match &b.last_error {
                Some(err) => format!(
                    "Tripped {} times, {} failures: {err}",
                    b.trip_count, b.consecutive_failures
                ),
                None => format!(
                    "Tripped {} times, {} failures in a row",
                    b.trip_count, b.consecutive_failures
                ),
            };
            body = body.child(
                row()
                    .key(format!("settings-breaker-{i}"))
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(ui::tag(
                        cx,
                        if b.is_open { "Open" } else { "Closed" },
                        if b.is_open {
                            Tone::Danger
                        } else {
                            Tone::Success
                        },
                    ))
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(space::XXS)
                            .child(text::body_strong(t, &b.profile_id).tooltip(&b.profile_id))
                            .child(text::data_muted(t, detail.clone()).tooltip(detail)),
                    )
                    .child(
                        ui::button(
                            cx,
                            &format!("settings-breaker-reset-{i}"),
                            "Reset",
                            Kind::Ghost,
                        )
                        .disabled(!b.is_open && b.trip_count == 0 && b.consecutive_failures == 0)
                        .on_press(move |app: &mut App, _| {
                            reset_breakers(app, Some(id_reset.clone()));
                        })
                        .build(cx),
                    ),
            );
        }
        body = body.child(
            row().child(
                ui::button(
                    cx,
                    "settings-breakers-reset-all",
                    "Reset all breakers",
                    Kind::Quiet,
                )
                .icon(Builtin::Refresh)
                .on_press(|app: &mut App, _| reset_breakers(app, None))
                .build(cx),
            ),
        );
    }

    Row::stacked(
        cx,
        "settings-row-agent-breakers",
        "Circuit breakers",
        "A provider that keeps failing with rate limit or auth errors rests for 1, then 5, then 30 minutes while the others take over.",
        body,
    )
}

fn intel_section(cx: &Cx, view: &AgentSettingsView) -> Row<App> {
    Row::inline(
        cx,
        "settings-row-agent-intel",
        "Online intel lookups",
        "Lets agent runs look up CVE records, CISA KEV, EPSS and the public exploit index. Only four fixed public hosts are contacted, directly and never through the recording proxy. While upstream proxy rules are saved, lookups stay off, as sends do. Turn off to keep runs fully offline.",
        ui::switch("settings-agent-intel", "Online intel lookups")
            .on(!view.settings.offline_intel)
            .on_change(|app: &mut App, _, on| {
                let Some(mut settings) = app
                    .scope
                    .agent_page
                    .view
                    .as_ref()
                    .map(|v| v.settings.clone())
                else {
                    return;
                };
                settings.offline_intel = !on;
                persist_agent_settings(app, settings, BTreeMap::new(), "Intel lookups updated");
            })
            .build(cx),
    )
    .also("cve kev epss exploit offline air gap network")
}

/// Save what a verdict does and show it.
fn set_review_policy(app: &mut App, policy: RefutePolicy) {
    let Some(host) = app.host.clone() else { return };
    app.scope.agent_page.review_policy = policy;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                policy
                    .save(&host.store, now_ms())
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res: Result<(), String>| match res {
            Ok(()) => app.toast(Tone::Success, "Review policy updated."),
            Err(e) => app.toast(Tone::Danger, format!("Review policy not saved: {e}")),
        },
    );
}

/// The reviewer's model and what its verdict does, and whether runs use specialists.
fn review_section(app: &App, cx: &Cx, view: &AgentSettingsView) -> Vec<Row<App>> {
    let s = &app.scope.agent_page;
    let providers = &view.settings.providers;
    // Entry 0 is "the model that found it"; the rest are the linked providers.
    let ids: Vec<String> = providers.iter().map(|p| p.id.clone()).collect();
    let selected = if view.settings.reviewer_provider.is_empty() {
        Some(0)
    } else {
        ids.iter()
            .position(|id| *id == view.settings.reviewer_provider)
            .map(|i| i + 1)
    };
    let reasoning_ids = ids.clone();
    let reasoning_selected = if view.settings.reasoning_provider.is_empty() {
        Some(0)
    } else {
        ids.iter()
            .position(|id| *id == view.settings.reasoning_provider)
            .map(|i| i + 1)
    };
    let reasoning = ui::select("settings-agent-reasoning", "Reasoning model")
        .max_w(260.0)
        .options(
            std::iter::once("Same as the agent".to_string()).chain(
                providers
                    .iter()
                    .map(|p| format!("{} ({})", p.name, p.model)),
            ),
        )
        .selected(reasoning_selected)
        .open(s.reasoning_open)
        .on_open(|app: &mut App, open| app.scope.agent_page.reasoning_open = open)
        .on_choose(move |app: &mut App, i| {
            let Some(mut next) = app
                .scope
                .agent_page
                .view
                .as_ref()
                .map(|v| v.settings.clone())
            else {
                return;
            };
            next.reasoning_provider = i
                .checked_sub(1)
                .and_then(|j| reasoning_ids.get(j).cloned())
                .unwrap_or_default();
            persist_agent_settings(app, next, BTreeMap::new(), "Reasoning model updated.");
        })
        .build(cx);
    let smol_ids = ids.clone();
    let smol_selected = if view.settings.smol_provider.is_empty() {
        Some(0)
    } else {
        ids.iter()
            .position(|id| *id == view.settings.smol_provider)
            .map(|i| i + 1)
    };
    let smol = ui::select("settings-agent-smol", "Fast model")
        .max_w(260.0)
        .options(
            std::iter::once("Same as the agent".to_string()).chain(
                providers
                    .iter()
                    .map(|p| format!("{} ({})", p.name, p.model)),
            ),
        )
        .selected(smol_selected)
        .open(s.smol_open)
        .on_open(|app: &mut App, open| app.scope.agent_page.smol_open = open)
        .on_choose(move |app: &mut App, i| {
            let Some(mut next) = app
                .scope
                .agent_page
                .view
                .as_ref()
                .map(|v| v.settings.clone())
            else {
                return;
            };
            next.smol_provider = i
                .checked_sub(1)
                .and_then(|j| smol_ids.get(j).cloned())
                .unwrap_or_default();
            persist_agent_settings(app, next, BTreeMap::new(), "Fast model updated.");
        })
        .build(cx);
    let refusal = ui::switch("settings-agent-refusal-failover", "Fail over on refusal")
        .on(view.settings.refusal_failover)
        .on_change(|app: &mut App, _, on| {
            let Some(mut settings) = app
                .scope
                .agent_page
                .view
                .as_ref()
                .map(|v| v.settings.clone())
            else {
                return;
            };
            settings.refusal_failover = on;
            persist_agent_settings(app, settings, BTreeMap::new(), "Refusal failover updated.");
        })
        .build(cx);
    let reviewer = ui::select("settings-agent-reviewer", "Reviewer model")
        .max_w(260.0)
        .options(
            std::iter::once("Same as the agent".to_string()).chain(
                providers
                    .iter()
                    .map(|p| format!("{} ({})", p.name, p.model)),
            ),
        )
        .selected(selected)
        .open(s.reviewer_open)
        .on_open(|app: &mut App, open| app.scope.agent_page.reviewer_open = open)
        .on_choose(move |app: &mut App, i| {
            let Some(mut next) = app
                .scope
                .agent_page
                .view
                .as_ref()
                .map(|v| v.settings.clone())
            else {
                return;
            };
            next.reviewer_provider = i
                .checked_sub(1)
                .and_then(|j| ids.get(j).cloned())
                .unwrap_or_default();
            persist_agent_settings(app, next, BTreeMap::new(), "Reviewer model updated.");
        })
        .build(cx);
    let policy = ui::select("settings-agent-review-policy", "Review policy")
        .max_w(260.0)
        .options(RefutePolicy::ALL.iter().map(|p| p.label().to_string()))
        .selected(RefutePolicy::ALL.iter().position(|p| *p == s.review_policy))
        .open(s.review_policy_open)
        .on_open(|app: &mut App, open| app.scope.agent_page.review_policy_open = open)
        .on_choose(|app: &mut App, i| {
            if let Some(policy) = RefutePolicy::ALL.get(i) {
                set_review_policy(app, *policy);
            }
        })
        .build(cx);
    let specialists = ui::switch("settings-agent-specialists", "Specialist agents")
        .on(view.settings.use_specialists)
        .on_change(|app: &mut App, _, on| {
            let Some(mut settings) = app
                .scope
                .agent_page
                .view
                .as_ref()
                .map(|v| v.settings.clone())
            else {
                return;
            };
            settings.use_specialists = on;
            persist_agent_settings(app, settings, BTreeMap::new(), "Specialist agents updated.");
        })
        .build(cx);
    vec![
        Row::inline(
            cx,
            "settings-row-agent-reviewer",
            "Reviewer model",
            "After an agent proves a finding, a second model with a fresh context tries to refute it from the recorded evidence alone. Pick a different model to avoid the finder agreeing with itself.",
            reviewer,
        )
        .also("review refute challenge second opinion verifier"),
        Row::inline(
            cx,
            "settings-row-agent-review-policy",
            "Review policy",
            "Off skips the review. Advisory shows each verdict on the finding. Gate exports also holds back findings the reviewer disputed or could not decide, until you triage them.",
            policy,
        )
        .also("review gate export dispute"),
        Row::inline(
            cx,
            "settings-row-agent-specialists",
            "Specialist agents",
            "An agent run starts a coordinator that delegates to web, API and auth, code, binary, cloud and AI specialists. Each has its own tools and context; all share the engagement, the findings and one token budget.",
            specialists,
        )
        .also("swarm coordinator specialist delegate subagent"),
        Row::inline(
            cx,
            "settings-row-agent-reasoning",
            "Reasoning model",
            "The model the coordinator and the code, binary and AI specialists use. The web, API and cloud specialists use the run's own model.",
            reasoning,
        )
        .also("reasoning model specialist coordinator"),
        Row::inline(
            cx,
            "settings-row-agent-smol",
            "Fast model",
            "The model for quick, cheap work such as `/btw` explanations. A model without tool calling is fine here.",
            smol,
        )
        .also("fast smol explain summary cheap model"),
        Row::inline(
            cx,
            "settings-row-agent-refusal-failover",
            "Fail over on refusal",
            "Off by default. When on and a model declines a step (a safety stop, or it says it will not help), the whole conversation, including target data and tool output, is sent to the next provider in your failover list. A local model is never handed over to a hosted one. Providers marked as not refusing exploit work go first, at most twice per run. Scope and engagement rules are never changed, and the run log names the model that refused.",
            refusal,
        )
        .also("refuse refusal decline uncensored failover offensive"),
    ]
}

fn acp_section(app: &App, cx: &Cx, view: &AgentSettingsView) -> Vec<Row<App>> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.scope.agent_page;
    let agents = &view.settings.acp_agents;

    let agent_ids: Vec<String> = agents.iter().map(|a| a.id.clone()).collect();
    let selected_acp = agent_ids
        .iter()
        .position(|id| *id == view.settings.default_acp_agent);
    let acp_picker = if agents.is_empty() {
        text::label(t, "No ACP agents configured")
    } else {
        let ids_for_choose = agent_ids.clone();
        ui::select("settings-agent-default-acp", "Default ACP agent")
            .max_w(260.0)
            .options(agents.iter().map(|a| a.name.clone()))
            .selected(selected_acp)
            .open(s.default_acp_open)
            .on_open(|app: &mut App, open| app.scope.agent_page.default_acp_open = open)
            .on_choose(move |app: &mut App, i| {
                let Some(chosen) = ids_for_choose.get(i).cloned() else {
                    return;
                };
                let Some(mut next) = app
                    .scope
                    .agent_page
                    .view
                    .as_ref()
                    .map(|v| v.settings.clone())
                else {
                    return;
                };
                next.default_acp_agent = chosen;
                persist_agent_settings(app, next, BTreeMap::new(), "Default ACP agent updated.");
            })
            .build(cx)
    };

    let mut body = col().w_full().gap(space::SM);
    if agents.is_empty() {
        body = body.child(text::label(t, "No external ACP adapters configured."));
    } else {
        for (i, ag) in agents.iter().enumerate() {
            let del_id = ag.id.clone();
            let sandbox_id = ag.id.clone();
            let detail = if ag.model.is_empty() {
                ag.command.clone()
            } else {
                format!("{}, model {}", ag.command, ag.model)
            };
            body = body.child(
                row()
                    .key(format!("settings-acp-item-{i}"))
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(space::XXS)
                            .child(text::body_strong(t, &ag.name).tooltip(&ag.name))
                            .child(text::data_muted(t, detail.clone()).tooltip(detail)),
                    )
                    .child(
                        ui::switch(format!("settings-acp-sandbox-{i}"), "Sandbox")
                            .on(ag.sandbox)
                            .on_change(move |app: &mut App, _, on| {
                                set_acp_sandbox(app, sandbox_id.clone(), on);
                            })
                            .build(cx),
                    )
                    .child(
                        ui::icon_button(
                            cx,
                            &format!("settings-acp-del-{i}"),
                            "Remove ACP agent",
                            Builtin::Trash,
                        )
                        .on_press(move |app: &mut App, _| delete_acp_agent(app, del_id.clone()))
                        .build(cx),
                    ),
            );
        }
    }

    // Detected presets list (omp, claude_code, codex, copilot, gemini)
    let mut presets_col = col().w_full().gap(space::XS);
    presets_col = presets_col.child(text::caption(t, "Detected ACP presets"));
    for (i, det) in view.detected.iter().enumerate() {
        let already = agents.iter().any(|a| a.id == det.preset);
        let (badge_label, badge_tone) = match (&det.command, already) {
            (_, true) => ("Added", Tone::Success),
            (Some(_), false) => ("Ready", Tone::Accent),
            (None, false) => ("Not found", Tone::Neutral),
        };
        let subtitle = det
            .command
            .as_deref()
            .unwrap_or(det.install_hint)
            .to_string();
        let mut r = row()
            .key(format!("settings-acp-preset-{i}"))
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .child(ui::tag(cx, badge_label, badge_tone))
            .child(
                col()
                    .grow(1.0)
                    .min_w(0.0)
                    .gap(space::XXS)
                    .child(text::body_strong(t, det.name).tooltip(det.name))
                    .child(text::label(t, subtitle.clone()).tooltip(subtitle)),
            );
        if let Some(cmd) = &det.command
            && !already
        {
            let preset_id = det.preset.to_string();
            let preset_name = det.name.to_string();
            let cmd = cmd.clone();
            r = r.child(
                ui::button(
                    cx,
                    &format!("settings-acp-preset-add-{i}"),
                    "Add",
                    Kind::Quiet,
                )
                .on_press(move |app: &mut App, _| {
                    add_acp_agent(
                        app,
                        preset_id.clone(),
                        preset_name.clone(),
                        cmd.clone(),
                        String::new(),
                    );
                })
                .build(cx),
            );
        }
        presets_col = presets_col.child(r);
    }
    body = body.child(presets_col);

    if s.acp_form_open {
        let form = col()
            .key("settings-acp-custom-form")
            .w_full()
            .pad(tk.block)
            .gap(tk.gap)
            .radius(tk.radius.control)
            .fill(ui::color::well(t))
            .child(text::body_strong(t, "Add custom ACP agent"))
            .child(
                controls(cx)
                    .child(
                        ui::field(cx, "settings-acp-name", "Agent name", s.acp_name.clone())
                            .placeholder("Custom adapter")
                            .on_change(|app: &mut App, _, v| app.scope.agent_page.acp_name = v)
                            .build(cx)
                            .w(200.0),
                    )
                    .child(
                        ui::field(
                            cx,
                            "settings-acp-model",
                            "Default model",
                            s.acp_model.clone(),
                        )
                        .placeholder("Optional")
                        .on_change(|app: &mut App, _, v| app.scope.agent_page.acp_model = v)
                        .build(cx)
                        .w(180.0),
                    ),
            )
            .child(
                ui::field(cx, "settings-acp-cmd", "Command", s.acp_command.clone())
                    .placeholder("omp --mode acp")
                    .on_change(|app: &mut App, _, v| app.scope.agent_page.acp_command = v)
                    .build(cx)
                    .w_full(),
            )
            .child(
                controls(cx).child(el().grow(1.0)).child(
                    ui::button_row("settings-acp-actions")
                        .button("settings-acp-cancel", "Cancel", Kind::Ghost, |b| {
                            b.on_press(|app: &mut App, _| {
                                app.scope.agent_page.acp_form_open = false;
                            })
                        })
                        .button("settings-acp-save", "Add agent", Kind::Primary, |b| {
                            b.on_press(|app: &mut App, _| {
                                let name = app.scope.agent_page.acp_name.clone();
                                let cmd = app.scope.agent_page.acp_command.clone();
                                let model = app.scope.agent_page.acp_model.clone();
                                add_acp_agent(app, name.clone(), name, cmd, model);
                            })
                        })
                        .build(cx),
                ),
            );
        body = body.child(form);
    } else {
        body = body.child(
            row().child(
                ui::button(
                    cx,
                    "settings-acp-add-custom",
                    "Add custom agent",
                    Kind::Quiet,
                )
                .icon(Builtin::Plus)
                .on_press(|app: &mut App, _| app.scope.agent_page.acp_form_open = true)
                .build(cx),
            ),
        );
    }

    vec![
        Row::inline(
            cx,
            "settings-row-agent-default-acp",
            "Default ACP agent",
            "The coding or pentest tool the Agent pane's bridge starts.",
            acp_picker,
        ),
        Row::stacked(
            cx,
            "settings-row-agent-acp",
            "ACP agents",
            "Tools that speak the Agent Client Protocol, found on your login PATH and started without a shell.",
            body,
        )
        .also("Claude Code Codex Gemini Copilot omp adapter preset"),
    ]
}

/// The provider, breaker and ACP rows; a placeholder row while the settings load.
pub(super) fn model_rows(app: &App, cx: &Cx) -> Vec<Row<App>> {
    let Some(view) = app.scope.agent_page.view.as_ref() else {
        return vec![Row::stacked(
            cx,
            "settings-row-agent-providers",
            "Providers",
            "Where the models run.",
            text::label(cx.theme(), "Reading the agent settings…").key("settings-agent-loading"),
        )];
    };
    let mut rows = providers_section(app, cx, view);
    rows.push(breakers_section(app, cx));
    rows.push(intel_section(cx, view));
    rows.extend(review_section(app, cx, view));
    rows.extend(acp_section(app, cx, view));
    rows
}
