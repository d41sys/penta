import { useCallback, useEffect, useState } from "react";
import type { AcpModel } from "../../lib/acpBridge";
import {
  type AcpAgentConfig,
  type AgentSettings,
  type AgentSettingsView,
  agentEnvSlot,
  agentFromDetected,
  DEFAULT_ENDPOINTS,
  type LlmKind,
  type LlmProvider,
  loadAgentSettings,
  providerKeySlot,
  saveAgentSettings,
  uniqueId,
} from "../../lib/agentSettings";
import { invokeNative } from "../../lib/ipc";
import { notify } from "../../lib/notify";
import type { BreakerStatusItem } from "../../lib/types";
import { AddIcon, RefreshIcon, TrashBinMinimalisticIcon } from "../PentaIcons";
import { RuneBadge } from "../RunePrimitives";
import { Button, Chip, IconButton, Select, Switch, TextInput } from "../ui";

const KIND_OPTIONS: Array<{ value: LlmKind; label: string }> = [
  { value: "ollama", label: "Ollama (local)" },
  { value: "anthropic", label: "Anthropic" },
  { value: "openai", label: "OpenAI compatible" },
];

const EMPTY: AgentSettings = {
  providers: [],
  default_provider: "",
  acp_agents: [],
  default_acp_agent: "",
};

/** The two cards save separately; each owns a part of the settings and its own secret slots. */
type Part = "providers" | "agents";

const CLEAN: Record<Part, boolean> = { providers: false, agents: false };

const SECRET_PREFIX: Record<Part, string> = { providers: "llm:", agents: "acp:" };

/** `base` with the given part taken from `from`. */
function withPart(base: AgentSettings, from: AgentSettings, part: Part): AgentSettings {
  return part === "providers"
    ? { ...base, providers: from.providers, default_provider: from.default_provider }
    : { ...base, acp_agents: from.acp_agents, default_acp_agent: from.default_acp_agent };
}

interface Probe {
  models: AcpModel[];
  agentName: string | null;
}

/** Mirrors the backend rule: a trailing slash or letter case alone is not another endpoint. */
function sameEndpoint(a: string, b: string): boolean {
  const trim = (url: string) => url.trim().replace(/\/+$/, "").toLowerCase();
  return trim(a) === trim(b);
}

/** Settings › Agent & AI: LLM providers (default + failover) and the ACP agents. */
export function AgentAiSettings() {
  const [view, setView] = useState<AgentSettingsView | null>(null);
  const [draft, setDraft] = useState<AgentSettings>(EMPTY);
  /** Secret slots edited since the last save; an empty value clears the saved one. */
  const [secrets, setSecrets] = useState<Record<string, string>>({});
  const [dirty, setDirty] = useState(CLEAN);
  const [saving, setSaving] = useState<Part | null>(null);
  const [breakers, setBreakers] = useState<BreakerStatusItem[]>([]);
  const [probes, setProbes] = useState<Record<string, Probe>>({});
  const [probing, setProbing] = useState<string | null>(null);
  /** Name of the variable being added, per agent. */
  const [newEnv, setNewEnv] = useState<Record<string, string>>({});

  const apply = useCallback((next: AgentSettingsView) => {
    setView(next);
    setDraft(next.settings);
    setSecrets({});
    setDirty(CLEAN);
    void invokeNative<BreakerStatusItem[]>("list_llm_breaker_status", {
      profileIds: next.settings.providers.map((p) => p.id),
    })
      .then((rows) => setBreakers(rows ?? []))
      .catch(() => setBreakers([]));
  }, []);

  useEffect(() => {
    void loadAgentSettings()
      .then((loaded) => loaded && apply(loaded))
      .catch((err: unknown) => notify(`Agent settings failed to load: ${String(err)}`, "error"));
  }, [apply]);

  const edit = (part: Part, next: (prev: AgentSettings) => AgentSettings) => {
    setDraft(next);
    setDirty((prev) => ({ ...prev, [part]: true }));
  };
  const editSecret = (slot: string, value: string) => {
    setSecrets((prev) => ({ ...prev, [slot]: value }));
    const part: Part = slot.startsWith(SECRET_PREFIX.providers) ? "providers" : "agents";
    setDirty((prev) => ({ ...prev, [part]: true }));
  };
  const updateProvider = (index: number, patch: Partial<LlmProvider>) =>
    edit("providers", (prev) => ({
      ...prev,
      providers: prev.providers.map((p, i) => (i === index ? { ...p, ...patch } : p)),
    }));
  const updateAgent = (index: number, patch: Partial<AcpAgentConfig>) =>
    edit("agents", (prev) => ({
      ...prev,
      acp_agents: prev.acp_agents.map((a, i) => (i === index ? { ...a, ...patch } : a)),
    }));

  /** Saves one card: its part of the draft on top of what is saved, and only its secrets. */
  const save = async (part: Part): Promise<boolean> => {
    if (!view) {
      notify("Agent settings are saved by the Penta desktop app.");
      return false;
    }
    const prefix = SECRET_PREFIX[part];
    const ownSecrets = Object.fromEntries(
      Object.entries(secrets).filter(([slot]) => slot.startsWith(prefix)),
    );
    setSaving(part);
    try {
      const next = await saveAgentSettings(withPart(view.settings, draft, part), ownSecrets);
      if (!next) {
        notify("Agent settings are saved by the Penta desktop app.");
        return false;
      }
      // The other card keeps its unsaved edits.
      setView(next);
      setDraft((prev) => withPart(prev, next.settings, part));
      setSecrets((prev) =>
        Object.fromEntries(Object.entries(prev).filter(([slot]) => !slot.startsWith(prefix))),
      );
      setDirty((prev) => ({ ...prev, [part]: false }));
      notify(part === "providers" ? "Saved LLM providers." : "Saved ACP agents.");
      return true;
    } catch (err) {
      notify(`Not saved: ${String(err)}`, "error");
      return false;
    } finally {
      setSaving(null);
    }
  };

  const probe = async (agent: AcpAgentConfig) => {
    if (dirty.agents && !(await save("agents"))) {
      return;
    }
    setProbing(agent.id);
    try {
      const result = await invokeNative<{
        agent_name: string | null;
        models: AcpModel[];
        current_model: string | null;
      }>("acp_probe_agent", { agentId: agent.id });
      if (result) {
        setProbes((prev) => ({
          ...prev,
          [agent.id]: { models: result.models, agentName: result.agent_name },
        }));
        notify(
          `${result.agent_name ?? agent.name} answered${
            result.models.length > 0 ? ` with ${result.models.length} models` : ""
          }.`,
        );
      }
    } catch (err) {
      notify(String(err), "error");
    } finally {
      setProbing(null);
    }
  };

  const addProvider = () =>
    edit("providers", (prev) => {
      // Saved ids stay taken until the save that removes them: a reused id would inherit the
      // removed provider's stored key.
      const id = uniqueId(
        "provider",
        [...prev.providers, ...(view?.settings.providers ?? [])].map((p) => p.id),
      );
      return {
        ...prev,
        providers: [
          ...prev.providers,
          {
            id,
            name: "OpenAI compatible",
            kind: "openai",
            base_url: DEFAULT_ENDPOINTS.openai,
            model: "gpt-4o",
            fallback: false,
          },
        ],
        default_provider: prev.default_provider || id,
      };
    });

  const addAgent = (agent: AcpAgentConfig) =>
    edit("agents", (prev) => ({
      ...prev,
      acp_agents: [...prev.acp_agents, agent],
      default_acp_agent: prev.default_acp_agent || agent.id,
    }));

  const takenAgentIds = [...draft.acp_agents, ...(view?.settings.acp_agents ?? [])].map(
    (a) => a.id,
  );
  const configuredCommands = new Set(draft.acp_agents.map((a) => a.command));
  const suggestions = (view?.detected ?? []).filter(
    (d) =>
      !draft.acp_agents.some((a) => a.id === d.preset) && !configuredCommands.has(d.command ?? ""),
  );
  const saveRow = (part: Part, hint: string) => (
    <div className="pro-row">
      <span className="pro-row-hint">{dirty[part] ? "Unsaved changes." : hint}</span>
      <Button
        variant="primary"
        busy={saving === part}
        disabled={!dirty[part] || saving !== null}
        onClick={() => void save(part)}
      >
        Save
      </Button>
    </div>
  );

  return (
    <>
      <section data-settings-section="agent">
        <div className="pro-section-head">
          <h2 className="pro-section-title">LLM providers</h2>
          <p className="pro-section-desc">
            The default provider runs the Autonomous agent, Mentor and /btw. Providers marked
            Failover are tried in list order when it fails (401/402/429/5xx).
          </p>
        </div>
        <div className="pro-card">
          {draft.providers.map((provider, index) => {
            const isDefault = provider.id === draft.default_provider;
            const breaker = breakers.find((b) => b.profile_id === provider.id);
            const keySlot = providerKeySlot(provider.id);
            const savedProvider = view?.settings.providers.find((p) => p.id === provider.id);
            const endpointChanged =
              savedProvider !== undefined &&
              !sameEndpoint(savedProvider.base_url, provider.base_url);
            return (
              <div key={provider.id} className="pro-row pro-row-stack">
                <div className="wb-toolbar-group" style={{ gap: "var(--space-xs)" }}>
                  <TextInput
                    aria-label="Provider name"
                    style={{ width: 180 }}
                    value={provider.name}
                    onChange={(e) => updateProvider(index, { name: e.target.value })}
                  />
                  <Chip
                    variant="pill"
                    pressed={isDefault}
                    onClick={() =>
                      edit("providers", (prev) => ({ ...prev, default_provider: provider.id }))
                    }
                  >
                    {isDefault ? "Default" : "Make default"}
                  </Chip>
                  {breaker?.is_open && (
                    <>
                      <RuneBadge variant="danger">tripped</RuneBadge>
                      <Button
                        size="sm"
                        variant="ghost"
                        icon={<RefreshIcon size={13} />}
                        onClick={() =>
                          void invokeNative("reset_llm_breaker", { profileId: provider.id })
                            .then(() =>
                              setBreakers((prev) =>
                                prev.map((b) =>
                                  b.profile_id === provider.id
                                    ? { ...b, is_open: false, consecutive_failures: 0 }
                                    : b,
                                ),
                              ),
                            )
                            .catch((err: unknown) => notify(String(err), "error"))
                        }
                      >
                        Reset
                      </Button>
                    </>
                  )}
                  <span style={{ flex: 1 }} />
                  {!isDefault && (
                    <span className="wb-toolbar-group">
                      <span className="pro-row-hint">Failover</span>
                      <Switch
                        label={`Use ${provider.name} as failover`}
                        checked={provider.fallback}
                        onChange={(fallback) => updateProvider(index, { fallback })}
                      />
                    </span>
                  )}
                  <IconButton
                    icon={<TrashBinMinimalisticIcon size={13} />}
                    aria-label={`Remove provider ${provider.name}`}
                    disabled={draft.providers.length === 1}
                    onClick={() =>
                      edit("providers", (prev) => {
                        const providers = prev.providers.filter((p) => p.id !== provider.id);
                        return {
                          ...prev,
                          providers,
                          default_provider: isDefault
                            ? (providers[0]?.id ?? "")
                            : prev.default_provider,
                        };
                      })
                    }
                  />
                </div>
                <div
                  className="wb-toolbar-group"
                  style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}
                >
                  <Select
                    label="Provider type"
                    value={provider.kind}
                    options={KIND_OPTIONS}
                    onChange={(kind) =>
                      updateProvider(index, {
                        kind,
                        base_url:
                          provider.base_url === DEFAULT_ENDPOINTS[provider.kind]
                            ? DEFAULT_ENDPOINTS[kind]
                            : provider.base_url,
                      })
                    }
                  />
                  <TextInput
                    aria-label="Model"
                    mono
                    style={{ width: 200 }}
                    value={provider.model}
                    onChange={(e) => updateProvider(index, { model: e.target.value })}
                    placeholder="model id"
                  />
                  <TextInput
                    aria-label="Endpoint URL"
                    mono
                    style={{ flex: 1, minWidth: 240 }}
                    value={provider.base_url}
                    onChange={(e) => updateProvider(index, { base_url: e.target.value })}
                  />
                  <TextInput
                    aria-label={`API key for ${provider.name}`}
                    type="password"
                    style={{ width: 200 }}
                    value={secrets[keySlot] ?? ""}
                    onChange={(e) => editSecret(keySlot, e.target.value)}
                    placeholder={
                      view?.secrets_set.includes(keySlot)
                        ? endpointChanged
                          ? "enter again (endpoint changed)"
                          : "saved (unchanged)"
                        : provider.kind === "ollama"
                          ? "no key needed"
                          : "API key"
                    }
                  />
                </div>
              </div>
            );
          })}
          <div className="pro-row">
            <Button size="sm" icon={<AddIcon size={13} />} onClick={addProvider}>
              Add provider
            </Button>
          </div>
          {saveRow("providers", "API keys are kept in Penta's secret store, not in settings.")}
        </div>
      </section>

      <section data-settings-section="acp">
        <div className="pro-section-head">
          <h2 className="pro-section-title">ACP agents</h2>
          <p className="pro-section-desc">
            Coding agents the ACP Bridge runs over the Agent Client Protocol. They use their own
            sign-in; every tool call they ask for is checked against scope and your approval rules.
          </p>
        </div>
        <div className="pro-card">
          {draft.acp_agents.length === 0 && (
            <div className="pro-row">
              <span className="pro-row-hint">No ACP agent yet. Add a detected one below.</span>
            </div>
          )}
          {draft.acp_agents.map((agent, index) => {
            const isDefault = agent.id === draft.default_acp_agent;
            const models = probes[agent.id]?.models ?? [];
            const savedAgent = view?.settings.acp_agents.find((a) => a.id === agent.id);
            const commandChanged = savedAgent !== undefined && savedAgent.command !== agent.command;
            return (
              <div key={agent.id} className="pro-row pro-row-stack">
                <div className="wb-toolbar-group" style={{ gap: "var(--space-xs)" }}>
                  <TextInput
                    aria-label="Agent name"
                    style={{ width: 180 }}
                    value={agent.name}
                    onChange={(e) => updateAgent(index, { name: e.target.value })}
                  />
                  <Chip
                    variant="pill"
                    pressed={isDefault}
                    onClick={() =>
                      edit("agents", (prev) => ({ ...prev, default_acp_agent: agent.id }))
                    }
                  >
                    {isDefault ? "Default" : "Make default"}
                  </Chip>
                  <span style={{ flex: 1 }} />
                  <Button
                    variant="ghost"
                    icon={<RefreshIcon size={13} />}
                    busy={probing === agent.id}
                    onClick={() => void probe(agent)}
                  >
                    {probing === agent.id ? "Starting…" : "Test & load models"}
                  </Button>
                  <IconButton
                    icon={<TrashBinMinimalisticIcon size={13} />}
                    aria-label={`Remove agent ${agent.name}`}
                    onClick={() =>
                      edit("agents", (prev) => {
                        const agents = prev.acp_agents.filter((a) => a.id !== agent.id);
                        return {
                          ...prev,
                          acp_agents: agents,
                          default_acp_agent: isDefault
                            ? (agents[0]?.id ?? "")
                            : prev.default_acp_agent,
                        };
                      })
                    }
                  />
                </div>
                <div
                  className="wb-toolbar-group"
                  style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}
                >
                  <TextInput
                    aria-label={`Command for ${agent.name}`}
                    mono
                    style={{ flex: 1, minWidth: 260 }}
                    value={agent.command}
                    onChange={(e) => updateAgent(index, { command: e.target.value })}
                    placeholder="omp --mode acp"
                  />
                  {models.length > 0 ? (
                    <Select
                      label={`Model for ${agent.name}`}
                      value={agent.model}
                      options={[
                        { value: "", label: "Agent default" },
                        ...models.map((m) => ({ value: m.id, label: m.name })),
                      ]}
                      onChange={(model) => updateAgent(index, { model })}
                    />
                  ) : (
                    <TextInput
                      aria-label={`Model for ${agent.name}`}
                      mono
                      style={{ width: 200 }}
                      value={agent.model}
                      onChange={(e) => updateAgent(index, { model: e.target.value })}
                      placeholder="agent default model"
                    />
                  )}
                </div>
                {agent.env_names.map((name) => {
                  const slot = agentEnvSlot(agent.id, name);
                  return (
                    <div key={name} className="wb-toolbar-group" style={{ gap: "var(--space-xs)" }}>
                      <code className="penta-inline-code" style={{ minWidth: 160 }}>
                        {name}
                      </code>
                      <TextInput
                        aria-label={`Value of ${name}`}
                        type="password"
                        style={{ flex: 1, minWidth: 180 }}
                        value={secrets[slot] ?? ""}
                        onChange={(e) => editSecret(slot, e.target.value)}
                        placeholder={
                          view?.secrets_set.includes(slot)
                            ? commandChanged
                              ? "enter again (command changed)"
                              : "saved (unchanged)"
                            : "value"
                        }
                      />
                      <IconButton
                        icon={<TrashBinMinimalisticIcon size={13} />}
                        aria-label={`Remove variable ${name}`}
                        onClick={() =>
                          updateAgent(index, {
                            env_names: agent.env_names.filter((n) => n !== name),
                          })
                        }
                      />
                    </div>
                  );
                })}
                <div className="wb-toolbar-group" style={{ gap: "var(--space-xs)" }}>
                  <TextInput
                    aria-label={`New environment variable for ${agent.name}`}
                    mono
                    style={{ width: 200 }}
                    value={newEnv[agent.id] ?? ""}
                    onChange={(e) =>
                      setNewEnv((prev) => ({ ...prev, [agent.id]: e.target.value.trim() }))
                    }
                    placeholder="ANTHROPIC_API_KEY"
                  />
                  <Button
                    variant="ghost"
                    icon={<AddIcon size={13} />}
                    disabled={!newEnv[agent.id] || agent.env_names.includes(newEnv[agent.id] ?? "")}
                    onClick={() => {
                      updateAgent(index, {
                        env_names: [...agent.env_names, newEnv[agent.id] ?? ""],
                      });
                      setNewEnv((prev) => ({ ...prev, [agent.id]: "" }));
                    }}
                  >
                    Add variable
                  </Button>
                </div>
              </div>
            );
          })}
          {suggestions.length > 0 && (
            <div className="pro-row pro-row-stack">
              <div className="pro-row-meta">
                <span className="pro-row-label">Found on this Mac</span>
                <span className="pro-row-hint">
                  Agents on your login PATH; npx adapters download on first start.
                </span>
              </div>
              {suggestions.map((detected) => {
                const agent = agentFromDetected(detected, takenAgentIds);
                return (
                  <div
                    key={detected.preset}
                    className="wb-toolbar-group"
                    style={{ gap: "var(--space-xs)" }}
                  >
                    <span style={{ fontWeight: 500, color: "var(--ink-bright)", minWidth: 120 }}>
                      {detected.name}
                    </span>
                    {detected.command ? (
                      <code className="penta-inline-code">{detected.command}</code>
                    ) : (
                      <span className="pro-row-hint">{detected.install_hint}</span>
                    )}
                    <span style={{ flex: 1 }} />
                    {agent && (
                      <Button
                        size="sm"
                        icon={<AddIcon size={13} />}
                        onClick={() => addAgent(agent)}
                      >
                        Add
                      </Button>
                    )}
                  </div>
                );
              })}
            </div>
          )}
          <div className="pro-row">
            <Button
              size="sm"
              icon={<AddIcon size={13} />}
              onClick={() =>
                addAgent({
                  id: uniqueId("custom-agent", takenAgentIds),
                  name: "Custom agent",
                  command: "",
                  env_names: [],
                  model: "",
                })
              }
            >
              Add custom agent
            </Button>
          </div>
          {saveRow("agents", "Variable values are kept in Penta's secret store, not in settings.")}
        </div>
      </section>
    </>
  );
}
