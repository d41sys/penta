import { useEffect, useSyncExternalStore } from "react";
import { invokeNative } from "./ipc";
import type { LlmConfig } from "./types";

/** Settings → Agent & AI, as `agent_settings.rs` stores them (keys live in a separate vault). */
export type LlmKind = LlmConfig["provider"];

export interface LlmProvider {
  id: string;
  name: string;
  kind: LlmKind;
  base_url: string;
  model: string;
  /** Tried, in list order, when the default provider fails. */
  fallback: boolean;
}

export interface AcpAgentConfig {
  id: string;
  name: string;
  /** Command line, split without a shell. */
  command: string;
  env_names: string[];
  /** Model new sessions switch to; empty keeps the agent's default. */
  model: string;
}

export interface AgentSettings {
  providers: LlmProvider[];
  default_provider: string;
  acp_agents: AcpAgentConfig[];
  default_acp_agent: string;
}

export interface DetectedAgent {
  preset: string;
  name: string;
  command: string | null;
  path: string | null;
  install_hint: string;
}

export interface AgentSettingsView {
  settings: AgentSettings;
  /** Secret slots holding a value: `llm:<provider>` and `acp:<agent>:<NAME>`. */
  secrets_set: string[];
  detected: DetectedAgent[];
}

export const providerKeySlot = (id: string): string => `llm:${id}`;
export const agentEnvSlot = (agent: string, name: string): string => `acp:${agent}:${name}`;

export const DEFAULT_ENDPOINTS: Record<LlmKind, string> = {
  openai: "https://api.openai.com/v1/chat/completions",
  anthropic: "https://api.anthropic.com/v1/messages",
  ollama: "http://127.0.0.1:11434/v1/chat/completions",
};

/** An id from `name` that none of `taken` uses. */
export function uniqueId(name: string, taken: readonly string[]): string {
  const base =
    name
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "") || "item";
  let id = base;
  for (let n = 2; taken.includes(id); n += 1) {
    id = `${base}-${n}`;
  }
  return id;
}

/** An agent entry for a detected preset; `null` when nothing runnable was found. */
export function agentFromDetected(
  detected: DetectedAgent,
  taken: readonly string[],
): AcpAgentConfig | null {
  if (!detected.command) {
    return null;
  }
  return {
    id: taken.includes(detected.preset) ? uniqueId(detected.name, taken) : detected.preset,
    name: detected.name,
    command: detected.command,
    env_names: [],
    model: "",
  };
}

export function loadAgentSettings(): Promise<AgentSettingsView | null> {
  return invokeNative<AgentSettingsView>("get_agent_settings");
}

/** Save; `secretUpdates` maps a slot to its new value, an empty value clears it. */
export async function saveAgentSettings(
  settings: AgentSettings,
  secretUpdates: Record<string, string>,
): Promise<AgentSettingsView | null> {
  const view = await invokeNative<AgentSettingsView>("save_agent_settings", {
    settings,
    secretUpdates,
  });
  await refreshLlmConfig();
  return view;
}

/** What the agent panes use before the saved default loads (and outside the desktop app). */
const LOCAL_OLLAMA: LlmConfig = {
  provider: "ollama",
  baseUrl: DEFAULT_ENDPOINTS.ollama,
  model: "llama3.1",
  apiKey: "",
};

let llmConfig: LlmConfig = LOCAL_OLLAMA;
let llmLoadStarted = false;
const listeners = new Set<() => void>();

/** Reload the default provider (key included, kept in memory only). */
async function refreshLlmConfig(): Promise<void> {
  const loaded = await invokeNative<LlmConfig | null>("get_default_llm_config");
  if (loaded) {
    llmConfig = loaded;
    for (const listener of listeners) {
      listener();
    }
  }
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

/** The default LLM provider from Settings → Agent & AI. */
export function useLlmConfig(): LlmConfig {
  useEffect(() => {
    if (llmLoadStarted) return;
    llmLoadStarted = true;
    refreshLlmConfig().catch(() => {
      llmLoadStarted = false;
    });
  }, []);
  return useSyncExternalStore(
    subscribe,
    () => llmConfig,
    () => llmConfig,
  );
}
