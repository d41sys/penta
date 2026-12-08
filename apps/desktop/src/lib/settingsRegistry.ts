import type { PaneKind } from "./types";

/** Who a setting belongs to: this installation's user, or the open workspace. */
export type SettingsScope = "user" | "workspace";

/** Top-level blocks of the Settings pane; each `<section>` carries `data-settings-section`. */
export type SettingsSectionId =
  | "appearance"
  | "scope"
  | "vault"
  | "agent"
  | "noise"
  | "llm-alerts"
  | "storage"
  | "rest-api";

export interface SettingsEntry {
  id: string;
  label: string;
  /** Section heading shown as the breadcrumb, and the anchor scrolled to in Settings. */
  section: SettingsSectionId;
  keywords: readonly string[];
  scope: SettingsScope;
  /** Pane that renders the setting; anything other than `settings` opens that pane instead. */
  pane: PaneKind;
}

export const SETTINGS_SECTION_LABELS: Readonly<Record<SettingsSectionId, string>> = {
  appearance: "Appearance",
  scope: "Target scope",
  vault: "Credential vault",
  agent: "Autonomous agent",
  noise: "Noise governor",
  "llm-alerts": "LLM failover & alerts",
  storage: "Workspace & storage",
  "rest-api": "REST API",
};

const entry = (
  id: string,
  label: string,
  section: SettingsSectionId,
  scope: SettingsScope,
  keywords: string,
  pane: PaneKind = "settings",
): SettingsEntry => ({ id, label, section, scope, keywords: keywords.split(" "), pane });

/** Every setting an operator can search for, in the order Settings shows them. */
export const SETTINGS_REGISTRY: readonly SettingsEntry[] = [
  entry("appearance", "Appearance", "appearance", "user", "look ui display"),
  entry("theme", "Theme", "appearance", "user", "dark light mode colour color"),
  entry("accent", "Accent color", "appearance", "user", "colour highlight swatch"),
  entry("layout", "Layout style", "appearance", "user", "chrome window tabs"),
  entry("language", "Language", "appearance", "user", "locale i18n translation"),
  entry("density", "Density", "appearance", "user", "spacing compact comfortable size"),
  entry("corners", "Corners", "appearance", "user", "radius rounded square"),
  entry("terminal-font", "Terminal font size", "appearance", "user", "shell text zoom"),
  entry("terminal-cursor", "Terminal cursor", "appearance", "user", "shell block bar underline"),
  entry("spinner", "Activity spinner", "appearance", "user", "loader animation reasoning"),
  entry("glass", "Glass backdrop", "appearance", "user", "blur transparency translucent"),
  entry("privacy-blur", "Privacy blur", "appearance", "user", "screen share hide secrets"),
  entry("scope", "Target scope", "scope", "workspace", "allow deny hosts in-scope target"),
  entry("scope-allow", "Allowed hosts", "scope", "workspace", "include allow list scope"),
  entry("scope-deny", "Denied hosts", "scope", "workspace", "exclude deny block list scope"),
  entry("scope-loopback", "Allow loopback target", "scope", "workspace", "localhost lab 127"),
  entry(
    "out-of-scope-recording",
    "Record out-of-scope traffic",
    "scope",
    "workspace",
    "history capture drop log",
  ),
  entry("vault", "Credential vault", "vault", "workspace", "secret token role header auth"),
  entry("vault-roles", "Sealed roles", "vault", "workspace", "user role authorization bearer"),
  entry("agent", "Autonomous agent", "agent", "user", "llm provider model ai mentor"),
  entry("agent-endpoint", "LLM endpoint URL", "agent", "user", "provider ollama openai api"),
  entry("agent-api-key", "LLM API key", "agent", "user", "provider secret token"),
  entry("noise", "Noise governor", "noise", "workspace", "rate limit throttle pace"),
  entry("noise-profile", "Noise profile", "noise", "workspace", "rate concurrency requests"),
  entry("approval-rules", "Approval rules", "noise", "workspace", "command allow deny confirm"),
  entry("socks5", "Loopback SOCKS5 proxy", "noise", "workspace", "socks proxy tunnel"),
  entry(
    "asset-intercept-rules",
    "Asset interception rules",
    "noise",
    "workspace",
    "cidr host intercept rule",
  ),
  entry("llm-pool", "LLM failover chain", "llm-alerts", "user", "provider fallback breaker"),
  entry("alerts", "Outbound alert channels", "llm-alerts", "workspace", "slack webhook notify"),
  entry("storage", "Workspace storage", "storage", "workspace", "directory data disk"),
  entry("integrity", "Blob integrity check", "storage", "workspace", "blake3 verify corrupt"),
  entry("archive", "Archive export & restore", "storage", "workspace", "backup zip import"),
  entry("gc", "Compact storage", "storage", "workspace", "garbage collect vacuum cleanup"),
  entry("proxy-listener", "Proxy listener", "storage", "workspace", "port bind address mitm"),
  entry("tls-passthrough", "TLS pass-through", "storage", "workspace", "ssl https bypass"),
  entry("upstream-proxy", "Upstream proxy rules", "storage", "workspace", "chain socks http"),
  entry("ca-cert", "Proxy CA certificate", "storage", "workspace", "certificate trust install"),
  entry(
    "assessment-identity",
    "Assessment User-Agent",
    "storage",
    "workspace",
    "identification header origin",
  ),
  entry("rest-api", "REST API", "rest-api", "user", "http automation integration ci endpoint"),
  entry("rest-api-key", "REST API key", "rest-api", "user", "token secret regenerate header"),
  entry(
    "intercept-rules",
    "Match & replace rules",
    "storage",
    "workspace",
    "intercept rewrite header",
    "intercept",
  ),
  entry(
    "luau-scripts",
    "Luau script library",
    "storage",
    "workspace",
    "extension script hook automation",
    "extensions",
  ),
  entry(
    "custom-checks",
    "Custom YAML checks",
    "storage",
    "workspace",
    "template passive scan extension",
    "extensions",
  ),
];

function tokenScore(token: string, item: SettingsEntry): number {
  const label = item.label.toLowerCase();
  if (label === token) return 100;
  if (label.startsWith(token)) return 80;
  const words = label.split(/[^a-z0-9]+/);
  if (words.some((word) => word.startsWith(token))) return 60;
  if (label.includes(token)) return 40;
  if (item.keywords.some((keyword) => keyword.startsWith(token))) return 30;
  if (item.keywords.some((keyword) => keyword.includes(token))) return 20;
  const section = SETTINGS_SECTION_LABELS[item.section].toLowerCase();
  if (section.includes(token) || item.id.includes(token)) return 10;
  return 0;
}

/**
 * Rank settings for `query`: every whitespace-separated token must match the label, a keyword
 * or the section; label matches outrank keyword matches. Ties keep registry order.
 */
export function searchSettings(
  query: string,
  scope: SettingsScope | "all" = "all",
  registry: readonly SettingsEntry[] = SETTINGS_REGISTRY,
): SettingsEntry[] {
  const tokens = query.toLowerCase().split(/\s+/).filter(Boolean);
  const inScope = registry.filter((item) => scope === "all" || item.scope === scope);
  if (tokens.length === 0) return inScope;
  const scored: Array<{ item: SettingsEntry; score: number; index: number }> = [];
  inScope.forEach((item, index) => {
    let score = 0;
    for (const token of tokens) {
      const s = tokenScore(token, item);
      if (s === 0) return;
      score += s;
    }
    scored.push({ item, score, index });
  });
  scored.sort((a, b) => b.score - a.score || a.index - b.index);
  return scored.map(({ item }) => item);
}

/** Sections of the Settings pane that hold at least one of `entries`. */
export function sectionsOf(entries: readonly SettingsEntry[]): Set<SettingsSectionId> {
  return new Set(entries.filter((e) => e.pane === "settings").map((e) => e.section));
}

export const OPEN_SETTINGS_EVENT = "penta:open-settings";

let pendingSection: SettingsSectionId | null = null;

/**
 * Ask the workbench to show `item`: App opens its pane and Settings scrolls to the section.
 * The section is also kept until Settings mounts, for when the pane is not open yet.
 */
export function openSettingsEntry(item: SettingsEntry): void {
  if (item.pane === "settings") pendingSection = item.section;
  window.dispatchEvent(new CustomEvent<SettingsEntry>(OPEN_SETTINGS_EVENT, { detail: item }));
}

/** The section a deep link asked for, cleared once read. */
export function takePendingSettingsSection(): SettingsSectionId | null {
  const section = pendingSection;
  pendingSection = null;
  return section;
}

export function settingsSectionSelector(section: SettingsSectionId): string {
  return `[data-settings-section="${section}"]`;
}
