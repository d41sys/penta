import type { PluginItem } from "./types";

export function formatScopeBadge(hosts: readonly string[]): string {
  if (hosts.length === 0) {
    return "Scope: Locked (fail-closed)";
  }
  return `Scope: ${hosts.join(", ")}`;
}

export function requiresApprovalForPlugin(plugin: Pick<PluginItem, "risk">): boolean {
  return plugin.risk === "intrusive";
}

export function suggestPluginsForCapability(
  plugins: readonly PluginItem[],
  capability: string,
): PluginItem[] {
  const needle = capability.trim().toLowerCase();
  return plugins.filter((p) => p.capabilities.some((cap) => cap.toLowerCase() === needle));
}
