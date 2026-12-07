import type { PluginItem } from "./types";

export function formatScopeBadge(hosts: readonly string[]): string {
  const cleaned = hosts.map((host) => host.trim()).filter(Boolean);
  if (cleaned.length === 0) {
    return "Scope: Locked (fail-closed)";
  }
  return `Scope: ${cleaned.join(", ")}`;
}

export function requiresApprovalForPlugin(plugin: Pick<PluginItem, "risk">): boolean {
  return plugin.risk === "intrusive";
}

export function suggestPluginsForCapability(
  plugins: readonly PluginItem[],
  capability: string,
): PluginItem[] {
  const needle = capability.trim().toLowerCase();
  if (!needle) {
    return [];
  }
  return plugins.filter((p) => p.capabilities.some((cap) => cap.trim().toLowerCase() === needle));
}
