/** Slices of workspace state the App keeps loaded and refreshes as the backend reports changes. */
export type LiveTarget =
  | "info"
  | "traffic"
  | "findings"
  | "intercepts"
  | "graphs"
  | "mentor"
  | "rules"
  | "ws";

export const ALL_LIVE_TARGETS: ReadonlySet<LiveTarget> = new Set<LiveTarget>([
  "info",
  "traffic",
  "findings",
  "intercepts",
  "graphs",
  "mentor",
  "rules",
  "ws",
]);

const AGENT_WORK: readonly LiveTarget[] = ["findings", "graphs"];

/**
 * What an event of this kind (`EventKind`, snake_case) can have changed. Kinds that change none
 * of the App-wide state (terminal, secrets, approvals) map to nothing.
 */
const TARGETS_BY_KIND: Record<string, readonly LiveTarget[]> = {
  traffic_exchange_captured: ["traffic", "mentor"],
  traffic_intercept_paused: ["intercepts"],
  traffic_intercept_resolved: ["intercepts"],
  web_socket_frame_captured: ["ws"],
  asset_discovered: ["graphs"],
  asset_updated: ["graphs"],
  plugin_suggested: ["mentor"],
  finding_candidate: ["findings", "graphs"],
  finding_verified: ["findings", "graphs", "mentor"],
  plugin_executed: AGENT_WORK,
  agent_tool_invoked: AGENT_WORK,
  agent_turn_completed: AGENT_WORK,
  workflow_started: AGENT_WORK,
  workflow_node_completed: AGENT_WORK,
  workflow_paused_for_approval: AGENT_WORK,
  workflow_completed: AGENT_WORK,
  workflow_cleanup_finished: AGENT_WORK,
  baseline_delta_detected: AGENT_WORK,
};

export function liveTargetsForEvent(kind: string | undefined): readonly LiveTarget[] {
  return (kind && TARGETS_BY_KIND[kind]) || [];
}

/**
 * Put freshly loaded exchanges in front of the cached ones (newest id first), replacing cached
 * copies of the same id, and keep at most `cap`.
 */
export function mergeExchanges<T extends { id: number }>(prev: T[], fresh: T[], cap: number): T[] {
  if (fresh.length === 0) return prev;
  const ids = new Set(fresh.map((e) => e.id));
  const merged = [...fresh, ...prev.filter((e) => !ids.has(e.id))];
  merged.sort((a, b) => b.id - a.id);
  return merged.slice(0, cap);
}
