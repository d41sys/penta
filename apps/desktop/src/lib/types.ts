export type OperatingMode = "manual_copilot" | "guided_learn" | "autonomous" | "acp_agent";
export type CenterTab = "split" | "graph" | "traffic" | "findings";
export type AcpProvider = "claude_code" | "codex" | "github_copilot";
export type ActionRisk = "passive" | "active" | "intrusive";

export interface PluginItem {
  id: string;
  name: string;
  version: string;
  summary: string;
  tier: 1 | 2;
  risk: ActionRisk;
  capabilities: string[];
  guideMarkdown: string;
  installed: boolean;
  ephemeralSupported: boolean;
}

export interface TrafficExchangeItem {
  id: number;
  method: string;
  host: string;
  path: string;
  statusCode: number;
  requestRaw: string;
  responseRaw: string;
}

export interface FindingItem {
  id: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low";
  vulnClass: string;
  status: "candidate" | "verified";
  assetId: string;
  summary: string;
  pocCurl: string;
}

export interface MentorCardItem {
  conceptKey: string;
  title: string;
  asvsRef: string;
  what: string;
  whyNow: string;
  tryInTerminal?: string;
}

export interface GraphNodeData {
  id: string;
  label: string;
  kind: string;
  focal?: boolean;
}

export interface GraphEdgeData {
  id: string;
  source: string;
  target: string;
  label: string;
}

export interface PendingApproval {
  pluginId: string;
  actionSummary: string;
  commandPreview: string;
  risk: ActionRisk;
  reason: string;
}

export interface PendingInterceptItem {
  id: number;
  phase: "request" | "response";
  method: string;
  host: string;
  path: string;
  status_code?: number;
  headers: Record<string, string>;
  body_utf8: string;
}

export interface ReplayResponseItem {
  traffic_id: number;
  status_code: number;
  headers: Record<string, string>;
  body_utf8: string;
  duration_ms: number;
}
