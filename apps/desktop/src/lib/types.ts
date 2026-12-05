export type OperatingMode = "manual_copilot" | "guided_learn" | "autonomous" | "acp_agent";
export type ThemeMode = "dark" | "light";
export type PaneKind =
  | "terminal"
  | "history"
  | "intercept"
  | "repeater"
  | "findings"
  | "graph"
  | "agent"
  | "tools"
  | "notes"
  | "settings";

export interface LeafPane {
  id: string;
  kind: PaneKind;
  title: string;
}

export type SplitNode =
  | { type: "leaf"; pane: LeafPane }
  | {
      type: "split";
      id: string;
      direction: "horizontal" | "vertical";
      ratio: number;
      first: SplitNode;
      second: SplitNode;
    };

export interface WorkspaceTab {
  id: string;
  root: SplitNode;
  focusedPaneId: string;
}

export type WorkbenchView = Exclude<PaneKind, "terminal">;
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
  headersJson?: string;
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
  metadata?: string;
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

export interface ApprovalRecord {
  id: string;
  timestamp: number;
  pluginId: string;
  actionSummary: string;
  commandPreview: string;
  risk: ActionRisk;
  decision: "approved" | "denied";
  reason: string;
}

export interface AgentToolTrace {
  id: string;
  timestamp: number;
  kind: string;
  summary: string;
  detail?: string;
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

export interface RoleDiffResponseItem {
  baseline_role: string;
  test_role: string;
  baseline_status: number;
  test_status: number;
  status_match: boolean;
  baseline_len: number;
  test_len: number;
  similarity_ratio: number;
  potential_auth_bypass: boolean;
  baseline_traffic_id: number;
  test_traffic_id: number;
}

export interface RewriteRuleItem {
  id: string;
  name: string;
  enabled: boolean;
  priority: number;
  phase: "request" | "response" | "both";
  matcher: {
    host_regex?: string;
    path_regex?: string;
    method?: string;
    status_code?: number;
  };
  actions: Array<
    | { kind: "set_header"; name: string; value: string }
    | { kind: "remove_header"; name: string }
    | { kind: "replace_body_regex"; pattern: string; replacement: string }
    | { kind: "replace_path_regex"; pattern: string; replacement: string }
    | { kind: "set_status"; code: number }
  >;
}

export interface WsFrameItem {
  id: number;
  traffic_id?: number | null;
  timestamp_ms: number;
  direction: string;
  opcode: string;
  payload_preview: string;
}

export interface VaultRoleItem {
  id: string;
  role: string;
  header_name: string;
}

export interface LlmConfig {
  provider: "openai" | "anthropic" | "ollama";
  baseUrl: string;
  model: string;
  apiKey: string;
}

export interface PolicyDecisionResult {
  decision: "allow" | "require_approval" | "deny";
  reason?: string;
}

export interface PtyOutputEvent {
  session_id: string;
  data: string;
}

export interface PtyEnsurePayload {
  session_id: string;
  replay_utf8: string;
  existed: boolean;
}

export interface WorkspaceInfoPayload {
  workspace_dir: string;
  allow_hosts: string[];
  deny_hosts: string[];
  allow_loopback_lab: boolean;
  proxy_addr: string | null;
  lab_base_url: string | null;
  intercept_enabled: boolean;
  vault_roles: VaultRoleItem[];
}

export type NoiseProfileName = "off" | "quiet" | "balanced" | "aggressive";

export interface NoiseProfileSpecItem {
  profile: NoiseProfileName;
  requests_per_second: number;
  burst: number;
  max_concurrency: number;
  jitter_ms: number;
  backoff_on_429_ms: number;
  prompt_guidance: string;
}

export interface ApprovalRuleItem {
  id: string;
  name: string;
  enabled: boolean;
  match_kind: "string" | "regex" | "argv_prefix";
  pattern: string;
  action: "allow" | "ask" | "deny";
  created_at_ms: number;
}

export type CoverageOutcome =
  | "reported"
  | "no_issue_found"
  | "ruled_out"
  | "not_applicable"
  | "needs_followup";

export interface CoverageEntryItem {
  id: string;
  surface: string;
  risk_area: string;
  outcome: CoverageOutcome;
  evidence: string;
  reason: string;
  updated_at_ms: number;
}

export interface FindingRetestItem {
  id: number;
  finding_id: string;
  timestamp_ms: number;
  verdict: "reproduced" | "fixed" | "inconclusive";
  status_code?: number | null;
  summary: string;
}

export interface KnowledgeEntryItem {
  id: string;
  framework: string;
  title: string;
  summary: string;
  verification_focus: string;
  remediation: string;
  tags: string[];
}

export interface PlaybookSkillItem {
  id: string;
  name: string;
  summary: string;
  category: string;
  builtin: boolean;
  markdown: string;
}

export interface SideQuestionAnswer {
  answer: string;
  used_llm: boolean;
  findings_count: number;
  traffic_count: number;
  coverage_count: number;
}

export interface LlmPoolProfileItem {
  id: string;
  name: string;
  provider: "anthropic" | "open_ai_compatible" | "ollama";
  base_url: string;
  model: string;
  api_key?: string | null;
  enabled: boolean;
  priority: number;
}

export interface BreakerStatusItem {
  profile_id: string;
  consecutive_failures: number;
  trip_count: number;
  open_until_ms: number;
  is_open: boolean;
  last_error?: string | null;
}

export interface AssetEnrichmentItem {
  target_url: string;
  host: string;
  resolved_ips: string[];
  status_code?: number | null;
  title?: string | null;
  server_header?: string | null;
  missing_security_headers: string[];
  nodes_added: number;
  edges_added: number;
}

export interface Socks5StatusItem {
  running: boolean;
  listen_addr?: string | null;
  connections_total: number;
}

export interface RemoteMcpServerItem {
  id: string;
  name: string;
  endpoint_url: string;
  auth_header?: string | null;
  allow_local: boolean;
  enabled: boolean;
}

export interface RemoteMcpProbeItem {
  server_id: string;
  protocol: string;
  tools: Array<{ name: string; description: string }>;
}

export interface AlertChannelItem {
  id: string;
  name: string;
  kind: "slack" | "discord" | "telegram" | "webhook";
  endpoint_url: string;
  min_severity: "critical" | "high" | "medium" | "low";
  enabled: boolean;
}

export interface HypothesisItem {
  id: string;
  hypothesis: string;
  direction: string;
  status: "open" | "closed";
  close_reason: string;
  new_evidence: string;
  reopen_reason: string;
  updated_at_ms: number;
}
