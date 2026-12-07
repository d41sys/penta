export type OperatingMode = "manual_copilot" | "guided_learn" | "autonomous" | "acp_agent";
export type ThemeMode = "dark" | "light";
export type PaneKind =
  | "terminal"
  | "history"
  | "intercept"
  | "repeater"
  | "decoder"
  | "intruder"
  | "comparer"
  | "findings"
  | "graph"
  | "agent"
  | "workflows"
  | "protect"
  | "dashboard"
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

export type TrafficEntry = TrafficExchangeItem;

export interface FindingItem {
  id: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low";
  vulnClass: string;
  status: "candidate" | "verified" | "fixed";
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
  kind: "slack" | "discord" | "telegram" | "ding_talk" | "feishu" | "we_com" | "webhook";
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

export interface LuauHookItem {
  id: string;
  name: string;
  phase: "request" | "response";
  enabled: boolean;
  version: number;
  script: string;
  updated_at_ms: number;
}

export interface SseEventItem {
  id: number;
  traffic_id?: number | null;
  timestamp_ms: number;
  event_type: string;
  event_id: string;
  data_preview: string;
}

export interface AssetInterceptRuleItem {
  id: string;
  name: string;
  enabled: boolean;
  match_kind: "host" | "domain_suffix" | "ip" | "cidr";
  pattern: string;
  action: "allow" | "ask" | "block";
  created_at_ms: number;
}

export interface CommandAuditItem {
  id: number;
  timestamp_ms: number;
  command: string;
  risk_score: number;
  risk_reasons: string[];
  decision: string;
  actor: string;
}

export interface AlertDeliveryItem {
  id: number;
  channel_id: string;
  channel_name: string;
  timestamp_ms: number;
  status: string;
  http_status?: number | null;
  latency_ms: number;
  error_text: string;
  payload_json: string;
}

export interface FindingEvidenceItem {
  id: number;
  finding_id: string;
  traffic_id: number;
  poe_level: string;
  note: string;
  created_at_ms: number;
}

export interface FindingTriageItem {
  finding_id: string;
  fingerprint: string;
  poe_level: string;
  triage_status: string;
  verification_note: string;
  updated_at_ms: number;
}

export interface PassiveAlertItem {
  id: number;
  traffic_id?: number | null;
  rule_id: string;
  severity: string;
  title: string;
  host: string;
  path: string;
  evidence: string;
  promoted_finding_id?: string | null;
  created_at_ms: number;
}

export interface SiteMapHostItem {
  host: string;
  total_requests: number;
  endpoints: Array<{
    path: string;
    methods: string[];
    status_codes: number[];
    exchange_count: number;
    latest_traffic_id?: number | null;
  }>;
}

export interface SearchableAssetItem {
  id: string;
  kind: string;
  label: string;
  domain: string;
  ip: string;
  method: string;
  technology: string;
  status_code?: number | null;
  port?: number | null;
}

export interface WorkspaceFileItem {
  path: string;
  is_dir: boolean;
  bytes: number;
}

export interface HostPaceStatsItem {
  host: string;
  requests_total: number;
  throttle_events: number;
  backoff_active: boolean;
}

export interface DecoderStepSpec {
  op:
    | "url_encode"
    | "url_decode"
    | "base64_encode"
    | "base64_decode"
    | "base64_url_encode"
    | "base64_url_decode"
    | "hex_encode"
    | "hex_decode"
    | "html_encode"
    | "html_decode"
    | "unicode_escape"
    | "unicode_unescape"
    | "gzip_base64_compress"
    | "gzip_base64_decompress"
    | "sha256_hex"
    | "hmac_sha256_hex";
  secret?: string;
}

export interface DecoderPipelineItem {
  final_output: string;
  steps: Array<{
    step_index: number;
    label: string;
    output: string;
    error?: string | null;
  }>;
}

export interface JwtInspectionItem {
  valid_structure: boolean;
  algorithm: string;
  header_json: unknown;
  payload_json: unknown;
  signature_b64: string;
  expired?: boolean | null;
  findings: Array<{ severity: string; code: string; message: string }>;
}

export interface IntruderRowItem {
  index: number;
  payloads: string[];
  url: string;
  status_code?: number | null;
  response_bytes: number;
  duration_ms: number;
  traffic_id?: number | null;
  anomaly: boolean;
  error?: string | null;
}

export interface IntruderRunItem {
  total_sent: number;
  baseline_status?: number | null;
  baseline_bytes: number;
  rows: IntruderRowItem[];
}

export interface DiffResultItem {
  added_lines: number;
  removed_lines: number;
  equal_lines: number;
  left_bytes: number;
  right_bytes: number;
  lines: Array<{
    op: "equal" | "removed" | "added";
    left_line?: number | null;
    right_line?: number | null;
    text: string;
  }>;
}

export interface WorkspaceAnalyticsItem {
  traffic_count: number;
  findings_total: number;
  findings_verified: number;
  passive_alerts_count: number;
  coverage_count: number;
  hypotheses_open: number;
  llm_turns_total: number;
  llm_prompt_tokens: number;
  llm_completion_tokens: number;
  command_audits_count: number;
}

export interface LlmTelemetryItem {
  id: number;
  session_id: string;
  turn_index: number;
  timestamp_ms: number;
  provider: string;
  model: string;
  prompt_tokens: number;
  completion_tokens: number;
}

export interface TaskGoalItem {
  id: string;
  title: string;
  constraint_rule: string;
  status: string;
  proof_traffic_id?: number | null;
  proof_note: string;
  updated_at_ms: number;
}

export interface RsiLessonItem {
  id: string;
  title: string;
  lesson: string;
  category: string;
  mode: "off" | "shadow" | "inject";
  evidence_count: number;
  withdrawn: boolean;
  updated_at_ms: number;
}

export interface TrafficAnnotationItem {
  traffic_id: number;
  color: string;
  bookmarked: boolean;
  tags: string[];
  note: string;
  updated_at_ms: number;
}

export interface EntropyReportItem {
  sample_count: number;
  unique_count: number;
  min_length: number;
  max_length: number;
  avg_length: number;
  charset_size: number;
  shannon_bits_per_char: number;
  effective_bits: number;
  monobit_ones_ratio: number;
  grade: string;
  findings: string[];
}

export interface OastStatusItem {
  running: boolean;
  listen_addr?: string | null;
  sample_url?: string | null;
  hits_total: number;
}

export interface OastCallbackItem {
  id: number;
  token: string;
  label: string;
  method: string;
  path: string;
  headers_json: string;
  body_preview: string;
  remote_addr: string;
  timestamp_ms: number;
}

export type SnippetLang = "curl" | "python_requests" | "js_fetch" | "go_net_http" | "httpie";

export interface AuditTemplateItem {
  id: string;
  name: string;
  severity: string;
  enabled: boolean;
  yaml_text: string;
  updated_at_ms: number;
}

export interface TemplateEvalItem {
  template_id: string;
  name: string;
  severity: string;
  matched: boolean;
  evidence: string;
}

export interface SessionCookieItem {
  id: string;
  domain: string;
  path: string;
  name: string;
  value: string;
  secure: boolean;
  http_only: boolean;
  updated_at_ms: number;
}

export interface AuthMacroItem {
  id: string;
  name: string;
  login_method: string;
  login_url: string;
  login_body: string;
  extract_kind: string;
  extract_pattern: string;
  inject_header: string;
  inject_prefix: string;
  enabled: boolean;
  updated_at_ms: number;
}

export interface CustomToolItem {
  id: string;
  name: string;
  description: string;
  kind: "http" | "command";
  schema_json: string;
  template_json: string;
  enabled: boolean;
  updated_at_ms: number;
}

export interface CustomToolDryRunItem {
  kind: string;
  rendered_target: string;
  rendered_body: string;
  policy_decision: string;
  policy_reason: string;
}

export interface CustomToolExecutionRequest {
  tool_name: string;
  arguments?: Record<string, unknown>;
  workspace_path?: string;
}

export interface CustomToolExecutionResult {
  tool_name: string;
  exit_code: number;
  stdout: string;
  stderr: string;
  duration_ms: number;
  truncated: boolean;
}

export interface ArchiveSummaryItem {
  archive_path: string;
  file_count: number;
  total_bytes: number;
  archive_blake3: string;
}

export interface ProxyPoolItem {
  id: string;
  label: string;
  scheme: string;
  address: string;
  enabled: boolean;
  active: boolean;
  last_check_ok: boolean;
  egress_ip: string;
  updated_at_ms: number;
}

export interface AssessmentIdentityItem {
  enabled: boolean;
  engagement_ref: string;
  allowed_origins: string[];
}

export interface StorageGcSummaryItem {
  vacuumed: boolean;
  blob_gc: {
    files_removed: number;
    bytes_freed: number;
    files_retained: number;
    bytes_retained: number;
  };
}

export interface SecretScanHit {
  detector_id: string;
  title: string;
  category: string;
  severity: string;
  confidence: string;
  location: string;
  line: number;
  masked_preview: string;
  fingerprint_blake3: string;
  remediation: string;
}

export interface RedactExportResult {
  redacted: string;
  redacted_count: number;
}

export type HoneytokenKind =
  | "generic_canary"
  | "bearer_token"
  | "aws_style_key"
  | "oast_callback_url";

export interface HoneytokenRecord {
  id: string;
  label: string;
  kind: HoneytokenKind;
  decoy_value: string;
  placement: string;
  created_at_ms: number;
  trigger_count: number;
}

export interface LivingRemediation {
  vuln_class: string;
  standard_refs: string[];
  remediation: string;
  verification_step: string;
}

export interface DomainSuiteMeta {
  id: string;
  name: string;
  summary: string;
  standards: string[];
  workflow_ids: string[];
  default_passive_only: boolean;
}

export interface DataPackEntry {
  id: string;
  name: string;
  summary: string;
  layer: number;
  air_gap_safe: boolean;
}

export interface RegistryPluginEntry {
  id: string;
  name: string;
  version: string;
  summary: string;
  suite: string;
  tier: number;
  risk: ActionRisk;
  capabilities: string[];
  suggest_tech: string[];
  manifest_path: string;
  ephemeral_supported: boolean;
}

export interface PluginRegistryView {
  registry_version: string;
  suites: DomainSuiteMeta[];
  data_packs: DataPackEntry[];
  plugins: RegistryPluginEntry[];
}

export interface WorkflowNodeView {
  id: string;
  kind: string;
  title: string;
  risk: string;
}

export interface WorkflowSpecView {
  id: string;
  name: string;
  suite: string;
  mode: string;
  standards: string[];
  summary: string;
  safety: {
    noise_profile: string;
    passive_only_lock: boolean;
  };
  nodes: WorkflowNodeView[];
}

export interface BenchmarkCheckView {
  id: string;
  name: string;
  passed: boolean;
  detail: string;
  duration_ms: number;
}

export interface BenchmarkReportView {
  total_checks: number;
  passed_checks: number;
  failed_checks: number;
  all_passed: boolean;
  total_duration_ms: number;
  checks: BenchmarkCheckView[];
}

export interface CbomAssetView {
  algorithm: string;
  posture: string;
  fips_target: string;
  location: string;
}

export interface CbomReportView {
  spec_format: string;
  total_crypto_assets: number;
  pqc_ready_count: number;
  quantum_vulnerable_count: number;
  deprecated_weak_count: number;
  assets: CbomAssetView[];
}

// Track 2: Security Code Review Workbench (crates/penta-core/src/code_review.rs)

export type CodeReviewStatus = "unreviewed" | "in_review" | "clean" | "flagged";

export type HotspotCategory =
  | "auth_rbac"
  | "route_handler"
  | "crypto"
  | "sql_sink"
  | "shell_sink"
  | "deserialization"
  | "iac"
  | "dependency"
  | "secret_pattern";

export type DiffLineKind = "context" | "added" | "removed";

export type FileChangeKind = "added" | "modified" | "deleted" | "renamed";

export type CodeReviewAnnotationSeverity = "critical" | "high" | "medium" | "low" | "info";

export interface DiffLine {
  kind: DiffLineKind;
  old_line: number | null;
  new_line: number | null;
  content: string;
}

export interface DiffHunk {
  header: string;
  old_start: number;
  old_count: number;
  new_start: number;
  new_count: number;
  lines: DiffLine[];
}

export interface FileDiff {
  path: string;
  old_path: string | null;
  change_kind: FileChangeKind;
  is_binary: boolean;
  additions: number;
  deletions: number;
  hunks: DiffHunk[];
}

export interface CodeReviewDiff {
  base_ref: string | null;
  head_ref: string | null;
  files: FileDiff[];
  total_additions: number;
  total_deletions: number;
}

export interface SecurityHotspot {
  file_path: string;
  line: number;
  category: HotspotCategory;
  score: number;
  rationale: string;
  snippet: string;
}

export interface HotspotScore {
  file_path: string;
  score: number;
  categories: HotspotCategory[];
  hotspots: SecurityHotspot[];
}

export interface CodeReviewFileRecord {
  file_path: string;
  status: CodeReviewStatus;
  hotspot_score: number;
  hotspot_categories: HotspotCategory[];
  updated_at_ms: number;
}

export interface CodeReviewAnnotationInput {
  id: string | null;
  file_path: string;
  line_start: number;
  line_end: number;
  severity: CodeReviewAnnotationSeverity;
  category: string;
  body: string;
  linked_finding_id: string | null;
}

export interface CodeReviewAnnotationRecord {
  id: string;
  file_path: string;
  line_start: number;
  line_end: number;
  severity: CodeReviewAnnotationSeverity;
  category: string;
  body: string;
  linked_finding_id: string | null;
  created_at_ms: number;
  updated_at_ms: number;
}

export interface CodeReviewCoverageSummary {
  total_files: number;
  unreviewed: number;
  in_review: number;
  clean: number;
  flagged: number;
  total_annotations: number;
  highest_hotspot_score: number;
}

export interface CodeReviewDiffBundle {
  diff: CodeReviewDiff;
  hotspots: HotspotScore[];
}

export interface CodeReviewFileSource {
  file_path: string;
  content: string;
  line_count: number;
}
