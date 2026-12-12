import type { HeaderLine, RawRequest } from "./rawHttp";

export type OperatingMode = "manual_copilot" | "guided_learn" | "autonomous" | "acp_agent";
export type ThemeMode = "dark" | "light";
export type PaneKind =
  | "terminal"
  | "history"
  | "intercept"
  | "websockets"
  | "repeater"
  | "decoder"
  | "intruder"
  | "comparer"
  | "sequencer"
  | "logger"
  | "sitemap"
  | "scans"
  | "authz"
  | "poc"
  | "organizer"
  | "collaborator"
  | "sessions"
  | "findings"
  | "graph"
  | "agent"
  | "workflows"
  | "protect"
  | "dashboard"
  | "tools"
  | "notes"
  | "settings"
  | "extensions";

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

type ActionRisk = "passive" | "active" | "intrusive";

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

export type TrafficScheme = "http" | "https" | "unknown";
/** Lifecycle of a History row (`penta_core::TrafficState`). */
export type TrafficState = "pending" | "complete" | "failed" | "dropped" | "interrupted";
export type TrafficTool =
  | "proxy"
  | "repeater"
  | "intruder"
  | "scanner"
  | "crawler"
  | "sequencer"
  | "discovery"
  | "import"
  | "agent"
  | "authz"
  | "unknown";

export interface TrafficExchangeItem {
  id: number;
  method: string;
  host: string;
  path: string;
  statusCode: number;
  requestRaw: string;
  responseRaw: string;
  scheme?: TrafficScheme;
  tool?: TrafficTool;
  /** "HTTP/1.1", "HTTP/2", ...; "" when unknown. */
  httpVersion?: string;
  state?: TrafficState;
  /** Why the exchange ended without a normal response; "" otherwise. */
  stateReason?: string;
  requestHeaders?: HeaderLine[];
  /** Request body text; "" when none or binary. */
  requestBody?: string;
  /** Exact stored request body bytes, base64; "" when none. */
  requestBodyB64?: string;
  responseHeaders?: HeaderLine[];
  /** Exact stored response body bytes, base64; "" when none. */
  responseBodyB64?: string;
}

export type TrafficEntry = TrafficExchangeItem;

export type RepeaterRequest = RawRequest;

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

export type PendingInterceptItem = {
  id: number;
  method: string;
  scheme: "http" | "https";
  /** `host:port` */
  host: string;
  path: string;
  headers: HeaderLine[];
  /** Exact held body bytes, base64 (unpacked when the proxy decoded a compressed response). */
  body_b64: string;
  /** The body as text; null when it is binary. */
  body_text: string | null;
  /** Protocol of the held message: the browser's for a request, the upstream's for a response. */
  http_version?: string;
  /** When the proxy held it, Unix milliseconds. */
  held_at_ms: number;
} & (
  | { phase: "request" }
  | {
      phase: "response";
      status_code: number;
      /** The request this response answers, as sent upstream (`method`/`host`/`path` are its). */
      request: HeldRequestItem | null;
    }
);

interface HeldRequestItem {
  headers: HeaderLine[];
  body_b64: string;
  body_text: string | null;
  /** The operator held (and possibly edited) the request before it went upstream. */
  was_held: boolean;
}

export type InterceptResolution =
  /** `intercept_response`: hold the response to this request even when Responses is off. */
  | { action: "forward"; intercept_response?: boolean }
  /** The client gets a 502 page naming Penta Intercept; History records it as dropped. */
  | { action: "drop"; reason: string }
  | {
      action: "modify";
      method?: string;
      path?: string;
      status_code?: number;
      headers: HeaderLine[];
      /** Edited body bytes, base64; null forwards the held bytes unchanged. */
      body_b64: string | null;
      intercept_response?: boolean;
    };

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
  actions: RewriteActionItem[];
}

/** Pattern actions read `pattern` as a regex unless `literal` is set. */
export type RewriteActionItem =
  | { kind: "set_header"; name: string; value: string }
  | { kind: "remove_header"; name: string }
  | { kind: "replace_body_regex"; pattern: string; replacement: string; literal?: boolean }
  | { kind: "replace_path_regex"; pattern: string; replacement: string; literal?: boolean }
  | { kind: "replace_header_regex"; pattern: string; replacement: string; literal?: boolean }
  | { kind: "replace_first_line"; pattern: string; replacement: string; literal?: boolean }
  | { kind: "set_status"; code: number };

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

export interface PtyOutputEvent {
  session_id: string;
  data: string;
}

export interface PtyEnsurePayload {
  session_id: string;
  replay_utf8: string;
  existed: boolean;
  /** The nonce the shell's completion script echoes; null when the session has none. */
  completion_token: string | null;
}

/** How `pty_ensure` starts a new session's shell (ignored when the session already runs). */
export interface PtySpawnOptions {
  /** The Shell setting; empty runs the login shell. */
  shell: string;
  nativePrompt: boolean;
  nativeCompletion: boolean;
  promptBlankLine: boolean;
  promptCollapse: boolean;
  /** The folder the terminal starts in as typed (`~` is home); null uses the workspace folder. */
  cwd: string | null;
}

export interface WorkspaceCatalog {
  current: string;
  recent: { path: string; name: string; opened_at_ms: number }[];
}

export interface WorkspaceInfoPayload {
  workspace_dir: string;
  workspace_name: string;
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
  /** Alert only findings whose vuln class contains one of these (case-insensitive); empty = all. */
  vulnclass_include?: string[];
  /** Never alert findings whose vuln class contains one of these; wins over include. */
  vulnclass_exclude?: string[];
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
    | "html_encode"
    | "html_decode"
    | "base64_encode"
    | "base64_decode"
    | "base64_url_encode"
    | "base64_url_decode"
    | "base32_encode"
    | "base32_decode"
    | "hex_encode"
    | "hex_decode"
    | "ascii_hex_encode"
    | "ascii_hex_decode"
    | "gzip_compress"
    | "gzip_decompress"
    | "deflate_compress"
    | "deflate_decompress"
    | "unicode_escape"
    | "unicode_unescape"
    | "md5"
    | "sha1"
    | "sha256"
    | "sha512"
    | "hmac_sha256";
  secret?: string;
}

/** Raw bytes crossing the native boundary as Base64; `printable` is valid UTF-8 text. */
export interface DecoderBytesItem {
  b64: string;
  len: number;
  printable: boolean;
}

export interface DecoderPipelineItem {
  final_output: DecoderBytesItem;
  steps: Array<{
    step_index: number;
    label: string;
    output: DecoderBytesItem;
    error?: string | null;
  }>;
}

export interface SmartDecodeItem {
  detected: DecoderStepSpec[];
  pipeline: DecoderPipelineItem;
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

type DiffOpItem = "equal" | "removed" | "added";

export interface DiffResultItem {
  added_lines: number;
  removed_lines: number;
  equal_lines: number;
  left_bytes: number;
  right_bytes: number;
  lines: Array<{
    op: DiffOpItem;
    left_line?: number | null;
    right_line?: number | null;
    text: string;
  }>;
}

export interface WordDiffItem {
  added_words: number;
  removed_words: number;
  equal_words: number;
  left_bytes: number;
  right_bytes: number;
  truncated: boolean;
  coarse: boolean;
  spans: Array<{ op: DiffOpItem; text: string }>;
}

export interface ByteDiffItem {
  left_len: number;
  right_len: number;
  equal_bytes: number;
  added_bytes: number;
  removed_bytes: number;
  truncated: boolean;
  coarse: boolean;
  ranges: Array<{ op: DiffOpItem; left_offset: number; right_offset: number; len: number }>;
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
  verdict: string;
  findings: string[];
  alphabet: string;
  bits_per_symbol: number;
  bit_stream_len: number;
  fips: Array<{
    test: "monobit" | "poker" | "runs" | "long_run";
    status: "pass" | "fail" | "insufficient_data";
    statistic: number;
    bounds: string;
    detail: string;
  }>;
  char_positions: Array<{
    position: number;
    present: number;
    distinct: number;
    entropy_bits: number;
    max_bits: number;
    top_char: string;
    top_ratio: number;
  }>;
  bit_positions: Array<{
    bit: number;
    char_position: number;
    observations: number;
    ones_ratio: number;
    expected_ratio: number;
    entropy_bits: number;
    biased: boolean;
  }>;
}

export type TokenLocationSpec =
  | { kind: "cookie"; name: string }
  | { kind: "header"; name: string }
  | { kind: "body_regex"; pattern: string };

export interface SequencerCaptureEvent {
  capture_id: number;
  sent: number;
  tokens: number;
  errors: number;
  token?: string | null;
  error?: string | null;
  done: boolean;
  stopped: boolean;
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
  /** The operator approved a run the approval rules ask about. */
  approved?: boolean;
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

type HoneytokenKind = "generic_canary" | "bearer_token" | "aws_style_key" | "oast_callback_url";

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

interface DataPackEntry {
  id: string;
  name: string;
  summary: string;
  layer: number;
  air_gap_safe: boolean;
}

interface RegistryPluginEntry {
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

interface WorkflowNodeView {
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

interface BenchmarkCheckView {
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

interface CbomAssetView {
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
