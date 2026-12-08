import { invokeNative } from "./ipc";
import { type MessageSelection, registerMessageAction } from "./messageActions";
import { parseHttpUrl, type RawRequest } from "./rawHttp";

export type ScanKind =
  | "crawl"
  | "crawl_and_audit"
  | "browser_crawl"
  | "browser_crawl_and_audit"
  | "audit"
  | "discovery"
  | "api"
  | "desync"
  | "param_discovery";
type ScanState =
  | "crawling"
  | "discovering"
  | "auditing"
  | "paused"
  | "finished"
  | "stopped"
  | "failed";
export type AuditStrategy = "fast" | "balanced" | "thorough";
export type CheckId =
  | "sql_error"
  | "sql_boolean"
  | "sql_time"
  | "xss_reflected"
  | "path_traversal"
  | "command_injection"
  | "template_injection"
  | "open_redirect"
  | "header_injection"
  | "xxe_file"
  | "out_of_band"
  | "cache_poisoning"
  /** Issue from an enabled active custom check; `AuditIssue.customId` names the template. */
  | "custom";
type InsertionKind = "query" | "form" | "json" | "xml" | "cookie" | "header" | "path_segment";

export const CHECKS: Array<{ id: CheckId; label: string }> = [
  { id: "sql_error", label: "SQL injection: database errors" },
  { id: "sql_boolean", label: "SQL injection: boolean conditions" },
  { id: "sql_time", label: "SQL injection: time delays" },
  { id: "xss_reflected", label: "Reflected XSS" },
  { id: "path_traversal", label: "Path traversal / file read" },
  { id: "command_injection", label: "OS command injection" },
  { id: "template_injection", label: "Server-side template injection" },
  { id: "open_redirect", label: "Open redirection" },
  { id: "header_injection", label: "Response header injection" },
  { id: "xxe_file", label: "XML external entities" },
  { id: "out_of_band", label: "Out-of-band callbacks (needs OAST catcher)" },
  { id: "cache_poisoning", label: "Web cache poisoning (unkeyed headers/params)" },
];

interface AuditRequest {
  method: string;
  url: string;
  headers: Record<string, string>;
  body: string;
}

export interface ScanTaskSpec {
  name: string;
  kind: ScanKind;
  seeds: string[];
  trafficIds: number[];
  requests: AuditRequest[];
  crawl: {
    max_depth: number;
    max_pages: number;
    request_timeout_ms: number;
    respect_robots_txt: boolean;
  };
  audit: {
    strategy: AuditStrategy;
    checks: CheckId[];
    test_headers: string[];
    time_delay_secs: number;
    max_requests: number;
  };
  useOast: boolean;
  discovery: {
    wordlist: string[];
    extensions: string[];
    max_depth: number;
    max_requests: number;
    concurrency: number;
  };
  api: {
    spec: string;
    baseUrl: string;
    headers: Record<string, string>;
    includeUnsafeMethods: boolean;
    probeCors: boolean;
    probeGraphql: boolean;
    activeAudit: boolean;
  };
  desync: {
    timeoutMs: number;
    probeClTe: boolean;
    probeTeCl: boolean;
    probeCl0: boolean;
  };
  params: {
    query: boolean;
    headers: boolean;
    body: boolean;
    extraWords: string[];
    batchSize: number;
    maxRequests: number;
  };
  browser: {
    maxPages: number;
    maxDepth: number;
    pageTimeoutMs: number;
    clickElements: boolean;
    domHooks: boolean;
  };
}

export interface ScanTaskSummary {
  id: number;
  name: string;
  kind: ScanKind;
  state: ScanState;
  createdAtMs: number;
  finishedAtMs: number | null;
  pagesCrawled: number;
  pathsFound: number;
  itemsTotal: number;
  itemsDone: number;
  requestsSent: number;
  currentUrl: string | null;
  issueCounts: Record<string, number>;
  error: string | null;
}

export interface AuditIssue {
  check: CheckId;
  title: string;
  severity: string;
  confidence: "certain" | "firm" | "tentative";
  method: string;
  url: string;
  insertion_point: { kind: InsertionKind; name: string; base_value: string; position: number };
  payload: string;
  evidence: string[];
  detail: string;
  traffic_ids: number[];
  finding_id: string | null;
  /** Template id, for issues from custom checks (`check === "custom"`). */
  customId?: string;
}

interface ScanLogLine {
  seq: number;
  timeMs: number;
  level: "debug" | "info" | "warn" | "error" | "issue";
  message: string;
}

export interface ScanTaskDetail {
  summary: ScanTaskSummary;
  spec: ScanTaskSpec;
  log: ScanLogLine[];
  issues: AuditIssue[];
  crawl: { pages_crawled: number; discovered_urls: string[] } | null;
  discovered: DiscoveredPath[];
  endpointFindings: EndpointFinding[];
  browser: BrowserCrawlReport | null;
  params: DiscoveredParam[];
}

export interface BrowserCrawlReport {
  pages: { url: string; title: string; depth: number; links: number }[];
  /** XHR/fetch calls the pages made; `kind` is "XHR", "Fetch" or another initiator. */
  scriptRequests: (AuditRequest & { kind: string; pageUrl: string })[];
  forms: { action: string; method: string; fields: string[] }[];
  domHits: {
    sink: string;
    source: string;
    pageUrl: string;
    value: string;
    unencoded: string;
    stack: string;
  }[];
  skippedOutOfScope: number;
  truncated: boolean;
}

export interface EndpointFinding {
  ruleId: string;
  /** OWASP API Top 10 category (e.g. "API1:2023"), "HTTP request smuggling" or "DOM-based vulnerability". */
  category: string;
  cwe: string;
  severity: (typeof SEVERITIES)[number];
  title: string;
  evidence: string;
  remediation: string;
  method: string;
  url: string;
  trafficId: number | null;
  findingId: string | null;
}

export interface DiscoveredPath {
  url: string;
  status: number;
  length: number;
  is_directory: boolean;
  location: string | null;
  traffic_id: number;
}

export interface DiscoveredParam {
  method: string;
  url: string;
  location: "query" | "header" | "form" | "json";
  name: string;
  reason: "reflected" | "status" | "length";
  detail: string;
  trafficId: number;
}

export type ScanEvent =
  | { kind: "updated"; task: ScanTaskSummary }
  | { kind: "issue"; task_id: number; issue: AuditIssue }
  | { kind: "endpoint_finding"; task_id: number; finding: EndpointFinding }
  | { kind: "removed"; task_id: number };

export const SCAN_EVENT = "penta://scan";
export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
const RUNNING_STATES: ScanState[] = ["crawling", "discovering", "auditing", "paused"];

export function defaultSpec(kind: ScanKind = "crawl_and_audit"): ScanTaskSpec {
  return {
    name: "",
    kind,
    seeds: [],
    trafficIds: [],
    requests: [],
    crawl: { max_depth: 5, max_pages: 200, request_timeout_ms: 10_000, respect_robots_txt: true },
    audit: {
      strategy: "balanced",
      checks: [],
      test_headers: ["User-Agent", "Referer"],
      time_delay_secs: 5,
      max_requests: 5_000,
    },
    useOast: false,
    discovery: { wordlist: [], extensions: [], max_depth: 1, max_requests: 5_000, concurrency: 8 },
    api: {
      spec: "",
      baseUrl: "",
      headers: {},
      includeUnsafeMethods: false,
      probeCors: true,
      probeGraphql: true,
      activeAudit: false,
    },
    desync: { timeoutMs: 8_000, probeClTe: true, probeTeCl: true, probeCl0: true },
    params: {
      query: true,
      headers: true,
      body: true,
      extraWords: [],
      batchSize: 48,
      maxRequests: 3_000,
    },
    browser: {
      maxPages: 50,
      maxDepth: 3,
      pageTimeoutMs: 15_000,
      clickElements: false,
      domHooks: true,
    },
  };
}

/** Why the new-scan form cannot start yet, or null when it can. */
export function scanDraftProblem(spec: ScanTaskSpec, seedCount: number): string | null {
  const selected = spec.trafficIds.length + spec.requests.length;
  if (spec.kind === "api") {
    const baseUrl = spec.api.baseUrl.trim();
    if (baseUrl && !/^https?:\/\/[^/\s]+/i.test(baseUrl)) {
      return "The base URL must start with http:// or https://.";
    }
    return spec.api.spec.trim() || selected > 0
      ? null
      : "Paste or load an API definition, or send requests here from History.";
  }
  if (spec.kind === "audit") return selected > 0 ? null : "Select requests to audit first.";
  if (spec.kind === "desync") {
    if (selected === 0) return "Select requests to scan first.";
    if (!(spec.desync.timeoutMs >= 1_000)) return "The timeout must be at least 1000 ms.";
    const { probeClTe, probeTeCl, probeCl0 } = spec.desync;
    return probeClTe || probeTeCl || probeCl0 ? null : "Pick at least one probe.";
  }
  if (spec.kind === "param_discovery") {
    if (selected === 0) return "Select requests to scan first.";
    const { query, headers, body, batchSize, maxRequests } = spec.params;
    if (!(query || headers || body)) return "Pick at least one place to guess parameters in.";
    if (!(batchSize >= 1 && batchSize <= 128)) return "The batch size must be between 1 and 128.";
    if (!(maxRequests >= 1 && maxRequests <= 20_000)) {
      return "Max requests must be between 1 and 20000.";
    }
    return null;
  }
  return seedCount > 0 ? null : "Add at least one http(s) URL.";
}

const API_SPEC_MAX_BYTES = 2 * 1024 * 1024;
export const API_SPEC_EXTENSIONS = [".json", ".yaml", ".yml", ".graphql"];

/** Why a picked API definition file cannot be loaded, or null when it can. */
export function apiSpecFileProblem(file: { name: string; size: number }): string | null {
  const name = file.name.toLowerCase();
  if (!API_SPEC_EXTENSIONS.some((ext) => name.endsWith(ext))) {
    return `${file.name} is not a .json, .yaml, .yml or .graphql file.`;
  }
  if (file.size > API_SPEC_MAX_BYTES) {
    return `${file.name} is larger than 2 MiB.`;
  }
  return null;
}

/** Appends a live API finding unless the list already has the same one (a reload can race the event). */
export function appendEndpointFinding(
  findings: EndpointFinding[],
  finding: EndpointFinding,
): EndpointFinding[] {
  const duplicate = findings.some(
    (known) =>
      known.ruleId === finding.ruleId &&
      known.method === finding.method &&
      known.url === finding.url &&
      known.evidence === finding.evidence,
  );
  return duplicate ? findings : [...findings, finding];
}

/** One URL per line (or comma separated); drops anything that is not http(s) and duplicates. */
export function parseSeeds(text: string): { seeds: string[]; rejected: string[] } {
  const seeds: string[] = [];
  const rejected: string[] = [];
  const seen = new Set<string>();
  for (const raw of text.split(/[\n,]/)) {
    const entry = raw.trim();
    if (!entry) continue;
    let url: URL;
    try {
      url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(entry) ? entry : `https://${entry}`);
    } catch {
      rejected.push(entry);
      continue;
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      rejected.push(entry);
      continue;
    }
    const normalized = url.toString();
    if (!seen.has(normalized)) {
      seen.add(normalized);
      seeds.push(normalized);
    }
  }
  return { seeds, rejected };
}

export function isRunning(task: ScanTaskSummary): boolean {
  return RUNNING_STATES.includes(task.state);
}

export function progressPercent(task: ScanTaskSummary): number {
  if (!isRunning(task)) return 100;
  if (task.itemsTotal === 0) return 0;
  return Math.min(100, Math.round((task.itemsDone / task.itemsTotal) * 100));
}

export function issueTotal(task: ScanTaskSummary): number {
  return Object.values(task.issueCounts).reduce((sum, n) => sum + n, 0);
}

export function filterTasks(
  tasks: ScanTaskSummary[],
  text: string,
  state: "all" | "running" | "done",
): ScanTaskSummary[] {
  const needle = text.trim().toLowerCase();
  return tasks.filter((task) => {
    if (state === "running" && !isRunning(task)) return false;
    if (state === "done" && isRunning(task)) return false;
    if (!needle) return true;
    return (
      task.name.toLowerCase().includes(needle) ||
      task.kind.replace(/_/g, " ").includes(needle) ||
      task.state.includes(needle)
    );
  });
}

/** Keep the newest summary per task id, newest task first. */
export function upsertTask(tasks: ScanTaskSummary[], next: ScanTaskSummary): ScanTaskSummary[] {
  const rest = tasks.filter((task) => task.id !== next.id);
  return [next, ...rest].sort((a, b) => b.id - a.id);
}

function toAuditRequest(request: RawRequest): AuditRequest {
  return { method: request.method, url: request.url, headers: request.headers, body: request.body };
}

function acceptsRequest(selection: MessageSelection): boolean {
  return (
    !selection.analysisOnly &&
    (selection.ref.kind === "traffic" ||
      (selection.ref.kind === "raw" && selection.side === "request"))
  );
}

function seedSelection(draft: ScanTaskSpec, selection: MessageSelection, request?: RawRequest) {
  if (selection.ref.kind === "traffic") draft.trafficIds = [selection.ref.id];
  else if (request) draft.requests = [toAuditRequest(request)];
}

export const startScanTask = (spec: ScanTaskSpec) =>
  invokeNative<number>("start_scan_task", { spec });
export const listScanTasks = () => invokeNative<ScanTaskSummary[]>("list_scan_tasks");
export const getScanTask = (taskId: number) =>
  invokeNative<ScanTaskDetail | null>("get_scan_task", { taskId });
export const controlScanTask = (taskId: number | null, action: "pause" | "resume" | "stop") =>
  invokeNative<void>("control_scan_task", { taskId, action });
export const renameScanTask = (taskId: number, name: string) =>
  invokeNative<void>("rename_scan_task", { taskId, name });
export const deleteScanTask = (taskId: number) =>
  invokeNative<void>("delete_scan_task", { taskId });
export const rerunScanTask = (taskId: number) =>
  invokeNative<number>("rerun_scan_task", { taskId });

// A draft handed from a message action to the Scans pane (which may not be mounted yet).
let pendingDraft: ScanTaskSpec | null = null;
const draftListeners = new Set<(draft: ScanTaskSpec) => void>();

export function takePendingScanDraft(): ScanTaskSpec | null {
  const draft = pendingDraft;
  pendingDraft = null;
  return draft;
}

export function onScanDraft(listener: (draft: ScanTaskSpec) => void): () => void {
  draftListeners.add(listener);
  return () => draftListeners.delete(listener);
}

function offerDraft(draft: ScanTaskSpec) {
  if (draftListeners.size === 0) {
    pendingDraft = draft;
    return;
  }
  for (const listener of draftListeners) listener(draft);
}

/** "Scan this request": opens the Scans pane with an audit draft for the selected message. */
export function registerScanMessageAction(openScans: () => void): () => void {
  return registerMessageAction({
    id: "scanner",
    label: "Active scan…",
    group: "send",
    accepts: acceptsRequest,
    run: (selection, message) => {
      const draft = defaultSpec("audit");
      draft.name = `Audit ${message.url}`;
      seedSelection(draft, selection, message.request);
      offerDraft(draft);
      openScans();
    },
  });
}

/** "API scan": opens the Scans pane with an API scan draft seeded with the selected request. */
export function registerApiScanMessageAction(openScans: () => void): () => void {
  return registerMessageAction({
    id: "api_scan",
    label: "API scan…",
    group: "send",
    accepts: acceptsRequest,
    run: (selection, message) => {
      const draft = defaultSpec("api");
      draft.name = `API scan ${message.url}`;
      const url = parseHttpUrl(message.url);
      if (url) draft.api.baseUrl = url.origin;
      seedSelection(draft, selection, message.request);
      offerDraft(draft);
      openScans();
    },
  });
}

/** "Scan for request smuggling": opens the Scans pane with a desync draft for the selected request. */
export function registerDesyncScanMessageAction(openScans: () => void): () => void {
  return registerMessageAction({
    id: "desync_scan",
    label: "Scan for request smuggling…",
    group: "send",
    accepts: acceptsRequest,
    run: (selection, message) => {
      const draft = defaultSpec("desync");
      draft.name = `Smuggling ${message.url}`;
      seedSelection(draft, selection, message.request);
      offerDraft(draft);
      openScans();
    },
  });
}

/** "Guess hidden parameters": opens the Scans pane with a parameter discovery draft. */
export function registerParamDiscoveryMessageAction(openScans: () => void): () => void {
  return registerMessageAction({
    id: "param_discovery",
    label: "Guess hidden parameters…",
    group: "send",
    accepts: acceptsRequest,
    run: (selection, message) => {
      const draft = defaultSpec("param_discovery");
      draft.name = `Parameters ${message.url}`;
      seedSelection(draft, selection, message.request);
      offerDraft(draft);
      openScans();
    },
  });
}

export interface EvidenceSnippet {
  before: string;
  match: string;
  after: string;
}

/** Each evidence string's first occurrence in `text`, with up to `radius` characters of context. */
export function evidenceSnippets(text: string, evidence: string[], radius = 80): EvidenceSnippet[] {
  const snippets: EvidenceSnippet[] = [];
  for (const needle of evidence) {
    if (!needle) continue;
    const at = text.indexOf(needle);
    if (at < 0) continue;
    const start = Math.max(0, at - radius);
    const end = Math.min(text.length, at + needle.length + radius);
    snippets.push({
      before: (start > 0 ? "…" : "") + text.slice(start, at),
      match: needle,
      after: text.slice(at + needle.length, end) + (end < text.length ? "…" : ""),
    });
  }
  return snippets;
}
