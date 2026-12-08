import { invokeNative } from "./ipc";
import type { TrafficTool } from "./types";

/** One recorded exchange as `list_site_map_rows` returns it. */
export interface SiteMapRow {
  id: number;
  timestamp_ms: number;
  method: string;
  scheme: "http" | "https";
  /** `host:port` as recorded. */
  host: string;
  /** Path with query, as recorded. */
  path: string;
  status_code: number;
  tool: TrafficTool;
  in_scope: boolean;
  findings: number;
}

export type ScopeRuleKind = "include" | "exclude";
export type ScopeProtocol = "any" | "http" | "https";

/** Advanced scope rule, mirrored from `penta_policy::ScopeRuleSpec`. */
export interface ScopeRuleSpec {
  kind: ScopeRuleKind;
  enabled: boolean;
  protocol: ScopeProtocol;
  host: string;
  host_regex: boolean;
  port: number | null;
  /** Regex matched from the start of the URL path; empty matches every path. */
  path: string;
}

export interface ScopeCaptureStatus {
  record_out_of_scope: boolean | null;
  out_of_scope_requests: number;
}

export interface SiteMapNode {
  /** Unique across the tree: origin plus node path. */
  key: string;
  label: string;
  scheme: "http" | "https";
  /** `host:port` of the origin. */
  hostPort: string;
  /** `/` for the origin itself, otherwise `/a/b` without a trailing slash. */
  path: string;
  /** Requests recorded at exactly this path (query ignored), newest first. */
  ownIds: number[];
  /** Requests in this node and every descendant. */
  requestCount: number;
  /** Status of the newest response in the subtree; 0 when none was received. */
  latestStatus: number;
  latestTs: number;
  findings: number;
  /** At least one request in the subtree is in scope. */
  inScope: boolean;
  children: SiteMapNode[];
}

export interface SiteMapFilter {
  text: string;
  hideOutOfScope: boolean;
}

export function splitHostPort(hostPort: string): { hostname: string; port: number | null } {
  const v6 = /^\[([^\]]+)\](?::(\d+))?$/.exec(hostPort);
  if (v6) return { hostname: v6[1] ?? "", port: v6[2] ? Number(v6[2]) : null };
  const at = hostPort.lastIndexOf(":");
  if (at > 0 && hostPort.indexOf(":") === at && /^\d+$/.test(hostPort.slice(at + 1))) {
    return { hostname: hostPort.slice(0, at), port: Number(hostPort.slice(at + 1)) };
  }
  return { hostname: hostPort, port: null };
}

function defaultPort(scheme: "http" | "https"): number {
  return scheme === "https" ? 443 : 80;
}

/** Origin as shown to the operator: the port only when it is not the scheme default. */
export function originLabel(scheme: "http" | "https", hostPort: string): string {
  const { hostname, port } = splitHostPort(hostPort);
  const host = hostname.includes(":") ? `[${hostname}]` : hostname;
  return port === null || port === defaultPort(scheme)
    ? `${scheme}://${host}`
    : `${scheme}://${host}:${port}`;
}

export function nodeUrl(node: Pick<SiteMapNode, "scheme" | "hostPort" | "path">): string {
  return `${originLabel(node.scheme, node.hostPort)}${node.path}`;
}

function pathSegments(path: string): string[] {
  const end = path.search(/[?#]/);
  return (end === -1 ? path : path.slice(0, end)).split("/").filter(Boolean);
}

function rowMatches(row: SiteMapRow, needle: string): boolean {
  if (!needle) return true;
  return (
    `${originLabel(row.scheme, row.host)}${row.path}`.toLowerCase().includes(needle) ||
    row.method.toLowerCase() === needle ||
    String(row.status_code) === needle
  );
}

function newNode(
  scheme: "http" | "https",
  hostPort: string,
  path: string,
  label: string,
): SiteMapNode {
  return {
    key: `${scheme}://${hostPort}${path}`,
    label,
    scheme,
    hostPort,
    path,
    ownIds: [],
    requestCount: 0,
    latestStatus: 0,
    latestTs: Number.NEGATIVE_INFINITY,
    findings: 0,
    inScope: false,
    children: [],
  };
}

function absorb(node: SiteMapNode, row: SiteMapRow): void {
  node.requestCount += 1;
  node.findings += row.findings;
  node.inScope ||= row.in_scope;
  if (row.timestamp_ms > node.latestTs) {
    node.latestTs = row.timestamp_ms;
    node.latestStatus = row.status_code;
  }
}

function sortTree(nodes: SiteMapNode[]): void {
  nodes.sort((a, b) => a.label.localeCompare(b.label));
  for (const node of nodes) {
    node.ownIds.sort((a, b) => b - a);
    sortTree(node.children);
  }
}

/**
 * Build the origin → path tree from recorded exchanges. Rows failing the filter are left
 * out before counting, so counts, statuses and findings describe what the operator sees.
 */
export function buildSiteMap(
  rows: readonly SiteMapRow[],
  filter: SiteMapFilter = { text: "", hideOutOfScope: false },
): SiteMapNode[] {
  const needle = filter.text.trim().toLowerCase();
  const origins = new Map<string, SiteMapNode>();
  const index = new Map<string, Map<string, SiteMapNode>>();
  for (const row of rows) {
    if ((filter.hideOutOfScope && !row.in_scope) || !rowMatches(row, needle)) continue;
    const originKey = `${row.scheme}://${row.host}`;
    let origin = origins.get(originKey);
    if (!origin) {
      origin = newNode(row.scheme, row.host, "/", originLabel(row.scheme, row.host));
      origins.set(originKey, origin);
      index.set(origin.key, new Map());
    }
    absorb(origin, row);
    let node = origin;
    let path = "";
    for (const segment of pathSegments(row.path)) {
      path += `/${segment}`;
      const children = index.get(node.key) ?? new Map<string, SiteMapNode>();
      let child = children.get(segment);
      if (!child) {
        child = newNode(row.scheme, row.host, path, segment);
        children.set(segment, child);
        index.set(child.key, new Map());
        node.children.push(child);
      }
      absorb(child, row);
      node = child;
    }
    node.ownIds.push(row.id);
  }
  const tree = Array.from(origins.values());
  sortTree(tree);
  return tree;
}

/** Every request id in the node's subtree, newest first. */
export function subtreeIds(node: SiteMapNode): number[] {
  const ids: number[] = [];
  const walk = (current: SiteMapNode) => {
    ids.push(...current.ownIds);
    for (const child of current.children) walk(child);
  };
  walk(node);
  return ids.sort((a, b) => b - a);
}

function escapeRegex(text: string): string {
  return text.replace(/[\\^$.*+?()[\]{}|]/g, "\\$&");
}

/** Rule covering the node's origin, or with `withPath` the node's path and everything below it. */
export function scopeRuleForNode(
  node: Pick<SiteMapNode, "scheme" | "hostPort" | "path">,
  kind: ScopeRuleKind,
  withPath: boolean,
): ScopeRuleSpec {
  const { hostname, port } = splitHostPort(node.hostPort);
  return {
    kind,
    enabled: true,
    protocol: node.scheme,
    host: hostname,
    host_regex: false,
    port: port ?? defaultPort(node.scheme),
    path: withPath && node.path !== "/" ? `${escapeRegex(node.path)}(?:/|$)` : "",
  };
}

/** HTTPQL that selects the node's requests in HTTP History. */
export function historyQueryForNode(node: Pick<SiteMapNode, "hostPort" | "path">): string {
  const quote = (value: string) => (value.includes('"') ? `'${value}'` : `"${value}"`);
  const host = `req.host = ${quote(node.hostPort)}`;
  if (node.path === "/" || (node.path.includes('"') && node.path.includes("'"))) return host;
  return `${host} AND req.path = ${quote(node.path)}`;
}

export async function getScopeRules(): Promise<ScopeRuleSpec[]> {
  return (await invokeNative<ScopeRuleSpec[]>("get_scope_rules")) ?? [];
}

export async function saveScopeRules(rules: ScopeRuleSpec[]): Promise<ScopeRuleSpec[]> {
  const saved = await invokeNative<ScopeRuleSpec[]>("set_scope_rules", { rules });
  return saved ?? rules;
}

export async function getScopeCaptureStatus(): Promise<ScopeCaptureStatus | null> {
  return invokeNative<ScopeCaptureStatus>("get_scope_capture_status");
}

export async function setRecordOutOfScope(record: boolean): Promise<void> {
  await invokeNative("set_record_out_of_scope", { record });
}

type CapturePromptListener = () => void;
const capturePromptListeners = new Set<CapturePromptListener>();

/** Mount point for the capture prompt; returns the unsubscribe. */
export function onCapturePrompt(listener: CapturePromptListener): () => void {
  capturePromptListeners.add(listener);
  return () => {
    capturePromptListeners.delete(listener);
  };
}

/**
 * Call after the operator added something to scope. Asks once, while the choice is unset
 * and recorded history holds out-of-scope traffic, whether to stop recording it.
 */
export async function promptOutOfScopeCaptureIfNeeded(): Promise<void> {
  const status = await getScopeCaptureStatus();
  if (!status || status.record_out_of_scope !== null || status.out_of_scope_requests === 0) {
    return;
  }
  for (const listener of capturePromptListeners) listener();
}
