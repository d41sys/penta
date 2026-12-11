/** Intercept rule model shared with the native proxy, plus pure helpers for the rules editor. */

import { type HeaderLine, parseHttpUrl } from "./rawHttp";

type InterceptRuleAction = "include" | "exclude";
type InterceptRuleScope = "request" | "response" | "both";
export type QuickExclusion = "host" | "extension";
type InterceptOutcome = "forwarded" | "edited" | "dropped" | "client_gone";

export interface InterceptRule {
  id: string;
  enabled: boolean;
  action: InterceptRuleAction;
  applies_to: InterceptRuleScope;
  host_regex: string | null;
  methods: string[];
  path_regex: string | null;
  extensions: string[];
  has_params: boolean | null;
  content_type_regex: string | null;
  status_codes: string | null;
  only_in_scope: boolean;
  /** Response only: whether the operator held the request of this exchange. */
  request_intercepted: boolean | null;
}

export interface InterceptDecision {
  intercept_id: number;
  timestamp_ms: number;
  phase: "request" | "response";
  method: string;
  host: string;
  path: string;
  status_code: number | null;
  outcome: InterceptOutcome;
  automatic_reason: string | null;
}

export interface InterceptState {
  proxy_running: boolean;
  /** The master switch; the phase settings only hold messages while it is on. */
  enabled: boolean;
  /** Phase settings, kept while the master switch is off. */
  requests_enabled: boolean;
  responses_enabled: boolean;
  /** Out-of-scope messages pass without holding, before any rule runs. */
  in_scope_only: boolean;
  rules: InterceptRule[];
  history: InterceptDecision[];
  /** Messages forwarded without holding because the queue was full, since the proxy started. */
  queue_full_forwarded: number;
}

/** What intercept holds right now, for the pane header and the toggle toast. */
export function interceptSummary(
  enabled: boolean,
  phases: { requests: boolean; responses: boolean },
): string {
  if (!enabled) return "Intercept off";
  const held = [phases.requests && "requests", phases.responses && "responses"].filter(Boolean);
  return held.length > 0
    ? `Intercept on: ${held.join(" + ")}`
    : "Intercept on: only responses you ask for";
}

/** Editable text form of a rule; lists are comma-separated. */
export interface InterceptRuleDraft {
  action: InterceptRuleAction;
  appliesTo: InterceptRuleScope;
  hostRegex: string;
  methods: string;
  pathRegex: string;
  extensions: string;
  hasParams: "any" | "yes" | "no";
  contentTypeRegex: string;
  statusCodes: string;
  onlyInScope: boolean;
  requestIntercepted: "any" | "yes" | "no";
}

export const EMPTY_RULE_DRAFT: InterceptRuleDraft = {
  action: "include",
  appliesTo: "both",
  hostRegex: "",
  methods: "",
  pathRegex: "",
  extensions: "",
  hasParams: "any",
  contentTypeRegex: "",
  statusCodes: "",
  onlyInScope: false,
  requestIntercepted: "any",
};

const blankToNull = (value: string): string | null => value.trim() || null;

const splitList = (value: string): string[] =>
  value
    .split(/[\s,]+/)
    .map((v) => v.trim())
    .filter(Boolean);

export function ruleFromDraft(
  draft: InterceptRuleDraft,
  id: string,
  enabled = true,
): InterceptRule {
  return {
    id,
    enabled,
    action: draft.action,
    applies_to: draft.appliesTo,
    host_regex: blankToNull(draft.hostRegex),
    methods: splitList(draft.methods).map((m) => m.toUpperCase()),
    path_regex: blankToNull(draft.pathRegex),
    extensions: splitList(draft.extensions).map((e) => e.replace(/^\.+/, "").toLowerCase()),
    has_params: draft.hasParams === "any" ? null : draft.hasParams === "yes",
    content_type_regex: blankToNull(draft.contentTypeRegex),
    status_codes: blankToNull(draft.statusCodes),
    only_in_scope: draft.onlyInScope,
    request_intercepted:
      draft.requestIntercepted === "any" ? null : draft.requestIntercepted === "yes",
  };
}

export function draftFromRule(rule: InterceptRule): InterceptRuleDraft {
  return {
    action: rule.action,
    appliesTo: rule.applies_to,
    hostRegex: rule.host_regex ?? "",
    methods: rule.methods.join(", "),
    pathRegex: rule.path_regex ?? "",
    extensions: rule.extensions.join(", "),
    hasParams: rule.has_params === null ? "any" : rule.has_params ? "yes" : "no",
    contentTypeRegex: rule.content_type_regex ?? "",
    statusCodes: rule.status_codes ?? "",
    onlyInScope: rule.only_in_scope,
    requestIntercepted:
      rule.request_intercepted === null ? "any" : rule.request_intercepted ? "yes" : "no",
  };
}

/** Move the rule at `index` by `delta` places; out-of-range moves return the list unchanged. */
export function moveRule<T>(rules: readonly T[], index: number, delta: number): T[] {
  const target = index + delta;
  if (index < 0 || index >= rules.length || target < 0 || target >= rules.length) {
    return [...rules];
  }
  const next = [...rules];
  next.splice(target, 0, ...next.splice(index, 1));
  return next;
}

/** One-line description of what a rule matches. */
export function describeRule(rule: InterceptRule): string {
  const parts: string[] = [];
  if (rule.host_regex) parts.push(`host ~ ${rule.host_regex}`);
  if (rule.methods.length > 0) parts.push(rule.methods.join("/"));
  if (rule.path_regex) parts.push(`path ~ ${rule.path_regex}`);
  if (rule.extensions.length > 0) parts.push(`.${rule.extensions.join(" .")}`);
  if (rule.has_params !== null) parts.push(rule.has_params ? "has parameters" : "no parameters");
  if (rule.content_type_regex) parts.push(`type ~ ${rule.content_type_regex}`);
  if (rule.status_codes) parts.push(`status ${rule.status_codes}`);
  if (rule.only_in_scope) parts.push("in scope");
  if (rule.request_intercepted !== null)
    parts.push(rule.request_intercepted ? "request was intercepted" : "request not intercepted");
  return parts.length > 0 ? parts.join(" · ") : "every message";
}

/** Lowercase extension of the last path segment, matching the proxy's rule evaluation. */
export function pathExtension(path: string): string | null {
  const segment = (path.split(/[?#]/)[0] ?? "").split("/").pop() ?? "";
  const dot = segment.lastIndexOf(".");
  if (dot <= 0 || dot === segment.length - 1) {
    return null;
  }
  return segment.slice(dot + 1).toLowerCase();
}

/** Extensions the default static-files rule passes; the proxy seeds new workspaces with it. */
const STATIC_FILE_EXTENSIONS: readonly string[] = [
  "gif",
  "jpg",
  "jpeg",
  "png",
  "svg",
  "ico",
  "webp",
  "css",
  "js",
  "mjs",
  "map",
  "woff",
  "woff2",
  "ttf",
  "otf",
  "eot",
  "mp4",
  "webm",
];
export const STATIC_FILES_RULE_ID = "default-static-files";

/** The rule list with the default static-files exclude rule back on top, or unchanged. */
export function withStaticFilesRule(rules: readonly InterceptRule[]): InterceptRule[] {
  if (rules.some((r) => r.id === STATIC_FILES_RULE_ID)) return [...rules];
  const staticFiles = ruleFromDraft(
    { ...EMPTY_RULE_DRAFT, action: "exclude", extensions: STATIC_FILE_EXTENSIONS.join(", ") },
    STATIC_FILES_RULE_ID,
  );
  return [staticFiles, ...rules];
}

/**
 * Which held message to show after the queue changed. The selection stays while it is held;
 * once it is forwarded or dropped, the next message after it in the old order is shown, then
 * the one before it, then the oldest.
 */
export function nextSelectedId(
  previous: readonly number[],
  current: readonly number[],
  selected: number | null,
): number | null {
  const held = new Set(current);
  if (selected !== null && held.has(selected)) return selected;
  const at = selected === null ? -1 : previous.indexOf(selected);
  if (at >= 0) {
    const after = previous.slice(at + 1).find((id) => held.has(id));
    if (after !== undefined) return after;
    const before = previous
      .slice(0, at)
      .reverse()
      .find((id) => held.has(id));
    if (before !== undefined) return before;
  }
  return current[0] ?? null;
}

/** The held message a list key moves the selection to (Up, Down, Home, End), or null to ignore it. */
export function steppedSelection(
  ids: readonly number[],
  selected: number | null,
  key: string,
): number | null {
  if (ids.length === 0) return null;
  const at = selected === null ? -1 : ids.indexOf(selected);
  const last = ids.length - 1;
  switch (key) {
    case "ArrowDown":
      return ids[at < 0 ? 0 : Math.min(at + 1, last)] ?? null;
    case "ArrowUp":
      return ids[at < 0 ? last : Math.max(at - 1, 0)] ?? null;
    case "Home":
      return ids[0] ?? null;
    case "End":
      return ids[last] ?? null;
    default:
      return null;
  }
}

/** `HH:MM:SS` local time a message was held at. */
export function heldClock(ms: number): string {
  const d = new Date(ms);
  return [d.getHours(), d.getMinutes(), d.getSeconds()]
    .map((n) => String(n).padStart(2, "0"))
    .join(":");
}

/** `host:port` lowercased, with the scheme's default port filled in. */
function authority(hostPort: string, scheme: string): string {
  const value = hostPort.trim().toLowerCase();
  return /:\d+$/.test(value) ? value : `${value}:${scheme === "https" ? 443 : 80}`;
}

/**
 * Why an edited request would leave its held target, or null when it stays. Intercept forwards
 * to the held `scheme://host:port` only; the proxy refuses other targets the same way.
 */
export function targetChangeError(
  held: { scheme: string; host: string; headers: readonly HeaderLine[] },
  edited: { url?: string | null; headers: readonly HeaderLine[] },
): string | null {
  const refuse = (to: string) =>
    `This message is held for ${held.scheme}://${held.host}; the edit points it at ${to}. Send it to Repeater to aim at another host.`;
  if (edited.url) {
    const parsed = parseHttpUrl(edited.url);
    if (
      !parsed ||
      parsed.protocol !== `${held.scheme}:` ||
      authority(parsed.host, held.scheme) !== authority(held.host, held.scheme)
    ) {
      return refuse(edited.url);
    }
  }
  const editedHosts = edited.headers
    .filter(([name]) => name.toLowerCase() === "host")
    .map(([, value]) => value.trim());
  if (editedHosts.length > 1) {
    return refuse(editedHosts.map((h) => `Host: ${h}`).join(", "));
  }
  const editedHost = editedHosts[0];
  const heldHost = held.headers.find(([name]) => name.toLowerCase() === "host")?.[1].trim();
  if (
    editedHost !== undefined &&
    editedHost.toLowerCase() !== heldHost?.toLowerCase() &&
    authority(editedHost, held.scheme) !== authority(held.host, held.scheme)
  ) {
    return refuse(`Host: ${editedHost}`);
  }
  return null;
}
