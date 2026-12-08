/** Intercept rule model shared with the native proxy, plus pure helpers for the rules editor. */

export type InterceptRuleAction = "include" | "exclude";
export type InterceptRuleScope = "request" | "response" | "both";
export type QuickExclusion = "host" | "extension";
export type InterceptOutcome = "forwarded" | "edited" | "dropped";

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
  requests_enabled: boolean;
  responses_enabled: boolean;
  rules: InterceptRule[];
  history: InterceptDecision[];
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
