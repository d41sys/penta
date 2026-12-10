import type { RewriteActionItem, RewriteRuleItem } from "./types";

export type RewriteActionKind = RewriteActionItem["kind"];

/** Every action the proxy's rewrite engine supports, in the order the editor offers them. */
export const REWRITE_ACTION_KINDS: ReadonlyArray<{ kind: RewriteActionKind; label: string }> = [
  { kind: "set_header", label: "Set header" },
  { kind: "remove_header", label: "Remove header" },
  { kind: "replace_header_regex", label: "Replace header line" },
  { kind: "replace_first_line", label: "Replace first line" },
  { kind: "replace_path_regex", label: "Replace path" },
  { kind: "replace_body_regex", label: "Replace body" },
  { kind: "set_status", label: "Set status code" },
];

const PATTERN_KINDS: Partial<Record<RewriteActionKind, true>> = {
  replace_body_regex: true,
  replace_path_regex: true,
  replace_header_regex: true,
  replace_first_line: true,
};

/** Actions that take a pattern, a replacement and the literal flag. */
export function isPatternKind(kind: RewriteActionKind): boolean {
  return PATTERN_KINDS[kind] === true;
}

/** Flat form state for the rule editor dialog. */
export interface RewriteRuleDraft {
  id: string | null;
  name: string;
  enabled: boolean;
  phase: RewriteRuleItem["phase"];
  hostRegex: string;
  method: string;
  pathRegex: string;
  statusCode: string;
  kind: RewriteActionKind;
  /** Header name or pattern. */
  target: string;
  /** Header value, replacement or status code. */
  value: string;
  literal: boolean;
}

export const EMPTY_REWRITE_DRAFT: RewriteRuleDraft = {
  id: null,
  name: "",
  enabled: true,
  phase: "request",
  hostRegex: "",
  method: "",
  pathRegex: "",
  statusCode: "",
  kind: "set_header",
  target: "",
  value: "",
  literal: false,
};

/** Rules in the order the proxy applies them: priority, then id. */
export function sortRewriteRules(rules: readonly RewriteRuleItem[]): RewriteRuleItem[] {
  return [...rules].sort((a, b) => a.priority - b.priority || a.id.localeCompare(b.id));
}

/**
 * Move rule `id` one place up (-1) or down (+1) and renumber every rule 10, 20, 30… in the new
 * order. Returns only the rules whose priority changed, ready to save; empty at either end.
 */
export function moveRewriteRule(
  rules: readonly RewriteRuleItem[],
  id: string,
  direction: -1 | 1,
): RewriteRuleItem[] {
  const ordered = sortRewriteRules(rules);
  const from = ordered.findIndex((r) => r.id === id);
  const to = from + direction;
  if (from < 0 || to < 0 || to >= ordered.length) return [];
  const [moved] = ordered.splice(from, 1);
  if (!moved) return [];
  ordered.splice(to, 0, moved);
  return ordered
    .map((rule, i) => ({ ...rule, priority: (i + 1) * 10 }))
    .filter((rule) => rules.find((r) => r.id === rule.id)?.priority !== rule.priority);
}

/** Priority that puts a new rule after every existing one. */
function nextRewritePriority(rules: readonly RewriteRuleItem[]): number {
  return rules.reduce((max, r) => Math.max(max, r.priority), 0) + 10;
}

export function draftFromRule(rule: RewriteRuleItem): RewriteRuleDraft {
  const action = rule.actions[0];
  const base: RewriteRuleDraft = {
    ...EMPTY_REWRITE_DRAFT,
    id: rule.id,
    name: rule.name,
    enabled: rule.enabled,
    phase: rule.phase,
    hostRegex: rule.matcher.host_regex ?? "",
    method: rule.matcher.method ?? "",
    pathRegex: rule.matcher.path_regex ?? "",
    statusCode: rule.matcher.status_code === undefined ? "" : String(rule.matcher.status_code),
  };
  if (!action) return base;
  switch (action.kind) {
    case "set_header":
      return { ...base, kind: action.kind, target: action.name, value: action.value };
    case "remove_header":
      return { ...base, kind: action.kind, target: action.name };
    case "set_status":
      return { ...base, kind: action.kind, value: String(action.code) };
    default:
      return {
        ...base,
        kind: action.kind,
        target: action.pattern,
        value: action.replacement,
        literal: action.literal ?? false,
      };
  }
}

function parseStatus(raw: string, label: string): number | undefined {
  const text = raw.trim();
  if (!text) return undefined;
  const code = Number(text);
  if (!Number.isInteger(code) || code < 100 || code > 999) {
    throw new Error(`${label} must be a number from 100 to 999`);
  }
  return code;
}

function actionFromDraft(draft: RewriteRuleDraft): RewriteActionItem {
  const target = draft.target.trim();
  switch (draft.kind) {
    case "set_header":
      if (!target) throw new Error("Enter a header name");
      return { kind: "set_header", name: target, value: draft.value };
    case "remove_header":
      if (!target) throw new Error("Enter a header name");
      return { kind: "remove_header", name: target };
    case "set_status": {
      const code = parseStatus(draft.value, "Status code");
      if (code === undefined) throw new Error("Enter a status code");
      return { kind: "set_status", code };
    }
    default:
      if (!draft.target) throw new Error("Enter a pattern to match");
      return {
        kind: draft.kind,
        pattern: draft.target,
        replacement: draft.value,
        literal: draft.literal,
      };
  }
}

/** Build the rule to save, keeping `id` and `priority` when editing. Throws a readable error. */
export function ruleFromDraft(
  draft: RewriteRuleDraft,
  rules: readonly RewriteRuleItem[],
  newId: string,
): RewriteRuleItem {
  const name = draft.name.trim();
  if (!name) throw new Error("Enter a rule name");
  const existing = draft.id ? rules.find((r) => r.id === draft.id) : undefined;
  const optional = (s: string) => s.trim() || undefined;
  return {
    id: existing?.id ?? newId,
    name,
    enabled: draft.enabled,
    priority: existing?.priority ?? nextRewritePriority(rules),
    phase: draft.phase,
    matcher: {
      host_regex: optional(draft.hostRegex),
      method: optional(draft.method)?.toUpperCase(),
      path_regex: optional(draft.pathRegex),
      status_code: parseStatus(draft.statusCode, "Status matcher"),
    },
    actions: [actionFromDraft(draft)],
  };
}

/** One-line summary of an action for the rules table. */
export function describeRewriteAction(action: RewriteActionItem): string {
  switch (action.kind) {
    case "set_header":
      return `Set ${action.name}: ${action.value}`;
    case "remove_header":
      return `Remove ${action.name}`;
    case "set_status":
      return `Status → ${action.code}`;
    default: {
      const label = REWRITE_ACTION_KINDS.find((k) => k.kind === action.kind)?.label ?? action.kind;
      const mode = action.literal ? "text" : "regex";
      return `${label} (${mode}) ${action.pattern} → ${action.replacement || "(empty)"}`;
    }
  }
}

/** Matcher summary for the rules table. */
export function describeRewriteMatcher(matcher: RewriteRuleItem["matcher"]): string {
  const parts = [
    matcher.method,
    matcher.host_regex && `host ~ ${matcher.host_regex}`,
    matcher.path_regex && `path ~ ${matcher.path_regex}`,
    matcher.status_code !== undefined && `status ${matcher.status_code}`,
  ].filter(Boolean);
  return parts.length ? parts.join(", ") : "any";
}
