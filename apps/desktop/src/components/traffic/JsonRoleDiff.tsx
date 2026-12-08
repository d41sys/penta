import type { UiLocale } from "../../lib/appearance";
import { tr } from "../../lib/i18n";
import { parseRawHttp } from "../CodeViewer";
import { RuneBadge } from "../RunePrimitives";

export const MAX_ROLE_DIFF_DEPTH = 12;
export const MAX_ROLE_DIFF_NODES = 2_048;

export interface JsonRoleFieldChange {
  path: string;
  roleAValue: string | null;
  roleBValue: string | null;
}

export interface JsonRoleFieldDiffResult {
  valid: boolean;
  onlyInRoleA: JsonRoleFieldChange[];
  onlyInRoleB: JsonRoleFieldChange[];
  changedFields: JsonRoleFieldChange[];
  truncated: boolean;
}

const MAX_ROLE_DIFF_VALUE_PREVIEW = 80;
const SIMPLE_JSON_KEY_RE = /^[A-Za-z_$][A-Za-z0-9_$]*$/;
const SENSITIVE_KEY_RE =
  /password|secret|token|api[_-]?key|private[_-]?key|cookie|authorization|jwt/i;
const SENSITIVE_SSN_RE = /(?:^|[^a-zA-Z])(?:ssn|Ssn|SSN)(?:$|[^a-z])|[a-z](?:Ssn|SSN)(?:$|[^a-z])/;

function isSensitiveRoleDiffKey(key: string): boolean {
  return SENSITIVE_KEY_RE.test(key) || SENSITIVE_SSN_RE.test(key);
}

function formatJsonChildPath(parentPath: string, key: string): string {
  if (SIMPLE_JSON_KEY_RE.test(key)) {
    return `${parentPath}.${key}`;
  }
  return `${parentPath}[${JSON.stringify(key)}]`;
}

function formatRoleDiffValuePreview(value: unknown, sensitive: boolean): string {
  if (sensitive) {
    return "[REDACTED]";
  }
  const raw =
    typeof value === "string"
      ? value
      : value === null
        ? "null"
        : typeof value === "object"
          ? JSON.stringify(value)
          : String(value);
  if (raw.length <= MAX_ROLE_DIFF_VALUE_PREVIEW) {
    return raw;
  }
  return `${raw.slice(0, MAX_ROLE_DIFF_VALUE_PREVIEW - 1)}…`;
}

interface FlattenedJsonLeaf {
  comparable: string;
  preview: string;
}

function flattenJsonLeavesIterative(root: unknown): {
  leaves: Map<string, FlattenedJsonLeaf>;
  truncated: boolean;
} {
  const leaves = new Map<string, FlattenedJsonLeaf>();
  const stack: Array<{ path: string; value: unknown; depth: number; sensitive: boolean }> = [
    { path: "$", value: root, depth: 0, sensitive: false },
  ];
  let scheduled = 1;
  let truncated = false;

  while (stack.length > 0) {
    const frame = stack.pop();
    if (!frame) {
      break;
    }

    if (frame.value !== null && typeof frame.value === "object") {
      if (Array.isArray(frame.value)) {
        if (frame.value.length === 0) {
          leaves.set(frame.path, {
            comparable: "[]",
            preview: frame.sensitive ? "[REDACTED]" : "[]",
          });
          continue;
        }
        if (frame.depth >= MAX_ROLE_DIFF_DEPTH) {
          truncated = true;
          leaves.set(frame.path, {
            comparable: "[max-depth]",
            preview: frame.sensitive ? "[REDACTED]" : "[max depth]",
          });
          continue;
        }
        const allowed = Math.max(0, MAX_ROLE_DIFF_NODES - scheduled);
        const take = Math.min(frame.value.length, allowed);
        if (take < frame.value.length) {
          truncated = true;
        }
        scheduled += take;
        for (let i = take - 1; i >= 0; i -= 1) {
          stack.push({
            path: `${frame.path}[${i}]`,
            value: frame.value[i],
            depth: frame.depth + 1,
            sensitive: frame.sensitive,
          });
        }
      } else {
        const entries = Object.entries(frame.value);
        if (entries.length === 0) {
          leaves.set(frame.path, {
            comparable: "{}",
            preview: frame.sensitive ? "[REDACTED]" : "{}",
          });
          continue;
        }
        if (frame.depth >= MAX_ROLE_DIFF_DEPTH) {
          truncated = true;
          leaves.set(frame.path, {
            comparable: "[max-depth]",
            preview: frame.sensitive ? "[REDACTED]" : "[max depth]",
          });
          continue;
        }
        const allowed = Math.max(0, MAX_ROLE_DIFF_NODES - scheduled);
        const take = Math.min(entries.length, allowed);
        if (take < entries.length) {
          truncated = true;
        }
        scheduled += take;
        for (let i = take - 1; i >= 0; i -= 1) {
          const entry = entries[i];
          if (!entry) {
            continue;
          }
          const [key, childVal] = entry;
          stack.push({
            path: formatJsonChildPath(frame.path, key),
            value: childVal,
            depth: frame.depth + 1,
            sensitive: frame.sensitive || isSensitiveRoleDiffKey(key),
          });
        }
      }
    } else {
      leaves.set(frame.path, {
        comparable: JSON.stringify(frame.value) ?? String(frame.value),
        preview: formatRoleDiffValuePreview(frame.value, frame.sensitive),
      });
    }
  }

  return { leaves, truncated };
}

export function computeJsonRoleFieldDiff(
  roleABody: string,
  roleBBody: string,
): JsonRoleFieldDiffResult {
  const empty: JsonRoleFieldDiffResult = {
    valid: false,
    onlyInRoleA: [],
    onlyInRoleB: [],
    changedFields: [],
    truncated: false,
  };

  const trimmedA = roleABody.trim();
  const trimmedB = roleBBody.trim();
  if (!trimmedA || !trimmedB) {
    return empty;
  }

  let parsedA: unknown;
  let parsedB: unknown;
  try {
    parsedA = JSON.parse(trimmedA);
    parsedB = JSON.parse(trimmedB);
  } catch {
    return empty;
  }

  const flatA = flattenJsonLeavesIterative(parsedA);
  const flatB = flattenJsonLeavesIterative(parsedB);

  const onlyInRoleA: JsonRoleFieldChange[] = [];
  const onlyInRoleB: JsonRoleFieldChange[] = [];
  const changedFields: JsonRoleFieldChange[] = [];

  for (const [path, leafA] of flatA.leaves.entries()) {
    const leafB = flatB.leaves.get(path);
    if (!leafB) {
      onlyInRoleA.push({ path, roleAValue: leafA.preview, roleBValue: null });
    } else if (leafA.comparable !== leafB.comparable) {
      changedFields.push({ path, roleAValue: leafA.preview, roleBValue: leafB.preview });
    }
  }

  for (const [path, leafB] of flatB.leaves.entries()) {
    if (!flatA.leaves.has(path)) {
      onlyInRoleB.push({ path, roleAValue: null, roleBValue: leafB.preview });
    }
  }

  return {
    valid: true,
    onlyInRoleA,
    onlyInRoleB,
    changedFields,
    truncated: flatA.truncated || flatB.truncated,
  };
}

export function extractJsonBodyCandidate(raw: string | undefined): string {
  if (!raw) {
    return "";
  }
  const trimmed = raw.trim();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    return trimmed;
  }
  return parseRawHttp(raw).body;
}

const MAX_ROLE_DIFF_BADGES_PER_GROUP = 24;

export function JsonRoleDiffSummary({
  diff,
  roleALabel,
  roleBLabel,
  locale = "en",
}: {
  diff: JsonRoleFieldDiffResult;
  roleALabel: string;
  roleBLabel: string;
  locale?: UiLocale;
}) {
  if (!diff.valid) {
    return null;
  }

  const totalDeltas = diff.onlyInRoleA.length + diff.onlyInRoleB.length + diff.changedFields.length;

  return (
    <section
      aria-label={tr(locale, "traffic.jsonRoleDiff.title")}
      style={{
        padding: "var(--space-sm) var(--space-md)",
        borderBottom: "1px solid var(--border-subtle)",
        background: "var(--surface-1)",
        display: "flex",
        flexDirection: "column",
        gap: "var(--space-xs)",
      }}
    >
      <div
        className="wb-toolbar-group"
        style={{ justifyContent: "space-between", flexWrap: "wrap", rowGap: 4 }}
      >
        <strong style={{ fontSize: "var(--text-xs)" }}>
          {tr(locale, "traffic.jsonRoleDiff.title")}
        </strong>
        <div className="wb-toolbar-group" style={{ flexWrap: "wrap", gap: 6 }}>
          <RuneBadge variant={diff.onlyInRoleA.length > 0 ? "danger" : "subtle"} mono>
            {tr(locale, "traffic.jsonRoleDiff.onlyRoleA")} ({roleALabel}): {diff.onlyInRoleA.length}
          </RuneBadge>
          <RuneBadge variant={diff.onlyInRoleB.length > 0 ? "info" : "subtle"} mono>
            {tr(locale, "traffic.jsonRoleDiff.onlyRoleB")} ({roleBLabel}): {diff.onlyInRoleB.length}
          </RuneBadge>
          <RuneBadge variant={diff.changedFields.length > 0 ? "warn" : "subtle"} mono>
            {tr(locale, "traffic.jsonRoleDiff.changed")}: {diff.changedFields.length}
          </RuneBadge>
          {diff.truncated && (
            <RuneBadge variant="warn" mono>
              {tr(locale, "traffic.jsonRoleDiff.truncated")}
            </RuneBadge>
          )}
        </div>
      </div>

      {totalDeltas === 0 ? (
        <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-muted)" }}>
          {tr(locale, "traffic.jsonRoleDiff.identical")}
        </span>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
          {diff.onlyInRoleA.length > 0 && (
            <div style={{ display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center" }}>
              {diff.onlyInRoleA.slice(0, MAX_ROLE_DIFF_BADGES_PER_GROUP).map((field) => (
                <RuneBadge key={`a-${field.path}`} variant="danger" mono>
                  +{field.path}: {field.roleAValue ?? ""}
                </RuneBadge>
              ))}
              {diff.onlyInRoleA.length > MAX_ROLE_DIFF_BADGES_PER_GROUP && (
                <RuneBadge variant="subtle" mono>
                  +{diff.onlyInRoleA.length - MAX_ROLE_DIFF_BADGES_PER_GROUP}
                </RuneBadge>
              )}
            </div>
          )}
          {diff.onlyInRoleB.length > 0 && (
            <div style={{ display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center" }}>
              {diff.onlyInRoleB.slice(0, MAX_ROLE_DIFF_BADGES_PER_GROUP).map((field) => (
                <RuneBadge key={`b-${field.path}`} variant="info" mono>
                  -{field.path}: {field.roleBValue ?? ""}
                </RuneBadge>
              ))}
              {diff.onlyInRoleB.length > MAX_ROLE_DIFF_BADGES_PER_GROUP && (
                <RuneBadge variant="subtle" mono>
                  +{diff.onlyInRoleB.length - MAX_ROLE_DIFF_BADGES_PER_GROUP}
                </RuneBadge>
              )}
            </div>
          )}
          {diff.changedFields.length > 0 && (
            <div style={{ display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center" }}>
              {diff.changedFields.slice(0, MAX_ROLE_DIFF_BADGES_PER_GROUP).map((field) => (
                <RuneBadge key={`c-${field.path}`} variant="warn" mono>
                  ~{field.path}: {field.roleBValue ?? ""} → {field.roleAValue ?? ""}
                </RuneBadge>
              ))}
              {diff.changedFields.length > MAX_ROLE_DIFF_BADGES_PER_GROUP && (
                <RuneBadge variant="subtle" mono>
                  +{diff.changedFields.length - MAX_ROLE_DIFF_BADGES_PER_GROUP}
                </RuneBadge>
              )}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
