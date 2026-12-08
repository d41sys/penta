import { useVirtualizer } from "@tanstack/react-virtual";
import {
  type KeyboardEvent as ReactKeyboardEvent,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import type { LoaderStyle, UiLocale } from "../lib/appearance";
import { type I18nKey, tr } from "../lib/i18n";
import { invokeNative } from "../lib/ipc";
import {
  buildCurlCommand,
  type MessageSelection,
  requestFromExchange,
  trafficMessage,
} from "../lib/messageActions";
import {
  buildRawRequest,
  buildRawResponse,
  buildTrafficUrl,
  parseHttpUrl,
  parseRawRequest,
  parseRawResponse,
} from "../lib/rawHttp";
import type {
  AuthMacroItem,
  InterceptResolution,
  LuauHookItem,
  OastCallbackItem,
  OastStatusItem,
  PendingInterceptItem,
  RepeaterRequest,
  ReplayResponseItem,
  RewriteRuleItem,
  RoleDiffResponseItem,
  SessionCookieItem,
  SnippetLang,
  SseEventItem,
  TrafficAnnotationItem,
  TrafficExchangeItem,
  WsFrameItem,
} from "../lib/types";
import { useDirectionalSlide, useFlipIndicator } from "../lib/useFlipSlide";
import { CodeViewer, parseRawHttp } from "./CodeViewer";
import { MessageMenuButton, useMessageActions } from "./MessageContextMenu";
import {
  AddIcon,
  ArrowRightUpIcon,
  CloseCircleIcon,
  CloseIcon,
  CopyIcon,
  DownloadMinimalisticIcon,
  GitDiffIcon,
  MagnifierIcon,
  PlayIcon,
  Radar2Icon,
  TrashBinMinimalisticIcon,
} from "./PentaIcons";
import { PentaSpinner } from "./PentaSpinner";
import { ProSelect } from "./ProSelect";
import { RuneBadge, RuneCallout, RuneSwitch } from "./RunePrimitives";
import { SlidingChips } from "./SlidingChips";
import { SlidingSeg } from "./SlidingSeg";

interface Props {
  section: "history" | "intercept" | "repeater";
  isTabActive: boolean;
  exchanges: TrafficExchangeItem[];
  pendingIntercepts: PendingInterceptItem[];
  rewriteRules: RewriteRuleItem[];
  wsFrames: WsFrameItem[];
  interceptEnabled: boolean;
  proxyAddr: string | null;
  openingBrowser: boolean;
  onOpenBrowser: () => void;
  defaultTargetUrl: string;
  spinnerStyle: LoaderStyle;
  repeaterSeed: RepeaterRequest | null;
  onConsumeRepeaterSeed: () => void;
  onToggleIntercept: (enabled: boolean) => void;
  onResolveIntercept: (id: number, resolution: InterceptResolution) => Promise<void> | void;
  onUpsertRewriteRule: (rule: RewriteRuleItem) => void;
  onDeleteRewriteRule: (id: string) => void;
  onRefreshTraffic: () => void;
  locale?: UiLocale;
}

export type AnnotationColor = "accent" | "danger" | "warn" | "ok" | "info";

export const ANNOTATION_COLORS: ReadonlyArray<{ value: AnnotationColor; labelKey: I18nKey }> = [
  { value: "accent", labelKey: "traffic.color.accent" },
  { value: "danger", labelKey: "traffic.color.danger" },
  { value: "warn", labelKey: "traffic.color.warn" },
  { value: "ok", labelKey: "traffic.color.ok" },
  { value: "info", labelKey: "traffic.color.info" },
];

export const CODE_SNIPPET_OPTIONS: ReadonlyArray<{
  value: SnippetLang;
  label: string;
  alias: "curl" | "python" | "javascript" | "go" | "httpie";
}> = [
  { value: "curl", label: "cURL", alias: "curl" },
  { value: "python_requests", label: "Python", alias: "python" },
  { value: "js_fetch", label: "JavaScript", alias: "javascript" },
  { value: "go_net_http", label: "Go", alias: "go" },
  { value: "httpie", label: "HTTPie", alias: "httpie" },
];

export function normalizeAnnotationColor(raw: string | undefined): AnnotationColor {
  switch (raw) {
    case "danger":
    case "warn":
    case "ok":
    case "info":
    case "accent":
      return raw;
    default:
      return "accent";
  }
}

export function buildRepeaterSnippetFallback(
  method: string,
  url: string,
  headers: Record<string, string>,
  body: string,
  lang: SnippetLang,
): string {
  const rawMethod = method.trim().toUpperCase();
  const safeMethod = HTTP_METHOD_RE.test(rawMethod) ? rawMethod : "GET";
  const cleanUrl = url.replace(/[\r\n]+/g, "").trim();
  const safeHeaders = Object.entries(headers)
    .filter(([k]) => {
      const lower = k.toLowerCase();
      return lower !== "host" && lower !== "content-length" && !lower.startsWith(":");
    })
    .map(([k, v]) => {
      const lower = k.toLowerCase();
      const redacted =
        lower === "authorization" || lower === "cookie" || lower === "x-api-key"
          ? "<REDACTED>"
          : v.replace(/[\r\n]+/g, " ");
      return [k.replace(/[\r\n]+/g, "").trim(), redacted] as const;
    })
    .filter(([k]) => k.length > 0);

  switch (lang) {
    case "curl":
      return buildCurlCommand({
        method: safeMethod,
        url: cleanUrl,
        headers: Object.fromEntries(safeHeaders),
        body,
      });
    case "python_requests": {
      const hdrObj = Object.fromEntries(safeHeaders);
      const lines = [
        "import requests",
        `resp = requests.request(${JSON.stringify(safeMethod)}, ${JSON.stringify(cleanUrl)},`,
        `    headers=${JSON.stringify(hdrObj)},`,
      ];
      if (body.trim()) {
        lines.push(`    data=${JSON.stringify(body)},`);
      }
      lines.push(")", "print(resp.status_code, resp.text)");
      return lines.join("\n");
    }
    case "js_fetch": {
      const hdrObj = Object.fromEntries(safeHeaders);
      const opts: Record<string, unknown> = { method: safeMethod, headers: hdrObj };
      if (body.trim()) {
        opts.body = body;
      }
      return `const resp = await fetch(${JSON.stringify(cleanUrl)}, ${JSON.stringify(opts, null, 2)});\nconsole.log(resp.status, await resp.text());`;
    }
    case "go_net_http": {
      const bodyExpr = body.trim() ? `strings.NewReader(${JSON.stringify(body)})` : "nil";
      const headerLines = safeHeaders
        .map(([k, v]) => `req.Header.Set(${JSON.stringify(k)}, ${JSON.stringify(v)})`)
        .join("\n");
      return [
        `req, _ := http.NewRequest(${JSON.stringify(safeMethod)}, ${JSON.stringify(cleanUrl)}, ${bodyExpr})`,
        ...(headerLines ? [headerLines] : []),
        "resp, err := http.DefaultClient.Do(req)",
      ].join("\n");
    }
    case "httpie": {
      const parts = [`http ${shellSingleQuote(safeMethod)} ${shellSingleQuote(cleanUrl)}`];
      for (const [k, v] of safeHeaders) {
        parts.push(`  ${shellSingleQuote(`${k}:${v}`)}`);
      }
      return parts.join(" \\\n");
    }
  }
}

export const MAX_HEX_DUMP_BYTES = 16_384;
export const MAX_ROLE_DIFF_DEPTH = 12;
export const MAX_ROLE_DIFF_NODES = 2_048;

export interface HexDumpLine {
  offset: string;
  hex: string;
  ascii: string;
}

export interface HexDumpResult {
  lines: HexDumpLine[];
  totalBytes: number;
  displayedBytes: number;
  truncated: boolean;
}

export function formatHexDump(input: string, maxBytes: number = MAX_HEX_DUMP_BYTES): HexDumpResult {
  const bytes = new TextEncoder().encode(input);
  const clampedMax = Number.isFinite(maxBytes)
    ? Math.min(MAX_HEX_DUMP_BYTES, Math.max(1, Math.floor(maxBytes)))
    : MAX_HEX_DUMP_BYTES;
  const totalBytes = bytes.length;
  const displayedBytes = Math.min(totalBytes, clampedMax);
  const truncated = totalBytes > displayedBytes;
  const lines: HexDumpLine[] = [];

  for (let rowOffset = 0; rowOffset < displayedBytes; rowOffset += 16) {
    const leftHex: string[] = [];
    const rightHex: string[] = [];
    let ascii = "";

    for (let i = 0; i < 16; i += 1) {
      const idx = rowOffset + i;
      if (idx < displayedBytes) {
        const byte = bytes[idx] ?? 0;
        const hexByte = byte.toString(16).padStart(2, "0");
        if (i < 8) {
          leftHex.push(hexByte);
        } else {
          rightHex.push(hexByte);
        }
        ascii += byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : ".";
      } else if (i < 8) {
        leftHex.push("  ");
      } else {
        rightHex.push("  ");
      }
    }

    lines.push({
      offset: rowOffset.toString(16).padStart(8, "0"),
      hex: `${leftHex.join(" ")}  ${rightHex.join(" ")}`,
      ascii,
    });
  }

  return { lines, totalBytes, displayedBytes, truncated };
}

export function resolveHistoryFilterShortcut(
  event: { key: string; metaKey?: boolean; ctrlKey?: boolean; altKey?: boolean },
  hasFilterQuery: boolean,
): "focus_filter" | "clear_filter" | "none" {
  if ((event.metaKey || event.ctrlKey) && !event.altKey && event.key.toLowerCase() === "f") {
    return "focus_filter";
  }
  if (event.key === "Escape" && hasFilterQuery) {
    return "clear_filter";
  }
  return "none";
}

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

function extractJsonBodyCandidate(raw: string | undefined): string {
  if (!raw) {
    return "";
  }
  const trimmed = raw.trim();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    return trimmed;
  }
  return parseRawHttp(raw).body;
}

type StatusChip = "all" | "2xx" | "4xx" | "5xx" | "write";
type InspectorMode = "pretty" | "headers" | "raw" | "hex";
type RepeaterResMode = InspectorMode | "diff";

interface RepeaterDraft {
  id: string;
  name: string;
  target: string;
  raw: string;
}

interface RepeaterTabItem extends RepeaterDraft {
  response: string;
  meta: {
    statusCode: number;
    durationMs: number;
    bytes: number;
    trafficId: number;
  } | null;
  roleDiffResult: RoleDiffResponseItem | null;
}

const REPEATER_STORAGE_KEY = "penta-repeater-tabs-v1";

function draftFromRequest({ method, url, headers, body }: RepeaterRequest) {
  const parts = /^(https?:\/\/([^/?#]+))([^#]*)/i.exec(url);
  const path = parts?.[3] ?? "";
  return {
    target: parts?.[1] ?? url,
    raw: buildRawRequest({
      method,
      path: path.startsWith("/") ? path : `/${path}`,
      hostPort: parts?.[2] ?? "",
      headers,
      body,
    }),
  };
}

function createRepeaterTab(n: number, defaultTargetUrl: string): RepeaterTabItem {
  const target = /^(https?:\/\/[^/?#]+)/i.exec(defaultTargetUrl)?.[1] ?? defaultTargetUrl;
  return {
    id: `rep-${n}`,
    name: `Request ${n}`,
    ...draftFromRequest({ method: "GET", url: target, headers: {}, body: "" }),
    response: "",
    meta: null,
    roleDiffResult: null,
  };
}

function loadRepeaterTabs(): RepeaterTabItem[] {
  if (typeof window === "undefined") {
    return [];
  }
  try {
    const stored = window.localStorage.getItem(REPEATER_STORAGE_KEY);
    const rows: unknown = stored ? JSON.parse(stored) : null;
    if (!Array.isArray(rows)) {
      return [];
    }
    return rows.flatMap((row: unknown) => {
      if (
        !row ||
        typeof row !== "object" ||
        !("id" in row) ||
        !("name" in row) ||
        typeof row.id !== "string" ||
        typeof row.name !== "string"
      ) {
        return [];
      }
      let draft: Pick<RepeaterDraft, "target" | "raw">;
      if (
        "target" in row &&
        "raw" in row &&
        typeof row.target === "string" &&
        typeof row.raw === "string"
      ) {
        draft = { target: row.target, raw: row.raw };
      } else if (
        "url" in row &&
        "method" in row &&
        typeof row.url === "string" &&
        typeof row.method === "string"
      ) {
        const auth =
          "authHeader" in row && typeof row.authHeader === "string" ? row.authHeader.trim() : "";
        draft = draftFromRequest({
          method: row.method,
          url: row.url,
          headers: auth ? { Authorization: auth } : {},
          body: "body" in row && typeof row.body === "string" ? row.body : "",
        });
      } else {
        return [];
      }
      return [
        { id: row.id, name: row.name, ...draft, response: "", meta: null, roleDiffResult: null },
      ];
    });
  } catch {
    return [];
  }
}

const RE_STATIC_ASSET = /\.(?:png|jpe?g|gif|svg|ico|css|js|woff2?|ttf|map)(?:\?|$)/i;

function methodClass(method: string): string {
  switch (method.toUpperCase()) {
    case "GET":
      return "m-get";
    case "POST":
      return "m-post";
    case "PUT":
    case "PATCH":
      return "m-put";
    case "DELETE":
      return "m-delete";
    default:
      return "";
  }
}

function statusClass(code: number): string {
  if (code >= 500) {
    return "st-5xx";
  }
  if (code >= 400) {
    return "st-4xx";
  }
  if (code >= 300) {
    return "st-3xx";
  }
  if (code >= 200) {
    return "st-2xx";
  }
  return "";
}

const HTTP_METHOD_RE = /^[A-Z][A-Z0-9-]{0,15}$/;

function shellSingleQuote(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

export function HttpMessageView({
  selection,
  ...props
}: Parameters<typeof HttpMessageContent>[0] & { selection?: MessageSelection }) {
  const { bind } = useMessageActions();
  return selection && props.raw ? (
    <section
      className="wb-pane"
      style={{ flex: 1 }}
      aria-label={`HTTP ${selection.side} message`}
      tabIndex={-1}
      {...bind(selection)}
    >
      <HttpMessageContent {...props} />
    </section>
  ) : (
    <HttpMessageContent {...props} />
  );
}

function HttpMessageContent({
  raw,
  mode,
  emptyText,
  locale = "en",
}: {
  raw: string | null | undefined;
  mode: InspectorMode;
  emptyText: string;
  locale?: UiLocale;
}) {
  if (!raw) {
    return (
      <div className="wb-empty">
        <span>{emptyText}</span>
      </div>
    );
  }
  if (mode === "hex") {
    const dump = formatHexDump(raw, MAX_HEX_DUMP_BYTES);
    return (
      <section
        aria-label={tr(locale, "traffic.hexAriaLabel")}
        className="wb-scroll"
        style={{ padding: "var(--space-sm) var(--space-md)" }}
      >
        {dump.truncated && (
          <div
            role="status"
            style={{
              marginBottom: "var(--space-xs)",
              padding: "6px 10px",
              borderRadius: "var(--radius-sm)",
              border: "1px solid var(--border-subtle)",
              background: "var(--surface-2)",
              fontSize: "var(--text-xs)",
              color: "var(--ink-secondary)",
            }}
          >
            {tr(locale, "traffic.hexTruncated")} ({dump.displayedBytes} / {dump.totalBytes}{" "}
            {tr(locale, "traffic.hexBytes")})
          </div>
        )}
        <pre
          className="mono"
          style={{
            margin: 0,
            fontSize: "var(--text-xs)",
            lineHeight: 1.55,
            whiteSpace: "pre",
            overflowX: "auto",
          }}
        >
          <code>
            {dump.lines.map((line) => `${line.offset}  ${line.hex}  |${line.ascii}|`).join("\n")}
          </code>
        </pre>
      </section>
    );
  }
  if (mode === "headers") {
    const parsed = parseRawHttp(raw);
    const seenHeaderCounts = new Map<string, number>();
    const keyedHeaders = parsed.headers.map(([k, v]) => {
      const count = (seenHeaderCounts.get(k) ?? 0) + 1;
      seenHeaderCounts.set(k, count);
      return { key: `${k}#${count}`, name: k, value: v };
    });
    return (
      <div className="wb-scroll">
        <table className="wb-table">
          <thead>
            <tr>
              <th style={{ width: "36%" }}>Header</th>
              <th>Value</th>
            </tr>
          </thead>
          <tbody>
            {parsed.startLine && (
              <tr>
                <td className="mono syn-kw">Start line</td>
                <td className="mono">{parsed.startLine}</td>
              </tr>
            )}
            {keyedHeaders.map((h) => (
              <tr key={h.key}>
                <td className="mono syn-key">{h.name}</td>
                <td className="mono" style={{ wordBreak: "break-all" }}>
                  {h.value}
                </td>
              </tr>
            ))}
            {parsed.headers.length === 0 && (
              <tr>
                <td colSpan={2} style={{ color: "var(--ink-muted)" }}>
                  No headers parsed.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    );
  }
  return <CodeViewer code={raw} language={mode === "pretty" ? "http" : "plain"} flush />;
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

function InterceptQueueItem({
  item,
  onResolve,
}: {
  item: PendingInterceptItem;
  onResolve: Props["onResolveIntercept"];
}) {
  const { bind, run } = useMessageActions();
  const original = useMemo(() => {
    const content = { headers: item.headers, body: item.body_utf8 };
    return item.phase === "request"
      ? buildRawRequest({ ...content, method: item.method, path: item.path, hostPort: item.host })
      : buildRawResponse({ ...content, statusCode: item.status_code });
  }, [item]);
  const [draft, setDraft] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const raw = draft ?? original;

  const resolve = async (action: "forward" | "drop") => {
    setError("");
    setBusy(true);
    try {
      let resolution: InterceptResolution;
      if (action === "drop") {
        resolution = { action, status_code: 499, reason: "Dropped by operator" };
      } else if (raw === original) {
        resolution = { action };
      } else if (item.phase === "request") {
        const { method, path, headers, body } = parseRawRequest(raw);
        resolution = { action: "modify", method, path, headers, body_utf8: body };
      } else {
        const { statusCode, headers, body } = parseRawResponse(raw);
        resolution = { action: "modify", status_code: statusCode, headers, body_utf8: body };
      }
      await onResolve(item.id, resolution);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const selection = (): MessageSelection => {
    if (item.phase === "request" && draft !== null) {
      const { method, path, url, headers, body } = parseRawRequest(raw);
      return {
        ref: {
          kind: "raw",
          request: {
            method,
            url: url ?? buildTrafficUrl({ host: item.host, path }),
            headers,
            body,
          },
        },
        side: "request",
        rawText: raw,
      };
    }
    return { ref: { kind: "intercept", id: item.id }, side: item.phase, rawText: raw };
  };

  return (
    <div
      {...bind(selection)}
      className="pro-card"
      style={{
        marginBottom: "var(--space-sm)",
        padding: "var(--space-sm)",
        display: "flex",
        flexDirection: "column",
        gap: "var(--space-xs)",
      }}
    >
      <div
        className="wb-toolbar-group"
        style={{ justifyContent: "space-between", flexWrap: "wrap" }}
      >
        <span className="mono" style={{ fontWeight: 600 }}>
          #{item.id} [{item.phase}] {item.method} {item.host}
        </span>
        <div className="wb-toolbar-group" style={{ flexWrap: "wrap" }}>
          <button
            type="button"
            className="wb-btn wb-btn-primary"
            disabled={busy}
            onClick={() => void resolve("forward")}
          >
            <PlayIcon size={13} />
            Forward
          </button>
          <button
            type="button"
            className="wb-btn wb-btn-danger"
            disabled={busy}
            onClick={() => void resolve("drop")}
          >
            <CloseCircleIcon size={13} />
            Drop
          </button>
          {item.phase === "request" && (
            <button
              type="button"
              className="wb-btn"
              disabled={busy}
              onClick={() => run("repeater", selection)}
            >
              <ArrowRightUpIcon size={13} />
              Send to Repeater
            </button>
          )}
        </div>
      </div>
      <textarea
        aria-label={`Raw intercepted ${item.phase} ${item.id}`}
        className="wb-textarea"
        rows={8}
        spellCheck={false}
        value={raw}
        onChange={(e) => {
          setDraft(e.target.value);
          setError("");
        }}
      />
      {error && <RuneCallout tone="danger" description={error} />}
    </div>
  );
}

export function TrafficPane({
  section,
  isTabActive,
  exchanges,
  pendingIntercepts,
  rewriteRules,
  wsFrames,
  interceptEnabled,
  proxyAddr,
  openingBrowser,
  onOpenBrowser,
  defaultTargetUrl,
  spinnerStyle,
  repeaterSeed,
  onConsumeRepeaterSeed,
  onToggleIntercept,
  onResolveIntercept,
  onUpsertRewriteRule,
  onDeleteRewriteRule,
  onRefreshTraffic,
  locale = "en",
}: Props) {
  const { bind, openMenu, run } = useMessageActions();
  const [interceptTab, setInterceptTab] = useState<"queue" | "rewrite" | "ws" | "luau" | "oast">(
    "queue",
  );
  const [caCertificate, setCaCertificate] = useState<{ pem: string; path: string } | null>(null);
  const [oastStatus, setOastStatus] = useState<OastStatusItem>({
    running: false,
    listen_addr: null,
    sample_url: null,
    hits_total: 0,
  });
  const [oastHits, setOastHits] = useState<OastCallbackItem[]>([]);
  const [searchMode, setSearchMode] = useState<"fts" | "httpql">("fts");
  const [snippetLang, setSnippetLang] = useState<SnippetLang>("curl");
  const [repSnippetLang, setRepSnippetLang] = useState<SnippetLang>("curl");
  const [annotations, setAnnotations] = useState<Record<number, TrafficAnnotationItem>>({});
  const [annColor, setAnnColor] = useState<AnnotationColor>("accent");
  const [annTagsText, setAnnTagsText] = useState("");
  const [annNoteText, setAnnNoteText] = useState("");
  const [purgeHost, setPurgeHost] = useState("");
  const [sessionCookies, setSessionCookies] = useState<SessionCookieItem[]>([]);
  const [authMacros, setAuthMacros] = useState<AuthMacroItem[]>([]);
  const [cookieDomain, setCookieDomain] = useState("127.0.0.1");
  const [cookieName, setCookieName] = useState("session");
  const [cookieVal, setCookieVal] = useState("");
  const [macroName, setMacroName] = useState("Refresh JWT");
  const [macroUrl, setMacroUrl] = useState(`${defaultTargetUrl}/api/login`);
  const [macroExtract, setMacroExtract] = useState("token");
  const [luauScript, setLuauScript] = useState(
    `function on_request(req)\n  req.headers = req.headers or {}\n  req.headers["X-Penta-Hook"] = "active"\n  req.headers["X-Penta-Sig"] = penta.hmac_sha256("lab-key", req.body or "")\n  return req\nend`,
  );
  const [luauHookName, setLuauHookName] = useState("Sign requests (HMAC)");
  const [savedLuauHooks, setSavedLuauHooks] = useState<LuauHookItem[]>([]);
  const [sseEvents, setSseEvents] = useState<SseEventItem[]>([]);
  const [luauSamplePayload, setLuauSamplePayload] = useState(
    JSON.stringify(
      { method: "GET", path: "/api/invoices/101", headers: { Accept: "application/json" } },
      null,
      2,
    ),
  );
  const [luauOutput, setLuauOutput] = useState<string>("");
  const [luauBusy, setLuauBusy] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [statusChip, setStatusChip] = useState<StatusChip>("all");
  const [hideStatic, setHideStatic] = useState(false);
  const [ftsIds, setFtsIds] = useState<Set<number> | null>(null);
  const [selectedId, setSelectedId] = useState<number>(0);
  const [hoveredHttpId, setHoveredHttpId] = useState<number | null>(null);
  const [reqMode, setReqMode] = useState<InspectorMode>("pretty");
  const [resMode, setResMode] = useState<InspectorMode>("pretty");
  const [notice, setNotice] = useState<{ text: string; tone: "info" | "warn" | "danger" } | null>(
    null,
  );
  const searchSeqRef = useRef(0);

  const showNotice = (text: string, tone: "info" | "warn" | "danger" = "info") => {
    setNotice({ text, tone });
  };

  const [repTabs, setRepTabs] = useState<RepeaterTabItem[]>(() => {
    const saved = section === "repeater" ? loadRepeaterTabs() : [];
    return saved.length > 0 ? saved : [createRepeaterTab(1, defaultTargetUrl)];
  });
  const nextRepTabRef = useRef(0);
  if (nextRepTabRef.current === 0) {
    nextRepTabRef.current =
      repTabs.reduce((max, tab) => Math.max(max, Number(tab.id.replace(/^rep-/, "")) || 0), 0) + 1;
  }
  const [selectedRepTabId, setActiveRepTabId] = useState<string>();
  const [repEditTab, setRepEditTab] = useState<"raw" | "session">("raw");
  const [repResMode, setRepResMode] = useState<RepeaterResMode>("pretty");
  const [repAction, setRepAction] = useState<"send" | "probe" | "diff" | null>(null);
  const repBusy = repAction !== null;

  const activeRep = repTabs.find((t) => t.id === selectedRepTabId) ?? repTabs[0];
  const activeRepTabId = activeRep?.id ?? "";
  const repRaw = activeRep?.raw ?? "";
  const repTarget = activeRep?.target ?? "";
  const repResponse = activeRep?.response ?? "";
  const repMeta = activeRep?.meta ?? null;
  const roleDiffResult = activeRep?.roleDiffResult ?? null;

  const updateActiveRep = (patch: Partial<RepeaterTabItem>) => {
    setRepTabs((prev) => prev.map((t) => (t.id === activeRepTabId ? { ...t, ...patch } : t)));
  };

  const readRepeaterRequest = (): RepeaterRequest | null => {
    try {
      const { method, path, url, headers, body } = parseRawRequest(repRaw);
      if (url) {
        return { method, url, headers, body };
      }
      const origin = /^https?:\/\/[^/?#\\]+(?=\/?$)/i.exec(repTarget.trim())?.[0];
      const target = origin ? parseHttpUrl(origin) : null;
      if (!target || target.username || target.password) {
        throw new Error("Enter a target origin like https://example.com:8443.");
      }
      if (!path.startsWith("/")) {
        throw new Error("Start the request path with /, or include a complete HTTP or HTTPS URL.");
      }
      return { method, url: `${target.origin}${path}`, headers, body };
    } catch (err) {
      showNotice(err instanceof Error ? err.message : String(err), "danger");
      return null;
    }
  };

  const repeaterRequestSelection = (): MessageSelection | null => {
    const request = readRepeaterRequest();
    return request ? { ref: { kind: "raw", request }, side: "request", rawText: repRaw } : null;
  };
  const repeaterResponseSelection = repMeta?.trafficId
    ? { ...trafficMessage(repMeta.trafficId, "response"), rawText: repResponse }
    : undefined;

  const sendOnShortcut = (e: ReactKeyboardEvent<HTMLInputElement | HTMLTextAreaElement>) => {
    if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
      e.preventDefault();
      void handleSendRepeater();
    }
  };

  const handleAddRepTab = () => {
    const n = nextRepTabRef.current++;
    const tab = createRepeaterTab(n, defaultTargetUrl);
    setRepTabs((prev) => [...prev, tab]);
    setActiveRepTabId(tab.id);
    setRepEditTab("raw");
  };

  const handleCloseRepTab = (tabId: string) => {
    if (repTabs.length <= 1) {
      return;
    }
    const next = repTabs.filter((t) => t.id !== tabId);
    setRepTabs(next);
    if (activeRepTabId === tabId && next[0]) {
      setActiveRepTabId(next[0].id);
    }
  };

  const [ruleName, setRuleName] = useState("Add audit header");
  const [rulePhase, setRulePhase] = useState<"request" | "response">("request");
  const [rulePathRegex, setRulePathRegex] = useState("/api/.*");
  const [ruleActionKind, setRuleActionKind] = useState<"set_header" | "replace_body_regex">(
    "set_header",
  );
  const [ruleKeyOrPattern, setRuleKeyOrPattern] = useState("X-Penta-Audit");
  const [ruleValOrRepl, setRuleValOrRepl] = useState("authorized-test");

  useEffect(() => {
    if (section !== "repeater" || !repeaterSeed) {
      return;
    }
    setRepTabs((prev) =>
      prev.map((tab) =>
        tab.id === activeRepTabId
          ? {
              ...tab,
              ...draftFromRequest(repeaterSeed),
              response: "",
              meta: null,
              roleDiffResult: null,
            }
          : tab,
      ),
    );
    setRepEditTab("raw");
    onConsumeRepeaterSeed();
  }, [section, repeaterSeed, activeRepTabId, onConsumeRepeaterSeed]);

  useEffect(() => {
    if (section !== "repeater") {
      return;
    }
    try {
      const drafts = repTabs.map(({ id, name, target, raw }) => ({ id, name, target, raw }));
      window.localStorage.setItem(REPEATER_STORAGE_KEY, JSON.stringify(drafts));
    } catch {
      // Keep requests usable when local storage is unavailable or full.
    }
  }, [section, repTabs]);

  const filtered = useMemo(() => {
    let base = exchanges;
    if (hideStatic) {
      base = base.filter((e) => !RE_STATIC_ASSET.test(e.path));
    }
    if (ftsIds) {
      base = base.filter((e) => ftsIds.has(e.id));
    } else {
      const q = searchQuery.trim().toLowerCase();
      if (q) {
        base = base.filter(
          (e) =>
            e.path.toLowerCase().includes(q) ||
            e.host.toLowerCase().includes(q) ||
            e.method.toLowerCase().includes(q) ||
            e.requestRaw.toLowerCase().includes(q) ||
            e.responseRaw.toLowerCase().includes(q),
        );
      }
    }
    if (statusChip === "2xx") {
      return base.filter((e) => e.statusCode >= 200 && e.statusCode < 300);
    }
    if (statusChip === "4xx") {
      return base.filter((e) => e.statusCode >= 400 && e.statusCode < 500);
    }
    if (statusChip === "5xx") {
      return base.filter((e) => e.statusCode >= 500);
    }
    if (statusChip === "write") {
      return base.filter((e) =>
        ["POST", "PUT", "PATCH", "DELETE"].includes(e.method.toUpperCase()),
      );
    }
    return base;
  }, [exchanges, searchQuery, ftsIds, statusChip, hideStatic]);

  const parentRef = useRef<HTMLDivElement | null>(null);
  const historyFilterInputRef = useRef<HTMLInputElement | null>(null);
  const historyInnerRef = useRef<HTMLDivElement | null>(null);
  const historyRowSliderRef = useRef<HTMLSpanElement | null>(null);
  const historyRowHoverRef = useRef<HTMLSpanElement | null>(null);
  const httpRowRefs = useRef<Map<number, HTMLButtonElement>>(new Map());
  const interceptBodyRef = useRef<HTMLDivElement | null>(null);
  const repTabsRef = useRef<HTMLDivElement | null>(null);
  const repTabPillRef = useRef<HTMLSpanElement | null>(null);
  const repBodyRef = useRef<HTMLDivElement | null>(null);
  const repEditBodyRef = useRef<HTMLDivElement | null>(null);
  const virtualizer = useVirtualizer({
    count: filtered.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => 30,
    overscan: 8,
  });

  const selected = filtered.find((e) => e.id === selectedId) ?? filtered[0] ?? null;
  const selectedExchangeId = selected?.id ?? null;
  const historyRequestSelection = selected ? trafficMessage(selected.id) : null;
  const historyResponseSelection = selected?.responseRaw
    ? trafficMessage(selected.id, "response")
    : null;
  const historyPreferredSelection = historyResponseSelection ?? historyRequestSelection;

  useEffect(() => {
    if (selectedExchangeId === null) {
      setAnnColor("accent");
      setAnnTagsText("");
      setAnnNoteText("");
      return;
    }
    const existing = annotations[selectedExchangeId];
    setAnnColor(normalizeAnnotationColor(existing?.color));
    setAnnTagsText(existing ? existing.tags.join(", ") : "");
    setAnnNoteText(existing?.note ?? "");
  }, [selectedExchangeId, annotations]);

  useFlipIndicator(historyInnerRef, historyRowSliderRef, {
    activeKey:
      section === "history" && selected ? `${statusChip}:${hideStatic}:${selected.id}` : null,
    getTarget: (el) => el.querySelector<HTMLElement>(".wb-http-row.selected"),
    duration: 250,
  });

  useFlipIndicator(historyInnerRef, historyRowHoverRef, {
    activeKey:
      section === "history" && hoveredHttpId !== null && hoveredHttpId !== selected?.id
        ? `${statusChip}:${hideStatic}:${hoveredHttpId}`
        : null,
    getTarget: () =>
      hoveredHttpId !== null ? (httpRowRefs.current.get(hoveredHttpId) ?? null) : null,
    duration: 190,
  });

  useFlipIndicator(repTabsRef, repTabPillRef, {
    activeKey:
      section === "repeater"
        ? `${activeRepTabId}:${repTabs.map((t) => `${t.id}:${t.name}`).join("|")}`
        : null,
    getTarget: (el) => el.querySelector<HTMLElement>(".pro-rep-tab.active"),
    duration: 250,
  });

  useDirectionalSlide(
    interceptBodyRef,
    interceptTab,
    ["queue", "rewrite", "ws", "luau", "oast"],
    30,
    250,
  );

  useEffect(() => {
    let active = true;
    void (async () => {
      try {
        if (section === "history") {
          const rows = await invokeNative<TrafficAnnotationItem[]>("list_traffic_annotations_cmd");
          if (active && rows) {
            const map: Record<number, TrafficAnnotationItem> = {};
            for (const r of rows) {
              map[r.traffic_id] = r;
            }
            setAnnotations(map);
          }
          return;
        }
        if (section === "repeater" && repEditTab === "session") {
          const [cookiesRes, macrosRes] = await Promise.allSettled([
            invokeNative<SessionCookieItem[]>("list_session_cookies_cmd"),
            invokeNative<AuthMacroItem[]>("list_auth_macros_cmd"),
          ]);
          if (!active) {
            return;
          }
          const errs: string[] = [];
          if (cookiesRes.status === "fulfilled") {
            if (cookiesRes.value) {
              setSessionCookies(cookiesRes.value);
            }
          } else {
            errs.push(`cookies (${String(cookiesRes.reason)})`);
          }
          if (macrosRes.status === "fulfilled") {
            if (macrosRes.value) {
              setAuthMacros(macrosRes.value);
            }
          } else {
            errs.push(`macros (${String(macrosRes.reason)})`);
          }
          if (errs.length > 0) {
            setNotice({ text: `Failed to load session data: ${errs.join("; ")}`, tone: "warn" });
          }
          return;
        }
        if (section !== "intercept") {
          return;
        }
        if (interceptTab === "luau") {
          const res = await invokeNative<LuauHookItem[]>("list_luau_hooks_cmd");
          if (active && res) {
            setSavedLuauHooks(res);
          }
        } else if (interceptTab === "ws") {
          const res = await invokeNative<SseEventItem[]>("list_sse_events_cmd", { limit: 80 });
          if (active && res) {
            setSseEvents(res);
          }
        } else if (interceptTab === "oast") {
          const [statusRes, hitsRes] = await Promise.allSettled([
            invokeNative<OastStatusItem>("get_oast_status_cmd"),
            invokeNative<OastCallbackItem[]>("list_oast_callbacks_cmd", { limit: 60 }),
          ]);
          if (!active) {
            return;
          }
          const errs: string[] = [];
          if (statusRes.status === "fulfilled") {
            if (statusRes.value) {
              setOastStatus(statusRes.value);
            }
          } else {
            errs.push(`OAST status (${String(statusRes.reason)})`);
          }
          if (hitsRes.status === "fulfilled") {
            if (hitsRes.value) {
              setOastHits(hitsRes.value);
            }
          } else {
            errs.push(`OAST callbacks (${String(hitsRes.reason)})`);
          }
          if (errs.length > 0) {
            setNotice({ text: `Failed to load OAST state: ${errs.join("; ")}`, tone: "warn" });
          }
        }
      } catch (err) {
        if (active) {
          setNotice({ text: `Traffic panel load error: ${String(err)}`, tone: "danger" });
        }
      }
    })();
    return () => {
      active = false;
    };
  }, [section, interceptTab, repEditTab]);
  useDirectionalSlide(
    repBodyRef,
    activeRepTabId,
    repTabs.map((t) => t.id),
    28,
    240,
  );
  useDirectionalSlide(repEditBodyRef, repEditTab, ["headers", "body", "session"], 22, 210);

  useEffect(() => {
    if (section !== "history" || !isTabActive) {
      return;
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.defaultPrevented) return;
      const target = e.target as HTMLElement | null;
      const isEditableTarget =
        target !== null &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable);

      const filterShortcut = resolveHistoryFilterShortcut(e, searchQuery.length > 0);
      if (filterShortcut === "focus_filter") {
        e.preventDefault();
        historyFilterInputRef.current?.focus();
        historyFilterInputRef.current?.select();
        return;
      }
      if (
        filterShortcut === "clear_filter" &&
        (!isEditableTarget || target === historyFilterInputRef.current)
      ) {
        e.preventDefault();
        searchSeqRef.current += 1;
        setSearchQuery("");
        setFtsIds(null);
        return;
      }

      if (isEditableTarget || filtered.length === 0) {
        return;
      }
      const idx = filtered.findIndex((item) => item.id === selected?.id);
      if (!e.metaKey && !e.ctrlKey && (e.key === "j" || e.key === "ArrowDown")) {
        e.preventDefault();
        const next = filtered[Math.min(filtered.length - 1, idx + 1)];
        if (next) {
          setSelectedId(next.id);
          httpRowRefs.current.get(next.id)?.focus();
        }
      } else if (!e.metaKey && !e.ctrlKey && (e.key === "k" || e.key === "ArrowUp")) {
        e.preventDefault();
        const prev = filtered[Math.max(0, idx - 1)];
        if (prev) {
          setSelectedId(prev.id);
          httpRowRefs.current.get(prev.id)?.focus();
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [section, isTabActive, filtered, selected, searchQuery]);

  const handleFtsSearch = async (query: string) => {
    setSearchQuery(query);
    const seq = ++searchSeqRef.current;
    if (!query.trim()) {
      setFtsIds(null);
      return;
    }
    try {
      const hits = await invokeNative<Array<{ record: { id: number } }>>("search_traffic_fts", {
        query,
        limit: 250,
      });
      if (seq !== searchSeqRef.current) {
        return;
      }
      if (hits) {
        setFtsIds(new Set(hits.map((h) => h.record.id)));
      } else {
        setFtsIds(null);
      }
    } catch (err) {
      if (seq === searchSeqRef.current) {
        setFtsIds(null);
        showNotice(`FTS traffic search failed: ${String(err)}`, "warn");
      }
    }
  };

  const handleGetCa = async () => {
    try {
      const certificate = await invokeNative<{ pem: string; path: string }>("get_proxy_ca");
      if (certificate) {
        setCaCertificate(certificate);
      } else {
        showNotice("The proxy CA is available inside Penta.app.");
      }
    } catch (err) {
      showNotice(String(err), "danger");
    }
  };

  const handleSendRepeater = async () => {
    if (repBusy) {
      return;
    }
    const request = readRepeaterRequest();
    if (!request) {
      return;
    }
    const { method, url, headers, body } = request;
    const targetTabId = activeRepTabId;
    setRepAction("send");
    setNotice(null);
    setRepTabs((prev) =>
      prev.map((t) => (t.id === targetTabId ? { ...t, roleDiffResult: null } : t)),
    );
    try {
      const res = await invokeNative<ReplayResponseItem>("replay_http_request", {
        method,
        url,
        headers,
        bodyUtf8: body,
      });
      if (res) {
        const meta = {
          statusCode: res.status_code,
          durationMs: res.duration_ms,
          bytes: new TextEncoder().encode(res.body_utf8).length,
          trafficId: res.traffic_id,
        };
        const response = buildRawResponse({
          statusCode: res.status_code,
          headers: res.headers,
          body: res.body_utf8,
        });
        setRepTabs((prev) =>
          prev.map((t) => (t.id === targetTabId ? { ...t, meta, response } : t)),
        );
        if (repResMode === "diff") {
          setRepResMode("pretty");
        }
        onRefreshTraffic();
      } else {
        showNotice("HTTP replay runs inside Penta.app.");
      }
    } catch (err) {
      setRepTabs((prev) =>
        prev.map((t) =>
          t.id === targetTabId
            ? { ...t, meta: null, response: `Request blocked: ${String(err)}` }
            : t,
        ),
      );
    } finally {
      setRepAction(null);
    }
  };

  const handleQuickProbe = async () => {
    if (repBusy) {
      return;
    }
    const request = readRepeaterRequest();
    if (!request) {
      return;
    }
    setRepAction("probe");
    try {
      const res = await invokeNative<{
        url: string;
        status_code: number;
        title?: string | null;
        detected_tech: string[];
      }>("run_tier0_probe", { url: request.url });
      if (res) {
        showNotice(
          `Probe ${res.url}: HTTP ${res.status_code}${res.title ? ` (${res.title})` : ""}${
            res.detected_tech.length > 0 ? `, tech: ${res.detected_tech.join(", ")}` : ""
          }`,
          "info",
        );
        onRefreshTraffic();
      } else {
        showNotice("Tier-0 HTTP probe runs inside Penta.app.", "info");
      }
    } catch (err) {
      showNotice(`Probe blocked: ${String(err)}`, "danger");
    } finally {
      setRepAction(null);
    }
  };

  const handleRoleDiff = async () => {
    if (repBusy) {
      return;
    }
    const request = readRepeaterRequest();
    if (!request) {
      return;
    }
    const targetTabId = activeRepTabId;
    setRepAction("diff");
    try {
      const diff = await invokeNative<RoleDiffResponseItem>("diff_auth_roles_request", {
        method: request.method,
        url: request.url,
        baselineRole: "user_b",
        testRole: "user_a",
      });
      if (diff) {
        setRepTabs((prev) =>
          prev.map((t) => (t.id === targetTabId ? { ...t, roleDiffResult: diff } : t)),
        );
        setRepResMode("diff");
        onRefreshTraffic();
      } else {
        showNotice("Role Diff requires sealed Vault credentials inside Penta.app.", "info");
      }
    } catch (err) {
      showNotice(`Role Diff failed: ${String(err)}`, "danger");
    } finally {
      setRepAction(null);
    }
  };

  const handleExportHar = async () => {
    try {
      const har = await invokeNative<string>("export_traffic_har_json", { limit: 500 });
      if (har) {
        if (typeof navigator !== "undefined" && navigator.clipboard) {
          try {
            await navigator.clipboard.writeText(har);
          } catch (clipErr) {
            showNotice(`HAR generated, but clipboard write failed: ${String(clipErr)}`, "warn");
            return;
          }
        }
        showNotice(
          `Copied HAR 1.2 (${new TextEncoder().encode(har).byteLength} bytes) to clipboard.`,
          "info",
        );
      } else {
        showNotice("HAR 1.2 export runs inside Penta.app.", "info");
      }
    } catch (err) {
      showNotice(`HAR export failed: ${String(err)}`, "danger");
    }
  };

  const handleSaveAnnotation = async (overrides?: {
    bookmarked?: boolean;
    color?: AnnotationColor;
  }) => {
    if (!selected) {
      return;
    }
    const cur = annotations[selected.id];
    const nextColor = overrides?.color ?? annColor;
    const nextBookmarked = overrides?.bookmarked ?? cur?.bookmarked ?? false;
    const next: TrafficAnnotationItem = {
      traffic_id: selected.id,
      color: nextColor,
      bookmarked: nextBookmarked,
      tags: annTagsText
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
      note: annNoteText.trim(),
      updated_at_ms: Date.now(),
    };
    try {
      const saved = await invokeNative<TrafficAnnotationItem>("upsert_traffic_annotation_cmd", {
        trafficId: next.traffic_id,
        color: next.color,
        bookmarked: next.bookmarked,
        tags: next.tags,
        note: next.note,
      });
      setAnnotations((prev) => ({ ...prev, [selected.id]: saved ?? next }));
      if (overrides?.bookmarked !== undefined) {
        showNotice(
          next.bookmarked
            ? `Bookmarked exchange #${selected.id} (${next.color}).`
            : `Removed bookmark on #${selected.id}.`,
          "info",
        );
      } else {
        showNotice(`Saved ${next.color} annotation on exchange #${selected.id}.`, "info");
      }
    } catch (err) {
      showNotice(`Failed to save annotation: ${String(err)}`, "danger");
    }
  };

  const handleCopyRepeaterCode = async () => {
    const request = readRepeaterRequest();
    if (!request) {
      return;
    }
    const { method, url, headers, body } = request;
    try {
      const code = await invokeNative<string>("generate_request_snippet_cmd", {
        method,
        url,
        headers,
        bodyUtf8: body,
        lang: repSnippetLang,
        redactAuth: true,
      });
      const text = code ?? buildRepeaterSnippetFallback(method, url, headers, body, repSnippetLang);
      if (typeof navigator !== "undefined" && navigator.clipboard) {
        await navigator.clipboard.writeText(text);
      }
      const langMeta = CODE_SNIPPET_OPTIONS.find((o) => o.value === repSnippetLang);
      showNotice(
        `Copied ${langMeta?.label ?? repSnippetLang} snippet from Repeater (auth headers redacted).`,
        "info",
      );
    } catch (err) {
      showNotice(`Failed to copy ${repSnippetLang} snippet: ${String(err)}`, "danger");
    }
  };

  const handlePurgeByHost = async () => {
    const host = purgeHost.trim();
    if (!host) {
      return;
    }
    try {
      const deleted = await invokeNative<number>("purge_traffic_cmd", { host });
      showNotice(`Purged ${deleted ?? 0} traffic exchange(s) for host "${host}".`, "info");
      setPurgeHost("");
      onRefreshTraffic();
    } catch (err) {
      showNotice(`Failed to purge traffic for "${host}": ${String(err)}`, "danger");
    }
  };

  const handleAddRule = () => {
    if (!ruleName.trim() || !ruleKeyOrPattern.trim()) {
      return;
    }
    const id = `rule-${Date.now()}`;
    const action =
      ruleActionKind === "set_header"
        ? ({ kind: "set_header", name: ruleKeyOrPattern.trim(), value: ruleValOrRepl } as const)
        : ({
            kind: "replace_body_regex",
            pattern: ruleKeyOrPattern.trim(),
            replacement: ruleValOrRepl,
          } as const);
    onUpsertRewriteRule({
      id,
      name: ruleName.trim(),
      enabled: true,
      priority: (rewriteRules.length + 1) * 10,
      phase: rulePhase,
      matcher: { path_regex: rulePathRegex.trim() || undefined },
      actions: [action],
    });
    showNotice(`Saved rewrite rule "${ruleName.trim()}".`, "info");
  };

  if (section === "history") {
    const chips: Array<{ id: StatusChip; label: string }> = [
      { id: "all", label: "All" },
      { id: "2xx", label: "2xx" },
      { id: "4xx", label: "4xx" },
      { id: "5xx", label: "5xx" },
      { id: "write", label: "POST/PUT" },
    ];

    return (
      <div className="wb-pane" style={{ flex: 1 }}>
        <div
          className="wb-toolbar"
          style={{
            flexWrap: "wrap",
            height: "auto",
            minHeight: "var(--toolbar-h)",
            padding: "6px var(--space-md)",
            rowGap: 6,
          }}
        >
          <div
            className="wb-toolbar-group"
            style={{ width: "100%", justifyContent: "space-between", flexWrap: "wrap", rowGap: 6 }}
          >
            <div className="wb-toolbar-group" style={{ flex: 1, minWidth: 260 }}>
              <SlidingSeg activeKey={searchMode}>
                <button
                  type="button"
                  className={`wb-seg-btn ${searchMode === "fts" ? "active" : ""}`}
                  onClick={() => setSearchMode("fts")}
                >
                  FTS
                </button>
                <button
                  type="button"
                  className={`wb-seg-btn ${searchMode === "httpql" ? "active" : ""}`}
                  onClick={() => setSearchMode("httpql")}
                >
                  HTTPQL
                </button>
              </SlidingSeg>
              <MagnifierIcon size={14} style={{ color: "var(--ink-muted)", flexShrink: 0 }} />
              <input
                ref={historyFilterInputRef}
                aria-label="Search traffic FTS5 or HTTPQL"
                title={tr(locale, "traffic.filterShortcutHint")}
                value={searchQuery}
                onChange={(e) => {
                  const q = e.target.value;
                  if (searchMode === "httpql") {
                    setSearchQuery(q);
                    const seq = ++searchSeqRef.current;
                    if (!q.trim()) {
                      setFtsIds(null);
                    } else {
                      void invokeNative<number[]>("search_traffic_httpql_cmd", {
                        query: q,
                        limit: 500,
                      })
                        .then((ids) => {
                          if (seq === searchSeqRef.current && ids) {
                            setFtsIds(new Set(ids));
                          }
                        })
                        .catch(() => {
                          // Keep typing until HTTPQL expression completes
                        });
                    }
                  } else {
                    void handleFtsSearch(q);
                  }
                }}
                placeholder={
                  searchMode === "httpql"
                    ? "req.method=POST AND resp.code>=400"
                    : "Filter traffic (FTS5 URL, headers, body)…"
                }
                className="wb-input mono"
                style={{ flex: 1, maxWidth: 360 }}
              />
              <span
                className="mono"
                style={{
                  fontSize: "var(--text-2xs)",
                  color: "var(--ink-muted)",
                  whiteSpace: "nowrap",
                }}
              >
                {tr(locale, "traffic.filterShortcutHint")}
              </span>
            </div>
            <div className="wb-toolbar-group" style={{ gap: "var(--space-xs)", flexShrink: 0 }}>
              <SlidingChips activeKey={statusChip}>
                {chips.map((c) => (
                  <button
                    key={c.id}
                    type="button"
                    className={`pro-chip ${statusChip === c.id ? "active" : ""}`}
                    onClick={() => setStatusChip(c.id)}
                  >
                    {c.label}
                  </button>
                ))}
              </SlidingChips>
              <button
                type="button"
                className={`pro-chip ${hideStatic ? "active" : ""}`}
                title="Hide static asset requests (png, svg, css, js, fonts)"
                onClick={() => setHideStatic((v) => !v)}
              >
                {tr(locale, "traffic.hideStatic")}
              </button>
            </div>
          </div>
          <div className="wb-toolbar-group" style={{ width: "100%", flexWrap: "wrap", rowGap: 6 }}>
            <ProSelect
              ariaLabel="Code snippet language"
              value={snippetLang}
              options={CODE_SNIPPET_OPTIONS.map((o) => ({ value: o.value, label: o.label }))}
              onChange={(v) => setSnippetLang(v as SnippetLang)}
            />
            <button
              type="button"
              className="wb-btn"
              disabled={!selected}
              onClick={async () => {
                if (!selected) {
                  return;
                }
                if (snippetLang === "curl") {
                  run("copy_curl", trafficMessage(selected.id));
                  return;
                }
                try {
                  const { method, url, headers, body } = requestFromExchange(selected);
                  const code = await invokeNative<string>("generate_request_snippet_cmd", {
                    method,
                    url,
                    headers,
                    bodyUtf8: body,
                    lang: snippetLang,
                    redactAuth: true,
                  });
                  const text =
                    code ?? buildRepeaterSnippetFallback(method, url, headers, body, snippetLang);
                  if (typeof navigator !== "undefined" && navigator.clipboard) {
                    await navigator.clipboard.writeText(text);
                  }
                  showNotice(`Copied ${snippetLang} snippet (auth headers redacted).`, "info");
                } catch (err) {
                  showNotice(`Failed to copy ${snippetLang} snippet: ${String(err)}`, "danger");
                }
              }}
            >
              <CopyIcon size={14} />
              {tr(locale, "traffic.copyCode")}
            </button>
            <button
              type="button"
              className="wb-btn"
              disabled={!selected}
              onClick={() => {
                if (!selected) {
                  return;
                }
                const cur = annotations[selected.id];
                void handleSaveAnnotation({ bookmarked: !cur?.bookmarked });
              }}
            >
              {selected && annotations[selected.id]?.bookmarked
                ? tr(locale, "traffic.bookmarked")
                : tr(locale, "traffic.bookmark")}
            </button>
            <button
              type="button"
              className="wb-btn"
              disabled={!selected}
              onClick={() => run("repeater", historyRequestSelection)}
            >
              <ArrowRightUpIcon size={14} />
              {tr(locale, "traffic.sendToRepeater")}
            </button>
            <button
              type="button"
              className="wb-btn"
              disabled={!selected}
              onClick={() => run("intruder", historyRequestSelection)}
            >
              {tr(locale, "traffic.sendToIntruder")}
            </button>
            <button
              type="button"
              className="wb-btn"
              disabled={!selected}
              onClick={() => run("decoder", historyPreferredSelection)}
            >
              Decoder
            </button>
            <button
              type="button"
              className="wb-btn"
              disabled={!selected}
              onClick={() => run("comparer", historyPreferredSelection)}
            >
              Comparer
            </button>
            <button
              type="button"
              className="wb-btn"
              disabled={exchanges.length === 0}
              onClick={() => void handleExportHar()}
            >
              <DownloadMinimalisticIcon size={14} />
              HAR
            </button>
            <input
              aria-label={tr(locale, "traffic.purgeHostPlaceholder")}
              className="wb-input mono"
              style={{ width: 170 }}
              value={purgeHost}
              onChange={(e) => setPurgeHost(e.target.value)}
              placeholder={selected?.host ?? tr(locale, "traffic.purgeHostPlaceholder")}
            />
            <button
              type="button"
              className="wb-btn"
              disabled={exchanges.length === 0 || !purgeHost.trim()}
              onClick={() => void handlePurgeByHost()}
            >
              <TrashBinMinimalisticIcon size={13} />
              {tr(locale, "traffic.purgeHost")}
            </button>
            <button
              type="button"
              className="wb-btn"
              disabled={exchanges.length === 0}
              onClick={async () => {
                try {
                  const deleted = await invokeNative<number>("purge_traffic_cmd", { host: null });
                  showNotice(`Purged ${deleted ?? exchanges.length} traffic exchange(s).`, "info");
                  onRefreshTraffic();
                } catch (err) {
                  showNotice(`Failed to purge traffic: ${String(err)}`, "danger");
                }
              }}
            >
              <TrashBinMinimalisticIcon size={13} />
              {tr(locale, "traffic.purgeAll")}
            </button>
          </div>
        </div>

        {notice && (
          <div style={{ padding: "var(--space-sm) var(--space-md) 0" }}>
            <RuneCallout
              tone={notice.tone}
              description={notice.text}
              onDismiss={() => setNotice(null)}
            />
          </div>
        )}

        {exchanges.length === 0 ? (
          <div className="wb-empty">
            <strong>{tr(locale, "traffic.emptyHistory")}</strong>
            <span>Open a testing browser from Intercept, or send a request from Repeater.</span>
          </div>
        ) : (
          <div className="wb-split-v">
            <div className="wb-pane wb-pane-bottom-border">
              <div className="wb-http-head">
                <span>#</span>
                <span>Method</span>
                <span>Status</span>
                <span>Tool</span>
                <span>URL</span>
              </div>
              <div ref={parentRef} className="wb-scroll">
                <div
                  ref={historyInnerRef}
                  role="listbox"
                  aria-label="HTTP traffic exchanges"
                  className="tern-table-wrap"
                  style={{ height: `${virtualizer.getTotalSize()}px`, position: "relative" }}
                  onMouseLeave={() => setHoveredHttpId(null)}
                >
                  <span
                    ref={historyRowHoverRef}
                    aria-hidden="true"
                    className="tern-row-hover-slider"
                  />
                  <span ref={historyRowSliderRef} aria-hidden="true" className="tern-row-slider" />
                  {virtualizer.getVirtualItems().map((row) => {
                    const item = filtered[row.index];
                    if (!item) {
                      return null;
                    }
                    const active = item.id === selected?.id;
                    const selection = trafficMessage(item.id);
                    return (
                      <button
                        key={item.id}
                        ref={(node) => {
                          if (node) {
                            httpRowRefs.current.set(item.id, node);
                          } else {
                            httpRowRefs.current.delete(item.id);
                          }
                        }}
                        type="button"
                        role="option"
                        aria-selected={active}
                        className={`wb-http-row ${active ? "selected" : ""}`}
                        style={{ height: `${row.size}px`, transform: `translateY(${row.start}px)` }}
                        onMouseEnter={() => setHoveredHttpId(item.id)}
                        {...bind(selection)}
                        onFocus={() => setSelectedId(item.id)}
                        onClick={() => setSelectedId(item.id)}
                        onContextMenu={(event) => {
                          event.currentTarget.focus({ preventScroll: true });
                          openMenu(event, selection);
                        }}
                      >
                        <span style={{ color: "var(--ink-muted)" }}>#{item.id}</span>
                        <span className={methodClass(item.method)}>{item.method}</span>
                        <span className={statusClass(item.statusCode)}>{item.statusCode}</span>
                        <span style={{ textTransform: "capitalize" }}>
                          {item.tool ?? "unknown"}
                        </span>
                        <span
                          style={{
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                          }}
                        >
                          {buildTrafficUrl(item)}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>

            <div className="wb-split-h">
              <div className="wb-pane wb-pane-right-border">
                {selected && (
                  <div
                    className="wb-toolbar-group"
                    style={{
                      padding: "4px var(--space-sm)",
                      borderBottom: "1px solid var(--border-subtle)",
                      flexWrap: "wrap",
                      gap: "var(--space-xs)",
                    }}
                  >
                    <ProSelect
                      ariaLabel={tr(locale, "traffic.colorTag")}
                      value={annColor}
                      options={ANNOTATION_COLORS.map((c) => ({
                        value: c.value,
                        label: tr(locale, c.labelKey),
                      }))}
                      onChange={(nextColor) => {
                        setAnnColor(nextColor);
                        void handleSaveAnnotation({ color: nextColor });
                      }}
                    />
                    <input
                      aria-label="Exchange tags"
                      className="wb-input mono"
                      style={{ width: 150 }}
                      value={annTagsText}
                      onChange={(e) => setAnnTagsText(e.target.value)}
                      placeholder="tags: authz, idor"
                    />
                    <input
                      aria-label="Exchange annotation note"
                      className="wb-input"
                      style={{ flex: 1, minWidth: 140 }}
                      value={annNoteText}
                      onChange={(e) => setAnnNoteText(e.target.value)}
                      placeholder="Operator note on this exchange..."
                    />
                    <button
                      type="button"
                      className="wb-btn wb-btn-xs"
                      onClick={() => void handleSaveAnnotation()}
                    >
                      {tr(locale, "traffic.saveAnnotation")}
                    </button>
                  </div>
                )}
                <div className="wb-pane-header wb-message-header">
                  <div className="wb-toolbar-group">
                    <span>{tr(locale, "traffic.request")}</span>
                    {selected && (
                      <span
                        className="mono"
                        style={{ fontSize: "var(--text-2xs)", color: "var(--ink-muted)" }}
                      >
                        #{selected.id}
                      </span>
                    )}
                    {historyRequestSelection && (
                      <MessageMenuButton selection={historyRequestSelection} />
                    )}
                  </div>
                  <SlidingSeg activeKey={reqMode}>
                    {(["pretty", "headers", "raw", "hex"] as const).map((m) => (
                      <button
                        key={m}
                        type="button"
                        className={`wb-seg-btn ${reqMode === m ? "active" : ""}`}
                        onClick={() => setReqMode(m)}
                      >
                        {tr(locale, `traffic.mode.${m}`)}
                      </button>
                    ))}
                  </SlidingSeg>
                </div>
                <HttpMessageView
                  selection={historyRequestSelection ?? undefined}
                  raw={selected?.requestRaw}
                  mode={reqMode}
                  emptyText="Select an exchange to inspect its request."
                  locale={locale}
                />
              </div>

              <div className="wb-pane">
                <div className="wb-pane-header wb-message-header">
                  <div className="wb-toolbar-group">
                    <span>{tr(locale, "traffic.response")}</span>
                    {selected && (
                      <RuneBadge
                        variant={
                          selected.statusCode >= 500
                            ? "danger"
                            : selected.statusCode >= 400
                              ? "warn"
                              : selected.statusCode >= 300
                                ? "info"
                                : "ok"
                        }
                        mono
                      >
                        HTTP {selected.statusCode}
                      </RuneBadge>
                    )}
                    {historyResponseSelection && (
                      <MessageMenuButton selection={historyResponseSelection} />
                    )}
                  </div>
                  <SlidingSeg activeKey={resMode}>
                    {(["pretty", "headers", "raw", "hex"] as const).map((m) => (
                      <button
                        key={m}
                        type="button"
                        className={`wb-seg-btn ${resMode === m ? "active" : ""}`}
                        onClick={() => setResMode(m)}
                      >
                        {tr(locale, `traffic.mode.${m}`)}
                      </button>
                    ))}
                  </SlidingSeg>
                </div>
                <HttpMessageView
                  selection={historyResponseSelection ?? undefined}
                  raw={selected?.responseRaw}
                  mode={resMode}
                  emptyText="Select an exchange to inspect its response."
                  locale={locale}
                />
              </div>
            </div>
          </div>
        )}
      </div>
    );
  }

  if (section === "intercept") {
    return (
      <div className="wb-pane" style={{ flex: 1 }}>
        <div className="wb-toolbar">
          <SlidingSeg activeKey={interceptTab}>
            <button
              type="button"
              className={`wb-seg-btn ${interceptTab === "queue" ? "active" : ""}`}
              onClick={() => setInterceptTab("queue")}
            >
              Intercept queue ({pendingIntercepts.length})
            </button>
            <button
              type="button"
              className={`wb-seg-btn ${interceptTab === "rewrite" ? "active" : ""}`}
              onClick={() => setInterceptTab("rewrite")}
            >
              Rewrite rules ({rewriteRules.length})
            </button>
            <button
              type="button"
              className={`wb-seg-btn ${interceptTab === "ws" ? "active" : ""}`}
              onClick={() => setInterceptTab("ws")}
            >
              WebSockets ({wsFrames.length})
            </button>
            <button
              type="button"
              className={`wb-seg-btn ${interceptTab === "luau" ? "active" : ""}`}
              onClick={() => setInterceptTab("luau")}
            >
              Luau Hooks
            </button>
            <button
              type="button"
              className={`wb-seg-btn ${interceptTab === "oast" ? "active" : ""}`}
              onClick={() => setInterceptTab("oast")}
            >
              Loopback OAST ({oastHits.length})
            </button>
          </SlidingSeg>

          <div className="wb-toolbar-group" style={{ flexWrap: "wrap" }}>
            <button
              type="button"
              className="wb-btn wb-btn-primary"
              disabled={openingBrowser}
              onClick={onOpenBrowser}
            >
              {openingBrowser && (
                <PentaSpinner variant={spinnerStyle} size={13} label="Opening browser" />
              )}
              Open browser
            </button>
            <button type="button" className="wb-btn" onClick={() => void handleGetCa()}>
              CA certificate
            </button>
            <span className="pro-row-hint" role="status">
              {proxyAddr ? `Proxy listening on ${proxyAddr}` : "Proxy off"}
            </span>
          </div>

          <div className="wb-toolbar-group">
            <span
              style={{
                fontSize: "var(--text-xs)",
                color: interceptEnabled ? "var(--ink-bright)" : "var(--ink-muted)",
              }}
            >
              {interceptEnabled ? "Intercept active" : "Intercept off"}
            </span>
            <RuneSwitch
              checked={interceptEnabled}
              ariaLabel="Toggle live request intercept"
              onToggle={() => onToggleIntercept(!interceptEnabled)}
            />
          </div>
        </div>

        {notice && (
          <div style={{ padding: "var(--space-sm) var(--space-md) 0" }}>
            <RuneCallout
              tone={notice.tone}
              description={notice.text}
              onDismiss={() => setNotice(null)}
            />
          </div>
        )}

        {caCertificate && (
          <div style={{ padding: "var(--space-sm) var(--space-md) 0" }}>
            <RuneCallout
              title="Proxy CA certificate"
              description={
                <>
                  <code className="penta-inline-code" style={{ overflowWrap: "anywhere" }}>
                    {caCertificate.path}
                  </code>
                  <div>
                    Only needed for browsers Penta did not open: import this file as a trusted
                    root/authority.
                  </div>
                </>
              }
              onDismiss={() => setCaCertificate(null)}
            >
              <button
                type="button"
                className="wb-btn wb-btn-xs"
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(caCertificate.pem);
                    showNotice("Copied CA certificate PEM.");
                  } catch (err) {
                    showNotice(`Clipboard copy failed: ${String(err)}`, "warn");
                  }
                }}
              >
                <CopyIcon size={13} />
                Copy PEM
              </button>
            </RuneCallout>
          </div>
        )}

        <div ref={interceptBodyRef} className="wb-pane" style={{ flex: 1 }}>
          {interceptTab === "queue" &&
            (pendingIntercepts.length === 0 ? (
              <div className="wb-empty">
                <strong>
                  {interceptEnabled ? "Waiting for matching requests" : "Intercept is off"}
                </strong>
                <span>
                  {interceptEnabled
                    ? "Proxied requests pause here so you can inspect, modify, forward, or drop them."
                    : "Turn Intercept on, then browse in the browser opened with Open browser."}
                </span>
              </div>
            ) : (
              <div className="wb-scroll" style={{ padding: "var(--space-md)" }}>
                {pendingIntercepts.map((item) => (
                  <InterceptQueueItem
                    key={`${item.id}:${item.phase}`}
                    item={item}
                    onResolve={onResolveIntercept}
                  />
                ))}
              </div>
            ))}

          {interceptTab === "rewrite" && (
            <div className="wb-pane" style={{ flex: 1 }}>
              <div
                style={{
                  padding: "var(--space-sm) var(--space-md)",
                  borderBottom: "1px solid var(--border-subtle)",
                  display: "grid",
                  gridTemplateColumns: "repeat(auto-fit, minmax(128px, 1fr))",
                  gap: "var(--space-xs)",
                }}
              >
                <input
                  aria-label="Rewrite rule name"
                  className="wb-input"
                  value={ruleName}
                  onChange={(e) => setRuleName(e.target.value)}
                  placeholder="Rule name"
                />
                <ProSelect
                  ariaLabel="Rewrite phase"
                  value={rulePhase}
                  options={[
                    { value: "request", label: "Request" },
                    { value: "response", label: "Response" },
                  ]}
                  onChange={setRulePhase}
                />
                <input
                  aria-label="Path regex matcher"
                  className="wb-input mono"
                  value={rulePathRegex}
                  onChange={(e) => setRulePathRegex(e.target.value)}
                  placeholder="/api/.*"
                />
                <ProSelect
                  ariaLabel="Rewrite action kind"
                  value={ruleActionKind}
                  options={[
                    { value: "set_header", label: "Set header" },
                    { value: "replace_body_regex", label: "Replace body" },
                  ]}
                  onChange={setRuleActionKind}
                />
                <input
                  aria-label="Header name or regex pattern"
                  className="wb-input mono"
                  value={ruleKeyOrPattern}
                  onChange={(e) => setRuleKeyOrPattern(e.target.value)}
                  placeholder="Header / regex"
                />
                <input
                  aria-label="Header value or replacement"
                  className="wb-input mono"
                  value={ruleValOrRepl}
                  onChange={(e) => setRuleValOrRepl(e.target.value)}
                  placeholder="Value"
                />
                <button type="button" className="wb-btn wb-btn-primary" onClick={handleAddRule}>
                  <AddIcon size={14} />
                  Add
                </button>
              </div>

              {rewriteRules.length === 0 ? (
                <div className="wb-empty">
                  <strong>No rewrite rules</strong>
                  <span>
                    Add a rule above to rewrite headers or bodies in flight through the proxy.
                  </span>
                </div>
              ) : (
                <div className="wb-scroll">
                  <table className="wb-table">
                    <thead>
                      <tr>
                        <th>Rule</th>
                        <th>Phase</th>
                        <th>Path match</th>
                        <th>Action</th>
                        <th />
                      </tr>
                    </thead>
                    <tbody>
                      {rewriteRules.map((rule) => (
                        <tr key={rule.id}>
                          <td style={{ fontWeight: 500 }}>{rule.name}</td>
                          <td>{rule.phase}</td>
                          <td className="mono">{rule.matcher.path_regex ?? "any"}</td>
                          <td className="mono">{JSON.stringify(rule.actions)}</td>
                          <td>
                            <button
                              type="button"
                              className="wb-btn wb-btn-xs wb-btn-ghost"
                              aria-label={`Delete rule ${rule.name}`}
                              onClick={() => onDeleteRewriteRule(rule.id)}
                            >
                              <TrashBinMinimalisticIcon size={13} />
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {interceptTab === "ws" &&
            (wsFrames.length === 0 && sseEvents.length === 0 ? (
              <div className="wb-empty">
                <strong>No WebSocket or SSE frames captured</strong>
                <span>
                  Proxied WebSocket upgrades (RFC 6455) and text/event-stream responses decode here
                  automatically.
                </span>
              </div>
            ) : (
              <div className="wb-scroll">
                {wsFrames.length > 0 && (
                  <table className="wb-table">
                    <thead>
                      <tr>
                        <th>Direction</th>
                        <th>Opcode</th>
                        <th>WebSocket Payload</th>
                      </tr>
                    </thead>
                    <tbody>
                      {wsFrames.map((f) => (
                        <tr key={f.id}>
                          <td>{f.direction}</td>
                          <td className="mono">{f.opcode}</td>
                          <td className="mono">{f.payload_preview}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
                {sseEvents.length > 0 && (
                  <table className="wb-table" style={{ marginTop: "var(--space-sm)" }}>
                    <thead>
                      <tr>
                        <th>SSE Event</th>
                        <th>ID</th>
                        <th>Data</th>
                      </tr>
                    </thead>
                    <tbody>
                      {sseEvents.map((ev) => (
                        <tr key={ev.id}>
                          <td className="mono">{ev.event_type}</td>
                          <td className="mono">{ev.event_id}</td>
                          <td className="mono">{ev.data_preview}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            ))}

          {interceptTab === "luau" && (
            <div
              className="wb-scroll"
              style={{
                padding: "var(--space-md)",
                display: "flex",
                flexDirection: "column",
                gap: "var(--space-sm)",
              }}
            >
              <div
                className="wb-toolbar-group"
                style={{ justifyContent: "space-between", width: "100%" }}
              >
                <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
                  <strong style={{ fontSize: "var(--text-sm)" }}>
                    Sandboxed Luau HTTP rewrite hook
                  </strong>
                  <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
                    Executes on_request(req) inside a memory-capped, instruction-limited Luau VM.
                  </span>
                </div>
                <div className="wb-toolbar-group">
                  <input
                    aria-label="Luau hook name"
                    className="wb-input"
                    style={{ width: 170 }}
                    value={luauHookName}
                    onChange={(e) => setLuauHookName(e.target.value)}
                    placeholder="Hook name"
                  />
                  <button
                    type="button"
                    className="wb-btn"
                    onClick={async () => {
                      const id = `luau-${Date.now()}`;
                      const draft: LuauHookItem = {
                        id,
                        name: luauHookName.trim() || "Custom Hook",
                        phase: "request",
                        enabled: true,
                        version: 1,
                        script: luauScript,
                        updated_at_ms: Date.now(),
                      };
                      try {
                        const saved = await invokeNative<LuauHookItem>("upsert_luau_hook_cmd", {
                          id: draft.id,
                          name: draft.name,
                          phase: draft.phase,
                          enabled: draft.enabled,
                          script: draft.script,
                        });
                        setSavedLuauHooks((prev) => [saved ?? draft, ...prev]);
                        showNotice(`Saved live Luau hook "${draft.name}".`, "info");
                      } catch (err) {
                        showNotice(`Failed to save Luau hook: ${String(err)}`, "danger");
                      }
                    }}
                  >
                    <AddIcon size={13} />
                    Save Hook
                  </button>
                  <button
                    type="button"
                    className="wb-btn wb-btn-primary"
                    disabled={luauBusy}
                    onClick={async () => {
                      setLuauBusy(true);
                      try {
                        const parsed = JSON.parse(luauSamplePayload) as Record<string, unknown>;
                        const res = await invokeNative<Record<string, unknown>>(
                          "test_luau_http_hook",
                          {
                            script: luauScript,
                            fnName: "on_request",
                            payload: parsed,
                          },
                        );
                        if (res) {
                          setLuauOutput(JSON.stringify(res, null, 2));
                        } else {
                          const headers =
                            typeof parsed.headers === "object" && parsed.headers !== null
                              ? { ...(parsed.headers as Record<string, unknown>) }
                              : {};
                          headers["X-Penta-Hook"] = "active";
                          setLuauOutput(JSON.stringify({ ...parsed, headers }, null, 2));
                        }
                      } catch (err) {
                        setLuauOutput(`Hook error: ${String(err)}`);
                      } finally {
                        setLuauBusy(false);
                      }
                    }}
                  >
                    <PlayIcon size={13} />
                    {luauBusy ? "Running..." : "Test Hook"}
                  </button>
                </div>
              </div>

              {savedLuauHooks.length > 0 && (
                <div style={{ display: "flex", flexWrap: "wrap", gap: "var(--space-xs)" }}>
                  {savedLuauHooks.map((hk) => (
                    <div
                      key={hk.id}
                      className="pro-card"
                      style={{
                        padding: "4px 8px",
                        display: "inline-flex",
                        alignItems: "center",
                        gap: 6,
                      }}
                    >
                      <RuneBadge variant={hk.enabled ? "ok" : "subtle"} mono>
                        v{hk.version}
                      </RuneBadge>
                      <button
                        type="button"
                        className="wb-btn wb-btn-xs wb-btn-ghost"
                        onClick={() => {
                          setLuauHookName(hk.name);
                          setLuauScript(hk.script);
                        }}
                      >
                        {hk.name}
                      </button>
                      <button
                        type="button"
                        className="wb-btn wb-btn-xs wb-btn-ghost"
                        aria-label={`Delete Luau hook ${hk.name}`}
                        onClick={async () => {
                          try {
                            await invokeNative("delete_luau_hook_cmd", { id: hk.id });
                            setSavedLuauHooks((prev) => prev.filter((x) => x.id !== hk.id));
                          } catch (err) {
                            showNotice(`Failed to delete Luau hook: ${String(err)}`, "danger");
                          }
                        }}
                      >
                        <TrashBinMinimalisticIcon size={12} />
                      </button>
                    </div>
                  ))}
                </div>
              )}

              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: "1fr 1fr",
                  gap: "var(--space-sm)",
                }}
              >
                <label style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}>
                  <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
                    Luau script (on_request)
                  </span>
                  <textarea
                    aria-label="Luau rewrite hook script"
                    className="wb-textarea mono"
                    rows={10}
                    value={luauScript}
                    onChange={(e) => setLuauScript(e.target.value)}
                  />
                </label>
                <label style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}>
                  <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
                    Sample JSON request payload
                  </span>
                  <textarea
                    aria-label="Sample JSON request payload"
                    className="wb-textarea mono"
                    rows={10}
                    value={luauSamplePayload}
                    onChange={(e) => setLuauSamplePayload(e.target.value)}
                  />
                </label>
              </div>

              {luauOutput && (
                <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}>
                  <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
                    Hook output
                  </span>
                  <CodeViewer code={luauOutput} language="json" showLineNumbers={false} />
                </div>
              )}
            </div>
          )}

          {interceptTab === "oast" && (
            <div
              className="wb-scroll"
              style={{
                padding: "var(--space-md)",
                display: "flex",
                flexDirection: "column",
                gap: "var(--space-sm)",
              }}
            >
              <div className="wb-toolbar-group" style={{ justifyContent: "space-between" }}>
                <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
                  <strong style={{ fontSize: "var(--text-sm)" }}>
                    Loopback OAST Callback Catcher (127.0.0.1 only)
                  </strong>
                  <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
                    {oastStatus.running
                      ? `Listening at ${oastStatus.listen_addr ?? "127.0.0.1:8799"} — probe URL: ${oastStatus.sample_url ?? ""}`
                      : "Start a local loopback HTTP listener to confirm authorized lab webhook or SSRF callbacks."}
                  </span>
                </div>
                <div className="wb-toolbar-group">
                  {oastStatus.sample_url && (
                    <button
                      type="button"
                      className="wb-btn"
                      onClick={() => {
                        const url = oastStatus.sample_url ?? "";
                        if (typeof navigator !== "undefined" && navigator.clipboard) {
                          void navigator.clipboard
                            .writeText(url)
                            .then(() => showNotice(`Copied callback URL ${url}`, "info"))
                            .catch((err) =>
                              showNotice(`Clipboard copy failed: ${String(err)}`, "warn"),
                            );
                        }
                      }}
                    >
                      <CopyIcon size={13} />
                      Copy URL
                    </button>
                  )}
                  <button
                    type="button"
                    className={`wb-btn ${oastStatus.running ? "wb-btn-danger" : "wb-btn-primary"}`}
                    onClick={async () => {
                      try {
                        if (oastStatus.running) {
                          await invokeNative("stop_oast_catcher_cmd");
                          setOastStatus({
                            running: false,
                            listen_addr: null,
                            sample_url: null,
                            hits_total: 0,
                          });
                        } else {
                          const res = await invokeNative<OastStatusItem>("start_oast_catcher_cmd", {
                            bindAddr: "127.0.0.1:8799",
                          });
                          setOastStatus(
                            res ?? {
                              running: true,
                              listen_addr: "127.0.0.1:8799",
                              sample_url: "http://127.0.0.1:8799/cb/probe-1001",
                              hits_total: 0,
                            },
                          );
                        }
                      } catch (err) {
                        showNotice(`OAST operation failed: ${String(err)}`, "danger");
                      }
                    }}
                  >
                    {oastStatus.running ? "Stop OAST" : "Start :8799"}
                  </button>
                </div>
              </div>
              {oastHits.length === 0 ? (
                <div className="wb-empty">
                  <strong>No loopback callbacks received yet</strong>
                  <span>Requests sent to /cb/&lt;token&gt; are logged here automatically.</span>
                </div>
              ) : (
                <table className="wb-table">
                  <thead>
                    <tr>
                      <th>Token</th>
                      <th>Method</th>
                      <th>Path</th>
                      <th>Source</th>
                    </tr>
                  </thead>
                  <tbody>
                    {oastHits.map((h) => (
                      <tr key={h.id}>
                        <td className="mono">{h.token}</td>
                        <td className="mono">{h.method}</td>
                        <td className="mono">{h.path}</td>
                        <td className="mono">{h.remote_addr}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          )}
        </div>
      </div>
    );
  }

  const baselineExchange = roleDiffResult
    ? exchanges.find((e) => e.id === roleDiffResult.baseline_traffic_id)
    : undefined;
  const testExchange = roleDiffResult
    ? exchanges.find((e) => e.id === roleDiffResult.test_traffic_id)
    : undefined;
  const baselineLines = (
    baselineExchange?.responseRaw ?? "(Baseline response not in buffer)"
  ).split(/\r?\n/);
  const testLines = (testExchange?.responseRaw ?? "(Test response not in buffer)").split(/\r?\n/);
  const diffRows = Array.from({ length: Math.max(baselineLines.length, testLines.length) }).map(
    (_, idx) => {
      const left = baselineLines[idx] ?? "";
      const right = testLines[idx] ?? "";
      return { lineNo: idx + 1, left, right, changed: left !== right };
    },
  );

  // Repeater section: saved replay tabs + zero-shift request bar + syntax-highlighted inspector & diff
  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div ref={repTabsRef} className="pro-rep-tabs">
        <span ref={repTabPillRef} aria-hidden="true" className="pro-rep-tab-pill" />
        {repTabs.map((tab) => {
          const method = /^(\S+)[ \t]/.exec(tab.raw)?.[1] ?? "";
          return (
            <div
              key={tab.id}
              className={`pro-rep-tab ${tab.id === activeRepTabId ? "active" : ""}`}
            >
              <button
                type="button"
                style={{
                  border: "none",
                  background: "transparent",
                  padding: 0,
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "var(--space-2xs)",
                  cursor: "pointer",
                }}
                onClick={() => setActiveRepTabId(tab.id)}
              >
                <span className={`mono ${methodClass(method)}`}>{method}</span>
                <span>{tab.name}</span>
              </button>
              {repTabs.length > 1 && (
                <button
                  type="button"
                  className="wb-term-icon-btn"
                  style={{ width: 16, height: 16, minWidth: 16 }}
                  aria-label={`Close ${tab.name}`}
                  onClick={() => handleCloseRepTab(tab.id)}
                >
                  <CloseIcon size={10} />
                </button>
              )}
            </div>
          );
        })}
        <button
          type="button"
          className="pro-rep-tab"
          aria-label="New repeater request tab"
          onClick={handleAddRepTab}
        >
          <AddIcon size={12} />
          <span>New</span>
        </button>
      </div>

      <div
        className="wb-toolbar"
        style={{
          gap: "var(--space-xs)",
          flexWrap: "wrap",
          height: "auto",
          minHeight: "var(--toolbar-h)",
          padding: "6px var(--space-md)",
          rowGap: 6,
        }}
      >
        <label
          className="pro-request-bar"
          title="Connection origin for requests with a relative path"
        >
          <span className="pro-row-hint" style={{ paddingLeft: "var(--space-sm)" }}>
            Target
          </span>
          <input
            aria-label="Replay target URL"
            className="pro-request-input"
            value={repTarget}
            onChange={(e) => updateActiveRep({ target: e.target.value })}
            onKeyDown={sendOnShortcut}
            spellCheck={false}
          />
        </label>

        <div className="wb-toolbar-group" style={{ flexWrap: "wrap", rowGap: 6 }}>
          <button
            type="button"
            className={`wb-btn wb-btn-primary wb-btn-fixed ${repAction === "send" ? "busy" : ""}`}
            aria-busy={repAction === "send"}
            aria-disabled={repBusy}
            title="Send DNS-pinned scoped HTTP request (Cmd+Enter)"
            onClick={() => void handleSendRepeater()}
          >
            {repAction === "send" ? (
              <PentaSpinner variant={spinnerStyle} size={14} label="Sending request" />
            ) : (
              <PlayIcon size={13} />
            )}
            <span>{tr(locale, "action.send")}</span>
          </button>
          <button
            type="button"
            className={`wb-btn wb-btn-fixed ${repAction === "probe" ? "busy" : ""}`}
            aria-busy={repAction === "probe"}
            aria-disabled={repBusy}
            title="Fingerprint URL with built-in Tier-0 HTTP prober and add to Attack Graph"
            onClick={() => void handleQuickProbe()}
          >
            {repAction === "probe" ? (
              <PentaSpinner variant={spinnerStyle} size={14} label="Probing target" />
            ) : (
              <Radar2Icon size={14} />
            )}
            <span>{tr(locale, "traffic.probe")}</span>
          </button>
          <button
            type="button"
            className={`wb-btn ${repAction === "diff" ? "busy" : ""}`}
            aria-busy={repAction === "diff"}
            aria-disabled={repBusy}
            title="Compare UserB vs UserA Vault credentials for authorization bypass"
            onClick={() => void handleRoleDiff()}
          >
            {repAction === "diff" ? (
              <PentaSpinner variant={spinnerStyle} size={14} label="Diffing roles" />
            ) : (
              <GitDiffIcon size={14} />
            )}
            <span>{tr(locale, "traffic.roleDiff")}</span>
          </button>
          <ProSelect
            ariaLabel="Repeater code language"
            value={repSnippetLang}
            options={CODE_SNIPPET_OPTIONS.map((o) => ({ value: o.value, label: o.label }))}
            onChange={(v) => setRepSnippetLang(v as SnippetLang)}
          />
          <button type="button" className="wb-btn" onClick={() => void handleCopyRepeaterCode()}>
            <CopyIcon size={13} />
            <span>{tr(locale, "traffic.copyAsCode")}</span>
          </button>
          <button
            type="button"
            className="wb-btn"
            onClick={() => run("decoder", repeaterResponseSelection ?? repeaterRequestSelection)}
          >
            <span>{tr(locale, "traffic.sendToDecoder")}</span>
          </button>
          <button
            type="button"
            className="wb-btn"
            onClick={() => run("comparer", repeaterResponseSelection ?? repeaterRequestSelection)}
          >
            <span>{tr(locale, "traffic.sendToComparer")}</span>
          </button>
        </div>
      </div>

      {notice && (
        <div style={{ padding: "var(--space-sm) var(--space-md) 0" }}>
          <RuneCallout
            tone={notice.tone}
            description={notice.text}
            onDismiss={() => setNotice(null)}
          />
        </div>
      )}

      {roleDiffResult && (
        <div style={{ padding: "var(--space-sm) var(--space-md) 0" }}>
          <RuneCallout
            tone={roleDiffResult.potential_auth_bypass ? "warn" : "ok"}
            title={
              roleDiffResult.potential_auth_bypass ? "Potential IDOR detected" : "Roles isolated"
            }
            description={
              <span className="mono">
                {roleDiffResult.baseline_role} HTTP {roleDiffResult.baseline_status} vs{" "}
                {roleDiffResult.test_role} HTTP {roleDiffResult.test_status} (similarity{" "}
                {Math.round(roleDiffResult.similarity_ratio * 100)}%)
              </span>
            }
            onDismiss={() => updateActiveRep({ roleDiffResult: null })}
          />
        </div>
      )}

      <div ref={repBodyRef} className="wb-split-h">
        <div className="wb-pane wb-pane-right-border">
          <div className="wb-pane-header">
            <span>Request</span>
            <SlidingSeg activeKey={repEditTab}>
              <button
                type="button"
                className={`wb-seg-btn ${repEditTab === "raw" ? "active" : ""}`}
                onClick={() => setRepEditTab("raw")}
              >
                Raw HTTP
              </button>
              <button
                type="button"
                className={`wb-seg-btn ${repEditTab === "session" ? "active" : ""}`}
                onClick={() => setRepEditTab("session")}
              >
                Session &amp; Macros
              </button>
            </SlidingSeg>
          </div>

          <div ref={repEditBodyRef} className="wb-pane" style={{ flex: 1 }}>
            {repEditTab === "session" ? (
              <div
                className="wb-scroll"
                style={{
                  padding: "var(--space-md)",
                  display: "flex",
                  flexDirection: "column",
                  gap: "var(--space-sm)",
                }}
              >
                <strong style={{ fontSize: "var(--text-xs)" }}>
                  Session Cookie Jar ({sessionCookies.length})
                </strong>
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr auto", gap: 6 }}>
                  <input
                    aria-label="Cookie domain"
                    className="wb-input mono"
                    value={cookieDomain}
                    onChange={(e) => setCookieDomain(e.target.value)}
                    placeholder="127.0.0.1"
                  />
                  <input
                    aria-label="Cookie name"
                    className="wb-input mono"
                    value={cookieName}
                    onChange={(e) => setCookieName(e.target.value)}
                    placeholder="session"
                  />
                  <input
                    aria-label="Cookie value"
                    className="wb-input mono"
                    value={cookieVal}
                    onChange={(e) => setCookieVal(e.target.value)}
                    placeholder="cookie value"
                  />
                  <button
                    type="button"
                    className="wb-btn wb-btn-xs"
                    onClick={async () => {
                      if (!cookieName.trim()) {
                        return;
                      }
                      try {
                        const saved = await invokeNative<SessionCookieItem>(
                          "upsert_session_cookie_cmd",
                          {
                            domain: cookieDomain,
                            path: "/",
                            name: cookieName,
                            value: cookieVal,
                            secure: false,
                            httpOnly: true,
                          },
                        );
                        const rec: SessionCookieItem = saved ?? {
                          id: `${cookieDomain}:/:${cookieName}`,
                          domain: cookieDomain,
                          path: "/",
                          name: cookieName,
                          value: cookieVal,
                          secure: false,
                          http_only: true,
                          updated_at_ms: Date.now(),
                        };
                        setSessionCookies((prev) => [rec, ...prev.filter((c) => c.id !== rec.id)]);
                        setCookieVal("");
                      } catch (err) {
                        showNotice(`Failed to save session cookie: ${String(err)}`, "danger");
                      }
                    }}
                  >
                    <AddIcon size={12} />
                    Add
                  </button>
                </div>
                {sessionCookies.length > 0 && (
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                    {sessionCookies.map((c) => (
                      <RuneBadge key={c.id} variant="subtle" mono>
                        {c.domain} {c.name}={c.value.slice(0, 14)}
                      </RuneBadge>
                    ))}
                  </div>
                )}

                <strong style={{ fontSize: "var(--text-xs)", marginTop: 4 }}>
                  Auth Refresh Macros ({authMacros.length})
                </strong>
                <div
                  style={{ display: "grid", gridTemplateColumns: "1fr 1.5fr 100px auto", gap: 6 }}
                >
                  <input
                    aria-label="Auth macro name"
                    className="wb-input"
                    value={macroName}
                    onChange={(e) => setMacroName(e.target.value)}
                    placeholder="Macro name"
                  />
                  <input
                    aria-label="Auth macro login URL"
                    className="wb-input mono"
                    value={macroUrl}
                    onChange={(e) => setMacroUrl(e.target.value)}
                    placeholder="http://127.0.0.1:3000/api/login"
                  />
                  <input
                    aria-label="JSON key to extract"
                    className="wb-input mono"
                    value={macroExtract}
                    onChange={(e) => setMacroExtract(e.target.value)}
                    placeholder="token"
                  />
                  <button
                    type="button"
                    className="wb-btn wb-btn-xs wb-btn-primary"
                    onClick={async () => {
                      const id = `macro-${Date.now()}`;
                      try {
                        const saved = await invokeNative<AuthMacroItem>("upsert_auth_macro_cmd", {
                          id,
                          name: macroName,
                          loginMethod: "POST",
                          loginUrl: macroUrl,
                          loginBody: "{}",
                          extractKind: "json_key",
                          extractPattern: macroExtract,
                          injectHeader: "Authorization",
                          injectPrefix: "Bearer ",
                          enabled: true,
                        });
                        const rec: AuthMacroItem = saved ?? {
                          id,
                          name: macroName,
                          login_method: "POST",
                          login_url: macroUrl,
                          login_body: "{}",
                          extract_kind: "json_key",
                          extract_pattern: macroExtract,
                          inject_header: "Authorization",
                          inject_prefix: "Bearer ",
                          enabled: true,
                          updated_at_ms: Date.now(),
                        };
                        setAuthMacros((prev) => [rec, ...prev]);
                      } catch (err) {
                        showNotice(`Failed to save auth macro: ${String(err)}`, "danger");
                      }
                    }}
                  >
                    Save
                  </button>
                </div>
                {authMacros.map((m) => (
                  <div
                    key={m.id}
                    className="wb-toolbar-group"
                    style={{ justifyContent: "space-between" }}
                  >
                    <span className="mono" style={{ fontSize: "var(--text-xs)" }}>
                      {m.name} ({m.login_url})
                    </span>
                    <button
                      type="button"
                      className="wb-btn wb-btn-xs"
                      onClick={async () => {
                        try {
                          const request = parseRawRequest(repRaw);
                          const out = await invokeNative<{ inject_value: string }>(
                            "run_auth_macro_cmd",
                            {
                              id: m.id,
                            },
                          );
                          if (!out) {
                            showNotice("Auth macros run inside Penta.app.");
                            return;
                          }
                          const header =
                            Object.keys(request.headers).find(
                              (name) => name.toLowerCase() === m.inject_header.toLowerCase(),
                            ) ?? m.inject_header;
                          const raw = buildRawRequest({
                            ...request,
                            path: request.url ?? request.path,
                            hostPort: parseHttpUrl(request.url ?? repTarget)?.host ?? "",
                            headers: { ...request.headers, [header]: out.inject_value },
                          });
                          updateActiveRep({ raw });
                          showNotice(`Macro refreshed ${header} header.`);
                        } catch (err) {
                          showNotice(`Auth macro failed: ${String(err)}`, "danger");
                        }
                      }}
                    >
                      Run Macro
                    </button>
                  </div>
                ))}
              </div>
            ) : (
              <div
                {...bind(repeaterRequestSelection)}
                style={{
                  padding: "var(--space-md)",
                  flex: 1,
                  display: "flex",
                  flexDirection: "column",
                  minHeight: 0,
                }}
              >
                <textarea
                  aria-label="Raw HTTP request"
                  className="wb-textarea"
                  style={{ flex: 1 }}
                  spellCheck={false}
                  value={repRaw}
                  onChange={(e) => updateActiveRep({ raw: e.target.value })}
                  onKeyDown={sendOnShortcut}
                />
              </div>
            )}
          </div>
        </div>

        <div className="wb-pane">
          <div className="wb-pane-header wb-message-header">
            <div className="wb-toolbar-group" style={{ overflow: "hidden" }}>
              <span style={{ whiteSpace: "nowrap" }}>Response</span>
              {repMeta && (
                <>
                  <RuneBadge
                    variant={
                      repMeta.statusCode >= 500
                        ? "danger"
                        : repMeta.statusCode >= 400
                          ? "warn"
                          : repMeta.statusCode >= 300
                            ? "info"
                            : "ok"
                    }
                    mono
                  >
                    HTTP {repMeta.statusCode}
                  </RuneBadge>
                  <RuneBadge variant="subtle" mono>
                    {repMeta.durationMs} ms
                  </RuneBadge>
                  <RuneBadge variant="subtle" mono>
                    {repMeta.bytes} B
                  </RuneBadge>
                </>
              )}
              {repeaterResponseSelection && (
                <MessageMenuButton selection={repeaterResponseSelection} />
              )}
            </div>
            <SlidingSeg activeKey={repResMode} style={{ flexShrink: 0 }}>
              {(roleDiffResult
                ? (["pretty", "headers", "raw", "hex", "diff"] as const)
                : (["pretty", "headers", "raw", "hex"] as const)
              ).map((m) => (
                <button
                  key={m}
                  type="button"
                  className={`wb-seg-btn ${repResMode === m ? "active" : ""}`}
                  onClick={() => setRepResMode(m)}
                >
                  {m === "diff" ? "Diff" : tr(locale, `traffic.mode.${m}`)}
                </button>
              ))}
            </SlidingSeg>
          </div>

          {repResMode === "diff" && roleDiffResult ? (
            <div className="wb-pane" style={{ flex: 1, minHeight: 0 }}>
              {baselineExchange && testExchange && (
                <JsonRoleDiffSummary
                  diff={computeJsonRoleFieldDiff(
                    extractJsonBodyCandidate(testExchange.responseRaw),
                    extractJsonBodyCandidate(baselineExchange.responseRaw),
                  )}
                  roleALabel={roleDiffResult.test_role}
                  roleBLabel={roleDiffResult.baseline_role}
                  locale={locale}
                />
              )}
              <div className="pro-diff-grid" style={{ flex: 1, minHeight: 0 }}>
                <div className="pro-diff-col">
                  <div className="pro-diff-col-head">
                    <span>{roleDiffResult.baseline_role}</span>
                    <span className="mono">HTTP {roleDiffResult.baseline_status}</span>
                  </div>
                  {diffRows.map((row) => (
                    <div
                      key={`base-${row.lineNo}`}
                      className={`pro-diff-line ${row.changed ? "changed" : ""}`}
                    >
                      {row.left || " "}
                    </div>
                  ))}
                </div>
                <div className="pro-diff-col">
                  <div className="pro-diff-col-head">
                    <span>{roleDiffResult.test_role}</span>
                    <span className="mono">HTTP {roleDiffResult.test_status}</span>
                  </div>
                  {diffRows.map((row) => (
                    <div
                      key={`test-${row.lineNo}`}
                      className={`pro-diff-line ${row.changed ? "changed" : ""}`}
                    >
                      {row.right || " "}
                    </div>
                  ))}
                </div>
              </div>
            </div>
          ) : (
            <HttpMessageView
              selection={repeaterResponseSelection}
              raw={repResponse || null}
              mode={repResMode === "diff" ? "pretty" : repResMode}
              emptyText="Send a scoped request (⌘↵) to inspect highlighted headers, latency, and JSON body."
              locale={locale}
            />
          )}
        </div>
      </div>
    </div>
  );
}
