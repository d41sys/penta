import { useVirtualizer } from "@tanstack/react-virtual";
import { useEffect, useMemo, useRef, useState } from "react";
import type { LoaderStyle, UiLocale } from "../lib/appearance";
import { type I18nKey, tr } from "../lib/i18n";
import { invokeNative } from "../lib/ipc";
import type {
  AuthMacroItem,
  LuauHookItem,
  OastCallbackItem,
  OastStatusItem,
  PendingInterceptItem,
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
import {
  AddIcon,
  ArrowRightUpIcon,
  CheckIcon,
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
  exchanges: TrafficExchangeItem[];
  pendingIntercepts: PendingInterceptItem[];
  rewriteRules: RewriteRuleItem[];
  wsFrames: WsFrameItem[];
  interceptEnabled: boolean;
  defaultTargetUrl: string;
  spinnerStyle: LoaderStyle;
  repeaterSeed: { method: string; url: string } | null;
  onConsumeRepeaterSeed: () => void;
  onOpenInRepeater: (method: string, url: string) => void;
  onSendToDecoder?: (text: string) => void;
  onSendToComparer?: (left: string) => void;
  onSendToIntruder?: (method: string, url: string) => void;
  onToggleIntercept: (enabled: boolean) => void;
  onResolveIntercept: (
    id: number,
    resolution:
      | { action: "forward" }
      | { action: "drop"; status_code: number; reason: string }
      | { action: "modify"; path?: string; headers: Record<string, string>; body_utf8: string },
  ) => void;
  onUpsertRewriteRule: (rule: RewriteRuleItem) => void;
  onDeleteRewriteRule: (id: string) => void;
  onRefreshTraffic: () => void;
  locale?: UiLocale;
  isActive?: boolean;
  initialColumnsMenuOpen?: boolean;
  initialTagFilter?: RequestTagFilter;
}

export type TrafficColumnId = "tag" | "method" | "status" | "host" | "path" | "size" | "time";

export interface TrafficColumnDef {
  readonly id: TrafficColumnId;
  readonly label: string;
  readonly gridTrack: string;
  readonly defaultVisible: boolean;
}

export const TRAFFIC_COLUMNS: readonly TrafficColumnDef[] = [
  { id: "tag", label: "Tag", gridTrack: "28px", defaultVisible: true },
  { id: "method", label: "Method", gridTrack: "60px", defaultVisible: true },
  { id: "status", label: "Status", gridTrack: "54px", defaultVisible: true },
  { id: "host", label: "Host", gridTrack: "minmax(110px, 0.45fr)", defaultVisible: true },
  { id: "path", label: "Path", gridTrack: "minmax(160px, 1fr)", defaultVisible: true },
  { id: "size", label: "Size", gridTrack: "72px", defaultVisible: true },
  { id: "time", label: "Time", gridTrack: "68px", defaultVisible: false },
];

export type TrafficColumnVisibility = Record<TrafficColumnId, boolean>;

export const DEFAULT_TRAFFIC_COLUMN_VISIBILITY: Readonly<TrafficColumnVisibility> = {
  tag: true,
  method: true,
  status: true,
  host: true,
  path: true,
  size: true,
  time: false,
};

export const TRAFFIC_COLUMNS_STORAGE_KEY = "penta-traffic-columns-v1";
export const REQUEST_COLOR_TAGS_STORAGE_KEY = "penta-traffic-color-tags-v1";
export const MAX_PERSISTED_COLOR_TAGS = 2_000;

export type RequestColorTag = "none" | "red" | "amber" | "green" | "blue" | "purple";
export type ActiveRequestColorTag = Exclude<RequestColorTag, "none">;
export type RequestTagFilter = "all" | "tagged" | ActiveRequestColorTag;

export const REQUEST_COLOR_TAGS: ReadonlyArray<{
  readonly value: RequestColorTag;
  readonly label: string;
}> = [
  { value: "none", label: "None" },
  { value: "red", label: "Red" },
  { value: "amber", label: "Amber" },
  { value: "green", label: "Green" },
  { value: "blue", label: "Blue" },
  { value: "purple", label: "Purple" },
];

export const ACTIVE_REQUEST_COLOR_TAGS: readonly ActiveRequestColorTag[] = [
  "red",
  "amber",
  "green",
  "blue",
  "purple",
];

export function isActiveRequestColorTag(value: unknown): value is ActiveRequestColorTag {
  return (
    value === "red" ||
    value === "amber" ||
    value === "green" ||
    value === "blue" ||
    value === "purple"
  );
}

function getSafeLocalStorage(): Storage | null {
  if (typeof window === "undefined") {
    return null;
  }
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

export function loadTrafficColumnVisibility(
  storage?: Pick<Storage, "getItem"> | null,
): TrafficColumnVisibility {
  const defaults: TrafficColumnVisibility = { ...DEFAULT_TRAFFIC_COLUMN_VISIBILITY };
  const store = storage === undefined ? getSafeLocalStorage() : storage;
  if (!store) {
    return defaults;
  }
  try {
    const raw = store.getItem(TRAFFIC_COLUMNS_STORAGE_KEY);
    if (!raw) {
      return defaults;
    }
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return defaults;
    }
    const rec = parsed as Record<string, unknown>;
    const out: TrafficColumnVisibility = { ...defaults };
    for (const col of TRAFFIC_COLUMNS) {
      if (Object.hasOwn(rec, col.id) && typeof rec[col.id] === "boolean") {
        out[col.id] = rec[col.id] as boolean;
      }
    }
    return out;
  } catch {
    return defaults;
  }
}

export function saveTrafficColumnVisibility(
  visibility: TrafficColumnVisibility,
  storage?: Pick<Storage, "setItem"> | null,
): void {
  const store = storage === undefined ? getSafeLocalStorage() : storage;
  if (!store) {
    return;
  }
  const clean: TrafficColumnVisibility = {
    tag: Boolean(visibility.tag),
    method: Boolean(visibility.method),
    status: Boolean(visibility.status),
    host: Boolean(visibility.host),
    path: Boolean(visibility.path),
    size: Boolean(visibility.size),
    time: Boolean(visibility.time),
  };
  try {
    store.setItem(TRAFFIC_COLUMNS_STORAGE_KEY, JSON.stringify(clean));
  } catch {
    // Ignore storage quota or privacy-mode errors
  }
}

export function buildTrafficGridTemplate(visibility: TrafficColumnVisibility): string {
  const tracks = ["52px"];
  for (const col of TRAFFIC_COLUMNS) {
    if (visibility[col.id]) {
      tracks.push(col.gridTrack);
    }
  }
  return tracks.join(" ");
}

export function computeExchangeResponseBytes(
  item: Pick<TrafficExchangeItem, "responseRaw">,
): number {
  if (!item.responseRaw) {
    return 0;
  }
  return new TextEncoder().encode(item.responseRaw).length;
}

export function formatTrafficBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return "0 B";
  }
  if (bytes < 1024) {
    return `${Math.round(bytes)} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function extractExchangeTimingLabel(responseRaw: string): string {
  if (!responseRaw) {
    return "—";
  }
  const respTimeMatch = /x-response-time\s*:\s*([^\r\n",}]+)/i.exec(responseRaw);
  if (respTimeMatch?.[1]) {
    return respTimeMatch[1].trim();
  }
  const serverTimingMatch = /server-timing\s*:[^\r\n]*?dur=([0-9]+(?:\.[0-9]+)?)/i.exec(
    responseRaw,
  );
  if (serverTimingMatch?.[1]) {
    return `${Math.round(Number(serverTimingMatch[1]))} ms`;
  }
  return "—";
}

export function loadRequestColorTags(
  storage?: Pick<Storage, "getItem"> | null,
  maxEntries: number = MAX_PERSISTED_COLOR_TAGS,
): Record<number, ActiveRequestColorTag> {
  const store = storage === undefined ? getSafeLocalStorage() : storage;
  if (!store) {
    return {};
  }
  const boundedMax = Number.isFinite(maxEntries)
    ? Math.max(1, Math.floor(maxEntries))
    : MAX_PERSISTED_COLOR_TAGS;
  try {
    const raw = store.getItem(REQUEST_COLOR_TAGS_STORAGE_KEY);
    if (!raw) {
      return {};
    }
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") {
      return {};
    }
    const pairs: Array<[number, ActiveRequestColorTag]> = [];
    if (
      !Array.isArray(parsed) &&
      Object.hasOwn(parsed, "entries") &&
      Array.isArray((parsed as { entries: unknown }).entries)
    ) {
      for (const entry of (parsed as { entries: unknown[] }).entries) {
        if (!Array.isArray(entry) || entry.length < 2) {
          continue;
        }
        const id = Number(entry[0]);
        const tag = entry[1];
        if (Number.isInteger(id) && id > 0 && isActiveRequestColorTag(tag)) {
          pairs.push([id, tag]);
        }
      }
    } else if (!Array.isArray(parsed)) {
      for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
        const id = Number(k);
        if (Number.isInteger(id) && id > 0 && isActiveRequestColorTag(v)) {
          pairs.push([id, v]);
        }
      }
    }
    const trimmed = pairs.slice(-boundedMax);
    const result: Record<number, ActiveRequestColorTag> = {};
    for (const [id, tag] of trimmed) {
      result[id] = tag;
    }
    return result;
  } catch {
    return {};
  }
}

export function setRequestColorTagInMap(
  current: Readonly<Record<number, ActiveRequestColorTag>>,
  trafficId: number,
  tag: RequestColorTag,
  maxEntries: number = MAX_PERSISTED_COLOR_TAGS,
): Record<number, ActiveRequestColorTag> {
  if (!Number.isInteger(trafficId) || trafficId <= 0) {
    return { ...current };
  }
  const boundedMax = Number.isFinite(maxEntries)
    ? Math.max(1, Math.floor(maxEntries))
    : MAX_PERSISTED_COLOR_TAGS;
  const ordered = new Map<number, ActiveRequestColorTag>();
  for (const [k, v] of Object.entries(current)) {
    const id = Number(k);
    if (Number.isInteger(id) && id > 0 && isActiveRequestColorTag(v)) {
      ordered.set(id, v);
    }
  }
  ordered.delete(trafficId);
  if (tag !== "none") {
    ordered.set(trafficId, tag);
  }
  while (ordered.size > boundedMax) {
    const oldestKey = ordered.keys().next().value;
    if (oldestKey === undefined) {
      break;
    }
    ordered.delete(oldestKey);
  }
  const out: Record<number, ActiveRequestColorTag> = {};
  for (const [id, v] of ordered.entries()) {
    out[id] = v;
  }
  return out;
}

export function saveRequestColorTags(
  tags: Readonly<Record<number, ActiveRequestColorTag>>,
  storage?: Pick<Storage, "setItem"> | null,
  maxEntries: number = MAX_PERSISTED_COLOR_TAGS,
): void {
  const store = storage === undefined ? getSafeLocalStorage() : storage;
  if (!store) {
    return;
  }
  const boundedMax = Number.isFinite(maxEntries)
    ? Math.max(1, Math.floor(maxEntries))
    : MAX_PERSISTED_COLOR_TAGS;
  const entries: Array<[number, ActiveRequestColorTag]> = [];
  for (const [k, v] of Object.entries(tags)) {
    const id = Number(k);
    if (Number.isInteger(id) && id > 0 && isActiveRequestColorTag(v)) {
      entries.push([id, v]);
    }
  }
  const bounded = entries.slice(-boundedMax);
  try {
    store.setItem(REQUEST_COLOR_TAGS_STORAGE_KEY, JSON.stringify({ entries: bounded }));
  } catch {
    // Ignore storage quota or privacy-mode errors
  }
}

export function filterExchangesByColorTag(
  exchanges: readonly TrafficExchangeItem[],
  tags: Readonly<Record<number, ActiveRequestColorTag>>,
  filter: RequestTagFilter,
): TrafficExchangeItem[] {
  if (filter === "all") {
    return [...exchanges];
  }
  if (filter === "tagged") {
    return exchanges.filter((e) => Boolean(tags[e.id]));
  }
  return exchanges.filter((e) => tags[e.id] === filter);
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

export function buildRepeaterRawRequest(
  method: string,
  url: string,
  authHeader: string,
  body: string,
): string {
  const safeMethod = method.trim().toUpperCase() || "GET";
  const lines = [`${safeMethod} ${url} HTTP/1.1`];
  if (authHeader.trim()) {
    lines.push(`Authorization: ${authHeader.trim()}`);
  }
  lines.push("");
  if (body) {
    lines.push(body);
  }
  return lines.join("\n");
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
    case "curl": {
      const parts = [`curl -i -X ${shellSingleQuote(safeMethod)} -- ${shellSingleQuote(cleanUrl)}`];
      for (const [k, v] of safeHeaders) {
        parts.push(`  -H ${shellSingleQuote(`${k}: ${v}`)}`);
      }
      if (body.trim()) {
        parts.push(`  --data ${shellSingleQuote(body)}`);
      }
      return parts.join(" \\\n");
    }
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

export interface ShortcutTargetLike {
  tagName?: string;
  isContentEditable?: boolean;
  getAttribute?: (name: string) => string | null;
  closest?: (selector: string) => unknown;
}

export function isEditableShortcutTarget(target: unknown): boolean {
  if (!target || typeof target !== "object") {
    return false;
  }
  const el = target as ShortcutTargetLike;
  const tag = typeof el.tagName === "string" ? el.tagName.toUpperCase() : "";
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") {
    return true;
  }
  if (el.isContentEditable === true) {
    return true;
  }
  if (typeof el.getAttribute === "function") {
    const ce = el.getAttribute("contenteditable");
    if (ce !== null && ce.toLowerCase() !== "false") {
      return true;
    }
  }
  if (typeof el.closest === "function") {
    return Boolean(
      el.closest('input, textarea, select, [contenteditable="true"], [contenteditable=""]'),
    );
  }
  return false;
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

export type TrafficKeyboardAction =
  | { readonly kind: "none" }
  | { readonly kind: "focus_filter" }
  | { readonly kind: "clear_filter" }
  | { readonly kind: "close_columns_menu" }
  | { readonly kind: "nav_next" }
  | { readonly kind: "nav_prev" }
  | { readonly kind: "send_to_repeater" }
  | { readonly kind: "execute_repeater" }
  | { readonly kind: "execute_intercept" };

export function resolveTrafficKeyboardAction(
  event: {
    key: string;
    metaKey?: boolean;
    ctrlKey?: boolean;
    altKey?: boolean;
    shiftKey?: boolean;
    defaultPrevented?: boolean;
    target?: unknown;
  },
  context: {
    section: "history" | "intercept" | "repeater";
    isActive?: boolean;
    hasActiveFilter: boolean;
    columnsMenuOpen?: boolean;
    isFilterInputFocused?: boolean;
    hasSelection: boolean;
    canExecuteRepeater?: boolean;
    canExecuteIntercept?: boolean;
  },
): TrafficKeyboardAction {
  if (context.isActive === false || event.defaultPrevented) {
    return { kind: "none" };
  }
  const isEditable = isEditableShortcutTarget(event.target);
  const hasPrimaryMod = Boolean(event.metaKey || event.ctrlKey);
  const hasAnyMod = hasPrimaryMod || Boolean(event.altKey);
  const lower = event.key.toLowerCase();

  if (context.section === "history") {
    if (hasPrimaryMod && !event.altKey && !event.shiftKey && lower === "f") {
      return { kind: "focus_filter" };
    }
    if (!hasAnyMod && event.key === "Escape") {
      if (context.columnsMenuOpen) {
        return { kind: "close_columns_menu" };
      }
      if (context.hasActiveFilter && (!isEditable || context.isFilterInputFocused)) {
        return { kind: "clear_filter" };
      }
      return { kind: "none" };
    }
    if (hasPrimaryMod && !event.altKey && !event.shiftKey && lower === "r") {
      return context.hasSelection ? { kind: "send_to_repeater" } : { kind: "none" };
    }
    if (!hasAnyMod && !event.shiftKey && !isEditable && context.hasSelection) {
      if (lower === "j" || event.key === "ArrowDown") {
        return { kind: "nav_next" };
      }
      if (lower === "k" || event.key === "ArrowUp") {
        return { kind: "nav_prev" };
      }
    }
    return { kind: "none" };
  }

  if (context.section === "repeater") {
    if (
      hasPrimaryMod &&
      !event.altKey &&
      event.key === "Enter" &&
      context.canExecuteRepeater !== false
    ) {
      return { kind: "execute_repeater" };
    }
    return { kind: "none" };
  }

  if (context.section === "intercept") {
    if (
      hasPrimaryMod &&
      !event.altKey &&
      event.key === "Enter" &&
      context.canExecuteIntercept === true
    ) {
      return { kind: "execute_intercept" };
    }
    return { kind: "none" };
  }

  return { kind: "none" };
}

export interface TrafficKeyboardBindingConfig {
  isActive: boolean;
  section: "history" | "intercept" | "repeater";
  hasActiveFilter: boolean;
  columnsMenuOpen: boolean;
  isFilterInputFocused: (target: EventTarget | null) => boolean;
  hasSelection: boolean;
  canExecuteRepeater: boolean;
  canExecuteIntercept: boolean;
  onFocusFilter: () => void;
  onCloseColumnsMenu: () => void;
  onClearFilter: () => void;
  onNavNext: () => void;
  onNavPrev: () => void;
  onSendToRepeater: () => void;
  onExecuteRepeater: () => void;
  onExecuteIntercept: () => void;
}

export function bindTrafficKeyboardShortcuts(
  target: Pick<Window, "addEventListener" | "removeEventListener">,
  config: TrafficKeyboardBindingConfig,
): () => void {
  if (!config.isActive) {
    return () => {};
  }
  const onKeyDown = (e: KeyboardEvent) => {
    if (!config.isActive || e.defaultPrevented) {
      return;
    }
    const action = resolveTrafficKeyboardAction(e, {
      section: config.section,
      isActive: config.isActive,
      hasActiveFilter: config.hasActiveFilter,
      columnsMenuOpen: config.columnsMenuOpen,
      isFilterInputFocused: config.isFilterInputFocused(e.target),
      hasSelection: config.hasSelection,
      canExecuteRepeater: config.canExecuteRepeater,
      canExecuteIntercept: config.canExecuteIntercept,
    });
    if (
      config.section === "history" &&
      (e.metaKey || e.ctrlKey) &&
      !e.altKey &&
      !e.shiftKey &&
      e.key.toLowerCase() === "r"
    ) {
      e.preventDefault();
    }

    switch (action.kind) {
      case "none":
        return;
      case "focus_filter":
        e.preventDefault();
        config.onFocusFilter();
        return;
      case "close_columns_menu":
        e.preventDefault();
        config.onCloseColumnsMenu();
        return;
      case "clear_filter":
        e.preventDefault();
        config.onClearFilter();
        return;
      case "nav_next":
        e.preventDefault();
        config.onNavNext();
        return;
      case "nav_prev":
        e.preventDefault();
        config.onNavPrev();
        return;
      case "send_to_repeater":
        e.preventDefault();
        config.onSendToRepeater();
        return;
      case "execute_repeater":
        e.preventDefault();
        config.onExecuteRepeater();
        return;
      case "execute_intercept":
        e.preventDefault();
        config.onExecuteIntercept();
        return;
    }
  };
  target.addEventListener("keydown", onKeyDown);
  return () => target.removeEventListener("keydown", onKeyDown);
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

interface RepeaterTabItem {
  id: string;
  name: string;
  method: string;
  url: string;
  authHeader: string;
  body: string;
  response: string;
  meta: {
    statusCode: number;
    durationMs: number;
    bytes: number;
    trafficId: number;
  } | null;
  roleDiffResult: RoleDiffResponseItem | null;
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

function buildExchangeUrl(
  item: TrafficExchangeItem,
  headers?: readonly [string, string][],
  startLine?: string,
): string {
  const cleanHost = item.host.replace(/[\r\n]+/g, "").trim();
  const cleanPath = item.path.replace(/[\r\n]+/g, "");
  if (/^https?:\/\//i.test(cleanPath)) {
    return cleanPath;
  }
  const normalizedPath =
    cleanPath === "" || cleanPath.startsWith("/") ? cleanPath : `/${cleanPath}`;
  if (/^https?:\/\//i.test(cleanHost)) {
    return `${cleanHost.replace(/\/+$/, "")}${normalizedPath}`;
  }
  const hasHttpsHeader =
    headers?.some(
      ([k, v]) =>
        (k.toLowerCase() === "x-forwarded-proto" || k.toLowerCase() === ":scheme") &&
        v.trim().toLowerCase() === "https",
    ) ?? false;
  const hasHttpsStartLine = startLine ? /\bhttps:\/\//i.test(startLine) : false;
  const isHttps = cleanHost.endsWith(":443") || hasHttpsHeader || hasHttpsStartLine;
  return `${isHttps ? "https" : "http"}://${cleanHost}${normalizedPath}`;
}

export function buildCurlCommand(item: TrafficExchangeItem): string {
  const parsed = parseRawHttp(item.requestRaw);
  const rawMethod = item.method.trim().toUpperCase();
  const safeMethod = HTTP_METHOD_RE.test(rawMethod) ? rawMethod : "GET";
  const url = buildExchangeUrl(item, parsed.headers, parsed.startLine);
  const parts = [`curl -i -X ${shellSingleQuote(safeMethod)} -- ${shellSingleQuote(url)}`];
  for (const [k, v] of parsed.headers) {
    const lower = k.toLowerCase();
    if (lower === "host" || lower === "content-length" || lower.startsWith(":")) {
      continue;
    }
    const cleanKey = k.replace(/[\r\n]+/g, "").trim();
    if (!cleanKey) {
      continue;
    }
    const cleanVal = v.replace(/[\r\n]+/g, " ");
    parts.push(`  -H ${shellSingleQuote(`${cleanKey}: ${cleanVal}`)}`);
  }
  if (parsed.body.trim()) {
    parts.push(`  --data ${shellSingleQuote(parsed.body)}`);
  }
  return parts.join(" \\\n");
}

export function HttpMessageView({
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

export function TrafficPane({
  section,
  exchanges,
  pendingIntercepts,
  rewriteRules,
  wsFrames,
  interceptEnabled,
  defaultTargetUrl,
  spinnerStyle,
  repeaterSeed,
  onConsumeRepeaterSeed,
  onOpenInRepeater,
  onSendToDecoder,
  onSendToComparer,
  onSendToIntruder,
  onToggleIntercept,
  onResolveIntercept,
  onUpsertRewriteRule,
  onDeleteRewriteRule,
  onRefreshTraffic,
  locale = "en",
  isActive = true,
  initialColumnsMenuOpen = false,
  initialTagFilter = "all",
}: Props) {
  const [interceptTab, setInterceptTab] = useState<"queue" | "rewrite" | "ws" | "luau" | "oast">(
    "queue",
  );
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
  const [tagFilter, setTagFilter] = useState<RequestTagFilter>(initialTagFilter);
  const [columnVisibility, setColumnVisibility] = useState<TrafficColumnVisibility>(() =>
    loadTrafficColumnVisibility(),
  );
  const [columnsMenuOpen, setColumnsMenuOpen] = useState(initialColumnsMenuOpen);
  const [requestColorTags, setRequestColorTags] = useState<Record<number, ActiveRequestColorTag>>(
    () => loadRequestColorTags(),
  );
  const [ftsIds, setFtsIds] = useState<Set<number> | null>(null);
  const [selectedId, setSelectedId] = useState<number>(0);
  const [hoveredHttpId, setHoveredHttpId] = useState<number | null>(null);
  const [reqMode, setReqMode] = useState<InspectorMode>("pretty");
  const [resMode, setResMode] = useState<InspectorMode>("pretty");
  const [copiedCurl, setCopiedCurl] = useState(false);
  const [notice, setNotice] = useState<{ text: string; tone: "info" | "warn" | "danger" } | null>(
    null,
  );
  const copyCurlTimerRef = useRef<number | null>(null);
  const searchSeqRef = useRef(0);

  const showNotice = (text: string, tone: "info" | "warn" | "danger" = "info") => {
    setNotice({ text, tone });
  };

  useEffect(() => {
    return () => {
      if (copyCurlTimerRef.current !== null) {
        window.clearTimeout(copyCurlTimerRef.current);
      }
    };
  }, []);

  const [editBodies, setEditBodies] = useState<Record<number, string>>({});
  const [editPaths, setEditPaths] = useState<Record<number, string>>({});

  const [repTabs, setRepTabs] = useState<RepeaterTabItem[]>(() => [
    {
      id: "rep-1",
      name: "Request 1",
      method: "GET",
      url: `${defaultTargetUrl}/api/invoices/101`,
      authHeader: "",
      body: "",
      response: "",
      meta: null,
      roleDiffResult: null,
    },
  ]);
  const [activeRepTabId, setActiveRepTabId] = useState("rep-1");
  const nextRepTabRef = useRef(2);
  const [repEditTab, setRepEditTab] = useState<"headers" | "body" | "session">("headers");
  const [repResMode, setRepResMode] = useState<RepeaterResMode>("pretty");
  const [repAction, setRepAction] = useState<"send" | "probe" | "diff" | null>(null);
  const repBusy = repAction !== null;

  const activeRep = repTabs.find((t) => t.id === activeRepTabId) ?? repTabs[0];
  const repMethod = activeRep?.method ?? "GET";
  const repUrl = activeRep?.url ?? `${defaultTargetUrl}/api/invoices/101`;
  const repAuthHeader = activeRep?.authHeader ?? "";
  const repBody = activeRep?.body ?? "";
  const repResponse = activeRep?.response ?? "";
  const repMeta = activeRep?.meta ?? null;
  const roleDiffResult = activeRep?.roleDiffResult ?? null;

  const updateActiveRep = (patch: Partial<RepeaterTabItem>) => {
    setRepTabs((prev) => prev.map((t) => (t.id === activeRepTabId ? { ...t, ...patch } : t)));
  };

  const handleAddRepTab = () => {
    const n = nextRepTabRef.current++;
    const id = `rep-${n}`;
    setRepTabs((prev) => [
      ...prev,
      {
        id,
        name: `Request ${n}`,
        method: "GET",
        url: `${defaultTargetUrl}/api/invoices/101`,
        authHeader: "",
        body: "",
        response: "",
        meta: null,
        roleDiffResult: null,
      },
    ]);
    setActiveRepTabId(id);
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
    if (repeaterSeed) {
      setRepTabs((prev) =>
        prev.map((t) =>
          t.id === activeRepTabId
            ? { ...t, method: repeaterSeed.method, url: repeaterSeed.url }
            : t,
        ),
      );
      onConsumeRepeaterSeed();
    }
  }, [repeaterSeed, activeRepTabId, onConsumeRepeaterSeed]);

  // Keep Repeater default URL synced when Practice Lab binds a fresh loopback port
  useEffect(() => {
    setRepTabs((prev) =>
      prev.map((t) =>
        t.url.startsWith("http://127.0.0.1:3000")
          ? { ...t, url: t.url.replace("http://127.0.0.1:3000", defaultTargetUrl) }
          : t,
      ),
    );
  }, [defaultTargetUrl]);

  const filtered = useMemo(() => {
    let base = exchanges;
    if (hideStatic) {
      base = base.filter((e) => !RE_STATIC_ASSET.test(e.path));
    }
    if (tagFilter !== "all") {
      base = filterExchangesByColorTag(base, requestColorTags, tagFilter);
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
  }, [exchanges, searchQuery, ftsIds, statusChip, hideStatic, tagFilter, requestColorTags]);

  const parentRef = useRef<HTMLDivElement | null>(null);
  const historyFilterInputRef = useRef<HTMLInputElement | null>(null);
  const columnsPickerRef = useRef<HTMLDivElement | null>(null);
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
        ? `${activeRepTabId}:${repTabs.map((t) => `${t.id}:${t.method}:${t.name}`).join("|")}`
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

  const executeRepeaterRef = useRef<() => void>(() => {});
  const executeInterceptRef = useRef<() => void>(() => {});

  useEffect(() => {
    if (!columnsMenuOpen) {
      return;
    }
    const onOutsideMouseDown = (e: MouseEvent) => {
      const target = e.target as Node | null;
      if (target && columnsPickerRef.current?.contains(target)) {
        return;
      }
      setColumnsMenuOpen(false);
    };
    window.addEventListener("mousedown", onOutsideMouseDown);
    return () => window.removeEventListener("mousedown", onOutsideMouseDown);
  }, [columnsMenuOpen]);

  useEffect(() => {
    return bindTrafficKeyboardShortcuts(window, {
      isActive,
      section,
      hasActiveFilter: searchQuery.length > 0 || tagFilter !== "all",
      columnsMenuOpen,
      isFilterInputFocused: (target) => target === historyFilterInputRef.current,
      hasSelection: Boolean(selected && filtered.length > 0),
      canExecuteRepeater: !repBusy,
      canExecuteIntercept: interceptTab === "queue" && pendingIntercepts.length > 0,
      onFocusFilter: () => {
        historyFilterInputRef.current?.focus();
        historyFilterInputRef.current?.select();
      },
      onCloseColumnsMenu: () => setColumnsMenuOpen(false),
      onClearFilter: () => {
        searchSeqRef.current += 1;
        setSearchQuery("");
        setFtsIds(null);
        setTagFilter("all");
      },
      onNavNext: () => {
        const idx = filtered.findIndex((item) => item.id === selected?.id);
        const nextIdx = Math.min(filtered.length - 1, idx + 1);
        const next = filtered[nextIdx];
        if (next) {
          setSelectedId(next.id);
          virtualizer.scrollToIndex(nextIdx, { align: "auto" });
        }
      },
      onNavPrev: () => {
        const idx = filtered.findIndex((item) => item.id === selected?.id);
        const prevIdx = Math.max(0, idx - 1);
        const prev = filtered[prevIdx];
        if (prev) {
          setSelectedId(prev.id);
          virtualizer.scrollToIndex(prevIdx, { align: "auto" });
        }
      },
      onSendToRepeater: () => {
        if (selected) {
          const parsed = parseRawHttp(selected.requestRaw);
          onOpenInRepeater(
            selected.method,
            buildExchangeUrl(selected, parsed.headers, parsed.startLine),
          );
        }
      },
      onExecuteRepeater: () => executeRepeaterRef.current(),
      onExecuteIntercept: () => executeInterceptRef.current(),
    });
  }, [
    isActive,
    section,
    filtered,
    selected,
    onOpenInRepeater,
    searchQuery,
    tagFilter,
    columnsMenuOpen,
    repBusy,
    interceptTab,
    pendingIntercepts.length,
    virtualizer,
  ]);

  const handleToggleColumn = (columnId: TrafficColumnId) => {
    setColumnVisibility((prev) => {
      const next: TrafficColumnVisibility = { ...prev, [columnId]: !prev[columnId] };
      saveTrafficColumnVisibility(next);
      return next;
    });
  };

  const handleResetColumns = () => {
    const reset: TrafficColumnVisibility = { ...DEFAULT_TRAFFIC_COLUMN_VISIBILITY };
    setColumnVisibility(reset);
    saveTrafficColumnVisibility(reset);
  };

  const handleAssignRequestColorTag = (trafficId: number, tag: RequestColorTag) => {
    setRequestColorTags((prev) => {
      const next = setRequestColorTagInMap(prev, trafficId, tag);
      saveRequestColorTags(next);
      return next;
    });
  };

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

  const handleCopyCurl = () => {
    if (!selected || typeof navigator === "undefined" || !navigator.clipboard) {
      return;
    }
    void navigator.clipboard
      .writeText(buildCurlCommand(selected))
      .then(() => {
        setCopiedCurl(true);
        if (copyCurlTimerRef.current !== null) {
          window.clearTimeout(copyCurlTimerRef.current);
        }
        copyCurlTimerRef.current = window.setTimeout(() => {
          setCopiedCurl(false);
          copyCurlTimerRef.current = null;
        }, 1500);
      })
      .catch((err) => {
        showNotice(`Clipboard copy failed: ${String(err)}`, "warn");
      });
  };

  const handleSendRepeater = async () => {
    if (repBusy) {
      return;
    }
    const targetTabId = activeRepTabId;
    setRepAction("send");
    setRepTabs((prev) =>
      prev.map((t) => (t.id === targetTabId ? { ...t, roleDiffResult: null } : t)),
    );
    const headers: Record<string, string> = {};
    if (repAuthHeader.trim()) {
      headers.Authorization = repAuthHeader.trim();
    }
    try {
      const res = await invokeNative<ReplayResponseItem>("replay_http_request", {
        method: repMethod,
        url: repUrl,
        headers,
        bodyUtf8: repBody,
      });
      if (res) {
        const hdrLines = Object.entries(res.headers)
          .map(([k, v]) => `${k}: ${v}`)
          .join("\n");
        const meta = {
          statusCode: res.status_code,
          durationMs: res.duration_ms,
          bytes: new TextEncoder().encode(res.body_utf8).length,
          trafficId: res.traffic_id,
        };
        const response = `HTTP/1.1 ${res.status_code}\n${hdrLines}\n\n${res.body_utf8}`;
        setRepTabs((prev) =>
          prev.map((t) => (t.id === targetTabId ? { ...t, meta, response } : t)),
        );
        if (repResMode === "diff") {
          setRepResMode("pretty");
        }
        onRefreshTraffic();
      } else {
        setRepTabs((prev) =>
          prev.map((t) =>
            t.id === targetTabId
              ? {
                  ...t,
                  meta: null,
                  response:
                    "HTTP/1.1 501 Desktop Runtime Required\n\nDNS-pinned HTTP replay runs inside Penta.app.",
                }
              : t,
          ),
        );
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

  executeRepeaterRef.current = () => {
    void handleSendRepeater();
  };

  executeInterceptRef.current = () => {
    const firstHeld = pendingIntercepts[0];
    if (!firstHeld) {
      return;
    }
    const curPath = editPaths[firstHeld.id] ?? firstHeld.path;
    const curBody = editBodies[firstHeld.id] ?? firstHeld.body_utf8;
    onResolveIntercept(firstHeld.id, {
      action: "modify",
      path: curPath,
      headers: firstHeld.headers,
      body_utf8: curBody,
    });
  };

  const handleQuickProbe = async () => {
    if (repBusy) {
      return;
    }
    setRepAction("probe");
    try {
      const res = await invokeNative<{
        url: string;
        status_code: number;
        title?: string | null;
        detected_tech: string[];
      }>("run_tier0_probe", { url: repUrl });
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
    const targetTabId = activeRepTabId;
    setRepAction("diff");
    try {
      const diff = await invokeNative<RoleDiffResponseItem>("diff_auth_roles_request", {
        method: repMethod,
        url: repUrl,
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
    const headers: Record<string, string> = {};
    if (repAuthHeader.trim()) {
      headers.Authorization = repAuthHeader.trim();
    }
    try {
      const code = await invokeNative<string>("generate_request_snippet_cmd", {
        method: repMethod,
        url: repUrl,
        headers,
        bodyUtf8: repBody,
        lang: repSnippetLang,
        redactAuth: true,
      });
      const text =
        code ?? buildRepeaterSnippetFallback(repMethod, repUrl, headers, repBody, repSnippetLang);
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
              <fieldset className="wb-tag-swatch-group" aria-label="Filter by request color tag">
                <button
                  type="button"
                  className={`pro-chip ${tagFilter === "all" ? "active" : ""}`}
                  aria-pressed={tagFilter === "all"}
                  onClick={() => setTagFilter("all")}
                >
                  All tags
                </button>
                <button
                  type="button"
                  className={`pro-chip ${tagFilter === "tagged" ? "active" : ""}`}
                  aria-pressed={tagFilter === "tagged"}
                  onClick={() => setTagFilter(tagFilter === "tagged" ? "all" : "tagged")}
                >
                  Tagged
                </button>
                {ACTIVE_REQUEST_COLOR_TAGS.map((color) => (
                  <button
                    key={color}
                    type="button"
                    className="wb-tag-swatch"
                    aria-label={`Filter ${color} tagged requests`}
                    aria-pressed={tagFilter === color}
                    title={`Filter ${color} tags`}
                    onClick={() => setTagFilter(tagFilter === color ? "all" : color)}
                  >
                    <span className={`wb-tag-dot tag-${color}`} aria-hidden="true" />
                  </button>
                ))}
              </fieldset>
              <div ref={columnsPickerRef} className="wb-col-picker-wrap">
                <button
                  type="button"
                  className="wb-btn wb-btn-xs"
                  aria-haspopup="menu"
                  aria-expanded={columnsMenuOpen}
                  aria-label="Toggle traffic columns"
                  onClick={() => setColumnsMenuOpen((o) => !o)}
                >
                  Columns ({TRAFFIC_COLUMNS.filter((col) => columnVisibility[col.id]).length}/
                  {TRAFFIC_COLUMNS.length})
                </button>
                {columnsMenuOpen && (
                  <div role="menu" aria-label="Traffic history columns" className="wb-col-popover">
                    <div className="wb-col-popover-head">
                      <span>Visible columns</span>
                      <button
                        type="button"
                        className="wb-btn wb-btn-xs wb-btn-ghost"
                        style={{ height: 20, padding: "0 4px" }}
                        onClick={handleResetColumns}
                      >
                        Reset
                      </button>
                    </div>
                    {TRAFFIC_COLUMNS.map((col) => {
                      const checked = columnVisibility[col.id];
                      return (
                        <button
                          key={col.id}
                          type="button"
                          role="menuitemcheckbox"
                          aria-checked={checked}
                          className="wb-col-option"
                          onClick={() => handleToggleColumn(col.id)}
                        >
                          <span>{col.label}</span>
                          <span className="wb-col-check" aria-hidden="true">
                            {checked ? <CheckIcon size={10} /> : null}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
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
                  handleCopyCurl();
                  return;
                }
                try {
                  const parsed = parseRawHttp(selected.requestRaw);
                  const hdrs: Record<string, string> = {};
                  for (const [k, v] of parsed.headers) {
                    hdrs[k] = v;
                  }
                  const code = await invokeNative<string>("generate_request_snippet_cmd", {
                    method: selected.method,
                    url: buildExchangeUrl(selected, parsed.headers, parsed.startLine),
                    headers: hdrs,
                    bodyUtf8: parsed.body,
                    lang: snippetLang,
                    redactAuth: true,
                  });
                  const text = code ?? buildCurlCommand(selected);
                  if (typeof navigator !== "undefined" && navigator.clipboard) {
                    await navigator.clipboard.writeText(text);
                  }
                  showNotice(`Copied ${snippetLang} snippet (auth headers redacted).`, "info");
                } catch (err) {
                  showNotice(`Failed to copy ${snippetLang} snippet: ${String(err)}`, "danger");
                }
              }}
            >
              {copiedCurl ? <CheckIcon size={13} /> : <CopyIcon size={14} />}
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
              onClick={() => {
                if (selected) {
                  const parsed = parseRawHttp(selected.requestRaw);
                  onOpenInRepeater(
                    selected.method,
                    buildExchangeUrl(selected, parsed.headers, parsed.startLine),
                  );
                }
              }}
            >
              <ArrowRightUpIcon size={14} />
              {tr(locale, "traffic.sendToRepeater")}
            </button>
            {onSendToIntruder && (
              <button
                type="button"
                className="wb-btn"
                disabled={!selected}
                onClick={() => {
                  if (selected) {
                    const parsed = parseRawHttp(selected.requestRaw);
                    onSendToIntruder(
                      selected.method,
                      buildExchangeUrl(selected, parsed.headers, parsed.startLine),
                    );
                  }
                }}
              >
                {tr(locale, "traffic.sendToIntruder")}
              </button>
            )}
            {onSendToDecoder && (
              <button
                type="button"
                className="wb-btn"
                disabled={!selected}
                onClick={() => {
                  if (selected) {
                    onSendToDecoder(selected.responseRaw || selected.requestRaw);
                  }
                }}
              >
                Decoder
              </button>
            )}
            {onSendToComparer && (
              <button
                type="button"
                className="wb-btn"
                disabled={!selected}
                onClick={() => {
                  if (selected) {
                    onSendToComparer(selected.responseRaw || selected.requestRaw);
                  }
                }}
              >
                Comparer
              </button>
            )}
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
            <span>
              Click the Proxy toggle in the top bar, send requests via Repeater, or route curl
              through <code className="penta-inline-code">HTTP_PROXY=http://127.0.0.1:8788</code>.
            </span>
          </div>
        ) : (
          <div className="wb-split-v">
            <div className="wb-pane wb-pane-bottom-border">
              <div
                className="wb-http-head"
                style={{ gridTemplateColumns: buildTrafficGridTemplate(columnVisibility) }}
              >
                <span>#</span>
                {columnVisibility.tag && <span>Tag</span>}
                {columnVisibility.method && <span>Method</span>}
                {columnVisibility.status && <span>Status</span>}
                {columnVisibility.host && <span>Host</span>}
                {columnVisibility.path && <span>Path</span>}
                {columnVisibility.size && <span style={{ textAlign: "right" }}>Size</span>}
                {columnVisibility.time && <span style={{ textAlign: "right" }}>Time</span>}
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
                    const rowTag: RequestColorTag = requestColorTags[item.id] ?? "none";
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
                        data-color-tag={rowTag}
                        className={`wb-http-row ${active ? "selected" : ""} ${rowTag !== "none" ? `has-color-tag tag-${rowTag}` : ""}`}
                        style={{
                          height: `${row.size}px`,
                          transform: `translateY(${row.start}px)`,
                          gridTemplateColumns: buildTrafficGridTemplate(columnVisibility),
                        }}
                        onMouseEnter={() => setHoveredHttpId(item.id)}
                        onClick={() => setSelectedId(item.id)}
                      >
                        <span style={{ color: "var(--ink-muted)" }}>#{item.id}</span>
                        {columnVisibility.tag && (
                          <span
                            className={`wb-tag-dot ${rowTag !== "none" ? `tag-${rowTag}` : "empty"}`}
                            title={rowTag === "none" ? "No color tag" : `Tag: ${rowTag}`}
                          />
                        )}
                        {columnVisibility.method && (
                          <span className={methodClass(item.method)}>{item.method}</span>
                        )}
                        {columnVisibility.status && (
                          <span className={statusClass(item.statusCode)}>{item.statusCode}</span>
                        )}
                        {columnVisibility.host && (
                          <span className="wb-http-cell-ellipsis wb-http-cell-sensitive">
                            {item.host}
                          </span>
                        )}
                        {columnVisibility.path && (
                          <span className="wb-http-cell-ellipsis wb-http-cell-sensitive">
                            {item.path}
                          </span>
                        )}
                        {columnVisibility.size && (
                          <span className="wb-http-cell-num">
                            {formatTrafficBytes(computeExchangeResponseBytes(item))}
                          </span>
                        )}
                        {columnVisibility.time && (
                          <span className="wb-http-cell-num">
                            {extractExchangeTimingLabel(item.responseRaw)}
                          </span>
                        )}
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
                    <fieldset
                      className="wb-tag-swatch-group"
                      aria-label={`Assign color tag to request #${selected.id}`}
                    >
                      {REQUEST_COLOR_TAGS.map((opt) => {
                        const activeTag: RequestColorTag = requestColorTags[selected.id] ?? "none";
                        const pressed = activeTag === opt.value;
                        return (
                          <button
                            key={opt.value}
                            type="button"
                            className="wb-tag-swatch"
                            aria-label={`Tag request #${selected.id} ${opt.label}`}
                            aria-pressed={pressed}
                            title={`Tag: ${opt.label}`}
                            onClick={() => handleAssignRequestColorTag(selected.id, opt.value)}
                          >
                            {opt.value === "none" ? (
                              <CloseIcon size={10} aria-hidden="true" />
                            ) : (
                              <span className={`wb-tag-dot tag-${opt.value}`} aria-hidden="true" />
                            )}
                          </button>
                        );
                      })}
                    </fieldset>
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
                <div className="wb-pane-header">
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
                  raw={selected?.requestRaw}
                  mode={reqMode}
                  emptyText="Select an exchange to inspect its request."
                  locale={locale}
                />
              </div>

              <div className="wb-pane">
                <div className="wb-pane-header">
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
                    : "Enable the Proxy toggle in the top bar and switch Intercept on to hold live traffic."}
                </span>
              </div>
            ) : (
              <div className="wb-scroll" style={{ padding: "var(--space-md)" }}>
                {pendingIntercepts.map((item) => {
                  const curPath = editPaths[item.id] ?? item.path;
                  const curBody = editBodies[item.id] ?? item.body_utf8;
                  return (
                    <div
                      key={item.id}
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
                        style={{ justifyContent: "space-between", width: "100%" }}
                      >
                        <span className="mono" style={{ fontWeight: 600 }}>
                          #{item.id} [{item.phase}] {item.method} {item.host}
                        </span>
                        <div className="wb-toolbar-group">
                          <button
                            type="button"
                            className="wb-btn wb-btn-primary"
                            onClick={() =>
                              onResolveIntercept(item.id, {
                                action: "modify",
                                path: curPath,
                                headers: item.headers,
                                body_utf8: curBody,
                              })
                            }
                          >
                            <PlayIcon size={13} />
                            Modify &amp; forward
                          </button>
                          <button
                            type="button"
                            className="wb-btn"
                            onClick={() => onResolveIntercept(item.id, { action: "forward" })}
                          >
                            Forward
                          </button>
                          <button
                            type="button"
                            className="wb-btn wb-btn-danger"
                            onClick={() =>
                              onResolveIntercept(item.id, {
                                action: "drop",
                                status_code: 499,
                                reason: "Dropped by operator",
                              })
                            }
                          >
                            <CloseCircleIcon size={13} />
                            Drop
                          </button>
                        </div>
                      </div>
                      <input
                        aria-label={`Intercept path ${item.id}`}
                        className="wb-input mono"
                        value={curPath}
                        onChange={(e) =>
                          setEditPaths((prev) => ({ ...prev, [item.id]: e.target.value }))
                        }
                      />
                      <textarea
                        aria-label={`Intercept body ${item.id}`}
                        className="wb-textarea"
                        rows={4}
                        value={curBody}
                        onChange={(e) =>
                          setEditBodies((prev) => ({ ...prev, [item.id]: e.target.value }))
                        }
                      />
                    </div>
                  );
                })}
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
        {repTabs.map((tab) => (
          <div key={tab.id} className={`pro-rep-tab ${tab.id === activeRepTabId ? "active" : ""}`}>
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
              <span className={`mono ${methodClass(tab.method)}`}>{tab.method}</span>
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
        ))}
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
        <div className="pro-request-bar">
          <ProSelect
            ariaLabel="Replay HTTP method"
            variant="request-method"
            value={repMethod}
            valueClassName={methodClass(repMethod)}
            options={[
              { value: "GET", label: "GET", className: "m-get mono" },
              { value: "POST", label: "POST", className: "m-post mono" },
              { value: "PUT", label: "PUT", className: "m-put mono" },
              { value: "PATCH", label: "PATCH", className: "m-put mono" },
              { value: "DELETE", label: "DELETE", className: "m-delete mono" },
            ]}
            onChange={(method) => updateActiveRep({ method })}
          />
          <input
            aria-label="Replay target URL"
            className="pro-request-input"
            value={repUrl}
            onChange={(e) => updateActiveRep({ url: e.target.value })}
          />
        </div>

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
          {onSendToDecoder && (
            <button
              type="button"
              className="wb-btn"
              onClick={() =>
                onSendToDecoder(
                  repResponse || buildRepeaterRawRequest(repMethod, repUrl, repAuthHeader, repBody),
                )
              }
            >
              <span>{tr(locale, "traffic.sendToDecoder")}</span>
            </button>
          )}
          {onSendToComparer && (
            <button
              type="button"
              className="wb-btn"
              onClick={() =>
                onSendToComparer(
                  repResponse || buildRepeaterRawRequest(repMethod, repUrl, repAuthHeader, repBody),
                )
              }
            >
              <span>{tr(locale, "traffic.sendToComparer")}</span>
            </button>
          )}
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
                className={`wb-seg-btn ${repEditTab === "headers" ? "active" : ""}`}
                onClick={() => setRepEditTab("headers")}
              >
                Auth &amp; Headers
              </button>
              <button
                type="button"
                className={`wb-seg-btn ${repEditTab === "body" ? "active" : ""}`}
                onClick={() => setRepEditTab("body")}
              >
                Body{repBody.trim() ? " •" : ""}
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
                          const out = await invokeNative<{ inject_value: string }>(
                            "run_auth_macro_cmd",
                            { id: m.id },
                          );
                          if (out) {
                            updateActiveRep({ authHeader: out.inject_value });
                            showNotice("Macro refreshed Authorization header.", "info");
                          } else {
                            updateActiveRep({ authHeader: "Bearer preview-refreshed-token" });
                            showNotice(
                              "Preview mode: macro populated Authorization header.",
                              "info",
                            );
                          }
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
            ) : repEditTab === "headers" ? (
              <div
                style={{
                  padding: "var(--space-md)",
                  display: "flex",
                  flexDirection: "column",
                  gap: "var(--space-sm)",
                }}
              >
                <label className="wb-field">
                  <span>Authorization header</span>
                  <input
                    aria-label="Authorization header"
                    className="wb-input mono"
                    value={repAuthHeader}
                    onChange={(e) => updateActiveRep({ authHeader: e.target.value })}
                    placeholder="Bearer eyJ…"
                  />
                </label>
                <span className="pro-row-hint">
                  DNS-pinned and scope-gated in Rust. Sealed Vault identities can be compared
                  directly with{" "}
                  <strong style={{ color: "var(--ink-primary)", fontWeight: 500 }}>
                    Role Diff
                  </strong>
                  .
                </span>
              </div>
            ) : (
              <div
                style={{
                  padding: "var(--space-md)",
                  flex: 1,
                  display: "flex",
                  flexDirection: "column",
                  minHeight: 0,
                }}
              >
                <textarea
                  aria-label="Replay request body"
                  className="wb-textarea"
                  style={{ flex: 1 }}
                  value={repBody}
                  onChange={(e) => updateActiveRep({ body: e.target.value })}
                  placeholder='{"amount": 100}'
                />
              </div>
            )}
          </div>
        </div>

        <div className="wb-pane">
          <div className="wb-pane-header">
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
