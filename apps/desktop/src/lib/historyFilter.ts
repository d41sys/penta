import type { TrafficScheme, TrafficState, TrafficTool } from "./types";

/** Wire shape of `penta_core::TrafficRecord`. */
interface TrafficRecordNative {
  id: number;
  timestamp_ms: number;
  method: string;
  host: string;
  path: string;
  status_code: number;
  request_blob_hash: string | null;
  response_blob_hash: string | null;
  request_headers_json: string;
  response_headers_json: string;
  scheme: TrafficScheme;
  tool: TrafficTool;
  /** "HTTP/1.0" | "HTTP/1.1" | "HTTP/2"; "" when unknown. */
  http_version: string;
  state: TrafficState;
  /** Why the exchange ended without a normal response; "" otherwise. */
  state_reason: string;
}

export type MimeClass = "html" | "script" | "css" | "json" | "xml" | "image" | "other";
export const MIME_CLASSES: readonly MimeClass[] = [
  "html",
  "script",
  "css",
  "json",
  "xml",
  "image",
  "other",
];
export const STATUS_CLASSES = [1, 2, 3, 4, 5] as const;
type StatusClass = (typeof STATUS_CLASSES)[number];
export const FILTER_TOOLS: readonly TrafficTool[] = [
  "proxy",
  "repeater",
  "intruder",
  "scanner",
  "crawler",
  "sequencer",
  "discovery",
  "import",
  "agent",
  "authz",
];

/** Operator-facing History filter, as edited in the filter panel and saved in presets. */
export interface HistoryFilter {
  inScopeOnly: boolean;
  hideWithoutResponse: boolean;
  onlyWithParams: boolean;
  /** Empty = every class. */
  statusClasses: StatusClass[];
  /** Empty = every class. */
  mimeClasses: MimeClass[];
  /** Comma/space separated, e.g. "js, css". */
  showExtensions: string;
  hideExtensions: string;
  search: string;
  searchRegex: boolean;
  searchCaseSensitive: boolean;
  searchNegate: boolean;
  /** Empty = every tool. */
  tools: TrafficTool[];
  /** Empty = every method. */
  methods: string[];
  /** Empty = any (or no) annotation color. */
  colors: string[];
  hasNote: boolean;
  /** Filter-as-code expression evaluated by the store; empty = none. */
  expression: string;
}

export function defaultHistoryFilter(): HistoryFilter {
  return {
    inScopeOnly: false,
    hideWithoutResponse: false,
    onlyWithParams: false,
    statusClasses: [],
    mimeClasses: [],
    showExtensions: "",
    hideExtensions: "",
    search: "",
    searchRegex: false,
    searchCaseSensitive: false,
    searchNegate: false,
    tools: [],
    methods: [],
    colors: [],
    hasNote: false,
    expression: "",
  };
}

/** Wire shape of `penta_core::store::TrafficQueryFilter`. */
export interface NativeTrafficQueryFilter {
  hosts?: string[] | null;
  ids?: number[] | null;
  hide_without_response: boolean;
  only_with_params: boolean;
  status_classes: number[];
  mime_classes: MimeClass[];
  show_extensions: string[];
  hide_extensions: string[];
  search: { term: string; regex: boolean; case_sensitive: boolean; negate: boolean } | null;
  tools: TrafficTool[];
  methods: string[];
  colors: string[];
  has_note: boolean;
  expression: string | null;
}

export type SortColumn =
  | "id"
  | "host"
  | "method"
  | "url"
  | "params"
  | "status"
  | "length"
  | "mime"
  | "extension"
  | "title"
  | "tool"
  | "tls"
  | "version"
  | "time"
  | "duration"
  | "color"
  | "note";

export interface TrafficSort {
  column: SortColumn;
  descending: boolean;
}

export const DEFAULT_SORT: TrafficSort = { column: "id", descending: true };

export interface TrafficQueryRow {
  record: TrafficRecordNative;
  response_length: number | null;
  mime_type: MimeClass | null;
  page_title: string;
  duration_ms: number | null;
  extension: string;
  has_params: boolean;
  color: string;
  note: string;
  bookmarked: boolean;
  tags: string[];
}

export interface TrafficQueryResult {
  rows: TrafficQueryRow[];
  total: number;
}

/** "png, .JPG  css" -> ["png", "jpg", "css"] (deduplicated, lowercase, no dots). */
export function parseExtensionList(text: string): string[] {
  const out: string[] = [];
  for (const raw of text.split(/[\s,;]+/)) {
    const ext = raw.trim().replace(/^\.+/, "").toLowerCase();
    if (ext && !out.includes(ext)) out.push(ext);
  }
  return out;
}

/** Native filter plus the scope flag the command resolves against the workspace scope. */
export function toNativeQuery(
  filter: HistoryFilter,
  ids?: number[] | null,
): { filter: NativeTrafficQueryFilter; inScopeOnly: boolean } {
  return {
    inScopeOnly: filter.inScopeOnly,
    filter: {
      ids: ids ?? null,
      hide_without_response: filter.hideWithoutResponse,
      only_with_params: filter.onlyWithParams,
      status_classes: [...filter.statusClasses],
      mime_classes: [...filter.mimeClasses],
      show_extensions: parseExtensionList(filter.showExtensions),
      hide_extensions: parseExtensionList(filter.hideExtensions),
      search: filter.search
        ? {
            term: filter.search,
            regex: filter.searchRegex,
            case_sensitive: filter.searchCaseSensitive,
            negate: filter.searchNegate,
          }
        : null,
      tools: [...filter.tools],
      methods: [...filter.methods],
      colors: [...filter.colors],
      has_note: filter.hasNote,
      expression: filter.expression.trim() || null,
    },
  };
}

/** Short labels for every constraint that differs from the default filter. */
export function describeFilter(filter: HistoryFilter): string[] {
  const parts: string[] = [];
  if (filter.inScopeOnly) parts.push("in scope");
  if (filter.hideWithoutResponse) parts.push("with response");
  if (filter.onlyWithParams) parts.push("with params");
  if (filter.statusClasses.length > 0) {
    parts.push(filter.statusClasses.map((c) => `${c}xx`).join("/"));
  }
  if (filter.mimeClasses.length > 0) parts.push(filter.mimeClasses.join("/"));
  const show = parseExtensionList(filter.showExtensions);
  if (show.length > 0) parts.push(`only .${show.join(" .")}`);
  const hide = parseExtensionList(filter.hideExtensions);
  if (hide.length > 0) parts.push(`hide .${hide.join(" .")}`);
  if (filter.search) {
    const flags = [filter.searchRegex ? "regex" : "", filter.searchCaseSensitive ? "case" : ""]
      .filter(Boolean)
      .join(",");
    parts.push(
      `${filter.searchNegate ? "not " : ""}"${filter.search}"${flags ? ` (${flags})` : ""}`,
    );
  }
  if (filter.tools.length > 0) parts.push(filter.tools.join("/"));
  if (filter.methods.length > 0) parts.push(filter.methods.join("/"));
  if (filter.colors.length > 0) parts.push(`color ${filter.colors.join("/")}`);
  if (filter.hasNote) parts.push("has note");
  if (filter.expression.trim()) parts.push(`code: ${filter.expression.trim()}`);
  return parts;
}

/** Add `value` to the set, or remove it if present. Keeps the original order. */
export function toggleIn<T>(items: readonly T[], value: T): T[] {
  return items.includes(value) ? items.filter((v) => v !== value) : [...items, value];
}

/** Clicking the active column flips direction; a new column starts ascending (id newest-first). */
export function nextSort(current: TrafficSort, column: SortColumn): TrafficSort {
  if (current.column === column) return { column, descending: !current.descending };
  return { column, descending: column === "id" || column === "time" };
}

/** Append a fetched page, dropping rows already loaded (a live insert shifts offsets). */
export function appendPage(loaded: TrafficQueryRow[], page: TrafficQueryRow[]): TrafficQueryRow[] {
  const seen = new Set(loaded.map((r) => r.record.id));
  return [...loaded, ...page.filter((r) => !seen.has(r.record.id))];
}

export function formatBytes(n: number | null): string {
  if (n === null) return "";
  if (n < 1024) return `${n}`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)}K`;
  return `${(n / (1024 * 1024)).toFixed(1)}M`;
}

export function formatDuration(ms: number | null): string {
  if (ms === null) return "";
  return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(2)} s`;
}

// ---- Columns -------------------------------------------------------------------------

export interface HistoryColumn {
  id: SortColumn;
  label: string;
  width: string;
}

export const HISTORY_COLUMNS: readonly HistoryColumn[] = [
  { id: "id", label: "#", width: "56px" },
  { id: "tool", label: "Tool", width: "76px" },
  { id: "host", label: "Host", width: "minmax(120px, 1fr)" },
  { id: "method", label: "Method", width: "64px" },
  { id: "url", label: "URL", width: "minmax(220px, 2.5fr)" },
  { id: "params", label: "Params", width: "52px" },
  { id: "status", label: "Status", width: "56px" },
  { id: "length", label: "Length", width: "64px" },
  { id: "mime", label: "MIME", width: "60px" },
  { id: "extension", label: "Ext", width: "48px" },
  { id: "title", label: "Title", width: "minmax(96px, 1fr)" },
  { id: "tls", label: "TLS", width: "40px" },
  { id: "version", label: "Version", width: "68px" },
  { id: "time", label: "Time", width: "84px" },
  { id: "duration", label: "Duration", width: "72px" },
  { id: "color", label: "Color", width: "52px" },
  { id: "note", label: "Note", width: "minmax(96px, 1fr)" },
];

export const DEFAULT_HISTORY_COLUMNS: readonly SortColumn[] = [
  "id",
  "host",
  "method",
  "url",
  "status",
  "version",
  "length",
  "mime",
  "title",
  "tool",
  "duration",
  "note",
];

/** Keep known, unique column ids in catalog order; fall back to the defaults when empty. */
export function normalizeColumns(
  raw: unknown,
  defaults: readonly SortColumn[] = DEFAULT_HISTORY_COLUMNS,
): SortColumn[] {
  if (!Array.isArray(raw)) return [...defaults];
  const ids = HISTORY_COLUMNS.map((c) => c.id).filter((id) => raw.includes(id));
  return ids.length > 0 ? ids : [...defaults];
}

/** Logger leads with the tool that sent each request. */
export const DEFAULT_LOGGER_COLUMNS: readonly SortColumn[] = [
  "id",
  "tool",
  "method",
  "host",
  "url",
  "status",
  "length",
  "mime",
  "time",
  "duration",
  "note",
];

// ---- Saved presets (localStorage, per workspace) --------------------------------------

export interface FilterPreset {
  name: string;
  filter: HistoryFilter;
}

interface KeyValueStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

function presetStorageKey(workspaceName: string): string {
  return `penta.history.presets.${workspaceName || "default"}`;
}

export function columnsStorageKey(pane: "history" | "logger"): string {
  return `penta.${pane}.columns`;
}

/** Stored column layout for a pane; unreadable or empty layouts fall back to `defaults`. */
export function loadColumns(
  storage: KeyValueStorage | null,
  pane: "history" | "logger",
  defaults: readonly SortColumn[],
): SortColumn[] {
  try {
    return normalizeColumns(
      JSON.parse(storage?.getItem(columnsStorageKey(pane)) ?? "null"),
      defaults,
    );
  } catch {
    return [...defaults];
  }
}

/** Overlay a stored (possibly older or partial) filter on the defaults, dropping bad fields. */
function normalizeFilter(raw: unknown): HistoryFilter {
  const base = defaultHistoryFilter();
  if (typeof raw !== "object" || raw === null) return base;
  const r = raw as Record<string, unknown>;
  const bool = (key: keyof HistoryFilter) =>
    typeof r[key] === "boolean" ? (r[key] as boolean) : (base[key] as boolean);
  const str = (key: keyof HistoryFilter) =>
    typeof r[key] === "string" ? (r[key] as string) : (base[key] as string);
  const list = <T>(key: keyof HistoryFilter, allowed: readonly T[]): T[] =>
    Array.isArray(r[key]) ? allowed.filter((v) => (r[key] as unknown[]).includes(v)) : [];
  return {
    inScopeOnly: bool("inScopeOnly"),
    hideWithoutResponse: bool("hideWithoutResponse"),
    onlyWithParams: bool("onlyWithParams"),
    statusClasses: list("statusClasses", STATUS_CLASSES),
    mimeClasses: list("mimeClasses", MIME_CLASSES),
    showExtensions: str("showExtensions"),
    hideExtensions: str("hideExtensions"),
    search: str("search"),
    searchRegex: bool("searchRegex"),
    searchCaseSensitive: bool("searchCaseSensitive"),
    searchNegate: bool("searchNegate"),
    tools: list("tools", FILTER_TOOLS),
    methods: Array.isArray(r.methods)
      ? r.methods.filter((m): m is string => typeof m === "string")
      : [],
    colors: Array.isArray(r.colors)
      ? r.colors.filter((c): c is string => typeof c === "string")
      : [],
    hasNote: bool("hasNote"),
    expression: str("expression"),
  };
}

export function loadPresets(storage: KeyValueStorage, workspaceName: string): FilterPreset[] {
  try {
    const parsed: unknown = JSON.parse(storage.getItem(presetStorageKey(workspaceName)) ?? "[]");
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter(
        (p): p is { name: string; filter: unknown } =>
          typeof p === "object" && p !== null && typeof p.name === "string" && p.name !== "",
      )
      .map((p) => ({ name: p.name, filter: normalizeFilter(p.filter) }));
  } catch {
    return [];
  }
}

/** Insert or replace (by name) a preset and persist the list; returns the new list. */
export function savePreset(
  storage: KeyValueStorage,
  workspaceName: string,
  presets: FilterPreset[],
  preset: FilterPreset,
): FilterPreset[] {
  const next = [...presets.filter((p) => p.name !== preset.name), preset];
  storage.setItem(presetStorageKey(workspaceName), JSON.stringify(next));
  return next;
}

export function deletePreset(
  storage: KeyValueStorage,
  workspaceName: string,
  presets: FilterPreset[],
  name: string,
): FilterPreset[] {
  const next = presets.filter((p) => p.name !== name);
  storage.setItem(presetStorageKey(workspaceName), JSON.stringify(next));
  return next;
}

// ---- Filter as code ------------------------------------------------------------------

/** The store rejects a bad expression with a message carrying this prefix. */
const FILTER_ERROR_PREFIX = "filter: ";

/** The expression error inside a traffic query failure, or null for any other failure. */
export function filterExpressionError(error: string | null): string | null {
  return error?.startsWith(FILTER_ERROR_PREFIX) ? error.slice(FILTER_ERROR_PREFIX.length) : null;
}

export interface SavedFilterExpression {
  name: string;
  expression: string;
}

function expressionStorageKey(workspaceName: string): string {
  return `penta.traffic.filterExpressions.${workspaceName || "default"}`;
}

export function loadSavedExpressions(
  storage: KeyValueStorage,
  workspaceName: string,
): SavedFilterExpression[] {
  try {
    const parsed: unknown = JSON.parse(
      storage.getItem(expressionStorageKey(workspaceName)) ?? "[]",
    );
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter(
        (p): p is SavedFilterExpression =>
          typeof p === "object" &&
          p !== null &&
          typeof p.name === "string" &&
          p.name !== "" &&
          typeof p.expression === "string",
      )
      .map((p) => ({ name: p.name, expression: p.expression }));
  } catch {
    return [];
  }
}

/** Insert or replace (by name) a saved expression and persist the list; returns the new list. */
export function saveExpression(
  storage: KeyValueStorage,
  workspaceName: string,
  saved: SavedFilterExpression[],
  entry: SavedFilterExpression,
): SavedFilterExpression[] {
  const next = [...saved.filter((s) => s.name !== entry.name), entry];
  storage.setItem(expressionStorageKey(workspaceName), JSON.stringify(next));
  return next;
}

export function deleteSavedExpression(
  storage: KeyValueStorage,
  workspaceName: string,
  saved: SavedFilterExpression[],
  name: string,
): SavedFilterExpression[] {
  const next = saved.filter((s) => s.name !== name);
  storage.setItem(expressionStorageKey(workspaceName), JSON.stringify(next));
  return next;
}
