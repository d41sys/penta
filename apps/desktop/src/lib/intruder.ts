import type { CollaboratorInteraction } from "./collaborator";
import { parseHttpUrl, parseRawRequest, type RawRequest } from "./rawHttp";

export type IntruderAttackMode = "sniper" | "battering_ram" | "pitchfork" | "cluster_bomb";

export type CaseRule = "original" | "lower" | "upper" | "capitalize";
export type PayloadCodec = "url" | "html" | "base64" | "base64_url" | "hex" | "unicode";
export type PayloadHash = "md5" | "sha1" | "sha256" | "sha512";

export type PayloadSource =
  | { type: "list"; items: string[] }
  | { type: "file"; path: string }
  | {
      type: "numbers";
      from: number;
      to: number;
      step: number;
      format: "decimal" | "hex";
      min_digits: number;
    }
  | { type: "brute_force"; charset: string; min_len: number; max_len: number }
  | { type: "dates"; from: string; to: string; step_days: number; format: string }
  | { type: "case_variants"; items: string[]; variants: CaseRule[] }
  | { type: "substitutions"; items: string[]; rules: Array<{ from: string; to: string }> }
  | { type: "null"; count: number }
  | { type: "blocks"; fill: string; min_len: number; max_len: number; step: number }
  | { type: "frobber"; base: string }
  | { type: "bit_flip"; base: string };

export type PayloadSourceType = PayloadSource["type"];

export type ProcessingRule =
  | { rule: "prefix"; value: string }
  | { rule: "suffix"; value: string }
  | { rule: "match_replace"; pattern: string; replacement: string }
  | { rule: "substring"; start: number; end: number | null }
  | { rule: "reverse_substring"; start: number; end: number | null }
  | { rule: "case"; case: CaseRule }
  | { rule: "encode"; codec: PayloadCodec }
  | { rule: "decode"; codec: PayloadCodec }
  | { rule: "hash"; algorithm: PayloadHash }
  | { rule: "skip_if_matches"; pattern: string };

export type ProcessingRuleKind = ProcessingRule["rule"];

/** A processing rule as edited: disabled rules stay in the list but are not sent. */
export interface EditableRule {
  enabled: boolean;
  rule: ProcessingRule;
}

export interface EditablePayloadSet {
  source: PayloadSource;
  processing: EditableRule[];
  urlEncodeChars: string;
}

export interface GrepSettings {
  match_terms: string[];
  match_regex: boolean;
  case_sensitive: boolean;
  include_headers: boolean;
  pause_on_match: boolean;
  extract: Array<{ name: string; pattern: string }>;
  flag_reflected: boolean;
}

interface ResourcePool {
  concurrency: number;
  delay_ms: number;
  jitter_ms: number;
  retries: number;
  throttle_statuses: number[];
}

/** Everything an Intruder tab edits; saved and loaded as JSON. */
export interface IntruderDraft {
  version: 1;
  target: string;
  raw: string;
  mode: IntruderAttackMode;
  sets: EditablePayloadSet[];
  grep: GrepSettings;
  pool: ResourcePool;
  maxRequests: number;
  sendBaseline: boolean;
}

export interface IntruderAttackPayload {
  method: string;
  url_template: string;
  headers: Record<string, string>;
  body_template: string;
  mode: IntruderAttackMode;
  max_requests: number;
  payload_sets: Array<{
    source: PayloadSource;
    processing: ProcessingRule[];
    url_encode_chars: string;
  }>;
  grep: GrepSettings;
  pool: ResourcePool;
  send_baseline: boolean;
}

export interface IntruderPreview {
  positions: string[];
  payload_counts: number[];
  planned_requests: number;
  error?: string | null;
}

export interface IntruderRow {
  index: number;
  payloads: string[];
  url: string;
  status_code?: number | null;
  response_bytes: number;
  duration_ms: number;
  traffic_id?: number | null;
  anomaly: boolean;
  error?: string | null;
  matches: boolean[];
  extracts: string[];
  reflected: boolean;
}

export type IntruderAttackStatus = "running" | "paused" | "stopped" | "finished";

export type IntruderAttackEvent =
  | { kind: "row"; attack_id: number; row: IntruderRow }
  | { kind: "finished"; attack_id: number; total_sent: number; stopped: boolean };

export const MAX_ATTACK_REQUESTS = 10_000;
export const MAX_ATTACK_CONCURRENCY = 32;
export const DEFAULT_URL_ENCODE_CHARS = './\\=<>?+&*;:"{}|^` ';

/** Recomputed per request by the native sender, so a seeded value would be stale. */
const FRAMING_HEADERS: Record<string, true> = {
  host: true,
  "content-length": true,
  "transfer-encoding": true,
  connection: true,
};

export function clampInt(raw: number | string, min: number, max: number, fallback: number): number {
  if (typeof raw === "string" && raw.trim() === "") return fallback;
  const num = typeof raw === "number" ? raw : Number(raw);
  if (!Number.isFinite(num)) return fallback;
  return Math.min(max, Math.max(min, Math.trunc(num)));
}

export function defaultPayloadSource(type: PayloadSourceType): PayloadSource {
  switch (type) {
    case "list":
      return { type, items: [] };
    case "file":
      return { type, path: "" };
    case "numbers":
      return { type, from: 1, to: 100, step: 1, format: "decimal", min_digits: 0 };
    case "brute_force":
      return { type, charset: "abcdefghijklmnopqrstuvwxyz0123456789", min_len: 1, max_len: 3 };
    case "dates":
      return { type, from: "2024-01-01", to: "2024-01-31", step_days: 1, format: "yyyy-MM-dd" };
    case "case_variants":
      return { type, items: [], variants: ["original", "lower", "upper", "capitalize"] };
    case "substitutions":
      return {
        type,
        items: [],
        rules: [
          { from: "a", to: "4" },
          { from: "e", to: "3" },
          { from: "o", to: "0" },
          { from: "s", to: "5" },
        ],
      };
    case "null":
      return { type, count: 10 };
    case "blocks":
      return { type, fill: "A", min_len: 16, max_len: 512, step: 16 };
    case "frobber":
      return { type, base: "" };
    case "bit_flip":
      return { type, base: "" };
  }
}

export function defaultProcessingRule(kind: ProcessingRuleKind): ProcessingRule {
  switch (kind) {
    case "prefix":
    case "suffix":
      return { rule: kind, value: "" };
    case "match_replace":
      return { rule: kind, pattern: "", replacement: "" };
    case "substring":
    case "reverse_substring":
      return { rule: kind, start: 0, end: null };
    case "case":
      return { rule: kind, case: "lower" };
    case "encode":
    case "decode":
      return { rule: kind, codec: "url" };
    case "hash":
      return { rule: kind, algorithm: "sha256" };
    case "skip_if_matches":
      return { rule: kind, pattern: "" };
  }
}

export function newPayloadSet(items: string[] = []): EditablePayloadSet {
  return {
    source: { type: "list", items },
    processing: [],
    urlEncodeChars: DEFAULT_URL_ENCODE_CHARS,
  };
}

export function defaultDraft(targetUrl: string): IntruderDraft {
  const origin = parseHttpUrl(targetUrl)?.origin ?? "http://127.0.0.1:3000";
  const host = parseHttpUrl(origin)?.host ?? "127.0.0.1:3000";
  return {
    version: 1,
    target: origin,
    raw: `GET /api/invoices/§101§ HTTP/1.1\nHost: ${host}\n\n`,
    mode: "sniper",
    sets: [newPayloadSet(["101", "102", "103", "104", "105"])],
    grep: {
      match_terms: [],
      match_regex: false,
      case_sensitive: false,
      include_headers: false,
      pause_on_match: false,
      extract: [],
      flag_reflected: false,
    },
    pool: { concurrency: 1, delay_ms: 0, jitter_ms: 0, retries: 0, throttle_statuses: [429, 503] },
    maxRequests: 500,
    sendBaseline: true,
  };
}

/** Raw request text for a request sent here from another tool. */
export function draftFromRequest(base: IntruderDraft, seed: RawRequest): IntruderDraft {
  const url = parseHttpUrl(seed.url);
  if (!url) return base;
  const headers = Object.entries(seed.headers).filter(
    ([name]) => !FRAMING_HEADERS[name.toLowerCase()],
  );
  const lines = [
    `${seed.method} ${url.pathname}${url.search} HTTP/1.1`,
    `Host: ${url.host}`,
    ...headers.map(([name, value]) => `${name}: ${value}`),
  ];
  return { ...base, target: url.origin, raw: `${lines.join("\n")}\n\n${seed.body}` };
}

export function markerCount(text: string): number {
  return Math.floor((text.match(/§/g) ?? []).length / 2);
}

export function clearMarkers(text: string): string {
  return text.replaceAll("§", "");
}

/** Wrap `start..end` in markers; an empty selection inserts an empty position. */
export function addMarker(text: string, start: number, end: number): string {
  const from = Math.max(0, Math.min(start, end));
  const to = Math.min(text.length, Math.max(start, end));
  return `${text.slice(0, from)}§${text.slice(from, to)}§${text.slice(to)}`;
}

const QUERY_VALUE = /([?&][^=&#\s§]+=)([^&#\s§]*)/g;
const COOKIE_VALUE = /((?:^|;\s*)[^=;\s§]+=)([^;§]*)/g;
const FORM_BODY = /^[^=&\s]+=[^&\s]*(?:&[^=&\s]+=[^&\s]*)*$/;
const JSON_VALUE =
  /("(?:[^"\\]|\\.)*"\s*:\s*)(?:"((?:[^"\\§]|\\.)*)"|(-?\d+(?:\.\d+)?|true|false))/g;

/** Mark query values, cookie values and top-level form or JSON body values. */
export function autoMarkers(raw: string): string {
  const text = clearMarkers(raw);
  const split = /\r?\n\r?\n/.exec(text);
  const head = split ? text.slice(0, split.index) : text;
  const body = split ? text.slice(split.index + split[0].length) : "";
  const lines = head.split(/\r?\n/);
  lines[0] = (lines[0] ?? "").replace(/^(\S+\s+)(\S+)/, (_m, method: string, target: string) => {
    return method + target.replace(QUERY_VALUE, "$1§$2§");
  });
  for (let i = 1; i < lines.length; i += 1) {
    const line = lines[i] ?? "";
    const colon = line.indexOf(":");
    if (colon > 0 && line.slice(0, colon).trim().toLowerCase() === "cookie") {
      const value = line.slice(colon + 1).trimStart();
      lines[i] = `${line.slice(0, colon)}: ${value.replace(COOKIE_VALUE, "$1§$2§")}`;
    }
  }
  let markedBody = body;
  const trimmed = body.trim();
  if (trimmed.startsWith("{")) {
    markedBody = body.replace(
      JSON_VALUE,
      (_m, key: string, str: string | undefined, scalar: string | undefined) =>
        str !== undefined ? `${key}"§${str}§"` : `${key}§${scalar ?? ""}§`,
    );
  } else if (FORM_BODY.test(trimmed)) {
    markedBody = body.replace(/(^|&)([^=&\s]+=)([^&\s]*)/g, "$1$2§$3§");
  }
  return `${lines.join("\n")}${split ? split[0] : ""}${markedBody}`;
}

/** Build the native attack from a draft; throws with an operator-facing message. */
export function buildAttack(draft: IntruderDraft): IntruderAttackPayload {
  const target = parseHttpUrl(draft.target);
  if (!target) throw new Error("Enter the target as http(s)://host[:port].");
  const parsed = parseRawRequest(draft.raw);
  if (parsed.url)
    throw new Error("Use an origin-form path (GET /path HTTP/1.1); set the host in Target.");
  const headers = Object.fromEntries(
    Object.entries(parsed.headers).filter(([name]) => !FRAMING_HEADERS[name.toLowerCase()]),
  );
  const sets = draft.sets.slice(
    0,
    draft.mode === "sniper" || draft.mode === "battering_ram"
      ? 1
      : Math.max(1, markerCount(draft.raw)),
  );
  return {
    method: parsed.method,
    url_template: `${target.origin}${parsed.path.startsWith("/") ? "" : "/"}${parsed.path}`,
    headers,
    body_template: parsed.body,
    mode: draft.mode,
    max_requests: clampInt(draft.maxRequests, 1, MAX_ATTACK_REQUESTS, 500),
    payload_sets: sets.map((set) => ({
      source: withoutBlankItems(set.source),
      processing: set.processing.filter((r) => r.enabled).map((r) => r.rule),
      url_encode_chars: set.urlEncodeChars,
    })),
    grep: {
      ...draft.grep,
      match_terms: draft.grep.match_terms.filter((t) => t !== ""),
      extract: draft.grep.extract.filter((e) => e.pattern !== ""),
    },
    pool: {
      ...draft.pool,
      concurrency: clampInt(draft.pool.concurrency, 1, MAX_ATTACK_CONCURRENCY, 1),
    },
    send_baseline: draft.sendBaseline,
  };
}

/** Accept a saved draft only if it has the shape this version writes. */
export function parseDraft(json: string): IntruderDraft {
  const value: unknown = JSON.parse(json);
  if (
    !value ||
    typeof value !== "object" ||
    !("version" in value) ||
    value.version !== 1 ||
    !("raw" in value) ||
    typeof value.raw !== "string" ||
    !("sets" in value) ||
    !Array.isArray(value.sets)
  ) {
    throw new Error("Not a Penta Intruder configuration (version 1).");
  }
  // Only the version marker is checked: drafts are files this pane exported itself.
  const draft = value as IntruderDraft;
  return draft;
}

export type ResultSortKey = "index" | "status" | "length" | "time" | "payload" | "oast";

/** Words of a payload that could be a Collaborator identifier (lowercase base-36 runs). */
function identifierCandidates(payload: string): string[] {
  return payload.toLowerCase().split(/[^a-z0-9]+/);
}

/** Whether any row carries one of `identifiers`, i.e. the attack used Collaborator payloads. */
export function usesCollaboratorPayloads(
  rows: readonly IntruderRow[],
  identifiers: ReadonlySet<string>,
): boolean {
  if (identifiers.size === 0) return false;
  return rows.some((row) =>
    row.payloads.some((p) => identifierCandidates(p).some((word) => identifiers.has(word))),
  );
}

/**
 * Out-of-band interactions per row index: how many interactions name an identifier that occurs in
 * any of the row's payloads. Rows without hits are absent.
 */
export function oastHitCounts(
  rows: readonly IntruderRow[],
  interactions: readonly CollaboratorInteraction[],
): Map<number, number> {
  const hitsPerIdentifier = new Map<string, number>();
  for (const { matched_identifier: id } of interactions) {
    if (id) hitsPerIdentifier.set(id, (hitsPerIdentifier.get(id) ?? 0) + 1);
  }
  const counts = new Map<number, number>();
  if (hitsPerIdentifier.size === 0) return counts;
  for (const row of rows) {
    let total = 0;
    for (const [id, hits] of hitsPerIdentifier) {
      if (row.payloads.some((p) => p.includes(id))) total += hits;
    }
    if (total > 0) counts.set(row.index, total);
  }
  return counts;
}

export function sortRows(
  rows: readonly IntruderRow[],
  key: ResultSortKey,
  descending: boolean,
  oastHits: ReadonlyMap<number, number> = new Map(),
) {
  const value = (row: IntruderRow): number | string => {
    switch (key) {
      case "index":
        return row.index;
      case "status":
        return row.status_code ?? -1;
      case "length":
        return row.response_bytes;
      case "time":
        return row.duration_ms;
      case "payload":
        return row.payloads.join("\u0000");
      case "oast":
        return oastHits.get(row.index) ?? 0;
    }
  };
  const sorted = [...rows].sort((a, b) => {
    const left = value(a);
    const right = value(b);
    return left < right ? -1 : left > right ? 1 : a.index - b.index;
  });
  return descending ? sorted.reverse() : sorted;
}

export interface ResultFilter {
  text: string;
  onlyFlagged: boolean;
}

/** Flagged = anomaly, error, any grep match, or a reflected payload. */
export function isFlagged(row: IntruderRow): boolean {
  return row.anomaly || Boolean(row.error) || row.reflected || row.matches.some(Boolean);
}

export function filterRows(rows: readonly IntruderRow[], filter: ResultFilter): IntruderRow[] {
  const needle = filter.text.trim().toLowerCase();
  return rows.filter((row) => {
    if (filter.onlyFlagged && !isFlagged(row)) return false;
    if (!needle) return true;
    return [
      String(row.status_code ?? "error"),
      row.url,
      row.error ?? "",
      ...row.payloads,
      ...row.extracts,
    ].some((field) => field.toLowerCase().includes(needle));
  });
}

function csvCell(value: string | number | boolean): string {
  const text = String(value);
  return /[",\r\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

export function rowsToCsv(rows: readonly IntruderRow[], grep: GrepSettings): string {
  const header = [
    "request",
    "payloads",
    "url",
    "status",
    "length",
    "time_ms",
    "error",
    "anomaly",
    "reflected",
    ...grep.match_terms.map((t) => `match:${t}`),
    ...grep.extract.map((e) => `extract:${e.name || e.pattern}`),
  ];
  const lines = rows.map((row) =>
    [
      row.index === 0 ? "baseline" : row.index,
      row.payloads.join(" | "),
      row.url,
      row.status_code ?? "",
      row.response_bytes,
      row.duration_ms,
      row.error ?? "",
      row.anomaly,
      row.reflected,
      ...grep.match_terms.map((_, i) => row.matches[i] ?? false),
      ...grep.extract.map((_, i) => row.extracts[i] ?? ""),
    ]
      .map(csvCell)
      .join(","),
  );
  return [header.map(csvCell).join(","), ...lines].join("\n");
}

/** Editors keep a trailing blank line while typing; blank list entries are not payloads. */
function withoutBlankItems(source: PayloadSource): PayloadSource {
  return "items" in source
    ? { ...source, items: source.items.filter((item) => item !== "") }
    : source;
}

/** Add streamed or snapshot rows, ignoring rows already present. */
export function mergeRows(current: IntruderRow[], incoming: readonly IntruderRow[]): IntruderRow[] {
  const seen = new Set(current.map((row) => row.index));
  const added = incoming.filter((row) => !seen.has(row.index) && seen.add(row.index));
  return added.length === 0 ? current : [...current, ...added];
}
