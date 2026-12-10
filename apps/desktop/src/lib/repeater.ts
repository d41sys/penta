import { base64ToBytes, textToBytes } from "./bytes";
import {
  bodyTextUnedited,
  buildRawRequest,
  type HeaderLine,
  headerValue,
  parseHttpUrl,
  parseRawRequest,
  type RawRequest,
} from "./rawHttp";
import type { TrafficExchangeItem } from "./types";

/** Redirect handling for one Repeater tab; matches the native `RedirectMode`. */
export type RedirectMode = "never" | "same_host" | "always";

/** Why a native redirect chain ended; matches the native `RedirectStop`. */
export type RedirectStop =
  | "final"
  | "not_followed"
  | "cross_host"
  | "hop_limit"
  | "invalid_location"
  | "failed";

/** One request/response pair of a send; a send with redirects followed has several. */
export interface RepeaterHop {
  method: string;
  url: string;
  trafficId: number;
  statusCode: number;
  headers: HeaderLine[];
  /** Body as text; "" when binary. */
  body: string;
  /** Exact body bytes, base64. */
  bodyB64: string;
  bodyLen: number;
  durationMs: number;
  /** Protocol the server answered with; missing on sends recorded before HTTP/2 support. */
  httpVersion?: "HTTP/1.1" | "HTTP/2";
  /**
   * Set on a send restored from the workspace: "pending" until the response is read back from
   * History, "missing" when History no longer has it.
   */
  restored?: "pending" | "missing";
}

/** One send of a tab: the request as it was sent and every hop it produced. */
export interface RepeaterSnapshot {
  sentAt: number;
  target: string;
  raw: string;
  hops: RepeaterHop[];
  stop: RedirectStop;
  error: string | null;
}

/** Sends of one tab, oldest first. `cursor` is the shown entry, -1 when empty. */
export interface RepeaterHistory {
  entries: RepeaterSnapshot[];
  cursor: number;
}

const MAX_REPEATER_HISTORY = 50;

export const EMPTY_HISTORY: RepeaterHistory = { entries: [], cursor: -1 };

/** Append a send and show it. The oldest sends are dropped past `limit`. */
export function pushHistory(
  history: RepeaterHistory,
  snapshot: RepeaterSnapshot,
  limit = MAX_REPEATER_HISTORY,
): RepeaterHistory {
  const entries = [...history.entries, snapshot].slice(-limit);
  return { entries, cursor: entries.length - 1 };
}

/** Show the entry at `index`, clamped to the available entries. */
export function jumpHistory(history: RepeaterHistory, index: number): RepeaterHistory {
  if (history.entries.length === 0) {
    return history;
  }
  const cursor = Math.min(Math.max(index, 0), history.entries.length - 1);
  return cursor === history.cursor ? history : { ...history, cursor };
}

export function canStepHistory(history: RepeaterHistory, delta: -1 | 1): boolean {
  const next = history.cursor + delta;
  return next >= 0 && next < history.entries.length;
}

export function currentSnapshot(history: RepeaterHistory): RepeaterSnapshot | null {
  return history.entries[history.cursor] ?? null;
}

const HEAD_END = /\r?\n\r?\n/;
const CONTENT_LENGTH = /^(content-length)[ \t]*:[^\r]*(\r?)$/i;
const CHUNKED = /^transfer-encoding[ \t]*:.*chunked/i;

function splitMessage(raw: string): { head: string; body: string } | null {
  const end = HEAD_END.exec(raw);
  return end ? { head: raw.slice(0, end.index), body: raw.slice(end.index + end[0].length) } : null;
}

/**
 * Set the request's Content-Length header to the UTF-8 byte length of its body. Adds the
 * header when the body is non-empty and none exists; leaves chunked requests and requests
 * without a header/body separator unchanged. Returns `raw` itself when nothing changes.
 */
export function syncContentLength(raw: string): string {
  const parts = splitMessage(raw);
  if (!parts) {
    return raw;
  }
  const lines = parts.head.split("\n");
  const headerLines = lines.slice(1);
  if (headerLines.some((line) => CHUNKED.test(line))) {
    return raw;
  }
  const length = new TextEncoder().encode(parts.body).length;
  const index = headerLines.findIndex((line) => CONTENT_LENGTH.test(line));
  if (index === -1) {
    if (length === 0) {
      return raw;
    }
    const cr = lines[0]?.endsWith("\r") ? "\r" : "";
    lines.push(`Content-Length: ${length}${cr}`);
  } else {
    const line = headerLines[index] ?? "";
    const [, name, cr] = CONTENT_LENGTH.exec(line) ?? [];
    const next = `${name}: ${length}${cr}`;
    if (next === line) {
      return raw;
    }
    lines[index + 1] = next;
  }
  const separator = raw.slice(parts.head.length, raw.length - parts.body.length);
  return `${lines.join("\n")}${separator}${parts.body}`;
}

/**
 * Declared and actual body length when they disagree, otherwise null. The actual length is
 * that of the body a verbatim send writes (see {@link verbatimRequestBytes}).
 */
export function contentLengthMismatch(
  raw: string,
  held?: HeldBody,
): { declared: number; actual: number } | null {
  const parts = splitMessage(raw);
  if (!parts) {
    return null;
  }
  const line = parts.head
    .split("\n")
    .slice(1)
    .find((l) => CONTENT_LENGTH.test(l));
  const declared = line === undefined ? Number.NaN : Number(line.split(":")[1]?.trim());
  if (!Number.isInteger(declared)) {
    return null;
  }
  const actual = verbatimBody(parts.body, held).length;
  return declared === actual ? null : { declared, actual };
}

/** Exact bytes of a body seeded from another tool, sent while the editor still shows `text`. */
export interface HeldBody {
  text: string;
  b64: string;
}

/**
 * Body bytes a verbatim send writes: the held exact bytes while the body text is unedited,
 * otherwise the text as UTF-8 with every line break written as CRLF, as the head is.
 */
function verbatimBody(body: string, held: HeldBody | undefined): Uint8Array {
  return held && bodyTextUnedited(body, held.text)
    ? base64ToBytes(held.b64)
    : textToBytes(body.replace(/\r?\n/g, "\r\n"));
}

/**
 * The editor's request as wire bytes, for sends with Content-Length updates off: every line of
 * the head as typed (request line, header names, case, order, repeats, framing headers) ending
 * in CRLF, a blank line, then the body (see {@link verbatimBody}).
 */
export function verbatimRequestBytes(raw: string, held?: HeldBody): Uint8Array {
  const parts = splitMessage(raw);
  const head = (parts?.head ?? raw).replace(/(?:\r?\n)+$/, "").split(/\r?\n/);
  const headBytes = textToBytes(`${head.join("\r\n")}\r\n\r\n`);
  const body = verbatimBody(parts?.body ?? "", held);
  const bytes = new Uint8Array(headBytes.length + body.length);
  bytes.set(headBytes);
  bytes.set(body, headBytes.length);
  return bytes;
}

/** `scheme://host[:port]` of a tab's target field, or null when it is not a bare origin. */
export function targetOrigin(target: string): string | null {
  const origin = /^https?:\/\/[^/?#\\]+(?=\/?$)/i.exec(target.trim())?.[0];
  const url = origin ? parseHttpUrl(origin) : null;
  return url && !url.username && !url.password ? url.origin : null;
}

/**
 * Where a verbatim send connects: the absolute URL of the request line, or the tab's target
 * origin with the request line's path. Null when neither gives an HTTP(S) origin.
 */
export function verbatimUrl(raw: string, target: string): string | null {
  const requestTarget =
    raw
      .split(/\r?\n/, 1)[0]
      ?.trim()
      .split(/[ \t]+/)[1] ?? "";
  if (/^https?:\/\//i.test(requestTarget)) {
    return parseHttpUrl(requestTarget) ? requestTarget : null;
  }
  const origin = targetOrigin(target);
  return origin && `${origin}${requestTarget.startsWith("/") ? requestTarget : "/"}`;
}

/** The editable part of a Repeater tab. */
export interface RepeaterDraft {
  id: string;
  name: string;
  target: string;
  raw: string;
  heldBody?: HeldBody;
  redirectMode: RedirectMode;
  autoContentLength: boolean;
  http2: boolean;
}

/** A tab as the workspace keeps it: its draft and its sends. */
export interface SavedRepeaterTab extends RepeaterDraft {
  history: RepeaterHistory;
}

export interface SavedRepeaterTabs {
  tabs: SavedRepeaterTab[];
  activeTabId: string | null;
}

/** Target and raw editor text for `request`; the exact body is held when it is known. */
export function draftFromRequest({
  method,
  url,
  headers,
  body,
  bodyB64,
}: RawRequest): Pick<RepeaterDraft, "target" | "raw" | "heldBody"> {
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
    heldBody: bodyB64 === undefined ? undefined : { text: body, b64: bodyB64 },
  };
}

const REDIRECT_MODES: readonly RedirectMode[] = ["never", "same_host", "always"];
const REDIRECT_STOPS: readonly RedirectStop[] = [
  "final",
  "not_followed",
  "cross_host",
  "hop_limit",
  "invalid_location",
  "failed",
];
/** Held exact bodies above this much base64 are not saved. */
const HELD_BODY_SAVE_CAP = 256 * 1024;

type Row = Record<string, unknown>;

function isRow(value: unknown): value is Row {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isHeldBody(value: unknown): value is HeldBody {
  return isRow(value) && typeof value.text === "string" && typeof value.b64 === "string";
}

/** The held body worth saving: small enough, and still what the editor's body says. */
function savedHeldBody(raw: string, held: HeldBody | undefined): HeldBody | undefined {
  if (!held || held.b64.length > HELD_BODY_SAVE_CAP) return undefined;
  try {
    return bodyTextUnedited(parseRawRequest(raw).body, held.text) ? held : undefined;
  } catch {
    return undefined;
  }
}

/** A saved draft; also reads the older `url`/`method` rows of the first Repeater. */
function readDraft(row: unknown): RepeaterDraft | null {
  if (!isRow(row) || typeof row.id !== "string" || typeof row.name !== "string") {
    return null;
  }
  let draft: Pick<RepeaterDraft, "target" | "raw" | "heldBody">;
  if (typeof row.target === "string" && typeof row.raw === "string") {
    draft = {
      target: row.target,
      raw: row.raw,
      heldBody: isHeldBody(row.heldBody) ? row.heldBody : undefined,
    };
  } else if (typeof row.url === "string" && typeof row.method === "string") {
    const auth = typeof row.authHeader === "string" ? row.authHeader.trim() : "";
    draft = draftFromRequest({
      method: row.method,
      url: row.url,
      headers: auth ? [["Authorization", auth]] : [],
      body: typeof row.body === "string" ? row.body : "",
    });
  } else {
    return null;
  }
  return {
    id: row.id,
    name: row.name,
    ...draft,
    redirectMode: REDIRECT_MODES.find((mode) => mode === row.redirectMode) ?? "never",
    http2: row.http2 === true,
    autoContentLength: row.autoContentLength !== false,
  };
}

function readHop(value: unknown): RepeaterHop | null {
  if (
    !isRow(value) ||
    typeof value.method !== "string" ||
    typeof value.url !== "string" ||
    typeof value.trafficId !== "number" ||
    typeof value.statusCode !== "number"
  ) {
    return null;
  }
  const httpVersion =
    value.httpVersion === "HTTP/1.1" || value.httpVersion === "HTTP/2"
      ? value.httpVersion
      : undefined;
  return {
    method: value.method,
    url: value.url,
    trafficId: value.trafficId,
    statusCode: value.statusCode,
    headers: [],
    body: "",
    bodyB64: "",
    bodyLen: typeof value.bodyLen === "number" ? value.bodyLen : 0,
    durationMs: typeof value.durationMs === "number" ? value.durationMs : 0,
    httpVersion,
    restored: "pending",
  };
}

function readSnapshot(value: unknown): RepeaterSnapshot | null {
  if (
    !isRow(value) ||
    typeof value.sentAt !== "number" ||
    typeof value.target !== "string" ||
    typeof value.raw !== "string" ||
    !Array.isArray(value.hops)
  ) {
    return null;
  }
  return {
    sentAt: value.sentAt,
    target: value.target,
    raw: value.raw,
    hops: value.hops.flatMap((hop: unknown) => readHop(hop) ?? []),
    stop: REDIRECT_STOPS.find((stop) => stop === value.stop) ?? "failed",
    error: typeof value.error === "string" ? value.error : null,
  };
}

function readHistory(value: unknown): RepeaterHistory {
  if (!isRow(value) || !Array.isArray(value.entries)) {
    return EMPTY_HISTORY;
  }
  const entries = value.entries
    .flatMap((entry: unknown) => readSnapshot(entry) ?? [])
    .slice(-MAX_REPEATER_HISTORY);
  if (entries.length === 0) {
    return EMPTY_HISTORY;
  }
  const cursor =
    typeof value.cursor === "number" && Number.isInteger(value.cursor)
      ? Math.min(Math.max(value.cursor, 0), entries.length - 1)
      : entries.length - 1;
  return { entries, cursor };
}

/**
 * Tabs as the workspace stores them: drafts, and each tab's sends with their back/forward
 * position. Responses are kept as History traffic ids, not bodies.
 */
export function serializeRepeaterTabs({ tabs, activeTabId }: SavedRepeaterTabs): string {
  return JSON.stringify({
    version: 2,
    activeTabId,
    tabs: tabs.map((tab) => ({
      id: tab.id,
      name: tab.name,
      target: tab.target,
      raw: tab.raw,
      heldBody: savedHeldBody(tab.raw, tab.heldBody),
      redirectMode: tab.redirectMode,
      autoContentLength: tab.autoContentLength,
      http2: tab.http2,
      history: {
        cursor: tab.history.cursor,
        entries: tab.history.entries.map((entry) => ({
          sentAt: entry.sentAt,
          target: entry.target,
          raw: entry.raw,
          stop: entry.stop,
          error: entry.error,
          hops: entry.hops.map((hop) => ({
            method: hop.method,
            url: hop.url,
            trafficId: hop.trafficId,
            statusCode: hop.statusCode,
            bodyLen: hop.bodyLen,
            durationMs: hop.durationMs,
            httpVersion: hop.httpVersion,
          })),
        })),
      },
    })),
  });
}

/**
 * Read tabs saved by {@link serializeRepeaterTabs}. Unreadable tabs and sends are skipped;
 * restored hops are "pending" until {@link restoreHop} fills them from History.
 */
export function deserializeRepeaterTabs(json: string): SavedRepeaterTabs {
  let value: unknown;
  try {
    value = JSON.parse(json);
  } catch {
    return { tabs: [], activeTabId: null };
  }
  if (!isRow(value) || !Array.isArray(value.tabs)) {
    return { tabs: [], activeTabId: null };
  }
  const tabs = value.tabs.flatMap((row: unknown): SavedRepeaterTab[] => {
    const draft = readDraft(row);
    return draft ? [{ ...draft, history: readHistory(isRow(row) ? row.history : undefined) }] : [];
  });
  const active = value.activeTabId;
  return {
    tabs,
    activeTabId: typeof active === "string" && tabs.some((t) => t.id === active) ? active : null,
  };
}

/** Tabs from the old browser-wide `localStorage` key, which held drafts only. */
export function legacyRepeaterTabs(json: string): SavedRepeaterTab[] {
  let rows: unknown;
  try {
    rows = JSON.parse(json);
  } catch {
    return [];
  }
  return Array.isArray(rows)
    ? rows.flatMap((row: unknown) => {
        const draft = readDraft(row);
        return draft ? [{ ...draft, history: EMPTY_HISTORY }] : [];
      })
    : [];
}

/** A restored hop filled from its History item, or marked missing when History lost it. */
export function restoreHop(hop: RepeaterHop, item: TrafficExchangeItem | null): RepeaterHop {
  if (!item) {
    return { ...hop, restored: "missing" };
  }
  const bodyAt = item.responseRaw.indexOf("\n\n");
  const bodyB64 = item.responseBodyB64 ?? "";
  return {
    method: hop.method,
    url: hop.url,
    trafficId: hop.trafficId,
    statusCode: item.statusCode,
    headers: item.responseHeaders ?? [],
    body: bodyAt === -1 ? "" : item.responseRaw.slice(bodyAt + 2),
    bodyB64,
    bodyLen: bodyB64 ? base64ToBytes(bodyB64).length : hop.bodyLen,
    durationMs: hop.durationMs,
    httpVersion: hop.httpVersion,
  };
}

/** True when the response headers declare an HTML body. */
export function isHtmlResponse(headers: readonly HeaderLine[]): boolean {
  return /\b(text\/html|application\/xhtml\+xml)\b/i.test(
    headerValue(headers, "content-type") ?? "",
  );
}

/** Wrap a response body for a sandboxed iframe that may not run scripts or fetch anything. */
export function sandboxedHtmlDocument(body: string): string {
  return `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:">${body}`;
}
