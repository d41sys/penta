import { type HeaderLine, headerValue } from "./rawHttp";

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
interface RepeaterHop {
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

/** Declared and actual body length when they disagree, otherwise null. */
export function contentLengthMismatch(raw: string): { declared: number; actual: number } | null {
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
  const actual = new TextEncoder().encode(parts.body).length;
  return declared === actual ? null : { declared, actual };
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
