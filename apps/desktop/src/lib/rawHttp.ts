import { base64ToBytes, bytesToBase64, textToBytes } from "./bytes";
import type { TrafficExchangeItem } from "./types";

/** One header line as it crossed the wire. Lists keep wire order, repeats and name case. */
export type HeaderLine = [name: string, value: string];

interface MessageContent {
  headers: HeaderLine[];
  /** Body as text; "" when the body is binary. */
  body: string;
  /** Exact body bytes (standard base64) when known; absent means the bytes are UTF-8 of `body`. */
  bodyB64?: string;
}

export interface RawRequest extends MessageContent {
  method: string;
  url: string;
}

export interface RawResponse extends MessageContent {
  statusCode: number;
  /** Version from the status line, e.g. "HTTP/1.0"; HTTP/1.1 when unknown. */
  httpVersion?: string;
}

const STATUS_TEXT: Record<number, string> = {
  100: "Continue",
  101: "Switching Protocols",
  200: "OK",
  201: "Created",
  202: "Accepted",
  204: "No Content",
  206: "Partial Content",
  301: "Moved Permanently",
  302: "Found",
  303: "See Other",
  304: "Not Modified",
  307: "Temporary Redirect",
  308: "Permanent Redirect",
  400: "Bad Request",
  401: "Unauthorized",
  403: "Forbidden",
  404: "Not Found",
  405: "Method Not Allowed",
  409: "Conflict",
  413: "Content Too Large",
  415: "Unsupported Media Type",
  422: "Unprocessable Content",
  429: "Too Many Requests",
  500: "Internal Server Error",
  501: "Not Implemented",
  502: "Bad Gateway",
  503: "Service Unavailable",
  504: "Gateway Timeout",
};

const HTTP_VERSION = "(HTTP\\/\\d+(?:\\.\\d+)?)";
const REQUEST_LINE = new RegExp(
  `^([!#$%&'*+.^_\`|~0-9A-Za-z-]+)[ \\t]+(\\S+)[ \\t]+${HTTP_VERSION}$`,
);
const RESPONSE_LINE = new RegExp(`^${HTTP_VERSION}[ \\t]+([1-5]\\d\\d)(?:[ \\t]+.*)?$`);
const HEADER_LINE = /^([!#$%&'*+.^_`|~0-9A-Za-z-]+):([^\r\n]*)$/;
const ABSOLUTE_TARGET = /^https?:\/\/[^/?#]+([^#]*)$/i;

export function guessScheme(hostPort: string): "http" | "https" {
  return /:(?:443|8443)$/.test(hostPort) ? "https" : "http";
}

export function buildTrafficUrl({
  host,
  path,
  scheme,
}: Pick<TrafficExchangeItem, "host" | "path" | "scheme">): string {
  const cleanPath = path.replace(/[\r\n]+/g, "");
  if (/^https?:\/\//i.test(cleanPath)) {
    return cleanPath;
  }
  const cleanHost = host.replace(/[\r\n]+/g, "").trim();
  const origin = /^https?:\/\//i.test(cleanHost)
    ? cleanHost.replace(/\/+$/, "")
    : `${scheme === "http" || scheme === "https" ? scheme : guessScheme(cleanHost)}://${cleanHost}`;
  const slash = cleanPath !== "" && !cleanPath.startsWith("/") ? "/" : "";
  return `${origin}${slash}${cleanPath}`;
}

export function parseHttpUrl(text: string): URL | null {
  if (!/^https?:\/\//i.test(text.trim())) {
    return null;
  }
  try {
    const url = new URL(text);
    return url.protocol === "http:" || url.protocol === "https:" ? url : null;
  } catch {
    return null;
  }
}

/** The `[name, value]` string pairs of a parsed JSON value; anything else reads as no headers. */
export function headerLinesOf(value: unknown): HeaderLine[] {
  if (!Array.isArray(value)) return [];
  return value.filter(
    (line: unknown): line is HeaderLine =>
      Array.isArray(line) &&
      line.length === 2 &&
      typeof line[0] === "string" &&
      typeof line[1] === "string",
  );
}

/** The stored header form: a JSON array of `[name, value]` pairs. Anything else reads as none. */
export function parseHeaderJson(json: string): HeaderLine[] {
  try {
    return headerLinesOf(JSON.parse(json));
  } catch {
    // A record without header JSON has no headers.
    return [];
  }
}

/** The first value of `name`, compared without case. */
export function headerValue(headers: readonly HeaderLine[], name: string): string | undefined {
  const wanted = name.toLowerCase();
  return headers.find(([key]) => key.toLowerCase() === wanted)?.[1];
}

/**
 * Leaves exactly one `name` line holding `value`: the first existing line keeps its place and
 * name case, later repeats go; appended when absent.
 */
export function setHeader(
  headers: readonly HeaderLine[],
  name: string,
  value: string,
): HeaderLine[] {
  const wanted = name.toLowerCase();
  const first = headers.findIndex(([key]) => key.toLowerCase() === wanted);
  if (first === -1) return [...headers, [name, value]];
  return headers.flatMap(([key, old], index): HeaderLine[] => {
    if (index === first) return [[key, value]];
    return key.toLowerCase() === wanted ? [] : [[key, old]];
  });
}

/**
 * Whether body text from an editor still equals the original body text. Text areas turn CRLF and
 * lone CR into LF, so an untouched CRLF body (a multipart upload) must still count as unedited.
 */
export function bodyTextUnedited(edited: string, original: string): boolean {
  return edited === original || edited === original.replace(/\r\n?/g, "\n");
}

/** The exact body bytes of a message. */
export function bodyBytes(message: Pick<MessageContent, "body" | "bodyB64">): Uint8Array {
  return message.bodyB64 === undefined ? textToBytes(message.body) : base64ToBytes(message.bodyB64);
}

/** The exact body bytes of a message, base64. */
function bodyBase64(message: Pick<MessageContent, "body" | "bodyB64">): string {
  return message.bodyB64 ?? bytesToBase64(textToBytes(message.body));
}

/** The request shape native commands take (`WireRequest`). */
export interface WireRequest {
  method: string;
  url: string;
  headers: HeaderLine[];
  /** Exact body bytes, base64. */
  bodyB64: string;
}

export function toWireRequest(request: RawRequest): WireRequest {
  return {
    method: request.method,
    url: request.url,
    headers: request.headers,
    bodyB64: bodyBase64(request),
  };
}

function buildMessage(startLine: string, headers: readonly HeaderLine[], body: string): string {
  const lines = [startLine];
  for (const [name, value] of headers) {
    lines.push(`${name}: ${value}`);
  }
  return `${lines.join("\n")}\n\n${body}`;
}

export function buildRawRequest({
  method,
  path,
  hostPort,
  headers,
  body,
  httpVersion = "HTTP/1.1",
}: Pick<MessageContent, "headers" | "body"> & {
  method: string;
  path: string;
  hostPort: string;
  httpVersion?: string;
}): string {
  const lines =
    headerValue(headers, "host") === undefined
      ? [["Host", hostPort] satisfies HeaderLine, ...headers]
      : headers;
  return buildMessage(`${method} ${path || "/"} ${httpVersion}`, lines, body);
}

export function buildRawResponse({
  statusCode,
  headers,
  body,
  httpVersion = "HTTP/1.1",
}: Pick<RawResponse, "statusCode" | "headers" | "body" | "httpVersion">): string {
  return buildMessage(
    `${httpVersion} ${statusCode} ${STATUS_TEXT[statusCode] ?? ""}`,
    headers,
    body,
  );
}

function parseMessage(text: string): Pick<MessageContent, "headers" | "body"> & {
  startLine: string;
} {
  const firstBreak = text.indexOf("\n");
  const startLine = (firstBreak === -1 ? text : text.slice(0, firstBreak)).trimEnd();
  const headers: HeaderLine[] = [];
  const separator = /\r?\n\r?\n/.exec(text);
  let body = separator ? text.slice(separator.index + separator[0].length) : "";
  const headEnd = separator?.index ?? text.length;
  let offset = firstBreak === -1 ? headEnd : firstBreak + 1;
  while (offset < headEnd) {
    const nextBreak = text.indexOf("\n", offset);
    const end = nextBreak === -1 ? headEnd : Math.min(nextBreak, headEnd);
    const line = text.slice(offset, end).replace(/\r$/, "");
    const [, name, rawValue] = HEADER_LINE.exec(line) ?? [];
    if (!name || rawValue === undefined) {
      if (separator) {
        throw new Error("Use Name: value for each HTTP header, then a blank line before the body.");
      }
      body = text.slice(offset);
      break;
    }
    headers.push([name, rawValue.trim()]);
    offset = end + 1;
  }
  return { startLine, headers, body };
}

export function parseRawRequest(text: string): Pick<MessageContent, "headers" | "body"> & {
  method: string;
  path: string;
  url?: string;
  httpVersion: string;
} {
  const { startLine, headers, body } = parseMessage(text);
  const [, method, target, httpVersion] = REQUEST_LINE.exec(startLine) ?? [];
  if (!method || !target || !httpVersion) {
    throw new Error("Use a request line like GET / HTTP/1.1.");
  }
  if (!/^https?:\/\//i.test(target)) {
    return { method, path: target, headers, body, httpVersion };
  }
  const absolute = ABSOLUTE_TARGET.exec(target);
  if (!absolute || !parseHttpUrl(target)) {
    throw new Error("Use a valid HTTP or HTTPS URL in the request line.");
  }
  const path = absolute[1] ?? "";
  return {
    method,
    path: path.startsWith("/") ? path : `/${path}`,
    url: target,
    headers,
    body,
    httpVersion,
  };
}

export function parseRawResponse(
  text: string,
): Pick<RawResponse, "headers" | "body" | "statusCode"> & { httpVersion: string } {
  const { startLine, headers, body } = parseMessage(text);
  const [, httpVersion, status] = RESPONSE_LINE.exec(startLine) ?? [];
  if (!httpVersion || !status) {
    throw new Error("Use a response line like HTTP/1.1 200 OK.");
  }
  return { statusCode: Number(status), headers, body, httpVersion };
}
