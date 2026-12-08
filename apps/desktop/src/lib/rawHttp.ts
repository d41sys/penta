import type { TrafficExchangeItem } from "./types";

interface MessageContent {
  headers: Record<string, string>;
  body: string;
}

export interface RawRequest extends MessageContent {
  method: string;
  url: string;
}

export interface RawResponse extends MessageContent {
  statusCode: number;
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

const REQUEST_LINE = /^([!#$%&'*+.^_`|~0-9A-Za-z-]+)[ \t]+(\S+)[ \t]+HTTP\/\d+(?:\.\d+)?$/;
const RESPONSE_LINE = /^HTTP\/\d+(?:\.\d+)?[ \t]+([1-5]\d\d)(?:[ \t]+.*)?$/;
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

export function parseHeaderJson(json: string): Record<string, string> {
  try {
    const value: unknown = JSON.parse(json);
    if (value && typeof value === "object" && !Array.isArray(value)) {
      return Object.fromEntries(
        Object.entries(value).filter(([, header]: [string, unknown]) => typeof header === "string"),
      );
    }
  } catch {
    // Older traffic records may not have header JSON.
  }
  return {};
}

function buildMessage(lines: string[], headers: [string, string][], body: string): string {
  for (const [name, value] of headers) {
    if (value.includes("\n")) {
      for (const line of value.split(/\r?\n/)) {
        lines.push(`${name}: ${line}`);
      }
    } else {
      lines.push(`${name}: ${value}`);
    }
  }
  return `${lines.join("\n")}\n\n${body}`;
}

export function buildRawRequest({
  method,
  path,
  hostPort,
  headers,
  body,
}: MessageContent & { method: string; path: string; hostPort: string }): string {
  const lines = [`${method} ${path || "/"} HTTP/1.1`];
  const entries = Object.entries(headers);
  if (!entries.some(([name]) => name.toLowerCase() === "host")) {
    lines.push(`Host: ${hostPort}`);
  }
  return buildMessage(lines, entries, body);
}

export function buildRawResponse({
  statusCode,
  headers,
  body,
  httpVersion = "HTTP/1.1",
}: MessageContent & { statusCode: number; httpVersion?: string }): string {
  return buildMessage(
    [`${httpVersion} ${statusCode} ${STATUS_TEXT[statusCode] ?? ""}`],
    Object.entries(headers),
    body,
  );
}

function parseMessage(text: string): MessageContent & { startLine: string } {
  const firstBreak = text.indexOf("\n");
  const startLine = (firstBreak === -1 ? text : text.slice(0, firstBreak)).trimEnd();
  const headers = new Map<string, [string, string]>();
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
    const key = name.toLowerCase();
    const value = rawValue.trim();
    const previous = headers.get(key);
    if (previous) {
      previous[1] += (key === "cookie" ? "; " : "\n") + value;
    } else {
      headers.set(key, [name, value]);
    }
    offset = end + 1;
  }
  return { startLine, headers: Object.fromEntries(headers.values()), body };
}

export function parseRawRequest(text: string): MessageContent & {
  method: string;
  path: string;
  url?: string;
} {
  const { startLine, headers, body } = parseMessage(text);
  const [, method, target] = REQUEST_LINE.exec(startLine) ?? [];
  if (!method || !target) {
    throw new Error("Use a request line like GET / HTTP/1.1.");
  }
  if (!/^https?:\/\//i.test(target)) {
    return { method, path: target, headers, body };
  }
  const absolute = ABSOLUTE_TARGET.exec(target);
  if (!absolute || !parseHttpUrl(target)) {
    throw new Error("Use a valid HTTP or HTTPS URL in the request line.");
  }
  const path = absolute[1] ?? "";
  return { method, path: path.startsWith("/") ? path : `/${path}`, url: target, headers, body };
}

export function parseRawResponse(text: string): MessageContent & { statusCode: number } {
  const { startLine, headers, body } = parseMessage(text);
  const status = RESPONSE_LINE.exec(startLine)?.[1];
  if (!status) {
    throw new Error("Use a response line like HTTP/1.1 200 OK.");
  }
  return { statusCode: Number(status), headers, body };
}
