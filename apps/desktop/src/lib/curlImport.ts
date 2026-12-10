import { bytesToBase64, textToBytes } from "./bytes";
import type { HeaderLine, RawRequest } from "./rawHttp";

export interface CurlImport {
  request: RawRequest;
  warnings: string[];
}

const FILE_BODY_ERROR = "file bodies are not supported";

/**
 * Long options curl accepts: "value" options feed the request, "skip" and "skipValue" options
 * (the latter with an argument) change nothing about the request itself.
 */
const LONG_OPTIONS: Record<string, "value" | "skip" | "skipValue"> = {
  "--request": "value",
  "--header": "value",
  "--data": "value",
  "--data-ascii": "value",
  "--data-binary": "value",
  "--data-raw": "value",
  "--data-urlencode": "value",
  "--json": "value",
  "--cookie": "value",
  "--user": "value",
  "--user-agent": "value",
  "--referer": "value",
  "--url": "value",
  "--form": "value",
  "--form-string": "value",
  "--upload-file": "value",
  "--compressed": "skip",
  "--insecure": "skip",
  "--silent": "skip",
  "--show-error": "skip",
  "--location": "skip",
  "--include": "skip",
  "--verbose": "skip",
  "--globoff": "skip",
  "--fail": "skip",
  "--no-buffer": "skip",
  "--progress-bar": "skip",
  "--http1.0": "skip",
  "--http1.1": "skip",
  "--http2": "skip",
  "--http2-prior-knowledge": "skip",
  "--path-as-is": "skip",
  "--location-trusted": "skip",
  "--remote-name": "skip",
  "--output": "skipValue",
  "--max-time": "skipValue",
  "--connect-timeout": "skipValue",
  "--proxy": "skipValue",
  "--proxy-user": "skipValue",
  "--write-out": "skipValue",
  "--retry": "skipValue",
  "--retry-delay": "skipValue",
  "--max-redirs": "skipValue",
  "--cacert": "skipValue",
  "--capath": "skipValue",
  "--cert": "skipValue",
  "--key": "skipValue",
  "--resolve": "skipValue",
  "--connect-to": "skipValue",
  "--cookie-jar": "skipValue",
  "--dump-header": "skipValue",
  "--limit-rate": "skipValue",
  "--config": "skipValue",
};

/** Short flags that change nothing about the request. */
const SHORT_SKIP = "ksSLivgfN#O";

/** Short options that take a value, attached (-XPOST) or as the next token; null = no effect on the request. */
const SHORT_VALUE_OPTIONS: Record<string, string | null> = {
  X: "--request",
  H: "--header",
  d: "--data",
  b: "--cookie",
  u: "--user",
  A: "--user-agent",
  e: "--referer",
  F: "--form",
  T: "--upload-file",
  o: null,
  m: null,
  x: null,
  U: null,
  w: null,
  E: null,
  c: null,
  D: null,
  K: null,
};

const ANSI_C_ESCAPES: Record<string, string> = {
  a: "\x07",
  b: "\b",
  e: "\x1b",
  E: "\x1b",
  f: "\f",
  n: "\n",
  r: "\r",
  t: "\t",
  v: "\v",
  "\\": "\\",
  "'": "'",
  '"': '"',
  "?": "?",
};

/** Reads an ANSI-C escape at `text[i]` (just past the backslash); returns [decoded, next index]. */
function readAnsiCEscape(text: string, i: number): [string, number] {
  const ch = text[i] ?? "";
  const simple = ANSI_C_ESCAPES[ch];
  if (simple !== undefined) return [simple, i + 1];
  const hex = (max: number) => {
    const digits = /^[0-9a-fA-F]+/.exec(text.slice(i + 1, i + 1 + max))?.[0] ?? "";
    return digits
      ? ([String.fromCodePoint(Number.parseInt(digits, 16)), i + 1 + digits.length] as [
          string,
          number,
        ])
      : null;
  };
  if (ch === "x") return hex(2) ?? ["\\x", i + 1];
  if (ch === "u") return hex(4) ?? ["\\u", i + 1];
  if (ch === "U") return hex(8) ?? ["\\U", i + 1];
  const octal = /^[0-7]{1,3}/.exec(text.slice(i, i + 3))?.[0];
  if (octal) return [String.fromCharCode(Number.parseInt(octal, 8)), i + octal.length];
  return [`\\${ch}`, i + 1];
}

function tokenizePosix(text: string): string[] {
  const tokens: string[] = [];
  let current = "";
  let inToken = false;
  let i = 0;
  while (i < text.length) {
    const ch = text[i] ?? "";
    if (ch === "\\") {
      const next = text[i + 1];
      if (next === "\n") {
        i += 2;
      } else if (next === "\r" && text[i + 2] === "\n") {
        i += 3;
      } else {
        current += next ?? "";
        inToken = true;
        i += 2;
      }
      continue;
    }
    if (/\s/.test(ch)) {
      if (inToken) tokens.push(current);
      current = "";
      inToken = false;
      i++;
      continue;
    }
    inToken = true;
    if (ch === "'") {
      const end = text.indexOf("'", i + 1);
      if (end < 0) throw new Error("unterminated single quote");
      current += text.slice(i + 1, end);
      i = end + 1;
    } else if (ch === "$" && text[i + 1] === "'") {
      i += 2;
      while (text[i] !== "'") {
        if (i >= text.length) throw new Error("unterminated $'…' quote");
        if (text[i] === "\\") {
          const [decoded, next] = readAnsiCEscape(text, i + 1);
          current += decoded;
          i = next;
        } else {
          current += text[i];
          i++;
        }
      }
      i++;
    } else if (ch === '"' || (ch === "$" && text[i + 1] === '"')) {
      i += ch === "$" ? 2 : 1;
      while (text[i] !== '"') {
        if (i >= text.length) throw new Error("unterminated double quote");
        const c = text[i] ?? "";
        const next = text[i + 1] ?? "";
        if (c === "\\" && next === "\n") {
          i += 2;
        } else if (c === "\\" && '$`"\\'.includes(next) && next !== "") {
          current += next;
          i += 2;
        } else {
          current += c;
          i++;
        }
      }
      i++;
    } else {
      current += ch;
      i++;
    }
  }
  if (inToken) tokens.push(current);
  return tokens;
}

/**
 * Windows cmd style ("Copy as cURL (cmd)"): `^` escapes the next character and `^` + newline
 * continues the line; Chrome writes newlines inside values as `^` + two newlines. The argument
 * layer then uses double quotes with `\"`, `\\` and `""` escapes.
 */
function tokenizeCmd(text: string): string[] {
  const unescaped = text
    .replace(/\^\r?\n\r?\n/g, "\u0000")
    .replace(/\^\r?\n/g, " ")
    .replace(/\^([\s\S])/g, "$1");
  const tokens: string[] = [];
  let current = "";
  let inToken = false;
  let quoted = false;
  let i = 0;
  while (i < unescaped.length) {
    const ch = unescaped[i] ?? "";
    const next = unescaped[i + 1] ?? "";
    if (ch === "\\" && (next === '"' || next === "\\")) {
      current += next;
      inToken = true;
      i += 2;
    } else if (ch === '"') {
      inToken = true;
      if (quoted && next === '"') {
        current += '"';
        i += 2;
      } else {
        quoted = !quoted;
        i++;
      }
    } else if (!quoted && /\s/.test(ch)) {
      if (inToken) tokens.push(current);
      current = "";
      inToken = false;
      i++;
    } else {
      current += ch === "\u0000" ? "\n" : ch;
      inToken = true;
      i++;
    }
  }
  if (quoted) throw new Error("unterminated double quote");
  if (inToken) tokens.push(current);
  return tokens;
}

/** Percent-encodes like curl: everything except ALPHA / DIGIT / `-._~`. */
function curlEscape(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function urlEncodeData(value: string): string {
  const eq = value.indexOf("=");
  const at = value.indexOf("@");
  if (at >= 0 && (eq < 0 || at < eq)) throw new Error(FILE_BODY_ERROR);
  if (eq < 0) return curlEscape(value);
  const name = value.slice(0, eq);
  const encoded = curlEscape(value.slice(eq + 1));
  return name ? `${name}=${encoded}` : encoded;
}

function noFile(value: string): string {
  if (value.startsWith("@")) throw new Error(FILE_BODY_ERROR);
  return value;
}

/** Header lines in command order. Repeats stay separate lines as curl sends them, except Cookie,
 * which RFC 6265 keeps on one line. */
class HeaderBag {
  private readonly lines: HeaderLine[] = [];

  private index(name: string): number {
    const key = name.toLowerCase();
    return this.lines.findIndex(([n]) => n.toLowerCase() === key);
  }

  add(name: string, value: string): void {
    const cookie = name.toLowerCase() === "cookie" ? this.lines[this.index(name)] : undefined;
    if (cookie) {
      cookie[1] += `; ${value}`;
    } else {
      this.lines.push([name, value]);
    }
  }

  setDefault(name: string, value: string): void {
    if (this.index(name) === -1) this.lines.push([name, value]);
  }

  remove(name: string): void {
    const key = name.toLowerCase();
    for (let i = this.lines.length - 1; i >= 0; i--) {
      if (this.lines[i]?.[0].toLowerCase() === key) this.lines.splice(i, 1);
    }
  }

  toLines(): HeaderLine[] {
    return this.lines;
  }
}

/** Parses a curl command line (bash or Windows cmd quoting) into a Repeater request. Throws on unusable input. */
export function parseCurl(command: string): CurlImport {
  const text = command.trim();
  if (!text) throw new Error("paste a curl command");
  const cmdStyle = /\^\r?\n/.test(text) || /(?:^|\s)\^"/.test(text);
  const tokens = cmdStyle ? tokenizeCmd(text) : tokenizePosix(text);
  if (!/^curl(?:\.exe)?$/i.test((tokens[0] ?? "").replace(/^.*[\\/]/, ""))) {
    throw new Error("the command must start with curl");
  }

  const warnings: string[] = [];
  const headers = new HeaderBag();
  const removed = new Set<string>();
  const generated: [string, string][] = [];
  const cookies: string[] = [];
  const data: string[] = [];
  const urls: string[] = [];
  let json = false;
  let method: string | null = null;
  let head = false;
  let get = false;

  const apply = (option: string, value: string) => {
    switch (option) {
      case "--request":
        method = value.trim().toUpperCase();
        break;
      case "--header": {
        noFile(value);
        const colon = value.indexOf(":");
        const semicolon = value.indexOf(";");
        if (colon < 0 && semicolon > 0 && value.slice(semicolon + 1).trim() === "") {
          headers.add(value.slice(0, semicolon).trim(), "");
        } else if (colon <= 0) {
          warnings.push(`Ignored malformed header: ${value}`);
        } else {
          const name = value.slice(0, colon).trim();
          const headerValue = value.slice(colon + 1).trim();
          if (headerValue === "") {
            headers.remove(name);
            removed.add(name.toLowerCase());
          } else {
            headers.add(name, headerValue);
          }
        }
        break;
      }
      case "--data":
      case "--data-ascii":
      case "--data-binary":
        data.push(noFile(value));
        break;
      case "--data-raw":
        data.push(value);
        break;
      case "--data-urlencode":
        data.push(urlEncodeData(value));
        break;
      case "--json":
        json = true;
        // curl concatenates repeated --json values without a separator.
        if (data.length > 0) data[data.length - 1] += noFile(value);
        else data.push(noFile(value));
        break;
      case "--cookie":
        if (value.includes("=")) cookies.push(value.trim().replace(/;\s*$/, ""));
        else warnings.push(`Ignored cookie file ${value}: cookie files are not supported`);
        break;
      case "--user": {
        const credentials = value.includes(":") ? value : `${value}:`;
        generated.push(["Authorization", `Basic ${bytesToBase64(textToBytes(credentials))}`]);
        break;
      }
      case "--user-agent":
        generated.push(["User-Agent", value]);
        break;
      case "--referer":
        generated.push(["Referer", value.replace(/;auto$/, "")]);
        break;
      case "--url":
        urls.push(value);
        break;
      case "--form":
      case "--form-string":
        warnings.push(`Ignored multipart field ${value}: --form is not supported`);
        break;
      case "--upload-file":
        throw new Error(FILE_BODY_ERROR);
    }
  };

  let endOfOptions = false;
  for (let i = 1; i < tokens.length; i++) {
    const token = tokens[i] ?? "";
    if (endOfOptions || !token.startsWith("-") || token === "-") {
      urls.push(token);
      continue;
    }
    if (token === "--") {
      endOfOptions = true;
      continue;
    }
    const takeValue = (option: string): string => {
      const value = tokens[++i];
      if (value === undefined) throw new Error(`${option} needs a value`);
      return value;
    };
    if (token.startsWith("--")) {
      const kind = LONG_OPTIONS[token];
      if (kind === "value") apply(token, takeValue(token));
      else if (kind === "skipValue") takeValue(token);
      else if (token === "--get") get = true;
      else if (token === "--head") head = true;
      else if (kind !== "skip") warnings.push(`Ignored unknown option ${token}`);
      continue;
    }
    // Short options can be bundled (-sSL) and take their value attached (-XPOST) or as the next token.
    for (let j = 1; j < token.length; j++) {
      const letter = token.charAt(j);
      if (letter in SHORT_VALUE_OPTIONS) {
        const attached = token.slice(j + 1);
        const value = attached === "" ? takeValue(`-${letter}`) : attached;
        const long = SHORT_VALUE_OPTIONS[letter];
        if (long) apply(long, value);
        break;
      }
      if (letter === "G") get = true;
      else if (letter === "I") head = true;
      else if (!SHORT_SKIP.includes(letter)) warnings.push(`Ignored unknown option -${letter}`);
    }
  }

  const [first, ...extra] = urls;
  if (first === undefined) throw new Error("no URL found in the curl command");
  if (extra.length > 0) warnings.push(`Imported only the first URL; ignored ${extra.join(", ")}`);
  let url = /^[a-z][a-z0-9+.-]*:\/\//i.test(first) ? first : `http://${first}`;
  if (!/^https?:\/\//i.test(url)) throw new Error(`unsupported URL scheme: ${first}`);

  for (const [name, value] of generated) {
    if (!removed.has(name.toLowerCase())) headers.setDefault(name, value);
  }
  if (cookies.length > 0) headers.add("Cookie", cookies.join("; "));

  let body = data.join("&");
  if (get) {
    if (body) {
      const hash = url.indexOf("#");
      const base = hash < 0 ? url : url.slice(0, hash);
      url = `${base}${base.includes("?") ? "&" : "?"}${body}`;
    }
    body = "";
  } else if (data.length > 0) {
    if (json) {
      headers.setDefault("Content-Type", "application/json");
      headers.setDefault("Accept", "application/json");
    } else {
      headers.setDefault("Content-Type", "application/x-www-form-urlencoded");
    }
  }

  const defaultMethod = head ? "HEAD" : get || data.length === 0 ? "GET" : "POST";
  return {
    request: { method: method ?? defaultMethod, url, headers: headers.toLines(), body },
    warnings,
  };
}
