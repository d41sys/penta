/**
 * What a terminal lets through between the clipboard, the program and the user: how pasted text
 * is checked and rewritten, and how programs' clipboard writes (OSC 52) and notifications (OSC 9,
 * 99, 777) are read. Pure decisions only; `ioFeature.ts` applies them to a terminal.
 */

import type { AppearanceConfig } from "../appearance";

type PasteRisk = "control-codes" | "multi-line" | "large";

/** The settings and terminal state a paste is judged and rewritten by. */
export interface PasteRules {
  /** The program turned on bracketed paste, so line breaks do not run anything. */
  bracketed: boolean;
  /** The shell is reading a command line (OSC 133 `B` seen, no command running). */
  atPrompt: boolean;
  /** Ask before pasting control codes, or line breaks that would run. */
  confirmRisky: boolean;
  /** Ask before pasting more than `largeKb` KB. */
  confirmLarge: boolean;
  largeKb: number;
  /** Control codes paste as visible symbols instead. */
  sanitize: boolean;
  /** Without bracketed paste, line breaks paste as NEL instead. */
  newlinesWithoutEnter: boolean;
  /** A single URL pasted at the prompt is single-quoted. */
  quoteUrls: boolean;
}

export function pasteRules(
  appearance: AppearanceConfig,
  bracketed: boolean,
  atPrompt: boolean,
): PasteRules {
  return {
    bracketed,
    atPrompt,
    confirmRisky: appearance.pasteConfirm,
    confirmLarge: appearance.confirmLargePaste,
    largeKb: appearance.largePasteKb,
    sanitize: appearance.sanitizePaste,
    newlinesWithoutEnter: appearance.pasteNewlinesWithoutEnter,
    quoteUrls: appearance.quoteUrlsAtPrompt,
  };
}

/** C0 and C1 controls and DEL, besides tab and the line breaks CR and LF. */
function isControl(code: number): boolean {
  return (
    (code < 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d) ||
    (code >= 0x7f && code <= 0x9f)
  );
}

function hasControl(text: string): boolean {
  for (let i = 0; i < text.length; i += 1) {
    if (isControl(text.charCodeAt(i))) {
      return true;
    }
  }
  return false;
}

/** The UTF-8 size of `text` in bytes, as the pty receives it. */
function utf8Bytes(text: string): number {
  let bytes = 0;
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code < 0x80) {
      bytes += 1;
    } else if (code < 0x800) {
      bytes += 2;
    } else if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length) {
      bytes += 4;
      i += 1;
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

/**
 * Why pasting `text` needs a confirmation, or null. Control codes could drive the program, unless
 * they paste as symbols; line breaks run commands unless the program turned on bracketed paste or
 * they paste as NEL; and text over `largeKb` KB may be a mistake.
 */
export function pasteRisk(text: string, rules: PasteRules): PasteRisk | null {
  if (rules.confirmRisky) {
    if (!rules.sanitize && hasControl(text)) {
      return "control-codes";
    }
    if (!rules.bracketed && !rules.newlinesWithoutEnter && /[\r\n]/.test(text)) {
      return "multi-line";
    }
  }
  return rules.confirmLarge && utf8Bytes(text) > rules.largeKb * 1024 ? "large" : null;
}

export const PASTE_WARNINGS: Record<PasteRisk, string> = {
  "control-codes":
    "The clipboard holds control characters (such as Escape) that the program would read as keys.",
  "multi-line": "The clipboard holds several lines; each line break runs the line before it.",
  large: "The clipboard holds a large amount of text.",
};

/**
 * `text` with its control codes as visible symbols from the Control Pictures block: C0 as
 * U+2400–U+241F, DEL as U+2421, and a C1 control as ␛ and the character its 7-bit form ends in
 * (CSI U+009B as `␛[`). Tab and line breaks stay.
 */
export function sanitizeControls(text: string): string {
  let out = "";
  let start = 0;
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (!isControl(code)) {
      continue;
    }
    out += text.slice(start, i);
    if (code < 0x20) {
      out += String.fromCharCode(0x2400 + code);
    } else if (code === 0x7f) {
      out += "\u2421";
    } else {
      out += `\u241b${String.fromCharCode(code - 0x40)}`;
    }
    start = i + 1;
  }
  return start === 0 ? text : out + text.slice(start);
}

/**
 * NEL (U+0085, the C1 Next Line control): a line break that starts a new line without the Enter
 * (CR) that runs the line before it. It is sent as the character itself, which reaches the pty as
 * UTF-8 `C2 85`: its 7-bit form `ESC E` reads as Alt+E to readline and zle, and Tern dropped it
 * for typing "E".
 */
const NEL = "\u0085";

/** `text` with each line break (CRLF, CR or LF) as NEL. */
function newlinesAsNel(text: string): string {
  return text.replace(/\r\n|\r|\n/g, NEL);
}

/** A URL with a scheme and no whitespace; `quoteUrl` adds the control-code check. */
const URL_RE = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/\S+$/;

/** `text` single-quoted for a POSIX shell when it is one URL (`'` as `'\''`), else null. */
export function quoteUrl(text: string): string | null {
  if (!URL_RE.test(text) || hasControl(text)) {
    return null;
  }
  return `'${text.replaceAll("'", "'\\''")}'`;
}

/** The text a paste of `text` sends, per `rules` (xterm.js adds the brackets). */
export function preparePaste(text: string, rules: PasteRules): string {
  let out = (rules.quoteUrls && rules.atPrompt && quoteUrl(text)) || text;
  if (rules.sanitize) {
    out = sanitizeControls(out);
  }
  if (rules.newlinesWithoutEnter && !rules.bracketed) {
    out = newlinesAsNel(out);
  }
  return out;
}

/** Base64 OSC 52 payloads longer than this are dropped. */
const MAX_OSC52 = 4 * 1024 * 1024;

type Osc52 =
  /** A program asks for the clipboard; Penta never tells. */
  { kind: "query"; targets: string } | { kind: "write"; targets: string; text: string };

/** `data` decoded from base64 as UTF-8, or null when it is not base64. */
function decodeBase64(data: string): string | null {
  let binary: string;
  try {
    binary = atob(data);
  } catch {
    return null;
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder().decode(bytes);
}

/**
 * An OSC 52 request, from the data after `52;`: `<targets>;<base64>` writes, `<targets>;?` asks.
 * Targets are xterm's selection letters (`c` clipboard, `p` primary, `q` secondary, `s` select,
 * `0`–`7` cut buffers), `s0` when empty. Null for anything malformed, empty or oversized.
 */
export function parseOsc52(data: string): Osc52 | null {
  const semi = data.indexOf(";");
  if (semi < 0) {
    return null;
  }
  const targets = data.slice(0, semi) || "s0";
  const payload = data.slice(semi + 1);
  if (!/^[cpqs0-7]+$/.test(targets) || !payload || payload.length > MAX_OSC52) {
    return null;
  }
  if (payload === "?") {
    return { kind: "query", targets };
  }
  const text = decodeBase64(payload);
  return text ? { kind: "write", targets, text } : null;
}

/** A program's desktop notification. */
export interface ProgramNotification {
  title: string;
  body: string;
}

/** Notification text is cut to this many characters. */
const MAX_NOTIFICATION_TEXT = 240;

/** `text` on one line, without control codes, cut to `MAX_NOTIFICATION_TEXT`. */
function cleanText(text: string): string {
  let out = "";
  for (let i = 0; i < text.length && out.length < MAX_NOTIFICATION_TEXT; i += 1) {
    const code = text.charCodeAt(i);
    if (code === 0x09 || code === 0x0a || code === 0x0d) {
      out += " ";
    } else if (!isControl(code)) {
      out += text[i];
    }
  }
  return out.trim();
}

function notification(title: string, body: string): ProgramNotification | null {
  const clean = { title: cleanText(title), body: cleanText(body) };
  return clean.title || clean.body ? clean : null;
}

/**
 * An OSC 9 notification (iTerm2's `9;<text>`), from the data after `9;`. ConEmu's numbered
 * subcommands (`4;<state>;<progress>` and the rest) are not notifications.
 */
export function parseOsc9(data: string): ProgramNotification | null {
  return /^(?:[1-9]|1[0-2]);/.test(data) ? null : notification("", data);
}

/** An OSC 777 notification (`notify;<title>;<body>`, urxvt's and VTE's), from the data after `777;`. */
export function parseOsc777(data: string): ProgramNotification | null {
  const [kind, title = "", ...body] = data.split(";");
  return kind === "notify" ? notification(title, body.join(";")) : null;
}

/** Unfinished kitty notifications kept at once; more are dropped. */
const MAX_PENDING_KITTY = 16;

/**
 * kitty's OSC 99 notifications (`99;<key=value:…>;<payload>`), which may come in chunks: `i` names
 * the notification, `d=0` says more chunks follow, `p` says whether the payload is its `title`
 * (default) or `body`, and `e=1` that it is base64. Icons, buttons and the rest are skipped;
 * queries (`p=?`), `close` and `alive` show nothing.
 */
export class KittyNotifications {
  private readonly pending = new Map<string, ProgramNotification>();

  /** Reads one OSC 99 sequence's data (after `99;`); returns a notification once it is done. */
  feed(data: string): ProgramNotification | null {
    const semi = data.indexOf(";");
    if (semi < 0) {
      return null;
    }
    const meta = new Map<string, string>();
    for (const pair of data.slice(0, semi).split(":")) {
      const eq = pair.indexOf("=");
      if (eq > 0) {
        meta.set(pair.slice(0, eq), pair.slice(eq + 1));
      }
    }
    const part = meta.get("p") ?? "title";
    if (part === "?" || part === "close" || part === "alive") {
      return null;
    }
    const id = meta.get("i") ?? "";
    let entry = this.pending.get(id);
    if (!entry) {
      if (this.pending.size >= MAX_PENDING_KITTY) {
        return null;
      }
      entry = { title: "", body: "" };
      this.pending.set(id, entry);
    }
    if (part === "title" || part === "body") {
      const raw = data.slice(semi + 1);
      const text = meta.get("e") === "1" ? decodeBase64(raw) : raw;
      if (text && entry[part].length < MAX_NOTIFICATION_TEXT) {
        entry[part] += text;
      }
    }
    if (meta.get("d") === "0") {
      return null;
    }
    this.pending.delete(id);
    return notification(entry.title, entry.body);
  }
}

/** A token bucket: `capacity` at once, then one more every `refillMs`. */
export class RateLimiter {
  private tokens: number;
  private last: number;

  constructor(
    private readonly capacity: number,
    private readonly refillMs: number,
    now: number,
  ) {
    this.tokens = capacity;
    this.last = now;
  }

  /** Whether one more may pass at `now` (ms). */
  take(now: number): boolean {
    const refill = Math.floor((now - this.last) / this.refillMs);
    if (refill > 0) {
      this.tokens = Math.min(this.capacity, this.tokens + refill);
      this.last += refill * this.refillMs;
    }
    if (this.tokens === 0) {
      return false;
    }
    this.tokens -= 1;
    return true;
  }
}
