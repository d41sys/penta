/**
 * TSP framing on the pty: `ESC _ tsp ; <verb> [; key=value]* ; <body> ESC \`.
 * See https://docs.stencil.so/tern/protocol/transport.html.
 */

const ESC = "\x1b";
const APC_START = `${ESC}_tsp;`;
const ST = `${ESC}\\`;
/** Longest APC string Tern takes, parameters included; a longer one shows as text. */
const MAX_APC_STRING = 262_144;
/** Joined size limits of a chunked message. */
const MAX_FRAME_BYTES = 400_000_000;
const MAX_MESSAGE_BYTES = 24 * 1024 * 1024;

export interface TspMessage {
  verb: string;
  params: Record<string, string>;
  body: string;
}

export type OutputPiece = { kind: "text"; data: string } | { kind: "tsp"; message: TspMessage };

const PARAM = /^([A-Za-z0-9_-]+)=([!-:<-~]*);/;

/** Parses the payload after `ESC _ tsp;` (without the terminator). */
function parseTspPayload(payload: string): TspMessage | null {
  const semi = payload.indexOf(";");
  const verb = semi < 0 ? payload : payload.slice(0, semi);
  if (!/^[A-Za-z]$/.test(verb)) {
    return null;
  }
  let rest = semi < 0 ? "" : payload.slice(semi + 1);
  const params: Record<string, string> = {};
  for (let match = PARAM.exec(rest); match; match = PARAM.exec(rest)) {
    const [whole, key = "", value = ""] = match;
    params[key] = value;
    rest = rest.slice(whole.length);
  }
  return { verb, params, body: rest };
}

/**
 * Splits pty output into text for the grid and TSP messages, across chunk boundaries. Other APC
 * strings (kitty graphics, glyph queries) stay in the text, where xterm.js ignores them.
 */
export class TspOutputSplitter {
  /** Text held back because it may start `ESC _ tsp;`. */
  #held = "";
  /** The APC payload being collected, or null outside one. */
  #apc: string[] | null = null;
  #apcLength = 0;

  feed(chunk: string): OutputPiece[] {
    const pieces: OutputPiece[] = [];
    let input = this.#held + chunk;
    this.#held = "";
    let text = "";
    const flushText = () => {
      if (text) {
        pieces.push({ kind: "text", data: text });
        text = "";
      }
    };
    while (input.length > 0) {
      if (this.#apc) {
        const end = input.indexOf(ST);
        if (end < 0) {
          // Keep a trailing ESC: it may be the first half of the terminator.
          const keep = input.endsWith(ESC) ? 1 : 0;
          this.#append(input.slice(0, input.length - keep));
          this.#held = input.slice(input.length - keep);
          if (this.#apcLength > MAX_APC_STRING) {
            text += APC_START + this.#apc.join("");
            this.#apc = null;
          }
          break;
        }
        this.#append(input.slice(0, end));
        input = input.slice(end + ST.length);
        const payload = this.#apc.join("");
        this.#apc = null;
        if (this.#apcLength > MAX_APC_STRING) {
          text += `${APC_START}${payload}${ST}`;
          continue;
        }
        const message = parseTspPayload(payload);
        if (message) {
          flushText();
          pieces.push({ kind: "tsp", message });
        }
        continue;
      }
      const start = input.indexOf(APC_START);
      if (start >= 0) {
        text += input.slice(0, start);
        input = input.slice(start + APC_START.length);
        this.#apc = [];
        this.#apcLength = 0;
        continue;
      }
      const hold = partialPrefixLength(input, APC_START);
      text += input.slice(0, input.length - hold);
      this.#held = input.slice(input.length - hold);
      break;
    }
    flushText();
    return pieces;
  }

  #append(part: string): void {
    if (this.#apc && part) {
      this.#apc.push(part);
      this.#apcLength += part.length;
    }
  }
}

/** Length of the longest suffix of `input` that is a proper prefix of `marker`. */
function partialPrefixLength(input: string, marker: string): number {
  const from = Math.max(0, input.length - marker.length + 1);
  for (let at = input.indexOf(ESC, from); at >= 0; at = input.indexOf(ESC, at + 1)) {
    if (marker.startsWith(input.slice(at))) {
      return input.length - at;
    }
  }
  return 0;
}

/** A chunked message the program is still sending. */
interface PendingChunks {
  id: string;
  verb: string;
  params: Record<string, string>;
  parts: string[];
  bytes: number;
  dropped: boolean;
}

/**
 * Joins `c=<id>` / `m=1` chunk sequences into whole messages. A message that interrupts a
 * sequence drops it with an error, and a sequence past its size limit is skipped to its end.
 */
export class TspChunkJoiner {
  #pending: PendingChunks | null = null;

  /** The whole message, null while a sequence continues; `error` reports a dropped sequence. */
  feed(message: TspMessage): { message: TspMessage | null; error?: string } {
    const chunk = message.params.c;
    let error: string | undefined;
    const pending = this.#pending;
    if (pending && (chunk !== pending.id || message.verb !== pending.verb)) {
      if (!pending.dropped) {
        error = `chunked ${pending.verb} message c=${pending.id} dropped: interrupted`;
      }
      this.#pending = null;
    }
    if (chunk === undefined) {
      return { message, error };
    }
    let current = this.#pending;
    if (!current) {
      const { c: _c, m: _m, ...params } = message.params;
      current = { id: chunk, verb: message.verb, params, parts: [], bytes: 0, dropped: false };
      this.#pending = current;
    }
    if (!current.dropped) {
      current.parts.push(message.body);
      current.bytes += message.body.length;
      const limit = message.verb === "f" ? MAX_FRAME_BYTES : MAX_MESSAGE_BYTES;
      if (current.bytes > limit) {
        current.dropped = true;
        current.parts = [];
        error = `chunked ${current.verb} message c=${current.id} dropped: over ${limit} bytes`;
      }
    }
    if (message.params.m === "1") {
      return { message: null, error };
    }
    this.#pending = null;
    if (current.dropped) {
      return { message: null, error };
    }
    return {
      message: { verb: current.verb, params: current.params, body: current.parts.join("") },
      error,
    };
  }

  reset(): void {
    this.#pending = null;
  }
}

/**
 * One terminal → program message (`r` or `e`), never chunked. JSON already escapes ESC and line
 * breaks, so a value cannot end the APC string; `$`, backtick and `!` are escaped as well (the
 * same JSON to the program) because when no program reads the reply, a shell's line editor does,
 * and those would expand there.
 */
export function encodeTsp(verb: "r" | "e", value: unknown): string {
  const json = JSON.stringify(value).replace(
    /[$`!]/g,
    (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );
  return `${APC_START}${verb};${json}${ST}`;
}
