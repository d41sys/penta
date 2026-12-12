/**
 * The `OSC 6973;complete;<json>` payload of Penta's zsh completion
 * (crates/penta-pty/shell/zsh/penta-complete.zsh):
 * `{"token": "the session's nonce", "prefix": "text before the cursor a choice replaces",
 * "items": [{"word": "replacement as it goes on the line", "desc": "..."}]}`.
 *
 * Any program can print the escape, and a chosen word is typed into the pty: a payload without
 * the session's token is forged, and a word or prefix holding a control character (a newline
 * would run the line) is never accepted.
 */

interface CompletionItem {
  /** The replacement for the prefix, quoted and with its suffix, as zsh would insert it. */
  readonly word: string;
  readonly desc: string;
}

export interface Completions {
  readonly prefix: string;
  readonly items: readonly CompletionItem[];
}

const MAX_COMPLETION_ITEMS = 200;
const MAX_WORD = 512;
const MAX_DESC = 160;

/** Asks zsh to delete the prefix the popover replaces (bound by penta-complete.zsh). */
export const KILL_PREFIX_KEY = "\x1b[6973;1~";

// C0, DEL and C1: any of them in typed text can edit or run the line, or end an escape.
// biome's noControlCharactersInRegex needs them built, not literal.
const CONTROL = new RegExp(
  `[${String.fromCharCode(0)}-${String.fromCharCode(0x1f)}\\u007f-\\u009f]`,
);
const CONTROLS = new RegExp(CONTROL.source, "g");

/**
 * The completions in `data`, or null when it holds fewer than two usable candidates or its
 * `token` is not `token`, the nonce the pty gave this session's completion script (null: none,
 * so nothing is accepted).
 */
export function parseCompletions(
  data: Record<string, unknown>,
  token: string | null,
): Completions | null {
  if (token === null || token === "" || data.token !== token) {
    return null;
  }
  const { prefix, items } = data;
  if (typeof prefix !== "string" || prefix.length > MAX_WORD || CONTROL.test(prefix)) {
    return null;
  }
  if (!Array.isArray(items)) {
    return null;
  }
  const seen = new Set<string>();
  const parsed: CompletionItem[] = [];
  for (const item of items) {
    if (parsed.length >= MAX_COMPLETION_ITEMS) {
      break;
    }
    if (typeof item !== "object" || item === null) {
      continue;
    }
    const { word, desc } = item as Record<string, unknown>;
    if (
      typeof word !== "string" ||
      word.trim() === "" ||
      word.length > MAX_WORD ||
      CONTROL.test(word) ||
      seen.has(word)
    ) {
      continue;
    }
    seen.add(word);
    const text = typeof desc === "string" ? desc.replace(CONTROLS, " ").trim() : "";
    parsed.push({ word, desc: text.length > MAX_DESC ? `${text.slice(0, MAX_DESC - 1)}…` : text });
  }
  return parsed.length >= 2 ? { prefix, items: parsed } : null;
}

/**
 * What to type for choosing `word`: the rest of it when it extends `prefix`, else a request to
 * delete the prefix followed by the whole word. Never a newline or a carriage return.
 */
export function insertionText(prefix: string, word: string): string {
  if (word.startsWith(prefix)) {
    return word.slice(prefix.length);
  }
  return prefix === "" ? word : KILL_PREFIX_KEY + word;
}

/** The index `step` rows from `index` in a list of `count`, wrapping at both ends. */
export function moveSelection(index: number, step: number, count: number): number {
  return count < 1 ? 0 : (((index + step) % count) + count) % count;
}
