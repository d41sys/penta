/**
 * Command palette ranking. A query matches an action's label in one of these tiers, best first:
 * the whole label, the label's start, a word's start, every query word starting a label word in
 * order, a run inside a word, then the initials of label words. Group and keywords only count
 * below every label tier. Letters scattered across the label do not match at all: "intercept"
 * must not find "Settings: Terminal font".
 */

export interface Rankable {
  label: string;
  group: string;
  keywords?: string;
  /** Wins ties against other actions (the palette's open-a-pane commands). */
  primary?: boolean;
}

const EXACT = 1000;
const PREFIX = 900;
const WORD_START = 800;
const WORDS_IN_ORDER = 700;
const SUBSTRING = 600;
const INITIALS = 500;
const KEYWORD_WORD = 300;
const KEYWORD_SUBSTRING = 200;

function normalize(text: string): string {
  return text.toLowerCase().replace(/\s+/g, " ").trim();
}

function words(text: string): string[] {
  return text.split(/[^a-z0-9]+/).filter(Boolean);
}

/** Where `q` starts at a word boundary in `text`, or -1. */
function wordStartIndex(text: string, q: string): number {
  let from = 0;
  for (;;) {
    const at = text.indexOf(q, from);
    if (at === -1) return -1;
    if (at === 0 || !/[a-z0-9]/.test(text[at - 1] ?? "")) return at;
    from = at + 1;
  }
}

/** Every query word starts a text word, in order (`ui font` in `settings: ui font size`). */
function wordsInOrder(text: string, q: string): boolean {
  const want = words(q);
  if (want.length < 2) return false;
  const have = words(text);
  let i = 0;
  for (const word of have) {
    if (i < want.length && word.startsWith(want[i] ?? "")) i++;
  }
  return i === want.length;
}

/** The query spells the first letters of consecutive-or-not label words (`hh` → HTTP History). */
function initials(text: string, q: string): boolean {
  if (q.includes(" ") || q.length < 2) return false;
  const firsts = words(text).map((w) => w[0]);
  let i = 0;
  for (const letter of firsts) {
    if (i < q.length && letter === q[i]) i++;
  }
  return i === q.length;
}

/** How well `query` matches `item`: higher is better, 0 is no match. */
function paletteScore(item: Rankable, query: string): number {
  const q = normalize(query);
  if (!q) return 1;
  const label = normalize(item.label);
  const tieBreak = item.primary ? 0.5 : 0;
  if (label === q) return EXACT + tieBreak;
  if (label.startsWith(q)) return PREFIX - label.length / 100 + tieBreak;
  const wordAt = wordStartIndex(label, q);
  if (wordAt !== -1) return WORD_START - wordAt - label.length / 100 + tieBreak;
  if (wordsInOrder(label, q)) return WORDS_IN_ORDER - label.length / 100 + tieBreak;
  const at = label.indexOf(q);
  if (at !== -1) return SUBSTRING - at + tieBreak;
  if (initials(label, q)) return INITIALS - label.length / 100 + tieBreak;
  const extra = normalize(`${item.group} ${item.keywords ?? ""}`);
  if (wordStartIndex(extra, q) !== -1 || wordsInOrder(extra, q)) return KEYWORD_WORD + tieBreak;
  if (extra.includes(q)) return KEYWORD_SUBSTRING + tieBreak;
  return 0;
}

/**
 * The matching items in display order: groups ordered by their best match, items by score within
 * their group. The list is the order the rows appear in, so row 1 is the best match and the
 * cursor walks the rows top to bottom. An empty query keeps the given order.
 */
export function rankPalette<T extends Rankable>(items: readonly T[], query: string): T[] {
  if (!normalize(query)) return [...items];
  const scored = items
    .map((item, index) => ({ item, index, score: paletteScore(item, query) }))
    .filter((entry) => entry.score > 0)
    .sort((a, b) => b.score - a.score || a.index - b.index);
  return groupContiguous(scored.map(({ item }) => item));
}

/** Keeps each group's rows together, groups in order of first appearance, rows in given order. */
export function groupContiguous<T extends { group: string }>(items: readonly T[]): T[] {
  const groups = new Map<string, T[]>();
  for (const item of items) {
    const list = groups.get(item.group);
    if (list) list.push(item);
    else groups.set(item.group, [item]);
  }
  return [...groups.values()].flat();
}
