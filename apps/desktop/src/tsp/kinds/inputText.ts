/**
 * The text model of `editor` and `input` (https://docs.stencil.so/tern/elements/input.html):
 * UTF-16 offsets, the runs a field draws, word and line ranges, atoms, composer Markdown, and the
 * mapping between offsets and the drawn DOM. Pure: no React, no view imports.
 *
 * The DOM contract the mapping reads: every run of the field's text is one element with
 * `data-o` (its first offset) holding exactly `text.slice(o, o + length)` as one text node; every
 * part that is not text (prompt, gutter, caret, ghost, placeholder, preedit, end-of-line hints)
 * carries `data-at`, the offset it stands at.
 */

/** A styled range over the text: span tokens `s`, raw classes `cls`, an effect, a colour. */
export interface Mark {
  from: number;
  to: number;
  s?: string;
  cls?: string;
  fx?: string;
  fg?: string;
}

/** A piece of the text drawn as one element, with the marks covering all of it. */
export interface Run {
  from: number;
  to: number;
  marks: Mark[];
}

/** An indivisible range (`decor` with `atom`): caret and selection snap around it. */
export interface Atom {
  from: number;
  to: number;
}

/** An offset clamped to the text; inside a surrogate pair it rounds down to the pair's start. */
export function clampOffset(text: string, offset: unknown): number {
  if (typeof offset !== "number" || !Number.isFinite(offset)) {
    return text.length;
  }
  const at = Math.max(0, Math.min(text.length, Math.trunc(offset)));
  const low = text.charCodeAt(at);
  const high = text.charCodeAt(at - 1);
  // A low surrogate after a high one: the offset splits a pair.
  return low >= 0xdc00 && low <= 0xdfff && high >= 0xd800 && high <= 0xdbff ? at - 1 : at;
}

/**
 * The text cut into runs at every mark edge, every `cut` and around every line break (each `\n`
 * is a run of its own, so line-end and line-start parts can sit beside it). Runs cover the text
 * in order without gaps.
 */
export function buildRuns(text: string, marks: readonly Mark[], cuts: readonly number[]): Run[] {
  const len = text.length;
  const valid = marks
    .map((mark) => ({
      ...mark,
      from: clampOffset(text, mark.from),
      to: clampOffset(text, mark.to),
    }))
    .filter((mark) => mark.from < mark.to);
  const points = new Set<number>([0, len]);
  for (const cut of cuts) {
    if (cut > 0 && cut < len) points.add(cut);
  }
  for (let at = text.indexOf("\n"); at >= 0; at = text.indexOf("\n", at + 1)) {
    points.add(at);
    points.add(at + 1);
  }
  for (const mark of valid) {
    points.add(mark.from);
    points.add(mark.to);
  }
  const sorted = [...points].sort((a, b) => a - b);
  const runs: Run[] = [];
  for (let index = 1; index < sorted.length; index += 1) {
    const from = sorted[index - 1] ?? 0;
    const to = sorted[index] ?? len;
    runs.push({ from, to, marks: valid.filter((mark) => mark.from <= from && mark.to >= to) });
  }
  return runs;
}

/** Offsets where each logical line starts. */
export function lineStarts(text: string): number[] {
  const starts = [0];
  for (let at = text.indexOf("\n"); at >= 0; at = text.indexOf("\n", at + 1)) {
    starts.push(at + 1);
  }
  return starts;
}

const graphemeSegmenter = new Intl.Segmenter(undefined, { granularity: "grapheme" });
const wordSegmenter = new Intl.Segmenter(undefined, { granularity: "word" });

/** The offset one character (grapheme) before `offset`. */
export function charLeft(text: string, offset: number): number {
  if (offset <= 0) return 0;
  return graphemeSegmenter.segment(text).containing(offset - 1)?.index ?? offset - 1;
}

/** The offset one character (grapheme) after `offset`. */
export function charRight(text: string, offset: number): number {
  if (offset >= text.length) return text.length;
  const segment = graphemeSegmenter.segment(text).containing(offset);
  return segment ? segment.index + segment.segment.length : offset + 1;
}

/** The start of the word before `offset` (⌥←). */
export function wordLeft(text: string, offset: number): number {
  let found = 0;
  for (const segment of wordSegmenter.segment(text)) {
    if (segment.index >= offset) break;
    if (segment.isWordLike) found = segment.index;
  }
  return found;
}

/** The end of the word after `offset` (⌥→). */
export function wordRight(text: string, offset: number): number {
  for (const segment of wordSegmenter.segment(text)) {
    const end = segment.index + segment.segment.length;
    if (end > offset && segment.isWordLike) return end;
  }
  return text.length;
}

/** The word (or run of spaces or punctuation) a double click at `offset` selects. */
export function wordRange(text: string, offset: number): [number, number] {
  if (text.length === 0) return [0, 0];
  const at = Math.min(offset, text.length - 1);
  const segment = wordSegmenter.segment(text).containing(at);
  if (!segment) return [offset, offset];
  // A click just past a word's end (at a space after it) still means the word.
  if (!segment.isWordLike && at > 0 && offset === segment.index) {
    const before = wordSegmenter.segment(text).containing(at - 1);
    if (before?.isWordLike) return [before.index, before.index + before.segment.length];
  }
  return [segment.index, segment.index + segment.segment.length];
}

/** The logical line holding `offset`, without its line break (a triple click). */
export function lineRange(text: string, offset: number): [number, number] {
  const start = offset > 0 ? text.lastIndexOf("\n", offset - 1) + 1 : 0;
  const end = text.indexOf("\n", offset);
  return [start, end < 0 ? text.length : end];
}

/** `offset` moved out of any atom it falls inside: toward `dir`, else to the nearer edge. */
export function snapToAtoms(offset: number, atoms: readonly Atom[], dir: -1 | 0 | 1 = 0): number {
  for (const atom of atoms) {
    if (offset > atom.from && offset < atom.to) {
      if (dir < 0) return atom.from;
      if (dir > 0) return atom.to;
      return offset - atom.from <= atom.to - offset ? atom.from : atom.to;
    }
  }
  return offset;
}

/** A selection `[from, to)` widened to cover every atom it cuts. */
export function widenToAtoms(from: number, to: number, atoms: readonly Atom[]): [number, number] {
  let lo = from;
  let hi = to;
  for (const atom of atoms) {
    if (lo > atom.from && lo < atom.to) lo = atom.from;
    if (hi > atom.from && hi < atom.to) hi = atom.to;
  }
  return [lo, hi];
}

// ─── Composer Markdown ──────────────────────────────────────────────────────────────────────

const FENCE = /^ {0,3}(`{3,}|~{3,})/;
const HEADING = /^ {0,3}(#{1,6})(?: +|$)/;
const QUOTE = /^ {0,3}> ?/;
const BULLET = /^ *(?:[-*+]|\d{1,9}[.)]) +/;
const RULE = /^ {0,3}([-*_])(?: *\1){2,} *$/;
const CODE_SPAN = /(`+)(?!`)([\s\S]*?[^`])\1(?!`)/g;
const LINK = /\[([^\]\n]+)\]\(([^)\s]+)\)/g;
const STRONG = /(\*\*|__)(?=\S)(.+?)(?<=\S)\1/g;
const STRIKE = /~~(?=\S)(.+?)(?<=\S)~~/g;
const EM_STAR = /(?<![*\\])\*(?=[^\s*])(.+?)(?<=[^\s*\\])\*(?!\*)/g;
const EM_UNDER = /(?<![\w_\\])_(?=[^\s_])(.+?)(?<=[^\s_])_(?![\w_])/g;

function inlineMarks(line: string, at: number, marks: Mark[]): void {
  // Code spans first; the text they cover is blanked so no other syntax reads into them.
  let masked = line;
  for (const match of line.matchAll(CODE_SPAN)) {
    const from = at + match.index;
    const tick = (match[1] ?? "").length;
    marks.push({ from, to: from + match[0].length, cls: "md-code" });
    marks.push({ from, to: from + tick, cls: "md-mark" });
    marks.push({ from: from + match[0].length - tick, to: from + match[0].length, cls: "md-mark" });
    masked =
      masked.slice(0, match.index) +
      " ".repeat(match[0].length) +
      masked.slice(match.index + match[0].length);
  }
  for (const match of masked.matchAll(LINK)) {
    const from = at + match.index;
    const labelEnd = from + 1 + (match[1] ?? "").length;
    marks.push({ from, to: from + match[0].length, cls: "md-link" });
    marks.push({ from, to: from + 1, cls: "md-mark" });
    marks.push({ from: labelEnd, to: from + match[0].length, cls: "md-mark md-url" });
  }
  const pairs: Array<[RegExp, string, number]> = [
    [STRONG, "md-strong", 2],
    [STRIKE, "md-strike", 2],
    [EM_STAR, "md-em", 1],
    [EM_UNDER, "md-em", 1],
  ];
  for (const [pattern, cls, width] of pairs) {
    for (const match of masked.matchAll(pattern)) {
      const from = at + match.index;
      const to = from + match[0].length;
      marks.push({ from, to, cls });
      marks.push({ from, to: from + width, cls: "md-mark" });
      marks.push({ from: to - width, to, cls: "md-mark" });
    }
  }
}

/**
 * Marks that draw a composer's Markdown in place: the source characters stay (offsets are the
 * text's), their syntax dims and what it marks takes its look (`md-*` classes).
 */
export function markdownMarks(text: string): Mark[] {
  const marks: Mark[] = [];
  let fence: string | null = null;
  let at = 0;
  for (const line of text.split("\n")) {
    const end = at + line.length;
    const fenceMatch = FENCE.exec(line);
    if (fence !== null) {
      const marker = fenceMatch?.[1] ?? "";
      const closes = marker[0] === fence[0] && marker.length >= fence.length;
      marks.push({ from: at, to: end, cls: closes ? "md-pre md-fence md-mark" : "md-pre" });
      if (closes) fence = null;
    } else if (fenceMatch) {
      fence = fenceMatch[1] ?? "```";
      marks.push({ from: at, to: end, cls: "md-pre md-fence md-mark" });
    } else if (RULE.test(line)) {
      marks.push({ from: at, to: end, cls: "md-hr md-mark" });
    } else {
      const heading = HEADING.exec(line);
      const quote = heading ? null : QUOTE.exec(line);
      const bullet = heading || quote ? null : BULLET.exec(line);
      if (heading) {
        marks.push({ from: at, to: end, cls: `md-h md-h${(heading[1] ?? "#").length}` });
        marks.push({ from: at, to: at + heading[0].length, cls: "md-mark" });
      } else if (quote) {
        marks.push({ from: at, to: end, cls: "md-quote" });
        marks.push({ from: at, to: at + quote[0].length, cls: "md-mark" });
      } else if (bullet) {
        marks.push({ from: at, to: at + bullet[0].length, cls: "md-li" });
      }
      inlineMarks(line, at, marks);
    }
    at = end + 1;
  }
  return marks;
}

// ─── Offsets ↔ DOM ──────────────────────────────────────────────────────────────────────────

/** The part of a DOM node the mapping reads (a real `Node` fits). */
export interface DomNodeLike {
  readonly nodeType: number;
  readonly parentNode: DomNodeLike | null;
  readonly childNodes: ArrayLike<DomNodeLike>;
  readonly textContent: string | null;
  getAttribute?(name: string): string | null;
}

const TEXT_NODE = 3;

function attrNumber(node: DomNodeLike, name: string): number | undefined {
  const value = node.getAttribute?.(name);
  if (value === null || value === undefined) return undefined;
  const number = Number(value);
  return Number.isFinite(number) ? number : undefined;
}

function edgeOffset(node: DomNodeLike | undefined, last: boolean): number | null {
  if (!node) return null;
  const run = attrNumber(node, "data-o");
  if (run !== undefined) return last ? run + (node.textContent ?? "").length : run;
  const at = attrNumber(node, "data-at");
  if (at !== undefined) return at;
  const kids = node.childNodes;
  for (let step = 0; step < kids.length; step += 1) {
    const value = edgeOffset(kids[last ? kids.length - 1 - step : step], last);
    if (value !== null) return value;
  }
  return null;
}

/**
 * The text offset of DOM point (`container`, `offset`) under a field's text root, as a caret hit
 * test reports it; null when the point is outside the root. A point in a part that is not text
 * maps to the offset that part stands at.
 */
export function offsetOfDomPoint(
  root: DomNodeLike,
  container: DomNodeLike,
  offset: number,
): number | null {
  const chain: DomNodeLike[] = [];
  for (let node: DomNodeLike | null = container; node !== root; node = node.parentNode) {
    if (!node) return null;
    chain.push(node);
  }
  // The outermost part decides: a run inside a part (the preedit's text) is the part's.
  for (const node of chain.reverse()) {
    const at = attrNumber(node, "data-at");
    if (at !== undefined) return at;
    const run = attrNumber(node, "data-o");
    if (run !== undefined) {
      if (container.nodeType === TEXT_NODE) return run + offset;
      return offset === 0 ? run : run + (node.textContent ?? "").length;
    }
  }
  const kids = container.childNodes;
  for (let index = offset; index < kids.length; index += 1) {
    const value = edgeOffset(kids[index], false);
    if (value !== null) return value;
  }
  for (let index = Math.min(offset, kids.length) - 1; index >= 0; index -= 1) {
    const value = edgeOffset(kids[index], true);
    if (value !== null) return value;
  }
  return null;
}

/**
 * The DOM point (a run's text node and the offset in it) where text offset `offset` is drawn; at a
 * boundary between runs it is the start of the later run, at the end of the text the end of the
 * last. Null when no run holds it (an empty field).
 */
export function domPointOfOffset(
  root: DomNodeLike,
  offset: number,
): { node: DomNodeLike; offset: number } | null {
  let best: { node: DomNodeLike; offset: number } | null = null;
  const visit = (node: DomNodeLike | undefined): boolean => {
    if (!node) return false;
    const run = attrNumber(node, "data-o");
    if (run !== undefined) {
      const text = node.childNodes[0];
      const length = (node.textContent ?? "").length;
      if (text && offset >= run && offset <= run + length) {
        best = { node: text, offset: offset - run };
        return offset < run + length;
      }
      return false;
    }
    if (attrNumber(node, "data-at") !== undefined) return false;
    const kids = node.childNodes;
    for (let index = 0; index < kids.length; index += 1) {
      if (visit(kids[index])) return true;
    }
    return false;
  };
  visit(root);
  return best;
}
