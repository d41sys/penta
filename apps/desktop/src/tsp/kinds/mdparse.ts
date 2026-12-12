/**
 * Markdown parsing for `md` (https://docs.stencil.so/tern/elements/text.html#md): the source
 * split into top-level blocks with UTF-16 source offsets, re-parsed only from the first block
 * an update can have changed, plus the prose helpers the renderer needs (marks, slugs, paths).
 * Pure: no view imports.
 */

import type { Root, RootContent } from "mdast";
import { fromMarkdown } from "mdast-util-from-markdown";
import { gfmFromMarkdown } from "mdast-util-gfm";
import { mathFromMarkdown } from "mdast-util-math";
import { gfm } from "micromark-extension-gfm";
import { math } from "micromark-extension-math";
import type { TspSpan } from "../protocol";

/** One top-level block: its mdast node, whose offsets count from `base` in the whole source. */
export interface MdBlock {
  node: RootContent;
  base: number;
  /** The block's first and last source offsets in the whole source. */
  from: number;
  to: number;
}

export interface MdParse {
  text: string;
  math: boolean;
  blocks: readonly MdBlock[];
}

const DEFINITION = /^ {0,3}\[[^\]\n]+\]:/m;

function parseTree(text: string, withMath: boolean): Root {
  return fromMarkdown(
    text,
    withMath
      ? { extensions: [gfm(), math()], mdastExtensions: [gfmFromMarkdown(), mathFromMarkdown()] }
      : { extensions: [gfm()], mdastExtensions: [gfmFromMarkdown()] },
  );
}

function blocksOf(text: string, base: number, withMath: boolean): MdBlock[] {
  return parseTree(text.slice(base), withMath).children.map((node) => ({
    node,
    base,
    from: base + (node.position?.start.offset ?? 0),
    to: base + (node.position?.end.offset ?? 0),
  }));
}

function commonPrefix(a: string, b: string): number {
  const max = Math.min(a.length, b.length);
  let at = 0;
  while (at < max && a.charCodeAt(at) === b.charCodeAt(at)) at += 1;
  return at;
}

/**
 * Parses `text` into blocks, keeping the blocks of `prev` that the change cannot reach: a block
 * is kept when it and the start of the block after it lie inside the unchanged prefix (what
 * closed it is unchanged). Link reference definitions anywhere make every block depend on the
 * whole source, so their presence re-parses everything.
 */
export function parseBlocks(text: string, withMath: boolean, prev?: MdParse): MdParse {
  if (
    !prev ||
    prev.math !== withMath ||
    DEFINITION.test(text) ||
    DEFINITION.test(prev.text) ||
    prev.text === "" ||
    text === ""
  ) {
    return { text, math: withMath, blocks: blocksOf(text, 0, withMath) };
  }
  if (prev.text === text) {
    return prev;
  }
  const same = commonPrefix(prev.text, text);
  let keep = 0;
  for (let next = prev.blocks[1]; next; next = prev.blocks[keep + 1]) {
    const block = prev.blocks[keep];
    if (!block || block.to >= same || next.from > same) break;
    keep += 1;
  }
  const base = prev.blocks[keep - 1]?.to ?? 0;
  return {
    text,
    math: withMath,
    blocks: [...prev.blocks.slice(0, keep), ...blocksOf(text, base, withMath)],
  };
}

/**
 * Maps each index of a node's `value` (and its end) to an offset in its `source`, aligning the
 * value as a subsequence of the source: container prefixes (`> `), escapes and entities in the
 * source are skipped over.
 */
export function alignOffsets(value: string, source: string): number[] {
  const map = new Array<number>(value.length + 1);
  let s = 0;
  for (let v = 0; v < value.length; v += 1) {
    let found = s;
    while (found < source.length && source.charCodeAt(found) !== value.charCodeAt(v)) found += 1;
    if (found < source.length) s = found;
    map[v] = s;
    s = Math.min(source.length, s + 1);
  }
  map[value.length] = value.length === 0 ? 0 : Math.max(s, (map[value.length - 1] ?? 0) + 1);
  return map;
}

/** A run of prose: plain text, or a mark drawn in place of it. */
interface MarkRun {
  t: string;
  mark?: TspSpan;
}

function isRanged(mark: TspSpan): mark is TspSpan & { from: number; to: number } {
  return (
    typeof mark.from === "number" &&
    typeof mark.to === "number" &&
    Number.isInteger(mark.from) &&
    Number.isInteger(mark.to) &&
    mark.from < mark.to
  );
}

/** Literal matches of unranged marks in `text`: at each point the earliest match wins, the longest on a tie. */
function literalRuns(text: string, marks: readonly TspSpan[]): MarkRun[] {
  const runs: MarkRun[] = [];
  let at = 0;
  while (at < text.length) {
    let best: { index: number; mark: TspSpan } | undefined;
    for (const mark of marks) {
      if (!mark.t) continue;
      const index = text.indexOf(mark.t, at);
      if (
        index >= 0 &&
        (!best ||
          index < best.index ||
          (index === best.index && mark.t.length > best.mark.t.length))
      ) {
        best = { index, mark };
      }
    }
    if (!best) break;
    if (best.index > at) runs.push({ t: text.slice(at, best.index) });
    runs.push({ t: best.mark.t, mark: best.mark });
    at = best.index + best.mark.t.length;
  }
  if (at < text.length) runs.push({ t: text.slice(at) });
  return runs;
}

/**
 * A prose node's `value` cut into runs by `marks`. A mark with `from`/`to` is drawn over the part
 * of the value that came from that source range (the node's source starts at `start`); marks
 * without a range match their literal text in the remaining runs.
 */
export function markRuns(
  value: string,
  source: string,
  start: number,
  marks: readonly TspSpan[] | undefined,
): MarkRun[] {
  if (!marks || marks.length === 0 || value === "") {
    return value ? [{ t: value }] : [];
  }
  const end = start + source.length;
  const ranged = marks
    .filter(isRanged)
    .filter((mark) => mark.from < end && mark.to > start)
    .sort((a, b) => a.from - b.from);
  const literal = marks.filter((mark) => !isRanged(mark));
  const pieces: MarkRun[] = [];
  let at = 0;
  if (ranged.length > 0) {
    const map = alignOffsets(value, source);
    const indexAt = (offset: number) => {
      let index = 0;
      while (index < value.length && start + (map[index] ?? 0) < offset) index += 1;
      return index;
    };
    for (const mark of ranged) {
      const from = Math.max(at, indexAt(mark.from));
      const to = indexAt(mark.to);
      if (to <= from) continue;
      if (from > at) pieces.push({ t: value.slice(at, from) });
      const whole = mark.from >= start && mark.to <= end;
      pieces.push({ t: whole ? mark.t : value.slice(from, to), mark });
      at = to;
    }
  }
  if (at < value.length) pieces.push({ t: value.slice(at) });
  if (literal.length === 0) {
    return pieces;
  }
  return pieces.flatMap((piece) => (piece.mark ? [piece] : literalRuns(piece.t, literal)));
}

/** GitHub's heading slug (`Setup Guide!` → `setup-guide`). */
function slugify(text: string): string {
  return text
    .toLowerCase()
    .trim()
    .replace(/[^\p{L}\p{N}\p{M}\s_-]/gu, "")
    .replace(/\s/g, "-");
}

/** Heading ids for one document: `h-<slug>`, repeats numbered `-1`, `-2`, …. */
export class Slugger {
  private readonly seen = new Map<string, number>();

  slug(text: string): string {
    const base = slugify(text);
    const count = this.seen.get(base) ?? 0;
    this.seen.set(base, count + 1);
    return `h-${count === 0 ? base : `${base}-${count}`}`;
  }
}

/**
 * File paths in prose: what reads as a file (a separator or a position, and an extension), with an
 * optional position (`:12`, `:3:7`, `:10-20`, `#L4`, `#L4-L9`).
 */
const PATH =
  /(?<![\w/.~:@-])((?:~\/|\.{1,2}\/)?(?:[\w@.-]+\/)*[\w@-][\w@.-]*\.[A-Za-z][A-Za-z0-9]{0,9})((?::\d+(?:[:-]\d+)?|#L\d+(?:-L?\d+)?)?)(?![\w/*])/g;

/** A run of prose text: plain, or a file path (with its position). */
interface PathRun {
  t: string;
  path?: boolean;
}

/** `text` cut into plain runs and file paths. */
export function pathRuns(text: string): PathRun[] {
  const runs: PathRun[] = [];
  let at = 0;
  for (const match of text.matchAll(PATH)) {
    const [whole, path, position] = match;
    if (!path?.includes("/") && !position) continue;
    const index = match.index ?? 0;
    if (index > at) runs.push({ t: text.slice(at, index) });
    runs.push({ t: whole, path: true });
    at = index + whole.length;
  }
  if (at < text.length) runs.push({ t: text.slice(at) });
  return runs;
}

/** Whether a whole code span is a file path. */
export function isPath(text: string): boolean {
  const runs = pathRuns(text);
  return runs.length === 1 && runs[0]?.path === true;
}

/** A hex colour a code span may hold (`#7c5cff`). */
export const HEX_COLOR = /^#(?:[0-9a-f]{3,4}|[0-9a-f]{6}|[0-9a-f]{8})$/i;

/** The callout kind a quote's first line names (`[!WARNING]`), and the marker's length. */
export function calloutOf(text: string): { kind: string; length: number } | undefined {
  const match = /^\[!(note|tip|important|warning|caution)\][ \t]*\n?/i.exec(text);
  return match ? { kind: (match[1] ?? "").toLowerCase(), length: match[0].length } : undefined;
}

/**
 * Inline `\(…\)` math and its prose around it, from a text node's source (micromark reads `\(` as
 * an escaped `(`). Prose parts drop the backslash of escaped punctuation, as Markdown would.
 */
export function bracketMath(source: string): Array<{ t: string; math?: boolean }> | undefined {
  if (!source.includes("\\(")) return undefined;
  const parts: Array<{ t: string; math?: boolean }> = [];
  const unescapePunct = (text: string) => text.replace(/\\([!-/:-@[-`{-~])/g, "$1");
  let at = 0;
  for (const match of source.matchAll(/\\\(([\s\S]+?)\\\)/g)) {
    const index = match.index ?? 0;
    if (index > at) parts.push({ t: unescapePunct(source.slice(at, index)) });
    parts.push({ t: (match[1] ?? "").trim(), math: true });
    at = index + match[0].length;
  }
  if (parts.length === 0) return undefined;
  if (at < source.length) parts.push({ t: unescapePunct(source.slice(at)) });
  return parts;
}

/** Display math a whole paragraph source holds: `\[…\]` or a `\begin{env}…\end{env}` block. */
export function displayMath(source: string): string | undefined {
  const text = source.trim();
  const bracket = /^\\\[([\s\S]+)\\\]$/.exec(text);
  if (bracket) return (bracket[1] ?? "").trim();
  return /^\\begin\{([a-z*]+)\}[\s\S]*\\end\{\1\}$/i.test(text) ? text : undefined;
}
