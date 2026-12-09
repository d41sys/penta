/**
 * The model of a `diff` (https://docs.stencil.so/tern/elements/text.html#diff): hunks from a
 * unified diff, omp's compact diff text or a `hunks` prop; numbered lines; paired changes with
 * word-level emphasis; and the old and new sides as whole texts for highlighting. Pure.
 */

type DiffKind = "add" | "del" | "ctx";

export interface DiffLine {
  kind: DiffKind;
  text: string;
  /** The line's number on the old side (context and removed lines). */
  old?: number;
  /** The line's number on the new side (context and added lines). */
  new?: number;
  /** Changed words, UTF-16 `[from, to)`, on a paired line. */
  em?: Array<[number, number]>;
  /** The line's index in its side's text (old side for `del`, new side otherwise). */
  side: number;
  /** For a context line, its index in the old side's text too. */
  oldSide?: number;
}

interface DiffHunk {
  oldStart: number;
  newStart: number;
  /** The enclosing function an `@@` header names. */
  fn?: string;
  /** False when the start lines are unknown (text without hunk headers). */
  known: boolean;
  lines: DiffLine[];
}

interface DiffModel {
  hunks: DiffHunk[];
  /** The file the headers name. */
  path?: string;
  oldText: string;
  newText: string;
}

type RawLine = { kind: DiffKind; text: string };
type RawHunk = {
  oldStart: number;
  newStart: number;
  fn?: string;
  known: boolean;
  lines: RawLine[];
};

const HUNK_HEADER = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@ ?(.*)$/;

function rawLine(line: string): RawLine | undefined {
  if (line.startsWith("\\")) return undefined;
  const marker = line[0];
  if (marker === "+") return { kind: "add", text: line.slice(1) };
  if (marker === "-") return { kind: "del", text: line.slice(1) };
  if (marker === " ") return { kind: "ctx", text: line.slice(1) };
  return { kind: "ctx", text: line };
}

function pathFromHeader(line: string): string | undefined {
  const plus = /^\+\+\+ (?:b\/)?(.+?)\s*$/.exec(line);
  if (plus && plus[1] !== "/dev/null") return plus[1];
  const git = /^diff --git a\/\S+ b\/(\S+)/.exec(line);
  return git?.[1];
}

/** Unified diff text: `@@` hunks, tolerating `diff --git`, `index`, `---`/`+++` headers. */
function parseUnified(text: string): { hunks: RawHunk[]; path?: string } {
  const hunks: RawHunk[] = [];
  let path: string | undefined;
  let current: RawHunk | undefined;
  for (const line of text.split("\n")) {
    const header = HUNK_HEADER.exec(line);
    if (header) {
      current = {
        oldStart: Number(header[1]),
        newStart: Number(header[2]),
        known: true,
        lines: [],
        ...(header[3]?.trim() ? { fn: header[3].trim() } : {}),
      };
      hunks.push(current);
      continue;
    }
    if (
      !current ||
      /^(?:diff --git |index |--- |\+\+\+ |new file mode|deleted file mode|similarity index|rename (?:from|to) )/.test(
        line,
      )
    ) {
      path = pathFromHeader(line) ?? path;
      if (/^diff --git /.test(line)) current = undefined;
      continue;
    }
    const raw = rawLine(line);
    if (raw) current.lines.push(raw);
  }
  for (const hunk of hunks) {
    for (
      let last = hunk.lines.at(-1);
      last?.kind === "ctx" && last.text === "";
      last = hunk.lines.at(-1)
    ) {
      hunk.lines.pop();
    }
  }
  return { hunks, ...(path ? { path } : {}) };
}

const COMPACT = /^([+\- ])(\s*\d+)\|(.*)$/s;

/**
 * omp's compact diff text (`+12|added`, `-12|removed`, ` 12|context`, `…` between hunks).
 * Ported from omp's `parseCompactDiff` (MIT, packages/tui/src/text/diff.ts).
 */
function parseCompact(text: string): RawHunk[] {
  const hunks: RawHunk[] = [];
  let lines: RawLine[] = [];
  let changed = false;
  let oldStart = 1;
  let newStart = 1;
  let nextOld = 1;
  let nextNew = 1;
  const close = () => {
    if (changed) hunks.push({ oldStart, newStart, known: true, lines });
    lines = [];
    changed = false;
  };
  for (const line of text.split("\n")) {
    const row = COMPACT.exec(line);
    if (!row || (row[1] === " " && (row[3] === "..." || row[3] === "…"))) {
      const trimmed = line.trim();
      if (trimmed === "" || trimmed === "..." || trimmed === "…") close();
      continue;
    }
    const [, marker, digits = "", content = ""] = row;
    const number = Number.parseInt(digits, 10);
    const expected = marker === "+" ? nextNew : nextOld;
    if (Number.isFinite(number) && number !== expected) {
      close();
      nextOld += number - expected;
      nextNew += number - expected;
    }
    if (lines.length === 0) {
      oldStart = nextOld;
      newStart = nextNew;
    }
    if (marker !== "+") nextOld += 1;
    if (marker !== "-") nextNew += 1;
    changed ||= marker !== " ";
    lines.push({ kind: marker === "+" ? "add" : marker === "-" ? "del" : "ctx", text: content });
  }
  close();
  return hunks;
}

function parseText(text: string): { hunks: RawHunk[]; path?: string } {
  const normalized = text.replace(/\r\n?/g, "\n");
  if (/^@@ -\d/m.test(normalized)) return parseUnified(normalized);
  const lines = normalized.split("\n").filter((line) => line !== "");
  if (
    lines.length > 0 &&
    lines.every((line) => COMPACT.test(line) || /^\s*(?:\.\.\.|…)\s*$/.test(line))
  ) {
    return { hunks: parseCompact(normalized) };
  }
  const body = normalized.endsWith("\n") ? normalized.slice(0, -1) : normalized;
  const raw = body === "" ? [] : body.split("\n").flatMap((line) => rawLine(line) ?? []);
  return { hunks: raw.length > 0 ? [{ oldStart: 1, newStart: 1, known: false, lines: raw }] : [] };
}

function parseHunksProp(raw: readonly unknown[]): RawHunk[] {
  return raw.flatMap((item): RawHunk[] => {
    if (
      typeof item !== "object" ||
      item === null ||
      !("lines" in item) ||
      !Array.isArray(item.lines)
    ) {
      return [];
    }
    const start = (key: string) => {
      const value = key in item ? (item as Record<string, unknown>)[key] : undefined;
      return typeof value === "number" && Number.isInteger(value) ? value : 1;
    };
    const lines = item.lines.flatMap((line: unknown) =>
      typeof line === "string"
        ? line === ""
          ? [{ kind: "ctx" as const, text: "" }]
          : (rawLine(line) ?? [])
        : [],
    );
    return [{ oldStart: start("oldStart"), newStart: start("newStart"), known: true, lines }];
  });
}

const TOKEN = /\w+|\s+|[^\w\s]/gu;
const PAIR_LIMIT = 1000;

/**
 * Word-level emphasis of a removed line `a` against its added pair `b`: the tokens outside their
 * longest common subsequence. None when a line is over 1000 bytes or both are mostly rewritten.
 */
export function wordDiff(
  a: string,
  b: string,
): { a: Array<[number, number]>; b: Array<[number, number]> } | undefined {
  if (
    new TextEncoder().encode(a).length > PAIR_LIMIT ||
    new TextEncoder().encode(b).length > PAIR_LIMIT
  ) {
    return undefined;
  }
  const ta = a.match(TOKEN) ?? [];
  const tb = b.match(TOKEN) ?? [];
  const n = ta.length;
  const m = tb.length;
  // table[i * w + j]: the LCS length of ta[i..] and tb[j..].
  const w = m + 1;
  const table = new Uint16Array((n + 1) * w);
  const lcs = (i: number, j: number) => table[i * w + j] ?? 0;
  for (let i = n - 1; i >= 0; i -= 1) {
    for (let j = m - 1; j >= 0; j -= 1) {
      table[i * w + j] =
        ta[i] === tb[j] ? lcs(i + 1, j + 1) + 1 : Math.max(lcs(i + 1, j), lcs(i, j + 1));
    }
  }
  const keepA = new Array<boolean>(n).fill(false);
  const keepB = new Array<boolean>(m).fill(false);
  for (let i = 0, j = 0; i < n && j < m; ) {
    if (ta[i] === tb[j]) {
      keepA[i] = true;
      keepB[j] = true;
      i += 1;
      j += 1;
    } else if (lcs(i + 1, j) >= lcs(i, j + 1)) {
      i += 1;
    } else {
      j += 1;
    }
  }
  // Changed non-blank tokens, merged across the blanks between them.
  const ranges = (tokens: string[], keep: boolean[]) => {
    const out: Array<[number, number]> = [];
    let at = 0;
    let same = 0;
    let blankSince = -1;
    tokens.forEach((token, index) => {
      const blank = token.trim() === "";
      if (keep[index] && !blank) {
        same += token.length;
        blankSince = -1;
      } else if (blank) {
        if (blankSince < 0) blankSince = at;
      } else {
        const last = out[out.length - 1];
        if (last && (last[1] === at || last[1] === blankSince)) last[1] = at + token.length;
        else out.push([at, at + token.length]);
        blankSince = -1;
      }
      at += token.length;
    });
    return { out, same };
  };
  const ra = ranges(ta, keepA);
  const rb = ranges(tb, keepB);
  const visible = (text: string) => text.replace(/\s/g, "").length;
  const rewritten = (same: number, text: string) => visible(text) > 0 && same / visible(text) < 0.4;
  if (rewritten(ra.same, a) && rewritten(rb.same, b)) {
    return undefined;
  }
  return { a: ra.out, b: rb.out };
}

/** The diff's hunks with numbered lines and paired emphasis. `hunks` (a list) wins over `text`. */
export function diffModel(text: unknown, hunksProp: unknown): DiffModel {
  const parsed = Array.isArray(hunksProp)
    ? { hunks: parseHunksProp(hunksProp) }
    : typeof text === "string"
      ? parseText(text)
      : { hunks: [] };
  const oldLines: string[] = [];
  const newLines: string[] = [];
  const hunks = parsed.hunks
    .filter((hunk) => hunk.lines.length > 0)
    .map((raw): DiffHunk => {
      let oldLine = raw.oldStart;
      let newLine = raw.newStart;
      const lines = raw.lines.map((line): DiffLine => {
        if (line.kind === "del") {
          oldLines.push(line.text);
          return { kind: "del", text: line.text, old: oldLine++, side: oldLines.length - 1 };
        }
        newLines.push(line.text);
        if (line.kind === "add") {
          return { kind: "add", text: line.text, new: newLine++, side: newLines.length - 1 };
        }
        oldLines.push(line.text);
        return {
          kind: "ctx",
          text: line.text,
          old: oldLine++,
          new: newLine++,
          side: newLines.length - 1,
          oldSide: oldLines.length - 1,
        };
      });
      for (const change of changes(lines)) {
        if (!("dels" in change)) continue;
        change.dels.forEach((del, i) => {
          const add = change.adds[i];
          const words = add ? wordDiff(del.text, add.text) : undefined;
          if (add && words) {
            del.em = words.a;
            add.em = words.b;
          }
        });
      }
      return {
        oldStart: raw.oldStart,
        newStart: raw.newStart,
        known: raw.known,
        lines,
        ...(raw.fn ? { fn: raw.fn } : {}),
      };
    });
  return {
    hunks,
    ...(parsed.path ? { path: parsed.path } : {}),
    oldText: oldLines.join("\n"),
    newText: newLines.join("\n"),
  };
}

/** Unchanged lines between two hunks, or undefined when unknown. */
export function gapBetween(prev: DiffHunk, next: DiffHunk): number | undefined {
  if (!prev.known || !next.known) return undefined;
  const oldCount = prev.lines.filter((line) => line.kind !== "add").length;
  const gap = next.oldStart - (prev.oldStart + oldCount);
  return gap > 0 ? gap : undefined;
}

/** A split row: the old half and the new half (either may be missing). */
interface SplitRow {
  left?: DiffLine;
  right?: DiffLine;
}

/** A hunk's lines as context lines and change blocks (removals, then additions). */
function changes(
  lines: readonly DiffLine[],
): Array<DiffLine | { dels: DiffLine[]; adds: DiffLine[] }> {
  const out: Array<DiffLine | { dels: DiffLine[]; adds: DiffLine[] }> = [];
  let block: { dels: DiffLine[]; adds: DiffLine[] } | undefined;
  for (const line of lines) {
    if (line.kind === "ctx") {
      out.push(line);
      block = undefined;
    } else if (line.kind === "del" && (!block || block.adds.length > 0)) {
      block = { dels: [line], adds: [] };
      out.push(block);
    } else if (block) {
      (line.kind === "del" ? block.dels : block.adds).push(line);
    } else {
      block = { dels: [], adds: [line] };
      out.push(block);
    }
  }
  return out;
}

/** A hunk's lines side by side: context on both halves, each change block's i-th removal beside its i-th addition. */
export function splitRows(lines: readonly DiffLine[]): SplitRow[] {
  const rows: SplitRow[] = [];
  for (const change of changes(lines)) {
    if (!("dels" in change)) {
      rows.push({ left: change, right: change });
      continue;
    }
    for (let i = 0; i < Math.max(change.dels.length, change.adds.length); i += 1) {
      rows.push({ left: change.dels[i], right: change.adds[i] });
    }
  }
  return rows;
}

/** Leading-indent guides of a changed line: its indent in cells and the unit between guides. */
export function indentGuides(
  text: string,
  tab: number,
): { cells: number; unit: number } | undefined {
  const indent = /^[ \t]*/.exec(text)?.[0] ?? "";
  let cells = 0;
  for (const char of indent)
    cells = char === "\t" ? (Math.floor(cells / tab) + 1) * tab : cells + 1;
  if (cells < 2) return undefined;
  const unit = indent.includes("\t") ? tab : indent.length % 4 === 0 ? 4 : 2;
  return { cells, unit };
}
