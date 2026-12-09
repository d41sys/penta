/**
 * The row model of a `code` block (https://docs.stencil.so/tern/elements/text.html#code): line
 * numbers from `start` or `nums`, `…` gap rows where the numbers jump, marks by line number and
 * folds over runs of lines. Pure: no view imports.
 */

import { TSP_TONES, type TspText, type TspTone } from "../protocol";

export interface CodeMark {
  line: number;
  tone: TspTone;
  /** Draws a tone bar (a mark with only `heat`/`wash` does not). */
  bar: boolean;
  heat?: number;
  wash?: readonly number[];
  /** UTF-8 byte ranges `[start, end)` of the line drawn stronger. */
  ranges?: readonly (readonly [number, number])[];
}

export interface CodeFold {
  from: number;
  to: number;
  label?: string;
  note?: TspText;
  tone?: TspTone;
  open?: boolean;
  hovercard?: unknown;
}

type CodeRow =
  | { kind: "line"; index: number }
  | { kind: "gap"; before: number }
  | { kind: "fold"; fold: CodeFold; indexes: readonly number[] };

interface CodeModel {
  /** Each line's number. */
  numbers: readonly number[];
  marks: ReadonlyMap<number, CodeMark>;
  rows: readonly CodeRow[];
  /** Indexes of lines inside a fold. */
  foldedIndexes: ReadonlySet<number>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function integer(value: unknown): number | undefined {
  return typeof value === "number" && Number.isInteger(value) ? value : undefined;
}

function tone(value: unknown): TspTone | undefined {
  return typeof value === "string" && TSP_TONES.has(value) ? (value as TspTone) : undefined;
}

/** Marks by line number; unknown tones read as `accent`. */
export function parseMarks(raw: unknown): Map<number, CodeMark> {
  const marks = new Map<number, CodeMark>();
  if (!Array.isArray(raw)) return marks;
  for (const item of raw) {
    if (!isRecord(item)) continue;
    const line = integer(item.line);
    if (line === undefined) continue;
    const heat = typeof item.heat === "number" ? item.heat : undefined;
    const wash = Array.isArray(item.wash)
      ? item.wash.map((value) => (typeof value === "number" && Number.isFinite(value) ? value : 0))
      : undefined;
    const ranges = Array.isArray(item.ranges)
      ? item.ranges.flatMap((range): Array<[number, number]> => {
          if (!Array.isArray(range)) return [];
          const from = integer(range[0]);
          const to = integer(range[1]);
          return from !== undefined && to !== undefined && to > from ? [[from, to]] : [];
        })
      : undefined;
    const scoredOnly = item.tone === undefined && (heat !== undefined || wash !== undefined);
    marks.set(line, {
      line,
      tone: tone(item.tone) ?? "accent",
      bar: !scoredOnly,
      ...(heat !== undefined ? { heat } : {}),
      ...(wash ? { wash } : {}),
      ...(ranges && ranges.length > 0 ? { ranges } : {}),
    });
  }
  return marks;
}

/** Folds sorted by `from`; a fold overlapping an earlier one is dropped. */
export function parseFolds(raw: unknown): CodeFold[] {
  if (!Array.isArray(raw)) return [];
  const folds = raw
    .flatMap((item): CodeFold[] => {
      if (!isRecord(item)) return [];
      const from = integer(item.from);
      const to = integer(item.to);
      if (from === undefined || to === undefined || to < from) return [];
      const note = item.note;
      return [
        {
          from,
          to,
          ...(typeof item.label === "string" ? { label: item.label } : {}),
          ...(typeof note === "string" || Array.isArray(note) ? { note: note as TspText } : {}),
          ...(tone(item.tone) ? { tone: tone(item.tone) } : {}),
          ...(item.open === true ? { open: true } : {}),
          ...(isRecord(item.hovercard) ? { hovercard: item.hovercard } : {}),
        },
      ];
    })
    .sort((a, b) => a.from - b.from);
  const kept: CodeFold[] = [];
  for (const fold of folds) {
    const last = kept[kept.length - 1];
    if (!last || fold.from > last.to) kept.push(fold);
  }
  return kept;
}

/** `nums` when it numbers every line strictly ascending, else counting from `start`. */
function lineNumbers(count: number, start: number, nums: unknown): number[] {
  if (
    Array.isArray(nums) &&
    nums.length === count &&
    nums.every(
      (n, at) => Number.isInteger(n) && (at === 0 || (n as number) > (nums[at - 1] as number)),
    )
  ) {
    return nums as number[];
  }
  return Array.from({ length: count }, (_, at) => start + at);
}

/** The rows of a block of `count` lines. */
export function codeRows(
  count: number,
  start: number,
  nums: unknown,
  allMarks: ReadonlyMap<number, CodeMark>,
  folds: readonly CodeFold[],
): CodeModel {
  const numbers = lineNumbers(count, start, nums);
  const present = new Set(numbers);
  const marks = new Map([...allMarks].filter(([line]) => present.has(line)));
  const first = numbers[0] ?? 0;
  const last = numbers[numbers.length - 1] ?? 0;
  const valid = count === 0 ? [] : folds.filter((fold) => fold.from >= first && fold.to <= last);
  const rows: CodeRow[] = [];
  const foldedIndexes = new Set<number>();
  const isMatch = (line: number | undefined) => {
    const mark = line === undefined ? undefined : marks.get(line);
    return mark?.tone === "accent" && mark.bar;
  };
  let foldAt = 0;
  let previous: number | undefined;
  for (let index = 0; index < count; index += 1) {
    const line = numbers[index] ?? start + index;
    if (previous !== undefined && line !== previous + 1 && !(isMatch(line) && isMatch(previous))) {
      rows.push({ kind: "gap", before: line });
    }
    while (foldAt < valid.length && (valid[foldAt]?.to ?? line) < line) foldAt += 1;
    const fold = valid[foldAt];
    if (fold && line >= fold.from && line <= fold.to) {
      const indexes: number[] = [];
      while (index < count && (numbers[index] ?? Number.POSITIVE_INFINITY) <= fold.to) {
        indexes.push(index);
        foldedIndexes.add(index);
        previous = numbers[index];
        index += 1;
      }
      index -= 1;
      rows.push({ kind: "fold", fold, indexes });
      foldAt += 1;
      continue;
    }
    previous = line;
    rows.push({ kind: "line", index });
  }
  return { numbers, marks, rows, foldedIndexes };
}

/** UTF-8 byte ranges of `text` as UTF-16 ranges (a range end inside a character takes it whole). */
export function lineEms(
  text: string,
  ranges: readonly (readonly [number, number])[] | undefined,
): Array<[number, number]> | undefined {
  if (!ranges || ranges.length === 0) return undefined;
  const offsets: number[] = [];
  let bytes = 0;
  let at = 0;
  for (const char of text) {
    const code = char.codePointAt(0) ?? 0;
    const size = code < 0x80 ? 1 : code < 0x800 ? 2 : code < 0x10000 ? 3 : 4;
    for (let b = 0; b < size; b += 1) offsets[bytes + b] = at;
    bytes += size;
    at += char.length;
  }
  offsets[bytes] = text.length;
  const toUnit = (byte: number) => offsets[Math.min(byte, bytes)] ?? text.length;
  return ranges
    .map(([from, to]): [number, number] => {
      const a = toUnit(from);
      const endByte = Math.min(to, bytes);
      // A partial character at the end counts whole.
      let b = toUnit(endByte);
      if (endByte > 0 && endByte < bytes && offsets[endByte - 1] === b) {
        b = toUnit(endByte) + 1;
      }
      return [a, Math.max(a, b)];
    })
    .filter(([a, b]) => b > a);
}
