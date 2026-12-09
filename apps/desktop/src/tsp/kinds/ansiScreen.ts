/**
 * Program output replayed on a small line screen, the way a pty shows it: `\r` returns to the line
 * start and later text overwrites (progress bars), `\b` steps back, `CSI K`/`J`/`X`/`P`/`@` erase,
 * delete and insert, cursor moves (`CSI A/B/C/D/G/E/F`) address earlier lines, SGR and OSC 8 links
 * are kept per cell and every other escape is dropped. The screen is fed incrementally: an escape,
 * surrogate pair or grapheme split across two feeds joins up, so streamed output parses each byte
 * once. Screen semantics follow omp's `ansi` painter (MIT, packages/tui/src/term/painters/ansi.ts).
 */

/** A palette index (0–255) or a `#rrggbb` truecolour. */
export type AnsiColor = number | string;

export const BOLD = 1;
export const DIM = 2;
export const ITALIC = 4;
export const UNDERLINE = 8;
export const INVERSE = 16;
export const STRIKE = 32;
export const HIDDEN = 64;
export const OVERLINE = 128;

export interface AnsiStyle {
  readonly fg: AnsiColor | null;
  readonly bg: AnsiColor | null;
  readonly flags: number;
  /** OSC 8 target ("" when none). */
  readonly link: string;
}

/** One screen line: a character per cell ("" for the trailing half of a wide character, "\t" a tab). */
export interface AnsiLine {
  readonly chars: string[];
  /** Style id of each cell (an index into `AnsiScreen.styles`; 0 is plain). */
  readonly styles: number[];
  /** Bumped whenever a cell of the line changes. */
  version: number;
}

/** One styled run of a line, its trailing plain blanks left out. */
export interface AnsiRun {
  text: string;
  style: number;
}

/** Lines per render chunk: a chunk repaints only when one of its lines changed. */
export const ANSI_CHUNK = 64;

/** An unterminated OSC/DCS longer than this is junk, not a sequence still arriving. */
const MAX_PENDING = 8192;

const PLAIN: AnsiStyle = { fg: null, bg: null, flags: 0, link: "" };

function styleKey(style: AnsiStyle): string {
  return `${style.fg ?? ""}|${style.bg ?? ""}|${style.flags}|${style.link}`;
}

/**
 * Length of the escape sequence at `i` (an ESC): -1 when it is still incomplete at the end of `s`,
 * 0 when the ESC starts no sequence.
 */
export function escapeLength(s: string, i: number): number {
  const next = s.charCodeAt(i + 1);
  if (Number.isNaN(next)) {
    return -1;
  }
  if (next === 0x5b) {
    let j = i + 2;
    while (j < s.length && s.charCodeAt(j) >= 0x30 && s.charCodeAt(j) <= 0x3f) j++;
    while (j < s.length && s.charCodeAt(j) >= 0x20 && s.charCodeAt(j) <= 0x2f) j++;
    if (j >= s.length) {
      return s.length - i > MAX_PENDING ? 0 : -1;
    }
    const final = s.charCodeAt(j);
    // A malformed CSI drops its introducer and parameters; the stray byte reads as text.
    return final >= 0x40 && final <= 0x7e ? j + 1 - i : j - i;
  }
  // OSC, DCS, SOS, PM and APC run to ST (or BEL, for OSC).
  if (next === 0x5d || next === 0x50 || next === 0x58 || next === 0x5e || next === 0x5f) {
    for (let j = i + 2; j < s.length; j++) {
      const code = s.charCodeAt(j);
      if (code === 0x07 && next === 0x5d) {
        return j + 1 - i;
      }
      if (code === 0x1b) {
        const after = s.charCodeAt(j + 1);
        if (Number.isNaN(after)) {
          break;
        }
        if (after === 0x5c) {
          return j + 2 - i;
        }
      }
    }
    return s.length - i > MAX_PENDING ? 0 : -1;
  }
  if (next >= 0x20 && next <= 0x2f) {
    let j = i + 1;
    while (j < s.length && s.charCodeAt(j) >= 0x20 && s.charCodeAt(j) <= 0x2f) j++;
    if (j >= s.length) {
      return -1;
    }
    return s.charCodeAt(j) >= 0x30 && s.charCodeAt(j) <= 0x7e ? j + 1 - i : 0;
  }
  return next >= 0x30 && next <= 0x7e ? 2 : 0;
}

/** Code points drawn on the previous cell: combining marks, joiners, selectors, skin tones. */
function isZeroWidth(cp: number): boolean {
  return (
    (cp >= 0x300 && cp <= 0x36f) ||
    (cp >= 0x483 && cp <= 0x489) ||
    (cp >= 0x591 && cp <= 0x5bd) ||
    (cp >= 0x610 && cp <= 0x61a) ||
    (cp >= 0x64b && cp <= 0x65f) ||
    (cp >= 0x1ab0 && cp <= 0x1aff) ||
    (cp >= 0x1dc0 && cp <= 0x1dff) ||
    (cp >= 0x200b && cp <= 0x200f) ||
    (cp >= 0x20d0 && cp <= 0x20ff) ||
    (cp >= 0xfe00 && cp <= 0xfe0f) ||
    (cp >= 0xfe20 && cp <= 0xfe2f) ||
    (cp >= 0x1f3fb && cp <= 0x1f3ff) ||
    (cp >= 0xe0020 && cp <= 0xe007f) ||
    (cp >= 0xe0100 && cp <= 0xe01ef)
  );
}

/** East Asian wide and emoji code points: two cells. */
function isWide(cp: number): boolean {
  return (
    (cp >= 0x1100 && cp <= 0x115f) ||
    (cp >= 0x2e80 && cp <= 0x303e) ||
    (cp >= 0x3041 && cp <= 0x33ff) ||
    (cp >= 0x3400 && cp <= 0x4dbf) ||
    (cp >= 0x4e00 && cp <= 0x9fff) ||
    (cp >= 0xa000 && cp <= 0xa4cf) ||
    (cp >= 0xac00 && cp <= 0xd7a3) ||
    (cp >= 0xf900 && cp <= 0xfaff) ||
    (cp >= 0xfe30 && cp <= 0xfe4f) ||
    (cp >= 0xff00 && cp <= 0xff60) ||
    (cp >= 0xffe0 && cp <= 0xffe6) ||
    (cp >= 0x1f300 && cp <= 0x1f64f) ||
    (cp >= 0x1f900 && cp <= 0x1f9ff) ||
    (cp >= 0x20000 && cp <= 0x3fffd)
  );
}

function newLine(): AnsiLine {
  return { chars: [], styles: [], version: 0 };
}

/** See the module docs. */
export class AnsiScreen {
  readonly lines: AnsiLine[] = [newLine()];
  readonly styles: AnsiStyle[] = [PLAIN];
  /** Per chunk of `ANSI_CHUNK` lines, bumped when one of its lines changes. */
  readonly chunkVersions: number[] = [0];
  readonly #styleIds = new Map<string, number>([[styleKey(PLAIN), 0]]);
  #row = 0;
  #col = 0;
  #fg: AnsiColor | null = null;
  #bg: AnsiColor | null = null;
  #flags = 0;
  #link = "";
  #style = 0;
  /** The unfinished tail of the last feed (a split escape or surrogate pair). */
  #pending = "";
  /** The last code point was a zero-width joiner: the next one joins the same cell. */
  #join = false;

  /** Feeds more output. */
  feed(chunk: string): void {
    const s = this.#pending + chunk;
    this.#pending = "";
    let i = 0;
    while (i < s.length) {
      const code = s.charCodeAt(i);
      if (code >= 0x20 && code < 0x7f) {
        this.#join = false;
        this.#put(s[i] as string, 1);
        i++;
        continue;
      }
      if (code === 0x1b) {
        const length = escapeLength(s, i);
        if (length < 0) {
          this.#pending = s.slice(i);
          return;
        }
        if (length === 0) {
          i++;
          continue;
        }
        this.#escape(s, i, length);
        i += length;
        continue;
      }
      if (code === 0x0a) {
        this.#row++;
        this.#col = 0;
        this.#line();
      } else if (code === 0x0d) {
        this.#col = 0;
      } else if (code === 0x08) {
        this.#col = Math.max(0, this.#col - 1);
      } else if (code === 0x09) {
        this.#put("\t", 1);
      } else if (code >= 0xd800 && code <= 0xdbff && i + 1 >= s.length) {
        this.#pending = s.slice(i);
        return;
      } else if (code > 0x9f) {
        const cp = s.codePointAt(i) as number;
        const ch = String.fromCodePoint(cp);
        if (this.#join || isZeroWidth(cp)) {
          this.#join = cp === 0x200d;
          this.#attach(ch);
        } else {
          this.#put(ch, isWide(cp) ? 2 : 1);
        }
        i += ch.length;
        continue;
      }
      i++;
    }
  }

  /** Lines with output: trailing empty lines (a final newline) left out. */
  lineCount(): number {
    let n = this.lines.length;
    while (n > 0 && (this.lines[n - 1] as AnsiLine).chars.length === 0) n--;
    return n;
  }

  /** Line `index` as styled runs, plain trailing blanks left out. */
  runs(index: number): AnsiRun[] {
    const line = this.lines[index];
    if (!line) {
      return [];
    }
    const { chars, styles } = line;
    let end = chars.length;
    while (end > 0 && styles[end - 1] === 0 && (chars[end - 1] === " " || chars[end - 1] === "")) {
      end--;
    }
    const runs: AnsiRun[] = [];
    let current: AnsiRun | undefined;
    for (let k = 0; k < end; k++) {
      const style = styles[k] as number;
      if (current?.style !== style) {
        current = { text: "", style };
        runs.push(current);
      }
      current.text += chars[k];
    }
    return runs;
  }

  /** Line `index` as plain text. */
  text(index: number): string {
    return this.runs(index)
      .map((run) => run.text)
      .join("");
  }

  #line(): AnsiLine {
    while (this.lines.length <= this.#row) {
      this.lines.push(newLine());
      if (Math.floor((this.lines.length - 1) / ANSI_CHUNK) >= this.chunkVersions.length) {
        this.chunkVersions.push(0);
      }
    }
    return this.lines[this.#row] as AnsiLine;
  }

  #touch(row: number, line: AnsiLine): void {
    line.version++;
    const chunk = Math.floor(row / ANSI_CHUNK);
    this.chunkVersions[chunk] = (this.chunkVersions[chunk] ?? 0) + 1;
  }

  #put(ch: string, width: number): void {
    const line = this.#line();
    const { chars, styles } = line;
    const col = this.#col;
    while (chars.length < col) {
      chars.push(" ");
      styles.push(0);
    }
    // Overwriting half of a wide character blanks its other half.
    if (chars[col] === "" && col > 0) {
      chars[col - 1] = " ";
    }
    for (let k = col + width; chars[k] === ""; k++) {
      chars[k] = " ";
    }
    chars[col] = ch;
    styles[col] = this.#style;
    if (width === 2) {
      chars[col + 1] = "";
      styles[col + 1] = this.#style;
    }
    this.#col = col + width;
    this.#touch(this.#row, line);
  }

  /** Adds a zero-width code point to the cell before the cursor. */
  #attach(ch: string): void {
    const line = this.#line();
    let k = this.#col - 1;
    while (k > 0 && line.chars[k] === "") k--;
    if (k < 0 || k >= line.chars.length) {
      return;
    }
    line.chars[k] += ch;
    this.#touch(this.#row, line);
  }

  #escape(s: string, i: number, length: number): void {
    const kind = s[i + 1];
    if (kind === "[") {
      this.#csi(s.slice(i + 2, i + length - 1), s.charCodeAt(i + length - 1));
    } else if (kind === "]" && s.startsWith("8;", i + 2)) {
      const end = s[i + length - 1] === "\x07" ? length - 1 : length - 2;
      const body = s.slice(i + 4, i + end);
      const semi = body.indexOf(";");
      this.#link = semi === -1 ? "" : body.slice(semi + 1);
      this.#restyle();
    }
  }

  #csi(params: string, final: number): void {
    if (final < 0x40 || final > 0x7e) {
      return;
    }
    // Private (`?25h`) and intermediate-byte sequences address modes this screen has none of.
    if (/^[<=>?]/.test(params) || /[\x20-\x2f]/.test(params)) {
      return;
    }
    if (final === 0x6d) {
      this.#sgr(params);
      return;
    }
    const n = Number.parseInt(params, 10);
    const count = Number.isNaN(n) || n === 0 ? 1 : n;
    const mode = Number.isNaN(n) ? 0 : n;
    const line = this.#line();
    const { chars, styles } = line;
    const col = this.#col;
    switch (String.fromCharCode(final)) {
      case "K":
        if (mode === 0) {
          chars.length = Math.min(chars.length, col);
          styles.length = chars.length;
        } else if (mode === 1) {
          for (let k = 0; k <= col && k < chars.length; k++) {
            chars[k] = " ";
            styles[k] = 0;
          }
        } else {
          chars.length = 0;
          styles.length = 0;
        }
        this.#touch(this.#row, line);
        break;
      case "J":
        if (mode === 0) {
          chars.length = Math.min(chars.length, col);
          styles.length = chars.length;
          this.#touch(this.#row, line);
          for (let row = this.#row + 1; row < this.lines.length; row++) {
            const below = this.lines[row] as AnsiLine;
            below.chars.length = 0;
            below.styles.length = 0;
            this.#touch(row, below);
          }
        }
        break;
      case "X":
        for (let k = col; k < col + count && k < chars.length; k++) {
          chars[k] = " ";
          styles[k] = 0;
        }
        this.#touch(this.#row, line);
        break;
      case "P":
        chars.splice(col, count);
        styles.splice(col, count);
        this.#touch(this.#row, line);
        break;
      case "@":
        if (col < chars.length) {
          chars.splice(col, 0, ...Array<string>(count).fill(" "));
          styles.splice(col, 0, ...Array<number>(count).fill(0));
          this.#touch(this.#row, line);
        }
        break;
      case "A":
        this.#row = Math.max(0, this.#row - count);
        break;
      case "B":
        this.#row += count;
        this.#line();
        break;
      case "C":
        this.#col += count;
        break;
      case "D":
        this.#col = Math.max(0, col - count);
        break;
      case "G":
        this.#col = count - 1;
        break;
      case "E":
        this.#row += count;
        this.#col = 0;
        this.#line();
        break;
      case "F":
        this.#row = Math.max(0, this.#row - count);
        this.#col = 0;
        break;
    }
  }

  #sgr(params: string): void {
    const parts = params === "" ? ["0"] : params.split(";");
    for (let k = 0; k < parts.length; k++) {
      const sub = (parts[k] as string).split(":");
      const n = sub[0] === "" ? 0 : Number(sub[0]);
      if (n === 38 || n === 48 || n === 58) {
        let color: AnsiColor | null = null;
        const take = (values: Array<string | undefined>, at: number): AnsiColor | null => {
          if (values[at] === "5") {
            const index = Number(values[at + 1]);
            return Number.isInteger(index) && index >= 0 && index < 256 ? index : null;
          }
          if (values[at] === "2") {
            // Colon form may carry a colour-space id: 38:2:<id>:r:g:b.
            const rgb =
              values === sub && sub.length >= at + 5
                ? sub.slice(at + 2, at + 5)
                : values.slice(at + 1, at + 4);
            const hex = rgb.map((value) => {
              const v = Number(value);
              return Number.isInteger(v) && v >= 0 && v < 256
                ? v.toString(16).padStart(2, "0")
                : null;
            });
            return hex.length === 3 && hex.every((v) => v !== null) ? `#${hex.join("")}` : null;
          }
          return null;
        };
        if (sub.length > 1) {
          color = take(sub, 1);
        } else {
          color = take(parts, k + 1);
          k += parts[k + 1] === "5" ? 2 : parts[k + 1] === "2" ? 4 : 0;
        }
        if (n === 38) this.#fg = color;
        else if (n === 48) this.#bg = color;
        continue;
      }
      if (n === 0) {
        this.#fg = null;
        this.#bg = null;
        this.#flags = 0;
      } else if (n === 1) this.#flags |= BOLD;
      else if (n === 2) this.#flags |= DIM;
      else if (n === 3) this.#flags |= ITALIC;
      else if (n === 4) {
        this.#flags = sub[1] === "0" ? this.#flags & ~UNDERLINE : this.#flags | UNDERLINE;
      } else if (n === 7) this.#flags |= INVERSE;
      else if (n === 8) this.#flags |= HIDDEN;
      else if (n === 9) this.#flags |= STRIKE;
      else if (n === 21) this.#flags |= UNDERLINE;
      else if (n === 22) this.#flags &= ~(BOLD | DIM);
      else if (n === 23) this.#flags &= ~ITALIC;
      else if (n === 24) this.#flags &= ~UNDERLINE;
      else if (n === 27) this.#flags &= ~INVERSE;
      else if (n === 28) this.#flags &= ~HIDDEN;
      else if (n === 29) this.#flags &= ~STRIKE;
      else if (n === 53) this.#flags |= OVERLINE;
      else if (n === 55) this.#flags &= ~OVERLINE;
      else if (n >= 30 && n <= 37) this.#fg = n - 30;
      else if (n === 39) this.#fg = null;
      else if (n >= 40 && n <= 47) this.#bg = n - 40;
      else if (n === 49) this.#bg = null;
      else if (n >= 90 && n <= 97) this.#fg = n - 82;
      else if (n >= 100 && n <= 107) this.#bg = n - 92;
    }
    this.#restyle();
  }

  #restyle(): void {
    const style: AnsiStyle = { fg: this.#fg, bg: this.#bg, flags: this.#flags, link: this.#link };
    const key = styleKey(style);
    let id = this.#styleIds.get(key);
    if (id === undefined) {
      id = this.styles.length;
      this.styles.push(style);
      this.#styleIds.set(key, id);
    }
    this.#style = id;
  }
}
