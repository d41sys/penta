import { FitAddon } from "@xterm/addon-fit";
import { type ITerminalOptions, type ITheme, Terminal } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import { TspSession } from "../tsp/session";
import { getTspViewSettings } from "../tsp/settings";
import { ompTheme } from "../tsp/theme/ompTheme";
import {
  type AppearanceConfig,
  DEFAULT_APPEARANCE,
  type OptionAsMeta,
  PENTA_PALETTE,
  resolveAccentHex,
  terminalFontStack,
} from "./appearance";
import { invokeNative, isTauriRuntime, listenNative } from "./ipc";
import { ensureTerminalFont } from "./terminalFonts";
import type { PtyEnsurePayload, PtyOutputEvent, ThemeMode } from "./types";

const TERN_DARK_XTERM: ITheme = {
  background: "#151820",
  foreground: "#c8cad0",
  cursor: "#1ba6e0",
  cursorAccent: "#151820",
  selectionBackground: "rgba(27, 166, 224, 0.24)",
  black: "#151820",
  red: "#e5484d",
  green: "#3fcf6e",
  yellow: "#e8a33d",
  blue: "#1ba6e0",
  magenta: "#8e5cf7",
  cyan: "#1ba6e0",
  white: "#c8cad0",
  brightBlack: "#5f646e",
  brightRed: "#f0524f",
  brightGreen: "#34c174",
  brightYellow: "#e8a33d",
  brightBlue: "#38bdf8",
  brightMagenta: "#a78bfa",
  brightCyan: "#38bdf8",
  brightWhite: "#eef0f3",
};

const TERN_LIGHT_XTERM: ITheme = {
  background: "#ffffff",
  foreground: "#1e293b",
  cursor: "#0284c7",
  cursorAccent: "#ffffff",
  selectionBackground: "rgba(2, 132, 199, 0.16)",
  black: "#0f172a",
  red: "#dc2626",
  green: "#15803d",
  yellow: "#b45309",
  blue: "#0284c7",
  magenta: "#7c3aed",
  cyan: "#0e7490",
  white: "#475569",
  brightBlack: "#64748b",
  brightRed: "#ef4444",
  brightGreen: "#16a34a",
  brightYellow: "#d97706",
  brightBlue: "#0ea5e9",
  brightMagenta: "#9333ea",
  brightCyan: "#0891b2",
  brightWhite: "#0f172a",
};

interface PooledTerminal {
  sessionId: string;
  hostEl: HTMLDivElement;
  term: Terminal;
  fit: FitAddon;
  previewLine: string;
  sawFirstPrompt: boolean;
  initRafId: number | null;
  unlisten: (() => void) | null;
  dataDispose: () => void;
  disposed: boolean;
  /** Program surfaces drawn over the grid while a TSP program runs. */
  tsp: TspSession;
  /** Pty output in arrival order: ingesting a chunk may wait on a reply to the program. */
  output: Promise<void>;
  /** Writes to the pty in call order, so replies and events keep their order with keys. */
  writes: Promise<void>;
  /** Stops watching for a program that dies with its surfaces still open. */
  stopExitWatch: () => void;
}

/** Queues `data` for the pty after every earlier write; resolves once it is written. */
function writePty(entry: PooledTerminal, data: string): Promise<void> {
  const write = entry.writes.then(() =>
    invokeNative("pty_write", { sessionId: entry.sessionId, data }).then(
      () => undefined,
      () => undefined,
    ),
  );
  entry.writes = write;
  return write;
}

/** Cell size in CSS pixels from the rendered grid, null before the first render. */
function cellSize(entry: PooledTerminal): { w: number; h: number } | null {
  const screen = entry.hostEl.querySelector<HTMLElement>(".xterm-screen");
  if (!screen || entry.term.cols < 1 || entry.term.rows < 1) {
    return null;
  }
  const w = screen.clientWidth / entry.term.cols;
  const h = screen.clientHeight / entry.term.rows;
  return w > 0 && h > 0 ? { w: Math.round(w * 100) / 100, h: Math.round(h * 100) / 100 } : null;
}

function prefersReducedMotion(): boolean {
  return (
    typeof window !== "undefined" &&
    window.matchMedia?.("(prefers-reduced-motion: reduce)").matches === true
  );
}

const ESC = String.fromCharCode(0x1b);
const BEL = String.fromCharCode(0x07);
const C1_CSI = String.fromCharCode(0x9b);
const C1_ST = String.fromCharCode(0x9c);
const C1_OSC = String.fromCharCode(0x9d);
const RE_CLEAR_THEN_NL = new RegExp(`(${ESC}\\[[0-9;?]*J)(?:\\r?\\n)+`);
const RE_OSC = new RegExp(`${ESC}\\][^${BEL}${ESC}]*(?:${BEL}|${ESC}\\\\)`, "g");
const RE_C1_OSC = new RegExp(
  `${C1_OSC}[^${BEL}${C1_ST}${ESC}]*(?:${BEL}|${C1_ST}|${ESC}\\\\)`,
  "g",
);
const RE_CSI = new RegExp(`${ESC}\\[[0-9;?]*[ -/]*[@-~]`, "g");
const RE_C1_CSI = new RegExp(`${C1_CSI}[0-9;?]*[ -/]*[@-~]`, "g");
const RE_DCS = new RegExp(`${ESC}[PX^_][^${ESC}${BEL}]*(?:${ESC}\\\\|${BEL})`, "g");
const RE_BARE_ESC = new RegExp(ESC, "g");

/**
 * Sanitize untrusted text before pasting or submitting to a PTY:
 * - Strips ANSI OSC, CSI, DCS/PM/APC/SOS (7-bit and 8-bit) and bare ESC bytes.
 * - Strips NUL, C0 control chars (except CR/LF), DEL (0x7f), and C1 controls (0x80-0x9f).
 * - Collapses embedded CR/LF runs into single spaces and trims outer line breaks so pasted text
 *   cannot inject multi-line commands or spoof terminal output.
 */
export function sanitizeTerminalPaste(raw: string): string {
  const withoutEsc = raw
    .replace(RE_OSC, "")
    .replace(RE_C1_OSC, "")
    .replace(RE_CSI, "")
    .replace(RE_C1_CSI, "")
    .replace(RE_DCS, "")
    .replace(RE_BARE_ESC, "");

  let filtered = "";
  for (let i = 0; i < withoutEsc.length; i += 1) {
    const code = withoutEsc.charCodeAt(i);
    const isLineBreak = code === 0x0a || code === 0x0d;
    const isControl =
      (code <= 0x1f && !isLineBreak) || code === 0x7f || (code >= 0x80 && code <= 0x9f);
    if (!isControl) {
      filtered += withoutEsc[i];
    }
  }

  return filtered.replace(/^[\r\n]+|[\r\n]+$/g, "").replace(/[\r\n]+/g, " ");
}

/**
 * Attach a `pty://output` listener while closing the race where `disposeTerminal`
 * runs before `listenNative` resolves: if disposed mid-await, immediately unlisten.
 */
export async function bindTerminalOutputListener(
  entry: Pick<PooledTerminal, "disposed" | "unlisten">,
  subscribe: () => Promise<() => void>,
): Promise<boolean> {
  const unlisten = await subscribe();
  if (entry.disposed) {
    unlisten();
    return false;
  }
  entry.unlisten?.();
  entry.unlisten = unlisten;
  return true;
}

/**
 * Guarantee fresh terminals start at exact (row 0, col 0):
 * - Suppress zsh PROMPT_SP partial-line padding (`%   ...\r \r`) that wraps to row 1 on font load.
 * - Strip any leading blank line emitted before the very first prompt and home cursor (`\x1b[H\x1b[2J`).
 * - Once the first visible prompt has printed, all subsequent output passes through untouched.
 */
function stripInitialLeadingBlankLine(data: string): { out: string; sawContent: boolean } {
  let out = data.replace(RE_CLEAR_THEN_NL, "$1");
  out = out.replace(/^(?:\r?\n)+/, "");
  const stripped = out
    .replace(RE_OSC, "")
    .replace(RE_CSI, "")
    .replace(/% +\r ?\r/g, "")
    .trim();
  if (stripped.length === 0) {
    // Keep invisible OSC metadata (title/cwd) but drop PROMPT_SP spaces that can wrap row 0
    const oscOnly = (out.match(RE_OSC) ?? []).join("");
    return { out: oscOnly, sawContent: false };
  }
  // Home cursor to row 0 col 0 right before the first prompt content
  return { out: `${ESC}[H${ESC}[2J${out}`, sawContent: true };
}

const pool = new Map<string, PooledTerminal>();
/** The appearance every terminal draws with, and the light or dark theme it resolved to. */
let currentAppearance: AppearanceConfig = DEFAULT_APPEARANCE;
let currentTheme: ThemeMode = "dark";
/** The font family terminals render with: the requested one once it has loaded, else built-in. */
let currentTermFontFamily = "";
let requestedTermFontFamily = "";

/** The app's `--font-mono` stack (Geist Mono), the fallback after a chosen terminal font. */
function builtInMonoFont(): string {
  return (
    getComputedStyle(document.documentElement).getPropertyValue("--font-mono").trim() ||
    "ui-monospace, Menlo, monospace"
  );
}
let currentMeta = { proxyAddr: null as string | null, labBaseUrl: null as string | null };

const ANSI_KEYS = [
  "black",
  "red",
  "green",
  "yellow",
  "blue",
  "magenta",
  "cyan",
  "white",
  "brightBlack",
  "brightRed",
  "brightGreen",
  "brightYellow",
  "brightBlue",
  "brightMagenta",
  "brightCyan",
  "brightWhite",
] as const satisfies ReadonlyArray<keyof ITheme>;

/**
 * Penta's palette with the accent as cursor, or an omp palette (its terminal background,
 * foreground and 16 ANSI colours, its accent as cursor and selection).
 */
function terminalPalette(): ITheme {
  const dark = currentTheme === "dark";
  const base = dark ? TERN_DARK_XTERM : TERN_LIGHT_XTERM;
  if (currentAppearance.termPalette === PENTA_PALETTE) {
    return { ...base, cursor: resolveAccentHex(currentAppearance.accent, currentTheme) };
  }
  const omp = ompTheme(currentAppearance.termPalette, dark);
  const background = omp.terminal.background ?? base.background;
  const accent = omp.variables.accent || base.cursor;
  const palette: ITheme = {
    ...base,
    background,
    foreground: omp.terminal.foreground ?? base.foreground,
    cursor: accent,
    cursorAccent: background,
    selectionBackground:
      accent && /^#[0-9a-f]{6}$/i.test(accent) ? `${accent}40` : base.selectionBackground,
  };
  omp.terminal.ansi?.forEach((color, index) => {
    const key = ANSI_KEYS[index];
    if (key) {
      palette[key] = color;
    }
  });
  return palette;
}

/** Whether Option acts as Meta while the Option key at `location` (0 when none) is held. */
function optionIsMeta(mode: OptionAsMeta, location: number): boolean {
  return (
    mode === "both" ||
    (mode === "left" && location === KeyboardEvent.DOM_KEY_LOCATION_LEFT) ||
    (mode === "right" && location === KeyboardEvent.DOM_KEY_LOCATION_RIGHT)
  );
}

function terminalOptions(): ITerminalOptions {
  const a = currentAppearance;
  return {
    cursorBlink: a.cursorBlink,
    cursorStyle: a.cursorStyle,
    cursorWidth: a.cursorWidth,
    cursorInactiveStyle: a.cursorInactiveStyle,
    fontFamily: terminalFontStack(currentTermFontFamily, builtInMonoFont()),
    fontSize: a.termFontSize,
    fontWeight: a.termFontWeight,
    fontWeightBold: a.termFontWeightBold,
    lineHeight: a.termLineHeight,
    letterSpacing: a.termLetterSpacing,
    scrollback: a.termScrollback,
    scrollSensitivity: a.scrollSpeed / 100,
    smoothScrollDuration: a.smoothScroll ? 80 : 0,
    minimumContrastRatio: a.termMinContrast,
    drawBoldTextInBrightColors: a.termBoldAsBright,
    macOptionIsMeta: optionIsMeta(a.optionAsMeta, 0),
    theme: terminalPalette(),
  };
}

/** Options that change the cell size, so a terminal must refit after they change. */
const METRIC_OPTIONS = [
  "fontFamily",
  "fontSize",
  "fontWeight",
  "fontWeightBold",
  "lineHeight",
  "letterSpacing",
] as const satisfies ReadonlyArray<keyof ITerminalOptions>;

/**
 * Applies `options`, the padding (on xterm's own element, which FitAddon subtracts and whose
 * viewport paints it in the palette background) and the scrollbar mode; true when cells resized.
 */
function styleTerminal(term: Terminal, hostEl: HTMLDivElement, options: ITerminalOptions): boolean {
  const padding = `${currentAppearance.termPadding}px`;
  const style = term.element?.style;
  const resized =
    style?.padding !== padding || METRIC_OPTIONS.some((key) => term.options[key] !== options[key]);
  term.options = options;
  if (style) {
    style.padding = padding;
  }
  if (hostEl.dataset.scrollbar !== currentAppearance.scrollbar) {
    hostEl.dataset.scrollbar = currentAppearance.scrollbar;
    // WebKit keeps a scrollbar's kind (system or ::-webkit-scrollbar) until overflow changes.
    const viewport = hostEl.querySelector<HTMLElement>(".xterm-viewport");
    if (viewport) {
      viewport.style.overflowY = "hidden";
      void viewport.offsetWidth;
      viewport.style.overflowY = "";
    }
  }
  return resized;
}

/** Text over this many characters asks before it is pasted. */
const LARGE_PASTE = 5000;

export type PasteRisk = "control-codes" | "multi-line" | "large";

/**
 * Why pasting `text` needs a confirmation, or null. Control codes (Escape and other C0/C1
 * controls besides tab and line breaks) could drive the program; line breaks run commands
 * unless the program turned on bracketed paste.
 */
export function pasteRisk(text: string, bracketed: boolean): PasteRisk | null {
  let lineBreak = false;
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code === 0x0a || code === 0x0d) {
      lineBreak = true;
    } else if ((code < 0x20 && code !== 0x09) || (code >= 0x7f && code <= 0x9f)) {
      return "control-codes";
    }
  }
  if (lineBreak && !bracketed) {
    return "multi-line";
  }
  return text.length > LARGE_PASTE ? "large" : null;
}

const PASTE_WARNINGS: Record<PasteRisk, string> = {
  "control-codes":
    "The clipboard holds control characters (such as Escape) that the program would read as keys.",
  "multi-line": "The clipboard holds several lines; each line break runs the line before it.",
  large: "The clipboard holds a large amount of text.",
};

/** Whether `text` may be pasted into `term`: safe, confirmation off, or confirmed by the user. */
function confirmPaste(term: Terminal, text: string): boolean {
  const risk = currentAppearance.pasteConfirm
    ? pasteRisk(text, term.modes.bracketedPasteMode)
    : null;
  return risk === null || window.confirm(`${PASTE_WARNINGS[risk]}\n\nPaste it anyway?`);
}

function ringVisualBell(hostEl: HTMLDivElement): void {
  hostEl.removeAttribute("data-bell");
  // Restart the flash animation when bells come in quick succession.
  void hostEl.offsetWidth;
  hostEl.dataset.bell = "";
}

/** A terminal in its own host element, drawn and behaving per the current appearance. */
function createStyledTerminal(): { hostEl: HTMLDivElement; term: Terminal; fit: FitAddon } {
  const hostEl = document.createElement("div");
  hostEl.className = "penta-term";
  const options = terminalOptions();
  const term = new Terminal({ cols: 100, rows: 26, convertEol: false, ...options });
  const fit = new FitAddon();
  term.loadAddon(fit);
  term.open(hostEl);
  styleTerminal(term, hostEl, options);

  // Option as Meta per side: only the Alt keydown itself says which Option key is held. Capture
  // listeners run before xterm.js reads the key, and leave its custom key handler to TSP fields.
  let altLocation = 0;
  const trackOption = (event: KeyboardEvent) => {
    if (event.key === "Alt") {
      altLocation = event.type === "keydown" ? event.location : 0;
    }
    const meta = optionIsMeta(currentAppearance.optionAsMeta, altLocation);
    if (term.options.macOptionIsMeta !== meta) {
      term.options.macOptionIsMeta = meta;
    }
  };
  hostEl.addEventListener("keydown", trackOption, true);
  hostEl.addEventListener("keyup", trackOption, true);
  term.onBell(() => {
    if (currentAppearance.visualBell) {
      ringVisualBell(hostEl);
    }
  });
  hostEl.addEventListener("animationend", () => hostEl.removeAttribute("data-bell"));
  // xterm.js finishes a selection on the document's mouseup; this listener runs after its own.
  hostEl.addEventListener("mousedown", () => {
    document.addEventListener(
      "mouseup",
      () => {
        if (currentAppearance.copyOnSelect && term.hasSelection()) {
          void navigator.clipboard?.writeText(term.getSelection()).catch(() => {});
        }
      },
      { once: true },
    );
  });
  hostEl.addEventListener(
    "paste",
    (event) => {
      const text = event.clipboardData?.getData("text/plain");
      if (text && !confirmPaste(term, text)) {
        event.preventDefault();
        event.stopPropagation();
      }
    },
    true,
  );
  return { hostEl, term, fit };
}

export function setTerminalPoolMeta(proxyAddr: string | null, labBaseUrl: string | null): void {
  currentMeta = { proxyAddr, labBaseUrl };
}

/** Draws every terminal with `appearance`; `theme` is the light or dark theme it resolved to. */
export function setTerminalPoolAppearance(appearance: AppearanceConfig, theme: ThemeMode): void {
  currentAppearance = appearance;
  currentTheme = theme;
  if (appearance.termFontFamily !== requestedTermFontFamily) {
    const requested = appearance.termFontFamily;
    requestedTermFontFamily = requested;
    void ensureTerminalFont(requested).then((ok) => {
      if (requestedTermFontFamily !== requested) return;
      currentTermFontFamily = ok ? requested : "";
      applyPoolAppearance();
    });
  }
  applyPoolAppearance();
}

/** Preview terminals in Settings: drawn like the pool's, never attached to a pty. */
const previews = new Set<{ hostEl: HTMLDivElement; term: Terminal; fit: FitAddon }>();

function applyPoolAppearance(): void {
  const options = terminalOptions();
  for (const entry of pool.values()) {
    if (entry.disposed) {
      continue;
    }
    if (styleTerminal(entry.term, entry.hostEl, options)) {
      fitTerminal(entry.sessionId);
    }
    entry.tsp.themeChanged();
  }
  for (const preview of previews) {
    if (styleTerminal(preview.term, preview.hostEl, options)) {
      preview.fit.fit();
    }
  }
}

const PREVIEW_TEXT = [
  "\x1b[90m╭─\x1b[0m \x1b[1;34m~/penta\x1b[0m \x1b[90mon\x1b[0m \x1b[35m main\x1b[0m \x1b[33m[!?]\x1b[0m",
  "\x1b[90m╰─\x1b[36m❯\x1b[0m ls --color",
  "\x1b[1;34mapps\x1b[0m  \x1b[1;34mcrates\x1b[0m  \x1b[32mbuild.sh\x1b[0m  Cargo.toml  \x1b[35mlogo.svg\x1b[0m  README.md",
  "\x1b[1mbold\x1b[0m \x1b[3mitalic\x1b[0m \x1b[4munderline\x1b[0m \x1b[2mdim\x1b[0m \x1b[7m reverse \x1b[0m \x1b[1;31mbold red\x1b[0m \x1b[91mbright red\x1b[0m",
  `normal  ${[0, 1, 2, 3, 4, 5, 6, 7].map((i) => `\x1b[4${i}m   \x1b[0m`).join(" ")}`,
  `bright  ${[0, 1, 2, 3, 4, 5, 6, 7].map((i) => `\x1b[10${i}m   \x1b[0m`).join(" ")}`,
  "┌─────┬─────┐ 0O Il1| {}[] => != ✓ ✗ ⚠",
  "\x1b[90m╰─\x1b[36m❯\x1b[0m ",
].join("\r\n");

/** Mounts a sample terminal into `mount` that follows appearance changes; returns its unmount. */
export function mountTerminalPreview(mount: HTMLElement): () => void {
  const preview = createStyledTerminal();
  mount.appendChild(preview.hostEl);
  preview.term.write(PREVIEW_TEXT);
  previews.add(preview);
  const refit = () => {
    if (preview.hostEl.isConnected) {
      preview.fit.fit();
    }
  };
  refit();
  void document.fonts?.ready.then(refit);
  const ro = new ResizeObserver(refit);
  ro.observe(mount);
  return () => {
    ro.disconnect();
    previews.delete(preview);
    preview.term.dispose();
    preview.hostEl.remove();
  };
}

export function getOrCreateTerminal(sessionId: string): PooledTerminal {
  const existing = pool.get(sessionId);
  if (existing && !existing.disposed) {
    return existing;
  }

  const { hostEl, term, fit } = createStyledTerminal();
  const entry: PooledTerminal = {
    sessionId,
    hostEl,
    term,
    fit,
    previewLine: "",
    sawFirstPrompt: false,
    initRafId: null,
    unlisten: null,
    dataDispose: () => {},
    disposed: false,
    tsp: new TspSession({
      write: (data) => writePty(entry, data),
      cols: () => term.cols,
      cell: () => cellSize(entry),
      fontSize: () => currentAppearance.termFontSize,
      dark: () => currentTheme === "dark",
      reduceMotion: prefersReducedMotion,
      enabled: () => getTspViewSettings().enabled,
    }),
    output: Promise.resolve(),
    writes: Promise.resolve(),
    stopExitWatch: () => {},
  };
  entry.stopExitWatch = watchProgramExit(entry);

  /** Grid text after TSP is split out; trims the shell's first blank line before its prompt. */
  const writeGrid = (data: string) => {
    if (entry.sawFirstPrompt) {
      term.write(data);
      return;
    }
    const cleaned = stripInitialLeadingBlankLine(data);
    if (cleaned.sawContent) {
      entry.sawFirstPrompt = true;
    }
    if (cleaned.out) {
      term.write(cleaned.out);
    }
  };
  const ingest = (data: string, replay: boolean) => {
    entry.output = entry.output.then(() =>
      entry.disposed ? undefined : entry.tsp.ingest(data, writeGrid, replay),
    );
  };

  if (typeof document !== "undefined" && document.fonts?.ready) {
    void document.fonts.ready
      .then(() => {
        if (!entry.disposed) {
          fitTerminal(sessionId);
        }
      })
      .catch(() => {});
  }

  const sub = term.onData((data) => {
    if (isTauriRuntime()) {
      void writePty(entry, data);
      return;
    }
    if (data === "\r") {
      const cmd = entry.previewLine.trim();
      entry.previewLine = "";
      term.write("\r\n");
      if (cmd === "clear") {
        term.clear();
      } else if (cmd === "help") {
        term.write(
          "Commands: help, status, clear  (live native OS shell runs inside Penta.app)\r\n",
        );
      } else if (cmd === "status") {
        term.write(
          `session=${sessionId} proxy=${currentMeta.proxyAddr ?? "off"} lab=${currentMeta.labBaseUrl ?? "stopped"}\r\n`,
        );
      } else if (cmd.length > 0) {
        term.write(`preview: '${cmd}' (native PTY runs inside Penta.app)\r\n`);
      }
      term.write("\x1b[38;2;27;166;224m❯\x1b[0m ");
    } else if (data === "\u007f" || data === "\b") {
      if (entry.previewLine.length > 0) {
        entry.previewLine = entry.previewLine.slice(0, -1);
        term.write("\b \b");
      }
    } else if (data === "\u0003") {
      entry.previewLine = "";
      term.write("^C\r\n\x1b[38;2;27;166;224m❯\x1b[0m ");
    } else if (data >= " ") {
      entry.previewLine += data;
      term.write(data);
    }
  });
  entry.dataDispose = () => sub.dispose();

  if (isTauriRuntime()) {
    // Wait one animation frame after mount so FitAddon measures real cols/rows before spawning PTY
    entry.initRafId = requestAnimationFrame(() => {
      entry.initRafId = null;
      if (entry.disposed) {
        return;
      }
      fitTerminal(sessionId);
      void (async () => {
        try {
          const attached = await bindTerminalOutputListener(entry, () =>
            listenNative<PtyOutputEvent>("pty://output", (payload) => {
              if (entry.disposed || payload.session_id !== sessionId) {
                return;
              }
              ingest(payload.data, false);
            }),
          );
          if (!attached || entry.disposed) {
            return;
          }
          const ensured = await invokeNative<PtyEnsurePayload>("pty_ensure", {
            sessionId,
            cols: term.cols,
            rows: term.rows,
          });
          if (!entry.disposed && ensured?.existed && ensured.replay_utf8) {
            entry.sawFirstPrompt = true;
            ingest(ensured.replay_utf8, true);
          }
          if (!entry.disposed) {
            fitTerminal(sessionId);
          }
        } catch (err) {
          if (!entry.disposed) {
            term.write(`\r\n[terminal IPC error: ${sanitizeTerminalPaste(String(err))}]\r\n`);
          }
        }
      })();
    });
  } else {
    term.write("\x1b[90m╭─ ~/penta  \x1b[32mon main\x1b[90m\x1b[0m\r\n");
    term.write("\x1b[38;2;27;166;224m❯\x1b[0m ");
  }

  pool.set(sessionId, entry);
  return entry;
}

export function fitTerminal(sessionId: string): void {
  const entry = pool.get(sessionId);
  if (!entry || entry.disposed) {
    return;
  }
  const el = entry.hostEl;
  if (!el.isConnected || el.clientWidth < 40 || el.clientHeight < 36) {
    return;
  }
  try {
    const dims = entry.fit.proposeDimensions();
    if (dims && dims.cols >= 20 && dims.rows >= 3) {
      if (entry.term.cols !== dims.cols || entry.term.rows !== dims.rows) {
        entry.term.resize(dims.cols, dims.rows);
        if (isTauriRuntime()) {
          void invokeNative("pty_resize", {
            sessionId,
            cols: dims.cols,
            rows: dims.rows,
          }).catch(() => {});
        }
      }
      entry.tsp.resized();
    }
  } catch {
    // Ignore transient fit while hidden
  }
}

/** The TSP session of a pooled terminal, for the surface view drawn over its grid. */
export function terminalTspSession(sessionId: string): TspSession | null {
  const entry = pool.get(sessionId);
  return entry && !entry.disposed ? entry.tsp : null;
}

/**
 * Replays a key pressed while focus sat elsewhere (a selection in a program surface) through the
 * terminal's own key handling, so it reaches the program encoded exactly as a typed key would.
 */
export function forwardKeyToTerminal(sessionId: string, event: KeyboardEvent): void {
  const entry = pool.get(sessionId);
  const textarea = entry?.term.textarea;
  if (!entry || entry.disposed || !textarea) {
    return;
  }
  event.preventDefault();
  entry.term.focus();
  const replay = new KeyboardEvent("keydown", {
    key: event.key,
    code: event.code,
    location: event.location,
    shiftKey: event.shiftKey,
    altKey: event.altKey,
    ctrlKey: event.ctrlKey,
    metaKey: event.metaKey,
    repeat: event.repeat,
    bubbles: true,
    cancelable: true,
  });
  // xterm.js reads the legacy keyCode, which the KeyboardEvent constructor cannot set.
  Object.defineProperty(replay, "keyCode", { value: event.keyCode });
  Object.defineProperty(replay, "which", { value: event.which });
  textarea.dispatchEvent(replay);
}

/** Pastes text as the terminal would (bracketed when the program asked for it), once confirmed. */
export function pasteIntoTerminal(sessionId: string, text: string): void {
  const entry = pool.get(sessionId);
  if (entry && !entry.disposed) {
    if (confirmPaste(entry.term, text)) {
      entry.term.paste(text);
    }
    entry.term.focus();
  }
}

/** Writes raw input to a terminal's pty in order with its other writes (keys, TSP events). */
export function writeTerminalInput(sessionId: string, data: string): void {
  const entry = pool.get(sessionId);
  if (entry && !entry.disposed && isTauriRuntime()) {
    void writePty(entry, data);
  }
}

export function focusTerminal(sessionId: string): void {
  const entry = pool.get(sessionId);
  if (entry && !entry.disposed) {
    entry.term.focus();
  }
}

export function clearTerminal(sessionId: string): void {
  const entry = pool.get(sessionId);
  if (entry && !entry.disposed) {
    entry.term.clear();
  }
}

export function getTerminalSelection(sessionId: string): string {
  const entry = pool.get(sessionId);
  if (!entry || entry.disposed) {
    return "";
  }
  return entry.term.getSelection();
}

export function pasteToTerminal(sessionId: string, command: string): void {
  const safe = sanitizeTerminalPaste(command);
  if (!safe) {
    return;
  }
  const entry = getOrCreateTerminal(sessionId);
  if (isTauriRuntime()) {
    void invokeNative("pty_paste_for_review", { sessionId, command: safe }).catch(() => {});
  } else {
    entry.previewLine += safe;
    entry.term.write(safe);
  }
  entry.term.focus();
}

export function sendLineToTerminal(sessionId: string, command: string): void {
  const safe = sanitizeTerminalPaste(command);
  if (!safe) {
    return;
  }
  const entry = getOrCreateTerminal(sessionId);
  if (isTauriRuntime()) {
    void invokeNative("pty_write", { sessionId, data: `${safe}\r` }).catch(() => {});
  } else {
    entry.previewLine += safe;
    entry.term.write(safe);
  }
  entry.term.focus();
}

export function disposeTerminal(sessionId: string): void {
  const entry = pool.get(sessionId);
  if (!entry) {
    return;
  }
  entry.disposed = true;
  if (entry.initRafId !== null) {
    cancelAnimationFrame(entry.initRafId);
    entry.initRafId = null;
  }
  entry.dataDispose();
  const unlisten = entry.unlisten;
  entry.unlisten = null;
  unlisten?.();
  entry.stopExitWatch();
  entry.tsp.dispose();
  entry.term.dispose();
  entry.hostEl.remove();
  pool.delete(sessionId);
  if (isTauriRuntime()) {
    void invokeNative("pty_close", { sessionId }).catch(() => {});
  }
}

// ─── TSP fields: the focused editor's keys and IME composition ───────────────────────────────

/** What the program-focused TSP field takes from its terminal's keyboard. */
interface TerminalFieldInput {
  /** A keydown the field handles itself (native editing, typeahead); true keeps it from the pty. */
  key(event: KeyboardEvent): boolean;
  /** The IME's marked text while it composes; null once it commits or cancels. */
  compose(preedit: string | null): void;
  /** The field's caret in viewport pixels, where the IME window should open. */
  caretRect(): DOMRect | null;
}

/** Fields registered per terminal; the last one (the newest focus) gets the input. */
const fieldInputs = new WeakMap<PooledTerminal, TerminalFieldInput[]>();

function topFieldInput(entry: PooledTerminal): TerminalFieldInput | undefined {
  return fieldInputs.get(entry)?.at(-1);
}

/** Moves xterm's textarea over the field's caret so the IME candidate window opens there. */
function placeImeAtField(entry: PooledTerminal): void {
  requestAnimationFrame(() => {
    const textarea = entry.term.textarea;
    const rect = topFieldInput(entry)?.caretRect();
    const box = textarea?.offsetParent?.getBoundingClientRect();
    if (!textarea || !rect || !box) {
      return;
    }
    textarea.style.left = `${rect.left - box.left}px`;
    textarea.style.top = `${rect.top - box.top}px`;
    textarea.style.height = `${rect.height}px`;
    textarea.style.lineHeight = `${rect.height}px`;
  });
}

function installFieldInput(entry: PooledTerminal): void {
  entry.term.attachCustomKeyEventHandler((event) => {
    if (event.type !== "keydown" || event.isComposing || event.keyCode === 229) {
      return true;
    }
    const field = topFieldInput(entry);
    if (field?.key(event)) {
      event.preventDefault();
      event.stopPropagation();
      return false;
    }
    return true;
  });
  const textarea = entry.term.textarea;
  if (!textarea) {
    return;
  }
  textarea.addEventListener("compositionstart", () => {
    topFieldInput(entry)?.compose("");
    placeImeAtField(entry);
  });
  textarea.addEventListener("compositionupdate", (event) => {
    topFieldInput(entry)?.compose(event.data);
    placeImeAtField(entry);
  });
  textarea.addEventListener("compositionend", () => {
    topFieldInput(entry)?.compose(null);
  });
}

/**
 * Routes the keyboard of the terminal that runs `session` to a focused TSP field until the
 * returned function detaches it. A no-op where no pooled terminal runs the session.
 */
export function attachTerminalFieldInput(
  session: TspSession,
  input: TerminalFieldInput,
): () => void {
  const entry = [...pool.values()].find((candidate) => candidate.tsp === session);
  if (!entry || entry.disposed) {
    return () => {};
  }
  let fields = fieldInputs.get(entry);
  if (!fields) {
    fields = [];
    fieldInputs.set(entry, fields);
    installFieldInput(entry);
  }
  const list = fields;
  list.push(input);
  return () => {
    const at = list.indexOf(input);
    if (at >= 0) {
      list.splice(at, 1);
    }
  };
}

// ── Surface anchors ──────────────────────────────────────────────────────────────────────────
/*
 * Inline and flow surfaces anchor at one grid row
 * (https://docs.stencil.so/tern/protocol/surfaces.html#anchoring-in-the-grid). A marker per anchor
 * follows that row as the grid scrolls and trims, and the surface view draws a kept or flow
 * surface as a block at its marker's row. (xterm decorations hide once their first row leaves the
 * viewport, which would drop a tall block whose top scrolled away, so the view positions blocks
 * itself.) A block reserves blank rows under its anchor while nothing was written there, so the
 * output after it starts below it; the grid holds that output until the view has measured it.
 */

/** The part of xterm's `IMarker` an anchor uses. */
interface GridMarker {
  readonly line: number;
  dispose(): void;
  onDispose(listener: () => void): unknown;
}

interface SurfaceAnchor {
  readonly marker: GridMarker;
  /** Blank rows under the anchor row the block reserves. */
  reserved: number;
  /** The cursor's column when the surface opened, and whether its row was ended then. */
  readonly fromX: number;
  readonly ended: boolean;
}

/** Where anchored blocks draw, in CSS pixels relative to the terminal's host element. */
export interface TerminalAnchorLayout {
  /** Each anchor's viewport row (negative above the viewport) and the rows its block may take. */
  readonly anchors: ReadonlyMap<string, { readonly row: number; readonly rows: number }>;
  readonly cellHeight: number;
  readonly top: number;
  readonly left: number;
  readonly width: number;
  readonly height: number;
  /** The alternate screen covers the main screen and its anchors. */
  readonly hidden: boolean;
}

interface AnchorState {
  readonly anchors: Map<string, SurfaceAnchor>;
  readonly listeners: Set<() => void>;
  readonly refresh: () => void;
  layout: TerminalAnchorLayout | null;
  layoutKey: string;
  /** Settles waiting on the views: a reservation then applies at once (the output waits for it). */
  settling: number;
  readonly inflight: Set<Promise<void>>;
}

/** Longest the grid holds output for the views to measure their blocks (a hidden pane never paints). */
const SETTLE_TIMEOUT_MS = 200;

const anchorStates = new WeakMap<PooledTerminal, AnchorState>();

function gridWrite(term: Terminal, data: string): Promise<void> {
  return new Promise<void>((resolve) => term.write(data, resolve));
}

function blankRow(term: Terminal, line: number): boolean {
  return (term.buffer.normal.getLine(line)?.translateToString(true) ?? "") === "";
}

function refreshAnchorLayout(entry: PooledTerminal, state: AnchorState): void {
  const screen = entry.hostEl.querySelector<HTMLElement>(".xterm-screen");
  const cell = cellSize(entry);
  let layout: TerminalAnchorLayout | null = null;
  let key = "";
  if (screen && cell && state.anchors.size > 0) {
    const host = entry.hostEl.getBoundingClientRect();
    const box = screen.getBoundingClientRect();
    const normal = entry.term.buffer.normal;
    const hidden = entry.term.buffer.active.type === "alternate";
    const anchors = new Map<string, { row: number; rows: number }>();
    key = `${box.top - host.top}:${box.left - host.left}:${box.width}:${box.height}:${cell.h}:${hidden}`;
    for (const [sf, anchor] of state.anchors) {
      if (anchor.marker.line >= 0) {
        const row = anchor.marker.line - normal.viewportY;
        anchors.set(sf, { row, rows: 1 + anchor.reserved });
        key += `|${sf}:${row}:${anchor.reserved}`;
      }
    }
    layout = {
      anchors,
      cellHeight: cell.h,
      top: box.top - host.top,
      left: box.left - host.left,
      width: box.width,
      height: box.height,
      hidden,
    };
  }
  if (key === state.layoutKey) {
    return;
  }
  state.layoutKey = key;
  state.layout = layout;
  for (const listener of [...state.listeners]) {
    listener();
  }
}

async function anchorSurface(entry: PooledTerminal, state: AnchorState, sf: string): Promise<void> {
  const { term } = entry;
  await gridWrite(term, "");
  const buffer = term.buffer.active;
  if (buffer.type !== "normal") {
    return;
  }
  const line = buffer.baseY + buffer.cursorY;
  const fromX = buffer.cursorX;
  const ended =
    fromX > 0 ||
    !blankRow(term, line) ||
    [...state.anchors.values()].some((anchor) => anchor.marker.line === line);
  if (ended) {
    await gridWrite(term, "\r\n");
  }
  const marker = term.registerMarker(0);
  if (!marker) {
    return;
  }
  state.anchors.get(sf)?.marker.dispose();
  const anchor: SurfaceAnchor = { marker, reserved: 0, fromX, ended };
  state.anchors.set(sf, anchor);
  marker.onDispose(() => {
    // The row left the grid (trimmed off the scrollback, or the terminal reset).
    if (state.anchors.get(sf) === anchor) {
      state.anchors.delete(sf);
      entry.tsp.anchorLost(sf);
      state.refresh();
    }
  });
  await gridWrite(term, "\r\n");
  state.refresh();
}

async function releaseSurface(
  entry: PooledTerminal,
  state: AnchorState,
  sf: string,
  undo: boolean,
): Promise<void> {
  const anchor = state.anchors.get(sf);
  if (!anchor) {
    return;
  }
  state.anchors.delete(sf);
  const { term } = entry;
  if (undo) {
    await gridWrite(term, "");
  }
  const line = anchor.marker.line;
  anchor.marker.dispose();
  state.refresh();
  const buffer = term.buffer.active;
  const cursor = buffer.baseY + buffer.cursorY;
  const up = cursor - line + (anchor.ended ? 1 : 0);
  const untouched =
    undo &&
    line >= 0 &&
    buffer.type === "normal" &&
    buffer.cursorX === 0 &&
    cursor === line + 1 + anchor.reserved &&
    up <= buffer.cursorY;
  if (!untouched) {
    return;
  }
  for (let at = line; at <= cursor; at += 1) {
    if (!blankRow(term, at)) {
      return;
    }
  }
  // Nothing was written below the anchor: the cursor goes back where the program found it.
  await gridWrite(term, `\x1b[${up}A${anchor.ended ? `\x1b[${anchor.fromX + 1}G` : ""}`);
}

function settleAnchors(state: AnchorState): Promise<void> {
  state.settling += 1;
  return new Promise<void>((resolve) => {
    let done = false;
    const finish = () => {
      if (done) {
        return;
      }
      done = true;
      state.settling -= 1;
      void Promise.all(state.inflight).then(() => resolve());
    };
    window.setTimeout(finish, SETTLE_TIMEOUT_MS);
    // The views render the frame, then measure the blocks before the paint after.
    requestAnimationFrame(() => requestAnimationFrame(finish));
  });
}

function anchorState(entry: PooledTerminal): AnchorState {
  const existing = anchorStates.get(entry);
  if (existing) {
    return existing;
  }
  const state: AnchorState = {
    anchors: new Map(),
    listeners: new Set(),
    refresh: () => refreshAnchorLayout(entry, state),
    layout: null,
    layoutKey: "",
    settling: 0,
    inflight: new Set(),
  };
  anchorStates.set(entry, state);
  entry.term.onScroll(state.refresh);
  entry.term.onRender(state.refresh);
  entry.term.onResize(state.refresh);
  entry.tsp.setGrid({
    anchor: (sf) => anchorSurface(entry, state, sf),
    release: (sf, undo) => releaseSurface(entry, state, sf, undo),
    settle: () => settleAnchors(state),
  });
  return state;
}

/** Lets terminal `sessionId`'s inline and flow surfaces anchor in its grid (idempotent). */
export function attachTerminalAnchors(sessionId: string): void {
  const entry = pool.get(sessionId);
  if (entry && !entry.disposed) {
    anchorState(entry);
  }
}

/** Calls `listener` when the anchored blocks of terminal `sessionId` move. */
export function subscribeTerminalAnchors(sessionId: string, listener: () => void): () => void {
  const entry = pool.get(sessionId);
  if (!entry || entry.disposed) {
    return () => {};
  }
  const state = anchorState(entry);
  state.listeners.add(listener);
  state.refresh();
  return () => {
    state.listeners.delete(listener);
  };
}

/** Where terminal `sessionId`'s anchored blocks draw; null while none is anchored. */
export function terminalAnchorLayout(sessionId: string): TerminalAnchorLayout | null {
  const entry = pool.get(sessionId);
  return entry ? (anchorStates.get(entry)?.layout ?? null) : null;
}

/**
 * Surface `sf`'s block is `rows` rows tall: blank rows under its anchor make room for it, while
 * nothing has been written there. Rows once reserved stay.
 */
export function reserveTerminalAnchorRows(sessionId: string, sf: string, rows: number): void {
  const entry = pool.get(sessionId);
  const state = entry ? anchorStates.get(entry) : undefined;
  if (!entry || entry.disposed || !state) {
    return;
  }
  const { term } = entry;
  const apply = async () => {
    const anchor = state.anchors.get(sf);
    if (!anchor || rows - 1 <= anchor.reserved) {
      return;
    }
    await gridWrite(term, "");
    const buffer = term.buffer.active;
    const end = anchor.marker.line + 1 + anchor.reserved;
    if (
      state.anchors.get(sf) !== anchor ||
      anchor.marker.line < 0 ||
      buffer.type !== "normal" ||
      buffer.cursorX !== 0 ||
      buffer.baseY + buffer.cursorY !== end ||
      !blankRow(term, end)
    ) {
      return;
    }
    const extra = rows - 1 - anchor.reserved;
    anchor.reserved += extra;
    await gridWrite(term, "\n".repeat(extra));
    state.refresh();
  };
  if (state.settling > 0) {
    // The output waits on this settle, so the rows go in right after what the grid holds.
    const applied = apply();
    state.inflight.add(applied);
    void applied.finally(() => state.inflight.delete(applied));
  } else {
    entry.output = entry.output.then(apply);
  }
}

/** Scrolls terminal `sessionId`'s grid by `lines` (a wheel over an anchored block). */
export function scrollTerminalLines(sessionId: string, lines: number): void {
  const entry = pool.get(sessionId);
  if (entry && !entry.disposed && lines !== 0) {
    entry.term.scrollLines(lines);
  }
}

// ── Programs that leave without saying so ────────────────────────────────────────────────────

/** How often the pty is asked who holds its foreground while a program is attached. */
const PROGRAM_EXIT_POLL_MS = 1000;

/**
 * A program killed or crashed before it closed its surfaces would leave them over the shell, and
 * one that said hello and exited (a `cat` of TSP output) would keep Penta answering into the
 * shell. Penta's shell sends no prompt marks (OSC 133;A) to say it is back, so while a program is
 * attached the pty is asked whether the shell holds its foreground again; two answers in a row
 * (one could race the program's own start) clean up as a prompt would.
 */
function watchProgramExit(entry: PooledTerminal): () => void {
  if (!isTauriRuntime()) {
    return () => {};
  }
  let timer: ReturnType<typeof setInterval> | null = null;
  let shellTurns = 0;
  const poll = () => {
    void invokeNative<boolean | null>("pty_shell_in_foreground", { sessionId: entry.sessionId })
      .then((shell) => {
        shellTurns = shell === true ? shellTurns + 1 : 0;
        if (shellTurns < 2 || entry.disposed || !entry.tsp.attached()) {
          return;
        }
        shellTurns = 0;
        entry.output = entry.output.then(() => entry.tsp.programGone());
      })
      .catch(() => {});
  };
  const sync = () => {
    const live = entry.tsp.attached();
    if (live && timer === null) {
      shellTurns = 0;
      timer = setInterval(poll, PROGRAM_EXIT_POLL_MS);
    } else if (!live && timer !== null) {
      clearInterval(timer);
      timer = null;
    }
  };
  const unsubscribe = entry.tsp.subscribe(sync);
  return () => {
    unsubscribe();
    if (timer !== null) {
      clearInterval(timer);
    }
  };
}
