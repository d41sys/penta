import { FitAddon } from "@xterm/addon-fit";
import { type ITheme, Terminal } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import { type CursorShape, terminalFontStack } from "./appearance";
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
let currentTheme: ThemeMode = "dark";
let currentAccentHex: string | null = null;
let currentTermFontSize = 13;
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
let currentCursorStyle: CursorShape = "block";
let currentCursorBlink = true;
let currentMeta = { proxyAddr: null as string | null, labBaseUrl: null as string | null };

function themePalette(theme: ThemeMode): ITheme {
  const base = theme === "dark" ? TERN_DARK_XTERM : TERN_LIGHT_XTERM;
  if (!currentAccentHex) {
    return base;
  }
  return {
    ...base,
    cursor: currentAccentHex,
  };
}

export function setTerminalPoolMeta(proxyAddr: string | null, labBaseUrl: string | null): void {
  currentMeta = { proxyAddr, labBaseUrl };
}

export function setTerminalPoolAppearance(opts: {
  theme: ThemeMode;
  accentHex: string;
  fontSize: number;
  fontFamily: string;
  cursorStyle: CursorShape;
  cursorBlink: boolean;
}): void {
  currentTheme = opts.theme;
  currentAccentHex = opts.accentHex;
  currentTermFontSize = opts.fontSize;
  currentCursorStyle = opts.cursorStyle;
  currentCursorBlink = opts.cursorBlink;
  if (opts.fontFamily !== requestedTermFontFamily) {
    const requested = opts.fontFamily;
    requestedTermFontFamily = requested;
    void ensureTerminalFont(requested).then((ok) => {
      if (requestedTermFontFamily !== requested) return;
      currentTermFontFamily = ok ? requested : "";
      applyPoolAppearance();
    });
  }
  applyPoolAppearance();
}

function applyPoolAppearance(): void {
  const pal = themePalette(currentTheme);
  const fontFamily = terminalFontStack(currentTermFontFamily, builtInMonoFont());
  for (const entry of pool.values()) {
    if (entry.disposed) {
      continue;
    }
    const sizeChanged =
      entry.term.options.fontSize !== currentTermFontSize ||
      entry.term.options.fontFamily !== fontFamily;
    entry.term.options.theme = pal;
    entry.term.options.fontSize = currentTermFontSize;
    entry.term.options.fontFamily = fontFamily;
    entry.term.options.cursorStyle = currentCursorStyle;
    entry.term.options.cursorBlink = currentCursorBlink;
    if (sizeChanged) {
      fitTerminal(entry.sessionId);
    }
  }
}

export function getOrCreateTerminal(sessionId: string): PooledTerminal {
  const existing = pool.get(sessionId);
  if (existing && !existing.disposed) {
    return existing;
  }

  const hostEl = document.createElement("div");
  hostEl.style.width = "100%";
  hostEl.style.height = "100%";
  hostEl.style.overflow = "hidden";

  const term = new Terminal({
    cols: 100,
    rows: 26,
    convertEol: false,
    cursorBlink: currentCursorBlink,
    cursorStyle: currentCursorStyle,
    fontFamily: terminalFontStack(currentTermFontFamily, builtInMonoFont()),
    fontSize: currentTermFontSize,
    lineHeight: 1.38,
    letterSpacing: 0,
    scrollback: 5000,
    smoothScrollDuration: 80,
    theme: themePalette(currentTheme),
  });
  const fit = new FitAddon();
  term.loadAddon(fit);
  term.open(hostEl);

  const viewport = hostEl.querySelector<HTMLElement>(".xterm-viewport");
  if (viewport) {
    viewport.style.overflowY = "auto";
    viewport.style.scrollbarWidth = "none";
  }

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
      void invokeNative("pty_write", { sessionId, data }).catch(() => {});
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
              if (!entry.sawFirstPrompt) {
                const cleaned = stripInitialLeadingBlankLine(payload.data);
                if (cleaned.sawContent) {
                  entry.sawFirstPrompt = true;
                }
                if (cleaned.out) {
                  term.write(cleaned.out);
                }
              } else {
                term.write(payload.data);
              }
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
            term.write(ensured.replay_utf8);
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
    }
  } catch {
    // Ignore transient fit while hidden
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
  entry.term.dispose();
  entry.hostEl.remove();
  pool.delete(sessionId);
  if (isTauriRuntime()) {
    void invokeNative("pty_close", { sessionId }).catch(() => {});
  }
}
