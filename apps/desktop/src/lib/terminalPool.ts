import { FitAddon } from "@xterm/addon-fit";
import { type ITheme, Terminal } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import { invokeNative, isTauriRuntime, listenNative } from "./ipc";
import type { PtyEnsurePayload, PtyOutputEvent, ThemeMode } from "./types";

const TOKYO_NIGHT_XTERM: ITheme = {
  background: "#1a1b26",
  foreground: "#c0caf5",
  cursor: "#7aa2f7",
  cursorAccent: "#1a1b26",
  selectionBackground: "rgba(122, 162, 247, 0.25)",
  black: "#15161e",
  red: "#f7768e",
  green: "#9ece6a",
  yellow: "#e0af68",
  blue: "#7aa2f7",
  magenta: "#bb9af7",
  cyan: "#2ac3de",
  white: "#a9b1d6",
  brightBlack: "#414868",
  brightRed: "#f7768e",
  brightGreen: "#9ece6a",
  brightYellow: "#e0af68",
  brightBlue: "#7aa2f7",
  brightMagenta: "#bb9af7",
  brightCyan: "#7dcfff",
  brightWhite: "#c0caf5",
};

const KAMI_LIGHT_XTERM: ITheme = {
  background: "#fbfaf6",
  foreground: "#1f2430",
  cursor: "#2c5ea8",
  cursorAccent: "#fbfaf6",
  selectionBackground: "rgba(44, 94, 168, 0.16)",
  black: "#1f2430",
  red: "#b8324a",
  green: "#2e7d47",
  yellow: "#a66912",
  blue: "#2c5ea8",
  magenta: "#7c3aed",
  cyan: "#0f766e",
  white: "#6b7280",
  brightBlack: "#525866",
  brightRed: "#dc2626",
  brightGreen: "#16a34a",
  brightYellow: "#ca8a04",
  brightBlue: "#2563eb",
  brightMagenta: "#9333ea",
  brightCyan: "#0d9488",
  brightWhite: "#1f2430",
};

interface PooledTerminal {
  sessionId: string;
  hostEl: HTMLDivElement;
  term: Terminal;
  fit: FitAddon;
  previewLine: string;
  unlisten: (() => void) | null;
  dataDispose: () => void;
  disposed: boolean;
}

const pool = new Map<string, PooledTerminal>();
let currentTheme: ThemeMode = "dark";
let currentMeta = { proxyAddr: null as string | null, labBaseUrl: null as string | null };

function themePalette(theme: ThemeMode): ITheme {
  return theme === "dark" ? TOKYO_NIGHT_XTERM : KAMI_LIGHT_XTERM;
}

export function setTerminalPoolMeta(proxyAddr: string | null, labBaseUrl: string | null): void {
  currentMeta = { proxyAddr, labBaseUrl };
}

export function setTerminalPoolTheme(theme: ThemeMode): void {
  currentTheme = theme;
  const pal = themePalette(theme);
  for (const entry of pool.values()) {
    if (!entry.disposed) {
      entry.term.options.theme = pal;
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

  const monoFont =
    typeof window !== "undefined"
      ? getComputedStyle(document.documentElement).getPropertyValue("--font-mono").trim() ||
        "ui-monospace, Menlo, monospace"
      : "ui-monospace, Menlo, monospace";

  const term = new Terminal({
    cols: 100,
    rows: 26,
    convertEol: false,
    cursorBlink: true,
    fontFamily: monoFont,
    fontSize: 13,
    lineHeight: 1.42,
    scrollback: 5000,
    theme: themePalette(currentTheme),
  });
  const fit = new FitAddon();
  term.loadAddon(fit);
  term.open(hostEl);

  const entry: PooledTerminal = {
    sessionId,
    hostEl,
    term,
    fit,
    previewLine: "",
    unlisten: null,
    dataDispose: () => {},
    disposed: false,
  };

  const sub = term.onData((data) => {
    if (isTauriRuntime()) {
      void invokeNative("pty_write", { sessionId, data });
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
      term.write("\x1b[36mpenta\x1b[0m \x1b[34m❯\x1b[0m ");
    } else if (data === "\u007f" || data === "\b") {
      if (entry.previewLine.length > 0) {
        entry.previewLine = entry.previewLine.slice(0, -1);
        term.write("\b \b");
      }
    } else if (data === "\u0003") {
      entry.previewLine = "";
      term.write("^C\r\n\x1b[36mpenta\x1b[0m \x1b[34m❯\x1b[0m ");
    } else if (data >= " ") {
      entry.previewLine += data;
      term.write(data);
    }
  });
  entry.dataDispose = () => sub.dispose();

  if (isTauriRuntime()) {
    void (async () => {
      entry.unlisten = await listenNative<PtyOutputEvent>("pty://output", (payload) => {
        if (!entry.disposed && payload.session_id === sessionId) {
          term.write(payload.data);
        }
      });
      const ensured = await invokeNative<PtyEnsurePayload>("pty_ensure", {
        sessionId,
        cols: term.cols,
        rows: term.rows,
      });
      if (!entry.disposed && ensured?.existed && ensured.replay_utf8) {
        term.write(ensured.replay_utf8);
      }
      if (!entry.disposed) {
        fitTerminal(sessionId);
      }
    })();
  } else {
    term.write(
      "\x1b[90mpenta neoterminal · Cmd+D split right · Cmd+K commands · launch Penta.app for live OS PTY\x1b[0m\r\n",
    );
    term.write("\x1b[36mpenta\x1b[0m \x1b[34m❯\x1b[0m ");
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
          });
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

export function pasteToTerminal(sessionId: string, command: string): void {
  const entry = getOrCreateTerminal(sessionId);
  if (isTauriRuntime()) {
    void invokeNative("pty_paste_for_review", { sessionId, command });
  } else {
    entry.previewLine += command;
    entry.term.write(command);
  }
  entry.term.focus();
}

export function sendLineToTerminal(sessionId: string, command: string): void {
  const entry = getOrCreateTerminal(sessionId);
  if (isTauriRuntime()) {
    void invokeNative("pty_write", { sessionId, data: `${command}\r` });
  } else {
    entry.previewLine += command;
    entry.term.write(command);
  }
  entry.term.focus();
}

export function disposeTerminal(sessionId: string): void {
  const entry = pool.get(sessionId);
  if (!entry) {
    return;
  }
  entry.disposed = true;
  entry.dataDispose();
  entry.unlisten?.();
  entry.term.dispose();
  entry.hostEl.remove();
  pool.delete(sessionId);
  if (isTauriRuntime()) {
    void invokeNative("pty_close", { sessionId });
  }
}
