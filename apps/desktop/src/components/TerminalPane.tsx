import { FitAddon } from "@xterm/addon-fit";
import { type ITheme, Terminal } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import { Maximize2, Minimize2, Plus, Radio, Trash2, X } from "lucide-react";
import { useCallback, useEffect, useRef } from "react";
import { invokeNative, isTauriRuntime, listenNative } from "../lib/ipc";
import type {
  PtyEnsurePayload,
  PtyOutputEvent,
  ShellTab,
  TernLayoutMode,
  ThemeMode,
} from "../lib/types";

interface Props {
  tabs: ShellTab[];
  activeId: string;
  visible: boolean;
  focused: boolean;
  layoutMode: TernLayoutMode;
  splitSizeStyle?: React.CSSProperties;
  theme: ThemeMode;
  pastedCommand: string | null;
  proxyAddr: string | null;
  labBaseUrl: string | null;
  onFocusTile: () => void;
  onSelectTab: (id: string) => void;
  onAddTab: () => void;
  onCloseTab: (id: string) => void;
  onConsumePaste: () => void;
  onToggleMaximize: () => void;
  onHideTerminal: () => void;
}

/* Tern built-in Tokyo Night terminal palette */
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

/* Tern Kami warm-parchment light terminal palette */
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

interface TerminalHandle {
  focus: () => void;
  clear: () => void;
  fit: () => void;
  writeLocal: (s: string) => void;
}

interface TerminalSlotProps {
  sessionId: string;
  active: boolean;
  theme: ThemeMode;
  proxyAddr: string | null;
  labBaseUrl: string | null;
  registerHandle: (sessionId: string, handle: TerminalHandle | null) => void;
}

function TerminalSlot({
  sessionId,
  active,
  theme,
  proxyAddr,
  labBaseUrl,
  registerHandle,
}: TerminalSlotProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const previewLineRef = useRef<string>("");
  const proxyRef = useRef(proxyAddr);
  const labRef = useRef(labBaseUrl);
  const initialThemeRef = useRef(theme);
  proxyRef.current = proxyAddr;
  labRef.current = labBaseUrl;

  const safeFit = useCallback(() => {
    const el = containerRef.current;
    const term = termRef.current;
    const fit = fitRef.current;
    if (!el || !term || !fit || !el.isConnected || el.clientWidth < 40 || el.clientHeight < 36) {
      return;
    }
    try {
      const dims = fit.proposeDimensions();
      if (dims && dims.cols >= 20 && dims.rows >= 3) {
        if (term.cols !== dims.cols || term.rows !== dims.rows) {
          term.resize(dims.cols, dims.rows);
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
  }, [sessionId]);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) {
      return;
    }
    const monoFont =
      getComputedStyle(document.documentElement).getPropertyValue("--font-mono").trim() ||
      "ui-monospace, Menlo, monospace";

    const term = new Terminal({
      cols: 88,
      rows: 22,
      convertEol: false,
      cursorBlink: true,
      fontFamily: monoFont,
      fontSize: 12.5,
      lineHeight: 1.42,
      scrollback: 5000,
      theme: initialThemeRef.current === "dark" ? TOKYO_NIGHT_XTERM : KAMI_LIGHT_XTERM,
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(el);
    termRef.current = term;
    fitRef.current = fit;

    let disposed = false;
    let rafId = 0;

    const scheduleFit = () => {
      if (rafId) {
        cancelAnimationFrame(rafId);
      }
      rafId = requestAnimationFrame(() => {
        if (!disposed) {
          safeFit();
        }
      });
    };

    scheduleFit();

    const resizeObserver =
      typeof ResizeObserver !== "undefined" ? new ResizeObserver(scheduleFit) : null;
    resizeObserver?.observe(el);

    registerHandle(sessionId, {
      focus: () => term.focus(),
      clear: () => term.clear(),
      fit: scheduleFit,
      writeLocal: (s: string) => {
        if (!isTauriRuntime()) {
          previewLineRef.current += s;
          term.write(s);
        }
      },
    });

    const dataSub = term.onData((data) => {
      if (isTauriRuntime()) {
        void invokeNative("pty_write", { sessionId, data });
        return;
      }
      if (data === "\r") {
        const cmd = previewLineRef.current.trim();
        previewLineRef.current = "";
        term.write("\r\n");
        if (cmd === "clear") {
          term.clear();
        } else if (cmd === "help") {
          term.write("Commands: help, status, clear  (live native PTY runs in Penta.app)\r\n");
        } else if (cmd === "status") {
          term.write(
            `session=${sessionId} proxy=${proxyRef.current ?? "off"} lab=${labRef.current ?? "stopped"}\r\n`,
          );
        } else if (cmd.length > 0) {
          term.write(`preview: '${cmd}' (native PTY runs inside Penta.app)\r\n`);
        }
        term.write("\x1b[36mpenta\x1b[0m \x1b[34m❯\x1b[0m ");
      } else if (data === "\u007f" || data === "\b") {
        if (previewLineRef.current.length > 0) {
          previewLineRef.current = previewLineRef.current.slice(0, -1);
          term.write("\b \b");
        }
      } else if (data === "\u0003") {
        previewLineRef.current = "";
        term.write("^C\r\n\x1b[36mpenta\x1b[0m \x1b[34m❯\x1b[0m ");
      } else if (data >= " ") {
        previewLineRef.current += data;
        term.write(data);
      }
    });

    let unlisten: (() => void) | null = null;
    if (isTauriRuntime()) {
      void (async () => {
        unlisten = await listenNative<PtyOutputEvent>("pty://output", (payload) => {
          if (!disposed && payload.session_id === sessionId) {
            term.write(payload.data);
          }
        });
        const ensured = await invokeNative<PtyEnsurePayload>("pty_ensure", {
          sessionId,
          cols: term.cols,
          rows: term.rows,
        });
        if (!disposed && ensured?.existed && ensured.replay_utf8) {
          term.write(ensured.replay_utf8);
        }
        if (!disposed) {
          scheduleFit();
        }
      })();
    } else {
      term.write("\x1b[90mpenta neoterminal · launch Penta.app for live OS PTY\x1b[0m\r\n");
      term.write("\x1b[36mpenta\x1b[0m \x1b[34m❯\x1b[0m ");
    }

    return () => {
      disposed = true;
      if (rafId) {
        cancelAnimationFrame(rafId);
      }
      registerHandle(sessionId, null);
      resizeObserver?.disconnect();
      dataSub.dispose();
      unlisten?.();
      term.dispose();
      termRef.current = null;
      fitRef.current = null;
    };
  }, [sessionId, registerHandle, safeFit]);

  // Live theme switch between Tokyo Night and Kami Paper with zero shell reset
  useEffect(() => {
    if (termRef.current) {
      termRef.current.options.theme = theme === "dark" ? TOKYO_NIGHT_XTERM : KAMI_LIGHT_XTERM;
    }
  }, [theme]);

  useEffect(() => {
    if (active) {
      const id = requestAnimationFrame(() => safeFit());
      return () => cancelAnimationFrame(id);
    }
    return undefined;
  }, [active, safeFit]);

  return (
    <div
      ref={containerRef}
      className={active ? "wb-term-slot" : "wb-term-slot hidden"}
      aria-hidden={!active}
    />
  );
}

export function TerminalPane({
  tabs,
  activeId,
  visible,
  focused,
  layoutMode,
  splitSizeStyle,
  theme,
  pastedCommand,
  proxyAddr,
  labBaseUrl,
  onFocusTile,
  onSelectTab,
  onAddTab,
  onCloseTab,
  onConsumePaste,
  onToggleMaximize,
  onHideTerminal,
}: Props) {
  const handlesRef = useRef<Map<string, TerminalHandle>>(new Map());

  const registerHandle = useCallback((sid: string, handle: TerminalHandle | null) => {
    if (handle) {
      handlesRef.current.set(sid, handle);
    } else {
      handlesRef.current.delete(sid);
    }
  }, []);

  useEffect(() => {
    if (visible) {
      const id = requestAnimationFrame(() => handlesRef.current.get(activeId)?.fit());
      return () => cancelAnimationFrame(id);
    }
    return undefined;
  }, [visible, activeId]);

  useEffect(() => {
    if (!pastedCommand) {
      return;
    }
    if (isTauriRuntime()) {
      void invokeNative("pty_paste_for_review", {
        sessionId: activeId,
        command: pastedCommand,
      });
    } else {
      handlesRef.current.get(activeId)?.writeLocal(pastedCommand);
    }
    handlesRef.current.get(activeId)?.focus();
    onFocusTile();
    onConsumePaste();
  }, [pastedCommand, activeId, onConsumePaste, onFocusTile]);

  const handleExportProxyToShell = () => {
    if (!proxyAddr) {
      return;
    }
    const cmd = `export HTTP_PROXY="http://${proxyAddr}" HTTPS_PROXY="http://${proxyAddr}"`;
    if (isTauriRuntime()) {
      void invokeNative("pty_write", { sessionId: activeId, data: `${cmd}\r` });
    } else {
      handlesRef.current.get(activeId)?.writeLocal(cmd);
    }
    handlesRef.current.get(activeId)?.focus();
  };

  const isMaximized = layoutMode === "focus";

  return (
    <section
      aria-label="Integrated terminal"
      className={`wb-tile wb-tile-terminal ${focused ? "focused" : ""} ${isMaximized ? "maximized" : ""} ${!visible ? "hidden" : ""}`}
      style={!isMaximized && visible ? splitSizeStyle : undefined}
      onMouseDown={onFocusTile}
    >
      <div className="wb-term-header">
        <div className="wb-term-tab-list" role="tablist" aria-label="Shell sessions">
          {tabs.map((tab) => {
            const isActive = tab.id === activeId;
            return (
              <div
                key={tab.id}
                role="tab"
                aria-selected={isActive}
                tabIndex={isActive ? 0 : -1}
                className={`wb-term-tab ${isActive ? "active" : ""}`}
                onClick={() => {
                  onSelectTab(tab.id);
                  requestAnimationFrame(() => handlesRef.current.get(tab.id)?.focus());
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    onSelectTab(tab.id);
                  }
                }}
              >
                <span className="wb-dot ok" />
                <span>{tab.title}</span>
                {tabs.length > 1 && (
                  <button
                    type="button"
                    className="wb-term-icon-btn"
                    style={{ width: 16, height: 16 }}
                    aria-label={`Close ${tab.title}`}
                    onClick={(e) => {
                      e.stopPropagation();
                      onCloseTab(tab.id);
                    }}
                  >
                    <X size={11} />
                  </button>
                )}
              </div>
            );
          })}
          <button
            type="button"
            className="wb-term-icon-btn"
            aria-label="New shell tab"
            title="New shell session"
            onClick={onAddTab}
          >
            <Plus size={13} />
          </button>
        </div>

        <div className="wb-toolbar-group">
          {proxyAddr && (
            <button
              type="button"
              className="wb-btn wb-btn-xs wb-btn-ghost"
              title={`Export HTTP_PROXY=http://${proxyAddr} in active shell`}
              onClick={handleExportProxyToShell}
            >
              <Radio size={11} />
              Use proxy :{proxyAddr.split(":")[1] ?? proxyAddr}
            </button>
          )}
          <button
            type="button"
            className="wb-term-icon-btn"
            aria-label="Clear terminal"
            title="Clear terminal"
            onClick={() => handlesRef.current.get(activeId)?.clear()}
          >
            <Trash2 size={12} />
          </button>
          <button
            type="button"
            className="wb-term-icon-btn"
            aria-label={isMaximized ? "Restore split view" : "Focus terminal"}
            title={isMaximized ? "Restore split view" : "Focus terminal"}
            onClick={onToggleMaximize}
          >
            {isMaximized ? <Minimize2 size={12} /> : <Maximize2 size={12} />}
          </button>
          <button
            type="button"
            className="wb-term-icon-btn"
            aria-label="Hide terminal (Cmd+J)"
            title="Hide terminal (⌘J)"
            onClick={onHideTerminal}
          >
            <X size={13} />
          </button>
        </div>
      </div>

      <div className="wb-term-stage">
        {tabs.map((tab) => (
          <TerminalSlot
            key={tab.id}
            sessionId={tab.id}
            active={visible && tab.id === activeId}
            theme={theme}
            proxyAddr={proxyAddr}
            labBaseUrl={labBaseUrl}
            registerHandle={registerHandle}
          />
        ))}
      </div>
    </section>
  );
}
