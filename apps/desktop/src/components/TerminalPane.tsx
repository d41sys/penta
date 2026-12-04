import { FitAddon } from "@xterm/addon-fit";
import { type ITheme, Terminal } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import { ChevronDown, ChevronUp, Plus, Radio, Trash2, X } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { invokeNative, isTauriRuntime, listenNative } from "../lib/ipc";
import type { PtyEnsurePayload, PtyOutputEvent, TerminalDockState, ThemeMode } from "../lib/types";

interface ShellTab {
  id: string;
  title: string;
}

interface Props {
  dockState: TerminalDockState;
  heightPx: number;
  theme: ThemeMode;
  pastedCommand: string | null;
  proxyAddr: string | null;
  labBaseUrl: string | null;
  onConsumePaste: () => void;
  onToggleMaximize: () => void;
  onCollapse: () => void;
}

const DARK_XTERM_THEME: ITheme = {
  background: "#111215",
  foreground: "#e6edf3",
  cursor: "#60a5fa",
  cursorAccent: "#111215",
  selectionBackground: "rgba(59, 130, 246, 0.28)",
  black: "#484f58",
  red: "#f87171",
  green: "#34d399",
  yellow: "#fbbf24",
  blue: "#60a5fa",
  magenta: "#c084fc",
  cyan: "#38bdf8",
  white: "#d1d5db",
  brightBlack: "#6e7681",
  brightRed: "#fca5a5",
  brightGreen: "#6ee7b7",
  brightYellow: "#fde68a",
  brightBlue: "#93c5fd",
  brightMagenta: "#d8b4fe",
  brightCyan: "#7dd3fc",
  brightWhite: "#f9fafb",
};

const LIGHT_XTERM_THEME: ITheme = {
  background: "#fafafa",
  foreground: "#111827",
  cursor: "#2563eb",
  cursorAccent: "#fafafa",
  selectionBackground: "rgba(37, 99, 235, 0.18)",
  black: "#111827",
  red: "#b91c1c",
  green: "#15803d",
  yellow: "#b45309",
  blue: "#1d4ed8",
  magenta: "#7e22ce",
  cyan: "#0e7490",
  white: "#6b7280",
  brightBlack: "#4b5563",
  brightRed: "#dc2626",
  brightGreen: "#16a34a",
  brightYellow: "#d97706",
  brightBlue: "#2563eb",
  brightMagenta: "#9333ea",
  brightCyan: "#0891b2",
  brightWhite: "#111827",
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
      // Ignore transient fit while collapsed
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
      cols: 100,
      rows: 14,
      convertEol: !isTauriRuntime(),
      cursorBlink: true,
      fontFamily: monoFont,
      fontSize: 12.5,
      lineHeight: 1.4,
      scrollback: 5000,
      theme: initialThemeRef.current === "dark" ? DARK_XTERM_THEME : LIGHT_XTERM_THEME,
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
          term.write("Commands: help, status, clear (live OS shell runs in Penta.app)\r\n");
        } else if (cmd === "status") {
          term.write(
            `session=${sessionId} proxy=${proxyRef.current ?? "off"} lab=${labRef.current ?? "stopped"}\r\n`,
          );
        } else if (cmd.length > 0) {
          term.write(`preview: '${cmd}' (native PTY runs inside Penta.app)\r\n`);
        }
        term.write("\x1b[34mpenta\x1b[0m $ ");
      } else if (data === "\u007f" || data === "\b") {
        if (previewLineRef.current.length > 0) {
          previewLineRef.current = previewLineRef.current.slice(0, -1);
          term.write("\b \b");
        }
      } else if (data === "\u0003") {
        previewLineRef.current = "";
        term.write("^C\r\n\x1b[34mpenta\x1b[0m $ ");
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
      term.write("\x1b[90mPenta shell preview — launch Penta.app for live native PTY.\x1b[0m\r\n");
      term.write("\x1b[34mpenta\x1b[0m $ ");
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

  // Live theme switch without resetting or disposing the terminal
  useEffect(() => {
    if (termRef.current) {
      termRef.current.options.theme = theme === "dark" ? DARK_XTERM_THEME : LIGHT_XTERM_THEME;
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
  dockState,
  heightPx,
  theme,
  pastedCommand,
  proxyAddr,
  labBaseUrl,
  onConsumePaste,
  onToggleMaximize,
  onCollapse,
}: Props) {
  const [tabs, setTabs] = useState<ShellTab[]>([{ id: "shell-1", title: "zsh 1" }]);
  const [activeId, setActiveId] = useState("shell-1");
  const nextNumRef = useRef(2);
  const handlesRef = useRef<Map<string, TerminalHandle>>(new Map());
  const visible = dockState !== "collapsed";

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
    onConsumePaste();
  }, [pastedCommand, activeId, onConsumePaste]);

  const handleAddTab = () => {
    const n = nextNumRef.current++;
    const id = `shell-${n}`;
    setTabs((prev) => [...prev, { id, title: `zsh ${n}` }]);
    setActiveId(id);
  };

  const handleCloseTab = (id: string) => {
    if (tabs.length <= 1) {
      return;
    }
    if (isTauriRuntime()) {
      void invokeNative("pty_close", { sessionId: id });
    }
    const nextTabs = tabs.filter((t) => t.id !== id);
    setTabs(nextTabs);
    if (activeId === id && nextTabs[0]) {
      setActiveId(nextTabs[0].id);
    }
  };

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

  return (
    <section
      aria-label="Integrated terminal"
      className={`wb-term-dock ${dockState === "maximized" ? "maximized" : ""} ${dockState === "collapsed" ? "collapsed" : ""}`}
      style={dockState === "open" ? { height: `${heightPx}px` } : undefined}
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
                  setActiveId(tab.id);
                  requestAnimationFrame(() => handlesRef.current.get(tab.id)?.focus());
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    setActiveId(tab.id);
                  }
                }}
              >
                <span>{tab.title}</span>
                {tabs.length > 1 && (
                  <button
                    type="button"
                    className="wb-term-icon-btn"
                    style={{ width: 16, height: 16 }}
                    aria-label={`Close ${tab.title}`}
                    onClick={(e) => {
                      e.stopPropagation();
                      handleCloseTab(tab.id);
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
            title="New shell tab"
            onClick={handleAddTab}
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
            aria-label={dockState === "maximized" ? "Restore terminal height" : "Maximize terminal"}
            title={dockState === "maximized" ? "Restore terminal height" : "Maximize terminal"}
            onClick={onToggleMaximize}
          >
            {dockState === "maximized" ? <ChevronDown size={14} /> : <ChevronUp size={14} />}
          </button>
          <button
            type="button"
            className="wb-term-icon-btn"
            aria-label="Hide terminal (Cmd+J)"
            title="Hide terminal (⌘J)"
            onClick={onCollapse}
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
