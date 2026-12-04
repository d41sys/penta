import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import { Plus, Radio, Trash2, X } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { invokeNative, isTauriRuntime, listenNative } from "../lib/ipc";
import type { PtyEnsurePayload, PtyOutputEvent } from "../lib/types";

interface ShellTab {
  id: string;
  title: string;
}

interface Props {
  visible: boolean;
  pastedCommand: string | null;
  proxyAddr: string | null;
  labBaseUrl: string | null;
  onConsumePaste: () => void;
}

const DARK_TERMINAL_THEME = {
  background: "#0d1117",
  foreground: "#e6edf3",
  cursor: "#58a6ff",
  cursorAccent: "#0d1117",
  selectionBackground: "rgba(88, 166, 255, 0.28)",
  black: "#484f58",
  red: "#ff7b72",
  green: "#3fb950",
  yellow: "#d29922",
  blue: "#58a6ff",
  magenta: "#bc8cff",
  cyan: "#39c5cf",
  white: "#b1bac4",
  brightBlack: "#6e7681",
  brightRed: "#ffa198",
  brightGreen: "#56d364",
  brightYellow: "#e3b341",
  brightBlue: "#79c0ff",
  brightMagenta: "#d2a8ff",
  brightCyan: "#56d4dd",
  brightWhite: "#f0f6fc",
};

interface TerminalSlotProps {
  sessionId: string;
  active: boolean;
  proxyAddr: string | null;
  labBaseUrl: string | null;
  registerHandle: (
    sessionId: string,
    handle: {
      focus: () => void;
      clear: () => void;
      fit: () => void;
      writeLocal: (s: string) => void;
    } | null,
  ) => void;
}

function TerminalSlot({
  sessionId,
  active,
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
  proxyRef.current = proxyAddr;
  labRef.current = labBaseUrl;

  const safeFit = useCallback(() => {
    const el = containerRef.current;
    const term = termRef.current;
    const fit = fitRef.current;
    if (!el || !term || !fit || !el.isConnected || el.clientWidth < 40 || el.clientHeight < 40) {
      return;
    }
    try {
      const dims = fit.proposeDimensions();
      if (dims && dims.cols >= 20 && dims.rows >= 4) {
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
      cols: 100,
      rows: 26,
      convertEol: !isTauriRuntime(),
      cursorBlink: true,
      fontFamily: monoFont,
      fontSize: 13,
      lineHeight: 1.4,
      scrollback: 5000,
      theme: DARK_TERMINAL_THEME,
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
          previewLineRef.current = s;
          term.write(s);
        }
      },
    });

    const dataSub = term.onData((data) => {
      if (isTauriRuntime()) {
        void invokeNative("pty_write", { sessionId, data });
        return;
      }
      // Interactive browser-preview fallback directly inside xterm (no fake form input)
      if (data === "\r") {
        const cmd = previewLineRef.current.trim();
        previewLineRef.current = "";
        term.writeln("");
        if (cmd === "clear") {
          term.clear();
        } else if (cmd === "help") {
          term.writeln(
            "Commands: help, status, clear  (launch Penta.app for live OS zsh/bash PTY)",
          );
        } else if (cmd === "status") {
          term.writeln(
            `session=${sessionId} proxy=${proxyRef.current ?? "off"} lab=${labRef.current ?? "stopped"}`,
          );
        } else if (cmd.length > 0) {
          term.writeln(`preview: '${cmd}' (interactive OS shell runs inside Penta.app)`);
        }
        term.write("\x1b[34mpenta\x1b[0m $ ");
      } else if (data === "\u007f" || data === "\b") {
        if (previewLineRef.current.length > 0) {
          previewLineRef.current = previewLineRef.current.slice(0, -1);
          term.write("\b \b");
        }
      } else if (data === "\u0003") {
        previewLineRef.current = "";
        term.writeln("^C");
        term.write("\x1b[34mpenta\x1b[0m $ ");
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
          term.focus();
        }
      })();
    } else {
      term.writeln("\x1b[90mPenta shell preview — launch Penta.app for live native PTY.\x1b[0m");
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

  useEffect(() => {
    if (active) {
      const id = requestAnimationFrame(() => {
        safeFit();
        termRef.current?.focus();
      });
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
  visible,
  pastedCommand,
  proxyAddr,
  labBaseUrl,
  onConsumePaste,
}: Props) {
  const [tabs, setTabs] = useState<ShellTab[]>([{ id: "shell-1", title: "zsh 1" }]);
  const [activeId, setActiveId] = useState("shell-1");
  const nextNumRef = useRef(2);
  const handlesRef = useRef<
    Map<
      string,
      { focus: () => void; clear: () => void; fit: () => void; writeLocal: (s: string) => void }
    >
  >(new Map());

  const registerHandle = useCallback(
    (
      sid: string,
      handle: {
        focus: () => void;
        clear: () => void;
        fit: () => void;
        writeLocal: (s: string) => void;
      } | null,
    ) => {
      if (handle) {
        handlesRef.current.set(sid, handle);
      } else {
        handlesRef.current.delete(sid);
      }
    },
    [],
  );

  useEffect(() => {
    if (visible) {
      const h = handlesRef.current.get(activeId);
      if (h) {
        h.fit();
        h.focus();
      }
    }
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
    <div className="wb-term-wrap">
      <div className="wb-term-tabs">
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
                onClick={() => setActiveId(tab.id)}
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
                    className="wb-term-tab-close"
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
            className="wb-term-tab-close"
            style={{ width: 24, height: 24 }}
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
              className="wb-term-btn"
              title={`Export HTTP_PROXY=http://${proxyAddr} in active shell`}
              onClick={handleExportProxyToShell}
            >
              <Radio size={11} />
              Use proxy :{proxyAddr.split(":")[1] ?? proxyAddr}
            </button>
          )}
          <button
            type="button"
            className="wb-term-btn"
            aria-label="Clear terminal"
            onClick={() => handlesRef.current.get(activeId)?.clear()}
          >
            <Trash2 size={11} />
            Clear
          </button>
        </div>
      </div>

      <div className="wb-term-stage">
        {tabs.map((tab) => (
          <TerminalSlot
            key={tab.id}
            sessionId={tab.id}
            active={visible && tab.id === activeId}
            proxyAddr={proxyAddr}
            labBaseUrl={labBaseUrl}
            registerHandle={registerHandle}
          />
        ))}
      </div>
    </div>
  );
}
