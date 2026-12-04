import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import { Play, ShieldAlert, Trash2 } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { invokeNative, isTauriRuntime, listenNative } from "../lib/ipc";
import type { PolicyDecisionResult } from "../lib/types";

interface Props {
  pastedCommand: string | null;
  proxyAddr: string | null;
  labBaseUrl: string;
  onConsumePaste: () => void;
  onCommandEvaluated: (cmd: string, decision: PolicyDecisionResult | null) => void;
}

function resolveTerminalTheme() {
  if (typeof window === "undefined") {
    return {};
  }
  const styles = getComputedStyle(document.documentElement);
  const read = (name: string) => styles.getPropertyValue(name).trim();
  return {
    background: read("--color-surface"),
    foreground: read("--color-ink"),
    cursor: read("--color-accent"),
    selectionBackground: read("--color-accent-tint"),
    blue: read("--color-accent"),
    brightBlack: read("--color-muted"),
  };
}

export function TerminalPane({
  pastedCommand,
  proxyAddr,
  labBaseUrl,
  onConsumePaste,
  onCommandEvaluated,
}: Props) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const [commandInput, setCommandInput] = useState("");
  const [ptyLive, setPtyLive] = useState(false);
  const [policyAlert, setPolicyAlert] = useState<string | null>(null);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) {
      return;
    }
    const rootStyles = getComputedStyle(document.documentElement);
    const monoFont = rootStyles.getPropertyValue("--font-mono").trim();

    const term = new Terminal({
      cols: 80,
      rows: 16,
      convertEol: true,
      cursorBlink: true,
      fontFamily: monoFont,
      fontSize: 13,
      lineHeight: 1.4,
      theme: resolveTerminalTheme(),
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(el);
    termRef.current = term;

    let disposed = false;
    let rafId = 0;

    const safeFit = () => {
      if (disposed || !el.isConnected || el.clientWidth < 40 || el.clientHeight < 40) {
        return;
      }
      try {
        const dims = fit.proposeDimensions();
        if (dims && dims.cols >= 20 && dims.rows >= 4) {
          term.resize(dims.cols, dims.rows);
          if (isTauriRuntime()) {
            void invokeNative("pty_resize", { cols: dims.cols, rows: dims.rows });
          }
        }
      } catch {
        // Ignore fit during StrictMode remount
      }
    };

    const scheduleFit = () => {
      if (rafId) {
        cancelAnimationFrame(rafId);
      }
      rafId = requestAnimationFrame(safeFit);
    };

    scheduleFit();

    const resizeObserver =
      typeof ResizeObserver !== "undefined" ? new ResizeObserver(scheduleFit) : null;
    resizeObserver?.observe(el);

    let unlisten: (() => void) | null = null;
    const dataSub = term.onData((data) => {
      if (isTauriRuntime()) {
        void invokeNative("pty_write", { data });
      }
    });

    if (isTauriRuntime()) {
      void (async () => {
        unlisten = await listenNative<string>("pty://output", (chunk) => {
          if (!disposed) {
            term.write(chunk);
          }
        });
        await invokeNative("pty_spawn", { cols: term.cols, rows: term.rows });
        if (!disposed) {
          setPtyLive(true);
        }
      })();
    } else {
      term.writeln("[penta] Shell ready in browser preview. Run npm run tauri:dev for native PTY.");
      term.writeln("Type help, status, clear, or paste any command from a plugin guide.");
    }

    return () => {
      disposed = true;
      if (rafId) {
        cancelAnimationFrame(rafId);
      }
      resizeObserver?.disconnect();
      dataSub.dispose();
      unlisten?.();
      term.dispose();
      termRef.current = null;
    };
  }, []);

  useEffect(() => {
    if (pastedCommand) {
      setCommandInput(pastedCommand);
      setPolicyAlert(null);
      if (isTauriRuntime() && ptyLive) {
        void invokeNative("pty_paste_for_review", { command: pastedCommand });
      } else {
        termRef.current?.writeln(`# Pasted for review (press Run): ${pastedCommand}`);
      }
      onConsumePaste();
    }
  }, [pastedCommand, ptyLive, onConsumePaste]);

  const handleRun = async () => {
    const trimmed = commandInput.trim();
    if (!trimmed) {
      return;
    }
    setPolicyAlert(null);

    const decision = await invokeNative<PolicyDecisionResult>("evaluate_terminal_command", {
      command: trimmed,
    });
    if (decision && decision.decision === "deny") {
      const msg = `Blocked by Bash AST guard: ${decision.reason ?? "destructive command"}`;
      setPolicyAlert(msg);
      termRef.current?.writeln(`[policy] ${msg}`);
      onCommandEvaluated(trimmed, decision);
      return;
    }
    if (decision && decision.decision === "require_approval") {
      const msg = `Approval required: ${decision.reason ?? "intrusive tool"}`;
      setPolicyAlert(msg);
      termRef.current?.writeln(`[policy] ${msg}`);
      onCommandEvaluated(trimmed, decision);
      return;
    }

    if (isTauriRuntime() && ptyLive) {
      void invokeNative("pty_write", { data: `${trimmed}\r` });
    } else {
      termRef.current?.writeln(`$ ${trimmed}`);
      if (trimmed === "clear") {
        termRef.current?.clear();
      } else if (trimmed === "help") {
        termRef.current?.writeln("Preview commands: help, status, clear, curl ...");
      } else if (trimmed === "status") {
        termRef.current?.writeln(
          `Target ${labBaseUrl}, proxy ${proxyAddr ?? "off"}, runtime browser preview`,
        );
      } else if (trimmed.includes("rm -rf")) {
        setPolicyAlert("Blocked by Bash AST guard: destructive rm -rf command");
        termRef.current?.writeln("[policy] Denied destructive rm -rf");
      } else {
        termRef.current?.writeln(
          `Queued command against ${labBaseUrl} (native shell execution runs inside Penta.app).`,
        );
      }
    }
    onCommandEvaluated(trimmed, decision);
    setCommandInput("");
  };

  return (
    <div className="penta-pane penta-pane-bordered">
      <div className="penta-subbar">
        <div className="penta-subbar-group">
          <span style={{ fontWeight: 600 }}>Shell</span>
          <span className={ptyLive ? "penta-tag penta-tag-accent" : "penta-tag"}>
            {ptyLive ? "Native PTY" : "Preview"}
          </span>
          {proxyAddr && <span className="penta-tag">Proxy {proxyAddr}</span>}
        </div>
        <button
          type="button"
          className="penta-btn penta-btn-sm penta-btn-ghost"
          aria-label="Clear terminal"
          onClick={() => termRef.current?.clear()}
        >
          <Trash2 size={13} />
          Clear
        </button>
      </div>

      {policyAlert && (
        <div className="penta-notice">
          <span className="penta-subbar-group">
            <ShieldAlert size={14} />
            {policyAlert}
          </span>
          <button
            type="button"
            className="penta-btn penta-btn-sm penta-btn-ghost"
            onClick={() => setPolicyAlert(null)}
          >
            Dismiss
          </button>
        </div>
      )}

      <div
        ref={containerRef}
        style={{
          flex: 1,
          minWidth: 0,
          minHeight: 0,
          width: "100%",
          overflow: "hidden",
          padding: "var(--space-sm) var(--space-md)",
        }}
      />

      <div
        style={{
          display: "flex",
          gap: "var(--space-xs)",
          padding: "var(--space-xs) var(--space-md)",
          borderTop: "var(--rule-hair) solid var(--color-rule)",
          background: "var(--color-paper)",
        }}
      >
        <input
          aria-label="Terminal command input"
          value={commandInput}
          onChange={(e) => setCommandInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              void handleRun();
            }
          }}
          placeholder={`Enter command (example: curl -i ${labBaseUrl}/api/invoices/101)`}
          className="penta-input penta-mono"
          style={{ flex: 1 }}
        />
        <button
          type="button"
          className="penta-btn penta-btn-primary"
          onClick={() => void handleRun()}
        >
          <Play size={12} />
          Run
        </button>
      </div>
    </div>
  );
}
