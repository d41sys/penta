import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import { Play, ShieldAlert, Terminal as TerminalIcon, Trash2 } from "lucide-react";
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
    const term = new Terminal({
      cols: 80,
      rows: 12,
      convertEol: true,
      cursorBlink: true,
      fontFamily: "JetBrains Mono, ui-monospace, SFMono-Regular, Menlo, monospace",
      fontSize: 12,
      lineHeight: 1.35,
      theme: {
        background: "#ffffff",
        foreground: "#1e293b",
        cursor: "#1d4ed8",
        selectionBackground: "rgba(29, 78, 216, 0.16)",
        blue: "#1d4ed8",
        brightBlack: "#64748b",
      },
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
        // Ignore fit during StrictMode unmount/remount or detached DOM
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
      typeof ResizeObserver !== "undefined"
        ? new ResizeObserver(() => {
            scheduleFit();
          })
        : null;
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
      term.writeln("\x1b[34m[penta-pty]\x1b[0m Workspace terminal ready (Browser Preview)");
      term.writeln(
        "\x1b[90mLaunch native shell with `npm run tauri:dev`. Type `help` or click any GUIDE.md snippet.\x1b[0m",
      );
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
        termRef.current?.writeln(
          `\x1b[34m# Pasted for review (press Run to execute):\x1b[0m ${pastedCommand}`,
        );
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

    // Check Bash AST Policy Gate first!
    const decision = await invokeNative<PolicyDecisionResult>("evaluate_terminal_command", {
      command: trimmed,
    });
    if (decision && decision.decision === "deny") {
      const msg = `Blocked by Bash AST Policy Gate: ${decision.reason ?? "destructive command"}`;
      setPolicyAlert(msg);
      termRef.current?.writeln(`\x1b[34m[penta-policy]\x1b[0m DENIED: ${msg}`);
      onCommandEvaluated(trimmed, decision);
      return;
    }
    if (decision && decision.decision === "require_approval") {
      const msg = `Approval required: ${decision.reason ?? "intrusive tool"}`;
      setPolicyAlert(msg);
      termRef.current?.writeln(`\x1b[34m[penta-policy]\x1b[0m APPROVAL REQUIRED: ${msg}`);
      onCommandEvaluated(trimmed, decision);
      return;
    }

    if (isTauriRuntime() && ptyLive) {
      void invokeNative("pty_write", { data: `${trimmed}\r` });
    } else {
      // Helpful local preview interpreter so browser users can test flows cleanly
      termRef.current?.writeln(`$ ${trimmed}`);
      if (trimmed === "clear") {
        termRef.current?.clear();
      } else if (trimmed === "help") {
        termRef.current?.writeln(
          "\x1b[90mCommands in preview: help, status, clear, curl ... (use `npm run tauri:dev` for real OS PTY)\x1b[0m",
        );
      } else if (trimmed === "status") {
        termRef.current?.writeln(
          `Target Lab: ${labBaseUrl} | Proxy: ${proxyAddr ?? "stopped"} | Mode: Browser Preview`,
        );
      } else if (trimmed.includes("rm -rf")) {
        setPolicyAlert("Blocked by Bash AST Policy Gate: destructive filesystem operation");
        termRef.current?.writeln(
          "\x1b[34m[penta-policy]\x1b[0m DENIED: destructive rm -rf blocked",
        );
      } else if (trimmed.startsWith("curl")) {
        termRef.current?.writeln(
          `\x1b[90m[preview] Queued scoped HTTP probe against ${labBaseUrl} (live wire capture runs in Tauri Desktop)\x1b[0m`,
        );
      } else {
        termRef.current?.writeln(
          `\x1b[90m[preview] Command checked by policy. Launch \`npm run tauri:dev\` to execute inside portable-pty.\x1b[0m`,
        );
      }
    }
    onCommandEvaluated(trimmed, decision);
    setCommandInput("");
  };

  return (
    <div
      style={{
        display: "flex",
        flexDirection: "column",
        height: "100%",
        width: "100%",
        minWidth: 0,
        minHeight: 0,
        overflow: "hidden",
        background: "var(--penta-surface)",
        borderBottom: "1px solid var(--penta-rule)",
      }}
    >
      <div className="penta-pane-header">
        <span className="penta-pane-title">
          <TerminalIcon size={14} strokeWidth={1.75} color="var(--penta-accent)" />
          Workspace Terminal
        </span>
        <div style={{ display: "flex", alignItems: "center", gap: "0.4rem" }}>
          <span className={ptyLive ? "penta-pill penta-pill-accent" : "penta-pill"}>
            {ptyLive ? "Native PTY" : "Preview PTY"}
          </span>
          {proxyAddr && <span className="penta-pill">HTTP_PROXY={proxyAddr}</span>}
          <button
            type="button"
            className="penta-btn penta-btn-sm penta-btn-ghost"
            title="Clear terminal"
            onClick={() => termRef.current?.clear()}
          >
            <Trash2 size={12} />
          </button>
        </div>
      </div>

      {policyAlert && (
        <div className="penta-notice">
          <span style={{ display: "inline-flex", alignItems: "center", gap: "0.4rem" }}>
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
          minHeight: "140px",
          width: "100%",
          overflow: "hidden",
          padding: "0.45rem 0.65rem",
        }}
      />

      <div
        style={{
          display: "flex",
          gap: "0.45rem",
          padding: "0.45rem 0.65rem",
          borderTop: "1px solid var(--penta-rule)",
          background: "var(--penta-paper)",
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
          placeholder={`Command checked by Bash AST guard (e.g. curl -i ${labBaseUrl}/api/invoices/101)`}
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
