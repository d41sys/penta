import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import { useEffect, useRef, useState } from "react";
import { invokeNative, isTauriRuntime, listenNative } from "../lib/ipc";

interface Props {
  pastedCommand: string | null;
  onConsumePaste: () => void;
  onExecuteCommand: (cmd: string) => void;
}

export function TerminalPane({ pastedCommand, onConsumePaste, onExecuteCommand }: Props) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const [commandInput, setCommandInput] = useState("");
  const [ptyLive, setPtyLive] = useState(false);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) {
      return;
    }
    const term = new Terminal({
      convertEol: true,
      cursorBlink: true,
      fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
      fontSize: 12,
      theme: {
        background: "#ffffff",
        foreground: "#1e293b",
        cursor: "#1d4ed8",
        selectionBackground: "rgba(29, 78, 216, 0.16)",
      },
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(el);
    try {
      fit.fit();
    } catch {
      // Non-layout test environments ignore fit errors
    }
    termRef.current = term;

    let disposed = false;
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
      term.writeln(
        "\x1b[34m[penta-pty]\x1b[0m Workspace shell ready (HTTP_PROXY=http://127.0.0.1:8788)",
      );
      term.writeln(
        "\x1b[90mZero pre-installed scanners. Type a command or click 'Send to Terminal' in Mentor Lens.\x1b[0m",
      );
    }

    return () => {
      disposed = true;
      dataSub.dispose();
      unlisten?.();
      term.dispose();
      termRef.current = null;
    };
  }, []);

  useEffect(() => {
    if (pastedCommand) {
      setCommandInput(pastedCommand);
      if (isTauriRuntime() && ptyLive) {
        void invokeNative("pty_paste_for_review", { command: pastedCommand });
      } else {
        termRef.current?.writeln(
          `\x1b[34m# Mentor pasted (press Run to execute):\x1b[0m ${pastedCommand}`,
        );
      }
      onConsumePaste();
    }
  }, [pastedCommand, ptyLive, onConsumePaste]);

  const handleRun = () => {
    const trimmed = commandInput.trim();
    if (!trimmed) {
      return;
    }
    if (isTauriRuntime() && ptyLive) {
      void invokeNative("pty_write", { data: `${trimmed}\r` });
    } else {
      termRef.current?.writeln(`$ ${trimmed}`);
    }
    onExecuteCommand(trimmed);
    setCommandInput("");
  };

  return (
    <div
      style={{
        display: "flex",
        flexDirection: "column",
        height: "100%",
        background: "#ffffff",
        border: "1px solid var(--penta-rule)",
        borderRadius: "6px",
        overflow: "hidden",
      }}
    >
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          padding: "0.45rem 0.75rem",
          background: "var(--penta-paper-2)",
          borderBottom: "1px solid var(--penta-rule)",
        }}
      >
        <span style={{ fontWeight: 600, fontSize: "12px" }}>Built-in Terminal (portable-pty)</span>
        <span className={ptyLive ? "penta-pill penta-pill-accent" : "penta-pill"}>
          {ptyLive ? "Live Native PTY" : "HTTP_PROXY Active"}
        </span>
      </div>
      <div ref={containerRef} style={{ flex: 1, minHeight: "160px", padding: "0.5rem" }} />
      <div
        style={{
          display: "flex",
          gap: "0.5rem",
          padding: "0.5rem",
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
              handleRun();
            }
          }}
          placeholder="Type command (e.g., curl -i http://127.0.0.1:3000/api/invoices/101)"
          style={{
            flex: 1,
            padding: "0.35rem 0.5rem",
            borderRadius: "4px",
            border: "1px solid var(--penta-rule-solid)",
            background: "#ffffff",
            fontFamily: "var(--penta-mono)",
            fontSize: "12px",
          }}
        />
        <button type="button" className="penta-btn penta-btn-primary" onClick={handleRun}>
          Run
        </button>
      </div>
    </div>
  );
}
