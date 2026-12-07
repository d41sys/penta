import { useEffect, useRef, useState } from "react";
import type { LoaderStyle } from "../lib/appearance";
import { invokeNative } from "../lib/ipc";
import { MarkdownView } from "../lib/markdown";
import type { LlmConfig, SideQuestionAnswer } from "../lib/types";
import { ArrowUpIcon, CloseIcon, InfoCircleIcon } from "./PentaIcons";
import { PentaSpinner } from "./PentaSpinner";
import { RuneBadge } from "./RunePrimitives";

interface Props {
  open: boolean;
  llmConfig: LlmConfig;
  spinnerStyle: LoaderStyle;
  onClose: () => void;
  onSendToTerminal: (cmd: string) => void;
}

interface SideExchange {
  id: number;
  question: string;
  answer: string;
  usedLlm: boolean;
}

/**
 * ARTEX-inspired context-isolated `/btw` read-only analysis drawer.
 * Reads a bounded workspace snapshot with zero tool execution and never mutates the main agent thread.
 */
export function SideQuestionDrawer({
  open,
  llmConfig,
  spinnerStyle,
  onClose,
  onSendToTerminal,
}: Props) {
  const [question, setQuestion] = useState("");
  const [busy, setBusy] = useState(false);
  const [items, setItems] = useState<SideExchange[]>([]);
  const nextIdRef = useRef(1);

  useEffect(() => {
    if (!open || typeof window === "undefined") {
      return;
    }
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [open, onClose]);

  if (!open) {
    return null;
  }

  const handleAsk = async () => {
    const q = question.trim();
    if (!q || busy) {
      return;
    }
    setBusy(true);
    setQuestion("");
    try {
      const res = await invokeNative<SideQuestionAnswer>("ask_side_question_cmd", {
        question: q,
        provider: llmConfig.provider,
        baseUrl: llmConfig.baseUrl,
        model: llmConfig.model,
        apiKey: llmConfig.apiKey || null,
      });
      const id = nextIdRef.current++;
      if (res) {
        setItems((prev) => [
          ...prev,
          { id, question: q, answer: res.answer, usedLlm: res.used_llm },
        ]);
      } else {
        setItems((prev) => [
          ...prev,
          {
            id,
            question: q,
            answer:
              "### Read-only `/btw` preview\n\nInside **Penta.app**, `/btw` inspects a nonce-framed snapshot of your findings, recent HTTP traffic, and Coverage Ledger with zero tool execution.",
            usedLlm: false,
          },
        ]);
      }
    } catch (err) {
      const id = nextIdRef.current++;
      setItems((prev) => [
        ...prev,
        {
          id,
          question: q,
          answer: `Side-question error: ${String(err)}`,
          usedLlm: false,
        },
      ]);
    } finally {
      setBusy(false);
    }
  };

  return (
    <aside className="codex-btw-drawer" aria-label="Read-only side question drawer">
      <div className="wb-pane-header">
        <div className="wb-toolbar-group">
          <InfoCircleIcon size={14} className="tern-pane-icon" />
          <span style={{ color: "var(--ink-bright)", fontWeight: 600 }}>Side Question</span>
          <RuneBadge variant="subtle" mono>
            /btw · read-only
          </RuneBadge>
        </div>
        <div className="wb-toolbar-group">
          {items.length > 0 && (
            <button
              type="button"
              className="wb-btn wb-btn-xs wb-btn-ghost"
              onClick={() => setItems([])}
            >
              Clear
            </button>
          )}
          <button
            type="button"
            className="wb-term-icon-btn"
            aria-label="Close side question drawer"
            onClick={onClose}
          >
            <CloseIcon size={13} />
          </button>
        </div>
      </div>

      <div className="wb-scroll codex-btw-body">
        {items.length === 0 && !busy ? (
          <div className="codex-btw-empty">
            <strong>Context-isolated Q&amp;A</strong>
            <span>
              Ask about captured findings, traffic, coverage gaps, or CWE/WSTG guidance without
              affecting the main autonomous conversation or executing tools.
            </span>
          </div>
        ) : (
          items.map((item) => (
            <div key={item.id} className="codex-btw-item">
              <div className="codex-btw-q">{item.question}</div>
              <div className="codex-btw-a">
                <MarkdownView markdown={item.answer} onPasteCode={onSendToTerminal} />
              </div>
            </div>
          ))
        )}
        {busy && (
          <div className="codex-turn-thinking">
            <PentaSpinner variant={spinnerStyle} size={14} label="Analyzing workspace snapshot" />
            <span className="codex-thinking-sub">Reading workspace snapshot…</span>
          </div>
        )}
      </div>

      <div className="codex-btw-input-wrap">
        <input
          aria-label="Side question input"
          className="wb-input"
          style={{ flex: 1 }}
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !busy) {
              e.preventDefault();
              void handleAsk();
            }
          }}
          placeholder="Ask /btw about findings, scope, or CWE…"
        />
        <button
          type="button"
          className="codex-send-btn"
          aria-label="Send side question"
          disabled={busy || !question.trim()}
          onClick={() => void handleAsk()}
        >
          {busy ? <PentaSpinner variant={spinnerStyle} size={13} /> : <ArrowUpIcon size={14} />}
        </button>
      </div>
    </aside>
  );
}
