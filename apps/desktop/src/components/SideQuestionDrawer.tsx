import { useEffect, useRef, useState } from "react";
import type { LoaderStyle } from "../lib/appearance";
import { invokeNative } from "../lib/ipc";
import { MarkdownView } from "../lib/markdown";
import type { LlmConfig, SideQuestionAnswer } from "../lib/types";
import { ArrowUpIcon, CloseIcon, InfoCircleIcon } from "./PentaIcons";
import { PentaSpinner } from "./PentaSpinner";
import { RuneBadge } from "./RunePrimitives";
import { Button, IconButton, Pressable, TextInput } from "./ui";

interface Props {
  open: boolean;
  llmConfig: LlmConfig;
  spinnerStyle: LoaderStyle;
  onClose: () => void;
  onSendToTerminal: (cmd: string) => void;
  /** Asked as soon as the drawer opens with it (`/btw <question>` from the command palette). */
  initialQuestion?: string;
  /** Overlay the window's right edge instead of sitting beside the Mentor conversation. */
  floating?: boolean;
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
  initialQuestion,
  floating = false,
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

  const ask = async (raw: string) => {
    const q = raw.trim();
    if (!q || busy) {
      return;
    }
    setBusy(true);
    setQuestion("");
    try {
      const res = await invokeNative<SideQuestionAnswer>("ask_side_question_cmd", {
        ask: {
          question: q,
          // Earlier model answers, so follow-ups ("and the second one?") keep their meaning.
          history: items
            .filter((item) => item.usedLlm)
            .map(({ question: prior, answer }) => ({ question: prior, answer })),
        },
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

  const askRef = useRef(ask);
  askRef.current = ask;
  // StrictMode runs effects twice; the palette's question must still be asked once.
  const askedInitialRef = useRef<string | undefined>(undefined);
  useEffect(() => {
    if (open && initialQuestion && askedInitialRef.current !== initialQuestion) {
      askedInitialRef.current = initialQuestion;
      void askRef.current(initialQuestion);
    }
  }, [open, initialQuestion]);

  if (!open) {
    return null;
  }

  return (
    <aside
      className={floating ? "codex-btw-drawer codex-btw-floating" : "codex-btw-drawer"}
      aria-label="Read-only side question drawer"
    >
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
            <Button variant="ghost" size="sm" onClick={() => setItems([])}>
              Clear
            </Button>
          )}
          <IconButton
            icon={<CloseIcon size={13} />}
            aria-label="Close side question drawer"
            onClick={onClose}
          />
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
        <TextInput
          aria-label="Side question input"
          style={{ flex: 1 }}
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !busy) {
              e.preventDefault();
              void ask(question);
            }
          }}
          placeholder="Ask /btw about findings, scope, or CWE…"
        />
        <Pressable
          className="codex-send-btn"
          aria-label="Send side question"
          disabled={busy || !question.trim()}
          onClick={() => void ask(question)}
        >
          {busy ? <PentaSpinner variant={spinnerStyle} size={13} /> : <ArrowUpIcon size={14} />}
        </Pressable>
      </div>
    </aside>
  );
}
