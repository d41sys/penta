import { useMemo, useRef, useState } from "react";
import {
  type AgentAttachment,
  type AgentDocument,
  type AgentLlm,
  addAgentDocument,
  applySlashSuggestion,
  attachmentKey,
  buildAgentPrompt,
  formatBytes,
  MAX_AGENT_DOCUMENT_BYTES,
  MAX_AGENT_DOCUMENTS,
  parseAgentInput,
  type QueuedPrompt,
  removeAgentDocument,
  removeAgentQueuedPrompt,
  sendAgentPrompt,
  slashSuggestions,
} from "../../lib/agentTasks";
import type { PlaybookSkillItem } from "../../lib/types";
import { ArrowUpIcon, CloseIcon } from "../PentaIcons";
import { RuneBadge } from "../RunePrimitives";

export function AgentComposer({
  taskId,
  running,
  llm,
  skills,
  attachments,
  queue,
  documents,
  onRemoveAttachment,
  onSent,
  onError,
}: {
  taskId: number;
  running: boolean;
  llm: AgentLlm;
  skills: PlaybookSkillItem[];
  attachments: AgentAttachment[];
  queue: QueuedPrompt[];
  documents: AgentDocument[];
  onRemoveAttachment: (key: string) => void;
  onSent: () => void;
  onError: (message: string) => void;
}) {
  const [text, setText] = useState("");
  const [notice, setNotice] = useState<string | null>(null);
  const [highlight, setHighlight] = useState(0);
  const [sending, setSending] = useState(false);
  const fileRef = useRef<HTMLInputElement | null>(null);
  const suggestions = useMemo(() => slashSuggestions(text, skills), [text, skills]);
  const active = suggestions.length > 0 ? Math.min(highlight, suggestions.length - 1) : -1;

  const pick = (command: string) => {
    setText((prev) => applySlashSuggestion(prev, command));
    setHighlight(0);
  };

  const send = async () => {
    const parsed = parseAgentInput(
      text,
      skills.map((skill) => skill.id),
    );
    if (parsed.error) {
      setNotice(parsed.error);
      return;
    }
    if (!parsed.text) return;
    setNotice(null);
    setSending(true);
    try {
      await sendAgentPrompt(taskId, buildAgentPrompt(parsed, attachments), llm);
      setText("");
      onSent();
    } catch (err) {
      onError(String(err));
    } finally {
      setSending(false);
    }
  };

  const attachDocument = async (file: File) => {
    if (file.size > MAX_AGENT_DOCUMENT_BYTES) {
      onError(`${file.name} is larger than ${formatBytes(MAX_AGENT_DOCUMENT_BYTES)}.`);
      return;
    }
    try {
      await addAgentDocument(taskId, file.name, await file.text());
    } catch (err) {
      onError(String(err));
    }
  };

  return (
    <div className="codex-composer-dock wb-stack">
      {queue.length > 0 && (
        <section className="wb-stack" aria-label="Queued prompts">
          <span className="wb-muted">Queued, runs after the current turn</span>
          {queue.map((item, index) => (
            <div
              // Queue items have no id; the backend addresses them by position.
              // biome-ignore lint/suspicious/noArrayIndexKey: position is the identity
              key={index}
              className="wb-row-wrap"
            >
              <span style={{ flex: 1, whiteSpace: "pre-wrap" }}>
                {item.goal ? `Goal: ${item.goal} · ` : ""}
                {item.text}
              </span>
              <button
                type="button"
                className="wb-term-icon-btn"
                aria-label="Remove queued prompt"
                onClick={() =>
                  void removeAgentQueuedPrompt(taskId, index).catch((err) => onError(String(err)))
                }
              >
                <CloseIcon size={12} />
              </button>
            </div>
          ))}
        </section>
      )}
      {notice && (
        <pre className="wb-code-pre" role="alert">
          {notice}
        </pre>
      )}
      <div className="codex-composer">
        {(attachments.length > 0 || documents.length > 0) && (
          <div className="wb-row-wrap" style={{ padding: "var(--space-2xs) var(--space-xs) 0" }}>
            {attachments.map((att) => {
              const key = attachmentKey(att);
              return (
                <span key={key} className="wb-chip">
                  {att.kind === "finding" ? "Finding: " : ""}
                  {att.label}
                  <button
                    type="button"
                    className="wb-term-icon-btn"
                    aria-label={`Remove ${att.label}`}
                    onClick={() => onRemoveAttachment(key)}
                  >
                    <CloseIcon size={11} />
                  </button>
                </span>
              );
            })}
            {documents.map((doc) => (
              <span key={doc.name} className="wb-chip" title="Document available to the agent">
                {doc.name} · {formatBytes(doc.bytes)}
                <button
                  type="button"
                  className="wb-term-icon-btn"
                  aria-label={`Remove document ${doc.name}`}
                  onClick={() =>
                    void removeAgentDocument(taskId, doc.name).catch((err) => onError(String(err)))
                  }
                >
                  <CloseIcon size={11} />
                </button>
              </span>
            ))}
          </div>
        )}
        <textarea
          rows={3}
          aria-label="Agent prompt"
          className="codex-textarea"
          value={text}
          placeholder="Describe what to test. Type / for skills, /goal to keep going until done."
          onChange={(e) => {
            setText(e.target.value);
            setHighlight(0);
          }}
          onKeyDown={(e) => {
            if (active >= 0 && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
              e.preventDefault();
              const step = e.key === "ArrowDown" ? 1 : suggestions.length - 1;
              setHighlight((active + step) % suggestions.length);
            } else if (active >= 0 && (e.key === "Tab" || (e.key === "Enter" && !e.shiftKey))) {
              e.preventDefault();
              pick(suggestions[active]?.command ?? "");
            } else if (e.key === "Enter" && !e.shiftKey) {
              e.preventDefault();
              if (!sending) void send();
            }
          }}
        />
        {suggestions.length > 0 && (
          <div role="listbox" aria-label="Commands" className="wb-stack" style={{ padding: 4 }}>
            {suggestions.map((item, index) => (
              <button
                key={item.command}
                type="button"
                role="option"
                aria-selected={index === active}
                className={`wb-btn wb-btn-xs ${index === active ? "wb-btn-primary" : "wb-btn-ghost"}`}
                style={{ justifyContent: "flex-start" }}
                onMouseDown={(e) => e.preventDefault()}
                onClick={() => pick(item.command)}
              >
                <span className="mono">{item.command}</span>
                <span className="wb-muted">{item.description}</span>
              </button>
            ))}
          </div>
        )}
        <div className="codex-composer-bar">
          <div className="codex-composer-meta">
            <input
              ref={fileRef}
              type="file"
              hidden
              onChange={(e) => {
                const file = e.target.files?.[0];
                e.target.value = "";
                if (file) void attachDocument(file);
              }}
            />
            <button
              type="button"
              className="wb-btn wb-btn-xs wb-btn-ghost"
              disabled={documents.length >= MAX_AGENT_DOCUMENTS}
              title={`Text files up to ${formatBytes(MAX_AGENT_DOCUMENT_BYTES)}, at most ${MAX_AGENT_DOCUMENTS}`}
              onClick={() => fileRef.current?.click()}
            >
              Attach document
            </button>
            <RuneBadge variant="subtle" mono>
              {llm.provider} / {llm.model}
            </RuneBadge>
          </div>
          <div className="codex-composer-actions">
            <span className="codex-key-hint">Shift+Enter newline</span>
            <button
              type="button"
              aria-label={running ? "Queue prompt" : "Send prompt"}
              title={running ? "Queue (Enter)" : "Send (Enter)"}
              className="codex-send-btn"
              disabled={sending || !text.trim()}
              onClick={() => void send()}
            >
              <ArrowUpIcon size={15} />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
