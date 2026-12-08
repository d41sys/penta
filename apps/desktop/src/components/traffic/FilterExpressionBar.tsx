import { useEffect, useState } from "react";
import {
  deleteSavedExpression,
  loadSavedExpressions,
  type SavedFilterExpression,
  saveExpression,
} from "../../lib/historyFilter";
import { ProSelect } from "../ProSelect";

const FIELDS =
  "method host path url status code length mime title ext tool duration params tls color note tag tags bookmarked has_note id; req. / resp. prefixes (req.host, resp.code), req.header resp.header req.headers resp.headers req.body resp.body req resp";
const OPERATORS =
  "= ~ field:value (contains for text, equals for numbers) · == != (whole value) · < <= > >= · contains startswith endswith matches";
const EXAMPLE = 'method == "POST" and status >= 500 and resp.body matches /exception/i';
const SHORT_EXAMPLE = "req.host:127.0.0.1:3000 and resp.code>=400";

function readStorage(): Storage | null {
  return typeof window !== "undefined" && window.localStorage ? window.localStorage : null;
}

function FilterLanguageHelp({ onClose }: { onClose: () => void }) {
  const row = (label: string, body: string) => (
    <div style={{ display: "grid", gridTemplateColumns: "72px 1fr", gap: "var(--space-xs)" }}>
      <span style={{ color: "var(--ink-muted)" }}>{label}</span>
      <span className="mono" style={{ whiteSpace: "pre-line" }}>
        {body}
      </span>
    </div>
  );
  return (
    <div
      role="dialog"
      aria-label="HTTPQL reference"
      style={{
        position: "absolute",
        top: "calc(100% + 4px)",
        left: 0,
        zIndex: 20,
        width: 460,
        maxWidth: "90vw",
        padding: "var(--space-sm)",
        display: "flex",
        flexDirection: "column",
        gap: 6,
        fontSize: "var(--text-2xs)",
        background: "var(--bg-surface)",
        border: "1px solid var(--border-subtle)",
        borderRadius: 6,
      }}
    >
      <div style={{ display: "flex", justifyContent: "space-between" }}>
        <strong>HTTPQL</strong>
        <button type="button" className="wb-btn wb-btn-xs wb-btn-ghost" onClick={onClose}>
          ✕
        </button>
      </div>
      {row("Fields", FIELDS)}
      {row("Operators", OPERATORS)}
      {row(
        "Values",
        "\"text\" or 'text', bare words (up to the next space or paren), numbers, true / false, /regex/i after matches == !=",
      )}
      {row("Logic", "and or not (or && || !), parentheses")}
      {row(
        "Text",
        "a bare word or quoted string that is not a field searches method, host, path, note and tags",
      )}
      {row("Examples", `${EXAMPLE}\n${SHORT_EXAMPLE}\nadmin and not tag:reviewed`)}
      <span style={{ color: "var(--ink-muted)" }}>
        String comparisons ignore case. A field alone is true when non-empty, non-zero or true.
        Press Enter or leave the field to apply.
      </span>
    </div>
  );
}

/**
 * HTTPQL input with saved expressions per workspace. The expression is applied on
 * Enter or blur; `error` is the store's rejection, shown inline while the last results stay.
 */
export function FilterExpressionBar({
  value,
  onApply,
  error,
  workspaceName,
}: {
  value: string;
  onApply: (expression: string) => void;
  error: string | null;
  workspaceName: string;
}) {
  const [draft, setDraft] = useState(value);
  const [showHelp, setShowHelp] = useState(false);
  const [saved, setSaved] = useState<SavedFilterExpression[]>([]);
  const [savedName, setSavedName] = useState("");

  useEffect(() => setDraft(value), [value]);

  useEffect(() => {
    const storage = readStorage();
    setSaved(storage ? loadSavedExpressions(storage, workspaceName) : []);
  }, [workspaceName]);

  const apply = (expression: string) => {
    const trimmed = expression.trim();
    setDraft(trimmed);
    if (trimmed !== value) onApply(trimmed);
  };

  const handleSave = () => {
    const name = savedName.trim();
    const storage = readStorage();
    if (!name || !storage || !draft.trim()) return;
    setSaved(saveExpression(storage, workspaceName, saved, { name, expression: draft.trim() }));
    apply(draft);
  };

  const handleDelete = () => {
    const name = savedName.trim();
    const storage = readStorage();
    if (!name || !storage) return;
    setSaved(deleteSavedExpression(storage, workspaceName, saved, name));
    setSavedName("");
  };

  return (
    <div
      className="wb-toolbar-group"
      style={{ width: "100%", flexWrap: "wrap", gap: "var(--space-xs)", rowGap: 4 }}
    >
      <div style={{ position: "relative", display: "flex", flex: 1, minWidth: 260, gap: 4 }}>
        <button
          type="button"
          className={`pro-chip ${showHelp ? "active" : ""}`}
          aria-pressed={showHelp}
          aria-label="HTTPQL help"
          title="HTTPQL help"
          onClick={() => setShowHelp((v) => !v)}
        >
          HTTPQL
        </button>
        <input
          aria-label="HTTPQL filter"
          aria-invalid={error !== null}
          className="wb-input mono"
          style={{
            flex: 1,
            ...(error ? { borderColor: "var(--danger)" } : {}),
          }}
          value={draft}
          spellCheck={false}
          placeholder={`HTTPQL: ${EXAMPLE}`}
          onChange={(e) => setDraft(e.target.value)}
          onBlur={() => apply(draft)}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              e.preventDefault();
              apply(draft);
            } else if (e.key === "Escape") {
              e.preventDefault();
              setDraft(value);
            }
          }}
        />
        {(draft || value) && (
          <button
            type="button"
            className="wb-btn wb-btn-xs"
            aria-label="Clear filter expression"
            onClick={() => apply("")}
          >
            ✕
          </button>
        )}
        {showHelp && <FilterLanguageHelp onClose={() => setShowHelp(false)} />}
      </div>
      <ProSelect
        ariaLabel="Saved HTTPQL filters"
        value=""
        options={[
          { value: "", label: "Saved filters…" },
          ...saved.map((s) => ({ value: s.name, label: s.name })),
        ]}
        onChange={(name) => {
          const entry = saved.find((s) => s.name === name);
          if (entry) {
            setSavedName(entry.name);
            apply(entry.expression);
          }
        }}
      />
      <input
        aria-label="Saved filter name"
        className="wb-input"
        style={{ width: 130 }}
        value={savedName}
        onChange={(e) => setSavedName(e.target.value)}
        placeholder="Filter name"
      />
      <button
        type="button"
        className="wb-btn wb-btn-xs"
        disabled={!savedName.trim() || !draft.trim()}
        onClick={handleSave}
      >
        Save
      </button>
      <button
        type="button"
        className="wb-btn wb-btn-xs"
        disabled={!saved.some((s) => s.name === savedName.trim())}
        onClick={handleDelete}
      >
        Delete
      </button>
      {error && (
        <span
          role="alert"
          className="mono"
          style={{ width: "100%", fontSize: "var(--text-2xs)", color: "var(--danger)" }}
        >
          {error}
        </span>
      )}
    </div>
  );
}
