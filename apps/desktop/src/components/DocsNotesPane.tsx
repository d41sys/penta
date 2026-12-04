import { useState } from "react";
import { MarkdownView } from "../lib/markdown";
import { SaveDiskIcon } from "./PentaIcons";

interface Props {
  notes: string;
  onChangeNotes: (next: string) => void;
  onSaveNotes: () => void;
  notesSavedLabel: string;
  onPasteToTerminal: (cmd: string) => void;
}

export function DocsNotesPane({
  notes,
  onChangeNotes,
  onSaveNotes,
  notesSavedLabel,
  onPasteToTerminal,
}: Props) {
  const [viewMode, setViewMode] = useState<"split" | "edit" | "preview">("split");

  const handleEditorKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "s") {
      e.preventDefault();
      onSaveNotes();
    }
  };

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <div className="wb-seg">
          {(["edit", "split", "preview"] as const).map((m) => (
            <button
              key={m}
              type="button"
              className={`wb-seg-btn ${viewMode === m ? "active" : ""}`}
              onClick={() => setViewMode(m)}
            >
              {`${m[0]?.toUpperCase() ?? ""}${m.slice(1)}`}
            </button>
          ))}
        </div>

        <div className="wb-toolbar-group">
          <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-muted)" }}>
            {notesSavedLabel}
          </span>
          <button type="button" className="wb-btn wb-btn-primary" onClick={onSaveNotes}>
            <SaveDiskIcon size={13} strokeWidth={1.6} />
            Save
          </button>
        </div>
      </div>

      {viewMode === "split" ? (
        <div className="wb-split-h">
          <div className="wb-pane wb-pane-right-border">
            <textarea
              aria-label="Engagement notes markdown"
              value={notes}
              onChange={(e) => onChangeNotes(e.target.value)}
              onKeyDown={handleEditorKeyDown}
              className="wb-textarea"
              style={{ flex: 1, border: "none", borderRadius: 0, padding: "var(--space-md)" }}
            />
          </div>
          <div className="wb-pane">
            <div className="wb-scroll" style={{ padding: "var(--space-md) var(--space-lg)" }}>
              <MarkdownView markdown={notes} onPasteCode={onPasteToTerminal} />
            </div>
          </div>
        </div>
      ) : viewMode === "edit" ? (
        <textarea
          aria-label="Engagement notes markdown"
          value={notes}
          onChange={(e) => onChangeNotes(e.target.value)}
          onKeyDown={handleEditorKeyDown}
          className="wb-textarea"
          style={{ flex: 1, border: "none", borderRadius: 0, padding: "var(--space-md)" }}
        />
      ) : (
        <div className="wb-scroll" style={{ padding: "var(--space-md) var(--space-lg)" }}>
          <MarkdownView markdown={notes} onPasteCode={onPasteToTerminal} />
        </div>
      )}
    </div>
  );
}
