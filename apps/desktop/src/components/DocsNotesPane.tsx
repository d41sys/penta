import { useRef, useState } from "react";
import { MarkdownView } from "../lib/markdown";
import { useDirectionalSlide } from "../lib/useFlipSlide";
import { DisketteIcon } from "./PentaIcons";
import { SlidingSeg } from "./SlidingSeg";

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
  const notesBodyRef = useRef<HTMLDivElement | null>(null);

  useDirectionalSlide(notesBodyRef, viewMode, ["edit", "split", "preview"], 28, 240);

  const handleEditorKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "s") {
      e.preventDefault();
      onSaveNotes();
    }
  };

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <SlidingSeg activeKey={viewMode}>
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
        </SlidingSeg>

        <div className="wb-toolbar-group">
          <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-muted)" }}>
            {notesSavedLabel}
          </span>
          <button type="button" className="wb-btn wb-btn-primary" onClick={onSaveNotes}>
            <DisketteIcon size={14} />
            Save
          </button>
        </div>
      </div>

      <div ref={notesBodyRef} className="wb-pane" style={{ flex: 1 }}>
        {viewMode === "split" ? (
          <div className="wb-split-h">
            <div className="wb-pane wb-pane-right-border">
              <textarea
                aria-label="Engagement notes markdown"
                value={notes}
                onChange={(e) => onChangeNotes(e.target.value)}
                onKeyDown={handleEditorKeyDown}
                className="wb-textarea pro-editor-flush"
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
            className="wb-textarea pro-editor-flush"
          />
        ) : (
          <div className="wb-scroll" style={{ padding: "var(--space-md) var(--space-lg)" }}>
            <MarkdownView markdown={notes} onPasteCode={onPasteToTerminal} />
          </div>
        )}
      </div>
    </div>
  );
}
