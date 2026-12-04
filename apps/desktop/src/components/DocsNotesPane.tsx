import { BookOpen, Eye, FileText, Pencil, Save } from "lucide-react";
import { useState } from "react";
import { MarkdownView } from "../lib/markdown";
import type { PluginItem } from "../lib/types";

interface Props {
  notes: string;
  onChangeNotes: (next: string) => void;
  onSaveNotes: () => void;
  notesSavedLabel: string;
  activeGuidePlugin: PluginItem | null;
  onPasteToTerminal: (cmd: string) => void;
}

export function DocsNotesPane({
  notes,
  onChangeNotes,
  onSaveNotes,
  notesSavedLabel,
  activeGuidePlugin,
  onPasteToTerminal,
}: Props) {
  const [tab, setTab] = useState<"notes" | "guide">(activeGuidePlugin ? "guide" : "notes");
  const [previewNotes, setPreviewNotes] = useState(false);

  return (
    <div
      style={{
        display: "flex",
        flexDirection: "column",
        height: "100%",
        minHeight: 0,
        background: "var(--penta-surface)",
      }}
    >
      <div className="penta-pane-header">
        <div className="penta-tabs">
          <button
            type="button"
            className={`penta-tab ${tab === "notes" ? "active" : ""}`}
            onClick={() => setTab("notes")}
          >
            <FileText size={12} />
            notes.md
          </button>
          <button
            type="button"
            className={`penta-tab ${tab === "guide" ? "active" : ""}`}
            onClick={() => setTab("guide")}
          >
            <BookOpen size={12} />
            {activeGuidePlugin ? `GUIDE.md · ${activeGuidePlugin.id}` : "GUIDE.md"}
          </button>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: "0.4rem" }}>
          {tab === "notes" && (
            <>
              <span style={{ fontSize: "11px", color: "var(--penta-soft)" }}>
                {notesSavedLabel}
              </span>
              <button
                type="button"
                className="penta-btn penta-btn-sm"
                onClick={() => setPreviewNotes((p) => !p)}
              >
                {previewNotes ? <Pencil size={12} /> : <Eye size={12} />}
                {previewNotes ? "Edit" : "Preview"}
              </button>
              <button
                type="button"
                className="penta-btn penta-btn-sm penta-btn-accent-ghost"
                onClick={onSaveNotes}
              >
                <Save size={12} />
                Save
              </button>
            </>
          )}
          {tab === "guide" && <span className="penta-pill">Zero-Install Learning Card</span>}
        </div>
      </div>

      {tab === "notes" ? (
        previewNotes ? (
          <div style={{ flex: 1, overflow: "auto", padding: "0.85rem 1rem" }}>
            <MarkdownView markdown={notes} onPasteCode={onPasteToTerminal} />
          </div>
        ) : (
          <textarea
            aria-label="Engagement notes markdown"
            value={notes}
            onChange={(e) => onChangeNotes(e.target.value)}
            style={{
              flex: 1,
              width: "100%",
              border: "none",
              padding: "0.85rem 1rem",
              resize: "none",
              fontFamily: "var(--penta-mono)",
              fontSize: "12px",
              lineHeight: 1.6,
              background: "var(--penta-surface)",
              outline: "none",
            }}
          />
        )
      ) : (
        <div style={{ flex: 1, overflow: "auto", padding: "0.85rem 1rem" }}>
          <MarkdownView
            markdown={
              activeGuidePlugin
                ? activeGuidePlugin.guideMarkdown
                : "# Plugin Learning Guides\n\nSelect **Guide** on any plugin in the left sidebar to inspect its beginner documentation and copy example commands without installing anything."
            }
            onPasteCode={onPasteToTerminal}
          />
        </div>
      )}
    </div>
  );
}
