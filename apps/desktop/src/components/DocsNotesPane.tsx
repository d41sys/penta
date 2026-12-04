import { Eye, Pencil, Save } from "lucide-react";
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
  const [tab, setTab] = useState<"notes" | "guide">("notes");
  const [previewNotes, setPreviewNotes] = useState(false);

  return (
    <div className="penta-pane">
      <div className="penta-subbar">
        <div className="penta-tabs">
          <button
            type="button"
            className={`penta-tab ${tab === "notes" ? "active" : ""}`}
            onClick={() => setTab("notes")}
          >
            Notes
          </button>
          <button
            type="button"
            className={`penta-tab ${tab === "guide" ? "active" : ""}`}
            onClick={() => setTab("guide")}
          >
            {activeGuidePlugin ? `${activeGuidePlugin.id} guide` : "Guide"}
          </button>
        </div>

        <div className="penta-subbar-group">
          {tab === "notes" && (
            <>
              <span style={{ fontSize: "var(--text-xs)", color: "var(--color-muted)" }}>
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
                className="penta-btn penta-btn-sm penta-btn-accent"
                onClick={onSaveNotes}
              >
                <Save size={12} />
                Save
              </button>
            </>
          )}
        </div>
      </div>

      {tab === "notes" ? (
        previewNotes ? (
          <div className="penta-pane-scroll">
            <MarkdownView markdown={notes} onPasteCode={onPasteToTerminal} />
          </div>
        ) : (
          <textarea
            aria-label="Engagement notes markdown"
            value={notes}
            onChange={(e) => onChangeNotes(e.target.value)}
            className="penta-textarea"
            style={{
              flex: 1,
              width: "100%",
              border: "none",
              borderRadius: 0,
              padding: "var(--space-md) var(--space-lg)",
            }}
          />
        )
      ) : (
        <div className="penta-pane-scroll">
          <MarkdownView
            markdown={
              activeGuidePlugin
                ? activeGuidePlugin.guideMarkdown
                : "# Plugin guides\n\nOpen the Plugins tab to browse tools and read their guides without installing them."
            }
            onPasteCode={onPasteToTerminal}
          />
        </div>
      )}
    </div>
  );
}
