import { useState } from "react";
import type { PluginItem } from "../lib/types";

interface Props {
  notes: string;
  onChangeNotes: (next: string) => void;
  activeGuidePlugin: PluginItem | null;
}

export function DocsNotesPane({ notes, onChangeNotes, activeGuidePlugin }: Props) {
  const [tab, setTab] = useState<"notes" | "guide">(activeGuidePlugin ? "guide" : "notes");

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
        <div style={{ display: "flex", gap: "0.4rem" }}>
          <button
            type="button"
            className={`penta-btn ${tab === "notes" ? "penta-btn-accent-ghost" : ""}`}
            onClick={() => setTab("notes")}
          >
            notes.md
          </button>
          <button
            type="button"
            className={`penta-btn ${tab === "guide" ? "penta-btn-accent-ghost" : ""}`}
            onClick={() => setTab("guide")}
          >
            {activeGuidePlugin ? `GUIDE.md (${activeGuidePlugin.id})` : "GUIDE.md"}
          </button>
        </div>
        <span className="penta-pill">Portable Markdown</span>
      </div>

      {tab === "notes" ? (
        <textarea
          aria-label="Engagement notes markdown"
          value={notes}
          onChange={(e) => onChangeNotes(e.target.value)}
          style={{
            flex: 1,
            width: "100%",
            border: "none",
            padding: "0.75rem",
            resize: "none",
            fontFamily: "var(--penta-mono)",
            fontSize: "12px",
            lineHeight: 1.55,
            background: "#ffffff",
          }}
        />
      ) : (
        <pre
          style={{
            flex: 1,
            padding: "0.75rem",
            overflow: "auto",
            fontFamily: "var(--penta-mono)",
            fontSize: "12px",
            lineHeight: 1.55,
            whiteSpace: "pre-wrap",
            color: "var(--penta-ink)",
          }}
        >
          {activeGuidePlugin
            ? activeGuidePlugin.guideMarkdown
            : "# Plugin Guides\n\nSelect any plugin in the left sidebar to inspect its beginner GUIDE.md without installing it first."}
        </pre>
      )}
    </div>
  );
}
