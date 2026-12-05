import { useEffect, useRef, useState } from "react";
import { invokeNative } from "../lib/ipc";
import { MarkdownView } from "../lib/markdown";
import type { KnowledgeEntryItem, PlaybookSkillItem, WorkspaceFileItem } from "../lib/types";
import { useDirectionalSlide, useFlipIndicator } from "../lib/useFlipSlide";
import { AddIcon, DisketteIcon, MagnifierIcon, TrashBinMinimalisticIcon } from "./PentaIcons";
import { RuneBadge } from "./RunePrimitives";
import { SlidingChips } from "./SlidingChips";
import { SlidingSeg } from "./SlidingSeg";

interface Props {
  notes: string;
  onChangeNotes: (next: string) => void;
  onSaveNotes: () => void;
  notesSavedLabel: string;
  onPasteToTerminal: (cmd: string) => void;
}

type NotesTab = "edit" | "split" | "preview" | "files" | "skills" | "knowledge";
type KnowledgeFramework = "all" | "CWE" | "WSTG" | "ATT&CK";

const FALLBACK_SKILLS: PlaybookSkillItem[] = [
  {
    id: "api-surface-review",
    name: "API Surface & Endpoint Review",
    summary:
      "Structured checklist for mapping in-scope origins, REST/GraphQL routes, and auth boundaries.",
    category: "Recon",
    builtin: true,
    markdown:
      "# API Surface & Endpoint Review\n\n1. Confirm workspace scope allowlist and Noise Profile.\n2. Record baseline traffic through the MITM proxy and verify Asset Graph nodes.\n3. Log tested routes and negative results in the Coverage Ledger.",
  },
  {
    id: "authorization-role-diff",
    name: "Role & Object Authorization Audit",
    summary:
      "Systematic OWASP WSTG-ATHZ-04 workflow using sealed Vault credentials and Repeater Role Diff.",
    category: "Authorization",
    builtin: true,
    markdown:
      "# Role & Object Authorization Audit\n\n1. Seal `user_a` and `user_b` tokens in the Vault.\n2. Run **Role Diff** in Repeater against resource-scoped routes.\n3. Confirm ownership checks and document CWE-639 remediation.",
  },
  {
    id: "jwt-session-hardening",
    name: "JWT & Session Hardening Review",
    summary:
      "OWASP WSTG-SESS-10 verification steps for token signatures, claims, and cookie flags.",
    category: "Authentication",
    builtin: true,
    markdown:
      "# JWT & Session Hardening Review\n\n1. Confirm unsigned tokens are rejected (`CWE-347`).\n2. Verify `exp`, `iss`, and `aud` claims server-side.\n3. Check `HttpOnly`, `Secure`, and `SameSite` cookie attributes.",
  },
];

const FALLBACK_KNOWLEDGE: KnowledgeEntryItem[] = [
  {
    id: "CWE-639",
    framework: "CWE",
    title: "Authorization Bypass Through User-Controlled Key (IDOR / BOLA)",
    summary:
      "Application retrieves an object using an identifier supplied by the caller without confirming ownership.",
    verification_focus:
      "Compare authenticated responses for the same resource ID across two user roles in Repeater Role Diff.",
    remediation:
      "Enforce object-level ownership and role checks server-side on every read and write handler.",
    tags: ["idor", "bola", "authorization"],
  },
  {
    id: "WSTG-SESS-10",
    framework: "WSTG",
    title: "Testing JSON Web Tokens",
    summary:
      "OWASP WSTG checklist for reviewing JWT signature enforcement, claim validation, and storage.",
    verification_focus:
      "Check algorithm pinning, expiration validation, and secure cookie attributes.",
    remediation: "Enforce strict algorithm allowlists and short access-token lifetimes.",
    tags: ["wstg", "jwt", "session"],
  },
  {
    id: "T1190",
    framework: "ATT&CK",
    title: "Public-Facing Application Exposure Assessment",
    summary: "MITRE ATT&CK technique covering weaknesses in internet-facing web apps and APIs.",
    verification_focus:
      "Inventory exposed origins and authentication boundaries in the Asset Graph.",
    remediation: "Patch exposed services promptly and isolate administrative panels.",
    tags: ["attack", "mitre", "web"],
  },
];

export function DocsNotesPane({
  notes,
  onChangeNotes,
  onSaveNotes,
  notesSavedLabel,
  onPasteToTerminal,
}: Props) {
  const [viewMode, setViewMode] = useState<NotesTab>("split");
  const [skills, setSkills] = useState<PlaybookSkillItem[]>(FALLBACK_SKILLS);
  const [selectedSkillId, setSelectedSkillId] = useState<string>(FALLBACK_SKILLS[0]?.id ?? "");
  const [knowledgeQuery, setKnowledgeQuery] = useState("");
  const [knowledgeFw, setKnowledgeFw] = useState<KnowledgeFramework>("all");
  const [knowledgeEntries, setKnowledgeEntries] =
    useState<KnowledgeEntryItem[]>(FALLBACK_KNOWLEDGE);
  const [wsFiles, setWsFiles] = useState<WorkspaceFileItem[]>([]);
  const [selectedFile, setSelectedFile] = useState<string>("");
  const [fileContent, setFileContent] = useState<string>("");
  const [newFileName, setNewFileName] = useState<string>("");

  const notesBodyRef = useRef<HTMLDivElement | null>(null);
  const skillsWrapRef = useRef<HTMLDivElement | null>(null);
  const skillSliderRef = useRef<HTMLSpanElement | null>(null);

  useDirectionalSlide(
    notesBodyRef,
    viewMode,
    ["edit", "split", "preview", "files", "skills", "knowledge"],
    28,
    240,
  );

  useEffect(() => {
    if (viewMode === "files") {
      void invokeNative<WorkspaceFileItem[]>("list_workspace_files_cmd").then((res) => {
        if (res) {
          setWsFiles(res);
        } else if (wsFiles.length === 0) {
          setWsFiles([{ path: "notes.md", is_dir: false, bytes: notes.length }]);
        }
      });
    }
  }, [viewMode, notes.length, wsFiles.length]);

  useEffect(() => {
    if (viewMode === "skills") {
      void invokeNative<PlaybookSkillItem[]>("list_playbook_skills_cmd").then((res) => {
        if (res && res.length > 0) {
          setSkills(res);
          if (!res.some((s) => s.id === selectedSkillId)) {
            setSelectedSkillId(res[0]?.id ?? "");
          }
        }
      });
    }
  }, [viewMode, selectedSkillId]);

  useEffect(() => {
    if (viewMode !== "knowledge") {
      return;
    }
    void invokeNative<KnowledgeEntryItem[]>("search_knowledge_base", {
      query: knowledgeQuery,
      framework: knowledgeFw === "all" ? null : knowledgeFw,
      limit: 30,
    }).then((res) => {
      if (res) {
        setKnowledgeEntries(res);
      } else {
        const q = knowledgeQuery.trim().toLowerCase();
        setKnowledgeEntries(
          FALLBACK_KNOWLEDGE.filter((e) => {
            if (knowledgeFw !== "all" && e.framework !== knowledgeFw) {
              return false;
            }
            if (!q) {
              return true;
            }
            return (
              e.id.toLowerCase().includes(q) ||
              e.title.toLowerCase().includes(q) ||
              e.summary.toLowerCase().includes(q)
            );
          }),
        );
      }
    });
  }, [viewMode, knowledgeQuery, knowledgeFw]);

  const activeSkill = skills.find((s) => s.id === selectedSkillId) ?? skills[0] ?? null;

  useFlipIndicator(skillsWrapRef, skillSliderRef, {
    activeKey: viewMode === "skills" && activeSkill ? activeSkill.id : null,
    getTarget: (el) => el.querySelector<HTMLElement>("tbody tr.selected"),
    duration: 240,
  });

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
          {(
            [
              { id: "edit", label: "Edit" },
              { id: "split", label: "Split" },
              { id: "preview", label: "Preview" },
              { id: "files", label: "Files" },
              { id: "skills", label: "Playbooks" },
              { id: "knowledge", label: "Knowledge" },
            ] as const
          ).map((m) => (
            <button
              key={m.id}
              type="button"
              className={`wb-seg-btn ${viewMode === m.id ? "active" : ""}`}
              onClick={() => setViewMode(m.id)}
            >
              {m.label}
            </button>
          ))}
        </SlidingSeg>

        {viewMode === "knowledge" ? (
          <div className="wb-toolbar-group" style={{ flex: 1, justifyContent: "flex-end" }}>
            <MagnifierIcon size={14} style={{ color: "var(--ink-muted)", flexShrink: 0 }} />
            <input
              aria-label="Search offline CWE WSTG ATT&CK pack"
              className="wb-input"
              style={{ maxWidth: 240, flex: 1 }}
              value={knowledgeQuery}
              onChange={(e) => setKnowledgeQuery(e.target.value)}
              placeholder="Search CWE, WSTG, ATT&CK…"
            />
            <SlidingChips activeKey={knowledgeFw}>
              {(["all", "CWE", "WSTG", "ATT&CK"] as const).map((fw) => (
                <button
                  key={fw}
                  type="button"
                  className={`pro-chip ${knowledgeFw === fw ? "active" : ""}`}
                  onClick={() => setKnowledgeFw(fw)}
                >
                  {fw === "all" ? "All" : fw}
                </button>
              ))}
            </SlidingChips>
          </div>
        ) : viewMode === "files" ? (
          <div className="wb-toolbar-group">
            <input
              aria-label="New workspace file path"
              className="wb-input mono"
              style={{ width: 170 }}
              value={newFileName}
              onChange={(e) => setNewFileName(e.target.value)}
              placeholder="scope-notes.txt"
            />
            <button
              type="button"
              className="wb-btn"
              onClick={async () => {
                const name = newFileName.trim();
                if (!name) {
                  return;
                }
                await invokeNative("write_workspace_file_cmd", { relPath: name, content: "" });
                setWsFiles((prev) =>
                  prev.some((f) => f.path === name)
                    ? prev
                    : [...prev, { path: name, is_dir: false, bytes: 0 }],
                );
                setSelectedFile(name);
                setFileContent("");
                setNewFileName("");
              }}
            >
              <AddIcon size={13} />
              New file
            </button>
          </div>
        ) : viewMode === "skills" ? (
          <RuneBadge variant="subtle" mono>
            {skills.length} playbooks
          </RuneBadge>
        ) : (
          <div className="wb-toolbar-group">
            <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-muted)" }}>
              {notesSavedLabel}
            </span>
            <button type="button" className="wb-btn wb-btn-primary" onClick={onSaveNotes}>
              <DisketteIcon size={14} />
              Save
            </button>
          </div>
        )}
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
        ) : viewMode === "preview" ? (
          <div className="wb-scroll" style={{ padding: "var(--space-md) var(--space-lg)" }}>
            <MarkdownView markdown={notes} onPasteCode={onPasteToTerminal} />
          </div>
        ) : viewMode === "files" ? (
          <div className="wb-split-h">
            <div className="wb-pane wb-pane-right-border" style={{ maxWidth: 260 }}>
              <div className="wb-scroll">
                <table className="wb-table">
                  <thead>
                    <tr>
                      <th>Workspace Files</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {wsFiles.map((f) => (
                      <tr
                        key={f.path}
                        className={selectedFile === f.path ? "selected" : ""}
                        onClick={async () => {
                          if (f.is_dir) {
                            return;
                          }
                          setSelectedFile(f.path);
                          const txt = await invokeNative<string>("read_workspace_file_cmd", {
                            relPath: f.path,
                          });
                          setFileContent(txt ?? (f.path === "notes.md" ? notes : ""));
                        }}
                      >
                        <td className="mono">{f.path}</td>
                        <td>
                          {!f.is_dir && (
                            <button
                              type="button"
                              className="wb-btn wb-btn-xs wb-btn-ghost"
                              aria-label={`Delete ${f.path}`}
                              onClick={async (e) => {
                                e.stopPropagation();
                                await invokeNative("delete_workspace_file_cmd", {
                                  relPath: f.path,
                                });
                                setWsFiles((prev) => prev.filter((x) => x.path !== f.path));
                                if (selectedFile === f.path) {
                                  setSelectedFile("");
                                  setFileContent("");
                                }
                              }}
                            >
                              <TrashBinMinimalisticIcon size={12} />
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
            <div className="wb-pane" style={{ flex: 1, padding: "var(--space-sm)" }}>
              {selectedFile ? (
                <div
                  style={{
                    display: "flex",
                    flexDirection: "column",
                    gap: "var(--space-xs)",
                    flex: 1,
                  }}
                >
                  <div className="wb-toolbar-group" style={{ justifyContent: "space-between" }}>
                    <span className="mono" style={{ fontSize: "var(--text-xs)", fontWeight: 600 }}>
                      {selectedFile}
                    </span>
                    <button
                      type="button"
                      className="wb-btn wb-btn-primary wb-btn-xs"
                      onClick={async () => {
                        await invokeNative("write_workspace_file_cmd", {
                          relPath: selectedFile,
                          content: fileContent,
                        });
                        setWsFiles((prev) =>
                          prev.map((x) =>
                            x.path === selectedFile ? { ...x, bytes: fileContent.length } : x,
                          ),
                        );
                      }}
                    >
                      <DisketteIcon size={12} />
                      Save file
                    </button>
                  </div>
                  <textarea
                    aria-label="Workspace file content editor"
                    className="wb-textarea mono"
                    style={{ flex: 1, minHeight: 260 }}
                    value={fileContent}
                    onChange={(e) => setFileContent(e.target.value)}
                  />
                </div>
              ) : (
                <div className="wb-empty">
                  <strong>Workspace File Explorer</strong>
                  <span>Select a file on the left or create a new sandboxed workspace file.</span>
                </div>
              )}
            </div>
          </div>
        ) : viewMode === "skills" ? (
          <div className="wb-split-master">
            <div className="wb-pane wb-pane-right-border">
              <div ref={skillsWrapRef} className="wb-scroll tern-table-wrap">
                <span ref={skillSliderRef} aria-hidden="true" className="tern-row-slider" />
                <table className="wb-table">
                  <thead>
                    <tr>
                      <th>Playbook</th>
                      <th>Category</th>
                    </tr>
                  </thead>
                  <tbody>
                    {skills.map((skill) => (
                      <tr
                        key={skill.id}
                        className={activeSkill?.id === skill.id ? "selected" : ""}
                        onClick={() => setSelectedSkillId(skill.id)}
                      >
                        <td>
                          <div style={{ fontWeight: 500, color: "var(--ink-bright)" }}>
                            {skill.name}
                          </div>
                          <div style={{ fontSize: "var(--text-2xs)", color: "var(--ink-muted)" }}>
                            {skill.summary}
                          </div>
                        </td>
                        <td style={{ whiteSpace: "nowrap" }}>
                          <RuneBadge variant={skill.builtin ? "subtle" : "accent"}>
                            {skill.category}
                          </RuneBadge>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
            <div className="wb-pane">
              <div className="wb-scroll" style={{ padding: "var(--space-md) var(--space-lg)" }}>
                <MarkdownView
                  markdown={
                    activeSkill?.markdown ?? "# Playbooks\n\nSelect a methodology playbook."
                  }
                  onPasteCode={onPasteToTerminal}
                />
              </div>
            </div>
          </div>
        ) : (
          <div className="wb-scroll" style={{ padding: "var(--space-md) var(--space-lg)" }}>
            <div className="codex-kb-grid">
              {knowledgeEntries.map((entry) => (
                <div key={entry.id} className="pro-card codex-kb-card">
                  <div className="wb-toolbar-group" style={{ justifyContent: "space-between" }}>
                    <div className="wb-toolbar-group">
                      <RuneBadge variant="accent" mono>
                        {entry.id}
                      </RuneBadge>
                      <RuneBadge variant="subtle">{entry.framework}</RuneBadge>
                    </div>
                  </div>
                  <div style={{ fontWeight: 600, color: "var(--ink-bright)" }}>{entry.title}</div>
                  <p
                    style={{
                      fontSize: "var(--text-xs)",
                      color: "var(--ink-secondary)",
                      lineHeight: 1.55,
                    }}
                  >
                    {entry.summary}
                  </p>
                  <div
                    style={{
                      fontSize: "var(--text-2xs)",
                      color: "var(--ink-primary)",
                      lineHeight: 1.5,
                    }}
                  >
                    <strong>Verify:</strong> {entry.verification_focus}
                  </div>
                  <div
                    style={{
                      fontSize: "var(--text-2xs)",
                      color: "var(--ink-secondary)",
                      lineHeight: 1.5,
                    }}
                  >
                    <strong>Remediate:</strong> {entry.remediation}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
