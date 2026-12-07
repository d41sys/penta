import { useEffect, useRef, useState } from "react";
import type { UiLocale } from "../lib/appearance";
import { tr } from "../lib/i18n";
import { invokeNative } from "../lib/ipc";
import { MarkdownView } from "../lib/markdown";
import type { KnowledgeEntryItem, PlaybookSkillItem, WorkspaceFileItem } from "../lib/types";
import { useDirectionalSlide, useFlipIndicator } from "../lib/useFlipSlide";
import { AddIcon, DisketteIcon, MagnifierIcon, TrashBinMinimalisticIcon } from "./PentaIcons";
import { RuneBadge, RuneCallout } from "./RunePrimitives";
import { SlidingChips } from "./SlidingChips";
import { SlidingSeg } from "./SlidingSeg";

export type NotesTab = "edit" | "split" | "preview" | "files" | "skills" | "knowledge";

interface Props {
  notes: string;
  onChangeNotes: (next: string) => void;
  onSaveNotes: () => void;
  notesSavedLabel: string;
  onPasteToTerminal: (cmd: string) => void;
  locale?: UiLocale;
  initialTab?: NotesTab;
}

type KnowledgeFramework = "all" | "CWE" | "WSTG" | "ATT&CK";
type PlaybookEditorView = "edit" | "split" | "preview";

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
  locale = "en",
  initialTab = "split",
}: Props) {
  const [viewMode, setViewMode] = useState<NotesTab>(initialTab);
  const [skills, setSkills] = useState<PlaybookSkillItem[]>(FALLBACK_SKILLS);
  const [selectedSkillId, setSelectedSkillId] = useState<string>(FALLBACK_SKILLS[0]?.id ?? "");
  const [skillDraft, setSkillDraft] = useState<string>(FALLBACK_SKILLS[0]?.markdown ?? "");
  const [skillEditorView, setSkillEditorView] = useState<PlaybookEditorView>("split");
  const [skillSaving, setSkillSaving] = useState(false);
  const [skillNotice, setSkillNotice] = useState<{
    tone: "ok" | "info" | "danger";
    text: string;
  } | null>(null);
  const [knowledgeQuery, setKnowledgeQuery] = useState("");
  const [knowledgeFw, setKnowledgeFw] = useState<KnowledgeFramework>("all");
  const [knowledgeEntries, setKnowledgeEntries] =
    useState<KnowledgeEntryItem[]>(FALLBACK_KNOWLEDGE);
  const [wsFiles, setWsFiles] = useState<WorkspaceFileItem[]>([]);
  const [selectedFile, setSelectedFile] = useState<string>("");
  const [fileContent, setFileContent] = useState<string>("");
  const [newFileName, setNewFileName] = useState<string>("");
  const [errorNotice, setErrorNotice] = useState<string | null>(null);

  const notesBodyRef = useRef<HTMLDivElement | null>(null);
  const skillsWrapRef = useRef<HTMLDivElement | null>(null);
  const skillSliderRef = useRef<HTMLSpanElement | null>(null);
  const notesRef = useRef<string>(notes);
  const knowledgeSeqRef = useRef(0);
  const fileReadSeqRef = useRef(0);

  notesRef.current = notes;

  useDirectionalSlide(
    notesBodyRef,
    viewMode,
    ["edit", "split", "preview", "files", "skills", "knowledge"],
    28,
    240,
  );

  useEffect(() => {
    if (viewMode !== "files") {
      return;
    }
    let active = true;
    void (async () => {
      try {
        const res = await invokeNative<WorkspaceFileItem[]>("list_workspace_files_cmd");
        if (!active) {
          return;
        }
        if (res) {
          setWsFiles(res);
        } else {
          setWsFiles((prev) =>
            prev.length > 0
              ? prev
              : [
                  {
                    path: "notes.md",
                    is_dir: false,
                    bytes: new TextEncoder().encode(notesRef.current).byteLength,
                  },
                ],
          );
        }
      } catch (err) {
        if (active) {
          setErrorNotice(`Failed to list workspace files: ${String(err)}`);
        }
      }
    })();
    return () => {
      active = false;
    };
  }, [viewMode]);

  useEffect(() => {
    if (viewMode !== "skills") {
      return;
    }
    let active = true;
    void (async () => {
      try {
        const res = await invokeNative<PlaybookSkillItem[]>("list_playbook_skills_cmd");
        if (active && res && res.length > 0) {
          setSkills(res);
          setSelectedSkillId((prev) =>
            res.some((s) => s.id === prev) ? prev : (res[0]?.id ?? ""),
          );
        }
      } catch (err) {
        if (active) {
          setErrorNotice(`Failed to load playbooks: ${String(err)}`);
        }
      }
    })();
    return () => {
      active = false;
    };
  }, [viewMode]);

  useEffect(() => {
    if (viewMode !== "knowledge") {
      return;
    }
    let active = true;
    const seq = ++knowledgeSeqRef.current;
    void (async () => {
      try {
        const res = await invokeNative<KnowledgeEntryItem[]>("search_knowledge_base", {
          query: knowledgeQuery,
          framework: knowledgeFw === "all" ? null : knowledgeFw,
          limit: 30,
        });
        if (!active || seq !== knowledgeSeqRef.current) {
          return;
        }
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
      } catch (err) {
        if (active && seq === knowledgeSeqRef.current) {
          setErrorNotice(`Knowledge search failed: ${String(err)}`);
        }
      }
    })();
    return () => {
      active = false;
    };
  }, [viewMode, knowledgeQuery, knowledgeFw]);

  const activeSkill = skills.find((s) => s.id === selectedSkillId) ?? skills[0] ?? null;
  const activeSkillMarkdown = activeSkill?.markdown ?? "";

  useEffect(() => {
    setSkillDraft(activeSkillMarkdown);
  }, [activeSkillMarkdown]);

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

  const handleSavePlaybook = async () => {
    if (!activeSkill || skillSaving) {
      return;
    }
    setSkillSaving(true);
    setSkillNotice(null);
    try {
      const saved = await invokeNative<PlaybookSkillItem>("save_playbook_skill_cmd", {
        id: activeSkill.id,
        markdown: skillDraft,
      });
      if (saved) {
        setSkills((prev) => prev.map((s) => (s.id === saved.id ? saved : s)));
        setSkillNotice({
          tone: "ok",
          text: `Saved playbook "${saved.name}" to workspace SKILL.md.`,
        });
      } else {
        setSkills((prev) =>
          prev.map((s) => (s.id === activeSkill.id ? { ...s, markdown: skillDraft } : s)),
        );
        setSkillNotice({
          tone: "info",
          text: `Updated "${activeSkill.name}" locally (desktop runtime persists SKILL.md to workspace).`,
        });
      }
    } catch (err) {
      setSkillNotice({
        tone: "danger",
        text: `Failed to save playbook "${activeSkill.name}": ${String(err)}`,
      });
    } finally {
      setSkillSaving(false);
    }
  };

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <SlidingSeg activeKey={viewMode}>
          {(
            [
              { id: "edit", label: tr(locale, "docs.edit") },
              { id: "split", label: tr(locale, "docs.split") },
              { id: "preview", label: tr(locale, "docs.preview") },
              { id: "files", label: tr(locale, "docs.files") },
              { id: "skills", label: tr(locale, "docs.playbooks") },
              { id: "knowledge", label: tr(locale, "docs.knowledge") },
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
                setErrorNotice(null);
                try {
                  await invokeNative("write_workspace_file_cmd", { relPath: name, content: "" });
                  setWsFiles((prev) =>
                    prev.some((f) => f.path === name)
                      ? prev
                      : [...prev, { path: name, is_dir: false, bytes: 0 }],
                  );
                  setSelectedFile(name);
                  setFileContent("");
                  setNewFileName("");
                } catch (err) {
                  setErrorNotice(`Failed to create file "${name}": ${String(err)}`);
                }
              }}
            >
              <AddIcon size={13} />
              New file
            </button>
          </div>
        ) : viewMode === "skills" ? (
          <RuneBadge variant="subtle" mono>
            {skills.length} {tr(locale, "docs.playbookCount")}
          </RuneBadge>
        ) : (
          <div className="wb-toolbar-group">
            <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-muted)" }}>
              {notesSavedLabel}
            </span>
            <button type="button" className="wb-btn wb-btn-primary" onClick={onSaveNotes}>
              <DisketteIcon size={14} />
              {tr(locale, "action.save")}
            </button>
          </div>
        )}
      </div>

      {errorNotice && (
        <div style={{ padding: "var(--space-xs) var(--space-md) 0" }}>
          <RuneCallout
            tone="danger"
            description={errorNotice}
            onDismiss={() => setErrorNotice(null)}
          />
        </div>
      )}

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
                          setErrorNotice(null);
                          setSelectedFile(f.path);
                          const seq = ++fileReadSeqRef.current;
                          try {
                            const txt = await invokeNative<string>("read_workspace_file_cmd", {
                              relPath: f.path,
                            });
                            if (seq !== fileReadSeqRef.current) {
                              return;
                            }
                            setFileContent(txt ?? (f.path === "notes.md" ? notesRef.current : ""));
                          } catch (err) {
                            if (seq === fileReadSeqRef.current) {
                              setErrorNotice(`Failed to read "${f.path}": ${String(err)}`);
                            }
                          }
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
                                setErrorNotice(null);
                                try {
                                  await invokeNative("delete_workspace_file_cmd", {
                                    relPath: f.path,
                                  });
                                  setWsFiles((prev) => prev.filter((x) => x.path !== f.path));
                                  if (selectedFile === f.path) {
                                    setSelectedFile("");
                                    setFileContent("");
                                  }
                                } catch (err) {
                                  setErrorNotice(`Failed to delete "${f.path}": ${String(err)}`);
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
                        setErrorNotice(null);
                        try {
                          await invokeNative("write_workspace_file_cmd", {
                            relPath: selectedFile,
                            content: fileContent,
                          });
                          const byteLen = new TextEncoder().encode(fileContent).byteLength;
                          setWsFiles((prev) =>
                            prev.map((x) =>
                              x.path === selectedFile ? { ...x, bytes: byteLen } : x,
                            ),
                          );
                        } catch (err) {
                          setErrorNotice(`Failed to save "${selectedFile}": ${String(err)}`);
                        }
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
                        onClick={() => {
                          setSelectedSkillId(skill.id);
                          setSkillDraft(skill.markdown);
                          setSkillNotice(null);
                        }}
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
            <div className="wb-pane" style={{ flex: 1 }}>
              <div className="wb-pane-header">
                <div className="wb-toolbar-group">
                  <span style={{ fontWeight: 600 }}>
                    {activeSkill?.name ?? tr(locale, "docs.playbooks")}
                  </span>
                  <RuneBadge variant="subtle" mono>
                    SKILL.md
                  </RuneBadge>
                </div>
                <div className="wb-toolbar-group">
                  <SlidingSeg activeKey={skillEditorView}>
                    {(
                      [
                        { id: "edit", label: tr(locale, "docs.edit") },
                        { id: "split", label: tr(locale, "docs.split") },
                        { id: "preview", label: tr(locale, "docs.preview") },
                      ] as const
                    ).map((m) => (
                      <button
                        key={m.id}
                        type="button"
                        className={`wb-seg-btn ${skillEditorView === m.id ? "active" : ""}`}
                        onClick={() => setSkillEditorView(m.id)}
                      >
                        {m.label}
                      </button>
                    ))}
                  </SlidingSeg>
                  <button
                    type="button"
                    className="wb-btn wb-btn-primary wb-btn-xs"
                    disabled={!activeSkill || skillSaving}
                    onClick={() => void handleSavePlaybook()}
                  >
                    <DisketteIcon size={12} />
                    {skillSaving
                      ? tr(locale, "docs.savingPlaybook")
                      : tr(locale, "docs.savePlaybook")}
                  </button>
                </div>
              </div>

              {skillNotice && (
                <div style={{ padding: "var(--space-xs) var(--space-md) 0" }}>
                  <RuneCallout
                    tone={skillNotice.tone}
                    description={skillNotice.text}
                    onDismiss={() => setSkillNotice(null)}
                  />
                </div>
              )}

              {skillEditorView === "split" ? (
                <div className="wb-split-h" style={{ flex: 1 }}>
                  <div className="wb-pane wb-pane-right-border">
                    <textarea
                      aria-label={tr(locale, "docs.playbookEditorLabel")}
                      className="wb-textarea mono pro-editor-flush"
                      value={skillDraft}
                      onChange={(e) => setSkillDraft(e.target.value)}
                      onKeyDown={(e) => {
                        if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "s") {
                          e.preventDefault();
                          void handleSavePlaybook();
                        }
                      }}
                    />
                  </div>
                  <div className="wb-pane">
                    <div
                      className="wb-scroll"
                      style={{ padding: "var(--space-md) var(--space-lg)" }}
                    >
                      <MarkdownView
                        markdown={skillDraft || "# Playbooks\n\nSelect a methodology playbook."}
                        onPasteCode={onPasteToTerminal}
                      />
                    </div>
                  </div>
                </div>
              ) : skillEditorView === "edit" ? (
                <textarea
                  aria-label={tr(locale, "docs.playbookEditorLabel")}
                  className="wb-textarea mono pro-editor-flush"
                  value={skillDraft}
                  onChange={(e) => setSkillDraft(e.target.value)}
                  onKeyDown={(e) => {
                    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "s") {
                      e.preventDefault();
                      void handleSavePlaybook();
                    }
                  }}
                />
              ) : (
                <div className="wb-scroll" style={{ padding: "var(--space-md) var(--space-lg)" }}>
                  <MarkdownView
                    markdown={skillDraft || "# Playbooks\n\nSelect a methodology playbook."}
                    onPasteCode={onPasteToTerminal}
                  />
                </div>
              )}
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
