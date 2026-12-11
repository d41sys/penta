import { useEffect, useRef, useState } from "react";
import {
  type CustomToolDraft,
  type CustomToolGate,
  customToolPayload,
  draftFromTool,
  toolFromPayload,
  toolMatchesDraft,
  withSavedTool,
} from "../lib/customTools";
import { executeCustomTool, invokeNative } from "../lib/ipc";
import { MarkdownView } from "../lib/markdown";
import { notify } from "../lib/notify";
import type {
  CustomToolDryRunItem,
  CustomToolExecutionResult,
  CustomToolItem,
  PluginItem,
  RemoteMcpProbeItem,
  RemoteMcpServerItem,
} from "../lib/types";
import { useDirectionalSlide, useFlipIndicator } from "../lib/useFlipSlide";
import {
  AddIcon,
  CodeSquareIcon,
  MagnifierIcon,
  PlayIcon,
  Radar2Icon,
  TrashBinMinimalisticIcon,
} from "./PentaIcons";
import { ProSelect } from "./ProSelect";
import { RuneBadge, RuneCallout, RuneSwitch } from "./RunePrimitives";
import { SlidingChips } from "./SlidingChips";
import { SlidingSeg } from "./SlidingSeg";
import {
  Button,
  Pressable,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeaderCell,
  TableRow,
  TextInput,
} from "./ui";

type SidebarTab = "tools" | "mcp" | "custom";

interface Props {
  plugins: PluginItem[];
  activeGuide: PluginItem | null;
  onSelectGuide: (plugin: PluginItem) => void;
  onRequestInstall: (plugin: PluginItem) => void;
  onPasteToTerminal: (cmd: string) => void;
  initialTab?: SidebarTab;
}

type ToolFilter = "all" | "installed" | "tier1";

export type JsonParamsValidationResult =
  | { ok: true; value: Record<string, unknown> }
  | { ok: false; error: string };

export type OfflinePluginCandidate = Pick<
  PluginItem,
  "id" | "name" | "capabilities" | "summary"
> & {
  network?: string;
  sandbox?: { network?: string };
};

const MAX_CUSTOM_TOOL_OUTPUT_CHARS = 4096;

const OFFLINE_REVERSING_PLUGIN_IDS = new Set([
  "kraftwerk",
  "floss",
  "capa",
  "yara-x",
  "yara",
  "jadx",
  "ghidra",
  "radare2",
  "rizin",
  "binwalk",
  "apktool",
  "checksec",
]);

const OFFLINE_STATIC_CAPABILITIES = new Set([
  "network:none",
  "offline-static",
  "binary-reversing",
  "reverse-engineering",
  "malware-triage",
  "yara-scan",
  "apk-decompile",
  "decompile",
  "elf-analysis",
  "pe-analysis",
]);

function isPlainJsonObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Strictly validate custom tool JSON parameters.
 * Accepts empty input as `{}` or a valid JSON object; rejects arrays, primitives, and malformed JSON.
 */
export function validateJsonParamsInput(raw: string): JsonParamsValidationResult {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: true, value: {} };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return { ok: false, error: `Invalid JSON parameters: ${message}` };
  }
  if (!isPlainJsonObject(parsed)) {
    return {
      ok: false,
      error: 'Parameters must be a JSON object (for example, {"id":"101"}).',
    };
  }
  return { ok: true, value: parsed };
}

/**
 * Identify offline static / reversing plugins (`network: none` or known offline reversing tools
 * such as `kraftwerk`, `floss`, `capa`, `yara-x`, and `jadx`).
 */
export function isOfflineStaticPlugin(plugin: OfflinePluginCandidate): boolean {
  if (plugin.network?.trim().toLowerCase() === "none") {
    return true;
  }
  if (plugin.sandbox?.network?.trim().toLowerCase() === "none") {
    return true;
  }
  if (
    OFFLINE_REVERSING_PLUGIN_IDS.has(plugin.id.trim().toLowerCase()) ||
    OFFLINE_REVERSING_PLUGIN_IDS.has(plugin.name.trim().toLowerCase())
  ) {
    return true;
  }
  if (
    plugin.capabilities.some((cap) => OFFLINE_STATIC_CAPABILITIES.has(cap.trim().toLowerCase()))
  ) {
    return true;
  }
  return /\bnetwork\s*:\s*none\b/i.test(plugin.summary);
}

function boundOutputText(text: string, maxChars = MAX_CUSTOM_TOOL_OUTPUT_CHARS): string {
  if (text.length <= maxChars) {
    return text;
  }
  return `${text.slice(0, maxChars)}\n… (truncated ${text.length - maxChars} chars)`;
}

/**
 * Validate a remote MCP server endpoint URL.
 * Allows only well-formed `http:` and `https:` URLs without embedded control characters.
 */
export function validateMcpServerUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return null;
    }
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    if (!parsed.hostname) {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

export function PluginSidebar({
  plugins,
  activeGuide,
  onSelectGuide,
  onRequestInstall,
  onPasteToTerminal,
  initialTab = "tools",
}: Props) {
  const [tab, setTab] = useState<SidebarTab>(initialTab);
  const [customTools, setCustomTools] = useState<CustomToolItem[]>([]);
  const [ctName, setCtName] = useState("Check Invoice API");
  const [ctKind, setCtKind] = useState<"http" | "command">("http");
  const [ctTarget, setCtTarget] = useState("http://127.0.0.1:3000/api/invoices/{{id}}");
  const [ctParams, setCtParams] = useState('{"id":"101"}');
  const [ctDryRun, setCtDryRun] = useState<CustomToolDryRunItem | null>(null);
  const [ctExecBusy, setCtExecBusy] = useState(false);
  const [ctExecResult, setCtExecResult] = useState<CustomToolExecutionResult | null>(null);
  /** The saved tool the editor shows; Execute runs it (saving the editor first when changed). */
  const [ctSelectedId, setCtSelectedId] = useState<string | null>(null);
  const [ctPendingApproval, setCtPendingApproval] = useState<{
    toolId: string;
    reason: string;
  } | null>(null);
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<ToolFilter>("all");
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [mcpServers, setMcpServers] = useState<RemoteMcpServerItem[]>([]);
  const [mcpName, setMcpName] = useState("");
  const [mcpUrl, setMcpUrl] = useState("");
  const [mcpAllowLocal, setMcpAllowLocal] = useState(false);
  const [mcpProbeResults, setMcpProbeResults] = useState<Record<string, RemoteMcpProbeItem>>({});
  const [mcpCallToolName, setMcpCallToolName] = useState("");
  const [mcpCallArgsJson, setMcpCallArgsJson] = useState("{}");
  const [mcpCallOutput, setMcpCallOutput] = useState<string | null>(null);
  const mountedRef = useRef(true);
  const tableWrapRef = useRef<HTMLDivElement | null>(null);
  const rowSliderRef = useRef<HTMLSpanElement | null>(null);
  const rowHoverSliderRef = useRef<HTMLSpanElement | null>(null);
  const rowRefs = useRef<Map<string, HTMLTableRowElement>>(new Map());
  const guideBodyRef = useRef<HTMLDivElement | null>(null);
  const q = query.trim().toLowerCase();

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    let cancelled = false;
    if (tab === "mcp") {
      void (async () => {
        try {
          const rows = await invokeNative<RemoteMcpServerItem[]>("list_remote_mcp_servers");
          if (!cancelled && rows) {
            setMcpServers(rows);
          }
        } catch (err) {
          if (!cancelled) {
            notify(`Failed to load remote MCP servers: ${String(err)}`, "error");
          }
        }
      })();
    } else if (tab === "custom") {
      void (async () => {
        try {
          const rows = await invokeNative<CustomToolItem[]>("list_custom_tools_cmd");
          if (!cancelled && rows) {
            setCustomTools(rows);
          }
        } catch (err) {
          if (!cancelled) {
            notify(`Failed to load custom tools: ${String(err)}`, "error");
          }
        }
      })();
    }
    return () => {
      cancelled = true;
    };
  }, [tab]);

  const ctDraft: CustomToolDraft = { name: ctName, kind: ctKind, target: ctTarget };

  /** Save the editor as the selected tool (or a new one) unless it is already saved as shown. */
  const saveCustomToolDraft = async (): Promise<CustomToolItem> => {
    const selectedTool = customTools.find((t) => t.id === ctSelectedId);
    if (selectedTool && toolMatchesDraft(selectedTool, ctDraft)) {
      return selectedTool;
    }
    const payload = customToolPayload(selectedTool?.id ?? `ct-${Date.now()}`, ctDraft);
    const saved = await invokeNative<CustomToolItem>("upsert_custom_tool_cmd", { payload });
    const committed = saved ?? toolFromPayload(payload, Date.now());
    if (mountedRef.current) {
      setCustomTools((prev) => withSavedTool(prev, committed));
      setCtSelectedId(committed.id);
    }
    return committed;
  };

  const handleSaveCustomTool = async () => {
    try {
      const committed = await saveCustomToolDraft();
      if (mountedRef.current) {
        notify(`Saved custom tool "${committed.name}".`);
      }
    } catch (err) {
      if (mountedRef.current) {
        notify(`Failed to save custom tool: ${String(err)}`, "error");
      }
    }
  };

  /**
   * Execute runs the saved tool through the approval rules: the editor is saved first, a tool
   * the rules ask about waits for "Approve and run", a denied tool never runs.
   */
  const runCustomTool = async (approvedToolId: string | null) => {
    const validated = validateJsonParamsInput(ctParams);
    if (!validated.ok) {
      notify(validated.error, "error");
      return;
    }
    setCtExecBusy(true);
    setCtPendingApproval(null);
    try {
      const tool = approvedToolId ? { id: approvedToolId } : await saveCustomToolDraft();
      if (!approvedToolId) {
        const gate = await invokeNative<CustomToolGate>("check_custom_tool_cmd", {
          toolName: tool.id,
          arguments: validated.value,
        });
        if (!mountedRef.current) {
          return;
        }
        if (gate?.decision === "deny") {
          notify(`Blocked by policy: ${gate.reason}`, "error");
          return;
        }
        if (gate?.decision === "require_approval") {
          setCtPendingApproval({ toolId: tool.id, reason: gate.reason });
          return;
        }
      }
      const res = await executeCustomTool({
        tool_name: tool.id,
        arguments: validated.value,
        approved: approvedToolId !== null,
      });
      if (mountedRef.current) {
        setCtExecResult(res);
      }
    } catch (err) {
      if (mountedRef.current) {
        notify(`Execution error: ${String(err)}`, "error");
      }
    } finally {
      if (mountedRef.current) {
        setCtExecBusy(false);
      }
    }
  };

  const handleAddMcpServer = async () => {
    const endpoint = validateMcpServerUrl(mcpUrl);
    if (!endpoint) {
      notify("Remote MCP URL must be a valid http:// or https:// endpoint.", "error");
      return;
    }
    const next: RemoteMcpServerItem = {
      id: `mcp-${Date.now()}`,
      name: mcpName.trim() || endpoint,
      endpoint_url: endpoint,
      auth_header: null,
      allow_local: mcpAllowLocal,
      enabled: true,
    };
    const updated = [next, ...mcpServers];
    try {
      await invokeNative("save_remote_mcp_servers", { servers: updated });
      if (!mountedRef.current) {
        return;
      }
      setMcpServers(updated);
      setMcpName("");
      setMcpUrl("");
      notify(`Saved remote MCP server "${next.name}".`);
    } catch (err) {
      if (mountedRef.current) {
        notify(`Failed to save remote MCP server: ${String(err)}`, "error");
      }
    }
  };

  const handleRemoveMcpServer = async (id: string) => {
    const updated = mcpServers.filter((s) => s.id !== id);
    try {
      await invokeNative("save_remote_mcp_servers", { servers: updated });
      if (!mountedRef.current) {
        return;
      }
      setMcpServers(updated);
    } catch (err) {
      if (mountedRef.current) {
        notify(`Failed to remove remote MCP server: ${String(err)}`, "error");
      }
    }
  };

  const handleProbeMcp = async (server: RemoteMcpServerItem) => {
    try {
      const res = await invokeNative<RemoteMcpProbeItem>("probe_remote_mcp_server_cmd", { server });
      if (!mountedRef.current) {
        return;
      }
      if (res) {
        setMcpProbeResults((prev) => ({ ...prev, [server.id]: res }));
        notify(`Connected to ${server.name} via ${res.protocol} (${res.tools.length} tool(s)).`);
      } else {
        notify("Live SSRF-guarded remote MCP probing runs inside Penta.app.");
      }
    } catch (err) {
      if (mountedRef.current) {
        notify(`Remote MCP probe blocked/failed: ${String(err)}`, "error");
      }
    }
  };

  const visible = plugins.filter((p) => {
    if (filter === "installed" && !p.installed) {
      return false;
    }
    if (filter === "tier1" && p.tier !== 1) {
      return false;
    }
    if (!q) {
      return true;
    }
    return (
      p.id.toLowerCase().includes(q) ||
      p.summary.toLowerCase().includes(q) ||
      p.capabilities.some((c) => c.toLowerCase().includes(q))
    );
  });

  const detectedCount = plugins.filter((p) => p.installed).length;
  const selected = visible.find((p) => p.id === activeGuide?.id) ?? visible[0] ?? null;

  useFlipIndicator(tableWrapRef, rowSliderRef, {
    activeKey: selected ? `${filter}:${query}:${selected.id}` : null,
    getTarget: (el) => el.querySelector<HTMLElement>("tbody tr.selected"),
    duration: 260,
  });

  useFlipIndicator(tableWrapRef, rowHoverSliderRef, {
    activeKey: hoveredId && hoveredId !== selected?.id ? `${filter}:${query}:${hoveredId}` : null,
    getTarget: () => (hoveredId ? (rowRefs.current.get(hoveredId) ?? null) : null),
    duration: 190,
  });

  useDirectionalSlide(
    guideBodyRef,
    selected?.id ?? "",
    visible.map((p) => p.id),
    22,
    220,
  );

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <div className="wb-toolbar-group" style={{ flex: 1, minWidth: 200 }}>
          <SlidingSeg activeKey={tab}>
            <Pressable
              type="button"
              className={`wb-seg-btn ${tab === "tools" ? "active" : ""}`}
              onClick={() => setTab("tools")}
            >
              CLI Tools
            </Pressable>
            <Pressable
              type="button"
              className={`wb-seg-btn ${tab === "mcp" ? "active" : ""}`}
              onClick={() => setTab("mcp")}
            >
              Remote MCP ({mcpServers.length})
            </Pressable>
            <Pressable
              type="button"
              className={`wb-seg-btn ${tab === "custom" ? "active" : ""}`}
              onClick={() => setTab("custom")}
            >
              Custom Tools ({customTools.length})
            </Pressable>
          </SlidingSeg>
          {tab === "tools" && (
            <>
              <MagnifierIcon size={14} style={{ color: "var(--ink-muted)", flexShrink: 0 }} />
              <TextInput
                aria-label="Filter plugins"
                style={{ flex: 1, maxWidth: 240 }}
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter tools or capabilities…"
              />
              <SlidingChips activeKey={filter}>
                {(
                  [
                    { id: "all", label: "All" },
                    { id: "installed", label: `On PATH (${detectedCount})` },
                    { id: "tier1", label: "Tier 1" },
                  ] as const
                ).map((chip) => (
                  <Pressable
                    key={chip.id}
                    type="button"
                    className={`pro-chip ${filter === chip.id ? "active" : ""}`}
                    onClick={() => setFilter(chip.id)}
                  >
                    {chip.label}
                  </Pressable>
                ))}
              </SlidingChips>
            </>
          )}
        </div>
        <RuneBadge variant="subtle" mono>
          {tab === "tools"
            ? `${detectedCount}/${plugins.length} installed`
            : tab === "mcp"
              ? "SSRF-guarded HTTP/SSE"
              : `${customTools.length} template${customTools.length === 1 ? "" : "s"}`}
        </RuneBadge>
      </div>

      {tab === "custom" ? (
        <div
          className="wb-scroll"
          style={{
            padding: "var(--space-md)",
            display: "flex",
            flexDirection: "column",
            gap: "var(--space-sm)",
          }}
        >
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "150px 110px 1fr auto auto auto",
              gap: "var(--space-xs)",
            }}
          >
            <TextInput
              aria-label="Custom tool name"
              value={ctName}
              onChange={(e) => setCtName(e.target.value)}
              placeholder="Tool name"
            />
            <ProSelect
              ariaLabel="Custom tool kind"
              value={ctKind}
              options={[
                { value: "http", label: "HTTP" },
                { value: "command", label: "Command" },
              ]}
              onChange={setCtKind}
            />
            <TextInput
              aria-label="Custom tool template"
              mono
              value={ctTarget}
              onChange={(e) => setCtTarget(e.target.value)}
              placeholder="http://127.0.0.1:3000/api/{{id}}"
            />
            <Button
              onClick={async () => {
                const validated = validateJsonParamsInput(ctParams);
                if (!validated.ok) {
                  notify(validated.error, "error");
                  return;
                }
                try {
                  const params = validated.value;
                  const res = await invokeNative<CustomToolDryRunItem>("dry_run_custom_tool_cmd", {
                    kind: ctKind,
                    template: { method: "GET", target: ctTarget, body: "" },
                    params,
                  });
                  if (!mountedRef.current) {
                    return;
                  }
                  setCtDryRun(
                    res ?? {
                      kind: ctKind,
                      rendered_target: ctTarget.replace("{{id}}", String(params.id ?? "101")),
                      rendered_body: "",
                      policy_decision: "allow",
                      policy_reason: "Preview mode: policy check passed.",
                    },
                  );
                } catch (err) {
                  if (mountedRef.current) {
                    notify(`Dry-run error: ${String(err)}`, "error");
                  }
                }
              }}
            >
              Dry-Run
            </Button>
            <Button
              icon={<PlayIcon size={12} aria-hidden="true" />}
              busy={ctExecBusy}
              disabled={ctExecBusy}
              onClick={() => void runCustomTool(null)}
            >
              {ctExecBusy ? "Running..." : "Execute"}
            </Button>
            <Button
              variant="primary"
              icon={<AddIcon size={13} />}
              onClick={() => void handleSaveCustomTool()}
            >
              Save
            </Button>
          </div>
          <TextInput
            aria-label="Custom tool dry-run JSON parameters"
            mono
            value={ctParams}
            onChange={(e) => setCtParams(e.target.value)}
            placeholder='{"id":"101"}'
          />
          {ctPendingApproval && (
            <section
              aria-label="Custom tool approval"
              className="pro-card"
              style={{
                padding: "var(--space-sm)",
                display: "flex",
                alignItems: "center",
                gap: "var(--space-sm)",
              }}
            >
              <span style={{ flex: 1, fontSize: "var(--text-xs)" }}>
                Your approval rules ask before this tool runs: {ctPendingApproval.reason}
              </span>
              <Button size="sm" variant="ghost" onClick={() => setCtPendingApproval(null)}>
                Cancel
              </Button>
              <Button
                size="sm"
                variant="primary"
                onClick={() => void runCustomTool(ctPendingApproval.toolId)}
              >
                Approve and run
              </Button>
            </section>
          )}
          {ctDryRun && (
            <RuneCallout
              tone={ctDryRun.policy_decision === "allow" ? "ok" : "warn"}
              title={`Policy: ${ctDryRun.policy_decision.toUpperCase()} (${ctDryRun.rendered_target})`}
              description={ctDryRun.policy_reason}
            />
          )}
          {ctExecResult && (
            <section
              aria-label="Custom tool execution output"
              className="pro-card"
              style={{
                padding: "var(--space-sm)",
                display: "flex",
                flexDirection: "column",
                gap: "var(--space-xs)",
              }}
            >
              <div className="wb-toolbar-group" style={{ justifyContent: "space-between" }}>
                <div className="wb-toolbar-group" style={{ gap: 6, flexWrap: "wrap" }}>
                  <strong style={{ fontSize: "var(--text-xs)" }}>Execution output</strong>
                  <RuneBadge variant={ctExecResult.exit_code === 0 ? "ok" : "danger"} mono>
                    exit {ctExecResult.exit_code}
                  </RuneBadge>
                  <RuneBadge variant="subtle" mono>
                    {ctExecResult.duration_ms} ms
                  </RuneBadge>
                  {ctExecResult.truncated && (
                    <RuneBadge variant="warn" mono>
                      truncated
                    </RuneBadge>
                  )}
                </div>
                <Button size="sm" variant="ghost" onClick={() => setCtExecResult(null)}>
                  Clear
                </Button>
              </div>
              {ctExecResult.stdout && (
                <div>
                  <div
                    className="mono"
                    style={{
                      fontSize: "var(--text-2xs)",
                      color: "var(--ink-muted)",
                      marginBottom: 2,
                    }}
                  >
                    stdout
                  </div>
                  <pre
                    className="mono"
                    style={{
                      margin: 0,
                      fontSize: "var(--text-xs)",
                      color: "var(--ink-primary)",
                      background: "var(--bg-surface)",
                      padding: "var(--space-xs)",
                      borderRadius: "var(--radius-sm)",
                      overflowX: "auto",
                      maxHeight: 220,
                    }}
                  >
                    {boundOutputText(ctExecResult.stdout)}
                  </pre>
                </div>
              )}
              {ctExecResult.stderr && (
                <div>
                  <div
                    className="mono"
                    style={{ fontSize: "var(--text-2xs)", color: "var(--danger)", marginBottom: 2 }}
                  >
                    stderr
                  </div>
                  <pre
                    className="mono"
                    style={{
                      margin: 0,
                      fontSize: "var(--text-xs)",
                      color: "var(--danger)",
                      background: "var(--bg-surface)",
                      padding: "var(--space-xs)",
                      borderRadius: "var(--radius-sm)",
                      overflowX: "auto",
                      maxHeight: 160,
                    }}
                  >
                    {boundOutputText(ctExecResult.stderr)}
                  </pre>
                </div>
              )}
            </section>
          )}
          {customTools.length > 0 && (
            <Table>
              <TableHead>
                <TableRow>
                  <TableHeaderCell>Name</TableHeaderCell>
                  <TableHeaderCell>Kind</TableHeaderCell>
                  <TableHeaderCell>Template</TableHeaderCell>
                  <TableHeaderCell />
                </TableRow>
              </TableHead>
              <TableBody>
                {customTools.map((t) => (
                  <TableRow
                    key={t.id}
                    className={t.id === ctSelectedId ? "selected" : undefined}
                    aria-selected={t.id === ctSelectedId}
                    onClick={() => {
                      const draft = draftFromTool(t);
                      setCtSelectedId(t.id);
                      setCtName(draft.name);
                      setCtKind(draft.kind);
                      setCtTarget(draft.target);
                      setCtPendingApproval(null);
                    }}
                  >
                    <TableCell style={{ fontWeight: 500 }}>{t.name}</TableCell>
                    <TableCell>
                      <RuneBadge variant="accent" mono>
                        {t.kind}
                      </RuneBadge>
                    </TableCell>
                    <TableCell className="mono">{draftFromTool(t).target}</TableCell>
                    <TableCell>
                      <Button
                        size="sm"
                        variant="ghost"
                        icon={<TrashBinMinimalisticIcon size={12} />}
                        aria-label={`Delete custom tool ${t.name}`}
                        onClick={async (e) => {
                          e.stopPropagation();
                          try {
                            await invokeNative("delete_custom_tool_cmd", { id: t.id });
                            if (!mountedRef.current) {
                              return;
                            }
                            setCustomTools((prev) => prev.filter((x) => x.id !== t.id));
                            if (ctSelectedId === t.id) {
                              setCtSelectedId(null);
                            }
                          } catch (err) {
                            notify(`Failed to delete custom tool: ${String(err)}`, "error");
                          }
                        }}
                      />
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </div>
      ) : tab === "mcp" ? (
        <div className="wb-pane" style={{ flex: 1 }}>
          <div className="wb-toolbar" style={{ gap: "var(--space-xs)" }}>
            <TextInput
              aria-label="Remote MCP name"
              style={{ width: 160 }}
              value={mcpName}
              onChange={(e) => setMcpName(e.target.value)}
              placeholder="Server name"
            />
            <TextInput
              aria-label="Remote MCP URL"
              mono
              style={{ flex: 1, minWidth: 220 }}
              value={mcpUrl}
              onChange={(e) => setMcpUrl(e.target.value)}
              placeholder="https://mcp.example.com/mcp"
            />
            <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
              Allow local
            </span>
            <RuneSwitch
              checked={mcpAllowLocal}
              ariaLabel="Allow loopback remote MCP endpoint"
              onToggle={() => setMcpAllowLocal((v) => !v)}
            />
            <Button
              variant="primary"
              disabled={!mcpUrl.trim()}
              onClick={() => void handleAddMcpServer()}
            >
              <AddIcon size={13} />
              Add server
            </Button>
          </div>
          {mcpServers.length === 0 ? (
            <div className="wb-empty">
              <strong>No remote MCP servers configured</strong>
              <span>
                Connect external Streamable-HTTP or SSE MCP servers with dial-time SSRF protection
                and 8 MiB response caps.
              </span>
            </div>
          ) : (
            <div className="wb-scroll">
              <Table>
                <TableHead>
                  <TableRow>
                    <TableHeaderCell>Server</TableHeaderCell>
                    <TableHeaderCell>Endpoint</TableHeaderCell>
                    <TableHeaderCell>Status</TableHeaderCell>
                    <TableHeaderCell />
                  </TableRow>
                </TableHead>
                <TableBody>
                  {mcpServers.map((s) => {
                    const probe = mcpProbeResults[s.id];
                    return (
                      <TableRow key={s.id}>
                        <TableCell style={{ fontWeight: 500, color: "var(--ink-bright)" }}>
                          {s.name}
                        </TableCell>
                        <TableCell className="mono">{s.endpoint_url}</TableCell>
                        <TableCell>
                          {probe ? (
                            <RuneBadge variant="ok" mono>
                              {probe.protocol} · {probe.tools.length} tools
                            </RuneBadge>
                          ) : (
                            <RuneBadge variant="subtle">Not probed</RuneBadge>
                          )}
                        </TableCell>
                        <TableCell>
                          <div className="wb-toolbar-group" style={{ justifyContent: "flex-end" }}>
                            <Button size="sm" onClick={() => void handleProbeMcp(s)}>
                              <Radar2Icon size={12} />
                              Probe
                            </Button>
                            <Button
                              size="sm"
                              onClick={async () => {
                                const toolName =
                                  mcpCallToolName.trim() || probe?.tools[0]?.name || "ping";
                                try {
                                  const parsedArgs = JSON.parse(mcpCallArgsJson || "{}") as Record<
                                    string,
                                    unknown
                                  >;
                                  const res = await invokeNative<{ result: unknown }>(
                                    "call_remote_mcp_tool_cmd",
                                    { server: s, toolName, arguments: parsedArgs },
                                  );
                                  if (!mountedRef.current) {
                                    return;
                                  }
                                  setMcpCallOutput(
                                    res
                                      ? JSON.stringify(res.result, null, 2)
                                      : `Preview mode: invoked ${toolName} on ${s.name}.`,
                                  );
                                } catch (err) {
                                  if (mountedRef.current) {
                                    setMcpCallOutput(`MCP call error: ${String(err)}`);
                                  }
                                }
                              }}
                            >
                              Run tool
                            </Button>
                            <Pressable
                              type="button"
                              className="wb-term-icon-btn"
                              aria-label={`Remove ${s.name}`}
                              onClick={() => void handleRemoveMcpServer(s.id)}
                            >
                              <TrashBinMinimalisticIcon size={13} />
                            </Pressable>
                          </div>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
              <div
                style={{
                  padding: "var(--space-sm) var(--space-md)",
                  borderTop: "1px solid var(--border-subtle)",
                  display: "flex",
                  flexDirection: "column",
                  gap: "var(--space-xs)",
                }}
              >
                <div className="wb-toolbar-group">
                  <TextInput
                    aria-label="Remote MCP tool name"
                    mono
                    style={{ width: 170 }}
                    value={mcpCallToolName}
                    onChange={(e) => setMcpCallToolName(e.target.value)}
                    placeholder="Tool name (e.g., lookup_cve)"
                  />
                  <TextInput
                    aria-label="Remote MCP JSON arguments"
                    mono
                    style={{ flex: 1 }}
                    value={mcpCallArgsJson}
                    onChange={(e) => setMcpCallArgsJson(e.target.value)}
                    placeholder='{"id":"CVE-2025-0001"}'
                  />
                </div>
                {mcpCallOutput && (
                  <pre
                    className="mono"
                    style={{
                      fontSize: "var(--text-xs)",
                      color: "var(--ink-secondary)",
                      background: "var(--bg-surface)",
                      padding: "var(--space-xs)",
                      borderRadius: "var(--radius-sm)",
                      overflowX: "auto",
                    }}
                  >
                    {mcpCallOutput}
                  </pre>
                )}
              </div>
            </div>
          )}
        </div>
      ) : (
        <div className="wb-split-master">
          <div className="wb-pane wb-pane-right-border">
            <div ref={tableWrapRef} className="wb-scroll tern-table-wrap">
              <span ref={rowHoverSliderRef} aria-hidden="true" className="tern-row-hover-slider" />
              <span ref={rowSliderRef} aria-hidden="true" className="tern-row-slider" />
              <Table onMouseLeave={() => setHoveredId(null)}>
                <TableHead>
                  <TableRow>
                    <TableHeaderCell>Tool</TableHeaderCell>
                    <TableHeaderCell>Risk</TableHeaderCell>
                    <TableHeaderCell>Status</TableHeaderCell>
                    <TableHeaderCell />
                  </TableRow>
                </TableHead>
                <TableBody>
                  {visible.map((p) => {
                    const isSelected = selected?.id === p.id;
                    return (
                      <TableRow
                        key={p.id}
                        ref={(node) => {
                          if (node) {
                            rowRefs.current.set(p.id, node);
                          } else {
                            rowRefs.current.delete(p.id);
                          }
                        }}
                        className={isSelected ? "selected" : ""}
                        onMouseEnter={() => setHoveredId(p.id)}
                        onClick={() => onSelectGuide(p)}
                      >
                        <TableCell>
                          <div
                            className="wb-toolbar-group"
                            style={{ gap: 6, flexWrap: "wrap", alignItems: "center" }}
                          >
                            <span
                              className="mono"
                              style={{ fontWeight: 600, color: "var(--ink-bright)" }}
                            >
                              {p.id}
                            </span>
                            {isOfflineStaticPlugin(p) && (
                              <RuneBadge variant="info" mono>
                                Offline Static
                              </RuneBadge>
                            )}
                          </div>
                          <div style={{ fontSize: "var(--text-2xs)", color: "var(--ink-muted)" }}>
                            {p.summary}
                          </div>
                        </TableCell>
                        <TableCell style={{ whiteSpace: "nowrap" }}>
                          <RuneBadge
                            variant={
                              p.risk === "intrusive"
                                ? "danger"
                                : p.risk === "active"
                                  ? "warn"
                                  : "subtle"
                            }
                          >
                            {p.risk}
                          </RuneBadge>
                        </TableCell>
                        <TableCell style={{ whiteSpace: "nowrap" }}>
                          <span
                            style={{
                              display: "inline-flex",
                              alignItems: "center",
                              gap: "var(--space-xs)",
                            }}
                          >
                            <span className={`wb-dot ${p.installed ? "ok" : ""}`} />
                            {p.installed ? "On PATH" : "Not found"}
                          </span>
                        </TableCell>
                        <TableCell>
                          <Button
                            size="sm"
                            onClick={(e) => {
                              e.stopPropagation();
                              onRequestInstall(p);
                            }}
                          >
                            <CodeSquareIcon size={13} />
                            Install cmd
                          </Button>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>
          </div>

          <div className="wb-pane">
            <div className="wb-pane-header">
              <span>{selected ? `${selected.name} usage guide` : "Tool guide"}</span>
              {selected && (
                <div className="wb-toolbar-group">
                  {isOfflineStaticPlugin(selected) && (
                    <RuneBadge variant="info" mono>
                      Offline Static
                    </RuneBadge>
                  )}
                  <RuneBadge variant="subtle" mono>
                    Tier {selected.tier}
                  </RuneBadge>
                  <RuneBadge variant="neutral" mono>
                    v{selected.version}
                  </RuneBadge>
                </div>
              )}
            </div>
            <div
              ref={guideBodyRef}
              className="wb-scroll"
              style={{ padding: "var(--space-md) var(--space-lg)" }}
            >
              <MarkdownView
                markdown={
                  selected
                    ? selected.guideMarkdown
                    : "# Tools & Guides\n\nSelect a tool to read its guide and paste example commands into your active shell."
                }
                onPasteCode={onPasteToTerminal}
              />
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
