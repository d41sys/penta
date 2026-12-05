import { useEffect, useRef, useState } from "react";
import { invokeNative } from "../lib/ipc";
import { MarkdownView } from "../lib/markdown";
import type { PluginItem, RemoteMcpProbeItem, RemoteMcpServerItem } from "../lib/types";
import { useDirectionalSlide, useFlipIndicator } from "../lib/useFlipSlide";
import {
  AddIcon,
  CodeSquareIcon,
  MagnifierIcon,
  Radar2Icon,
  TrashBinMinimalisticIcon,
} from "./PentaIcons";
import { RuneBadge, RuneCallout, RuneSwitch } from "./RunePrimitives";
import { SlidingChips } from "./SlidingChips";
import { SlidingSeg } from "./SlidingSeg";

interface Props {
  plugins: PluginItem[];
  activeGuide: PluginItem | null;
  onSelectGuide: (plugin: PluginItem) => void;
  onRequestInstall: (plugin: PluginItem) => void;
  onPasteToTerminal: (cmd: string) => void;
}

type ToolFilter = "all" | "installed" | "tier1";

export function PluginSidebar({
  plugins,
  activeGuide,
  onSelectGuide,
  onRequestInstall,
  onPasteToTerminal,
}: Props) {
  const [tab, setTab] = useState<"tools" | "mcp">("tools");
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
  const [mcpNotice, setMcpNotice] = useState<string | null>(null);
  const tableWrapRef = useRef<HTMLDivElement | null>(null);
  const rowSliderRef = useRef<HTMLSpanElement | null>(null);
  const rowHoverSliderRef = useRef<HTMLSpanElement | null>(null);
  const rowRefs = useRef<Map<string, HTMLTableRowElement>>(new Map());
  const guideBodyRef = useRef<HTMLDivElement | null>(null);
  const q = query.trim().toLowerCase();

  useEffect(() => {
    if (tab === "mcp") {
      void invokeNative<RemoteMcpServerItem[]>("list_remote_mcp_servers").then((rows) => {
        if (rows) {
          setMcpServers(rows);
        }
      });
    }
  }, [tab]);

  const handleAddMcpServer = async () => {
    const endpoint = mcpUrl.trim();
    if (!endpoint) {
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
    setMcpServers(updated);
    await invokeNative("save_remote_mcp_servers", { servers: updated });
    setMcpName("");
    setMcpUrl("");
    setMcpNotice(`Saved remote MCP server "${next.name}".`);
  };

  const handleRemoveMcpServer = async (id: string) => {
    const updated = mcpServers.filter((s) => s.id !== id);
    setMcpServers(updated);
    await invokeNative("save_remote_mcp_servers", { servers: updated });
  };

  const handleProbeMcp = async (server: RemoteMcpServerItem) => {
    try {
      const res = await invokeNative<RemoteMcpProbeItem>("probe_remote_mcp_server_cmd", { server });
      if (res) {
        setMcpProbeResults((prev) => ({ ...prev, [server.id]: res }));
        setMcpNotice(
          `Connected to ${server.name} via ${res.protocol} (${res.tools.length} tool(s)).`,
        );
      } else {
        setMcpNotice("Live SSRF-guarded remote MCP probing runs inside Penta.app.");
      }
    } catch (err) {
      setMcpNotice(`Remote MCP probe blocked/failed: ${String(err)}`);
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
            <button
              type="button"
              className={`wb-seg-btn ${tab === "tools" ? "active" : ""}`}
              onClick={() => setTab("tools")}
            >
              CLI Tools
            </button>
            <button
              type="button"
              className={`wb-seg-btn ${tab === "mcp" ? "active" : ""}`}
              onClick={() => setTab("mcp")}
            >
              Remote MCP ({mcpServers.length})
            </button>
          </SlidingSeg>
          {tab === "tools" && (
            <>
              <MagnifierIcon size={14} style={{ color: "var(--ink-muted)", flexShrink: 0 }} />
              <input
                aria-label="Filter plugins"
                className="wb-input"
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
                  <button
                    key={chip.id}
                    type="button"
                    className={`pro-chip ${filter === chip.id ? "active" : ""}`}
                    onClick={() => setFilter(chip.id)}
                  >
                    {chip.label}
                  </button>
                ))}
              </SlidingChips>
            </>
          )}
        </div>
        <RuneBadge variant="subtle" mono>
          {tab === "tools"
            ? `${detectedCount}/${plugins.length} installed`
            : "SSRF-guarded HTTP/SSE"}
        </RuneBadge>
      </div>

      {tab === "mcp" ? (
        <div className="wb-pane" style={{ flex: 1 }}>
          <div className="wb-toolbar" style={{ gap: "var(--space-xs)" }}>
            <input
              aria-label="Remote MCP name"
              className="wb-input"
              style={{ width: 160 }}
              value={mcpName}
              onChange={(e) => setMcpName(e.target.value)}
              placeholder="Server name"
            />
            <input
              aria-label="Remote MCP URL"
              className="wb-input mono"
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
            <button
              type="button"
              className="wb-btn wb-btn-primary"
              disabled={!mcpUrl.trim()}
              onClick={() => void handleAddMcpServer()}
            >
              <AddIcon size={13} />
              Add server
            </button>
          </div>
          {mcpNotice && (
            <div style={{ padding: "var(--space-sm) var(--space-md) 0" }}>
              <RuneCallout
                tone="info"
                description={mcpNotice}
                onDismiss={() => setMcpNotice(null)}
              />
            </div>
          )}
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
              <table className="wb-table">
                <thead>
                  <tr>
                    <th>Server</th>
                    <th>Endpoint</th>
                    <th>Status</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {mcpServers.map((s) => {
                    const probe = mcpProbeResults[s.id];
                    return (
                      <tr key={s.id}>
                        <td style={{ fontWeight: 500, color: "var(--ink-bright)" }}>{s.name}</td>
                        <td className="mono">{s.endpoint_url}</td>
                        <td>
                          {probe ? (
                            <RuneBadge variant="ok" mono>
                              {probe.protocol} · {probe.tools.length} tools
                            </RuneBadge>
                          ) : (
                            <RuneBadge variant="subtle">Not probed</RuneBadge>
                          )}
                        </td>
                        <td>
                          <div className="wb-toolbar-group" style={{ justifyContent: "flex-end" }}>
                            <button
                              type="button"
                              className="wb-btn wb-btn-xs"
                              onClick={() => void handleProbeMcp(s)}
                            >
                              <Radar2Icon size={12} />
                              Probe
                            </button>
                            <button
                              type="button"
                              className="wb-btn wb-btn-xs"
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
                                  setMcpCallOutput(
                                    res
                                      ? JSON.stringify(res.result, null, 2)
                                      : `Preview mode: invoked ${toolName} on ${s.name}.`,
                                  );
                                } catch (err) {
                                  setMcpCallOutput(`MCP call error: ${String(err)}`);
                                }
                              }}
                            >
                              Run tool
                            </button>
                            <button
                              type="button"
                              className="wb-term-icon-btn"
                              aria-label={`Remove ${s.name}`}
                              onClick={() => void handleRemoveMcpServer(s.id)}
                            >
                              <TrashBinMinimalisticIcon size={13} />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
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
                  <input
                    aria-label="Remote MCP tool name"
                    className="wb-input mono"
                    style={{ width: 170 }}
                    value={mcpCallToolName}
                    onChange={(e) => setMcpCallToolName(e.target.value)}
                    placeholder="Tool name (e.g., lookup_cve)"
                  />
                  <input
                    aria-label="Remote MCP JSON arguments"
                    className="wb-input mono"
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
              <table className="wb-table" onMouseLeave={() => setHoveredId(null)}>
                <thead>
                  <tr>
                    <th>Tool</th>
                    <th>Risk</th>
                    <th>Status</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {visible.map((p) => {
                    const isSelected = selected?.id === p.id;
                    return (
                      <tr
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
                        <td>
                          <div
                            className="mono"
                            style={{ fontWeight: 600, color: "var(--ink-bright)" }}
                          >
                            {p.id}
                          </div>
                          <div style={{ fontSize: "var(--text-2xs)", color: "var(--ink-muted)" }}>
                            {p.summary}
                          </div>
                        </td>
                        <td style={{ whiteSpace: "nowrap" }}>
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
                        </td>
                        <td style={{ whiteSpace: "nowrap" }}>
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
                        </td>
                        <td>
                          <button
                            type="button"
                            className="wb-btn wb-btn-xs"
                            onClick={(e) => {
                              e.stopPropagation();
                              onRequestInstall(p);
                            }}
                          >
                            <CodeSquareIcon size={13} />
                            Install cmd
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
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
                  <input
                    aria-label="Remote MCP tool name"
                    className="wb-input mono"
                    style={{ width: 170 }}
                    value={mcpCallToolName}
                    onChange={(e) => setMcpCallToolName(e.target.value)}
                    placeholder="Tool name (e.g., lookup_cve)"
                  />
                  <input
                    aria-label="Remote MCP JSON arguments"
                    className="wb-input mono"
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
          </div>

          <div className="wb-pane">
            <div className="wb-pane-header">
              <span>{selected ? `${selected.name} usage guide` : "Tool guide"}</span>
              {selected && (
                <div className="wb-toolbar-group">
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
