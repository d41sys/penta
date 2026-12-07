import { useEffect, useRef, useState } from "react";
import { invokeNative, listenNative } from "../lib/ipc";
import { MarkdownView } from "../lib/markdown";
import type {
  CustomToolDryRunItem,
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

type SidebarTab = "tools" | "mcp" | "custom";

export const INSTALL_PROGRESS_EVENT_TYPE = "plugin_install_progress" as const;

export type PluginInstallProgressState =
  | {
      plugin_id: string;
      stage: "downloading";
      bytes_downloaded: number;
      total_bytes?: number | null;
    }
  | { plugin_id: string; stage: "verifying_sha256" }
  | { plugin_id: string; stage: "extracting" }
  | { plugin_id: string; stage: "ready" }
  | { plugin_id: string; stage: "failed"; reason: string };

export interface InstallProgressPresentation {
  badgeLabel: "Downloading" | "Verifying SHA-256" | "Extracting" | "Ready" | "Failed";
  badgeVariant: "info" | "accent" | "ok" | "danger";
  percent: number;
  detail: string;
  ariaValueText: string;
  barColor: string;
}

interface Props {
  plugins: PluginItem[];
  activeGuide: PluginItem | null;
  onSelectGuide: (plugin: PluginItem) => void;
  onRequestInstall: (plugin: PluginItem) => void;
  onPasteToTerminal: (cmd: string) => void;
  initialTab?: SidebarTab;
  installProgressByPlugin?: Record<string, PluginInstallProgressState>;
}

type ToolFilter = "all" | "installed" | "tier1";
type NoticeBanner = { tone: "info" | "danger"; text: string };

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

export interface CustomToolExecutionResult {
  kind?: string;
  rendered_target?: string;
  policy_decision?: string;
  policy_reason?: string;
  http_status?: number | null;
  status_code?: number | null;
  exit_code?: number | null;
  stdout?: string;
  stderr?: string;
  body?: string;
  duration_ms?: number | null;
}

const MAX_CUSTOM_TOOL_OUTPUT_CHARS = 4096;
const MAX_INSTALL_ERROR_REASON_CHARS = 120;

function formatCompactBytes(bytes: number): string {
  const safe = Number.isFinite(bytes) && bytes >= 0 ? bytes : 0;
  if (safe < 1024) {
    return `${Math.round(safe)} B`;
  }
  if (safe < 1024 * 1024) {
    return `${(safe / 1024).toFixed(1)} KB`;
  }
  return `${(safe / (1024 * 1024)).toFixed(1)} MB`;
}

/**
 * Parse a live plugin install progress payload (either direct or wrapped inside a WorkspaceEvent
 * `payload` field) into a strongly typed `PluginInstallProgressState`.
 */
export function parseInstallProgressPayload(raw: unknown): PluginInstallProgressState | null {
  if (!isPlainJsonObject(raw)) {
    return null;
  }
  const candidate =
    isPlainJsonObject(raw.payload) && raw.payload.event_type === INSTALL_PROGRESS_EVENT_TYPE
      ? raw.payload
      : raw;

  if (candidate.event_type !== INSTALL_PROGRESS_EVENT_TYPE) {
    return null;
  }
  const pluginId = typeof candidate.plugin_id === "string" ? candidate.plugin_id.trim() : "";
  if (!pluginId) {
    return null;
  }

  switch (candidate.stage) {
    case "downloading": {
      const downloaded = candidate.bytes_downloaded;
      if (typeof downloaded !== "number" || !Number.isFinite(downloaded) || downloaded < 0) {
        return null;
      }
      const totalRaw = candidate.total_bytes;
      const totalBytes =
        typeof totalRaw === "number" && Number.isFinite(totalRaw) && totalRaw >= 0
          ? totalRaw
          : null;
      return {
        plugin_id: pluginId,
        stage: "downloading",
        bytes_downloaded: downloaded,
        total_bytes: totalBytes,
      };
    }
    case "verifying_sha256":
      return { plugin_id: pluginId, stage: "verifying_sha256" };
    case "extracting":
      return { plugin_id: pluginId, stage: "extracting" };
    case "ready":
      return { plugin_id: pluginId, stage: "ready" };
    case "failed": {
      const reason =
        typeof candidate.reason === "string" && candidate.reason.trim().length > 0
          ? candidate.reason.trim()
          : "Install aborted";
      return { plugin_id: pluginId, stage: "failed", reason };
    }
    default:
      return null;
  }
}

/** Compute bounded `0..=100` progress percentage for ARIA `aria-valuenow` and bar width. */
export function computeInstallProgressPercent(progress: PluginInstallProgressState): number {
  switch (progress.stage) {
    case "downloading": {
      const total = progress.total_bytes;
      if (typeof total === "number" && Number.isFinite(total) && total > 0) {
        const ratio = progress.bytes_downloaded / total;
        return Math.min(100, Math.max(0, Math.round(ratio * 100)));
      }
      return progress.bytes_downloaded > 0 ? 15 : 0;
    }
    case "verifying_sha256":
      return 80;
    case "extracting":
      return 92;
    case "ready":
      return 100;
    case "failed":
      return 0;
  }
}

/** Map a typed install progress state to accessible monochrome badge + bar presentation metadata. */
export function describeInstallProgress(
  progress: PluginInstallProgressState,
): InstallProgressPresentation {
  const percent = computeInstallProgressPercent(progress);
  switch (progress.stage) {
    case "downloading": {
      const hasTotal =
        typeof progress.total_bytes === "number" &&
        Number.isFinite(progress.total_bytes) &&
        progress.total_bytes > 0;
      const detail = hasTotal
        ? `${formatCompactBytes(progress.bytes_downloaded)} / ${formatCompactBytes(progress.total_bytes ?? 0)} (${percent}%)`
        : formatCompactBytes(progress.bytes_downloaded);
      return {
        badgeLabel: "Downloading",
        badgeVariant: "info",
        percent,
        detail,
        ariaValueText: `Downloading: ${detail}`,
        barColor: "var(--ink-bright)",
      };
    }
    case "verifying_sha256":
      return {
        badgeLabel: "Verifying SHA-256",
        badgeVariant: "info",
        percent,
        detail: "Checking digest",
        ariaValueText: "Verifying SHA-256 digest",
        barColor: "var(--ink-bright)",
      };
    case "extracting":
      return {
        badgeLabel: "Extracting",
        badgeVariant: "accent",
        percent,
        detail: "Confined unpack",
        ariaValueText: "Extracting verified archive",
        barColor: "var(--ink-bright)",
      };
    case "ready":
      return {
        badgeLabel: "Ready",
        badgeVariant: "ok",
        percent,
        detail: "Verified",
        ariaValueText: "Ready: verified plugin installed",
        barColor: "var(--sem-ok)",
      };
    case "failed": {
      const compactReason =
        progress.reason.length > MAX_INSTALL_ERROR_REASON_CHARS
          ? `${progress.reason.slice(0, MAX_INSTALL_ERROR_REASON_CHARS)}…`
          : progress.reason;
      return {
        badgeLabel: "Failed",
        badgeVariant: "danger",
        percent,
        detail: compactReason,
        ariaValueText: `Failed: ${compactReason}`,
        barColor: "var(--sem-err)",
      };
    }
  }
}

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
  installProgressByPlugin,
}: Props) {
  const [tab, setTab] = useState<SidebarTab>(initialTab);
  const [liveInstallProgress, setLiveInstallProgress] = useState<
    Record<string, PluginInstallProgressState>
  >({});
  const [customTools, setCustomTools] = useState<CustomToolItem[]>([]);
  const [ctName, setCtName] = useState("Check Invoice API");
  const [ctKind, setCtKind] = useState<"http" | "command">("http");
  const [ctTarget, setCtTarget] = useState("http://127.0.0.1:3000/api/invoices/{{id}}");
  const [ctParams, setCtParams] = useState('{"id":"101"}');
  const [ctDryRun, setCtDryRun] = useState<CustomToolDryRunItem | null>(null);
  const [ctExecBusy, setCtExecBusy] = useState(false);
  const [ctExecResult, setCtExecResult] = useState<CustomToolExecutionResult | null>(null);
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
  const [mcpNotice, setMcpNotice] = useState<NoticeBanner | null>(null);
  const [customNotice, setCustomNotice] = useState<NoticeBanner | null>(null);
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
    const unlisteners: Array<() => void> = [];
    const onProgressEvent = (raw: unknown) => {
      if (cancelled || !mountedRef.current) {
        return;
      }
      const parsed = parseInstallProgressPayload(raw);
      if (!parsed) {
        return;
      }
      setLiveInstallProgress((prev) => ({
        ...prev,
        [parsed.plugin_id]: parsed,
      }));
    };

    void Promise.all([
      listenNative<unknown>("penta://event", onProgressEvent),
      listenNative<unknown>("penta://plugin-install-progress", onProgressEvent),
    ]).then((fns) => {
      if (cancelled) {
        for (const fn of fns) {
          fn();
        }
        return;
      }
      unlisteners.push(...fns);
    });

    return () => {
      cancelled = true;
      for (const fn of unlisteners) {
        fn();
      }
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
            setMcpNotice({
              tone: "danger",
              text: `Failed to load remote MCP servers: ${String(err)}`,
            });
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
            setCustomNotice({
              tone: "danger",
              text: `Failed to load custom tools: ${String(err)}`,
            });
          }
        }
      })();
    }
    return () => {
      cancelled = true;
    };
  }, [tab]);

  const handleAddMcpServer = async () => {
    const endpoint = validateMcpServerUrl(mcpUrl);
    if (!endpoint) {
      setMcpNotice({
        tone: "danger",
        text: "Remote MCP URL must be a valid http:// or https:// endpoint.",
      });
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
      setMcpNotice({ tone: "info", text: `Saved remote MCP server "${next.name}".` });
    } catch (err) {
      if (mountedRef.current) {
        setMcpNotice({
          tone: "danger",
          text: `Failed to save remote MCP server: ${String(err)}`,
        });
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
      setMcpNotice(null);
    } catch (err) {
      if (mountedRef.current) {
        setMcpNotice({
          tone: "danger",
          text: `Failed to remove remote MCP server: ${String(err)}`,
        });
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
        setMcpNotice({
          tone: "info",
          text: `Connected to ${server.name} via ${res.protocol} (${res.tools.length} tool(s)).`,
        });
      } else {
        setMcpNotice({
          tone: "info",
          text: "Live SSRF-guarded remote MCP probing runs inside Penta.app.",
        });
      }
    } catch (err) {
      if (mountedRef.current) {
        setMcpNotice({
          tone: "danger",
          text: `Remote MCP probe blocked/failed: ${String(err)}`,
        });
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
  const progressByPlugin = installProgressByPlugin
    ? { ...liveInstallProgress, ...installProgressByPlugin }
    : liveInstallProgress;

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
            <button
              type="button"
              className={`wb-seg-btn ${tab === "custom" ? "active" : ""}`}
              onClick={() => setTab("custom")}
            >
              Custom Tools ({customTools.length})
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
            <input
              aria-label="Custom tool name"
              className="wb-input"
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
            <input
              aria-label="Custom tool template"
              className="wb-input mono"
              value={ctTarget}
              onChange={(e) => setCtTarget(e.target.value)}
              placeholder="http://127.0.0.1:3000/api/{{id}}"
            />
            <button
              type="button"
              className="wb-btn"
              onClick={async () => {
                const validated = validateJsonParamsInput(ctParams);
                if (!validated.ok) {
                  setCustomNotice({ tone: "danger", text: validated.error });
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
                  setCustomNotice(null);
                } catch (err) {
                  if (mountedRef.current) {
                    setCustomNotice({
                      tone: "danger",
                      text: `Dry-run error: ${String(err)}`,
                    });
                  }
                }
              }}
            >
              Dry-Run
            </button>
            <button
              type="button"
              className="wb-btn"
              disabled={ctExecBusy}
              aria-busy={ctExecBusy || undefined}
              onClick={async () => {
                const validated = validateJsonParamsInput(ctParams);
                if (!validated.ok) {
                  setCustomNotice({ tone: "danger", text: validated.error });
                  return;
                }
                setCtExecBusy(true);
                setCustomNotice(null);
                try {
                  const res = await invokeNative<CustomToolExecutionResult>(
                    "execute_custom_tool_cmd",
                    {
                      kind: ctKind,
                      template: { method: "GET", target: ctTarget, body: "" },
                      params: validated.value,
                    },
                  );
                  if (!mountedRef.current) {
                    return;
                  }
                  setCtExecResult(
                    res ?? {
                      kind: ctKind,
                      rendered_target: ctTarget,
                      policy_decision: "allow",
                      http_status: ctKind === "http" ? 200 : null,
                      exit_code: ctKind === "command" ? 0 : null,
                      stdout: `Preview mode: live execution runs inside Penta.app (${ctKind}: ${ctTarget}).`,
                      stderr: "",
                    },
                  );
                } catch (err) {
                  if (mountedRef.current) {
                    setCustomNotice({
                      tone: "danger",
                      text: `Execution error: ${String(err)}`,
                    });
                  }
                } finally {
                  if (mountedRef.current) {
                    setCtExecBusy(false);
                  }
                }
              }}
            >
              <PlayIcon size={12} aria-hidden="true" />
              {ctExecBusy ? "Running..." : "Execute"}
            </button>
            <button
              type="button"
              className="wb-btn wb-btn-primary"
              onClick={async () => {
                const id = `ct-${Date.now()}`;
                const draft: CustomToolItem = {
                  id,
                  name: ctName.trim() || "Custom Tool",
                  description: `${ctKind} template`,
                  kind: ctKind,
                  schema_json: "{}",
                  template_json: JSON.stringify({ method: "GET", target: ctTarget, body: "" }),
                  enabled: true,
                  updated_at_ms: Date.now(),
                };
                try {
                  const saved = await invokeNative<CustomToolItem>("upsert_custom_tool_cmd", {
                    payload: {
                      id: draft.id,
                      name: draft.name,
                      description: draft.description,
                      kind: draft.kind,
                      schemaJson: draft.schema_json,
                      templateJson: draft.template_json,
                      enabled: true,
                    },
                  });
                  if (!mountedRef.current) {
                    return;
                  }
                  const committed = saved ?? draft;
                  setCustomTools((prev) => [committed, ...prev]);
                  setCustomNotice({
                    tone: "info",
                    text: `Saved custom tool "${committed.name}".`,
                  });
                } catch (err) {
                  if (mountedRef.current) {
                    setCustomNotice({
                      tone: "danger",
                      text: `Failed to save custom tool: ${String(err)}`,
                    });
                  }
                }
              }}
            >
              <AddIcon size={13} />
              Save
            </button>
          </div>
          <input
            aria-label="Custom tool dry-run JSON parameters"
            className="wb-input mono"
            value={ctParams}
            onChange={(e) => setCtParams(e.target.value)}
            placeholder='{"id":"101"}'
          />
          {customNotice && (
            <RuneCallout
              tone={customNotice.tone}
              description={customNotice.text}
              onDismiss={() => setCustomNotice(null)}
            />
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
                  {(ctExecResult.http_status ?? ctExecResult.status_code) != null && (
                    <RuneBadge variant="info" mono>
                      HTTP {ctExecResult.http_status ?? ctExecResult.status_code}
                    </RuneBadge>
                  )}
                  {ctExecResult.exit_code != null && (
                    <RuneBadge variant={ctExecResult.exit_code === 0 ? "ok" : "danger"} mono>
                      exit {ctExecResult.exit_code}
                    </RuneBadge>
                  )}
                  {ctExecResult.policy_decision && (
                    <RuneBadge
                      variant={ctExecResult.policy_decision === "allow" ? "ok" : "warn"}
                      mono
                    >
                      {ctExecResult.policy_decision}
                    </RuneBadge>
                  )}
                </div>
                <button
                  type="button"
                  className="wb-btn wb-btn-xs wb-btn-ghost"
                  onClick={() => setCtExecResult(null)}
                >
                  Clear
                </button>
              </div>
              {ctExecResult.rendered_target && (
                <div
                  className="mono"
                  style={{ fontSize: "var(--text-2xs)", color: "var(--ink-muted)" }}
                >
                  {ctExecResult.rendered_target}
                </div>
              )}
              {(ctExecResult.stdout || ctExecResult.body) && (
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
                    {boundOutputText(ctExecResult.stdout || ctExecResult.body || "")}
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
            <table className="wb-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Kind</th>
                  <th>Template</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {customTools.map((t) => (
                  <tr key={t.id}>
                    <td style={{ fontWeight: 500 }}>{t.name}</td>
                    <td>
                      <RuneBadge variant="accent" mono>
                        {t.kind}
                      </RuneBadge>
                    </td>
                    <td className="mono">{t.template_json}</td>
                    <td>
                      <button
                        type="button"
                        className="wb-btn wb-btn-xs wb-btn-ghost"
                        aria-label={`Delete custom tool ${t.name}`}
                        onClick={async () => {
                          try {
                            await invokeNative("delete_custom_tool_cmd", { id: t.id });
                            if (!mountedRef.current) {
                              return;
                            }
                            setCustomTools((prev) => prev.filter((x) => x.id !== t.id));
                            setCustomNotice(null);
                          } catch (err) {
                            if (mountedRef.current) {
                              setCustomNotice({
                                tone: "danger",
                                text: `Failed to delete custom tool: ${String(err)}`,
                              });
                            }
                          }
                        }}
                      >
                        <TrashBinMinimalisticIcon size={12} />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      ) : tab === "mcp" ? (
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
                tone={mcpNotice.tone}
                description={mcpNotice.text}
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
                    const installProgress = progressByPlugin[p.id];
                    const progressMeta = installProgress
                      ? describeInstallProgress(installProgress)
                      : null;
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
                          {progressMeta ? (
                            <div
                              style={{
                                display: "flex",
                                flexDirection: "column",
                                gap: "var(--space-2xs)",
                                minWidth: 132,
                              }}
                            >
                              <div
                                style={{
                                  display: "inline-flex",
                                  alignItems: "center",
                                  gap: "var(--space-2xs)",
                                }}
                              >
                                <RuneBadge variant={progressMeta.badgeVariant} mono>
                                  {progressMeta.badgeLabel}
                                </RuneBadge>
                              </div>
                              <div
                                role="progressbar"
                                aria-label={`${p.name} install progress`}
                                aria-valuemin={0}
                                aria-valuemax={100}
                                aria-valuenow={progressMeta.percent}
                                aria-valuetext={progressMeta.ariaValueText}
                                style={{
                                  width: 132,
                                  height: 4,
                                  borderRadius: "var(--radius-pill)",
                                  background: "var(--layer-03)",
                                  border: "1px solid var(--border-subtle)",
                                  overflow: "hidden",
                                }}
                              >
                                <div
                                  style={{
                                    width: `${progressMeta.percent}%`,
                                    height: "100%",
                                    background: progressMeta.barColor,
                                    transition: "width var(--dur-short) var(--ease-out)",
                                  }}
                                />
                              </div>
                              <span
                                className="mono"
                                style={{
                                  fontSize: "var(--text-2xs)",
                                  color:
                                    installProgress?.stage === "failed"
                                      ? "var(--sem-err)"
                                      : "var(--ink-muted)",
                                  maxWidth: 180,
                                  overflow: "hidden",
                                  textOverflow: "ellipsis",
                                  whiteSpace: "nowrap",
                                }}
                                title={progressMeta.detail}
                              >
                                {progressMeta.detail}
                              </span>
                            </div>
                          ) : (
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
                          )}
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
