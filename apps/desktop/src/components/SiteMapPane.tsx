import { type MouseEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { invokeNative, isTauriRuntime } from "../lib/ipc";
import { trafficMessage } from "../lib/messageActions";
import {
  buildSiteMap,
  getScopeCaptureStatus,
  getScopeRules,
  historyQueryForNode,
  nodeUrl,
  onCapturePrompt,
  promptOutOfScopeCaptureIfNeeded,
  type ScopeRuleKind,
  type ScopeRuleSpec,
  type SiteMapNode,
  type SiteMapRow,
  saveScopeRules,
  scopeRuleForNode,
  setRecordOutOfScope,
  subtreeIds,
} from "../lib/siteMap";
import type { ContextMenuEntry, ContextMenuState } from "./ContextMenu";
import { useMessageActions } from "./MessageContextMenu";
import {
  AddIcon,
  AltArrowDownIcon,
  LockKeyholeIcon,
  RefreshIcon,
  TrashBinMinimalisticIcon,
} from "./PentaIcons";
import { RuneBadge, RuneSwitch } from "./RunePrimitives";

/** Minimum gap between automatic reloads while traffic keeps arriving. */
const AUTO_REFRESH_MS = 1500;

interface Props {
  isTabActive: boolean;
  /** Changes whenever the workspace traffic list refreshes. */
  trafficVersion: unknown;
  onOpenMenu: (menu: ContextMenuState) => void;
  onOpenHistory: (query: string) => void;
  onNotify: (text: string, tone?: "info" | "error") => void;
}

interface VisibleNode {
  node: SiteMapNode;
  depth: number;
}

function statusVariant(status: number): "ok" | "info" | "warn" | "danger" | "subtle" {
  if (status >= 500) return "danger";
  if (status >= 400) return "warn";
  if (status >= 300) return "info";
  if (status >= 200) return "ok";
  return "subtle";
}

function sameTarget(a: ScopeRuleSpec, b: ScopeRuleSpec): boolean {
  return (
    a.protocol === b.protocol &&
    a.host.toLowerCase() === b.host.toLowerCase() &&
    a.host_regex === b.host_regex &&
    a.port === b.port &&
    a.path === b.path
  );
}

/**
 * Add `rule` to scope (include) or take it out (exclude). The opposite rule for the same
 * target is dropped first, so toggling a node back and forth does not pile up rules.
 */
function applyNodeRule(rules: ScopeRuleSpec[], rule: ScopeRuleSpec): ScopeRuleSpec[] {
  const opposite: ScopeRuleKind = rule.kind === "include" ? "exclude" : "include";
  const kept = rules.filter((r) => !(r.kind === opposite && sameTarget(r, rule)));
  return kept.some((r) => r.kind === rule.kind && sameTarget(r, rule)) ? kept : [...kept, rule];
}

export function SiteMapPane({
  isTabActive,
  trafficVersion,
  onOpenMenu,
  onOpenHistory,
  onNotify,
}: Props) {
  const { bind } = useMessageActions();
  const [rows, setRows] = useState<SiteMapRow[]>([]);
  const [loading, setLoading] = useState(false);
  const [filterText, setFilterText] = useState("");
  const [hideOutOfScope, setHideOutOfScope] = useState(false);
  const [expanded, setExpanded] = useState<Set<string>>(() => new Set());
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [rules, setRules] = useState<ScopeRuleSpec[]>([]);
  const [showRules, setShowRules] = useState(false);
  const lastLoad = useRef(0);

  const load = useCallback(async () => {
    if (!isTauriRuntime()) return;
    lastLoad.current = Date.now();
    setLoading(true);
    try {
      const [nextRows, nextRules] = await Promise.all([
        invokeNative<SiteMapRow[]>("list_site_map_rows"),
        getScopeRules(),
      ]);
      setRows(nextRows ?? []);
      setRules(nextRules);
    } catch (error) {
      onNotify(`Site map failed to load: ${String(error)}`, "error");
    } finally {
      setLoading(false);
    }
  }, [onNotify]);

  // Reload when the tab becomes visible and, throttled, whenever new traffic lands.
  // biome-ignore lint/correctness/useExhaustiveDependencies: trafficVersion is the reload trigger.
  useEffect(() => {
    if (!isTabActive) return;
    const wait = Math.max(0, lastLoad.current + AUTO_REFRESH_MS - Date.now());
    const timer = window.setTimeout(() => void load(), wait);
    return () => window.clearTimeout(timer);
  }, [isTabActive, trafficVersion, load]);

  const tree = useMemo(
    () => buildSiteMap(rows, { text: filterText, hideOutOfScope }),
    [rows, filterText, hideOutOfScope],
  );
  const rowsById = useMemo(() => new Map(rows.map((row) => [row.id, row])), [rows]);

  const filtering = filterText.trim() !== "";
  const visible = useMemo(() => {
    const out: VisibleNode[] = [];
    const walk = (nodes: SiteMapNode[], depth: number) => {
      for (const node of nodes) {
        out.push({ node, depth });
        if (filtering || expanded.has(node.key)) walk(node.children, depth + 1);
      }
    };
    walk(tree, 0);
    return out;
  }, [tree, expanded, filtering]);

  const selected = useMemo(
    () => visible.find(({ node }) => node.key === selectedKey)?.node ?? null,
    [visible, selectedKey],
  );
  const selectedRequests = useMemo(
    () =>
      selected
        ? subtreeIds(selected)
            .map((id) => rowsById.get(id))
            .filter((row): row is SiteMapRow => row !== undefined)
        : [],
    [selected, rowsById],
  );

  const toggle = (key: string) =>
    setExpanded((prev) => {
      const next = new Set(prev);
      if (!next.delete(key)) next.add(key);
      return next;
    });

  const persistRules = async (next: ScopeRuleSpec[], notice?: string) => {
    if (!isTauriRuntime()) {
      onNotify("Open the desktop app to change scope.", "error");
      return;
    }
    try {
      const saved = await saveScopeRules(next);
      setRules(saved);
      if (notice) onNotify(notice);
      await load();
      if (saved.some((r) => r.enabled && r.kind === "include")) {
        await promptOutOfScopeCaptureIfNeeded();
      }
    } catch (error) {
      onNotify(`Scope was not saved: ${String(error)}`, "error");
    }
  };

  const changeNodeScope = (node: SiteMapNode, kind: ScopeRuleKind, withPath: boolean) => {
    const rule = scopeRuleForNode(node, kind, withPath);
    const target = withPath ? nodeUrl(node) : nodeUrl({ ...node, path: "/" });
    void persistRules(
      applyNodeRule(rules, rule),
      kind === "include" ? `${target} added to scope` : `${target} removed from scope`,
    );
  };

  const openNodeMenu = (event: MouseEvent<HTMLElement>, node: SiteMapNode) => {
    event.preventDefault();
    setSelectedKey(node.key);
    const isOrigin = node.path === "/";
    const entries: ContextMenuEntry[] = [
      {
        type: "item",
        id: "scope-host-add",
        label: "Add host to scope",
        onSelect: () => changeNodeScope(node, "include", false),
      },
      {
        type: "item",
        id: "scope-host-remove",
        label: "Remove host from scope",
        onSelect: () => changeNodeScope(node, "exclude", false),
      },
    ];
    if (!isOrigin) {
      entries.push(
        {
          type: "item",
          id: "scope-path-add",
          label: "Add path prefix to scope",
          onSelect: () => changeNodeScope(node, "include", true),
        },
        {
          type: "item",
          id: "scope-path-remove",
          label: "Remove path prefix from scope",
          onSelect: () => changeNodeScope(node, "exclude", true),
        },
      );
    }
    entries.push(
      { type: "sep", id: "sitemap-sep" },
      {
        type: "item",
        id: "copy-url",
        label: "Copy URL",
        onSelect: () => {
          void navigator.clipboard
            ?.writeText(nodeUrl(node))
            .then(() => onNotify("URL copied"))
            .catch((error: unknown) => onNotify(String(error), "error"));
        },
      },
      {
        type: "item",
        id: "open-history",
        label: "Open requests in History",
        onSelect: () => onOpenHistory(historyQueryForNode(node)),
      },
    );
    onOpenMenu({ x: event.clientX, y: event.clientY, entries });
  };

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <div className="wb-toolbar-group" style={{ flex: 1 }}>
          <input
            className="wb-input mono"
            style={{ flex: 1, minWidth: 160 }}
            value={filterText}
            onChange={(e) => setFilterText(e.target.value)}
            placeholder="Filter by URL, method or status"
            aria-label="Filter site map"
          />
        </div>
        <div className="wb-toolbar-group">
          <span className="pro-row-hint">Hide out of scope</span>
          <RuneSwitch
            checked={hideOutOfScope}
            ariaLabel="Hide out-of-scope items"
            onToggle={() => setHideOutOfScope((prev) => !prev)}
          />
          <button
            type="button"
            className="wb-btn"
            aria-pressed={showRules}
            onClick={() => setShowRules((prev) => !prev)}
          >
            Scope rules ({rules.length})
          </button>
          <button
            type="button"
            className="wb-term-icon-btn"
            aria-label="Reload site map"
            title="Reload site map"
            disabled={loading}
            onClick={() => void load()}
          >
            <RefreshIcon size={14} />
          </button>
        </div>
      </div>

      {showRules && (
        <ScopeRulesEditor
          rules={rules}
          onSave={(next) => persistRules(next, "Scope rules saved")}
        />
      )}

      <div className="wb-split-h" style={{ flex: 1, minHeight: 0, display: "flex" }}>
        <div
          className="wb-pane wb-pane-right-border"
          style={{ flex: "0 0 45%", minWidth: 0, overflow: "auto" }}
        >
          {tree.length === 0 ? (
            <div className="wb-empty">
              {rows.length === 0
                ? "No recorded traffic yet. Browse through the proxy to build the site map."
                : "No items match the filter."}
            </div>
          ) : (
            <div role="tree" aria-label="Site map">
              {visible.map(({ node, depth }) => (
                <SiteMapTreeRow
                  key={node.key}
                  node={node}
                  depth={depth}
                  expanded={filtering || expanded.has(node.key)}
                  selected={node.key === selectedKey}
                  onSelect={() => setSelectedKey(node.key)}
                  onToggle={() => toggle(node.key)}
                  onContextMenu={(event) => openNodeMenu(event, node)}
                />
              ))}
            </div>
          )}
        </div>

        <div className="wb-pane" style={{ flex: 1, minWidth: 0, overflow: "auto" }}>
          {selected ? (
            <>
              <div className="wb-pane-header" style={{ gap: 8, display: "flex" }}>
                <span className="mono" style={{ overflowWrap: "anywhere" }}>
                  {nodeUrl(selected)}
                </span>
                {!selected.inScope && <RuneBadge variant="subtle">out of scope</RuneBadge>}
                {selected.findings > 0 && (
                  <RuneBadge variant="danger">{selected.findings} issues</RuneBadge>
                )}
                <button
                  type="button"
                  className="wb-btn wb-btn-xs"
                  style={{ marginLeft: "auto" }}
                  onClick={() => onOpenHistory(historyQueryForNode(selected))}
                >
                  Open in History
                </button>
              </div>
              <table className="wb-table" aria-label="Requests for the selected node">
                <thead>
                  <tr>
                    <th>#</th>
                    <th>Method</th>
                    <th>Path</th>
                    <th>Status</th>
                    <th>Tool</th>
                    <th>Issues</th>
                  </tr>
                </thead>
                <tbody>
                  {selectedRequests.map((row) => (
                    <tr
                      key={row.id}
                      tabIndex={0}
                      style={row.in_scope ? undefined : { opacity: 0.5 }}
                      {...bind(trafficMessage(row.id))}
                    >
                      <td className="mono">{row.id}</td>
                      <td className="mono">{row.method}</td>
                      <td className="mono" style={{ overflowWrap: "anywhere" }}>
                        {row.path}
                      </td>
                      <td>
                        <RuneBadge variant={statusVariant(row.status_code)} mono>
                          {row.status_code || "—"}
                        </RuneBadge>
                      </td>
                      <td>{row.tool}</td>
                      <td>{row.findings || ""}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          ) : (
            <div className="wb-empty">
              Select a node to list its requests. Right-click a node to change scope.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function SiteMapTreeRow({
  node,
  depth,
  expanded,
  selected,
  onSelect,
  onToggle,
  onContextMenu,
}: {
  node: SiteMapNode;
  depth: number;
  expanded: boolean;
  selected: boolean;
  onSelect: () => void;
  onToggle: () => void;
  onContextMenu: (event: MouseEvent<HTMLElement>) => void;
}) {
  const hasChildren = node.children.length > 0;
  return (
    <div
      role="treeitem"
      aria-level={depth + 1}
      aria-expanded={hasChildren ? expanded : undefined}
      aria-selected={selected}
      tabIndex={selected ? 0 : -1}
      className={selected ? "selected" : undefined}
      title={node.inScope ? undefined : "Out of scope"}
      style={{
        display: "flex",
        alignItems: "center",
        gap: 6,
        padding: `2px 8px 2px ${8 + depth * 14}px`,
        cursor: "pointer",
        opacity: node.inScope ? 1 : 0.45,
        background: selected ? "var(--bg-active)" : undefined,
      }}
      onClick={onSelect}
      onDoubleClick={onToggle}
      onKeyDown={(event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          onToggle();
        }
      }}
      onContextMenu={onContextMenu}
    >
      <button
        type="button"
        className="wb-term-icon-btn"
        aria-label={expanded ? "Collapse" : "Expand"}
        style={{ visibility: hasChildren ? "visible" : "hidden" }}
        tabIndex={-1}
        onClick={(event) => {
          event.stopPropagation();
          onToggle();
        }}
      >
        <AltArrowDownIcon
          size={12}
          style={{ transform: expanded ? undefined : "rotate(-90deg)" }}
          aria-hidden="true"
        />
      </button>
      {depth === 0 && (
        <span
          role="img"
          aria-label={node.scheme === "https" ? "HTTPS" : "HTTP, not encrypted"}
          title={node.scheme === "https" ? "HTTPS" : "HTTP, not encrypted"}
          style={{ opacity: node.scheme === "https" ? 1 : 0.35, display: "inline-flex" }}
        >
          <LockKeyholeIcon size={13} />
        </span>
      )}
      <span className="mono" style={{ flex: 1, minWidth: 0, overflow: "hidden" }}>
        {depth === 0 ? node.label : `/${node.label}`}
      </span>
      {node.findings > 0 && <RuneBadge variant="danger">{node.findings}</RuneBadge>}
      <RuneBadge variant={statusVariant(node.latestStatus)} mono>
        {node.latestStatus || "—"}
      </RuneBadge>
      <span className="pro-row-hint mono">{node.requestCount}</span>
    </div>
  );
}

const EMPTY_RULE: ScopeRuleSpec = {
  kind: "include",
  enabled: true,
  protocol: "any",
  host: "",
  host_regex: false,
  port: null,
  path: "",
};

function ScopeRulesEditor({
  rules,
  onSave,
}: {
  rules: ScopeRuleSpec[];
  onSave: (rules: ScopeRuleSpec[]) => Promise<void>;
}) {
  const [draft, setDraft] = useState(rules);
  const [saving, setSaving] = useState(false);
  useEffect(() => setDraft(rules), [rules]);

  const update = (index: number, patch: Partial<ScopeRuleSpec>) =>
    setDraft((prev) => prev.map((rule, i) => (i === index ? { ...rule, ...patch } : rule)));
  const move = (index: number, by: number) =>
    setDraft((prev) => {
      const next = [...prev];
      const [rule] = next.splice(index, 1);
      if (rule) next.splice(Math.max(0, Math.min(next.length, index + by)), 0, rule);
      return next;
    });

  return (
    <div className="pro-card" style={{ margin: 8 }}>
      <p className="pro-row-hint" style={{ margin: "4px 8px" }}>
        A URL is in scope when it matches the allowed hosts in Settings or an include rule, and
        matches no denied host and no exclude rule. Host is exact (<code>*.</code> for subdomains)
        or a regex; path is a regex matched from the start of the path.
      </p>
      <table className="wb-table" aria-label="Scope rules">
        <thead>
          <tr>
            <th>On</th>
            <th>Rule</th>
            <th>Protocol</th>
            <th>Host</th>
            <th>Regex</th>
            <th>Port</th>
            <th>Path prefix (regex)</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {draft.map((rule, index) => (
            // biome-ignore lint/suspicious/noArrayIndexKey: rules are positional and editable.
            <tr key={index}>
              <td>
                <input
                  type="checkbox"
                  aria-label="Rule enabled"
                  checked={rule.enabled}
                  onChange={(e) => update(index, { enabled: e.target.checked })}
                />
              </td>
              <td>
                <select
                  className="wb-select"
                  aria-label="Rule kind"
                  value={rule.kind}
                  onChange={(e) => update(index, { kind: e.target.value as ScopeRuleKind })}
                >
                  <option value="include">Include</option>
                  <option value="exclude">Exclude</option>
                </select>
              </td>
              <td>
                <select
                  className="wb-select"
                  aria-label="Protocol"
                  value={rule.protocol}
                  onChange={(e) =>
                    update(index, { protocol: e.target.value as ScopeRuleSpec["protocol"] })
                  }
                >
                  <option value="any">Any</option>
                  <option value="http">HTTP</option>
                  <option value="https">HTTPS</option>
                </select>
              </td>
              <td>
                <input
                  className="wb-input mono"
                  aria-label="Host"
                  value={rule.host}
                  placeholder="shop.test"
                  onChange={(e) => update(index, { host: e.target.value })}
                />
              </td>
              <td>
                <input
                  type="checkbox"
                  aria-label="Host is a regex"
                  checked={rule.host_regex}
                  onChange={(e) => update(index, { host_regex: e.target.checked })}
                />
              </td>
              <td>
                <input
                  className="wb-input mono"
                  aria-label="Port"
                  style={{ width: 72 }}
                  inputMode="numeric"
                  value={rule.port ?? ""}
                  placeholder="any"
                  onChange={(e) => {
                    const port = Number.parseInt(e.target.value, 10);
                    update(index, { port: Number.isFinite(port) ? port : null });
                  }}
                />
              </td>
              <td>
                <input
                  className="wb-input mono"
                  aria-label="Path prefix regex"
                  value={rule.path}
                  placeholder="any path"
                  onChange={(e) => update(index, { path: e.target.value })}
                />
              </td>
              <td style={{ whiteSpace: "nowrap" }}>
                <button
                  type="button"
                  className="wb-btn wb-btn-xs"
                  aria-label="Move rule up"
                  disabled={index === 0}
                  onClick={() => move(index, -1)}
                >
                  ↑
                </button>
                <button
                  type="button"
                  className="wb-btn wb-btn-xs"
                  aria-label="Move rule down"
                  disabled={index === draft.length - 1}
                  onClick={() => move(index, 1)}
                >
                  ↓
                </button>
                <button
                  type="button"
                  className="wb-term-icon-btn"
                  aria-label="Delete rule"
                  onClick={() => setDraft((prev) => prev.filter((_, i) => i !== index))}
                >
                  <TrashBinMinimalisticIcon size={13} />
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="pro-row-footer">
        <button
          type="button"
          className="wb-btn"
          onClick={() => setDraft((prev) => [...prev, EMPTY_RULE])}
        >
          <AddIcon size={13} /> Add rule
        </button>
        <button
          type="button"
          className="wb-btn wb-btn-primary"
          disabled={saving}
          onClick={() => {
            setSaving(true);
            void onSave(draft).finally(() => setSaving(false));
          }}
        >
          Save rules
        </button>
      </div>
    </div>
  );
}

/** Settings row for the out-of-scope recording choice. */
export function OutOfScopeRecordingSetting() {
  const [record, setRecord] = useState<boolean | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    void getScopeCaptureStatus()
      .then((status) => setRecord(status?.record_out_of_scope ?? null))
      .catch((err: unknown) => setError(String(err)));
  }, []);
  return (
    <div className="pro-row">
      <div className="pro-row-meta">
        <span className="pro-row-label">Record out-of-scope traffic</span>
        <span className="pro-row-hint">
          Off: once scope is set, the proxy passes out-of-scope traffic through without recording
          it. On: History records everything; scope still decides what automated tools may touch.{" "}
          {error && <span role="alert">{error}</span>}
        </span>
      </div>
      <RuneSwitch
        checked={record === true}
        ariaLabel="Record out-of-scope traffic"
        onToggle={() => {
          const next = record !== true;
          void setRecordOutOfScope(next)
            .then(() => setRecord(next))
            .catch((err: unknown) => setError(String(err)));
        }}
      />
    </div>
  );
}

/**
 * One-time question shown after the first scope addition while History holds out-of-scope
 * traffic. Mount once; `promptOutOfScopeCaptureIfNeeded` opens it.
 */
export function OutOfScopeCapturePrompt({
  onNotify,
}: {
  onNotify: (text: string, tone?: "info" | "error") => void;
}) {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  useEffect(() => onCapturePrompt(() => dialogRef.current?.showModal()), []);

  const answer = (record: boolean) => {
    dialogRef.current?.close();
    void setRecordOutOfScope(record)
      .then(() =>
        onNotify(
          record
            ? "Out-of-scope traffic will be recorded. Change this in Settings."
            : "Out-of-scope traffic will pass through unrecorded. Change this in Settings.",
        ),
      )
      .catch((error: unknown) => onNotify(String(error), "error"));
  };

  return (
    <dialog ref={dialogRef} className="wb-modal" aria-labelledby="penta-capture-prompt-title">
      <div className="rune-dialog-head">
        <h2 id="penta-capture-prompt-title">Stop recording out-of-scope traffic?</h2>
      </div>
      <div className="rune-dialog-body">
        <p className="pro-row-hint">
          History already holds requests that are outside the scope you just set. Penta can pass
          out-of-scope traffic through the proxy without recording it, or keep recording everything.
          Recording more traffic does not widen what automated tools may touch.
        </p>
      </div>
      <div className="rune-dialog-footer">
        <button type="button" className="wb-btn" onClick={() => answer(true)}>
          Keep recording
        </button>
        <button type="button" className="wb-btn wb-btn-primary" onClick={() => answer(false)}>
          Stop recording
        </button>
      </div>
    </dialog>
  );
}
