import { useVirtualizer } from "@tanstack/react-virtual";
import { useEffect, useMemo, useRef, useState } from "react";
import type { UiLocale } from "../../lib/appearance";
import { type I18nKey, tr } from "../../lib/i18n";
import { invokeNative } from "../../lib/ipc";
import { requestFromExchange, trafficMessage } from "../../lib/messageActions";
import { buildTrafficUrl } from "../../lib/rawHttp";
import type { SnippetLang, TrafficAnnotationItem, TrafficExchangeItem } from "../../lib/types";
import { useFlipIndicator } from "../../lib/useFlipSlide";
import { MessageMenuButton, useMessageActions } from "../MessageContextMenu";
import {
  ArrowRightUpIcon,
  CopyIcon,
  DownloadMinimalisticIcon,
  MagnifierIcon,
  TrashBinMinimalisticIcon,
} from "../PentaIcons";
import { ProSelect } from "../ProSelect";
import { RuneBadge } from "../RunePrimitives";
import { SlidingChips } from "../SlidingChips";
import { SlidingSeg } from "../SlidingSeg";
import { HttpMessageView, type InspectorMode } from "./HttpMessageView";
import {
  buildRepeaterSnippetFallback,
  CODE_SNIPPET_OPTIONS,
  methodClass,
  type NoticeTone,
  runPaneLoad,
  type TrafficNotice,
  TrafficNoticeBanner,
} from "./trafficShared";

interface HistoryPaneProps {
  isTabActive: boolean;
  exchanges: TrafficExchangeItem[];
  onRefreshTraffic: () => void;
  locale?: UiLocale;
}

export type AnnotationColor = "accent" | "danger" | "warn" | "ok" | "info";

export const ANNOTATION_COLORS: ReadonlyArray<{ value: AnnotationColor; labelKey: I18nKey }> = [
  { value: "accent", labelKey: "traffic.color.accent" },
  { value: "danger", labelKey: "traffic.color.danger" },
  { value: "warn", labelKey: "traffic.color.warn" },
  { value: "ok", labelKey: "traffic.color.ok" },
  { value: "info", labelKey: "traffic.color.info" },
];

export function normalizeAnnotationColor(raw: string | undefined): AnnotationColor {
  switch (raw) {
    case "danger":
    case "warn":
    case "ok":
    case "info":
    case "accent":
      return raw;
    default:
      return "accent";
  }
}

export function resolveHistoryFilterShortcut(
  event: { key: string; metaKey?: boolean; ctrlKey?: boolean; altKey?: boolean },
  hasFilterQuery: boolean,
): "focus_filter" | "clear_filter" | "none" {
  if ((event.metaKey || event.ctrlKey) && !event.altKey && event.key.toLowerCase() === "f") {
    return "focus_filter";
  }
  if (event.key === "Escape" && hasFilterQuery) {
    return "clear_filter";
  }
  return "none";
}

type StatusChip = "all" | "2xx" | "4xx" | "5xx" | "write";

const RE_STATIC_ASSET = /\.(?:png|jpe?g|gif|svg|ico|css|js|woff2?|ttf|map)(?:\?|$)/i;

function statusClass(code: number): string {
  if (code >= 500) {
    return "st-5xx";
  }
  if (code >= 400) {
    return "st-4xx";
  }
  if (code >= 300) {
    return "st-3xx";
  }
  if (code >= 200) {
    return "st-2xx";
  }
  return "";
}

export function HistoryPane({
  isTabActive,
  exchanges,
  onRefreshTraffic,
  locale = "en",
}: HistoryPaneProps) {
  const { bind, openMenu, run } = useMessageActions();
  const [searchMode, setSearchMode] = useState<"fts" | "httpql">("fts");
  const [snippetLang, setSnippetLang] = useState<SnippetLang>("curl");
  const [annotations, setAnnotations] = useState<Record<number, TrafficAnnotationItem>>({});
  const [annColor, setAnnColor] = useState<AnnotationColor>("accent");
  const [annTagsText, setAnnTagsText] = useState("");
  const [annNoteText, setAnnNoteText] = useState("");
  const [purgeHost, setPurgeHost] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [statusChip, setStatusChip] = useState<StatusChip>("all");
  const [hideStatic, setHideStatic] = useState(false);
  const [ftsIds, setFtsIds] = useState<Set<number> | null>(null);
  const [selectedId, setSelectedId] = useState<number>(0);
  const [hoveredHttpId, setHoveredHttpId] = useState<number | null>(null);
  const [reqMode, setReqMode] = useState<InspectorMode>("pretty");
  const [resMode, setResMode] = useState<InspectorMode>("pretty");
  const [notice, setNotice] = useState<TrafficNotice | null>(null);
  const searchSeqRef = useRef(0);

  const showNotice = (text: string, tone: NoticeTone = "info") => {
    setNotice({ text, tone });
  };

  const filtered = useMemo(() => {
    let base = exchanges;
    if (hideStatic) {
      base = base.filter((e) => !RE_STATIC_ASSET.test(e.path));
    }
    if (ftsIds) {
      base = base.filter((e) => ftsIds.has(e.id));
    } else {
      const q = searchQuery.trim().toLowerCase();
      if (q) {
        base = base.filter(
          (e) =>
            e.path.toLowerCase().includes(q) ||
            e.host.toLowerCase().includes(q) ||
            e.method.toLowerCase().includes(q) ||
            e.requestRaw.toLowerCase().includes(q) ||
            e.responseRaw.toLowerCase().includes(q),
        );
      }
    }
    if (statusChip === "2xx") {
      return base.filter((e) => e.statusCode >= 200 && e.statusCode < 300);
    }
    if (statusChip === "4xx") {
      return base.filter((e) => e.statusCode >= 400 && e.statusCode < 500);
    }
    if (statusChip === "5xx") {
      return base.filter((e) => e.statusCode >= 500);
    }
    if (statusChip === "write") {
      return base.filter((e) =>
        ["POST", "PUT", "PATCH", "DELETE"].includes(e.method.toUpperCase()),
      );
    }
    return base;
  }, [exchanges, searchQuery, ftsIds, statusChip, hideStatic]);

  const parentRef = useRef<HTMLDivElement | null>(null);
  const historyFilterInputRef = useRef<HTMLInputElement | null>(null);
  const historyInnerRef = useRef<HTMLDivElement | null>(null);
  const historyRowSliderRef = useRef<HTMLSpanElement | null>(null);
  const historyRowHoverRef = useRef<HTMLSpanElement | null>(null);
  const httpRowRefs = useRef<Map<number, HTMLButtonElement>>(new Map());
  const virtualizer = useVirtualizer({
    count: filtered.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => 30,
    overscan: 8,
  });

  const selected = filtered.find((e) => e.id === selectedId) ?? filtered[0] ?? null;
  const selectedExchangeId = selected?.id ?? null;
  const historyRequestSelection = selected ? trafficMessage(selected.id) : null;
  const historyResponseSelection = selected?.responseRaw
    ? trafficMessage(selected.id, "response")
    : null;
  const historyPreferredSelection = historyResponseSelection ?? historyRequestSelection;

  useEffect(() => {
    if (selectedExchangeId === null) {
      setAnnColor("accent");
      setAnnTagsText("");
      setAnnNoteText("");
      return;
    }
    const existing = annotations[selectedExchangeId];
    setAnnColor(normalizeAnnotationColor(existing?.color));
    setAnnTagsText(existing ? existing.tags.join(", ") : "");
    setAnnNoteText(existing?.note ?? "");
  }, [selectedExchangeId, annotations]);

  useFlipIndicator(historyInnerRef, historyRowSliderRef, {
    activeKey: selected ? `${statusChip}:${hideStatic}:${selected.id}` : null,
    getTarget: (el) => el.querySelector<HTMLElement>(".wb-http-row.selected"),
    duration: 250,
  });

  useFlipIndicator(historyInnerRef, historyRowHoverRef, {
    activeKey:
      hoveredHttpId !== null && hoveredHttpId !== selected?.id
        ? `${statusChip}:${hideStatic}:${hoveredHttpId}`
        : null,
    getTarget: () =>
      hoveredHttpId !== null ? (httpRowRefs.current.get(hoveredHttpId) ?? null) : null,
    duration: 190,
  });

  useEffect(
    () =>
      runPaneLoad(async (isActive) => {
        const rows = await invokeNative<TrafficAnnotationItem[]>("list_traffic_annotations_cmd");
        if (isActive() && rows) {
          const map: Record<number, TrafficAnnotationItem> = {};
          for (const r of rows) {
            map[r.traffic_id] = r;
          }
          setAnnotations(map);
        }
      }, setNotice),
    [],
  );

  useEffect(() => {
    if (!isTabActive) {
      return;
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.defaultPrevented) return;
      const target = e.target as HTMLElement | null;
      const isEditableTarget =
        target !== null &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable);

      const filterShortcut = resolveHistoryFilterShortcut(e, searchQuery.length > 0);
      if (filterShortcut === "focus_filter") {
        e.preventDefault();
        historyFilterInputRef.current?.focus();
        historyFilterInputRef.current?.select();
        return;
      }
      if (
        filterShortcut === "clear_filter" &&
        (!isEditableTarget || target === historyFilterInputRef.current)
      ) {
        e.preventDefault();
        searchSeqRef.current += 1;
        setSearchQuery("");
        setFtsIds(null);
        return;
      }

      if (isEditableTarget || filtered.length === 0) {
        return;
      }
      const idx = filtered.findIndex((item) => item.id === selected?.id);
      if (!e.metaKey && !e.ctrlKey && (e.key === "j" || e.key === "ArrowDown")) {
        e.preventDefault();
        const next = filtered[Math.min(filtered.length - 1, idx + 1)];
        if (next) {
          setSelectedId(next.id);
          httpRowRefs.current.get(next.id)?.focus();
        }
      } else if (!e.metaKey && !e.ctrlKey && (e.key === "k" || e.key === "ArrowUp")) {
        e.preventDefault();
        const prev = filtered[Math.max(0, idx - 1)];
        if (prev) {
          setSelectedId(prev.id);
          httpRowRefs.current.get(prev.id)?.focus();
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [isTabActive, filtered, selected, searchQuery]);

  const handleFtsSearch = async (query: string) => {
    setSearchQuery(query);
    const seq = ++searchSeqRef.current;
    if (!query.trim()) {
      setFtsIds(null);
      return;
    }
    try {
      const hits = await invokeNative<Array<{ record: { id: number } }>>("search_traffic_fts", {
        query,
        limit: 250,
      });
      if (seq !== searchSeqRef.current) {
        return;
      }
      if (hits) {
        setFtsIds(new Set(hits.map((h) => h.record.id)));
      } else {
        setFtsIds(null);
      }
    } catch (err) {
      if (seq === searchSeqRef.current) {
        setFtsIds(null);
        showNotice(`FTS traffic search failed: ${String(err)}`, "warn");
      }
    }
  };

  const handleExportHar = async () => {
    try {
      const har = await invokeNative<string>("export_traffic_har_json", { limit: 500 });
      if (har) {
        if (typeof navigator !== "undefined" && navigator.clipboard) {
          try {
            await navigator.clipboard.writeText(har);
          } catch (clipErr) {
            showNotice(`HAR generated, but clipboard write failed: ${String(clipErr)}`, "warn");
            return;
          }
        }
        showNotice(
          `Copied HAR 1.2 (${new TextEncoder().encode(har).byteLength} bytes) to clipboard.`,
          "info",
        );
      } else {
        showNotice("HAR 1.2 export runs inside Penta.app.", "info");
      }
    } catch (err) {
      showNotice(`HAR export failed: ${String(err)}`, "danger");
    }
  };

  const handleSaveAnnotation = async (overrides?: {
    bookmarked?: boolean;
    color?: AnnotationColor;
  }) => {
    if (!selected) {
      return;
    }
    const cur = annotations[selected.id];
    const nextColor = overrides?.color ?? annColor;
    const nextBookmarked = overrides?.bookmarked ?? cur?.bookmarked ?? false;
    const next: TrafficAnnotationItem = {
      traffic_id: selected.id,
      color: nextColor,
      bookmarked: nextBookmarked,
      tags: annTagsText
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
      note: annNoteText.trim(),
      updated_at_ms: Date.now(),
    };
    try {
      const saved = await invokeNative<TrafficAnnotationItem>("upsert_traffic_annotation_cmd", {
        trafficId: next.traffic_id,
        color: next.color,
        bookmarked: next.bookmarked,
        tags: next.tags,
        note: next.note,
      });
      setAnnotations((prev) => ({ ...prev, [selected.id]: saved ?? next }));
      if (overrides?.bookmarked !== undefined) {
        showNotice(
          next.bookmarked
            ? `Bookmarked exchange #${selected.id} (${next.color}).`
            : `Removed bookmark on #${selected.id}.`,
          "info",
        );
      } else {
        showNotice(`Saved ${next.color} annotation on exchange #${selected.id}.`, "info");
      }
    } catch (err) {
      showNotice(`Failed to save annotation: ${String(err)}`, "danger");
    }
  };

  const handlePurgeByHost = async () => {
    const host = purgeHost.trim();
    if (!host) {
      return;
    }
    try {
      const deleted = await invokeNative<number>("purge_traffic_cmd", { host });
      showNotice(`Purged ${deleted ?? 0} traffic exchange(s) for host "${host}".`, "info");
      setPurgeHost("");
      onRefreshTraffic();
    } catch (err) {
      showNotice(`Failed to purge traffic for "${host}": ${String(err)}`, "danger");
    }
  };

  const chips: Array<{ id: StatusChip; label: string }> = [
    { id: "all", label: "All" },
    { id: "2xx", label: "2xx" },
    { id: "4xx", label: "4xx" },
    { id: "5xx", label: "5xx" },
    { id: "write", label: "POST/PUT" },
  ];

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div
        className="wb-toolbar"
        style={{
          flexWrap: "wrap",
          height: "auto",
          minHeight: "var(--toolbar-h)",
          padding: "6px var(--space-md)",
          rowGap: 6,
        }}
      >
        <div
          className="wb-toolbar-group"
          style={{ width: "100%", justifyContent: "space-between", flexWrap: "wrap", rowGap: 6 }}
        >
          <div className="wb-toolbar-group" style={{ flex: 1, minWidth: 260 }}>
            <SlidingSeg activeKey={searchMode}>
              <button
                type="button"
                className={`wb-seg-btn ${searchMode === "fts" ? "active" : ""}`}
                onClick={() => setSearchMode("fts")}
              >
                FTS
              </button>
              <button
                type="button"
                className={`wb-seg-btn ${searchMode === "httpql" ? "active" : ""}`}
                onClick={() => setSearchMode("httpql")}
              >
                HTTPQL
              </button>
            </SlidingSeg>
            <MagnifierIcon size={14} style={{ color: "var(--ink-muted)", flexShrink: 0 }} />
            <input
              ref={historyFilterInputRef}
              aria-label="Search traffic FTS5 or HTTPQL"
              title={tr(locale, "traffic.filterShortcutHint")}
              value={searchQuery}
              onChange={(e) => {
                const q = e.target.value;
                if (searchMode === "httpql") {
                  setSearchQuery(q);
                  const seq = ++searchSeqRef.current;
                  if (!q.trim()) {
                    setFtsIds(null);
                  } else {
                    void invokeNative<number[]>("search_traffic_httpql_cmd", {
                      query: q,
                      limit: 500,
                    })
                      .then((ids) => {
                        if (seq === searchSeqRef.current && ids) {
                          setFtsIds(new Set(ids));
                        }
                      })
                      .catch(() => {
                        // Keep typing until HTTPQL expression completes
                      });
                  }
                } else {
                  void handleFtsSearch(q);
                }
              }}
              placeholder={
                searchMode === "httpql"
                  ? "req.method=POST AND resp.code>=400"
                  : "Filter traffic (FTS5 URL, headers, body)…"
              }
              className="wb-input mono"
              style={{ flex: 1, maxWidth: 360 }}
            />
            <span
              className="mono"
              style={{
                fontSize: "var(--text-2xs)",
                color: "var(--ink-muted)",
                whiteSpace: "nowrap",
              }}
            >
              {tr(locale, "traffic.filterShortcutHint")}
            </span>
          </div>
          <div className="wb-toolbar-group" style={{ gap: "var(--space-xs)", flexShrink: 0 }}>
            <SlidingChips activeKey={statusChip}>
              {chips.map((c) => (
                <button
                  key={c.id}
                  type="button"
                  className={`pro-chip ${statusChip === c.id ? "active" : ""}`}
                  onClick={() => setStatusChip(c.id)}
                >
                  {c.label}
                </button>
              ))}
            </SlidingChips>
            <button
              type="button"
              className={`pro-chip ${hideStatic ? "active" : ""}`}
              title="Hide static asset requests (png, svg, css, js, fonts)"
              onClick={() => setHideStatic((v) => !v)}
            >
              {tr(locale, "traffic.hideStatic")}
            </button>
          </div>
        </div>
        <div className="wb-toolbar-group" style={{ width: "100%", flexWrap: "wrap", rowGap: 6 }}>
          <ProSelect
            ariaLabel="Code snippet language"
            value={snippetLang}
            options={CODE_SNIPPET_OPTIONS.map((o) => ({ value: o.value, label: o.label }))}
            onChange={(v) => setSnippetLang(v as SnippetLang)}
          />
          <button
            type="button"
            className="wb-btn"
            disabled={!selected}
            onClick={async () => {
              if (!selected) {
                return;
              }
              if (snippetLang === "curl") {
                run("copy_curl", trafficMessage(selected.id));
                return;
              }
              try {
                const { method, url, headers, body } = requestFromExchange(selected);
                const code = await invokeNative<string>("generate_request_snippet_cmd", {
                  method,
                  url,
                  headers,
                  bodyUtf8: body,
                  lang: snippetLang,
                  redactAuth: true,
                });
                const text =
                  code ?? buildRepeaterSnippetFallback(method, url, headers, body, snippetLang);
                if (typeof navigator !== "undefined" && navigator.clipboard) {
                  await navigator.clipboard.writeText(text);
                }
                showNotice(`Copied ${snippetLang} snippet (auth headers redacted).`, "info");
              } catch (err) {
                showNotice(`Failed to copy ${snippetLang} snippet: ${String(err)}`, "danger");
              }
            }}
          >
            <CopyIcon size={14} />
            {tr(locale, "traffic.copyCode")}
          </button>
          <button
            type="button"
            className="wb-btn"
            disabled={!selected}
            onClick={() => {
              if (!selected) {
                return;
              }
              const cur = annotations[selected.id];
              void handleSaveAnnotation({ bookmarked: !cur?.bookmarked });
            }}
          >
            {selected && annotations[selected.id]?.bookmarked
              ? tr(locale, "traffic.bookmarked")
              : tr(locale, "traffic.bookmark")}
          </button>
          <button
            type="button"
            className="wb-btn"
            disabled={!selected}
            onClick={() => run("repeater", historyRequestSelection)}
          >
            <ArrowRightUpIcon size={14} />
            {tr(locale, "traffic.sendToRepeater")}
          </button>
          <button
            type="button"
            className="wb-btn"
            disabled={!selected}
            onClick={() => run("intruder", historyRequestSelection)}
          >
            {tr(locale, "traffic.sendToIntruder")}
          </button>
          <button
            type="button"
            className="wb-btn"
            disabled={!selected}
            onClick={() => run("decoder", historyPreferredSelection)}
          >
            Decoder
          </button>
          <button
            type="button"
            className="wb-btn"
            disabled={!selected}
            onClick={() => run("comparer", historyPreferredSelection)}
          >
            Comparer
          </button>
          <button
            type="button"
            className="wb-btn"
            disabled={exchanges.length === 0}
            onClick={() => void handleExportHar()}
          >
            <DownloadMinimalisticIcon size={14} />
            HAR
          </button>
          <input
            aria-label={tr(locale, "traffic.purgeHostPlaceholder")}
            className="wb-input mono"
            style={{ width: 170 }}
            value={purgeHost}
            onChange={(e) => setPurgeHost(e.target.value)}
            placeholder={selected?.host ?? tr(locale, "traffic.purgeHostPlaceholder")}
          />
          <button
            type="button"
            className="wb-btn"
            disabled={exchanges.length === 0 || !purgeHost.trim()}
            onClick={() => void handlePurgeByHost()}
          >
            <TrashBinMinimalisticIcon size={13} />
            {tr(locale, "traffic.purgeHost")}
          </button>
          <button
            type="button"
            className="wb-btn"
            disabled={exchanges.length === 0}
            onClick={async () => {
              try {
                const deleted = await invokeNative<number>("purge_traffic_cmd", { host: null });
                showNotice(`Purged ${deleted ?? exchanges.length} traffic exchange(s).`, "info");
                onRefreshTraffic();
              } catch (err) {
                showNotice(`Failed to purge traffic: ${String(err)}`, "danger");
              }
            }}
          >
            <TrashBinMinimalisticIcon size={13} />
            {tr(locale, "traffic.purgeAll")}
          </button>
        </div>
      </div>

      <TrafficNoticeBanner notice={notice} onDismiss={() => setNotice(null)} />

      {exchanges.length === 0 ? (
        <div className="wb-empty">
          <strong>{tr(locale, "traffic.emptyHistory")}</strong>
          <span>Open a testing browser from Intercept, or send a request from Repeater.</span>
        </div>
      ) : (
        <div className="wb-split-v">
          <div className="wb-pane wb-pane-bottom-border">
            <div className="wb-http-head">
              <span>#</span>
              <span>Method</span>
              <span>Status</span>
              <span>Tool</span>
              <span>URL</span>
            </div>
            <div ref={parentRef} className="wb-scroll">
              <div
                ref={historyInnerRef}
                role="listbox"
                aria-label="HTTP traffic exchanges"
                className="tern-table-wrap"
                style={{ height: `${virtualizer.getTotalSize()}px`, position: "relative" }}
                onMouseLeave={() => setHoveredHttpId(null)}
              >
                <span
                  ref={historyRowHoverRef}
                  aria-hidden="true"
                  className="tern-row-hover-slider"
                />
                <span ref={historyRowSliderRef} aria-hidden="true" className="tern-row-slider" />
                {virtualizer.getVirtualItems().map((row) => {
                  const item = filtered[row.index];
                  if (!item) {
                    return null;
                  }
                  const active = item.id === selected?.id;
                  const selection = trafficMessage(item.id);
                  return (
                    <button
                      key={item.id}
                      ref={(node) => {
                        if (node) {
                          httpRowRefs.current.set(item.id, node);
                        } else {
                          httpRowRefs.current.delete(item.id);
                        }
                      }}
                      type="button"
                      role="option"
                      aria-selected={active}
                      className={`wb-http-row ${active ? "selected" : ""}`}
                      style={{ height: `${row.size}px`, transform: `translateY(${row.start}px)` }}
                      onMouseEnter={() => setHoveredHttpId(item.id)}
                      {...bind(selection)}
                      onFocus={() => setSelectedId(item.id)}
                      onClick={() => setSelectedId(item.id)}
                      onContextMenu={(event) => {
                        event.currentTarget.focus({ preventScroll: true });
                        openMenu(event, selection);
                      }}
                    >
                      <span style={{ color: "var(--ink-muted)" }}>#{item.id}</span>
                      <span className={methodClass(item.method)}>{item.method}</span>
                      <span className={statusClass(item.statusCode)}>{item.statusCode}</span>
                      <span style={{ textTransform: "capitalize" }}>{item.tool ?? "unknown"}</span>
                      <span
                        style={{
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                        }}
                      >
                        {buildTrafficUrl(item)}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>

          <div className="wb-split-h">
            <div className="wb-pane wb-pane-right-border">
              {selected && (
                <div
                  className="wb-toolbar-group"
                  style={{
                    padding: "4px var(--space-sm)",
                    borderBottom: "1px solid var(--border-subtle)",
                    flexWrap: "wrap",
                    gap: "var(--space-xs)",
                  }}
                >
                  <ProSelect
                    ariaLabel={tr(locale, "traffic.colorTag")}
                    value={annColor}
                    options={ANNOTATION_COLORS.map((c) => ({
                      value: c.value,
                      label: tr(locale, c.labelKey),
                    }))}
                    onChange={(nextColor) => {
                      setAnnColor(nextColor);
                      void handleSaveAnnotation({ color: nextColor });
                    }}
                  />
                  <input
                    aria-label="Exchange tags"
                    className="wb-input mono"
                    style={{ width: 150 }}
                    value={annTagsText}
                    onChange={(e) => setAnnTagsText(e.target.value)}
                    placeholder="tags: authz, idor"
                  />
                  <input
                    aria-label="Exchange annotation note"
                    className="wb-input"
                    style={{ flex: 1, minWidth: 140 }}
                    value={annNoteText}
                    onChange={(e) => setAnnNoteText(e.target.value)}
                    placeholder="Operator note on this exchange..."
                  />
                  <button
                    type="button"
                    className="wb-btn wb-btn-xs"
                    onClick={() => void handleSaveAnnotation()}
                  >
                    {tr(locale, "traffic.saveAnnotation")}
                  </button>
                </div>
              )}
              <div className="wb-pane-header wb-message-header">
                <div className="wb-toolbar-group">
                  <span>{tr(locale, "traffic.request")}</span>
                  {selected && (
                    <span
                      className="mono"
                      style={{ fontSize: "var(--text-2xs)", color: "var(--ink-muted)" }}
                    >
                      #{selected.id}
                    </span>
                  )}
                  {historyRequestSelection && (
                    <MessageMenuButton selection={historyRequestSelection} />
                  )}
                </div>
                <SlidingSeg activeKey={reqMode}>
                  {(["pretty", "headers", "raw", "hex"] as const).map((m) => (
                    <button
                      key={m}
                      type="button"
                      className={`wb-seg-btn ${reqMode === m ? "active" : ""}`}
                      onClick={() => setReqMode(m)}
                    >
                      {tr(locale, `traffic.mode.${m}`)}
                    </button>
                  ))}
                </SlidingSeg>
              </div>
              <HttpMessageView
                selection={historyRequestSelection ?? undefined}
                raw={selected?.requestRaw}
                mode={reqMode}
                emptyText="Select an exchange to inspect its request."
                locale={locale}
              />
            </div>

            <div className="wb-pane">
              <div className="wb-pane-header wb-message-header">
                <div className="wb-toolbar-group">
                  <span>{tr(locale, "traffic.response")}</span>
                  {selected && (
                    <RuneBadge
                      variant={
                        selected.statusCode >= 500
                          ? "danger"
                          : selected.statusCode >= 400
                            ? "warn"
                            : selected.statusCode >= 300
                              ? "info"
                              : "ok"
                      }
                      mono
                    >
                      HTTP {selected.statusCode}
                    </RuneBadge>
                  )}
                  {historyResponseSelection && (
                    <MessageMenuButton selection={historyResponseSelection} />
                  )}
                </div>
                <SlidingSeg activeKey={resMode}>
                  {(["pretty", "headers", "raw", "hex"] as const).map((m) => (
                    <button
                      key={m}
                      type="button"
                      className={`wb-seg-btn ${resMode === m ? "active" : ""}`}
                      onClick={() => setResMode(m)}
                    >
                      {tr(locale, `traffic.mode.${m}`)}
                    </button>
                  ))}
                </SlidingSeg>
              </div>
              <HttpMessageView
                selection={historyResponseSelection ?? undefined}
                raw={selected?.responseRaw}
                mode={resMode}
                emptyText="Select an exchange to inspect its response."
                locale={locale}
              />
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
