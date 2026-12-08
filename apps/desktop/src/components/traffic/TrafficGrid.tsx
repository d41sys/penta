import { useVirtualizer } from "@tanstack/react-virtual";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  appendPage,
  formatBytes,
  formatDuration,
  HISTORY_COLUMNS,
  type NativeTrafficQueryFilter,
  nextSort,
  type SortColumn,
  type TrafficQueryResult,
  type TrafficQueryRow,
  type TrafficSort,
} from "../../lib/historyFilter";
import { invokeNative, listenNative } from "../../lib/ipc";
import { trafficMessage } from "../../lib/messageActions";
import { buildTrafficUrl } from "../../lib/rawHttp";
import type { TrafficExchangeItem } from "../../lib/types";
import { useFlipIndicator } from "../../lib/useFlipSlide";
import { useMessageActions } from "../MessageContextMenu";
import { RuneBadge } from "../RunePrimitives";
import { methodClass } from "./trafficShared";

const PAGE_SIZE = 200;
/** Upper bound on rows re-fetched by a live refresh, so a long scroll stays in place. */
const MAX_LIVE_RELOAD = 2000;

export interface NativeTrafficQuery {
  filter: NativeTrafficQueryFilter;
  inScopeOnly: boolean;
}

interface QueryRequest {
  query: NativeTrafficQuery;
  sort: TrafficSort;
}

/** Grid row for an exchange already loaded in memory (browser preview, initial render). */
export function exchangeToRow(e: TrafficExchangeItem): TrafficQueryRow {
  return {
    record: {
      id: e.id,
      timestamp_ms: 0,
      method: e.method,
      host: e.host,
      path: e.path,
      status_code: e.statusCode,
      request_blob_hash: null,
      response_blob_hash: null,
      request_headers_json: "{}",
      response_headers_json: e.headersJson ?? "{}",
      scheme: e.scheme ?? "unknown",
      tool: e.tool ?? "unknown",
    },
    response_length: null,
    mime_type: null,
    page_title: "",
    duration_ms: null,
    extension: "",
    has_params: e.path.includes("?"),
    color: "",
    note: "",
  };
}

/**
 * Server-side traffic query with paging. Re-runs when the query or sort changes, refreshes the
 * loaded window on workspace events, and falls back to `fallback` outside the desktop runtime.
 */
export function useTrafficQuery(
  query: NativeTrafficQuery,
  sort: TrafficSort,
  fallback: TrafficQueryRow[],
) {
  const [result, setResult] = useState({
    rows: fallback,
    total: fallback.length,
    native: false,
  });
  const [error, setError] = useState<string | null>(null);
  const key = JSON.stringify({ query, sort } satisfies QueryRequest);
  const requestRef = useRef<QueryRequest>({ query, sort });
  requestRef.current = { query, sort };
  const seqRef = useRef(0);
  const loadedRef = useRef(0);
  const loadingMoreRef = useRef(false);

  const fetchPage = useCallback(
    (request: QueryRequest, offset: number, limit: number) =>
      invokeNative<TrafficQueryResult>("query_traffic_cmd", {
        filter: request.query.filter,
        inScopeOnly: request.query.inScopeOnly,
        sort: request.sort,
        page: { offset, limit },
      }),
    [],
  );

  const reload = useCallback(
    async (request: QueryRequest, keepLoaded: boolean) => {
      const seq = ++seqRef.current;
      const limit = keepLoaded
        ? Math.min(Math.max(PAGE_SIZE, loadedRef.current), MAX_LIVE_RELOAD)
        : PAGE_SIZE;
      try {
        const res = await fetchPage(request, 0, limit);
        if (!res || seq !== seqRef.current) return;
        loadedRef.current = res.rows.length;
        setResult({ rows: res.rows, total: res.total, native: true });
        setError(null);
      } catch (err) {
        if (seq === seqRef.current) setError(String(err));
      }
    },
    [fetchPage],
  );

  useEffect(() => {
    void reload(JSON.parse(key) as QueryRequest, false);
  }, [key, reload]);

  useEffect(() => {
    let active = true;
    let timer: number | undefined;
    let unlisten: (() => void) | undefined;
    void listenNative("penta://event", () => {
      // A proxied browser emits bursts of events; coalesce them into one refresh.
      timer ??= window.setTimeout(() => {
        timer = undefined;
        void reload(requestRef.current, true);
      }, 300);
    }).then((stop) => {
      if (active) unlisten = stop;
      else stop();
    });
    return () => {
      active = false;
      window.clearTimeout(timer);
      unlisten?.();
    };
  }, [reload]);

  useEffect(() => {
    setResult((prev) =>
      prev.native ? prev : { rows: fallback, total: fallback.length, native: false },
    );
  }, [fallback]);

  const loadMore = useCallback(async () => {
    if (loadingMoreRef.current) return;
    const seq = seqRef.current;
    loadingMoreRef.current = true;
    try {
      const res = await fetchPage(requestRef.current, loadedRef.current, PAGE_SIZE);
      if (!res || seq !== seqRef.current) return;
      setResult((prev) => {
        const rows = appendPage(prev.rows, res.rows);
        loadedRef.current = rows.length;
        // An empty page means rows vanished (purge) since the count; stop paging there.
        return { rows, total: res.rows.length === 0 ? rows.length : res.total, native: true };
      });
    } catch (err) {
      setError(String(err));
    } finally {
      loadingMoreRef.current = false;
    }
  }, [fetchPage]);

  const refresh = useCallback(() => reload(requestRef.current, true), [reload]);

  return { rows: result.rows, total: result.total, error, loadMore, refresh };
}

function statusClass(code: number): string {
  if (code >= 500) return "st-5xx";
  if (code >= 400) return "st-4xx";
  if (code >= 300) return "st-3xx";
  if (code >= 200) return "st-2xx";
  return "";
}

type BadgeColor = "accent" | "danger" | "warn" | "ok" | "info";
const ANNOTATION_BADGE: Record<string, BadgeColor> = {
  accent: "accent",
  danger: "danger",
  warn: "warn",
  ok: "ok",
  info: "info",
};

function renderCell(column: SortColumn, row: TrafficQueryRow) {
  const r = row.record;
  switch (column) {
    case "id":
      return <span style={{ color: "var(--ink-muted)" }}>#{r.id}</span>;
    case "tool":
      return <span style={{ textTransform: "capitalize" }}>{r.tool || "unknown"}</span>;
    case "host":
      return r.host;
    case "method":
      return <span className={methodClass(r.method)}>{r.method}</span>;
    case "url":
      return buildTrafficUrl(r);
    case "params":
      return <span>{row.has_params ? "yes" : ""}</span>;
    case "status":
      return (
        <span className={statusClass(r.status_code)}>
          {r.status_code > 0 ? r.status_code : "—"}
        </span>
      );
    case "length":
      return <span className="mono">{formatBytes(row.response_length)}</span>;
    case "mime":
      return <span>{row.mime_type ?? ""}</span>;
    case "extension":
      return <span>{row.extension}</span>;
    case "title":
      return row.page_title;
    case "tls":
      return <span>{r.scheme === "https" ? "yes" : ""}</span>;
    case "time":
      return (
        <span className="mono">
          {r.timestamp_ms > 0 ? new Date(r.timestamp_ms).toLocaleTimeString() : ""}
        </span>
      );
    case "duration":
      return <span className="mono">{formatDuration(row.duration_ms)}</span>;
    case "color":
      return ANNOTATION_BADGE[row.color] ? (
        <RuneBadge variant={ANNOTATION_BADGE[row.color]}>{row.color}</RuneBadge>
      ) : null;
    case "note":
      return row.note;
  }
}

const CLIP_STYLE = { overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" } as const;

interface TrafficGridProps {
  rows: TrafficQueryRow[];
  total: number;
  columns: readonly SortColumn[];
  sort: TrafficSort;
  onSortChange: (sort: TrafficSort) => void;
  selectedId: number | null;
  onSelect: (id: number) => void;
  onNearEnd: () => void;
  isTabActive: boolean;
  ariaLabel: string;
}

/** Sortable, virtualized traffic table with message actions on every row. */
export function TrafficGrid({
  rows,
  total,
  columns,
  sort,
  onSortChange,
  selectedId,
  onSelect,
  onNearEnd,
  isTabActive,
  ariaLabel,
}: TrafficGridProps) {
  const { bind, openMenu } = useMessageActions();
  const [hoveredId, setHoveredId] = useState<number | null>(null);
  const parentRef = useRef<HTMLDivElement | null>(null);
  const innerRef = useRef<HTMLDivElement | null>(null);
  const sliderRef = useRef<HTMLSpanElement | null>(null);
  const hoverRef = useRef<HTMLSpanElement | null>(null);
  const rowRefs = useRef<Map<number, HTMLButtonElement>>(new Map());
  const virtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => 30,
    overscan: 8,
  });
  const template = useMemo(
    () =>
      HISTORY_COLUMNS.filter((c) => columns.includes(c.id))
        .map((c) => c.width)
        .join(" "),
    [columns],
  );
  const visibleColumns = HISTORY_COLUMNS.filter((c) => columns.includes(c.id));

  useFlipIndicator(innerRef, sliderRef, {
    activeKey: selectedId,
    getTarget: (el) => el.querySelector<HTMLElement>(".wb-http-row.selected"),
    duration: 250,
  });
  useFlipIndicator(innerRef, hoverRef, {
    activeKey: hoveredId !== null && hoveredId !== selectedId ? hoveredId : null,
    getTarget: () => (hoveredId !== null ? (rowRefs.current.get(hoveredId) ?? null) : null),
    duration: 190,
  });

  const virtualItems = virtualizer.getVirtualItems();
  const lastIndex = virtualItems[virtualItems.length - 1]?.index ?? -1;
  useEffect(() => {
    if (rows.length < total && lastIndex >= rows.length - 20) onNearEnd();
  }, [lastIndex, rows.length, total, onNearEnd]);

  useEffect(() => {
    if (!isTabActive) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.metaKey || e.ctrlKey || rows.length === 0) return;
      const target = e.target as HTMLElement | null;
      // Only steer when focus is in this grid or nowhere in particular.
      if (target && target !== document.body && !parentRef.current?.contains(target)) return;
      const step =
        e.key === "j" || e.key === "ArrowDown" ? 1 : e.key === "k" || e.key === "ArrowUp" ? -1 : 0;
      if (step === 0) return;
      e.preventDefault();
      const idx = rows.findIndex((r) => r.record.id === selectedId);
      const nextIdx = Math.min(rows.length - 1, Math.max(0, idx + step));
      const next = rows[nextIdx];
      if (!next) return;
      onSelect(next.record.id);
      virtualizer.scrollToIndex(nextIdx);
      rowRefs.current.get(next.record.id)?.focus({ preventScroll: true });
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [isTabActive, rows, selectedId, onSelect, virtualizer]);

  return (
    <>
      <div className="wb-http-head" style={{ gridTemplateColumns: template }}>
        {visibleColumns.map((c) => {
          const active = sort.column === c.id;
          return (
            <button
              key={c.id}
              type="button"
              className="wb-http-sort"
              aria-pressed={active}
              title={
                active
                  ? `Sorted by ${c.label} ${sort.descending ? "descending" : "ascending"}`
                  : `Sort by ${c.label}`
              }
              style={{
                ...CLIP_STYLE,
                background: "none",
                border: "none",
                padding: 0,
                color: "inherit",
                font: "inherit",
                textAlign: "left",
                cursor: "pointer",
                fontWeight: active ? 600 : undefined,
              }}
              onClick={() => onSortChange(nextSort(sort, c.id))}
            >
              {c.label}
              {active ? (sort.descending ? " ↓" : " ↑") : ""}
            </button>
          );
        })}
      </div>
      <div ref={parentRef} className="wb-scroll">
        <div
          ref={innerRef}
          role="listbox"
          aria-label={ariaLabel}
          className="tern-table-wrap"
          style={{ height: `${virtualizer.getTotalSize()}px`, position: "relative" }}
          onMouseLeave={() => setHoveredId(null)}
        >
          <span ref={hoverRef} aria-hidden="true" className="tern-row-hover-slider" />
          <span ref={sliderRef} aria-hidden="true" className="tern-row-slider" />
          {virtualItems.map((v) => {
            const row = rows[v.index];
            if (!row) return null;
            const id = row.record.id;
            const selection = trafficMessage(id);
            return (
              <button
                key={id}
                ref={(node) => {
                  if (node) rowRefs.current.set(id, node);
                  else rowRefs.current.delete(id);
                }}
                type="button"
                role="option"
                aria-selected={id === selectedId}
                className={`wb-http-row ${id === selectedId ? "selected" : ""}`}
                style={{
                  height: `${v.size}px`,
                  transform: `translateY(${v.start}px)`,
                  gridTemplateColumns: template,
                }}
                onMouseEnter={() => setHoveredId(id)}
                {...bind(selection)}
                onFocus={() => onSelect(id)}
                onClick={() => onSelect(id)}
                onContextMenu={(event) => {
                  event.currentTarget.focus({ preventScroll: true });
                  openMenu(event, selection);
                }}
              >
                {visibleColumns.map((c) => (
                  <span key={c.id} style={CLIP_STYLE}>
                    {renderCell(c.id, row)}
                  </span>
                ))}
              </button>
            );
          })}
        </div>
      </div>
    </>
  );
}
