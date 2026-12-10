import { useVirtualizer } from "@tanstack/react-virtual";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  appendPage,
  formatBytes,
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
import { PentaSpinner } from "../PentaSpinner";
import { RuneBadge } from "../RunePrimitives";
import {
  exchangeDuration,
  exchangeStatus,
  type LoadedRows,
  mergeTail,
  newestLoadedId,
  trafficEventEffect,
  upsertRows,
} from "./historyLive";
import { methodClass } from "./trafficShared";

const PAGE_SIZE = 200;
/** Rows fetched per round when tailing new captures. */
const TAIL_LIMIT = 500;
/** A proxied browser captures in bursts; live events are coalesced over this window. */
const LIVE_COALESCE_MS = 300;
/** Rows per round when a non-id sort re-reads the loaded window (the store caps a page at 10k). */
const WINDOW_CHUNK = 5000;
const ID_ASCENDING: TrafficSort = { column: "id", descending: false };

export interface NativeTrafficQuery {
  filter: NativeTrafficQueryFilter;
  inScopeOnly: boolean;
}

interface QueryRequest {
  query: NativeTrafficQuery;
  sort: TrafficSort;
}

interface PageRequest {
  offset: number;
  limit: number;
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
      request_headers_json: JSON.stringify(e.requestHeaders ?? []),
      response_headers_json: JSON.stringify(e.responseHeaders ?? []),
      scheme: e.scheme ?? "unknown",
      tool: e.tool ?? "unknown",
      http_version: e.httpVersion ?? "",
      state: e.state ?? "complete",
      state_reason: e.stateReason ?? "",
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
 * Server-side traffic query with paging. Re-runs when the query or sort changes, tails new rows
 * on `traffic_exchange_started` events (they arrive pending), re-reads a row in place when its
 * exchange finishes (`traffic_exchange_captured` / `traffic_exchange_failed`), and falls back to
 * `fallback` outside the desktop runtime. Every fetch that changes the window runs on one queue,
 * so a tail never merges into a window a reload replaced.
 */
export function useTrafficQuery(
  query: NativeTrafficQuery,
  sort: TrafficSort,
  fallback: TrafficQueryRow[],
) {
  const [view, setView] = useState<LoadedRows>({ rows: fallback, total: fallback.length });
  const [error, setError] = useState<string | null>(null);
  const key = JSON.stringify({ query, sort } satisfies QueryRequest);
  const requestRef = useRef<QueryRequest>({ query, sort });
  requestRef.current = { query, sort };
  const windowRef = useRef<LoadedRows>(view);
  const nativeRef = useRef(false);
  const seqRef = useRef(0);
  const queueRef = useRef<Promise<void>>(Promise.resolve());
  const loadingMoreRef = useRef(false);

  const commit = useCallback((next: LoadedRows) => {
    nativeRef.current = true;
    windowRef.current = next;
    setView(next);
  }, []);

  const enqueue = useCallback((task: () => Promise<void>) => {
    const run = queueRef.current.then(task).catch((err: unknown) => setError(String(err)));
    queueRef.current = run;
    return run;
  }, []);

  const fetchQuery = useCallback(
    (
      request: QueryRequest,
      page: PageRequest,
      patch: Partial<NativeTrafficQueryFilter> & { after_id?: number } = {},
      sortOverride?: TrafficSort,
    ) =>
      invokeNative<TrafficQueryResult>("query_traffic_cmd", {
        filter: { ...request.query.filter, ...patch },
        inScopeOnly: request.query.inScopeOnly,
        sort: sortOverride ?? request.sort,
        page,
      }),
    [],
  );

  const reload = useCallback(
    (request: QueryRequest) => {
      const seq = ++seqRef.current;
      return enqueue(async () => {
        if (seq !== seqRef.current) return;
        const res = await fetchQuery(request, { offset: 0, limit: PAGE_SIZE });
        if (!res || seq !== seqRef.current) return;
        commit({ rows: res.rows, total: res.total });
        setError(null);
      });
    },
    [commit, enqueue, fetchQuery],
  );

  const tail = useCallback(
    () =>
      enqueue(async () => {
        if (!nativeRef.current) return;
        const seq = seqRef.current;
        const request = requestRef.current;
        if (request.sort.column !== "id") {
          // New rows can land anywhere in a non-id order: re-read the loaded window, all of it.
          const want = Math.max(PAGE_SIZE, windowRef.current.rows.length);
          let rows: TrafficQueryRow[] = [];
          let total = 0;
          while (rows.length < want) {
            const limit = Math.min(WINDOW_CHUNK, want - rows.length);
            const res = await fetchQuery(request, { offset: rows.length, limit });
            if (!res || seq !== seqRef.current) return;
            rows = appendPage(rows, res.rows);
            total = res.total;
            if (res.rows.length < limit) break;
          }
          commit({ rows, total });
          return;
        }
        for (;;) {
          const res = await fetchQuery(
            request,
            { offset: 0, limit: TAIL_LIMIT },
            { after_id: newestLoadedId(windowRef.current.rows) },
            ID_ASCENDING,
          );
          if (!res || seq !== seqRef.current) return;
          const merged = mergeTail(windowRef.current, res, request.sort.descending);
          commit({ rows: merged.rows, total: merged.total });
          if (!merged.more) return;
        }
      }),
    [commit, enqueue, fetchQuery],
  );

  /** Re-read finished exchanges in place (or into a gap of an id-sorted window). */
  const settle = useCallback(
    (ids: number[]) =>
      enqueue(async () => {
        if (!nativeRef.current) return;
        const seq = seqRef.current;
        const request = requestRef.current;
        const scoped = request.query.filter.ids;
        const wanted = scoped ? ids.filter((id) => scoped.includes(id)) : ids;
        if (wanted.length === 0) return;
        const res = await fetchQuery(request, { offset: 0, limit: wanted.length }, { ids: wanted });
        if (!res || seq !== seqRef.current) return;
        commit(upsertRows(windowRef.current, wanted, res.rows, request.sort));
        // A finish whose start this grid never saw is a new row: page it in by id.
        const newest = newestLoadedId(windowRef.current.rows);
        if (res.rows.some((r) => r.record.id > newest)) void tail();
      }),
    [commit, enqueue, fetchQuery, tail],
  );

  useEffect(() => {
    void reload(JSON.parse(key) as QueryRequest);
  }, [key, reload]);

  useEffect(() => {
    let active = true;
    let timer: number | undefined;
    let unlisten: (() => void) | undefined;
    let wantTail = false;
    const finished = new Set<number>();
    const flush = () => {
      timer = undefined;
      if (wantTail) void tail();
      if (finished.size > 0) void settle([...finished]);
      wantTail = false;
      finished.clear();
    };
    void listenNative<{ kind?: string; payload?: unknown }>("penta://event", (ev) => {
      const effect = trafficEventEffect(ev?.kind, ev?.payload);
      if (!effect) return;
      wantTail ||= effect.tail;
      if (effect.settle !== null) finished.add(effect.settle);
      timer ??= window.setTimeout(flush, LIVE_COALESCE_MS);
    }).then((stop) => {
      if (active) unlisten = stop;
      else stop();
    });
    return () => {
      active = false;
      window.clearTimeout(timer);
      unlisten?.();
    };
  }, [tail, settle]);

  useEffect(() => {
    if (nativeRef.current) return;
    windowRef.current = { rows: fallback, total: fallback.length };
    setView(windowRef.current);
  }, [fallback]);

  const loadMore = useCallback(() => {
    if (loadingMoreRef.current) return;
    loadingMoreRef.current = true;
    void enqueue(async () => {
      try {
        const cur = windowRef.current;
        if (!nativeRef.current || cur.rows.length >= cur.total) return;
        const seq = seqRef.current;
        const res = await fetchQuery(requestRef.current, {
          offset: cur.rows.length,
          limit: PAGE_SIZE,
        });
        if (!res || seq !== seqRef.current) return;
        const rows = appendPage(windowRef.current.rows, res.rows);
        // An empty page means rows vanished (purge) since the count; stop paging there.
        commit({ rows, total: res.rows.length === 0 ? rows.length : windowRef.current.total });
      } finally {
        loadingMoreRef.current = false;
      }
    });
  }, [commit, enqueue, fetchQuery]);

  /** Re-read only these rows (after an annotation change), keeping the rest of the window. */
  const refreshRows = useCallback(
    (ids: number[]) =>
      enqueue(async () => {
        const loaded = new Set(windowRef.current.rows.map((r) => r.record.id));
        const wanted = ids.filter((id) => loaded.has(id));
        if (wanted.length === 0) return;
        const seq = seqRef.current;
        const request = requestRef.current;
        const scoped = request.query.filter.ids;
        const res = await fetchQuery(
          request,
          { offset: 0, limit: wanted.length },
          { ids: scoped ? wanted.filter((id) => scoped.includes(id)) : wanted },
        );
        if (!res || seq !== seqRef.current) return;
        commit(upsertRows(windowRef.current, wanted, res.rows, request.sort));
      }),
    [commit, enqueue, fetchQuery],
  );

  /** Start over from the first page (after a purge). */
  const refresh = useCallback(() => reload(requestRef.current), [reload]);

  return { rows: view.rows, total: view.total, error, loadMore, refresh, refreshRows };
}

function statusClass(code: number): string {
  if (code >= 500) return "st-5xx";
  if (code >= 400) return "st-4xx";
  if (code >= 300) return "st-3xx";
  if (code >= 200) return "st-2xx";
  return "";
}

function StatusCell({ record }: { record: TrafficQueryRow["record"] }) {
  const status = exchangeStatus(record);
  if (status.tone === "pending") {
    return (
      <span title={status.title} style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
        <PentaSpinner variant="pulse" size={10} label={status.title} />
        <span style={{ color: "var(--ink-muted)" }}>{status.text}</span>
      </span>
    );
  }
  if (status.tone === "muted") {
    return (
      <span title={status.title} style={{ color: "var(--ink-muted)", fontStyle: "italic" }}>
        {status.text}
      </span>
    );
  }
  return <span className={statusClass(record.status_code)}>{status.text}</span>;
}

type BadgeColor = "accent" | "danger" | "warn" | "ok" | "info";
const ANNOTATION_BADGE: Record<string, BadgeColor> = {
  accent: "accent",
  danger: "danger",
  warn: "warn",
  ok: "ok",
  info: "info",
};

function renderCell(column: SortColumn, row: TrafficQueryRow, nowMs: number) {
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
      return <StatusCell record={r} />;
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
    case "version":
      return <span className="mono">{r.http_version}</span>;
    case "time":
      return (
        <span className="mono">
          {r.timestamp_ms > 0 ? new Date(r.timestamp_ms).toLocaleTimeString() : ""}
        </span>
      );
    case "duration":
      return <span className="mono">{exchangeDuration(row, nowMs)}</span>;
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
  // Pending rows show their time so far; tick only while there are some.
  const [nowMs, setNowMs] = useState(() => Date.now());
  const hasPending = useMemo(() => rows.some((r) => r.record.state === "pending"), [rows]);
  useEffect(() => {
    if (!hasPending) return;
    setNowMs(Date.now());
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [hasPending]);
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
                    {renderCell(c.id, row, nowMs)}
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
