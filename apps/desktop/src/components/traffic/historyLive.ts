import {
  formatDuration,
  type TrafficQueryResult,
  type TrafficQueryRow,
  type TrafficSort,
} from "../../lib/historyFilter";
import type { TrafficAnnotationItem } from "../../lib/types";

/** The rows a History grid holds and the server-side count of rows matching its query. */
export interface LoadedRows {
  rows: TrafficQueryRow[];
  total: number;
}

/** Highest loaded exchange id; 0 when nothing is loaded. */
export function newestLoadedId(rows: TrafficQueryRow[]): number {
  let max = 0;
  for (const r of rows) {
    if (r.record.id > max) max = r.record.id;
  }
  return max;
}

/**
 * Merge a tail batch (rows with id above `newestLoadedId`, id ascending) into a window sorted by
 * id. `more` is true when the server holds more new rows than the batch carried.
 */
export function mergeTail(
  prev: LoadedRows,
  batch: TrafficQueryResult,
  descending: boolean,
): LoadedRows & { more: boolean } {
  if (!descending && prev.rows.length < prev.total) {
    // An ascending window that is not fully loaded receives new rows through paging.
    return { rows: prev.rows, total: prev.rows.length + batch.total, more: false };
  }
  const seen = new Set(prev.rows.map((r) => r.record.id));
  const fresh = batch.rows.filter((r) => !seen.has(r.record.id));
  const rows = descending ? [...fresh.reverse(), ...prev.rows] : [...prev.rows, ...fresh];
  return {
    rows,
    total: prev.total + fresh.length,
    more: batch.total > batch.rows.length && batch.rows.length > 0,
  };
}

/**
 * Re-read rows `ids` into the window. A loaded row is replaced in place, or leaves when the query
 * no longer returns it (a colour filter that stopped matching). A returned row that is not loaded
 * joins an id-sorted window when its id falls inside the loaded range (a pending row the filter
 * hid until it completed); ids newer than the newest loaded one are left to the tail, which pages
 * by id, and ids beyond a partly loaded window to paging.
 */
export function upsertRows(
  prev: LoadedRows,
  ids: number[],
  fetched: TrafficQueryRow[],
  sort: TrafficSort,
): LoadedRows {
  const asked = new Set(ids);
  const unplaced = new Map(fetched.map((r) => [r.record.id, r]));
  const rows: TrafficQueryRow[] = [];
  for (const r of prev.rows) {
    if (!asked.has(r.record.id)) {
      rows.push(r);
      continue;
    }
    const next = unplaced.get(r.record.id);
    unplaced.delete(r.record.id);
    if (next) rows.push(next);
  }
  const total = Math.max(0, prev.total - (prev.rows.length - rows.length));
  if (sort.column !== "id" || unplaced.size === 0 || prev.rows.length === 0) {
    return { rows, total };
  }
  const newest = newestLoadedId(prev.rows);
  let oldest = newest;
  for (const r of prev.rows) oldest = Math.min(oldest, r.record.id);
  const loadedToTheEnd = prev.rows.length >= prev.total;
  const joins = [...unplaced.values()].filter(
    (r) => r.record.id < newest && (!sort.descending || loadedToTheEnd || r.record.id > oldest),
  );
  if (joins.length === 0) return { rows, total };
  const merged = [...rows, ...joins].sort((a, b) =>
    sort.descending ? b.record.id - a.record.id : a.record.id - b.record.id,
  );
  return { rows: merged, total: total + joins.length };
}

/** What a workspace event asks of a History grid: tail new rows and/or re-read one row. */
export interface TrafficEventEffect {
  tail: boolean;
  settle: number | null;
}

/**
 * A started exchange is a new (pending) row: tail. A captured or failed one finishes a row that
 * is usually loaded already: re-read it in place; without an id, tail.
 */
export function trafficEventEffect(
  kind: string | undefined,
  payload: unknown,
): TrafficEventEffect | null {
  if (kind === "traffic_exchange_started") return { tail: true, settle: null };
  if (kind !== "traffic_exchange_captured" && kind !== "traffic_exchange_failed") return null;
  const id =
    typeof payload === "object" && payload !== null && "traffic_id" in payload
      ? payload.traffic_id
      : undefined;
  return typeof id === "number" ? { tail: false, settle: id } : { tail: true, settle: null };
}

export type StatusTone = "pending" | "muted" | "status";

/** Status column of an exchange: its code, or its lifecycle while it has none worth showing. */
export function exchangeStatus(record: TrafficQueryRow["record"]): {
  text: string;
  tone: StatusTone;
  title: string;
} {
  switch (record.state) {
    case "pending":
      return { text: "pending", tone: "pending", title: "Waiting for the response" };
    case "failed":
    case "interrupted":
      return { text: record.state, tone: "muted", title: record.state_reason };
    case "dropped":
      return {
        text: record.status_code > 0 ? `${record.status_code} dropped` : "dropped",
        tone: "muted",
        title: record.state_reason,
      };
    default:
      return {
        text: record.status_code > 0 ? String(record.status_code) : "—",
        tone: "status",
        title: "",
      };
  }
}

/** Duration column: time so far for a pending exchange, its recorded duration otherwise. */
export function exchangeDuration(row: TrafficQueryRow, nowMs: number): string {
  if (row.record.state === "pending" && row.record.timestamp_ms > 0) {
    return formatDuration(Math.max(0, nowMs - row.record.timestamp_ms));
  }
  return formatDuration(row.duration_ms);
}

/** Append items newer than the last loaded one (ids ascending), dropping any already held. */
export function appendNewerById<T extends { id: number }>(prev: T[], batch: T[]): T[] {
  const last = prev.at(-1)?.id ?? Number.NEGATIVE_INFINITY;
  const fresh = batch.filter((item) => item.id > last);
  return fresh.length === 0 ? prev : [...prev, ...fresh];
}

/** The selected row, or null: History never falls back to another row. */
export function selectedRowFor(
  rows: TrafficQueryRow[],
  selectedId: number | null,
): TrafficQueryRow | null {
  if (selectedId === null) return null;
  return rows.find((r) => r.record.id === selectedId) ?? null;
}

export type ResponseBadgeVariant = "danger" | "warn" | "info" | "ok";

/** Badge for a response status; null when the exchange never got a response (status 0). */
export function responseBadge(
  status: number,
): { variant: ResponseBadgeVariant; label: string } | null {
  if (status <= 0) return null;
  const variant: ResponseBadgeVariant =
    status >= 500 ? "danger" : status >= 400 ? "warn" : status >= 300 ? "info" : "ok";
  return { variant, label: `HTTP ${status}` };
}

/** Annotation fields as the operator is typing them, bound to one exchange. */
export interface AnnotationDraft {
  trafficId: number;
  color: string;
  tagsText: string;
  noteText: string;
}

const DEFAULT_ANNOTATION_COLOR = "accent";

export function draftFromAnnotation(
  trafficId: number,
  existing: TrafficAnnotationItem | undefined,
): AnnotationDraft {
  return {
    trafficId,
    color: existing?.color || DEFAULT_ANNOTATION_COLOR,
    tagsText: existing ? existing.tags.join(", ") : "",
    noteText: existing?.note ?? "",
  };
}

export function parseTags(text: string): string[] {
  return text
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

/**
 * The annotation fields to save for a draft, or null when the draft says nothing new: it matches
 * the stored annotation, or it is empty and none is stored.
 */
export function annotationChanges(
  draft: AnnotationDraft,
  existing: TrafficAnnotationItem | undefined,
): { color: string; tags: string[]; note: string } | null {
  const next = { color: draft.color, tags: parseTags(draft.tagsText), note: draft.noteText.trim() };
  const base = {
    color: existing?.color || DEFAULT_ANNOTATION_COLOR,
    tags: existing?.tags ?? [],
    note: existing?.note ?? "",
  };
  const same =
    next.color === base.color &&
    next.note === base.note &&
    next.tags.length === base.tags.length &&
    next.tags.every((t, i) => t === base.tags[i]);
  return same ? null : next;
}
