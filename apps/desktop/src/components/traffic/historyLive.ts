import type { TrafficQueryResult, TrafficQueryRow } from "../../lib/historyFilter";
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
 * Replace re-fetched rows in place. A requested row the query no longer returns (for example a
 * colour filter that stopped matching) leaves the window.
 */
export function patchRows(prev: LoadedRows, ids: number[], fetched: TrafficQueryRow[]): LoadedRows {
  const asked = new Set(ids);
  const byId = new Map(fetched.map((r) => [r.record.id, r]));
  const rows: TrafficQueryRow[] = [];
  for (const r of prev.rows) {
    if (!asked.has(r.record.id)) {
      rows.push(r);
      continue;
    }
    const next = byId.get(r.record.id);
    if (next) rows.push(next);
  }
  return { rows, total: Math.max(0, prev.total - (prev.rows.length - rows.length)) };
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
