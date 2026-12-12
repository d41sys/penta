import { useEffect, useState } from "react";
import { invokeNative, listenNative } from "./ipc";
import type { PendingInterceptItem } from "./types";

/** Event kinds (`EventKind`, snake_case) after which the held list has changed. */
const QUEUE_EVENTS: Record<string, true> = {
  traffic_intercept_paused: true,
  traffic_intercept_resolved: true,
};

/**
 * Re-read while intercept is on even without events: the backend's event channel drops events
 * when a page load outruns it, and a missed "paused" would leave a held message unseen.
 */
const RESYNC_MS = 1500;

/**
 * The freshly listed queue, reusing `prev`'s objects for messages still held so rows and the open
 * editor keep their identity. Returns `prev` itself when nothing changed, so React skips the render.
 */
export function mergeHeld(
  prev: readonly PendingInterceptItem[],
  next: readonly PendingInterceptItem[],
): PendingInterceptItem[] {
  const byId = new Map(prev.map((item) => [item.id, item]));
  const merged = next.map((item) => byId.get(item.id) ?? item);
  const same = merged.length === prev.length && merged.every((item, i) => item === prev[i]);
  return same ? (prev as PendingInterceptItem[]) : merged;
}

export interface InterceptQueue {
  /** Every held message, oldest first. */
  items: PendingInterceptItem[];
  /** Re-read the held list now (after the switch flips or the proxy starts or stops). */
  refresh: () => void;
  /** The message was forwarded or dropped: take it off the list at once, then re-read. */
  settle: (id: number) => void;
}

type HeldUpdate = (change: (prev: PendingInterceptItem[]) => PendingInterceptItem[]) => void;

/**
 * Reads of the held list, serialized (one in flight, at most one queued behind it) so an older
 * answer can never overwrite a newer one and a burst of events costs two reads. A settle bumps the
 * generation: a read that started before it may still list the settled message, so its answer is
 * dropped and the read queued behind it decides.
 */
export function heldQueueReader(
  list: () => Promise<PendingInterceptItem[] | null>,
  update: HeldUpdate,
): Pick<InterceptQueue, "refresh" | "settle"> {
  let loading = false;
  let again = false;
  let generation = 0;

  const refresh = () => {
    if (loading) {
      again = true;
      return;
    }
    loading = true;
    const started = generation;
    void list()
      .then((held) => {
        if (held && started === generation) update((prev) => mergeHeld(prev, held));
      })
      .catch(() => {
        // The proxy stopped between the event and the read: the next event or resync settles it.
      })
      .finally(() => {
        loading = false;
        if (again) {
          again = false;
          refresh();
        }
      });
  };

  const settle = (id: number) => {
    generation += 1;
    update((prev) => prev.filter((item) => item.id !== id));
    refresh();
  };

  return { refresh, settle };
}

/** The live intercept queue. */
export function useInterceptQueue(interceptEnabled: boolean): InterceptQueue {
  const [items, setItems] = useState<PendingInterceptItem[]>([]);
  const [{ refresh, settle }] = useState(() =>
    heldQueueReader(
      () => invokeNative<PendingInterceptItem[]>("list_pending_intercepts"),
      setItems,
    ),
  );

  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | null = null;
    refresh();
    void listenNative<{ kind?: string }>("penta://event", (ev) => {
      if (active && ev?.kind && QUEUE_EVENTS[ev.kind]) refresh();
    }).then((stop) => {
      if (active) unlisten = stop;
      else stop();
    });
    return () => {
      active = false;
      unlisten?.();
    };
  }, [refresh]);

  useEffect(() => {
    refresh();
    if (!interceptEnabled) return;
    const timer = window.setInterval(refresh, RESYNC_MS);
    return () => window.clearInterval(timer);
  }, [interceptEnabled, refresh]);

  return { items, refresh, settle };
}
