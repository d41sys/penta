export const DEFAULT_RAF_BATCH_CAPACITY = 4_096;

export interface RafFlushMeta {
  readonly droppedSinceLastFlush: number;
  readonly totalDropped: number;
}

export interface RafScheduler {
  readonly requestFrame: (callback: () => void) => number;
  readonly cancelFrame: (handle: number) => void;
}

export interface RafBatcherOptions<T> {
  readonly maxQueueSize?: number;
  readonly onFlush: (batch: readonly T[], meta: RafFlushMeta) => void;
  readonly scheduler?: RafScheduler;
}

export interface RafBatcher<T> {
  readonly push: (item: T) => void;
  readonly flushNow: () => void;
  readonly dispose: () => void;
  readonly pendingCount: () => number;
  readonly droppedCount: () => number;
  readonly isDisposed: () => boolean;
}

type ScheduledFrame =
  | { readonly kind: "custom"; readonly handle: number }
  | { readonly kind: "raf"; readonly handle: number }
  | { readonly kind: "timeout"; readonly handle: ReturnType<typeof setTimeout> };

function normalizeCapacity(raw: number | undefined): number {
  if (raw === undefined || !Number.isFinite(raw)) {
    return DEFAULT_RAF_BATCH_CAPACITY;
  }
  return Math.max(1, Math.floor(raw));
}

/**
 * Create a bounded `requestAnimationFrame`-coalescing queue for high-frequency IPC streams.
 *
 * Bursts arriving within a single frame are buffered in an O(1) circular ring buffer up to
 * `maxQueueSize` (dropping oldest items deterministically on overflow) and flushed in FIFO order
 * once per animation frame. Falls back to `setTimeout(..., 0)` when `requestAnimationFrame` is
 * unavailable in headless or test runtimes.
 */
export function createRafBatcher<T>(options: RafBatcherOptions<T>): RafBatcher<T> {
  const capacity = normalizeCapacity(options.maxQueueSize);
  const { onFlush, scheduler } = options;

  let ring: T[] = [];
  let head = 0;
  let size = 0;
  let droppedSinceLastFlush = 0;
  let totalDropped = 0;
  let disposed = false;
  let scheduled: ScheduledFrame | null = null;

  const cancelScheduledFrame = (): void => {
    const active = scheduled;
    if (!active) {
      return;
    }
    scheduled = null;
    switch (active.kind) {
      case "custom":
        scheduler?.cancelFrame(active.handle);
        break;
      case "raf":
        if (typeof globalThis.cancelAnimationFrame === "function") {
          globalThis.cancelAnimationFrame(active.handle);
        }
        break;
      case "timeout":
        clearTimeout(active.handle);
        break;
      default: {
        const _exhaustive: never = active;
        void _exhaustive;
      }
    }
  };

  const drainAndFlush = (): void => {
    if (disposed || size === 0) {
      return;
    }

    const currentRing = ring;
    const currentHead = head;
    const currentSize = size;
    const currentDropped = droppedSinceLastFlush;

    ring = [];
    head = 0;
    size = 0;
    droppedSinceLastFlush = 0;

    const batch: readonly T[] =
      currentHead === 0 && currentSize === currentRing.length
        ? currentRing
        : currentHead === 0
          ? currentRing.slice(0, currentSize)
          : currentRing.slice(currentHead, currentSize).concat(currentRing.slice(0, currentHead));

    onFlush(batch, {
      droppedSinceLastFlush: currentDropped,
      totalDropped,
    });
  };

  const onFrame = (): void => {
    scheduled = null;
    drainAndFlush();
  };

  const scheduleFrame = (): void => {
    if (disposed || scheduled !== null) {
      return;
    }
    if (scheduler) {
      scheduled = { kind: "custom", handle: scheduler.requestFrame(onFrame) };
      return;
    }
    if (typeof globalThis.requestAnimationFrame === "function") {
      scheduled = {
        kind: "raf",
        handle: globalThis.requestAnimationFrame(() => {
          onFrame();
        }),
      };
      return;
    }
    scheduled = {
      kind: "timeout",
      handle: setTimeout(onFrame, 0),
    };
  };

  return {
    push(item: T): void {
      if (disposed) {
        return;
      }
      if (size < capacity) {
        const writeIndex = (head + size) % capacity;
        ring[writeIndex] = item;
        size += 1;
      } else {
        ring[head] = item;
        head = (head + 1) % capacity;
        droppedSinceLastFlush += 1;
        totalDropped += 1;
      }
      scheduleFrame();
    },

    flushNow(): void {
      if (disposed) {
        return;
      }
      cancelScheduledFrame();
      drainAndFlush();
    },

    dispose(): void {
      if (disposed) {
        return;
      }
      disposed = true;
      cancelScheduledFrame();
      ring = [];
      head = 0;
      size = 0;
      droppedSinceLastFlush = 0;
    },

    pendingCount(): number {
      return size;
    },

    droppedCount(): number {
      return totalDropped;
    },

    isDisposed(): boolean {
      return disposed;
    },
  };
}

export interface BatchedStreamOptions<T> extends Omit<RafBatcherOptions<T>, "onFlush"> {
  readonly onBatch: (batch: readonly T[], meta: RafFlushMeta) => void;
  readonly onSubscribeError?: (error: unknown) => void;
}

export interface BatchedStreamHandle {
  readonly dispose: () => void;
  readonly flushNow: () => void;
  readonly pendingCount: () => number;
  readonly droppedCount: () => number;
}

/**
 * Attach an async IPC stream subscription (e.g. `penta://event`, `pty://output`,
 * `penta://agent-stream`) behind a bounded `rAF` batcher with race-safe unmount cleanup.
 */
export function attachBatchedStream<T>(
  subscribe: (handler: (payload: T) => void) => Promise<() => void>,
  options: BatchedStreamOptions<T>,
): BatchedStreamHandle {
  const batcher = createRafBatcher<T>({
    maxQueueSize: options.maxQueueSize,
    scheduler: options.scheduler,
    onFlush: options.onBatch,
  });

  let disposed = false;
  let unlisten: (() => void) | null = null;

  const safePush = (payload: T): void => {
    if (!disposed) {
      batcher.push(payload);
    }
  };

  try {
    void Promise.resolve(subscribe(safePush))
      .then((fn) => {
        if (typeof fn !== "function") {
          return;
        }
        if (disposed) {
          try {
            fn();
          } catch {
            // ignore cleanup errors after dispose
          }
          return;
        }
        unlisten = fn;
      })
      .catch((error: unknown) => {
        if (!disposed) {
          options.onSubscribeError?.(error);
        }
      });
  } catch (error: unknown) {
    if (!disposed) {
      options.onSubscribeError?.(error);
    }
  }

  return {
    dispose(): void {
      if (disposed) {
        return;
      }
      disposed = true;
      batcher.dispose();
      if (unlisten) {
        const fn = unlisten;
        unlisten = null;
        try {
          fn();
        } catch {
          // ignore cleanup errors during dispose
        }
      }
    },
    flushNow: () => batcher.flushNow(),
    pendingCount: () => batcher.pendingCount(),
    droppedCount: () => batcher.droppedCount(),
  };
}
