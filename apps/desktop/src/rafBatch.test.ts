import { describe, expect, it, vi } from "vitest";
import {
  type AgentStreamEvent,
  type AgentStreamState,
  INITIAL_AGENT_STREAM_STATE,
  reduceAgentStreamBatch,
  reduceAgentStreamEvent,
} from "./components/MentorPane";
import {
  attachBatchedStream,
  createRafBatcher,
  DEFAULT_RAF_BATCH_CAPACITY,
  type RafFlushMeta,
  type RafScheduler,
} from "./lib/rafBatch";

function createManualScheduler(): {
  scheduler: RafScheduler;
  pendingCount: () => number;
  requestCount: () => number;
  cancelledHandles: number[];
  stepFrame: () => void;
} {
  let nextHandle = 1;
  let requests = 0;
  const callbacks = new Map<number, () => void>();
  const cancelledHandles: number[] = [];

  const scheduler: RafScheduler = {
    requestFrame(callback) {
      requests += 1;
      const handle = nextHandle;
      nextHandle += 1;
      callbacks.set(handle, callback);
      return handle;
    },
    cancelFrame(handle) {
      if (callbacks.delete(handle)) {
        cancelledHandles.push(handle);
      }
    },
  };

  return {
    scheduler,
    pendingCount: () => callbacks.size,
    requestCount: () => requests,
    cancelledHandles,
    stepFrame() {
      const due = Array.from(callbacks.entries());
      callbacks.clear();
      for (const [, cb] of due) {
        cb();
      }
    },
  };
}

function flushMicrotasks(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

describe("createRafBatcher — 120Hz rAF-coalesced IPC stream batcher", () => {
  it("coalesces 1,000 burst events into a single flush per animation frame in FIFO order", () => {
    const manual = createManualScheduler();
    const flushes: Array<{ items: readonly number[]; meta: RafFlushMeta }> = [];

    const batcher = createRafBatcher<number>({
      maxQueueSize: 2_048,
      scheduler: manual.scheduler,
      onFlush: (batch, meta) => {
        flushes.push({ items: batch, meta });
      },
    });

    for (let i = 0; i < 1_000; i += 1) {
      batcher.push(i);
    }

    expect(batcher.pendingCount()).toBe(1_000);
    expect(manual.requestCount()).toBe(1);
    expect(flushes).toHaveLength(0);

    manual.stepFrame();

    expect(flushes).toHaveLength(1);
    expect(flushes[0]?.items).toHaveLength(1_000);
    expect(flushes[0]?.items[0]).toBe(0);
    expect(flushes[0]?.items[999]).toBe(999);
    expect(flushes[0]?.meta).toEqual({ droppedSinceLastFlush: 0, totalDropped: 0 });
    expect(batcher.pendingCount()).toBe(0);

    // Subsequent burst schedules cleanly on the next frame
    batcher.push(1_000);
    batcher.push(1_001);
    expect(manual.requestCount()).toBe(2);
    manual.stepFrame();

    expect(flushes).toHaveLength(2);
    expect(flushes[1]?.items).toEqual([1_000, 1_001]);
  });

  it("enforces bounded queue capacity by dropping oldest deterministically and tracking drop counts", () => {
    const manual = createManualScheduler();
    const flushes: Array<{ items: readonly number[]; meta: RafFlushMeta }> = [];

    const batcher = createRafBatcher<number>({
      maxQueueSize: 4,
      scheduler: manual.scheduler,
      onFlush: (batch, meta) => {
        flushes.push({ items: batch, meta });
      },
    });

    // Partial wrap-around: push 6 items into capacity 4 -> drops [0, 1], keeps [2, 3, 4, 5]
    for (let i = 0; i < 6; i += 1) {
      batcher.push(i);
    }
    expect(batcher.pendingCount()).toBe(4);
    expect(batcher.droppedCount()).toBe(2);

    manual.stepFrame();
    expect(flushes).toHaveLength(1);
    expect(flushes[0]?.items).toEqual([2, 3, 4, 5]);
    expect(flushes[0]?.meta).toEqual({ droppedSinceLastFlush: 2, totalDropped: 2 });

    // Multi-lap wrap-around (exact multiple of capacity): push 12 items -> drops 8, keeps [8..11]
    for (let i = 0; i < 12; i += 1) {
      batcher.push(i);
    }
    manual.stepFrame();
    expect(flushes).toHaveLength(2);
    expect(flushes[1]?.items).toEqual([8, 9, 10, 11]);
    expect(flushes[1]?.meta).toEqual({ droppedSinceLastFlush: 8, totalDropped: 10 });
    expect(batcher.droppedCount()).toBe(10);

    // Normal non-overflow frame resets droppedSinceLastFlush while preserving totalDropped
    batcher.push(99);
    manual.stepFrame();
    expect(flushes[2]?.items).toEqual([99]);
    expect(flushes[2]?.meta).toEqual({ droppedSinceLastFlush: 0, totalDropped: 10 });
  });

  it("normalizes invalid capacity values cleanly to at least 1 or default capacity", () => {
    const manual = createManualScheduler();
    const flushed: number[][] = [];
    const capOne = createRafBatcher<number>({
      maxQueueSize: 0,
      scheduler: manual.scheduler,
      onFlush: (batch) => flushed.push([...batch]),
    });

    capOne.push(10);
    capOne.push(20);
    capOne.push(30);
    manual.stepFrame();
    expect(flushed).toEqual([[30]]);
    expect(capOne.droppedCount()).toBe(2);

    const nanCap = createRafBatcher<number>({
      maxQueueSize: Number.NaN,
      scheduler: manual.scheduler,
      onFlush: () => {},
    });
    for (let i = 0; i < DEFAULT_RAF_BATCH_CAPACITY + 5; i += 1) {
      nanCap.push(i);
    }
    expect(nanCap.pendingCount()).toBe(DEFAULT_RAF_BATCH_CAPACITY);
    expect(nanCap.droppedCount()).toBe(5);
    nanCap.dispose();
  });

  it("flushes 10,000 synthetic events well within one 120Hz frame budget (< 8.3 ms)", () => {
    const EVENT_COUNT = 10_000;
    const FRAME_BUDGET_MS = 8.3;
    const RUNS = 5;

    const payloads = Array.from({ length: EVENT_COUNT }, (_, i) => ({
      seq: i,
      chunk: `tok_${i}`,
    }));

    const runOnce = (
      maxQueueSize: number,
    ): { elapsedMs: number; processed: number; checksum: number } => {
      const manual = createManualScheduler();
      let processed = 0;
      let checksum = 0;

      const batcher = createRafBatcher<{ seq: number; chunk: string }>({
        maxQueueSize,
        scheduler: manual.scheduler,
        onFlush: (batch) => {
          processed += batch.length;
          for (let i = 0; i < batch.length; i += 1) {
            const item = batch[i];
            if (item) {
              checksum += item.seq;
            }
          }
        },
      });

      const started = performance.now();
      for (let i = 0; i < EVENT_COUNT; i += 1) {
        const item = payloads[i];
        if (item) {
          batcher.push(item);
        }
      }
      manual.stepFrame();
      const elapsedMs = performance.now() - started;
      batcher.dispose();

      return { elapsedMs, processed, checksum };
    };

    // Warmup run for V8 JIT stabilization
    runOnce(EVENT_COUNT);
    runOnce(DEFAULT_RAF_BATCH_CAPACITY);

    // 1. Full 10,000-event flush (no drops)
    const fullTimes: number[] = [];
    const expectedFullChecksum = ((EVENT_COUNT - 1) * EVENT_COUNT) / 2;
    for (let r = 0; r < RUNS; r += 1) {
      const res = runOnce(EVENT_COUNT);
      expect(res.processed).toBe(EVENT_COUNT);
      expect(res.checksum).toBe(expectedFullChecksum);
      fullTimes.push(res.elapsedMs);
    }
    fullTimes.sort((a, b) => a - b);
    const fullMedian = fullTimes[Math.floor(fullTimes.length / 2)] ?? Number.POSITIVE_INFINITY;
    expect(fullMedian).toBeLessThan(FRAME_BUDGET_MS);

    // 2. Bounded 10,000-event burst with default 4,096 ring cap (overflow wrap path)
    const boundedTimes: number[] = [];
    for (let r = 0; r < RUNS; r += 1) {
      const res = runOnce(DEFAULT_RAF_BATCH_CAPACITY);
      expect(res.processed).toBe(DEFAULT_RAF_BATCH_CAPACITY);
      boundedTimes.push(res.elapsedMs);
    }
    boundedTimes.sort((a, b) => a - b);
    const boundedMedian =
      boundedTimes[Math.floor(boundedTimes.length / 2)] ?? Number.POSITIVE_INFINITY;
    expect(boundedMedian).toBeLessThan(FRAME_BUDGET_MS);
  });

  it("cancels pending frames on dispose() and ignores post-dispose pushes and flushNow()", () => {
    const manual = createManualScheduler();
    const onFlush = vi.fn();

    const batcher = createRafBatcher<string>({
      scheduler: manual.scheduler,
      onFlush,
    });

    batcher.push("before-dispose");
    expect(batcher.pendingCount()).toBe(1);
    expect(manual.pendingCount()).toBe(1);

    batcher.dispose();

    expect(batcher.isDisposed()).toBe(true);
    expect(batcher.pendingCount()).toBe(0);
    expect(manual.pendingCount()).toBe(0);
    expect(manual.cancelledHandles).toEqual([1]);

    // Step frame & invoke post-dispose operations — nothing must flush or schedule
    manual.stepFrame();
    batcher.push("after-dispose");
    batcher.flushNow();

    expect(onFlush).not.toHaveBeenCalled();
    expect(batcher.pendingCount()).toBe(0);
    expect(manual.requestCount()).toBe(1);
  });

  it("supports synchronous flushNow() and re-entrant push() during onFlush", () => {
    const manual = createManualScheduler();
    const flushes: string[][] = [];

    const batcher = createRafBatcher<string>({
      scheduler: manual.scheduler,
      onFlush: (batch) => {
        flushes.push([...batch]);
        if (batch[0] === "first") {
          batcher.push("reentrant");
        }
      },
    });

    batcher.push("first");
    batcher.flushNow();

    // flushNow cancelled the pending frame and flushed "first"; re-entrant push scheduled next frame
    expect(flushes).toEqual([["first"]]);
    expect(manual.cancelledHandles).toEqual([1]);
    expect(batcher.pendingCount()).toBe(1);
    expect(manual.pendingCount()).toBe(1);

    manual.stepFrame();
    expect(flushes).toEqual([["first"], ["reentrant"]]);
    expect(batcher.pendingCount()).toBe(0);
  });

  it("falls back cleanly to timer scheduling when requestAnimationFrame is unavailable", async () => {
    const prevRaf = globalThis.requestAnimationFrame;
    const prevCancel = globalThis.cancelAnimationFrame;
    vi.stubGlobal("requestAnimationFrame", undefined);
    vi.stubGlobal("cancelAnimationFrame", undefined);

    try {
      const flushes: string[][] = [];
      const batcher = createRafBatcher<string>({
        onFlush: (batch) => flushes.push([...batch]),
      });

      batcher.push("a");
      batcher.push("b");
      expect(flushes).toHaveLength(0);

      await new Promise((resolve) => setTimeout(resolve, 15));
      expect(flushes).toEqual([["a", "b"]]);

      // Disposing before timer fires cancels the fallback flush
      batcher.push("cancelled");
      batcher.dispose();
      await new Promise((resolve) => setTimeout(resolve, 15));
      expect(flushes).toEqual([["a", "b"]]);
    } finally {
      vi.stubGlobal("requestAnimationFrame", prevRaf);
      vi.stubGlobal("cancelAnimationFrame", prevCancel);
    }
  });
});

describe("attachBatchedStream & MentorPane reduceAgentStreamBatch integration", () => {
  it("batches async IPC streams and cleans up late-resolving listeners on dispose()", async () => {
    const manual = createManualScheduler();
    const emittedBatches: Array<readonly { kind: string }[]> = [];
    const bus: { emit: ((payload: { kind: string }) => void) | null } = { emit: null };
    const unlisten = vi.fn();

    const handle = attachBatchedStream<{ kind: string }>(
      async (handler) => {
        bus.emit = handler;
        return unlisten;
      },
      {
        scheduler: manual.scheduler,
        onBatch: (batch) => {
          emittedBatches.push(batch);
        },
      },
    );

    await flushMicrotasks();
    for (let i = 0; i < 25; i += 1) {
      bus.emit?.({ kind: `ev-${i}` });
    }
    expect(emittedBatches).toHaveLength(0);
    manual.stepFrame();
    expect(emittedBatches).toHaveLength(1);
    expect(emittedBatches[0]).toHaveLength(25);

    handle.dispose();
    expect(unlisten).toHaveBeenCalledTimes(1);

    // Late-resolving subscribe promise after dispose immediately calls unlisten
    const late: { resolve: ((fn: () => void) => void) | null } = { resolve: null };
    const lateUnlisten = vi.fn();
    const lateHandle = attachBatchedStream<string>(
      () =>
        new Promise((resolve) => {
          late.resolve = resolve;
        }),
      {
        scheduler: manual.scheduler,
        onBatch: () => {},
      },
    );
    lateHandle.dispose();
    late.resolve?.(lateUnlisten);
    await flushMicrotasks();
    expect(lateUnlisten).toHaveBeenCalledTimes(1);
  });

  it("reduceAgentStreamBatch matches sequential reduceAgentStreamEvent across mixed stream sequences", () => {
    const sequence: readonly unknown[] = [
      { run_id: "r1", kind: "token", delta: "Hello ", provider: "anthropic" },
      { run_id: "r1", kind: "token", delta: "world" },
      { run_id: "r1", kind: "token", delta: "!", provider: "anthropic-v2" },
      { run_id: "r1", kind: "tool_start", tool_name: "httpx", summary: "probing" },
      { run_id: "r1", kind: "token", delta: " checking..." },
      { run_id: "r1", kind: "tool_end", tool_name: "httpx", summary: "200 OK" },
      null,
      { kind: "unknown" },
      { run_id: "r2", kind: "token", delta: "Fresh run ", provider: "openai" },
      { run_id: "r2", kind: "token", delta: "tokens" },
      { run_id: "r1", kind: "done" }, // stale run_id ignored while r2 active
      { run_id: "r2", kind: "token", delta: " still active" },
    ];

    const sequential = sequence.reduce<AgentStreamState>(
      (acc, ev) => reduceAgentStreamEvent(acc, ev),
      INITIAL_AGENT_STREAM_STATE,
    );
    const batched = reduceAgentStreamBatch(INITIAL_AGENT_STREAM_STATE, sequence);

    expect(batched).toEqual(sequential);
    expect(batched.runId).toBe("r2");
    expect(batched.provider).toBe("openai");
    expect(batched.draftText).toBe("Fresh run tokens still active");

    // 1,000 token deltas reduce identically in a single batched pass
    const burst: AgentStreamEvent[] = Array.from({ length: 1_000 }, (_, i) => ({
      run_id: "burst-1",
      kind: "token",
      delta: `${i},`,
      provider: i === 0 ? "anthropic" : undefined,
    }));
    const burstBatched = reduceAgentStreamBatch(INITIAL_AGENT_STREAM_STATE, burst);
    expect(burstBatched.active).toBe(true);
    expect(burstBatched.provider).toBe("anthropic");
    expect(burstBatched.draftText.startsWith("0,1,2,")).toBe(true);
    expect(burstBatched.draftText.endsWith("998,999,")).toBe(true);
  });
});
