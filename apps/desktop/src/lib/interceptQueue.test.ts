import { describe, expect, it, vi } from "vitest";
import { heldQueueReader, mergeHeld } from "./interceptQueue";
import type { PendingInterceptItem } from "./types";

const held = (id: number, path = `/p/${id}`): PendingInterceptItem => ({
  id,
  phase: "request",
  method: "GET",
  scheme: "http",
  host: "shop.test:80",
  path,
  headers: [],
  body_b64: "",
  body_text: "",
  held_at_ms: id,
});

describe("mergeHeld", () => {
  it("keeps the same list when the queue did not change, so nothing re-renders", () => {
    const prev = [held(1), held(2)];
    expect(mergeHeld(prev, [held(1), held(2)])).toBe(prev);
  });

  it("stacks new arrivals after the held ones and keeps their row objects", () => {
    const prev = [held(1), held(2)];
    const next = mergeHeld(prev, [held(1), held(2), held(3), held(4)]);
    expect(next.map((item) => item.id)).toEqual([1, 2, 3, 4]);
    expect(next[0]).toBe(prev[0]);
    expect(next[1]).toBe(prev[1]);
  });

  it("drops forwarded messages", () => {
    const prev = [held(1), held(2), held(3)];
    const next = mergeHeld(prev, [held(1), held(3)]);
    expect(next.map((item) => item.id)).toEqual([1, 3]);
    expect(next[1]).toBe(prev[2]);
  });
});

describe("heldQueueReader", () => {
  it("does not bring back a settled message from a read that started before the settle", async () => {
    let state = [held(1), held(2)];
    const reads: Array<(held: PendingInterceptItem[]) => void> = [];
    const reader = heldQueueReader(
      // The constructor form: `Promise.withResolvers` is past this project's ES2022 lib.
      () => new Promise((resolve) => reads.push(resolve)),
      (change) => {
        state = change(state);
      },
    );
    const answer = (read: number, items: PendingInterceptItem[]) => {
      const resolve = reads[read];
      if (!resolve) throw new Error(`read ${read} never started`);
      resolve(items);
    };

    reader.refresh();
    reader.settle(1);
    expect(state.map((item) => item.id)).toEqual([2]);

    // The stale read answers with the message as it was before the forward.
    answer(0, [held(1), held(2)]);
    // The stale read has fully finished once the read the settle queued behind it starts.
    await vi.waitFor(() => expect(reads).toHaveLength(2));
    expect(state.map((item) => item.id)).toEqual([2]);

    // That newer read decides.
    answer(1, [held(2), held(3)]);
    await vi.waitFor(() => expect(state.map((item) => item.id)).toEqual([2, 3]));
  });
});
