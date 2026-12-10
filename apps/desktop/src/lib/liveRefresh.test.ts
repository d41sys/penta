import { describe, expect, it } from "vitest";
import { exchangeIdsToLoad, liveTargetsForEvent, mergeExchanges } from "./liveRefresh";

describe("liveTargetsForEvent", () => {
  it("refreshes traffic (not findings or graphs) for a capture", () => {
    expect(liveTargetsForEvent("traffic_exchange_captured")).toEqual(["traffic", "mentor"]);
  });

  it("refreshes only WebSocket frames for a frame capture", () => {
    expect(liveTargetsForEvent("web_socket_frame_captured")).toEqual(["ws"]);
  });

  it("refreshes nothing for kinds that change no App-wide state", () => {
    expect(liveTargetsForEvent("terminal_command_started")).toEqual([]);
    expect(liveTargetsForEvent(undefined)).toEqual([]);
  });
});

describe("mergeExchanges", () => {
  it("keeps newest first, replaces cached copies and caps the cache", () => {
    const prev = [{ id: 3, v: "old" }, { id: 2 }, { id: 1 }];
    const merged = mergeExchanges(prev, [{ id: 4 }, { id: 3, v: "new" }], 3);
    expect(merged).toEqual([{ id: 4 }, { id: 3, v: "new" }, { id: 2 }]);
  });

  it("returns the cache unchanged when nothing is new", () => {
    const prev = [{ id: 1 }];
    expect(mergeExchanges(prev, [], 10)).toBe(prev);
  });
});

describe("exchangeIdsToLoad", () => {
  it("loads newer exchanges and re-reads cached ones still pending", () => {
    const cached = [{ id: 3, state: "pending" }, { id: 2, state: "complete" }, { id: 1 }];
    expect(exchangeIdsToLoad(cached, [5, 4]).sort()).toEqual([3, 4, 5]);
    expect(exchangeIdsToLoad(cached.slice(1), [])).toEqual([]);
  });

  it("refreshes the cache when a pending exchange fails, not when it starts", () => {
    expect(liveTargetsForEvent("traffic_exchange_failed")).toEqual(["traffic"]);
    expect(liveTargetsForEvent("traffic_exchange_started")).toEqual([]);
  });
});
