import { describe, expect, it } from "vitest";
import { failureStreak } from "./WebSocketsPane";

describe("failureStreak", () => {
  it("reports the first failure of each streak only", () => {
    const reported: string[] = [];
    const load = failureStreak((m) => reported.push(m));
    load.fail(new Error("proxy down"));
    load.fail(new Error("proxy down"));
    load.fail(new Error("still down"));
    expect(reported).toEqual(["Error: proxy down"]);
    load.ok();
    load.fail("again");
    expect(reported).toEqual(["Error: proxy down", "again"]);
  });
});
