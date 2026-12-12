import { describe, expect, it } from "vitest";
import { exampleSnapshot, MAX_SNAPSHOT_BYTES, reviewSnapshot } from "./postureReview";

describe("desktop posture snapshot", () => {
  it("does not give missing evidence a passing verdict", () => {
    const rows = reviewSnapshot("{}");
    expect(new Set(rows.map((row) => row.area)).size).toBe(3);
    expect(new Set(rows.map((row) => row.status))).toEqual(new Set(["not assessed"]));
  });

  it("evaluates the example as a snapshot in all three areas", () => {
    const rows = reviewSnapshot(exampleSnapshot());
    expect(
      new Set(rows.filter((row) => row.status !== "not assessed").map((row) => row.area)).size,
    ).toBe(3);
  });

  it.each(["sensitive-value", "[]", "null", '{"__proto__":{}}', '{"accidental-secret":"token"}'])(
    "rejects invalid snapshots without echoing their contents",
    (text) => {
      expect(() => reviewSnapshot(text)).toThrow(
        /^The snapshot is not valid JSON\.|^Expected a JSON object|^Unknown snapshot section/,
      );
      expect(() => reviewSnapshot(text)).not.toThrow(/sensitive-value|accidental-secret|token/);
    },
  );

  it("limits imported UTF-8 bytes, not just characters", () => {
    expect(() => reviewSnapshot("é".repeat(MAX_SNAPSHOT_BYTES / 2 + 1))).toThrow("exceeds 256 KiB");
  });
});
