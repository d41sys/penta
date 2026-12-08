import { describe, expect, it } from "vitest";
import { clampRaceCount, type LastByteRaceReport, summarizeRace } from "./repeaterRace";

const outcome = (index: number, statusCode: number | null) => ({
  index,
  statusCode,
  bodyLen: 0,
  trafficId: statusCode === null ? null : index + 1,
  responseMs: 5,
  error: statusCode === null ? "connection reset" : null,
});

describe("clampRaceCount", () => {
  it("keeps the count within the native 2..32 range", () => {
    expect(clampRaceCount(1)).toBe(2);
    expect(clampRaceCount(40)).toBe(32);
    expect(clampRaceCount(7.6)).toBe(8);
    expect(clampRaceCount(Number.NaN)).toBe(10);
  });
});

describe("summarizeRace", () => {
  it("lists statuses most frequent first and counts failed requests", () => {
    const report: LastByteRaceReport = {
      outcomes: [
        ...Array.from({ length: 8 }, (_, i) => outcome(i, 200)),
        outcome(8, 429),
        outcome(9, 429),
        outcome(10, null),
      ],
      releaseSpreadUs: 1312.4,
      statusHistogram: { "429": 2, "200": 8 },
    };
    expect(summarizeRace(report)).toBe(
      "11 requests released within 1,312 µs · 200×8, 429×2, error×1",
    );
  });

  it("omits the status list when nothing answered", () => {
    expect(summarizeRace({ outcomes: [], releaseSpreadUs: 0, statusHistogram: {} })).toBe(
      "0 requests released within 0 µs",
    );
  });
});
