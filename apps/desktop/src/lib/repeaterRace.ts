/** One request of a native `repeater_race` run. */
interface LastByteRaceOutcome {
  index: number;
  statusCode: number | null;
  bodyLen: number;
  trafficId: number | null;
  responseMs: number;
  error: string | null;
}

/** Native `repeater_race` result. */
export interface LastByteRaceReport {
  outcomes: LastByteRaceOutcome[];
  /** Microseconds between the first and the last released request. */
  releaseSpreadUs: number;
  /** Status code (string key) to count. */
  statusHistogram: Record<string, number>;
}

export const RACE_MIN = 2;
export const RACE_MAX = 32;

/** Request count the native race accepts; non-numbers fall back to the default of 10. */
export function clampRaceCount(value: number): number {
  if (!Number.isFinite(value)) {
    return 10;
  }
  return Math.min(RACE_MAX, Math.max(RACE_MIN, Math.round(value)));
}

/** "10 requests released within 312 µs · 200×8, 429×2", most frequent status first. */
export function summarizeRace(report: LastByteRaceReport): string {
  const n = report.outcomes.length;
  const statuses = Object.entries(report.statusHistogram)
    .sort(([a, x], [b, y]) => y - x || a.localeCompare(b))
    .map(([code, count]) => `${code}×${count}`);
  const failed = report.outcomes.filter((o) => o.statusCode === null).length;
  if (failed > 0) {
    statuses.push(`error×${failed}`);
  }
  const spread = Math.round(report.releaseSpreadUs).toLocaleString("en-US");
  const head = `${n} request${n === 1 ? "" : "s"} released within ${spread} µs`;
  return statuses.length > 0 ? `${head} · ${statuses.join(", ")}` : head;
}
