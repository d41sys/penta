import * as database from "./postureDatabase";
import * as exposure from "./postureExposure";
import * as identity from "./postureIdentity";
import type { ReviewRow } from "./postureTypes";

const sections = { identity, database, exposure };
const titles = {
  identity: "Authentication & access control",
  database: "PostgreSQL posture",
  exposure: "Data exposure & API inventory",
};

export const MAX_SNAPSHOT_BYTES = 256 * 1024;

export function exampleSnapshot(): string {
  return JSON.stringify(
    { identity: identity.example, database: database.example, exposure: exposure.example },
    null,
    2,
  );
}

export type ReportRow = ReviewRow & { area: string; id: string };

export function reviewSnapshot(text: string): ReportRow[] {
  if (text.length > MAX_SNAPSHOT_BYTES || new Blob([text]).size > MAX_SNAPSHOT_BYTES) {
    throw new Error("The snapshot exceeds 256 KiB.");
  }
  let input: unknown;
  try {
    input = JSON.parse(text);
  } catch {
    throw new Error("The snapshot is not valid JSON.");
  }
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new Error("Expected a JSON object with identity, database, or exposure sections.");
  }
  if (Object.keys(input).some((key) => !Object.hasOwn(sections, key))) {
    throw new Error("Unknown snapshot section. Use identity, database, or exposure.");
  }
  const snapshot = input as Record<string, unknown>;
  const report: ReportRow[] = [];
  for (const key of ["identity", "database", "exposure"] as const) {
    for (const row of sections[key].review(snapshot[key])) {
      report.push({ ...row, area: titles[key], id: `${key}:${report.length}` });
    }
  }
  return report;
}
