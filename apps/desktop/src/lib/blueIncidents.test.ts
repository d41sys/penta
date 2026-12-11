import { describe, expect, it } from "vitest";
import { MAX_BLUE_INCIDENT_BYTES, parseBlueIncidents } from "./blueIncidents";

const incident = {
  id: "9b0a7e8d42bd774827ad125e",
  event_seq: 42,
  rule_id: "ai_watch",
  severity: "high",
  created_at: "2026-12-11T00:00:00Z",
  analysis_state: "complete",
  notification_state: "disabled",
  response: "incident_opened",
  evidence: { message_excerpt: "private log entry", request_body_ref: "body-proof" },
  analysis: "private analysis text",
};

const response = (...incidents: unknown[]) => JSON.stringify({ incidents });

describe("reading a saved Blue monitor response", () => {
  it("keeps triage metadata and discards evidence, body references and analysis text", () => {
    expect(parseBlueIncidents(response(incident))).toEqual([
      {
        id: incident.id,
        rule: "ai_watch",
        event: 42,
        severity: "high",
        analysis: "complete",
      },
    ]);
  });

  it("accepts an empty response and an incident recorded without an analysis agent", () => {
    expect(parseBlueIncidents(response())).toEqual([]);
    expect(
      parseBlueIncidents(response({ ...incident, analysis_state: "disabled" }))[0]?.analysis,
    ).toBe("disabled");
  });

  it("preserves long rule IDs from custom monitor rules", () => {
    const rule = "custom_inventory_check_".repeat(12);
    expect(parseBlueIncidents(response({ ...incident, rule_id: rule }))[0]?.rule).toBe(rule);
  });

  it.each([
    ["not JSON", "not valid JSON"],
    ['{"alerts":[]}', "incidents list"],
    [response({ ...incident, event_seq: 1.5 }), "at row 1"],
    [response(incident, incident), "Duplicate Blue incident at row 2"],
    [response(...Array(101).fill(incident)), "at most 100 incidents"],
    ["é".repeat(MAX_BLUE_INCIDENT_BYTES / 2 + 1), "exceeds 2 MiB"],
  ])("rejects malformed or out-of-bounds inputs (%#)", (text, message) => {
    expect(() => parseBlueIncidents(text)).toThrow(message);
  });
});
