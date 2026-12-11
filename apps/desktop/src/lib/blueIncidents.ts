export const MAX_BLUE_INCIDENT_BYTES = 2 * 1024 * 1024;
const MAX_INCIDENTS = 100;

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

// AutoBot's Blue monitor GET /incidents returns metadata alongside raw evidence.
// Keep only the metadata needed to locate and triage an incident.
export function parseBlueIncidents(text: string) {
  if (text.length > MAX_BLUE_INCIDENT_BYTES || new Blob([text]).size > MAX_BLUE_INCIDENT_BYTES) {
    throw new Error("The incident file exceeds 2 MiB.");
  }
  let input: unknown;
  try {
    input = JSON.parse(text);
  } catch {
    throw new Error("The incident file is not valid JSON.");
  }
  if (!record(input) || !Array.isArray(input.incidents)) {
    throw new Error("Expected a Blue monitor response with an incidents list.");
  }
  if (input.incidents.length > MAX_INCIDENTS) {
    throw new Error("A Blue monitor response can contain at most 100 incidents.");
  }

  const ids = new Set<string>();
  return input.incidents.map((row: unknown, index) => {
    const invalid = () => new Error(`Invalid Blue incident at row ${index + 1}.`);
    if (!record(row)) throw invalid();
    const { id, rule_id: rule, event_seq: event, severity, analysis_state: analysis } = row;
    if (
      typeof id !== "string" ||
      !/^[0-9a-f]{24}$/.test(id) ||
      typeof rule !== "string" ||
      !rule.trim() ||
      typeof event !== "number" ||
      !Number.isSafeInteger(event) ||
      event < 1 ||
      typeof severity !== "string" ||
      !severity.trim() ||
      severity.length > 32 ||
      (analysis !== "pending" &&
        analysis !== "complete" &&
        analysis !== "failed" &&
        analysis !== "disabled")
    ) {
      throw invalid();
    }
    if (ids.has(id)) throw new Error(`Duplicate Blue incident at row ${index + 1}.`);
    ids.add(id);
    return { id, rule, event, severity, analysis };
  });
}
