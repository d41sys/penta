import type { ReviewRow } from "./postureTypes";

const sectionKeys = [
  "fieldPolicy",
  "observedFields",
  "approvedEndpoints",
  "observedEndpoints",
  "approvedOrigins",
  "observedOrigins",
];
const fieldGroupKeys = ["audience", "channel", "fields"];
const audienceLabel = /^[\p{L}\p{M}\p{N}_-]+(?:[ .][\p{L}\p{M}\p{N}_-]+)*$/u;
const fieldName = /^[\p{L}\p{M}\p{N}_$@.-][\p{L}\p{M}\p{N}_$@.[\]-]*$/u;
const endpointLabel = /^[A-Z]+ \/(?!\/)[^\s?#\\]*$/;
const originLabel = /^https?:\/\/[^\s@/?#*%\\]+\/?$/i;

type FieldGroups = Map<string, Set<string>>;
type Inventory = Map<string, number>;

function readRecord(input: unknown, keys: string[], error: string): Record<string, unknown> {
  if (typeof input !== "object" || input === null) throw new Error(error);
  const prototype: unknown = Object.getPrototypeOf(input);
  if (
    (prototype !== Object.prototype && prototype !== null) ||
    Object.keys(input).some((key) => !keys.includes(key))
  ) {
    throw new Error(error);
  }
  return input as Record<string, unknown>;
}

function readFieldGroups(input: unknown, error: string): FieldGroups | undefined {
  if (input === undefined) return undefined;
  if (!Array.isArray(input)) throw new Error(error);

  const groups: FieldGroups = new Map();
  for (const item of input) {
    const { audience, channel, fields } = readRecord(item, fieldGroupKeys, error);
    if (
      typeof audience !== "string" ||
      audience !== audience.trim() ||
      !audienceLabel.test(audience) ||
      (channel !== "response" && channel !== "log" && channel !== "export") ||
      !Array.isArray(fields)
    ) {
      throw new Error(error);
    }

    const group = `${channel} / ${audience}`;
    if (groups.has(group)) throw new Error(error);

    const names = new Set<string>();
    for (const field of fields) {
      if (typeof field !== "string" || field !== field.trim() || !fieldName.test(field)) {
        throw new Error(error);
      }
      names.add(field);
    }
    groups.set(group, names);
  }
  return groups;
}

function normalizeOrigin(label: string): string | undefined {
  try {
    return new URL(label).origin;
  } catch {
    return undefined;
  }
}

function readInventory(
  input: unknown,
  kind: "endpoint" | "origin",
  error: string,
): Inventory | undefined {
  if (input === undefined) return undefined;
  if (!Array.isArray(input)) throw new Error(error);

  const inventory: Inventory = new Map();
  const pattern = kind === "origin" ? originLabel : endpointLabel;
  for (const [index, item] of input.entries()) {
    if (typeof item !== "string" || item !== item.trim() || !pattern.test(item)) {
      throw new Error(error);
    }
    const label = kind === "origin" ? normalizeOrigin(item) : item;
    if (label === undefined) throw new Error(error);
    if (!inventory.has(label)) inventory.set(label, index + 1);
  }
  return inventory;
}

function fieldRows(
  policy: FieldGroups | undefined,
  observed: FieldGroups | undefined,
): ReviewRow[] {
  const rows: ReviewRow[] = [];
  if (observed) {
    for (const [group, names] of observed) {
      const control = `Field exposure (${group})`;
      const allowed = policy?.get(group);
      if (!allowed) {
        rows.push({ control, status: "not assessed", evidence: "No field policy for this group." });
        continue;
      }

      let unexpected: string[] | undefined;
      for (const name of names) {
        if (allowed.has(name)) continue;
        unexpected ??= [];
        unexpected.push(name);
      }
      if (unexpected) {
        rows.push({
          control,
          status: "fail",
          evidence: `Unapproved fields: ${unexpected.join(", ")}.`,
        });
      } else {
        rows.push({
          control,
          status: "pass",
          evidence: "No unapproved fields in the supplied observation.",
        });
      }
    }
  }
  if (policy) {
    for (const group of policy.keys()) {
      if (observed?.has(group)) continue;
      rows.push({
        control: `Field exposure (${group})`,
        status: "not assessed",
        evidence: "No field observation for this group.",
      });
    }
  }
  if (rows.length === 0) {
    rows.push({
      control: "Field exposure",
      status: "not assessed",
      evidence: "No field policy or observation groups supplied.",
    });
  }
  return rows;
}

function appendInventoryRows(
  rows: ReviewRow[],
  control: string,
  approved: Inventory | undefined,
  observed: Inventory | undefined,
): void {
  if (!approved || !observed) {
    const missing = approved ? "observed" : observed ? "approved" : "approved and observed";
    rows.push({ control, status: "not assessed", evidence: `Missing ${missing} inventory.` });
    return;
  }

  // Use input positions so a path or hostname is never copied into report evidence.
  for (const [label, position] of observed) {
    const match = approved.get(label);
    if (match === undefined) {
      rows.push({
        control,
        status: "fail",
        evidence: `Observed entry ${position} is not approved.`,
      });
    } else {
      rows.push({
        control,
        status: "pass",
        evidence: `Observed entry ${position} matches approved entry ${match}.`,
      });
    }
  }
  for (const [label, position] of approved) {
    if (observed.has(label)) continue;
    rows.push({
      control,
      status: "not assessed",
      evidence: `Approved entry ${position} was not observed.`,
    });
  }
  if (approved.size === 0 && observed.size === 0) {
    rows.push({ control, status: "pass", evidence: "Both supplied inventories are empty." });
  }
}

export function review(input: unknown): ReviewRow[] {
  const section =
    input === undefined ? undefined : readRecord(input, sectionKeys, "Invalid exposure section.");
  const rows = fieldRows(
    readFieldGroups(section?.fieldPolicy, "Invalid exposure field policy."),
    readFieldGroups(section?.observedFields, "Invalid exposure field observations."),
  );
  appendInventoryRows(
    rows,
    "Endpoint inventory",
    readInventory(section?.approvedEndpoints, "endpoint", "Invalid approved endpoint inventory."),
    readInventory(section?.observedEndpoints, "endpoint", "Invalid observed endpoint inventory."),
  );
  appendInventoryRows(
    rows,
    "Origin inventory",
    readInventory(section?.approvedOrigins, "origin", "Invalid approved origin inventory."),
    readInventory(section?.observedOrigins, "origin", "Invalid observed origin inventory."),
  );
  return rows;
}

export const example = {
  fieldPolicy: [
    { audience: "customer", channel: "response", fields: ["displayName"] },
    { audience: "support", channel: "log", fields: ["requestId"] },
    { audience: "analyst", channel: "export", fields: ["recordId"] },
  ],
  observedFields: [
    { audience: "customer", channel: "response", fields: ["displayName", "privateNote"] },
    { audience: "analyst", channel: "export", fields: ["recordId"] },
  ],
  approvedEndpoints: ["GET /v1/records/{id}"],
  observedEndpoints: ["GET /v1/records/{id}"],
  approvedOrigins: ["https://app.example.test"],
  observedOrigins: ["https://app.example.test", "https://preview.example.test"],
};
