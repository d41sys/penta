import type { ReviewRow } from "./postureTypes";

type Decision = "allow" | "deny";
type DecisionEntry = { decision: Decision | "both"; position: number };

function optionalRecord(input: unknown, error: string): Record<string, unknown> | undefined {
  if (input === undefined) return undefined;
  if (typeof input !== "object" || input === null || Array.isArray(input)) throw new Error(error);
  const prototype: unknown = Object.getPrototypeOf(input);
  if (prototype !== Object.prototype && prototype !== null) throw new Error(error);
  return input as Record<string, unknown>;
}

function optionalBoolean(value: unknown, field: string): boolean | undefined {
  if (value === undefined || typeof value === "boolean") return value;
  throw new Error(`${field} must be a boolean.`);
}

function optionalSeconds(value: unknown, field: string): number | undefined {
  if (value === undefined) return undefined;
  if (typeof value === "number" && Number.isSafeInteger(value) && value > 0) return value;
  throw new Error(`${field} must be a positive whole number of seconds.`);
}

function isName(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function indexDecisions(input: unknown, error: string): Map<string, DecisionEntry> {
  const entries = new Map<string, DecisionEntry>();
  if (input === undefined) return entries;
  if (!Array.isArray(input)) throw new Error(error);

  for (const [index, raw] of input.entries()) {
    const row = optionalRecord(raw, error);
    if (!row) throw new Error(error);
    const { role, tenant, resource, action, decision } = row;
    if (
      !isName(role) ||
      !isName(tenant) ||
      !isName(resource) ||
      !isName(action) ||
      (decision !== "allow" && decision !== "deny")
    ) {
      throw new Error(error);
    }
    const key = JSON.stringify([role, tenant, resource, action]);
    const existing = entries.get(key);
    if (!existing) entries.set(key, { decision, position: index + 1 });
    else if (existing.decision !== decision) existing.decision = "both";
  }
  return entries;
}

function enforcementRow(
  control: string,
  required: boolean | undefined,
  enforced: boolean | undefined,
): ReviewRow {
  if (required === undefined || enforced === undefined) {
    return {
      control,
      status: "not assessed",
      evidence:
        enforced === undefined ? "No enforcement evidence supplied." : "No policy supplied.",
    };
  }
  return {
    control,
    status: required && enforced ? "pass" : "fail",
    evidence: `Policy ${required ? "requires" : "does not require"} this safeguard; recorded evidence shows it was ${enforced ? "enforced" : "not enforced"}.`,
  };
}

function expiryRow(
  maxAge: number | undefined,
  expiry: number | "not enforced" | undefined,
): ReviewRow {
  const control = "Session expiry";
  if (maxAge === undefined || expiry === undefined) {
    return {
      control,
      status: "not assessed",
      evidence:
        expiry === undefined ? "No expiry evidence supplied." : "No maximum session age supplied.",
    };
  }
  return {
    control,
    status: typeof expiry === "number" && expiry <= maxAge ? "pass" : "fail",
    evidence: `Policy maximum: ${maxAge} seconds; recorded expiry: ${typeof expiry === "number" ? `${expiry} seconds` : expiry}.`,
  };
}

function describeDecision(decision: DecisionEntry["decision"] | undefined): string {
  if (decision === undefined) return "no matching decision recorded";
  if (decision === "both") return "both allow and deny recorded";
  return `recorded ${decision}`;
}

function appendPermissionRows(rows: ReviewRow[], matrix: unknown, observed: unknown): void {
  const rules = indexDecisions(matrix, "Invalid identity permission matrix entry.");
  const decisions = indexDecisions(observed, "Invalid identity observed decision entry.");
  if (rules.size === 0 && decisions.size === 0) {
    rows.push({
      control: "Permission matrix",
      status: "not assessed",
      evidence: "No permission rules or recorded decisions supplied.",
    });
    return;
  }

  for (const [key, { decision: expected, position }] of rules) {
    if (expected === "both") throw new Error("Conflicting identity permission rules.");
    const actual = decisions.get(key)?.decision;
    let status: ReviewRow["status"] = "not assessed";
    if (actual !== undefined) status = actual === expected ? "pass" : "fail";
    rows.push({
      control: `Permission matrix entry ${position}`,
      status,
      evidence: `Expected ${expected}; ${describeDecision(actual)}.`,
    });
    decisions.delete(key);
  }
  for (const { decision, position } of decisions.values()) {
    rows.push({
      control: `Observed decision ${position}`,
      status: "not assessed",
      evidence: `No matching permission rule; ${describeDecision(decision)}.`,
    });
  }
}

export function review(input: unknown): ReviewRow[] {
  const section = optionalRecord(input, "Identity must be an object.");
  const policy = optionalRecord(section?.policy, "Identity policy must be an object.");
  const evidence = optionalRecord(section?.evidence, "Identity evidence must be an object.");
  const expiry = evidence?.sessionExpirySeconds;
  const rows: ReviewRow[] = [
    enforcementRow(
      "Multi-factor authentication",
      optionalBoolean(policy?.mfaRequired, "Identity policy mfaRequired"),
      optionalBoolean(evidence?.mfaEnforced, "Identity evidence mfaEnforced"),
    ),
    expiryRow(
      optionalSeconds(policy?.maxSessionAgeSeconds, "Identity policy maxSessionAgeSeconds"),
      expiry === "not enforced"
        ? expiry
        : optionalSeconds(expiry, "Identity evidence sessionExpirySeconds"),
    ),
    enforcementRow(
      "Session invalidation on logout",
      optionalBoolean(policy?.invalidateOnLogout, "Identity policy invalidateOnLogout"),
      optionalBoolean(
        evidence?.logoutInvalidatedSession,
        "Identity evidence logoutInvalidatedSession",
      ),
    ),
    enforcementRow(
      "Session invalidation on revocation",
      optionalBoolean(policy?.invalidateOnRevocation, "Identity policy invalidateOnRevocation"),
      optionalBoolean(
        evidence?.revocationInvalidatedSession,
        "Identity evidence revocationInvalidatedSession",
      ),
    ),
  ];
  appendPermissionRows(rows, section?.permissionMatrix, section?.observedDecisions);
  return rows;
}

export const example = {
  policy: {
    mfaRequired: true,
    maxSessionAgeSeconds: 900,
    invalidateOnLogout: true,
    invalidateOnRevocation: true,
  },
  evidence: {
    mfaEnforced: true,
    sessionExpirySeconds: 900,
    logoutInvalidatedSession: true,
    revocationInvalidatedSession: true,
  },
  permissionMatrix: [
    { role: "analyst", tenant: "demo-a", resource: "reports", action: "read", decision: "allow" },
    { role: "analyst", tenant: "demo-b", resource: "reports", action: "read", decision: "deny" },
  ],
  observedDecisions: [
    { role: "analyst", tenant: "demo-a", resource: "reports", action: "read", decision: "allow" },
    { role: "analyst", tenant: "demo-b", resource: "reports", action: "read", decision: "deny" },
  ],
};
