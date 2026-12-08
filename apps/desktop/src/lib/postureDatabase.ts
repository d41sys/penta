import type { ReviewRow } from "./postureTypes";

const snapshotControls = [
  {
    field: "publiclyReachable",
    control: "PostgreSQL public reachability",
    expected: false,
    whenTrue: "The snapshot reports public reachability.",
    whenFalse: "The snapshot reports no public reachability.",
  },
  {
    field: "encryptedAtRest",
    control: "PostgreSQL encryption at rest",
    expected: true,
    whenTrue: "The snapshot reports encryption at rest.",
    whenFalse: "The snapshot reports no encryption at rest.",
  },
  {
    field: "encryptedInTransit",
    control: "PostgreSQL encryption in transit",
    expected: true,
    whenTrue: "The snapshot reports encryption in transit.",
    whenFalse: "The snapshot reports no encryption in transit.",
  },
  {
    field: "backupsEnabled",
    control: "PostgreSQL backups enabled",
    expected: true,
    whenTrue: "The snapshot reports that backups are enabled.",
    whenFalse: "The snapshot reports that backups are disabled.",
  },
  {
    field: "backupsEncrypted",
    control: "PostgreSQL backup encryption",
    expected: true,
    whenTrue: "The snapshot reports encrypted backups.",
    whenFalse: "The snapshot reports unencrypted backups.",
  },
];

const grantControl = "PostgreSQL effective grants";

type GrantKind = "public" | "granted" | "delegatable";
type GrantSet = ReadonlyMap<string, GrantKind>;

function readObject(
  input: unknown,
  field: string,
  reason = "must be an object.",
): object | undefined {
  if (input === undefined) return undefined;
  if (typeof input === "object" && input !== null) {
    const prototype: unknown = Object.getPrototypeOf(input);
    if (prototype === Object.prototype || prototype === null) return input;
  }
  throw new Error(`${field} ${reason}`);
}

function readField(input: object | undefined, field: string): unknown {
  return input && Object.hasOwn(input, field) ? Reflect.get(input, field) : undefined;
}

function readBoolean(input: unknown, field: string): boolean | undefined {
  if (input === undefined || typeof input === "boolean") return input;
  throw new Error(`database.snapshot.${field} must be a boolean.`);
}

function isNonblank(input: unknown): input is string {
  return typeof input === "string" && input.trim().length > 0;
}

function readGrants(input: unknown, field: string): GrantSet | undefined {
  if (input === undefined) return undefined;
  if (!Array.isArray(input)) throw new Error(`${field} must be an array.`);

  const entries: unknown[] = input;
  const grants = new Map<string, GrantKind>();
  for (const entry of entries) {
    const grant = readObject(entry, field, "must contain grant objects.");
    const grantee = readField(grant, "grantee");
    const object = readField(grant, "object");
    const privilege = readField(grant, "privilege");
    const grantOption = readField(grant, "grantOption");
    if (!isNonblank(grantee) || !isNonblank(object) || !isNonblank(privilege)) {
      throw new Error(`${field} grants require nonblank grantee, object, and privilege names.`);
    }
    if (grantOption !== undefined && typeof grantOption !== "boolean") {
      throw new Error(`${field} grantOption must be a boolean.`);
    }
    let kind: GrantKind = "granted";
    if (grantee === "PUBLIC") {
      if (grantOption) throw new Error(`${field} cannot grant delegation to PUBLIC.`);
      kind = "public";
    } else if (grantOption) {
      kind = "delegatable";
    }

    // Roles and object identifiers are case-sensitive; the privilege is a SQL keyword.
    const key = JSON.stringify([grantee, object, privilege.trim().toUpperCase()]);
    if (kind === "delegatable" || !grants.has(key)) grants.set(key, kind);
  }
  return grants;
}

function countUnmatched(grants: GrantSet, against: GrantSet) {
  let total = 0;
  let publicCount = 0;
  for (const [key, kind] of grants) {
    const other = against.get(key);
    if (other === undefined || (kind === "delegatable" && other !== "delegatable")) {
      total++;
      if (kind === "public") publicCount++;
    }
  }
  return { total, publicCount };
}

function reviewGrants(actual: GrantSet | undefined, expected: GrantSet | undefined): ReviewRow {
  if (actual === undefined || expected === undefined) {
    return {
      control: grantControl,
      status: "not assessed",
      evidence:
        actual === undefined && expected === undefined
          ? "Neither an effective grant snapshot nor an expected grant policy was provided."
          : actual === undefined
            ? "No effective grant snapshot was provided."
            : "No expected grant policy was provided.",
    };
  }

  const extra = countUnmatched(actual, expected);
  const missing = countUnmatched(expected, actual);
  if (extra.total === 0 && missing.total === 0) {
    return {
      control: grantControl,
      status: "pass",
      evidence: "Effective grants, including PUBLIC, match the expected policy.",
    };
  }

  let evidence = `Grant differences: ${extra.total} unexpected or stronger; ${missing.total} missing or weaker.`;
  if (extra.publicCount > 0 || missing.publicCount > 0) {
    evidence += ` PUBLIC: ${extra.publicCount} unexpected or stronger; ${missing.publicCount} missing or weaker.`;
  }
  return { control: grantControl, status: "fail", evidence };
}

export function review(input: unknown): ReviewRow[] {
  const section = readObject(input, "database");
  const snapshot = readObject(readField(section, "snapshot"), "database.snapshot");

  const rows = snapshotControls.map(
    ({ field, control, expected, whenTrue, whenFalse }): ReviewRow => {
      const reported = readBoolean(readField(snapshot, field), field);
      if (reported === undefined) {
        return {
          control,
          status: "not assessed",
          evidence: "The snapshot does not report this setting.",
        };
      }
      return {
        control,
        status: reported === expected ? "pass" : "fail",
        evidence: reported ? whenTrue : whenFalse,
      };
    },
  );
  // The export must include effective permissions, including inherited and PUBLIC grants.
  rows.push(
    reviewGrants(
      readGrants(readField(snapshot, "effectiveGrants"), "database.snapshot.effectiveGrants"),
      readGrants(readField(section, "expectedGrants"), "database.expectedGrants"),
    ),
  );
  return rows;
}

export const example = {
  snapshot: {
    publiclyReachable: false,
    encryptedAtRest: true,
    encryptedInTransit: true,
    backupsEnabled: true,
    backupsEncrypted: true,
    effectiveGrants: [{ grantee: "app_reader", object: "table app.orders", privilege: "SELECT" }],
  },
  expectedGrants: [{ grantee: "app_reader", object: "table app.orders", privilege: "SELECT" }],
};
