import { describe, expect, it } from "vitest";
import { example, review } from "./postureDatabase";

const grantControl = "PostgreSQL effective grants";
const readerGrant = { grantee: "reader", object: "table app.items", privilege: "SELECT" };
const publicGrant = { grantee: "PUBLIC", object: "database example", privilege: "CONNECT" };

function assessGrants(effectiveGrants: unknown, expectedGrants: unknown) {
  return review({ snapshot: { effectiveGrants }, expectedGrants }).find(
    (row) => row.control === grantControl,
  );
}

function statuses(section: unknown) {
  return Object.fromEntries(review(section).map(({ control, status }) => [control, status]));
}

describe("PostgreSQL posture review", () => {
  it("does not infer controls from a missing section", () => {
    expect(statuses(undefined)).toEqual({
      "PostgreSQL public reachability": "not assessed",
      "PostgreSQL encryption at rest": "not assessed",
      "PostgreSQL encryption in transit": "not assessed",
      "PostgreSQL backups enabled": "not assessed",
      "PostgreSQL backup encryption": "not assessed",
      [grantControl]: "not assessed",
    });
  });

  it("distinguishes omitted settings from explicitly reported negative settings", () => {
    const settings = statuses({
      snapshot: {
        publiclyReachable: false,
        encryptedAtRest: false,
        backupsEnabled: false,
        backupsEncrypted: false,
      },
    });
    expect(settings).toMatchObject({
      "PostgreSQL public reachability": "pass",
      "PostgreSQL encryption at rest": "fail",
      "PostgreSQL encryption in transit": "not assessed",
      "PostgreSQL backups enabled": "fail",
      "PostgreSQL backup encryption": "fail",
    });
    expect(
      statuses({ snapshot: { publiclyReachable: true, encryptedInTransit: false } }),
    ).toMatchObject({
      "PostgreSQL public reachability": "fail",
      "PostgreSQL encryption in transit": "fail",
    });
  });

  it("accepts the downloadable example after a JSON round trip", () => {
    const rows = review(JSON.parse(JSON.stringify(example)));
    expect(new Set(rows.map(({ status }) => status))).toEqual(new Set(["pass"]));
  });

  it("distinguishes absent grant evidence or policy from explicitly empty arrays", () => {
    expect(assessGrants(undefined, [])?.status).toBe("not assessed");
    expect(assessGrants([], undefined)?.status).toBe("not assessed");
    expect(assessGrants([], [])?.status).toBe("pass");
    expect(assessGrants([], [readerGrant])).toMatchObject({
      status: "fail",
      evidence: expect.stringContaining("1 missing or weaker"),
    });
    expect(assessGrants([readerGrant], [])).toMatchObject({
      status: "fail",
      evidence: expect.stringContaining("1 unexpected or stronger"),
    });
  });

  it("includes PUBLIC in matching and mismatched grants without echoing input names", () => {
    expect(
      assessGrants([publicGrant, readerGrant, readerGrant], [readerGrant, publicGrant])?.status,
    ).toBe("pass");
    const row = assessGrants([publicGrant], [readerGrant]);
    expect(row).toMatchObject({
      status: "fail",
      evidence: expect.stringContaining("PUBLIC: 1 unexpected or stronger"),
    });
    expect(row?.evidence).toContain("1 missing or weaker");
    expect(row?.evidence).not.toContain(publicGrant.object);
    expect(assessGrants([readerGrant], [readerGrant, publicGrant])?.evidence).toContain(
      "PUBLIC: 0 unexpected or stronger; 1 missing or weaker",
    );
  });

  it("flags extra delegation and preserves case-sensitive identifier differences", () => {
    const delegated = { ...readerGrant, grantOption: true };
    expect(assessGrants([readerGrant, delegated], [readerGrant])).toMatchObject({
      status: "fail",
      evidence: expect.stringContaining("1 unexpected or stronger"),
    });
    expect(assessGrants([readerGrant], [delegated])).toMatchObject({
      status: "fail",
      evidence: expect.stringContaining("1 missing or weaker"),
    });
    expect(assessGrants([readerGrant], [{ ...readerGrant, privilege: "select" }])?.status).toBe(
      "pass",
    );
    expect(assessGrants([readerGrant], [{ ...readerGrant, grantee: "Reader" }])?.status).toBe(
      "fail",
    );
    expect(
      assessGrants([readerGrant], [{ ...readerGrant, object: "table app.other" }])?.status,
    ).toBe("fail");
    expect(assessGrants([readerGrant], [{ ...readerGrant, privilege: "INSERT" }])?.status).toBe(
      "fail",
    );
  });

  it.each<[unknown, string]>([
    [null, "database must be an object."],
    [{ snapshot: [] }, "database.snapshot must be an object."],
    [
      { snapshot: { encryptedAtRest: "secret" } },
      "database.snapshot.encryptedAtRest must be a boolean.",
    ],
    [
      { snapshot: { effectiveGrants: null } },
      "database.snapshot.effectiveGrants must be an array.",
    ],
    [{ expectedGrants: "secret" }, "database.expectedGrants must be an array."],
    [{ expectedGrants: ["secret"] }, "database.expectedGrants must contain grant objects."],
    [
      { expectedGrants: [{ ...readerGrant, privilege: " " }] },
      "database.expectedGrants grants require nonblank grantee, object, and privilege names.",
    ],
    [
      { expectedGrants: [{ ...readerGrant, grantOption: "secret" }] },
      "database.expectedGrants grantOption must be a boolean.",
    ],
    [
      { expectedGrants: [{ ...publicGrant, grantOption: true }] },
      "database.expectedGrants cannot grant delegation to PUBLIC.",
    ],
  ])("rejects malformed evidence without echoing values (%#)", (section, message) => {
    expect(() => review(section)).toThrow(new Error(message));
  });
});
