import { describe, expect, it } from "vitest";
import { example, review } from "./postureIdentity";

const readReports = { role: "analyst", tenant: "team-a", resource: "reports", action: "read" };

function statuses(input: unknown) {
  return Object.fromEntries(review(input).map(({ control, status }) => [control, status]));
}

describe("identity posture review", () => {
  it("reports every control as not assessed when the section is absent", () => {
    expect(statuses(undefined)).toEqual({
      "Multi-factor authentication": "not assessed",
      "Session expiry": "not assessed",
      "Session invalidation on logout": "not assessed",
      "Session invalidation on revocation": "not assessed",
      "Permission matrix": "not assessed",
    });
  });

  it("accepts the downloadable example and reports matching controls", () => {
    expect(statuses(JSON.parse(JSON.stringify(example)))).toEqual({
      "Multi-factor authentication": "pass",
      "Session expiry": "pass",
      "Session invalidation on logout": "pass",
      "Session invalidation on revocation": "pass",
      "Permission matrix entry 1": "pass",
      "Permission matrix entry 2": "pass",
    });
  });

  it("does not infer session safeguards from missing evidence or policy", () => {
    expect(
      statuses({
        policy: { mfaRequired: true, invalidateOnRevocation: true },
        evidence: { sessionExpirySeconds: 300, revocationInvalidatedSession: true },
      }),
    ).toMatchObject({
      "Multi-factor authentication": "not assessed",
      "Session expiry": "not assessed",
      "Session invalidation on logout": "not assessed",
      "Session invalidation on revocation": "pass",
    });
  });

  it.each([901, "not enforced"])("fails broken controls with recorded expiry %s", (expiry) => {
    expect(
      statuses({
        policy: { ...example.policy, invalidateOnRevocation: false },
        evidence: {
          mfaEnforced: false,
          sessionExpirySeconds: expiry,
          logoutInvalidatedSession: false,
          revocationInvalidatedSession: true,
        },
      }),
    ).toMatchObject({
      "Multi-factor authentication": "fail",
      "Session expiry": "fail",
      "Session invalidation on logout": "fail",
      "Session invalidation on revocation": "fail",
    });
  });

  it("fails both unexpected grants and unexpected denials", () => {
    const otherTenant = { ...readReports, tenant: "team-b" };
    expect(
      review({
        permissionMatrix: [
          { ...otherTenant, decision: "deny" },
          { ...readReports, decision: "allow" },
        ],
        observedDecisions: [
          { ...readReports, decision: "deny" },
          { ...otherTenant, decision: "allow" },
        ],
      }),
    ).toEqual(
      expect.arrayContaining([
        {
          control: "Permission matrix entry 1",
          status: "fail",
          evidence: "Expected deny; recorded allow.",
        },
        {
          control: "Permission matrix entry 2",
          status: "fail",
          evidence: "Expected allow; recorded deny.",
        },
      ]),
    );
  });

  it.each([{ role: "admin" }, { tenant: "team-b" }, { resource: "accounts" }, { action: "write" }])(
    "requires an exact match when the scope differs by %o",
    (different) => {
      expect(
        statuses({
          permissionMatrix: [{ ...readReports, decision: "deny" }],
          observedDecisions: [{ ...readReports, ...different, decision: "allow" }],
        }),
      ).toMatchObject({
        "Permission matrix entry 1": "not assessed",
        "Observed decision 1": "not assessed",
      });
    },
  );

  it("keeps tuple boundaries when labels contain separator characters", () => {
    expect(
      statuses({
        permissionMatrix: [{ ...readReports, role: "a/b", tenant: "c", decision: "deny" }],
        observedDecisions: [{ ...readReports, role: "a", tenant: "b/c", decision: "allow" }],
      }),
    ).toMatchObject({
      "Permission matrix entry 1": "not assessed",
      "Observed decision 1": "not assessed",
    });
  });

  it("does not silently choose between conflicting policy entries", () => {
    expect(() =>
      review({
        permissionMatrix: [
          { ...readReports, decision: "allow" },
          { ...readReports, decision: "deny" },
        ],
      }),
    ).toThrow(/^Conflicting identity permission rules\.$/);
  });

  it("retains an observed policy violation even after a matching decision is recorded", () => {
    const allow = { ...readReports, decision: "allow" };
    const deny = { ...readReports, decision: "deny" };
    const results = review({
      permissionMatrix: [deny, deny],
      observedDecisions: [allow, deny, deny],
    });
    expect(results.filter(({ control }) => control.startsWith("Permission matrix entry"))).toEqual([
      {
        control: "Permission matrix entry 1",
        status: "fail",
        evidence: "Expected deny; both allow and deny recorded.",
      },
    ]);
  });

  it("refers to input positions without including raw strings in the report", () => {
    const rule = { ...readReports, resource: "synthetic-private-value", decision: "allow" };
    const output = review({ permissionMatrix: [rule], observedDecisions: [rule] });
    expect(output).toContainEqual({
      control: "Permission matrix entry 1",
      status: "pass",
      evidence: "Expected allow; recorded allow.",
    });
    expect(JSON.stringify(output)).not.toContain("synthetic-private-value");
  });

  it.each([
    { input: null, message: /^Identity must be an object\.$/ },
    { input: { policy: [] }, message: /^Identity policy must be an object\.$/ },
    {
      input: { evidence: { mfaEnforced: "synthetic-credential" } },
      message: /^Identity evidence mfaEnforced must be a boolean\.$/,
    },
    {
      input: { policy: { maxSessionAgeSeconds: 0 } },
      message:
        /^Identity policy maxSessionAgeSeconds must be a positive whole number of seconds\.$/,
    },
    {
      input: { observedDecisions: [{ ...readReports, decision: "synthetic-credential" }] },
      message: /^Invalid identity observed decision entry\.$/,
    },
    {
      input: { permissionMatrix: [{ ...readReports, tenant: " ", decision: "deny" }] },
      message: /^Invalid identity permission matrix entry\.$/,
    },
  ])("rejects malformed input with a safe error ($message)", ({ input, message }) => {
    expect(() => review(input)).toThrow(message);
  });
});
