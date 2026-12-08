import { describe, expect, it } from "vitest";
import { review } from "./postureExposure";

const fieldPolicy = [
  { audience: "customer", channel: "response", fields: ["profile.name"] },
  { audience: "customer", channel: "log", fields: [] },
  { audience: "support", channel: "log", fields: ["profile.name"] },
  { audience: "analyst", channel: "export", fields: ["recordId"] },
];

describe("offline exposure review", () => {
  it("checks field names against the exact audience and channel", () => {
    const rows = review({
      fieldPolicy,
      observedFields: [
        { audience: "customer", channel: "response", fields: ["profile.name", "profile.email"] },
        { audience: "customer", channel: "log", fields: ["profile.name"] },
        { audience: "support", channel: "log", fields: ["profile.name"] },
        { audience: "analyst", channel: "export", fields: [] },
      ],
    }).filter((row) => row.control.startsWith("Field exposure"));

    expect(rows).toEqual([
      {
        control: "Field exposure (response / customer)",
        status: "fail",
        evidence: "Unapproved fields: profile.email.",
      },
      {
        control: "Field exposure (log / customer)",
        status: "fail",
        evidence: "Unapproved fields: profile.name.",
      },
      expect.objectContaining({ control: "Field exposure (log / support)", status: "pass" }),
      expect.objectContaining({ control: "Field exposure (export / analyst)", status: "pass" }),
    ]);
  });

  it("distinguishes an omitted section and unmatched field groups from explicit observations", () => {
    expect(review(undefined).map(({ control, status }) => [control, status])).toEqual([
      ["Field exposure", "not assessed"],
      ["Endpoint inventory", "not assessed"],
      ["Origin inventory", "not assessed"],
    ]);

    const rows = review({
      fieldPolicy: [{ audience: "customer", channel: "response", fields: [] }],
      observedFields: [{ audience: "customer", channel: "export", fields: ["recordId"] }],
    }).filter((row) => row.control.startsWith("Field exposure"));

    expect(rows).toEqual([
      {
        control: "Field exposure (export / customer)",
        status: "not assessed",
        evidence: "No field policy for this group.",
      },
      {
        control: "Field exposure (response / customer)",
        status: "not assessed",
        evidence: "No field observation for this group.",
      },
    ]);
  });

  it("reports matching inventory entries, mismatches, and approvals that were not observed", () => {
    const rows = review({
      approvedEndpoints: ["GET /v1/users/{id}", "GET /v1/health"],
      observedEndpoints: ["GET /v1/users/{id}", "POST /v1/users/{id}", "GET /private-path-marker"],
      approvedOrigins: ["https://APP.example.test:443/"],
      observedOrigins: ["https://app.example.test", "http://app.example.test"],
    }).filter((row) => row.control.endsWith("inventory"));

    expect(rows.map(({ control, status }) => [control, status])).toEqual([
      ["Endpoint inventory", "pass"],
      ["Endpoint inventory", "fail"],
      ["Endpoint inventory", "fail"],
      ["Endpoint inventory", "not assessed"],
      ["Origin inventory", "pass"],
      ["Origin inventory", "fail"],
    ]);
    expect(rows[2]?.evidence).toContain("Observed entry 3");
    expect(JSON.stringify(rows)).not.toContain("private-path-marker");
  });

  it("does not confuse an omitted inventory with an explicit empty allowlist", () => {
    const rows = review({
      approvedEndpoints: [],
      observedEndpoints: ["GET /v1/records"],
      observedOrigins: ["https://app.example.test"],
    });
    expect(rows).toContainEqual(
      expect.objectContaining({ control: "Endpoint inventory", status: "fail" }),
    );
    expect(rows).toContainEqual(
      expect.objectContaining({ control: "Origin inventory", status: "not assessed" }),
    );
    expect(review({ approvedOrigins: [], observedOrigins: [] })).toContainEqual(
      expect.objectContaining({ control: "Origin inventory", status: "pass" }),
    );
  });

  it.each([
    ["section shape", null, "Invalid exposure section."],
    [
      "field values",
      {
        observedFields: [{ audience: "customer", channel: "response", fields: { pin: "secret" } }],
      },
      "Invalid exposure field observations.",
    ],
    [
      "unknown field group keys",
      {
        observedFields: [
          { audience: "customer", channel: "response", fields: [], value: "secret" },
        ],
      },
      "Invalid exposure field observations.",
    ],
    [
      "duplicate policy groups",
      { fieldPolicy: [...fieldPolicy, { audience: "customer", channel: "log", fields: ["pin"] }] },
      "Invalid exposure field policy.",
    ],
    [
      "endpoint query strings",
      { observedEndpoints: ["GET /v1/records?token=secret"] },
      "Invalid observed endpoint inventory.",
    ],
    [
      "origin credentials",
      { approvedOrigins: ["https://user:secret@app.example.test"] },
      "Invalid approved origin inventory.",
    ],
  ] as const)("rejects %s without echoing input", (_case, input, message) => {
    expect(() => review(input)).toThrow(new Error(message));
  });
});
