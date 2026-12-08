import { describe, expect, it } from "vitest";
import { validateRewriteVariables } from "./rewriteVariables";

const one = (name: string, value = "v") => validateRewriteVariables([{ name, value }]);

describe("validateRewriteVariables", () => {
  it("accepts valid names and returns the map to save", () => {
    expect(
      validateRewriteVariables([
        { name: "api_key2", value: "secret" },
        { name: "_tenant", value: "" },
      ]),
    ).toEqual({ ok: true, variables: { api_key2: "secret", _tenant: "" } });
  });

  it("rejects names the proxy would reject", () => {
    for (const name of ["", "2x", "a-b", "x y", "é", "a".repeat(65)]) {
      expect(one(name).ok, name).toBe(false);
    }
    expect(one("a".repeat(64)).ok).toBe(true);
  });

  it("rejects built-in names and duplicates", () => {
    expect(one("uuid")).toEqual({ ok: false, error: "'uuid' is a built-in variable" });
    expect(
      validateRewriteVariables([
        { name: "token", value: "a" },
        { name: "token", value: "b" },
      ]).ok,
    ).toBe(false);
  });

  it("limits value bytes and variable count", () => {
    expect(one("big", "a".repeat(8192)).ok).toBe(true);
    // 4097 two-byte characters exceed 8 KiB though the string is shorter.
    expect(one("big", "é".repeat(4097)).ok).toBe(false);
    const rows = Array.from({ length: 201 }, (_, i) => ({ name: `v${i}`, value: "" }));
    expect(validateRewriteVariables(rows).ok).toBe(false);
    expect(validateRewriteVariables(rows.slice(0, 200)).ok).toBe(true);
  });
});
