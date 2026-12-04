import { describe, expect, it } from "vitest";
import { formatScopeBadge } from "./App";

describe("formatScopeBadge", () => {
  it("fails closed when scope is empty", () => {
    expect(formatScopeBadge([])).toBe("Scope: Locked (fail-closed)");
  });

  it("renders scoped hosts cleanly", () => {
    expect(formatScopeBadge(["127.0.0.1:3000"])).toBe("Scope: 127.0.0.1:3000");
  });
});
