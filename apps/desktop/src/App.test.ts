import { describe, expect, it } from "vitest";
import { STARTER_PLUGINS } from "./lib/ipc";
import {
  formatScopeBadge,
  requiresApprovalForPlugin,
  suggestPluginsForCapability,
} from "./lib/workspace";

describe("Penta Desktop workspace logic", () => {
  it("fails closed when scope is empty", () => {
    expect(formatScopeBadge([])).toBe("Scope: Locked (fail-closed)");
  });

  it("renders scoped hosts cleanly", () => {
    expect(formatScopeBadge(["127.0.0.1:3000"])).toBe("Scope: 127.0.0.1:3000");
  });

  it("starts with zero pre-installed scanners and gates intrusive plugins", () => {
    expect(STARTER_PLUGINS.every((p) => !p.installed)).toBe(true);
    const sqlmap = STARTER_PLUGINS.find((p) => p.id === "sqlmap");
    const httpx = STARTER_PLUGINS.find((p) => p.id === "httpx");
    expect(sqlmap).toBeDefined();
    expect(httpx).toBeDefined();
    if (sqlmap && httpx) {
      expect(requiresApprovalForPlugin(sqlmap)).toBe(true);
      expect(requiresApprovalForPlugin(httpx)).toBe(false);
    }
  });

  it("suggests only matching plugins by capability", () => {
    const matches = suggestPluginsForCapability(STARTER_PLUGINS, "sqli-test");
    expect(matches.map((m) => m.id)).toEqual(["sqlmap"]);
  });
});
