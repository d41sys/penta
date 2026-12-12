import { describe, expect, it } from "vitest";
import {
  formatProxyEndpoint,
  hostPatternError,
  isLoopbackBind,
  moveRule,
  parseHostList,
  parsePort,
  parseProxyEndpoint,
} from "./proxyListener";

describe("proxy listener helpers", () => {
  it("accepts ports 1-65535 only, as typed by the operator", () => {
    expect(parsePort(" 8443 ")).toBe(8443);
    expect(parsePort("65535")).toBe(65535);
    for (const bad of ["0", "65536", "", "44.3", "-1", "443x"]) {
      expect(parsePort(bad)).toBeNull();
    }
  });

  it("splits pasted pass-through lists and drops duplicates", () => {
    expect(parseHostList("Bank.test\n*.pay.test, bank.test  api.test:8443\n")).toEqual([
      "bank.test",
      "*.pay.test",
      "api.test:8443",
    ]);
  });

  it("accepts exact, wildcard, catch-all and ported patterns", () => {
    for (const ok of ["example.com", "*.example.com", "*", "host:8443", "[::1]:8080", "10.0.0.1"]) {
      expect(hostPatternError(ok)).toBeNull();
    }
    for (const bad of ["", "exa mple.com", "*.", "host:0", "host:99999", "[::1"]) {
      expect(hostPatternError(bad)).not.toBeNull();
    }
  });

  it("parses and formats proxy endpoints", () => {
    expect(parseProxyEndpoint("proxy.corp:3128")).toEqual({ host: "proxy.corp", port: 3128 });
    expect(parseProxyEndpoint("[fd00::1]:1080")).toEqual({ host: "fd00::1", port: 1080 });
    expect(parseProxyEndpoint("user@proxy:3128")).toBeNull();
    expect(parseProxyEndpoint("proxy.corp")).toBeNull();
    expect(formatProxyEndpoint({ proxy_host: "fd00::1", proxy_port: 1080 })).toBe("[fd00::1]:1080");
  });

  it("treats only loopback binds as local", () => {
    expect(isLoopbackBind("127.0.0.1")).toBe(true);
    expect(isLoopbackBind("::1")).toBe(true);
    expect(isLoopbackBind("0.0.0.0")).toBe(false);
    expect(isLoopbackBind("192.168.1.10")).toBe(false);
  });

  it("reorders rules and ignores moves past either end", () => {
    expect(moveRule(["a", "b", "c"], 2, -1)).toEqual(["a", "c", "b"]);
    expect(moveRule(["a", "b"], 0, -1)).toEqual(["a", "b"]);
  });
});
