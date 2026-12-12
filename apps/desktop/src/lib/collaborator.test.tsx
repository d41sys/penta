import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { CollaboratorPane } from "../components/CollaboratorPane";
import {
  type CollaboratorInteraction,
  type CollaboratorPayload,
  type CollaboratorStatus,
  callbackHeaders,
  collaboratorPayloadLines,
  copyFreshPayload,
  DEFAULT_COLLABORATOR_SETTINGS,
  dnsQueryType,
  filterInteractions,
  generatePayloadBatches,
  isDnsInteraction,
  isLoopbackAddress,
  networkCallbackUrl,
  normalizePublicBase,
  parsePort,
  payloadCount,
} from "./collaborator";

function hit(overrides: Partial<CollaboratorInteraction>): CollaboratorInteraction {
  return {
    id: 1,
    token: "root",
    label: "",
    method: "GET",
    path: "/",
    headers_json: "{}",
    body_preview: "",
    remote_addr: "127.0.0.1:50000",
    timestamp_ms: 0,
    matched_identifier: null,
    ...overrides,
  };
}

function status(overrides: Partial<CollaboratorStatus>): CollaboratorStatus {
  return {
    running: true,
    listen_addr: "0.0.0.0:8799",
    reachable_addr: "192.168.1.20:8799",
    network_exposed: true,
    hits_total: 0,
    settings: DEFAULT_COLLABORATOR_SETTINGS,
    payload_base: "http://192.168.1.20:8799/cb",
    dns: null,
    ...overrides,
  };
}

describe("collaborator helpers", () => {
  it("treats only loopback binds as local", () => {
    expect(isLoopbackAddress("127.0.0.1")).toBe(true);
    expect(isLoopbackAddress("[::1]")).toBe(true);
    expect(isLoopbackAddress("0.0.0.0")).toBe(false);
    expect(isLoopbackAddress("192.168.1.20")).toBe(false);
  });

  it("validates ports and clamps payload counts", () => {
    expect(parsePort("8799")).toBe(8799);
    expect(parsePort("0")).toBeNull();
    expect(parsePort("70000")).toBeNull();
    expect(parsePort("80a")).toBeNull();
    expect(payloadCount("5")).toBe(5);
    expect(payloadCount("")).toBe(1);
    expect(payloadCount("-3")).toBe(1);
    expect(payloadCount("1000")).toBe(100);
  });

  it("normalizes the public base URL like the native side", () => {
    expect(normalizePublicBase(" https://cb.example.test/ ")).toEqual({
      ok: true,
      value: "https://cb.example.test",
    });
    expect(normalizePublicBase("")).toEqual({ ok: true, value: "" });
    expect(normalizePublicBase("cb.example.test").ok).toBe(false);
    expect(normalizePublicBase("https://user@cb.example.test").ok).toBe(false);
    expect(normalizePublicBase("https://cb.example.test/?a=1").ok).toBe(false);
  });

  it("reads stored callback headers and tolerates bad JSON", () => {
    expect(callbackHeaders('{"host":"x.test","user-agent":"curl"}')).toEqual([
      ["host", "x.test"],
      ["user-agent", "curl"],
    ]);
    expect(callbackHeaders("not json")).toEqual([]);
  });

  it("filters interactions by identifier, path or body", () => {
    const list = [
      hit({ id: 1, matched_identifier: "abc123", path: "/cb/abc123" }),
      hit({ id: 2, path: "/cb/other", body_preview: "token=SECRET" }),
    ];
    expect(filterInteractions(list, "ABC").map((i) => i.id)).toEqual([1]);
    expect(filterInteractions(list, "secret").map((i) => i.id)).toEqual([2]);
    expect(filterInteractions(list, "  ")).toHaveLength(2);
  });

  it("shows the network URL only while exposed and running", () => {
    expect(networkCallbackUrl(status({}))).toBe("http://192.168.1.20:8799/cb/");
    expect(networkCallbackUrl(status({ network_exposed: false }))).toBeNull();
    expect(networkCallbackUrl(status({ running: false }))).toBeNull();
  });

  it("produces no payload outside the desktop app", async () => {
    await expect(copyFreshPayload()).resolves.toBeNull();
    await expect(generatePayloadBatches(250)).resolves.toBeNull();
  });

  it("reads the record type of DNS lookups", () => {
    const lookup = hit({ label: "dns", method: "DNS AAAA", headers_json: '{"qtype":"AAAA"}' });
    expect(isDnsInteraction(lookup)).toBe(true);
    expect(isDnsInteraction(hit({}))).toBe(false);
    expect(dnsQueryType(lookup)).toBe("AAAA");
    expect(dnsQueryType(hit({ label: "dns", method: "DNS TXT", headers_json: "" }))).toBe("TXT");
  });

  it("formats Intruder payload lines as URLs or DNS hosts", () => {
    const payloads: CollaboratorPayload[] = [
      { identifier: "a1", url: "http://h/cb/a1", dns_host: "a1.oast.test", created_at_ms: 0 },
      { identifier: "b2", url: "http://h/cb/b2", dns_host: null, created_at_ms: 0 },
    ];
    expect(collaboratorPayloadLines(payloads, "url", "", "")).toEqual([
      "http://h/cb/a1",
      "http://h/cb/b2",
    ]);
    expect(collaboratorPayloadLines(payloads, "dns", "nslookup ", ";")).toEqual([
      "nslookup a1.oast.test;",
    ]);
  });

  it("shows the catcher as unavailable in the browser preview", () => {
    const html = renderToStaticMarkup(<CollaboratorPane isTabActive />);
    expect(html).toContain("Collaborator unavailable");
    expect(html).not.toContain("running");
  });
});
