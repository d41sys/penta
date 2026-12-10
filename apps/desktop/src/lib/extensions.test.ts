import { describe, expect, it } from "vitest";
import { benchDraftFrom, isActiveTemplate, wireRequestFromDraft } from "./extensions";

describe("isActiveTemplate", () => {
  it("detects a top-level active section", () => {
    expect(isActiveTemplate("id: x\nactive:\n  scope: request\nmatchers: []\n")).toBe(true);
  });

  it("ignores passive templates and nested or quoted mentions", () => {
    expect(isActiveTemplate("id: x\nmatchers:\n  - type: word\n    words: [active]\n")).toBe(false);
    expect(isActiveTemplate("id: x\nmeta:\n  active: true\n")).toBe(false);
    expect(isActiveTemplate("description: not active: really\n")).toBe(false);
  });
});

describe("wireRequestFromDraft", () => {
  it("joins an origin-form request line with the target origin", () => {
    expect(
      wireRequestFromDraft({
        raw: "POST /login?x=1 HTTP/1.1\nHost: ignored.test\nContent-Type: text/plain\n\nhi",
        target: "https://app.test:8443/",
      }),
    ).toEqual({
      method: "POST",
      url: "https://app.test:8443/login?x=1",
      headers: [
        ["Host", "ignored.test"],
        ["Content-Type", "text/plain"],
      ],
      bodyB64: btoa("hi"),
    });
  });

  it("uses an absolute request line as-is", () => {
    expect(wireRequestFromDraft({ raw: "GET http://a.test/p HTTP/1.1\n\n", target: "" }).url).toBe(
      "http://a.test/p",
    );
  });

  it("falls back to the Host header when the target is blank", () => {
    expect(
      wireRequestFromDraft({ raw: "GET /p HTTP/1.1\nHost: a.test:443\n\n", target: " " }).url,
    ).toBe("https://a.test/p");
  });

  it("rejects a target that is not a bare origin", () => {
    expect(() =>
      wireRequestFromDraft({ raw: "GET /p HTTP/1.1\n\n", target: "https://a.test/base" }),
    ).toThrow(/target origin/);
  });
});

describe("benchDraftFrom", () => {
  it("round-trips through wireRequestFromDraft", () => {
    const draft = benchDraftFrom({
      method: "PUT",
      url: "https://a.test/items/1?v=2",
      headers: [["X-Test", "1"]],
      body: "{}",
    });
    expect(draft && wireRequestFromDraft(draft)).toEqual({
      method: "PUT",
      url: "https://a.test/items/1?v=2",
      headers: [
        ["Host", "a.test"],
        ["X-Test", "1"],
      ],
      bodyB64: btoa("{}"),
    });
  });

  it("returns null for a non-HTTP URL", () => {
    expect(benchDraftFrom({ method: "GET", url: "ftp://a.test/", headers: [], body: "" })).toBe(
      null,
    );
  });
});
