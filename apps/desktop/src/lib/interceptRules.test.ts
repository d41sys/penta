import { describe, expect, it } from "vitest";
import {
  describeRule,
  draftFromRule,
  EMPTY_RULE_DRAFT,
  heldClock,
  interceptSummary,
  moveRule,
  nextSelectedId,
  pathExtension,
  ruleFromDraft,
  STATIC_FILES_RULE_ID,
  steppedSelection,
  targetChangeError,
  withStaticFilesRule,
} from "./interceptRules";

describe("intercept rule drafts", () => {
  it("turns form text into a rule the proxy accepts and back", () => {
    const rule = ruleFromDraft(
      {
        ...EMPTY_RULE_DRAFT,
        action: "exclude",
        methods: "get, post",
        extensions: ".PNG css  .js",
        hasParams: "no",
        statusCodes: " ",
      },
      "r1",
    );
    expect(rule).toMatchObject({
      id: "r1",
      enabled: true,
      action: "exclude",
      methods: ["GET", "POST"],
      extensions: ["png", "css", "js"],
      has_params: false,
      host_regex: null,
      status_codes: null,
    });
    expect(ruleFromDraft(draftFromRule(rule), "r1")).toEqual(rule);
  });

  it("describes what a rule matches", () => {
    const rule = ruleFromDraft(
      { ...EMPTY_RULE_DRAFT, hostRegex: "^api\\.", statusCodes: "4xx", onlyInScope: true },
      "r",
    );
    expect(describeRule(rule)).toBe("host ~ ^api\\. · status 4xx · in scope");
    expect(describeRule(ruleFromDraft(EMPTY_RULE_DRAFT, "e"))).toBe("every message");
  });
});

describe("moveRule", () => {
  it("reorders within bounds and ignores moves past either end", () => {
    expect(moveRule(["a", "b", "c"], 2, -1)).toEqual(["a", "c", "b"]);
    expect(moveRule(["a", "b", "c"], 0, 2)).toEqual(["b", "c", "a"]);
    expect(moveRule(["a", "b"], 0, -1)).toEqual(["a", "b"]);
    expect(moveRule(["a", "b"], 1, 1)).toEqual(["a", "b"]);
  });
});

describe("pathExtension", () => {
  it("reads the last segment's extension without the query", () => {
    expect(pathExtension("/static/app.min.JS?v=3")).toBe("js");
    expect(pathExtension("/v1.2/users")).toBeNull();
    expect(pathExtension("/.env")).toBeNull();
    expect(pathExtension("/file.")).toBeNull();
  });
});

describe("default rules", () => {
  it("restores the static-files exclude rule on top only when it is missing", () => {
    const own = ruleFromDraft({ ...EMPTY_RULE_DRAFT, pathRegex: "^/api" }, "own");
    const restored = withStaticFilesRule([own]);
    expect(restored.map((r) => r.id)).toEqual([STATIC_FILES_RULE_ID, "own"]);
    expect(restored[0]).toMatchObject({ action: "exclude", enabled: true, applies_to: "both" });
    for (const ext of ["png", "js", "css", "woff2", "map", "mp4"]) {
      expect(restored[0]?.extensions).toContain(ext);
    }
    expect(withStaticFilesRule(restored)).toEqual(restored);
  });

  it("round-trips the request-was-intercepted condition", () => {
    const rule = ruleFromDraft(
      { ...EMPTY_RULE_DRAFT, appliesTo: "response", requestIntercepted: "yes" },
      "r",
    );
    expect(rule.request_intercepted).toBe(true);
    expect(draftFromRule(rule).requestIntercepted).toBe("yes");
    expect(describeRule(rule)).toBe("request was intercepted");
  });
});

describe("nextSelectedId", () => {
  it("keeps a held selection and moves to the next held message after forward or drop", () => {
    expect(nextSelectedId([1, 2, 3], [1, 2, 3], 2)).toBe(2);
    expect(nextSelectedId([1, 2, 3], [1, 3], 2)).toBe(3);
    expect(nextSelectedId([1, 2, 3], [1, 2], 3)).toBe(2);
    expect(nextSelectedId([1, 2, 3], [4], 2)).toBe(4);
    expect(nextSelectedId([], [5, 6], null)).toBe(5);
    expect(nextSelectedId([1], [], 1)).toBeNull();
  });
});

describe("targetChangeError", () => {
  const held = {
    scheme: "https",
    host: "shop.test:443",
    headers: [["Host", "shop.test"]] as [string, string][],
  };

  it("accepts the held target in any spelling", () => {
    expect(targetChangeError(held, { headers: held.headers })).toBeNull();
    expect(
      targetChangeError(held, { url: "https://SHOP.test/a", headers: [["Host", "shop.test:443"]] }),
    ).toBeNull();
    expect(targetChangeError(held, { headers: [] })).toBeNull();
  });

  it("refuses another host, port or scheme", () => {
    expect(targetChangeError(held, { url: "https://evil.test/a", headers: [] })).toContain(
      "evil.test",
    );
    expect(targetChangeError(held, { url: "http://shop.test/a", headers: [] })).not.toBeNull();
    expect(targetChangeError(held, { headers: [["host", "shop.test:8443"]] })).toContain(
      "Host: shop.test:8443",
    );
  });

  it("refuses a second Host line even when the held one is kept", () => {
    const doubled = (extra: string): [string, string][] => [
      ["Host", "shop.test"],
      ["Host", extra],
    ];
    expect(targetChangeError(held, { headers: doubled("evil.test") })).toContain("Host: evil.test");
    expect(targetChangeError(held, { headers: doubled("shop.test") })).not.toBeNull();
  });
});

describe("interceptSummary", () => {
  it("reports the master switch first, then the phases it holds", () => {
    const both = { requests: true, responses: true };
    expect(interceptSummary(false, both)).toBe("Intercept off");
    expect(interceptSummary(true, both)).toBe("Intercept on: requests + responses");
    expect(interceptSummary(true, { requests: false, responses: true })).toBe(
      "Intercept on: responses",
    );
    expect(interceptSummary(true, { requests: false, responses: false })).toBe(
      "Intercept on: only responses you ask for",
    );
  });
});

describe("steppedSelection", () => {
  it("moves through the held list with the arrow keys and stops at its ends", () => {
    const ids = [4, 7, 9];
    expect(steppedSelection(ids, 7, "ArrowDown")).toBe(9);
    expect(steppedSelection(ids, 9, "ArrowDown")).toBe(9);
    expect(steppedSelection(ids, 7, "ArrowUp")).toBe(4);
    expect(steppedSelection(ids, 4, "ArrowUp")).toBe(4);
    expect(steppedSelection(ids, 7, "Home")).toBe(4);
    expect(steppedSelection(ids, 4, "End")).toBe(9);
  });

  it("starts from an end when nothing is selected and ignores other keys", () => {
    expect(steppedSelection([4, 7], null, "ArrowDown")).toBe(4);
    expect(steppedSelection([4, 7], null, "ArrowUp")).toBe(7);
    expect(steppedSelection([4, 7], 4, "Enter")).toBeNull();
    expect(steppedSelection([], null, "ArrowDown")).toBeNull();
  });
});

describe("heldClock", () => {
  it("shows the local hold time as HH:MM:SS", () => {
    expect(heldClock(new Date(2026, 11, 11, 9, 5, 3).getTime())).toBe("09:05:03");
  });
});
