import { describe, expect, it } from "vitest";
import {
  describeRule,
  draftFromRule,
  EMPTY_RULE_DRAFT,
  moveRule,
  pathExtension,
  ruleFromDraft,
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
