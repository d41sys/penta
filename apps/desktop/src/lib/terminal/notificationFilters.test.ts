import { describe, expect, it } from "vitest";
import { compileNotificationFilters } from "./notificationFilters";

const note = (title: string, body: string) => ({ title, body });

describe("compileNotificationFilters", () => {
  it("keeps everything with no rules", () => {
    expect(compileNotificationFilters([])(note("Build", "done"))).toBe(false);
  });

  it("drops every notification for `all`, in any case", () => {
    expect(compileNotificationFilters(["all"])(note("", "x"))).toBe(true);
    expect(compileNotificationFilters(["ALL"])(note("t", ""))).toBe(true);
  });

  it("matches bare text anywhere in the title or the body, ignoring case", () => {
    const drop = compileNotificationFilters(["build ok"]);
    expect(drop(note("CI: BUILD OK", "x"))).toBe(true);
    expect(drop(note("ci", "the build ok, 3s"))).toBe(true);
    expect(drop(note("ci", "build failed"))).toBe(false);
  });

  it("matches `title:` and `body:` rules against that field only", () => {
    const title = compileNotificationFilters(["title:deploy"]);
    expect(title(note("Deploy started", "x"))).toBe(true);
    expect(title(note("x", "deploy started"))).toBe(false);
    const body = compileNotificationFilters(["Body: npm"]);
    expect(body(note("x", "npm install finished"))).toBe(true);
    expect(body(note("npm", "x"))).toBe(false);
  });

  it("lets `*` stand for any run of characters, keeping the pieces in order", () => {
    const drop = compileNotificationFilters(["body:tests*passed"]);
    expect(drop(note("", "12 tests passed"))).toBe(true);
    expect(drop(note("", "tests passed"))).toBe(true);
    expect(drop(note("", "passed 12 tests"))).toBe(false);
    expect(compileNotificationFilters(["title:*"])(note("anything", ""))).toBe(true);
  });

  it("treats regex syntax as plain text", () => {
    const drop = compileNotificationFilters(["[warn", "body:a(b)+"]);
    expect(drop(note("[WARN] disk", ""))).toBe(true);
    expect(drop(note("", "call A(b)+ failed"))).toBe(true);
    expect(drop(note("warn", "abb"))).toBe(false);
  });

  it("cannot be made to backtrack by a program's notification text", () => {
    const hostile = `${"a".repeat(240)}!`;
    for (const rule of ["(a+)+$", "(a|a)+$", "*a*a*a*a*a*a*a*a*b"]) {
      expect(compileNotificationFilters([rule])(note(hostile, hostile))).toBe(false);
    }
  });

  it("ignores a prefix with no text", () => {
    expect(compileNotificationFilters(["title:", "body:  "])(note("t", "b"))).toBe(false);
  });

  it("drops a notification any one rule matches", () => {
    const drop = compileNotificationFilters(["title:lint", "tests*passed"]);
    expect(drop(note("lint", ""))).toBe(true);
    expect(drop(note("", "12 tests passed"))).toBe(true);
    expect(drop(note("build", "ok"))).toBe(false);
  });
});
