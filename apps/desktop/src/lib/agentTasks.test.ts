import { afterEach, describe, expect, it } from "vitest";
import {
  type AgentAttachment,
  applySlashSuggestion,
  buildAgentPrompt,
  offerAgentAttachment,
  parseAgentInput,
  reduceAgentStreams,
  registerAgentMessageAction,
  slashSuggestions,
  subscribeAgentAttachments,
} from "./agentTasks";
import { type MessageSelection, messageActionsFor, runMessageAction } from "./messageActions";
import type { RawRequest } from "./rawHttp";

const SKILLS = ["sqli", "idor"];

describe("parseAgentInput", () => {
  it("uses the goal as the prompt when only /goal is given", () => {
    expect(parseAgentInput("/goal find an admin takeover", SKILLS)).toEqual({
      text: "find an admin takeover",
      skills: [],
      goal: "find an admin takeover",
    });
  });

  it("reads a skill followed by prompt text", () => {
    expect(parseAgentInput("/sqli test the search endpoint", SKILLS)).toEqual({
      text: "test the search endpoint",
      skills: ["sqli"],
      goal: null,
    });
  });

  it("collects several skills once each", () => {
    expect(parseAgentInput("/sqli /idor /sqli check orders", SKILLS)).toEqual({
      text: "check orders",
      skills: ["sqli", "idor"],
      goal: null,
    });
  });

  it("names an unknown command in the error", () => {
    const parsed = parseAgentInput("/xss look at comments", SKILLS);
    expect(parsed.error).toContain("/xss");
  });

  it("lists commands and skills for /help", () => {
    const parsed = parseAgentInput("/help", SKILLS);
    expect(parsed.error).toContain("/goal");
    expect(parsed.error).toContain("sqli, idor");
  });

  it("takes the goal from its line and keeps following lines as the prompt", () => {
    expect(
      parseAgentInput(
        "/idor /goal read another user's invoice\nStart with /api/invoices.\nUse role B.",
        SKILLS,
      ),
    ).toEqual({
      text: "Start with /api/invoices.\nUse role B.",
      skills: ["idor"],
      goal: "read another user's invoice",
    });
  });

  it("treats a path at the start as prompt text", () => {
    expect(parseAgentInput("/api/users leaks emails", SKILLS)).toEqual({
      text: "/api/users leaks emails",
      skills: [],
      goal: null,
    });
  });

  it("rejects /goal without an objective", () => {
    expect(parseAgentInput("/goal\nbody", SKILLS).error).toBeDefined();
  });
});

describe("slash suggestions", () => {
  const skills = [
    { id: "sqli", name: "SQL injection" },
    { id: "idor", name: "Object access" },
  ];

  it("suggests matching commands while a command is typed", () => {
    expect(slashSuggestions("/sqli /i", skills).map((s) => s.command)).toEqual(["/idor"]);
    expect(slashSuggestions("/", skills).map((s) => s.command)).toEqual([
      "/goal",
      "/help",
      "/sqli",
      "/idor",
    ]);
  });

  it("stays quiet inside prompt text", () => {
    expect(slashSuggestions("check /i", skills)).toEqual([]);
    expect(slashSuggestions("/goal reach /i", skills)).toEqual([]);
  });

  it("replaces the partial command", () => {
    expect(applySlashSuggestion("/sqli /i", "/idor")).toBe("/sqli /idor ");
  });
});

describe("attachment hand-off", () => {
  const disposers: (() => void)[] = [];
  afterEach(() => {
    for (const dispose of disposers.splice(0)) dispose();
  });

  it("keeps attachments offered before the panel subscribes", () => {
    offerAgentAttachment({ kind: "finding", id: "F-1", label: "SQLi" });
    offerAgentAttachment({ kind: "finding", id: "F-1", label: "SQLi" });
    offerAgentAttachment({ kind: "traffic", id: 7, label: "#7 GET /" });
    const got: AgentAttachment[] = [];
    disposers.push(subscribeAgentAttachments((att) => got.push(att)));
    expect(got).toEqual([
      { kind: "finding", id: "F-1", label: "SQLi" },
      { kind: "traffic", id: 7, label: "#7 GET /" },
    ]);
    const again: AgentAttachment[] = [];
    disposers.push(subscribeAgentAttachments((att) => again.push(att)));
    expect(again).toEqual([]);
  });

  it("delivers attachments offered after subscribing", () => {
    const got: AgentAttachment[] = [];
    disposers.push(subscribeAgentAttachments((att) => got.push(att)));
    offerAgentAttachment({ kind: "raw", request: "GET / HTTP/1.1", label: "GET /" });
    expect(got).toEqual([{ kind: "raw", request: "GET / HTTP/1.1", label: "GET /" }]);
  });

  it("splits attachments into prompt fields", () => {
    const prompt = buildAgentPrompt({ text: "go", skills: ["sqli"], goal: null }, [
      { kind: "traffic", id: 3, label: "" },
      { kind: "finding", id: "F-2", label: "" },
      { kind: "raw", request: "GET /x HTTP/1.1", label: "" },
    ]);
    expect(prompt).toEqual({
      text: "go",
      skills: ["sqli"],
      goal: null,
      trafficIds: [3],
      findingIds: ["F-2"],
      rawRequests: ["GET /x HTTP/1.1"],
    });
  });
});

describe("Send to agent message action", () => {
  it("accepts traffic and raw requests, not responses or analysis-only selections", () => {
    const dispose = registerAgentMessageAction(() => {});
    const has = (selection: MessageSelection) =>
      messageActionsFor(selection).some((action) => action.id === "agent");
    const raw = {
      kind: "raw" as const,
      request: { method: "GET", url: "http://a/", headers: [], body: "" },
    };
    expect(has({ ref: { kind: "traffic", id: 1 }, side: "request" })).toBe(true);
    expect(has({ ref: raw, side: "request" })).toBe(true);
    expect(has({ ref: raw, side: "response" })).toBe(false);
    expect(has({ ref: { kind: "intercept", id: 1 }, side: "request" })).toBe(false);
    expect(has({ ref: { kind: "traffic", id: 1 }, side: "request", analysisOnly: true })).toBe(
      false,
    );
    dispose();
  });

  it("attaches a raw request as HTTP text and opens the panel", async () => {
    let opened = 0;
    const dispose = registerAgentMessageAction(() => {
      opened += 1;
    });
    const got: AgentAttachment[] = [];
    const unsubscribe = subscribeAgentAttachments((att) => got.push(att));
    const request: RawRequest = {
      method: "POST",
      url: "https://shop.test/api/cart?x=1",
      headers: [["Content-Type", "application/json"]],
      body: '{"id":1}',
    };
    await runMessageAction("agent", { ref: { kind: "raw", request }, side: "request" });
    expect(opened).toBe(1);
    expect(got).toHaveLength(1);
    const att = got[0];
    expect(att?.kind).toBe("raw");
    if (att?.kind === "raw") {
      expect(att.request.startsWith("POST /api/cart?x=1 HTTP/1.1")).toBe(true);
      expect(att.request).toContain("Host: shop.test");
      expect(att.request).toContain('{"id":1}');
      expect(att.label).toBe("POST https://shop.test/api/cart?x=1");
    }
    unsubscribe();
    dispose();
  });
});

describe("reduceAgentStreams", () => {
  it("appends deltas per task and drops them when settled", () => {
    let state = reduceAgentStreams({}, { kind: "delta", taskId: 1, text: "Checking " });
    state = reduceAgentStreams(state, { kind: "delta", taskId: 2, text: "Other" });
    state = reduceAgentStreams(state, { kind: "delta", taskId: 1, text: "the login form" });
    expect(state[1]).toBe("Checking the login form");
    expect(reduceAgentStreams(state, { kind: "changed", taskId: 1 })).toBe(state);
    state = reduceAgentStreams(state, { kind: "settled", taskId: 1 });
    expect(state).toEqual({ 2: "Other" });
  });
});
