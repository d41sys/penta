import { invoke } from "@tauri-apps/api/core";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  type AuthzResult,
  type AuthzVariant,
  defaultAuthzSettings,
  filterResults,
  formatHeaderLines,
  formFromSettings,
  identityColumns,
  parseHeaderLines,
  registerAuthzMessageAction,
  settingsFromForm,
  verdictCounts,
  worstVerdict,
} from "./authz";
import { type MessageSelection, messageActionsFor, runMessageAction } from "./messageActions";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));

afterEach(() => {
  vi.resetAllMocks();
  vi.unstubAllGlobals();
});

function variant(identity: string, verdict: AuthzVariant["verdict"]): AuthzVariant {
  return { identity, status: 200, length: 10, similarity: 1, verdict, trafficId: 1 };
}

function result(
  url: string,
  checkedAtMs: number,
  variants: AuthzVariant[],
  method = "GET",
): AuthzResult {
  return {
    originalTrafficId: checkedAtMs,
    method,
    url,
    originalStatus: 200,
    originalLength: 10,
    variants,
    checkedAtMs,
  };
}

describe("identity headers", () => {
  it("round-trips Name: value lines and keeps colons inside values", () => {
    const text = "Cookie: sid=abc; theme=dark\nAuthorization: Bearer a:b:c";
    const { headers, rejected } = parseHeaderLines(`\n  ${text}  \n\n`);
    expect(rejected).toEqual([]);
    expect(headers).toEqual({
      Cookie: "sid=abc; theme=dark",
      Authorization: "Bearer a:b:c",
    });
    expect(formatHeaderLines(headers)).toBe(text);
  });

  it("rejects lines that are not headers", () => {
    expect(parseHeaderLines("sid=abc\n: value\nX Bad: 1\nX-Ok:1").rejected).toEqual([
      "sid=abc",
      ": value",
      "X Bad: 1",
    ]);
  });

  it("refuses to save unnamed, duplicate or empty identities", () => {
    const form = formFromSettings(defaultAuthzSettings());
    form.identities = [
      { name: "Bob", headersText: "Cookie: sid=bob" },
      { name: "bob", headersText: "Cookie: sid=bob2" },
      { name: "", headersText: "" },
    ];
    form.similarityThreshold = 1.5;
    expect(settingsFromForm(form).errors).toEqual([
      "bob is listed twice.",
      "Identity 3 needs a name.",
      "Identity 3 has no headers.",
      "Similarity threshold must be between 0 and 1.",
    ]);
  });

  it("saves the form as the settings it was loaded from", () => {
    const settings = defaultAuthzSettings();
    settings.config.identities = [{ name: "Bob", headers: { Cookie: "sid=bob" } }];
    settings.config.enforcedMarkers = ["Access denied", "login"];
    settings.vaultRoles = ["user_b"];
    settings.live = true;
    expect(settingsFromForm(formFromSettings(settings))).toEqual({ settings, errors: [] });
  });
});

describe("verdicts", () => {
  const bypass = result("https://shop.test/orders/2", 3, [
    variant("Bob", "enforced"),
    variant("anon", "bypassed"),
  ]);
  const unsure = result(
    "https://api.test/me",
    2,
    [variant("Bob", "uncertain"), variant("anon", "enforced")],
    "POST",
  );
  const safe = result("https://api.test/admin", 1, [variant("Bob", "enforced")]);
  const unchecked = result("https://api.test/static", 4, []);
  const all = [safe, unsure, bypass, unchecked];

  it("reports the most serious identity outcome per request", () => {
    expect(worstVerdict(bypass)).toBe("bypassed");
    expect(worstVerdict(unsure)).toBe("uncertain");
    expect(worstVerdict(safe)).toBe("enforced");
    expect(worstVerdict(unchecked)).toBeNull();
    expect(verdictCounts(all)).toEqual({ bypassed: 1, uncertain: 1, enforced: 1 });
  });

  it("filters by any identity's verdict and by text, newest first", () => {
    expect(filterResults(all, "enforced", "")).toEqual([bypass, unsure, safe]);
    expect(filterResults(all, "all", "api.test")).toEqual([unchecked, unsure, safe]);
    expect(filterResults(all, "all", "post")).toEqual([unsure]);
    expect(filterResults(all, "bypassed", "ANON")).toEqual([bypass]);
  });

  it("sorts by verdict severity or host", () => {
    expect(filterResults(all, "all", "", "verdict")).toEqual([bypass, unsure, safe, unchecked]);
    expect(filterResults(all, "all", "", "host").map(({ url }) => url)).toEqual([
      "https://api.test/static",
      "https://api.test/me",
      "https://api.test/admin",
      "https://shop.test/orders/2",
    ]);
    expect(all.map(({ checkedAtMs }) => checkedAtMs)).toEqual([1, 2, 3, 4]);
  });

  it("gives each identity one column in first-seen order", () => {
    expect(identityColumns([unsure, bypass, safe])).toEqual(["Bob", "anon"]);
  });
});

describe("Check authorization", () => {
  const request = { method: "GET", url: "https://shop.test/", headers: {}, body: "" };
  const offered = (selection: MessageSelection) =>
    messageActionsFor(selection).some(({ id }) => id === "authz");

  it("is offered on history requests only", () => {
    const dispose = registerAuthzMessageAction(vi.fn(), vi.fn());
    try {
      expect(offered({ ref: { kind: "traffic", id: 7 }, side: "request" })).toBe(true);
      expect(offered({ ref: { kind: "traffic", id: 7 }, side: "response" })).toBe(true);
      expect(
        offered({ ref: { kind: "traffic", id: 7 }, side: "request", analysisOnly: true }),
      ).toBe(false);
      expect(offered({ ref: { kind: "raw", request }, side: "request" })).toBe(false);
      expect(offered({ ref: { kind: "intercept", id: 7 }, side: "request" })).toBe(false);
    } finally {
      dispose();
    }
  });

  it("starts a run for the selected request and opens the pane", async () => {
    vi.stubGlobal("window", { __TAURI_INTERNALS__: {} });
    vi.mocked(invoke).mockResolvedValue(5);
    const openAuthz = vi.fn();
    const notify = vi.fn();
    const dispose = registerAuthzMessageAction(openAuthz, notify);
    try {
      await runMessageAction(
        "authz",
        { ref: { kind: "traffic", id: 7 }, side: "request" },
        {},
        () => Promise.resolve({ url: "https://shop.test/" }),
      );
      expect(invoke).toHaveBeenCalledWith("start_authz_run", {
        spec: { trafficIds: [7], hosts: [], limit: 1 },
      });
      expect(openAuthz).toHaveBeenCalledOnce();
      expect(notify).toHaveBeenCalledWith("Checking authorization for request #7");
    } finally {
      dispose();
    }
  });

  it("reports why a run did not start", async () => {
    vi.stubGlobal("window", { __TAURI_INTERNALS__: {} });
    vi.mocked(invoke).mockRejectedValue("Add an identity first");
    const notify = vi.fn();
    const dispose = registerAuthzMessageAction(vi.fn(), notify);
    try {
      await runMessageAction(
        "authz",
        { ref: { kind: "traffic", id: 7 }, side: "request" },
        {},
        () => Promise.resolve({ url: "https://shop.test/" }),
      );
      expect(notify).toHaveBeenCalledWith(
        "Authorization check did not start: Add an identity first",
        "error",
      );
    } finally {
      dispose();
    }
  });
});
