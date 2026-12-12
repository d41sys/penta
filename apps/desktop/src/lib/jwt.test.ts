import { describe, expect, it } from "vitest";
import {
  findJwtInRequest,
  onJwtAttackSeed,
  parseClaimOverrides,
  registerJwtAttackMessageAction,
  requestFromEditor,
  requestToEditor,
  takePendingJwtAttack,
} from "./jwt";
import { runMessageAction } from "./messageActions";
import type { RawRequest } from "./rawHttp";

const TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln_-x";
const OTHER = "eyJhbGciOiJub25lIn0.eyJzdWIiOiIyIn0.";

function request(overrides: Partial<RawRequest>): RawRequest {
  return { method: "GET", url: "https://app.test/api", headers: [], body: "", ...overrides };
}

describe("findJwtInRequest", () => {
  it("finds a Bearer token in the Authorization header, any header case", () => {
    expect(findJwtInRequest(request({ headers: [["AUTHORIZATION", `Bearer ${TOKEN}`]] }))).toBe(
      TOKEN,
    );
  });

  it("finds a token in a cookie", () => {
    expect(
      findJwtInRequest(request({ headers: [["Cookie", `theme=dark; session=${TOKEN}`]] })),
    ).toBe(TOKEN);
  });

  it("finds a token in the body", () => {
    expect(findJwtInRequest(request({ method: "POST", body: `{"jwt":"${TOKEN}"}` }))).toBe(TOKEN);
  });

  it("finds a token in the URL", () => {
    expect(findJwtInRequest(request({ url: `https://app.test/cb?token=${TOKEN}&x=1` }))).toBe(
      TOKEN,
    );
  });

  it("prefers Authorization over cookies, body and URL", () => {
    expect(
      findJwtInRequest(
        request({
          headers: [
            ["Cookie", `s=${OTHER}`],
            ["Authorization", `Bearer ${TOKEN}`],
          ],
          body: OTHER,
          url: `https://app.test/?t=${OTHER}`,
        }),
      ),
    ).toBe(TOKEN);
  });

  it("returns null without a JWT", () => {
    expect(
      findJwtInRequest(
        request({ headers: [["Authorization", "Basic dXNlcjpwYXNz"]], body: "a.b.c" }),
      ),
    ).toBeNull();
  });
});

describe("parseClaimOverrides", () => {
  it("treats blank text as no overrides", () => {
    expect(parseClaimOverrides("  \n")).toEqual({});
  });

  it("parses a JSON object", () => {
    expect(parseClaimOverrides('{"role":"admin","exp":9999999999}')).toEqual({
      role: "admin",
      exp: 9999999999,
    });
  });

  it("reports invalid JSON", () => {
    expect(() => parseClaimOverrides("{role: admin}")).toThrow(/not valid JSON/);
  });

  it("rejects arrays, null and scalars", () => {
    for (const text of ["[1]", "null", '"admin"', "42"]) {
      expect(() => parseClaimOverrides(text)).toThrow(/JSON object/);
    }
  });
});

describe("Test JWT attacks message action", () => {
  const selection = {
    ref: { kind: "raw" as const, request: request({ headers: [["Cookie", `s=${TOKEN}`]] }) },
    side: "request" as const,
  };

  it("hands the token and request to the Decoder and opens it", async () => {
    let opened = 0;
    const dispose = registerJwtAttackMessageAction(() => opened++);
    const seeds: unknown[] = [];
    const stop = onJwtAttackSeed((seed) => seeds.push(seed));
    try {
      await runMessageAction("jwt_attack", selection);
    } finally {
      stop();
      dispose();
    }
    expect(opened).toBe(1);
    expect(seeds).toEqual([{ token: TOKEN, request: selection.ref.request }]);
  });

  it("keeps the seed for a Decoder that is not open yet", async () => {
    const dispose = registerJwtAttackMessageAction(() => {});
    try {
      await runMessageAction("jwt_attack", selection);
    } finally {
      dispose();
    }
    expect(takePendingJwtAttack()).toEqual({ token: TOKEN, request: selection.ref.request });
    expect(takePendingJwtAttack()).toBeNull();
  });

  it("fails when the request carries no JWT", async () => {
    const dispose = registerJwtAttackMessageAction(() => {});
    try {
      await expect(
        runMessageAction("jwt_attack", {
          ...selection,
          ref: { kind: "raw", request: request({}) },
        }),
      ).rejects.toThrow(/No JWT/);
    } finally {
      dispose();
    }
  });
});

describe("target request editor", () => {
  it("round-trips a captured request through origin + raw text", () => {
    const original = request({
      method: "POST",
      url: "https://app.test:8443/api/me?x=1",
      headers: [["Authorization", `Bearer ${TOKEN}`]],
      body: "a=1",
    });
    const { origin, raw } = requestToEditor(original);
    expect(origin).toBe("https://app.test:8443");
    expect(requestFromEditor(origin, raw)).toMatchObject({
      method: "POST",
      url: "https://app.test:8443/api/me?x=1",
      body: "a=1",
    });
  });

  it("falls back to the Host header, then reports a missing target", () => {
    expect(requestFromEditor("", "GET /a HTTP/1.1\nHost: lab.test\n\n").url).toBe(
      "http://lab.test/a",
    );
    expect(() => requestFromEditor("", "GET /a HTTP/1.1\n\n")).toThrow(/target origin/);
  });
});
