import { describe, expect, it } from "vitest";
import {
  addMarker,
  autoMarkers,
  buildAttack,
  defaultDraft,
  draftFromRequest,
  filterRows,
  type IntruderRow,
  markerCount,
  mergeRows,
  newPayloadSet,
  parseDraft,
  rowsToCsv,
  sortRows,
} from "./intruder";

function row(index: number, patch: Partial<IntruderRow> = {}): IntruderRow {
  return {
    index,
    payloads: [`p${index}`],
    url: `http://t/${index}`,
    status_code: 200,
    response_bytes: 100,
    duration_ms: 5,
    traffic_id: index,
    anomaly: false,
    error: null,
    matches: [],
    extracts: [],
    reflected: false,
    ...patch,
  };
}

describe("Intruder positions", () => {
  it("auto-marks query, cookie, form and JSON values and replaces existing markers", () => {
    const raw = [
      "POST /search?q=shoes&page=§2§ HTTP/1.1",
      "Host: shop.test",
      "Cookie: sid=abc; theme=dark",
      "",
      "user=alice&pin=1234",
    ].join("\n");
    expect(autoMarkers(raw)).toBe(
      [
        "POST /search?q=§shoes§&page=§2§ HTTP/1.1",
        "Host: shop.test",
        "Cookie: sid=§abc§; theme=§dark§",
        "",
        "user=§alice§&pin=§1234§",
      ].join("\n"),
    );
    const json = 'PUT /api HTTP/1.1\nHost: a\n\n{"name": "bob", "age": 41, "admin": false}';
    expect(autoMarkers(json)).toBe(
      'PUT /api HTTP/1.1\nHost: a\n\n{"name": "§bob§", "age": §41§, "admin": §false§}',
    );
  });

  it("wraps a selection, inserts an empty position, and counts pairs", () => {
    expect(addMarker("GET /a/123 HTTP/1.1", 7, 10)).toBe("GET /a/§123§ HTTP/1.1");
    expect(addMarker("abc", 1, 1)).toBe("a§§bc");
    expect(markerCount("§a§ §b§ §")).toBe(2);
  });
});

describe("buildAttack", () => {
  it("turns the raw template into the native attack and drops framing headers", () => {
    const draft = {
      ...defaultDraft("https://shop.test:8443/start"),
      mode: "pitchfork" as const,
      raw: "POST /login?next=§home§ HTTP/1.1\nHost: other\nContent-Length: 9\nX-Trace: §t§\n\nuser=§u§",
      sets: [
        newPayloadSet(["a", ""]),
        newPayloadSet(["b"]),
        newPayloadSet(["c"]),
        newPayloadSet(["unused"]),
      ],
    };
    const attack = buildAttack(draft);
    expect(attack.method).toBe("POST");
    expect(attack.url_template).toBe("https://shop.test:8443/login?next=§home§");
    expect(attack.headers).toEqual({ "X-Trace": "§t§" });
    expect(attack.body_template).toBe("user=§u§");
    // One set per marked position; blank list lines are not payloads.
    expect(attack.payload_sets.map((s) => s.source)).toEqual([
      { type: "list", items: ["a"] },
      { type: "list", items: ["b"] },
      { type: "list", items: ["c"] },
    ]);
    expect(buildAttack({ ...draft, mode: "sniper" }).payload_sets).toHaveLength(1);
  });

  it("rejects a bad target or an absolute-form request line", () => {
    const draft = defaultDraft("http://127.0.0.1:3000");
    expect(() => buildAttack({ ...draft, target: "ftp://x" })).toThrow(/target/);
    expect(() => buildAttack({ ...draft, raw: "GET http://x/ HTTP/1.1\n\n" })).toThrow(
      /origin-form/,
    );
  });

  it("seeds from a request sent by another tool", () => {
    const seeded = draftFromRequest(defaultDraft("http://127.0.0.1:3000"), {
      method: "POST",
      url: "https://api.test/v1/items?id=7",
      headers: { "Content-Length": "3", Authorization: "Bearer t" },
      body: "a=1",
    });
    expect(seeded.target).toBe("https://api.test");
    expect(seeded.raw).toBe(
      "POST /v1/items?id=7 HTTP/1.1\nHost: api.test\nAuthorization: Bearer t\n\na=1",
    );
  });
});

describe("results", () => {
  it("sorts, filters flagged rows and searches extracts", () => {
    const rows = [
      row(1, { status_code: 500, response_bytes: 10 }),
      row(2, { anomaly: true, response_bytes: 300 }),
      row(3, { extracts: ["token-xyz"] }),
    ];
    expect(sortRows(rows, "length", true).map((r) => r.index)).toEqual([2, 3, 1]);
    expect(sortRows(rows, "status", false).map((r) => r.index)).toEqual([2, 3, 1]);
    expect(filterRows(rows, { text: "", onlyFlagged: true }).map((r) => r.index)).toEqual([2]);
    expect(filterRows(rows, { text: "XYZ", onlyFlagged: false }).map((r) => r.index)).toEqual([3]);
  });

  it("merges streamed and snapshot rows once each", () => {
    const current = [row(1)];
    expect(mergeRows(current, [row(1)])).toBe(current);
    expect(mergeRows(current, [row(2), row(1), row(2)]).map((r) => r.index)).toEqual([1, 2]);
  });

  it("exports CSV with grep columns and quoted cells", () => {
    const csv = rowsToCsv([row(0, { payloads: [], matches: [true], extracts: ['a,"b"'] })], {
      ...defaultDraft("http://x").grep,
      match_terms: ["error"],
      extract: [{ name: "tok", pattern: "t=(\\w+)" }],
    });
    expect(csv.split("\n")).toEqual([
      "request,payloads,url,status,length,time_ms,error,anomaly,reflected,match:error,extract:tok",
      'baseline,,http://t/0,200,100,5,,false,false,true,"a,""b"""',
    ]);
  });

  it("loads only version-1 drafts", () => {
    const draft = defaultDraft("http://x");
    expect(parseDraft(JSON.stringify(draft))).toEqual(draft);
    expect(() => parseDraft('{"version":2,"raw":"","sets":[]}')).toThrow(/version 1/);
  });
});
