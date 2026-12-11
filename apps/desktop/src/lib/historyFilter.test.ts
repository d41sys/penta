import { describe, expect, it } from "vitest";
import {
  appendPage,
  DEFAULT_HISTORY_COLUMNS,
  defaultHistoryFilter,
  deletePreset,
  deleteSavedExpression,
  describeFilter,
  filterExpressionError,
  loadPresets,
  loadSavedExpressions,
  nextSort,
  normalizeColumns,
  parseExtensionList,
  saveExpression,
  savePreset,
  type TrafficQueryRow,
  toNativeQuery,
} from "./historyFilter";

function memoryStorage() {
  const data = new Map<string, string>();
  return {
    data,
    getItem: (key: string) => data.get(key) ?? null,
    setItem: (key: string, value: string) => {
      data.set(key, value);
    },
  };
}

function row(id: number): TrafficQueryRow {
  return {
    record: {
      id,
      timestamp_ms: 0,
      method: "GET",
      host: "shop.test",
      path: "/",
      status_code: 200,
      request_blob_hash: null,
      response_blob_hash: null,
      request_headers_json: "{}",
      response_headers_json: "{}",
      scheme: "https",
      tool: "proxy",
      http_version: "HTTP/1.1",
      state: "complete",
      state_reason: "",
    },
    response_length: null,
    mime_type: null,
    page_title: "",
    duration_ms: null,
    extension: "",
    has_params: false,
    color: "",
    note: "",
    bookmarked: false,
    tags: [],
  };
}

describe("parseExtensionList", () => {
  it("splits on commas and spaces, strips dots, lowercases and dedupes", () => {
    expect(parseExtensionList(" .PNG, jpg;css  png ")).toEqual(["png", "jpg", "css"]);
    expect(parseExtensionList("")).toEqual([]);
  });
});

describe("toNativeQuery", () => {
  it("maps the panel filter to the store wire shape", () => {
    const filter = {
      ...defaultHistoryFilter(),
      inScopeOnly: true,
      statusClasses: [4, 5] as Array<4 | 5>,
      hideExtensions: "png .css",
      search: "token",
      searchRegex: true,
      searchNegate: true,
    };
    const { filter: native, inScopeOnly } = toNativeQuery(filter, [3, 9]);
    expect(inScopeOnly).toBe(true);
    expect(native.ids).toEqual([3, 9]);
    expect(native.status_classes).toEqual([4, 5]);
    expect(native.hide_extensions).toEqual(["png", "css"]);
    expect(native.show_extensions).toEqual([]);
    expect(native.search).toEqual({
      term: "token",
      regex: true,
      case_sensitive: false,
      negate: true,
    });
  });

  it("sends no search when the term is empty", () => {
    expect(toNativeQuery(defaultHistoryFilter()).filter.search).toBeNull();
  });

  it("sends a trimmed expression, or null when blank", () => {
    const query = (expression: string) =>
      toNativeQuery({ ...defaultHistoryFilter(), expression }).filter.expression;
    expect(query("  status >= 500 ")).toBe("status >= 500");
    expect(query("   ")).toBeNull();
  });
});

describe("describeFilter", () => {
  it("is empty for the default filter and lists active constraints otherwise", () => {
    expect(describeFilter(defaultHistoryFilter())).toEqual([]);
    expect(
      describeFilter({
        ...defaultHistoryFilter(),
        statusClasses: [2, 3],
        search: "admin",
        searchCaseSensitive: true,
        tools: ["repeater"],
      }),
    ).toEqual(["2xx/3xx", '"admin" (case)', "repeater"]);
  });
});

describe("nextSort", () => {
  it("flips the active column and starts new text columns ascending", () => {
    expect(nextSort({ column: "status", descending: false }, "status")).toEqual({
      column: "status",
      descending: true,
    });
    expect(nextSort({ column: "id", descending: true }, "host")).toEqual({
      column: "host",
      descending: false,
    });
    expect(nextSort({ column: "host", descending: false }, "id").descending).toBe(true);
  });
});

describe("appendPage", () => {
  it("drops rows already loaded when a live insert shifted the offset", () => {
    const merged = appendPage([row(9), row(8)], [row(8), row(7)]);
    expect(merged.map((r) => r.record.id)).toEqual([9, 8, 7]);
  });
});

describe("normalizeColumns", () => {
  it("keeps known ids in catalog order and falls back to defaults", () => {
    expect(normalizeColumns(["status", "bogus", "id", "status"])).toEqual(["id", "status"]);
    expect(normalizeColumns("nope")).toEqual([...DEFAULT_HISTORY_COLUMNS]);
    expect(normalizeColumns([])).toEqual([...DEFAULT_HISTORY_COLUMNS]);
  });
});

describe("filter presets", () => {
  it("saves, replaces by name, reloads per workspace and deletes", () => {
    const storage = memoryStorage();
    const errors = { ...defaultHistoryFilter(), statusClasses: [5] as Array<5> };
    let presets = savePreset(storage, "shop", [], { name: "errors", filter: errors });
    presets = savePreset(storage, "shop", presets, {
      name: "errors",
      filter: { ...errors, hasNote: true },
    });
    expect(presets).toHaveLength(1);

    const reloaded = loadPresets(storage, "shop");
    expect(reloaded).toEqual([{ name: "errors", filter: { ...errors, hasNote: true } }]);
    expect(loadPresets(storage, "other-workspace")).toEqual([]);

    expect(deletePreset(storage, "shop", reloaded, "errors")).toEqual([]);
    expect(loadPresets(storage, "shop")).toEqual([]);
  });

  it("repairs stored presets with missing or invalid fields", () => {
    const storage = memoryStorage();
    storage.setItem(
      "penta.history.presets.shop",
      JSON.stringify([
        { name: "old", filter: { statusClasses: [2, 9], tools: ["proxy", "evil"], search: 1 } },
        { name: "", filter: {} },
        "garbage",
      ]),
    );
    const [preset, ...rest] = loadPresets(storage, "shop");
    expect(rest).toEqual([]);
    expect(preset?.filter).toEqual({
      ...defaultHistoryFilter(),
      statusClasses: [2],
      tools: ["proxy"],
    });
    storage.setItem("penta.history.presets.shop", "{not json");
    expect(loadPresets(storage, "shop")).toEqual([]);
  });
});

describe("filterExpressionError", () => {
  it("extracts the expression error and ignores other failures", () => {
    expect(filterExpressionError("filter: unknown field 'stauts' at column 1")).toBe(
      "unknown field 'stauts' at column 1",
    );
    expect(filterExpressionError("database is locked")).toBeNull();
    expect(filterExpressionError(null)).toBeNull();
  });
});

describe("saved filter expressions", () => {
  it("saves, replaces by name, keeps workspaces apart and deletes", () => {
    const storage = memoryStorage();
    let saved = saveExpression(storage, "shop", [], { name: "5xx", expression: "status >= 500" });
    saved = saveExpression(storage, "shop", saved, { name: "5xx", expression: "status >= 501" });
    expect(loadSavedExpressions(storage, "shop")).toEqual([
      { name: "5xx", expression: "status >= 501" },
    ]);
    expect(loadSavedExpressions(storage, "other")).toEqual([]);
    expect(deleteSavedExpression(storage, "shop", saved, "5xx")).toEqual([]);
    expect(loadSavedExpressions(storage, "shop")).toEqual([]);
  });

  it("drops malformed stored entries", () => {
    const storage = memoryStorage();
    storage.setItem(
      "penta.traffic.filterExpressions.shop",
      JSON.stringify([{ name: "ok", expression: "id > 1" }, { name: "", expression: "x" }, 3]),
    );
    expect(loadSavedExpressions(storage, "shop")).toEqual([{ name: "ok", expression: "id > 1" }]);
    storage.setItem("penta.traffic.filterExpressions.shop", "{bad");
    expect(loadSavedExpressions(storage, "shop")).toEqual([]);
  });
});
