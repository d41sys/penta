import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  bindTrafficKeyboardShortcuts,
  buildTrafficGridTemplate,
  computeExchangeResponseBytes,
  computeJsonRoleFieldDiff,
  DEFAULT_TRAFFIC_COLUMN_VISIBILITY,
  extractExchangeTimingLabel,
  filterExchangesByColorTag,
  formatHexDump,
  formatTrafficBytes,
  HttpMessageView,
  isActiveRequestColorTag,
  JsonRoleDiffSummary,
  loadRequestColorTags,
  loadTrafficColumnVisibility,
  MAX_HEX_DUMP_BYTES,
  MAX_PERSISTED_COLOR_TAGS,
  MAX_ROLE_DIFF_DEPTH,
  MAX_ROLE_DIFF_NODES,
  REQUEST_COLOR_TAGS,
  REQUEST_COLOR_TAGS_STORAGE_KEY,
  resolveHistoryFilterShortcut,
  resolveTrafficKeyboardAction,
  saveRequestColorTags,
  saveTrafficColumnVisibility,
  setRequestColorTagInMap,
  TRAFFIC_COLUMNS,
  TRAFFIC_COLUMNS_STORAGE_KEY,
  TrafficPane,
} from "./components/TrafficPane";
import { getI18nDictionary, getSupportedI18nKeys, tr } from "./lib/i18n";
import { LAB_SAMPLE_TRAFFIC } from "./lib/ipc";
import type { TrafficExchangeItem } from "./lib/types";

describe("Bounded Hex HTTP Inspector (#179)", () => {
  it("handles empty string cleanly", () => {
    expect(formatHexDump("")).toEqual({
      lines: [],
      totalBytes: 0,
      displayedBytes: 0,
      truncated: false,
    });
  });

  it("formats ASCII and multi-byte UTF-8 with exact byte accuracy and 16-byte alignment", () => {
    const input = "GET /café HTTP/1\r\n";
    const expectedByteLen = new TextEncoder().encode(input).length;
    expect(expectedByteLen).toBe(19);

    const dump = formatHexDump(input);
    expect(dump.totalBytes).toBe(19);
    expect(dump.displayedBytes).toBe(19);
    expect(dump.truncated).toBe(false);
    expect(dump.lines).toHaveLength(2);

    // Row 0: 16 bytes -> "GET /caf" + 0xc3 0xa9 ("é") + " HTTP/"
    expect(dump.lines[0]).toEqual({
      offset: "00000000",
      hex: "47 45 54 20 2f 63 61 66  c3 a9 20 48 54 54 50 2f",
      ascii: "GET /caf.. HTTP/",
    });

    // Row 1: 3 remaining bytes ("1\r\n") padded to exact 48-char hex width
    expect(dump.lines[1]?.offset).toBe("00000010");
    expect(dump.lines[1]?.hex).toBe("31 0d 0a                 " + "                       ");
    expect(dump.lines[1]?.hex.length).toBe(dump.lines[0]?.hex.length);
    expect(dump.lines[1]?.ascii).toBe("1..");
  });

  it("enforces custom maxBytes clamping and MAX_HEX_DUMP_BYTES ceiling", () => {
    const small = formatHexDump("0123456789ABCDEF!", 8);
    expect(small.totalBytes).toBe(17);
    expect(small.displayedBytes).toBe(8);
    expect(small.truncated).toBe(true);
    expect(small.lines).toHaveLength(1);
    expect(small.lines[0]?.ascii).toBe("01234567");

    // Clamps maxBytes < 1 up to 1
    const minClamped = formatHexDump("ABCD", 0);
    expect(minClamped.displayedBytes).toBe(1);
    expect(minClamped.truncated).toBe(true);
    expect(minClamped.lines[0]?.ascii).toBe("A");

    // Enforces MAX_HEX_DUMP_BYTES even if caller passes a larger value
    const oversized = "A".repeat(MAX_HEX_DUMP_BYTES + 256);
    const bounded = formatHexDump(oversized, MAX_HEX_DUMP_BYTES + 10_000);
    expect(MAX_HEX_DUMP_BYTES).toBe(16_384);
    expect(bounded.totalBytes).toBe(MAX_HEX_DUMP_BYTES + 256);
    expect(bounded.displayedBytes).toBe(MAX_HEX_DUMP_BYTES);
    expect(bounded.truncated).toBe(true);
    expect(bounded.lines).toHaveLength(MAX_HEX_DUMP_BYTES / 16);
    expect(bounded.lines[bounded.lines.length - 1]?.offset).toBe("00003ff0");
  });
});

describe("History Filter Keyboard Shortcuts (#179)", () => {
  it("resolves Cmd+F, Ctrl+F, ignores Alt+Ctrl+F, and handles Esc with/without query", () => {
    expect(resolveHistoryFilterShortcut({ key: "f", metaKey: true }, false)).toBe("focus_filter");
    expect(resolveHistoryFilterShortcut({ key: "F", metaKey: true }, true)).toBe("focus_filter");
    expect(resolveHistoryFilterShortcut({ key: "f", ctrlKey: true }, false)).toBe("focus_filter");
    expect(resolveHistoryFilterShortcut({ key: "f", ctrlKey: true, altKey: true }, false)).toBe(
      "none",
    );
    expect(resolveHistoryFilterShortcut({ key: "f", metaKey: true, altKey: true }, true)).toBe(
      "none",
    );
    expect(resolveHistoryFilterShortcut({ key: "Escape" }, true)).toBe("clear_filter");
    expect(resolveHistoryFilterShortcut({ key: "Escape" }, false)).toBe("none");
    expect(resolveHistoryFilterShortcut({ key: "j" }, true)).toBe("none");
    expect(resolveHistoryFilterShortcut({ key: "r", metaKey: true }, true)).toBe("none");
  });
});

describe("Repeater Structured JSON Role-Diff Field Highlights (#179)", () => {
  it("returns empty delta sets for identical JSON", () => {
    const body = JSON.stringify({ user: { id: 1, role: "member" }, tags: ["alpha"] });
    const diff = computeJsonRoleFieldDiff(body, body);
    expect(diff).toEqual({
      valid: true,
      onlyInRoleA: [],
      onlyInRoleB: [],
      changedFields: [],
      truncated: false,
    });
  });

  it("classifies Role-A-only leaked fields, Role-B-only fields, nested changes, and array diffs", () => {
    const roleA = JSON.stringify({
      id: 101,
      isAdmin: true,
      internalNote: "VIP account override",
      user: { role: "admin", email: "alice@example.com" },
      items: [{ email: "a1@example.com" }, { email: "a2@example.com" }],
    });
    const roleB = JSON.stringify({
      id: 101,
      restrictedView: true,
      user: { role: "viewer", email: "alice@example.com" },
      items: [{ email: "b1@example.com" }],
    });

    const diff = computeJsonRoleFieldDiff(roleA, roleB);
    expect(diff.valid).toBe(true);
    expect(diff.truncated).toBe(false);

    expect(diff.onlyInRoleA).toEqual([
      { path: "$.isAdmin", roleAValue: "true", roleBValue: null },
      { path: "$.internalNote", roleAValue: "VIP account override", roleBValue: null },
      { path: "$.items[1].email", roleAValue: "a2@example.com", roleBValue: null },
    ]);
    expect(diff.onlyInRoleB).toEqual([
      { path: "$.restrictedView", roleAValue: null, roleBValue: "true" },
    ]);
    expect(diff.changedFields).toEqual([
      { path: "$.user.role", roleAValue: "admin", roleBValue: "viewer" },
      { path: "$.items[0].email", roleAValue: "a1@example.com", roleBValue: "b1@example.com" },
    ]);
  });

  it("redacts sensitive keys to [REDACTED] and caps long non-sensitive previews at 80 chars", () => {
    const longDesc = "x".repeat(120);
    const roleA = JSON.stringify({
      passwordHash: "$2b$12$supersecretbcrypt",
      apiKey: "sk-live-999999",
      accessToken: "eyJhbGciOiJIUzI1NiJ9.payload.sig",
      privateKey: "-----BEGIN PRIVATE KEY-----",
      ssn: "123-45-6789",
      SSN: "111-11-1111",
      Ssn: "222-22-2222",
      USER_SSN: "333-33-3333",
      SSN_LAST4: "6789",
      ssnLast4: "4321",
      ssnNumber: "444-44-4444",
      cookie: "session=admin-sid",
      authorization: "Bearer top-secret",
      jwt: "jwt-secret-value",
      secrets: { nested: "nested-db-secret" },
      tokens: ["tok-array-secret-1", "tok-array-secret-2"],
      className: "badge-primary",
      assistant: "mentor-helper",
      description: longDesc,
    });
    const roleB = JSON.stringify({
      apiKey: "sk-live-111111",
      className: "badge-secondary",
      assistant: "mentor-basic",
      description: "short",
    });

    const diff = computeJsonRoleFieldDiff(roleA, roleB);
    expect(diff.valid).toBe(true);

    const serialized = JSON.stringify(diff);
    expect(serialized).not.toContain("supersecretbcrypt");
    expect(serialized).not.toContain("sk-live-999999");
    expect(serialized).not.toContain("sk-live-111111");
    expect(serialized).not.toContain("eyJhbGciOiJIUzI1NiJ9");
    expect(serialized).not.toContain("BEGIN PRIVATE KEY");
    expect(serialized).not.toContain("123-45-6789");
    expect(serialized).not.toContain("111-11-1111");
    expect(serialized).not.toContain("222-22-2222");
    expect(serialized).not.toContain("333-33-3333");
    expect(serialized).not.toContain("6789");
    expect(serialized).not.toContain("4321");
    expect(serialized).not.toContain("444-44-4444");
    expect(serialized).not.toContain("admin-sid");
    expect(serialized).not.toContain("top-secret");
    expect(serialized).not.toContain("jwt-secret-value");
    expect(serialized).not.toContain("nested-db-secret");
    expect(serialized).not.toContain("tok-array-secret-1");
    expect(serialized).not.toContain("tok-array-secret-2");

    const leakedByPath = new Map(diff.onlyInRoleA.map((c) => [c.path, c.roleAValue]));
    expect(leakedByPath.get("$.passwordHash")).toBe("[REDACTED]");
    expect(leakedByPath.get("$.accessToken")).toBe("[REDACTED]");
    expect(leakedByPath.get("$.privateKey")).toBe("[REDACTED]");
    expect(leakedByPath.get("$.ssn")).toBe("[REDACTED]");
    expect(leakedByPath.get("$.SSN")).toBe("[REDACTED]");
    expect(leakedByPath.get("$.Ssn")).toBe("[REDACTED]");
    expect(leakedByPath.get("$.USER_SSN")).toBe("[REDACTED]");
    expect(leakedByPath.get("$.SSN_LAST4")).toBe("[REDACTED]");
    expect(leakedByPath.get("$.ssnLast4")).toBe("[REDACTED]");
    expect(leakedByPath.get("$.ssnNumber")).toBe("[REDACTED]");
    expect(leakedByPath.get("$.cookie")).toBe("[REDACTED]");
    expect(leakedByPath.get("$.authorization")).toBe("[REDACTED]");
    expect(leakedByPath.get("$.jwt")).toBe("[REDACTED]");
    expect(leakedByPath.get("$.secrets.nested")).toBe("[REDACTED]");
    expect(leakedByPath.get("$.tokens[0]")).toBe("[REDACTED]");
    expect(leakedByPath.get("$.tokens[1]")).toBe("[REDACTED]");

    const changedByPath = new Map(diff.changedFields.map((c) => [c.path, c]));
    expect(changedByPath.get("$.apiKey")).toEqual({
      path: "$.apiKey",
      roleAValue: "[REDACTED]",
      roleBValue: "[REDACTED]",
    });
    // Non-sensitive lookalikes must not be falsely redacted
    expect(changedByPath.get("$.className")).toEqual({
      path: "$.className",
      roleAValue: "badge-primary",
      roleBValue: "badge-secondary",
    });
    expect(changedByPath.get("$.assistant")).toEqual({
      path: "$.assistant",
      roleAValue: "mentor-helper",
      roleBValue: "mentor-basic",
    });
    // Non-sensitive long value preview capped at 80 chars
    const descChange = changedByPath.get("$.description");
    expect(descChange?.roleAValue?.length).toBeLessThanOrEqual(80);
    expect(descChange?.roleAValue?.endsWith("…")).toBe(true);
  });

  it("gracefully falls back for non-JSON or malformed JSON without throwing", () => {
    expect(computeJsonRoleFieldDiff("<html>403</html>", '{"ok":true}').valid).toBe(false);
    expect(computeJsonRoleFieldDiff("{broken", "{}").valid).toBe(false);
    expect(computeJsonRoleFieldDiff("", '{"a":1}').valid).toBe(false);
  });

  it("enforces MAX_ROLE_DIFF_DEPTH and MAX_ROLE_DIFF_NODES iteratively without stack overflow", () => {
    expect(MAX_ROLE_DIFF_DEPTH).toBe(12);
    expect(MAX_ROLE_DIFF_NODES).toBe(2_048);

    // Deep nesting (> 12 levels)
    let deepA: Record<string, unknown> = { leaf: "secret-a" };
    let deepB: Record<string, unknown> = { leaf: "secret-b" };
    for (let i = 0; i < 24; i += 1) {
      deepA = { nested: deepA };
      deepB = { nested: deepB };
    }
    const deepDiff = computeJsonRoleFieldDiff(JSON.stringify(deepA), JSON.stringify(deepB));
    expect(deepDiff.valid).toBe(true);
    expect(deepDiff.truncated).toBe(true);

    // Large object (> 2,048 nodes)
    const wideA: Record<string, number> = {};
    const wideB: Record<string, number> = {};
    for (let i = 0; i < MAX_ROLE_DIFF_NODES + 500; i += 1) {
      wideA[`k${i}`] = i;
      wideB[`k${i}`] = i + 1;
    }
    const wideDiff = computeJsonRoleFieldDiff(JSON.stringify(wideA), JSON.stringify(wideB));
    expect(wideDiff.valid).toBe(true);
    expect(wideDiff.truncated).toBe(true);
    expect(wideDiff.changedFields.length).toBeLessThanOrEqual(MAX_ROLE_DIFF_NODES);
  });
});

describe("TrafficPane rendering, XSS safety, and EN/VI i18n parity (#179)", () => {
  const baseProps = {
    exchanges: LAB_SAMPLE_TRAFFIC,
    pendingIntercepts: [],
    rewriteRules: [],
    wsFrames: [],
    interceptEnabled: false,
    defaultTargetUrl: "http://127.0.0.1:3000",
    spinnerStyle: "orbit" as const,
    repeaterSeed: null,
    onConsumeRepeaterSeed: () => {},
    onOpenInRepeater: () => {},
    onToggleIntercept: () => {},
    onResolveIntercept: () => {},
    onUpsertRewriteRule: () => {},
    onDeleteRewriteRule: () => {},
    onRefreshTraffic: () => {},
  };

  it("renders TrafficPane cleanly with Hex mode, filter shortcut hint, and escaped XSS payloads", () => {
    const xssPayload = '<img src=x onerror="alert(1)">';
    const xssExchange: TrafficExchangeItem = {
      id: 901,
      method: "POST",
      host: "127.0.0.1:3000",
      path: `/api/echo?q=${xssPayload}`,
      statusCode: 200,
      requestRaw: `POST /api/echo HTTP/1.1\nHost: 127.0.0.1:3000\n\n{"note":"${xssPayload}"}`,
      responseRaw: `HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"echo":"${xssPayload}"}`,
    };

    const historyHtml = renderToStaticMarkup(
      <TrafficPane {...baseProps} exchanges={[xssExchange]} section="history" />,
    );
    expect(historyHtml).toContain("Hex");
    expect(historyHtml).toContain(tr("en", "traffic.filterShortcutHint"));
    expect(historyHtml).not.toContain("<img ");
    expect(historyHtml).toContain("&lt;img");

    const hexViewHtml = renderToStaticMarkup(
      <HttpMessageView
        raw={`${xssPayload}${"Z".repeat(MAX_HEX_DUMP_BYTES + 32)}`}
        mode="hex"
        emptyText="Empty"
      />,
    );
    expect(hexViewHtml).toContain("<pre");
    expect(hexViewHtml).toContain("<code>");
    expect(hexViewHtml).toContain("00000000");
    expect(hexViewHtml).toContain(tr("en", "traffic.hexTruncated"));
    expect(hexViewHtml).not.toContain("<img ");
    expect(hexViewHtml).toContain("&lt;img");

    const diff = computeJsonRoleFieldDiff(
      JSON.stringify({ leaked: xssPayload, passwordHash: "raw-hash" }),
      JSON.stringify({ baselineOnly: "ok" }),
    );
    const diffHtml = renderToStaticMarkup(
      <JsonRoleDiffSummary diff={diff} roleALabel="user_a" roleBLabel="user_b" locale="vi" />,
    );
    expect(diffHtml).toContain(tr("vi", "traffic.jsonRoleDiff.title"));
    expect(diffHtml).toContain(tr("vi", "traffic.jsonRoleDiff.onlyRoleA"));
    expect(diffHtml).toContain("[REDACTED]");
    expect(diffHtml).not.toContain("raw-hash");
    expect(diffHtml).not.toContain("<img ");
    expect(diffHtml).toContain("&lt;img");
  });

  it("maintains 100% EN/VI i18n key parity including all Wave 19C keys", () => {
    const enDict = getI18nDictionary("en");
    const viDict = getI18nDictionary("vi");
    const enKeys = Object.keys(enDict).sort();
    const viKeys = Object.keys(viDict).sort();

    expect(viKeys).toEqual(enKeys);
    expect(getSupportedI18nKeys().length).toBe(enKeys.length);

    for (const key of [
      "traffic.mode.pretty",
      "traffic.mode.headers",
      "traffic.mode.raw",
      "traffic.mode.hex",
      "traffic.hexAriaLabel",
      "traffic.hexTruncated",
      "traffic.hexBytes",
      "traffic.filterShortcutHint",
      "traffic.jsonRoleDiff.title",
      "traffic.jsonRoleDiff.onlyRoleA",
      "traffic.jsonRoleDiff.onlyRoleB",
      "traffic.jsonRoleDiff.changed",
      "traffic.jsonRoleDiff.identical",
      "traffic.jsonRoleDiff.truncated",
    ]) {
      expect(enDict[key]?.trim().length, `missing EN key ${key}`).toBeGreaterThan(0);
      expect(viDict[key]?.trim().length, `missing VI key ${key}`).toBeGreaterThan(0);
    }
  });
});

function createMemoryStorage(): Storage {
  const backing = new Map<string, string>();
  return {
    get length() {
      return backing.size;
    },
    clear() {
      backing.clear();
    },
    getItem(key: string) {
      return backing.get(key) ?? null;
    },
    key(index: number) {
      return Array.from(backing.keys())[index] ?? null;
    },
    removeItem(key: string) {
      backing.delete(key);
    },
    setItem(key: string, value: string) {
      backing.set(key, value);
    },
  };
}

describe("S1-4 — Toggleable Traffic Columns & Persisted Request Color Tags (caido#372, #1552)", () => {
  const originalWindow = globalThis.window;

  afterEach(() => {
    if (originalWindow === undefined) {
      Reflect.deleteProperty(globalThis, "window");
    } else {
      Object.defineProperty(globalThis, "window", {
        value: originalWindow,
        configurable: true,
        writable: true,
      });
    }
  });

  const baseProps = {
    exchanges: LAB_SAMPLE_TRAFFIC,
    pendingIntercepts: [],
    rewriteRules: [],
    wsFrames: [],
    interceptEnabled: false,
    defaultTargetUrl: "http://127.0.0.1:3000",
    spinnerStyle: "orbit" as const,
    repeaterSeed: null,
    onConsumeRepeaterSeed: () => {},
    onOpenInRepeater: () => {},
    onToggleIntercept: () => {},
    onResolveIntercept: () => {},
    onUpsertRewriteRule: () => {},
    onDeleteRewriteRule: () => {},
    onRefreshTraffic: () => {},
  };

  it("persists column visibility in localStorage with safe JSON fallback and builds aligned CSS grid tracks", () => {
    const storage = createMemoryStorage();
    expect(loadTrafficColumnVisibility(storage)).toEqual(DEFAULT_TRAFFIC_COLUMN_VISIBILITY);

    const customized = {
      ...DEFAULT_TRAFFIC_COLUMN_VISIBILITY,
      host: false,
      size: false,
      time: true,
    };
    saveTrafficColumnVisibility(customized, storage);
    expect(loadTrafficColumnVisibility(storage)).toEqual(customized);

    const grid = buildTrafficGridTemplate(customized);
    expect(grid.startsWith("52px ")).toBe(true);
    expect(grid).toContain("68px"); // Time enabled
    expect(grid).not.toContain("72px"); // Size disabled

    // Malformed JSON and hostile shapes safely fall back to defaults
    storage.setItem(TRAFFIC_COLUMNS_STORAGE_KEY, "{broken-json");
    expect(loadTrafficColumnVisibility(storage)).toEqual(DEFAULT_TRAFFIC_COLUMN_VISIBILITY);

    storage.setItem(TRAFFIC_COLUMNS_STORAGE_KEY, JSON.stringify(["not", "an", "object"]));
    expect(loadTrafficColumnVisibility(storage)).toEqual(DEFAULT_TRAFFIC_COLUMN_VISIBILITY);

    storage.setItem(
      TRAFFIC_COLUMNS_STORAGE_KEY,
      JSON.stringify({ method: "yes", time: true, __proto__: { polluted: true } }),
    );
    expect(loadTrafficColumnVisibility(storage)).toEqual({
      ...DEFAULT_TRAFFIC_COLUMN_VISIBILITY,
      time: true,
    });
  });

  it("persists bounded request color tags, filters exchanges by tag, and survives corrupt storage", () => {
    expect(REQUEST_COLOR_TAGS.map((t) => t.value)).toEqual([
      "none",
      "red",
      "amber",
      "green",
      "blue",
      "purple",
    ]);
    expect(isActiveRequestColorTag("red")).toBe(true);
    expect(isActiveRequestColorTag("none")).toBe(false);
    expect(isActiveRequestColorTag("neon-pink")).toBe(false);

    const storage = createMemoryStorage();
    let tags = setRequestColorTagInMap({}, 1, "red");
    tags = setRequestColorTagInMap(tags, 2, "amber");
    tags = setRequestColorTagInMap(tags, 3, "purple");
    saveRequestColorTags(tags, storage);

    const reloaded = loadRequestColorTags(storage);
    expect(reloaded).toEqual({ 1: "red", 2: "amber", 3: "purple" });

    // Clearing a tag with "none" removes it cleanly
    const cleared = setRequestColorTagInMap(reloaded, 2, "none");
    saveRequestColorTags(cleared, storage);
    expect(loadRequestColorTags(storage)).toEqual({ 1: "red", 3: "purple" });

    // Tag filtering supports all, tagged, and specific semantic colors
    const sample = LAB_SAMPLE_TRAFFIC.slice(0, 3);
    const taggedMap = {
      [sample[0]?.id ?? 1]: "red" as const,
      [sample[2]?.id ?? 3]: "blue" as const,
    };
    expect(filterExchangesByColorTag(sample, taggedMap, "all")).toHaveLength(sample.length);
    expect(filterExchangesByColorTag(sample, taggedMap, "tagged").map((e) => e.id)).toEqual([
      sample[0]?.id,
      sample[2]?.id,
    ]);
    expect(filterExchangesByColorTag(sample, taggedMap, "red").map((e) => e.id)).toEqual([
      sample[0]?.id,
    ]);
    expect(filterExchangesByColorTag(sample, taggedMap, "green")).toEqual([]);

    // Bounded storage drops oldest entries deterministically
    expect(MAX_PERSISTED_COLOR_TAGS).toBe(2_000);
    let bounded: Record<number, "red" | "amber" | "green" | "blue" | "purple"> = {};
    for (let id = 1; id <= 5; id += 1) {
      bounded = setRequestColorTagInMap(bounded, id, "green", 3);
    }
    expect(Object.keys(bounded).map(Number)).toEqual([3, 4, 5]);
    saveRequestColorTags(bounded, storage, 3);
    expect(loadRequestColorTags(storage, 3)).toEqual({ 3: "green", 4: "green", 5: "green" });

    // Safe fallback on corrupt JSON and invalid entries
    storage.setItem(REQUEST_COLOR_TAGS_STORAGE_KEY, "{not-valid");
    expect(loadRequestColorTags(storage)).toEqual({});
    storage.setItem(
      REQUEST_COLOR_TAGS_STORAGE_KEY,
      JSON.stringify({
        entries: [
          [10, "blue"],
          [-5, "red"],
          [11, "invalid"],
          ["bad", "green"],
        ],
      }),
    );
    expect(loadRequestColorTags(storage)).toEqual({ 10: "blue" });
  });

  it("formats response bytes and extracts timing headers cleanly", () => {
    expect(formatTrafficBytes(0)).toBe("0 B");
    expect(formatTrafficBytes(512)).toBe("512 B");
    expect(formatTrafficBytes(2_048)).toBe("2.0 KB");
    expect(formatTrafficBytes(2 * 1024 * 1024)).toBe("2.00 MB");

    expect(
      computeExchangeResponseBytes({ responseRaw: 'HTTP/1.1 200 OK\n\n{"ok":true}' }),
    ).toBeGreaterThan(0);
    expect(extractExchangeTimingLabel("HTTP/1.1 200 OK\nX-Response-Time: 18ms\n\nok")).toBe("18ms");
    expect(extractExchangeTimingLabel("HTTP/1.1 200 OK\nServer-Timing: app;dur=42.6\n\nok")).toBe(
      "43 ms",
    );
    expect(extractExchangeTimingLabel("HTTP/1.1 200 OK\n\nok")).toBe("—");
  });

  it("rehydrates persisted column toggles and request color tags across TrafficPane remount", () => {
    const storage = createMemoryStorage();
    saveTrafficColumnVisibility(
      { ...DEFAULT_TRAFFIC_COLUMN_VISIBILITY, host: false, time: true },
      storage,
    );
    const firstId = LAB_SAMPLE_TRAFFIC[0]?.id ?? 1;
    saveRequestColorTags({ [firstId]: "purple" }, storage);

    Object.defineProperty(globalThis, "window", {
      value: { localStorage: storage },
      configurable: true,
      writable: true,
    });

    // First mount reads persisted columns and color tags
    const firstMountHtml = renderToStaticMarkup(
      <TrafficPane {...baseProps} section="history" initialColumnsMenuOpen />,
    );
    expect(firstMountHtml).toContain(`Columns (6/${TRAFFIC_COLUMNS.length})`);
    expect(firstMountHtml).toContain('aria-label="Traffic history columns"');
    expect(firstMountHtml).toContain('role="menuitemcheckbox"');
    expect(firstMountHtml).toContain("<span>Time</span>");
    expect(firstMountHtml).toContain(`aria-label="Tag request #${firstId} Purple"`);
    expect(firstMountHtml).toContain('aria-label="Filter purple tagged requests"');

    // Remount with tagFilter="purple" keeps only matching tagged exchange selected
    const remountHtml = renderToStaticMarkup(
      <TrafficPane {...baseProps} section="history" initialTagFilter="purple" />,
    );
    expect(remountHtml).toContain(`#${firstId}`);
    expect(remountHtml).toContain('aria-label="Filter purple tagged requests" aria-pressed="true"');
  });
});

function createFakeKeyWindow() {
  const listeners = new Set<EventListenerOrEventListenerObject>();
  const target: Pick<Window, "addEventListener" | "removeEventListener"> = {
    addEventListener(type: string, listener: EventListenerOrEventListenerObject) {
      if (type === "keydown") {
        listeners.add(listener);
      }
    },
    removeEventListener(type: string, listener: EventListenerOrEventListenerObject) {
      if (type === "keydown") {
        listeners.delete(listener);
      }
    },
  };
  const dispatchKeyDown = (init: {
    key: string;
    metaKey?: boolean;
    ctrlKey?: boolean;
    altKey?: boolean;
    shiftKey?: boolean;
    defaultPrevented?: boolean;
    target?: unknown;
  }) => {
    let prevented = Boolean(init.defaultPrevented);
    const preventDefault = vi.fn(() => {
      prevented = true;
    });
    const event = {
      key: init.key,
      metaKey: Boolean(init.metaKey),
      ctrlKey: Boolean(init.ctrlKey),
      altKey: Boolean(init.altKey),
      shiftKey: Boolean(init.shiftKey),
      target: init.target ?? { tagName: "DIV", isContentEditable: false },
      get defaultPrevented() {
        return prevented;
      },
      preventDefault,
    } as unknown as KeyboardEvent;
    for (const listener of [...listeners]) {
      if (typeof listener === "function") {
        listener(event);
      } else {
        listener.handleEvent(event);
      }
    }
    return { preventDefault, defaultPrevented: prevented };
  };
  return {
    target,
    dispatchKeyDown,
    listenerCount: () => listeners.size,
  };
}

describe("S1-4 — TrafficPane Active-Pane & Overlay Shortcut Gating", () => {
  const baseProps = {
    exchanges: LAB_SAMPLE_TRAFFIC,
    pendingIntercepts: [],
    rewriteRules: [],
    wsFrames: [],
    interceptEnabled: false,
    defaultTargetUrl: "http://127.0.0.1:3000",
    spinnerStyle: "orbit" as const,
    repeaterSeed: null,
    onConsumeRepeaterSeed: () => {},
    onOpenInRepeater: () => {},
    onToggleIntercept: () => {},
    onResolveIntercept: () => {},
    onUpsertRewriteRule: () => {},
    onDeleteRewriteRule: () => {},
    onRefreshTraffic: () => {},
  };

  it("skips window keydown binding and fires zero shortcuts when TrafficPane is inactive (isActive={false})", () => {
    for (const section of ["history", "repeater", "intercept"] as const) {
      const html = renderToStaticMarkup(
        <TrafficPane {...baseProps} section={section} isActive={false} />,
      );
      expect(html.length).toBeGreaterThan(0);

      const fakeWin = createFakeKeyWindow();
      const callbacks = {
        onFocusFilter: vi.fn(),
        onCloseColumnsMenu: vi.fn(),
        onClearFilter: vi.fn(),
        onNavNext: vi.fn(),
        onNavPrev: vi.fn(),
        onSendToRepeater: vi.fn(),
        onExecuteRepeater: vi.fn(),
        onExecuteIntercept: vi.fn(),
      };

      const cleanup = bindTrafficKeyboardShortcuts(fakeWin.target, {
        isActive: false,
        section,
        hasActiveFilter: true,
        columnsMenuOpen: false,
        isFilterInputFocused: () => false,
        hasSelection: true,
        canExecuteRepeater: true,
        canExecuteIntercept: true,
        ...callbacks,
      });

      expect(fakeWin.listenerCount()).toBe(0);

      const chords = [
        { key: "Enter", metaKey: true },
        { key: "r", metaKey: true },
        { key: "f", metaKey: true },
        { key: "j" },
        { key: "k" },
        { key: "Escape" },
      ];

      for (const chord of chords) {
        const result = fakeWin.dispatchKeyDown(chord);
        expect(result.preventDefault).not.toHaveBeenCalled();
        expect(
          resolveTrafficKeyboardAction(chord, {
            section,
            isActive: false,
            hasActiveFilter: true,
            columnsMenuOpen: false,
            isFilterInputFocused: false,
            hasSelection: true,
            canExecuteRepeater: true,
            canExecuteIntercept: true,
          }),
        ).toEqual({ kind: "none" });
      }

      for (const fn of Object.values(callbacks)) {
        expect(fn).not.toHaveBeenCalled();
      }
      cleanup();
    }
  });

  it("ignores defaultPrevented Esc from an app overlay to preserve search and tag filters, while active unprevented shortcuts fire normally", () => {
    const fakeWin = createFakeKeyWindow();
    let activeSearchQuery = "invoice";
    let activeTagFilter: "all" | "red" = "red";

    const callbacks = {
      onFocusFilter: vi.fn(),
      onCloseColumnsMenu: vi.fn(),
      onClearFilter: vi.fn(() => {
        activeSearchQuery = "";
        activeTagFilter = "all";
      }),
      onNavNext: vi.fn(),
      onNavPrev: vi.fn(),
      onSendToRepeater: vi.fn(),
      onExecuteRepeater: vi.fn(),
      onExecuteIntercept: vi.fn(),
    };

    const cleanupHistory = bindTrafficKeyboardShortcuts(fakeWin.target, {
      isActive: true,
      section: "history",
      hasActiveFilter: true,
      columnsMenuOpen: false,
      isFilterInputFocused: () => false,
      hasSelection: true,
      canExecuteRepeater: false,
      canExecuteIntercept: false,
      ...callbacks,
    });

    expect(fakeWin.listenerCount()).toBe(1);

    // Overlay already handled Esc and called preventDefault() -> filters must remain intact
    const handledEsc = fakeWin.dispatchKeyDown({ key: "Escape", defaultPrevented: true });
    expect(handledEsc.preventDefault).not.toHaveBeenCalled();
    expect(callbacks.onClearFilter).not.toHaveBeenCalled();
    expect(activeSearchQuery).toBe("invoice");
    expect(activeTagFilter).toBe("red");
    expect(
      resolveTrafficKeyboardAction(
        { key: "Escape", defaultPrevented: true },
        { section: "history", isActive: true, hasActiveFilter: true, hasSelection: true },
      ),
    ).toEqual({ kind: "none" });

    // Unprevented shortcuts on active history pane execute as expected
    fakeWin.dispatchKeyDown({ key: "j" });
    fakeWin.dispatchKeyDown({ key: "k" });
    fakeWin.dispatchKeyDown({ key: "f", metaKey: true });
    fakeWin.dispatchKeyDown({ key: "r", metaKey: true });
    expect(callbacks.onNavNext).toHaveBeenCalledTimes(1);
    expect(callbacks.onNavPrev).toHaveBeenCalledTimes(1);
    expect(callbacks.onFocusFilter).toHaveBeenCalledTimes(1);
    expect(callbacks.onSendToRepeater).toHaveBeenCalledTimes(1);

    // Unprevented Esc clears active search and tag filters
    const plainEsc = fakeWin.dispatchKeyDown({ key: "Escape", defaultPrevented: false });
    expect(plainEsc.preventDefault).toHaveBeenCalledTimes(1);
    expect(callbacks.onClearFilter).toHaveBeenCalledTimes(1);
    expect(activeSearchQuery).toBe("");
    expect(activeTagFilter).toBe("all");

    cleanupHistory();
    expect(fakeWin.listenerCount()).toBe(0);

    // Active repeater and intercept panes fire Cmd+Enter only when active and unprevented
    const cleanupRepeater = bindTrafficKeyboardShortcuts(fakeWin.target, {
      isActive: true,
      section: "repeater",
      hasActiveFilter: false,
      columnsMenuOpen: false,
      isFilterInputFocused: () => false,
      hasSelection: false,
      canExecuteRepeater: true,
      canExecuteIntercept: false,
      ...callbacks,
    });
    fakeWin.dispatchKeyDown({ key: "Enter", metaKey: true, defaultPrevented: true });
    expect(callbacks.onExecuteRepeater).not.toHaveBeenCalled();
    fakeWin.dispatchKeyDown({ key: "Enter", metaKey: true });
    expect(callbacks.onExecuteRepeater).toHaveBeenCalledTimes(1);
    cleanupRepeater();

    const cleanupIntercept = bindTrafficKeyboardShortcuts(fakeWin.target, {
      isActive: true,
      section: "intercept",
      hasActiveFilter: false,
      columnsMenuOpen: false,
      isFilterInputFocused: () => false,
      hasSelection: false,
      canExecuteRepeater: false,
      canExecuteIntercept: true,
      ...callbacks,
    });
    fakeWin.dispatchKeyDown({ key: "Enter", metaKey: true, defaultPrevented: true });
    expect(callbacks.onExecuteIntercept).not.toHaveBeenCalled();
    fakeWin.dispatchKeyDown({ key: "Enter", metaKey: true });
    expect(callbacks.onExecuteIntercept).toHaveBeenCalledTimes(1);
    cleanupIntercept();
    expect(fakeWin.listenerCount()).toBe(0);
  });
});
