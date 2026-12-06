import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import {
  CommandPalette,
  type PaletteAction,
  parseSideQuestionShortcut,
} from "./components/CommandPalette";
import { buildHierarchicalSiteMap, DualGraphPane } from "./components/DualGraphPane";
import {
  isOfflineStaticPlugin,
  PluginSidebar,
  validateJsonParamsInput,
} from "./components/PluginSidebar";
import { STARTER_PLUGINS } from "./lib/ipc";
import type { GraphNodeData, PluginItem } from "./lib/types";

describe("Issue #137 — CommandPalette /btw shortcut", () => {
  it("parseSideQuestionShortcut detects bare /btw and /btw <question> cleanly", () => {
    expect(parseSideQuestionShortcut("/btw")).toEqual({ isShortcut: true, question: "" });
    expect(parseSideQuestionShortcut("  /BTW   ")).toEqual({ isShortcut: true, question: "" });
    expect(parseSideQuestionShortcut("/btw what is this header?")).toEqual({
      isShortcut: true,
      question: "what is this header?",
    });
    expect(parseSideQuestionShortcut("  /btw   why is CORS failing?  ")).toEqual({
      isShortcut: true,
      question: "why is CORS failing?",
    });

    expect(parseSideQuestionShortcut("")).toEqual({ isShortcut: false, question: "" });
    expect(parseSideQuestionShortcut("/btwfoo")).toEqual({ isShortcut: false, question: "" });
    expect(parseSideQuestionShortcut("ask /btw later")).toEqual({
      isShortcut: false,
      question: "",
    });
  });

  it("renders dedicated Ask Side-Question (/btw) command when onOpenSideQuestion is provided", () => {
    const actions: PaletteAction[] = [
      { id: "open-term", label: "New Terminal", group: "Workspace", run: () => {} },
    ];
    const html = renderToStaticMarkup(
      <CommandPalette open actions={actions} onClose={() => {}} onOpenSideQuestion={() => {}} />,
    );
    expect(html).toContain("Ask Side-Question (/btw)");
    expect(html).toContain('role="combobox"');
    expect(html).toContain('role="listbox"');
    expect(html).toContain('role="option"');
    expect(html).toContain("aria-activedescendant=");
  });

  it("surfaces dynamic Ask /btw: <question> option as active selection when typing /btw <question>", () => {
    const actions: PaletteAction[] = [
      { id: "open-term", label: "New Terminal", group: "Workspace", run: () => {} },
    ];
    const html = renderToStaticMarkup(
      <CommandPalette
        open
        actions={actions}
        onClose={() => {}}
        onOpenSideQuestion={() => {}}
        initialQuery="/btw what is this header?"
      />,
    );
    expect(html).toContain("Ask /btw: ");
    expect(html).toContain("what is this header?");
    expect(html).toContain("Ask Side-Question (");
    expect(html).toContain('<mark class="wb-palette-match">/btw</mark>');
    expect(html).toContain('aria-selected="true"');
    expect(html).toContain("btw-side-question-query");
  });
});

describe("Issue #137 — DualGraphPane Hierarchical Site Map & Repeater Seeding", () => {
  const sampleNodes: GraphNodeData[] = [
    {
      id: "origin-https",
      kind: "ORIGIN",
      label: "https://api.example.com",
      metadata: JSON.stringify({ in_scope: true }),
    },
    {
      id: "origin-http",
      kind: "ORIGIN",
      label: "http://127.0.0.1:3000",
      metadata: JSON.stringify({ in_scope: true }),
    },
    {
      id: "origin-oos",
      kind: "ORIGIN",
      label: "https://cdn.thirdparty.net",
      metadata: JSON.stringify({ in_scope: false }),
    },
    {
      id: "ep-1",
      kind: "ENDPOINT",
      label: "GET https://api.example.com/v1/invoices/{id}",
      metadata: JSON.stringify({
        method: "GET",
        url: "https://api.example.com/v1/invoices/{id}",
      }),
    },
    {
      id: "ep-2",
      kind: "ENDPOINT",
      label: "POST https://api.example.com/v1/invoices/export",
      metadata: JSON.stringify({
        method: "POST",
        url: "https://api.example.com/v1/invoices/export",
        sample_body: '{"format":"csv"}',
      }),
    },
    {
      id: "ep-3",
      kind: "ENDPOINT",
      label: "GET /search?q=test",
      metadata: JSON.stringify({
        host: "http://127.0.0.1:3000",
        method: "GET",
      }),
    },
    {
      id: "finding-1",
      kind: "FINDING",
      label: "IDOR on invoice endpoint",
      metadata: JSON.stringify({ assetId: "ep-1" }),
    },
    {
      id: "finding-2",
      kind: "FINDING",
      label: "Missing authz on https://api.example.com/v1/invoices/export",
    },
  ];

  it("buildHierarchicalSiteMap groups origins deterministically with TLS padlock, nested segments, and finding rollups", () => {
    const tree = buildHierarchicalSiteMap(sampleNodes);
    expect(tree.map((o) => o.origin)).toEqual([
      "http://127.0.0.1:3000",
      "https://api.example.com",
      "https://cdn.thirdparty.net",
    ]);

    const httpOrigin = tree[0];
    const httpsOrigin = tree[1];
    const oosOrigin = tree[2];

    expect(httpOrigin?.scheme).toBe("http");
    expect(httpOrigin?.tlsPadlock).toBe(false);
    expect(httpOrigin?.inScope).toBe(true);
    expect(httpOrigin?.children.map((c) => c.segment)).toEqual(["search"]);

    expect(httpsOrigin?.scheme).toBe("https");
    expect(httpsOrigin?.host).toBe("api.example.com");
    expect(httpsOrigin?.tlsPadlock).toBe(true);
    expect(httpsOrigin?.inScope).toBe(true);
    expect(httpsOrigin?.methods).toEqual(["GET", "POST"]);
    expect(httpsOrigin?.findingCount).toBe(2);
    expect(httpsOrigin?.endpointCount).toBe(2);

    const v1Node = httpsOrigin?.children[0];
    expect(v1Node?.segment).toBe("v1");
    expect(v1Node?.fullPath).toBe("/v1");
    expect(v1Node?.findingCount).toBe(2);

    const invoicesNode = v1Node?.children[0];
    expect(invoicesNode?.segment).toBe("invoices");
    expect(invoicesNode?.fullPath).toBe("/v1/invoices");
    expect(invoicesNode?.findingCount).toBe(2);
    expect(invoicesNode?.children.map((c) => c.segment)).toEqual(["{id}", "export"]);
    expect(invoicesNode?.children[0]?.findingCount).toBe(1);
    expect(invoicesNode?.children[1]?.findingCount).toBe(1);
    expect(invoicesNode?.children[1]?.sampleBody).toBe('{"format":"csv"}');

    expect(oosOrigin?.inScope).toBe(false);
    expect(oosOrigin?.tlsPadlock).toBe(true);
  });

  it("DualGraphPane renders Graph/Site Map toggle, accessible tree with HTTPS/HTTP badges, and Send to Repeater buttons", () => {
    const html = renderToStaticMarkup(
      <DualGraphPane
        assetNodes={sampleNodes}
        assetEdges={[]}
        explorationNodes={[]}
        explorationEdges={[]}
        onRefreshGraphs={() => {}}
        onSeedRepeater={() => {}}
        initialView="sitemap"
      />,
    );

    expect(html).toContain("Graph (8)");
    expect(html).toContain("Site Map (3)");
    expect(html).toContain('aria-label="Hierarchical site map"');
    expect(html).toContain('aria-label="Endpoints under https://api.example.com"');
    expect(html).toContain('aria-pressed="true"');
    expect(html).toContain("HTTPS");
    expect(html).toContain("HTTP");
    expect(html).toContain("api.example.com");
    expect(html).toContain("127.0.0.1:3000");
    expect(html).toContain("2 findings");
    expect(html).toContain("Send to Repeater");
    expect(html).toContain(
      'aria-label="Send GET https://api.example.com/v1/invoices/{id} to Repeater"',
    );
  });
});

describe("Issue #137 — PluginSidebar Custom Tool Execution & Offline Static Badge", () => {
  it("validateJsonParamsInput accepts valid JSON objects and rejects arrays, primitives, and malformed JSON", () => {
    expect(validateJsonParamsInput("")).toEqual({ ok: true, value: {} });
    expect(validateJsonParamsInput("   ")).toEqual({ ok: true, value: {} });
    expect(validateJsonParamsInput('{"id":"101","limit":5}')).toEqual({
      ok: true,
      value: { id: "101", limit: 5 },
    });

    const arrRes = validateJsonParamsInput("[1, 2, 3]");
    expect(arrRes.ok).toBe(false);

    const nullRes = validateJsonParamsInput("null");
    expect(nullRes.ok).toBe(false);

    const primNum = validateJsonParamsInput("42");
    expect(primNum.ok).toBe(false);

    const primStr = validateJsonParamsInput('"hello"');
    expect(primStr.ok).toBe(false);

    const malformed = validateJsonParamsInput('{"id":');
    expect(malformed.ok).toBe(false);
  });

  it("isOfflineStaticPlugin identifies network:none and offline reversing plugins cleanly", () => {
    const makePlugin = (
      id: string,
      overrides?: Partial<PluginItem> & { network?: string; sandbox?: { network?: string } },
    ) => ({
      id,
      name: id,
      summary: `${id} analyzer`,
      capabilities: [],
      ...overrides,
    });

    for (const toolId of ["kraftwerk", "floss", "capa", "yara-x", "jadx"]) {
      expect(isOfflineStaticPlugin(makePlugin(toolId))).toBe(true);
    }

    expect(isOfflineStaticPlugin(makePlugin("custom-bin", { network: "none" }))).toBe(true);
    expect(
      isOfflineStaticPlugin(makePlugin("custom-sandbox", { sandbox: { network: "none" } })),
    ).toBe(true);
    expect(
      isOfflineStaticPlugin(makePlugin("custom-cap", { capabilities: ["binary-reversing"] })),
    ).toBe(true);

    const httpx = STARTER_PLUGINS.find((p) => p.id === "httpx");
    const sqlmap = STARTER_PLUGINS.find((p) => p.id === "sqlmap");
    expect(httpx).toBeDefined();
    expect(sqlmap).toBeDefined();
    if (httpx && sqlmap) {
      expect(isOfflineStaticPlugin(httpx)).toBe(false);
      expect(isOfflineStaticPlugin(sqlmap)).toBe(false);
    }
  });

  it("PluginSidebar renders Offline Static badge for offline reversing plugins", () => {
    const offlinePlugins: PluginItem[] = [
      ...STARTER_PLUGINS,
      {
        id: "floss",
        name: "floss",
        version: "3.1.0",
        summary: "Extract obfuscated strings from binaries offline (network: none).",
        tier: 1,
        risk: "passive",
        capabilities: ["binary-reversing", "offline-static"],
        guideMarkdown: "# floss",
        installed: true,
        ephemeralSupported: true,
      },
    ];

    const html = renderToStaticMarkup(
      <PluginSidebar
        plugins={offlinePlugins}
        activeGuide={offlinePlugins[offlinePlugins.length - 1] ?? null}
        onSelectGuide={() => {}}
        onRequestInstall={() => {}}
        onPasteToTerminal={() => {}}
      />,
    );

    expect(html).toContain("floss");
    expect(html).toContain("Offline Static");
  });

  it("PluginSidebar Custom Tools tab renders Execute button alongside Dry-Run", () => {
    const html = renderToStaticMarkup(
      <PluginSidebar
        plugins={STARTER_PLUGINS}
        activeGuide={STARTER_PLUGINS[0] ?? null}
        onSelectGuide={() => {}}
        onRequestInstall={() => {}}
        onPasteToTerminal={() => {}}
        initialTab="custom"
      />,
    );

    expect(html).toContain("Dry-Run");
    expect(html).toContain("Execute");
    expect(html).toContain('aria-label="Custom tool dry-run JSON parameters"');
  });
});
