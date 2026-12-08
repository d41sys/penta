import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { ApprovalModal, extractSafeCommandPrefix } from "./components/ApprovalModal";
import { buildSideBySideRows, ComparerPane, previewDiff } from "./components/ComparerPane";
import { DocsNotesPane } from "./components/DocsNotesPane";
import {
  applyIntruderPayloadsForMode,
  INTRUDER_MODES,
  IntruderPane,
} from "./components/IntruderPane";
import { isFailedAlertDelivery, SettingsPane } from "./components/SettingsPane";
import {
  ANNOTATION_COLORS,
  HistoryPane,
  normalizeAnnotationColor,
} from "./components/traffic/HistoryPane";
import { InterceptPane } from "./components/traffic/InterceptPane";
import { RepeaterPane } from "./components/traffic/RepeaterPane";
import {
  buildRepeaterSnippetFallback,
  CODE_SNIPPET_OPTIONS,
} from "./components/traffic/trafficShared";
import { DEFAULT_APPEARANCE } from "./lib/appearance";
import { getI18nDictionary, getSupportedI18nKeys, I18N_KEYS, tr } from "./lib/i18n";
import { LAB_SAMPLE_TRAFFIC } from "./lib/ipc";
import type { AlertDeliveryItem, HostPaceStatsItem, LlmConfig, PendingApproval } from "./lib/types";

describe("i18n EN/VI dictionary parity (#49)", () => {
  it("provides 65+ keys with 100% EN/VI parity and zero missing or empty values", () => {
    const supportedKeys = getSupportedI18nKeys();
    expect(supportedKeys.length).toBeGreaterThanOrEqual(65);
    expect(supportedKeys).toEqual(I18N_KEYS);

    const enDict = getI18nDictionary("en");
    const viDict = getI18nDictionary("vi");
    const enKeys = Object.keys(enDict).sort();
    const viKeys = Object.keys(viDict).sort();

    expect(viKeys).toEqual(enKeys);
    for (const key of enKeys) {
      expect(enDict[key]?.trim().length, `empty EN value for ${key}`).toBeGreaterThan(0);
      expect(viDict[key]?.trim().length, `empty VI value for ${key}`).toBeGreaterThan(0);
      expect(tr("en", key)).toBe(enDict[key]);
      expect(tr("vi", key)).toBe(viDict[key]);
    }

    expect(tr("en", "__proto__", "safe")).toBe("safe");
    expect(tr("vi", "constructor", "safe")).toBe("safe");
  });
});

describe("ApprovalModal always-allow prefix guard (#34)", () => {
  it("extracts safe prefixes for non-denylisted commands and blocks denylisted or compound commands", () => {
    expect(extractSafeCommandPrefix("httpx -silent -u http://127.0.0.1:3000")).toEqual({
      eligible: true,
      prefix: "httpx -silent",
      binary: "httpx",
      reason: null,
    });
    expect(extractSafeCommandPrefix("/usr/local/bin/ffuf -u http://127.0.0.1:3000/FUZZ")).toEqual({
      eligible: true,
      prefix: "/usr/local/bin/ffuf -u",
      binary: "ffuf",
      reason: null,
    });
    expect(extractSafeCommandPrefix("nuclei")).toEqual({
      eligible: true,
      prefix: "nuclei",
      binary: "nuclei",
      reason: null,
    });

    for (const deniedCmd of [
      "sqlmap -u http://127.0.0.1:3000/api?id=1",
      "bash -c 'id'",
      "/bin/sh -c whoami",
      "python3 -c 'print(1)'",
      "sudo httpx -u http://127.0.0.1:3000",
      "nmap -sV 127.0.0.1",
      "rm -rf /tmp/test",
    ]) {
      const res = extractSafeCommandPrefix(deniedCmd);
      expect(res.eligible, `expected denylist rejection for ${deniedCmd}`).toBe(false);
      expect(res.prefix).toBeNull();
      expect(res.reason).toMatch(/denylist/i);
    }

    for (const compoundCmd of [
      "httpx -u http://127.0.0.1:3000 | grep 200",
      "curl http://127.0.0.1:3000 && id",
      "httpx -u http://127.0.0.1:3000; uname -a",
      "httpx -u $(whoami)",
      "httpx -u http://127.0.0.1:3000 > out.txt",
    ]) {
      const res = extractSafeCommandPrefix(compoundCmd);
      expect(res.eligible, `expected compound rejection for ${compoundCmd}`).toBe(false);
      expect(res.reason).toMatch(/compound/i);
    }

    expect(extractSafeCommandPrefix("   ").eligible).toBe(false);
    expect(extractSafeCommandPrefix('httpx -H "unclosed').eligible).toBe(false);
    expect(extractSafeCommandPrefix("FOO=bar httpx -u http://127.0.0.1:3000").eligible).toBe(false);
  });

  it("renders enabled Always allow prefix for safe commands and disabled denylist warning for blocked commands", () => {
    const safeApproval: PendingApproval = {
      pluginId: "httpx",
      actionSummary: "Probe target with httpx",
      commandPreview: "httpx -silent -u http://127.0.0.1:3000",
      risk: "active",
      reason: "Active HTTP probe requires confirmation.",
    };
    const safeHtml = renderToStaticMarkup(
      <ApprovalModal approval={safeApproval} onApprove={() => {}} onDeny={() => {}} />,
    );
    expect(safeHtml).toContain("Always allow prefix (httpx -silent)");
    expect(safeHtml).not.toContain('disabled=""');

    const blockedApproval: PendingApproval = {
      pluginId: "sqlmap",
      actionSummary: "Run sqlmap verification",
      commandPreview: "sqlmap -u http://127.0.0.1:3000/api/products?q=1",
      risk: "intrusive",
      reason: "Intrusive SQLi check.",
    };
    const blockedHtml = renderToStaticMarkup(
      <ApprovalModal approval={blockedApproval} onApprove={() => {}} onDeny={() => {}} />,
    );
    expect(blockedHtml).toContain("Always-allow blocked by denylist");
    expect(blockedHtml).toContain("Always allow prefix");
    expect(blockedHtml).toContain('disabled=""');

    const viHtml = renderToStaticMarkup(
      <ApprovalModal approval={safeApproval} locale="vi" onApprove={() => {}} onDeny={() => {}} />,
    );
    expect(viHtml).toContain(tr("vi", "approval.alwaysAllowPrefix"));
    expect(viHtml).toContain(tr("vi", "action.cancel"));
  });
});

describe("ComparerPane Unified vs Side-by-Side diff (#48)", () => {
  it("pairs equal, modified, inserted, and deleted lines cleanly in buildSideBySideRows", () => {
    const diff = previewDiff("line-1\nold-a\nold-b", "line-1\nnew-a\nnew-b\nextra-c", false);
    const rows = buildSideBySideRows(diff.lines);
    expect(rows).toHaveLength(4);

    expect(rows[0]).toMatchObject({
      leftLine: 1,
      leftText: "line-1",
      leftKind: "equal",
      rightLine: 1,
      rightText: "line-1",
      rightKind: "equal",
    });
    expect(rows[1]).toMatchObject({
      leftLine: 2,
      leftText: "old-a",
      leftKind: "removed",
      rightLine: 2,
      rightText: "new-a",
      rightKind: "added",
    });
    expect(rows[2]).toMatchObject({
      leftLine: 3,
      leftText: "old-b",
      leftKind: "removed",
      rightLine: 3,
      rightText: "new-b",
      rightKind: "added",
    });
    expect(rows[3]).toMatchObject({
      leftLine: null,
      leftText: "",
      leftKind: "empty",
      rightLine: 4,
      rightText: "extra-c",
      rightKind: "added",
    });
  });

  it("renders Unified and Side-by-Side views and supports Vietnamese locale", () => {
    const diff = previewDiff("X-Role: user_a\nsecret: no", "X-Role: user_b\nsecret: yes", false);

    const unifiedHtml = renderToStaticMarkup(
      <ComparerPane exchanges={LAB_SAMPLE_TRAFFIC} initialLayout="unified" initialDiff={diff} />,
    );
    expect(unifiedHtml).toContain("Unified");
    expect(unifiedHtml).toContain("Side-by-Side");
    expect(unifiedHtml).toContain('aria-label="Unified diff view"');

    const sbsHtml = renderToStaticMarkup(
      <ComparerPane
        exchanges={LAB_SAMPLE_TRAFFIC}
        initialLayout="side_by_side"
        initialDiff={diff}
      />,
    );
    expect(sbsHtml).toContain('aria-label="Side-by-side diff view"');
    expect(sbsHtml).toContain("Left");
    expect(sbsHtml).toContain("Right");
    expect(sbsHtml).toContain("X-Role: user_a");
    expect(sbsHtml).toContain("X-Role: user_b");

    const viHtml = renderToStaticMarkup(
      <ComparerPane
        exchanges={LAB_SAMPLE_TRAFFIC}
        locale="vi"
        initialLayout="side_by_side"
        initialDiff={diff}
      />,
    );
    expect(viHtml).toContain(tr("vi", "comparer.layoutSideBySide"));
    expect(viHtml).toContain(tr("vi", "comparer.leftColumn"));
    expect(viHtml).toContain(tr("vi", "comparer.rightColumn"));
  });
});

describe("IntruderPane 4 Burp attack modes (#46)", () => {
  it("renders all 4 attack modes (sniper, battering_ram, pitchfork, cluster_bomb)", () => {
    expect(INTRUDER_MODES.map((m) => m.value)).toEqual([
      "sniper",
      "battering_ram",
      "pitchfork",
      "cluster_bomb",
    ]);

    const html = renderToStaticMarkup(
      <IntruderPane defaultTargetUrl="http://127.0.0.1:3000" initialMode="cluster_bomb" />,
    );
    expect(html).toContain('data-mode="sniper"');
    expect(html).toContain('data-mode="battering_ram"');
    expect(html).toContain('data-mode="pitchfork"');
    expect(html).toContain('data-mode="cluster_bomb"');
    expect(html).toContain("Sniper");
    expect(html).toContain("Battering Ram");
    expect(html).toContain("Pitchfork");
    expect(html).toContain("Cluster Bomb");
    expect(html).toContain("Cartesian product");

    const viHtml = renderToStaticMarkup(
      <IntruderPane
        defaultTargetUrl="http://127.0.0.1:3000"
        locale="vi"
        initialMode="battering_ram"
      />,
    );
    expect(viHtml).toContain(tr("vi", "intruder.run"));
    expect(viHtml).toContain(tr("vi", "intruder.mode.battering_ram.desc"));
  });

  it("substitutes markers accurately for each attack mode", () => {
    const tpl = "http://127.0.0.1:3000/api/§a§/items/§b§";
    expect(applyIntruderPayloadsForMode(tpl, ["42"], "sniper", 0)).toBe(
      "http://127.0.0.1:3000/api/42/items/b",
    );
    expect(applyIntruderPayloadsForMode(tpl, ["42"], "sniper", 1)).toBe(
      "http://127.0.0.1:3000/api/a/items/42",
    );
    expect(applyIntruderPayloadsForMode(tpl, ["99"], "battering_ram")).toBe(
      "http://127.0.0.1:3000/api/99/items/99",
    );
    expect(applyIntruderPayloadsForMode(tpl, ["alice", "102"], "pitchfork")).toBe(
      "http://127.0.0.1:3000/api/alice/items/102",
    );
    expect(applyIntruderPayloadsForMode(tpl, ["admin", "999"], "cluster_bomb")).toBe(
      "http://127.0.0.1:3000/api/admin/items/999",
    );
  });
});

describe("DocsNotesPane editable SKILL.md playbook editor (#31)", () => {
  it("renders editable SKILL.md textarea and Save Playbook button in skills tab", () => {
    const html = renderToStaticMarkup(
      <DocsNotesPane
        notes="# Engagement"
        onChangeNotes={() => {}}
        onSaveNotes={() => {}}
        notesSavedLabel="Saved"
        onPasteToTerminal={() => {}}
        initialTab="skills"
      />,
    );
    expect(html).toContain("SKILL.md");
    expect(html).toContain('aria-label="Playbook SKILL.md editor"');
    expect(html).toContain("<textarea");
    expect(html).toContain("Save Playbook");
    expect(html).toContain("# API Surface &amp; Endpoint Review");

    const viHtml = renderToStaticMarkup(
      <DocsNotesPane
        notes="# Engagement"
        onChangeNotes={() => {}}
        onSaveNotes={() => {}}
        notesSavedLabel="Saved"
        onPasteToTerminal={() => {}}
        locale="vi"
        initialTab="skills"
      />,
    );
    expect(viHtml).toContain(tr("vi", "docs.savePlaybook"));
    expect(viHtml).toContain(tr("vi", "docs.playbooks"));
  });
});

describe("SettingsPane Archive Restore, Alert Retry, and Noise Refresh (#39, #42, #58)", () => {
  const llmConfig: LlmConfig = {
    provider: "ollama",
    baseUrl: "http://127.0.0.1:11434/v1/chat/completions",
    model: "llama3.1",
    apiKey: "",
  };

  it("identifies failed alert deliveries and renders Restore Archive, Alert Retry, and Noise Refresh controls", () => {
    expect(isFailedAlertDelivery({ status: "sent" })).toBe(false);
    expect(isFailedAlertDelivery({ status: "SENT" })).toBe(false);
    expect(isFailedAlertDelivery({ status: "failed" })).toBe(true);
    expect(isFailedAlertDelivery({ status: "error" })).toBe(true);

    const deliveries: AlertDeliveryItem[] = [
      {
        id: 11,
        channel_id: "ch-1",
        channel_name: "SecOps Slack",
        timestamp_ms: 1_700_000_000_000,
        status: "failed",
        http_status: 502,
        latency_ms: 210,
        error_text: "upstream timeout",
        payload_json: "{}",
      },
      {
        id: 12,
        channel_id: "ch-2",
        channel_name: "Audit Webhook",
        timestamp_ms: 1_700_000_001_000,
        status: "sent",
        http_status: 200,
        latency_ms: 25,
        error_text: "",
        payload_json: "{}",
      },
    ];
    const paceStats: HostPaceStatsItem[] = [
      {
        host: "127.0.0.1:3000",
        requests_total: 42,
        throttle_events: 2,
        backoff_active: false,
      },
    ];

    const html = renderToStaticMarkup(
      <SettingsPane
        appearance={DEFAULT_APPEARANCE}
        onChangeAppearance={() => {}}
        scopeHosts={["127.0.0.1:3000"]}
        denyHosts={[]}
        allowLoopbackLab={true}
        vaultRoles={[]}
        llmConfig={llmConfig}
        workspaceDir="/tmp/penta-lab"
        onSaveScope={() => {}}
        onStoreVaultRole={() => {}}
        onChangeLlmConfig={() => {}}
        initialAlertDeliveries={deliveries}
        initialPaceStats={paceStats}
      />,
    );

    expect(html).toContain('id="penta-restore-archive-path"');
    expect(html).toContain("Destination directory");
    expect(html).not.toContain("into the active workspace");
    expect(html).toContain("Restore Archive");
    expect(html).toContain('aria-label="Retry alert delivery 11 for SecOps Slack"');
    expect(html).not.toContain('aria-label="Retry alert delivery 12 for Audit Webhook"');
    expect(html).toContain("Refresh Stats");
    expect(html).toContain("127.0.0.1:3000: 42 req");
    expect(html).toContain("2 throttled");

    const viHtml = renderToStaticMarkup(
      <SettingsPane
        appearance={{ ...DEFAULT_APPEARANCE, locale: "vi" }}
        onChangeAppearance={() => {}}
        scopeHosts={["127.0.0.1:3000"]}
        denyHosts={[]}
        allowLoopbackLab={true}
        vaultRoles={[]}
        llmConfig={llmConfig}
        workspaceDir="/tmp/penta-lab"
        onSaveScope={() => {}}
        onStoreVaultRole={() => {}}
        onChangeLlmConfig={() => {}}
        initialAlertDeliveries={deliveries}
      />,
    );
    expect(viHtml).toContain(tr("vi", "settings.restoreArchive"));
    expect(viHtml).toContain(tr("vi", "settings.refreshStats"));
    expect(viHtml).toContain(tr("vi", "settings.retryDelivery"));
  });
});

describe("Traffic pane Repeater CodeGen/Decoder/Comparer & History Color Tag / Purge Host (#45, #48, #51, #53, #60)", () => {
  const baseProps = {
    exchanges: LAB_SAMPLE_TRAFFIC,
    pendingIntercepts: [],
    rewriteRules: [],
    wsFrames: [],
    interceptEnabled: false,
    isTabActive: true,
    proxyAddr: null,
    openingBrowser: false,
    onOpenBrowser: () => {},
    defaultTargetUrl: "http://127.0.0.1:3000",
    spinnerStyle: "orbit" as const,
    repeaterSeed: null,
    onConsumeRepeaterSeed: () => {},
    onToggleIntercept: () => {},
    onResolveIntercept: () => {},
    onUpsertRewriteRule: () => {},
    onDeleteRewriteRule: () => {},
    onRefreshTraffic: () => {},
  };

  it("supports all 5 snippet languages and redacts sensitive headers in fallback snippets", () => {
    expect(CODE_SNIPPET_OPTIONS.map((o) => o.alias)).toEqual([
      "curl",
      "python",
      "javascript",
      "go",
      "httpie",
    ]);

    const headers = { Authorization: "Bearer super-secret", "X-Test": "1" };
    for (const opt of CODE_SNIPPET_OPTIONS) {
      const code = buildRepeaterSnippetFallback(
        "POST",
        "http://127.0.0.1:3000/api/test",
        headers,
        '{"a":1}',
        opt.value,
      );
      expect(code).not.toContain("super-secret");
      expect(code).toContain("<REDACTED>");
    }
  });

  it("renders Repeater Copy as Code, Send to Decoder, and Send to Comparer controls", () => {
    const html = renderToStaticMarkup(<RepeaterPane {...baseProps} />);
    expect(html).toContain('aria-label="Repeater code language"');
    expect(html).toContain('aria-label="Raw HTTP request"');
    expect(html).toContain("GET / HTTP/1.1\nHost: 127.0.0.1:3000\n\n");
    expect(html).toContain("Session &amp; Macros");
    expect(html).toContain("Copy as Code");
    expect(html).toContain("Send to Decoder");
    expect(html).toContain("Send to Comparer");
  });

  it("restores a legacy Repeater draft without losing its URL, authorization, or body", () => {
    const legacy = [
      {
        id: "rep-1",
        name: "Saved draft",
        method: "PUT",
        url: "https://example.com:8443/messages?id=2",
        authHeader: "Bearer legacy-token",
        body: "old draft body",
      },
    ];
    vi.stubGlobal("window", {
      localStorage: {
        getItem: (key: string) =>
          key === "penta-repeater-tabs-v1" ? JSON.stringify(legacy) : null,
      },
    });
    try {
      const html = renderToStaticMarkup(<RepeaterPane {...baseProps} />);
      expect(html).toContain("Saved draft");
      expect(html).toContain('value="https://example.com:8443"');
      expect(html).toContain(
        "PUT /messages?id=2 HTTP/1.1\nHost: example.com:8443\nAuthorization: Bearer legacy-token\n\nold draft body",
      );
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("shows complete editable request and response messages in the intercept queue", () => {
    const html = renderToStaticMarkup(
      <InterceptPane
        {...baseProps}
        pendingIntercepts={[
          {
            id: 1,
            phase: "request",
            method: "POST",
            host: "127.0.0.1:3000",
            path: "/message",
            headers: { Cookie: "theme=dark", "Content-Type": "text/plain" },
            body_utf8: "draft message",
          },
          {
            id: 2,
            phase: "response",
            method: "POST",
            host: "127.0.0.1:3000",
            path: "/message",
            status_code: 201,
            headers: { "Set-Cookie": "theme=dark\nlang=en" },
            body_utf8: "message created",
          },
        ]}
      />,
    );
    expect(html).toContain(
      "POST /message HTTP/1.1\nHost: 127.0.0.1:3000\nCookie: theme=dark\nContent-Type: text/plain\n\ndraft message",
    );
    expect(html).toContain(
      "HTTP/1.1 201 Created\nSet-Cookie: theme=dark\nSet-Cookie: lang=en\n\nmessage created",
    );
    expect(html.match(/Send to Repeater/g)).toHaveLength(1);
  });

  it("renders HTTP History Color Tag selector and Purge Host alongside Purge All", () => {
    expect(ANNOTATION_COLORS.map((c) => c.value)).toEqual([
      "accent",
      "danger",
      "warn",
      "ok",
      "info",
    ]);
    expect(normalizeAnnotationColor("danger")).toBe("danger");
    expect(normalizeAnnotationColor("unknown")).toBe("accent");

    const historyHtml = renderToStaticMarkup(<HistoryPane {...baseProps} />);
    expect(historyHtml).toContain('aria-label="Color tag"');
    expect(historyHtml).toContain("Save tag");
    expect(historyHtml).toContain('aria-label="Host to purge (e.g. 127.0.0.1:3000)"');
    expect(historyHtml).toContain("Purge Host");
    expect(historyHtml).toContain("Purge All");

    const viHistoryHtml = renderToStaticMarkup(<HistoryPane {...baseProps} locale="vi" />);
    expect(viHistoryHtml).toContain(tr("vi", "traffic.purgeHost"));
    expect(viHistoryHtml).toContain(tr("vi", "traffic.purgeAll"));
    expect(viHistoryHtml).toContain(tr("vi", "traffic.colorTag"));
  });
});
