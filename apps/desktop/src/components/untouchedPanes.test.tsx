import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { DEFAULT_APPEARANCE } from "../lib/appearance";
import type { LlmConfig, PendingApproval, TrafficExchangeItem } from "../lib/types";
import { PaneErrorBoundary } from "../PaneErrorBoundary";
import { ApprovalModal } from "./ApprovalModal";
import { CodeViewer } from "./CodeViewer";
import { ComparerPane, previewDiff } from "./ComparerPane";
import { DashboardPane } from "./DashboardPane";
import {
  analyzePreviewEntropy,
  base64UrlDecode,
  computeMonobitOnesRatio,
  DecoderPane,
  hexDecode,
  isInsecureJwtAlgorithm,
  previewInspectJwt,
  runBrowserPreviewStep,
} from "./DecoderPane";
import { DocsNotesPane } from "./DocsNotesPane";
import { applyIntruderPayload, clampMaxRequests, IntruderPane } from "./IntruderPane";
import { MentorPane } from "./MentorPane";
import { SettingsPane } from "./SettingsPane";
import { SideQuestionDrawer } from "./SideQuestionDrawer";
import { buildCurlCommand, TrafficPane } from "./TrafficPane";

describe("TrafficPane.buildCurlCommand shell escaping", () => {
  it("single-quote escapes method, host, path, header keys, header values, and adds --", () => {
    const item: TrafficExchangeItem = {
      id: 7,
      method: "POST'; rm -rf / #",
      host: "evil.test'$(id)'",
      path: "/search?q=apple'$(whoami)",
      statusCode: 200,
      requestRaw: [
        "POST /search?q=apple'$(whoami) HTTP/1.1",
        "Host: evil.test",
        "X-Bad'Key: val'$(uname)",
        "",
        "body='$(cat /etc/passwd)'",
      ].join("\n"),
      responseRaw: "",
    };

    const cmd = buildCurlCommand(item);
    expect(cmd).toContain("-X 'GET'");
    expect(cmd).toContain("-- 'http://evil.test'\\''$(id)'\\''/search?q=apple'\\''$(whoami)'");
    expect(cmd).toContain("-H 'X-Bad'\\''Key: val'\\''$(uname)'");
    expect(cmd).toContain("--data 'body='\\''$(cat /etc/passwd)'\\'''");
  });

  it("respects https:// when host uses port 443, scheme prefix, or X-Forwarded-Proto", () => {
    const tlsPort: TrafficExchangeItem = {
      id: 8,
      method: "GET",
      host: "api.example.com:443",
      path: "/v1/me",
      statusCode: 200,
      requestRaw: "GET /v1/me HTTP/1.1\nHost: api.example.com:443",
      responseRaw: "",
    };
    expect(buildCurlCommand(tlsPort)).toContain("-- 'https://api.example.com:443/v1/me'");

    const forwardedHttps: TrafficExchangeItem = {
      id: 9,
      method: "POST",
      host: "app.example.com",
      path: "/login",
      statusCode: 200,
      requestRaw: "POST /login HTTP/1.1\nX-Forwarded-Proto: https\n\n{}",
      responseRaw: "",
    };
    expect(buildCurlCommand(forwardedHttps)).toContain("-- 'https://app.example.com/login'");
  });
});

describe("DecoderPane security & encoding invariants", () => {
  it("throws clear errors on odd-length or non-hex input in hexDecode", () => {
    expect(hexDecode("48656c6c6f")).toBe("Hello");
    expect(hexDecode("48 65 6c 6c 6f")).toBe("Hello");
    expect(() => hexDecode("abc")).toThrow(/odd/i);
    expect(() => hexDecode("zzzz")).toThrow(/non-hex/i);
    expect(() => hexDecode("48g0")).toThrow(/non-hex/i);
  });

  it("handles unpadded Base64URL and multibyte UTF-8 cleanly", () => {
    const encoded = runBrowserPreviewStep("Tiếng Việt 🔐", { op: "base64_url_encode" });
    expect(encoded).not.toContain("=");
    expect(base64UrlDecode(encoded)).toBe("Tiếng Việt 🔐");
    expect(runBrowserPreviewStep(encoded, { op: "base64_url_decode" })).toBe("Tiếng Việt 🔐");
    expect(base64UrlDecode("YQ")).toBe("a");
  });

  it("flags case-insensitive alg=NONE JWTs as insecure", () => {
    expect(isInsecureJwtAlgorithm("none")).toBe(true);
    expect(isInsecureJwtAlgorithm("NONE")).toBe(true);
    expect(isInsecureJwtAlgorithm("NoNe")).toBe(true);
    expect(isInsecureJwtAlgorithm("missing")).toBe(true);
    expect(isInsecureJwtAlgorithm("HS256")).toBe(false);

    const hdr = runBrowserPreviewStep(JSON.stringify({ alg: "NONE", typ: "JWT" }), {
      op: "base64_url_encode",
    });
    const pay = runBrowserPreviewStep(JSON.stringify({ sub: "admin" }), {
      op: "base64_url_encode",
    });
    const inspected = previewInspectJwt(`${hdr}.${pay}.`);
    expect(inspected.algorithm).toBe("NONE");
    expect(inspected.findings.some((f) => f.code === "JWT-ALG-NONE")).toBe(true);
  });

  it("computes real monobit ones ratio instead of hardcoded 0.49", () => {
    expect(computeMonobitOnesRatio(["U"])).toBe(0.5);
    expect(computeMonobitOnesRatio(["\u0000"])).toBe(0);
    expect(computeMonobitOnesRatio(["\u007f"])).toBe(0.875);

    const report = analyzePreviewEntropy(["\u007f\u007f\u007f\u007f"]);
    expect(report.monobit_ones_ratio).toBe(0.875);
  });
});

describe("IntruderPane bounds & payload substitution", () => {
  it("clamps maxRequests to integer [1, 200] and rejects NaN/overflow/negative/float", () => {
    expect(clampMaxRequests(25)).toBe(25);
    expect(clampMaxRequests("100")).toBe(100);
    expect(clampMaxRequests(0)).toBe(1);
    expect(clampMaxRequests(-42)).toBe(1);
    expect(clampMaxRequests(12.9)).toBe(12);
    expect(clampMaxRequests(500)).toBe(200);
    expect(clampMaxRequests(Number.MAX_SAFE_INTEGER)).toBe(200);
    expect(clampMaxRequests(Number.NaN)).toBe(25);
    expect(clampMaxRequests(Number.POSITIVE_INFINITY)).toBe(25);
    expect(clampMaxRequests("")).toBe(25);
  });

  it("substitutes payloads literally without interpreting $& or $$ replacement patterns", () => {
    expect(applyIntruderPayload("http://127.0.0.1:3000/api/§id§", "$&$$$`$'")).toBe(
      "http://127.0.0.1:3000/api/$&$$$`$'",
    );
  });
});

describe("ComparerPane.previewDiff UTF-8 byte lengths", () => {
  it("measures real UTF-8 byte length for multibyte characters", () => {
    const res = previewDiff("hello", "Tiếng Việt 🔐", false);
    expect(res.left_bytes).toBe(5);
    expect(res.right_bytes).toBe(new TextEncoder().encode("Tiếng Việt 🔐").byteLength);
    expect(res.right_bytes).toBeGreaterThan("Tiếng Việt 🔐".length);
  });
});

describe("PaneErrorBoundary resilience & a11y", () => {
  it("handles Error, non-Error, null, and undefined throws safely", () => {
    expect(PaneErrorBoundary.getDerivedStateFromError(new Error("DB lock"))).toEqual({
      hasError: true,
      message: "DB lock",
    });
    expect(PaneErrorBoundary.getDerivedStateFromError("string failure")).toEqual({
      hasError: true,
      message: "string failure",
    });
    expect(PaneErrorBoundary.getDerivedStateFromError(null)).toEqual({
      hasError: true,
      message: "Unknown error",
    });
    expect(PaneErrorBoundary.getDerivedStateFromError(undefined)).toEqual({
      hasError: true,
      message: "Unknown error",
    });
  });

  it("renders role=alert on error fallback and resets on resetKey change", () => {
    const boundary = new PaneErrorBoundary({
      paneName: "Traffic",
      resetKey: "a",
      children: null,
    });
    boundary.state = { hasError: true, message: "Boom" };
    const html = renderToStaticMarkup(boundary.render());
    expect(html).toContain('role="alert"');
    expect(html).toContain("Traffic encountered an error");
    expect(html).toContain("Boom");

    const resetBoundary = new PaneErrorBoundary({
      paneName: "Traffic",
      resetKey: "b",
      children: null,
    });
    resetBoundary.state = { hasError: true, message: "Boom" };
    const setStateSpy = vi.spyOn(resetBoundary, "setState").mockImplementation(() => {});
    resetBoundary.componentDidUpdate({ paneName: "Traffic", resetKey: "a", children: null });
    expect(setStateSpy).toHaveBeenCalledWith({ hasError: false, message: "" });
    setStateSpy.mockClear();
    resetBoundary.componentDidUpdate({ paneName: "OtherPane", resetKey: "b", children: null });
    expect(setStateSpy).toHaveBeenCalledWith({ hasError: false, message: "" });
  });
});

describe("ApprovalModal ARIA wiring", () => {
  it("renders aria-modal, aria-labelledby, and aria-describedby linked to summary & reason", () => {
    const approval: PendingApproval = {
      pluginId: "sqlmap",
      actionSummary: "Run sqlmap against target",
      commandPreview: "sqlmap -u http://127.0.0.1:3000/items?id=1",
      risk: "intrusive",
      reason: "Intrusive active test requires explicit operator approval.",
    };
    const html = renderToStaticMarkup(
      <ApprovalModal approval={approval} onApprove={() => {}} onDeny={() => {}} />,
    );
    expect(html).toContain('role="dialog"');
    expect(html).toContain('aria-modal="true"');
    expect(html).toContain('aria-labelledby="approval-title"');
    expect(html).toContain('aria-describedby="approval-summary approval-reason"');
    expect(html).toContain('id="approval-summary"');
    expect(html).toContain('id="approval-reason"');
    expect(html).toContain("Cancel");

    expect(
      renderToStaticMarkup(
        <ApprovalModal approval={null} onApprove={() => {}} onDeny={() => {}} />,
      ),
    ).toBe("");
  });
});

describe("CodeViewer bash escaped-quote highlighting", () => {
  it("keeps escaped double quotes inside a single syn-str span", () => {
    const html = renderToStaticMarkup(
      <CodeViewer code='curl -H "X-Note: \"hello\"" https://example.com' language="bash" />,
    );
    expect(html).toContain(
      '<span class="syn-str">&quot;X-Note: \\&quot;hello\\&quot;&quot;</span>',
    );
    expect(html).toContain('<span class="syn-url">https://example.com</span>');
  });
});

describe("Untouched workbench panes SSR rendering", () => {
  const llmConfig: LlmConfig = {
    provider: "ollama",
    baseUrl: "http://127.0.0.1:11434/v1/chat/completions",
    model: "llama3.1",
    apiKey: "",
  };

  it("renders Dashboard, Decoder, Intruder, Comparer, DocsNotes, Settings, Mentor, SideQuestionDrawer, and TrafficPane cleanly", () => {
    expect(renderToStaticMarkup(<DashboardPane />)).toContain("LLM Tokens");
    expect(renderToStaticMarkup(<DecoderPane />)).toContain("Transform Pipeline");
    expect(
      renderToStaticMarkup(<IntruderPane defaultTargetUrl="http://127.0.0.1:3000" />),
    ).toContain("Run Intruder");
    expect(renderToStaticMarkup(<ComparerPane exchanges={[]} />)).toContain("Compare");
    expect(
      renderToStaticMarkup(
        <DocsNotesPane
          notes="# Engagement"
          onChangeNotes={() => {}}
          onSaveNotes={() => {}}
          notesSavedLabel="Saved"
          onPasteToTerminal={() => {}}
        />,
      ),
    ).toContain("Engagement");
    expect(
      renderToStaticMarkup(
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
        />,
      ),
    ).toContain("Target Scope");
    expect(
      renderToStaticMarkup(
        <MentorPane
          mode="autonomous"
          acpProvider="codex"
          llmConfig={llmConfig}
          spinnerStyle="orbit"
          cards={[]}
          approvalRecords={[]}
          toolTraces={[]}
          onChangeMode={() => {}}
          onChangeAcpProvider={() => {}}
          onSendToTerminal={() => {}}
          onClearApprovals={() => {}}
          onRefreshWorkspace={() => {}}
        />,
      ),
    ).toContain('disabled=""');
    expect(
      renderToStaticMarkup(
        <SideQuestionDrawer
          open={false}
          llmConfig={llmConfig}
          spinnerStyle="orbit"
          onClose={() => {}}
          onSendToTerminal={() => {}}
        />,
      ),
    ).toBe("");
    expect(
      renderToStaticMarkup(
        <SideQuestionDrawer
          open={true}
          llmConfig={llmConfig}
          spinnerStyle="orbit"
          onClose={() => {}}
          onSendToTerminal={() => {}}
        />,
      ),
    ).toContain("Side Question");
    expect(
      renderToStaticMarkup(
        <TrafficPane
          section="history"
          exchanges={[]}
          pendingIntercepts={[]}
          rewriteRules={[]}
          wsFrames={[]}
          interceptEnabled={false}
          defaultTargetUrl="http://127.0.0.1:3000"
          spinnerStyle="orbit"
          repeaterSeed={null}
          onConsumeRepeaterSeed={() => {}}
          onOpenInRepeater={() => {}}
          onToggleIntercept={() => {}}
          onResolveIntercept={() => {}}
          onUpsertRewriteRule={() => {}}
          onDeleteRewriteRule={() => {}}
          onRefreshTraffic={() => {}}
        />,
      ),
    ).toContain("No HTTP traffic captured yet");
  });
});
