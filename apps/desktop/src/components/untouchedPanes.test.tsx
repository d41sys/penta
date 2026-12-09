import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { DEFAULT_APPEARANCE } from "../lib/appearance";
import { bytesToText, hexToBytes, textToBytes } from "../lib/bytes";
import type { LlmConfig, PendingApproval } from "../lib/types";
import { PaneErrorBoundary } from "../PaneErrorBoundary";
import { ApprovalModal } from "./ApprovalModal";
import { CodeViewer } from "./CodeViewer";
import { ComparerPane, previewDiff } from "./ComparerPane";
import { DashboardPane } from "./DashboardPane";
import {
  base64UrlDecode,
  DecoderPane,
  isInsecureJwtAlgorithm,
  previewInspectJwt,
  renderDecoderBytes,
  utf8ToBase64,
} from "./DecoderPane";
import { DocsNotesPane } from "./DocsNotesPane";
import { IntruderPane } from "./IntruderPane";
import { MentorPane } from "./MentorPane";
import { SettingsPane } from "./SettingsPane";
import { SideQuestionDrawer } from "./SideQuestionDrawer";
import { HistoryPane } from "./traffic/HistoryPane";

// SettingsPane's terminal preview imports xterm.js, whose bundle needs a browser global scope.
vi.mock("@xterm/xterm", () => ({ Terminal: class {} }));
vi.mock("@xterm/addon-fit", () => ({ FitAddon: class {} }));
vi.mock("@xterm/addon-web-links", () => ({ WebLinksAddon: class {} }));

const base64Url = (text: string) =>
  utf8ToBase64(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

describe("DecoderPane security & encoding invariants", () => {
  it("parses compact, spaced and escaped hex and rejects malformed hex", () => {
    expect(bytesToText(hexToBytes("48656c6c6f"))).toBe("Hello");
    expect(bytesToText(hexToBytes("48 65 6c 6c 6f"))).toBe("Hello");
    expect(bytesToText(hexToBytes("0x48 \\x65\\x6c 6c:6f"))).toBe("Hello");
    expect(() => hexToBytes("abc")).toThrow(/odd/i);
    expect(() => hexToBytes("zzzz")).toThrow(/non-hex/i);
    expect(() => hexToBytes("48g0")).toThrow(/non-hex/i);
  });

  it("renders native decoder bytes as text or hex without losing binary bytes", () => {
    const binary = { b64: "AP8Q", len: 3, printable: false };
    expect(renderDecoderBytes(binary, "hex")).toBe("00 ff 10");
    const text = { b64: utf8ToBase64("Tiếng Việt 🔐"), len: 0, printable: true };
    expect(renderDecoderBytes(text, "text")).toBe("Tiếng Việt 🔐");
    expect(renderDecoderBytes(text, "hex")).toBe(
      Array.from(textToBytes("Tiếng Việt 🔐"), (b) => b.toString(16).padStart(2, "0")).join(" "),
    );
  });

  it("handles unpadded Base64URL and multibyte UTF-8 cleanly", () => {
    const encoded = base64Url("Tiếng Việt 🔐");
    expect(encoded).not.toContain("=");
    expect(base64UrlDecode(encoded)).toBe("Tiếng Việt 🔐");
    expect(base64UrlDecode("YQ")).toBe("a");
  });

  it("flags case-insensitive alg=NONE JWTs as insecure", () => {
    expect(isInsecureJwtAlgorithm("none")).toBe(true);
    expect(isInsecureJwtAlgorithm("NONE")).toBe(true);
    expect(isInsecureJwtAlgorithm("NoNe")).toBe(true);
    expect(isInsecureJwtAlgorithm("missing")).toBe(true);
    expect(isInsecureJwtAlgorithm("HS256")).toBe(false);

    const hdr = base64Url(JSON.stringify({ alg: "NONE", typ: "JWT" }));
    const pay = base64Url(JSON.stringify({ sub: "admin" }));
    const inspected = previewInspectJwt(`${hdr}.${pay}.`);
    expect(inspected.algorithm).toBe("NONE");
    expect(inspected.findings.some((f) => f.code === "JWT-ALG-NONE")).toBe(true);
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

  it("renders Dashboard, Decoder, Intruder, Comparer, DocsNotes, Settings, Mentor, SideQuestionDrawer, and HistoryPane cleanly", () => {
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
      renderToStaticMarkup(<HistoryPane exchanges={[]} isTabActive onRefreshTraffic={() => {}} />),
    ).toContain("No HTTP traffic captured yet");
  });
});
