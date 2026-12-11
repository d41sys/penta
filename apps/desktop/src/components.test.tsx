import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import {
  FindingsPane,
  formatTrafficEntryForTemplateTest,
  templateTrafficLabel,
} from "./components/FindingsPane";
import { ProtectionPane } from "./components/ProtectionPane";
import { buildWorkflowCliCommand, WorkflowPane } from "./components/WorkflowPane";
import { LAB_SAMPLE_TRAFFIC } from "./lib/ipc";
import type { FindingItem, TrafficEntry } from "./lib/types";

const FORBIDDEN_TAILWIND_OR_BROKEN_VARS = [
  "bg-[var(",
  "text-[var(",
  "border-[var(",
  "space-y-",
  "grid-cols-",
  "text-[11px]",
  "px-3 py-2",
  "--bg-canvas",
  "--text-primary",
  "--text-secondary",
  "--text-muted",
];

function assertNoTailwindOrBrokenTokens(html: string, componentName: string) {
  for (const token of FORBIDDEN_TAILWIND_OR_BROKEN_VARS) {
    expect(html, `${componentName} must not emit '${token}'`).not.toContain(token);
  }
}

function assertCspSafeMarkup(html: string, componentName: string) {
  expect(html, `${componentName} must not embed <script>`).not.toMatch(/<script/i);
  expect(html, `${componentName} must not embed javascript: URIs`).not.toMatch(/javascript:/i);
  expect(html, `${componentName} must not embed inline DOM event handlers`).not.toMatch(
    /\son(?:click|error|load|mouseover)=/i,
  );
  expect(html, `${componentName} must not reference external assets`).not.toMatch(
    /(?:src|href)=["']https?:\/\//i,
  );
}

describe("Desktop component rendering, native styling & CSP hygiene", () => {
  it("renders all ProtectionPane tabs with Penta native classes, empty states, preview warning, and CSP safety", () => {
    const scannerHtml = renderToStaticMarkup(<ProtectionPane initialTab="scanner" />);
    assertNoTailwindOrBrokenTokens(scannerHtml, "ProtectionPane (scanner)");
    assertCspSafeMarkup(scannerHtml, "ProtectionPane (scanner)");

    expect(scannerHtml).toContain("wb-pane");
    expect(scannerHtml).toContain("wb-toolbar");
    expect(scannerHtml).toContain("wb-btn");
    expect(scannerHtml).toContain("wb-scroll");
    expect(scannerHtml).toContain("Secret &amp; PII Gate");
    expect(scannerHtml).toContain("Honeytokens (0)");
    expect(scannerHtml).toContain("Living Remediation");
    expect(scannerHtml).toContain("Scan Secrets &amp; PII");
    expect(scannerHtml).toContain("Scrub Export");
    expect(scannerHtml).toContain("Browser preview mode");

    const htHtml = renderToStaticMarkup(<ProtectionPane initialTab="honeytokens" />);
    assertNoTailwindOrBrokenTokens(htHtml, "ProtectionPane (honeytokens)");
    assertCspSafeMarkup(htHtml, "ProtectionPane (honeytokens)");
    expect(htHtml).toContain("No honeytokens persisted yet");
    expect(htHtml).toContain("Mint Canary");

    const remHtml = renderToStaticMarkup(<ProtectionPane initialTab="remediation" />);
    assertNoTailwindOrBrokenTokens(remHtml, "ProtectionPane (remediation)");
    assertCspSafeMarkup(remHtml, "ProtectionPane (remediation)");
    expect(remHtml).toContain("No remediation loaded yet");
    expect(remHtml).toContain("Lookup Remediation");
  });

  it("renders all WorkflowPane tabs with native classes, empty states, and uses active workspaceDir", () => {
    const wfHtml = renderToStaticMarkup(
      <WorkflowPane
        workspaceDir="/tmp/custom-engagement-ws"
        initialTab="workflows"
        onSendToTerminal={() => {}}
      />,
    );
    assertNoTailwindOrBrokenTokens(wfHtml, "WorkflowPane (workflows)");
    assertCspSafeMarkup(wfHtml, "WorkflowPane (workflows)");

    expect(wfHtml).toContain("wb-pane");
    expect(wfHtml).toContain("wb-toolbar");
    expect(wfHtml).toContain("wb-scroll");
    expect(wfHtml).toContain("DAG Workflows");
    expect(wfHtml).toContain("penta-bench");
    expect(wfHtml).toContain("PQC CBOM");
    expect(wfHtml).toContain("All 6 Suites");
    expect(wfHtml).toContain("No workflows available in this view");
    expect(wfHtml).not.toContain("./demo-ws");

    const benchHtml = renderToStaticMarkup(<WorkflowPane initialTab="bench" />);
    assertNoTailwindOrBrokenTokens(benchHtml, "WorkflowPane (bench)");
    assertCspSafeMarkup(benchHtml, "WorkflowPane (bench)");
    expect(benchHtml).toContain("No benchmark run recorded yet");
    expect(benchHtml).toContain("Run penta-bench");

    const cbomHtml = renderToStaticMarkup(<WorkflowPane initialTab="cbom" />);
    assertNoTailwindOrBrokenTokens(cbomHtml, "WorkflowPane (cbom)");
    assertCspSafeMarkup(cbomHtml, "WorkflowPane (cbom)");
    expect(cbomHtml).toContain("No CBOM report generated yet");
    expect(cbomHtml).toContain("Analyze PQC CBOM");

    const cmd = buildWorkflowCliCommand("/tmp/client's ws", "web-full-audit");
    expect(cmd).toBe(
      "penta workflow run --workspace '/tmp/client'\\''s ws' --workflow web-full-audit",
    );
    expect(cmd).not.toContain("./demo-ws");
  });

  it("renders FindingsPane cleanly for empty state and for fixed findings", () => {
    const emptyHtml = renderToStaticMarkup(
      <FindingsPane findings={[]} onSendToTerminal={() => {}} onStartLab={() => {}} />,
    );
    assertCspSafeMarkup(emptyHtml, "FindingsPane (empty)");
    expect(emptyHtml).toContain("No verified findings in this workspace");

    const fixedFinding: FindingItem = {
      id: "F-009",
      title: "IDOR on /api/invoices/{id}",
      severity: "high",
      vulnClass: "CWE-639",
      status: "fixed",
      assetId: "endpoint:/api/invoices/102",
      summary: "Fixed by enforcing tenant ownership on `invoice_id`.",
      pocCurl: "curl -sS -i 'http://127.0.0.1:3000/api/invoices/102'",
    };
    const filledHtml = renderToStaticMarkup(
      <FindingsPane findings={[fixedFinding]} onSendToTerminal={() => {}} onStartLab={() => {}} />,
    );
    assertCspSafeMarkup(filledHtml, "FindingsPane (fixed)");
    expect(filledHtml).toContain("F-009");
    expect(filledHtml).toContain("fixed");
    expect(filledHtml).toContain("Retest");
  });

  it("renders FindingsPane YAML template Traffic History picker for empty and populated traffic and formats entries accurately", () => {
    const emptyTemplatesHtml = renderToStaticMarkup(
      <FindingsPane
        findings={[]}
        initialView="templates"
        trafficHistory={[]}
        onSendToTerminal={() => {}}
        onStartLab={() => {}}
      />,
    );
    assertNoTailwindOrBrokenTokens(emptyTemplatesHtml, "FindingsPane (templates empty)");
    assertCspSafeMarkup(emptyTemplatesHtml, "FindingsPane (templates empty)");
    expect(emptyTemplatesHtml).toContain(
      'aria-label="Select recorded traffic entry for template test"',
    );
    expect(emptyTemplatesHtml).toContain("No recorded traffic history available");

    const populatedTemplatesHtml = renderToStaticMarkup(
      <FindingsPane
        findings={[]}
        initialView="templates"
        trafficHistory={LAB_SAMPLE_TRAFFIC}
        onSendToTerminal={() => {}}
        onStartLab={() => {}}
      />,
    );
    assertNoTailwindOrBrokenTokens(populatedTemplatesHtml, "FindingsPane (templates populated)");
    assertCspSafeMarkup(populatedTemplatesHtml, "FindingsPane (templates populated)");
    expect(populatedTemplatesHtml).toContain("Select recorded traffic entry…");
    // The picker lists entries in a popover; the label format is checked on the helper.
    expect(LAB_SAMPLE_TRAFFIC.map(templateTrafficLabel)).toEqual(
      expect.arrayContaining([
        "#1 GET 127.0.0.1:3000/api/invoices/101 (200)",
        expect.stringContaining("#3 GET 127.0.0.1:3000/api/products/search?q=apple"),
      ]),
    );

    const firstSample = LAB_SAMPLE_TRAFFIC[0];
    expect(firstSample).toBeDefined();
    if (firstSample) {
      const formattedRaw = formatTrafficEntryForTemplateTest(firstSample);
      expect(formattedRaw.id).toBe(1);
      expect(formattedRaw.method).toBe("GET");
      expect(formattedRaw.url).toBe("http://127.0.0.1:3000/api/invoices/101");
      expect(formattedRaw.statusCode).toBe(200);
      expect(formattedRaw.headers).toContainEqual(["Content-Type", "application/json"]);
      expect(formattedRaw.bodyPreview).toContain('"owner":"alice"');
      expect(formattedRaw.requestSummary).toBe(
        "GET http://127.0.0.1:3000/api/invoices/101 -> HTTP 200",
      );
    }

    const jsonHeaderEntry: TrafficEntry = {
      id: 42,
      method: "post",
      host: "api.example.test:443",
      path: "v2/debug",
      statusCode: 500,
      requestRaw: "POST /v2/debug\n{}",
      responseRaw: "HTTP 500\nserver: Werkzeug/3.0\n\nWerkzeug Debugger active",
      responseHeaders: [
        ["server", "Werkzeug/3.0"],
        ["x-debug", "true"],
      ],
    };
    const formattedJson = formatTrafficEntryForTemplateTest(jsonHeaderEntry);
    expect(formattedJson.method).toBe("POST");
    expect(formattedJson.url).toBe("https://api.example.test:443/v2/debug");
    expect(formattedJson.statusCode).toBe(500);
    expect(formattedJson.headers).toEqual([
      ["server", "Werkzeug/3.0"],
      ["x-debug", "true"],
    ]);
    expect(formattedJson.bodyPreview).toBe("Werkzeug Debugger active");
  });
});
