import { describe, expect, it } from "vitest";
import {
  escapeXml,
  groupIssues,
  highlightEvidence,
  highlightedHtml,
  type IssueRecord,
  issueProofTrafficIds,
  messageExcerpt,
  parseIssueSummary,
  type ReportIssue,
  renderHtmlReport,
  renderJsonReport,
  renderXmlReport,
} from "./issues";

const SCANNER_SUMMARY = [
  "The parameter is reflected without encoding.",
  "",
  "URL: GET https://shop.test/search?q=1",
  "Insertion point: Query `q`",
  "Payload: <script>pnt()</script>",
  "Confidence: Firm",
  "Evidence: <script>pnt()</script> | pnt()",
  "Proof traffic: #12, #13",
].join("\n");

function issue(overrides: Partial<IssueRecord> = {}): IssueRecord {
  return {
    id: "scan-1",
    title: "Reflected XSS in `q`",
    severity: "high",
    vuln_class: "xss_reflected",
    status: "candidate",
    asset_id: "shop.test",
    traffic_id: 12,
    summary: SCANNER_SUMMARY,
    poc_script: null,
    created_at_ms: 1,
    triage_state: "pending",
    poe_level: "L1",
    verification_note: "",
    host: "shop.test:443",
    path: "/search?q=1",
    bound_traffic_ids: [40, 12],
    ...overrides,
  };
}

const META = { title: "Shop <audit>", workspace: "lab", generatedAt: new Date(0) };

describe("parseIssueSummary", () => {
  it("reads evidence, proof exchanges, confidence and URL from a scanner summary", () => {
    expect(parseIssueSummary(SCANNER_SUMMARY)).toEqual({
      evidence: ["<script>pnt()</script>", "pnt()"],
      proofTrafficIds: [12, 13],
      confidence: "Firm",
      method: "GET",
      url: "https://shop.test/search?q=1",
    });
  });

  it("treats differential proofs and plain summaries as having no evidence or confidence", () => {
    const timing = parseIssueSummary(
      "Evidence: differential timing/length (see proof requests)\nProof traffic: #3",
    );
    expect(timing.evidence).toEqual([]);
    expect(timing.proofTrafficIds).toEqual([3]);
    expect(parseIssueSummary("Missing CSP header.").confidence).toBeNull();
  });

  it("lists every proof exchange once", () => {
    expect(issueProofTrafficIds(issue())).toEqual([12, 13, 40]);
  });
});

describe("highlightEvidence", () => {
  it("marks every occurrence and merges overlapping matches", () => {
    expect(
      highlightEvidence("a <script>pnt()</script> b pnt()", ["<script>pnt()</script>", "pnt()"]),
    ).toEqual([
      { text: "a ", match: false },
      { text: "<script>pnt()</script>", match: true },
      { text: " b ", match: false },
      { text: "pnt()", match: true },
    ]);
  });

  it("returns the text unmarked when nothing matches and ignores empty needles", () => {
    expect(highlightEvidence("plain", ["", "zzz"])).toEqual([{ text: "plain", match: false }]);
  });

  it("escapes markup inside and around marked evidence", () => {
    expect(highlightedHtml(`x<b>"y"</b>`, ["<b>"])).toBe(
      "x<mark>&lt;b&gt;</mark>&quot;y&quot;&lt;/b&gt;",
    );
  });
});

describe("messageExcerpt", () => {
  it("keeps the head and the context around evidence in long messages", () => {
    const raw = `HTTP/1.1 200 OK\r\nX: 1\r\n\r\n${"a".repeat(5_000)}NEEDLE${"b".repeat(5_000)}`;
    const out = messageExcerpt(raw, ["NEEDLE"], 1_000, 20);
    expect(out.startsWith("HTTP/1.1 200 OK\r\nX: 1")).toBe(true);
    expect(out).toContain(`${"a".repeat(20)}NEEDLE${"b".repeat(20)}`);
    expect(out.length).toBeLessThan(1_100);
  });
});

describe("groupIssues", () => {
  it("groups by type, then host and path, most severe type first", () => {
    const groups = groupIssues([
      issue({
        id: "a",
        vuln_class: "missing_csp",
        severity: "low",
        summary: "",
        host: "b.test",
        path: "/",
      }),
      issue({ id: "b" }),
      issue({ id: "c", summary: SCANNER_SUMMARY.replace("q=1", "q=2") }),
      issue({ id: "d", summary: SCANNER_SUMMARY.replace("/search", "/login") }),
    ]);
    expect(groups.map((g) => g.type)).toEqual(["xss_reflected", "missing_csp"]);
    expect(groups[0]?.locations.map((l) => [l.path, l.issues.map((i) => i.id)])).toEqual([
      ["/login", ["d"]],
      ["/search", ["b", "c"]],
    ]);
  });
});

describe("reports", () => {
  const items: ReportIssue[] = [
    {
      issue: issue({ title: "XSS <img src=x onerror=alert(1)>" }),
      exchanges: [
        {
          id: 12,
          method: "GET",
          url: "https://shop.test/search?q=<script>pnt()</script>",
          statusCode: 200,
          request: "GET /search?q=%3Cscript%3E HTTP/1.1\r\nHost: shop.test\r\n\r\n",
          response: "HTTP/1.1 200 OK\r\n\r\n<p>Results for <script>pnt()</script></p>\u0001",
        },
      ],
    },
  ];

  it("renders HTML with every captured value escaped and evidence marked", () => {
    const html = renderHtmlReport(items, META);
    expect(html).not.toContain("<script>pnt()");
    expect(html).not.toContain("<img src=x");
    expect(html).toContain("<title>Shop &lt;audit&gt;</title>");
    expect(html).toContain("&lt;p&gt;Results for <mark>&lt;script&gt;pnt()&lt;/script&gt;</mark>");
    expect(html).toContain("<dd>Firm</dd>");
  });

  it("renders XML with captured values escaped and control characters dropped", () => {
    const xml = renderXmlReport(items, META);
    expect(xml).toContain("<title>XSS &lt;img src=x onerror=alert(1)&gt;</title>");
    expect(xml).toContain("&lt;script&gt;pnt()&lt;/script&gt;&lt;/p&gt;</response>");
    expect(xml).not.toContain("\u0001");
    expect(xml).toContain('title="Shop &lt;audit&gt;"');
    expect(escapeXml("a\u0001b'\"")).toBe("ab&apos;&quot;");
  });

  it("renders JSON that round-trips the issue fields", () => {
    const parsed = JSON.parse(renderJsonReport(items, META));
    expect(parsed.issues[0]).toMatchObject({
      severity: "high",
      confidence: "Firm",
      host: "shop.test",
      path: "/search",
      evidence: ["<script>pnt()</script>", "pnt()"],
    });
    expect(parsed.issues[0].exchanges[0].id).toBe(12);
  });
});
