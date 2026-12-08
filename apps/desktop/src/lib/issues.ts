import type { FindingItem } from "./types";

/** Triage states stored in `finding_triage`; `pending` is presented as "New". */
export const TRIAGE_STATES = [
  { value: "pending", label: "New" },
  { value: "confirmed", label: "Confirmed" },
  { value: "false_positive", label: "False positive" },
  { value: "fixed", label: "Fixed" },
  { value: "duplicate", label: "Duplicate" },
] as const;

export type TriageState = (typeof TRIAGE_STATES)[number]["value"];

export function triageLabel(state: string): string {
  return TRIAGE_STATES.find((s) => s.value === state)?.label ?? state;
}

/** One row of the native `list_issues` command. */
export interface IssueRecord {
  id: string;
  title: string;
  severity: string;
  vuln_class: string;
  status: string;
  asset_id: string | null;
  traffic_id: number | null;
  summary: string;
  poc_script: string | null;
  created_at_ms: number;
  triage_state: string;
  poe_level: string;
  verification_note: string;
  host: string | null;
  path: string | null;
  bound_traffic_ids: number[];
}

/** Stand-in issue rows built from pane findings when the native store is unavailable. */
export function issuesFromFindings(findings: FindingItem[]): IssueRecord[] {
  return findings.map((f) => ({
    id: f.id,
    title: f.title,
    severity: f.severity,
    vuln_class: f.vulnClass,
    status: f.status,
    asset_id: f.assetId || null,
    traffic_id: null,
    summary: f.summary,
    poc_script: f.pocCurl || null,
    created_at_ms: 0,
    triage_state: "pending",
    poe_level: "L1",
    verification_note: "",
    host: null,
    path: null,
    bound_traffic_ids: [],
  }));
}

export interface IssueSummaryFields {
  /** Substrings the scanner matched in the proof response. */
  evidence: string[];
  proofTrafficIds: number[];
  /** As reported by the scanner; `null` when the issue does not state it. */
  confidence: string | null;
  method: string | null;
  url: string | null;
}

/** Placeholder the scanner writes when the proof is a timing or length difference. */
const DIFFERENTIAL_EVIDENCE = "differential timing/length";

function summaryLine(summary: string, label: string): string | null {
  const prefix = `${label}: `;
  for (const line of summary.split("\n")) {
    if (line.startsWith(prefix)) return line.slice(prefix.length).trim();
  }
  return null;
}

/** Read the structured lines (`URL:`, `Confidence:`, `Evidence:`, `Proof traffic:`) that the
 * active scanner appends to an issue summary. */
export function parseIssueSummary(summary: string): IssueSummaryFields {
  const evidenceLine = summaryLine(summary, "Evidence");
  const evidence =
    evidenceLine && !evidenceLine.startsWith(DIFFERENTIAL_EVIDENCE)
      ? evidenceLine.split(" | ").filter((e) => e.length > 0)
      : [];
  const proofTrafficIds = (summaryLine(summary, "Proof traffic") ?? "")
    .split(",")
    .map((part) => Number.parseInt(part.trim().replace(/^#/, ""), 10))
    .filter((id) => Number.isInteger(id) && id > 0);
  const urlLine = summaryLine(summary, "URL");
  const urlMatch = urlLine?.match(/^([A-Z]+) (\S+)$/);
  return {
    evidence,
    proofTrafficIds,
    confidence: summaryLine(summary, "Confidence") || null,
    method: urlMatch?.[1] ?? null,
    url: urlMatch?.[2] ?? null,
  };
}

/** Every exchange that proves `issue`: the primary one, those named in the summary, and those
 * bound as evidence, without repeats. */
export function issueProofTrafficIds(issue: IssueRecord): number[] {
  const ids = [
    ...(issue.traffic_id === null ? [] : [issue.traffic_id]),
    ...parseIssueSummary(issue.summary).proofTrafficIds,
    ...issue.bound_traffic_ids,
  ];
  return [...new Set(ids)];
}

/** Host and path the issue was found at: the scanner's URL, else the proof exchange, else the
 * asset. */
export function issueLocation(issue: IssueRecord): { host: string; path: string } {
  const { url } = parseIssueSummary(issue.summary);
  if (url) {
    try {
      const parsed = new URL(url);
      return { host: parsed.host, path: parsed.pathname };
    } catch {
      // Not an absolute URL; fall through to the recorded exchange.
    }
  }
  if (issue.host) {
    return { host: issue.host, path: (issue.path ?? "/").split("?")[0] || "/" };
  }
  return { host: issue.asset_id ?? "(unknown host)", path: "" };
}

export interface IssueLocationGroup {
  host: string;
  path: string;
  issues: IssueRecord[];
}

export interface IssueTypeGroup {
  type: string;
  issues: IssueRecord[];
  locations: IssueLocationGroup[];
}

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

function severityRank(severity: string): number {
  const rank = SEVERITY_ORDER.indexOf(severity);
  return rank < 0 ? SEVERITY_ORDER.length : rank;
}

/** Group issues by type (`vuln_class`), then by host and path. Types are ordered by their most
 * severe issue, then name; locations by host and path. */
export function groupIssues(issues: IssueRecord[]): IssueTypeGroup[] {
  const byType = new Map<string, Map<string, IssueLocationGroup>>();
  for (const issue of issues) {
    const type = issue.vuln_class || "unclassified";
    const { host, path } = issueLocation(issue);
    let locations = byType.get(type);
    if (!locations) {
      locations = new Map();
      byType.set(type, locations);
    }
    const key = `${host}\u0000${path}`;
    const group = locations.get(key);
    if (group) {
      group.issues.push(issue);
    } else {
      locations.set(key, { host, path, issues: [issue] });
    }
  }
  const groups = [...byType].map(([type, locations]) => {
    const sorted = [...locations.values()].sort(
      (a, b) => a.host.localeCompare(b.host) || a.path.localeCompare(b.path),
    );
    return { type, locations: sorted, issues: sorted.flatMap((l) => l.issues) };
  });
  const worst = (g: IssueTypeGroup) => Math.min(...g.issues.map((i) => severityRank(i.severity)));
  return groups.sort((a, b) => worst(a) - worst(b) || a.type.localeCompare(b.type));
}

export interface HighlightSegment {
  text: string;
  match: boolean;
}

/** Split `text` into plain and matched segments, marking every occurrence of each evidence
 * string. Overlapping or adjacent matches merge into one marked segment. */
export function highlightEvidence(text: string, evidence: readonly string[]): HighlightSegment[] {
  const ranges: Array<[number, number]> = [];
  for (const needle of evidence) {
    if (!needle) continue;
    for (let at = text.indexOf(needle); at >= 0; at = text.indexOf(needle, at + 1)) {
      ranges.push([at, at + needle.length]);
    }
  }
  if (ranges.length === 0) return text ? [{ text, match: false }] : [];
  ranges.sort((a, b) => a[0] - b[0]);
  const merged: Array<[number, number]> = [];
  for (const range of ranges) {
    const last = merged[merged.length - 1];
    if (last && range[0] <= last[1]) {
      last[1] = Math.max(last[1], range[1]);
    } else {
      merged.push([range[0], range[1]]);
    }
  }
  const segments: HighlightSegment[] = [];
  let cursor = 0;
  for (const [start, end] of merged) {
    if (start > cursor) segments.push({ text: text.slice(cursor, start), match: false });
    segments.push({ text: text.slice(start, end), match: true });
    cursor = end;
  }
  if (cursor < text.length) segments.push({ text: text.slice(cursor), match: false });
  return segments;
}

/** Shorten an HTTP message for a report: the head (start line and headers) plus a window of
 * context around each evidence match, or the start of the body when nothing matches. */
export function messageExcerpt(
  raw: string,
  evidence: readonly string[],
  maxChars = 4_000,
  context = 240,
): string {
  if (raw.length <= maxChars) return raw;
  const split = raw.indexOf("\r\n\r\n") >= 0 ? raw.indexOf("\r\n\r\n") : raw.indexOf("\n\n");
  const headEnd = split >= 0 ? Math.min(split, maxChars / 2) : Math.min(raw.length, 1_000);
  const head = raw.slice(0, headEnd);
  const windows: Array<[number, number]> = [];
  for (const needle of evidence) {
    if (!needle) continue;
    for (let at = raw.indexOf(needle, headEnd); at >= 0; at = raw.indexOf(needle, at + 1)) {
      const start = Math.max(headEnd, at - context);
      const end = Math.min(raw.length, at + needle.length + context);
      const last = windows[windows.length - 1];
      if (last && start <= last[1]) last[1] = Math.max(last[1], end);
      else windows.push([start, end]);
    }
  }
  windows.sort((a, b) => a[0] - b[0]);
  if (windows.length === 0) {
    windows.push([headEnd, Math.min(raw.length, headEnd + (maxChars - head.length))]);
  }
  let out = head;
  let budget = maxChars - head.length;
  let cursor = headEnd;
  for (const [start, end] of windows) {
    if (budget <= 0) break;
    const take = Math.min(end, start + budget);
    out += `${start > cursor ? "\n[…]\n" : ""}${raw.slice(start, take)}`;
    budget -= take - start;
    cursor = take;
  }
  if (cursor < raw.length) out += "\n[…]";
  return out;
}

const HTML_ESCAPES: Record<string, string> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
};

export function escapeHtml(text: string): string {
  return text.replace(/[&<>"']/g, (c) => HTML_ESCAPES[c] ?? c);
}

/** Escape text for XML 1.0, dropping characters XML cannot carry (most C0 controls and
 * unpaired surrogates). */
export function escapeXml(text: string): string {
  return escapeHtml(
    text.replace(/[^\t\n\r\u0020-\uD7FF\uE000-\uFFFD\u{10000}-\u{10FFFF}]/gu, ""),
  ).replace(/&#39;/g, "&apos;");
}

/** HTML for `text` with every evidence match wrapped in `<mark>`, all content escaped. */
export function highlightedHtml(text: string, evidence: readonly string[]): string {
  return highlightEvidence(text, evidence)
    .map((s) => (s.match ? `<mark>${escapeHtml(s.text)}</mark>` : escapeHtml(s.text)))
    .join("");
}

/** A proof exchange as included in a report. */
export interface ReportExchange {
  id: number;
  method: string;
  url: string;
  statusCode: number;
  request: string;
  response: string;
}

export interface ReportIssue {
  issue: IssueRecord;
  exchanges: ReportExchange[];
}

export type ReportFormat = "html" | "xml" | "json";

export interface ReportMeta {
  title: string;
  workspace: string;
  generatedAt: Date;
}

interface ReportEntry {
  issue: IssueRecord;
  fields: IssueSummaryFields;
  location: { host: string; path: string };
  exchanges: Array<ReportExchange & { requestExcerpt: string; responseExcerpt: string }>;
}

function reportEntries(items: ReportIssue[]): ReportEntry[] {
  const order = new Map(
    groupIssues(items.map((i) => i.issue))
      .flatMap((g) => g.issues)
      .map((issue, idx) => [issue.id, idx]),
  );
  return [...items]
    .sort((a, b) => (order.get(a.issue.id) ?? 0) - (order.get(b.issue.id) ?? 0))
    .map(({ issue, exchanges }) => {
      const fields = parseIssueSummary(issue.summary);
      return {
        issue,
        fields,
        location: issueLocation(issue),
        exchanges: exchanges.map((ex) => ({
          ...ex,
          requestExcerpt: messageExcerpt(ex.request, fields.evidence),
          responseExcerpt: messageExcerpt(ex.response, fields.evidence),
        })),
      };
    });
}

/** The issue's prose without the scanner's structured trailer lines. */
function issueNarrative(summary: string): string {
  return summary
    .split("\n")
    .filter(
      (line) => !/^(URL|Insertion point|Payload|Confidence|Evidence|Proof traffic): /.test(line),
    )
    .join("\n")
    .trim();
}

const REPORT_CSS = `
body{font:14px/1.5 -apple-system,"Segoe UI",Roboto,sans-serif;color:#1d2330;margin:0;background:#f6f7f9}
main{max-width:980px;margin:0 auto;padding:32px 24px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 8px;border-bottom:1px solid #d9dde4;padding-bottom:4px}
h3{font-size:15px;margin:0 0 6px}.meta{color:#5b6473;font-size:12px}
table.summary{border-collapse:collapse;margin:16px 0}table.summary td,table.summary th{border:1px solid #d9dde4;padding:4px 10px;text-align:left}
article{background:#fff;border:1px solid #d9dde4;border-radius:6px;padding:16px;margin:12px 0}
.sev{display:inline-block;border-radius:4px;padding:0 6px;font-size:12px;font-weight:600;text-transform:uppercase;color:#fff;background:#6b7280}
.sev-critical{background:#9b1c1c}.sev-high{background:#c2410c}.sev-medium{background:#b45309}.sev-low{background:#1d4ed8}
dl{display:grid;grid-template-columns:max-content 1fr;gap:2px 12px;margin:8px 0}dt{color:#5b6473}dd{margin:0}
pre{background:#0f1420;color:#e6e9ef;padding:10px;border-radius:4px;overflow:auto;white-space:pre-wrap;word-break:break-all;font:12px/1.45 ui-monospace,Menlo,monospace}
mark{background:#facc15;color:#111;border-radius:2px}
.narrative{white-space:pre-wrap}
@media print{body{background:#fff}article{break-inside:avoid}}
`;

export function renderHtmlReport(items: ReportIssue[], meta: ReportMeta): string {
  const entries = reportEntries(items);
  const counts = SEVERITY_ORDER.map(
    (sev) => [sev, entries.filter((e) => e.issue.severity === sev).length] as const,
  ).filter(([, n]) => n > 0);
  const hosts = [...new Set(entries.map((e) => e.location.host))].sort();
  const article = (e: ReportEntry, idx: number) => {
    const { issue, fields, location } = e;
    const exchanges = e.exchanges
      .map(
        (
          ex,
        ) => `<h4>Exchange #${ex.id}: ${escapeHtml(ex.method)} ${escapeHtml(ex.url)} → ${ex.statusCode}</h4>
<p class="meta">Request</p><pre>${highlightedHtml(ex.requestExcerpt, fields.evidence)}</pre>
<p class="meta">Response</p><pre>${highlightedHtml(ex.responseExcerpt, fields.evidence)}</pre>`,
      )
      .join("\n");
    return `<article id="issue-${idx + 1}">
<h3>${idx + 1}. ${escapeHtml(issue.title)}</h3>
<span class="sev sev-${escapeHtml(issue.severity)}">${escapeHtml(issue.severity)}</span>
<dl>
<dt>Type</dt><dd>${escapeHtml(issue.vuln_class)}</dd>
<dt>Location</dt><dd>${escapeHtml(location.host)}${escapeHtml(location.path)}</dd>
<dt>Confidence</dt><dd>${escapeHtml(fields.confidence ?? "Not stated")}</dd>
<dt>Triage</dt><dd>${escapeHtml(triageLabel(issue.triage_state))}</dd>
${fields.evidence.length > 0 ? `<dt>Evidence</dt><dd>${fields.evidence.map((ev) => `<mark>${escapeHtml(ev)}</mark>`).join(", ")}</dd>` : ""}
</dl>
<p class="narrative">${escapeHtml(issueNarrative(issue.summary))}</p>
${exchanges || '<p class="meta">No recorded proof exchange is available for this issue.</p>'}
</article>`;
  };
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(meta.title)}</title><style>${REPORT_CSS}</style></head>
<body><main>
<h1>${escapeHtml(meta.title)}</h1>
<p class="meta">Workspace ${escapeHtml(meta.workspace)} · generated ${escapeHtml(meta.generatedAt.toISOString())} · ${entries.length} issue${entries.length === 1 ? "" : "s"}</p>
<table class="summary"><tr><th>Severity</th><th>Issues</th></tr>
${counts.map(([sev, n]) => `<tr><td><span class="sev sev-${sev}">${sev}</span></td><td>${n}</td></tr>`).join("\n")}
</table>
<p class="meta">Hosts: ${hosts.map(escapeHtml).join(", ") || "none"}</p>
<h2>Issues</h2>
${entries.map(article).join("\n")}
</main></body></html>
`;
}

export function renderXmlReport(items: ReportIssue[], meta: ReportMeta): string {
  const el = (name: string, value: string | number) =>
    `<${name}>${escapeXml(String(value))}</${name}>`;
  const issues = reportEntries(items).map(({ issue, fields, location, exchanges }) =>
    [
      `  <issue id="${escapeXml(issue.id)}">`,
      `    ${el("title", issue.title)}`,
      `    ${el("type", issue.vuln_class)}`,
      `    ${el("severity", issue.severity)}`,
      `    ${el("confidence", fields.confidence ?? "")}`,
      `    ${el("triage", issue.triage_state)}`,
      `    ${el("host", location.host)}`,
      `    ${el("path", location.path)}`,
      `    ${el("detail", issueNarrative(issue.summary))}`,
      "    <evidence>",
      ...fields.evidence.map((ev) => `      ${el("match", ev)}`),
      "    </evidence>",
      "    <exchanges>",
      ...exchanges.map((ex) =>
        [
          `      <exchange id="${ex.id}" method="${escapeXml(ex.method)}" status="${ex.statusCode}">`,
          `        ${el("url", ex.url)}`,
          `        ${el("request", ex.requestExcerpt)}`,
          `        ${el("response", ex.responseExcerpt)}`,
          "      </exchange>",
        ].join("\n"),
      ),
      "    </exchanges>",
      "  </issue>",
    ].join("\n"),
  );
  return `<?xml version="1.0" encoding="UTF-8"?>
<penta-issues title="${escapeXml(meta.title)}" workspace="${escapeXml(meta.workspace)}" generated="${escapeXml(meta.generatedAt.toISOString())}">
${issues.join("\n")}
</penta-issues>
`;
}

export function renderJsonReport(items: ReportIssue[], meta: ReportMeta): string {
  const issues = reportEntries(items).map(({ issue, fields, location, exchanges }) => ({
    id: issue.id,
    title: issue.title,
    type: issue.vuln_class,
    severity: issue.severity,
    confidence: fields.confidence,
    triage: issue.triage_state,
    host: location.host,
    path: location.path,
    detail: issueNarrative(issue.summary),
    evidence: fields.evidence,
    exchanges: exchanges.map((ex) => ({
      id: ex.id,
      method: ex.method,
      url: ex.url,
      status: ex.statusCode,
      request: ex.requestExcerpt,
      response: ex.responseExcerpt,
    })),
  }));
  return `${JSON.stringify(
    {
      schema: "penta.issues-report.v1",
      title: meta.title,
      workspace: meta.workspace,
      generated: meta.generatedAt.toISOString(),
      issues,
    },
    null,
    2,
  )}\n`;
}

export function renderReport(format: ReportFormat, items: ReportIssue[], meta: ReportMeta): string {
  switch (format) {
    case "html":
      return renderHtmlReport(items, meta);
    case "xml":
      return renderXmlReport(items, meta);
    case "json":
      return renderJsonReport(items, meta);
  }
}

/** File name for a report saved under the workspace `reports/` folder. */
export function reportFileName(format: ReportFormat, at: Date): string {
  const stamp = at
    .toISOString()
    .replace(/[:]/g, "-")
    .replace(/\.\d+Z$/, "Z");
  return `issues-${stamp}.${format}`;
}
