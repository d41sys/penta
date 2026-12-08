import { useEffect, useRef, useState } from "react";
import { invokeNative, listTraffic } from "../lib/ipc";
import { trafficMessage } from "../lib/messageActions";
import type {
  AuditTemplateItem,
  CoverageEntryItem,
  CoverageOutcome,
  FindingEvidenceItem,
  FindingItem,
  FindingRetestItem,
  FindingTriageItem,
  PassiveAlertItem,
  TemplateEvalItem,
  TrafficEntry,
} from "../lib/types";
import { useDirectionalSlide, useFlipIndicator } from "../lib/useFlipSlide";
import { CodeViewer } from "./CodeViewer";
import { useMessageActions } from "./MessageContextMenu";
import { AddIcon, CopyIcon, DownloadMinimalisticIcon, RefreshIcon } from "./PentaIcons";
import { ProSelect } from "./ProSelect";
import { RuneBadge, RuneCallout } from "./RunePrimitives";
import { SlidingSeg } from "./SlidingSeg";

interface Props {
  findings: FindingItem[];
  onSendToTerminal: (cmd: string) => void;
  onStartLab: () => void;
  onRefreshFindings?: () => void;
  trafficHistory?: TrafficEntry[];
  initialView?: FindingsView;
}

export interface FormattedTrafficTemplateTest {
  id: number;
  method: string;
  url: string;
  statusCode: number;
  headers: Record<string, string>;
  bodyPreview: string;
  requestSummary: string;
}

const MAX_TEMPLATE_BODY_PREVIEW_CHARS = 8_192;

function parseHeadersRecord(rawJson: string): Record<string, string> | null {
  const trimmed = rawJson.trim();
  if (!trimmed.startsWith("{")) {
    return null;
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return null;
    }
    const headers: Record<string, string> = {};
    for (const [k, v] of Object.entries(parsed)) {
      if (k.trim()) {
        headers[k.trim()] = typeof v === "string" ? v : String(v);
      }
    }
    return headers;
  } catch {
    return null;
  }
}

export function formatTrafficEntryForTemplateTest(
  entry: TrafficEntry,
): FormattedTrafficTemplateTest {
  const method = (entry.method || "GET").trim().toUpperCase() || "GET";
  const rawHost = entry.host.trim();
  const rawPath = entry.path.trim() || "/";
  let url: string;
  if (/^https?:\/\//i.test(rawPath)) {
    url = rawPath;
  } else if (/^https?:\/\//i.test(rawHost)) {
    const base = rawHost.replace(/\/+$/, "");
    url = `${base}${rawPath.startsWith("/") ? rawPath : `/${rawPath}`}`;
  } else {
    const scheme = rawHost.endsWith(":443") ? "https://" : "http://";
    const normalizedPath = rawPath.startsWith("/") ? rawPath : `/${rawPath}`;
    url = rawHost ? `${scheme}${rawHost}${normalizedPath}` : normalizedPath;
  }

  const statusCode =
    Number.isFinite(entry.statusCode) && entry.statusCode > 0 ? Math.trunc(entry.statusCode) : 200;

  const normalizedResp = (entry.responseRaw || "").replace(/\r\n/g, "\n");
  const splitIdx = normalizedResp.indexOf("\n\n");
  const headSection = splitIdx >= 0 ? normalizedResp.slice(0, splitIdx) : normalizedResp;
  const rawBody =
    splitIdx >= 0
      ? normalizedResp.slice(splitIdx + 2)
      : /^HTTP\b/i.test(normalizedResp.trimStart())
        ? ""
        : normalizedResp;

  let headers: Record<string, string> = {};
  const fromJsonProp = entry.headersJson ? parseHeadersRecord(entry.headersJson) : null;
  if (fromJsonProp) {
    headers = fromJsonProp;
  } else {
    const headLines = headSection.split("\n");
    const headerLines =
      headLines.length > 0 && /^HTTP\b/i.test(headLines[0]?.trim() ?? "")
        ? headLines.slice(1)
        : headLines;
    const joined = headerLines.join("\n").trim();
    const fromInlineJson = parseHeadersRecord(joined);
    if (fromInlineJson) {
      headers = fromInlineJson;
    } else {
      for (const line of headerLines) {
        const colon = line.indexOf(":");
        if (colon > 0) {
          const name = line.slice(0, colon).trim();
          const value = line.slice(colon + 1).trim();
          if (name) {
            headers[name] = value;
          }
        }
      }
    }
  }

  const bodyPreview =
    rawBody.length > MAX_TEMPLATE_BODY_PREVIEW_CHARS
      ? rawBody.slice(0, MAX_TEMPLATE_BODY_PREVIEW_CHARS)
      : rawBody;

  return {
    id: entry.id,
    method,
    url,
    statusCode,
    headers,
    bodyPreview,
    requestSummary: `${method} ${url} -> HTTP ${statusCode}`,
  };
}

function extractRequestFromPoc(poc: string): { method: string; url: string } | null {
  const urlMatch = poc.match(/https?:\/\/[^\s'"]+/);
  if (!urlMatch) {
    return null;
  }
  const methodMatch = poc.match(/-X\s+([A-Z]+)/);
  return {
    method: methodMatch?.[1] ?? (poc.includes(" -d ") ? "POST" : "GET"),
    url: urlMatch[0],
  };
}

type SevLevel = "all" | "critical" | "high" | "medium" | "low";
type FindingsView = "findings" | "passive" | "templates" | "coverage";

const DEFAULT_TEMPLATE_YAML = `id: exposed-debug-banner
name: Debug Mode / Stack Trace Indicator
severity: medium
condition: or
matchers:
  - type: word
    part: body
    words:
      - "DJANGO_SETTINGS_MODULE"
      - "Werkzeug Debugger"
`;

function severityDotClass(sev: FindingItem["severity"]): string {
  switch (sev) {
    case "critical":
      return "wb-dot err";
    case "high":
      return "wb-dot high";
    case "medium":
      return "wb-dot warn";
    default:
      return "wb-dot accent";
  }
}

export function FindingsPane({
  findings,
  onSendToTerminal,
  onStartLab,
  onRefreshFindings,
  trafficHistory,
  initialView = "findings",
}: Props) {
  const { bind, openMenu } = useMessageActions();
  const [view, setView] = useState<FindingsView>(initialView);
  const [sevFilter, setSevFilter] = useState<SevLevel>("all");
  const [selectedId, setSelectedId] = useState<string>("");
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [exportNotice, setExportNotice] = useState<string | null>(null);
  const [retests, setRetests] = useState<FindingRetestItem[]>([]);
  const [retestBusy, setRetestBusy] = useState(false);
  const [fingerprint, setFingerprint] = useState<string | null>(null);
  const [passiveAlerts, setPassiveAlerts] = useState<PassiveAlertItem[]>([]);
  const [triages, setTriages] = useState<Record<string, FindingTriageItem>>({});
  const [evidenceList, setEvidenceList] = useState<FindingEvidenceItem[]>([]);
  const [bindTrafficId, setBindTrafficId] = useState("1");
  const [bindPoeLevel, setBindPoeLevel] = useState("L2");
  const [bindNote, setBindNote] = useState("");
  const [templates, setTemplates] = useState<AuditTemplateItem[]>([]);
  const [tplYaml, setTplYaml] = useState(DEFAULT_TEMPLATE_YAML);
  const [tplSampleBody, setTplSampleBody] = useState("HTTP 500: Werkzeug Debugger active");
  const [tplStatusCode, setTplStatusCode] = useState<number>(500);
  const [tplHeaders, setTplHeaders] = useState<Record<string, string>>({});
  const [tplRequestSummary, setTplRequestSummary] = useState<string>("");
  const [selectedTrafficId, setSelectedTrafficId] = useState<string>("");
  const [fetchedTraffic, setFetchedTraffic] = useState<TrafficEntry[]>([]);
  const [tplEvalResult, setTplEvalResult] = useState<TemplateEvalItem | null>(null);

  const availableTraffic = trafficHistory ?? fetchedTraffic;

  const [coverage, setCoverage] = useState<CoverageEntryItem[]>([]);
  const [covSurface, setCovSurface] = useState("");
  const [covRisk, setCovRisk] = useState("Authorization (IDOR)");
  const [covOutcome, setCovOutcome] = useState<CoverageOutcome>("no_issue_found");
  const [covReason, setCovReason] = useState("");

  const viewBodyRef = useRef<HTMLDivElement | null>(null);
  const statStripRef = useRef<HTMLDivElement | null>(null);
  const statSliderRef = useRef<HTMLSpanElement | null>(null);
  const tableWrapRef = useRef<HTMLDivElement | null>(null);
  const rowSliderRef = useRef<HTMLSpanElement | null>(null);
  const rowHoverSliderRef = useRef<HTMLSpanElement | null>(null);
  const rowRefs = useRef<Map<string, HTMLTableRowElement>>(new Map());
  const detailPaneRef = useRef<HTMLDivElement | null>(null);

  const counts = {
    all: findings.length,
    critical: findings.filter((f) => f.severity === "critical").length,
    high: findings.filter((f) => f.severity === "high").length,
    medium: findings.filter((f) => f.severity === "medium").length,
    low: findings.filter((f) => f.severity === "low").length,
  };

  const visible = sevFilter === "all" ? findings : findings.filter((f) => f.severity === sevFilter);
  const selected = visible.find((f) => f.id === selectedId) ?? visible[0] ?? null;

  useDirectionalSlide(viewBodyRef, view, ["findings", "passive", "templates", "coverage"], 28, 240);

  useFlipIndicator(statStripRef, statSliderRef, {
    activeKey: view === "findings" ? sevFilter : null,
    getTarget: (el) => el.querySelector<HTMLElement>(".wb-stat-card.active"),
    duration: 260,
  });

  useFlipIndicator(tableWrapRef, rowSliderRef, {
    activeKey: view === "findings" && selected ? `${sevFilter}:${selected.id}` : null,
    getTarget: (el) => el.querySelector<HTMLElement>("tbody tr.selected"),
    duration: 260,
  });

  useFlipIndicator(tableWrapRef, rowHoverSliderRef, {
    activeKey:
      view === "findings" && hoveredId && hoveredId !== selected?.id
        ? `${sevFilter}:${hoveredId}`
        : null,
    getTarget: () => (hoveredId ? (rowRefs.current.get(hoveredId) ?? null) : null),
    duration: 190,
  });

  useDirectionalSlide(
    detailPaneRef,
    selected?.id ?? "",
    visible.map((f) => f.id),
    22,
    220,
  );

  useEffect(() => {
    if (!selected) {
      setRetests([]);
      setFingerprint(null);
      return;
    }
    const pocReq = extractRequestFromPoc(selected.pocCurl);
    void invokeNative<FindingRetestItem[]>("list_finding_retests", { findingId: selected.id }).then(
      (res) => {
        if (res) {
          setRetests(res);
        }
      },
    );
    void invokeNative<string>("compute_finding_fingerprint_cmd", {
      vulnClass: selected.vulnClass,
      asset: selected.assetId,
      pathOrUrl: pocReq?.url ?? selected.title,
    }).then((fp) => setFingerprint(fp));
    void invokeNative<FindingEvidenceItem[]>("list_finding_evidence_cmd", {
      findingId: selected.id,
    }).then((res) => {
      if (res) {
        setEvidenceList(res);
      }
    });
  }, [selected]);

  useEffect(() => {
    void invokeNative<FindingTriageItem[]>("list_finding_triages_cmd").then((res) => {
      if (res) {
        const map: Record<string, FindingTriageItem> = {};
        for (const t of res) {
          map[t.finding_id] = t;
        }
        setTriages(map);
      }
    });
    void invokeNative<PassiveAlertItem[]>("list_passive_alerts_cmd", { limit: 200 }).then((res) => {
      if (res) {
        setPassiveAlerts(res);
      }
    });
  }, []);

  useEffect(() => {
    if (view === "coverage") {
      void invokeNative<CoverageEntryItem[]>("list_coverage_entries").then((res) => {
        if (res) {
          setCoverage(res);
        }
      });
    } else if (view === "passive") {
      void invokeNative<PassiveAlertItem[]>("list_passive_alerts_cmd", { limit: 200 }).then(
        (res) => {
          if (res) {
            setPassiveAlerts(res);
          }
        },
      );
    } else if (view === "templates") {
      void invokeNative<AuditTemplateItem[]>("list_audit_templates_cmd").then((res) => {
        if (res) {
          setTemplates(res);
        }
      });
      if (trafficHistory === undefined) {
        void listTraffic(100).then((rows) => {
          if (rows) {
            setFetchedTraffic(rows);
          }
        });
      }
    }
  }, [view, trafficHistory]);

  const handleSelectTrafficForTemplate = (trafficIdStr: string) => {
    setSelectedTrafficId(trafficIdStr);
    if (!trafficIdStr) {
      setTplRequestSummary("");
      return;
    }
    const entry = availableTraffic.find((item) => String(item.id) === trafficIdStr);
    if (!entry) {
      return;
    }
    const formatted = formatTrafficEntryForTemplateTest(entry);
    setTplStatusCode(formatted.statusCode);
    setTplHeaders(formatted.headers);
    setTplSampleBody(formatted.bodyPreview);
    setTplRequestSummary(formatted.requestSummary);
    setTplEvalResult(null);
  };

  const handleRetestSelected = async () => {
    if (!selected || retestBusy) {
      return;
    }
    const req = extractRequestFromPoc(selected.pocCurl);
    if (!req) {
      setExportNotice("Finding has no HTTP PoC URL to retest automatically.");
      return;
    }
    setRetestBusy(true);
    try {
      const rec = await invokeNative<FindingRetestItem>("retest_finding", {
        findingId: selected.id,
        method: req.method,
        url: req.url,
      });
      if (rec) {
        setRetests((prev) => [rec, ...prev]);
        setExportNotice(`Retest verdict: ${rec.verdict.toUpperCase()} — ${rec.summary}`);
        onRefreshFindings?.();
      } else {
        setExportNotice("Live HTTP finding retests execute inside Penta.app.");
      }
    } catch (err) {
      setExportNotice(`Retest failed: ${String(err)}`);
    } finally {
      setRetestBusy(false);
    }
  };

  const handleAddCoverage = async () => {
    const surface = covSurface.trim();
    if (!surface) {
      return;
    }
    const id = `cov-${Date.now()}`;
    const payload = {
      id,
      surface,
      riskArea: covRisk,
      outcome: covOutcome,
      evidence: "",
      reason: covReason.trim() || "Verified manually",
    };
    const saved = await invokeNative<CoverageEntryItem>("upsert_coverage_entry", payload);
    const nextItem: CoverageEntryItem = saved ?? {
      id,
      surface,
      risk_area: covRisk,
      outcome: covOutcome,
      evidence: "",
      reason: payload.reason,
      updated_at_ms: Date.now(),
    };
    setCoverage((prev) => [nextItem, ...prev]);
    setCovSurface("");
    setCovReason("");
  };

  const handleExport = async (format: "md" | "sarif" | "csv" | "json" | "html") => {
    const out = await invokeNative<string>("export_findings_multi_cmd", { format });
    const content =
      out ??
      (format === "html"
        ? `<!doctype html><html><body><h1>Penta Security Report</h1><p>Findings: ${findings.length}</p></body></html>`
        : format === "sarif"
          ? JSON.stringify(
              {
                version: "2.1.0",
                runs: [{ tool: { driver: { name: "Penta" } }, results: findings }],
              },
              null,
              2,
            )
          : format === "json"
            ? JSON.stringify({ schema: "penta.findings.v1", findings }, null, 2)
            : format === "csv"
              ? [
                  "id,title,severity,vuln_class,status",
                  ...findings.map(
                    (f) => `${f.id},"${f.title}",${f.severity},${f.vulnClass},${f.status}`,
                  ),
                ].join("\n")
              : findings
                  .map(
                    (f) =>
                      `## ${f.id}: ${f.title}\n\n${f.summary}\n\n\`\`\`bash\n${f.pocCurl}\n\`\`\``,
                  )
                  .join("\n\n"));

    if (format === "html" && typeof window !== "undefined") {
      const blob = new Blob([content], { type: "text/html" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "penta-executive-report.html";
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } else if (typeof navigator !== "undefined" && navigator.clipboard) {
      void navigator.clipboard.writeText(content);
    }
    setExportNotice(
      format === "html"
        ? `Exported print-ready HTML Executive Report (${content.length} bytes).`
        : `Copied ${format.toUpperCase()} report (${findings.length} findings, ${content.length} bytes).`,
    );
  };

  const handleUpdateTriage = async (findingId: string, triageStatus: string, poeLevel: string) => {
    const draft: FindingTriageItem = {
      finding_id: findingId,
      fingerprint: fingerprint ?? "",
      poe_level: poeLevel,
      triage_status: triageStatus,
      verification_note: triages[findingId]?.verification_note ?? "",
      updated_at_ms: Date.now(),
    };
    const saved = await invokeNative<FindingTriageItem>("upsert_finding_triage_cmd", {
      findingId,
      poeLevel,
      triageStatus,
      verificationNote: draft.verification_note,
    });
    setTriages((prev) => ({ ...prev, [findingId]: saved ?? draft }));
    setExportNotice(`Updated triage to ${triageStatus} (${poeLevel}).`);
  };

  const handleBindEvidence = async () => {
    if (!selected) {
      return;
    }
    const tid = Number.parseInt(bindTrafficId, 10) || 1;
    const draft: FindingEvidenceItem = {
      id: Date.now(),
      finding_id: selected.id,
      traffic_id: tid,
      poe_level: bindPoeLevel,
      note: bindNote.trim() || "Captured traffic proof",
      created_at_ms: Date.now(),
    };
    const saved = await invokeNative<FindingEvidenceItem>("bind_finding_evidence_cmd", {
      findingId: selected.id,
      trafficId: tid,
      poeLevel: bindPoeLevel,
      note: draft.note,
    });
    setEvidenceList((prev) => [saved ?? draft, ...prev]);
    setBindNote("");
  };

  const handlePromotePassive = async (alert: PassiveAlertItem) => {
    const promoted = await invokeNative<FindingItem>("promote_passive_alert_cmd", {
      alertId: alert.id,
    });
    setPassiveAlerts((prev) =>
      prev.map((a) =>
        a.id === alert.id ? { ...a, promoted_finding_id: promoted?.id ?? `passive-${a.id}` } : a,
      ),
    );
    setExportNotice(`Promoted passive alert '${alert.title}' to Findings.`);
    onRefreshFindings?.();
  };

  const statItems: Array<{
    key: SevLevel;
    label: string;
    dot?: string;
    valueColor?: string;
  }> = [
    { key: "all", label: "Total" },
    {
      key: "critical",
      label: "Critical",
      dot: "wb-dot err",
      valueColor: counts.critical > 0 ? "var(--sem-err)" : undefined,
    },
    {
      key: "high",
      label: "High",
      dot: "wb-dot high",
      valueColor: counts.high > 0 ? "var(--sem-high)" : undefined,
    },
    {
      key: "medium",
      label: "Medium",
      dot: "wb-dot warn",
      valueColor: counts.medium > 0 ? "var(--sem-warn)" : undefined,
    },
    { key: "low", label: "Low", dot: "wb-dot accent" },
  ];

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <div className="wb-toolbar-group">
          <SlidingSeg activeKey={view}>
            <button
              type="button"
              className={`wb-seg-btn ${view === "findings" ? "active" : ""}`}
              onClick={() => setView("findings")}
            >
              Findings ({findings.length})
            </button>
            <button
              type="button"
              className={`wb-seg-btn ${view === "passive" ? "active" : ""}`}
              onClick={() => setView("passive")}
            >
              Passive ({passiveAlerts.length})
            </button>
            <button
              type="button"
              className={`wb-seg-btn ${view === "templates" ? "active" : ""}`}
              onClick={() => setView("templates")}
            >
              YAML Rules ({templates.length})
            </button>
            <button
              type="button"
              className={`wb-seg-btn ${view === "coverage" ? "active" : ""}`}
              onClick={() => setView("coverage")}
            >
              Coverage ({coverage.length})
            </button>
          </SlidingSeg>

          {view === "findings" && (
            <SlidingSeg activeKey={sevFilter}>
              {(["all", "critical", "high", "medium", "low"] as const).map((level) => (
                <button
                  key={level}
                  type="button"
                  className={`wb-seg-btn ${sevFilter === level ? "active" : ""}`}
                  onClick={() => setSevFilter(level)}
                >
                  {level === "all" ? "All" : `${level[0]?.toUpperCase() ?? ""}${level.slice(1)}`}
                </button>
              ))}
            </SlidingSeg>
          )}
        </div>

        <div className="wb-toolbar-group">
          <button type="button" className="wb-btn" onClick={() => void handleExport("html")}>
            <DownloadMinimalisticIcon size={14} />
            HTML
          </button>
          <button
            type="button"
            className="wb-btn"
            disabled={findings.length === 0}
            onClick={() => void handleExport("csv")}
          >
            CSV
          </button>
          <button
            type="button"
            className="wb-btn"
            disabled={findings.length === 0}
            onClick={() => void handleExport("json")}
          >
            JSON
          </button>
          <button
            type="button"
            className="wb-btn"
            disabled={findings.length === 0}
            onClick={() => void handleExport("md")}
          >
            <DownloadMinimalisticIcon size={14} />
            Markdown
          </button>
          <button
            type="button"
            className="wb-btn"
            disabled={findings.length === 0}
            onClick={() => void handleExport("sarif")}
          >
            <CopyIcon size={14} />
            SARIF
          </button>
        </div>
      </div>

      {exportNotice && (
        <div style={{ padding: "var(--space-sm) var(--space-md) 0" }}>
          <RuneCallout
            tone="ok"
            description={exportNotice}
            onDismiss={() => setExportNotice(null)}
          />
        </div>
      )}

      <div ref={viewBodyRef} className="wb-pane" style={{ flex: 1 }}>
        {view === "passive" ? (
          <div className="wb-pane" style={{ flex: 1 }}>
            {passiveAlerts.length === 0 ? (
              <div className="wb-empty">
                <strong>No passive security alerts yet</strong>
                <span>
                  Every proxied or replayed HTTP exchange is automatically checked for missing
                  CSP/XCTO/XFO headers, permissive CORS, insecure cookies, stack traces, and exposed
                  tokens.
                </span>
              </div>
            ) : (
              <div className="wb-scroll">
                <table className="wb-table">
                  <thead>
                    <tr>
                      <th>Severity</th>
                      <th>Rule</th>
                      <th>Alert</th>
                      <th>Host &amp; Path</th>
                      <th>Evidence</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {passiveAlerts.map((a) => (
                      <tr key={a.id}>
                        <td>
                          <RuneBadge
                            variant={
                              a.severity === "high"
                                ? "danger"
                                : a.severity === "medium"
                                  ? "warn"
                                  : "neutral"
                            }
                            mono
                          >
                            {a.severity}
                          </RuneBadge>
                        </td>
                        <td className="mono">{a.rule_id}</td>
                        <td style={{ fontWeight: 500 }}>{a.title}</td>
                        <td className="mono" style={{ fontSize: "var(--text-xs)" }}>
                          {a.host}
                          {a.path}
                        </td>
                        <td style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
                          {a.evidence}
                        </td>
                        <td>
                          {a.promoted_finding_id ? (
                            <RuneBadge variant="ok" mono>
                              promoted
                            </RuneBadge>
                          ) : (
                            <button
                              type="button"
                              className="wb-btn wb-btn-xs"
                              onClick={() => void handlePromotePassive(a)}
                            >
                              Promote
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        ) : view === "templates" ? (
          <div
            className="wb-scroll"
            style={{
              padding: "var(--space-md)",
              display: "flex",
              flexDirection: "column",
              gap: "var(--space-sm)",
            }}
          >
            <div className="wb-toolbar-group" style={{ justifyContent: "space-between" }}>
              <strong style={{ fontSize: "var(--text-sm)" }}>
                Declarative YAML Passive Audit Templates
              </strong>
              <div className="wb-toolbar-group">
                <button
                  type="button"
                  className="wb-btn"
                  onClick={async () => {
                    try {
                      const res = await invokeNative<TemplateEvalItem>("test_audit_template_cmd", {
                        yamlText: tplYaml,
                        statusCode: tplStatusCode,
                        respHeaders: tplHeaders,
                        respBody: tplSampleBody,
                      });
                      setTplEvalResult(
                        res ?? {
                          template_id: "exposed-debug-banner",
                          name: "Debug Mode Indicator",
                          severity: "medium",
                          matched: tplSampleBody.includes("Werkzeug"),
                          evidence: "Matched word Werkzeug Debugger",
                        },
                      );
                    } catch (err) {
                      setExportNotice(`Template error: ${String(err)}`);
                    }
                  }}
                >
                  Test Template
                </button>
                <button
                  type="button"
                  className="wb-btn wb-btn-primary"
                  onClick={async () => {
                    try {
                      const saved = await invokeNative<AuditTemplateItem>(
                        "upsert_audit_template_cmd",
                        { yamlText: tplYaml, enabled: true },
                      );
                      const rec: AuditTemplateItem = saved ?? {
                        id: `tpl-${Date.now()}`,
                        name: "Custom YAML Template",
                        severity: "medium",
                        enabled: true,
                        yaml_text: tplYaml,
                        updated_at_ms: Date.now(),
                      };
                      setTemplates((prev) => [rec, ...prev.filter((t) => t.id !== rec.id)]);
                      setExportNotice(`Saved active YAML template ${rec.name}.`);
                    } catch (err) {
                      setExportNotice(`Invalid YAML: ${String(err)}`);
                    }
                  }}
                >
                  <AddIcon size={13} />
                  Save Template
                </button>
              </div>
            </div>
            <div
              style={{ display: "grid", gridTemplateColumns: "1.4fr 1fr", gap: "var(--space-sm)" }}
            >
              <textarea
                aria-label="YAML audit template editor"
                className="wb-textarea mono"
                rows={11}
                value={tplYaml}
                onChange={(e) => setTplYaml(e.target.value)}
              />
              <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}>
                <select
                  aria-label="Select recorded traffic entry for template test"
                  className="wb-input mono"
                  value={selectedTrafficId}
                  disabled={availableTraffic.length === 0}
                  onChange={(e) => handleSelectTrafficForTemplate(e.target.value)}
                >
                  {availableTraffic.length === 0 ? (
                    <option value="">No recorded traffic history available</option>
                  ) : (
                    <>
                      <option value="">Select recorded traffic entry…</option>
                      {availableTraffic.map((entry) => (
                        <option key={entry.id} value={String(entry.id)}>
                          #{entry.id} {entry.method} {entry.host}
                          {entry.path} ({entry.statusCode})
                        </option>
                      ))}
                    </>
                  )}
                </select>
                {tplRequestSummary && (
                  <div
                    className="mono"
                    style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}
                  >
                    {tplRequestSummary} · {Object.keys(tplHeaders).length} header(s)
                  </div>
                )}
                <textarea
                  aria-label="Sample HTTP response body for template test"
                  className="wb-textarea mono"
                  rows={5}
                  value={tplSampleBody}
                  onChange={(e) => setTplSampleBody(e.target.value)}
                />
                {tplEvalResult && (
                  <RuneCallout
                    tone={tplEvalResult.matched ? "warn" : "info"}
                    title={`${tplEvalResult.template_id}: ${tplEvalResult.matched ? "MATCHED" : "NO MATCH"}`}
                    description={tplEvalResult.evidence}
                  />
                )}
              </div>
            </div>
            {templates.length > 0 && (
              <table className="wb-table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Name</th>
                    <th>Severity</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {templates.map((t) => (
                    <tr key={t.id}>
                      <td className="mono">{t.id}</td>
                      <td>{t.name}</td>
                      <td>
                        <RuneBadge variant="warn" mono>
                          {t.severity}
                        </RuneBadge>
                      </td>
                      <td>
                        <button
                          type="button"
                          className="wb-btn wb-btn-xs"
                          onClick={() => setTplYaml(t.yaml_text)}
                        >
                          Edit
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        ) : view === "coverage" ? (
          <div className="wb-pane" style={{ flex: 1 }}>
            <div className="wb-toolbar" style={{ gap: "var(--space-xs)" }}>
              <input
                aria-label="Tested surface or endpoint"
                className="wb-input mono"
                style={{ flex: 1, minWidth: 180 }}
                value={covSurface}
                onChange={(e) => setCovSurface(e.target.value)}
                placeholder="/api/v1/orders/{id}"
              />
              <input
                aria-label="Risk area"
                className="wb-input"
                style={{ width: 170 }}
                value={covRisk}
                onChange={(e) => setCovRisk(e.target.value)}
                placeholder="Risk area"
              />
              <ProSelect
                ariaLabel="Coverage outcome"
                value={covOutcome}
                options={[
                  { value: "no_issue_found", label: "No issue found" },
                  { value: "reported", label: "Reported" },
                  { value: "ruled_out", label: "Ruled out" },
                  { value: "needs_followup", label: "Needs follow-up" },
                  { value: "not_applicable", label: "Not applicable" },
                ]}
                onChange={setCovOutcome}
              />
              <input
                aria-label="Coverage reason"
                className="wb-input"
                style={{ flex: 1, minWidth: 160 }}
                value={covReason}
                onChange={(e) => setCovReason(e.target.value)}
                placeholder="Evidence / note…"
              />
              <button
                type="button"
                className="wb-btn wb-btn-primary"
                disabled={!covSurface.trim()}
                onClick={() => void handleAddCoverage()}
              >
                <AddIcon size={13} />
                Record
              </button>
            </div>

            {coverage.length === 0 ? (
              <div className="wb-empty">
                <strong>No coverage ledger entries yet</strong>
                <span>
                  Record negative test outcomes and ruled-out surfaces so untested gaps stay visible
                  in final reports.
                </span>
              </div>
            ) : (
              <div className="wb-scroll">
                <table className="wb-table">
                  <thead>
                    <tr>
                      <th>Surface</th>
                      <th>Risk Area</th>
                      <th>Outcome</th>
                      <th>Note</th>
                    </tr>
                  </thead>
                  <tbody>
                    {coverage.map((c) => (
                      <tr key={c.id}>
                        <td className="mono" style={{ color: "var(--ink-bright)" }}>
                          {c.surface}
                        </td>
                        <td>{c.risk_area}</td>
                        <td style={{ whiteSpace: "nowrap" }}>
                          <RuneBadge
                            variant={
                              c.outcome === "reported"
                                ? "danger"
                                : c.outcome === "needs_followup"
                                  ? "warn"
                                  : c.outcome === "no_issue_found"
                                    ? "ok"
                                    : "subtle"
                            }
                          >
                            {c.outcome.replace(/_/g, " ")}
                          </RuneBadge>
                        </td>
                        <td style={{ color: "var(--ink-secondary)" }}>{c.reason}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        ) : (
          <>
            <div ref={statStripRef} className="wb-stat-strip">
              <span ref={statSliderRef} aria-hidden="true" className="wb-stat-slider" />
              {statItems.map((item) => (
                <button
                  key={item.key}
                  type="button"
                  className={`wb-stat-card ${sevFilter === item.key ? "active" : ""}`}
                  onClick={() => setSevFilter(item.key)}
                >
                  <span
                    className="wb-stat-label"
                    style={{
                      display: "inline-flex",
                      alignItems: "center",
                      gap: "var(--space-xs)",
                    }}
                  >
                    {item.dot && <span className={item.dot} />}
                    {item.label}
                  </span>
                  <span className="wb-stat-value" style={{ color: item.valueColor }}>
                    {counts[item.key]}
                  </span>
                </button>
              ))}
            </div>

            {findings.length === 0 ? (
              <div className="wb-empty">
                <strong>No verified findings in this workspace</strong>
                <span>
                  Findings appear here only after concrete proof-of-concept verification by the
                  scanner or autonomous agent.
                </span>
                <button type="button" className="wb-btn wb-btn-primary" onClick={onStartLab}>
                  Start Practice Lab
                </button>
              </div>
            ) : (
              <div className="wb-split-master">
                <div className="wb-pane wb-pane-right-border">
                  <div ref={tableWrapRef} className="wb-scroll tern-table-wrap">
                    <span
                      ref={rowHoverSliderRef}
                      aria-hidden="true"
                      className="tern-row-hover-slider"
                    />
                    <span ref={rowSliderRef} aria-hidden="true" className="tern-row-slider" />
                    <table className="wb-table" onMouseLeave={() => setHoveredId(null)}>
                      <thead>
                        <tr>
                          <th>ID</th>
                          <th>Severity</th>
                          <th>Title</th>
                          <th>Status</th>
                        </tr>
                      </thead>
                      <tbody>
                        {visible.map((f) => (
                          <tr
                            key={f.id}
                            ref={(node) => {
                              if (node) {
                                rowRefs.current.set(f.id, node);
                              } else {
                                rowRefs.current.delete(f.id);
                              }
                            }}
                            className={selected?.id === f.id ? "selected" : ""}
                            onMouseEnter={() => setHoveredId(f.id)}
                            onClick={() => setSelectedId(f.id)}
                          >
                            <td
                              className="mono"
                              style={{ color: "var(--ink-muted)", whiteSpace: "nowrap" }}
                            >
                              {f.id}
                            </td>
                            <td style={{ whiteSpace: "nowrap" }}>
                              <span
                                style={{
                                  display: "inline-flex",
                                  alignItems: "center",
                                  gap: "var(--space-xs)",
                                }}
                              >
                                <span className={severityDotClass(f.severity)} />
                                {f.severity}
                              </span>
                            </td>
                            <td style={{ fontWeight: 500 }}>{f.title}</td>
                            <td style={{ whiteSpace: "nowrap" }}>
                              <RuneBadge
                                variant={
                                  f.status === "fixed"
                                    ? "ok"
                                    : f.status === "verified"
                                      ? "info"
                                      : "neutral"
                                }
                              >
                                {f.status}
                              </RuneBadge>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>

                <div ref={detailPaneRef} className="wb-pane">
                  {selected ? (
                    <div
                      className="wb-scroll"
                      style={{
                        padding: "var(--space-md) var(--space-lg)",
                        display: "flex",
                        flexDirection: "column",
                        gap: "var(--space-sm)",
                      }}
                    >
                      <div className="wb-toolbar-group" style={{ justifyContent: "space-between" }}>
                        <div className="wb-toolbar-group">
                          <RuneBadge
                            variant={
                              selected.severity === "critical"
                                ? "danger"
                                : selected.severity === "high" || selected.severity === "medium"
                                  ? "warn"
                                  : "info"
                            }
                          >
                            <span className={severityDotClass(selected.severity)} />
                            {selected.severity}
                          </RuneBadge>
                          <RuneBadge variant="subtle" mono>
                            {selected.vulnClass}
                          </RuneBadge>
                          <RuneBadge
                            variant={
                              selected.status === "fixed"
                                ? "ok"
                                : selected.status === "verified"
                                  ? "info"
                                  : "neutral"
                            }
                          >
                            {selected.status}
                          </RuneBadge>
                        </div>
                        {selected.pocCurl && extractRequestFromPoc(selected.pocCurl) && (
                          <div className="wb-toolbar-group">
                            <button
                              type="button"
                              className="wb-btn wb-btn-xs"
                              disabled={retestBusy}
                              onClick={() => void handleRetestSelected()}
                            >
                              <RefreshIcon size={12} />
                              {retestBusy ? "Retesting…" : "Retest"}
                            </button>
                          </div>
                        )}
                      </div>
                      <h2 style={{ fontSize: "var(--text-lg)", fontWeight: 600 }}>
                        {selected.title}
                      </h2>
                      <div
                        className="mono"
                        style={{ fontSize: "var(--text-xs)", color: "var(--ink-muted)" }}
                      >
                        Asset: {selected.assetId}
                        {fingerprint ? ` · fp:${fingerprint.slice(0, 12)}` : ""}
                      </div>
                      <p
                        style={{ color: "var(--ink-secondary)", lineHeight: 1.6, maxWidth: "68ch" }}
                      >
                        {selected.summary.split(/(`[^`]+`)/g).map((part, idx) => {
                          const key = `${idx}-${part.slice(0, 10)}`;
                          if (part.startsWith("`") && part.endsWith("`") && part.length > 2) {
                            return (
                              <code key={key} className="penta-inline-code">
                                {part.slice(1, -1)}
                              </code>
                            );
                          }
                          return <span key={key}>{part}</span>;
                        })}
                      </p>

                      {selected.pocCurl && (
                        <CodeViewer
                          code={selected.pocCurl}
                          language="bash"
                          label="Replayable PoC"
                          onPasteToTerminal={onSendToTerminal}
                        />
                      )}

                      <div
                        className="pro-card"
                        style={{
                          padding: "var(--space-sm)",
                          display: "flex",
                          flexDirection: "column",
                          gap: "var(--space-xs)",
                        }}
                      >
                        <div
                          className="wb-toolbar-group"
                          style={{ justifyContent: "space-between" }}
                        >
                          <strong style={{ fontSize: "var(--text-xs)" }}>
                            Triage &amp; Proof-of-Evidence (PoE)
                          </strong>
                          <div className="wb-toolbar-group">
                            <ProSelect
                              ariaLabel="Triage status"
                              value={triages[selected.id]?.triage_status ?? "pending"}
                              options={[
                                { value: "pending", label: "Pending" },
                                { value: "confirmed", label: "Confirmed" },
                                { value: "fixed", label: "Fixed" },
                                { value: "false_positive", label: "False positive" },
                                { value: "duplicate", label: "Duplicate" },
                              ]}
                              onChange={(st) =>
                                void handleUpdateTriage(
                                  selected.id,
                                  st,
                                  triages[selected.id]?.poe_level ?? "L2",
                                )
                              }
                            />
                            <ProSelect
                              ariaLabel="PoE level"
                              value={triages[selected.id]?.poe_level ?? "L2"}
                              options={["L0", "L1", "L2", "L3", "L4"].map((lvl) => ({
                                value: lvl,
                                label: `PoE ${lvl}`,
                              }))}
                              onChange={(lvl) =>
                                void handleUpdateTriage(
                                  selected.id,
                                  triages[selected.id]?.triage_status ?? "pending",
                                  lvl,
                                )
                              }
                            />
                          </div>
                        </div>

                        <div
                          style={{
                            display: "grid",
                            gridTemplateColumns: "90px 90px 1fr auto",
                            gap: "var(--space-xs)",
                          }}
                        >
                          <input
                            aria-label="Traffic ID to bind"
                            className="wb-input mono"
                            value={bindTrafficId}
                            onChange={(e) => setBindTrafficId(e.target.value)}
                            placeholder="#ID"
                          />
                          <ProSelect
                            ariaLabel="Evidence PoE level"
                            value={bindPoeLevel}
                            options={["L1", "L2", "L3", "L4"].map((lvl) => ({
                              value: lvl,
                              label: lvl,
                            }))}
                            onChange={setBindPoeLevel}
                          />
                          <input
                            aria-label="Traffic evidence note"
                            className="wb-input"
                            value={bindNote}
                            onChange={(e) => setBindNote(e.target.value)}
                            placeholder="Evidence note for traffic binding"
                          />
                          <button
                            type="button"
                            className="wb-btn wb-btn-xs"
                            onClick={() => void handleBindEvidence()}
                          >
                            <AddIcon size={12} />
                            Bind
                          </button>
                        </div>

                        {evidenceList.length > 0 && (
                          <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                            {evidenceList.map((ev) => {
                              const evidence = {
                                ...trafficMessage(ev.traffic_id, "response"),
                                analysisOnly: true,
                              };
                              return (
                                <button
                                  key={ev.id}
                                  type="button"
                                  className="wb-btn wb-btn-xs mono"
                                  title="Message actions"
                                  {...bind(evidence)}
                                  onClick={(event) => openMenu(event, evidence)}
                                >
                                  Traffic #{ev.traffic_id} ({ev.poe_level}) {ev.note}
                                </button>
                              );
                            })}
                          </div>
                        )}
                      </div>

                      {retests.length > 0 && (
                        <div className="pro-card" style={{ padding: "var(--space-sm)" }}>
                          <div
                            style={{
                              fontSize: "var(--text-xs)",
                              fontWeight: 600,
                              color: "var(--ink-bright)",
                              marginBottom: "var(--space-xs)",
                            }}
                          >
                            Retest History ({retests.length})
                          </div>
                          {retests.map((rt) => (
                            <div
                              key={rt.id}
                              className="wb-toolbar-group"
                              style={{ padding: "var(--space-2xs) 0" }}
                            >
                              <RuneBadge
                                variant={
                                  rt.verdict === "fixed"
                                    ? "ok"
                                    : rt.verdict === "reproduced"
                                      ? "danger"
                                      : "warn"
                                }
                              >
                                {rt.verdict}
                              </RuneBadge>
                              <span
                                style={{
                                  fontSize: "var(--text-xs)",
                                  color: "var(--ink-secondary)",
                                }}
                              >
                                {rt.summary}
                              </span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  ) : (
                    <div className="wb-empty">
                      <span>Select a finding to inspect its proof of concept.</span>
                    </div>
                  )}
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
