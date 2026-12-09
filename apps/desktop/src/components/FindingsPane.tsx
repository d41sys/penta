import { useEffect, useMemo, useRef, useState } from "react";
import { offerAgentAttachment } from "../lib/agentTasks";
import { askInApp } from "../lib/ask";
import {
  type BenchRequestDraft,
  benchDraftFrom,
  getSampleActiveCheck,
  isActiveTemplate,
} from "../lib/extensions";
import { findTraffic, invokeNative, isTauriRuntime, listTraffic } from "../lib/ipc";
import {
  groupIssues,
  type IssueRecord,
  issueLocation,
  issueProofTrafficIds,
  issuesFromFindings,
  parseIssueSummary,
  type ReportExchange,
  type ReportFormat,
  type ReportIssue,
  renderReport,
  reportFileName,
  TRIAGE_STATES,
  triageLabel,
} from "../lib/issues";
import { trafficMessage } from "../lib/messageActions";
import { buildTrafficUrl, parseHttpUrl } from "../lib/rawHttp";
import type {
  AuditTemplateItem,
  CoverageEntryItem,
  CoverageOutcome,
  FindingEvidenceItem,
  FindingItem,
  FindingRetestItem,
  PassiveAlertItem,
  TemplateEvalItem,
  TrafficEntry,
} from "../lib/types";
import { useDirectionalSlide, useFlipIndicator } from "../lib/useFlipSlide";
import { CodeViewer } from "./CodeViewer";
import { ActiveCheckBench } from "./checks/ActiveCheckBench";
import { IssueEvidence } from "./findings/IssueEvidence";
import { IssueGroupRows } from "./findings/IssueGroupRows";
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
  /** Opens the agent pane after a finding is attached to its composer. */
  onOpenAgent?: () => void;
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

function severityDotClass(sev: string): string {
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
  onOpenAgent,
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
  const [issues, setIssues] = useState<IssueRecord[]>(() => issuesFromFindings(findings));
  const [checked, setChecked] = useState<Set<string>>(new Set());
  const [reportHosts, setReportHosts] = useState<Set<string>>(new Set());
  const [reportBusy, setReportBusy] = useState(false);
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
  const [tplBenchSeed, setTplBenchSeed] = useState<BenchRequestDraft | null>(null);
  const tplActive = isActiveTemplate(tplYaml);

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
    all: issues.length,
    critical: issues.filter((f) => f.severity === "critical").length,
    high: issues.filter((f) => f.severity === "high").length,
    medium: issues.filter((f) => f.severity === "medium").length,
    low: issues.filter((f) => f.severity === "low").length,
  };

  const visible = sevFilter === "all" ? issues : issues.filter((f) => f.severity === sevFilter);
  const groups = useMemo(() => groupIssues(visible), [visible]);
  const ordered = groups.flatMap((g) => g.issues);
  const selected = ordered.find((f) => f.id === selectedId) ?? ordered[0] ?? null;
  const selectedFields = selected ? parseIssueSummary(selected.summary) : null;
  const hosts = useMemo(
    () => [...new Set(issues.map((i) => issueLocation(i).host))].sort(),
    [issues],
  );

  const reloadIssues = async () => {
    const rows = await invokeNative<IssueRecord[]>("list_issues");
    if (rows) {
      setIssues(rows);
      setChecked((prev) => new Set(rows.filter((r) => prev.has(r.id)).map((r) => r.id)));
    }
  };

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
    ordered.map((f) => f.id),
    22,
    220,
  );

  useEffect(() => {
    if (!selected) {
      setRetests([]);
      setFingerprint(null);
      return;
    }
    const pocReq = extractRequestFromPoc(selected.poc_script ?? "");
    void invokeNative<FindingRetestItem[]>("list_finding_retests", { findingId: selected.id }).then(
      (res) => {
        if (res) {
          setRetests(res);
        }
      },
    );
    void invokeNative<string>("compute_finding_fingerprint_cmd", {
      vulnClass: selected.vuln_class,
      asset: selected.asset_id ?? "",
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

  // biome-ignore lint/correctness/useExhaustiveDependencies: reload whenever the app's findings change
  useEffect(() => {
    if (isTauriRuntime()) {
      void reloadIssues();
    } else {
      setIssues(issuesFromFindings(findings));
    }
  }, [findings]);

  useEffect(() => {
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
    setTplBenchSeed(
      entry.requestRaw
        ? { raw: entry.requestRaw, target: parseHttpUrl(buildTrafficUrl(entry))?.origin ?? "" }
        : benchDraftFrom({
            method: entry.method,
            url: buildTrafficUrl(entry),
            headers: entry.requestHeaders ?? {},
            body: entry.requestBody ?? "",
          }),
    );
    setTplEvalResult(null);
  };

  const handleRetestSelected = async () => {
    if (!selected || retestBusy) {
      return;
    }
    const req = extractRequestFromPoc(selected.poc_script ?? "");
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

  const handleExport = async (format: "md" | "sarif" | "csv") => {
    const out = await invokeNative<string>("export_findings_multi_cmd", { format });
    const content =
      out ??
      (format === "sarif"
        ? JSON.stringify(
            {
              version: "2.1.0",
              runs: [{ tool: { driver: { name: "Penta" } }, results: findings }],
            },
            null,
            2,
          )
        : format === "csv"
          ? [
              "id,title,severity,vuln_class,status",
              ...findings.map(
                (f) => `${f.id},"${f.title}",${f.severity},${f.vulnClass},${f.status}`,
              ),
            ].join("\n")
          : findings
              .map(
                (f) => `## ${f.id}: ${f.title}\n\n${f.summary}\n\n\`\`\`bash\n${f.pocCurl}\n\`\`\``,
              )
              .join("\n\n"));
    await navigator.clipboard.writeText(content);
    setExportNotice(
      `Copied ${format.toUpperCase()} export (${findings.length} findings, ${content.length} bytes).`,
    );
  };

  /** Issues a report covers: the checked ones, else every issue on the chosen hosts. */
  const reportScope =
    checked.size > 0
      ? issues.filter((i) => checked.has(i.id))
      : issues.filter((i) => reportHosts.has(issueLocation(i).host));

  const handleReport = async (format: ReportFormat) => {
    if (reportScope.length === 0 || reportBusy) {
      return;
    }
    setReportBusy(true);
    try {
      const cache = new Map<number, ReportExchange | null>();
      const items: ReportIssue[] = [];
      for (const issue of reportScope) {
        const exchanges: ReportExchange[] = [];
        for (const id of issueProofTrafficIds(issue)) {
          if (!cache.has(id)) {
            const entry = await findTraffic(id);
            cache.set(
              id,
              entry && {
                id,
                method: entry.method,
                url: buildTrafficUrl(entry),
                statusCode: entry.statusCode,
                request: entry.requestRaw,
                response: entry.responseRaw,
              },
            );
          }
          const exchange = cache.get(id);
          if (exchange) exchanges.push(exchange);
        }
        items.push({ issue, exchanges });
      }
      const info = await invokeNative<{ workspace_name: string }>("get_workspace_info");
      const now = new Date();
      const content = renderReport(format, items, {
        title: "Penta security issues report",
        workspace: info?.workspace_name ?? "workspace",
        generatedAt: now,
      });
      const path = await invokeNative<string>("save_issue_report", {
        fileName: reportFileName(format, now),
        content,
      });
      setExportNotice(
        path
          ? `Saved ${format.toUpperCase()} report with ${items.length} issue(s) to ${path}`
          : "Reports are written to the workspace reports/ folder by the desktop app.",
      );
    } catch (err) {
      setExportNotice(`Report failed: ${String(err)}`);
    } finally {
      setReportBusy(false);
    }
  };

  const handleBulkTriage = async (state: string) => {
    const ids = [...checked];
    try {
      const changed = await invokeNative<number>("set_issues_triage_state", {
        ids,
        triageState: state,
      });
      await reloadIssues();
      setExportNotice(`Marked ${changed ?? 0} issue(s) as ${triageLabel(state)}.`);
    } catch (err) {
      setExportNotice(`Triage failed: ${String(err)}`);
    }
  };

  const handleBulkDelete = async () => {
    const ids = [...checked];
    const confirmed = await askInApp(document.body, {
      message: `Delete ${ids.length} issue(s)? Their recorded traffic is kept.`,
      confirmLabel: "Delete",
    });
    if (!confirmed) {
      return;
    }
    try {
      const deleted = await invokeNative<number>("delete_issues", { ids });
      setChecked(new Set());
      await reloadIssues();
      onRefreshFindings?.();
      setExportNotice(`Deleted ${deleted ?? 0} issue(s).`);
    } catch (err) {
      setExportNotice(`Delete failed: ${String(err)}`);
    }
  };

  const toggleChecked = (ids: string[], on: boolean) => {
    setChecked((prev) => {
      const next = new Set(prev);
      for (const id of ids) {
        if (on) next.add(id);
        else next.delete(id);
      }
      return next;
    });
  };

  const handleUpdateTriage = async (issue: IssueRecord, triageStatus: string, poeLevel: string) => {
    const findingId = issue.id;
    try {
      await invokeNative<unknown>("upsert_finding_triage_cmd", {
        findingId,
        poeLevel,
        triageStatus,
        verificationNote: issue.verification_note,
      });
      setIssues((prev) =>
        prev.map((i) =>
          i.id === findingId ? { ...i, triage_state: triageStatus, poe_level: poeLevel } : i,
        ),
      );
      setExportNotice(`Updated triage to ${triageLabel(triageStatus)} (${poeLevel}).`);
    } catch (err) {
      setExportNotice(`Triage failed: ${String(err)}`);
    }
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
              Findings ({issues.length})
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
          <button
            type="button"
            className="wb-btn"
            disabled={findings.length === 0}
            onClick={() => void handleExport("csv")}
          >
            <CopyIcon size={14} />
            CSV
          </button>
          <button
            type="button"
            className="wb-btn"
            disabled={findings.length === 0}
            onClick={() => void handleExport("md")}
          >
            <CopyIcon size={14} />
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
                Declarative YAML Audit Templates
              </strong>
              <div className="wb-toolbar-group">
                <button
                  type="button"
                  className="wb-btn"
                  onClick={() =>
                    void getSampleActiveCheck().then(
                      (yaml) => {
                        setTplYaml(yaml);
                        setTplEvalResult(null);
                      },
                      (err) => setExportNotice(String(err)),
                    )
                  }
                >
                  Insert active sample
                </button>
                {!tplActive && (
                  <button
                    type="button"
                    className="wb-btn"
                    onClick={async () => {
                      try {
                        const res = await invokeNative<TemplateEvalItem>(
                          "test_audit_template_cmd",
                          {
                            yamlText: tplYaml,
                            statusCode: tplStatusCode,
                            respHeaders: tplHeaders,
                            respBody: tplSampleBody,
                          },
                        );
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
                )}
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
                {tplActive ? (
                  <ActiveCheckBench yamlText={tplYaml} seed={tplBenchSeed} />
                ) : (
                  <>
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
                  </>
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
                      <td>
                        {t.name}{" "}
                        {isActiveTemplate(t.yaml_text) && (
                          <RuneBadge variant="accent" mono>
                            Active
                          </RuneBadge>
                        )}
                      </td>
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

            {issues.length > 0 && (
              <div className="wb-toolbar" style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}>
                <div className="wb-toolbar-group">
                  <span className="wb-muted" style={{ fontSize: "var(--text-xs)" }}>
                    {checked.size} selected
                  </span>
                  {TRIAGE_STATES.filter((s) => s.value !== "duplicate").map((s) => (
                    <button
                      key={s.value}
                      type="button"
                      className="wb-btn wb-btn-xs"
                      disabled={checked.size === 0}
                      onClick={() => void handleBulkTriage(s.value)}
                    >
                      {s.label}
                    </button>
                  ))}
                  <button
                    type="button"
                    className="wb-btn wb-btn-xs wb-btn-danger"
                    disabled={checked.size === 0}
                    onClick={() => void handleBulkDelete()}
                  >
                    Delete
                  </button>
                  {checked.size > 0 && (
                    <button
                      type="button"
                      className="wb-btn wb-btn-xs wb-btn-ghost"
                      onClick={() => setChecked(new Set())}
                    >
                      Clear
                    </button>
                  )}
                </div>
                <div className="wb-toolbar-group" style={{ flexWrap: "wrap" }}>
                  {checked.size === 0 && (
                    <>
                      <span className="wb-muted" style={{ fontSize: "var(--text-xs)" }}>
                        Report hosts:
                      </span>
                      {hosts.map((host) => (
                        <label key={host} className="mono" style={{ fontSize: "var(--text-xs)" }}>
                          <input
                            type="checkbox"
                            checked={reportHosts.has(host)}
                            onChange={(e) =>
                              setReportHosts((prev) => {
                                const next = new Set(prev);
                                if (e.target.checked) next.add(host);
                                else next.delete(host);
                                return next;
                              })
                            }
                          />{" "}
                          {host}
                        </label>
                      ))}
                    </>
                  )}
                  {(["html", "xml", "json"] as const).map((format) => (
                    <button
                      key={format}
                      type="button"
                      className="wb-btn wb-btn-xs"
                      disabled={reportScope.length === 0 || reportBusy}
                      title={`Save a ${format.toUpperCase()} report of ${reportScope.length} issue(s) to the workspace reports/ folder`}
                      onClick={() => void handleReport(format)}
                    >
                      <DownloadMinimalisticIcon size={12} />
                      {format.toUpperCase()} report
                    </button>
                  ))}
                </div>
              </div>
            )}

            {issues.length === 0 ? (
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
                          <th>
                            <input
                              type="checkbox"
                              aria-label="Select all shown issues"
                              checked={
                                ordered.length > 0 && ordered.every((i) => checked.has(i.id))
                              }
                              onChange={(e) =>
                                toggleChecked(
                                  ordered.map((i) => i.id),
                                  e.target.checked,
                                )
                              }
                            />
                          </th>
                          <th>Severity</th>
                          <th>Issue</th>
                          <th>Triage</th>
                        </tr>
                      </thead>
                      <tbody>
                        {groups.map((group) => (
                          <IssueGroupRows
                            key={group.type}
                            group={group}
                            checked={checked}
                            selectedId={selected?.id ?? null}
                            onToggle={toggleChecked}
                            onSelect={setSelectedId}
                            onHover={setHoveredId}
                            rowRef={(id, node) => {
                              if (node) {
                                rowRefs.current.set(id, node);
                              } else {
                                rowRefs.current.delete(id);
                              }
                            }}
                          />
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
                            {selected.vuln_class}
                          </RuneBadge>
                          <RuneBadge variant="neutral">
                            Confidence: {selectedFields?.confidence ?? "not stated"}
                          </RuneBadge>
                          <RuneBadge variant={selected.status === "fixed" ? "ok" : "neutral"}>
                            reported: {selected.status}
                          </RuneBadge>
                          <RuneBadge
                            variant={
                              selected.triage_state === "fixed"
                                ? "ok"
                                : selected.triage_state === "confirmed"
                                  ? "danger"
                                  : "neutral"
                            }
                          >
                            {triageLabel(selected.triage_state)}
                          </RuneBadge>
                        </div>
                        <div className="wb-toolbar-group">
                          {onOpenAgent && (
                            <button
                              type="button"
                              className="wb-btn wb-btn-xs"
                              onClick={() => {
                                offerAgentAttachment({
                                  kind: "finding",
                                  id: selected.id,
                                  label: selected.title,
                                });
                                onOpenAgent();
                              }}
                            >
                              Send to agent
                            </button>
                          )}
                          {selected.poc_script && extractRequestFromPoc(selected.poc_script) && (
                            <button
                              type="button"
                              className="wb-btn wb-btn-xs"
                              disabled={retestBusy}
                              onClick={() => void handleRetestSelected()}
                            >
                              <RefreshIcon size={12} />
                              {retestBusy ? "Retesting…" : "Retest"}
                            </button>
                          )}
                        </div>
                      </div>
                      <h2 style={{ fontSize: "var(--text-lg)", fontWeight: 600 }}>
                        {selected.title}
                      </h2>
                      <div
                        className="mono"
                        style={{ fontSize: "var(--text-xs)", color: "var(--ink-muted)" }}
                      >
                        {selected.id} · {issueLocation(selected).host}
                        {issueLocation(selected).path}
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

                      <div className="pro-card" style={{ padding: "var(--space-sm)" }}>
                        <IssueEvidence issue={selected} />
                      </div>

                      {selected.poc_script && (
                        <CodeViewer
                          code={selected.poc_script}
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
                              value={selected.triage_state}
                              options={TRIAGE_STATES.map((s) => ({
                                value: s.value,
                                label: s.label,
                              }))}
                              onChange={(st) =>
                                void handleUpdateTriage(selected, st, selected.poe_level)
                              }
                            />
                            <ProSelect
                              ariaLabel="PoE level"
                              value={selected.poe_level}
                              options={["L0", "L1", "L2", "L3", "L4"].map((lvl) => ({
                                value: lvl,
                                label: `PoE ${lvl}`,
                              }))}
                              onChange={(lvl) =>
                                void handleUpdateTriage(selected, selected.triage_state, lvl)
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
