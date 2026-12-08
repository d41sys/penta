import { useCallback, useEffect, useMemo, useState } from "react";
import { isTauriRuntime, listenNative } from "../lib/ipc";
import { trafficMessage } from "../lib/messageActions";
import {
  type AuditIssue,
  type AuditStrategy,
  appendEndpointFinding,
  CHECKS,
  type CheckId,
  controlScanTask,
  type DiscoveredPath,
  defaultSpec,
  deleteScanTask,
  type EndpointFinding,
  evidenceSnippets,
  filterTasks,
  getScanTask,
  isRunning,
  issueTotal,
  listScanTasks,
  onScanDraft,
  parseSeeds,
  progressPercent,
  renameScanTask,
  rerunScanTask,
  SCAN_EVENT,
  type ScanEvent,
  type ScanKind,
  type ScanTaskDetail,
  type ScanTaskSpec,
  type ScanTaskSummary,
  SEVERITIES,
  scanDraftProblem,
  startScanTask,
  takePendingScanDraft,
  upsertTask,
} from "../lib/scanTasks";
import { formatHeaderLines, parseHeaderLines } from "../lib/websockets";
import { Check, LinesField, NumField } from "./intruder/fields";
import { useMessageActions } from "./MessageContextMenu";
import { RuneBadge } from "./RunePrimitives";
import { ApiScanFields } from "./scans/ApiScanFields";
import { BrowserCrawlFields } from "./scans/BrowserCrawlFields";
import { BrowserCrawlReportView } from "./scans/BrowserCrawlReportView";
import { DesyncScanFields } from "./scans/DesyncScanFields";
import { DiscoveredParamList } from "./scans/DiscoveredParamList";
import { EndpointFindingList } from "./scans/EndpointFindingList";
import { ParamDiscoveryFields } from "./scans/ParamDiscoveryFields";
import { SEVERITY_VARIANT, useProofExchange } from "./scans/shared";
import { HttpMessageView } from "./traffic/HttpMessageView";

const KIND_LABEL: Record<ScanKind, string> = {
  crawl: "Crawl",
  crawl_and_audit: "Crawl and audit",
  browser_crawl: "Browser crawl",
  browser_crawl_and_audit: "Browser crawl and audit",
  audit: "Audit selected requests",
  discovery: "Content discovery",
  api: "API",
  desync: "Request smuggling",
  param_discovery: "Parameter discovery",
};

const STRATEGY_HELP: Record<AuditStrategy, string> = {
  fast: "Fewest probes per input, no time-delay checks.",
  balanced: "Default coverage with time-delay checks.",
  thorough: "Every input, every URL from the crawl, more probes.",
};

const STATE_VARIANT: Record<string, "accent" | "warn" | "ok" | "neutral" | "danger"> = {
  crawling: "accent",
  auditing: "accent",
  discovering: "accent",
  paused: "warn",
  finished: "ok",
  stopped: "neutral",
  failed: "danger",
};

export function ScanTasksPane({ defaultTargetUrl }: { defaultTargetUrl?: string }) {
  const [tasks, setTasks] = useState<ScanTaskSummary[]>([]);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [draft, setDraft] = useState<ScanTaskSpec | null>(null);
  const [filterText, setFilterText] = useState("");
  const [filterState, setFilterState] = useState<"all" | "running" | "done">("all");
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const pending = takePendingScanDraft();
    if (pending) setDraft(pending);
    return onScanDraft((next) => {
      setDraft(next);
      setSelectedId(null);
    });
  }, []);

  useEffect(() => {
    let active = true;
    void listScanTasks().then((list) => {
      if (active && list) setTasks(list);
    });
    let unlisten: (() => void) | null = null;
    void listenNative<ScanEvent>(SCAN_EVENT, (event) => {
      if (event.kind === "updated") setTasks((prev) => upsertTask(prev, event.task));
      else if (event.kind === "removed")
        setTasks((prev) => prev.filter((task) => task.id !== event.task_id));
    }).then((dispose) => {
      if (active) unlisten = dispose;
      else dispose();
    });
    return () => {
      active = false;
      unlisten?.();
    };
  }, []);

  const visible = useMemo(
    () => filterTasks(tasks, filterText, filterState),
    [tasks, filterText, filterState],
  );
  const anyRunning = tasks.some(isRunning);

  const newScan = () => {
    const spec = defaultSpec();
    if (defaultTargetUrl) {
      spec.seeds = [defaultTargetUrl];
      spec.api.baseUrl = defaultTargetUrl;
    }
    setDraft(spec);
    setSelectedId(null);
  };

  const start = async (spec: ScanTaskSpec) => {
    setError(null);
    try {
      const id = await startScanTask(spec);
      if (id === null) {
        setError("Scans run in the desktop app.");
        return;
      }
      setDraft(null);
      setSelectedId(id);
    } catch (err) {
      setError(String(err));
    }
  };

  return (
    <div className="wb-pane">
      <div className="wb-toolbar">
        <div className="wb-toolbar-group">
          <button type="button" className="wb-btn wb-btn-primary" onClick={newScan}>
            New scan
          </button>
          <button
            type="button"
            className="wb-btn wb-btn-xs"
            disabled={!anyRunning}
            onClick={() => void controlScanTask(null, "pause")}
          >
            Pause all
          </button>
          <button
            type="button"
            className="wb-btn wb-btn-xs"
            disabled={!anyRunning}
            onClick={() => void controlScanTask(null, "resume")}
          >
            Resume all
          </button>
        </div>
        <div className="wb-toolbar-group" style={{ flex: 1 }}>
          <input
            aria-label="Filter scans"
            className="wb-input"
            style={{ flex: 1, minWidth: 140 }}
            placeholder="Filter by name, type or state…"
            value={filterText}
            onChange={(e) => setFilterText(e.target.value)}
          />
          <select
            aria-label="Scan state filter"
            className="wb-input"
            value={filterState}
            onChange={(e) => setFilterState(e.target.value as typeof filterState)}
          >
            <option value="all">All</option>
            <option value="running">Running</option>
            <option value="done">Finished</option>
          </select>
        </div>
      </div>
      {error && (
        <div className="wb-row-wrap" role="alert" style={{ padding: "4px 8px" }}>
          <RuneBadge variant="danger">error</RuneBadge>
          <span>{error}</span>
        </div>
      )}
      <div
        className="wb-split-h"
        style={{ gridTemplateColumns: "minmax(260px, 38%) minmax(0, 1fr)" }}
      >
        <div className="wb-scroll">
          {visible.length === 0 ? (
            <div className="wb-empty">
              <span>{tasks.length === 0 ? "No scans yet." : "No scans match the filter."}</span>
              {tasks.length === 0 && (
                <span className="wb-muted">
                  Start one with New scan, or right-click a request and choose Active scan or API
                  scan.
                </span>
              )}
            </div>
          ) : (
            <table className="wb-table">
              <thead>
                <tr>
                  <th>Task</th>
                  <th>State</th>
                  <th>Progress</th>
                  <th>Issues</th>
                </tr>
              </thead>
              <tbody>
                {visible.map((task) => (
                  <tr
                    key={task.id}
                    className={task.id === selectedId ? "selected" : undefined}
                    aria-selected={task.id === selectedId}
                    onClick={() => {
                      setSelectedId(task.id);
                      setDraft(null);
                    }}
                  >
                    <td>
                      <div style={{ fontWeight: 600 }}>{task.name}</div>
                      <div className="wb-muted">
                        #{task.id} · {KIND_LABEL[task.kind]}
                      </div>
                    </td>
                    <td>
                      <RuneBadge variant={STATE_VARIANT[task.state]}>{task.state}</RuneBadge>
                    </td>
                    <td className="mono">
                      <progress max={100} value={progressPercent(task)} style={{ width: 70 }} />{" "}
                      {task.requestsSent} req
                    </td>
                    <td>
                      <SeverityCounts counts={task.issueCounts} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
        {draft ? (
          <NewScanForm
            draft={draft}
            onChange={setDraft}
            onCancel={() => setDraft(null)}
            onStart={start}
          />
        ) : selectedId !== null ? (
          <TaskDetail
            key={selectedId}
            taskId={selectedId}
            summary={tasks.find((task) => task.id === selectedId) ?? null}
            onSelect={setSelectedId}
          />
        ) : (
          <div className="wb-empty">
            <span>Select a scan to see its issues and log.</span>
          </div>
        )}
      </div>
    </div>
  );
}

function SeverityCounts({ counts }: { counts: Record<string, number> }) {
  const present = SEVERITIES.filter((severity) => (counts[severity] ?? 0) > 0);
  if (present.length === 0) return <span className="wb-muted">0</span>;
  return (
    <span className="wb-row-wrap">
      {present.map((severity) => (
        <RuneBadge key={severity} variant={SEVERITY_VARIANT[severity]} mono>
          {severity.charAt(0).toUpperCase()}
          {counts[severity]}
        </RuneBadge>
      ))}
    </span>
  );
}

function NewScanForm({
  draft,
  onChange,
  onCancel,
  onStart,
}: {
  draft: ScanTaskSpec;
  onChange: (draft: ScanTaskSpec) => void;
  onCancel: () => void;
  onStart: (spec: ScanTaskSpec) => void | Promise<void>;
}) {
  const [seedText, setSeedText] = useState(draft.seeds.join("\n"));
  const [headersText, setHeadersText] = useState(draft.audit.test_headers.join(", "));
  const [extensionsText, setExtensionsText] = useState(draft.discovery.extensions.join(", "));
  const [apiHeadersText, setApiHeadersText] = useState(formatHeaderLines(draft.api.headers));
  const parsed = useMemo(() => parseSeeds(seedText), [seedText]);
  const apiHeaders = useMemo(() => parseHeaderLines(apiHeadersText), [apiHeadersText]);
  const isApi = draft.kind === "api";
  const isDesync = draft.kind === "desync";
  const isParams = draft.kind === "param_discovery";
  const needsRequests = draft.kind === "audit" || isDesync || isParams;
  const needsSeeds = !needsRequests && !isApi;
  const crawls = draft.kind === "crawl" || draft.kind === "crawl_and_audit";
  const browserCrawls = draft.kind === "browser_crawl" || draft.kind === "browser_crawl_and_audit";
  const audits =
    draft.kind === "crawl_and_audit" ||
    draft.kind === "browser_crawl_and_audit" ||
    draft.kind === "audit" ||
    (isApi && draft.api.activeAudit);
  const discovers = draft.kind === "discovery";
  const selectedChecks: CheckId[] =
    draft.audit.checks.length > 0 ? draft.audit.checks : CHECKS.map((check) => check.id);
  const auditTargets = draft.trafficIds.length + draft.requests.length;
  const problem = scanDraftProblem(draft, parsed.seeds.length);
  const ready = problem === null && !(isApi && apiHeaders.error);

  const set = (patch: Partial<ScanTaskSpec>) => onChange({ ...draft, ...patch });
  const setAudit = (patch: Partial<ScanTaskSpec["audit"]>) =>
    onChange({ ...draft, audit: { ...draft.audit, ...patch } });
  const setDiscovery = (patch: Partial<ScanTaskSpec["discovery"]>) =>
    onChange({ ...draft, discovery: { ...draft.discovery, ...patch } });
  const setApi = (patch: Partial<ScanTaskSpec["api"]>) =>
    onChange({ ...draft, api: { ...draft.api, ...patch } });
  const setDesync = (patch: Partial<ScanTaskSpec["desync"]>) =>
    onChange({ ...draft, desync: { ...draft.desync, ...patch } });
  const setParams = (patch: Partial<ScanTaskSpec["params"]>) =>
    onChange({ ...draft, params: { ...draft.params, ...patch } });
  const setCrawl = (patch: Partial<ScanTaskSpec["crawl"]>) =>
    onChange({ ...draft, crawl: { ...draft.crawl, ...patch } });
  const setBrowser = (patch: Partial<ScanTaskSpec["browser"]>) =>
    onChange({ ...draft, browser: { ...draft.browser, ...patch } });
  const toggleCheck = (id: CheckId, on: boolean) => {
    const next = on ? [...selectedChecks, id] : selectedChecks.filter((check) => check !== id);
    setAudit({ checks: next.length === CHECKS.length ? [] : next });
  };

  return (
    <form
      className="wb-scroll wb-stack"
      style={{ padding: 12 }}
      onSubmit={(e) => {
        e.preventDefault();
        if (!ready) return;
        void onStart({
          ...draft,
          seeds: needsSeeds ? parsed.seeds : [],
          audit: {
            ...draft.audit,
            test_headers: headersText
              .split(",")
              .map((name) => name.trim())
              .filter(Boolean),
            checks: draft.audit.checks.length > 0 ? draft.audit.checks : [],
          },
          discovery: {
            ...draft.discovery,
            wordlist: draft.discovery.wordlist.map((w) => w.trim()).filter(Boolean),
            extensions: extensionsText
              .split(",")
              .map((ext) => ext.trim().replace(/^\./, ""))
              .filter(Boolean),
          },
          api: {
            ...draft.api,
            spec: isApi ? draft.api.spec : "",
            baseUrl: draft.api.baseUrl.trim(),
            headers: apiHeaders.headers,
          },
          params: {
            ...draft.params,
            extraWords: draft.params.extraWords.map((w) => w.trim()).filter(Boolean),
          },
        });
      }}
    >
      <div className="wb-card-title">New scan</div>
      <fieldset className="wb-row-wrap" style={{ border: 0, padding: 0 }}>
        <legend className="wb-muted">Scan type</legend>
        {(Object.keys(KIND_LABEL) as ScanKind[]).map((kind) => (
          <label key={kind} className="wb-row-wrap">
            <input
              type="radio"
              name="scan-kind"
              checked={draft.kind === kind}
              disabled={
                (kind === "audit" || kind === "desync" || kind === "param_discovery") &&
                auditTargets === 0
              }
              onChange={() => set({ kind })}
            />
            {kind === "api" ? "API definition" : KIND_LABEL[kind]}
          </label>
        ))}
      </fieldset>
      <label className="wb-field">
        Name
        <input
          className="wb-input"
          value={draft.name}
          placeholder="Optional"
          onChange={(e) => set({ name: e.target.value })}
        />
      </label>
      {needsSeeds ? (
        <label className="wb-field">
          {discovers ? "Directories to search (one per line)" : "Start URLs (one per line)"}
          <textarea
            className="wb-textarea mono"
            rows={4}
            value={seedText}
            placeholder="https://app.example.test/"
            onChange={(e) => setSeedText(e.target.value)}
          />
          <span className="wb-muted">
            {parsed.seeds.length} URL(s)
            {parsed.rejected.length > 0 && ` · skipped: ${parsed.rejected.join(", ")}`} · only
            in-scope hosts are requested
          </span>
        </label>
      ) : isApi ? (
        <ApiScanFields
          api={draft.api}
          selectedRequests={auditTargets}
          headersText={apiHeadersText}
          headersError={apiHeaders.error}
          onChange={setApi}
          onHeadersText={setApiHeadersText}
        />
      ) : isDesync ? (
        <DesyncScanFields
          desync={draft.desync}
          selectedRequests={auditTargets}
          onChange={setDesync}
        />
      ) : isParams ? (
        <ParamDiscoveryFields
          params={draft.params}
          selectedRequests={auditTargets}
          onChange={setParams}
        />
      ) : (
        <p className="wb-muted">
          {auditTargets} request(s) selected. Every probe goes through the workspace scope and
          pacing; out-of-scope requests are never sent.
        </p>
      )}
      {browserCrawls && <BrowserCrawlFields browser={draft.browser} onChange={setBrowser} />}
      {crawls && (
        <div className="wb-row-wrap">
          <NumField
            label="Max depth"
            value={draft.crawl.max_depth}
            min={0}
            max={20}
            onChange={(max_depth) => setCrawl({ max_depth })}
          />
          <NumField
            label="Max pages"
            value={draft.crawl.max_pages}
            min={1}
            max={5000}
            onChange={(max_pages) => setCrawl({ max_pages })}
          />
          <NumField
            label="Timeout (ms)"
            value={draft.crawl.request_timeout_ms}
            min={500}
            max={60000}
            width={96}
            onChange={(request_timeout_ms) => setCrawl({ request_timeout_ms })}
          />
          <Check
            label="Respect robots.txt"
            checked={draft.crawl.respect_robots_txt}
            onChange={(respect_robots_txt) => setCrawl({ respect_robots_txt })}
          />
        </div>
      )}
      {discovers && (
        <>
          <LinesField
            label="Names to try (empty = Penta's built-in list)"
            lines={draft.discovery.wordlist}
            rows={5}
            onChange={(wordlist) => setDiscovery({ wordlist })}
          />
          <div className="wb-row-wrap">
            <label className="wb-field" style={{ flex: 1, minWidth: 140 }}>
              Extensions
              <input
                className="wb-input mono"
                value={extensionsText}
                placeholder="php, bak, old"
                onChange={(e) => setExtensionsText(e.target.value)}
              />
            </label>
            <NumField
              label="Depth"
              value={draft.discovery.max_depth}
              min={0}
              max={5}
              onChange={(max_depth) => setDiscovery({ max_depth })}
            />
            <NumField
              label="Max requests"
              value={draft.discovery.max_requests}
              min={1}
              max={100000}
              width={96}
              onChange={(max_requests) => setDiscovery({ max_requests })}
            />
            <NumField
              label="Concurrency"
              value={draft.discovery.concurrency}
              min={1}
              max={32}
              onChange={(concurrency) => setDiscovery({ concurrency })}
            />
          </div>
        </>
      )}
      {audits && (
        <>
          <fieldset className="wb-row-wrap" style={{ border: 0, padding: 0 }}>
            <legend className="wb-muted">Audit depth</legend>
            {(Object.keys(STRATEGY_HELP) as AuditStrategy[]).map((strategy) => (
              <label key={strategy} className="wb-row-wrap" title={STRATEGY_HELP[strategy]}>
                <input
                  type="radio"
                  name="scan-strategy"
                  checked={draft.audit.strategy === strategy}
                  onChange={() => setAudit({ strategy })}
                />
                {strategy}
              </label>
            ))}
            <span className="wb-muted">{STRATEGY_HELP[draft.audit.strategy]}</span>
          </fieldset>
          <fieldset className="wb-stack" style={{ border: 0, padding: 0, gap: 2 }}>
            <legend className="wb-muted">Checks</legend>
            {CHECKS.map((check) => (
              <Check
                key={check.id}
                label={check.label}
                checked={selectedChecks.includes(check.id)}
                onChange={(on) => toggleCheck(check.id, on)}
              />
            ))}
            <span className="wb-muted">
              Enabled active custom checks (Extensions → Checks) run in every audit.
            </span>
          </fieldset>
          <div className="wb-row-wrap">
            <NumField
              label="Max requests"
              value={draft.audit.max_requests}
              min={1}
              max={50000}
              width={96}
              onChange={(max_requests) => setAudit({ max_requests })}
            />
            <NumField
              label="Delay probe (s)"
              value={draft.audit.time_delay_secs}
              min={2}
              max={20}
              onChange={(time_delay_secs) => setAudit({ time_delay_secs })}
            />
            <label className="wb-field" style={{ flex: 1, minWidth: 160 }}>
              Headers to test
              <input
                className="wb-input mono"
                value={headersText}
                onChange={(e) => setHeadersText(e.target.value)}
              />
            </label>
          </div>
          <Check
            label="Out-of-band probes (needs the HTTP or DNS callback catcher)"
            checked={draft.useOast}
            onChange={(useOast) => set({ useOast })}
          />
        </>
      )}
      <div className="wb-row-wrap">
        <button type="submit" className="wb-btn wb-btn-primary" disabled={!ready}>
          Start scan
        </button>
        <button type="button" className="wb-btn" onClick={onCancel}>
          Cancel
        </button>
        {problem && <span className="wb-muted">{problem}</span>}
      </div>
    </form>
  );
}

function TaskDetail({
  taskId,
  summary,
  onSelect,
}: {
  taskId: number;
  summary: ScanTaskSummary | null;
  onSelect: (id: number | null) => void;
}) {
  const [detail, setDetail] = useState<ScanTaskDetail | null>(null);
  const [tab, setTab] = useState<DetailTab>(TABS[summary?.kind ?? "audit"][0] ?? "issues");
  const [renaming, setRenaming] = useState<string | null>(null);
  const [selectedIssue, setSelectedIssue] = useState<number | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<number | null>(null);
  const [liveFindings, setLiveFindings] = useState<EndpointFinding[]>([]);

  const reload = useCallback(async () => {
    setDetail(await getScanTask(taskId));
  }, [taskId]);

  // Re-fetch the detail whenever the summary changes (live progress, new issues).
  useEffect(() => {
    if (summary || !isTauriRuntime()) void reload();
  }, [summary, reload]);

  // Endpoint findings (API, smuggling) show up as they arrive, ahead of the next detail fetch.
  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | null = null;
    void listenNative<ScanEvent>(SCAN_EVENT, (event) => {
      if (event.kind === "endpoint_finding" && event.task_id === taskId) {
        setLiveFindings((prev) => [...prev, event.finding]);
      }
    }).then((dispose) => {
      if (active) unlisten = dispose;
      else dispose();
    });
    return () => {
      active = false;
      unlisten?.();
    };
  }, [taskId]);

  const endpointFindings = useMemo(
    () => liveFindings.reduce(appendEndpointFinding, detail?.endpointFindings ?? []),
    [liveFindings, detail],
  );

  const current = summary ?? detail?.summary ?? null;
  if (!current) {
    return (
      <div className="wb-empty">
        <span>This scan no longer exists.</span>
      </div>
    );
  }
  const running = isRunning(current);
  const issues = detail?.issues ?? [];
  const findingsLabel = FINDINGS_LABEL[current.kind];

  return (
    <div className="wb-pane">
      <div className="wb-toolbar">
        <div className="wb-toolbar-group" style={{ flex: 1 }}>
          {renaming !== null ? (
            <form
              className="wb-row-wrap"
              onSubmit={(e) => {
                e.preventDefault();
                void renameScanTask(taskId, renaming);
                setRenaming(null);
              }}
            >
              <input
                aria-label="Scan name"
                className="wb-input"
                value={renaming}
                onChange={(e) => setRenaming(e.target.value)}
              />
              <button type="submit" className="wb-btn wb-btn-xs">
                Save
              </button>
            </form>
          ) : (
            <button
              type="button"
              className="wb-btn wb-btn-ghost"
              title="Rename"
              onClick={() => setRenaming(current.name)}
            >
              <strong>{current.name}</strong>
            </button>
          )}
          <RuneBadge variant={STATE_VARIANT[current.state]}>{current.state}</RuneBadge>
          <span className="wb-muted mono">
            {current.kind === "discovery" || current.kind === "param_discovery"
              ? `${current.pathsFound} found · `
              : current.kind !== "audit" &&
                current.kind !== "api" &&
                current.kind !== "desync" &&
                `${current.pagesCrawled} pages · `}
            {current.itemsDone}/{current.itemsTotal} items · {current.requestsSent} requests ·{" "}
            {issueTotal(current)} issues
          </span>
        </div>
        <div className="wb-toolbar-group">
          {running && current.state !== "paused" && (
            <button
              type="button"
              className="wb-btn wb-btn-xs"
              onClick={() => void controlScanTask(taskId, "pause")}
            >
              Pause
            </button>
          )}
          {current.state === "paused" && (
            <button
              type="button"
              className="wb-btn wb-btn-xs"
              onClick={() => void controlScanTask(taskId, "resume")}
            >
              Resume
            </button>
          )}
          {running && (
            <button
              type="button"
              className="wb-btn wb-btn-xs wb-btn-danger"
              onClick={() => void controlScanTask(taskId, "stop")}
            >
              Stop
            </button>
          )}
          {!running && (
            <button
              type="button"
              className="wb-btn wb-btn-xs"
              onClick={() =>
                void rerunScanTask(taskId).then((id) => {
                  if (id !== null) onSelect(id);
                })
              }
            >
              Run again
            </button>
          )}
          <button
            type="button"
            className="wb-btn wb-btn-xs wb-btn-danger"
            title="Removes the task; its findings stay in Findings"
            onClick={() => {
              void deleteScanTask(taskId);
              onSelect(null);
            }}
          >
            Delete
          </button>
        </div>
      </div>
      {current.currentUrl && (
        <div className="wb-muted mono" style={{ padding: "2px 8px" }}>
          Now: {current.currentUrl}
        </div>
      )}
      {current.error && (
        <div role="alert" style={{ padding: "2px 8px" }}>
          <RuneBadge variant="danger">error</RuneBadge> {current.error}
        </div>
      )}
      <div className="wb-toolbar" role="tablist">
        {TABS[current.kind].map((name) => (
          <button
            key={name}
            type="button"
            role="tab"
            aria-selected={tab === name}
            className={`wb-btn wb-btn-xs ${tab === name ? "wb-btn-primary" : "wb-btn-ghost"}`}
            onClick={() => setTab(name)}
          >
            {name === "endpoint"
              ? `${findingsLabel} (${endpointFindings.length})`
              : name === "issues"
                ? `Issues (${issues.length})`
                : name === "found"
                  ? `Found (${current.pathsFound})`
                  : name === "log"
                    ? "Log"
                    : name === "browser"
                      ? `Browser (${current.pagesCrawled} pages)`
                      : name === "params"
                        ? `Parameters (${current.pathsFound})`
                        : "Crawl"}
          </button>
        ))}
      </div>
      {tab === "endpoint" && (
        <EndpointFindingList
          findings={endpointFindings}
          emptyText={`No ${findingsLabel.toLowerCase()} yet.`}
          selected={selectedFinding}
          onSelect={setSelectedFinding}
        />
      )}
      {tab === "issues" && (
        <IssueList issues={issues} selected={selectedIssue} onSelect={setSelectedIssue} />
      )}
      {tab === "log" && (
        <div className="wb-scroll mono" style={{ padding: 8, fontSize: "var(--text-xs)" }}>
          {(detail?.log ?? []).map((line) => (
            <div key={line.seq}>
              <span className="wb-muted">{new Date(line.timeMs).toLocaleTimeString()}</span>{" "}
              <RuneBadge
                variant={
                  line.level === "error"
                    ? "danger"
                    : line.level === "issue" || line.level === "warn"
                      ? "warn"
                      : "subtle"
                }
              >
                {line.level}
              </RuneBadge>{" "}
              {line.message}
            </div>
          ))}
        </div>
      )}
      {tab === "found" && <DiscoveredList items={detail?.discovered ?? []} />}
      {tab === "params" && <DiscoveredParamList params={detail?.params ?? []} />}
      {tab === "browser" && <BrowserCrawlReportView report={detail?.browser ?? null} />}
      {tab === "crawl" && (
        <div className="wb-scroll mono" style={{ padding: 8, fontSize: "var(--text-xs)" }}>
          {detail?.crawl ? (
            detail.crawl.discovered_urls.map((url) => <div key={url}>{url}</div>)
          ) : (
            <span className="wb-muted">This scan did not crawl.</span>
          )}
        </div>
      )}
    </div>
  );
}

type DetailTab = "endpoint" | "browser" | "issues" | "found" | "params" | "log" | "crawl";
const AUDIT_TABS: DetailTab[] = ["issues", "log", "crawl"];
const TABS: Record<ScanKind, DetailTab[]> = {
  crawl: AUDIT_TABS,
  crawl_and_audit: AUDIT_TABS,
  audit: AUDIT_TABS,
  browser_crawl: ["browser", "endpoint", "log"],
  browser_crawl_and_audit: ["browser", "endpoint", "issues", "log"],
  discovery: ["found", "log"],
  api: ["endpoint", "issues", "log"],
  desync: ["endpoint", "log"],
  param_discovery: ["params", "log"],
};
/** Label of the endpoint-findings tab, for kinds that have one. */
const FINDINGS_LABEL: Record<ScanKind, string> = {
  crawl: "Findings",
  crawl_and_audit: "Findings",
  audit: "Findings",
  discovery: "Findings",
  api: "API findings",
  desync: "Smuggling findings",
  param_discovery: "Findings",
  browser_crawl: "DOM findings",
  browser_crawl_and_audit: "DOM findings",
};

function DiscoveredList({ items }: { items: DiscoveredPath[] }) {
  const { bind } = useMessageActions();
  if (items.length === 0) {
    return (
      <div className="wb-empty">
        <span>Nothing found yet.</span>
      </div>
    );
  }
  return (
    <div className="wb-scroll">
      <table className="wb-table">
        <thead>
          <tr>
            <th>Status</th>
            <th>URL</th>
            <th>Length</th>
            <th>Type</th>
          </tr>
        </thead>
        <tbody>
          {items.map((item) => (
            <tr key={item.traffic_id} {...bind(trafficMessage(item.traffic_id))}>
              <td className="mono">{item.status}</td>
              <td className="mono" title={item.location ?? undefined}>
                {item.url}
                {item.location && <span className="wb-muted"> → {item.location}</span>}
              </td>
              <td className="mono">{item.length}</td>
              <td>{item.is_directory ? "directory" : "file"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function IssueList({
  issues,
  selected,
  onSelect,
}: {
  issues: AuditIssue[];
  selected: number | null;
  onSelect: (index: number) => void;
}) {
  const { bind } = useMessageActions();
  const issue = selected !== null ? (issues[selected] ?? null) : null;
  const proofId = issue?.traffic_ids[0] ?? null;
  const exchange = useProofExchange(proofId);

  if (issues.length === 0) {
    return (
      <div className="wb-empty">
        <span>No issues confirmed yet.</span>
      </div>
    );
  }
  const snippets = issue ? evidenceSnippets(exchange?.responseRaw ?? "", issue.evidence) : [];

  return (
    <div className="wb-split-v" style={{ gridTemplateRows: "minmax(120px, 40%) minmax(0, 1fr)" }}>
      <div className="wb-scroll">
        <table className="wb-table">
          <thead>
            <tr>
              <th>Severity</th>
              <th>Issue</th>
              <th>Input</th>
              <th>Confidence</th>
              <th>URL</th>
            </tr>
          </thead>
          <tbody>
            {issues.map((item, index) => (
              <tr
                key={`||||`}
                className={index === selected ? "selected" : undefined}
                aria-selected={index === selected}
                onClick={() => onSelect(index)}
                {...bind(item.traffic_ids[0] ? trafficMessage(item.traffic_ids[0]) : null)}
              >
                <td>
                  <RuneBadge variant={SEVERITY_VARIANT[item.severity] ?? "subtle"}>
                    {item.severity}
                  </RuneBadge>
                </td>
                <td>{item.title}</td>
                <td className="mono">
                  {item.insertion_point.kind}: {item.insertion_point.name}
                </td>
                <td>{item.confidence}</td>
                <td className="mono" title={item.url}>
                  {item.method} {item.url}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {issue ? (
        <div className="wb-split-v" style={{ gridTemplateRows: "auto minmax(0, 1fr)" }}>
          <div className="wb-stack" style={{ padding: 8 }}>
            <div>{issue.detail}</div>
            {issue.check === "custom" && issue.customId && (
              <div className="wb-muted">Custom check {issue.customId}</div>
            )}
            <div className="mono">
              <span className="wb-muted">Payload </span>
              {issue.payload}
            </div>
            {snippets.map((snippet) => (
              <pre
                key={snippet.match}
                className="mono"
                style={{ margin: 0, whiteSpace: "pre-wrap", wordBreak: "break-all" }}
              >
                {snippet.before}
                <mark>{snippet.match}</mark>
                {snippet.after}
              </pre>
            ))}
            {issue.traffic_ids.length > 1 && (
              <div className="wb-muted mono">
                Proof requests: {issue.traffic_ids.map((id) => `#${id}`).join(", ")}
              </div>
            )}
            {issue.finding_id && (
              <div className="wb-muted">Saved to Findings as {issue.finding_id}.</div>
            )}
          </div>
          <div className="wb-split-h">
            <HttpMessageView
              raw={exchange?.requestRaw}
              mode="raw"
              emptyText="No proof request recorded."
              selection={proofId ? trafficMessage(proofId, "request") : undefined}
            />
            <HttpMessageView
              raw={exchange?.responseRaw}
              mode="raw"
              emptyText="No proof response recorded."
              selection={proofId ? trafficMessage(proofId, "response") : undefined}
            />
          </div>
        </div>
      ) : (
        <div className="wb-empty">
          <span>Select an issue to see its evidence.</span>
        </div>
      )}
    </div>
  );
}
