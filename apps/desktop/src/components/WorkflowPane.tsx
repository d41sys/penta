import { useEffect, useState } from "react";
import { invokeNative } from "../lib/ipc";
import type {
  BenchmarkReportView,
  CbomReportView,
  DomainSuiteMeta,
  PluginRegistryView,
  WorkflowSpecView,
} from "../lib/types";
import { PlayIcon, SendSquareIcon, ShieldCheckIcon } from "./PentaIcons";
import { RuneBadge, RuneCallout } from "./RunePrimitives";
import { SlidingSeg } from "./SlidingSeg";

const FALLBACK_SUITES: DomainSuiteMeta[] = [
  {
    id: "app-web",
    name: "App & Web",
    summary: "External recon, web proxy, REST/GraphQL/gRPC APIs, and OAuth/OIDC/BOLA audits.",
    standards: ["OWASP WSTG v4.2", "OWASP ASVS v5.0"],
    workflow_ids: [],
    default_passive_only: false,
  },
  {
    id: "appsec-supply-chain",
    name: "AppSec & Supply Chain",
    summary: "White-box SAST, 3-stage secret/PII scanning, SBOM/SCA/OpenVEX, and CI/CD hardening.",
    standards: ["NIST SP 800-218 (SSDF v1.1)"],
    workflow_ids: [],
    default_passive_only: false,
  },
  {
    id: "infra-ad-cloud",
    name: "Infra, AD & Cloud",
    summary: "Assume-breach internal network, AD/ADCS attack paths, IAM, and Kubernetes RBAC.",
    standards: ["MITRE ATT&CK", "NIST SP 800-115"],
    workflow_ids: [],
    default_passive_only: false,
  },
  {
    id: "client-binary",
    name: "Client & Binary",
    summary: "Mobile (Android/iOS), desktop thick clients, binary RE, and TLS/PQC CBOM auditing.",
    standards: ["OWASP MASVS v2.1", "NIST FIPS 203/204"],
    workflow_ids: [],
    default_passive_only: false,
  },
  {
    id: "frontier-specialists",
    name: "Frontier Specialists",
    summary: "AI/LLM/Agent/MCP red teaming, Web3 smart contracts, and hardware/firmware analysis.",
    standards: ["OWASP LLM Top 10 (2025)", "MITRE ATLAS"],
    workflow_ids: [],
    default_passive_only: false,
  },
  {
    id: "dfir-purple",
    name: "DFIR & Purple",
    summary: "Passive-locked OT/ICS dissection, forensic timelines, and ATT&CK-to-D3FEND coverage.",
    standards: ["NIST SP 800-82 Rev. 3", "MITRE D3FEND"],
    workflow_ids: [],
    default_passive_only: true,
  },
];

export function buildWorkflowCliCommand(workspaceDir: string, workflowId: string): string {
  const safeWs = workspaceDir.trim() || "~/.penta/workspace";
  const escapedWs = safeWs.replace(/'/g, "'\\''");
  return `penta workflow run --workspace '${escapedWs}' --workflow ${workflowId}`;
}

type WorkflowTab = "workflows" | "bench" | "cbom";

interface Props {
  workspaceDir?: string;
  initialTab?: WorkflowTab;
  onSendToTerminal?: (command: string) => void;
}

export function WorkflowPane({
  workspaceDir = "~/.penta/workspace",
  initialTab = "workflows",
  onSendToTerminal,
}: Props) {
  const [tab, setTab] = useState<WorkflowTab>(initialTab);
  const [suiteFilter, setSuiteFilter] = useState("all");
  const [suites, setSuites] = useState<DomainSuiteMeta[]>(FALLBACK_SUITES);
  const [workflows, setWorkflows] = useState<WorkflowSpecView[]>([]);
  const [workflowsLoading, setWorkflowsLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const [bench, setBench] = useState<BenchmarkReportView | null>(null);
  const [benchRunning, setBenchRunning] = useState(false);

  const [cbomInput, setCbomInput] = useState(
    "ssl_ecdh_curve X25519MLKEM768;\nlegacy_cert RSA-2048;\nlegacy_hash MD5;\ncipher AES-256-GCM;",
  );
  const [cbomReport, setCbomReport] = useState<CbomReportView | null>(null);
  const [cbomRunning, setCbomRunning] = useState(false);

  useEffect(() => {
    let active = true;
    setWorkflowsLoading(true);
    void (async () => {
      try {
        const [wfRes, regRes] = await Promise.all([
          invokeNative<WorkflowSpecView[]>("list_canonical_workflows_cmd", {}),
          invokeNative<PluginRegistryView>("list_domain_suites_cmd", {}),
        ]);
        if (!active) {
          return;
        }
        if (wfRes) {
          setWorkflows(wfRes);
        }
        if (regRes?.suites && regRes.suites.length > 0) {
          setSuites(regRes.suites);
        }
      } catch (err) {
        if (active) {
          setErrorMessage(`Failed to load workflows or domain suites: ${String(err)}`);
        }
      } finally {
        if (active) {
          setWorkflowsLoading(false);
        }
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  const filtered =
    suiteFilter === "all" ? workflows : workflows.filter((w) => w.suite === suiteFilter);

  const runBench = async () => {
    setErrorMessage(null);
    setBenchRunning(true);
    try {
      const res = await invokeNative<BenchmarkReportView>("run_regression_benchmark_cmd", {});
      if (res === null) {
        setErrorMessage("penta-bench execution requires the native Penta desktop runtime.");
        return;
      }
      setBench(res);
    } catch (err) {
      setErrorMessage(`Benchmark execution failed: ${String(err)}`);
    } finally {
      setBenchRunning(false);
    }
  };

  const runCbom = async () => {
    setErrorMessage(null);
    setCbomRunning(true);
    try {
      const res = await invokeNative<CbomReportView>("analyze_cbom_text_cmd", {
        text: cbomInput,
        location: "tls-config.conf",
      });
      if (res === null) {
        setErrorMessage("PQC CBOM analysis requires the native Penta desktop runtime.");
        return;
      }
      setCbomReport(res);
    } catch (err) {
      setErrorMessage(`PQC CBOM analysis failed: ${String(err)}`);
    } finally {
      setCbomRunning(false);
    }
  };

  const activeSuiteMeta = suites.find((s) => s.id === suiteFilter);

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <div className="wb-toolbar-group">
          <ShieldCheckIcon size={15} className="tern-pane-icon" />
          <span className="wb-page-title">Workflows &amp; 6 Domain Suites</span>
          <RuneBadge variant="neutral">{workflows.length || 12} Canonical</RuneBadge>
        </div>
        <SlidingSeg activeKey={tab}>
          <button
            type="button"
            className={`wb-seg-btn ${tab === "workflows" ? "active" : ""}`}
            onClick={() => setTab("workflows")}
          >
            DAG Workflows
          </button>
          <button
            type="button"
            className={`wb-seg-btn ${tab === "bench" ? "active" : ""}`}
            onClick={() => setTab("bench")}
          >
            penta-bench
          </button>
          <button
            type="button"
            className={`wb-seg-btn ${tab === "cbom" ? "active" : ""}`}
            onClick={() => setTab("cbom")}
          >
            PQC CBOM
          </button>
        </SlidingSeg>
      </div>

      <div className="wb-scroll wb-panel-body">
        {errorMessage && (
          <RuneCallout
            tone="danger"
            title="Workflow operation error"
            description={errorMessage}
            onDismiss={() => setErrorMessage(null)}
          />
        )}

        {tab === "workflows" && (
          <div className="wb-stack">
            <fieldset className="wb-chip-bar" aria-label="Filter workflows by domain suite">
              <button
                type="button"
                onClick={() => setSuiteFilter("all")}
                className={`wb-chip ${suiteFilter === "all" ? "active" : ""}`}
              >
                All {suites.length} Suites
              </button>
              {suites.map((suite) => (
                <button
                  key={suite.id}
                  type="button"
                  onClick={() => setSuiteFilter(suite.id)}
                  className={`wb-chip ${suiteFilter === suite.id ? "active" : ""}`}
                >
                  {suite.name}
                </button>
              ))}
            </fieldset>

            {activeSuiteMeta && (
              <RuneCallout
                tone={activeSuiteMeta.default_passive_only ? "warn" : "info"}
                title={activeSuiteMeta.name}
                description={activeSuiteMeta.summary}
              />
            )}

            {workflowsLoading ? (
              <div className="wb-empty">
                <strong>Loading canonical DAG workflows…</strong>
                <span>Fetching workflow definitions and suite metadata from Penta runtime.</span>
              </div>
            ) : filtered.length === 0 ? (
              <div className="wb-empty">
                <strong>No workflows available in this view</strong>
                <span>
                  {workflows.length === 0
                    ? "Open Penta.app to inspect and launch all 12 canonical DAG workflows across the 6 domain suites."
                    : "No canonical workflows match the selected domain suite filter."}
                </span>
              </div>
            ) : (
              <div className="wb-stack">
                {filtered.map((wf) => (
                  <div key={wf.id} className="pro-card wb-card-pad">
                    <div className="wb-row-between">
                      <div className="wb-stack" style={{ flex: 1, minWidth: 0 }}>
                        <div className="wb-row-wrap">
                          <span className="wb-card-title">{wf.name}</span>
                          <RuneBadge variant="accent">{wf.suite}</RuneBadge>
                          <RuneBadge variant="neutral">{wf.mode}</RuneBadge>
                          {wf.safety.passive_only_lock && (
                            <RuneBadge variant="warn">PASSIVE-LOCK (NIST 800-82)</RuneBadge>
                          )}
                        </div>
                        <div className="wb-subtext">{wf.summary}</div>
                        <div className="wb-row-wrap">
                          {wf.standards.map((st) => (
                            <RuneBadge key={`${wf.id}-${st}`} variant="subtle">
                              {st}
                            </RuneBadge>
                          ))}
                        </div>
                      </div>
                      {onSendToTerminal && (
                        <button
                          type="button"
                          onClick={() =>
                            onSendToTerminal(buildWorkflowCliCommand(workspaceDir, wf.id))
                          }
                          className="wb-btn wb-btn-xs"
                        >
                          <SendSquareIcon size={12} />
                          Run in Terminal
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {tab === "bench" && (
          <div className="wb-stack">
            <div className="wb-row-between">
              <div className="wb-subtext">
                Deterministic guardrail, zero-leak vault, precision, and context-cap regression
                harness.
              </div>
              <button
                type="button"
                disabled={benchRunning}
                onClick={() => void runBench()}
                className="wb-btn wb-btn-primary"
              >
                <PlayIcon size={14} />
                {benchRunning ? "Running…" : "Run penta-bench"}
              </button>
            </div>

            {bench ? (
              <div className="wb-stack">
                <div className="wb-row-wrap">
                  <RuneBadge variant={bench.all_passed ? "ok" : "danger"}>
                    {bench.passed_checks}/{bench.total_checks} Passed
                  </RuneBadge>
                  <span className="wb-muted">Total latency: {bench.total_duration_ms}ms</span>
                </div>
                {bench.checks.map((c) => (
                  <div key={c.id} className="pro-card wb-card-pad">
                    <div className="wb-row-between">
                      <div className="wb-stack" style={{ flex: 1, minWidth: 0 }}>
                        <div className="wb-row-wrap">
                          <span className="wb-muted mono">{c.id}</span>
                          <span className="wb-card-title">{c.name}</span>
                        </div>
                        <div className="wb-subtext">{c.detail}</div>
                      </div>
                      <RuneBadge variant={c.passed ? "ok" : "danger"}>
                        {c.passed ? "PASS" : "FAIL"} ({c.duration_ms}ms)
                      </RuneBadge>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="wb-empty">
                <strong>No benchmark run recorded yet</strong>
                <span>
                  Click Run penta-bench to verify scope guardrails, zero-leak vault hygiene, and
                  deterministic regression assertions in-process.
                </span>
              </div>
            )}
          </div>
        )}

        {tab === "cbom" && (
          <div className="wb-stack">
            <div className="wb-row-between">
              <span className="wb-subtext">
                CycloneDX 1.6 Cryptographic Bill of Materials — NIST FIPS 203 (ML-KEM) &amp; FIPS
                204 (ML-DSA)
              </span>
              <button
                type="button"
                disabled={cbomRunning || !cbomInput.trim()}
                onClick={() => void runCbom()}
                className="wb-btn wb-btn-primary"
              >
                <PlayIcon size={14} />
                {cbomRunning ? "Analyzing…" : "Analyze PQC CBOM"}
              </button>
            </div>

            <textarea
              aria-label="TLS and cryptographic configuration for CBOM analysis"
              rows={5}
              value={cbomInput}
              onChange={(e) => setCbomInput(e.target.value)}
              className="wb-textarea mono"
            />

            {cbomReport ? (
              <div className="wb-stack">
                <div className="wb-row-wrap">
                  <RuneBadge variant="ok">PQC-Ready: {cbomReport.pqc_ready_count}</RuneBadge>
                  <RuneBadge variant="warn">
                    Quantum-Vulnerable: {cbomReport.quantum_vulnerable_count}
                  </RuneBadge>
                  <RuneBadge variant="danger">
                    Deprecated/Weak: {cbomReport.deprecated_weak_count}
                  </RuneBadge>
                </div>
                {cbomReport.assets.map((a) => (
                  <div key={`${a.algorithm}-${a.location}`} className="pro-card wb-card-pad">
                    <div className="wb-row-between">
                      <span className="wb-card-title">{a.algorithm}</span>
                      <RuneBadge variant="neutral">{a.posture}</RuneBadge>
                    </div>
                    <div className="wb-subtext">
                      {a.fips_target} · <span className="mono">{a.location}</span>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="wb-empty">
                <strong>No CBOM report generated yet</strong>
                <span>
                  Paste TLS, SSH, or cryptographic config snippets and click Analyze PQC CBOM to
                  classify post-quantum readiness.
                </span>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
