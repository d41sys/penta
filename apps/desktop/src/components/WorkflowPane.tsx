import { useEffect, useState } from "react";
import { invokeNative } from "../lib/ipc";
import { PlayIcon, SendSquareIcon, ShieldCheckIcon } from "./PentaIcons";
import { RuneBadge } from "./RunePrimitives";

interface WorkflowSpecView {
  id: string;
  name: string;
  suite: string;
  mode: string;
  standards: string[];
  summary: string;
  safety: {
    noise_profile: string;
    passive_only_lock: boolean;
  };
  nodes: Array<{ id: string; kind: string; title: string; risk: string }>;
}

interface BenchmarkReportView {
  total_checks: number;
  passed_checks: number;
  failed_checks: number;
  all_passed: boolean;
  total_duration_ms: number;
  checks: Array<{
    id: string;
    name: string;
    passed: boolean;
    detail: string;
    duration_ms: number;
  }>;
}

interface CbomReportView {
  spec_format: string;
  total_crypto_assets: number;
  pqc_ready_count: number;
  quantum_vulnerable_count: number;
  deprecated_weak_count: number;
  assets: Array<{
    algorithm: string;
    posture: string;
    fips_target: string;
    location: string;
  }>;
}

const SUITE_FILTERS = [
  { id: "all", label: "All 6 Suites" },
  { id: "app-web", label: "App & Web" },
  { id: "appsec-supply-chain", label: "AppSec & Supply Chain" },
  { id: "infra-ad-cloud", label: "Infra, AD & Cloud" },
  { id: "client-binary", label: "Client & Binary" },
  { id: "frontier-specialists", label: "Frontier Specialists" },
  { id: "dfir-purple", label: "DFIR & Purple" },
];

interface Props {
  onSendToTerminal?: (command: string) => void;
}

export function WorkflowPane({ onSendToTerminal }: Props) {
  const [tab, setTab] = useState<"workflows" | "bench" | "cbom">("workflows");
  const [suiteFilter, setSuiteFilter] = useState("all");
  const [workflows, setWorkflows] = useState<WorkflowSpecView[]>([]);
  const [bench, setBench] = useState<BenchmarkReportView | null>(null);
  const [benchRunning, setBenchRunning] = useState(false);

  const [cbomInput, setCbomInput] = useState(
    "ssl_ecdh_curve X25519MLKEM768;\nlegacy_cert RSA-2048;\nlegacy_hash MD5;\ncipher AES-256-GCM;",
  );
  const [cbomReport, setCbomReport] = useState<CbomReportView | null>(null);

  useEffect(() => {
    void invokeNative<WorkflowSpecView[]>("list_canonical_workflows_cmd", {}).then((res) => {
      if (res) {
        setWorkflows(res);
      }
    });
  }, []);

  const filtered =
    suiteFilter === "all" ? workflows : workflows.filter((w) => w.suite === suiteFilter);

  const runBench = async () => {
    setBenchRunning(true);
    try {
      const res = await invokeNative<BenchmarkReportView>("run_regression_benchmark_cmd", {});
      if (res) {
        setBench(res);
      }
    } finally {
      setBenchRunning(false);
    }
  };

  const runCbom = async () => {
    const res = await invokeNative<CbomReportView>("analyze_cbom_text_cmd", {
      text: cbomInput,
      location: "tls-config.conf",
    });
    if (res) {
      setCbomReport(res);
    }
  };

  return (
    <div className="flex h-full flex-col overflow-hidden bg-[var(--bg-surface)] text-[var(--text-primary)]">
      <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-3 py-2">
        <div className="flex items-center gap-2">
          <ShieldCheckIcon className="h-4 w-4 text-[var(--accent)]" />
          <span className="text-xs font-semibold tracking-tight">
            Workflows &amp; 6 Domain Suites
          </span>
          <RuneBadge variant="neutral">{workflows.length || 12} Canonical</RuneBadge>
        </div>
        <div className="flex items-center gap-1">
          {(
            [
              ["workflows", "DAG Workflows"],
              ["bench", "penta-bench"],
              ["cbom", "PQC CBOM"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setTab(id)}
              className={`rounded px-2 py-1 text-[11px] font-medium transition ${
                tab === id
                  ? "bg-[var(--accent)] text-white"
                  : "text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]"
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      <div className="flex-1 overflow-auto p-3">
        {tab === "workflows" && (
          <div className="space-y-3">
            <div className="flex flex-wrap gap-1.5">
              {SUITE_FILTERS.map((sf) => (
                <button
                  key={sf.id}
                  type="button"
                  onClick={() => setSuiteFilter(sf.id)}
                  className={`rounded-full border px-2.5 py-0.5 text-[11px] transition ${
                    suiteFilter === sf.id
                      ? "border-[var(--accent)] bg-[var(--accent)] text-white"
                      : "border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-secondary)]"
                  }`}
                >
                  {sf.label}
                </button>
              ))}
            </div>

            <div className="space-y-2">
              {filtered.map((wf) => (
                <div
                  key={wf.id}
                  className="rounded border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-3 text-xs"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-semibold">{wf.name}</span>
                        <RuneBadge variant="accent">{wf.suite}</RuneBadge>
                        <RuneBadge variant="neutral">{wf.mode}</RuneBadge>
                        {wf.safety.passive_only_lock && (
                          <RuneBadge variant="warn">PASSIVE-LOCK (NIST 800-82)</RuneBadge>
                        )}
                      </div>
                      <p className="mt-1 text-[11px] text-[var(--text-secondary)]">{wf.summary}</p>
                      <div className="mt-1.5 flex flex-wrap gap-1">
                        {wf.standards.map((st) => (
                          <span
                            key={st}
                            className="rounded bg-[var(--bg-canvas)] px-1.5 py-0.5 text-[10px] text-[var(--text-muted)]"
                          >
                            {st}
                          </span>
                        ))}
                      </div>
                    </div>
                    {onSendToTerminal && (
                      <button
                        type="button"
                        onClick={() =>
                          onSendToTerminal(
                            `penta workflow run --workspace ./demo-ws --workflow ${wf.id}`,
                          )
                        }
                        className="inline-flex shrink-0 items-center gap-1 rounded border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-2 py-1 text-[11px] hover:border-[var(--accent)]"
                      >
                        <SendSquareIcon className="h-3 w-3" />
                        Run in Shell
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {tab === "bench" && (
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <div className="text-xs text-[var(--text-secondary)]">
                Deterministic guardrail, zero-leak vault, precision, and context-cap regression
                harness.
              </div>
              <button
                type="button"
                disabled={benchRunning}
                onClick={() => void runBench()}
                className="inline-flex items-center gap-1 rounded bg-[var(--accent)] px-3 py-1 text-xs font-medium text-white hover:opacity-90 disabled:opacity-50"
              >
                <PlayIcon className="h-3.5 w-3.5" />
                {benchRunning ? "Running..." : "Run penta-bench"}
              </button>
            </div>
            {bench && (
              <div className="space-y-2">
                <div className="flex items-center gap-2 text-xs">
                  <RuneBadge variant={bench.all_passed ? "ok" : "danger"}>
                    {bench.passed_checks}/{bench.total_checks} Passed
                  </RuneBadge>
                  <span className="text-[var(--text-muted)]">
                    Total latency: {bench.total_duration_ms}ms
                  </span>
                </div>
                {bench.checks.map((c) => (
                  <div
                    key={c.id}
                    className="flex items-center justify-between rounded border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-2.5 text-xs"
                  >
                    <div>
                      <span className="font-mono text-[11px] text-[var(--text-muted)]">{c.id}</span>{" "}
                      <span className="font-semibold">{c.name}</span>
                      <div className="text-[11px] text-[var(--text-secondary)]">{c.detail}</div>
                    </div>
                    <RuneBadge variant={c.passed ? "ok" : "danger"}>
                      {c.passed ? "PASS" : "FAIL"} ({c.duration_ms}ms)
                    </RuneBadge>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {tab === "cbom" && (
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs text-[var(--text-secondary)]">
                CycloneDX 1.6 Cryptographic Bill of Materials — NIST FIPS 203 (ML-KEM) &amp; FIPS
                204 (ML-DSA)
              </span>
              <button
                type="button"
                onClick={() => void runCbom()}
                className="inline-flex items-center gap-1 rounded bg-[var(--accent)] px-3 py-1 text-xs font-medium text-white"
              >
                <PlayIcon className="h-3.5 w-3.5" />
                Analyze PQC CBOM
              </button>
            </div>
            <textarea
              rows={5}
              value={cbomInput}
              onChange={(e) => setCbomInput(e.target.value)}
              className="w-full rounded border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-2 font-mono text-xs"
            />
            {cbomReport && (
              <div className="space-y-2">
                <div className="flex flex-wrap gap-2 text-xs">
                  <RuneBadge variant="ok">PQC-Ready: {cbomReport.pqc_ready_count}</RuneBadge>
                  <RuneBadge variant="warn">
                    Quantum-Vulnerable: {cbomReport.quantum_vulnerable_count}
                  </RuneBadge>
                  <RuneBadge variant="danger">
                    Deprecated/Weak: {cbomReport.deprecated_weak_count}
                  </RuneBadge>
                </div>
                {cbomReport.assets.map((a) => (
                  <div
                    key={`${a.algorithm}-${a.location}`}
                    className="rounded border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-2 text-xs"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-semibold">{a.algorithm}</span>
                      <RuneBadge variant="neutral">{a.posture}</RuneBadge>
                    </div>
                    <div className="mt-1 text-[11px] text-[var(--text-secondary)]">
                      {a.fips_target}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
