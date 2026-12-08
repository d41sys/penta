import { useEffect, useState } from "react";
import {
  type ActiveCheckReport,
  type BenchRequestDraft,
  testActiveCheck,
  wireRequestFromDraft,
} from "../../lib/extensions";
import { trafficMessage } from "../../lib/messageActions";
import { MessageMenuButton } from "../MessageContextMenu";
import { RuneBadge, RuneCallout } from "../RunePrimitives";

const EMPTY_DRAFT: BenchRequestDraft = {
  raw: "GET /?q=test HTTP/1.1\nHost: example.com\n\n",
  target: "",
};

/** Runs an unsaved active check against one request and lists every probe it sent. */
export function ActiveCheckBench({
  yamlText,
  seed,
}: {
  yamlText: string;
  /** Request to load into the editor; a new value replaces the current text. */
  seed: BenchRequestDraft | null;
}) {
  const [draft, setDraft] = useState<BenchRequestDraft>(seed ?? EMPTY_DRAFT);
  const [testHeaders, setTestHeaders] = useState("");
  const [busy, setBusy] = useState(false);
  const [report, setReport] = useState<ActiveCheckReport | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (seed) setDraft(seed);
  }, [seed]);

  const run = async () => {
    setError(null);
    setReport(null);
    setBusy(true);
    try {
      const headers = testHeaders
        .split(",")
        .map((name) => name.trim())
        .filter(Boolean);
      setReport(await testActiveCheck(yamlText, wireRequestFromDraft(draft), headers));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="wb-stack" style={{ gap: "var(--space-xs)", minHeight: 0 }}>
      <strong style={{ fontSize: "var(--text-sm)" }}>Test bench</strong>
      <p className="wb-muted" style={{ margin: 0 }}>
        Sends requests to the target; nothing is stored as a finding.
      </p>
      <label className="wb-field">
        <span>Target origin (used when the request line has only a path; blank = Host header)</span>
        <input
          className="wb-input mono"
          value={draft.target}
          placeholder="https://example.com"
          onChange={(e) => setDraft({ ...draft, target: e.target.value })}
        />
      </label>
      <textarea
        aria-label="Bench request"
        className="wb-textarea mono"
        rows={7}
        spellCheck={false}
        value={draft.raw}
        onChange={(e) => setDraft({ ...draft, raw: e.target.value })}
      />
      <label className="wb-field">
        <span>Extra headers to test as insertion points (comma-separated)</span>
        <input
          className="wb-input mono"
          value={testHeaders}
          placeholder="X-Forwarded-Host, X-Original-URL"
          onChange={(e) => setTestHeaders(e.target.value)}
        />
      </label>
      <div className="wb-toolbar-group">
        <button
          type="button"
          className="wb-btn wb-btn-xs wb-btn-primary"
          disabled={busy}
          onClick={() => void run()}
        >
          {busy ? "Running…" : "Run"}
        </button>
      </div>
      {error && <RuneCallout tone="danger" title="Bench failed" description={error} />}
      {report && <BenchReport report={report} />}
    </div>
  );
}

function BenchReport({ report }: { report: ActiveCheckReport }) {
  const { baselineStatus, baselineMatched, steps, issues, requestsSent } = report;
  return (
    <>
      <div className="wb-muted" aria-live="polite">
        Baseline: {baselineStatus ?? "no response"}
        {baselineMatched && " · already matches unmodified, so the check is skipped there"}
        {" · "}
        {requestsSent} request{requestsSent === 1 ? "" : "s"} sent · {issues.length} issue
        {issues.length === 1 ? "" : "s"}
        {issues.length > 0 && `: ${[...new Set(issues.map((issue) => issue.title))].join(", ")}`}
      </div>
      {steps.length > 0 && (
        <div className="wb-scroll">
          <table className="wb-table">
            <thead>
              <tr>
                <th>Point</th>
                <th>Payload</th>
                <th>Request</th>
                <th>Status</th>
                <th>Length</th>
                <th>Matched</th>
                <th>Evidence</th>
                <th aria-label="Actions" />
              </tr>
            </thead>
            <tbody>
              {steps.map((step, index) => (
                // biome-ignore lint/suspicious/noArrayIndexKey: steps have no id; each run replaces the whole list
                <tr key={index}>
                  <td className="mono">{step.insertionPoint ?? "request"}</td>
                  <td className="mono">{step.payload}</td>
                  <td className="mono">
                    {step.method} {step.url}
                  </td>
                  <td className="mono">{step.status ?? "—"}</td>
                  <td className="mono">{step.length}</td>
                  <td>
                    {step.matched ? (
                      <RuneBadge variant="warn" mono>
                        match
                      </RuneBadge>
                    ) : (
                      <span className="wb-muted">no</span>
                    )}
                  </td>
                  <td>{step.evidence}</td>
                  <td>
                    {step.trafficId !== null && (
                      <MessageMenuButton selection={trafficMessage(step.trafficId, "response")} />
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
