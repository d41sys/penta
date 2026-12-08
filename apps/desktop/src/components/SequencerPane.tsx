import { useEffect, useRef, useState } from "react";
import { invokeNative, isTauriRuntime, listenNative } from "../lib/ipc";
import { buildRawRequest, parseHttpUrl, parseRawRequest, type RawRequest } from "../lib/rawHttp";
import type { EntropyReportItem, SequencerCaptureEvent, TokenLocationSpec } from "../lib/types";
import {
  CloseCircleIcon,
  DownloadMinimalisticIcon,
  PlayIcon,
  TrashBinMinimalisticIcon,
} from "./PentaIcons";
import { ProSelect } from "./ProSelect";
import { RuneBadge, RuneCallout } from "./RunePrimitives";
import { SlidingSeg } from "./SlidingSeg";

interface Props {
  seed?: RawRequest | null;
  onConsumeSeed?: () => void;
}

type LocationKind = TokenLocationSpec["kind"];
type ReportTab = "summary" | "fips" | "chars" | "bits";

const MAX_CAPTURE_REQUESTS = 5000;
const LOCATION_OPTIONS: Array<{ value: LocationKind; label: string }> = [
  { value: "cookie", label: "Set-Cookie value" },
  { value: "header", label: "Response header" },
  { value: "body_regex", label: "Body regex (capture group 1)" },
];
const FIPS_LABELS: Record<EntropyReportItem["fips"][number]["test"], string> = {
  monobit: "Monobit",
  poker: "Poker",
  runs: "Runs",
  long_run: "Long run",
};

/** One token per non-empty line, trimmed. */
export function parseSamples(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
}

/**
 * Turn the request editor text into the request live capture replays. An absolute
 * request-line target wins; otherwise the path is resolved against `target`.
 */
export function buildCaptureRequest(rawText: string, target: string): RawRequest {
  const parsed = parseRawRequest(rawText);
  const base = parseHttpUrl(target.trim());
  const url = parsed.url ?? (base ? new URL(parsed.path, base).toString() : null);
  if (!url) {
    throw new Error("Enter the target as an http:// or https:// origin, e.g. https://shop.test.");
  }
  return { method: parsed.method, url, headers: parsed.headers, body: parsed.body };
}

function seedEditor(request: RawRequest): { raw: string; target: string } {
  const url = parseHttpUrl(request.url);
  return {
    raw: buildRawRequest({
      method: request.method,
      path: url ? `${url.pathname}${url.search}` : request.url,
      hostPort: url?.host ?? "",
      headers: request.headers,
      body: request.body,
    }),
    target: url?.origin ?? "",
  };
}

export function SequencerPane({ seed, onConsumeSeed }: Props) {
  const [source, setSource] = useState<"live" | "manual">("manual");
  const [requestText, setRequestText] = useState("");
  const [target, setTarget] = useState("");
  const [locationKind, setLocationKind] = useState<LocationKind>("cookie");
  const [locationValue, setLocationValue] = useState("");
  const [count, setCount] = useState(200);
  const [delayMs, setDelayMs] = useState(0);
  const [captureId, setCaptureId] = useState<number | null>(null);
  const [progress, setProgress] = useState<SequencerCaptureEvent | null>(null);
  const captureIdRef = useRef<number | null>(null);
  const [samples, setSamples] = useState("");
  const [report, setReport] = useState<EntropyReportItem | null>(null);
  const [tab, setTab] = useState<ReportTab>("summary");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement | null>(null);
  const [analyzeWhenDone, setAnalyzeWhenDone] = useState(false);

  useEffect(() => {
    if (!seed) return;
    const { raw, target: origin } = seedEditor(seed);
    setRequestText(raw);
    setTarget(origin);
    setSource("live");
    onConsumeSeed?.();
  }, [seed, onConsumeSeed]);

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let disposed = false;
    void listenNative<SequencerCaptureEvent>("penta://sequencer", (event) => {
      if (event.capture_id !== captureIdRef.current) return;
      setProgress(event);
      const token = event.token;
      if (token) {
        setSamples((prev) =>
          prev && !prev.endsWith("\n") ? `${prev}\n${token}` : `${prev}${token}`,
        );
      }
      if (event.done) {
        captureIdRef.current = null;
        setCaptureId(null);
        setAnalyzeWhenDone(event.tokens > 1);
      }
    }).then((stop) => {
      if (disposed) stop();
      else unlisten = stop;
    });
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, []);

  const analyze = async (text = samples) => {
    setError(null);
    const list = parseSamples(text);
    if (list.length < 2) {
      setError("Add at least 2 tokens, one per line.");
      return;
    }
    try {
      const res = await invokeNative<EntropyReportItem>("analyze_token_entropy_cmd", {
        samples: list,
      });
      if (!res) {
        setNotice("Token analysis runs in the Penta desktop app; this preview cannot run it.");
        return;
      }
      setReport(res);
    } catch (err) {
      setError(`Analysis failed: ${String(err)}`);
    }
  };

  // Runs after the final capture tokens have rendered into `samples`.
  // biome-ignore lint/correctness/useExhaustiveDependencies: analyze reads the current samples
  useEffect(() => {
    if (!analyzeWhenDone) return;
    setAnalyzeWhenDone(false);
    void analyze();
  }, [analyzeWhenDone]);

  const startCapture = async () => {
    setError(null);
    setNotice(null);
    if (!isTauriRuntime()) {
      setNotice("Live capture sends requests from the Penta desktop app; this preview cannot.");
      return;
    }
    let request: RawRequest;
    try {
      request = buildCaptureRequest(requestText, target);
    } catch (err) {
      setError(String(err instanceof Error ? err.message : err));
      return;
    }
    const value = locationValue.trim();
    if (!value) {
      setError(
        locationKind === "body_regex"
          ? "Enter a regex with one capture group around the token."
          : `Enter the ${locationKind === "cookie" ? "cookie" : "header"} name that carries the token.`,
      );
      return;
    }
    const location: TokenLocationSpec =
      locationKind === "body_regex"
        ? { kind: "body_regex", pattern: value }
        : { kind: locationKind, name: value };
    try {
      const id = await invokeNative<number>("start_sequencer_capture_cmd", {
        request,
        location,
        count,
        delayMs,
      });
      if (id === null) return;
      captureIdRef.current = id;
      setCaptureId(id);
      setProgress(null);
      setReport(null);
    } catch (err) {
      setError(String(err));
    }
  };

  const stopCapture = () => {
    if (captureId !== null) {
      void invokeNative<boolean>("stop_sequencer_capture_cmd", { captureId });
    }
  };

  const loadFile = async (file: File) => {
    setError(null);
    try {
      setSamples(await file.text());
      setReport(null);
      setNotice(`Loaded ${file.name}.`);
    } catch (err) {
      setError(`Could not read ${file.name}: ${String(err)}`);
    }
  };

  const sampleCount = parseSamples(samples).length;
  const running = captureId !== null;

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <SlidingSeg activeKey={source}>
          <button
            type="button"
            className={`wb-seg-btn ${source === "live" ? "active" : ""}`}
            onClick={() => setSource("live")}
          >
            Live capture
          </button>
          <button
            type="button"
            className={`wb-seg-btn ${source === "manual" ? "active" : ""}`}
            onClick={() => setSource("manual")}
          >
            Manual load
          </button>
        </SlidingSeg>
        <div className="wb-toolbar-group">
          {source === "live" &&
            (running ? (
              <button type="button" className="wb-btn" onClick={stopCapture}>
                <CloseCircleIcon size={13} />
                Stop capture
              </button>
            ) : (
              <button type="button" className="wb-btn" onClick={() => void startCapture()}>
                <PlayIcon size={13} />
                Start capture
              </button>
            ))}
          <button
            type="button"
            className="wb-btn wb-btn-primary"
            disabled={running}
            onClick={() => void analyze()}
          >
            <PlayIcon size={13} />
            Analyze tokens
          </button>
        </div>
      </div>

      <div
        className="wb-scroll"
        style={{
          padding: "var(--space-md)",
          display: "flex",
          flexDirection: "column",
          gap: "var(--space-sm)",
        }}
      >
        {error && (
          <RuneCallout tone="danger" description={error} onDismiss={() => setError(null)} />
        )}
        {notice && (
          <RuneCallout tone="info" description={notice} onDismiss={() => setNotice(null)} />
        )}

        {source === "live" && (
          <div className="pro-card" style={{ padding: "var(--space-sm)", display: "grid", gap: 8 }}>
            {!requestText && (
              <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
                Right-click a request in History or Repeater and choose Send to Sequencer, or paste
                one below.
              </span>
            )}
            <input
              aria-label="Capture target origin"
              className="wb-input mono"
              placeholder="https://app.example.test"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
            />
            <textarea
              aria-label="Request to replay"
              className="wb-textarea mono"
              rows={6}
              placeholder={"GET /login HTTP/1.1\nHost: app.example.test"}
              value={requestText}
              onChange={(e) => setRequestText(e.target.value)}
            />
            <div className="wb-toolbar-group" style={{ flexWrap: "wrap" }}>
              <ProSelect
                ariaLabel="Token location"
                value={locationKind}
                options={LOCATION_OPTIONS}
                onChange={(v) => setLocationKind(v as LocationKind)}
              />
              <input
                aria-label="Token location name or regex"
                className="wb-input mono"
                style={{ minWidth: 220 }}
                placeholder={
                  locationKind === "cookie"
                    ? "SESSIONID"
                    : locationKind === "header"
                      ? "X-CSRF-Token"
                      : 'name="csrf" value="([^"]+)"'
                }
                value={locationValue}
                onChange={(e) => setLocationValue(e.target.value)}
              />
              <label className="wb-toolbar-group" style={{ fontSize: "var(--text-xs)" }}>
                Requests
                <input
                  aria-label="Requests to send"
                  className="wb-input mono"
                  type="number"
                  min={1}
                  max={MAX_CAPTURE_REQUESTS}
                  style={{ width: 80 }}
                  value={count}
                  onChange={(e) =>
                    setCount(
                      Math.min(MAX_CAPTURE_REQUESTS, Math.max(1, Number(e.target.value) || 1)),
                    )
                  }
                />
              </label>
              <label className="wb-toolbar-group" style={{ fontSize: "var(--text-xs)" }}>
                Delay ms
                <input
                  aria-label="Delay between requests in milliseconds"
                  className="wb-input mono"
                  type="number"
                  min={0}
                  max={10000}
                  style={{ width: 80 }}
                  value={delayMs}
                  onChange={(e) =>
                    setDelayMs(Math.min(10000, Math.max(0, Number(e.target.value) || 0)))
                  }
                />
              </label>
            </div>
            <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-muted)" }}>
              Every request goes through the workspace scope and pacing rules and is recorded in
              History.
            </span>
            {progress && (
              <div className="wb-toolbar-group" style={{ flexWrap: "wrap" }}>
                <progress
                  aria-label="Capture progress"
                  max={count}
                  value={progress.sent}
                  style={{ flex: 1, minWidth: 160 }}
                />
                <RuneBadge variant="subtle" mono>
                  {progress.sent}/{count} sent
                </RuneBadge>
                <RuneBadge variant="ok" mono>
                  {progress.tokens} tokens
                </RuneBadge>
                <RuneBadge variant={progress.errors > 0 ? "warn" : "subtle"} mono>
                  {progress.errors} errors
                </RuneBadge>
                {progress.done && (
                  <RuneBadge variant="neutral">
                    {progress.stopped ? "stopped" : "finished"}
                  </RuneBadge>
                )}
              </div>
            )}
            {progress?.error && (
              <span style={{ fontSize: "var(--text-xs)", color: "var(--warn)" }}>
                Last problem: {progress.error}
              </span>
            )}
          </div>
        )}

        <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}>
          <div className="wb-toolbar-group" style={{ justifyContent: "space-between" }}>
            <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
              Token samples, one per line · {sampleCount}
            </span>
            <div className="wb-toolbar-group">
              <input
                ref={fileRef}
                type="file"
                accept=".txt,.csv,.log,text/plain"
                style={{ display: "none" }}
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  if (file) void loadFile(file);
                  e.target.value = "";
                }}
              />
              <button
                type="button"
                className="wb-btn wb-btn-xs"
                disabled={running}
                onClick={() => fileRef.current?.click()}
              >
                <DownloadMinimalisticIcon size={12} />
                Load file
              </button>
              <button
                type="button"
                className="wb-btn wb-btn-xs"
                disabled={running || !samples}
                onClick={() => {
                  setSamples("");
                  setReport(null);
                }}
              >
                <TrashBinMinimalisticIcon size={12} />
                Clear
              </button>
            </div>
          </div>
          <textarea
            aria-label="Sequencer token samples"
            className="wb-textarea mono"
            rows={8}
            readOnly={running}
            placeholder="Paste session IDs, CSRF or reset tokens here, or load a text file."
            value={samples}
            onChange={(e) => setSamples(e.target.value)}
          />
        </div>

        {report && <ReportView report={report} tab={tab} onTab={setTab} />}
      </div>
    </div>
  );
}

function ReportView({
  report,
  tab,
  onTab,
}: {
  report: EntropyReportItem;
  tab: ReportTab;
  onTab: (tab: ReportTab) => void;
}) {
  const tabs: Array<[ReportTab, string]> = [
    ["summary", "Summary"],
    ["fips", "FIPS tests"],
    ["chars", "Character positions"],
    ["bits", "Bit positions"],
  ];
  return (
    <>
      <RuneCallout
        tone={
          report.grade === "Strong"
            ? "ok"
            : report.grade === "Moderate"
              ? "warn"
              : report.grade === "Weak"
                ? "danger"
                : "info"
        }
        title={`Verdict: ${report.grade}`}
        description={report.verdict}
      />
      <div className="wb-toolbar-group" style={{ flexWrap: "wrap" }}>
        <RuneBadge variant="accent" mono>
          {report.effective_bits} effective bits
        </RuneBadge>
        <RuneBadge variant="subtle" mono>
          {report.unique_count}/{report.sample_count} unique
        </RuneBadge>
        <RuneBadge variant="subtle" mono>
          length {report.min_length}–{report.max_length}
        </RuneBadge>
        <RuneBadge variant="subtle" mono>
          {report.alphabet}
        </RuneBadge>
        <RuneBadge variant="subtle" mono>
          {report.shannon_bits_per_char} bits/char
        </RuneBadge>
        <RuneBadge variant="subtle" mono>
          {report.bit_stream_len} bits tested · {Math.round(report.monobit_ones_ratio * 1000) / 10}%
          ones
        </RuneBadge>
      </div>
      <SlidingSeg activeKey={tab}>
        {tabs.map(([key, label]) => (
          <button
            key={key}
            type="button"
            className={`wb-seg-btn ${tab === key ? "active" : ""}`}
            onClick={() => onTab(key)}
          >
            {label}
          </button>
        ))}
      </SlidingSeg>

      {tab === "summary" &&
        report.findings.map((msg) => (
          <RuneCallout
            key={msg}
            tone={report.grade === "Strong" ? "ok" : "warn"}
            description={msg}
          />
        ))}

      {tab === "fips" && (
        <table className="wb-table" aria-label="FIPS 140-2 test results">
          <thead>
            <tr>
              <th>Test</th>
              <th>Result</th>
              <th>Statistic</th>
              <th>Accepted</th>
              <th>Detail</th>
            </tr>
          </thead>
          <tbody>
            {report.fips.map((t) => (
              <tr key={t.test}>
                <td>{FIPS_LABELS[t.test]}</td>
                <td>
                  <RuneBadge
                    variant={t.status === "pass" ? "ok" : t.status === "fail" ? "danger" : "subtle"}
                  >
                    {t.status === "pass"
                      ? "pass"
                      : t.status === "fail"
                        ? "fail"
                        : "not enough data"}
                  </RuneBadge>
                </td>
                <td className="mono">{t.status === "insufficient_data" ? "" : t.statistic}</td>
                <td className="mono">{t.bounds}</td>
                <td>{t.detail}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {tab === "chars" && (
        <table className="wb-table" aria-label="Character position analysis">
          <thead>
            <tr>
              <th>Pos</th>
              <th>Distinct</th>
              <th>Entropy (bits)</th>
              <th>Possible</th>
              <th>Most common</th>
              <th style={{ width: "30%" }}>Randomness</th>
            </tr>
          </thead>
          <tbody>
            {report.char_positions.map((p) => {
              const ratio = p.max_bits > 0 ? p.entropy_bits / p.max_bits : 0;
              return (
                <tr key={p.position}>
                  <td className="mono">{p.position}</td>
                  <td className="mono">{p.distinct}</td>
                  <td className="mono">{p.entropy_bits}</td>
                  <td className="mono">{p.max_bits}</td>
                  <td className="mono">
                    {JSON.stringify(p.top_char)} {Math.round(p.top_ratio * 100)}%
                  </td>
                  <td>
                    <meter
                      aria-label={`Position ${p.position} randomness`}
                      min={0}
                      max={1}
                      low={0.5}
                      high={0.85}
                      optimum={1}
                      value={ratio}
                      style={{ width: "100%" }}
                    />
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}

      {tab === "bits" && (
        <table className="wb-table" aria-label="Bit position analysis">
          <thead>
            <tr>
              <th>Bit</th>
              <th>Char pos</th>
              <th>Ones</th>
              <th>Expected</th>
              <th>Entropy</th>
              <th>Samples</th>
              <th>Bias</th>
            </tr>
          </thead>
          <tbody>
            {report.bit_positions.map((b) => (
              <tr
                key={b.bit}
                style={{ background: b.biased ? "var(--danger-tint)" : "transparent" }}
              >
                <td className="mono">{b.bit}</td>
                <td className="mono">{b.char_position}</td>
                <td className="mono">{b.ones_ratio}</td>
                <td className="mono">{b.expected_ratio}</td>
                <td className="mono">{b.entropy_bits}</td>
                <td className="mono">{b.observations}</td>
                <td>{b.biased ? <RuneBadge variant="danger">biased</RuneBadge> : "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}
