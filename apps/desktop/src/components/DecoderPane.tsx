import { useEffect, useRef, useState } from "react";
import { invokeNative } from "../lib/ipc";
import type {
  DecoderPipelineItem,
  DecoderStepSpec,
  EntropyReportItem,
  JwtInspectionItem,
} from "../lib/types";
import { CodeViewer } from "./CodeViewer";
import { AddIcon, CopyIcon, PlayIcon, TrashBinMinimalisticIcon } from "./PentaIcons";
import { ProSelect } from "./ProSelect";
import { RuneBadge, RuneCallout } from "./RunePrimitives";
import { SlidingSeg } from "./SlidingSeg";

interface Props {
  seedText?: string | null;
  onConsumeSeed?: () => void;
}

const STEP_OPTIONS: Array<{ value: DecoderStepSpec["op"]; label: string }> = [
  { value: "url_encode", label: "URL Encode" },
  { value: "url_decode", label: "URL Decode" },
  { value: "base64_encode", label: "Base64 Encode" },
  { value: "base64_decode", label: "Base64 Decode" },
  { value: "base64_url_encode", label: "Base64URL Encode" },
  { value: "base64_url_decode", label: "Base64URL Decode" },
  { value: "hex_encode", label: "Hex Encode" },
  { value: "hex_decode", label: "Hex Decode" },
  { value: "html_encode", label: "HTML Entities Encode" },
  { value: "html_decode", label: "HTML Entities Decode" },
  { value: "unicode_escape", label: "Unicode Escape" },
  { value: "unicode_unescape", label: "Unicode Unescape" },
  { value: "gzip_base64_compress", label: "Gzip + Base64 Compress" },
  { value: "gzip_base64_decompress", label: "Gzip + Base64 Decompress" },
  { value: "sha256_hex", label: "SHA-256 (Hex)" },
  { value: "hmac_sha256_hex", label: "HMAC-SHA256 (Hex)" },
];

const SAMPLE_JWT =
  "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ1c2VyLTEwMSIsInJvbGUiOiJhdWRpdG9yIn0.";

export function utf8ToBase64(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

export function base64ToUtf8(input: string): string {
  const binary = atob(input.trim());
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder().decode(bytes);
}

export function base64UrlDecode(input: string): string {
  const base = input.trim().replace(/-/g, "+").replace(/_/g, "/");
  const rem = base.length % 4;
  if (rem === 1) {
    throw new Error("Invalid Base64URL input length");
  }
  const padded = rem === 0 ? base : `${base}${"=".repeat(4 - rem)}`;
  return base64ToUtf8(padded);
}

export function hexDecode(input: string): string {
  const clean = input.replace(/\s+/g, "");
  if (clean.length % 2 !== 0) {
    throw new Error("Invalid hex input: odd number of hexadecimal characters");
  }
  if (clean.length > 0 && !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error("Invalid hex input: contains non-hexadecimal characters");
  }
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return new TextDecoder().decode(bytes);
}

export function isInsecureJwtAlgorithm(alg: string): boolean {
  const lower = alg.trim().toLowerCase();
  return lower === "none" || lower === "missing" || lower === "";
}

export function computeMonobitOnesRatio(samples: readonly string[]): number {
  const encoder = new TextEncoder();
  let ones = 0;
  let totalBits = 0;
  for (const sample of samples) {
    const bytes = encoder.encode(sample);
    for (const byte of bytes) {
      let b = byte;
      for (let bit = 0; bit < 8; bit++) {
        ones += b & 1;
        b >>= 1;
      }
      totalBits += 8;
    }
  }
  if (totalBits === 0) {
    return 0;
  }
  return Math.round((ones / totalBits) * 10000) / 10000;
}

export function analyzePreviewEntropy(samples: readonly string[]): EntropyReportItem {
  const freq = new Map<string, number>();
  let total = 0;
  for (const s of samples) {
    for (const ch of s) {
      freq.set(ch, (freq.get(ch) ?? 0) + 1);
      total++;
    }
  }
  let shannon = 0;
  for (const c of freq.values()) {
    const p = c / Math.max(total, 1);
    shannon -= p * Math.log2(p);
  }
  const avgLen = samples.length > 0 ? total / samples.length : 0;
  const effBits = Math.round(shannon * avgLen * 10) / 10;
  return {
    sample_count: samples.length,
    unique_count: new Set(samples).size,
    min_length: samples.reduce((m, s) => Math.min(m, s.length), samples[0]?.length ?? 0),
    max_length: samples.reduce((m, s) => Math.max(m, s.length), 0),
    avg_length: avgLen,
    charset_size: freq.size,
    shannon_bits_per_char: Math.round(shannon * 100) / 100,
    effective_bits: effBits,
    monobit_ones_ratio: computeMonobitOnesRatio(samples),
    grade: effBits < 64 ? "Weak" : effBits < 112 ? "Moderate" : "Strong",
    findings:
      effBits < 64
        ? [`Low estimated effective entropy (${effBits} bits; recommend >= 128 bits).`]
        : ["Token samples exhibit high Shannon entropy."],
  };
}

export function runBrowserPreviewStep(input: string, step: DecoderStepSpec): string {
  switch (step.op) {
    case "url_encode":
      return encodeURIComponent(input);
    case "url_decode":
      return decodeURIComponent(input.replace(/\+/g, " "));
    case "base64_encode":
      return utf8ToBase64(input);
    case "base64_decode":
      return base64ToUtf8(input);
    case "base64_url_encode":
      return utf8ToBase64(input).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    case "base64_url_decode":
      return base64UrlDecode(input);
    case "hex_encode":
      return Array.from(new TextEncoder().encode(input))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
    case "hex_decode":
      return hexDecode(input);
    case "html_encode":
      return input
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;");
    case "html_decode":
      return input
        .replace(/&lt;/g, "<")
        .replace(/&gt;/g, ">")
        .replace(/&quot;/g, '"')
        .replace(/&amp;/g, "&");
    default:
      return `[native runtime required for ${step.op}] ${input}`;
  }
}

export function previewInspectJwt(raw: string): JwtInspectionItem {
  const cleaned = raw.trim().replace(/^Bearer\s+/i, "");
  const parts = cleaned.split(".");
  if (parts.length !== 3) {
    throw new Error("JWT must have 3 dot-separated segments (header.payload.signature)");
  }
  const decodePart = (seg: string) => JSON.parse(base64UrlDecode(seg)) as Record<string, unknown>;
  const [p0 = "", p1 = "", p2 = ""] = parts;
  const header = decodePart(p0);
  const payload = decodePart(p1);
  const alg = String(header.alg ?? "missing");
  const findings: JwtInspectionItem["findings"] = [];
  if (isInsecureJwtAlgorithm(alg)) {
    findings.push({
      severity: "high",
      code: "JWT-ALG-NONE",
      message: `JWT uses insecure or missing signing algorithm ('${alg}').`,
    });
  }
  if (!p2) {
    findings.push({
      severity: "high",
      code: "JWT-EMPTY-SIG",
      message: "JWT signature segment is empty.",
    });
  }
  if (typeof payload.exp !== "number") {
    findings.push({
      severity: "medium",
      code: "JWT-MISSING-EXP",
      message: "Token payload omits 'exp' expiration claim.",
    });
  }
  return {
    valid_structure: true,
    algorithm: alg,
    header_json: header,
    payload_json: payload,
    signature_b64: p2,
    expired: typeof payload.exp === "number" ? payload.exp * 1000 < Date.now() : null,
    findings,
  };
}

export function DecoderPane({ seedText, onConsumeSeed }: Props) {
  const [view, setView] = useState<"pipeline" | "jwt" | "sequencer">("pipeline");
  const [input, setInput] = useState('{"role":"auditor","scope":"lab"}');
  const [steps, setSteps] = useState<DecoderStepSpec[]>([{ op: "base64_encode" }]);
  const [nextOp, setNextOp] = useState<DecoderStepSpec["op"]>("url_encode");
  const [hmacSecret, setHmacSecret] = useState("lab-secret");
  const [result, setResult] = useState<DecoderPipelineItem | null>(null);
  const [pipelineError, setPipelineError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const copyTimerRef = useRef<number | null>(null);

  const [jwtInput, setJwtInput] = useState(SAMPLE_JWT);
  const [jwtResult, setJwtResult] = useState<JwtInspectionItem | null>(null);
  const [jwtError, setJwtError] = useState<string | null>(null);

  const [seqSamples, setSeqSamples] = useState("1001\n1002\n1003\n1004\n1005");
  const [seqReport, setSeqReport] = useState<EntropyReportItem | null>(null);
  const [seqError, setSeqError] = useState<string | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    if (!seedText) {
      return;
    }
    const trimmed = seedText.trim();
    if (/^(?:Bearer\s+)?eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/i.test(trimmed)) {
      setJwtInput(trimmed);
      setView("jwt");
    } else {
      setInput(seedText);
      setView("pipeline");
    }
    onConsumeSeed?.();
  }, [seedText, onConsumeSeed]);

  const handleRunPipeline = async () => {
    setPipelineError(null);
    try {
      const res = await invokeNative<DecoderPipelineItem>("run_decoder_pipeline_cmd", {
        input,
        steps,
      });
      if (res) {
        setResult(res);
        return;
      }
    } catch (err) {
      setPipelineError(`Decoder pipeline failed: ${String(err)}`);
      return;
    }
    let cur = input;
    const trace: DecoderPipelineItem["steps"] = [];
    for (let i = 0; i < steps.length; i++) {
      const st = steps[i];
      if (!st) {
        continue;
      }
      try {
        cur = runBrowserPreviewStep(cur, st);
        trace.push({ step_index: i, label: st.op, output: cur, error: null });
      } catch (err) {
        trace.push({ step_index: i, label: st.op, output: cur, error: String(err) });
        break;
      }
    }
    setResult({ final_output: cur, steps: trace });
  };

  const handleInspectJwt = async () => {
    setJwtError(null);
    try {
      const res = await invokeNative<JwtInspectionItem>("inspect_jwt_cmd", { token: jwtInput });
      setJwtResult(res ?? previewInspectJwt(jwtInput));
    } catch (err) {
      setJwtResult(null);
      setJwtError(String(err));
    }
  };

  const handleAnalyzeEntropy = async () => {
    setSeqError(null);
    const samples = seqSamples
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
    try {
      const res = await invokeNative<EntropyReportItem>("analyze_token_entropy_cmd", { samples });
      if (res) {
        setSeqReport(res);
        return;
      }
      setSeqReport(analyzePreviewEntropy(samples));
    } catch (err) {
      setSeqError(`Entropy analysis failed: ${String(err)}`);
    }
  };

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <SlidingSeg activeKey={view}>
          <button
            type="button"
            className={`wb-seg-btn ${view === "pipeline" ? "active" : ""}`}
            onClick={() => setView("pipeline")}
          >
            Transform Pipeline
          </button>
          <button
            type="button"
            className={`wb-seg-btn ${view === "jwt" ? "active" : ""}`}
            onClick={() => setView("jwt")}
          >
            JWT Inspector
          </button>
          <button
            type="button"
            className={`wb-seg-btn ${view === "sequencer" ? "active" : ""}`}
            onClick={() => setView("sequencer")}
          >
            Sequencer
          </button>
        </SlidingSeg>

        {view === "pipeline" ? (
          <div className="wb-toolbar-group">
            <ProSelect
              ariaLabel="Transform step operation"
              value={nextOp}
              options={STEP_OPTIONS}
              onChange={(v) => setNextOp(v as DecoderStepSpec["op"])}
            />
            {nextOp === "hmac_sha256_hex" && (
              <input
                aria-label="HMAC secret"
                className="wb-input mono"
                style={{ width: 130 }}
                value={hmacSecret}
                onChange={(e) => setHmacSecret(e.target.value)}
                placeholder="HMAC secret"
              />
            )}
            <button
              type="button"
              className="wb-btn"
              onClick={() =>
                setSteps((prev) => [
                  ...prev,
                  nextOp === "hmac_sha256_hex"
                    ? { op: nextOp, secret: hmacSecret }
                    : { op: nextOp },
                ])
              }
            >
              <AddIcon size={14} />
              Add step
            </button>
            <button
              type="button"
              className="wb-btn wb-btn-primary"
              onClick={() => void handleRunPipeline()}
            >
              <PlayIcon size={13} />
              Run chain
            </button>
          </div>
        ) : view === "jwt" ? (
          <div className="wb-toolbar-group">
            <button
              type="button"
              className="wb-btn wb-btn-primary"
              onClick={() => void handleInspectJwt()}
            >
              <PlayIcon size={13} />
              Inspect JWT
            </button>
          </div>
        ) : (
          <div className="wb-toolbar-group">
            <button
              type="button"
              className="wb-btn"
              onClick={() =>
                setSeqSamples(
                  "9f8e7d6c5b4a3210fedcba9876543210a1b2c3d4e5f60718293a4b5c6d7e8f90\n3a1f9c0e7b2d5a846109e2f4c6b8d0a1e3f5b7c9d1e3f5a7b9c1d3e5f7a9b1c3\nc4d2e0f8a6b492807163544231201f0e9d8c7b6a594837261504f3e2d1c0b9a8",
                )
              }
            >
              Load strong sample
            </button>
            <button
              type="button"
              className="wb-btn wb-btn-primary"
              onClick={() => void handleAnalyzeEntropy()}
            >
              <PlayIcon size={13} />
              Analyze Entropy
            </button>
          </div>
        )}
      </div>

      {view === "pipeline" ? (
        <div
          className="wb-scroll"
          style={{
            padding: "var(--space-md)",
            display: "flex",
            flexDirection: "column",
            gap: "var(--space-sm)",
          }}
        >
          {pipelineError && (
            <RuneCallout
              tone="danger"
              description={pipelineError}
              onDismiss={() => setPipelineError(null)}
            />
          )}
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "1fr 1fr",
              gap: "var(--space-sm)",
            }}
          >
            <label style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}>
              <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
                Input payload
              </span>
              <textarea
                aria-label="Decoder input payload"
                className="wb-textarea mono"
                rows={6}
                value={input}
                onChange={(e) => setInput(e.target.value)}
              />
            </label>
            <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}>
              <div
                className="wb-toolbar-group"
                style={{ justifyContent: "space-between", width: "100%" }}
              >
                <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
                  Final output
                </span>
                {result && (
                  <button
                    type="button"
                    className="wb-btn wb-btn-xs"
                    onClick={() => {
                      if (typeof navigator === "undefined" || !navigator.clipboard) {
                        return;
                      }
                      void navigator.clipboard
                        .writeText(result.final_output)
                        .then(() => {
                          setCopied(true);
                          if (copyTimerRef.current !== null) {
                            window.clearTimeout(copyTimerRef.current);
                          }
                          copyTimerRef.current = window.setTimeout(() => {
                            setCopied(false);
                            copyTimerRef.current = null;
                          }, 1200);
                        })
                        .catch(() => {
                          setCopied(false);
                        });
                    }}
                  >
                    <CopyIcon size={12} />
                    {copied ? "Copied" : "Copy"}
                  </button>
                )}
              </div>
              <textarea
                aria-label="Decoder final output"
                className="wb-textarea mono"
                rows={6}
                readOnly
                value={result?.final_output ?? ""}
                placeholder="Click Run chain to transform input step by step."
              />
            </div>
          </div>

          <div style={{ display: "flex", flexWrap: "wrap", gap: "var(--space-xs)" }}>
            {steps.map((s, idx) => (
              <div
                // biome-ignore lint/suspicious/noArrayIndexKey: ordered transform steps may repeat
                key={`${s.op}-${idx}`}
                className="pro-card"
                style={{
                  padding: "4px 8px",
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 6,
                }}
              >
                <RuneBadge variant="accent" mono>
                  {idx + 1}
                </RuneBadge>
                <span className="mono" style={{ fontSize: "var(--text-xs)" }}>
                  {STEP_OPTIONS.find((o) => o.value === s.op)?.label ?? s.op}
                </span>
                <button
                  type="button"
                  className="wb-btn wb-btn-xs wb-btn-ghost"
                  aria-label={`Remove step ${idx + 1}`}
                  onClick={() => setSteps((prev) => prev.filter((_, i) => i !== idx))}
                >
                  <TrashBinMinimalisticIcon size={12} />
                </button>
              </div>
            ))}
          </div>

          {result && result.steps.length > 0 && (
            <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}>
              <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
                Step-by-step trace
              </span>
              {result.steps.map((st) => (
                <div
                  key={st.step_index}
                  className="pro-card"
                  style={{ padding: "var(--space-xs) var(--space-sm)" }}
                >
                  <div className="wb-toolbar-group" style={{ justifyContent: "space-between" }}>
                    <span className="mono" style={{ fontSize: "var(--text-xs)", fontWeight: 600 }}>
                      Step {st.step_index + 1}: {st.label}
                    </span>
                    {st.error && <RuneBadge variant="danger">error</RuneBadge>}
                  </div>
                  <div
                    className="mono"
                    style={{
                      fontSize: "var(--text-xs)",
                      color: st.error ? "var(--danger)" : "var(--ink-secondary)",
                      wordBreak: "break-all",
                      marginTop: 4,
                    }}
                  >
                    {st.error ?? st.output}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      ) : view === "jwt" ? (
        <div
          className="wb-scroll"
          style={{
            padding: "var(--space-md)",
            display: "flex",
            flexDirection: "column",
            gap: "var(--space-sm)",
          }}
        >
          <label style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}>
            <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
              JWT token (raw or Bearer prefix)
            </span>
            <textarea
              aria-label="JWT token input"
              className="wb-textarea mono"
              rows={3}
              value={jwtInput}
              onChange={(e) => setJwtInput(e.target.value)}
            />
          </label>

          {jwtError && (
            <RuneCallout tone="danger" description={jwtError} onDismiss={() => setJwtError(null)} />
          )}

          {jwtResult && (
            <>
              <div className="wb-toolbar-group">
                <RuneBadge
                  variant={isInsecureJwtAlgorithm(jwtResult.algorithm) ? "danger" : "accent"}
                  mono
                >
                  alg: {jwtResult.algorithm}
                </RuneBadge>
                <RuneBadge variant={jwtResult.expired ? "warn" : "neutral"} mono>
                  {jwtResult.expired === null || jwtResult.expired === undefined
                    ? "exp: none"
                    : jwtResult.expired
                      ? "expired"
                      : "active"}
                </RuneBadge>
                <RuneBadge variant={jwtResult.findings.length > 0 ? "warn" : "ok"} mono>
                  {jwtResult.findings.length} audit checks flagged
                </RuneBadge>
              </div>

              {jwtResult.findings.length > 0 && (
                <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}>
                  {jwtResult.findings.map((f) => (
                    <RuneCallout
                      key={f.code}
                      tone={f.severity === "high" ? "danger" : "warn"}
                      title={`${f.code} (${f.severity})`}
                      description={f.message}
                    />
                  ))}
                </div>
              )}

              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: "1fr 1fr",
                  gap: "var(--space-sm)",
                }}
              >
                <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}>
                  <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
                    Header JSON
                  </span>
                  <CodeViewer
                    code={JSON.stringify(jwtResult.header_json, null, 2)}
                    language="json"
                    showLineNumbers={false}
                  />
                </div>
                <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}>
                  <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
                    Payload Claims JSON
                  </span>
                  <CodeViewer
                    code={JSON.stringify(jwtResult.payload_json, null, 2)}
                    language="json"
                    showLineNumbers={false}
                  />
                </div>
              </div>
            </>
          )}
        </div>
      ) : (
        <div
          className="wb-scroll"
          style={{
            padding: "var(--space-md)",
            display: "flex",
            flexDirection: "column",
            gap: "var(--space-sm)",
          }}
        >
          <label style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}>
            <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
              Session / CSRF / reset token samples (one per line)
            </span>
            <textarea
              aria-label="Sequencer token samples"
              className="wb-textarea mono"
              rows={6}
              value={seqSamples}
              onChange={(e) => setSeqSamples(e.target.value)}
            />
          </label>
          {seqError && (
            <RuneCallout tone="danger" description={seqError} onDismiss={() => setSeqError(null)} />
          )}
          {seqReport && (
            <>
              <div className="wb-toolbar-group" style={{ flexWrap: "wrap" }}>
                <RuneBadge
                  variant={
                    seqReport.grade === "Strong"
                      ? "ok"
                      : seqReport.grade === "Moderate"
                        ? "warn"
                        : "danger"
                  }
                  mono
                >
                  Grade: {seqReport.grade}
                </RuneBadge>
                <RuneBadge variant="accent" mono>
                  {seqReport.effective_bits} effective bits
                </RuneBadge>
                <RuneBadge variant="subtle" mono>
                  {seqReport.shannon_bits_per_char} bits/char
                </RuneBadge>
                <RuneBadge variant="subtle" mono>
                  charset {seqReport.charset_size}
                </RuneBadge>
                <RuneBadge variant="subtle" mono>
                  {seqReport.unique_count}/{seqReport.sample_count} unique
                </RuneBadge>
              </div>
              {seqReport.findings.map((msg) => (
                <RuneCallout
                  key={msg}
                  tone={seqReport.grade === "Strong" ? "ok" : "warn"}
                  description={msg}
                />
              ))}
            </>
          )}
        </div>
      )}
    </div>
  );
}
