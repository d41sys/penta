import { useCallback, useEffect, useRef, useState } from "react";
import {
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  bytesToText,
  hexToBytes,
  isPrintableText,
  textToBytes,
} from "../lib/bytes";
import { invokeNative } from "../lib/ipc";
import type {
  DecoderBytesItem,
  DecoderPipelineItem,
  DecoderStepSpec,
  JwtInspectionItem,
  SmartDecodeItem,
} from "../lib/types";
import { CodeViewer } from "./CodeViewer";
import { JwtAttackPanel } from "./jwt/JwtAttackPanel";
import { AddIcon, CopyIcon, MagnifierIcon, PlayIcon, TrashBinMinimalisticIcon } from "./PentaIcons";
import { ProSelect } from "./ProSelect";
import { RuneBadge, RuneCallout } from "./RunePrimitives";
import { SlidingSeg } from "./SlidingSeg";

interface Props {
  seedText?: string | null;
  onConsumeSeed?: () => void;
}

type ByteView = "text" | "hex";

const STEP_OPTIONS: Array<{ value: DecoderStepSpec["op"]; label: string }> = [
  { value: "url_encode", label: "URL encode" },
  { value: "url_decode", label: "URL decode" },
  { value: "html_encode", label: "HTML encode" },
  { value: "html_decode", label: "HTML decode" },
  { value: "base64_encode", label: "Base64 encode" },
  { value: "base64_decode", label: "Base64 decode" },
  { value: "base64_url_encode", label: "Base64URL encode" },
  { value: "base64_url_decode", label: "Base64URL decode" },
  { value: "base32_encode", label: "Base32 encode" },
  { value: "base32_decode", label: "Base32 decode" },
  { value: "hex_encode", label: "Hex encode" },
  { value: "hex_decode", label: "Hex decode" },
  { value: "ascii_hex_encode", label: "ASCII hex encode (spaced)" },
  { value: "ascii_hex_decode", label: "ASCII hex decode" },
  { value: "gzip_compress", label: "Gzip compress" },
  { value: "gzip_decompress", label: "Gzip decompress" },
  { value: "deflate_compress", label: "Deflate compress" },
  { value: "deflate_decompress", label: "Deflate decompress" },
  { value: "unicode_escape", label: "Unicode escape" },
  { value: "unicode_unescape", label: "Unicode unescape" },
  { value: "md5", label: "MD5" },
  { value: "sha1", label: "SHA-1" },
  { value: "sha256", label: "SHA-256" },
  { value: "sha512", label: "SHA-512" },
  { value: "hmac_sha256", label: "HMAC-SHA256" },
];

const SAMPLE_JWT =
  "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ1c2VyLTEwMSIsInJvbGUiOiJhdWRpdG9yIn0.";

const NATIVE_ONLY =
  "The decoder runs in the Penta desktop app so bytes are never altered; this preview cannot run it.";

export function utf8ToBase64(input: string): string {
  return bytesToBase64(textToBytes(input));
}

function base64ToUtf8(input: string): string {
  return bytesToText(base64ToBytes(input.trim()));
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

export function isInsecureJwtAlgorithm(alg: string): boolean {
  const lower = alg.trim().toLowerCase();
  return lower === "none" || lower === "missing" || lower === "";
}

/** Render decoder bytes as UTF-8 text or spaced hex. */
export function renderDecoderBytes(item: DecoderBytesItem, view: ByteView): string {
  const bytes = base64ToBytes(item.b64);
  return view === "text" ? bytesToText(bytes) : bytesToHex(bytes);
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

function ViewToggle({
  value,
  onChange,
  label,
}: {
  value: ByteView;
  onChange: (view: ByteView) => void;
  label: string;
}) {
  return (
    <SlidingSeg activeKey={value}>
      {(["text", "hex"] as const).map((v) => (
        <button
          key={v}
          type="button"
          aria-label={`${label}: show as ${v}`}
          aria-pressed={value === v}
          className={`wb-seg-btn ${value === v ? "active" : ""}`}
          onClick={() => onChange(v)}
        >
          {v === "text" ? "Text" : "Hex"}
        </button>
      ))}
    </SlidingSeg>
  );
}

export function DecoderPane({ seedText, onConsumeSeed }: Props) {
  const [view, setView] = useState<"pipeline" | "jwt">("pipeline");
  const [input, setInput] = useState('{"role":"auditor","scope":"lab"}');
  const [inputView, setInputView] = useState<ByteView>("text");
  const [steps, setSteps] = useState<DecoderStepSpec[]>([{ op: "base64_encode" }]);
  const [nextOp, setNextOp] = useState<DecoderStepSpec["op"]>("url_encode");
  const [hmacSecret, setHmacSecret] = useState("lab-secret");
  const [result, setResult] = useState<DecoderPipelineItem | null>(null);
  const [views, setViews] = useState<Record<string, ByteView>>({});
  const [pipelineError, setPipelineError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const copyTimerRef = useRef<number | null>(null);

  const [jwtInput, setJwtInput] = useState(SAMPLE_JWT);
  const [jwtResult, setJwtResult] = useState<JwtInspectionItem | null>(null);
  const [jwtError, setJwtError] = useState<string | null>(null);

  const handleAttackSeed = useCallback((token: string) => {
    setJwtInput(token);
    setJwtResult(null);
    setJwtError(null);
    setView("jwt");
  }, []);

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
      setInputView("text");
      setView("pipeline");
    }
    onConsumeSeed?.();
  }, [seedText, onConsumeSeed]);

  const readInput = (): { b64: string } | null => {
    try {
      const bytes = inputView === "hex" ? hexToBytes(input) : textToBytes(input);
      return { b64: bytesToBase64(bytes) };
    } catch (err) {
      setPipelineError(String(err instanceof Error ? err.message : err));
      return null;
    }
  };

  const switchInputView = (next: ByteView) => {
    if (next === inputView) return;
    if (next === "hex") {
      setInput(bytesToHex(textToBytes(input)));
      setInputView("hex");
      return;
    }
    try {
      const bytes = hexToBytes(input);
      if (!isPrintableText(bytes)) {
        setNotice("These bytes are not printable text, so the input stays in hex.");
        return;
      }
      setInput(bytesToText(bytes));
      setInputView("text");
    } catch (err) {
      setPipelineError(String(err instanceof Error ? err.message : err));
    }
  };

  const handleRunPipeline = async () => {
    setPipelineError(null);
    setNotice(null);
    const payload = readInput();
    if (!payload) return;
    try {
      const res = await invokeNative<DecoderPipelineItem>("run_decoder_pipeline_cmd", {
        input: payload,
        steps,
      });
      if (!res) {
        setNotice(NATIVE_ONLY);
        return;
      }
      setViews({});
      setResult(res);
    } catch (err) {
      setPipelineError(`Decoder pipeline failed: ${String(err)}`);
    }
  };

  const handleSmartDecode = async () => {
    setPipelineError(null);
    setNotice(null);
    const payload = readInput();
    if (!payload) return;
    try {
      const res = await invokeNative<SmartDecodeItem>("smart_decode_cmd", { input: payload });
      if (!res) {
        setNotice(NATIVE_ONLY);
        return;
      }
      setViews({});
      setSteps(res.detected);
      setResult(res.pipeline);
      if (res.detected.length === 0) {
        setNotice("No recognised encoding layer was found.");
      }
    } catch (err) {
      setPipelineError(`Smart decode failed: ${String(err)}`);
    }
  };

  const loadAsInput = (item: DecoderBytesItem) => {
    const bytes = base64ToBytes(item.b64);
    if (item.printable) {
      setInput(bytesToText(bytes));
      setInputView("text");
    } else {
      setInput(bytesToHex(bytes));
      setInputView("hex");
    }
    setSteps([]);
    setResult(null);
    setViews({});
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

  const finalView: ByteView = result
    ? (views.final ?? (result.final_output.printable ? "text" : "hex"))
    : "text";
  const finalText = result ? renderDecoderBytes(result.final_output, finalView) : "";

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
        </SlidingSeg>

        {view === "pipeline" ? (
          <div className="wb-toolbar-group">
            <ProSelect
              ariaLabel="Transform step operation"
              value={nextOp}
              options={STEP_OPTIONS}
              onChange={(v) => setNextOp(v as DecoderStepSpec["op"])}
            />
            {nextOp === "hmac_sha256" && (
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
                  nextOp === "hmac_sha256" ? { op: nextOp, secret: hmacSecret } : { op: nextOp },
                ])
              }
            >
              <AddIcon size={14} />
              Add step
            </button>
            <button type="button" className="wb-btn" onClick={() => void handleSmartDecode()}>
              <MagnifierIcon size={13} />
              Smart decode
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
        ) : (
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
        )}
      </div>

      {view === "pipeline" && (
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
          {notice && (
            <RuneCallout tone="info" description={notice} onDismiss={() => setNotice(null)} />
          )}
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "1fr 1fr",
              gap: "var(--space-sm)",
            }}
          >
            <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}>
              <div
                className="wb-toolbar-group"
                style={{ justifyContent: "space-between", width: "100%" }}
              >
                <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
                  Input
                </span>
                <ViewToggle value={inputView} onChange={switchInputView} label="Input" />
              </div>
              <textarea
                aria-label="Decoder input payload"
                className="wb-textarea mono"
                rows={6}
                value={input}
                placeholder={inputView === "hex" ? "48 65 6c 6c 6f" : "Paste text to transform"}
                onChange={(e) => setInput(e.target.value)}
              />
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}>
              <div
                className="wb-toolbar-group"
                style={{ justifyContent: "space-between", width: "100%" }}
              >
                <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
                  Final output
                  {result && ` · ${result.final_output.len} bytes`}
                </span>
                {result && (
                  <div className="wb-toolbar-group">
                    <ViewToggle
                      value={finalView}
                      onChange={(v) => setViews((prev) => ({ ...prev, final: v }))}
                      label="Final output"
                    />
                    <button
                      type="button"
                      className="wb-btn wb-btn-xs"
                      onClick={() => loadAsInput(result.final_output)}
                    >
                      Use as input
                    </button>
                    <button
                      type="button"
                      className="wb-btn wb-btn-xs"
                      onClick={() => {
                        if (typeof navigator === "undefined" || !navigator.clipboard) {
                          return;
                        }
                        void navigator.clipboard
                          .writeText(finalText)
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
                  </div>
                )}
              </div>
              <textarea
                aria-label="Decoder final output"
                className="wb-textarea mono"
                rows={6}
                readOnly
                value={finalText}
                placeholder="Run the chain, or let Smart decode find the layers."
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
              {result.steps.map((st) => {
                const key = `step-${st.step_index}`;
                const stepView = views[key] ?? (st.output.printable ? "text" : "hex");
                return (
                  <div
                    key={st.step_index}
                    className="pro-card"
                    style={{ padding: "var(--space-xs) var(--space-sm)" }}
                  >
                    <div className="wb-toolbar-group" style={{ justifyContent: "space-between" }}>
                      <span
                        className="mono"
                        style={{ fontSize: "var(--text-xs)", fontWeight: 600 }}
                      >
                        Step {st.step_index + 1}: {st.label} · {st.output.len} bytes
                      </span>
                      <div className="wb-toolbar-group">
                        {st.error && <RuneBadge variant="danger">error</RuneBadge>}
                        {!st.error && (
                          <>
                            <ViewToggle
                              value={stepView}
                              onChange={(v) => setViews((prev) => ({ ...prev, [key]: v }))}
                              label={`Step ${st.step_index + 1}`}
                            />
                            <button
                              type="button"
                              className="wb-btn wb-btn-xs"
                              onClick={() => loadAsInput(st.output)}
                            >
                              Use as input
                            </button>
                          </>
                        )}
                      </div>
                    </div>
                    <div
                      className="mono"
                      style={{
                        fontSize: "var(--text-xs)",
                        color: st.error ? "var(--danger)" : "var(--ink-secondary)",
                        wordBreak: "break-all",
                        whiteSpace: "pre-wrap",
                        marginTop: 4,
                      }}
                    >
                      {st.error ?? renderDecoderBytes(st.output, stepView)}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}
      {/* Kept mounted so forged variants, the target request and attack seeds survive view switches. */}
      <div
        className="wb-scroll"
        style={{
          padding: "var(--space-md)",
          display: view === "jwt" ? "flex" : "none",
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
        <JwtAttackPanel
          token={jwtInput.trim().replace(/^Bearer\s+/i, "")}
          onSeed={handleAttackSeed}
        />
      </div>
    </div>
  );
}
