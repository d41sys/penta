import { useEffect, useState } from "react";
import { invokeNative, isTauriRuntime } from "../lib/ipc";
import type {
  HoneytokenRecord,
  LivingRemediation,
  RedactExportResult,
  SecretScanHit,
} from "../lib/types";
import { LockKeyholeIcon, PlayIcon, ShieldCheckIcon, ShieldWarningIcon } from "./PentaIcons";
import { PostureReviewPane } from "./PostureReviewPane";
import { ProSelect } from "./ProSelect";
import { RuneBadge, RuneCallout } from "./RunePrimitives";
import { SlidingSeg } from "./SlidingSeg";

type ProtectTab = "scanner" | "honeytokens" | "remediation" | "posture";

interface Props {
  initialTab?: ProtectTab;
}

export function ProtectionPane({ initialTab = "scanner" }: Props) {
  const inNativeRuntime = isTauriRuntime();
  const [tab, setTab] = useState<ProtectTab>(initialTab);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const [scanInput, setScanInput] = useState(
    'DATABASE_URL="postgres://app:Sup3rS3cretPass!@db.internal:5432/prod"\nAPI_KEY=YOUR_API_KEY_PLACEHOLDER_1234',
  );
  const [scanLocation, setScanLocation] = useState("captured-response.txt");
  const [hits, setHits] = useState<SecretScanHit[]>([]);
  const [hasScanned, setHasScanned] = useState(false);
  const [scanBusy, setScanBusy] = useState(false);
  const [redactBusy, setRedactBusy] = useState(false);
  const [redactedOutput, setRedactedOutput] = useState<string>("");
  const [redactedCount, setRedactedCount] = useState<number>(0);

  const [htLabel, setHtLabel] = useState("staging-rag-canary");
  const [htKind, setHtKind] = useState("oast");
  const [htPlacement, setHtPlacement] = useState("staging/.env");
  const [htOast, setHtOast] = useState("http://127.0.0.1:49999");
  const [honeytokens, setHoneytokens] = useState<HoneytokenRecord[]>([]);
  const [mintBusy, setMintBusy] = useState(false);

  const [cweInput, setCweInput] = useState("CWE-798");
  const [remediation, setRemediation] = useState<LivingRemediation | null>(null);
  const [remediationBusy, setRemediationBusy] = useState(false);

  useEffect(() => {
    let active = true;
    void (async () => {
      try {
        const persisted = await invokeNative<HoneytokenRecord[]>("list_honeytokens_cmd");
        if (active && persisted) {
          setHoneytokens(persisted);
        }
      } catch (err) {
        if (active) {
          setErrorMessage(`Failed to load persisted honeytokens: ${String(err)}`);
        }
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  const runScan = async () => {
    setErrorMessage(null);
    setScanBusy(true);
    try {
      const res = await invokeNative<SecretScanHit[]>("scan_text_secrets_cmd", {
        text: scanInput,
        location: scanLocation,
      });
      if (res === null) {
        setErrorMessage(
          "Secret scanning requires the native Penta desktop runtime (Tauri backend unavailable).",
        );
        return;
      }
      setHits(res);
      setHasScanned(true);
    } catch (err) {
      setErrorMessage(`Secret scan failed: ${String(err)}`);
    } finally {
      setScanBusy(false);
    }
  };

  const runRedact = async () => {
    setErrorMessage(null);
    setRedactBusy(true);
    try {
      const res = await invokeNative<RedactExportResult>("redact_text_export_cmd", {
        text: scanInput,
      });
      if (res === null) {
        setRedactedOutput("");
        setRedactedCount(0);
        setErrorMessage(
          "Export redaction requires the native Penta desktop runtime. Raw input was NOT marked redacted.",
        );
        return;
      }
      setRedactedOutput(res.redacted);
      setRedactedCount(res.redacted_count);
    } catch (err) {
      setErrorMessage(`Export redaction failed: ${String(err)}`);
    } finally {
      setRedactBusy(false);
    }
  };

  const mintHoneytoken = async () => {
    setErrorMessage(null);
    setMintBusy(true);
    try {
      const res = await invokeNative<HoneytokenRecord>("mint_honeytoken_cmd", {
        label: htLabel.trim() || "canary",
        kind: htKind,
        placement: htPlacement.trim() || "workspace/.env",
        oastUrl: htKind === "oast" ? htOast : null,
      });
      if (res === null) {
        setErrorMessage("Minting persisted honeytokens requires the native Penta desktop runtime.");
        return;
      }
      setHoneytokens((prev) => [res, ...prev.filter((item) => item.id !== res.id)]);
    } catch (err) {
      setErrorMessage(`Failed to mint honeytoken: ${String(err)}`);
    } finally {
      setMintBusy(false);
    }
  };

  const lookupRemediation = async () => {
    setErrorMessage(null);
    setRemediationBusy(true);
    try {
      const res = await invokeNative<LivingRemediation>("lookup_living_remediation_cmd", {
        vulnClass: cweInput,
      });
      if (res === null) {
        setErrorMessage("Living Remediation lookup requires the native Penta desktop runtime.");
        return;
      }
      setRemediation(res);
    } catch (err) {
      setErrorMessage(`Remediation lookup failed: ${String(err)}`);
    } finally {
      setRemediationBusy(false);
    }
  };

  const hitOccurrences = new Map<string, number>();
  const keyedHits = hits.map((hit) => {
    const base = `${hit.detector_id}-${hit.fingerprint_blake3}-${hit.line}`;
    const count = hitOccurrences.get(base) ?? 0;
    hitOccurrences.set(base, count + 1);
    return { hit, key: `${base}-${count}` };
  });

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <div className="wb-toolbar-group">
          <LockKeyholeIcon size={15} className="tern-pane-icon" />
          <span className="wb-page-title">Penta Protect (Infisical-Class Defense Plane)</span>
          <RuneBadge variant="accent">Zero-Leak</RuneBadge>
        </div>
        <SlidingSeg activeKey={tab}>
          <button
            type="button"
            className={`wb-seg-btn ${tab === "scanner" ? "active" : ""}`}
            onClick={() => setTab("scanner")}
          >
            Secret &amp; PII Gate
          </button>
          <button
            type="button"
            className={`wb-seg-btn ${tab === "honeytokens" ? "active" : ""}`}
            onClick={() => setTab("honeytokens")}
          >
            Honeytokens ({honeytokens.length})
          </button>
          <button
            type="button"
            className={`wb-seg-btn ${tab === "remediation" ? "active" : ""}`}
            onClick={() => setTab("remediation")}
          >
            Living Remediation
          </button>
          <button
            type="button"
            className={`wb-seg-btn ${tab === "posture" ? "active" : ""}`}
            onClick={() => setTab("posture")}
          >
            Posture Review
          </button>
        </SlidingSeg>
      </div>

      <div className="wb-scroll wb-panel-body">
        {!inNativeRuntime && tab !== "posture" && (
          <RuneCallout
            tone="warn"
            title="Browser preview mode"
            description="Native Tauri backend is unavailable in browser preview. Secret scanning, export redaction, and SQLite honeytoken persistence require Penta.app — raw text is never silently treated as redacted."
          />
        )}

        {errorMessage && (
          <RuneCallout
            tone="danger"
            title="Protection operation error"
            description={errorMessage}
            onDismiss={() => setErrorMessage(null)}
          />
        )}

        {tab === "posture" && <PostureReviewPane />}

        {tab === "scanner" && (
          <div className="wb-stack">
            <div className="wb-row-wrap">
              <input
                type="text"
                aria-label="Scan surface or filename"
                value={scanLocation}
                onChange={(e) => setScanLocation(e.target.value)}
                placeholder="Surface / filename..."
                className="wb-input mono"
                style={{ flex: 1, minWidth: 180 }}
              />
              <button
                type="button"
                disabled={scanBusy || !scanInput.trim()}
                onClick={() => void runScan()}
                className="wb-btn wb-btn-primary"
              >
                <PlayIcon size={14} />
                {scanBusy ? "Scanning…" : "Scan Secrets & PII"}
              </button>
              <button
                type="button"
                disabled={redactBusy || !scanInput.trim()}
                onClick={() => void runRedact()}
                className="wb-btn"
              >
                <ShieldCheckIcon size={14} />
                {redactBusy ? "Scrubbing…" : "Scrub Export"}
              </button>
            </div>

            <textarea
              aria-label="Payload text to scan or scrub"
              rows={6}
              value={scanInput}
              onChange={(e) => setScanInput(e.target.value)}
              className="wb-textarea mono"
            />

            {hasScanned && hits.length === 0 && (
              <RuneCallout
                tone="ok"
                title="0 secrets or PII detected"
                description={`Scanned ${scanLocation || "input"} cleanly with no credential, private key, or PII exposures.`}
              />
            )}

            {keyedHits.length > 0 && (
              <div className="wb-stack">
                <div className="wb-card-title">
                  Detected {keyedHits.length} Secret / PII Hit(s) — Raw values masked &amp; hashed
                </div>
                {keyedHits.map(({ hit, key }) => (
                  <div key={key} className="pro-card wb-card-pad">
                    <div className="wb-row-between">
                      <div className="wb-row-wrap">
                        <ShieldWarningIcon size={14} style={{ color: "var(--sem-warn)" }} />
                        <span className="wb-card-title">{hit.title}</span>
                        <RuneBadge variant={hit.severity === "critical" ? "danger" : "warn"}>
                          {hit.severity.toUpperCase()}
                        </RuneBadge>
                        <RuneBadge variant="subtle" mono>
                          {hit.detector_id}
                        </RuneBadge>
                      </div>
                      <span className="wb-muted mono">
                        {hit.location}:{hit.line}
                      </span>
                    </div>
                    <div className="wb-subtext mono">
                      Preview: {hit.masked_preview} · blake3:{hit.fingerprint_blake3.slice(0, 12)}
                    </div>
                    <div className="wb-subtext">{hit.remediation}</div>
                  </div>
                ))}
              </div>
            )}

            {redactedOutput && (
              <div className="wb-stack">
                <div className="wb-card-title">
                  Redacted Export Output ({redactedCount} item(s) scrubbed)
                </div>
                <pre className="wb-code-pre">{redactedOutput}</pre>
              </div>
            )}
          </div>
        )}

        {tab === "honeytokens" && (
          <div className="wb-stack">
            <div className="wb-form-grid-4">
              <input
                type="text"
                aria-label="Honeytoken canary label"
                value={htLabel}
                onChange={(e) => setHtLabel(e.target.value)}
                placeholder="Canary label"
                className="wb-input"
              />
              <ProSelect
                ariaLabel="Honeytoken kind"
                value={htKind}
                onChange={setHtKind}
                options={[
                  { value: "oast", label: "OAST Callback Canary" },
                  { value: "generic", label: "Generic Token Canary" },
                  { value: "bearer", label: "Bearer Token Canary" },
                  { value: "aws", label: "AWS-Shaped Canary" },
                ]}
              />
              <input
                type="text"
                aria-label="Honeytoken placement"
                value={htPlacement}
                onChange={(e) => setHtPlacement(e.target.value)}
                placeholder="Placement (e.g. .env)"
                className="wb-input mono"
              />
              <button
                type="button"
                disabled={mintBusy}
                onClick={() => void mintHoneytoken()}
                className="wb-btn wb-btn-primary"
              >
                {mintBusy ? "Minting…" : "Mint Canary"}
              </button>
            </div>

            {htKind === "oast" && (
              <input
                type="text"
                aria-label="Local OAST catcher base URL"
                value={htOast}
                onChange={(e) => setHtOast(e.target.value)}
                placeholder="Local OAST catcher base URL"
                className="wb-input mono"
              />
            )}

            {honeytokens.length === 0 ? (
              <div className="wb-empty">
                <strong>No honeytokens persisted yet</strong>
                <span>
                  Mint zero-false-positive honeytokens to detect credential scraping or prove AI
                  prompt-injection exfiltration deterministically.
                </span>
              </div>
            ) : (
              <div className="wb-stack">
                {honeytokens.map((ht) => (
                  <div key={ht.id} className="pro-card wb-card-pad">
                    <div className="wb-row-between">
                      <span className="wb-card-title">{ht.label}</span>
                      <RuneBadge variant="accent" mono>
                        {ht.kind}
                      </RuneBadge>
                    </div>
                    <div className="wb-accent-mono">{ht.decoy_value}</div>
                    <div className="wb-muted">
                      Placement: {ht.placement} · Triggers: {ht.trigger_count} · Created:{" "}
                      {new Date(ht.created_at_ms).toISOString()}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {tab === "remediation" && (
          <div className="wb-stack">
            <div className="wb-row-wrap">
              <ProSelect
                ariaLabel="Vulnerability class"
                value={cweInput}
                onChange={setCweInput}
                options={[
                  { value: "CWE-798", label: "CWE-798 · Hardcoded / Leaked Credentials" },
                  { value: "CWE-639", label: "CWE-639 · IDOR / BOLA Authorization Bypass" },
                  { value: "CWE-89", label: "CWE-89 · SQL Injection" },
                  { value: "CWE-79", label: "CWE-79 · Cross-Site Scripting (XSS)" },
                  { value: "CWE-347", label: "CWE-347 · JWT Signature Bypass" },
                  { value: "CWE-918", label: "CWE-918 · Server-Side Request Forgery (SSRF)" },
                ]}
              />
              <button
                type="button"
                disabled={remediationBusy}
                onClick={() => void lookupRemediation()}
                className="wb-btn wb-btn-primary"
              >
                {remediationBusy ? "Loading…" : "Lookup Remediation"}
              </button>
            </div>

            {remediation ? (
              <div className="pro-card wb-card-pad">
                <div className="wb-row-wrap">
                  <span className="wb-card-title">{remediation.vuln_class}</span>
                  {remediation.standard_refs.map((ref) => (
                    <RuneBadge key={ref} variant="neutral">
                      {ref}
                    </RuneBadge>
                  ))}
                </div>
                <p className="wb-subtext" style={{ margin: 0 }}>
                  {remediation.remediation}
                </p>
                <div className="wb-code-pre">
                  <strong>Verification Step:</strong> {remediation.verification_step}
                </div>
              </div>
            ) : (
              <div className="wb-empty">
                <strong>No remediation loaded yet</strong>
                <span>
                  Select a CWE vulnerability class and click Lookup Remediation to retrieve
                  standard-aligned fix guidance and replay verification steps.
                </span>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
