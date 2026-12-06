import { useState } from "react";
import { invokeNative } from "../lib/ipc";
import { LockKeyholeIcon, PlayIcon, ShieldCheckIcon, ShieldWarningIcon } from "./PentaIcons";
import { ProSelect } from "./ProSelect";
import { RuneBadge } from "./RunePrimitives";

interface SecretScanHit {
  detector_id: string;
  title: string;
  category: string;
  severity: string;
  confidence: string;
  location: string;
  line: number;
  masked_preview: string;
  fingerprint_blake3: string;
  remediation: string;
}

interface HoneytokenRecord {
  id: string;
  label: string;
  kind: string;
  decoy_value: string;
  placement: string;
  trigger_count: number;
}

interface LivingRemediation {
  vuln_class: string;
  standard_refs: string[];
  remediation: string;
  verification_step: string;
}

type ProtectTab = "scanner" | "honeytokens" | "remediation";

export function ProtectionPane() {
  const [tab, setTab] = useState<ProtectTab>("scanner");
  const [scanInput, setScanInput] = useState(
    'DATABASE_URL="postgres://app:Sup3rS3cretPass!@db.internal:5432/prod"\nAPI_KEY=YOUR_API_KEY_PLACEHOLDER_1234',
  );
  const [scanLocation, setScanLocation] = useState("captured-response.txt");
  const [hits, setHits] = useState<SecretScanHit[]>([]);
  const [redactedOutput, setRedactedOutput] = useState<string>("");
  const [redactedCount, setRedactedCount] = useState<number>(0);

  const [htLabel, setHtLabel] = useState("staging-rag-canary");
  const [htKind, setHtKind] = useState("oast");
  const [htPlacement, setHtPlacement] = useState("staging/.env");
  const [htOast, setHtOast] = useState("http://127.0.0.1:49999");
  const [honeytokens, setHoneytokens] = useState<HoneytokenRecord[]>([]);

  const [cweInput, setCweInput] = useState("CWE-798");
  const [remediation, setRemediation] = useState<LivingRemediation | null>(null);

  const runScan = async () => {
    const res = await invokeNative<SecretScanHit[]>("scan_text_secrets_cmd", {
      text: scanInput,
      location: scanLocation,
    });
    setHits(res ?? []);
  };

  const runRedact = async () => {
    const res = await invokeNative<{ redacted: string; redacted_count: number }>(
      "redact_text_export_cmd",
      { text: scanInput },
    );
    if (res) {
      setRedactedOutput(res.redacted);
      setRedactedCount(res.redacted_count);
    } else {
      setRedactedOutput(scanInput);
      setRedactedCount(0);
    }
  };

  const mintHoneytoken = async () => {
    const res = await invokeNative<HoneytokenRecord>("mint_honeytoken_cmd", {
      label: htLabel,
      kind: htKind,
      placement: htPlacement,
      oastUrl: htKind === "oast" ? htOast : null,
    });
    if (res) {
      setHoneytokens((prev) => [res, ...prev]);
    }
  };

  const lookupRemediation = async () => {
    const res = await invokeNative<LivingRemediation>("lookup_living_remediation_cmd", {
      vulnClass: cweInput,
    });
    if (res) {
      setRemediation(res);
    }
  };

  return (
    <div className="flex h-full flex-col overflow-hidden bg-[var(--bg-surface)] text-[var(--text-primary)]">
      <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-3 py-2">
        <div className="flex items-center gap-2">
          <LockKeyholeIcon className="h-4 w-4 text-[var(--accent)]" />
          <span className="text-xs font-semibold tracking-tight">
            Penta Protect (Infisical-Class Defense Plane)
          </span>
          <RuneBadge variant="accent">Zero-Leak</RuneBadge>
        </div>
        <div className="flex items-center gap-1">
          {(
            [
              ["scanner", "Secret & PII Gate"],
              ["honeytokens", "Honeytokens"],
              ["remediation", "Living Remediation"],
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
        {tab === "scanner" && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-2">
              <input
                type="text"
                value={scanLocation}
                onChange={(e) => setScanLocation(e.target.value)}
                placeholder="Surface / filename..."
                className="flex-1 rounded border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-2 py-1 text-xs"
              />
              <button
                type="button"
                onClick={() => void runScan()}
                className="inline-flex items-center gap-1 rounded bg-[var(--accent)] px-3 py-1 text-xs font-medium text-white hover:opacity-90"
              >
                <PlayIcon className="h-3.5 w-3.5" />
                Scan Secrets &amp; PII
              </button>
              <button
                type="button"
                onClick={() => void runRedact()}
                className="inline-flex items-center gap-1 rounded border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-3 py-1 text-xs font-medium hover:border-[var(--accent)]"
              >
                <ShieldCheckIcon className="h-3.5 w-3.5" />
                Scrub Export
              </button>
            </div>

            <textarea
              rows={6}
              value={scanInput}
              onChange={(e) => setScanInput(e.target.value)}
              className="w-full rounded border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-2 font-mono text-xs"
            />

            {hits.length > 0 && (
              <div className="space-y-2">
                <div className="text-xs font-semibold text-[var(--text-secondary)]">
                  Detected {hits.length} Secret / PII Hit(s) — Raw values masked &amp; hashed
                </div>
                {hits.map((h) => (
                  <div
                    key={`${h.detector_id}-${h.fingerprint_blake3}`}
                    className="rounded border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-2.5 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <ShieldWarningIcon className="h-3.5 w-3.5 text-amber-500" />
                        <span className="font-semibold">{h.title}</span>
                        <RuneBadge variant={h.severity === "critical" ? "danger" : "warn"}>
                          {h.severity.toUpperCase()}
                        </RuneBadge>
                        <code className="text-[11px] text-[var(--text-muted)]">
                          {h.detector_id}
                        </code>
                      </div>
                      <span className="font-mono text-[11px] text-[var(--text-muted)]">
                        {h.location}:{h.line}
                      </span>
                    </div>
                    <div className="mt-1 font-mono text-[11px] text-[var(--text-secondary)]">
                      Preview: {h.masked_preview} · blake3:{h.fingerprint_blake3.slice(0, 12)}
                    </div>
                    <div className="mt-1 text-[11px] text-[var(--text-secondary)]">
                      {h.remediation}
                    </div>
                  </div>
                ))}
              </div>
            )}

            {redactedOutput && (
              <div className="space-y-1">
                <div className="text-xs font-semibold text-[var(--text-secondary)]">
                  Redacted Export Output ({redactedCount} item(s) scrubbed)
                </div>
                <pre className="overflow-x-auto rounded border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-2 font-mono text-xs">
                  {redactedOutput}
                </pre>
              </div>
            )}
          </div>
        )}

        {tab === "honeytokens" && (
          <div className="space-y-3">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-4">
              <input
                type="text"
                value={htLabel}
                onChange={(e) => setHtLabel(e.target.value)}
                placeholder="Canary label"
                className="rounded border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-2 py-1 text-xs"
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
                value={htPlacement}
                onChange={(e) => setHtPlacement(e.target.value)}
                placeholder="Placement (e.g. .env)"
                className="rounded border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-2 py-1 text-xs"
              />
              <button
                type="button"
                onClick={() => void mintHoneytoken()}
                className="rounded bg-[var(--accent)] px-3 py-1 text-xs font-medium text-white hover:opacity-90"
              >
                Mint Canary
              </button>
            </div>
            {htKind === "oast" && (
              <input
                type="text"
                value={htOast}
                onChange={(e) => setHtOast(e.target.value)}
                placeholder="Local OAST catcher base URL"
                className="w-full rounded border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-2 py-1 font-mono text-xs"
              />
            )}
            <div className="space-y-2">
              {honeytokens.length === 0 ? (
                <div className="rounded border border-dashed border-[var(--border-subtle)] p-4 text-center text-xs text-[var(--text-muted)]">
                  Mint zero-false-positive honeytokens to detect credential scraping or prove AI
                  prompt-injection exfiltration deterministically.
                </div>
              ) : (
                honeytokens.map((ht) => (
                  <div
                    key={ht.id}
                    className="rounded border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-2.5 text-xs"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-semibold">{ht.label}</span>
                      <RuneBadge variant="accent">{ht.kind}</RuneBadge>
                    </div>
                    <div className="mt-1 font-mono text-[11px] text-[var(--accent)]">
                      {ht.decoy_value}
                    </div>
                    <div className="mt-1 text-[11px] text-[var(--text-muted)]">
                      Placement: {ht.placement} · Triggers: {ht.trigger_count}
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        )}

        {tab === "remediation" && (
          <div className="space-y-3">
            <div className="flex items-center gap-2">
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
                onClick={() => void lookupRemediation()}
                className="rounded bg-[var(--accent)] px-3 py-1 text-xs font-medium text-white hover:opacity-90"
              >
                Lookup Remediation
              </button>
            </div>
            {remediation && (
              <div className="space-y-2 rounded border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-3 text-xs">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="font-semibold">{remediation.vuln_class}</span>
                  {remediation.standard_refs.map((ref) => (
                    <RuneBadge key={ref} variant="neutral">
                      {ref}
                    </RuneBadge>
                  ))}
                </div>
                <p className="text-[var(--text-secondary)]">{remediation.remediation}</p>
                <div className="rounded bg-[var(--bg-canvas)] p-2 text-[11px] text-[var(--text-muted)]">
                  <strong>Verification Step:</strong> {remediation.verification_step}
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
