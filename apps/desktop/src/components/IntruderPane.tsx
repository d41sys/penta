import { useEffect, useState } from "react";
import { invokeNative } from "../lib/ipc";
import type { IntruderRunItem } from "../lib/types";
import { PlayIcon } from "./PentaIcons";
import { ProSelect } from "./ProSelect";
import { RuneBadge, RuneCallout } from "./RunePrimitives";

interface Props {
  defaultTargetUrl: string;
  seed?: { method: string; url: string } | null;
  onConsumeSeed?: () => void;
  onRefreshTraffic?: () => void;
}

const DEFAULT_MAX_REQUESTS = 25;
const MIN_MAX_REQUESTS = 1;
const MAX_MAX_REQUESTS = 200;

export function clampMaxRequests(raw: number | string): number {
  if (typeof raw === "string" && raw.trim() === "") {
    return DEFAULT_MAX_REQUESTS;
  }
  const num = typeof raw === "number" ? raw : Number(raw);
  if (!Number.isFinite(num)) {
    return DEFAULT_MAX_REQUESTS;
  }
  const intVal = Math.trunc(num);
  if (intVal < MIN_MAX_REQUESTS) {
    return MIN_MAX_REQUESTS;
  }
  if (intVal > MAX_MAX_REQUESTS) {
    return MAX_MAX_REQUESTS;
  }
  return intVal;
}

export function applyIntruderPayload(template: string, payload: string): string {
  return template.replace(/§[^§]*§/, () => payload);
}

const DEFAULT_PRESETS: Record<string, string[]> = {
  numeric_1_20: Array.from({ length: 20 }, (_, i) => String(i + 1)),
  http_methods: ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"],
  common_api_paths: [
    "health",
    "status",
    "metrics",
    "version",
    "openapi.json",
    "swagger.json",
    "graphql",
    "robots.txt",
    "api/v1",
  ],
  content_types: ["application/json", "application/x-www-form-urlencoded", "text/plain"],
};

export function IntruderPane({ defaultTargetUrl, seed, onConsumeSeed, onRefreshTraffic }: Props) {
  const [method, setMethod] = useState("GET");
  const [urlTemplate, setUrlTemplate] = useState(`${defaultTargetUrl}/api/invoices/§101§`);
  const [bodyTemplate, setBodyTemplate] = useState("");
  const [mode, setMode] = useState<"sniper" | "pitchfork">("sniper");
  const [presets, setPresets] = useState<Record<string, string[]>>(DEFAULT_PRESETS);
  const [selectedPreset, setSelectedPreset] = useState("numeric_1_20");
  const [payloadText, setPayloadText] = useState("101\n102\n103\n104\n105");
  const [maxRequests, setMaxRequests] = useState(25);
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<IntruderRunItem | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    void (async () => {
      try {
        const loaded = await invokeNative<Record<string, string[]>>("list_intruder_presets_cmd");
        if (active && loaded) {
          setPresets(loaded);
        }
      } catch (err) {
        if (active) {
          setNotice(`Failed to load Intruder presets: ${String(err)}`);
        }
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!seed) {
      return;
    }
    setMethod(seed.method);
    setUrlTemplate(seed.url.includes("§") ? seed.url : `${seed.url}§1§`);
    onConsumeSeed?.();
  }, [seed, onConsumeSeed]);

  const handleApplyPreset = (key: string) => {
    setSelectedPreset(key);
    const list = presets[key];
    if (list) {
      setPayloadText(list.join("\n"));
    }
  };

  const handleRun = async () => {
    const payloads = payloadText
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (payloads.length === 0) {
      setNotice("Enter at least one payload line.");
      return;
    }
    const safeMaxRequests = clampMaxRequests(maxRequests);
    setMaxRequests(safeMaxRequests);
    setRunning(true);
    setNotice(null);
    try {
      const res = await invokeNative<IntruderRunItem>("run_intruder_cmd", {
        config: {
          method,
          url_template: urlTemplate,
          headers: {},
          body_template: bodyTemplate,
          mode,
          payload_lists: [payloads],
          max_requests: safeMaxRequests,
        },
      });
      if (res) {
        setResult(res);
        onRefreshTraffic?.();
      } else {
        // Preview mode simulation for browser QA
        const rows = payloads.slice(0, safeMaxRequests).map((p, idx) => ({
          index: idx + 1,
          payloads: [p],
          url: applyIntruderPayload(urlTemplate, p),
          status_code: idx === 1 ? 403 : 200,
          response_bytes: idx === 1 ? 64 : 248,
          duration_ms: 14 + idx * 3,
          traffic_id: idx + 1,
          anomaly: idx === 1,
          error: null,
        }));
        setResult({
          total_sent: rows.length,
          baseline_status: 200,
          baseline_bytes: 248,
          rows,
        });
      }
    } catch (err) {
      setNotice(`Intruder run failed: ${String(err)}`);
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <div className="wb-toolbar-group" style={{ flex: 1 }}>
          <ProSelect
            ariaLabel="Intruder HTTP method"
            value={method}
            options={["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"].map((m) => ({
              value: m,
              label: m,
            }))}
            onChange={setMethod}
          />
          <input
            aria-label="Intruder URL template"
            className="wb-input mono"
            style={{ flex: 1, minWidth: 260 }}
            value={urlTemplate}
            onChange={(e) => setUrlTemplate(e.target.value)}
            placeholder="http://127.0.0.1:3000/api/invoices/§101§"
          />
          <ProSelect
            ariaLabel="Intruder attack mode"
            value={mode}
            options={[
              { value: "sniper", label: "Sniper" },
              { value: "pitchfork", label: "Pitchfork" },
            ]}
            onChange={(v) => setMode(v as "sniper" | "pitchfork")}
          />
          <button
            type="button"
            className="wb-btn wb-btn-primary"
            disabled={running}
            onClick={() => void handleRun()}
          >
            <PlayIcon size={13} />
            {running ? "Running..." : "Run Intruder"}
          </button>
        </div>
      </div>

      {notice && (
        <div style={{ padding: "var(--space-xs) var(--space-md) 0" }}>
          <RuneCallout tone="warn" description={notice} onDismiss={() => setNotice(null)} />
        </div>
      )}

      <div
        style={{
          padding: "var(--space-sm) var(--space-md)",
          borderBottom: "1px solid var(--border-subtle)",
          display: "grid",
          gridTemplateColumns: "1fr 1fr",
          gap: "var(--space-sm)",
        }}
      >
        <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}>
          <div className="wb-toolbar-group" style={{ justifyContent: "space-between" }}>
            <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
              Payloads (one per line, replaces §marker§)
            </span>
            <ProSelect
              ariaLabel="Payload preset"
              value={selectedPreset}
              options={Object.keys(presets).map((k) => ({ value: k, label: k }))}
              onChange={handleApplyPreset}
            />
          </div>
          <textarea
            aria-label="Intruder payload list"
            className="wb-textarea mono"
            rows={4}
            value={payloadText}
            onChange={(e) => setPayloadText(e.target.value)}
          />
        </div>
        <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}>
          <div className="wb-toolbar-group" style={{ justifyContent: "space-between" }}>
            <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
              Optional body template (scope &amp; Noise Governor enforced)
            </span>
            <input
              aria-label="Max requests cap"
              type="number"
              className="wb-input mono"
              style={{ width: 72 }}
              min={1}
              max={200}
              value={maxRequests}
              onChange={(e) => setMaxRequests(clampMaxRequests(e.target.value))}
            />
          </div>
          <textarea
            aria-label="Intruder body template"
            className="wb-textarea mono"
            rows={4}
            value={bodyTemplate}
            onChange={(e) => setBodyTemplate(e.target.value)}
            placeholder='{"id": §101§}'
          />
        </div>
      </div>

      {!result ? (
        <div className="wb-empty">
          <strong>Scope-gated batch replay ready</strong>
          <span>
            Wrap target positions in §markers§ and run authorized Sniper or Pitchfork sweeps paced
            by the Noise Governor.
          </span>
        </div>
      ) : (
        <div className="wb-scroll">
          <table className="wb-table">
            <thead>
              <tr>
                <th>#</th>
                <th>Payload</th>
                <th>URL</th>
                <th>Status</th>
                <th>Bytes</th>
                <th>Time</th>
                <th>Signal</th>
              </tr>
            </thead>
            <tbody>
              {result.rows.map((r) => (
                <tr key={r.index}>
                  <td className="mono">{r.index}</td>
                  <td className="mono" style={{ fontWeight: 600 }}>
                    {r.payloads.join(", ")}
                  </td>
                  <td className="mono" style={{ fontSize: "var(--text-xs)" }}>
                    {r.url}
                  </td>
                  <td className="mono">{r.status_code ?? "ERR"}</td>
                  <td className="mono">{r.response_bytes}</td>
                  <td className="mono">{r.duration_ms}ms</td>
                  <td>
                    {r.error ? (
                      <RuneBadge variant="danger">blocked</RuneBadge>
                    ) : r.anomaly ? (
                      <RuneBadge variant="warn">anomaly</RuneBadge>
                    ) : (
                      <RuneBadge variant="neutral">baseline</RuneBadge>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
