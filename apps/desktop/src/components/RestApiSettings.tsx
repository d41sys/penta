import { useEffect, useState } from "react";
import { invokeNative } from "../lib/ipc";
import { RuneBadge, RuneCallout, RuneSwitch } from "./RunePrimitives";

interface RestApiStatus {
  enabled: boolean;
  running: boolean;
  port: number;
  address: string | null;
  hasKey: boolean;
  header: string;
}

interface RestApiUpdate {
  status: RestApiStatus;
  apiKey: string | null;
}

/** Settings block for the opt-in loopback REST API. */
export function RestApiSettings({
  onStatus,
}: {
  onStatus: (text: string, tone?: "ok" | "warn" | "danger" | "info") => void;
}) {
  const [status, setStatus] = useState<RestApiStatus | null>(null);
  const [port, setPort] = useState("8790");
  const [newKey, setNewKey] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    void invokeNative<RestApiStatus>("get_rest_api_status").then((next) => {
      if (!next) return;
      setStatus(next);
      setPort(String(next.port));
    });
  }, []);

  const apply = async (command: string, args?: Record<string, unknown>) => {
    setBusy(true);
    try {
      const update = await invokeNative<RestApiUpdate>(command, args);
      if (!update) {
        onStatus("The REST API runs inside Penta.app.", "info");
        return;
      }
      setStatus(update.status);
      setPort(String(update.status.port));
      if (update.apiKey) setNewKey(update.apiKey);
    } catch (err) {
      onStatus(`REST API: ${String(err)}`, "danger");
    } finally {
      setBusy(false);
    }
  };

  const portNumber = Number(port);
  const portValid = Number.isInteger(portNumber) && portNumber >= 1024 && portNumber <= 65535;
  const header = status?.header ?? "X-Penta-Api-Key";
  const base = status?.address ?? `http://127.0.0.1:${port}`;

  return (
    <div className="pro-card">
      <div className="pro-row">
        <div className="pro-row-meta">
          <span className="pro-row-label">Listen for requests</span>
          <span className="pro-row-hint">
            Off by default. Listens on 127.0.0.1 only; every request needs the key in the{" "}
            <code>{header}</code> header.
          </span>
        </div>
        <div className="wb-toolbar-group">
          {status?.running && <RuneBadge variant="ok">Listening on {status.address}</RuneBadge>}
          <RuneSwitch
            checked={status?.enabled ?? false}
            ariaLabel="Enable REST API"
            onToggle={() => {
              if (busy || !portValid) return;
              void apply("set_rest_api_enabled", { enabled: !status?.enabled, port: portNumber });
            }}
          />
        </div>
      </div>
      <div className="pro-row">
        <div className="pro-row-meta">
          <label htmlFor="penta-rest-api-port" className="pro-row-label">
            Port
          </label>
          <span className="pro-row-hint">1024–65535. Changing it restarts a running API.</span>
        </div>
        <div className="wb-toolbar-group">
          <input
            id="penta-rest-api-port"
            className="wb-input mono"
            inputMode="numeric"
            style={{ width: 90 }}
            value={port}
            aria-invalid={!portValid}
            onChange={(e) => setPort(e.target.value.trim())}
          />
          <button
            type="button"
            className="wb-btn wb-btn-xs"
            disabled={busy || !portValid || !status?.enabled || portNumber === status.port}
            onClick={() => void apply("set_rest_api_enabled", { enabled: true, port: portNumber })}
          >
            Apply
          </button>
        </div>
      </div>
      <div className="pro-row">
        <div className="pro-row-meta">
          <span className="pro-row-label">API key</span>
          <span className="pro-row-hint">
            {status?.hasKey
              ? "Penta keeps only a hash. Regenerating stops the old key at once."
              : "A key is generated the first time you enable the API."}
          </span>
        </div>
        <button
          type="button"
          className="wb-btn wb-btn-xs"
          disabled={busy || !status?.hasKey}
          onClick={() => void apply("regenerate_rest_api_key")}
        >
          Regenerate key
        </button>
      </div>
      {newKey && (
        <RuneCallout
          tone="warn"
          description={
            <span>
              Copy this key now; it is not shown again.{" "}
              <code className="mono" style={{ userSelect: "all", wordBreak: "break-all" }}>
                {newKey}
              </code>{" "}
              <button
                type="button"
                className="wb-btn wb-btn-xs"
                onClick={() => void navigator.clipboard?.writeText(newKey)}
              >
                Copy
              </button>
            </span>
          }
          onDismiss={() => setNewKey(null)}
        />
      )}
      <div className="pro-row">
        <span className="pro-row-hint mono" style={{ whiteSpace: "pre-wrap" }}>
          {`GET  ${base}/v1/history?host=&offset=0&limit=50
GET  ${base}/v1/scope       PUT {"allow":[],"deny":[],"allow_loopback_lab":false}
POST ${base}/v1/scans       body: scan task spec (as in Scans)
GET  ${base}/v1/scans/{id}
GET  ${base}/v1/issues`}
        </span>
      </div>
    </div>
  );
}
