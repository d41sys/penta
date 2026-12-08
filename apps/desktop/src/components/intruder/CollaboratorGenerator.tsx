import { useEffect, useId, useState } from "react";
import {
  type CollaboratorPayloadFormat,
  type CollaboratorStatus,
  collaboratorPayloadLines,
  generatePayloadBatches,
  MAX_REMEMBERED_PAYLOADS,
} from "../../lib/collaborator";
import { invokeNative } from "../../lib/ipc";
import { NumField, TextField } from "./fields";

/**
 * "Collaborator payloads": fresh callback identifiers as list items, so each request carries its
 * own identifier and out-of-band hits map back to it. Desktop app only.
 */
export function CollaboratorGenerator({ onAdd }: { onAdd: (lines: string[]) => void }) {
  const radioName = useId();
  const [status, setStatus] = useState<CollaboratorStatus | null>(null);
  const [count, setCount] = useState(10);
  const [format, setFormat] = useState<CollaboratorPayloadFormat>("url");
  const [prefix, setPrefix] = useState("");
  const [suffix, setSuffix] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    void invokeNative<CollaboratorStatus>("collaborator_status")
      .then((next) => {
        if (active && next) setStatus(next);
      })
      .catch((err) => {
        if (active) setMessage(`Collaborator status failed: ${String(err)}`);
      });
    return () => {
      active = false;
    };
  }, []);

  const zone = status?.settings.dns_zone ?? "";
  const effectiveFormat: CollaboratorPayloadFormat = zone ? format : "url";
  const catcherHint =
    effectiveFormat === "dns"
      ? status?.dns
        ? null
        : "The DNS catcher is stopped; start it in Collaborator to record lookups."
      : status?.running
        ? null
        : "The HTTP listener is stopped; start it in Collaborator to record hits.";

  const generate = async () => {
    setBusy(true);
    setMessage(null);
    try {
      const payloads = await generatePayloadBatches(count);
      if (!payloads) {
        setMessage("Collaborator payloads need the desktop app.");
        return;
      }
      const lines = collaboratorPayloadLines(payloads, effectiveFormat, prefix, suffix);
      if (lines.length === 0) {
        setMessage("No DNS hosts: configure a zone in Collaborator first.");
        return;
      }
      onAdd(lines);
      setMessage(`Added ${lines.length} payload(s)`);
    } catch (err) {
      setMessage(`Could not generate payloads: ${String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="wb-stack" style={{ gap: 4 }}>
      <div className="wb-row-wrap" style={{ alignItems: "flex-end" }}>
        <NumField
          label="Collaborator payloads"
          value={count}
          min={1}
          max={MAX_REMEMBERED_PAYLOADS}
          onChange={(value) =>
            setCount(Math.min(Math.max(Math.floor(value) || 1, 1), MAX_REMEMBERED_PAYLOADS))
          }
        />
        <div className="wb-field">
          Format
          <div className="wb-row-wrap" role="radiogroup" aria-label="Collaborator payload format">
            <label className="wb-row-wrap" style={{ fontSize: "var(--text-xs)" }}>
              <input
                type="radio"
                name={radioName}
                checked={effectiveFormat === "url"}
                onChange={() => setFormat("url")}
              />
              URL
            </label>
            <label
              className="wb-row-wrap"
              style={{ fontSize: "var(--text-xs)" }}
              title={zone ? `<identifier>.${zone}` : "Configure a DNS zone in Collaborator first"}
            >
              <input
                type="radio"
                name={radioName}
                disabled={!zone}
                checked={effectiveFormat === "dns"}
                onChange={() => setFormat("dns")}
              />
              DNS host
            </label>
          </div>
        </div>
        <TextField
          label="Prefix"
          value={prefix}
          width={110}
          placeholder="nslookup "
          onChange={setPrefix}
        />
        <TextField label="Suffix" value={suffix} width={90} onChange={setSuffix} />
        <button
          type="button"
          className="wb-btn wb-btn-xs"
          disabled={busy}
          onClick={() => void generate()}
        >
          Generate
        </button>
      </div>
      <span className="wb-muted" style={{ fontSize: "var(--text-xs)" }}>
        {message ??
          catcherHint ??
          (zone
            ? "Each request gets its own identifier; the OAST column in Results counts its hits."
            : "DNS hosts need a zone configured in Collaborator's DNS catcher.")}
      </span>
    </div>
  );
}
