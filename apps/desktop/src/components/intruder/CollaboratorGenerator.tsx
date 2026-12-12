import { useEffect, useState } from "react";
import {
  type CollaboratorPayloadFormat,
  type CollaboratorStatus,
  collaboratorPayloadLines,
  generatePayloadBatches,
  MAX_REMEMBERED_PAYLOADS,
} from "../../lib/collaborator";
import { invokeNative } from "../../lib/ipc";
import { notify } from "../../lib/notify";
import { Button, RadioGroup } from "../ui";
import { NumField, TextField } from "./fields";

/**
 * "Collaborator payloads": fresh callback identifiers as list items, so each request carries its
 * own identifier and out-of-band hits map back to it. Desktop app only.
 */
export function CollaboratorGenerator({ onAdd }: { onAdd: (lines: string[]) => void }) {
  const [status, setStatus] = useState<CollaboratorStatus | null>(null);
  const [count, setCount] = useState(10);
  const [format, setFormat] = useState<CollaboratorPayloadFormat>("url");
  const [prefix, setPrefix] = useState("");
  const [suffix, setSuffix] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let active = true;
    void invokeNative<CollaboratorStatus>("collaborator_status")
      .then((next) => {
        if (active && next) setStatus(next);
      })
      .catch((err) => {
        if (active) notify(`Collaborator status failed: ${String(err)}`, "error");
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
    try {
      const payloads = await generatePayloadBatches(count);
      if (!payloads) {
        notify("Collaborator payloads need the desktop app.", "error");
        return;
      }
      const lines = collaboratorPayloadLines(payloads, effectiveFormat, prefix, suffix);
      if (lines.length === 0) {
        notify("No DNS hosts: configure a zone in Collaborator first.", "error");
        return;
      }
      onAdd(lines);
      notify(`Added ${lines.length} payload(s)`);
    } catch (err) {
      notify(`Could not generate payloads: ${String(err)}`, "error");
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
          <span className="wb-field-label">Format</span>
          <RadioGroup
            label="Collaborator payload format"
            value={effectiveFormat}
            options={[
              { value: "url", label: "URL" },
              {
                value: "dns",
                label: (
                  <span
                    title={
                      zone ? `<identifier>.${zone}` : "Configure a DNS zone in Collaborator first"
                    }
                  >
                    DNS host
                  </span>
                ),
                disabled: !zone,
              },
            ]}
            onChange={setFormat}
          />
        </div>
        <TextField
          label="Prefix"
          value={prefix}
          width={110}
          placeholder="nslookup "
          onChange={setPrefix}
        />
        <TextField label="Suffix" value={suffix} width={90} onChange={setSuffix} />
        <Button size="sm" disabled={busy} onClick={() => void generate()}>
          Generate
        </Button>
      </div>
      <span className="wb-muted" style={{ fontSize: "var(--text-xs)" }}>
        {catcherHint ??
          (zone
            ? "Each request gets its own identifier; the OAST column in Results counts its hits."
            : "DNS hosts need a zone configured in Collaborator's DNS catcher.")}
      </span>
    </div>
  );
}
