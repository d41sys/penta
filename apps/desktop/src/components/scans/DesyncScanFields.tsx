import type { ScanTaskSpec } from "../../lib/scanTasks";
import { Check, NumField } from "../intruder/fields";
import { RuneBadge } from "../RunePrimitives";

type DesyncOptions = ScanTaskSpec["desync"];

const PROBES: Array<{ key: keyof Omit<DesyncOptions, "timeoutMs">; label: string; help: string }> =
  [
    {
      key: "probeClTe",
      label: "CL.TE",
      help: "Front-end uses Content-Length, back-end uses Transfer-Encoding.",
    },
    {
      key: "probeTeCl",
      label: "TE.CL",
      help: "Front-end uses Transfer-Encoding, back-end uses Content-Length.",
    },
    {
      key: "probeCl0",
      label: "CL.0",
      help: "Back-end ignores Content-Length and treats the body as the next request.",
    },
  ];

export function DesyncScanFields({
  desync,
  selectedRequests,
  onChange,
}: {
  desync: DesyncOptions;
  selectedRequests: number;
  onChange: (patch: Partial<DesyncOptions>) => void;
}) {
  return (
    <>
      <p className="wb-muted">
        {selectedRequests} request(s) selected. Each probe goes through the workspace scope;
        out-of-scope requests are never sent.
      </p>
      <NumField
        label="Timeout (ms)"
        value={desync.timeoutMs}
        min={1000}
        max={60000}
        width={96}
        onChange={(timeoutMs) => onChange({ timeoutMs })}
      />
      <div className="wb-stack" style={{ gap: 2 }}>
        {PROBES.map((probe) => (
          <Check
            key={probe.key}
            label={
              <>
                {probe.label} <span className="wb-muted">{probe.help}</span>
              </>
            }
            checked={desync[probe.key]}
            onChange={(on) => onChange({ [probe.key]: on })}
          />
        ))}
      </div>
      <div className="wb-row-wrap">
        <RuneBadge variant="warn">warning</RuneBadge>
        <span>
          Sends deliberately malformed requests. Against a shared front-end a positive probe can
          disturb other users' responses; run only on systems you are authorised to test.
        </span>
      </div>
    </>
  );
}
