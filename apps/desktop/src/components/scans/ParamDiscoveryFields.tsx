import type { ScanTaskSpec } from "../../lib/scanTasks";
import { Check, LinesField, NumField } from "../intruder/fields";

type ParamOptions = ScanTaskSpec["params"];

const PLACES: Array<{ key: "query" | "headers" | "body"; label: string; help: string }> = [
  { key: "query", label: "Query string", help: "Names appended to the URL." },
  { key: "headers", label: "Headers", help: "Request headers the server may honour." },
  { key: "body", label: "Body", help: "Form or JSON names, for requests that carry such a body." },
];

export function ParamDiscoveryFields({
  params,
  selectedRequests,
  onChange,
}: {
  params: ParamOptions;
  selectedRequests: number;
  onChange: (patch: Partial<ParamOptions>) => void;
}) {
  return (
    <>
      <p className="wb-muted">
        {selectedRequests} request(s) selected. Penta adds batches of candidate names and keeps the
        ones that change the response (reflection, status or length). Every guess goes through the
        workspace scope and pacing.
      </p>
      <div className="wb-stack" style={{ gap: 2 }}>
        {PLACES.map((place) => (
          <Check
            key={place.key}
            label={
              <>
                {place.label} <span className="wb-muted">{place.help}</span>
              </>
            }
            checked={params[place.key]}
            onChange={(on) => onChange({ [place.key]: on })}
          />
        ))}
      </div>
      <LinesField
        label="Extra names to try (one per line, added to Penta's built-in list)"
        lines={params.extraWords}
        rows={4}
        onChange={(extraWords) => onChange({ extraWords })}
      />
      <div className="wb-row-wrap">
        <NumField
          label="Batch size"
          value={params.batchSize}
          min={1}
          max={128}
          onChange={(batchSize) => onChange({ batchSize })}
        />
        <NumField
          label="Max requests"
          value={params.maxRequests}
          min={1}
          max={20000}
          width={96}
          onChange={(maxRequests) => onChange({ maxRequests })}
        />
      </div>
    </>
  );
}
