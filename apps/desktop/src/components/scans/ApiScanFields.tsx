import { useState } from "react";
import { API_SPEC_EXTENSIONS, apiSpecFileProblem, type ScanTaskSpec } from "../../lib/scanTasks";
import { Check } from "../intruder/fields";
import { RuneBadge } from "../RunePrimitives";
import { Field, FilePicker, TextArea, TextInput } from "../ui";

type ApiOptions = ScanTaskSpec["api"];

export function ApiScanFields({
  api,
  selectedRequests,
  headersText,
  headersError,
  onChange,
  onHeadersText,
}: {
  api: ApiOptions;
  selectedRequests: number;
  headersText: string;
  headersError: string | null;
  onChange: (patch: Partial<ApiOptions>) => void;
  onHeadersText: (text: string) => void;
}) {
  const [fileError, setFileError] = useState<string | null>(null);
  const [loadedName, setLoadedName] = useState<string | null>(null);

  const load = async (file: File) => {
    const problem = apiSpecFileProblem(file);
    setFileError(problem);
    if (problem) return;
    try {
      onChange({ spec: await file.text() });
      setLoadedName(file.name);
    } catch (err) {
      setFileError(`Could not read ${file.name}: ${String(err)}`);
    }
  };

  return (
    <>
      <Field label="API definition (OpenAPI / Swagger JSON or YAML, or a GraphQL schema)">
        {(control) => (
          <TextArea
            {...control}
            className="mono"
            rows={8}
            spellCheck={false}
            value={api.spec}
            placeholder="openapi: 3.0.0"
            onChange={(e) => {
              setLoadedName(null);
              onChange({ spec: e.target.value });
            }}
          />
        )}
      </Field>
      <div className="wb-row-wrap">
        <FilePicker
          size="sm"
          accept={API_SPEC_EXTENSIONS.join(",")}
          onFiles={([file]) => {
            if (file) void load(file);
          }}
        >
          Load file (up to 2 MiB)
        </FilePicker>
        {loadedName && <span className="wb-muted">Loaded {loadedName}</span>}
      </div>
      {fileError && (
        <div className="wb-row-wrap" role="alert">
          <RuneBadge variant="danger">error</RuneBadge>
          <span>{fileError}</span>
        </div>
      )}
      <p className="wb-muted">
        {selectedRequests > 0
          ? `${selectedRequests} selected request(s) are scanned along with the definition's endpoints.`
          : "Leave the definition empty only if you send requests here from History."}
      </p>
      <Field label="Base URL">
        {(control) => (
          <TextInput
            {...control}
            mono
            value={api.baseUrl}
            placeholder="https://api.example.test (empty = the servers listed in the definition)"
            onChange={(e) => onChange({ baseUrl: e.target.value })}
          />
        )}
      </Field>
      <Field
        label={`Extra headers for definition requests (one "Name: value" per line)`}
        error={headersError}
      >
        {(control) => (
          <TextArea
            {...control}
            className="mono"
            rows={3}
            spellCheck={false}
            value={headersText}
            placeholder="Authorization: Bearer …"
            onChange={(e) => onHeadersText(e.target.value)}
          />
        )}
      </Field>
      <div className="wb-stack" style={{ gap: 2 }}>
        <Check
          label="Probe CORS with a foreign Origin"
          checked={api.probeCors}
          onChange={(probeCors) => onChange({ probeCors })}
        />
        <Check
          label="Probe GraphQL introspection"
          checked={api.probeGraphql}
          onChange={(probeGraphql) => onChange({ probeGraphql })}
        />
        <Check
          label="Also send POST, PUT, PATCH and DELETE endpoints"
          checked={api.includeUnsafeMethods}
          onChange={(includeUnsafeMethods) => onChange({ includeUnsafeMethods })}
        />
        <div className="wb-row-wrap" style={{ paddingLeft: 20 }}>
          <RuneBadge variant="warn">warning</RuneBadge>
          <span className={api.includeUnsafeMethods ? undefined : "wb-muted"}>
            This sends state-changing requests with sample bodies to the live target. They can
            create, change or delete real data. Off: only GET, HEAD and OPTIONS endpoints are sent,
            the rest are listed in the log as skipped.
          </span>
        </div>
        <Check
          label="Also run the active audit on these endpoints"
          checked={api.activeAudit}
          onChange={(activeAudit) => onChange({ activeAudit })}
        />
      </div>
    </>
  );
}
