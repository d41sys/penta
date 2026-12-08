import { useId, useState } from "react";
import {
  exampleSnapshot,
  MAX_SNAPSHOT_BYTES,
  type ReportRow,
  reviewSnapshot,
} from "../lib/postureReview";
import { RuneBadge } from "./RunePrimitives";

const PAGE_SIZE = 30;

export function PostureReviewPane() {
  const inputId = useId();
  const [text, setText] = useState("");
  const [rows, setRows] = useState<ReportRow[] | null>(null);
  const [error, setError] = useState("");
  const [reading, setReading] = useState(false);
  const [page, setPage] = useState(0);

  function replace(value: string) {
    setText(value);
    setRows(null);
    setError("");
    setPage(0);
  }

  async function load(file: File) {
    replace("");
    if (file.size > MAX_SNAPSHOT_BYTES) {
      setError("The snapshot exceeds 256 KiB.");
      return;
    }
    setReading(true);
    try {
      setText(await file.text());
    } catch {
      setError("Could not read the selected file.");
    } finally {
      setReading(false);
    }
  }

  function assess() {
    setError("");
    setRows(null);
    setPage(0);
    try {
      setRows(reviewSnapshot(text));
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Unable to review this snapshot.");
    }
  }

  return (
    <section className="wb-stack" aria-label="Posture Review">
      <h2 className="wb-card-title">Review a policy and evidence snapshot</h2>
      <p className="wb-subtext">
        Compare identity policy, access decisions, PostgreSQL posture, sensitive field names and API
        inventory. Use normalized metadata only, never credentials, field values or raw request
        bodies. Nothing is sent to a target or saved. Missing evidence is not a pass.
      </p>
      <div className="wb-row-wrap">
        <label>
          Import JSON (up to 256 KiB){" "}
          <input
            type="file"
            accept=".json,application/json"
            disabled={reading}
            onChange={(event) => {
              const file = event.currentTarget.files?.[0];
              event.currentTarget.value = "";
              if (file) void load(file);
            }}
          />
        </label>
        <button
          type="button"
          className="wb-btn"
          disabled={reading}
          onClick={() => replace(exampleSnapshot())}
        >
          Load example
        </button>
      </div>
      <label htmlFor={inputId}>Snapshot JSON</label>
      <textarea
        id={inputId}
        className="wb-input mono"
        rows={8}
        spellCheck={false}
        autoCapitalize="off"
        autoComplete="off"
        disabled={reading}
        placeholder="Paste your snapshot, import a file, or load the example to see the format."
        value={text}
        onChange={(event) => replace(event.target.value)}
      />
      <div className="wb-row-wrap">
        <button
          className="wb-btn wb-btn-primary"
          type="button"
          disabled={reading || !text.trim()}
          onClick={assess}
        >
          Review snapshot
        </button>
        <button
          className="wb-btn"
          type="button"
          disabled={reading || (!text && !error)}
          onClick={() => replace("")}
        >
          Clear
        </button>
      </div>
      {error && <p role="alert">{error}</p>}
      {rows && (
        <div className="wb-stack">
          <p role="status">
            {rows.filter((row) => row.status === "fail").length} failed ·{" "}
            {rows.filter((row) => row.status === "pass").length} passed ·{" "}
            {rows.filter((row) => row.status === "not assessed").length} not assessed
          </p>
          {rows.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE).map((row) => (
            <div className="pro-card wb-card-pad" key={row.id}>
              <div className="wb-row-wrap">
                <RuneBadge
                  variant={
                    row.status === "fail" ? "danger" : row.status === "pass" ? "ok" : "neutral"
                  }
                >
                  {row.status}
                </RuneBadge>
                <strong>{row.control}</strong>
              </div>
              <p className="wb-subtext">
                {row.area} · {row.evidence}
              </p>
            </div>
          ))}
          {rows.length > PAGE_SIZE && (
            <div className="wb-row-wrap">
              <button
                type="button"
                className="wb-btn"
                disabled={page === 0}
                onClick={() => setPage(page - 1)}
              >
                Previous
              </button>
              <span>
                Page {page + 1} of {Math.ceil(rows.length / PAGE_SIZE)}
              </span>
              <button
                type="button"
                className="wb-btn"
                disabled={(page + 1) * PAGE_SIZE >= rows.length}
                onClick={() => setPage(page + 1)}
              >
                Next
              </button>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
