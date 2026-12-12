import { useState } from "react";
import {
  exampleSnapshot,
  MAX_SNAPSHOT_BYTES,
  type ReportRow,
  reviewSnapshot,
} from "../lib/postureReview";
import { RuneBadge } from "./RunePrimitives";
import { Button, Chip, Field, FilePicker, TextArea } from "./ui";

const PAGE_SIZE = 30;

const OUTCOMES = [
  { value: "all", label: "All" },
  { value: "fail", label: "Failed" },
  { value: "pass", label: "Passed" },
  { value: "not assessed", label: "Not assessed" },
] satisfies ReadonlyArray<{ value: "all" | ReportRow["status"]; label: string }>;

type Outcome = (typeof OUTCOMES)[number]["value"];

export function PostureReviewPane() {
  const [text, setText] = useState("");
  const [rows, setRows] = useState<ReportRow[] | null>(null);
  const [error, setError] = useState("");
  const [reading, setReading] = useState(false);
  const [page, setPage] = useState(0);
  const [outcome, setOutcome] = useState<Outcome>("all");
  const counts = { all: rows?.length ?? 0, fail: 0, pass: 0, "not assessed": 0 };
  if (rows) {
    for (const row of rows) counts[row.status]++;
  }
  const visibleRows = outcome === "all" ? rows : rows?.filter((row) => row.status === outcome);

  function replace(value: string) {
    setText(value);
    setRows(null);
    setError("");
    setOutcome("all");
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
    setOutcome("all");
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
        <FilePicker
          accept=".json,application/json"
          disabled={reading}
          onFiles={([file]) => {
            if (file) void load(file);
          }}
        >
          Import JSON (up to 256 KiB)
        </FilePicker>
        <Button disabled={reading} onClick={() => replace(exampleSnapshot())}>
          Load example
        </Button>
      </div>
      <Field label="Snapshot JSON">
        {(control) => (
          <TextArea
            {...control}
            rows={8}
            spellCheck={false}
            autoCapitalize="off"
            autoComplete="off"
            disabled={reading}
            placeholder="Paste your snapshot, import a file, or load the example to see the format."
            value={text}
            onChange={(event) => replace(event.target.value)}
          />
        )}
      </Field>
      <div className="wb-row-wrap">
        <Button variant="primary" disabled={reading || !text.trim()} onClick={assess}>
          Review snapshot
        </Button>
        <Button disabled={reading || (!text && !error)} onClick={() => replace("")}>
          Clear
        </Button>
      </div>
      {error && <p role="alert">{error}</p>}
      {visibleRows && (
        <section className="wb-stack" aria-label="Snapshot results">
          <fieldset className="wb-chip-bar" aria-label="Filter by outcome">
            {OUTCOMES.map(({ value, label }) => (
              <Chip
                key={value}
                variant="pill"
                pressed={outcome === value}
                onClick={() => {
                  setOutcome(value);
                  setPage(0);
                }}
              >
                {label} ({counts[value]})
              </Chip>
            ))}
          </fieldset>
          <p className="wb-subtext" role="status">
            {visibleRows.length === 0
              ? "No checks with this outcome."
              : `Showing ${page * PAGE_SIZE + 1}–${Math.min((page + 1) * PAGE_SIZE, visibleRows.length)} of ${visibleRows.length} checks.`}
          </p>
          {visibleRows.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE).map((row) => (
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
          {visibleRows.length > PAGE_SIZE && (
            <div className="wb-row-wrap">
              <Button disabled={page === 0} onClick={() => setPage(page - 1)}>
                Previous
              </Button>
              <span>
                Page {page + 1} of {Math.ceil(visibleRows.length / PAGE_SIZE)}
              </span>
              <Button
                disabled={(page + 1) * PAGE_SIZE >= visibleRows.length}
                onClick={() => setPage(page + 1)}
              >
                Next
              </Button>
            </div>
          )}
        </section>
      )}
    </section>
  );
}
