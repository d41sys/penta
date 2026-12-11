import { useState } from "react";
import { MAX_BLUE_INCIDENT_BYTES, parseBlueIncidents } from "../lib/blueIncidents";
import { notify } from "../lib/notify";
import { RuneBadge } from "./RunePrimitives";
import {
  Button,
  FilePicker,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeaderCell,
  TableRow,
} from "./ui";

export function BlueIncidentsPane() {
  const [incidents, setIncidents] = useState<ReturnType<typeof parseBlueIncidents> | null>(null);
  const [reading, setReading] = useState(false);

  async function load(file: File) {
    setIncidents(null);
    if (file.size > MAX_BLUE_INCIDENT_BYTES) {
      notify("The incident file exceeds 2 MiB.", "error");
      return;
    }
    setReading(true);
    try {
      const text = await file.text().catch(() => {
        throw new Error("Could not read the selected incident file.");
      });
      setIncidents(parseBlueIncidents(text));
    } catch (reason) {
      notify(reason instanceof Error ? reason.message : "Unable to read Blue incidents.", "error");
    } finally {
      setReading(false);
    }
  }

  return (
    <section className="wb-stack" aria-label="Blue Incidents">
      <h2 className="wb-card-title">Review Blue incidents</h2>
      <p className="wb-subtext">
        Import a saved JSON response from the AutoBot Blue monitor’s <code>/incidents</code>{" "}
        endpoint. Incidents are investigation leads, not proof of compromise. Penta shows metadata
        only; it does not connect to the monitor or retain raw evidence or analysis text.
      </p>
      <div className="wb-row-wrap">
        <FilePicker
          accept=".json,application/json"
          disabled={reading}
          onFiles={([file]) => {
            if (file) void load(file);
          }}
        >
          {reading ? "Reading incidents…" : "Import incidents (up to 2 MiB)"}
        </FilePicker>
        {incidents && (
          <Button disabled={reading} onClick={() => setIncidents(null)}>
            Clear
          </Button>
        )}
      </div>
      {incidents && (
        <p className="wb-subtext" role="status">
          {incidents.length === 0
            ? "This file contains no incidents. That does not establish monitoring coverage."
            : `${incidents.length} ${incidents.length === 1 ? "incident" : "incidents"} loaded.`}
        </p>
      )}
      {!!incidents?.length && (
        <div className="wb-row-wrap" style={{ overflowX: "auto" }}>
          <Table aria-label="Imported Blue incidents">
            <TableHead>
              <TableRow>
                <TableHeaderCell>Severity</TableHeaderCell>
                <TableHeaderCell>Rule</TableHeaderCell>
                <TableHeaderCell>Event</TableHeaderCell>
                <TableHeaderCell>Analysis</TableHeaderCell>
                <TableHeaderCell>Incident ID</TableHeaderCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {incidents.map(({ id, severity, rule, event, analysis }) => (
                <TableRow key={id}>
                  <TableCell>
                    <RuneBadge
                      variant={
                        severity === "critical" || severity === "high"
                          ? "danger"
                          : severity === "medium"
                            ? "warn"
                            : "neutral"
                      }
                    >
                      {severity}
                    </RuneBadge>
                  </TableCell>
                  <TableCell style={{ overflowWrap: "anywhere" }}>{rule}</TableCell>
                  <TableCell>{event}</TableCell>
                  <TableCell>{analysis}</TableCell>
                  <TableCell className="mono">{id}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </section>
  );
}
