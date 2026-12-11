import { type LastByteRaceReport, summarizeRace } from "../../lib/repeaterRace";
import { CloseIcon } from "../PentaIcons";
import { RuneBadge } from "../RunePrimitives";
import {
  IconButton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeaderCell,
  TableRow,
} from "../ui";

/** Results of a last-byte race: summary line plus one row per released request. */
export function RepeaterRacePanel({
  report,
  onClose,
}: {
  report: LastByteRaceReport;
  onClose: () => void;
}) {
  return (
    <section
      aria-label="Race results"
      className="wb-pane"
      style={{
        flex: "0 1 auto",
        maxHeight: "45%",
        minHeight: 0,
        borderBottom: "1px solid var(--border-subtle)",
      }}
    >
      <div className="wb-pane-header">
        <div className="wb-toolbar-group" style={{ overflow: "hidden" }}>
          <span style={{ whiteSpace: "nowrap" }}>Race</span>
          <span
            className="mono"
            style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
          >
            {summarizeRace(report)}
          </span>
        </div>
        <IconButton
          icon={<CloseIcon size={12} />}
          aria-label="Close race results"
          onClick={onClose}
        />
      </div>
      <div style={{ flex: 1, minHeight: 0, overflow: "auto" }}>
        <Table>
          <TableHead>
            <TableRow>
              <TableHeaderCell>#</TableHeaderCell>
              <TableHeaderCell>Status</TableHeaderCell>
              <TableHeaderCell>Length</TableHeaderCell>
              <TableHeaderCell>ms</TableHeaderCell>
              <TableHeaderCell>Traffic</TableHeaderCell>
              <TableHeaderCell>Error</TableHeaderCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {report.outcomes.map((o) => (
              <TableRow key={o.index}>
                <TableCell className="mono">{o.index + 1}</TableCell>
                <TableCell>
                  {o.statusCode === null ? (
                    <RuneBadge variant="danger" mono>
                      failed
                    </RuneBadge>
                  ) : (
                    <RuneBadge
                      variant={
                        o.statusCode >= 500
                          ? "danger"
                          : o.statusCode >= 400
                            ? "warn"
                            : o.statusCode >= 300
                              ? "info"
                              : "ok"
                      }
                      mono
                    >
                      {o.statusCode}
                    </RuneBadge>
                  )}
                </TableCell>
                <TableCell className="mono">{o.bodyLen}</TableCell>
                <TableCell className="mono">{o.responseMs}</TableCell>
                <TableCell className="mono">
                  {o.trafficId === null ? "—" : `#${o.trafficId}`}
                </TableCell>
                <TableCell>{o.error ?? ""}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
    </section>
  );
}
