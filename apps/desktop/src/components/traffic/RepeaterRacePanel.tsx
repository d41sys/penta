import { type LastByteRaceReport, summarizeRace } from "../../lib/repeaterRace";
import { CloseIcon } from "../PentaIcons";
import { RuneBadge } from "../RunePrimitives";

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
        <button
          type="button"
          className="wb-term-icon-btn"
          aria-label="Close race results"
          title="Close race results"
          onClick={onClose}
        >
          <CloseIcon size={12} />
        </button>
      </div>
      <div style={{ flex: 1, minHeight: 0, overflow: "auto" }}>
        <table className="wb-table">
          <thead>
            <tr>
              <th>#</th>
              <th>Status</th>
              <th>Length</th>
              <th>ms</th>
              <th>Traffic</th>
              <th>Error</th>
            </tr>
          </thead>
          <tbody>
            {report.outcomes.map((o) => (
              <tr key={o.index}>
                <td className="mono">{o.index + 1}</td>
                <td>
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
                </td>
                <td className="mono">{o.bodyLen}</td>
                <td className="mono">{o.responseMs}</td>
                <td className="mono">{o.trafficId === null ? "—" : `#${o.trafficId}`}</td>
                <td>{o.error ?? ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
