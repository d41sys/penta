import type { IssueTypeGroup } from "../../lib/issues";
import { triageLabel } from "../../lib/issues";
import { RuneBadge } from "../RunePrimitives";

interface Props {
  group: IssueTypeGroup;
  checked: ReadonlySet<string>;
  selectedId: string | null;
  onToggle: (ids: string[], on: boolean) => void;
  onSelect: (id: string) => void;
  onHover: (id: string | null) => void;
  rowRef: (id: string, node: HTMLTableRowElement | null) => void;
}

const SEVERITY_DOT: Record<string, string> = {
  critical: "wb-dot err",
  high: "wb-dot high",
  medium: "wb-dot warn",
};

/** Rows of one issue type: a type header, then a sub-header per host and path, then its
 * issues. Header checkboxes select every issue beneath them. */
export function IssueGroupRows({
  group,
  checked,
  selectedId,
  onToggle,
  onSelect,
  onHover,
  rowRef,
}: Props) {
  const groupIds = group.issues.map((i) => i.id);
  return (
    <>
      <tr className="wb-group-row">
        <td>
          <input
            type="checkbox"
            aria-label={`Select all ${group.type} issues`}
            checked={groupIds.every((id) => checked.has(id))}
            onChange={(e) => onToggle(groupIds, e.target.checked)}
          />
        </td>
        <td colSpan={3} style={{ fontWeight: 600 }}>
          <span className="mono">{group.type}</span>{" "}
          <span className="wb-muted">({group.issues.length})</span>
        </td>
      </tr>
      {group.locations.map((location) => {
        const locationIds = location.issues.map((i) => i.id);
        return [
          <tr key={`${location.host}${location.path}`}>
            <td style={{ paddingLeft: 16 }}>
              <input
                type="checkbox"
                aria-label={`Select issues at ${location.host}${location.path}`}
                checked={locationIds.every((id) => checked.has(id))}
                onChange={(e) => onToggle(locationIds, e.target.checked)}
              />
            </td>
            <td
              colSpan={3}
              className="mono wb-muted"
              style={{ fontSize: "var(--text-xs)", paddingLeft: 16 }}
            >
              {location.host}
              {location.path}
            </td>
          </tr>,
          ...location.issues.map((issue) => (
            <tr
              key={issue.id}
              ref={(node) => rowRef(issue.id, node)}
              className={selectedId === issue.id ? "selected" : ""}
              onMouseEnter={() => onHover(issue.id)}
              onClick={() => onSelect(issue.id)}
            >
              <td style={{ paddingLeft: 28 }}>
                <input
                  type="checkbox"
                  aria-label={`Select ${issue.title}`}
                  checked={checked.has(issue.id)}
                  onClick={(e) => e.stopPropagation()}
                  onChange={(e) => onToggle([issue.id], e.target.checked)}
                />
              </td>
              <td style={{ whiteSpace: "nowrap" }}>
                <span
                  style={{ display: "inline-flex", alignItems: "center", gap: "var(--space-xs)" }}
                >
                  <span className={SEVERITY_DOT[issue.severity] ?? "wb-dot accent"} />
                  {issue.severity}
                </span>
              </td>
              <td style={{ fontWeight: 500 }}>{issue.title}</td>
              <td style={{ whiteSpace: "nowrap" }}>
                <RuneBadge
                  variant={
                    issue.triage_state === "fixed"
                      ? "ok"
                      : issue.triage_state === "confirmed"
                        ? "danger"
                        : issue.triage_state === "false_positive"
                          ? "subtle"
                          : "neutral"
                  }
                >
                  {triageLabel(issue.triage_state)}
                </RuneBadge>
              </td>
            </tr>
          )),
        ];
      })}
    </>
  );
}
