import { trafficMessage } from "../../lib/messageActions";
import type { EndpointFinding } from "../../lib/scanTasks";
import { useMessageActions } from "../MessageContextMenu";
import { RuneBadge } from "../RunePrimitives";
import { HttpMessageView } from "../traffic/HttpMessageView";
import { Table, TableBody, TableCell, TableHead, TableHeaderCell, TableRow } from "../ui";
import { SEVERITY_VARIANT, useProofExchange } from "./shared";

const CELL_CLIP = {
  maxWidth: 260,
  overflow: "hidden",
  textOverflow: "ellipsis",
  whiteSpace: "nowrap",
} as const;

export function EndpointFindingList({
  findings,
  emptyText,
  selected,
  onSelect,
}: {
  findings: EndpointFinding[];
  emptyText: string;
  selected: number | null;
  onSelect: (index: number) => void;
}) {
  const { bind } = useMessageActions();
  const finding = selected !== null ? (findings[selected] ?? null) : null;
  const proofId = finding?.trafficId ?? null;
  const exchange = useProofExchange(proofId);

  if (findings.length === 0) {
    return (
      <div className="wb-empty">
        <span>{emptyText}</span>
      </div>
    );
  }

  return (
    <div className="wb-split-v" style={{ gridTemplateRows: "minmax(120px, 40%) minmax(0, 1fr)" }}>
      <div className="wb-scroll">
        <Table>
          <TableHead>
            <TableRow>
              <TableHeaderCell>Severity</TableHeaderCell>
              <TableHeaderCell>Category</TableHeaderCell>
              <TableHeaderCell>Finding</TableHeaderCell>
              <TableHeaderCell>Request</TableHeaderCell>
              <TableHeaderCell>Evidence</TableHeaderCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {findings.map((item, index) => (
              <TableRow
                key={`${item.ruleId}|${item.method}|${item.url}|${item.evidence}`}
                className={index === selected ? "selected" : undefined}
                aria-selected={index === selected}
                onClick={() => onSelect(index)}
                {...bind(item.trafficId !== null ? trafficMessage(item.trafficId) : null)}
              >
                <TableCell>
                  <RuneBadge variant={SEVERITY_VARIANT[item.severity] ?? "subtle"}>
                    {item.severity}
                  </RuneBadge>
                </TableCell>
                <TableCell className="mono">{item.category}</TableCell>
                <TableCell>{item.title}</TableCell>
                <TableCell className="mono" title={item.url} style={CELL_CLIP}>
                  {item.method} {item.url}
                </TableCell>
                <TableCell className="mono" title={item.evidence} style={CELL_CLIP}>
                  {item.evidence}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
      {finding ? (
        <div className="wb-split-v" style={{ gridTemplateRows: "auto minmax(0, 1fr)" }}>
          <div className="wb-stack" style={{ padding: 8 }}>
            <div className="wb-row-wrap">
              <strong>{finding.title}</strong>
              <span className="wb-muted mono">
                {finding.category}
                {finding.cwe && ` · ${finding.cwe}`} · {finding.ruleId}
              </span>
            </div>
            <pre
              className="mono"
              style={{ margin: 0, whiteSpace: "pre-wrap", wordBreak: "break-all" }}
            >
              {finding.evidence}
            </pre>
            {finding.remediation && (
              <div>
                <span className="wb-muted">Fix </span>
                {finding.remediation}
              </div>
            )}
            {finding.findingId && (
              <div className="wb-muted">Saved to Findings as {finding.findingId}.</div>
            )}
          </div>
          <div className="wb-split-h">
            <HttpMessageView
              raw={exchange?.requestRaw}
              mode="raw"
              emptyText="No proof request recorded."
              selection={proofId !== null ? trafficMessage(proofId, "request") : undefined}
            />
            <HttpMessageView
              raw={exchange?.responseRaw}
              mode="raw"
              emptyText="No proof response recorded."
              selection={proofId !== null ? trafficMessage(proofId, "response") : undefined}
            />
          </div>
        </div>
      ) : (
        <div className="wb-empty">
          <span>Select a finding to see its evidence and fix.</span>
        </div>
      )}
    </div>
  );
}
