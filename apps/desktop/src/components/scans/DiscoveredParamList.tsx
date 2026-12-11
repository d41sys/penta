import { trafficMessage } from "../../lib/messageActions";
import type { DiscoveredParam } from "../../lib/scanTasks";
import { useMessageActions } from "../MessageContextMenu";
import { RuneBadge } from "../RunePrimitives";
import { Table, TableBody, TableCell, TableHead, TableHeaderCell, TableRow } from "../ui";

export function DiscoveredParamList({ params }: { params: DiscoveredParam[] }) {
  const { bind } = useMessageActions();
  if (params.length === 0) {
    return (
      <div className="wb-empty">
        <span>No hidden parameters found yet.</span>
      </div>
    );
  }
  return (
    <div className="wb-scroll">
      <Table>
        <TableHead>
          <TableRow>
            <TableHeaderCell>Location</TableHeaderCell>
            <TableHeaderCell>Name</TableHeaderCell>
            <TableHeaderCell>Reason</TableHeaderCell>
            <TableHeaderCell>Detail</TableHeaderCell>
            <TableHeaderCell>Request</TableHeaderCell>
          </TableRow>
        </TableHead>
        <TableBody>
          {params.map((param) => (
            <TableRow
              key={`${param.trafficId}|${param.location}|${param.name}`}
              {...bind(trafficMessage(param.trafficId))}
            >
              <TableCell>
                <RuneBadge variant="subtle">{param.location}</RuneBadge>
              </TableCell>
              <TableCell className="mono">{param.name}</TableCell>
              <TableCell>{param.reason}</TableCell>
              <TableCell>{param.detail}</TableCell>
              <TableCell className="mono" title={param.url}>
                {param.method} {param.url}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}
