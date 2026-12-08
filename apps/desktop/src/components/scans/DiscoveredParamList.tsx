import { trafficMessage } from "../../lib/messageActions";
import type { DiscoveredParam } from "../../lib/scanTasks";
import { useMessageActions } from "../MessageContextMenu";
import { RuneBadge } from "../RunePrimitives";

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
      <table className="wb-table">
        <thead>
          <tr>
            <th>Location</th>
            <th>Name</th>
            <th>Reason</th>
            <th>Detail</th>
            <th>Request</th>
          </tr>
        </thead>
        <tbody>
          {params.map((param) => (
            <tr
              key={`${param.trafficId}|${param.location}|${param.name}`}
              {...bind(trafficMessage(param.trafficId))}
            >
              <td>
                <RuneBadge variant="subtle">{param.location}</RuneBadge>
              </td>
              <td className="mono">{param.name}</td>
              <td>{param.reason}</td>
              <td>{param.detail}</td>
              <td className="mono" title={param.url}>
                {param.method} {param.url}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
