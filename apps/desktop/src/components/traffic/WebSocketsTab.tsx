import { useEffect, useState } from "react";
import { invokeNative } from "../../lib/ipc";
import type { SseEventItem, WsFrameItem } from "../../lib/types";
import { Table, TableBody, TableCell, TableHead, TableHeaderCell, TableRow } from "../ui";
import { runPaneLoad, type ShowNotice } from "./trafficShared";

/** SSE events, owned by InterceptPane and reloaded each time the tab opens. */
export function useSseEvents(open: boolean, showNotice: ShowNotice) {
  const [sseEvents, setSseEvents] = useState<SseEventItem[]>([]);

  useEffect(() => {
    if (!open) {
      return;
    }
    return runPaneLoad(async (isActive) => {
      const res = await invokeNative<SseEventItem[]>("list_sse_events_cmd", { limit: 80 });
      if (isActive() && res) {
        setSseEvents(res);
      }
    }, showNotice);
  }, [open, showNotice]);

  return sseEvents;
}

export function WebSocketsTab({
  wsFrames,
  sseEvents,
}: {
  wsFrames: WsFrameItem[];
  sseEvents: SseEventItem[];
}) {
  return wsFrames.length === 0 && sseEvents.length === 0 ? (
    <div className="wb-empty">
      <strong>No WebSocket or SSE frames captured</strong>
      <span>
        Proxied WebSocket upgrades (RFC 6455) and text/event-stream responses decode here
        automatically. Open the WebSockets pane (⌘K) for connections, frame intercept, match &
        replace and the WebSocket Repeater.
      </span>
    </div>
  ) : (
    <div className="wb-scroll">
      {wsFrames.length > 0 && (
        <p
          style={{
            margin: 0,
            padding: "var(--space-xs) var(--space-md)",
            fontSize: "var(--text-xs)",
          }}
        >
          Recent frames. Open the WebSockets pane (⌘K) to browse by connection, hold and edit
          frames, add match & replace rules or resend from the Repeater.
        </p>
      )}
      {wsFrames.length > 0 && (
        <Table>
          <TableHead>
            <TableRow>
              <TableHeaderCell>Direction</TableHeaderCell>
              <TableHeaderCell>Opcode</TableHeaderCell>
              <TableHeaderCell>WebSocket Payload</TableHeaderCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {wsFrames.map((f) => (
              <TableRow key={f.id}>
                <TableCell>{f.direction}</TableCell>
                <TableCell className="mono">{f.opcode}</TableCell>
                <TableCell className="mono">{f.payload_preview}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {sseEvents.length > 0 && (
        <Table style={{ marginTop: "var(--space-sm)" }}>
          <TableHead>
            <TableRow>
              <TableHeaderCell>SSE Event</TableHeaderCell>
              <TableHeaderCell>ID</TableHeaderCell>
              <TableHeaderCell>Data</TableHeaderCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {sseEvents.map((ev) => (
              <TableRow key={ev.id}>
                <TableCell className="mono">{ev.event_type}</TableCell>
                <TableCell className="mono">{ev.event_id}</TableCell>
                <TableCell className="mono">{ev.data_preview}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </div>
  );
}
