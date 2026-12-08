import { useEffect, useState } from "react";
import { invokeNative } from "../../lib/ipc";
import type { SseEventItem, WsFrameItem } from "../../lib/types";
import { runPaneLoad, type TrafficNotice } from "./trafficShared";

/** SSE events, owned by InterceptPane and reloaded each time the tab opens. */
export function useSseEvents(open: boolean, setNotice: (notice: TrafficNotice) => void) {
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
    }, setNotice);
  }, [open, setNotice]);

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
        <table className="wb-table">
          <thead>
            <tr>
              <th>Direction</th>
              <th>Opcode</th>
              <th>WebSocket Payload</th>
            </tr>
          </thead>
          <tbody>
            {wsFrames.map((f) => (
              <tr key={f.id}>
                <td>{f.direction}</td>
                <td className="mono">{f.opcode}</td>
                <td className="mono">{f.payload_preview}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {sseEvents.length > 0 && (
        <table className="wb-table" style={{ marginTop: "var(--space-sm)" }}>
          <thead>
            <tr>
              <th>SSE Event</th>
              <th>ID</th>
              <th>Data</th>
            </tr>
          </thead>
          <tbody>
            {sseEvents.map((ev) => (
              <tr key={ev.id}>
                <td className="mono">{ev.event_type}</td>
                <td className="mono">{ev.event_id}</td>
                <td className="mono">{ev.data_preview}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
