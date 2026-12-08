import { type Dispatch, type SetStateAction, useEffect, useState } from "react";
import { invokeNative } from "../../lib/ipc";
import type { OastCallbackItem, OastStatusItem } from "../../lib/types";
import { CopyIcon } from "../PentaIcons";
import { runPaneLoad, type ShowNotice, type TrafficNotice } from "./trafficShared";

/** Catcher status and hits, owned by InterceptPane (the tab label shows the hit count). */
export function useOastCatcher(open: boolean, setNotice: (notice: TrafficNotice) => void) {
  const [oastStatus, setOastStatus] = useState<OastStatusItem>({
    running: false,
    listen_addr: null,
    sample_url: null,
    hits_total: 0,
  });
  const [oastHits, setOastHits] = useState<OastCallbackItem[]>([]);

  useEffect(() => {
    if (!open) {
      return;
    }
    return runPaneLoad(async (isActive) => {
      const [statusRes, hitsRes] = await Promise.allSettled([
        invokeNative<OastStatusItem>("get_oast_status_cmd"),
        invokeNative<OastCallbackItem[]>("list_oast_callbacks_cmd", { limit: 60 }),
      ]);
      if (!isActive()) {
        return;
      }
      const errs: string[] = [];
      if (statusRes.status === "fulfilled") {
        if (statusRes.value) {
          setOastStatus(statusRes.value);
        }
      } else {
        errs.push(`OAST status (${String(statusRes.reason)})`);
      }
      if (hitsRes.status === "fulfilled") {
        if (hitsRes.value) {
          setOastHits(hitsRes.value);
        }
      } else {
        errs.push(`OAST callbacks (${String(hitsRes.reason)})`);
      }
      if (errs.length > 0) {
        setNotice({ text: `Failed to load OAST state: ${errs.join("; ")}`, tone: "warn" });
      }
    }, setNotice);
  }, [open, setNotice]);

  return { oastStatus, setOastStatus, oastHits };
}

export function OastTab({
  oastStatus,
  setOastStatus,
  oastHits,
  showNotice,
}: {
  oastStatus: OastStatusItem;
  setOastStatus: Dispatch<SetStateAction<OastStatusItem>>;
  oastHits: OastCallbackItem[];
  showNotice: ShowNotice;
}) {
  return (
    <div
      className="wb-scroll"
      style={{
        padding: "var(--space-md)",
        display: "flex",
        flexDirection: "column",
        gap: "var(--space-sm)",
      }}
    >
      <div className="wb-toolbar-group" style={{ justifyContent: "space-between" }}>
        <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
          <strong style={{ fontSize: "var(--text-sm)" }}>
            Loopback OAST Callback Catcher (127.0.0.1 only)
          </strong>
          <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
            {oastStatus.running
              ? `Listening at ${oastStatus.listen_addr ?? "127.0.0.1:8799"} — probe URL: ${oastStatus.sample_url ?? ""}`
              : "Start a local loopback HTTP listener to confirm authorized lab webhook or SSRF callbacks."}
          </span>
        </div>
        <div className="wb-toolbar-group">
          {oastStatus.sample_url && (
            <button
              type="button"
              className="wb-btn"
              onClick={() => {
                const url = oastStatus.sample_url ?? "";
                if (typeof navigator !== "undefined" && navigator.clipboard) {
                  void navigator.clipboard
                    .writeText(url)
                    .then(() => showNotice(`Copied callback URL ${url}`, "info"))
                    .catch((err) => showNotice(`Clipboard copy failed: ${String(err)}`, "warn"));
                }
              }}
            >
              <CopyIcon size={13} />
              Copy URL
            </button>
          )}
          <button
            type="button"
            className={`wb-btn ${oastStatus.running ? "wb-btn-danger" : "wb-btn-primary"}`}
            onClick={async () => {
              try {
                if (oastStatus.running) {
                  await invokeNative("stop_oast_catcher_cmd");
                  setOastStatus({
                    running: false,
                    listen_addr: null,
                    sample_url: null,
                    hits_total: 0,
                  });
                } else {
                  const res = await invokeNative<OastStatusItem>("start_oast_catcher_cmd", {
                    bindAddr: "127.0.0.1:8799",
                  });
                  setOastStatus(
                    res ?? {
                      running: true,
                      listen_addr: "127.0.0.1:8799",
                      sample_url: "http://127.0.0.1:8799/cb/probe-1001",
                      hits_total: 0,
                    },
                  );
                }
              } catch (err) {
                showNotice(`OAST operation failed: ${String(err)}`, "danger");
              }
            }}
          >
            {oastStatus.running ? "Stop OAST" : "Start :8799"}
          </button>
        </div>
      </div>
      {oastHits.length === 0 ? (
        <div className="wb-empty">
          <strong>No loopback callbacks received yet</strong>
          <span>Requests sent to /cb/&lt;token&gt; are logged here automatically.</span>
        </div>
      ) : (
        <table className="wb-table">
          <thead>
            <tr>
              <th>Token</th>
              <th>Method</th>
              <th>Path</th>
              <th>Source</th>
            </tr>
          </thead>
          <tbody>
            {oastHits.map((h) => (
              <tr key={h.id}>
                <td className="mono">{h.token}</td>
                <td className="mono">{h.method}</td>
                <td className="mono">{h.path}</td>
                <td className="mono">{h.remote_addr}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
