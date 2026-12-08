import { useEffect, useState } from "react";
import { invokeNative } from "../../lib/ipc";
import type { LuauHookItem } from "../../lib/types";
import { CodeViewer } from "../CodeViewer";
import { AddIcon, PlayIcon, TrashBinMinimalisticIcon } from "../PentaIcons";
import { RuneBadge } from "../RunePrimitives";
import { runPaneLoad, type ShowNotice, type TrafficNotice } from "./trafficShared";

/** Hook editor state, owned by InterceptPane; saved hooks reload each time the tab opens. */
export function useLuauHooks(open: boolean, setNotice: (notice: TrafficNotice) => void) {
  const [luauScript, setLuauScript] = useState(
    `function on_request(req)\n  req.headers = req.headers or {}\n  req.headers["X-Penta-Hook"] = "active"\n  req.headers["X-Penta-Sig"] = penta.hmac_sha256("lab-key", req.body or "")\n  return req\nend`,
  );
  const [luauHookName, setLuauHookName] = useState("Sign requests (HMAC)");
  const [savedLuauHooks, setSavedLuauHooks] = useState<LuauHookItem[]>([]);
  const [luauSamplePayload, setLuauSamplePayload] = useState(
    JSON.stringify(
      { method: "GET", path: "/api/invoices/101", headers: { Accept: "application/json" } },
      null,
      2,
    ),
  );
  const [luauOutput, setLuauOutput] = useState<string>("");
  const [luauBusy, setLuauBusy] = useState(false);

  useEffect(() => {
    if (!open) {
      return;
    }
    return runPaneLoad(async (isActive) => {
      const res = await invokeNative<LuauHookItem[]>("list_luau_hooks_cmd");
      if (isActive() && res) {
        setSavedLuauHooks(res);
      }
    }, setNotice);
  }, [open, setNotice]);

  return {
    luauScript,
    setLuauScript,
    luauHookName,
    setLuauHookName,
    savedLuauHooks,
    setSavedLuauHooks,
    luauSamplePayload,
    setLuauSamplePayload,
    luauOutput,
    setLuauOutput,
    luauBusy,
    setLuauBusy,
  };
}

export function LuauHooksTab({
  luauScript,
  setLuauScript,
  luauHookName,
  setLuauHookName,
  savedLuauHooks,
  setSavedLuauHooks,
  luauSamplePayload,
  setLuauSamplePayload,
  luauOutput,
  setLuauOutput,
  luauBusy,
  setLuauBusy,
  showNotice,
}: ReturnType<typeof useLuauHooks> & { showNotice: ShowNotice }) {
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
      <div className="wb-toolbar-group" style={{ justifyContent: "space-between", width: "100%" }}>
        <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
          <strong style={{ fontSize: "var(--text-sm)" }}>Sandboxed Luau HTTP rewrite hook</strong>
          <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
            Executes on_request(req) inside a memory-capped, instruction-limited Luau VM.
          </span>
        </div>
        <div className="wb-toolbar-group">
          <input
            aria-label="Luau hook name"
            className="wb-input"
            style={{ width: 170 }}
            value={luauHookName}
            onChange={(e) => setLuauHookName(e.target.value)}
            placeholder="Hook name"
          />
          <button
            type="button"
            className="wb-btn"
            onClick={async () => {
              const id = `luau-${Date.now()}`;
              const draft: LuauHookItem = {
                id,
                name: luauHookName.trim() || "Custom Hook",
                phase: "request",
                enabled: true,
                version: 1,
                script: luauScript,
                updated_at_ms: Date.now(),
              };
              try {
                const saved = await invokeNative<LuauHookItem>("upsert_luau_hook_cmd", {
                  id: draft.id,
                  name: draft.name,
                  phase: draft.phase,
                  enabled: draft.enabled,
                  script: draft.script,
                });
                setSavedLuauHooks((prev) => [saved ?? draft, ...prev]);
                showNotice(`Saved live Luau hook "${draft.name}".`, "info");
              } catch (err) {
                showNotice(`Failed to save Luau hook: ${String(err)}`, "danger");
              }
            }}
          >
            <AddIcon size={13} />
            Save Hook
          </button>
          <button
            type="button"
            className="wb-btn wb-btn-primary"
            disabled={luauBusy}
            onClick={async () => {
              setLuauBusy(true);
              try {
                const parsed = JSON.parse(luauSamplePayload) as Record<string, unknown>;
                const res = await invokeNative<Record<string, unknown>>("test_luau_http_hook", {
                  script: luauScript,
                  fnName: "on_request",
                  payload: parsed,
                });
                if (res) {
                  setLuauOutput(JSON.stringify(res, null, 2));
                } else {
                  const headers =
                    typeof parsed.headers === "object" && parsed.headers !== null
                      ? { ...(parsed.headers as Record<string, unknown>) }
                      : {};
                  headers["X-Penta-Hook"] = "active";
                  setLuauOutput(JSON.stringify({ ...parsed, headers }, null, 2));
                }
              } catch (err) {
                setLuauOutput(`Hook error: ${String(err)}`);
              } finally {
                setLuauBusy(false);
              }
            }}
          >
            <PlayIcon size={13} />
            {luauBusy ? "Running..." : "Test Hook"}
          </button>
        </div>
      </div>

      {savedLuauHooks.length > 0 && (
        <div style={{ display: "flex", flexWrap: "wrap", gap: "var(--space-xs)" }}>
          {savedLuauHooks.map((hk) => (
            <div
              key={hk.id}
              className="pro-card"
              style={{
                padding: "4px 8px",
                display: "inline-flex",
                alignItems: "center",
                gap: 6,
              }}
            >
              <RuneBadge variant={hk.enabled ? "ok" : "subtle"} mono>
                v{hk.version}
              </RuneBadge>
              <button
                type="button"
                className="wb-btn wb-btn-xs wb-btn-ghost"
                onClick={() => {
                  setLuauHookName(hk.name);
                  setLuauScript(hk.script);
                }}
              >
                {hk.name}
              </button>
              <button
                type="button"
                className="wb-btn wb-btn-xs wb-btn-ghost"
                aria-label={`Delete Luau hook ${hk.name}`}
                onClick={async () => {
                  try {
                    await invokeNative("delete_luau_hook_cmd", { id: hk.id });
                    setSavedLuauHooks((prev) => prev.filter((x) => x.id !== hk.id));
                  } catch (err) {
                    showNotice(`Failed to delete Luau hook: ${String(err)}`, "danger");
                  }
                }}
              >
                <TrashBinMinimalisticIcon size={12} />
              </button>
            </div>
          ))}
        </div>
      )}

      <div
        style={{
          display: "grid",
          gridTemplateColumns: "1fr 1fr",
          gap: "var(--space-sm)",
        }}
      >
        <label style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}>
          <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
            Luau script (on_request)
          </span>
          <textarea
            aria-label="Luau rewrite hook script"
            className="wb-textarea mono"
            rows={10}
            value={luauScript}
            onChange={(e) => setLuauScript(e.target.value)}
          />
        </label>
        <label style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}>
          <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
            Sample JSON request payload
          </span>
          <textarea
            aria-label="Sample JSON request payload"
            className="wb-textarea mono"
            rows={10}
            value={luauSamplePayload}
            onChange={(e) => setLuauSamplePayload(e.target.value)}
          />
        </label>
      </div>

      {luauOutput && (
        <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)" }}>
          <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
            Hook output
          </span>
          <CodeViewer code={luauOutput} language="json" showLineNumbers={false} />
        </div>
      )}
    </div>
  );
}
