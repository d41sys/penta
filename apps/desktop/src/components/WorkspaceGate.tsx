import { type ReactNode, useEffect, useState } from "react";
import { invokeNative, isTauriRuntime } from "../lib/ipc";
import type { WorkspaceCatalog } from "../lib/types";

/** Shows the workspace chooser on launch; renders `children` once a workspace is chosen. */
export function WorkspaceGate({ children }: { children: ReactNode }) {
  const [chosen, setChosen] = useState<boolean | null>(isTauriRuntime() ? null : true);

  useEffect(() => {
    if (chosen !== null) return;
    void invokeNative<boolean>("is_workspace_chosen")
      .then((value) => setChosen(value ?? true))
      .catch(() => setChosen(false));
  }, [chosen]);

  if (chosen === null) return null;
  return chosen ? children : <WorkspaceChooser onReady={() => setChosen(true)} />;
}

function WorkspaceChooser({ onReady }: { onReady: () => void }) {
  const [catalog, setCatalog] = useState<WorkspaceCatalog | null>(null);
  const [pending, setPending] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void invokeNative<WorkspaceCatalog>("get_workspace_catalog")
      .then(setCatalog)
      .catch((err) => setError(`Could not load recent workspaces: ${String(err)}`));
  }, []);

  const choose = async (dir: string) => {
    setError(null);
    setPending(dir);
    try {
      // Returns only for the open workspace; any other workspace restarts Penta.
      await invokeNative("choose_workspace", { dir });
      onReady();
    } catch (err) {
      setError(String(err));
      setPending(null);
    }
  };

  const pickFolder = async () => {
    setError(null);
    try {
      const dir = await invokeNative<string | null>("pick_workspace_folder");
      if (dir) await choose(dir);
    } catch (err) {
      setError(String(err));
    }
  };

  const recent = catalog?.recent ?? [];
  const current = catalog?.current;
  const listed =
    current && !recent.some((entry) => entry.path === current)
      ? [{ path: current, name: "Last workspace", opened_at_ms: 0 }, ...recent]
      : recent;

  return (
    <main className="workspace-chooser">
      <div className="workspace-chooser-drag" data-tauri-drag-region />
      <section className="workspace-chooser-card" aria-labelledby="workspace-chooser-title">
        <h1 id="workspace-chooser-title">Choose a workspace</h1>
        <p className="workspace-chooser-hint">
          Penta keeps captured traffic, findings and notes in the workspace folder, and the Terminal
          starts there. Choose an existing workspace, or an empty folder to start a new one.
        </p>
        {listed.length > 0 && (
          <ul className="workspace-chooser-list">
            {listed.map((entry) => (
              <li key={entry.path}>
                <button
                  type="button"
                  className="workspace-chooser-item"
                  disabled={pending !== null}
                  onClick={() => void choose(entry.path)}
                >
                  <span className="workspace-chooser-name">
                    {entry.name}
                    {entry.path === current && (
                      <span className="workspace-chooser-badge">Last used</span>
                    )}
                  </span>
                  <span className="workspace-chooser-path mono">{entry.path}</span>
                </button>
              </li>
            ))}
          </ul>
        )}
        {error && (
          <p role="alert" className="workspace-chooser-error">
            {error}
          </p>
        )}
        <div className="workspace-chooser-actions">
          <button
            type="button"
            className="wb-btn wb-btn-primary"
            disabled={pending !== null}
            onClick={() => void pickFolder()}
          >
            {pending ? "Opening…" : "Choose folder…"}
          </button>
        </div>
      </section>
    </main>
  );
}
