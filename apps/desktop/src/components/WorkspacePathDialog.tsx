import { useEffect, useId, useRef, useState } from "react";
import { invokeNative } from "../lib/ipc";
import { openWorkspace } from "../lib/workspace";

interface Props {
  mode: "create" | "open";
  onClose: () => void;
}

export function WorkspacePathDialog({ mode, onClose }: Props) {
  const headingId = useId();
  const dialogRef = useRef<HTMLDialogElement>(null);
  const [dir, setDir] = useState("");
  const [name, setName] = useState("");
  const [createdPath, setCreatedPath] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const creating = mode === "create" && createdPath === null;

  useEffect(() => {
    const dialog = dialogRef.current;
    if (dialog && !dialog.open) dialog.showModal();
  }, []);

  const submit = async () => {
    setError(null);
    setPending(true);
    try {
      let path = createdPath ?? dir.trim();
      if (creating) {
        const created = await invokeNative<string>("create_workspace", {
          dir: path,
          name: name.trim(),
        });
        if (created === null) throw new Error("Open Penta.app to create a workspace.");
        setCreatedPath(created);
        path = created;
      }
      await openWorkspace(path);
      dialogRef.current?.close();
    } catch (err) {
      setError(String(err));
    } finally {
      setPending(false);
    }
  };

  return (
    <dialog
      ref={dialogRef}
      className="wb-modal workspace-path-dialog"
      aria-labelledby={headingId}
      onClose={onClose}
      onCancel={(event) => {
        if (pending) event.preventDefault();
      }}
    >
      <form
        onSubmit={(event) => {
          event.preventDefault();
          void submit();
        }}
      >
        <div className="rune-dialog-head">
          <h2 id={headingId}>{creating ? "New workspace" : "Open workspace"}</h2>
        </div>
        <div className="rune-dialog-body">
          {creating && (
            <label className="pro-row-meta">
              <span className="pro-row-label">Workspace name</span>
              <input
                className="wb-input"
                value={name}
                onChange={(e) => setName(e.target.value)}
                readOnly={pending}
                required
              />
            </label>
          )}
          <label className="pro-row-meta">
            <span className="pro-row-label">Directory path</span>
            <input
              className="wb-input mono"
              value={createdPath ?? dir}
              onChange={(e) => setDir(e.target.value)}
              readOnly={pending || createdPath !== null}
              placeholder="/path/to/workspace"
              required
            />
          </label>
          <p className="pro-row-hint">
            {creating
              ? "Enter an absolute path to a new or empty directory. "
              : "Enter the full path to a Penta workspace. "}
            Penta restarts to open the workspace.
          </p>
          {error && <p role="alert">{error}</p>}
        </div>
        <div className="rune-dialog-footer">
          <button
            type="button"
            className="wb-btn"
            disabled={pending}
            onClick={() => dialogRef.current?.close()}
          >
            Cancel
          </button>
          <button
            type="submit"
            className="wb-btn wb-btn-primary"
            disabled={pending || !dir.trim() || (creating && !name.trim())}
          >
            {pending ? "Opening…" : creating ? "Create and open" : "Open workspace"}
          </button>
        </div>
      </form>
    </dialog>
  );
}
