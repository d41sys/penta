import { useEffect, useId, useRef, useState } from "react";
import { invokeNative } from "../lib/ipc";
import { openWorkspace } from "../lib/workspace";
import { Button, TextInput } from "./ui";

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
            <div className="pro-row-meta">
              <span className="pro-row-label">Workspace name</span>
              <TextInput
                aria-label="Workspace name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                readOnly={pending}
                required
              />
            </div>
          )}
          <div className="pro-row-meta">
            <span className="pro-row-label">Directory path</span>
            <TextInput
              mono
              aria-label="Directory path"
              value={createdPath ?? dir}
              onChange={(e) => setDir(e.target.value)}
              readOnly={pending || createdPath !== null}
              placeholder="/path/to/workspace"
              required
            />
          </div>
          <p className="pro-row-hint">
            {creating
              ? "Enter an absolute path to a new or empty directory. "
              : "Enter the full path to a folder. "}
            Penta restarts to open the workspace.
          </p>
          {error && <p role="alert">{error}</p>}
        </div>
        <div className="rune-dialog-footer">
          <Button disabled={pending} onClick={() => dialogRef.current?.close()}>
            Cancel
          </Button>
          <Button
            type="submit"
            variant="primary"
            disabled={pending || !dir.trim() || (creating && !name.trim())}
          >
            {pending ? "Opening…" : creating ? "Create and open" : "Open workspace"}
          </Button>
        </div>
      </form>
    </dialog>
  );
}
