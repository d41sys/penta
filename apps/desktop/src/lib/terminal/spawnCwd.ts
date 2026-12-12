import type { NewTerminalFolder } from "../appearance";

/** The start folder each new terminal asked for, by session, until its shell spawns. */
const pending = new Map<string, string | null>();

/** Records the folder `sessionId`'s shell starts in; null leaves it to the workspace folder. */
export function rememberSpawnCwd(sessionId: string, cwd: string | null): void {
  pending.set(sessionId, cwd);
}

/** The folder `rememberSpawnCwd` recorded for `sessionId`, forgotten once taken; null if none. */
export function takeSpawnCwd(sessionId: string): string | null {
  const cwd = pending.get(sessionId) ?? null;
  pending.delete(sessionId);
  return cwd;
}

/**
 * The folder a new terminal starts in, per the `newTerminalFolder` setting: the focused
 * terminal's folder (the workspace folder when it is unknown), the workspace folder, or the
 * custom `startFolder` as typed (`~` is expanded natively). Null leaves it to the workspace folder.
 */
export function newTerminalCwd(
  focusedCwd: string | null,
  workspaceFolder: string | null,
  setting: NewTerminalFolder,
  startFolder: string,
): string | null {
  switch (setting) {
    case "focused":
      return focusedCwd || workspaceFolder || null;
    case "workspace":
      return workspaceFolder || null;
    case "custom":
      return startFolder.trim() || null;
  }
}
