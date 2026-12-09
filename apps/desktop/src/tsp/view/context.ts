import { createContext, useCallback, useContext, useSyncExternalStore } from "react";
import type { TspDocument, TspNodeRecord, TspSurfaceMeta } from "../document";
import type { TspNodeEvent } from "../protocol";
import type { TspBlob, TspSession } from "../session";
import { getTspViewSettings, subscribeTspViewSettings, type TspViewSettings } from "../settings";

/** What every node view of one surface shares. */
export interface SurfaceContextValue {
  doc: TspDocument;
  /** Null for a detached document (a hovercard), whose nodes raise no events. */
  session: TspSession | null;
  sf: string;
  /** Raises a node event to the program (dropped for detached documents). */
  emit: (event: TspNodeEvent) => void;
  /** Gives keyboard focus back to the terminal, which forwards keys to the program. */
  focusTerminal: () => void;
  /** Writes input bytes to the program, in order with the user's keystrokes. */
  writeInput: (data: string) => void;
}

export const SurfaceContext = createContext<SurfaceContextValue | null>(null);

export function useSurface(): SurfaceContextValue {
  const value = useContext(SurfaceContext);
  if (!value) {
    throw new Error("TSP node views render inside a SurfaceContext");
  }
  return value;
}

/** The node `id`, re-rendering when a frame changes it. */
export function useNode(id: string): TspNodeRecord | undefined {
  const { doc } = useSurface();
  const subscribe = useCallback((listener: () => void) => doc.subscribe(id, listener), [doc, id]);
  return useSyncExternalStore(subscribe, () => doc.get(id));
}

/** Surface-level state (focus, view requests, frame sequence). */
export function useSurfaceMeta(doc: TspDocument): TspSurfaceMeta {
  const subscribe = useCallback((listener: () => void) => doc.subscribeMeta(listener), [doc]);
  return useSyncExternalStore(subscribe, () => doc.meta);
}

/** Whether the program has focused node `id` (its caret shows; keys reach it through the pty). */
export function useFocused(id: string): boolean {
  const { doc } = useSurface();
  const subscribe = useCallback((listener: () => void) => doc.subscribeMeta(listener), [doc]);
  return useSyncExternalStore(subscribe, () => doc.meta.focus === id);
}

/** The blob with sha256 `id` once the program has uploaded it. */
export function useBlob(id: string | undefined): TspBlob | undefined {
  const { session } = useSurface();
  const subscribe = useCallback(
    (listener: () => void) => session?.subscribeBlobs(listener) ?? (() => {}),
    [session],
  );
  return useSyncExternalStore(subscribe, () => (id ? session?.blob(id) : undefined));
}

export function useTspSettings(): TspViewSettings {
  return useSyncExternalStore(subscribeTspViewSettings, getTspViewSettings);
}

/** View state kept per node across re-renders and re-adds (by `key` when the node has one). */
export function useViewState<T>(
  node: TspNodeRecord,
  name: string,
  initial: T,
): [T, (next: T) => void] {
  const { doc } = useSurface();
  const slot = typeof node.p.key === "string" ? `key:${node.p.key}` : node.id;
  const subscribe = useCallback(
    (listener: () => void) => doc.subscribe(`view:${slot}`, listener),
    [doc, slot],
  );
  const value = useSyncExternalStore(subscribe, () => doc.viewState.get(slot)?.[name]);
  const set = useCallback(
    (next: T) => {
      doc.setViewState(slot, name, next);
    },
    [doc, slot, name],
  );
  return [value === undefined ? initial : (value as T), set];
}
