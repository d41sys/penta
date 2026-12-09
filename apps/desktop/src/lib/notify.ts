/** Messages from code outside React (terminals, programs) for the app to show as toasts. */

type NotifyTone = "info" | "error";

type Listener = (text: string, tone: NotifyTone) => void;

const listeners = new Set<Listener>();

/** Shows `text` as a toast, once the app listens. */
export function notify(text: string, tone: NotifyTone = "info"): void {
  for (const listener of listeners) {
    listener(text, tone);
  }
}

/** Calls `listener` for every message; returns the unsubscribe. */
export function onNotify(listener: Listener): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}
