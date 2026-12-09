/**
 * An in-app confirmation over an element. Penta's webview has no working `window.confirm`:
 * WKWebView shows no JavaScript panels through wry, and tauri-plugin-dialog replaces
 * `window.confirm` with an async function whose Promise is always truthy.
 */

interface AskRequest {
  message: string;
  /** Shown as-is under the message, such as the URL or text in question. */
  detail?: string;
  confirmLabel: string;
  /**
   * Runs inside the click or key press that confirms, before the Promise resolves: for work
   * WebKit allows only during a user gesture, such as writing the clipboard.
   */
  onConfirm?: () => void;
  /** Aborting closes the ask as refused. */
  signal?: AbortSignal;
}

/** Hosts with an ask open: a second ask over the same host is refused. */
const asking = new WeakSet<HTMLElement>();

/**
 * Asks over `host` (the terminal's host element, or `document.body` for the whole window) and
 * resolves whether the user confirmed. Cancel has the focus; Escape refuses.
 */
export function askInApp(host: HTMLElement, request: AskRequest): Promise<boolean> {
  if (asking.has(host) || request.signal?.aborted) {
    return Promise.resolve(false);
  }
  asking.add(host);
  const previousFocus = document.activeElement;
  const overlay = document.createElement("div");
  overlay.className = "penta-ask";
  overlay.setAttribute("role", "alertdialog");
  overlay.setAttribute("aria-modal", "true");
  const panel = document.createElement("div");
  panel.className = "penta-ask-panel";
  const message = document.createElement("p");
  message.className = "penta-ask-message";
  message.textContent = request.message;
  panel.append(message);
  if (request.detail) {
    const detail = document.createElement("pre");
    detail.className = "penta-ask-detail";
    detail.textContent = request.detail;
    panel.append(detail);
  }
  const actions = document.createElement("div");
  actions.className = "penta-ask-actions";
  const cancel = document.createElement("button");
  cancel.type = "button";
  cancel.className = "wb-btn wb-btn-ghost";
  cancel.textContent = "Cancel";
  const confirm = document.createElement("button");
  confirm.type = "button";
  confirm.className = "wb-btn wb-btn-primary";
  confirm.textContent = request.confirmLabel;
  actions.append(cancel, confirm);
  panel.append(actions);
  overlay.append(panel);

  return new Promise<boolean>((resolve) => {
    const close = (confirmed: boolean) => {
      request.signal?.removeEventListener("abort", onAbort);
      overlay.remove();
      asking.delete(host);
      if (previousFocus instanceof HTMLElement && previousFocus.isConnected) {
        previousFocus.focus();
      }
      resolve(confirmed);
    };
    const onAbort = () => close(false);
    request.signal?.addEventListener("abort", onAbort);
    cancel.addEventListener("click", () => close(false));
    confirm.addEventListener("click", () => {
      request.onConfirm?.();
      close(true);
    });
    overlay.addEventListener("keydown", (event) => {
      event.stopPropagation();
      if (event.key === "Escape") {
        event.preventDefault();
        close(false);
      }
    });
    overlay.addEventListener("mousedown", (event) => event.stopPropagation());
    host.append(overlay);
    cancel.focus();
  });
}
