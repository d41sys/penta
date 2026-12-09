import type { AppearanceConfig } from "../appearance";
import { invokeNative, isTauriRuntime } from "../ipc";
import { ensureTerminalFont } from "../terminalFonts";
import { uiZoom } from "./lookMath";

/** The webview zoom in effect; 1 outside Penta.app, where nothing zooms. */
let appliedZoom = 1;

/** The webview zoom the interface is drawn at; terminals divide their font size by it. */
export function currentUiZoom(): number {
  return appliedZoom;
}

/**
 * Zooms the whole interface to the UI font size (webview zoom through the `set_ui_zoom`
 * command, so every px of chrome scales), and makes the UI and code fonts usable: WKWebView
 * hides user-installed fonts, so those load from their files. Call before restyling
 * terminals: their font size compensates.
 */
export function applyUiLook(cfg: AppearanceConfig): void {
  if (isTauriRuntime()) {
    const zoom = uiZoom(cfg.uiFontSize);
    if (zoom !== appliedZoom) {
      appliedZoom = zoom;
      invokeNative("set_ui_zoom", { factor: zoom }).catch(() => {
        appliedZoom = 1;
      });
    }
  }
  void ensureTerminalFont(cfg.uiFont);
  void ensureTerminalFont(cfg.codeFont);
}
