import { isFontAvailable } from "./appearance";
import { invokeNative, isTauriRuntime } from "./ipc";

const loads = new Map<string, Promise<boolean>>();

/** Monospaced font families installed on this machine; empty outside Penta.app. */
export async function listInstalledTerminalFonts(): Promise<string[]> {
  if (!isTauriRuntime()) return [];
  return (await invokeNative<string[]>("list_terminal_fonts")) ?? [];
}

/**
 * Make `family` usable by the terminal; resolves `false` when it is not installed. WKWebView
 * hides user-installed fonts from pages, so those load from their files as web fonts.
 */
export function ensureTerminalFont(family: string): Promise<boolean> {
  if (family === "" || isFontAvailable(family)) return Promise.resolve(true);
  const key = family.toLowerCase();
  let load = loads.get(key);
  if (!load) {
    load = registerFromFiles(family).catch(() => false);
    loads.set(key, load);
  }
  return load;
}

async function registerFromFiles(family: string): Promise<boolean> {
  if (!isTauriRuntime()) return false;
  const regular = await invokeNative<ArrayBuffer>("terminal_font_face", { family, bold: false });
  if (!regular || regular.byteLength === 0) return false;
  const bold = await invokeNative<ArrayBuffer>("terminal_font_face", { family, bold: true });
  const faces = [new FontFace(family, regular, { weight: "400" })];
  if (bold && bold.byteLength > 0) faces.push(new FontFace(family, bold, { weight: "700" }));
  for (const face of faces) {
    document.fonts.add(await face.load());
  }
  return true;
}
