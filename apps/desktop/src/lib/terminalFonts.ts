import { isFontAvailable } from "./appearance";
import { invokeNative, isTauriRuntime } from "./ipc";
import {
  type FaceRequest,
  type FaceSlot,
  type FontSlotSettings,
  faceFallbacks,
  fontSlotPlan,
  hasFontSlots,
  slotWeightRanges,
} from "./terminal/lookMath";

const loads = new Map<string, Promise<boolean>>();

/** Monospaced font families installed on this machine; empty outside Penta.app. */
export async function listInstalledTerminalFonts(): Promise<string[]> {
  if (!isTauriRuntime()) return [];
  return (await invokeNative<string[]>("list_terminal_fonts")) ?? [];
}

/**
 * Make `family` usable by the page; resolves `false` when it is not installed. WKWebView hides
 * user-installed fonts from pages (CSS `local()` included), so those load from their files as
 * web fonts: regular, bold, italic and bold italic, each when the family has it.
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

const faceBytes = new Map<string, Promise<ArrayBuffer | null>>();

/** The file bytes of one face of an installed `family`; null when it has no such face. */
function nativeFace({ family, bold, italic }: FaceRequest): Promise<ArrayBuffer | null> {
  const key = `${family.toLowerCase()}|${bold}|${italic}`;
  let load = faceBytes.get(key);
  if (!load) {
    load = invokeNative<ArrayBuffer>("terminal_font_face", { family, bold, italic })
      .then((bytes) => (bytes && bytes.byteLength > 0 ? bytes : null))
      .catch(() => null);
    faceBytes.set(key, load);
  }
  return load;
}

async function registerFromFiles(family: string): Promise<boolean> {
  if (!isTauriRuntime()) return false;
  const regular = await nativeFace({ family, bold: false, italic: false });
  if (!regular) return false;
  const others = await Promise.all([
    nativeFace({ family, bold: true, italic: false }),
    nativeFace({ family, bold: false, italic: true }),
    nativeFace({ family, bold: true, italic: true }),
  ]);
  const [bold, italic, boldItalic] = others;
  const faces = [new FontFace(family, regular, { weight: "400" })];
  if (bold) faces.push(new FontFace(family, bold, { weight: "700" }));
  if (italic) faces.push(new FontFace(family, italic, { weight: "400", style: "italic" }));
  if (boldItalic) faces.push(new FontFace(family, boldItalic, { weight: "700", style: "italic" }));
  for (const face of faces) {
    document.fonts.add(await face.load());
  }
  return true;
}

/** Geist Mono, the built-in terminal face, per script subset (its `@fontsource` files). */
const BUILT_IN_SUBSETS: ReadonlyArray<{ upright: string; italic: string; range: string }> = [
  {
    upright: new URL(
      "../../node_modules/@fontsource-variable/geist-mono/files/geist-mono-latin-wght-normal.woff2",
      import.meta.url,
    ).href,
    italic: new URL(
      "../../node_modules/@fontsource-variable/geist-mono/files/geist-mono-latin-wght-italic.woff2",
      import.meta.url,
    ).href,
    range:
      "U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+0304,U+0308,U+0329,U+2000-206F,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD",
  },
  {
    upright: new URL(
      "../../node_modules/@fontsource-variable/geist-mono/files/geist-mono-latin-ext-wght-normal.woff2",
      import.meta.url,
    ).href,
    italic: new URL(
      "../../node_modules/@fontsource-variable/geist-mono/files/geist-mono-latin-ext-wght-italic.woff2",
      import.meta.url,
    ).href,
    range:
      "U+0100-02BA,U+02BD-02C5,U+02C7-02CC,U+02CE-02D7,U+02DD-02FF,U+0304,U+0308,U+0329,U+1D00-1DBF,U+1E00-1E9F,U+1EF2-1EFF,U+2020,U+20A0-20AB,U+20AD-20C0,U+2113,U+2C60-2C7F,U+A720-A7FF",
  },
  {
    upright: new URL(
      "../../node_modules/@fontsource-variable/geist-mono/files/geist-mono-symbols2-wght-normal.woff2",
      import.meta.url,
    ).href,
    italic: new URL(
      "../../node_modules/@fontsource-variable/geist-mono/files/geist-mono-symbols2-wght-italic.woff2",
      import.meta.url,
    ).href,
    range: "U+2000-2001,U+2004-2008,U+200A,U+23B8-23BD,U+2500-259F",
  },
  {
    upright: new URL(
      "../../node_modules/@fontsource-variable/geist-mono/files/geist-mono-cyrillic-wght-normal.woff2",
      import.meta.url,
    ).href,
    italic: new URL(
      "../../node_modules/@fontsource-variable/geist-mono/files/geist-mono-cyrillic-wght-italic.woff2",
      import.meta.url,
    ).href,
    range: "U+0301,U+0400-045F,U+0490-0491,U+04B0-04B1,U+2116",
  },
];

/** A face's source: file bytes, a system font by name, or the built-in face's files. */
type FaceSource = ArrayBuffer | { local: string } | "built-in";

/**
 * Where `request` draws from: the nearest face the family has (see `faceFallbacks`), loaded from
 * its file, or by name for a font the page can see; null when the family is not installed.
 */
async function faceSource(request: FaceRequest): Promise<FaceSource | null> {
  if (request.family === "") return "built-in";
  if (isFontAvailable(request.family)) return { local: request.family };
  for (const face of faceFallbacks(request)) {
    const bytes = await nativeFace(face);
    if (bytes) return bytes;
  }
  return null;
}

let generation = 0;
let slotFaces: FontFace[] = [];

/**
 * Registers the terminal's synthesized family for Tern's Bold, Italic and Bold italic font: one
 * family whose four faces each come from their slot's family (or the terminal font's own face),
 * since xterm.js draws in one family. Resolves its name, or "" when no slot is set apart.
 * Every call replaces the previous family, so the name changes and xterm.js measures it afresh.
 */
export async function loadTerminalFontSlots(
  cfg: FontSlotSettings & { termFontWeight: number; termFontWeightBold: number },
): Promise<string> {
  generation += 1;
  const mine = generation;
  if (!hasFontSlots(cfg)) {
    dropSlotFaces();
    return "";
  }
  const name = `Penta Term Slots ${mine}`;
  const plan = fontSlotPlan(cfg);
  const weights = slotWeightRanges(cfg.termFontWeight, cfg.termFontWeightBold);
  const slots = (Object.keys(plan) as FaceSlot[]).filter(
    (slot) => weights.bold !== null || (slot !== "bold" && slot !== "boldItalic"),
  );
  const faces: FontFace[] = [];
  for (const slot of slots) {
    const request = plan[slot];
    const base = plan.regular.family;
    const source =
      (await faceSource(request)) ?? (await faceSource({ ...request, family: base })) ?? "built-in";
    const descriptors: FontFaceDescriptors = {
      weight: (request.bold ? weights.bold : weights.regular) ?? weights.regular,
      style: request.italic ? "italic" : "normal",
    };
    if (source === "built-in") {
      for (const subset of BUILT_IN_SUBSETS) {
        faces.push(
          new FontFace(name, `url("${request.italic ? subset.italic : subset.upright}")`, {
            ...descriptors,
            unicodeRange: subset.range,
          }),
        );
      }
    } else if (source instanceof ArrayBuffer) {
      // Each face needs its own copy: FontFace takes over the buffer it is given.
      faces.push(new FontFace(name, source.slice(0), descriptors));
    } else {
      faces.push(new FontFace(name, `local("${source.local}")`, descriptors));
    }
  }
  await Promise.all(faces.map((face) => face.load().catch(() => face)));
  if (mine !== generation) return "";
  dropSlotFaces();
  for (const face of faces) document.fonts.add(face);
  slotFaces = faces;
  return name;
}

function dropSlotFaces(): void {
  for (const face of slotFaces) document.fonts.delete(face);
  slotFaces = [];
}
