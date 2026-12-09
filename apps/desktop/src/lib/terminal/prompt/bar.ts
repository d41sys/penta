import type { ITheme } from "@xterm/xterm";
import type { Segment, SegmentTone } from "./segments";
import type { PromptLook } from "./settings";

/** The colours a bar is drawn in: the terminal's palette, and Penta's accent for the directory. */
interface BarPalette {
  fg: string;
  bg: string;
  dim: string;
  ok: string;
  error: string;
  tones: Readonly<Record<SegmentTone, string>>;
}

/** The terminal palette's colours, with xterm.js's defaults where the theme leaves one out. */
export function barPalette(theme: ITheme, accent: string): BarPalette {
  const fg = theme.foreground ?? "#d4d4d4";
  const red = theme.red ?? "#cd3131";
  const green = theme.green ?? "#0dbc79";
  const yellow = theme.yellow ?? "#e5e510";
  const blue = theme.blue ?? "#2472c8";
  const magenta = theme.magenta ?? "#bc3fbc";
  const dim = theme.brightBlack ?? "#666666";
  return {
    fg,
    bg: theme.background ?? "#1e1e1e",
    dim,
    ok: accent,
    error: red,
    tones: {
      dir: accent,
      vcs: magenta,
      vcsDirty: yellow,
      node: green,
      venv: yellow,
      jobs: blue,
      error: red,
      duration: yellow,
      context: dim,
      time: dim,
    },
  };
}

/** How far a powerline block's arrow reaches into the next one. */
const ARROW = "0.55em";

function segmentEl(
  segment: Segment,
  look: PromptLook,
  palette: BarPalette,
  side: "left" | "right",
) {
  const color = palette.tones[segment.tone];
  const el = document.createElement("span");
  el.dataset.segment = segment.id;
  el.style.whiteSpace = "pre";
  if (segment.lead && look === "plain") {
    const lead = document.createElement("span");
    lead.style.color = palette.dim;
    lead.textContent = `${segment.lead} `;
    el.append(lead);
  }
  const value = document.createElement("span");
  value.textContent = segment.text;
  value.style.color = look === "powerline" ? palette.bg : color;
  if (segment.tone === "dir" || segment.tone === "error") {
    value.style.fontWeight = "bold";
  }
  el.append(value);
  if (look === "chips") {
    el.style.padding = "0 0.5em";
    el.style.borderRadius = "4px";
    el.style.background = `color-mix(in srgb, ${color} 18%, transparent)`;
  } else if (look === "powerline") {
    el.style.padding = `0 calc(0.4em + ${ARROW})`;
    el.style.background = color;
    el.style.clipPath =
      side === "left"
        ? `polygon(0 0, calc(100% - ${ARROW}) 0, 100% 50%, calc(100% - ${ARROW}) 100%, 0 100%, ${ARROW} 50%)`
        : `polygon(${ARROW} 0, 100% 0, calc(100% - ${ARROW}) 50%, 100% 100%, ${ARROW} 100%, 0 50%)`;
  }
  return el;
}

function sideEl(
  segments: readonly Segment[],
  look: PromptLook,
  palette: BarPalette,
  side: "left" | "right",
) {
  const el = document.createElement("span");
  el.style.display = "flex";
  el.style.alignItems = "center";
  el.style.height = "100%";
  el.style.whiteSpace = "pre";
  el.style.gap = look === "powerline" ? "0" : look === "chips" ? "0.35em" : "0.6em";
  if (side === "left") {
    // Segments that don't fit wrap onto a hidden second line: dropped whole, not cut.
    el.style.minWidth = "0";
    el.style.overflow = "hidden";
    el.style.flexWrap = "wrap";
    el.style.alignContent = "flex-start";
  } else {
    el.style.flexShrink = "0";
  }
  segments.forEach((segment, index) => {
    const child = segmentEl(segment, look, palette, side);
    if (look === "powerline" && index > 0) {
      child.style.marginLeft = `calc(-1 * ${ARROW} + 1px)`;
    }
    el.append(child);
  });
  return el;
}

/**
 * Fills `el` with the bar: `left` from the start, `right` at the end, one row high. The left
 * side is cut (never wrapped) when the two don't fit.
 */
export function renderBar(
  el: HTMLElement,
  left: readonly Segment[],
  right: readonly Segment[],
  look: PromptLook,
  palette: BarPalette,
): void {
  el.replaceChildren(sideEl(left, look, palette, "left"), sideEl(right, look, palette, "right"));
  el.style.display = "flex";
  el.style.justifyContent = "space-between";
  el.style.alignItems = "center";
  el.style.gap = "1em";
  el.style.overflow = "hidden";
  el.style.color = palette.fg;
}

/** Fills `el` with the prompt character, in the error colour after a failed command. */
export function renderChar(el: HTMLElement, char: string, failed: boolean, palette: BarPalette) {
  el.textContent = char;
  el.style.color = failed ? palette.error : palette.ok;
  el.style.fontWeight = "bold";
  el.style.whiteSpace = "pre";
}
