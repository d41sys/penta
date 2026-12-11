import { describe, expect, it } from "vitest";
import { menuHost } from "./anchoredMenu";

/** A stand-in element: `closest("dialog[open]")` answers `dialog`; `:modal` answers `modal`. */
function el(dialog: Element | null = null, modal = false): Element {
  return {
    closest: () => dialog,
    matches: (sel: string) => sel === ":modal" && modal,
  } as unknown as Element;
}

function doc(modals: Element[]): Document {
  const body = el();
  return { body, querySelectorAll: () => modals } as unknown as Document;
}

describe("menuHost", () => {
  it("portals into the open modal dialog that holds the anchor", () => {
    const own = el(null, true);
    const other = el(null, true);
    expect(menuHost(el(own), doc([own, other]))).toBe(own);
  });

  it("uses the last open modal dialog when the anchor is outside one (right-click menus)", () => {
    const first = el(null, true);
    const last = el(null, true);
    expect(menuHost(null, doc([first, last]))).toBe(last);
    // An open but non-modal dialog does not make the page inert: it is not a reason to move in.
    const nonModal = el(null, false);
    expect(menuHost(el(nonModal), doc([last]))).toBe(last);
  });

  it("falls back to body with no modal dialog open", () => {
    const d = doc([]);
    expect(menuHost(el(), d)).toBe(d.body);
    expect(menuHost(undefined, d)).toBe(d.body);
  });
});
