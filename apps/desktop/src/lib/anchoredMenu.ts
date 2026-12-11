/** Space between a trigger and the menu it opens. */
const MENU_GAP = 4;
/** Closest a menu comes to the window edge. */
const VIEWPORT_PAD = 8;
/** Tallest a dropdown grows before it scrolls. */
export const MAX_MENU_HEIGHT = 280;

export interface AnchorRect {
  top: number;
  bottom: number;
  left: number;
  width: number;
}

export interface AnchoredMenuPosition {
  top: number;
  left: number;
  minWidth: number;
  maxHeight: number;
  placement: "bottom" | "top";
}

/**
 * Where a menu opened from `anchor` goes: `MENU_GAP` under it (over it when there is more room
 * above and it does not fit below), its left edge on the anchor's and at least as wide as the
 * anchor (and `minWidthFloor`), clamped inside the viewport. `menu` is the menu's natural
 * border-box size; the returned `maxHeight` is the height it is drawn at (it scrolls past it).
 */
export function placeAnchoredMenu(
  anchor: AnchorRect,
  menu: { width: number; height: number },
  viewport: { width: number; height: number },
  minWidthFloor = 0,
): AnchoredMenuPosition {
  const minWidth = Math.max(anchor.width, minWidthFloor);
  const width = Math.max(menu.width, minWidth);
  const wanted = Math.min(MAX_MENU_HEIGHT, menu.height);
  const spaceBelow = viewport.height - anchor.bottom - MENU_GAP - VIEWPORT_PAD;
  const spaceAbove = anchor.top - MENU_GAP - VIEWPORT_PAD;
  const flipUp = spaceBelow < wanted && spaceAbove > spaceBelow;
  const maxHeight = Math.max(0, Math.min(wanted, Math.floor(flipUp ? spaceAbove : spaceBelow)));
  return {
    top: flipUp ? anchor.top - MENU_GAP - maxHeight : anchor.bottom + MENU_GAP,
    left: Math.max(VIEWPORT_PAD, Math.min(anchor.left, viewport.width - width - VIEWPORT_PAD)),
    minWidth,
    maxHeight,
    placement: flipUp ? "top" : "bottom",
  };
}

/**
 * Element a floating menu portals into. Outside an open modal `<dialog>` the page is inert, so
 * a menu portaled to `body` while one is open can be seen but not clicked: it goes into the
 * modal dialog holding `anchor`, else the last open modal dialog, else `body`. (A dialog is
 * not the containing block of `position: fixed`, so viewport coordinates still place it.)
 */
export function menuHost(anchor: Element | null | undefined, doc: Document): HTMLElement {
  const own = anchor?.closest<HTMLDialogElement>("dialog[open]");
  if (own?.matches(":modal")) return own;
  const modals = doc.querySelectorAll<HTMLDialogElement>("dialog:modal");
  return modals[modals.length - 1] ?? doc.body;
}
