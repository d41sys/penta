import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { ContextMenu } from "./ContextMenu";

describe("ContextMenu submenus", () => {
  it("draws a submenu as a closed menuitem that announces its popup, its items unrendered", () => {
    const html = renderToStaticMarkup(
      <ContextMenu
        menu={{
          x: 10,
          y: 10,
          entries: [
            { type: "item", id: "repeat", label: "Send to Repeater", onSelect: () => {} },
            {
              type: "submenu",
              id: "highlight",
              label: "Highlight",
              entries: [{ type: "item", id: "red", label: "Red", onSelect: () => {} }],
            },
          ],
        }}
        onClose={() => {}}
      />,
    );
    expect(html).toMatch(/role="menuitem"[^>]*aria-haspopup="menu" aria-expanded="false"/);
    expect(html).toContain("<span>Highlight</span>");
    expect(html).toContain("tern-ctx-sub-chevron");
    expect(html).not.toContain(">Red<");
  });
});
