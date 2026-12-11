import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

vi.mock("@xterm/xterm", () => ({
  Terminal: class MockTerminal {
    cols = 100;
    rows = 26;
    options: Record<string, unknown> = {};
    loadAddon() {}
    open() {}
    onData() {
      return { dispose() {} };
    }
    write() {}
    clear() {}
    focus() {}
    resize() {}
    getSelection() {
      return "";
    }
    dispose() {}
  },
}));

vi.mock("@xterm/addon-web-links", () => ({ WebLinksAddon: class {} }));

vi.mock("@xterm/addon-fit", () => ({
  FitAddon: class MockFitAddon {
    proposeDimensions() {
      return { cols: 100, rows: 26 };
    }
  },
}));

import { placeAnchoredMenu } from "../lib/anchoredMenu";
import { STARTER_PLUGINS } from "../lib/ipc";
import { bindTerminalOutputListener, sanitizeTerminalPaste } from "../lib/terminalPool";
import { CommandPalette, type PaletteAction } from "./CommandPalette";
import { ContextMenu, type ContextMenuState, clampMenuPosition } from "./ContextMenu";
import { buildSiteMapEndpointUrl } from "./DualGraphPane";
import { type AppNotification, formatRelativeTime, NotificationCenter } from "./NotificationCenter";
import { PluginSidebar, validateMcpServerUrl } from "./PluginSidebar";
import { ProSelect } from "./ProSelect";
import { TerminalPane } from "./TerminalPane";

const ESC = String.fromCharCode(0x1b);
const BEL = String.fromCharCode(0x07);
const NUL = String.fromCharCode(0x00);
const DEL = String.fromCharCode(0x7f);
const C1_CSI = String.fromCharCode(0x9b);

describe("Wave 5 hardening — terminalPool paste & listener safety", () => {
  it("strips ANSI CSI, OSC, bare ESC, C0/C1 control chars, and collapses newlines", () => {
    const csiPayload = `${ESC}[31mcurl${ESC}[0m ${ESC}[?2004lhttp://127.0.0.1:3000`;
    expect(sanitizeTerminalPaste(csiPayload)).toBe("curl http://127.0.0.1:3000");

    const oscBelPayload = `${ESC}]0;fake-title${BEL}whoami`;
    expect(sanitizeTerminalPaste(oscBelPayload)).toBe("whoami");

    const oscStPayload = `${ESC}]52;c;YWJj${ESC}\\echo ok`;
    expect(sanitizeTerminalPaste(oscStPayload)).toBe("echo ok");

    const bareEscAndControls = `${ESC}id${NUL}${DEL}${C1_CSI}31m_done\u0085`;
    expect(sanitizeTerminalPaste(bareEscAndControls)).toBe("id_done");

    const multilineInjection = "echo safe\r\nrm -rf /\nid\n";
    const sanitized = sanitizeTerminalPaste(multilineInjection);
    expect(sanitized).toBe("echo safe rm -rf / id");
    expect(sanitized).not.toContain("\n");
    expect(sanitized).not.toContain("\r");

    expect(sanitizeTerminalPaste(`${ESC}[2J${ESC}[H\r\n`)).toBe("");
    expect(sanitizeTerminalPaste("curl -sS 'http://127.0.0.1:3000/api?a=1&b=2'")).toBe(
      "curl -sS 'http://127.0.0.1:3000/api?a=1&b=2'",
    );
  });

  it("immediately unregisters a late-resolving pty://output listener if disposed mid-await", async () => {
    const deferred: { resolve: ((unlisten: () => void) => void) | null } = { resolve: null };
    let unlistenCalls = 0;

    const entry = {
      disposed: false,
      unlisten: null as (() => void) | null,
    };

    const pending = bindTerminalOutputListener(
      entry,
      () =>
        new Promise<() => void>((resolve) => {
          deferred.resolve = resolve;
        }),
    );

    // Simulate disposeTerminal firing while listenNative is still pending.
    entry.disposed = true;
    deferred.resolve?.(() => {
      unlistenCalls += 1;
    });

    const attached = await pending;
    expect(attached).toBe(false);
    expect(unlistenCalls).toBe(1);
    expect(entry.unlisten).toBeNull();
  });

  it("attaches listener cleanly when active and disposes previous handle on rebind", async () => {
    let firstDisposed = 0;
    let secondDisposed = 0;
    const entry = {
      disposed: false,
      unlisten: null as (() => void) | null,
    };

    const first = await bindTerminalOutputListener(entry, async () => () => {
      firstDisposed += 1;
    });
    expect(first).toBe(true);
    expect(entry.unlisten).not.toBeNull();

    const second = await bindTerminalOutputListener(entry, async () => () => {
      secondDisposed += 1;
    });
    expect(second).toBe(true);
    expect(firstDisposed).toBe(1);
    expect(secondDisposed).toBe(0);
    entry.unlisten?.();
    expect(secondDisposed).toBe(1);
  });
});

describe("Wave 5 hardening — PluginSidebar & DualGraphPane helpers", () => {
  it("validateMcpServerUrl allows only http: and https: URLs and rejects unsafe schemes", () => {
    expect(validateMcpServerUrl("https://mcp.example.com/mcp")).toBe("https://mcp.example.com/mcp");
    expect(validateMcpServerUrl("  http://127.0.0.1:8080/sse  ")).toBe("http://127.0.0.1:8080/sse");
    expect(validateMcpServerUrl("HTTPS://mcp.example.com/v1?token=1")).toBe(
      "https://mcp.example.com/v1?token=1",
    );

    expect(validateMcpServerUrl("javascript:alert(1)")).toBeNull();
    expect(validateMcpServerUrl("file:///etc/passwd")).toBeNull();
    expect(validateMcpServerUrl("data:text/html,<h1>x</h1>")).toBeNull();
    expect(validateMcpServerUrl("ftp://files.example.com/mcp")).toBeNull();
    expect(validateMcpServerUrl("ws://mcp.example.com/socket")).toBeNull();
    expect(validateMcpServerUrl("http://")).toBeNull();
    expect(validateMcpServerUrl("not a valid url")).toBeNull();
    expect(validateMcpServerUrl("")).toBeNull();
    expect(validateMcpServerUrl("https://evil.example.com/\r\ninjected")).toBeNull();
  });

  it("buildSiteMapEndpointUrl normalizes schemes and leading path slashes", () => {
    expect(buildSiteMapEndpointUrl("127.0.0.1:3000", "/api/invoices/101")).toBe(
      "http://127.0.0.1:3000/api/invoices/101",
    );
    expect(buildSiteMapEndpointUrl("https://api.example.com", "v1/users")).toBe(
      "https://api.example.com/v1/users",
    );
    expect(buildSiteMapEndpointUrl("http://localhost:8080/", "///health")).toBe(
      "http://localhost:8080/health",
    );
    expect(buildSiteMapEndpointUrl("HTTPS://API.EXAMPLE.COM/", "")).toBe(
      "https://API.EXAMPLE.COM/",
    );
    expect(buildSiteMapEndpointUrl("127.0.0.1:3000", "search?next=//target")).toBe(
      "http://127.0.0.1:3000/search?next=//target",
    );
  });
});

describe("Wave 5 hardening — viewport clamping & relative time helpers", () => {
  it("clampMenuPosition clamps coordinates within viewport bounds", () => {
    expect(clampMenuPosition(100, 120, 200, 150, 1280, 800)).toEqual({ left: 100, top: 120 });
    expect(clampMenuPosition(1200, 750, 200, 150, 1280, 800)).toEqual({ left: 1072, top: 642 });
    expect(clampMenuPosition(-50, -20, 200, 150, 1280, 800)).toEqual({ left: 8, top: 8 });
    expect(clampMenuPosition(50, 50, 300, 300, 200, 200)).toEqual({ left: 8, top: 8 });
  });

  it("placeAnchoredMenu sits 4px off the trigger, flips up when it does not fit, clamps edges", () => {
    const viewport = { width: 1280, height: 800 };
    const below = placeAnchoredMenu(
      { top: 40, bottom: 72, left: 100, width: 140 },
      { width: 120, height: 128 },
      viewport,
      148,
    );
    expect(below).toEqual({
      top: 76,
      left: 100,
      minWidth: 148,
      maxHeight: 128,
      placement: "bottom",
    });

    const flipped = placeAnchoredMenu(
      { top: 720, bottom: 752, left: 100, width: 140 },
      { width: 160, height: 158 },
      viewport,
    );
    expect(flipped.placement).toBe("top");
    expect(flipped.top + flipped.maxHeight).toBe(720 - 4);
    expect(flipped.maxHeight).toBe(158);

    const tall = placeAnchoredMenu(
      { top: 40, bottom: 72, left: 100, width: 140 },
      { width: 160, height: 900 },
      viewport,
    );
    expect(tall.maxHeight).toBe(280);

    const rightEdge = placeAnchoredMenu(
      { top: 50, bottom: 82, left: 1250, width: 140 },
      { width: 200, height: 100 },
      viewport,
    );
    expect(rightEdge.left).toBe(1280 - 200 - 8);
  });

  it("formatRelativeTime formats timestamps deterministically", () => {
    const now = 1_700_000_000_000;
    expect(formatRelativeTime(now - 3_000, now)).toBe("just now");
    expect(formatRelativeTime(now - 45_000, now)).toBe("45s ago");
    expect(formatRelativeTime(now - 5 * 60_000, now)).toBe("5m ago");
    expect(formatRelativeTime(now - 3 * 3_600_000, now)).toBe("3h ago");
    expect(formatRelativeTime(now - 2 * 86_400_000, now)).toBe("2d ago");
  });
});

describe("Wave 5 hardening — SSR markup & WCAG 2.1 AA semantics", () => {
  it("PluginSidebar CLI Tools tab has zero duplicated Remote MCP runner inputs", () => {
    const html = renderToStaticMarkup(
      <PluginSidebar
        plugins={STARTER_PLUGINS}
        activeGuide={STARTER_PLUGINS[0] ?? null}
        onSelectGuide={() => {}}
        onRequestInstall={() => {}}
        onPasteToTerminal={() => {}}
      />,
    );
    expect(html).not.toContain('aria-label="Remote MCP tool name"');
    expect(html).not.toContain('aria-label="Remote MCP JSON arguments"');
    expect(html).not.toContain("SSRF-guarded HTTP/SSE");
  });

  it("ContextMenu renders WAI-ARIA menu, menuitem, separator, and disabled semantics", () => {
    const menu: ContextMenuState = {
      x: 40,
      y: 40,
      entries: [
        { type: "item", id: "copy", label: "Copy", onSelect: () => {} },
        { type: "sep", id: "sep-1" },
        { type: "item", id: "clear", label: "Clear", disabled: true, onSelect: () => {} },
      ],
    };
    const html = renderToStaticMarkup(<ContextMenu menu={menu} onClose={() => {}} />);
    expect(html).toContain('role="menu"');
    expect(html).toContain('role="menuitem"');
    expect(html).toContain("<hr ");
    expect(html).toContain('tabindex="0"');
    expect(html).toContain('aria-disabled="true"');
  });

  it("CommandPalette renders WAI-ARIA combobox, listbox, option, and activedescendant", () => {
    const actions: PaletteAction[] = [
      { id: "open-term", label: "New Terminal", group: "Workspace", run: () => {} },
      { id: "open-proxy", label: "Open Proxy", group: "Network", run: () => {} },
    ];
    const html = renderToStaticMarkup(<CommandPalette open actions={actions} onClose={() => {}} />);
    expect(html).toContain('role="dialog"');
    expect(html).toContain('aria-modal="true"');
    expect(html).toContain('role="combobox"');
    expect(html).toContain('aria-expanded="true"');
    expect(html).toContain("aria-controls=");
    expect(html).toContain("aria-activedescendant=");
    expect(html).toContain('role="listbox"');
    expect(html).toContain('role="option"');
    expect(html).toContain('aria-selected="true"');
  });

  it("ProSelect renders WAI-ARIA combobox with aria-controls", () => {
    const html = renderToStaticMarkup(
      <ProSelect
        ariaLabel="HTTP method"
        value="GET"
        options={[
          { value: "GET", label: "GET" },
          { value: "POST", label: "POST" },
        ]}
        onChange={() => {}}
      />,
    );
    expect(html).toContain('role="combobox"');
    expect(html).toContain('aria-haspopup="listbox"');
    expect(html).toContain('aria-expanded="false"');
    expect(html).toContain("aria-controls=");
  });

  it("NotificationCenter renders role=log, aria-live=polite, and accessible close button", () => {
    const items: AppNotification[] = [
      {
        id: "n-1",
        title: "Scan finished",
        detail: "2 verified findings",
        tone: "ok",
        timestamp: Date.now() - 30_000,
        read: false,
      },
    ];
    const html = renderToStaticMarkup(
      <NotificationCenter
        open
        notifications={items}
        onClose={() => {}}
        onMarkAllRead={() => {}}
        onClearAll={() => {}}
      />,
    );
    expect(html).toContain('role="log"');
    expect(html).toContain('aria-live="polite"');
    expect(html).toContain('aria-label="Close notifications"');

    const emptyHtml = renderToStaticMarkup(
      <NotificationCenter
        open
        notifications={[]}
        onClose={() => {}}
        onMarkAllRead={() => {}}
        onClearAll={() => {}}
      />,
    );
    expect(emptyHtml).toContain('role="log"');
    expect(emptyHtml).toContain("No notifications yet");
  });

  it("TerminalPane renders accessible landmark host container", () => {
    const html = renderToStaticMarkup(<TerminalPane sessionId="shell-1" activeTab focused />);
    expect(html).toContain('aria-label="Terminal session shell-1"');
  });
});
