import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { STARTER_PLUGINS } from "../lib/ipc";
import {
  computeInstallProgressPercent,
  describeInstallProgress,
  INSTALL_PROGRESS_EVENT_TYPE,
  type PluginInstallProgressState,
  PluginSidebar,
  parseInstallProgressPayload,
} from "./PluginSidebar";

describe("S2-4 — PluginSidebar inline install progress bars & stage badges", () => {
  it("renders all 5 progress stages with accurate badges and ARIA progressbar attributes", () => {
    const samplePlugins = STARTER_PLUGINS.slice(0, 6);
    const [pDownload, pVerify, pExtract, pReady, pFailed, pIdle] = samplePlugins;
    expect(pDownload && pVerify && pExtract && pReady && pFailed && pIdle).toBeTruthy();
    if (!pDownload || !pVerify || !pExtract || !pReady || !pFailed || !pIdle) {
      return;
    }

    const progressMap: Record<string, PluginInstallProgressState> = {
      [pDownload.id]: {
        plugin_id: pDownload.id,
        stage: "downloading",
        bytes_downloaded: 512 * 1024,
        total_bytes: 1024 * 1024,
      },
      [pVerify.id]: {
        plugin_id: pVerify.id,
        stage: "verifying_sha256",
      },
      [pExtract.id]: {
        plugin_id: pExtract.id,
        stage: "extracting",
      },
      [pReady.id]: {
        plugin_id: pReady.id,
        stage: "ready",
      },
      [pFailed.id]: {
        plugin_id: pFailed.id,
        stage: "failed",
        reason: "SHA-256 verification failed: checksum mismatch",
      },
    };

    const html = renderToStaticMarkup(
      <PluginSidebar
        plugins={samplePlugins}
        activeGuide={pDownload}
        onSelectGuide={() => {}}
        onRequestInstall={() => {}}
        onPasteToTerminal={() => {}}
        installProgressByPlugin={progressMap}
      />,
    );

    // All 5 stage badges render
    expect(html).toContain("Downloading");
    expect(html).toContain("Verifying SHA-256");
    expect(html).toContain("Extracting");
    expect(html).toContain("Ready");
    expect(html).toContain("Failed");

    // Progressbar ARIA semantics across all 5 active plugins
    const progressbarMatches = html.match(/role="progressbar"/g) ?? [];
    expect(progressbarMatches).toHaveLength(5);

    expect(html).toContain(`aria-label="${pDownload.name} install progress"`);
    expect(html).toContain('aria-valuemin="0"');
    expect(html).toContain('aria-valuemax="100"');
    expect(html).toContain('aria-valuenow="50"');
    expect(html).toContain("512.0 KB / 1.0 MB (50%)");

    expect(html).toContain(`aria-label="${pVerify.name} install progress"`);
    expect(html).toContain('aria-valuenow="80"');
    expect(html).toContain("Checking digest");

    expect(html).toContain(`aria-label="${pExtract.name} install progress"`);
    expect(html).toContain('aria-valuenow="92"');
    expect(html).toContain("Confined unpack");

    expect(html).toContain(`aria-label="${pReady.name} install progress"`);
    expect(html).toContain('aria-valuenow="100"');
    expect(html).toContain("Verified");

    expect(html).toContain(`aria-label="${pFailed.name} install progress"`);
    expect(html).toContain('aria-valuenow="0"');
    expect(html).toContain("SHA-256 verification failed: checksum mismatch");

    // Idle plugin keeps its normal status label
    expect(html).toContain("Not found");
  });

  it("parses direct and EventBus-wrapped install progress payloads and rejects malformed input", () => {
    expect(
      parseInstallProgressPayload({
        event_type: INSTALL_PROGRESS_EVENT_TYPE,
        plugin_id: "httpx",
        stage: "downloading",
        bytes_downloaded: 2048,
        total_bytes: 4096,
      }),
    ).toEqual({
      plugin_id: "httpx",
      stage: "downloading",
      bytes_downloaded: 2048,
      total_bytes: 4096,
    });

    // Wrapped WorkspaceEvent envelope (as forwarded over `penta://event`)
    expect(
      parseInstallProgressPayload({
        id: 42,
        actor: "plugin",
        kind: "plugin_installed",
        payload: {
          event_type: INSTALL_PROGRESS_EVENT_TYPE,
          plugin_id: "nuclei",
          stage: "verifying_sha256",
        },
      }),
    ).toEqual({
      plugin_id: "nuclei",
      stage: "verifying_sha256",
    });

    expect(
      parseInstallProgressPayload({
        event_type: INSTALL_PROGRESS_EVENT_TYPE,
        plugin_id: "ffuf",
        stage: "extracting",
      }),
    ).toEqual({ plugin_id: "ffuf", stage: "extracting" });

    expect(
      parseInstallProgressPayload({
        event_type: INSTALL_PROGRESS_EVENT_TYPE,
        plugin_id: "trivy",
        stage: "ready",
      }),
    ).toEqual({ plugin_id: "trivy", stage: "ready" });

    expect(
      parseInstallProgressPayload({
        event_type: INSTALL_PROGRESS_EVENT_TYPE,
        plugin_id: "sqlmap",
        stage: "failed",
        reason: "archive escape blocked",
      }),
    ).toEqual({
      plugin_id: "sqlmap",
      stage: "failed",
      reason: "archive escape blocked",
    });

    // Malformed / unrelated payloads fail closed with null
    for (const invalid of [
      null,
      "string",
      42,
      [],
      { event_type: "other", plugin_id: "httpx", stage: "ready" },
      { event_type: INSTALL_PROGRESS_EVENT_TYPE, plugin_id: "   ", stage: "ready" },
      { event_type: INSTALL_PROGRESS_EVENT_TYPE, plugin_id: "httpx", stage: "unknown" },
      {
        event_type: INSTALL_PROGRESS_EVENT_TYPE,
        plugin_id: "httpx",
        stage: "downloading",
        bytes_downloaded: -10,
      },
      {
        event_type: INSTALL_PROGRESS_EVENT_TYPE,
        plugin_id: "httpx",
        stage: "downloading",
        bytes_downloaded: Number.NaN,
      },
    ]) {
      expect(parseInstallProgressPayload(invalid)).toBeNull();
    }
  });

  it("clamps progress percentages and escapes HTML in failure reasons with zero dangerouslySetInnerHTML", () => {
    expect(
      computeInstallProgressPercent({
        plugin_id: "httpx",
        stage: "downloading",
        bytes_downloaded: 5000,
        total_bytes: 1000,
      }),
    ).toBe(100);

    expect(
      computeInstallProgressPercent({
        plugin_id: "httpx",
        stage: "downloading",
        bytes_downloaded: 256,
        total_bytes: null,
      }),
    ).toBe(15);

    const longReason = "x".repeat(200);
    const meta = describeInstallProgress({
      plugin_id: "httpx",
      stage: "failed",
      reason: longReason,
    });
    expect(meta.detail.length).toBeLessThan(longReason.length);
    expect(meta.detail.endsWith("…")).toBe(true);

    const first = STARTER_PLUGINS[0];
    expect(first).toBeDefined();
    if (first) {
      const html = renderToStaticMarkup(
        <PluginSidebar
          plugins={[first]}
          activeGuide={first}
          onSelectGuide={() => {}}
          onRequestInstall={() => {}}
          onPasteToTerminal={() => {}}
          installProgressByPlugin={{
            [first.id]: {
              plugin_id: first.id,
              stage: "failed",
              reason: "<img src=x onerror=alert(1)>",
            },
          }}
        />,
      );
      expect(html).not.toContain("<img src=x");
      expect(html).toContain("&lt;img src=x onerror=alert(1)&gt;");
    }
  });
});
