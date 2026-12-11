import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { listenerStatus } from "../lib/proxyListener";
import { ProxyListenerSettings } from "./ProxyListenerSettings";

describe("ProxyListenerSettings live status", () => {
  it("shows the proxy the header started, not a status read once on mount", () => {
    const running = renderToStaticMarkup(
      <ProxyListenerSettings workspaceDir="/tmp/penta-lab" runningAddr="127.0.0.1:8788" />,
    );
    expect(running).toContain("Running on 127.0.0.1:8788.");
    expect(running).toContain(">running<");

    const stopped = renderToStaticMarkup(
      <ProxyListenerSettings workspaceDir="/tmp/penta-lab" runningAddr={null} />,
    );
    expect(stopped).toContain("Not running.");
    expect(stopped).toContain(">stopped<");
  });

  it("asks for a restart only when the running address differs from the saved one", () => {
    const saved = { bind_address: "127.0.0.1", port: 8788 };
    expect(listenerStatus(saved, "127.0.0.1:8788")).toEqual({
      running: true,
      restartRequired: false,
    });
    expect(listenerStatus({ ...saved, port: 9090 }, "127.0.0.1:8788").restartRequired).toBe(true);
    // An all-interfaces listener is reported by its loopback client address.
    expect(listenerStatus({ ...saved, bind_address: "0.0.0.0" }, "127.0.0.1:8788")).toEqual({
      running: true,
      restartRequired: false,
    });
    expect(listenerStatus({ bind_address: "::1", port: 8788 }, "[::1]:8788").restartRequired).toBe(
      false,
    );
    expect(listenerStatus(saved, null)).toEqual({ running: false, restartRequired: false });
  });
});
