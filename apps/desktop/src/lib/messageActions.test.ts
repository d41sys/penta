import { invoke } from "@tauri-apps/api/core";
import { afterEach, describe, expect, it, vi } from "vitest";
import { eventChord } from "./keymap";
import {
  buildCurlCommand,
  type MessageSelection,
  messageActionsFor,
  messageShortcutAction,
  registerWorkbenchMessageActions,
  runMessageAction,
} from "./messageActions";
import { buildRawRequest } from "./rawHttp";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));

const record = {
  id: 42,
  method: "POST",
  host: "example.test:9443",
  path: "/preview?lang=en",
  scheme: "https",
  tool: "proxy",
  status_code: 201,
  request_headers_json: JSON.stringify([
    ["Host", "example.test:9443"],
    ["Content-Type", "text/plain"],
    ["X-Request-Id", "fixture-42"],
  ]),
  response_headers_json: JSON.stringify([
    ["Set-Cookie", "theme=dark"],
    ["Set-Cookie", "lang=en"],
  ]),
};
const requestBody = "two lines\nwith trailing space \n";
const historyRow: MessageSelection = { ref: { kind: "traffic", id: 42 }, side: "request" };
let unregister: (() => void) | undefined;

afterEach(() => {
  unregister?.();
  vi.resetAllMocks();
  vi.unstubAllGlobals();
});

function mountActions() {
  const openRepeater = vi.fn();
  const openComparer = vi.fn();
  const openDecoder = vi.fn();
  const openIntruder = vi.fn();
  const openSequencer = vi.fn();
  const copyText = vi.fn();
  const changeScope = vi.fn();
  unregister = registerWorkbenchMessageActions({
    openRepeater,
    openComparer,
    openDecoder,
    openIntruder,
    openSequencer,
    copyText,
    changeScope,
  });
  vi.stubGlobal("window", { __TAURI_INTERNALS__: {} });
  vi.mocked(invoke).mockResolvedValue({
    record,
    request_body: requestBody,
    response_body: "created\n",
    request_body_b64: btoa(requestBody),
    response_body_b64: btoa("created\n"),
  });
  return {
    openRepeater,
    openComparer,
    openDecoder,
    openIntruder,
    openSequencer,
    copyText,
    changeScope,
  };
}

describe("HTTP message actions", () => {
  it("sends a history row to Intruder with every header and the body", async () => {
    const { openIntruder } = mountActions();
    await runMessageAction("intruder", historyRow);
    expect(invoke).toHaveBeenCalledWith("get_traffic", { id: 42 });
    expect(openIntruder).toHaveBeenCalledWith({
      method: "POST",
      url: "https://example.test:9443/preview?lang=en",
      headers: [
        ["Host", "example.test:9443"],
        ["Content-Type", "text/plain"],
        ["X-Request-Id", "fixture-42"],
      ],
      body: requestBody,
      bodyB64: btoa(requestBody),
    });
  });

  it("sends a history row to Sequencer as a replayable request", async () => {
    const { openSequencer } = mountActions();
    await runMessageAction("sequencer", historyRow);
    expect(openSequencer).toHaveBeenCalledOnce();
    expect(openSequencer.mock.lastCall?.[0]).toMatchObject({
      method: "POST",
      url: "https://example.test:9443/preview?lang=en",
      body: "two lines\nwith trailing space \n",
    });
  });

  it("loads a history row into Repeater with its scheme and complete raw request", async () => {
    const { openRepeater } = mountActions();
    await runMessageAction("repeater", historyRow);
    expect(openRepeater).toHaveBeenCalledOnce();
    const request = openRepeater.mock.lastCall?.[0];
    expect(request?.url).toBe("https://example.test:9443/preview?lang=en");
    expect(
      request && buildRawRequest({ ...request, path: record.path, hostPort: record.host }),
    ).toBe(
      "POST /preview?lang=en HTTP/1.1\nHost: example.test:9443\nContent-Type: text/plain\nX-Request-Id: fixture-42\n\ntwo lines\nwith trailing space \n",
    );
  });

  it("compares the chosen response in the right slot and decodes the selected substring", async () => {
    const { openComparer, openDecoder } = mountActions();
    const response: MessageSelection = { ...historyRow, side: "response", text: "theme=dark" };
    await runMessageAction("comparer", response, { slot: "right" });
    await runMessageAction("decoder", response);
    expect(openComparer).toHaveBeenCalledWith({
      right: "HTTP/1.1 201 Created\nSet-Cookie: theme=dark\nSet-Cookie: lang=en\n\ncreated\n",
    });
    expect(openDecoder).toHaveBeenCalledWith("theme=dark");
  });

  it("copies the stored HTTPS URL and scopes the message host including its port", async () => {
    const { copyText, changeScope } = mountActions();
    await runMessageAction("copy_url", historyRow);
    await runMessageAction("scope_add", historyRow);
    await runMessageAction("scope_remove", historyRow);
    expect(copyText).toHaveBeenCalledWith(
      "https://example.test:9443/preview?lang=en",
      "URL copied",
    );
    expect(changeScope.mock.calls).toEqual([
      ["example.test:9443", true],
      ["example.test:9443", false],
    ]);
  });

  it("hides sinks that are unavailable", () => {
    mountActions();
    expect(messageActionsFor(historyRow).map(({ id }) => id)).toEqual([
      "repeater",
      "intruder",
      "comparer",
      "decoder",
      "sequencer",
      "scope_add",
      "scope_remove",
      "copy_url",
      "copy_curl",
    ]);
    expect(
      messageActionsFor({ ref: { kind: "intercept", id: 1 }, side: "response" }).map(
        ({ id }) => id,
      ),
    ).not.toContain("repeater");
    expect(
      messageActionsFor({ ...historyRow, side: "response", analysisOnly: true }).map(
        ({ id }) => id,
      ),
    ).toEqual(["comparer", "decoder"]);
  });

  it("quotes cURL data literally instead of reading local files or globbing URLs", () => {
    const cmd = buildCurlCommand({
      method: "POST",
      url: "https://example.test/search?q=it's",
      headers: [
        ["Host", "example.test"],
        ["X-Name", "O'Reilly"],
        ["Content-Length", "3"],
      ],
      body: "@fixture.txt \n ",
    });
    expect(cmd).toBe(
      [
        "curl --globoff -i -X 'POST'",
        "  -H 'X-Name: O'\\''Reilly'",
        "  --data-raw '@fixture.txt \n '",
        "  -- 'https://example.test/search?q=it'\\''s'",
      ].join(" \\\n"),
    );
  });

  it("builds cURL with every repeated header line and the exact body bytes", () => {
    const cmd = buildCurlCommand({
      method: "PUT",
      url: "https://example.test/upload",
      headers: [
        ["X-Forwarded-For", "10.0.0.1"],
        ["Accept", "*/*"],
        ["X-Forwarded-For", "10.0.0.2"],
        ["X-Empty", ""],
      ],
      body: "",
      // 00 ff 25 27 5c 41: NUL, invalid UTF-8, then %, ', \ and A
      bodyB64: btoa(String.fromCharCode(0x00, 0xff, 0x25, 0x27, 0x5c, 0x41)),
    });
    expect(cmd).toBe(
      [
        "printf '\\000\\377\\045\\047\\134A' | curl --globoff -i -X 'PUT'",
        "  -H 'X-Forwarded-For: 10.0.0.1'",
        "  -H 'Accept: */*'",
        "  -H 'X-Forwarded-For: 10.0.0.2'",
        "  -H 'X-Empty;'",
        "  --data-binary @-",
        "  -- 'https://example.test/upload'",
      ].join(" \\\n"),
    );
  });

  it("sends a held binary intercept to Repeater with its scheme and exact bytes", async () => {
    const { openRepeater } = mountActions();
    vi.mocked(invoke).mockResolvedValue([
      {
        id: 7,
        phase: "request",
        method: "POST",
        scheme: "https",
        host: "shop.test:3443",
        path: "/upload",
        headers: [["Content-Type", "application/octet-stream"]],
        body_b64: "AP8=",
        body_text: null,
      },
    ]);
    await runMessageAction("repeater", { ref: { kind: "intercept", id: 7 }, side: "request" });
    expect(openRepeater.mock.lastCall?.[0]).toEqual({
      method: "POST",
      url: "https://shop.test:3443/upload",
      headers: [["Content-Type", "application/octet-stream"]],
      body: "",
      bodyB64: "AP8=",
    });
  });
});

describe("message shortcuts", () => {
  it("maps ⌘R to Repeater and ⌘I to Intruder, and nothing else", () => {
    mountActions();
    expect(messageShortcutAction(eventChord(keyDown("r", "KeyR"), true) ?? "")).toBe("repeater");
    expect(messageShortcutAction(eventChord(keyDown("i", "KeyI"), true) ?? "")).toBe("intruder");
    expect(messageShortcutAction(eventChord(keyDown("d", "KeyD"), true) ?? "")).toBeUndefined();
    expect(messageShortcutAction("mod+shift+r")).toBeUndefined();
  });

  it("has no shortcut before the workbench registers its actions", () => {
    expect(messageShortcutAction("mod+r")).toBeUndefined();
  });
});

function keyDown(key: string, code: string) {
  return { key, code, metaKey: true, ctrlKey: false, altKey: false, shiftKey: false };
}
