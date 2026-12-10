import { describe, expect, it } from "vitest";
import {
  bodyTextUnedited,
  buildRawRequest,
  buildRawResponse,
  buildTrafficUrl,
  guessScheme,
  parseRawRequest,
  parseRawResponse,
  setHeader,
  toWireRequest,
} from "./rawHttp";

describe("raw HTTP messages", () => {
  it("round-trips an origin-form request with generated Host and an unchanged body", () => {
    const body = '  {"title":"draft"}\r\n\r\n';
    const raw = buildRawRequest({
      method: "PATCH",
      path: "/messages?id=2",
      hostPort: "localhost:3000",
      headers: [
        ["Content-Type", "application/json"],
        ["X-Tag", "first"],
        ["X-Tag", "second"],
      ],
      body,
    });
    expect(raw).toBe(
      `PATCH /messages?id=2 HTTP/1.1\nHost: localhost:3000\nContent-Type: application/json\nX-Tag: first\nX-Tag: second\n\n${body}`,
    );
    expect(parseRawRequest(raw)).toEqual({
      method: "PATCH",
      path: "/messages?id=2",
      headers: [
        ["Host", "localhost:3000"],
        ["Content-Type", "application/json"],
        ["X-Tag", "first"],
        ["X-Tag", "second"],
      ],
      body,
      httpVersion: "HTTP/1.1",
    });
  });

  it("keeps a supplied Host instead of replacing it with the connection target", () => {
    const raw = buildRawRequest({
      method: "GET",
      path: "/",
      hostPort: "localhost:3000",
      headers: [["host", "app.example.com"]],
      body: "",
    });
    expect(raw).toBe("GET / HTTP/1.1\nhost: app.example.com\n\n");
  });

  it("parses absolute-form targets and keeps repeated Cookie lines separate", () => {
    const url = "https://example.com:8443/messages?q=a%20b";
    const raw = `POST ${url} HTTP/1.1\r\nCookie: a=1\r\ncOoKiE: b=2\r\n\r\nline one\r\nline two`;
    expect(parseRawRequest(raw)).toEqual({
      method: "POST",
      path: "/messages?q=a%20b",
      url,
      headers: [
        ["Cookie", "a=1"],
        ["cOoKiE", "b=2"],
      ],
      body: "line one\r\nline two",
      httpVersion: "HTTP/1.1",
    });
  });

  it("parses two Vary lines in wire order, keeping each name's case", () => {
    const { headers } = parseRawResponse(
      "HTTP/1.1 200 OK\r\nVary: Origin\r\nContent-Type: text/plain\r\nvary: Accept-Encoding\r\n\r\nok",
    );
    expect(headers).toEqual([
      ["Vary", "Origin"],
      ["Content-Type", "text/plain"],
      ["vary", "Accept-Encoding"],
    ]);
  });

  it("round-trips repeated headers and HTTP/1.0 through build and parse", () => {
    const request = parseRawRequest(
      buildRawRequest({
        method: "GET",
        path: "/old",
        hostPort: "legacy.test",
        headers: [
          ["Accept", "text/html"],
          ["X-Forwarded-For", "10.0.0.1"],
          ["X-Forwarded-For", "10.0.0.2"],
        ],
        body: "",
        httpVersion: "HTTP/1.0",
      }),
    );
    expect(request.httpVersion).toBe("HTTP/1.0");
    expect(request.headers).toEqual([
      ["Host", "legacy.test"],
      ["Accept", "text/html"],
      ["X-Forwarded-For", "10.0.0.1"],
      ["X-Forwarded-For", "10.0.0.2"],
    ]);
    expect(buildRawRequest({ ...request, hostPort: "legacy.test" })).toBe(
      "GET /old HTTP/1.0\nHost: legacy.test\nAccept: text/html\nX-Forwarded-For: 10.0.0.1\nX-Forwarded-For: 10.0.0.2\n\n",
    );

    const response = {
      statusCode: 200,
      headers: [
        ["Set-Cookie", "a=1; Path=/"],
        ["Set-Cookie", "b=2; Path=/"],
      ] as [string, string][],
      body: "ready",
      httpVersion: "HTTP/1.0",
    };
    const raw = buildRawResponse(response);
    expect(raw).toBe("HTTP/1.0 200 OK\nSet-Cookie: a=1; Path=/\nSet-Cookie: b=2; Path=/\n\nready");
    expect(parseRawResponse(raw.replaceAll("\n", "\r\n"))).toEqual(response);
  });

  it("accepts a pasted request missing the blank line", () => {
    expect(parseRawRequest("GET / HTTP/1.1\r\nHost: example.com\r\n")).toEqual({
      method: "GET",
      path: "/",
      headers: [["Host", "example.com"]],
      body: "",
      httpVersion: "HTTP/1.1",
    });
    expect(parseRawRequest('POST / HTTP/1.1\nContent-Type: application/json\n{"a":1}').body).toBe(
      '{"a":1}',
    );
  });

  it("replaces a header in place and drops its later repeats", () => {
    expect(
      setHeader(
        [
          ["authorization", "old"],
          ["Accept", "*/*"],
          ["Authorization", "older"],
        ],
        "Authorization",
        "new",
      ),
    ).toEqual([
      ["authorization", "new"],
      ["Accept", "*/*"],
    ]);
    expect(setHeader([], "X-A", "1")).toEqual([["X-A", "1"]]);
  });

  it("treats an untouched CRLF body from a text area as unedited, and a real edit as edited", () => {
    const multipart = '--XyZ\r\nContent-Disposition: form-data; name="f"\r\n\r\nhi\r\n--XyZ--\r\n';
    const shown = multipart.replace(/\r\n/g, "\n");
    expect(bodyTextUnedited(multipart, multipart)).toBe(true);
    expect(bodyTextUnedited(shown, multipart)).toBe(true);
    expect(bodyTextUnedited(shown.replace("hi", "ho"), multipart)).toBe(false);
    expect(bodyTextUnedited("a\nb", "a\rb")).toBe(true);
    expect(bodyTextUnedited("", "x")).toBe(false);
  });

  it("sends exact body bytes when known, else the UTF-8 of the text", () => {
    const base = { method: "POST", url: "https://a.test/", headers: [] };
    expect(toWireRequest({ ...base, body: "", bodyB64: "AP8=" }).bodyB64).toBe("AP8=");
    expect(toWireRequest({ ...base, body: "é" }).bodyB64).toBe("w6k=");
  });

  it("guesses HTTPS for the expected ports, including bracketed IPv6 hosts", () => {
    expect(guessScheme("example.com:443")).toBe("https");
    expect(guessScheme("[::1]:8443")).toBe("https");
    expect(guessScheme("localhost:3000")).toBe("http");
  });

  it("uses the recorded scheme instead of guessing it from the port", () => {
    expect(buildTrafficUrl({ host: "example.com:9443", path: "status?a=1", scheme: "https" })).toBe(
      "https://example.com:9443/status?a=1",
    );
    expect(buildTrafficUrl({ host: "[::1]:443", path: "/", scheme: "http" })).toBe(
      "http://[::1]:443/",
    );
  });

  it("falls back to the port only when the recorded scheme is unknown", () => {
    expect(buildTrafficUrl({ host: "[::1]:8443", path: "/", scheme: "unknown" })).toBe(
      "https://[::1]:8443/",
    );
    expect(buildTrafficUrl({ host: "localhost:3000", path: "/" })).toBe("http://localhost:3000/");
  });
});
