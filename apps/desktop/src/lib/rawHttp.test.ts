import { describe, expect, it } from "vitest";
import {
  buildRawRequest,
  buildRawResponse,
  buildTrafficUrl,
  guessScheme,
  parseRawRequest,
  parseRawResponse,
} from "./rawHttp";

describe("raw HTTP messages", () => {
  it("round-trips an origin-form request with generated Host and an unchanged body", () => {
    const body = '  {"title":"draft"}\r\n\r\n';
    const raw = buildRawRequest({
      method: "PATCH",
      path: "/messages?id=2",
      hostPort: "localhost:3000",
      headers: { "Content-Type": "application/json", "X-Tag": "first\nsecond" },
      body,
    });
    expect(raw).toBe(
      `PATCH /messages?id=2 HTTP/1.1\nHost: localhost:3000\nContent-Type: application/json\nX-Tag: first\nX-Tag: second\n\n${body}`,
    );
    expect(parseRawRequest(raw)).toEqual({
      method: "PATCH",
      path: "/messages?id=2",
      headers: {
        Host: "localhost:3000",
        "Content-Type": "application/json",
        "X-Tag": "first\nsecond",
      },
      body,
    });
  });

  it("keeps a supplied Host instead of replacing it with the connection target", () => {
    const raw = buildRawRequest({
      method: "GET",
      path: "/",
      hostPort: "localhost:3000",
      headers: { host: "app.example.com" },
      body: "",
    });
    expect(raw).toBe("GET / HTTP/1.1\nhost: app.example.com\n\n");
  });

  it("parses absolute-form request targets and joins Cookie lines case-insensitively", () => {
    const url = "https://example.com:8443/messages?q=a%20b";
    const raw = `POST ${url} HTTP/1.1\r\nCookie: a=1\r\ncOoKiE: b=2\r\n\r\nline one\r\nline two`;
    expect(parseRawRequest(raw)).toEqual({
      method: "POST",
      path: "/messages?q=a%20b",
      url,
      headers: { Cookie: "a=1; b=2" },
      body: "line one\r\nline two",
    });
  });

  it("accepts a pasted request missing the blank line", () => {
    expect(parseRawRequest("GET / HTTP/1.1\r\nHost: example.com\r\n")).toEqual({
      method: "GET",
      path: "/",
      headers: { Host: "example.com" },
      body: "",
    });
    expect(parseRawRequest('POST / HTTP/1.1\nContent-Type: application/json\n{"a":1}').body).toBe(
      '{"a":1}',
    );
  });

  it("round-trips response status, repeated Set-Cookie lines, and the body", () => {
    const response = {
      statusCode: 200,
      headers: { "Set-Cookie": "a=1; Path=/\nb=2; Path=/" },
      body: "ready",
    };
    const raw = buildRawResponse(response);
    expect(raw).toBe("HTTP/1.1 200 OK\nSet-Cookie: a=1; Path=/\nSet-Cookie: b=2; Path=/\n\nready");
    expect(parseRawResponse(raw.replaceAll("\n", "\r\n"))).toEqual(response);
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
