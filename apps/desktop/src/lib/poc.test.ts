import { describe, expect, it } from "vitest";
import { buildClickjackPoc, buildCsrfPoc, defaultClickjackOptions, framingVerdict } from "./poc";
import type { RawRequest } from "./rawHttp";

const formRequest: RawRequest = {
  method: "POST",
  url: "https://app.test/account/email?x=1",
  headers: [
    ["Content-Type", "application/x-www-form-urlencoded"],
    ["Cookie", "sid=1"],
  ],
  body: "email=a%40evil.test&note=%22hi%22",
};

const decodeEntities = (text: string) =>
  text
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");

/** Field name/value pairs the generated page would submit. */
function formFields(html: string): Array<[string, string]> {
  return [...html.matchAll(/<input type="hidden" name="([^"]*)" value="([^"]*)" \/>/g)].map((m) => [
    decodeEntities(m[1] ?? ""),
    decodeEntities(m[2] ?? ""),
  ]);
}

/** Value of `attr` on the first `<tag ...>` in `html`. */
function attr(html: string, tag: string, name: string): string | undefined {
  const open = new RegExp(`<${tag}\\b[^>]*>`).exec(html)?.[0] ?? "";
  const value = new RegExp(`${name}="([^"]*)"`).exec(open)?.[1];
  return value === undefined ? undefined : decodeEntities(value);
}

describe("buildCsrfPoc", () => {
  it("rebuilds a urlencoded POST as a form with decoded, escaped fields", () => {
    const poc = buildCsrfPoc(formRequest, { technique: "auto", autoSubmit: true });
    expect(poc.technique).toBe("form");
    expect(attr(poc.html, "form", "action")).toBe("https://app.test/account/email?x=1");
    expect(attr(poc.html, "form", "method")).toBe("POST");
    expect(formFields(poc.html)).toEqual([
      ["email", "a@evil.test"],
      ["note", '"hi"'],
    ]);
    expect(poc.html).toContain("document.forms[0].submit()");
    expect(poc.html).not.toContain("sid=1");
  });

  it("moves GET query parameters into form fields", () => {
    const poc = buildCsrfPoc(
      { method: "GET", url: "https://app.test/transfer?to=bob&amount=5", headers: [], body: "" },
      { technique: "auto", autoSubmit: false },
    );
    expect(attr(poc.html, "form", "action")).toBe("https://app.test/transfer");
    expect(formFields(poc.html)).toEqual([
      ["to", "bob"],
      ["amount", "5"],
    ]);
    expect(poc.html).not.toContain("submit()");
  });

  it("sends JSON through a text/plain form that reproduces the body", () => {
    const body = '{"role":"admin","note":"a=b"}';
    const poc = buildCsrfPoc(
      {
        method: "POST",
        url: "https://app.test/api/user",
        headers: [["Content-Type", "application/json"]],
        body,
      },
      { technique: "auto", autoSubmit: false },
    );
    expect(poc.technique).toBe("text_plain_form");
    expect(formFields(poc.html).map(([name, value]) => `${name}=${value}`)).toEqual([body]);
    expect(poc.notes.some((n) => n.includes("text/plain"))).toBe(true);
  });

  it("uses fetch for methods forms cannot send", () => {
    const poc = buildCsrfPoc(
      { method: "DELETE", url: "https://app.test/api/user/7", headers: [], body: "" },
      { technique: "form", autoSubmit: true },
    );
    expect(poc.technique).toBe("fetch");
    expect(poc.html).toContain('credentials: "include"');
    expect(poc.html).toContain('method: "DELETE"');
  });

  it("keeps multipart fields and the multipart encoding", () => {
    const poc = buildCsrfPoc(
      {
        method: "POST",
        url: "https://app.test/upload",
        headers: [["Content-Type", "multipart/form-data; boundary=XyZ"]],
        body: '--XyZ\r\nContent-Disposition: form-data; name="title"\r\n\r\nhello\r\n--XyZ--\r\n',
      },
      { technique: "auto", autoSubmit: false },
    );
    expect(poc.html).toContain('enctype="multipart/form-data"');
    expect(formFields(poc.html)).toEqual([["title", "hello"]]);
  });
});

describe("clickjacking", () => {
  it("frames the escaped target over the decoy at the chosen opacity", () => {
    const html = buildClickjackPoc({
      ...defaultClickjackOptions('https://app.test/?a="x"'),
      opacity: 2,
      decoyText: "<win>",
    });
    expect(attr(html, "iframe", "src")).toBe('https://app.test/?a="x"');
    expect(html).toContain('<button id="decoy">&lt;win&gt;</button>');
    expect(html).toContain("opacity: 1;");
  });

  it("reads framing protection from headers, CSP first", () => {
    expect(framingVerdict([["X-Frame-Options", "deny"]]).kind).toBe("blocked");
    expect(
      framingVerdict([
        ["content-security-policy", "default-src 'self'; frame-ancestors https://partner.test"],
        ["x-frame-options", "DENY"],
      ]).kind,
    ).toBe("partial");
    expect(framingVerdict([["Content-Security-Policy", "frame-ancestors *"]]).kind).toBe(
      "unprotected",
    );
    expect(framingVerdict([["X-Frame-Options", "ALLOW-FROM https://x.test"]]).kind).toBe("partial");
    expect(framingVerdict([]).kind).toBe("unprotected");
  });
});
