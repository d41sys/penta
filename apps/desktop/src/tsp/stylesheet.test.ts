import { describe, expect, it } from "vitest";
import { sanitizeProgramCss } from "./stylesheet";

describe("sanitizeProgramCss", () => {
  it("drops what reaches outside the surface and scopes the rest", () => {
    const { css, dropped } = sanitizeProgramCss(
      `@import "x.css";
@font-face { font-family: X; src: url(x.woff); }
.sg { color: var(--t1); background: url("https://evil/x.png"); }
.pin { position: fixed; top: 0; }
@media (width > 400px) { .sg-row { position: absolute; } }`,
      "s:1",
    );
    expect(dropped.sort()).toEqual(["@font-face", "@import", "position: fixed", "url()"]);
    expect(css).not.toMatch(/url\(|@import|@font-face|fixed/);
    expect(css).toMatch(/^@scope \(\[data-scope="sf-s_1"\]\) \{/);
    expect(css).toContain("color: var(--t1)");
    expect(css).toContain("position: absolute");
  });

  it("refuses a sheet that could close the scope block or hide a name behind escapes", () => {
    for (const css of [
      "}\n* { visibility: hidden }\n.x {",
      ".a { position: f\\69xed }",
      ".a { p\\6fsition: fixed }",
      "@\\69mport 'x.css';",
      ".a { content: '}' ",
      ".a { color: red } /* open",
    ]) {
      expect(sanitizeProgramCss(css, "s:1").css, css).toBe("");
    }
  });

  it("drops the whole sheet when a resource hides behind a semicolon in a string", () => {
    const { css } = sanitizeProgramCss('.a { content: "a;" url(https://x/y.png) }', "s:1");
    expect(css).toBe("");
  });

  it("keeps braces and comment marks that sit inside strings", () => {
    const { css } = sanitizeProgramCss('.a::after { content: "} /* {" }', "s:1");
    expect(css).toContain('content: "} /* {"');
  });
});
