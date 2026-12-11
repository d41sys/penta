import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { MarkdownView, sanitizeMarkdownUrl } from "./markdown";

describe("sanitizeMarkdownUrl", () => {
  it("allows http, https, and mailto URLs", () => {
    expect(sanitizeMarkdownUrl("https://example.com/docs?q=1#top")).toBe(
      "https://example.com/docs?q=1#top",
    );
    expect(sanitizeMarkdownUrl("http://127.0.0.1:3000/api/health")).toBe(
      "http://127.0.0.1:3000/api/health",
    );
    expect(sanitizeMarkdownUrl("  HTTPS://PENTA.LOCAL/path  ")).toBe("https://penta.local/path");
    expect(sanitizeMarkdownUrl("mailto:security@example.com")).toBe("mailto:security@example.com");
  });

  it("rejects dangerous schemes and obfuscation payloads", () => {
    const blocked = [
      "javascript:alert(1)",
      "JAVASCRIPT:alert(1)",
      "  javascript:alert(1)  ",
      "java\tscript:alert(1)",
      "java\nscript:alert(1)",
      "java\rscript:alert(1)",
      "\u0001javascript:alert(1)",
      "javascript\u0000:alert(1)",
      "data:text/html,<script>alert(1)</script>",
      "vbscript:msgbox(1)",
      "file:///etc/passwd",
      "//evil.example.com/phish",
      "/relative/path",
      "mailto:",
      "http://",
      "",
      "   ",
      "not a url",
    ];

    for (const payload of blocked) {
      expect(
        sanitizeMarkdownUrl(payload),
        `expected rejection for ${JSON.stringify(payload)}`,
      ).toBeNull();
    }
  });
});

describe("MarkdownView", () => {
  it("matches inline code before bold so asterisks inside code stay literal", () => {
    const html = renderToStaticMarkup(
      <MarkdownView markdown="Run `foo **bar** baz` and `a **b` + `c** d` and **bold**" />,
    );
    expect(html).toContain("<code>foo **bar** baz</code>");
    expect(html).toContain("<code>a **b</code>");
    expect(html).toContain("<code>c** d</code>");
    expect(html).toContain("<strong>bold</strong>");
    expect(html).not.toContain("<code>foo <strong>bar</strong>");
  });

  it("renders safe links with target=_blank and rel=noopener noreferrer", () => {
    const html = renderToStaticMarkup(
      <MarkdownView markdown="Read [OWASP](https://owasp.org/www-project-wstg/) now." />,
    );
    expect(html).toContain(
      '<a href="https://owasp.org/www-project-wstg/" target="_blank" rel="noopener noreferrer">OWASP</a>',
    );
  });

  it("strips unsafe link URLs and renders plain text label instead", () => {
    const html = renderToStaticMarkup(
      <MarkdownView markdown="Click [evil](javascript:alert(1)) or [proto](//evil.test/x)" />,
    );
    expect(html).not.toContain("<a ");
    expect(html).not.toContain("javascript:");
    expect(html).not.toContain("evil.test");
    expect(html).toContain("evil");
    expect(html).toContain("proto");
  });

  it("keeps markdown link syntax literal inside inline code spans", () => {
    const html = renderToStaticMarkup(
      <MarkdownView markdown="Use `[label](https://example.com)` syntax" />,
    );
    expect(html).toContain("<code>[label](https://example.com)</code>");
    expect(html).not.toContain("<a ");
  });

  it("preserves leading indentation inside fenced code blocks", () => {
    const md = ["```plain", "", "    indented line 1", "        indented line 2", "", "```"].join(
      "\n",
    );
    const html = renderToStaticMarkup(<MarkdownView markdown={md} />);
    expect(html).toContain("    indented line 1");
    expect(html).toContain("        indented line 2");
  });

  it("renders ordered lists into ol/li cleanly", () => {
    const md = "1. First step\n2. Second **step**\n3. Third `step`";
    const html = renderToStaticMarkup(<MarkdownView markdown={md} />);
    expect(html).toContain("<ol>");
    expect(html).toContain("<li>");
    expect(html).toContain("First step");
    expect(html).toContain("<strong>step</strong>");
    expect(html).toContain("<code>step</code>");
    expect(html).toContain("</ol>");
  });

  it("handles empty and unclosed code fences safely", () => {
    const emptyFence = renderToStaticMarkup(<MarkdownView markdown={"```bash\n\n```"} />);
    expect(emptyFence).toContain("penta-md");

    const unclosed = renderToStaticMarkup(<MarkdownView markdown={"```bash\necho hi"} />);
    expect(unclosed).toContain("echo");
    expect(unclosed).toContain("hi");
  });

  it("renders a GFM table with inline code in cells", () => {
    const html = renderToStaticMarkup(
      <MarkdownView
        markdown={[
          "## Common Flags",
          "| Flag | Meaning |",
          "|---|---|",
          "| `-u <url>` | Target URL to probe |",
          "| `-title` | Extract the HTML `<title>` tag |",
          "| `a|b` | Pipe \\| inside |",
          "",
          "After.",
        ].join("\n")}
      />,
    );
    expect(html).toContain(
      '<th scope="col"><span>Flag</span></th><th scope="col"><span>Meaning</span></th>',
    );
    expect(html).toContain(
      "<td><code>-u &lt;url&gt;</code></td><td><span>Target URL to probe</span></td>",
    );
    expect(html).toContain(
      "<td><span>Extract the HTML </span><code>&lt;title&gt;</code><span> tag</span></td>",
    );
    expect(html).toContain("<td><code>a|b</code></td><td><span>Pipe | inside</span></td>");
    expect(html).toContain("<p><span>After.</span></p>");
    expect(html).not.toContain("|---|");
  });

  it("keeps pipe lines without a matching delimiter row as paragraphs", () => {
    const html = renderToStaticMarkup(<MarkdownView markdown={"a | b\n---"} />);
    expect(html).not.toContain("<table");
    expect(html).toContain("a | b");
  });

  it("renders single-asterisk and underscore emphasis as italics", () => {
    const html = renderToStaticMarkup(
      <MarkdownView
        markdown={
          "*Tip: route via the `proxy` in Penta's terminal.* and _soft_ but **bold**, 2 * 3 * 4, snake_case_name"
        }
      />,
    );
    expect(html).toContain(
      "<em><span>Tip: route via the </span><code>proxy</code><span> in Penta&#x27;s terminal.</span></em>",
    );
    expect(html).toContain("<em><span>soft</span></em>");
    expect(html).toContain("<strong>bold</strong>");
    expect(html).toContain("2 * 3 * 4, snake_case_name");
    expect(html).not.toContain("*Tip");
  });
});
