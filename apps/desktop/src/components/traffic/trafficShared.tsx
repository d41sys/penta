import { buildCurlCommand } from "../../lib/messageActions";
import type { HeaderLine } from "../../lib/rawHttp";
import type { SnippetLang } from "../../lib/types";
import { RuneCallout } from "../RunePrimitives";

export type NoticeTone = "info" | "warn" | "danger";

export interface TrafficNotice {
  text: string;
  tone: NoticeTone;
}

export type ShowNotice = (text: string, tone?: NoticeTone) => void;

export function TrafficNoticeBanner({
  notice,
  onDismiss,
}: {
  notice: TrafficNotice | null;
  onDismiss: () => void;
}) {
  if (!notice) {
    return null;
  }
  return (
    <div style={{ padding: "var(--space-sm) var(--space-md) 0" }}>
      <RuneCallout tone={notice.tone} description={notice.text} onDismiss={onDismiss} />
    </div>
  );
}

/**
 * Starts a pane data load from an effect and returns its cleanup. Once the cleanup runs,
 * `isActive()` turns false and a late failure no longer raises a notice.
 */
export function runPaneLoad(
  load: (isActive: () => boolean) => Promise<void>,
  setNotice: (notice: TrafficNotice) => void,
): () => void {
  let active = true;
  void (async () => {
    try {
      await load(() => active);
    } catch (err) {
      if (active) {
        setNotice({ text: `Traffic panel load error: ${String(err)}`, tone: "danger" });
      }
    }
  })();
  return () => {
    active = false;
  };
}

export const CODE_SNIPPET_OPTIONS: ReadonlyArray<{
  value: SnippetLang;
  label: string;
  alias: "curl" | "python" | "javascript" | "go" | "httpie";
}> = [
  { value: "curl", label: "cURL", alias: "curl" },
  { value: "python_requests", label: "Python", alias: "python" },
  { value: "js_fetch", label: "JavaScript", alias: "javascript" },
  { value: "go_net_http", label: "Go", alias: "go" },
  { value: "httpie", label: "HTTPie", alias: "httpie" },
];

const HTTP_METHOD_RE = /^[A-Z][A-Z0-9-]{0,15}$/;

function shellSingleQuote(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

export function buildRepeaterSnippetFallback(
  method: string,
  url: string,
  headers: readonly HeaderLine[],
  body: string,
  lang: SnippetLang,
): string {
  const rawMethod = method.trim().toUpperCase();
  const safeMethod = HTTP_METHOD_RE.test(rawMethod) ? rawMethod : "GET";
  const cleanUrl = url.replace(/[\r\n]+/g, "").trim();
  const safeHeaders = headers
    .filter(([k]) => {
      const lower = k.toLowerCase();
      return lower !== "host" && lower !== "content-length" && !lower.startsWith(":");
    })
    .map(([k, v]): HeaderLine => {
      const lower = k.toLowerCase();
      const redacted =
        lower === "authorization" || lower === "cookie" || lower === "x-api-key"
          ? "<REDACTED>"
          : v.replace(/[\r\n]+/g, " ");
      return [k.replace(/[\r\n]+/g, "").trim(), redacted];
    })
    .filter(([k]) => k.length > 0);

  switch (lang) {
    case "curl":
      return buildCurlCommand({
        method: safeMethod,
        url: cleanUrl,
        headers: safeHeaders,
        body,
      });
    case "python_requests": {
      const hdrObj = Object.fromEntries(safeHeaders);
      const lines = [
        "import requests",
        `resp = requests.request(${JSON.stringify(safeMethod)}, ${JSON.stringify(cleanUrl)},`,
        `    headers=${JSON.stringify(hdrObj)},`,
      ];
      if (body.trim()) {
        lines.push(`    data=${JSON.stringify(body)},`);
      }
      lines.push(")", "print(resp.status_code, resp.text)");
      return lines.join("\n");
    }
    case "js_fetch": {
      const hdrObj = Object.fromEntries(safeHeaders);
      const opts: Record<string, unknown> = { method: safeMethod, headers: hdrObj };
      if (body.trim()) {
        opts.body = body;
      }
      return `const resp = await fetch(${JSON.stringify(cleanUrl)}, ${JSON.stringify(opts, null, 2)});\nconsole.log(resp.status, await resp.text());`;
    }
    case "go_net_http": {
      const bodyExpr = body.trim() ? `strings.NewReader(${JSON.stringify(body)})` : "nil";
      const headerLines = safeHeaders
        .map(([k, v]) => `req.Header.Add(${JSON.stringify(k)}, ${JSON.stringify(v)})`)
        .join("\n");
      return [
        `req, _ := http.NewRequest(${JSON.stringify(safeMethod)}, ${JSON.stringify(cleanUrl)}, ${bodyExpr})`,
        ...(headerLines ? [headerLines] : []),
        "resp, err := http.DefaultClient.Do(req)",
      ].join("\n");
    }
    case "httpie": {
      const parts = [`http ${shellSingleQuote(safeMethod)} ${shellSingleQuote(cleanUrl)}`];
      for (const [k, v] of safeHeaders) {
        parts.push(`  ${shellSingleQuote(`${k}:${v}`)}`);
      }
      return parts.join(" \\\n");
    }
  }
}

export function methodClass(method: string): string {
  switch (method.toUpperCase()) {
    case "GET":
      return "m-get";
    case "POST":
      return "m-post";
    case "PUT":
    case "PATCH":
      return "m-put";
    case "DELETE":
      return "m-delete";
    default:
      return "";
  }
}
