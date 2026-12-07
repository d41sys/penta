import { type ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { CheckIcon, CodeSquareIcon, CopyIcon } from "./PentaIcons";

interface CodeViewerProps {
  code: string;
  language?: "http" | "json" | "bash" | "plain";
  showLineNumbers?: boolean;
  label?: string;
  flush?: boolean;
  onPasteToTerminal?: (code: string) => void;
}

interface HttpParsed {
  startLine: string;
  headers: Array<[string, string]>;
  body: string;
}

export function parseRawHttp(raw: string): HttpParsed {
  const normalized = raw.replace(/\r\n/g, "\n");
  const splitIdx = normalized.indexOf("\n\n");
  const headPart = splitIdx >= 0 ? normalized.slice(0, splitIdx) : normalized;
  const body = splitIdx >= 0 ? normalized.slice(splitIdx + 2) : "";
  const lines = headPart.split("\n");
  const startLine = lines[0] ?? "";
  const headers: Array<[string, string]> = [];

  for (const line of lines.slice(1)) {
    const trimmed = line.trim();
    if (!trimmed) {
      continue;
    }
    if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
      try {
        const obj = JSON.parse(trimmed) as Record<string, unknown>;
        for (const [k, v] of Object.entries(obj)) {
          headers.push([k, String(v)]);
        }
        continue;
      } catch {
        // Fall through to colon parsing
      }
    }
    const colon = line.indexOf(":");
    if (colon > 0) {
      headers.push([line.slice(0, colon).trim(), line.slice(colon + 1).trim()]);
    }
  }
  return { startLine, headers, body };
}

export function tryPrettyJson(text: string): { formatted: string; isJson: boolean } {
  const trimmed = text.trim();
  if (!trimmed || (trimmed[0] !== "{" && trimmed[0] !== "[")) {
    return { formatted: text, isJson: false };
  }
  try {
    return { formatted: JSON.stringify(JSON.parse(trimmed), null, 2), isJson: true };
  } catch {
    return { formatted: text, isJson: false };
  }
}

function highlightJsonLine(line: string, lineIdx: number): ReactNode {
  const regex =
    /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/g;
  const out: ReactNode[] = [];
  let last = 0;
  let match: RegExpExecArray | null = regex.exec(line);
  while (match !== null) {
    if (match.index > last) {
      out.push(
        <span key={`p-${lineIdx}-${last}`} className="syn-punct">
          {line.slice(last, match.index)}
        </span>,
      );
    }
    if (match[1]) {
      const cls = match[2] ? "syn-key" : "syn-str";
      out.push(
        <span key={`s-${lineIdx}-${match.index}`} className={cls}>
          {match[1]}
        </span>,
      );
      if (match[2]) {
        out.push(
          <span key={`c-${lineIdx}-${match.index}`} className="syn-punct">
            {match[2]}
          </span>,
        );
      }
    } else if (match[3]) {
      out.push(
        <span key={`b-${lineIdx}-${match.index}`} className="syn-kw">
          {match[3]}
        </span>,
      );
    } else if (match[4]) {
      out.push(
        <span key={`n-${lineIdx}-${match.index}`} className="syn-num">
          {match[4]}
        </span>,
      );
    }
    last = match.index + match[0].length;
    match = regex.exec(line);
  }
  if (last < line.length) {
    out.push(
      <span key={`t-${lineIdx}-${last}`} className="syn-punct">
        {line.slice(last)}
      </span>,
    );
  }
  return out.length > 0 ? out : " ";
}

function highlightBashLine(line: string, lineIdx: number): ReactNode {
  if (line.trimStart().startsWith("#")) {
    return <span className="syn-comment">{line}</span>;
  }
  const regex = /('[^']*'|"(?:\\.|[^"\\])*")|(https?:\/\/\S+)|(\s--?[a-zA-Z0-9_-]+)/g;
  const out: ReactNode[] = [];
  let last = 0;
  let match: RegExpExecArray | null = regex.exec(line);
  let firstToken = true;

  const pushPlain = (segment: string, offset: number) => {
    if (!segment) {
      return;
    }
    if (firstToken) {
      firstToken = false;
      const spaceIdx = segment.search(/\s/);
      if (spaceIdx === -1) {
        out.push(
          <span key={`cmd-${lineIdx}-${offset}`} className="syn-cmd">
            {segment}
          </span>,
        );
        return;
      }
      out.push(
        <span key={`cmd-${lineIdx}-${offset}`} className="syn-cmd">
          {segment.slice(0, spaceIdx)}
        </span>,
      );
      out.push(<span key={`rest-${lineIdx}-${offset}`}>{segment.slice(spaceIdx)}</span>);
      return;
    }
    out.push(<span key={`pl-${lineIdx}-${offset}`}>{segment}</span>);
  };

  while (match !== null) {
    if (match.index > last) {
      pushPlain(line.slice(last, match.index), last);
    }
    firstToken = false;
    if (match[1]) {
      out.push(
        <span key={`str-${lineIdx}-${match.index}`} className="syn-str">
          {match[1]}
        </span>,
      );
    } else if (match[2]) {
      out.push(
        <span key={`url-${lineIdx}-${match.index}`} className="syn-url">
          {match[2]}
        </span>,
      );
    } else if (match[3]) {
      out.push(
        <span key={`flg-${lineIdx}-${match.index}`} className="syn-flag">
          {match[3]}
        </span>,
      );
    }
    last = match.index + match[0].length;
    match = regex.exec(line);
  }
  if (last < line.length) {
    pushPlain(line.slice(last), last);
  }
  return out.length > 0 ? out : " ";
}

function highlightHttpLines(raw: string): ReactNode[] {
  const parsed = parseRawHttp(raw);
  const rows: ReactNode[] = [];

  if (parsed.startLine) {
    const parts = parsed.startLine.split(" ");
    const first = parts[0] ?? "";
    const second = parts[1] ?? "";
    const rest = parts.slice(2).join(" ");
    const isResp = first.startsWith("HTTP");
    rows.push(
      <>
        <span className={isResp ? "syn-kw" : "syn-cmd"}>{first}</span>
        {second && (
          <>
            {" "}
            <span className={isResp ? "syn-num" : "syn-url"}>{second}</span>
          </>
        )}
        {rest && (
          <>
            {" "}
            <span className="syn-comment">{rest}</span>
          </>
        )}
      </>,
    );
  }

  for (const [k, v] of parsed.headers) {
    rows.push(
      <>
        <span className="syn-key">{k}</span>
        <span className="syn-punct">: </span>
        <span className="syn-val">{v}</span>
      </>,
    );
  }

  if (parsed.body.trim().length > 0) {
    rows.push(" ");
    const { formatted, isJson } = tryPrettyJson(parsed.body);
    const bodyLines = formatted.split("\n");
    bodyLines.forEach((line, i) => {
      rows.push(isJson ? highlightJsonLine(line, i + 1000) : line || " ");
    });
  }

  return rows;
}

export function CodeViewer({
  code,
  language = "plain",
  showLineNumbers = true,
  label,
  flush = false,
  onPasteToTerminal,
}: CodeViewerProps) {
  const [copied, setCopied] = useState(false);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const renderedLines = useMemo<ReactNode[]>(() => {
    if (language === "http") {
      return highlightHttpLines(code);
    }
    if (language === "json") {
      const { formatted } = tryPrettyJson(code);
      return formatted.split("\n").map((line, i) => highlightJsonLine(line, i));
    }
    if (language === "bash") {
      return code.split("\n").map((line, i) => highlightBashLine(line, i));
    }
    return code.split("\n").map((line) => line || " ");
  }, [code, language]);

  const handleCopy = () => {
    if (typeof navigator === "undefined" || !navigator.clipboard) {
      return;
    }
    void navigator.clipboard
      .writeText(code)
      .then(() => {
        setCopied(true);
        if (copyTimerRef.current !== null) {
          window.clearTimeout(copyTimerRef.current);
        }
        copyTimerRef.current = window.setTimeout(() => {
          setCopied(false);
          copyTimerRef.current = null;
        }, 1500);
      })
      .catch(() => {
        setCopied(false);
      });
  };

  return (
    <div className={`pro-code ${flush ? "flush" : ""}`}>
      {(label || onPasteToTerminal) && (
        <div className="pro-code-bar">
          <span className="pro-code-lang">{label ?? language}</span>
          <div className="wb-toolbar-group">
            <button type="button" className="wb-btn wb-btn-xs wb-btn-ghost" onClick={handleCopy}>
              {copied ? <CheckIcon size={12} /> : <CopyIcon size={13} />}
              {copied ? "Copied" : "Copy"}
            </button>
            {onPasteToTerminal && (
              <button
                type="button"
                className="wb-btn wb-btn-xs"
                onClick={() => onPasteToTerminal(code)}
              >
                <CodeSquareIcon size={13} />
                Paste to terminal
              </button>
            )}
          </div>
        </div>
      )}
      <div className="pro-code-body">
        {renderedLines.map((content, idx) => (
          // biome-ignore lint/suspicious/noArrayIndexKey: static line table rendered from immutable text
          <div key={idx} className={`pro-code-line ${showLineNumbers ? "" : "no-ln"}`}>
            {showLineNumbers && <span className="pro-code-ln">{idx + 1}</span>}
            <span className="pro-code-txt">{content}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
