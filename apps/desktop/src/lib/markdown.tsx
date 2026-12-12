import type { ReactNode } from "react";
import { CodeViewer } from "../components/CodeViewer";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeaderCell,
  TableRow,
} from "../components/ui";

interface Props {
  markdown: string;
  onPasteCode?: (code: string) => void;
}

const ALLOWED_PROTOCOLS = new Set(["http:", "https:", "mailto:"]);
const ORDERED_LIST_RE = /^\s*\d+\.\s+(.*)$/;
const TABLE_DELIMITER_CELL_RE = /^:?-+:?$/;

type CellAlign = "left" | "center" | "right" | undefined;

/**
 * Validates and normalizes Markdown link URLs against an explicit scheme allowlist.
 * Rejects control characters, obfuscated schemes, protocol-relative URLs, and malformed inputs.
 */
export function sanitizeMarkdownUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.startsWith("//")) {
    return null;
  }
  for (let idx = 0; idx < trimmed.length; idx += 1) {
    const code = trimmed.charCodeAt(idx);
    if (code <= 0x1f || code === 0x7f) {
      return null;
    }
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (!ALLOWED_PROTOCOLS.has(parsed.protocol)) {
    return null;
  }
  if (parsed.protocol === "mailto:") {
    return parsed.pathname.trim().length > 0 ? parsed.href : null;
  }
  return parsed.hostname.length > 0 ? parsed.href : null;
}

function trimEdgeBlankLines(lines: readonly string[]): string {
  let start = 0;
  let end = lines.length;
  while (start < end && (lines[start] ?? "").trim() === "") {
    start += 1;
  }
  while (end > start && (lines[end - 1] ?? "").trim() === "") {
    end -= 1;
  }
  return lines.slice(start, end).join("\n");
}

/**
 * Splits a GFM table row into trimmed cells. Pipes inside code spans and escaped `\|` stay in
 * the cell; one optional leading and trailing pipe is dropped.
 */
function splitTableRow(line: string): string[] {
  let row = line.trim();
  if (row.startsWith("|")) {
    row = row.slice(1);
  }
  if (row.endsWith("|") && !row.endsWith("\\|")) {
    row = row.slice(0, -1);
  }
  const cells: string[] = [];
  let cell = "";
  let inCode = false;
  for (let idx = 0; idx < row.length; idx += 1) {
    const ch = row[idx];
    if (ch === "\\" && row[idx + 1] === "|") {
      cell += "|";
      idx += 1;
    } else if (ch === "`") {
      inCode = !inCode;
      cell += ch;
    } else if (ch === "|" && !inCode) {
      cells.push(cell.trim());
      cell = "";
    } else {
      cell += ch;
    }
  }
  cells.push(cell.trim());
  return cells;
}

/** Column alignments when `line` is a GFM delimiter row (`|---|:--:|`), otherwise null. */
function parseTableDelimiter(line: string): CellAlign[] | null {
  if (!line.includes("-")) {
    return null;
  }
  const cells = splitTableRow(line);
  if (!cells.every((cell) => TABLE_DELIMITER_CELL_RE.test(cell))) {
    return null;
  }
  return cells.map((cell) => {
    const left = cell.startsWith(":");
    const right = cell.endsWith(":");
    return left && right ? "center" : right ? "right" : left ? "left" : undefined;
  });
}

/** Lightweight, zero-XSS Markdown renderer with syntax-highlighted code blocks. */
export function MarkdownView({ markdown, onPasteCode }: Props) {
  const lines = markdown.replace(/\r\n/g, "\n").split("\n");
  const blocks: ReactNode[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i] ?? "";

    if (line.trimStart().startsWith("```")) {
      const startIdx = i;
      const lang = line.trimStart().slice(3).trim().toLowerCase() || "bash";
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length && !(lines[i] ?? "").trimStart().startsWith("```")) {
        codeLines.push(lines[i] ?? "");
        i += 1;
      }
      const code = trimEdgeBlankLines(codeLines);
      const mappedLang =
        lang === "json"
          ? "json"
          : lang === "http"
            ? "http"
            : lang === "sh" || lang === "bash"
              ? "bash"
              : "plain";
      blocks.push(
        <div key={`code-${startIdx}`} style={{ marginBlock: 12 }}>
          <CodeViewer
            code={code}
            language={mappedLang}
            label={lang}
            onPasteToTerminal={onPasteCode && code ? onPasteCode : undefined}
          />
        </div>,
      );
      if (i < lines.length) {
        i += 1;
      }
      continue;
    }

    if (line.startsWith("### ")) {
      blocks.push(<h3 key={`h3-${i}`}>{renderInline(line.slice(4))}</h3>);
      i += 1;
      continue;
    }
    if (line.startsWith("## ")) {
      blocks.push(<h2 key={`h2-${i}`}>{renderInline(line.slice(3))}</h2>);
      i += 1;
      continue;
    }
    if (line.startsWith("# ")) {
      blocks.push(<h1 key={`h1-${i}`}>{renderInline(line.slice(2))}</h1>);
      i += 1;
      continue;
    }

    if (line.trimStart().startsWith("- ")) {
      const startIdx = i;
      const items: ReactNode[] = [];
      while (i < lines.length && (lines[i] ?? "").trimStart().startsWith("- ")) {
        const text = (lines[i] ?? "").trimStart().slice(2);
        items.push(<li key={`li-${i}`}>{renderInline(text)}</li>);
        i += 1;
      }
      blocks.push(<ul key={`ul-${startIdx}`}>{items}</ul>);
      continue;
    }

    if (ORDERED_LIST_RE.test(line)) {
      const startIdx = i;
      const items: ReactNode[] = [];
      while (i < lines.length) {
        const match = ORDERED_LIST_RE.exec(lines[i] ?? "");
        if (!match) {
          break;
        }
        items.push(<li key={`oli-${i}`}>{renderInline(match[1] ?? "")}</li>);
        i += 1;
      }
      blocks.push(<ol key={`ol-${startIdx}`}>{items}</ol>);
      continue;
    }

    const header = line.includes("|") ? splitTableRow(line) : null;
    const delimiter = header ? parseTableDelimiter(lines[i + 1] ?? "") : null;
    if (header && delimiter && delimiter.length === header.length) {
      const startIdx = i;
      const width = header.length;
      const rows: Array<{ line: number; cells: string[] }> = [];
      i += 2;
      while (i < lines.length) {
        const rowLine = lines[i] ?? "";
        if (rowLine.trim() === "" || !rowLine.includes("|")) {
          break;
        }
        rows.push({ line: i, cells: splitTableRow(rowLine) });
        i += 1;
      }
      const columns = Array.from({ length: width }, (_, col) => col);
      blocks.push(
        <div key={`table-${startIdx}`} className="penta-md-table">
          <Table bare>
            <TableHead>
              <TableRow>
                {columns.map((col) => (
                  <TableHeaderCell key={col} style={{ textAlign: delimiter[col] }}>
                    {renderInline(header[col] ?? "")}
                  </TableHeaderCell>
                ))}
              </TableRow>
            </TableHead>
            <TableBody>
              {rows.map((row) => (
                <TableRow key={`tr-${row.line}`}>
                  {columns.map((col) => (
                    <TableCell key={col} style={{ textAlign: delimiter[col] }}>
                      {renderInline(row.cells[col] ?? "")}
                    </TableCell>
                  ))}
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>,
      );
      continue;
    }

    if (line.trim() === "") {
      i += 1;
      continue;
    }

    blocks.push(<p key={`p-${i}`}>{renderInline(line)}</p>);
    i += 1;
  }

  return <div className="penta-md">{blocks}</div>;
}

function renderInline(text: string): ReactNode[] {
  const tokenRe =
    /(`[^`]+`)|\[([^\]\n]+)\]\(((?:[^()\n]|\([^()\n]*\))*)\)|(\*\*[^*]+\*\*)|\*([^*\s](?:[^*]*[^*\s])?)\*|(?<![\p{L}\p{N}_])_([^_\s](?:[^_]*[^_\s])?)_(?![\p{L}\p{N}_])/gu;
  const out: ReactNode[] = [];
  let last = 0;
  let match: RegExpExecArray | null = tokenRe.exec(text);

  while (match !== null) {
    if (match.index > last) {
      out.push(<span key={`t-${last}`}>{text.slice(last, match.index)}</span>);
    }

    const codeToken = match[1];
    const linkLabel = match[2];
    const linkUrl = match[3];
    const boldToken = match[4];
    const emphasis = match[5] ?? match[6];

    if (codeToken !== undefined && codeToken.length > 2) {
      out.push(<code key={`c-${match.index}`}>{codeToken.slice(1, -1)}</code>);
    } else if (linkLabel !== undefined && linkUrl !== undefined) {
      const safeUrl = sanitizeMarkdownUrl(linkUrl);
      if (safeUrl) {
        out.push(
          <a key={`a-${match.index}`} href={safeUrl} target="_blank" rel="noopener noreferrer">
            {linkLabel}
          </a>,
        );
      } else {
        out.push(<span key={`l-${match.index}`}>{linkLabel}</span>);
      }
    } else if (boldToken !== undefined && boldToken.length > 4) {
      out.push(<strong key={`b-${match.index}`}>{boldToken.slice(2, -2)}</strong>);
    } else if (emphasis !== undefined) {
      out.push(<em key={`e-${match.index}`}>{renderInline(emphasis)}</em>);
    } else {
      out.push(<span key={`r-${match.index}`}>{match[0]}</span>);
    }

    last = match.index + match[0].length;
    match = tokenRe.exec(text);
  }

  if (last < text.length) {
    out.push(<span key={`t-${last}`}>{text.slice(last)}</span>);
  }
  return out;
}
