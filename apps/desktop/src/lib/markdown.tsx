import { Terminal } from "lucide-react";
import type { ReactNode } from "react";

interface Props {
  markdown: string;
  onPasteCode?: (code: string) => void;
}

/** Lightweight, zero-XSS Markdown renderer for `GUIDE.md` learning cards and notes preview. */
export function MarkdownView({ markdown, onPasteCode }: Props) {
  const lines = markdown.replace(/\r\n/g, "\n").split("\n");
  const blocks: ReactNode[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i] ?? "";

    // Fenced code block
    if (line.trimStart().startsWith("```")) {
      const lang = line.trimStart().slice(3).trim() || "bash";
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length && !(lines[i] ?? "").trimStart().startsWith("```")) {
        codeLines.push(lines[i] ?? "");
        i += 1;
      }
      const code = codeLines.join("\n").trim();
      blocks.push(
        <div key={`code-${i}`} className="penta-code-block">
          <div className="penta-code-bar">
            <span>{lang}</span>
            {onPasteCode && code && (
              <button
                type="button"
                className="penta-btn penta-btn-sm penta-btn-accent-ghost"
                onClick={() => onPasteCode(code)}
              >
                <Terminal size={12} />
                Paste to Terminal
              </button>
            )}
          </div>
          <pre>{code}</pre>
        </div>,
      );
      i += 1;
      continue;
    }

    // Headings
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

    // Unordered list
    if (line.trimStart().startsWith("- ")) {
      const items: ReactNode[] = [];
      while (i < lines.length && (lines[i] ?? "").trimStart().startsWith("- ")) {
        const text = (lines[i] ?? "").trimStart().slice(2);
        items.push(<li key={`li-${i}`}>{renderInline(text)}</li>);
        i += 1;
      }
      blocks.push(<ul key={`ul-${i}`}>{items}</ul>);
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
  const parts = text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
  return parts.map((part, idx) => {
    const key = `${idx}-${part.slice(0, 12)}`;
    if (part.startsWith("**") && part.endsWith("**") && part.length > 4) {
      return <strong key={key}>{part.slice(2, -2)}</strong>;
    }
    if (part.startsWith("`") && part.endsWith("`") && part.length > 2) {
      return <code key={key}>{part.slice(1, -1)}</code>;
    }
    return <span key={key}>{part}</span>;
  });
}
