import type { ReactNode } from "react";
import { CodeViewer } from "../components/CodeViewer";

interface Props {
  markdown: string;
  onPasteCode?: (code: string) => void;
}

/** Lightweight, zero-XSS Markdown renderer with syntax-highlighted code blocks. */
export function MarkdownView({ markdown, onPasteCode }: Props) {
  const lines = markdown.replace(/\r\n/g, "\n").split("\n");
  const blocks: ReactNode[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i] ?? "";

    if (line.trimStart().startsWith("```")) {
      const lang = line.trimStart().slice(3).trim().toLowerCase() || "bash";
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length && !(lines[i] ?? "").trimStart().startsWith("```")) {
        codeLines.push(lines[i] ?? "");
        i += 1;
      }
      const code = codeLines.join("\n").trim();
      const mappedLang =
        lang === "json"
          ? "json"
          : lang === "http"
            ? "http"
            : lang === "sh" || lang === "bash"
              ? "bash"
              : "plain";
      blocks.push(
        <div key={`code-${i}`} style={{ marginBlock: 12 }}>
          <CodeViewer
            code={code}
            language={mappedLang}
            label={lang}
            onPasteToTerminal={onPasteCode && code ? onPasteCode : undefined}
          />
        </div>,
      );
      i += 1;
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
