import type { UiLocale } from "../../lib/appearance";
import { base64ToBytes, textToBytes } from "../../lib/bytes";
import { tr } from "../../lib/i18n";
import type { MessageSelection } from "../../lib/messageActions";
import { CodeViewer, parseRawHttp } from "../CodeViewer";
import { useMessageActions } from "../MessageContextMenu";
import { Table, TableBody, TableCell, TableHead, TableHeaderCell, TableRow } from "../ui";

export type InspectorMode = "pretty" | "headers" | "raw" | "hex";

export const MAX_HEX_DUMP_BYTES = 16_384;

interface HexDumpLine {
  offset: string;
  hex: string;
  ascii: string;
}

export interface HexDumpResult {
  lines: HexDumpLine[];
  totalBytes: number;
  displayedBytes: number;
  truncated: boolean;
}

export function formatHexDump(
  input: string | Uint8Array,
  maxBytes: number = MAX_HEX_DUMP_BYTES,
): HexDumpResult {
  const bytes = typeof input === "string" ? textToBytes(input) : input;
  const clampedMax = Number.isFinite(maxBytes)
    ? Math.min(MAX_HEX_DUMP_BYTES, Math.max(1, Math.floor(maxBytes)))
    : MAX_HEX_DUMP_BYTES;
  const totalBytes = bytes.length;
  const displayedBytes = Math.min(totalBytes, clampedMax);
  const truncated = totalBytes > displayedBytes;
  const lines: HexDumpLine[] = [];

  for (let rowOffset = 0; rowOffset < displayedBytes; rowOffset += 16) {
    const leftHex: string[] = [];
    const rightHex: string[] = [];
    let ascii = "";

    for (let i = 0; i < 16; i += 1) {
      const idx = rowOffset + i;
      if (idx < displayedBytes) {
        const byte = bytes[idx] ?? 0;
        const hexByte = byte.toString(16).padStart(2, "0");
        if (i < 8) {
          leftHex.push(hexByte);
        } else {
          rightHex.push(hexByte);
        }
        ascii += byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : ".";
      } else if (i < 8) {
        leftHex.push("  ");
      } else {
        rightHex.push("  ");
      }
    }

    lines.push({
      offset: rowOffset.toString(16).padStart(8, "0"),
      hex: `${leftHex.join(" ")}  ${rightHex.join(" ")}`,
      ascii,
    });
  }

  return { lines, totalBytes, displayedBytes, truncated };
}

/**
 * The message as bytes: the head of `raw` (start line, headers, blank line) followed by the exact
 * body bytes. Without `bodyB64` the body is the UTF-8 of the text in `raw`.
 */
function messageBytes(raw: string, bodyB64?: string): Uint8Array {
  if (bodyB64 === undefined) return textToBytes(raw);
  const separator = /\r?\n\r?\n/.exec(raw);
  const head = textToBytes(separator ? raw.slice(0, separator.index + separator[0].length) : raw);
  const body = base64ToBytes(bodyB64);
  const bytes = new Uint8Array(head.length + body.length);
  bytes.set(head);
  bytes.set(body, head.length);
  return bytes;
}

/** Byte count of a body the text view cannot show (binary), else null. */
function hiddenBodyBytes(raw: string, bodyB64: string | undefined): number | null {
  if (!bodyB64) return null;
  const separator = /\r?\n\r?\n/.exec(raw);
  if (separator && raw.length > separator.index + separator[0].length) return null;
  return base64ToBytes(bodyB64).length;
}

export function HttpMessageView({
  selection,
  ...props
}: Parameters<typeof HttpMessageContent>[0] & { selection?: MessageSelection }) {
  const { bind } = useMessageActions();
  return selection && props.raw ? (
    <section
      className="wb-pane"
      style={{ flex: 1 }}
      aria-label={`HTTP ${selection.side} message`}
      tabIndex={-1}
      {...bind(selection)}
    >
      <HttpMessageContent {...props} />
    </section>
  ) : (
    <HttpMessageContent {...props} />
  );
}

function HttpMessageContent({
  raw,
  bodyB64,
  mode,
  emptyText,
  locale = "en",
}: {
  raw: string | null | undefined;
  /** Exact body bytes (base64) of `raw`'s message; the hex view dumps these instead of the text. */
  bodyB64?: string;
  mode: InspectorMode;
  emptyText: string;
  locale?: UiLocale;
}) {
  if (!raw) {
    return (
      <div className="wb-empty">
        <span>{emptyText}</span>
      </div>
    );
  }
  if (mode === "hex") {
    const dump = formatHexDump(messageBytes(raw, bodyB64), MAX_HEX_DUMP_BYTES);
    return (
      <section
        aria-label={tr(locale, "traffic.hexAriaLabel")}
        className="wb-scroll"
        style={{ padding: "var(--space-sm) var(--space-md)" }}
      >
        {dump.truncated && (
          <div
            role="status"
            style={{
              marginBottom: "var(--space-xs)",
              padding: "6px 10px",
              borderRadius: "var(--radius-sm)",
              border: "1px solid var(--border-subtle)",
              background: "var(--surface-2)",
              fontSize: "var(--text-xs)",
              color: "var(--ink-secondary)",
            }}
          >
            {tr(locale, "traffic.hexTruncated")} ({dump.displayedBytes} / {dump.totalBytes}{" "}
            {tr(locale, "traffic.hexBytes")})
          </div>
        )}
        <pre
          className="mono"
          style={{
            margin: 0,
            fontSize: "var(--text-xs)",
            lineHeight: 1.55,
            whiteSpace: "pre",
            overflowX: "auto",
          }}
        >
          <code>
            {dump.lines.map((line) => `${line.offset}  ${line.hex}  |${line.ascii}|`).join("\n")}
          </code>
        </pre>
      </section>
    );
  }
  if (mode === "headers") {
    const parsed = parseRawHttp(raw);
    const seenHeaderCounts = new Map<string, number>();
    const keyedHeaders = parsed.headers.map(([k, v]) => {
      const count = (seenHeaderCounts.get(k) ?? 0) + 1;
      seenHeaderCounts.set(k, count);
      return { key: `${k}#${count}`, name: k, value: v };
    });
    return (
      <div className="wb-scroll">
        <Table>
          <TableHead>
            <TableRow>
              <TableHeaderCell style={{ width: "36%" }}>Header</TableHeaderCell>
              <TableHeaderCell>Value</TableHeaderCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {parsed.startLine && (
              <TableRow>
                <TableCell className="mono syn-kw">Start line</TableCell>
                <TableCell className="mono">{parsed.startLine}</TableCell>
              </TableRow>
            )}
            {keyedHeaders.map((h) => (
              <TableRow key={h.key}>
                <TableCell className="mono syn-key">{h.name}</TableCell>
                <TableCell className="mono" style={{ wordBreak: "break-all" }}>
                  {h.value}
                </TableCell>
              </TableRow>
            ))}
            {parsed.headers.length === 0 && (
              <TableRow>
                <TableCell colSpan={2} style={{ color: "var(--ink-muted)" }}>
                  No headers parsed.
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </div>
    );
  }
  const hidden = hiddenBodyBytes(raw, bodyB64);
  return (
    <>
      {hidden !== null && (
        <div
          role="status"
          className="wb-muted"
          style={{ padding: "6px 10px", fontSize: "var(--text-xs)" }}
        >
          Binary body, {hidden} bytes. Switch to Hex to see it.
        </div>
      )}
      <CodeViewer code={raw} language={mode === "pretty" ? "http" : "plain"} flush />
    </>
  );
}
