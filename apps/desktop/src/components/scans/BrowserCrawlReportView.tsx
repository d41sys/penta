import type { BrowserCrawlReport } from "../../lib/scanTasks";
import { useMessageActions } from "../MessageContextMenu";
import { Table, TableBody, TableCell, TableHead, TableHeaderCell, TableRow } from "../ui";

const CELL_CLIP = {
  maxWidth: 360,
  overflow: "hidden",
  textOverflow: "ellipsis",
  whiteSpace: "nowrap",
} as const;

export function BrowserCrawlReportView({ report }: { report: BrowserCrawlReport | null }) {
  const { bind } = useMessageActions();
  if (!report) {
    return (
      <div className="wb-empty">
        <span>No pages crawled yet.</span>
      </div>
    );
  }
  return (
    <div className="wb-scroll wb-stack" style={{ padding: 8 }}>
      {(report.truncated || report.skippedOutOfScope > 0) && (
        <span className="wb-muted">
          {report.truncated && "Stopped at the page limit. "}
          {report.skippedOutOfScope > 0 &&
            `${report.skippedOutOfScope} out-of-scope link(s) skipped.`}
        </span>
      )}
      <div className="wb-card-title">Pages ({report.pages.length})</div>
      <Table>
        <TableHead>
          <TableRow>
            <TableHeaderCell>URL</TableHeaderCell>
            <TableHeaderCell>Title</TableHeaderCell>
            <TableHeaderCell>Depth</TableHeaderCell>
          </TableRow>
        </TableHead>
        <TableBody>
          {report.pages.map((page) => (
            <TableRow key={page.url}>
              <TableCell className="mono" style={CELL_CLIP} title={page.url}>
                {page.url}
              </TableCell>
              <TableCell style={CELL_CLIP} title={page.title}>
                {page.title}
              </TableCell>
              <TableCell className="mono">{page.depth}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      <div className="wb-card-title">XHR/fetch calls ({report.scriptRequests.length})</div>
      <Table>
        <TableHead>
          <TableRow>
            <TableHeaderCell>Kind</TableHeaderCell>
            <TableHeaderCell>Method</TableHeaderCell>
            <TableHeaderCell>URL</TableHeaderCell>
            <TableHeaderCell>Page</TableHeaderCell>
          </TableRow>
        </TableHead>
        <TableBody>
          {report.scriptRequests.map((request, index) => (
            <TableRow
              // biome-ignore lint/suspicious/noArrayIndexKey: the report is append-only and may repeat a call
              key={index}
              tabIndex={0}
              title="Right-click to send this request to Repeater or another tool"
              {...bind({ ref: { kind: "raw", request }, side: "request" })}
            >
              <TableCell>{request.kind}</TableCell>
              <TableCell className="mono">{request.method}</TableCell>
              <TableCell className="mono" style={CELL_CLIP} title={request.url}>
                {request.url}
              </TableCell>
              <TableCell className="mono" style={CELL_CLIP} title={request.pageUrl}>
                {request.pageUrl}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      <div className="wb-card-title">Forms ({report.forms.length})</div>
      <Table>
        <TableHead>
          <TableRow>
            <TableHeaderCell>Method</TableHeaderCell>
            <TableHeaderCell>Action</TableHeaderCell>
            <TableHeaderCell>Fields</TableHeaderCell>
          </TableRow>
        </TableHead>
        <TableBody>
          {report.forms.map((form, index) => (
            // biome-ignore lint/suspicious/noArrayIndexKey: two forms can share method and action
            <TableRow key={index}>
              <TableCell className="mono">{form.method}</TableCell>
              <TableCell className="mono" style={CELL_CLIP} title={form.action}>
                {form.action}
              </TableCell>
              <TableCell className="mono">{form.fields.join(", ")}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}
