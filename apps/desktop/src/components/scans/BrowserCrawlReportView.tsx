import type { BrowserCrawlReport } from "../../lib/scanTasks";
import { useMessageActions } from "../MessageContextMenu";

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
      <table className="wb-table">
        <thead>
          <tr>
            <th>URL</th>
            <th>Title</th>
            <th>Depth</th>
          </tr>
        </thead>
        <tbody>
          {report.pages.map((page) => (
            <tr key={page.url}>
              <td className="mono" style={CELL_CLIP} title={page.url}>
                {page.url}
              </td>
              <td style={CELL_CLIP} title={page.title}>
                {page.title}
              </td>
              <td className="mono">{page.depth}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="wb-card-title">XHR/fetch calls ({report.scriptRequests.length})</div>
      <table className="wb-table">
        <thead>
          <tr>
            <th>Kind</th>
            <th>Method</th>
            <th>URL</th>
            <th>Page</th>
          </tr>
        </thead>
        <tbody>
          {report.scriptRequests.map((request, index) => (
            <tr
              // biome-ignore lint/suspicious/noArrayIndexKey: the report is append-only and may repeat a call
              key={index}
              tabIndex={0}
              title="Right-click to send this request to Repeater or another tool"
              {...bind({ ref: { kind: "raw", request }, side: "request" })}
            >
              <td>{request.kind}</td>
              <td className="mono">{request.method}</td>
              <td className="mono" style={CELL_CLIP} title={request.url}>
                {request.url}
              </td>
              <td className="mono" style={CELL_CLIP} title={request.pageUrl}>
                {request.pageUrl}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="wb-card-title">Forms ({report.forms.length})</div>
      <table className="wb-table">
        <thead>
          <tr>
            <th>Method</th>
            <th>Action</th>
            <th>Fields</th>
          </tr>
        </thead>
        <tbody>
          {report.forms.map((form, index) => (
            // biome-ignore lint/suspicious/noArrayIndexKey: two forms can share method and action
            <tr key={index}>
              <td className="mono">{form.method}</td>
              <td className="mono" style={CELL_CLIP} title={form.action}>
                {form.action}
              </td>
              <td className="mono">{form.fields.join(", ")}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
