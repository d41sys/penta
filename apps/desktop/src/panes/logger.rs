//! The Logger's own pieces. The Logger is the sub-tab of Analytics & Logs that shows every
//! tool's traffic in HTTP History's table, filter panel, column choice and message pair (a
//! second [`crate::panes::history::State`], `Log::Logger`); what it adds is the Live and Paused
//! switch (in the shared toolbar) and the CSV export here.

use domain::store::TrafficQueryRow;
use weft::kit::Tone;

use crate::App;
use crate::host::now_ms;
use crate::panes::history::tool_name;

/// A tool as the CSV names it: `Proxy`, `Repeater`.
pub(crate) fn tool_label(tool: domain::TrafficTool) -> String {
    let name = tool_name(tool);
    let mut chars = name.chars();
    chars
        .next()
        .map_or_else(String::new, |c| c.to_uppercase().chain(chars).collect())
}

/// One CSV field: quoted when it holds a comma, a quote or a line break.
fn csv_field(s: &str) -> String {
    // A spreadsheet runs a cell that starts with one of these as a formula; the target site
    // controls paths, queries and notes, so such a cell starts with `'` and stays text.
    let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// The rows as CSV, Open Suite's Logger columns: `#, Time, Tool, Method, Host, Path, Query,
/// Param count, Status code, Length, Duration (ms), Comment`.
pub fn rows_csv<'a>(rows: impl IntoIterator<Item = &'a TrafficQueryRow>) -> String {
    let mut out = String::from(
        "#,Time,Tool,Method,Host,Path,Query,Param count,Status code,Length,Duration (ms),Comment\r\n",
    );
    for r in rows {
        let (path, query) = r
            .record
            .path
            .split_once('?')
            .unwrap_or((r.record.path.as_str(), ""));
        let fields = [
            r.record.id.to_string(),
            r.record.timestamp_ms.to_string(),
            tool_label(r.record.tool),
            r.record.method.clone(),
            r.record.host.clone(),
            path.to_string(),
            query.to_string(),
            r.param_count.map_or_else(String::new, |n| n.to_string()),
            if r.record.status_code > 0 {
                r.record.status_code.to_string()
            } else {
                String::new()
            },
            r.response_length
                .map_or_else(String::new, |n| n.to_string()),
            r.duration_ms.map_or_else(String::new, |n| n.to_string()),
            r.note.clone(),
        ];
        let line: Vec<String> = fields.iter().map(|f| csv_field(f)).collect();
        out.push_str(&line.join(","));
        out.push_str("\r\n");
    }
    out
}

/// Export CSV: the loaded rows, saved as `exports/logger-<ms>.csv` in the workspace.
pub fn export_csv(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let csv = rows_csv(app.logger.rows.iter().map(|r| &r.data));
    app.spawn(
        host.save_export(format!("logger-{}.csv", now_ms()), csv),
        |app, _, result| match result {
            Ok(path) => app.toast(
                Tone::Neutral,
                app.format("logger.csv_saved", &[("path", &path)]),
            ),
            Err(e) => app.toast(
                Tone::Danger,
                app.format("logger.csv_failed", &[("error", &e)]),
            ),
        },
    );
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use domain::{TrafficRecord, TrafficScheme, TrafficState, TrafficTool};

    use super::*;

    fn make_row(
        id: i64,
        tool: TrafficTool,
        status_code: u16,
        state: TrafficState,
    ) -> TrafficQueryRow {
        TrafficQueryRow {
            account: String::new(),
            device: String::new(),
            record: TrafficRecord {
                request_body_missing: false,
                id,
                timestamp_ms: 1_000,
                method: "GET".to_string(),
                host: "api.example".to_string(),
                path: "/v1/items".to_string(),
                status_code,
                request_blob_hash: None,
                response_blob_hash: None,
                request_headers_json: "{}".to_string(),
                response_headers_json: "{}".to_string(),
                scheme: TrafficScheme::Https,
                tool,
                http_version: "HTTP/1.1".to_string(),
                state,
                state_reason: String::new(),
            },
            has_params: false,
            response_length: Some(512),
            mime_type: None,
            extension: String::new(),
            page_title: String::new(),
            duration_ms: Some(42),
            color: String::new(),
            note: String::new(),
            bookmarked: false,
            tags: Vec::new(),
            edited: false,
            remote_ip: String::new(),
            listener_port: None,
            param_count: None,
        }
    }

    #[test]
    fn csv_splits_path_and_query_and_quotes_fields() {
        let mut r = make_row(7, TrafficTool::Proxy, 200, TrafficState::Complete);
        r.record.path = "/search?q=a,b&x=\"1\"".to_string();
        r.param_count = Some(2);
        r.note = "line\nbreak".to_string();
        let csv = rows_csv([&r]);
        let mut lines = csv.split("\r\n");
        assert_eq!(
            lines.next(),
            Some(
                "#,Time,Tool,Method,Host,Path,Query,Param count,Status code,Length,Duration (ms),Comment"
            )
        );
        assert_eq!(
            lines.next(),
            Some(
                "7,1000,Proxy,GET,api.example,/search,\"q=a,b&x=\"\"1\"\"\",2,200,512,42,\"line\nbreak\""
            )
        );
    }

    #[test]
    fn csv_cells_a_spreadsheet_would_run_stay_text() {
        assert_eq!(csv_field("=HYPERLINK(\"x\")"), "\"'=HYPERLINK(\"\"x\"\")\"");
        for (cell, safe) in [
            ("+1", "'+1"),
            ("-2", "'-2"),
            ("@SUM(A1)", "'@SUM(A1)"),
            ("\tx", "'\tx"),
            ("\rx", "\"'\rx\""),
            ("a=b", "a=b"),
        ] {
            assert_eq!(csv_field(cell), safe);
        }
    }
}
