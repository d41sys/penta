//! The results of a last-byte race: one summary line over a table of the requests it sent.

use penta_proxy::race::LastByteRaceReport;
use weft::{Builtin, Cx, El};

use super::close_race;
use crate::App;
use crate::theme::status_color;
use crate::ui::grid::{self, Col, Table};
use crate::ui::{self, Tokens};

const COLS: [Col<'static>; 6] = [
    Col::num("#", 48.0),
    Col::num("Status", 64.0),
    Col::num("Length", 80.0),
    Col::num("ms", 64.0),
    Col::num("Traffic", 80.0),
    Col::fill("Error", 120.0),
];

/// `1,234` (`toLocaleString`).
fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// `10 requests released within 312 µs: 200×8, error×2` (`summarizeRace`).
fn summary(report: &LastByteRaceReport) -> String {
    let mut counts: Vec<(String, usize)> = report
        .status_histogram
        .iter()
        .map(|(code, n)| (code.to_string(), *n))
        .collect();
    counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let failed = report
        .outcomes
        .iter()
        .filter(|o| o.status_code.is_none())
        .count();
    if failed > 0 {
        counts.push(("error".to_string(), failed));
    }
    let parts: Vec<String> = counts.iter().map(|(c, n)| format!("{c}×{n}")).collect();
    format!(
        "{} requests released within {} µs: {}",
        report.outcomes.len(),
        grouped(report.release_spread_us),
        parts.join(", ")
    )
}

/// The race part: what it came to, and each request.
pub(super) fn part(report: &LastByteRaceReport, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let ink = grid::Ink::of(t);
    let table = Table::new(&ink, &COLS);
    let rows = report
        .outcomes
        .iter()
        .map(|o| {
            let error = o.error.clone().unwrap_or_default();
            table
                .row(
                    false,
                    [
                        Some(grid::figure(&ink, (o.index + 1).to_string())),
                        Some(
                            grid::figure(
                                &ink,
                                o.status_code.map_or_else(|| "—".into(), |c| c.to_string()),
                            )
                            .color(status_color(t, o.status_code)),
                        ),
                        Some(grid::figure(&ink, o.body_len.to_string())),
                        Some(grid::figure(&ink, o.response_ms.to_string())),
                        Some(grid::figure(
                            &ink,
                            o.traffic_id
                                .map_or_else(|| "—".into(), |id| format!("#{id}")),
                        )),
                        Some(grid::words(&ink, error, t.colors.danger)),
                    ],
                )
                .key(format!("repeater-race-row-{}", o.index))
        })
        .collect();
    let words = summary(report);
    let table = table.list(cx, "repeater-race-table", "repeater-race-rows", rows, None);
    ui::part("repeater-race")
        .title("Race")
        .actions([ui::icon_button(
            cx,
            "repeater-race-close",
            "Close race results",
            Builtin::Close,
        )
        .on_press(|s: &mut App, _| close_race(s))
        .build(cx)])
        .body([
            ui::text::label(t, words.clone())
                .key("repeater-race-summary")
                .tooltip(words)
                .pad_xy(tk.inset, tk.gap),
            table,
        ])
        .build(t)
}

#[cfg(test)]
mod tests {
    use super::grouped;

    #[test]
    fn figures_are_grouped_by_thousands() {
        assert_eq!(grouped(1234567), "1,234,567");
        assert_eq!(grouped(12), "12");
    }
}
