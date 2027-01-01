//! The results of a last-byte race: one summary line over a table of the requests it sent.

use std::collections::BTreeMap;

use proxy::race::{LastByteRaceReport, RaceRelease};
use weft::{Builtin, Cx, El, el};

use super::close_race;
use crate::App;
use ui::grid::{self, Col, Table};
use ui::theme::status_color;
use ui::{self, Tokens};

fn columns<'a>(cx: &'a Cx) -> [Col<'a>; 6] {
    [
        Col::num("#", 48.0),
        Col::num(cx.text("ui.status"), 88.0),
        Col::num(cx.text("repeater.race.col.length"), 80.0),
        Col::num("ms", 64.0),
        Col::num(cx.text("repeater.race.col.traffic"), 80.0),
        Col::fill(cx.text("repeater.race.col.error"), 96.0),
    ]
}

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

/// `10 requests released within 312 µs: 200×8, error×2` (`summarizeRace`), or the same for
/// one packet over HTTP/2, with what that way could not do.
pub(super) fn summary(release: &RaceRelease, statuses: &[Option<u16>]) -> String {
    let mut histogram = BTreeMap::new();
    for code in statuses.iter().flatten() {
        *histogram.entry(*code).or_insert(0_usize) += 1;
    }
    let mut counts: Vec<(String, usize)> = histogram
        .into_iter()
        .map(|(code, n)| (code.to_string(), n))
        .collect();
    counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let failed = statuses.iter().filter(|s| s.is_none()).count();
    if failed > 0 {
        counts.push((crate::i18n::text("repeater.race.errors"), failed));
    }
    let results: Vec<String> = counts.iter().map(|(c, n)| format!("{c}×{n}")).collect();
    let results = results.join(", ");
    let count = statuses.len();
    match release {
        RaceRelease::LastByte { spread_us } => crate::i18n::format(
            "repeater.race.summary",
            &[
                ("count", &count),
                ("spread", &grouped(*spread_us)),
                ("results", &results),
            ],
        ),
        RaceRelease::Http2 {
            packets,
            held,
            forced,
            via_proxy,
            answered_early,
            dropped,
            ..
        } => {
            let mut words = vec![if *forced || *held < count {
                crate::i18n::format(
                    "repeater.race.summary_apart",
                    &[("count", &count), ("held", held), ("results", &results)],
                )
            } else if *packets == 1 {
                crate::i18n::format(
                    "repeater.race.summary_packet",
                    &[("count", &count), ("results", &results)],
                )
            } else {
                crate::i18n::format(
                    "repeater.race.summary_packets",
                    &[
                        ("count", &count),
                        ("packets", packets),
                        ("results", &results),
                    ],
                )
            }];
            if *via_proxy {
                words.push(crate::i18n::text("repeater.race.via_proxy"));
            }
            if *answered_early > 0 {
                words.push(crate::i18n::format(
                    "repeater.race.answered_early",
                    &[("count", answered_early)],
                ));
            }
            if !dropped.is_empty() {
                words.push(crate::i18n::format(
                    "repeater.race.dropped",
                    &[("names", &dropped.join(", "))],
                ));
            }
            words.join(" · ")
        }
    }
}

/// The race part: what it came to, and each request.
pub(super) fn part(report: &LastByteRaceReport, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let ink = grid::Ink::of(t);
    let cols = columns(cx);
    let table = Table::new(&ink, &cols);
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
    let statuses: Vec<_> = report.outcomes.iter().map(|o| o.status_code).collect();
    let words = summary(&report.release, &statuses);
    let table = table.list(cx, "repeater-race-table", "repeater-race-rows", rows, None);
    ui::part("repeater-race")
        .title(cx.text("repeater.race.title"))
        .actions([ui::icon_button(
            cx,
            "repeater-race-close",
            cx.text("repeater.race.close"),
            Builtin::Close,
        )
        .on_press(|s: &mut App, _| close_race(s))
        .build(cx)])
        .body([
            el().pad_xy(tk.inset, tk.gap).child(
                ui::text::label(t, words.clone())
                    .key("repeater-race-summary")
                    .tooltip(words),
            ),
            table,
        ])
        .build(t)
}

#[cfg(test)]
mod tests {
    use proxy::race::RaceRelease;

    use super::{grouped, summary};

    #[test]
    fn a_release_says_which_way_it_went_and_what_that_way_left_out() {
        let statuses = [Some(200), Some(409), Some(200), None];
        let last_byte = summary(&RaceRelease::LastByte { spread_us: 1200 }, &statuses);
        assert_eq!(
            last_byte,
            "4 requests released within 1,200 µs: 200×2, 409×1, error×1"
        );
        let one = summary(
            &RaceRelease::Http2 {
                bytes: 40,
                packets: 1,
                held: 4,
                forced: false,
                via_proxy: false,
                answered_early: 0,
                dropped: Vec::new(),
            },
            &statuses,
        );
        assert_eq!(
            one,
            "4 requests released in one packet over HTTP/2: 200×2, 409×1, error×1"
        );
        let all = summary(
            &RaceRelease::Http2 {
                bytes: 900,
                packets: 2,
                held: 4,
                forced: false,
                via_proxy: true,
                answered_early: 1,
                dropped: vec!["connection".into()],
            },
            &statuses,
        );
        assert_eq!(
            all,
            "4 requests released in 2 packets over HTTP/2: 200×2, 409×1, error×1 · the upstream \
             proxy may split them · 1 answered before the release · not sent over HTTP/2: connection"
        );
        let apart = summary(
            &RaceRelease::Http2 {
                bytes: 30,
                packets: 1,
                held: 3,
                forced: true,
                via_proxy: false,
                answered_early: 0,
                dropped: Vec::new(),
            },
            &statuses,
        );
        assert_eq!(
            apart,
            "4 requests over HTTP/2 did not all go in one packet (3 final frames were held \
             together): 200×2, 409×1, error×1"
        );
    }

    #[test]
    fn figures_are_grouped_by_thousands() {
        assert_eq!(grouped(1234567), "1,234,567");
        assert_eq!(grouped(12), "12");
    }
}
