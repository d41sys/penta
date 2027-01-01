//! `penta-cli search` with `--filter`, `--column` or `--values`: History's filter, own columns
//! and value table over a workspace, through the same code the app runs.

use std::io::Write as _;

use domain::store::{
    CompiledRule, MAX_DISTINCT, MAX_MATCHES, MAX_PARAMS, ScopeCheck, TrafficPage,
    TrafficQueryFilter, TrafficSort, VALUE_BODY_LIMIT, ValueRule, ValueTally,
};
use domain::{WorkspaceStore, csv_escape};
use policy::ScopePolicy;

use crate::printable;

/// The most exchanges `--values` reads: the newest the filter keeps.
const MAX_VALUE_ROWS: usize = 50_000;
const CHUNK: usize = 500;

pub struct Options<'a> {
    pub filter: Option<String>,
    pub columns: &'a [String],
    pub values: Option<&'a str>,
    pub limit: usize,
}

fn rule(spec: &str) -> Result<CompiledRule, String> {
    ValueRule::parse(spec).and_then(CompiledRule::new)
}

/// Prints the matching exchanges, newest first, or the values `--values` finds over all of
/// them, as CSV when `redact` is given.
pub fn run(
    store: &WorkspaceStore,
    scope: &ScopePolicy,
    options: &Options<'_>,
    redact: Option<&dyn Fn(&str) -> String>,
) -> Result<(), String> {
    let filter = TrafficQueryFilter {
        expression: options.filter.clone(),
        ..TrafficQueryFilter::default()
    };
    let contains = |url: &str| scope.url_in_scope(url);
    let check = ScopeCheck {
        contains: &contains,
        only: false,
    };
    let mut out = std::io::stdout().lock();
    let failed = |e: std::io::Error| e.to_string();
    if let Some(spec) = options.values {
        let compiled = rule(spec)?;
        let (mut ids, unjudged) = store
            .matching_traffic_ids(&filter, TrafficSort::default(), Some(check))
            .map_err(|e| e.to_string())?;
        let cut = ids.len() > MAX_VALUE_ROWS;
        ids.truncate(MAX_VALUE_ROWS);
        let mut tally = ValueTally::default();
        for chunk in ids.chunks(CHUNK) {
            let found = store
                .exchange_values(chunk, std::slice::from_ref(&compiled))
                .map_err(|e| e.to_string())?;
            for (id, found) in found {
                if let Some(found) = found.first() {
                    tally.add(id, found);
                }
            }
        }
        let entries = tally.sorted();
        match redact {
            Some(redact) => {
                write!(out, "{}", redact(&ValueTally::csv(&entries))).map_err(failed)?;
            }
            None => {
                for e in &entries {
                    let ids: Vec<String> = e.ids.iter().map(|id| format!("#{id}")).collect();
                    writeln!(
                        out,
                        "{}\t{}\t{}",
                        printable(&e.value),
                        e.count,
                        ids.join(" ")
                    )
                    .map_err(failed)?;
                }
            }
        }
        eprintln!("{} value(s) over {} exchange(s)", entries.len(), tally.rows);
        for (reached, words) in [
            (
                cut,
                format!("only the newest {MAX_VALUE_ROWS} exchanges were read"),
            ),
            (
                unjudged > 0,
                format!("{unjudged} exchange(s) the filter could not check were left out"),
            ),
            (
                tally.values_cut,
                format!("counting stopped taking new values at {MAX_DISTINCT}"),
            ),
            (
                tally.matches_cut > 0,
                format!(
                    "{} exchange(s) had more than {MAX_MATCHES} matches",
                    tally.matches_cut
                ),
            ),
            (
                tally.bodies_cut > 0,
                format!(
                    "{} bodies were read only up to {} MiB",
                    tally.bodies_cut,
                    VALUE_BODY_LIMIT >> 20
                ),
            ),
            (
                tally.held_cut > 0,
                format!("only part of {} bodies was stored", tally.held_cut),
            ),
            (
                tally.unread > 0,
                format!("{} bodies are not stored", tally.unread),
            ),
            (
                tally.unreadable > 0,
                format!("{} bodies could not be read", tally.unreadable),
            ),
            (
                tally.unparsed > 0,
                format!("{} bodies are not valid JSON", tally.unparsed),
            ),
            (
                tally.params_cut > 0,
                format!(
                    "{} exchange(s) had more than {MAX_PARAMS} parameters",
                    tally.params_cut
                ),
            ),
        ] {
            if reached {
                eprintln!("note: {words}");
            }
        }
        return Ok(());
    }

    let rules = options
        .columns
        .iter()
        .map(|spec| rule(spec))
        .collect::<Result<Vec<_>, _>>()?;
    let found = store
        .query_traffic_where(
            &filter,
            TrafficSort::default(),
            TrafficPage {
                offset: 0,
                limit: options.limit,
            },
            Some(check),
        )
        .map_err(|e| e.to_string())?;
    let ids: Vec<i64> = found.rows.iter().map(|r| r.record.id).collect();
    let mut values: std::collections::HashMap<i64, Vec<domain::store::Found>> = store
        .exchange_values(&ids, &rules)
        .map_err(|e| e.to_string())?
        .into_iter()
        .collect();
    let csv = redact.is_some();
    let mut table = String::new();
    if csv {
        let mut head = vec!["id", "method", "host", "path", "status"]
            .into_iter()
            .map(str::to_string)
            .collect::<Vec<_>>();
        head.extend(options.columns.iter().map(|c| csv_escape(c)));
        table.push_str(&head.join(","));
        table.push_str("\r\n");
    }
    for row in &found.rows {
        let r = &row.record;
        let cells = values.remove(&r.id).unwrap_or_default();
        let cells = cells.iter().map(|f| {
            let mut text = f.values.join(", ");
            for (hit, words) in [
                (f.unread, " (body not stored)"),
                (f.unreadable, " (body could not be read)"),
                (f.held_cut, " (only part was stored)"),
                (f.unparsed, " (not valid JSON)"),
                (f.params_cut, " (too many parameters)"),
            ] {
                if hit {
                    text.push_str(words);
                }
            }
            if f.body_cut {
                text.push_str(&format!(" (first {} MiB read)", VALUE_BODY_LIMIT >> 20));
            }
            if f.more {
                text.push_str(" …");
            }
            text
        });
        if csv {
            let mut line = vec![
                r.id.to_string(),
                csv_escape(&r.method),
                csv_escape(&r.host),
                csv_escape(&r.path),
                r.status_code.to_string(),
            ];
            line.extend(cells.map(|c| csv_escape(&c)));
            table.push_str(&line.join(","));
            table.push_str("\r\n");
        } else {
            let mut line = format!(
                "#{} {} {}{} -> {}",
                r.id,
                printable(&r.method),
                printable(&r.host),
                printable(&r.path),
                r.status_code
            );
            for (spec, cell) in options.columns.iter().zip(cells) {
                line.push_str(&format!("  |  {spec}={}", printable(&cell)));
            }
            table.push_str(&line);
            table.push('\n');
        }
    }
    match redact {
        Some(redact) => write!(out, "{}", redact(&table)).map_err(failed)?,
        None => write!(out, "{table}").map_err(failed)?,
    }
    eprintln!(
        "{} of {} matching exchange(s)",
        found.rows.len(),
        found.total
    );
    if found.unread > 0 {
        eprintln!(
            "note: {} exchange(s) the filter could not check were left out",
            found.unread
        );
    }
    Ok(())
}
