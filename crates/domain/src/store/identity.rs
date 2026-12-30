//! Which stored finding a fingerprint names.
//!
//! An unknown method meets a known one, two known methods do not. A workspace written before
//! the path kept its case and the method counted holds one lowercased key per finding; that key
//! is taken over, on the next report of the finding, unless what the finding recorded says it
//! is another path case or another method.

use rusqlite::{Connection, OptionalExtension, params};

use super::{DISMISSED_BY_GATE, StoreError};
use crate::fingerprint::{FingerprintParts, compute_finding_fingerprint, fingerprint_parts};

/// A stored finding, and the key it is to be kept under from now on when that changes.
struct Known {
    id: String,
    adopted: Option<String>,
}

/// [`super::WorkspaceStore::find_finding_by_fingerprint`], inside a transaction. An empty
/// fingerprint matches nothing.
pub(super) fn known_by_fingerprint(
    conn: &Connection,
    fp: &str,
) -> Result<Option<String>, StoreError> {
    Ok(find(conn, fp)?.map(|known| known.id))
}

/// [`known_by_fingerprint`] for a write: the finding found is kept under the key that says the
/// most about it, so that it is not taken for another one later.
pub(super) fn adopt_by_fingerprint(
    conn: &Connection,
    fp: &str,
) -> Result<Option<String>, StoreError> {
    let Some(known) = find(conn, fp)? else {
        return Ok(None);
    };
    if let Some(adopted) = &known.adopted {
        conn.execute(
            "UPDATE finding_triage SET fingerprint = ?2 WHERE finding_id = ?1",
            params![known.id, adopted],
        )?;
    }
    Ok(Some(known.id))
}

/// Whether the finding `id`, stored under `stored`, is the one `fp` names.
pub(super) fn same_finding(
    conn: &Connection,
    id: &str,
    stored: &str,
    fp: &str,
) -> Result<bool, StoreError> {
    if stored == fp {
        return Ok(true);
    }
    let Some(new) = fingerprint_parts(fp) else {
        return Ok(false);
    };
    if let Some(old) = fingerprint_parts(stored) {
        return Ok(old.place == new.place
            && (old.method == new.method || old.method.is_empty() || new.method.is_empty()));
    }
    Ok(stored == new.legacy && recorded_method(conn, id, stored, &new)?.is_some())
}

fn find(conn: &Connection, fp: &str) -> Result<Option<Known>, StoreError> {
    if fp.is_empty() {
        return Ok(None);
    }
    let sql = |clause: &str| {
        format!(
            "SELECT ft.finding_id, ft.fingerprint FROM finding_triage ft
             JOIN findings f ON f.id = ft.finding_id
             WHERE {clause}
             ORDER BY {DISMISSED_BY_GATE}, f.created_at_ms, f.id"
        )
    };
    let read = |row: &rusqlite::Row<'_>| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?));
    let Some(new) = fingerprint_parts(fp) else {
        return Ok(conn
            .query_row(&sql("ft.fingerprint = ?1"), params![fp], read)
            .optional()?
            .map(|(id, _)| Known { id, adopted: None }));
    };

    // Every method stored for this place: ';' follows ':'.
    let mut at_place = conn.prepare(&sql("ft.fingerprint >= ?1 AND ft.fingerprint < ?2"))?;
    let rows = at_place
        .query_map(
            params![format!("{}:", new.place), format!("{};", new.place)],
            read,
        )?
        .collect::<Result<Vec<_>, _>>()?;
    let with_method = |method: &str| {
        rows.iter()
            .find(|(_, stored)| fingerprint_parts(stored).is_some_and(|old| old.method == method))
    };
    if let Some((id, _)) = with_method(new.method) {
        return Ok(Some(Known {
            id: id.clone(),
            adopted: None,
        }));
    }
    if new.method.is_empty() {
        if let Some((id, _)) = rows.first() {
            return Ok(Some(Known {
                id: id.clone(),
                adopted: None,
            }));
        }
    } else if let Some((id, _)) = with_method("") {
        return Ok(Some(Known {
            id: id.clone(),
            adopted: Some(fp.to_string()),
        }));
    }

    let mut legacy = conn.prepare(&sql("ft.fingerprint = ?1"))?;
    let ids = legacy
        .query_map(params![new.legacy], read)?
        .collect::<Result<Vec<_>, _>>()?;
    for (id, stored) in ids {
        if let Some(method) = recorded_method(conn, &id, &stored, &new)? {
            let folded = if new.legacy == new.place {
                String::new()
            } else {
                format!(":{}", new.legacy)
            };
            return Ok(Some(Known {
                id,
                adopted: Some(format!("{}:{method}{folded}", new.place)),
            }));
        }
    }
    Ok(None)
}

/// An exchange or a URL a finding recorded.
struct Location {
    method: String,
    host: String,
    target: String,
}

/// For a finding stored under the older key `stored`: the method it is to be kept with, or
/// `None` when what it recorded says `new` is another path case or another method. A record
/// says something only when it gives `stored` back.
fn recorded_method(
    conn: &Connection,
    id: &str,
    stored: &str,
    new: &FingerprintParts<'_>,
) -> Result<Option<String>, StoreError> {
    let Some((class, asset, summary, poc)) = conn
        .query_row(
            "SELECT vuln_class, COALESCE(asset_id, ''), summary, COALESCE(poc_script, '')
             FROM findings WHERE id = ?1",
            params![id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            },
        )
        .optional()?
    else {
        return Ok(Some(new.method.to_string()));
    };
    let mut locations = written_locations(&summary);
    locations.extend(written_locations(&poc));
    let mut traffic = conn.prepare(
        "SELECT method, host, path FROM traffic_exchanges WHERE id IN (
             SELECT traffic_id FROM findings WHERE id = ?1
             UNION SELECT traffic_id FROM finding_evidence WHERE finding_id = ?1)",
    )?;
    for location in traffic.query_map(params![id], |row| {
        Ok(Location {
            method: row.get(0)?,
            host: row.get(1)?,
            target: row.get(2)?,
        })
    })? {
        locations.push(location?);
    }
    // The parameters a scan names in its summary: its key holds the name, not the query sent.
    let parameters: Vec<&str> = summary
        .lines()
        .filter_map(|line| line.strip_prefix("Insertion point: "))
        .filter_map(|line| line.split('`').nth(1))
        .collect();
    let asset = asset
        .strip_prefix("host:")
        .or_else(|| asset.strip_prefix("origin:"))
        .unwrap_or(&asset);

    let mut places = Vec::new();
    let mut methods = Vec::new();
    for location in &locations {
        let path = location.target.split('?').next().unwrap_or_default();
        let mut targets = vec![location.target.clone(), path.to_string()];
        targets.extend(parameters.iter().map(|name| {
            let name: String = url::form_urlencoded::byte_serialize(name.as_bytes()).collect();
            format!("{path}?{name}=")
        }));
        let hosts = [
            asset,
            without_port(asset),
            &location.host,
            without_port(&location.host),
        ];
        for (host, target) in hosts
            .iter()
            .flat_map(|host| targets.iter().map(move |target| (host, target)))
        {
            let key = compute_finding_fingerprint(&class, host, target);
            let Some(parts) = fingerprint_parts(&key) else {
                continue;
            };
            if parts.legacy == stored {
                places.push(parts.place.to_string());
                if !location.method.is_empty() {
                    methods.push(location.method.to_ascii_uppercase());
                }
                break;
            }
        }
    }
    if !places.is_empty() && !places.iter().any(|place| place == new.place) {
        return Ok(None);
    }
    if new.method.is_empty() {
        return Ok(Some(methods.into_iter().next().unwrap_or_default()));
    }
    Ok(
        (methods.is_empty() || methods.iter().any(|m| m == new.method))
            .then(|| new.method.to_string()),
    )
}

/// The URLs written in a summary or a PoC, each with the method written for it.
fn written_locations(text: &str) -> Vec<Location> {
    let mut out = Vec::new();
    for line in text.lines() {
        let words: Vec<&str> = line
            .split_whitespace()
            .map(|word| word.trim_matches(['\'', '"', '`', '(', ')', ',', ';', '.']))
            .collect();
        let curl = words.first() == Some(&"curl");
        for (at, word) in words.iter().enumerate() {
            if !(word.starts_with("http://") || word.starts_with("https://")) {
                continue;
            }
            let method = if curl {
                words
                    .iter()
                    .position(|w| *w == "-X")
                    .and_then(|x| words.get(x + 1))
                    .map_or("GET", |m| *m)
            } else {
                // "URL: GET http://..."; any other word before a URL is no method.
                at.checked_sub(1)
                    .map(|before| words[before])
                    .filter(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_uppercase()))
                    .filter(|w| *w != "URL")
                    .unwrap_or_default()
            };
            out.push(Location {
                method: method.to_string(),
                host: String::new(),
                target: (*word).to_string(),
            });
        }
    }
    out
}

fn without_port(host: &str) -> &str {
    host.rsplit_once(':')
        .filter(|(_, port)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
        .map_or(host, |(host, _)| host)
}
