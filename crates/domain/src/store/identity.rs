//! Which stored finding a fingerprint names.
//!
//! An unknown method meets a known one, two known methods do not. A workspace written before
//! the path kept its case and the method counted holds one lowercased key per finding; that key
//! is taken over, on the next report of the finding, unless what the finding recorded says it
//! is another path case or another method.
//!
//! An earlier Penta also left the port out of the key. Such a finding has the one port that
//! [`recorded_port`] reads from its record: the next report from there takes the finding over,
//! and a report from another port does not touch it.

use rusqlite::{Connection, OptionalExtension, params};

use super::{DISMISSED_BY_GATE, StoreError, TrafficScheme, is_dismissed_by_gate, verdicts};
use crate::fingerprint::{
    FingerprintParts, compute_finding_fingerprint, finding_origin, fingerprint_parts,
    host_and_port, recorded_origin,
};

/// The most URLs and exchanges read from one part of a finding's record.
const MAX_LOCATIONS: usize = 32;

/// A stored finding, and the key it is to be kept under from now on when that changes.
struct Known {
    id: String,
    adopted: Option<String>,
}

/// What a fingerprint comes to.
#[derive(Default)]
struct Found {
    known: Option<Known>,
    /// Findings met on the way that are on another port, and the key that says so.
    elsewhere: Vec<(String, String)>,
}

/// A finding stored under a key that names a place.
struct Row {
    id: String,
    stored: String,
    /// Empty when unknown.
    method: String,
}

/// [`super::WorkspaceStore::find_finding_by_fingerprint`], inside a transaction. An empty
/// fingerprint matches nothing.
pub(super) fn known_by_fingerprint(
    conn: &Connection,
    fp: &str,
) -> Result<Option<String>, StoreError> {
    Ok(find(conn, fp)?.known.map(|known| known.id))
}

/// [`known_by_fingerprint`] for a write: the finding found is kept under the key that says the
/// most about it, so that it is not taken for another one later.
pub(super) fn adopt_by_fingerprint(
    conn: &Connection,
    fp: &str,
) -> Result<Option<String>, StoreError> {
    let found = find(conn, fp)?;
    rekey(conn, &found.elsewhere)?;
    let Some(known) = found.known else {
        return Ok(None);
    };
    if let Some(adopted) = known.adopted {
        rekey(conn, &[(known.id.clone(), adopted)])?;
    }
    Ok(Some(known.id))
}

/// Before a finding is stored under `fp` beside what is there: one of another port that an
/// earlier Penta stored under the same key gets a key of its own.
pub(super) fn set_other_ports_apart(conn: &Connection, fp: &str) -> Result<(), StoreError> {
    rekey(conn, &find(conn, fp)?.elsewhere)
}

fn rekey(conn: &Connection, keys: &[(String, String)]) -> Result<(), StoreError> {
    for (id, key) in keys {
        conn.execute(
            "UPDATE finding_triage SET fingerprint = ?2 WHERE finding_id = ?1",
            params![id, key],
        )?;
    }
    Ok(())
}

/// Whether the finding `id`, stored under `stored`, is the one `fp` names.
pub(super) fn same_finding(
    conn: &Connection,
    id: &str,
    stored: &str,
    fp: &str,
) -> Result<bool, StoreError> {
    let Some(new) = fingerprint_parts(fp) else {
        return Ok(stored == fp);
    };
    let Some(old) = fingerprint_parts(stored) else {
        let named = stored == new.legacy || new.portless.is_some_and(|(_, old)| stored == old);
        return Ok(named && recorded_method(conn, id, stored, &new)?.is_some());
    };
    if !may_be_one(old.method, new.method) {
        return Ok(false);
    }
    if new.port.is_some() && old.place == new.place {
        return Ok(true);
    }
    let without_port = new.portless.map_or(new.place, |(place, _)| place);
    Ok(old.place == without_port && port_of(conn, id, stored, &old)?.as_deref() == new.port)
}

/// The findings `clause` picks by their fingerprint, the one to prefer first.
fn select(clause: &str) -> String {
    format!(
        "SELECT ft.finding_id, ft.fingerprint FROM finding_triage ft
         JOIN findings f ON f.id = ft.finding_id
         WHERE {clause}
         ORDER BY {DISMISSED_BY_GATE}, f.created_at_ms, f.id"
    )
}

fn read(row: &rusqlite::Row<'_>) -> rusqlite::Result<(String, String)> {
    Ok((row.get(0)?, row.get(1)?))
}

/// Every method stored for `place`.
fn rows_at(conn: &Connection, place: &str) -> Result<Vec<Row>, StoreError> {
    // ';' follows ':'.
    let mut at_place = conn.prepare(&select("ft.fingerprint >= ?1 AND ft.fingerprint < ?2"))?;
    let rows = at_place
        .query_map(params![format!("{place}:"), format!("{place};")], read)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows
        .into_iter()
        .filter_map(|(id, stored)| {
            let method = fingerprint_parts(&stored)?.method.to_string();
            Some(Row { id, stored, method })
        })
        .collect())
}

/// Whether two findings of one place may be one: a method is unknown, or both are the same.
fn may_be_one(method: &str, other: &str) -> bool {
    method == other || method.is_empty() || other.is_empty()
}

fn find(conn: &Connection, fp: &str) -> Result<Found, StoreError> {
    if fp.is_empty() {
        return Ok(Found::default());
    }
    let Some(new) = fingerprint_parts(fp) else {
        let known = conn
            .query_row(&select("ft.fingerprint = ?1"), params![fp], read)
            .optional()?
            .map(|(id, _)| Known { id, adopted: None });
        return Ok(Found {
            known,
            ..Found::default()
        });
    };
    let mut elsewhere = Vec::new();
    // By the form of their key, the one that says the most first.
    let mut candidates = Vec::new();
    if new.portless.is_some() {
        candidates.extend(met(rows_at(conn, new.place)?, &new));
    }
    // These keys do not say a port.
    let without_port = new.portless.map_or(new.place, |(place, _)| place);
    let mut here = Vec::new();
    for row in rows_at(conn, without_port)? {
        let Some(old) = fingerprint_parts(&row.stored) else {
            continue;
        };
        let port = port_of(conn, &row.id, &row.stored, &old)?;
        if port.as_deref() == new.port {
            here.push(row);
        } else if let (Some(port), None) = (port, old.port) {
            elsewhere.push((row.id.clone(), old.on_port(&port)));
        }
    }
    candidates.extend(met(here, &new));

    let mut legacy = conn.prepare(&select("ft.fingerprint = ?1"))?;
    for key in [Some(new.legacy), new.portless.map(|(_, legacy)| legacy)]
        .into_iter()
        .flatten()
    {
        let rows = legacy
            .query_map(params![key], read)?
            .collect::<Result<Vec<_>, _>>()?;
        for (id, stored) in rows {
            if let Some(method) = recorded_method(conn, &id, &stored, &new)? {
                candidates.push(Known {
                    id,
                    adopted: Some(new.with_method(&method)),
                });
            }
        }
    }
    Ok(Found {
        known: first_by_standing(conn, candidates)?,
        elsewhere,
    })
}

/// The finding a report goes to: one a person judged, or else an open one, or else one that is
/// only a proof that failed; the first of `candidates` among equals.
fn first_by_standing(
    conn: &Connection,
    mut candidates: Vec<Known>,
) -> Result<Option<Known>, StoreError> {
    if candidates.len() < 2 {
        return Ok(candidates.pop());
    }
    let mut best = None;
    for known in candidates {
        let standing = if verdicts::is_judged(conn, &known.id)? {
            // What a person says of a failed proof says nothing of the finding it was to prove.
            if verdicts::last_failed_its_proof(conn, &known.id)? {
                2
            } else {
                0
            }
        } else if is_dismissed_by_gate(conn, &known.id)? {
            2
        } else {
            1
        };
        if best.as_ref().is_none_or(|(least, _)| standing < *least) {
            best = Some((standing, known));
        }
    }
    Ok(best.map(|(_, known)| known))
}

/// Those of `rows` that `new` may name, its own method first: what a key does not say is taken
/// from `new`.
fn met(mut rows: Vec<Row>, new: &FingerprintParts<'_>) -> Vec<Known> {
    rows.retain(|row| may_be_one(&row.method, new.method));
    rows.sort_by_key(|row| row.method != new.method);
    rows.into_iter()
        .map(|row| {
            let learns_method = row.method.is_empty() && !new.method.is_empty();
            let learns_port = !row.stored.starts_with(new.place);
            let method = if learns_method {
                new.method
            } else {
                &row.method
            };
            Known {
                adopted: (learns_method || learns_port).then(|| new.with_method(method)),
                id: row.id,
            }
        })
        .collect()
}

/// An exchange or a URL a finding recorded.
struct Location {
    /// Empty when unknown.
    method: String,
    /// As [`finding_origin`] gives it.
    origin: String,
    target: String,
}

/// What a finding recorded of where it is.
struct Record {
    class: String,
    asset: String,
    poc: Vec<Location>,
    own: Vec<Location>,
    summary: Vec<Location>,
    /// The parameter a scan names in its summary: its key holds the name, not the query sent.
    parameter: Option<String>,
}

impl Record {
    fn read(conn: &Connection, id: &str) -> Result<Option<Self>, StoreError> {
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
            return Ok(None);
        };
        let own = exchanges(
            conn,
            "id = (SELECT traffic_id FROM findings WHERE id = ?1)",
            id,
        )?;
        let parameter = summary
            .lines()
            .find_map(|line| line.strip_prefix("Insertion point: "))
            .and_then(|line| line.split('`').nth(1))
            .map(|name| url::form_urlencoded::byte_serialize(name.as_bytes()).collect());
        Ok(Some(Self {
            class,
            asset,
            poc: poc_locations(&poc),
            own,
            summary: written_locations(&summary),
            parameter,
        }))
    }

    /// The key `location` gives this finding, when it is what `stored` was made from.
    fn key_from(&self, stored: &str, location: &Location) -> Option<String> {
        let old = fingerprint_parts(stored);
        let gives = |key: &str| {
            fingerprint_parts(key).is_some_and(|parts| match &old {
                Some(old) => {
                    old.place == parts.place
                        || parts.portless.is_some_and(|(place, _)| old.place == place)
                }
                None => {
                    stored == parts.legacy
                        || parts.portless.is_some_and(|(_, legacy)| stored == legacy)
                }
            })
        };
        let path = location.target.split('?').next().unwrap_or_default();
        let mut targets = vec![location.target.clone(), path.to_string()];
        targets.extend(self.parameter.iter().map(|name| format!("{path}?{name}=")));
        // Never with the asset for a host: the location may be on another server.
        targets
            .iter()
            .map(|target| compute_finding_fingerprint(&self.class, &location.origin, target))
            .find(|key| gives(key))
    }
}

/// The exchanges bound to the finding `id` other than its own, controls among them.
fn bound_exchanges(conn: &Connection, id: &str) -> Result<Vec<Location>, StoreError> {
    exchanges(
        conn,
        "id IN (SELECT traffic_id FROM finding_evidence WHERE finding_id = ?1)
         AND id IS NOT (SELECT traffic_id FROM findings WHERE id = ?1)",
        id,
    )
}

fn exchanges(conn: &Connection, clause: &str, id: &str) -> Result<Vec<Location>, StoreError> {
    let mut traffic = conn.prepare(&format!(
        "SELECT method, host, path, scheme FROM traffic_exchanges WHERE {clause}
         ORDER BY id LIMIT {MAX_LOCATIONS}"
    ))?;
    let rows = traffic.query_map(params![id], |row| {
        let host: String = row.get(1)?;
        Ok(Location {
            method: row.get(0)?,
            origin: recorded_origin(row.get::<_, TrafficScheme>(3)?, &host),
            target: row.get(2)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// The port of the finding `id`, whose key `stored` was made without one: `None` for the
/// default, and for one that cannot be told.
fn port_of(
    conn: &Connection,
    id: &str,
    stored: &str,
    old: &FingerprintParts<'_>,
) -> Result<Option<String>, StoreError> {
    if let Some(port) = old.port {
        return Ok(Some(port.to_string()));
    }
    match Record::read(conn, id)? {
        Some(record) => recorded_port(conn, id, stored, &record),
        None => Ok(None),
    }
}

/// [`port_of`] as the first of these says it: the PoC, the finding's own exchange, the server an
/// agent's report names, its summary, the other exchanges bound to it. A part says the port of
/// the location that gives the key back. A parameter sent in a body is in no URL, so the own
/// exchange also says the port by being on the finding's host.
fn recorded_port(
    conn: &Connection,
    id: &str,
    stored: &str,
    record: &Record,
) -> Result<Option<String>, StoreError> {
    // Empty for the default port.
    let by_key = |locations: &[Location]| {
        let key = locations
            .iter()
            .find_map(|location| record.key_from(stored, location))?;
        let port = fingerprint_parts(&key).and_then(|parts| parts.port);
        Some(port.unwrap_or_default().to_string())
    };
    let server = record.asset.strip_prefix("host:");
    let (host, asset_port) = host_and_port(server.unwrap_or(&record.asset));
    let own_host = || {
        let own = record.own.first()?;
        let (other, port) = host_and_port(&own.origin);
        (other == host).then_some(port)
    };
    let told = by_key(&record.poc)
        .or_else(|| by_key(&record.own))
        .or_else(own_host)
        // The exchange it was named after may be purged since.
        .or_else(|| server.map(|_| asset_port).filter(|port| !port.is_empty()))
        .or_else(|| by_key(&record.summary));
    let port = match told {
        Some(port) => Some(port),
        None => by_key(&bound_exchanges(conn, id)?),
    };
    Ok(port.filter(|port| !port.is_empty()))
}

/// What one part of a finding's record says of the older key: the places that give it back,
/// and the methods written for them.
#[derive(Default)]
struct Said {
    places: Vec<String>,
    methods: Vec<String>,
}

impl Said {
    /// The method, unless none is written or two differ: a PoC may read before it deletes.
    fn agreed_method(&self) -> Option<&String> {
        let first = self.methods.first()?;
        self.methods.iter().all(|m| m == first).then_some(first)
    }
}

/// For a finding stored under the older key `stored`: the method it is to be kept with, or
/// `None` when what it recorded says `new` is another port, path case or method. A record says
/// something only when it gives `stored` back. The finding's own PoC decides, then its own
/// exchange; its summary and the exchanges bound to it, controls among them, only when those
/// say nothing. One of them that names two methods says none.
fn recorded_method(
    conn: &Connection,
    id: &str,
    stored: &str,
    new: &FingerprintParts<'_>,
) -> Result<Option<String>, StoreError> {
    let Some(record) = Record::read(conn, id)? else {
        return Ok(Some(new.method.to_string()));
    };
    // A key made with the port names it already.
    let says_port = new.port.is_some() && stored == new.legacy;
    if !says_port && recorded_port(conn, id, stored, &record)?.as_deref() != new.port {
        return Ok(None);
    }
    let said = |locations: &[Location]| {
        let mut said = Said::default();
        for location in locations {
            let Some(key) = record.key_from(stored, location) else {
                continue;
            };
            let Some(parts) = fingerprint_parts(&key).filter(|parts| parts.port == new.port) else {
                continue;
            };
            said.places.push(parts.place.to_string());
            if !location.method.is_empty() {
                said.methods.push(location.method.to_ascii_uppercase());
            }
        }
        said
    };
    let poc = said(&record.poc);
    let own = said(&record.own);
    let mut others = said(&record.summary);
    let bound = said(&bound_exchanges(conn, id)?);
    others.places.extend(bound.places);
    others.methods.extend(bound.methods);

    let places = [&poc, &own, &others]
        .into_iter()
        .map(|said| &said.places)
        .find(|places| !places.is_empty());
    if places.is_some_and(|places| !places.iter().any(|place| place == new.place)) {
        return Ok(None);
    }
    let method = [&poc, &own, &others]
        .into_iter()
        .find_map(|said| said.agreed_method());
    Ok(match method {
        Some(method) if new.method.is_empty() => Some(method.clone()),
        Some(method) if method != new.method => None,
        _ => Some(new.method.to_string()),
    })
}

/// The URLs and the `host:port`s written in a text, each with the method written before it.
fn written_locations(text: &str) -> Vec<Location> {
    let mut out = Vec::new();
    for line in text.lines() {
        let words: Vec<&str> = line
            .split_whitespace()
            .map(|word| word.trim_matches(['\'', '"', '`', '(', ')', ',', ';', '.']))
            .collect();
        for (at, word) in words.iter().enumerate() {
            if !(is_url(word) || is_server(word)) {
                continue;
            }
            if out.len() == MAX_LOCATIONS {
                return out;
            }
            // "URL: GET http://..."; any other word before a URL is no method.
            let method = at
                .checked_sub(1)
                .map(|before| words[before])
                .filter(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_uppercase()))
                .filter(|w| *w != "URL")
                .unwrap_or_default();
            out.push(Location {
                method: method.to_string(),
                origin: finding_origin(word),
                target: (*word).to_string(),
            });
        }
    }
    out
}

/// The URLs a PoC asks for: of its curl commands, with the method curl would send, or else as
/// [`written_locations`] reads them.
fn poc_locations(poc: &str) -> Vec<Location> {
    let commands = shell_commands(poc);
    if !commands
        .iter()
        .any(|words| words.first().is_some_and(|w| w == "curl"))
    {
        return written_locations(poc);
    }
    let mut out = Vec::new();
    for words in commands {
        if words.first().is_none_or(|w| w != "curl") {
            continue;
        }
        let (method, urls) = read_curl(&words[1..]);
        out.extend(urls.into_iter().map(|url| Location {
            method: method.clone(),
            origin: finding_origin(url),
            target: url.to_string(),
        }));
    }
    out.truncate(MAX_LOCATIONS);
    out
}

/// The method of a curl command, empty when it cannot be told, and the URLs it asks for.
fn read_curl(words: &[String]) -> (String, Vec<&str>) {
    let (mut named, mut head, mut upload, mut get, mut data) = (None, false, false, false, false);
    let mut unread = false;
    let mut urls = Vec::new();
    let mut words = words.iter().map(String::as_str);
    while let Some(word) = words.next() {
        if let Some(long) = word.strip_prefix("--") {
            let (name, value) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            match name {
                "request" => named = value.or_else(|| words.next()),
                "head" => head = true,
                "get" => get = true,
                "url" => urls.extend(value.or_else(|| words.next())),
                "upload-file" => {
                    upload = true;
                    value.or_else(|| words.next());
                }
                "json" | "form" | "form-string" => {
                    data = true;
                    value.or_else(|| words.next());
                }
                _ if name.starts_with("data") => {
                    data = true;
                    value.or_else(|| words.next());
                }
                "header" | "user-agent" | "referer" | "cookie" | "user" | "output" | "max-time"
                | "connect-timeout" | "proxy" | "cacert" | "cert" | "key" => {
                    value.or_else(|| words.next());
                }
                _ => {}
            }
        } else if let Some(cluster) = word.strip_prefix('-') {
            for (at, flag) in cluster.char_indices() {
                // What follows a flag that takes a value, or else the next word, is its value.
                let rest = &cluster[at + flag.len_utf8()..];
                let mut value = || (!rest.is_empty()).then_some(rest).or_else(|| words.next());
                match flag {
                    's' | 'S' | 'i' | 'k' | 'g' | 'v' | 'L' | 'f' | 'N' => continue,
                    'I' => {
                        head = true;
                        continue;
                    }
                    'G' => {
                        get = true;
                        continue;
                    }
                    'X' => named = value(),
                    'T' => {
                        upload = true;
                        value();
                    }
                    'd' | 'F' => {
                        data = true;
                        value();
                    }
                    'H' | 'A' | 'e' | 'b' | 'u' | 'o' | 'm' | 'x' | 'E' | 'w' | 'c' | 'D' => {
                        value();
                    }
                    _ => unread = true,
                }
                break;
            }
        } else if is_url(word) {
            urls.push(word);
        }
    }
    let method = match named {
        Some(name) if name.bytes().all(|b| b.is_ascii_alphabetic()) => name.to_ascii_uppercase(),
        Some(_) => String::new(),
        None if unread => String::new(),
        None if head => "HEAD".into(),
        None if get => "GET".into(),
        None if upload => "PUT".into(),
        None if data => "POST".into(),
        None => "GET".into(),
    };
    (method, urls)
}

/// The words of each command of a shell script, quotes taken off.
fn shell_commands(script: &str) -> Vec<Vec<String>> {
    let mut commands = vec![Vec::new()];
    let mut word = None::<String>;
    let mut quote = None;
    let mut chars = script.chars().peekable();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some('\''), c) => word.get_or_insert_default().push(c),
            (_, '\\') => match chars.next() {
                // The line goes on.
                Some('\n') | None => {}
                Some(next) => word.get_or_insert_default().push(next),
            },
            (Some(_), c) => word.get_or_insert_default().push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                word.get_or_insert_default();
            }
            (None, '#') if word.is_none() => while chars.next_if(|c| *c != '\n').is_some() {},
            (None, c) => {
                let ends_command = matches!(c, '\n' | ';' | '|' | '&');
                if !(c.is_whitespace() || ends_command) {
                    word.get_or_insert_default().push(c);
                    continue;
                }
                if let Some(command) = commands.last_mut() {
                    command.extend(word.take());
                }
                if ends_command {
                    commands.push(Vec::new());
                }
            }
        }
    }
    if let Some(command) = commands.last_mut() {
        command.extend(word);
    }
    commands
}

fn is_url(word: &str) -> bool {
    word.starts_with("http://") || word.starts_with("https://")
}

/// `host:port`, as an import names a server that is no web page.
fn is_server(word: &str) -> bool {
    word.contains(':') && !host_and_port(word).1.is_empty()
}
