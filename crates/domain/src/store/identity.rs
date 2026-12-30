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
        // A report without a method meets the first method known here.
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
    /// Empty when unknown.
    method: String,
    host: String,
    target: String,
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
/// `None` when what it recorded says `new` is another path case or another method. A record
/// says something only when it gives `stored` back. The finding's own PoC decides, then its own
/// exchange; its summary and the exchanges bound to it, controls among them, only when those
/// say nothing. One of them that names two methods says none.
fn recorded_method(
    conn: &Connection,
    id: &str,
    stored: &str,
    new: &FingerprintParts<'_>,
) -> Result<Option<String>, StoreError> {
    let Some((class, asset, summary, poc, own)) = conn
        .query_row(
            "SELECT vuln_class, COALESCE(asset_id, ''), summary, COALESCE(poc_script, ''),
                    traffic_id
             FROM findings WHERE id = ?1",
            params![id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                ))
            },
        )
        .optional()?
    else {
        return Ok(Some(new.method.to_string()));
    };
    let mut traffic = conn.prepare(
        "SELECT method, host, path, id IS ?2 FROM traffic_exchanges WHERE id = ?2 OR id IN (
             SELECT traffic_id FROM finding_evidence WHERE finding_id = ?1)",
    )?;
    let mut own_exchange = Vec::new();
    let mut others = written_locations(&summary);
    for row in traffic.query_map(params![id, own], |row| {
        let location = Location {
            method: row.get(0)?,
            host: row.get(1)?,
            target: row.get(2)?,
        };
        Ok((location, row.get::<_, bool>(3)?))
    })? {
        let (location, is_own) = row?;
        if is_own {
            own_exchange.push(location);
        } else {
            others.push(location);
        }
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

    let said = |locations: &[Location]| {
        let mut said = Said::default();
        for location in locations {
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
                    said.places.push(parts.place.to_string());
                    if !location.method.is_empty() {
                        said.methods.push(location.method.to_ascii_uppercase());
                    }
                    break;
                }
            }
        }
        said
    };
    let poc = said(&poc_locations(&poc));
    let own = said(&own_exchange);
    let others = said(&others);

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

/// The URLs written in a text, each with the method written before it.
fn written_locations(text: &str) -> Vec<Location> {
    let mut out = Vec::new();
    for line in text.lines() {
        let words: Vec<&str> = line
            .split_whitespace()
            .map(|word| word.trim_matches(['\'', '"', '`', '(', ')', ',', ';', '.']))
            .collect();
        for (at, word) in words.iter().enumerate() {
            if !is_url(word) {
                continue;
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
                host: String::new(),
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
            host: String::new(),
            target: url.to_string(),
        }));
    }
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

fn without_port(host: &str) -> &str {
    host.rsplit_once(':')
        .filter(|(_, port)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
        .map_or(host, |(host, _)| host)
}
