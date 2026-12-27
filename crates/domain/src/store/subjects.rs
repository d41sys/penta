//! Subjects: what tries and links are about. Today that is an endpoint. A subject is made when
//! something refers to it, and its id is a hash of its key, the same in every workspace.
//!
//! The tables of subjects, tries and links are append-only, and the database holds them to it.

use std::collections::HashSet;

use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};

use super::{StoreError, WorkspaceStore, unix_ms};
use crate::endpoint::{
    EndpointKey, KEY_VERSION, Operation, RouteRule, RouteSource, Scheme, Server, SourceKind,
    SubjectId,
};
use crate::text_enum::text_enum;

pub(super) const MIGRATION_0035_NAME: &str = "0035_subjects_tries_links";
/// `ledger_purge` holds a row only inside the transaction of a purge: the one time rows of these
/// tables may be deleted.
pub(super) const MIGRATION_0035_SQL: &str = r#"
CREATE TABLE subjects (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    key_version INTEGER NOT NULL,
    scheme TEXT,
    host TEXT,
    port INTEGER,
    method TEXT,
    template TEXT,
    shape TEXT,
    first_path TEXT,
    operation TEXT,
    operation_label TEXT,
    rule TEXT NOT NULL,
    source_kind TEXT,
    source_document TEXT,
    created_at_ms INTEGER NOT NULL,
    UNIQUE (kind, key)
);
CREATE INDEX idx_subjects_server ON subjects(host, port, method);

CREATE TABLE tries (
    id TEXT PRIMARY KEY,
    subject_id TEXT NOT NULL,
    location TEXT NOT NULL,
    param TEXT NOT NULL,
    check_name TEXT NOT NULL,
    check_version TEXT NOT NULL,
    role_kind TEXT NOT NULL,
    role TEXT NOT NULL,
    actor TEXT NOT NULL,
    outcome TEXT NOT NULL,
    reason TEXT NOT NULL,
    supersedes TEXT,
    run TEXT NOT NULL,
    at_ms INTEGER NOT NULL
);
CREATE INDEX idx_tries_subject ON tries(subject_id);
CREATE INDEX idx_tries_supersedes ON tries(supersedes) WHERE supersedes IS NOT NULL;
CREATE INDEX idx_tries_finding_deleted ON tries(subject_id, location, param, check_name)
    WHERE reason = 'finding_deleted';

CREATE TABLE try_exchanges (
    try_id TEXT NOT NULL,
    traffic_id INTEGER NOT NULL,
    traffic_ms INTEGER NOT NULL,
    role TEXT NOT NULL,
    deleted INTEGER NOT NULL DEFAULT 0,
    UNIQUE (try_id, traffic_id, role)
);
CREATE INDEX idx_try_exchanges_traffic ON try_exchanges(traffic_id);

CREATE TABLE links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    from_kind TEXT NOT NULL,
    from_id TEXT NOT NULL,
    to_kind TEXT NOT NULL,
    to_id TEXT NOT NULL,
    relation TEXT NOT NULL,
    reason TEXT NOT NULL,
    made_by TEXT NOT NULL,
    state TEXT NOT NULL,
    judged_at_ms INTEGER,
    created_at_ms INTEGER NOT NULL,
    UNIQUE (from_kind, from_id, to_kind, to_id, relation)
);
CREATE INDEX idx_links_to ON links(to_kind, to_id);
CREATE UNIQUE INDEX idx_links_one_route ON links(from_kind, from_id)
    WHERE relation = 'same_as' AND state <> 'rejected';

CREATE TABLE ledger_purge (open INTEGER NOT NULL);

CREATE TRIGGER trg_subjects_no_replace BEFORE INSERT ON subjects
WHEN EXISTS (SELECT 1 FROM subjects WHERE id = NEW.id OR (kind = NEW.kind AND key = NEW.key))
BEGIN SELECT RAISE(ABORT, 'a subject is never written over'); END;
CREATE TRIGGER trg_subjects_only_declare BEFORE UPDATE ON subjects
WHEN NOT (OLD.rule = 'inferred' AND NEW.rule = 'declared'
    AND NEW.id IS OLD.id AND NEW.kind IS OLD.kind AND NEW.key IS OLD.key
    AND NEW.key_version IS OLD.key_version AND NEW.scheme IS OLD.scheme AND NEW.host IS OLD.host
    AND NEW.port IS OLD.port AND NEW.method IS OLD.method AND NEW.shape IS OLD.shape
    AND NEW.first_path IS OLD.first_path
    AND NEW.operation IS OLD.operation AND NEW.created_at_ms IS OLD.created_at_ms)
BEGIN SELECT RAISE(ABORT, 'a subject changes only from inferred to declared'); END;
CREATE TRIGGER trg_subjects_keep BEFORE DELETE ON subjects
WHEN NOT EXISTS (SELECT 1 FROM ledger_purge)
BEGIN SELECT RAISE(ABORT, 'subjects are removed only by a purge'); END;

CREATE TRIGGER trg_tries_no_replace BEFORE INSERT ON tries
WHEN EXISTS (SELECT 1 FROM tries WHERE id = NEW.id)
BEGIN SELECT RAISE(ABORT, 'a try is never written over'); END;
CREATE TRIGGER trg_tries_no_update BEFORE UPDATE ON tries
BEGIN SELECT RAISE(ABORT, 'a try is never changed'); END;
CREATE TRIGGER trg_tries_keep BEFORE DELETE ON tries
WHEN NOT EXISTS (SELECT 1 FROM ledger_purge)
BEGIN SELECT RAISE(ABORT, 'tries are removed only by a purge'); END;

CREATE TRIGGER trg_try_exchanges_no_replace BEFORE INSERT ON try_exchanges
WHEN EXISTS (SELECT 1 FROM try_exchanges
    WHERE try_id = NEW.try_id AND traffic_id = NEW.traffic_id AND role = NEW.role)
BEGIN SELECT RAISE(ABORT, 'the evidence of a try is never written over'); END;
CREATE TRIGGER trg_try_exchanges_only_mark BEFORE UPDATE ON try_exchanges
WHEN NOT (NEW.deleted = 1 AND NEW.try_id IS OLD.try_id AND NEW.traffic_id IS OLD.traffic_id
    AND NEW.traffic_ms IS OLD.traffic_ms AND NEW.role IS OLD.role)
BEGIN SELECT RAISE(ABORT, 'the evidence of a try is never changed'); END;
CREATE TRIGGER trg_try_exchanges_keep BEFORE DELETE ON try_exchanges
WHEN NOT EXISTS (SELECT 1 FROM ledger_purge)
BEGIN SELECT RAISE(ABORT, 'the evidence of a try is removed only by a purge'); END;

CREATE TRIGGER trg_links_no_replace BEFORE INSERT ON links
WHEN EXISTS (SELECT 1 FROM links WHERE id = NEW.id OR (from_kind = NEW.from_kind
    AND from_id = NEW.from_id AND to_kind = NEW.to_kind AND to_id = NEW.to_id
    AND relation = NEW.relation))
BEGIN SELECT RAISE(ABORT, 'a link is never written over'); END;
CREATE TRIGGER trg_links_only_judge BEFORE UPDATE ON links
WHEN NOT (NEW.id IS OLD.id AND NEW.from_kind IS OLD.from_kind AND NEW.from_id IS OLD.from_id
    AND NEW.to_kind IS OLD.to_kind AND NEW.to_id IS OLD.to_id AND NEW.relation IS OLD.relation
    AND NEW.reason IS OLD.reason AND NEW.made_by IS OLD.made_by
    AND NEW.created_at_ms IS OLD.created_at_ms AND NEW.judged_at_ms IS NOT NULL)
BEGIN SELECT RAISE(ABORT, 'only the state of a link changes, by a judgement'); END;
CREATE TRIGGER trg_links_keep BEFORE DELETE ON links
WHEN NOT EXISTS (SELECT 1 FROM ledger_purge)
    AND NOT (OLD.made_by = 'rule' AND OLD.judged_at_ms IS NULL)
BEGIN SELECT RAISE(ABORT, 'a link a person made or judged is removed only by a purge'); END;

CREATE TRIGGER trg_try_evidence_deleted AFTER DELETE ON traffic_exchanges
BEGIN
    UPDATE try_exchanges SET deleted = 1 WHERE traffic_id = OLD.id;
END;
"#;

text_enum! {
    SubjectKind {
        Endpoint = "endpoint",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectRecord {
    pub id: SubjectId,
    pub kind: SubjectKind,
    /// The canonical key, readable also for a kind this version does not know.
    pub key: String,
    /// `None` for a kind, or a key, this version does not know.
    pub endpoint: Option<EndpointKey>,
    pub rule: RouteRule,
    /// The client's own name for an operation.
    pub label: Option<String>,
    pub created_at_ms: i64,
}

/// What [`WorkspaceStore::declare_routes`] added.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Declared {
    /// Routes that had no subject.
    pub routes: usize,
    /// Concrete endpoints now linked to a route.
    pub links: usize,
}

const SUBJECT_COLUMNS: &str = "id, kind, key, scheme, host, port, method, template, shape, \
     operation, operation_label, rule, source_kind, source_document, created_at_ms";

fn subject_row(row: &Row<'_>) -> rusqlite::Result<SubjectRecord> {
    let scheme: Option<String> = row.get(3)?;
    let host: Option<String> = row.get(4)?;
    let port: Option<u16> = row.get(5)?;
    let server = scheme
        .as_deref()
        .and_then(Scheme::parse)
        .zip(host)
        .zip(port)
        .map(|((scheme, host), port)| Server { scheme, host, port });
    let method: Option<String> = row.get(6)?;
    let template: Option<String> = row.get(7)?;
    let shape: Option<String> = row.get(8)?;
    let operation: Option<String> = row.get(9)?;
    let source_kind: Option<String> = row.get(12)?;
    let source_document: Option<String> = row.get(13)?;
    let endpoint = match (method, template, shape) {
        (Some(method), Some(template), Some(shape)) => Some(EndpointKey {
            server,
            method,
            template,
            shape,
            operation: operation.map(Operation::from_stored),
            source: source_kind
                .zip(source_document)
                .map(|(kind, document)| RouteSource {
                    kind: SourceKind::from_stored(&kind),
                    document,
                }),
            first_path: None,
        }),
        _ => None,
    };
    Ok(SubjectRecord {
        id: SubjectId::from_stored(row.get(0)?),
        kind: SubjectKind::from_stored(&row.get::<_, String>(1)?),
        key: row.get(2)?,
        endpoint,
        label: row.get(10)?,
        rule: RouteRule::from_stored(&row.get::<_, String>(11)?),
        created_at_ms: row.get(14)?,
    })
}

fn select_subjects(
    conn: &Connection,
    tail: &str,
    bind: impl rusqlite::Params,
) -> Result<Vec<SubjectRecord>, StoreError> {
    let mut stmt =
        conn.prepare_cached(&format!("SELECT {SUBJECT_COLUMNS} FROM subjects {tail}"))?;
    let rows = stmt.query_map(bind, subject_row)?;
    rows.collect::<Result<_, _>>().map_err(StoreError::from)
}

/// The rule of the subject `id`, when there is one.
fn rule_of(conn: &Connection, id: &SubjectId) -> Result<Option<String>, StoreError> {
    Ok(conn
        .prepare_cached("SELECT rule FROM subjects WHERE id = ?1")?
        .query_row([id.as_str()], |row| row.get(0))
        .optional()?)
}

fn insert(
    conn: &Connection,
    key: &EndpointKey,
    label: Option<&str>,
    rule: &RouteRule,
) -> Result<(), StoreError> {
    let server = key.server.as_ref();
    conn.prepare_cached(
        "INSERT INTO subjects (id, kind, key, key_version, scheme, host, port, method, template,
             shape, operation, operation_label, rule, source_kind, source_document, created_at_ms,
             first_path)
         VALUES (?1, 'endpoint', ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
             ?16)",
    )?
    .execute(params![
        key.id().as_str(),
        key.canonical(),
        KEY_VERSION,
        server.map(|s| s.scheme.as_str()),
        server.map(|s| s.host.as_str()),
        server.map(|s| s.port),
        key.method,
        key.template,
        key.shape,
        key.operation.as_ref().map(Operation::as_str),
        label,
        rule.as_str(),
        key.source.as_ref().map(|s| s.kind.as_str()),
        key.source.as_ref().map(|s| s.document.as_str()),
        unix_ms(),
        key.first_path,
    ])?;
    Ok(())
}

/// The subjects on the same server with the same method and operation as `key` that are `rule`.
fn siblings(
    conn: &Connection,
    key: &EndpointKey,
    rule: RouteRule,
) -> Result<Vec<SubjectRecord>, StoreError> {
    let Some(server) = &key.server else {
        return Ok(Vec::new());
    };
    select_subjects(
        conn,
        "WHERE host = ?1 AND port = ?2 AND method = ?3 AND scheme = ?4 AND operation IS ?5
             AND rule = ?6",
        params![
            server.host,
            server.port,
            key.method,
            server.scheme.as_str(),
            key.operation.as_ref().map(Operation::as_str),
            rule.as_str(),
        ],
    )
}

/// Link the concrete endpoint `key` to the most specific of the declared `routes` that covers it.
/// A link a person made or judged is left alone; one a rule made to a less specific route gives
/// way. Returns whether a link was added.
fn join(
    conn: &Connection,
    key: &EndpointKey,
    routes: &[SubjectRecord],
) -> Result<bool, StoreError> {
    let from = key.id();
    // What a person rejected is no candidate: the next most specific route is.
    let rejected: Vec<String> = conn
        .prepare_cached(
            "SELECT to_id FROM links WHERE from_kind = 'subject' AND from_id = ?1
                 AND relation = 'same_as' AND state = 'rejected'",
        )?
        .query_map([from.as_str()], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    let Some((_, route)) = routes
        .iter()
        .filter(|route| !rejected.iter().any(|id| id == route.id.as_str()))
        .filter_map(|route| Some((route.endpoint.as_ref()?, route)))
        .filter(|(endpoint, _)| endpoint.covers(key))
        .map(|(endpoint, route)| ((endpoint.specificity(), &route.key), route))
        .max_by(|(left, _), (right, _)| left.cmp(right))
    else {
        return Ok(false);
    };
    conn.prepare_cached(
        "DELETE FROM links WHERE from_kind = 'subject' AND from_id = ?1 AND relation = 'same_as'
             AND made_by = 'rule' AND judged_at_ms IS NULL AND to_id <> ?2",
    )?
    .execute(params![from.as_str(), route.id.as_str()])?;
    // A live link stays as it is.
    let held: bool = conn
        .prepare_cached(
            "SELECT EXISTS (SELECT 1 FROM links
             WHERE relation = 'same_as' AND from_kind = 'subject' AND from_id = ?1
                 AND state <> 'rejected')",
        )?
        .query_row([from.as_str()], |row| row.get(0))?;
    if held {
        return Ok(false);
    }
    conn.prepare_cached(
        "INSERT INTO links (from_kind, from_id, to_kind, to_id, relation, reason, made_by, state,
             created_at_ms)
         VALUES ('subject', ?1, 'subject', ?2, 'same_as', 'declared_route', 'rule', 'inferred', ?3)",
    )?
    .execute(params![from.as_str(), route.id.as_str(), unix_ms()])?;
    Ok(true)
}

/// Link the endpoint of the rejected link `link` to the next route that covers it.
pub(super) fn join_next(conn: &Connection, link: i64) -> Result<(), StoreError> {
    let subjects = select_subjects(
        conn,
        "WHERE id = (SELECT from_id FROM links WHERE id = ?1 AND from_kind = 'subject')",
        [link],
    )?;
    for subject in subjects {
        if let Some(key) = &subject.endpoint {
            join(conn, key, &siblings(conn, key, RouteRule::Declared)?)?;
        }
    }
    Ok(())
}

/// The subject of `key`, made when there is none. A new concrete endpoint that a declared route
/// covers is linked to it.
pub(super) fn subject_for(
    conn: &Connection,
    key: &EndpointKey,
    label: Option<&str>,
) -> Result<SubjectId, StoreError> {
    let id = key.id();
    if rule_of(conn, &id)?.is_none() {
        let rule = if key.server.is_some() {
            RouteRule::Inferred
        } else {
            RouteRule::Declared
        };
        insert(conn, key, label, &rule)?;
        if rule == RouteRule::Inferred {
            join(conn, key, &siblings(conn, key, RouteRule::Declared)?)?;
        }
    }
    Ok(id)
}

/// What a purge of traffic takes out of the ledger.
#[derive(PartialEq, Eq)]
pub(super) enum Purge {
    /// The servers that lose their last exchange, and those of these that have none left.
    Matching(Vec<Server>),
    /// Every server History has no exchange of afterwards, and every route without one.
    All,
}

/// The servers of the exchanges whose ids are, or are not, in `temp.doomed_traffic`.
fn servers(conn: &Connection, doomed: bool) -> Result<HashSet<Server>, StoreError> {
    let not = if doomed { "" } else { "NOT" };
    let mut stmt = conn.prepare(&format!(
        "SELECT DISTINCT COALESCE(scheme, ''), host FROM traffic_exchanges
         WHERE id {not} IN (SELECT id FROM temp.doomed_traffic)"
    ))?;
    let mut rows = stmt.query([])?;
    let mut servers = HashSet::new();
    while let Some(row) = rows.next()? {
        servers.extend(Server::of_stored(
            &row.get::<_, String>(0)?,
            &row.get::<_, String>(1)?,
        ));
    }
    Ok(servers)
}

/// Remove the subjects of `purge`, their tries, and the links of any of them or of the
/// exchanges in `temp.doomed_traffic`, whose rows are still there. Returns how many subjects
/// and tries went.
pub(super) fn purge_ledger(conn: &Connection, purge: Purge) -> Result<usize, StoreError> {
    conn.execute_batch(
        "INSERT INTO ledger_purge VALUES (1);
         CREATE TEMP TABLE IF NOT EXISTS doomed_subjects (id TEXT PRIMARY KEY);
         DELETE FROM temp.doomed_subjects;",
    )?;
    let mut remaining = servers(conn, false)?;
    let all = purge == Purge::All;
    let (verb, chosen): (&str, Vec<Server>) = match purge {
        Purge::Matching(named) => (
            "INSERT OR IGNORE INTO temp.doomed_subjects SELECT id FROM subjects WHERE",
            servers(conn, true)?
                .into_iter()
                .chain(named)
                .filter(|server| !remaining.contains(server))
                .collect(),
        ),
        Purge::All => {
            conn.execute(
                "INSERT INTO temp.doomed_subjects SELECT id FROM subjects",
                [],
            )?;
            (
                "DELETE FROM temp.doomed_subjects WHERE id IN (SELECT id FROM subjects WHERE",
                remaining.drain().collect(),
            )
        }
    };
    let close = if all { ")" } else { "" };
    let mut choose = conn.prepare(&format!(
        "{verb} host = ?1 AND port = ?2 AND scheme = ?3{close}"
    ))?;
    for server in chosen {
        choose.execute(params![server.host, server.port, server.scheme.as_str()])?;
    }
    drop(choose);
    conn.execute_batch(
        "DELETE FROM links WHERE
             (from_kind = 'subject' AND from_id IN (SELECT id FROM temp.doomed_subjects))
             OR (to_kind = 'subject' AND to_id IN (SELECT id FROM temp.doomed_subjects))
             OR (from_kind = 'try' AND from_id IN (SELECT id FROM tries
                 WHERE subject_id IN (SELECT id FROM temp.doomed_subjects)))
             OR (to_kind = 'try' AND to_id IN (SELECT id FROM tries
                 WHERE subject_id IN (SELECT id FROM temp.doomed_subjects)))
             OR (from_kind = 'exchange' AND from_id IN
                 (SELECT CAST(id AS TEXT) FROM temp.doomed_traffic))
             OR (to_kind = 'exchange' AND to_id IN
                 (SELECT CAST(id AS TEXT) FROM temp.doomed_traffic));
         DELETE FROM try_exchanges WHERE try_id IN (SELECT id FROM tries
             WHERE subject_id IN (SELECT id FROM temp.doomed_subjects));",
    )?;
    let tries = conn.execute(
        "DELETE FROM tries WHERE subject_id IN (SELECT id FROM temp.doomed_subjects)",
        [],
    )?;
    let subjects = conn.execute(
        "DELETE FROM subjects WHERE id IN (SELECT id FROM temp.doomed_subjects)",
        [],
    )?;
    conn.execute_batch("DELETE FROM temp.doomed_subjects; DELETE FROM ledger_purge;")?;
    Ok(tries + subjects)
}

impl WorkspaceStore {
    /// Record the routes a specification or source code declares, in one transaction: a route
    /// the traffic had already shown becomes declared, and the concrete endpoints a route covers
    /// are linked to it. What a person rejected stays rejected.
    pub fn declare_routes(&self, routes: &[EndpointKey]) -> Result<Declared, StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut declared = Declared::default();
        for route in routes {
            let id = route.id();
            match rule_of(&tx, &id)? {
                None => {
                    insert(&tx, route, None, &RouteRule::Declared)?;
                    declared.routes += 1;
                }
                Some(rule) if rule == RouteRule::Inferred.as_str() => {
                    tx.execute(
                        "UPDATE subjects SET rule = 'declared', template = ?2 WHERE id = ?1",
                        params![id.as_str(), route.template],
                    )?;
                    // A route of its own is not another's.
                    tx.execute(
                        "DELETE FROM links WHERE from_kind = 'subject' AND from_id = ?1
                             AND relation = 'same_as' AND made_by = 'rule'
                             AND judged_at_ms IS NULL",
                        [id.as_str()],
                    )?;
                }
                Some(_) => {}
            }
        }
        // One look at the concrete endpoints of each server and method, however many routes.
        let mut seen: Vec<&EndpointKey> = Vec::new();
        for route in routes {
            if seen.iter().any(|other| {
                other.server == route.server
                    && other.method == route.method
                    && other.operation == route.operation
            }) {
                continue;
            }
            seen.push(route);
            let known = siblings(&tx, route, RouteRule::Declared)?;
            for concrete in siblings(&tx, route, RouteRule::Inferred)? {
                if let Some(key) = &concrete.endpoint {
                    declared.links += usize::from(join(&tx, key, &known)?);
                }
            }
        }
        tx.commit()?;
        Ok(declared)
    }

    /// Whether something has referred to the endpoint of `key` before.
    pub fn has_subject(&self, key: &EndpointKey) -> Result<bool, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(rule_of(&conn, &key.id())?.is_some())
    }

    /// Every subject, oldest first; with `host` (`name`, `name:port` or an origin), that host's.
    pub fn subjects(&self, host: Option<&str>) -> Result<Vec<SubjectRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut subjects = select_subjects(&conn, "ORDER BY rowid", [])?;
        if let Some(host) = host {
            let host = host.trim().trim_end_matches('/').to_ascii_lowercase();
            subjects.retain(|subject| {
                let server = subject.endpoint.as_ref().and_then(EndpointKey::server);
                server.is_some_and(|server| {
                    server.host == host
                        || format!("{}:{}", server.host, server.port) == host
                        || server.to_string() == host
                })
            });
        }
        Ok(subjects)
    }
}
