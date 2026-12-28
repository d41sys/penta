//! What a database error in a response says about the query that caused it.

use std::sync::LazyLock;

use regex::{Regex, RegexBuilder};

/// The meaning of a database error, the most telling last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum SqlErrorKind {
    /// Only a driver or an exception is named.
    Generic,
    /// The value had the wrong type: a bound parameter answers a quote the same way.
    Conversion,
    /// The query itself was broken.
    Syntax,
}

/// The kind of an error, by its code where the pattern reads one.
type KindOf = fn(&str) -> SqlErrorKind;

struct Pattern {
    regex: Regex,
    kind_of: KindOf,
}

static PATTERNS: LazyLock<Vec<Pattern>> = LazyLock::new(|| {
    use SqlErrorKind::{Conversion, Generic, Syntax};
    let texts: [(KindOf, &[&str]); 5] = [
        (
            |_| Syntax,
            &[
                r"you have an error in your sql syntax",
                r"unterminated quoted string at or near",
                r"syntax error at or near",
                r"unclosed quotation mark after the character string",
                r"incorrect syntax near",
                r"quoted string not properly terminated",
                r"unrecognized token: ",
                r#"near "[^"\n]{0,80}": syntax error"#,
            ],
        ),
        (
            |_| Conversion,
            &[
                r"invalid input syntax for (?:type )?\w+",
                r"invalid input value for enum",
                r"conversion failed when converting",
                r"error converting data type",
                r"incorrect integer value",
                r"truncated incorrect \w+ value",
                // A bound LIKE or regular expression pattern.
                r"LIKE pattern must not end with escape character",
                r"invalid escape (?:string|sequence)",
                r"invalid regular expression",
            ],
        ),
        (
            |_| Generic,
            &[
                r"warning: mysqli?_",
                r"mysql_fetch_(?:array|assoc|row)",
                r"pg_query\(\)",
                r"PSQLException",
                r"System\.Data\.SqlClient\.SqlException",
                r"SQLITE_ERROR",
                r"sqlite3\.OperationalError",
                r"org\.hibernate\.(?:QueryException|exception\.SQLGrammarException)",
                r"com\.mysql\.jdbc",
                r"Npgsql\.PostgresException",
            ],
        ),
        (
            sqlstate,
            &[r#"\bSQL ?STATE[\s:=\["'(]{1,4}([0-9A-Z]{5})\b"#],
        ),
        (oracle, &[r"\bORA-(\d{5})\b"]),
    ];
    texts
        .into_iter()
        .flat_map(|(kind_of, patterns)| {
            patterns.iter().map(move |pattern| Pattern {
                regex: RegexBuilder::new(pattern)
                    .case_insensitive(true)
                    .build()
                    .unwrap_or_else(|_| unreachable!()),
                kind_of,
            })
        })
        .collect()
});

fn sqlstate(code: &str) -> SqlErrorKind {
    match code {
        // 42000 is what MySQL and SQL Server give a syntax error; 37000 is its ODBC 2 name.
        "42601" | "42000" | "37000" => SqlErrorKind::Syntax,
        // A mismatched type, or an operator that does not take it.
        "42804" | "42883" => SqlErrorKind::Conversion,
        _ if code.starts_with("22") => SqlErrorKind::Conversion,
        _ => SqlErrorKind::Generic,
    }
}

fn oracle(code: &str) -> SqlErrorKind {
    match code {
        // Invalid statement, missing parenthesis, invalid character, missing keyword,
        // unexpected end, FROM not found, not properly ended, missing expression, a double
        // quote and a string left open.
        "00900" | "00907" | "00911" | "00905" | "00921" | "00923" | "00933" | "00936" | "01740"
        | "01756" => SqlErrorKind::Syntax,
        // Inconsistent types, invalid number, and values that do not fit a date's format.
        // Then a bound LIKE or regular expression pattern.
        "01424" | "01425" | "12725" | "12726" | "12727" | "12728" | "00932" | "01722" | "01830"
        | "01841" | "01843" | "01847" | "01858" | "01861" | "06502" => SqlErrorKind::Conversion,
        _ => SqlErrorKind::Generic,
    }
}

/// Whether the error is MySQL's 1139, of a bound `REGEXP` pattern it cannot read. It comes with the
/// state of a syntax error.
fn names_a_bad_regexp(body: &str) -> bool {
    // The page may have escaped the quotes around the reason.
    let body = body.to_ascii_lowercase();
    body.split_once("got error")
        .is_some_and(|(_, rest)| rest.contains("from regexp"))
}

/// The most telling database error in `body` that `baseline` does not show, with its text.
pub(crate) fn find(body: &str, baseline: &str) -> Option<(SqlErrorKind, String)> {
    PATTERNS
        .iter()
        .flat_map(|pattern| {
            pattern.regex.captures_iter(body).filter_map(|found| {
                let text = found.get(0)?.as_str();
                let code = found.get(1).map_or("", |code| code.as_str());
                let kind = if code == "42000" && names_a_bad_regexp(body) {
                    SqlErrorKind::Conversion
                } else {
                    (pattern.kind_of)(&code.to_ascii_uppercase())
                };
                Some((kind, text))
            })
        })
        .filter(|(_, text)| !baseline.contains(text))
        .max_by_key(|(kind, _)| *kind)
        .map(|(kind, text)| (kind, text.to_string()))
}

#[cfg(test)]
mod tests {
    use super::SqlErrorKind::{Conversion, Generic, Syntax};
    use super::*;

    #[test]
    fn an_error_is_read_by_its_code_and_the_most_telling_one_wins() {
        for (body, kind) in [
            (
                "PSQLException: ERROR: LIKE pattern must not end with escape character",
                Some(Conversion),
            ),
            ("SQLSTATE[42601]: Syntax error", Some(Syntax)),
            ("ERROR: broken (SQLSTATE 42601)", Some(Syntax)),
            (
                "SQLSTATE[22P02]: Invalid text representation",
                Some(Conversion),
            ),
            ("SQLSTATE[HY000] [2002] Connection refused", Some(Generic)),
            (
                "SQLSTATE[HY000]: General error: 1 unrecognized token: \"'\"",
                Some(Syntax),
            ),
            (
                "PSQLException: ERROR: invalid input syntax for type integer: \"7'\"",
                Some(Conversion),
            ),
            (
                "java.sql.SQLException: ORA-01722: invalid number",
                Some(Conversion),
            ),
            ("ORA-01756: quoted string not closed", Some(Syntax)),
            ("ORA-00942: table or view does not exist", Some(Generic)),
            (
                "sqlite3.OperationalError: near \"''\": syntax error",
                Some(Syntax),
            ),
            // What a bound LIKE or REGEXP pattern answers a stray character with.
            (
                "java.sql.SQLException: ORA-01424: missing or illegal character following the escape character",
                Some(Conversion),
            ),
            (
                "ORA-01425: escape character must be character string of length 1",
                Some(Conversion),
            ),
            (
                "ORA-12725: unmatched parentheses in regular expression",
                Some(Conversion),
            ),
            (
                "SQLSTATE[42000]: Syntax error or access violation: 1139 Got error 'nothing to repeat at offset 0' from regexp",
                Some(Conversion),
            ),
            (
                "SQLSTATE[42000]: Syntax error or access violation: 1064 You have an error in your SQL syntax",
                Some(Syntax),
            ),
            (
                "SQL state [42000]; error code [1139]; Got error 'nothing to repeat' from regexp",
                Some(Conversion),
            ),
            (
                "SQLSTATE[42000]: 1139 Got error &#039;nothing to repeat&#039; from regexp",
                Some(Conversion),
            ),
            (
                "SQL Error: 1139, SQLState: 42000\nGot error 'nothing to repeat' from regexp",
                Some(Conversion),
            ),
            ("invalid input, please try again", None),
        ] {
            assert_eq!(find(body, "").map(|(kind, _)| kind), kind, "{body}");
        }
        // What the unmodified request already shows says nothing about the quote.
        let page = "Docs: ORA-00933 means a statement did not end properly.";
        assert_eq!(find(page, page), None);
        assert_eq!(
            find(&format!("{page} ORA-01756"), page),
            Some((Syntax, "ORA-01756".to_string()))
        );
    }
}
