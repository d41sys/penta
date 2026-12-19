//! Minimal RFC 4180 reader for the MITRE CSV exports (quoted fields, embedded newlines).

pub(crate) struct Table {
    header: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

impl Table {
    pub(crate) fn parse(text: &str) -> Self {
        let mut rows = parse_rows(text.trim_start_matches('\u{feff}'));
        let header = if rows.is_empty() {
            Vec::new()
        } else {
            rows.remove(0)
                .into_iter()
                // CAPEC prefixes its first header cell with a stray apostrophe.
                .map(|h| h.trim_start_matches('\'').trim().to_string())
                .collect()
        };
        Self { header, rows }
    }

    pub(crate) fn col(&self, name: &str) -> Option<usize> {
        self.header.iter().position(|h| h == name)
    }

    /// Value of column `idx` in `row`, or `""` when the row is short.
    pub(crate) fn cell(row: &[String], idx: usize) -> &str {
        row.get(idx).map_or("", String::as_str)
    }
}

fn parse_rows(text: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    field.push('"');
                    chars.next();
                } else {
                    quoted = false;
                }
            } else {
                field.push(c);
            }
            continue;
        }
        match c {
            '"' => quoted = true,
            ',' => row.push(std::mem::take(&mut field)),
            '\r' => {}
            '\n' => {
                row.push(std::mem::take(&mut field));
                if row.iter().any(|f| !f.is_empty()) {
                    rows.push(std::mem::take(&mut row));
                } else {
                    row.clear();
                }
            }
            _ => field.push(c),
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_fields_keep_commas_quotes_and_newlines() {
        let t = Table::parse("'ID,Name\r\n1,\"a, \"\"b\"\"\nc\"\r\n2,plain\r\n");
        assert_eq!(t.col("ID"), Some(0));
        assert_eq!(t.rows.len(), 2);
        assert_eq!(t.rows[0][1], "a, \"b\"\nc");
        assert_eq!(Table::cell(&t.rows[1], 1), "plain");
        assert_eq!(Table::cell(&t.rows[1], 9), "");
    }
}
