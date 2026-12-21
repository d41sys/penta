//! Line positions for the keys of a block-style YAML document.
//!
//! The YAML parser gives values without positions. A finding needs the line of the setting it
//! names, so this indexes the document's text on its own: it follows indentation and `- ` items
//! and records, for each key path (`spec/template/spec/containers/0/securityContext`), the first
//! and last line it covers. Flow style (`{a: 1}`, `[a, b]`) and block scalars are not entered:
//! a path inside one resolves to the line of the key that holds it.

use std::collections::HashMap;

pub(crate) struct YamlPositions {
    spans: HashMap<String, (u32, u32)>,
}

enum Frame {
    Key { col: usize, path: String },
    Item { col: usize, path: String },
}

impl Frame {
    fn path(&self) -> &str {
        match self {
            Self::Key { path, .. } | Self::Item { path, .. } => path,
        }
    }
}

/// Path segment for a mapping key; `/` cannot appear in a segment.
pub(crate) fn seg(key: &str) -> String {
    key.replace('/', "\u{1}")
}

pub(crate) fn join(parent: &str, segment: &str) -> String {
    if parent.is_empty() {
        seg(segment)
    } else {
        format!("{parent}/{}", seg(segment))
    }
}

fn split_key(content: &str) -> Option<(String, &str)> {
    let content = content.trim_end();
    let (key, rest) = if let Some(stripped) = content.strip_prefix('"') {
        let end = stripped.find('"')?;
        (
            stripped[..end].to_string(),
            stripped[end + 1..].trim_start(),
        )
    } else if let Some(stripped) = content.strip_prefix('\'') {
        let end = stripped.find('\'')?;
        (
            stripped[..end].to_string(),
            stripped[end + 1..].trim_start(),
        )
    } else {
        let idx = content
            .find(": ")
            .or_else(|| content.strip_suffix(':').map(str::len))?;
        (
            content[..idx].trim().to_string(),
            content[idx..].trim_start(),
        )
    };
    let value = rest.strip_prefix(':')?;
    if key.is_empty() || key.starts_with(['#', '[', '{', '*', '&', '!']) {
        return None;
    }
    Some((key, value.trim()))
}

impl YamlPositions {
    /// Index `text`; line numbers start at `first_line` for the first line of `text`.
    pub(crate) fn index(text: &str, first_line: u32) -> Self {
        let mut spans: HashMap<String, (u32, u32)> = HashMap::new();
        let mut stack: Vec<Frame> = Vec::new();
        let mut counters: HashMap<String, usize> = HashMap::new();
        let mut last_content = first_line;
        let mut skip_deeper_than: Option<usize> = None;

        let close = |spans: &mut HashMap<String, (u32, u32)>, frame: &Frame, last: u32| {
            if let Some(span) = spans.get_mut(frame.path()) {
                span.1 = span.1.max(last);
            }
        };

        for (i, raw) in text.lines().enumerate() {
            let line_no = first_line + u32::try_from(i).unwrap_or(0);
            let indent = raw.len() - raw.trim_start_matches(' ').len();
            let content = raw.trim_start_matches(' ');
            if content.is_empty() || content.starts_with('#') {
                continue;
            }
            if let Some(deeper) = skip_deeper_than {
                if indent > deeper {
                    last_content = line_no;
                    continue;
                }
                skip_deeper_than = None;
            }
            let mut col = indent;
            let mut rest = content;
            let mut first = true;
            loop {
                let is_item = rest == "-" || rest.starts_with("- ");
                if first {
                    // Close what this line ends. A dash at a key's own column continues that
                    // key's sequence.
                    while let Some(top) = stack.last() {
                        let pop = match top {
                            Frame::Key { col: c, .. } => *c > col || (*c == col && !is_item),
                            Frame::Item { col: c, .. } => *c >= col,
                        };
                        if !pop {
                            break;
                        }
                        close(&mut spans, top, last_content);
                        stack.pop();
                    }
                    first = false;
                }
                if is_item {
                    let parent = stack.last().map_or(String::new(), |f| f.path().to_string());
                    let n = counters.entry(parent.clone()).or_insert(0);
                    let path = if parent.is_empty() {
                        n.to_string()
                    } else {
                        format!("{parent}/{n}")
                    };
                    *n += 1;
                    spans.insert(path.clone(), (line_no, line_no));
                    stack.push(Frame::Item { col, path });
                    let after = rest.strip_prefix('-').unwrap_or("");
                    let gap = after.len() - after.trim_start().len();
                    col += 1 + gap;
                    rest = after.trim_start();
                    if rest.is_empty() {
                        break;
                    }
                    continue;
                }
                if let Some((key, value)) = split_key(rest) {
                    let parent = stack.last().map_or(String::new(), |f| f.path().to_string());
                    let path = join(&parent, &key);
                    counters.remove(&path);
                    spans.insert(path.clone(), (line_no, line_no));
                    stack.push(Frame::Key { col, path });
                    if value.starts_with(['|', '>']) {
                        skip_deeper_than = Some(col);
                    }
                }
                break;
            }
            last_content = line_no;
        }
        while let Some(frame) = stack.pop() {
            close(&mut spans, &frame, last_content);
        }
        Self { spans }
    }

    /// The span of `path`, or of its nearest ancestor that has one.
    pub(crate) fn find(&self, path: &str) -> Option<(u32, u32)> {
        let mut p = path;
        loop {
            if let Some(span) = self.spans.get(p) {
                return Some(*span);
            }
            p = p.rsplit_once('/')?.0;
        }
    }

    /// The span of exactly `path`.
    pub(crate) fn exact(&self, path: &str) -> Option<(u32, u32)> {
        self.spans.get(path).copied()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const DOC: &str = "apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      hostNetwork: true
      containers:
      - name: app
        image: nginx
        securityContext:
          privileged: true
      - name: side
        image: busybox
        command: |
          echo a: b
        env:
          - name: A
            value: x
";

    #[test]
    fn keys_items_and_ranges_resolve_to_lines() {
        let p = YamlPositions::index(DOC, 1);
        assert_eq!(p.exact("kind"), Some((2, 2)));
        assert_eq!(p.exact("spec/template/spec/hostNetwork"), Some((8, 8)));
        assert_eq!(
            p.exact("spec/template/spec/containers/0/securityContext/privileged"),
            Some((13, 13))
        );
        assert_eq!(p.exact("spec/template/spec/containers/0"), Some((10, 13)));
        assert_eq!(
            p.exact("spec/template/spec/containers/1/image"),
            Some((15, 15))
        );
        assert_eq!(
            p.exact("spec/template/spec/containers/1/env/0/value"),
            Some((20, 20))
        );
    }

    #[test]
    fn block_scalar_bodies_are_not_keys_and_missing_paths_fall_back_to_the_parent() {
        let p = YamlPositions::index(DOC, 1);
        assert_eq!(
            p.exact("spec/template/spec/containers/1/command/echo a"),
            None
        );
        assert_eq!(
            p.find("spec/template/spec/containers/1/resources/limits"),
            p.exact("spec/template/spec/containers/1")
        );
    }

    #[test]
    fn offsets_by_the_first_line() {
        let p = YamlPositions::index("a: 1\nb:\n  c: 2\n", 41);
        assert_eq!(p.exact("b/c"), Some((43, 43)));
        assert_eq!(p.exact("b"), Some((42, 43)));
    }
}
