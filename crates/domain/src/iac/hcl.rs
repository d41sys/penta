//! A reader for the structure of Terraform (HCL) files: blocks with labels, their attributes
//! and nested blocks, each with the lines it covers. Attribute values are kept as the text the
//! file has; expressions are not evaluated. A file that does not parse cleanly yields the
//! blocks read before the break.

use std::collections::BTreeMap;

/// Deepest block nesting read.
const MAX_DEPTH: usize = 32;
/// Strings inside templates inside strings; deeper input is cut off, not followed.
const MAX_TEMPLATE_NEST: usize = 32;

#[derive(Debug, Clone, Default)]
pub(crate) struct Attr {
    /// The expression as written, trimmed (strings keep their quotes).
    pub value: String,
    pub line: u32,
    pub end_line: u32,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Block {
    pub kind: String,
    pub labels: Vec<String>,
    pub attrs: BTreeMap<String, Attr>,
    pub blocks: Vec<Block>,
    pub start_line: u32,
    pub end_line: u32,
}

impl Block {
    /// `aws_s3_bucket.logs` for a resource, `name` for a one-label block.
    pub(crate) fn address(&self) -> String {
        if self.labels.is_empty() {
            self.kind.clone()
        } else {
            self.labels.join(".")
        }
    }

    pub(crate) fn attr(&self, name: &str) -> Option<&Attr> {
        self.attrs.get(name)
    }

    /// The attribute as text, when it is a plain quoted string.
    pub(crate) fn string(&self, name: &str) -> Option<String> {
        unquote(&self.attr(name)?.value)
    }

    /// The attribute as a boolean, when it is `true` or `false`.
    pub(crate) fn boolean(&self, name: &str) -> Option<bool> {
        match self.attr(name)?.value.as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        }
    }

    pub(crate) fn children<'a>(&'a self, kind: &'a str) -> impl Iterator<Item = &'a Block> {
        self.blocks.iter().filter(move |b| b.kind == kind)
    }
}

/// The text of a plain `"…"` literal: no interpolation, no concatenation.
pub(crate) fn unquote(value: &str) -> Option<String> {
    let inner = value.trim().strip_prefix('"')?.strip_suffix('"')?;
    (!inner.contains('"') && !inner.contains("${") && !inner.contains('\\'))
        .then(|| inner.to_string())
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    line: u32,
    /// How many `"…${…"…}` levels the cursor is inside.
    nest: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn at(&self, off: usize) -> Option<u8> {
        self.s.get(self.i + off).copied()
    }

    fn bump(&mut self) {
        if let Some(b) = self.peek() {
            if b == b'\n' {
                self.line += 1;
            }
            self.i += 1;
        }
    }

    fn skip_inline_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r')) {
            self.bump();
        }
    }

    fn skip_comment(&mut self) -> bool {
        match (self.peek(), self.at(1)) {
            (Some(b'#'), _) | (Some(b'/'), Some(b'/')) => {
                while self.peek().is_some_and(|b| b != b'\n') {
                    self.bump();
                }
                true
            }
            (Some(b'/'), Some(b'*')) => {
                self.bump();
                self.bump();
                while let Some(b) = self.peek() {
                    if b == b'*' && self.at(1) == Some(b'/') {
                        self.bump();
                        self.bump();
                        break;
                    }
                    self.bump();
                }
                true
            }
            _ => false,
        }
    }

    fn skip_blank(&mut self) {
        loop {
            match self.peek() {
                Some(b' ' | b'\t' | b'\r' | b'\n') => self.bump(),
                _ if self.skip_comment() => {}
                _ => break,
            }
        }
    }

    fn ident(&mut self) -> String {
        let start = self.i;
        while self
            .peek()
            .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            self.bump();
        }
        String::from_utf8_lossy(&self.s[start..self.i]).into_owned()
    }

    /// Skip a `"…"` string, including `${…}` templates that hold strings of their own.
    fn skip_string(&mut self) {
        if self.nest >= MAX_TEMPLATE_NEST {
            // Hostile nesting: stop reading rather than recurse into it.
            self.i = self.s.len();
            return;
        }
        self.nest += 1;
        self.skip_string_body();
        self.nest -= 1;
    }

    fn skip_string_body(&mut self) {
        self.bump();
        while let Some(b) = self.peek() {
            match b {
                b'\\' => {
                    self.bump();
                    self.bump();
                }
                b'"' => {
                    self.bump();
                    return;
                }
                b'$' | b'%' if self.at(1) == Some(b'{') => {
                    self.bump();
                    self.bump();
                    self.skip_template();
                }
                _ => self.bump(),
            }
        }
    }

    fn skip_template(&mut self) {
        let mut depth = 1;
        while let Some(b) = self.peek() {
            match b {
                b'"' => self.skip_string(),
                b'{' => {
                    depth += 1;
                    self.bump();
                }
                b'}' => {
                    depth -= 1;
                    self.bump();
                    if depth == 0 {
                        return;
                    }
                }
                _ => self.bump(),
            }
        }
    }

    /// Skip a heredoc (`<<EOT` … `EOT`); the cursor is on the first `<`.
    fn skip_heredoc(&mut self) {
        self.bump();
        self.bump();
        if self.peek() == Some(b'-') {
            self.bump();
        }
        let tag = self.ident();
        while self.peek().is_some_and(|b| b != b'\n') {
            self.bump();
        }
        while self.peek().is_some() {
            self.bump();
            let start = self.i;
            while self.peek().is_some_and(|b| b != b'\n') {
                self.bump();
            }
            if String::from_utf8_lossy(&self.s[start..self.i]).trim() == tag {
                return;
            }
        }
    }

    /// An attribute's expression: up to the end of the line once every bracket is closed.
    fn expression(&mut self) -> String {
        let start = self.i;
        let mut depth = 0_i32;
        while let Some(b) = self.peek() {
            match b {
                b'"' => self.skip_string(),
                b'<' if self.at(1) == Some(b'<') && depth >= 0 => {
                    self.skip_heredoc();
                    break;
                }
                b'(' | b'[' | b'{' => {
                    depth += 1;
                    self.bump();
                }
                b')' | b']' | b'}' => {
                    if depth == 0 {
                        break;
                    }
                    depth -= 1;
                    self.bump();
                }
                b'\n' if depth <= 0 => break,
                b'#' if depth <= 0 => break,
                b'/' if depth <= 0 && matches!(self.at(1), Some(b'/' | b'*')) => break,
                b'#' => {
                    self.skip_comment();
                }
                b'/' if matches!(self.at(1), Some(b'/' | b'*')) => {
                    self.skip_comment();
                }
                _ => self.bump(),
            }
        }
        String::from_utf8_lossy(&self.s[start..self.i])
            .trim()
            .to_string()
    }

    /// Read attributes and blocks into `owner` until its closing `}` (or the end of the text
    /// at the top level).
    fn body_into(&mut self, owner: &mut Block, depth: usize, top: bool) {
        loop {
            self.skip_blank();
            match self.peek() {
                None => return,
                Some(b'}') => {
                    if top {
                        self.bump();
                        continue;
                    }
                    return;
                }
                Some(b) if b.is_ascii_alphabetic() || b == b'_' => {}
                Some(_) => {
                    // Not a name: skip the stray byte so a bad line cannot stall the read.
                    self.bump();
                    continue;
                }
            }
            let line = self.line;
            let name = self.ident();
            self.skip_inline_space();
            if self.peek() == Some(b'=') && self.at(1) != Some(b'=') {
                self.bump();
                self.skip_inline_space();
                let value = self.expression();
                let end_line = self.line;
                owner.attrs.insert(
                    name,
                    Attr {
                        value,
                        line,
                        end_line,
                    },
                );
                continue;
            }
            // A block: labels, then `{`.
            let mut labels = Vec::new();
            loop {
                self.skip_inline_space();
                match self.peek() {
                    Some(b'"') => {
                        let start = self.i + 1;
                        self.skip_string();
                        let end = self.i.saturating_sub(1).max(start);
                        labels.push(String::from_utf8_lossy(&self.s[start..end]).into_owned());
                    }
                    Some(b) if b.is_ascii_alphabetic() || b == b'_' => labels.push(self.ident()),
                    _ => break,
                }
            }
            if self.peek() != Some(b'{') {
                // `name` alone or something this reader does not know: drop the line.
                while self.peek().is_some_and(|b| b != b'\n') {
                    self.bump();
                }
                continue;
            }
            self.bump();
            let mut block = Block {
                kind: name,
                labels,
                start_line: line,
                ..Block::default()
            };
            if depth < MAX_DEPTH {
                self.body_into(&mut block, depth + 1, false);
            } else {
                let mut open = 1;
                while let Some(b) = self.peek() {
                    match b {
                        b'{' => open += 1,
                        b'}' => open -= 1,
                        _ => {}
                    }
                    self.bump();
                    if open == 0 {
                        break;
                    }
                }
                block.end_line = self.line;
                owner.blocks.push(block);
                continue;
            }
            if self.peek() == Some(b'}') {
                self.bump();
            }
            block.end_line = self.line;
            owner.blocks.push(block);
        }
    }
}

/// The top-level blocks of `text`.
pub(crate) fn parse(text: &str) -> Vec<Block> {
    let mut p = Parser {
        s: text.as_bytes(),
        i: 0,
        nest: 0,
        line: 1,
    };
    let mut file = Block::default();
    p.body_into(&mut file, 0, true);
    file.blocks
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const TF: &str = r#"
# comment { not a block
provider "aws" {
  region = "us-east-1"
}

resource "aws_security_group" "web" {
  name = "web-${var.env}"
  ingress {
    from_port   = 22
    cidr_blocks = ["0.0.0.0/0", "10.0.0.0/8"]
  }
  tags = {
    Name = "x"
  }
  policy = <<EOT
{ "Action": "*" }
EOT
  enabled = true // trailing
}
"#;

    #[test]
    fn reads_blocks_labels_attributes_and_lines() {
        let blocks = parse(TF);
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].kind, "provider");
        assert_eq!(blocks[0].string("region").as_deref(), Some("us-east-1"));
        let sg = &blocks[1];
        assert_eq!(sg.address(), "aws_security_group.web");
        assert_eq!((sg.start_line, sg.end_line), (7, 20));
        let ingress = sg.children("ingress").next().unwrap();
        assert_eq!((ingress.start_line, ingress.end_line), (9, 12));
        let cidr = ingress.attr("cidr_blocks").unwrap();
        assert_eq!(cidr.line, 11);
        assert!(cidr.value.contains("0.0.0.0/0"));
        assert_eq!(sg.attr("tags").unwrap().end_line, 15);
        assert_eq!(sg.boolean("enabled"), Some(true));
        // Interpolated strings are not literals.
        assert_eq!(sg.string("name"), None);
        // The heredoc body does not become attributes.
        assert!(sg.attr("Action").is_none());
        assert!(sg.attr("policy").is_some());
    }

    #[test]
    fn deeply_nested_templates_are_cut_off_instead_of_overflowing_the_stack() {
        // Three bytes per level: a file under the size limit with hundreds of thousands.
        let hostile = format!(
            "resource \"a\" \"b\" {{\n  x = {}\n}}\n",
            "\"${".repeat(300_000)
        );
        let handle = std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(move || parse(&hostile).len())
            .unwrap();
        assert!(
            handle.join().is_ok(),
            "the parser must not overflow a small stack"
        );
    }
    #[test]
    fn broken_input_returns_what_was_read() {
        let blocks = parse("resource \"a\" \"b\" {\n  x = 1\n");
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].attr("x").unwrap().value, "1");
        // Stray bytes neither stall nor panic the reader.
        assert!(parse("}}} ??? {{{").len() <= 1);
    }
}
