//! The one DTD an import takes: the element and attribute list Burp Suite writes above
//! `<items>`. It is checked against a small grammar and skipped, never interpreted. What the
//! grammar does not have, and so refuses, includes entities, notations, external identifiers,
//! `%` references, conditional sections and processing instructions.

/// Largest `<!DOCTYPE …>` taken, in bytes. Burp's is about 1 KiB.
pub(super) const MAX_DTD_BYTES: usize = 16 * 1024;

/// Deepest nesting of groups in an element's content.
const MAX_GROUP_DEPTH: usize = 16;

/// Whether `doctype`, a whole `<!DOCTYPE …>`, names `items`, has no external identifier and
/// holds only element and attribute-list declarations, comments and white space.
pub(super) fn only_declares(doctype: &[u8]) -> bool {
    doctype.len() <= MAX_DTD_BYTES && Scan(doctype).doctype().is_some()
}

/// What is left to read; every method takes what it names off the front, or gives `None`.
struct Scan<'a>(&'a [u8]);

impl<'a> Scan<'a> {
    fn eat(&mut self, word: &str) -> bool {
        let rest = self.0.strip_prefix(word.as_bytes());
        if let Some(rest) = rest {
            self.0 = rest;
        }
        rest.is_some()
    }

    fn expect(&mut self, word: &str) -> Option<()> {
        self.eat(word).then_some(())
    }

    /// Skip white space; whether there was any.
    fn space(&mut self) -> bool {
        let n = self
            .0
            .iter()
            .take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            .count();
        self.0 = &self.0[n..];
        n > 0
    }

    fn spaced(&mut self) -> Option<()> {
        self.space().then_some(())
    }

    /// A run of name characters, ASCII only.
    fn token(&mut self) -> Option<&'a [u8]> {
        let n = self
            .0
            .iter()
            .take_while(|b| b.is_ascii_alphanumeric() || b"._:-".contains(b))
            .count();
        let (token, rest) = self.0.split_at(n);
        self.0 = rest;
        (n > 0).then_some(token)
    }

    fn name(&mut self) -> Option<&'a [u8]> {
        self.token()
            .filter(|t| t[0].is_ascii_alphabetic() || matches!(t[0], b'_' | b':'))
    }

    fn doctype(mut self) -> Option<()> {
        self.expect("<!DOCTYPE")?;
        self.spaced()?;
        (self.name()? == b"items").then_some(())?;
        self.space();
        if self.eat("[") {
            loop {
                self.space();
                if self.eat("]") {
                    break;
                } else if self.eat("<!--") {
                    self.comment()?;
                } else if self.eat("<!ELEMENT") {
                    self.element()?;
                } else if self.eat("<!ATTLIST") {
                    self.attlist()?;
                } else {
                    return None;
                }
            }
            self.space();
        }
        (self.0 == b">").then_some(())
    }

    /// The rest of a comment. XML allows "--" in one only as part of its end.
    fn comment(&mut self) -> Option<()> {
        let at = self.0.windows(2).position(|w| w == b"--")?;
        self.0 = &self.0[at + 2..];
        self.expect(">")
    }

    fn element(&mut self) -> Option<()> {
        self.spaced()?;
        self.name()?;
        self.spaced()?;
        if !self.eat("EMPTY") && !self.eat("ANY") {
            self.expect("(")?;
            self.space();
            if self.eat("#PCDATA") {
                self.mixed()?;
            } else {
                self.group(1)?;
            }
        }
        self.space();
        self.expect(">")
    }

    /// The rest of `(#PCDATA | a | b)*`.
    fn mixed(&mut self) -> Option<()> {
        let mut names = false;
        loop {
            self.space();
            if self.eat(")") {
                break;
            }
            self.expect("|")?;
            self.space();
            self.name()?;
            names = true;
        }
        (self.eat("*") || !names).then_some(())
    }

    /// The rest of a `(a, b?)` or `(a | (c, d)*)+` group after its `(` and any space.
    fn group(&mut self, depth: usize) -> Option<()> {
        if depth > MAX_GROUP_DEPTH {
            return None;
        }
        let mut separator = None;
        loop {
            self.space();
            if self.eat("(") {
                self.group(depth + 1)?;
            } else {
                self.name()?;
                self.quantifier();
            }
            self.space();
            if self.eat(")") {
                break;
            }
            // One group is a sequence or a choice, never both.
            let next = *self.0.first().filter(|b| matches!(b, b',' | b'|'))?;
            if *separator.get_or_insert(next) != next {
                return None;
            }
            self.0 = &self.0[1..];
        }
        self.quantifier();
        Some(())
    }

    fn quantifier(&mut self) {
        let _ = self.eat("?") || self.eat("*") || self.eat("+");
    }

    fn attlist(&mut self) -> Option<()> {
        self.spaced()?;
        self.name()?;
        loop {
            let spaced = self.space();
            if self.eat(">") {
                return Some(());
            }
            spaced.then_some(())?;
            self.name()?;
            self.spaced()?;
            self.attribute_type()?;
            self.spaced()?;
            self.default_value()?;
        }
    }

    fn attribute_type(&mut self) -> Option<()> {
        if self.eat("(") {
            loop {
                self.space();
                self.token()?;
                self.space();
                if self.eat(")") {
                    return Some(());
                }
                self.expect("|")?;
            }
        }
        let kind = self.token()?;
        [
            b"CDATA".as_slice(),
            b"ID",
            b"IDREF",
            b"IDREFS",
            b"NMTOKEN",
            b"NMTOKENS",
        ]
        .contains(&kind)
        .then_some(())
    }

    fn default_value(&mut self) -> Option<()> {
        if self.eat("#REQUIRED") || self.eat("#IMPLIED") {
            return Some(());
        }
        if self.eat("#FIXED") {
            self.spaced()?;
        }
        let (&quote, rest) = self.0.split_first()?;
        matches!(quote, b'"' | b'\'').then_some(())?;
        let end = rest.iter().position(|&b| b == quote)?;
        // No markup and no reference of either kind.
        if rest[..end].iter().any(|b| matches!(b, b'<' | b'&' | b'%')) {
            return None;
        }
        self.0 = &rest[end + 1..];
        Some(())
    }
}
