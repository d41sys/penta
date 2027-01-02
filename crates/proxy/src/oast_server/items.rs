//! The answer to a poll, read as it comes. The server forgets what it hands over, so one huge
//! callback must not cost the others: each is kept up to a limit, and all of them together.

use super::ServerTrouble;

/// What is kept of one item, in base64: whole groups of four.
const MAX_ITEM: usize = 512 * 1024;
const MAX_ITEMS: usize = 32 * 1024 * 1024;
/// Items kept of one answer, however short: each is opened and written down by itself.
const MAX_COUNT: usize = 10_000;
const MAX_KEY: usize = 4096;
/// A longer name is none this reads.
const MAX_NAME: usize = 32;

/// A callback as it was handed over, still sealed.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Item {
    pub sealed: Vec<u8>,
    /// It was longer, and its end is gone.
    pub cut: bool,
}

/// What one answer held for this session. The server also hands out what came to its own name,
/// which anyone may have caused: that is left alone.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Handed {
    pub items: Vec<Item>,
    /// The key the items are sealed with, itself sealed.
    pub key: Vec<u8>,
    /// Items there was no room for.
    pub dropped: usize,
}

#[derive(Clone, Copy, Default, PartialEq)]
enum Field {
    Data,
    Key,
    #[default]
    Other,
}

/// What the string being read is for.
#[derive(Clone, Copy, PartialEq)]
enum Text {
    Name,
    Key,
    Item,
    Other,
}

#[derive(Default)]
pub(super) struct Reader {
    handed: Handed,
    kept: usize,
    depth: usize,
    /// The field of the answer whose value is being read.
    field: Option<Field>,
    /// The string being read, and whether it was cut.
    text: Option<(Text, Vec<u8>, bool)>,
    escaped: bool,
    /// Digits of a `\u` escape still to come, and its value so far.
    digits: u8,
    code: u32,
    named_data: bool,
    strange: bool,
    whole: bool,
}

impl Reader {
    pub fn read(&mut self, bytes: &[u8]) {
        for byte in bytes {
            if self.strange || self.whole {
                return;
            }
            if self.text.is_some() {
                self.in_text(*byte);
            } else {
                self.between(*byte);
            }
        }
    }

    fn between(&mut self, byte: u8) {
        match byte {
            b'{' | b'[' => {
                self.strange = self.depth == 0 && byte == b'[';
                self.depth += 1;
            }
            b'}' | b']' if self.depth > 0 => {
                self.depth -= 1;
                self.whole = self.depth == 0;
            }
            b',' if self.depth == 1 => self.field = None,
            b'"' if self.depth > 0 => {
                let what = match (self.depth, self.field) {
                    (1, None) => Text::Name,
                    (1, Some(Field::Key)) => Text::Key,
                    (2, Some(Field::Data)) => Text::Item,
                    _ => Text::Other,
                };
                self.text = Some((what, Vec::new(), false));
            }
            _ => self.strange = self.depth == 0 && !byte.is_ascii_whitespace(),
        }
    }

    fn in_text(&mut self, byte: u8) {
        if self.digits > 0 {
            self.digits -= 1;
            self.code = self.code * 16 + char::from(byte).to_digit(16).unwrap_or_default();
            if self.digits == 0 {
                // All that is read is ASCII; anything else makes it unreadable, as it is.
                self.push(u8::try_from(self.code).unwrap_or(b'?'));
            }
        } else if self.escaped {
            self.escaped = false;
            if byte == b'u' {
                (self.digits, self.code) = (4, 0);
            } else {
                self.push(byte);
            }
        } else if byte == b'\\' {
            self.escaped = true;
        } else if byte == b'"' {
            self.text_ends();
        } else {
            self.push(byte);
        }
    }

    fn push(&mut self, byte: u8) {
        let Some((what, text, cut)) = &mut self.text else {
            return;
        };
        let most = match what {
            Text::Name => MAX_NAME,
            Text::Key => MAX_KEY,
            Text::Item => MAX_ITEM.min(MAX_ITEMS - self.kept),
            Text::Other => 0,
        };
        if text.len() < most {
            text.push(byte);
        } else {
            *cut = true;
        }
    }

    fn text_ends(&mut self) {
        let Some((what, text, cut)) = self.text.take() else {
            return;
        };
        match what {
            Text::Name => {
                let field = match text.as_slice() {
                    b"data" if !cut => Field::Data,
                    b"aes_key" if !cut => Field::Key,
                    _ => Field::Other,
                };
                self.named_data |= field == Field::Data;
                self.field = Some(field);
            }
            Text::Key => self.handed.key = text,
            // No room was left for all that is kept of an item.
            Text::Item if cut && text.len() < MAX_ITEM => self.handed.dropped += 1,
            Text::Item if self.handed.items.len() == MAX_COUNT => self.handed.dropped += 1,
            Text::Item => {
                self.kept += text.len();
                self.handed.items.push(Item { sealed: text, cut });
            }
            Text::Other => {}
        }
    }

    /// What the answer held, once all of it was read.
    pub fn end(self) -> Result<Handed, ServerTrouble> {
        if self.whole && self.named_data {
            Ok(self.handed)
        } else if self.named_data {
            Err(ServerTrouble::BrokenOff)
        } else {
            Err(ServerTrouble::Malformed)
        }
    }
}

/// The JSON object `text` starts, without the field it breaks off in, unless that is text: then
/// with what there is of it.
pub(super) fn mend(text: &[u8]) -> Vec<u8> {
    let (mut depth, mut in_text, mut escape) = (0_usize, false, None);
    // The end of the last whole field, and whether what is read since is a value.
    let (mut whole, mut value) = (None, false);
    for (at, byte) in text.iter().enumerate() {
        if in_text {
            match (*byte, escape) {
                (b'u', Some((from, 1))) => escape = Some((from, 4)),
                (_, Some((_, 1))) => escape = None,
                (_, Some((from, left))) => escape = Some((from, left - 1)),
                (b'\\', None) => escape = Some((at, 1)),
                (b'"', None) => in_text = false,
                _ => {}
            }
            continue;
        }
        match byte {
            b'"' => in_text = true,
            b'{' | b'[' => {
                depth += 1;
                // Before its first field is whole, the object is an empty one.
                if depth == 1 {
                    whole = Some(at + 1);
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            b':' if depth == 1 => value = true,
            b',' if depth == 1 => (whole, value) = (Some(at), false),
            _ => {}
        }
    }
    let (end, close): (usize, &[u8]) = if in_text && depth == 1 && value {
        (escape.map_or(text.len(), |(from, _)| from), b"\"}")
    } else {
        (whole.unwrap_or_default(), b"}")
    };
    let mut mended = String::from_utf8_lossy(text.get(..end).unwrap_or_default())
        .into_owned()
        .into_bytes();
    mended.extend_from_slice(close);
    mended
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(answer: &str, at_once: usize) -> Result<Handed, ServerTrouble> {
        let mut reader = Reader::default();
        for part in answer.as_bytes().chunks(at_once) {
            reader.read(part);
        }
        reader.end()
    }

    #[test]
    fn an_answer_reads_the_same_however_it_is_cut_into_parts() {
        let answer =
            r#" {"extra":["x\"y",{"data":["no"]}],"data":["ab\/c","d\u002bf"],"aes_key":"k=="}"#;
        for at_once in [1, 3, 1000] {
            let handed = read(answer, at_once);
            let whole = |text: &[u8]| Item {
                sealed: text.to_vec(),
                cut: false,
            };
            assert_eq!(
                handed,
                Ok(Handed {
                    items: vec![whole(b"ab/c"), whole(b"d+f")],
                    key: b"k==".to_vec(),
                    dropped: 0,
                })
            );
        }
        assert_eq!(
            read(r#"{"data":null,"extra":null,"aes_key":""}"#, 7),
            Ok(Handed::default())
        );
        for page in ["<html>", "[]", "{}", "", r#"{"error":"data"}"#] {
            assert_eq!(read(page, 2), Err(ServerTrouble::Malformed), "{page}");
        }
        assert_eq!(
            read(r#"{"data":["abcd","ef"#, 2),
            Err(ServerTrouble::BrokenOff)
        );
    }

    #[test]
    fn what_there_is_no_room_for_is_counted_and_costs_no_other() -> Result<(), ServerTrouble> {
        let huge = "A".repeat(MAX_ITEM + 8);
        let fit = MAX_ITEMS / MAX_ITEM;
        let mut items = vec!["small".to_string()];
        items.extend(std::iter::repeat_n(huge, fit + 1));
        let answer = serde_json::json!({ "data": items, "aes_key": "key" }).to_string();
        let handed = read(&answer, 64 * 1024)?;
        assert_eq!(handed.items.len(), fit);
        assert_eq!(handed.items[0].sealed, b"small");
        assert!(handed.items[1].cut && handed.items[1].sealed.len() == MAX_ITEM);
        assert_eq!((handed.dropped, handed.key.as_slice()), (2, &b"key"[..]));
        Ok(())
    }

    #[test]
    fn items_past_the_most_are_counted_however_short() -> Result<(), ServerTrouble> {
        let items = vec![""; MAX_COUNT + 3];
        let answer = serde_json::json!({ "data": items, "aes_key": "key" }).to_string();
        let handed = read(&answer, 64 * 1024)?;
        assert_eq!((handed.items.len(), handed.dropped), (MAX_COUNT, 3));
        Ok(())
    }

    #[test]
    fn a_callback_cut_anywhere_keeps_what_came_before() -> serde_json::Result<()> {
        let text =
            r#"{"protocol":"http","raw":"GET /\u00e9 \\ \"é\u00e9","from":{"a":[1,2]},"at":"now"}"#;
        for end in 1..text.len() {
            let mended: serde_json::Value = serde_json::from_slice(&mend(&text.as_bytes()[..end]))?;
            let whole: serde_json::Value = serde_json::from_str(text)?;
            for (name, value) in mended.as_object().into_iter().flatten() {
                let all = whole[name].as_str().unwrap_or_default();
                let part = value.as_str().unwrap_or_default();
                assert!(
                    all.starts_with(part.trim_end_matches('\u{fffd}')) || value == &whole[name],
                    "{end}: {name} {value}"
                );
            }
            if end > 20 {
                assert_eq!(mended["protocol"], "http", "{end}");
            }
        }
        Ok(())
    }
}
