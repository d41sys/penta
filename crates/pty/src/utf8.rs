//! Decodes a PTY byte stream into UTF-8 text across read boundaries.

/// Turns PTY output chunks into text without splitting a character that spans two reads: an
/// incomplete trailing sequence waits for the next chunk. Invalid bytes become U+FFFD.
#[derive(Debug, Default)]
pub struct Utf8Stream {
    pending: Vec<u8>,
}

impl Utf8Stream {
    /// Text decoded so far from `chunk` and any bytes held back from the previous chunk.
    pub fn decode(&mut self, chunk: &[u8]) -> String {
        self.pending.extend_from_slice(chunk);
        let mut out = String::with_capacity(self.pending.len());
        let mut rest: &[u8] = &self.pending;
        loop {
            match std::str::from_utf8(rest) {
                Ok(valid) => {
                    out.push_str(valid);
                    rest = &[];
                    break;
                }
                Err(err) => {
                    let (valid, after) = rest.split_at(err.valid_up_to());
                    // `valid_up_to` marks a UTF-8 boundary, so this prefix always decodes.
                    out.push_str(&String::from_utf8_lossy(valid));
                    match err.error_len() {
                        Some(bad) => {
                            out.push(char::REPLACEMENT_CHARACTER);
                            rest = &after[bad..];
                        }
                        None => {
                            rest = after;
                            break;
                        }
                    }
                }
            }
        }
        let keep = rest.len();
        let start = self.pending.len() - keep;
        self.pending.drain(..start);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::Utf8Stream;

    #[test]
    fn joins_a_character_split_across_chunks() {
        let bytes = "a─b😀c".as_bytes();
        for cut in 0..=bytes.len() {
            let mut stream = Utf8Stream::default();
            let mut text = stream.decode(&bytes[..cut]);
            text.push_str(&stream.decode(&bytes[cut..]));
            assert_eq!(text, "a─b😀c", "split at {cut}");
        }
    }

    #[test]
    fn replaces_invalid_bytes_and_keeps_going() {
        let mut stream = Utf8Stream::default();
        assert_eq!(stream.decode(b"x\xffy\xe2\x94"), "x\u{FFFD}y");
        assert_eq!(stream.decode(b"\x80z"), "─z");
    }
}
