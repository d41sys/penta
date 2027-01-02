//! Header lines that are not UTF-8, kept to be passed on as they came. A [`HeaderList`] is text
//! and holds `\u{FFFD}` for what it cannot read, which is another value than was sent.

use domain::HeaderList;
use hyper::HeaderMap;
use hyper::header::{HeaderName, HeaderValue};

use crate::in_flight::InFlightSlot;

/// The lines of one message whose value is not UTF-8.
#[derive(Default)]
pub(crate) struct AsReceived(Vec<(HeaderName, HeaderValue)>);

impl AsReceived {
    pub(crate) fn of(headers: &HeaderMap) -> Self {
        Self(
            headers
                .iter()
                .filter(|(_, value)| std::str::from_utf8(value.as_bytes()).is_err())
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect(),
        )
    }

    /// What to send for `headers`: a line that still reads as it was received goes out with the
    /// bytes it came with, one that was changed or added as its text.
    pub(crate) fn lines<'a>(
        &'a self,
        headers: &'a HeaderList,
    ) -> impl Iterator<Item = (&'a str, &'a [u8])> {
        let mut left: Vec<_> = self.0.iter().collect();
        headers.iter().map(move |(name, text)| {
            let same = left.iter().position(|(n, value)| {
                n.as_str().eq_ignore_ascii_case(name)
                    && String::from_utf8_lossy(value.as_bytes()) == text
            });
            let value = match same {
                Some(at) => left.remove(at).1.as_bytes(),
                None => text.as_bytes(),
            };
            (name, value)
        })
    }

    /// Say on the row that it does not show these lines as they were.
    pub(crate) fn say(&self, row: &mut InFlightSlot, whose: &str) {
        let Some((name, _)) = self.0.first() else {
            return;
        };
        row.note(format!(
            "{whose} header {name} is not UTF-8: bytes that are no text show as \u{FFFD}"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_nobody_changed_keeps_its_bytes() -> Result<(), Box<dyn std::error::Error>> {
        let mut received = HeaderMap::new();
        for (name, value) in [
            ("set-cookie", &b"a=\xe9"[..]),
            ("set-cookie", b"a=\xea"),
            ("location", b"/caf\xe9"),
            ("x-name", "\u{1ec5}".as_bytes()),
        ] {
            received.append(
                HeaderName::from_static(name),
                HeaderValue::from_bytes(value)?,
            );
        }
        let as_received = AsReceived::of(&received);
        let mut headers = crate::capture_headers(&received);
        headers.set("location", "/tea\u{FFFD}");
        headers.push("X-Added", "\u{FFFD}");
        let sent: Vec<_> = as_received.lines(&headers).collect();
        assert_eq!(
            sent,
            [
                ("set-cookie", &b"a=\xe9"[..]),
                ("set-cookie", b"a=\xea"),
                ("location", "/tea\u{FFFD}".as_bytes()),
                ("x-name", "\u{1ec5}".as_bytes()),
                ("X-Added", "\u{FFFD}".as_bytes()),
            ]
        );
        Ok(())
    }
}
