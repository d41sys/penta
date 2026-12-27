//! Reads the `permessage-deflate` messages (RFC 7692) of a WebSocket connection Penta opened.
//!
//! The proxy never negotiates the extension, so only Repeater and replay connections, whose
//! handshake the operator writes, carry compressed messages.

use domain::HeaderList;
use flate2::{Decompress, FlushDecompress, Status};

/// Most bytes one message is inflated to. Past it the message is known to be a bomb and the
/// rest is not read.
const MAX_INFLATED_BYTES: usize = 64 * 1024 * 1024;

/// RFC 7692 section 7.2.2: the sender leaves this tail of the sync flush off each message.
const MESSAGE_TAIL: [u8; 4] = [0x00, 0x00, 0xff, 0xff];

/// One inflated message.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Inflated {
    /// The first bytes of the message, up to the asked cap.
    pub payload: Vec<u8>,
    /// Inflated size, or the size reached when [`MAX_INFLATED_BYTES`] stopped the reading.
    pub total: usize,
}

/// The receiving side of a negotiated `permessage-deflate`.
#[derive(Debug)]
pub(crate) struct MessageInflater {
    /// `None` once a message could not be read to its end: later ones build on its window.
    inner: Option<Decompress>,
    fresh_each_message: bool,
}

impl MessageInflater {
    /// The inflater for a handshake answered with `response_headers`; `None` when the server
    /// did not agree to compress.
    pub(crate) fn negotiated(response_headers: &HeaderList) -> Option<Self> {
        let has = |token: &str| {
            response_headers
                .get_all("sec-websocket-extensions")
                .flat_map(|v| v.split([',', ';']))
                .any(|t| t.trim().eq_ignore_ascii_case(token))
        };
        has("permessage-deflate").then(|| Self {
            inner: Some(Decompress::new(false)),
            fresh_each_message: has("server_no_context_takeover"),
        })
    }

    /// Inflate one whole message, keeping at most `keep` bytes of it. `None` when it is not
    /// valid deflate data, or an earlier message was not.
    pub(crate) fn read(&mut self, message: &[u8], keep: usize) -> Option<Inflated> {
        let mut inner = self.inner.take()?;
        if self.fresh_each_message {
            inner.reset(false);
        }
        let mut out = Inflated {
            payload: Vec::new(),
            total: 0,
        };
        let mut chunk = [0_u8; 16 * 1024];
        for part in [message, &MESSAGE_TAIL] {
            let mut rest = part;
            loop {
                let (read, written) = (inner.total_in(), inner.total_out());
                let status = inner
                    .decompress(rest, &mut chunk, FlushDecompress::Sync)
                    .ok()?;
                let read = usize::try_from(inner.total_in() - read).ok()?;
                let written = usize::try_from(inner.total_out() - written).ok()?;
                rest = &rest[read..];
                out.total += written;
                let room = keep.saturating_sub(out.payload.len());
                out.payload.extend_from_slice(&chunk[..written.min(room)]);
                if out.total > MAX_INFLATED_BYTES {
                    return Some(out);
                }
                if status == Status::StreamEnd {
                    // A final block ends the stream, not the message (RFC 7692 section 7.2.3.5).
                    inner.reset(false);
                }
                if rest.is_empty() && written < chunk.len() {
                    break;
                }
                if read == 0 && written == 0 {
                    return None;
                }
            }
        }
        self.inner = Some(inner);
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compress, Compression, FlushCompress};

    fn answered(extensions: &str) -> HeaderList {
        [(
            "Sec-WebSocket-Extensions".to_string(),
            extensions.to_string(),
        )]
        .into_iter()
        .collect()
    }

    /// `message` as a `permessage-deflate` sender puts it on the wire.
    fn deflated(c: &mut Compress, message: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut wire = Vec::with_capacity(message.len() + 64);
        c.compress_vec(message, &mut wire, FlushCompress::Sync)?;
        let body = wire
            .strip_suffix(&MESSAGE_TAIL)
            .ok_or("no sync flush tail")?;
        Ok(body.to_vec())
    }

    #[test]
    fn only_an_agreed_extension_is_inflated() {
        assert!(MessageInflater::negotiated(&HeaderList::default()).is_none());
        assert!(MessageInflater::negotiated(&answered("x-other")).is_none());
        assert!(
            MessageInflater::negotiated(&answered("Permessage-Deflate; server_max_window_bits=15"))
                .is_some()
        );
    }

    #[test]
    fn messages_share_a_window_unless_the_server_said_otherwise()
    -> Result<(), Box<dyn std::error::Error>> {
        let text = b"{\"order\":1,\"state\":\"paid\"}".as_slice();
        let mut shared = Compress::new(Compression::default(), false);
        let mut reader =
            MessageInflater::negotiated(&answered("permessage-deflate")).ok_or("not agreed")?;
        for _ in 0..3 {
            let wire = deflated(&mut shared, text)?;
            let got = reader.read(&wire, 1024).ok_or("not inflated")?;
            assert_eq!((got.payload.as_slice(), got.total), (text, text.len()));
        }

        let mut reader = MessageInflater::negotiated(&answered(
            "permessage-deflate; server_no_context_takeover",
        ))
        .ok_or("not agreed")?;
        for _ in 0..2 {
            let wire = deflated(&mut Compress::new(Compression::default(), false), text)?;
            let got = reader.read(&wire, 1024).ok_or("not inflated")?;
            assert_eq!(got.payload, text);
        }
        Ok(())
    }

    /// The example of RFC 7692 section 7.2.3.4: a message whose last block has BFINAL set.
    #[test]
    fn a_final_block_ends_the_message_only() -> Result<(), Box<dyn std::error::Error>> {
        let wire = [0xf3, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00, 0x00];
        let mut reader =
            MessageInflater::negotiated(&answered("permessage-deflate")).ok_or("not agreed")?;
        for _ in 0..2 {
            assert_eq!(
                reader.read(&wire, 64).ok_or("not inflated")?.payload,
                b"Hello"
            );
        }
        Ok(())
    }

    #[test]
    fn a_bomb_is_counted_but_not_kept_and_garbage_is_refused()
    -> Result<(), Box<dyn std::error::Error>> {
        let agreed =
            || MessageInflater::negotiated(&answered("permessage-deflate")).ok_or("not agreed");
        let mut c = Compress::new(Compression::best(), false);
        let wire = deflated(&mut c, &vec![b'0'; 1_000_000])?;
        let got = agreed()?.read(&wire, 100).ok_or("not inflated")?;
        assert_eq!((got.payload.len(), got.total), (100, 1_000_000));

        let mut c = Compress::new(Compression::best(), false);
        let wire = deflated(&mut c, &vec![0; MAX_INFLATED_BYTES + 5_000_000])?;
        let mut reader = agreed()?;
        let got = reader.read(&wire, 100).ok_or("not inflated")?;
        assert!(got.total > MAX_INFLATED_BYTES && got.total < MAX_INFLATED_BYTES + 100_000);
        assert_eq!(reader.read(b"\0", 100), None, "the window is lost");

        assert_eq!(agreed()?.read(&[0xff; 16], 100), None);
        assert_eq!(agreed()?.read(&[], 100).map(|m| m.total), Some(0));
        Ok(())
    }
}
