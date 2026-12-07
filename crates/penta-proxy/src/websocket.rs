//! Pure-Rust RFC 6455 WebSocket frame parser with strict DoS bounds and fragmented message
//! reassembly for passive frame capture during proxied upgrades.

use penta_core::{Actor, BlobStore, EventBus, EventKind, WebSocketFrameRecord, WorkspaceStore};
use serde_json::json;
use thiserror::Error;

pub const DEFAULT_MAX_WS_FRAME_BYTES: usize = 1024 * 1024;
pub const DEFAULT_MAX_WS_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
const MAX_WS_FRAME_HEADER_BYTES: usize = 14;

/// Typed RFC 6455 WebSocket frame decoding and DoS-limit errors.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WsDecodeError {
    #[error("websocket frame payload length {len} exceeds limit {limit}")]
    FrameTooLarge { len: u64, limit: usize },
    #[error("reassembled websocket message length {len} exceeds limit {limit}")]
    MessageTooLarge { len: usize, limit: usize },
    #[error("websocket stream buffer exceeded {limit} byte safety limit")]
    BufferLimitExceeded { limit: usize },
    #[error("invalid 64-bit websocket payload length with MSB set")]
    InvalidPayloadLength,
    #[error("fragmented websocket control frame (opcode 0x{opcode:x}) is forbidden by RFC 6455")]
    FragmentedControlFrame { opcode: u8 },
    #[error("websocket control frame (opcode 0x{opcode:x}) payload length {len} exceeds 125 bytes")]
    ControlFrameTooLarge { opcode: u8, len: u64 },
    #[error("unexpected websocket continuation frame without an active fragmented message")]
    UnexpectedContinuation,
    #[error("unexpected websocket data frame (opcode 0x{opcode:x}) during active fragmentation")]
    UnexpectedDataFrame { opcode: u8 },
    #[error("websocket decoder is poisoned after a prior protocol or limit violation")]
    Poisoned,
}

/// Decoded RFC 6455 frame view (or complete reassembled data message).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedWsFrame {
    pub fin: bool,
    pub opcode: u8,
    pub masked: bool,
    pub payload: Vec<u8>,
}

impl ParsedWsFrame {
    #[must_use]
    pub const fn opcode_name(&self) -> &'static str {
        match self.opcode {
            0x0 => "continuation",
            0x1 => "text",
            0x2 => "binary",
            0x8 => "close",
            0x9 => "ping",
            0xA => "pong",
            _ => "other",
        }
    }
}

#[derive(Debug)]
struct FragmentState {
    opcode: u8,
    masked: bool,
    payload: Vec<u8>,
}

/// Incremental RFC 6455 frame decoder that enforces frame/message/buffer bounds and reassembles
/// fragmented data messages without mutating the forwarded wire bytes.
#[derive(Debug)]
pub struct WsFrameDecoder {
    buf: Vec<u8>,
    max_frame_bytes: usize,
    max_message_bytes: usize,
    max_buffer_bytes: usize,
    fragment: Option<FragmentState>,
    poisoned: bool,
}

impl Default for WsFrameDecoder {
    fn default() -> Self {
        Self::with_limits(DEFAULT_MAX_WS_FRAME_BYTES, DEFAULT_MAX_WS_MESSAGE_BYTES)
    }
}

impl WsFrameDecoder {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_limits(max_frame_bytes: usize, max_message_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_frame_bytes,
            max_message_bytes,
            max_buffer_bytes: max_frame_bytes.saturating_add(MAX_WS_FRAME_HEADER_BYTES),
            fragment: None,
            poisoned: false,
        }
    }

    #[must_use]
    pub const fn with_max_buffer_bytes(mut self, max_buffer_bytes: usize) -> Self {
        self.max_buffer_bytes = max_buffer_bytes;
        self
    }

    #[must_use]
    pub const fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    pub fn push_and_drain(&mut self, bytes: &[u8]) -> Result<Vec<ParsedWsFrame>, WsDecodeError> {
        if self.poisoned {
            return Err(WsDecodeError::Poisoned);
        }

        let mut frames = Vec::new();
        let mut remaining = bytes;

        loop {
            let space = self.max_buffer_bytes.saturating_sub(self.buf.len());
            if !remaining.is_empty() {
                if space == 0 {
                    return Err(self.poison(WsDecodeError::BufferLimitExceeded {
                        limit: self.max_buffer_bytes,
                    }));
                }
                let take = remaining.len().min(space);
                self.buf.extend_from_slice(&remaining[..take]);
                remaining = &remaining[take..];
            }

            let mut progressed = false;
            loop {
                match parse_one_frame(&self.buf, self.max_frame_bytes) {
                    Ok(Some((frame, consumed))) => {
                        self.buf.drain(..consumed);
                        progressed = true;
                        match self.handle_parsed_frame(frame) {
                            Ok(Some(emitted)) => frames.push(emitted),
                            Ok(None) => {}
                            Err(err) => return Err(self.poison(err)),
                        }
                    }
                    Ok(None) => break,
                    Err(err) => return Err(self.poison(err)),
                }
            }

            if remaining.is_empty() {
                break;
            }
            if !progressed && self.buf.len() >= self.max_buffer_bytes {
                return Err(self.poison(WsDecodeError::BufferLimitExceeded {
                    limit: self.max_buffer_bytes,
                }));
            }
        }

        Ok(frames)
    }

    fn handle_parsed_frame(
        &mut self,
        frame: ParsedWsFrame,
    ) -> Result<Option<ParsedWsFrame>, WsDecodeError> {
        // Control frames (0x8..=0xF) may be interleaved inside fragmented messages (RFC 6455 §5.4).
        if frame.opcode >= 0x8 {
            return Ok(Some(frame));
        }

        if frame.opcode == 0x0 {
            let Some(frag) = self.fragment.as_mut() else {
                return Err(WsDecodeError::UnexpectedContinuation);
            };
            let new_len = frag.payload.len().checked_add(frame.payload.len()).ok_or(
                WsDecodeError::MessageTooLarge {
                    len: usize::MAX,
                    limit: self.max_message_bytes,
                },
            )?;
            if new_len > self.max_message_bytes {
                return Err(WsDecodeError::MessageTooLarge {
                    len: new_len,
                    limit: self.max_message_bytes,
                });
            }
            frag.payload.extend_from_slice(&frame.payload);
            if frame.fin
                && let Some(done) = self.fragment.take()
            {
                return Ok(Some(ParsedWsFrame {
                    fin: true,
                    opcode: done.opcode,
                    masked: done.masked,
                    payload: done.payload,
                }));
            }
            return Ok(None);
        }

        // Data frame (text/binary/other non-control)
        if self.fragment.is_some() {
            return Err(WsDecodeError::UnexpectedDataFrame {
                opcode: frame.opcode,
            });
        }
        if frame.payload.len() > self.max_message_bytes {
            return Err(WsDecodeError::MessageTooLarge {
                len: frame.payload.len(),
                limit: self.max_message_bytes,
            });
        }
        if frame.fin {
            Ok(Some(frame))
        } else {
            self.fragment = Some(FragmentState {
                opcode: frame.opcode,
                masked: frame.masked,
                payload: frame.payload,
            });
            Ok(None)
        }
    }

    fn poison(&mut self, err: WsDecodeError) -> WsDecodeError {
        self.poisoned = true;
        self.buf.clear();
        self.fragment = None;
        err
    }
}

fn parse_one_frame(
    data: &[u8],
    max_frame_bytes: usize,
) -> Result<Option<(ParsedWsFrame, usize)>, WsDecodeError> {
    if data.len() < 2 {
        return Ok(None);
    }
    let fin = (data[0] & 0x80) != 0;
    let opcode = data[0] & 0x0F;
    let masked = (data[1] & 0x80) != 0;
    let len_byte = data[1] & 0x7F;

    if opcode >= 0x8 {
        if !fin {
            return Err(WsDecodeError::FragmentedControlFrame { opcode });
        }
        if len_byte > 125 {
            let reported_len = if len_byte == 126 && data.len() >= 4 {
                u64::from(u16::from_be_bytes([data[2], data[3]]))
            } else {
                u64::from(len_byte)
            };
            return Err(WsDecodeError::ControlFrameTooLarge {
                opcode,
                len: reported_len,
            });
        }
    }

    let mut pos = 2_usize;
    let payload_len_u64: u64 = match len_byte {
        0..=125 => u64::from(len_byte),
        126 => {
            if data.len() < pos + 2 {
                return Ok(None);
            }
            let n = u16::from_be_bytes([data[pos], data[pos + 1]]);
            pos += 2;
            u64::from(n)
        }
        127 => {
            if data.len() < pos + 8 {
                return Ok(None);
            }
            let n = u64::from_be_bytes([
                data[pos],
                data[pos + 1],
                data[pos + 2],
                data[pos + 3],
                data[pos + 4],
                data[pos + 5],
                data[pos + 6],
                data[pos + 7],
            ]);
            pos += 8;
            if n >= (1_u64 << 63) {
                return Err(WsDecodeError::InvalidPayloadLength);
            }
            n
        }
        _ => return Err(WsDecodeError::InvalidPayloadLength),
    };

    let max_frame_u64 = u64::try_from(max_frame_bytes).unwrap_or(u64::MAX);
    if payload_len_u64 > max_frame_u64 {
        return Err(WsDecodeError::FrameTooLarge {
            len: payload_len_u64,
            limit: max_frame_bytes,
        });
    }
    let Ok(payload_len) = usize::try_from(payload_len_u64) else {
        return Err(WsDecodeError::FrameTooLarge {
            len: payload_len_u64,
            limit: max_frame_bytes,
        });
    };

    let mask_key = if masked {
        if data.len() < pos + 4 {
            return Ok(None);
        }
        let key = [data[pos], data[pos + 1], data[pos + 2], data[pos + 3]];
        pos += 4;
        Some(key)
    } else {
        None
    };

    let Some(total_len) = pos.checked_add(payload_len) else {
        return Err(WsDecodeError::FrameTooLarge {
            len: payload_len_u64,
            limit: max_frame_bytes,
        });
    };
    if data.len() < total_len {
        return Ok(None);
    }

    let mut payload = data[pos..total_len].to_vec();
    if let Some(key) = mask_key {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= key[i % 4];
        }
    }

    Ok(Some((
        ParsedWsFrame {
            fin,
            opcode,
            masked,
            payload,
        },
        total_len,
    )))
}

/// Persist a captured WebSocket frame into SQLite + BLAKE3 blobs and emit an `EventBus` event.
pub fn persist_ws_frame(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    bus: &EventBus,
    traffic_id: Option<i64>,
    direction: &str,
    frame: &ParsedWsFrame,
    timestamp_ms: i64,
) {
    let preview_full = String::from_utf8_lossy(&frame.payload);
    let preview: String = preview_full.chars().take(240).collect();
    let blob_hash = if frame.payload.is_empty() {
        None
    } else {
        blobs.put(&frame.payload).ok()
    };
    let rec = WebSocketFrameRecord {
        id: 0,
        traffic_id,
        timestamp_ms,
        direction: direction.to_string(),
        opcode: frame.opcode_name().to_string(),
        payload_preview: preview.clone(),
        payload_blob_hash: blob_hash,
    };
    if let Ok(frame_id) = store.record_ws_frame(&rec) {
        bus.publish_with_payload(
            Actor::System,
            EventKind::WebSocketFrameCaptured,
            format!("WS {direction} [{}]: {preview}", frame.opcode_name()),
            json!({
                "frame_id": frame_id,
                "traffic_id": traffic_id,
                "direction": direction,
                "opcode": frame.opcode_name(),
                "bytes": frame.payload.len(),
            }),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_frame(fin: bool, opcode: u8, mask: Option<[u8; 4]>, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push((if fin { 0x80 } else { 0 }) | (opcode & 0x0F));
        let mask_bit = if mask.is_some() { 0x80 } else { 0 };
        if payload.len() <= 125 {
            out.push(mask_bit | (payload.len() as u8));
        } else if payload.len() <= u16::MAX as usize {
            out.push(mask_bit | 126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            out.push(mask_bit | 127);
            out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        if let Some(key) = mask {
            out.extend_from_slice(&key);
            for (i, b) in payload.iter().enumerate() {
                out.push(b ^ key[i % 4]);
            }
        } else {
            out.extend_from_slice(payload);
        }
        out
    }

    #[test]
    fn rejects_oversized_frame_before_allocation_and_poisons_decoder() {
        let mut dec = WsFrameDecoder::with_limits(64, 256);
        // Header claims 10_000 bytes (no payload even sent yet)
        let mut header_only = vec![0x82, 126];
        header_only.extend_from_slice(&10_000_u16.to_be_bytes());
        assert_eq!(
            dec.push_and_drain(&header_only),
            Err(WsDecodeError::FrameTooLarge {
                len: 10_000,
                limit: 64
            })
        );
        assert!(dec.is_poisoned());
        // Subsequent calls stay poisoned instead of silently resyncing
        let valid = encode_frame(true, 0x1, None, b"ok");
        assert_eq!(dec.push_and_drain(&valid), Err(WsDecodeError::Poisoned));
    }

    #[test]
    fn enforces_buffer_capacity_before_appending_incomplete_stream() {
        let mut dec = WsFrameDecoder::with_limits(64, 256).with_max_buffer_bytes(32);
        // Valid 50-byte frame exceeds 32-byte buffer cap while incomplete
        let frame = encode_frame(true, 0x1, None, &[b'a'; 50]);
        assert_eq!(
            dec.push_and_drain(&frame),
            Err(WsDecodeError::BufferLimitExceeded { limit: 32 })
        );
        assert!(dec.is_poisoned());
    }

    #[test]
    fn rejects_rfc6455_protocol_violations() {
        // 1. 64-bit payload length with MSB=1
        let mut dec = WsFrameDecoder::new();
        let mut msb_set = vec![0x82, 127];
        msb_set.extend_from_slice(&(1_u64 << 63).to_be_bytes());
        assert_eq!(
            dec.push_and_drain(&msb_set),
            Err(WsDecodeError::InvalidPayloadLength)
        );

        // 2. Fragmented control frame (FIN=0, ping opcode=0x9)
        let mut dec = WsFrameDecoder::new();
        let frag_ping = encode_frame(false, 0x9, None, b"hi");
        assert_eq!(
            dec.push_and_drain(&frag_ping),
            Err(WsDecodeError::FragmentedControlFrame { opcode: 0x9 })
        );

        // 3. Control frame with payload > 125 bytes
        let mut dec = WsFrameDecoder::new();
        let big_ping = encode_frame(true, 0x9, None, &[b'p'; 126]);
        assert_eq!(
            dec.push_and_drain(&big_ping),
            Err(WsDecodeError::ControlFrameTooLarge {
                opcode: 0x9,
                len: 126
            })
        );

        // 4. Unexpected continuation frame with no active fragmented message
        let mut dec = WsFrameDecoder::new();
        let stray_cont = encode_frame(true, 0x0, None, b"orphan");
        assert_eq!(
            dec.push_and_drain(&stray_cont),
            Err(WsDecodeError::UnexpectedContinuation)
        );
    }

    #[test]
    fn reassembles_fragmented_messages_with_interleaved_control_frames_and_bounds()
    -> Result<(), WsDecodeError> {
        let mut dec = WsFrameDecoder::with_limits(64, 128);
        let mut wire = Vec::new();
        wire.extend_from_slice(&encode_frame(false, 0x1, Some([1, 2, 3, 4]), b"hello "));
        wire.extend_from_slice(&encode_frame(true, 0x9, None, b"ping-mid"));
        wire.extend_from_slice(&encode_frame(false, 0x0, Some([5, 6, 7, 8]), b"frag "));
        wire.extend_from_slice(&encode_frame(true, 0xA, None, b"pong-mid"));
        wire.extend_from_slice(&encode_frame(true, 0x0, None, b"world"));

        let frames = dec.push_and_drain(&wire)?;
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0].opcode_name(), "ping");
        assert_eq!(frames[0].payload, b"ping-mid");
        assert_eq!(frames[1].opcode_name(), "pong");
        assert_eq!(frames[1].payload, b"pong-mid");
        assert_eq!(frames[2].opcode_name(), "text");
        assert!(frames[2].fin);
        assert_eq!(frames[2].payload, b"hello frag world");

        // Fragmented message exceeding max_message_bytes is rejected
        let mut bounded = WsFrameDecoder::with_limits(64, 10);
        assert!(
            bounded
                .push_and_drain(&encode_frame(false, 0x2, None, b"123456"))?
                .is_empty()
        );
        assert_eq!(
            bounded.push_and_drain(&encode_frame(true, 0x0, None, b"78901")),
            Err(WsDecodeError::MessageTooLarge { len: 11, limit: 10 })
        );
        assert!(bounded.is_poisoned());
        Ok(())
    }
}
