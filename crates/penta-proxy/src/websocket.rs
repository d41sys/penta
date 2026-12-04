//! Pure-Rust RFC 6455 WebSocket frame parser for passive frame capture during proxied upgrades.

use penta_core::{Actor, BlobStore, EventBus, EventKind, WebSocketFrameRecord, WorkspaceStore};
use serde_json::json;

/// Decoded RFC 6455 frame view.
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

/// Incremental RFC 6455 frame decoder that extracts complete frames from a byte stream without
/// mutating the forwarded wire bytes.
#[derive(Debug, Default)]
pub struct WsFrameDecoder {
    buf: Vec<u8>,
}

impl WsFrameDecoder {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_and_drain(&mut self, bytes: &[u8]) -> Vec<ParsedWsFrame> {
        self.buf.extend_from_slice(bytes);
        let mut frames = Vec::new();
        while let Some((frame, consumed)) = parse_one_frame(&self.buf) {
            self.buf.drain(..consumed);
            frames.push(frame);
        }
        // Prevent unbounded buffering if stream contains malformed non-WS data
        if self.buf.len() > 4 * 1024 * 1024 {
            self.buf.clear();
        }
        frames
    }
}

fn parse_one_frame(data: &[u8]) -> Option<(ParsedWsFrame, usize)> {
    if data.len() < 2 {
        return None;
    }
    let fin = (data[0] & 0x80) != 0;
    let opcode = data[0] & 0x0F;
    let masked = (data[1] & 0x80) != 0;
    let len_byte = data[1] & 0x7F;

    let mut pos = 2_usize;
    let payload_len: usize = match len_byte {
        0..=125 => usize::from(len_byte),
        126 => {
            if data.len() < pos + 2 {
                return None;
            }
            let n = u16::from_be_bytes([data[pos], data[pos + 1]]);
            pos += 2;
            usize::from(n)
        }
        127 => {
            if data.len() < pos + 8 {
                return None;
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
            usize::try_from(n).ok()?
        }
        _ => return None,
    };

    let mask_key = if masked {
        if data.len() < pos + 4 {
            return None;
        }
        let key = [data[pos], data[pos + 1], data[pos + 2], data[pos + 3]];
        pos += 4;
        Some(key)
    } else {
        None
    };

    if data.len() < pos.checked_add(payload_len)? {
        return None;
    }
    let mut payload = data[pos..pos + payload_len].to_vec();
    if let Some(key) = mask_key {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= key[i % 4];
        }
    }

    Some((
        ParsedWsFrame {
            fin,
            opcode,
            masked,
            payload,
        },
        pos + payload_len,
    ))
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
