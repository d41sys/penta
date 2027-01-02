//! Pure-Rust RFC 6455 WebSocket frame parser with strict DoS bounds and fragmented message
//! reassembly, plus the frame-level proxy relay that records each connection, applies
//! WebSocket rewrite rules, and holds frames for the operator when interception is on.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use domain::{
    Actor, BlobStore, EventBus, EventKind, NewWsConnection, WebSocketFrameRecord, WorkspaceStore,
};
use regex::bytes::{NoExpand, Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, oneshot};

use crate::reach::{Pauses, TargetTimeouts, TimedStream, WaitedTooLong};
use crate::ws_workbench::{WsDirection, WsOpcode};

pub const DEFAULT_MAX_WS_FRAME_BYTES: usize = 1024 * 1024;
/// Opcode label of the row recorded when the relay stops parsing a direction (e.g. a frame
/// larger than [`DEFAULT_MAX_WS_FRAME_BYTES`]).
pub const WS_NOTICE_OPCODE: &str = "notice";
pub const DEFAULT_MAX_WS_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
const MAX_WS_FRAME_HEADER_BYTES: usize = 14;
/// How much is read behind a held message, to see its sender close the connection.
const MAX_BEHIND_HELD_BYTES: usize = 1024 * 1024;
/// How much is kept of a message the decoder passed over.
const SKIPPED_HEAD_BYTES: usize = 64;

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
    /// RSV1 of the message's first frame: the payload is a `permessage-deflate` message.
    pub compressed: bool,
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
    compressed: bool,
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
    skips_oversized: bool,
    skipping: Option<Skip>,
    skipped: Vec<Vec<u8>>,
}

/// A frame over the limit that is being passed over.
#[derive(Debug)]
struct Skip {
    header_bytes: usize,
    /// Bytes of it, header included, still to come.
    left: u64,
    /// The header and the first [`SKIPPED_HEAD_BYTES`] of the payload.
    head: Vec<u8>,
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
            skips_oversized: false,
            skipping: None,
            skipped: Vec::new(),
        }
    }

    /// Pass over an unfragmented message larger than the limit instead of ending the stream. It
    /// is not kept in memory; [`Self::take_skipped`] has its first bytes.
    #[must_use]
    pub const fn skipping_oversized(mut self) -> Self {
        self.skips_oversized = true;
        self
    }

    /// The first bytes, as they came, of each message passed over since the last call.
    pub fn take_skipped(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.skipped)
    }

    /// Start to pass over the frame at the front of the buffer, whose payload has `len` bytes;
    /// `false` when it is to end the stream.
    fn skip_frame(&mut self, len: u64) -> bool {
        let [first, second, ..] = self.buf[..] else {
            return false;
        };
        if !self.skips_oversized || self.fragment.is_some() || first & 0x80 == 0 {
            return false;
        }
        let length_bytes = match second & 0x7F {
            126 => 2,
            127 => 8,
            _ => 0,
        };
        let header_bytes = 2 + length_bytes + if second & 0x80 == 0 { 0 } else { 4 };
        self.skipping = Some(Skip {
            header_bytes,
            left: len.saturating_add(header_bytes as u64),
            head: Vec::new(),
        });
        true
    }

    /// Drop what the buffer holds of the frame being passed over; `false` when more of it is to
    /// come.
    fn skip_ahead(&mut self) -> bool {
        let Some(skip) = self.skipping.as_mut() else {
            return true;
        };
        let here = usize::try_from(skip.left)
            .unwrap_or(usize::MAX)
            .min(self.buf.len());
        let wanted = skip.header_bytes + SKIPPED_HEAD_BYTES - skip.head.len();
        skip.head.extend_from_slice(&self.buf[..here.min(wanted)]);
        self.buf.drain(..here);
        skip.left -= here as u64;
        if skip.left > 0 {
            return false;
        }
        if let Some(mut skip) = self.skipping.take() {
            self.skipped.push(skip.head.split_off(skip.header_bytes));
        }
        true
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
        let mut frames = Vec::new();
        self.drain_into(bytes, &mut frames)?;
        Ok(frames)
    }

    /// [`Self::push_and_drain`] into `frames`, which on an error has those that came before it.
    pub(crate) fn drain_into(
        &mut self,
        bytes: &[u8],
        frames: &mut Vec<ParsedWsFrame>,
    ) -> Result<(), WsDecodeError> {
        if self.poisoned {
            return Err(WsDecodeError::Poisoned);
        }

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
            while self.skip_ahead() {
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
                    Err(WsDecodeError::FrameTooLarge { len, .. }) if self.skip_frame(len) => {}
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

        Ok(())
    }

    /// Feed one already-parsed wire frame: control frames come straight back, fragments are
    /// buffered and the complete message is returned with its final frame.
    pub fn assemble(
        &mut self,
        frame: ParsedWsFrame,
    ) -> Result<Option<ParsedWsFrame>, WsDecodeError> {
        if self.poisoned {
            return Err(WsDecodeError::Poisoned);
        }
        self.handle_parsed_frame(frame)
            .map_err(|err| self.poison(err))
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
                    compressed: done.compressed,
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
                compressed: frame.compressed,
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

/// One RFC 6455 frame exactly as it crossed the wire, with its payload unmasked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireWsFrame {
    pub fin: bool,
    /// RSV1..RSV3 bits (`0b0111_0000` of the first byte); RSV1 marks a compressed message.
    pub rsv: u8,
    pub opcode: u8,
    pub mask_key: Option<[u8; 4]>,
    pub payload: Vec<u8>,
    /// Bytes this frame occupied on the wire.
    pub wire_len: usize,
}

impl WireWsFrame {
    /// Whether RSV1 marks this frame as the start of a compressed message.
    #[must_use]
    pub const fn is_compressed(&self) -> bool {
        self.rsv & 0x40 != 0
    }
}

fn parse_one_frame(
    data: &[u8],
    max_frame_bytes: usize,
) -> Result<Option<(ParsedWsFrame, usize)>, WsDecodeError> {
    Ok(parse_wire_frame(data, max_frame_bytes)?.map(|wire| {
        (
            ParsedWsFrame {
                fin: wire.fin,
                opcode: wire.opcode,
                masked: wire.mask_key.is_some(),
                compressed: wire.is_compressed(),
                payload: wire.payload,
            },
            wire.wire_len,
        )
    }))
}

/// Parse the first complete frame in `data`; `Ok(None)` means more bytes are needed.
pub fn parse_wire_frame(
    data: &[u8],
    max_frame_bytes: usize,
) -> Result<Option<WireWsFrame>, WsDecodeError> {
    if data.len() < 2 {
        return Ok(None);
    }
    let fin = (data[0] & 0x80) != 0;
    let rsv = data[0] & 0x70;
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
        apply_mask(&mut payload, key);
    }

    Ok(Some(WireWsFrame {
        fin,
        rsv,
        opcode,
        mask_key,
        payload,
        wire_len: total_len,
    }))
}

fn apply_mask(payload: &mut [u8], key: [u8; 4]) {
    for (i, b) in payload.iter_mut().enumerate() {
        *b ^= key[i % 4];
    }
}

/// Encode one RFC 6455 frame; `mask_key` is required client-to-server and absent otherwise.
#[must_use]
pub fn encode_ws_frame(
    fin: bool,
    rsv: u8,
    opcode: u8,
    mask_key: Option<[u8; 4]>,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len().saturating_add(MAX_WS_FRAME_HEADER_BYTES));
    out.push((if fin { 0x80 } else { 0 }) | (rsv & 0x70) | (opcode & 0x0F));
    let mask_bit = if mask_key.is_some() { 0x80 } else { 0 };
    let len = payload.len();
    if len <= 125 {
        out.push(mask_bit | len as u8);
    } else if let Ok(len16) = u16::try_from(len) {
        out.push(mask_bit | 126);
        out.extend_from_slice(&len16.to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    let start = out.len();
    if let Some(key) = mask_key {
        out.extend_from_slice(&key);
        out.extend_from_slice(payload);
        apply_mask(&mut out[start + 4..], key);
    } else {
        out.extend_from_slice(payload);
    }
    out
}

const fn opcode_label(opcode: u8) -> &'static str {
    match WsOpcode::from_raw(opcode) {
        Some(op) => op.as_str(),
        None => "other",
    }
}

/// Where a recorded frame belongs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WsFrameOwner {
    pub connection_id: Option<i64>,
    /// Handshake exchange in traffic history, when the connection came through the proxy.
    pub traffic_id: Option<i64>,
}

/// Store a Penta-authored note (opcode [`WS_NOTICE_OPCODE`]) among a connection's frames.
pub(crate) fn record_ws_notice(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    bus: &EventBus,
    owner: WsFrameOwner,
    direction: &str,
    text: &str,
) {
    // Pinned until the row names the blob (see `domain::blobs::pin`).
    let pin = domain::blobs::pin();
    let _ = store.record_ws_frame(&WebSocketFrameRecord {
        id: 0,
        traffic_id: owner.traffic_id,
        timestamp_ms: now_ms(),
        direction: direction.to_string(),
        opcode: WS_NOTICE_OPCODE.to_string(),
        payload_preview: text.chars().take(240).collect(),
        payload_blob_hash: put_ws_payload(store, blobs, bus, direction, text.as_bytes(), &pin),
        connection_id: owner.connection_id,
        payload_len: i64::try_from(text.len()).ok(),
        compressed_len: None,
        edited: false,
    });
}

/// Store a frame's payload; `None` when it is empty or could not be stored. The frame is then
/// listed with its preview, and the log says why it has no payload.
fn put_ws_payload(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    bus: &EventBus,
    direction: &str,
    payload: &[u8],
    pin: &domain::blobs::BlobPin,
) -> Option<String> {
    if payload.is_empty() {
        return None;
    }
    let written = blobs.put(payload, pin);
    store.note_body_write(written.as_ref().err());
    written
        .map_err(|err| {
            bus.publish(
                Actor::System,
                EventKind::AssetUpdated,
                format!(
                    "WS {direction} payload of {} bytes not stored: {err}",
                    payload.len()
                ),
            );
        })
        .ok()
}

/// Sizes of a message that crossed the wire compressed; its recorded payload is the inflated one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WsCompressedSize {
    /// Payload bytes on the wire.
    pub wire: usize,
    /// Bytes it inflates to, which may be more than were kept.
    pub inflated: usize,
}

/// Persist one WebSocket message into SQLite + BLAKE3 blobs and announce it on the `EventBus`.
#[allow(clippy::too_many_arguments)]
pub fn record_ws_frame(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    bus: &EventBus,
    owner: WsFrameOwner,
    direction: WsDirection,
    opcode: u8,
    payload: &[u8],
    compressed: Option<WsCompressedSize>,
    edited: bool,
) -> Option<i64> {
    let preview: String = String::from_utf8_lossy(payload).chars().take(240).collect();
    // Pinned from writing the payload until the row names it (see `domain::blobs::pin`).
    let blob_pin = domain::blobs::pin();
    let blob_hash = put_ws_payload(store, blobs, bus, direction.as_str(), payload, &blob_pin);
    let label = opcode_label(opcode);
    let payload_len = compressed.map_or(payload.len(), |c| c.inflated);
    let rec = WebSocketFrameRecord {
        id: 0,
        traffic_id: owner.traffic_id,
        timestamp_ms: now_ms(),
        direction: direction.as_str().to_string(),
        opcode: label.to_string(),
        payload_preview: preview,
        payload_blob_hash: blob_hash,
        connection_id: owner.connection_id,
        payload_len: i64::try_from(payload_len).ok(),
        compressed_len: compressed.and_then(|c| i64::try_from(c.wire).ok()),
        edited,
    };
    let frame_id = store.record_ws_frame(&rec).ok();
    drop(blob_pin);
    let frame_id = frame_id?;
    bus.publish_with_payload(
        Actor::System,
        EventKind::WebSocketFrameCaptured,
        format!("WS {} [{label}] {payload_len} bytes", direction.as_str(),),
        json!({
            "frame_id": frame_id,
            "connection_id": owner.connection_id,
            "traffic_id": owner.traffic_id,
            "direction": direction,
            "opcode": label,
            "bytes": payload_len,
            "edited": edited,
        }),
    );
    Some(frame_id)
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

// ============================================================================
// Match & replace rules for frame payloads
// ============================================================================

/// Which frames a [`WsRewriteRule`] applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WsRuleDirection {
    ClientToServer,
    ServerToClient,
    Both,
}

impl WsRuleDirection {
    const fn covers(self, direction: WsDirection) -> bool {
        matches!(
            (self, direction),
            (Self::Both, _)
                | (Self::ClientToServer, WsDirection::ClientToServer)
                | (Self::ServerToClient, WsDirection::ServerToClient)
        )
    }
}

/// How a [`WsRewriteRule`] pattern is matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WsMatchKind {
    /// Exact bytes; the replacement is inserted verbatim.
    Literal,
    /// Regular expression over the payload bytes; `$1`/`${name}` expand capture groups.
    Regex,
}

/// Operator rule rewriting text and binary message payloads; rules apply in list order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsRewriteRule {
    pub id: String,
    pub enabled: bool,
    pub direction: WsRuleDirection,
    pub kind: WsMatchKind,
    pub pattern: String,
    #[serde(default)]
    pub replacement: String,
    #[serde(default)]
    pub comment: String,
    /// Apply only on connections whose URL the workspace scope includes.
    #[serde(default)]
    pub in_scope_only: bool,
}

/// A WebSocket rewrite rule that cannot be compiled or stored.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WsRuleError {
    #[error("rule '{id}' has an empty pattern")]
    EmptyPattern { id: String },
    #[error("rule '{id}' has an invalid regex: {reason}")]
    InvalidRegex { id: String, reason: String },
    #[error("could not store WebSocket rules: {0}")]
    Store(String),
}

#[derive(Debug)]
struct CompiledWsRule {
    direction: WsRuleDirection,
    in_scope_only: bool,
    kind: WsMatchKind,
    regex: Regex,
    replacement: Vec<u8>,
}

const MAX_WS_RULE_REGEX_BYTES: usize = 1 << 20;

fn compile_ws_rules(rules: &[WsRewriteRule]) -> Result<Vec<CompiledWsRule>, WsRuleError> {
    let mut compiled = Vec::new();
    for rule in rules {
        if rule.pattern.is_empty() {
            return Err(WsRuleError::EmptyPattern {
                id: rule.id.clone(),
            });
        }
        let source = match rule.kind {
            WsMatchKind::Literal => regex::escape(&rule.pattern),
            WsMatchKind::Regex => rule.pattern.clone(),
        };
        let regex = RegexBuilder::new(&source)
            .size_limit(MAX_WS_RULE_REGEX_BYTES)
            .build()
            .map_err(|err| WsRuleError::InvalidRegex {
                id: rule.id.clone(),
                reason: err.to_string(),
            })?;
        if rule.enabled {
            compiled.push(CompiledWsRule {
                direction: rule.direction,
                in_scope_only: rule.in_scope_only,
                kind: rule.kind,
                regex,
                replacement: rule.replacement.as_bytes().to_vec(),
            });
        }
    }
    Ok(compiled)
}

fn apply_ws_rules(
    rules: &[CompiledWsRule],
    direction: WsDirection,
    payload: &[u8],
    in_scope: bool,
) -> Option<Vec<u8>> {
    let mut current: Option<Vec<u8>> = None;
    for rule in rules
        .iter()
        .filter(|r| r.direction.covers(direction) && (in_scope || !r.in_scope_only))
    {
        let input = current.as_deref().unwrap_or(payload);
        let replaced = match rule.kind {
            WsMatchKind::Literal => rule
                .regex
                .replace_all(input, NoExpand(rule.replacement.as_slice())),
            WsMatchKind::Regex => rule.regex.replace_all(input, rule.replacement.as_slice()),
        };
        if let std::borrow::Cow::Owned(next) = replaced {
            current = Some(next);
        }
    }
    current.filter(|next| next.as_slice() != payload)
}

/// Ordered rules saved in the workspace; unreadable entries are skipped.
#[must_use]
pub fn load_ws_rewrite_rules(store: &WorkspaceStore) -> Vec<WsRewriteRule> {
    store
        .list_ws_rewrite_rules()
        .unwrap_or_default()
        .iter()
        .filter_map(|raw| serde_json::from_str(raw).ok())
        .collect()
}

/// Validate and save the full ordered rule list.
pub fn save_ws_rewrite_rules(
    store: &WorkspaceStore,
    rules: &[WsRewriteRule],
) -> Result<(), WsRuleError> {
    compile_ws_rules(rules)?;
    let encoded = rules
        .iter()
        .map(serde_json::to_string)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| WsRuleError::Store(err.to_string()))?;
    store
        .replace_ws_rewrite_rules(&encoded)
        .map_err(|err| WsRuleError::Store(err.to_string()))
}

// ============================================================================
// Frame interception
// ============================================================================

/// Held frames beyond this count are forwarded unchanged instead of queued.
pub const DEFAULT_MAX_HELD_WS_FRAMES: usize = 256;

/// A text or binary message waiting for the operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HeldWsFrame {
    pub id: u64,
    pub connection_id: Option<i64>,
    pub url: String,
    pub direction: WsDirection,
    pub opcode: WsOpcode,
    /// Payload after rewrite rules ran.
    pub payload: Vec<u8>,
    pub held_at_ms: i64,
}

/// Operator decision for a held frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsHoldDecision {
    /// Send this payload (the held one, or the operator's edit).
    Forward(Vec<u8>),
    Drop,
}

struct HeldEntry {
    frame: HeldWsFrame,
    tx: oneshot::Sender<WsHoldDecision>,
}

/// Takes a held message out of the queue when the wait for its decision is dropped: its
/// connection closed, and nothing would be sent. A decided one is already gone from the queue.
struct HeldGuard<'a> {
    control: &'a WsInterceptController,
    id: u64,
}

impl Drop for HeldGuard<'_> {
    fn drop(&mut self) {
        let id = self.id;
        let removed = self.control.lock_held().remove(&id);
        if removed.is_some() {
            self.control.inner.bus.publish_with_payload(
                Actor::System,
                EventKind::TrafficInterceptResolved,
                format!("WebSocket frame #{id} released: its connection closed"),
                json!({ "channel": "websocket", "held_id": id, "action": "connection_closed" }),
            );
        }
    }
}

#[derive(Default)]
struct WsRuleSet {
    rules: Vec<WsRewriteRule>,
    compiled: Arc<Vec<CompiledWsRule>>,
}

struct WsControlInner {
    intercept_to_server: AtomicBool,
    intercept_to_client: AtomicBool,
    next_id: AtomicU64,
    held: Mutex<BTreeMap<u64, HeldEntry>>,
    rules: RwLock<WsRuleSet>,
    max_held: usize,
    bus: EventBus,
}

/// Live WebSocket interception and rewrite settings shared by every proxied connection.
#[derive(Clone)]
pub struct WsInterceptController {
    inner: Arc<WsControlInner>,
}

impl std::fmt::Debug for WsInterceptController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsInterceptController")
            .field(
                "to_server",
                &self.is_intercepting(WsDirection::ClientToServer),
            )
            .field(
                "to_client",
                &self.is_intercepting(WsDirection::ServerToClient),
            )
            .finish_non_exhaustive()
    }
}

impl WsInterceptController {
    #[must_use]
    pub fn new(bus: EventBus) -> Self {
        Self {
            inner: Arc::new(WsControlInner {
                intercept_to_server: AtomicBool::new(false),
                intercept_to_client: AtomicBool::new(false),
                next_id: AtomicU64::new(1),
                held: Mutex::new(BTreeMap::new()),
                rules: RwLock::new(WsRuleSet::default()),
                max_held: DEFAULT_MAX_HELD_WS_FRAMES,
                bus,
            }),
        }
    }

    fn flag(&self, direction: WsDirection) -> &AtomicBool {
        match direction {
            WsDirection::ClientToServer => &self.inner.intercept_to_server,
            WsDirection::ServerToClient => &self.inner.intercept_to_client,
        }
    }

    #[must_use]
    pub fn is_intercepting(&self, direction: WsDirection) -> bool {
        self.flag(direction).load(Ordering::SeqCst)
    }

    /// Turn holding on or off for one direction; turning it off forwards that direction's
    /// held frames unchanged.
    pub fn set_intercept(&self, direction: WsDirection, enabled: bool) {
        let released: Vec<HeldEntry> = {
            let mut held = self.lock_held();
            self.flag(direction).store(enabled, Ordering::SeqCst);
            if enabled {
                Vec::new()
            } else {
                let ids: Vec<u64> = held
                    .iter()
                    .filter(|(_, e)| e.frame.direction == direction)
                    .map(|(id, _)| *id)
                    .collect();
                ids.iter().filter_map(|id| held.remove(id)).collect()
            }
        };
        for entry in released {
            self.finish(entry, Some(None), Actor::System);
        }
    }

    #[must_use]
    pub fn held(&self) -> Vec<HeldWsFrame> {
        self.lock_held().values().map(|e| e.frame.clone()).collect()
    }

    /// Forward a held frame, optionally with an edited payload. Returns `false` for an unknown ID.
    pub fn forward(&self, id: u64, payload: Option<Vec<u8>>) -> bool {
        let entry = self.lock_held().remove(&id);
        entry.is_some_and(|entry| {
            self.finish(entry, Some(payload), Actor::Operator);
            true
        })
    }

    /// Drop a held frame so it never reaches the peer. Returns `false` for an unknown ID.
    pub fn drop_frame(&self, id: u64) -> bool {
        let entry = self.lock_held().remove(&id);
        entry.is_some_and(|entry| {
            self.finish(entry, None, Actor::Operator);
            true
        })
    }

    /// Forward every held frame unchanged; returns how many were released.
    pub fn forward_all(&self) -> usize {
        let drained = std::mem::take(&mut *self.lock_held());
        let count = drained.len();
        for entry in drained.into_values() {
            self.finish(entry, Some(None), Actor::Operator);
        }
        count
    }

    #[must_use]
    pub fn rules(&self) -> Vec<WsRewriteRule> {
        self.inner
            .rules
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rules
            .clone()
    }

    /// Replace the live ordered rule list; the old list stays when any rule is invalid.
    pub fn set_rules(&self, rules: Vec<WsRewriteRule>) -> Result<(), WsRuleError> {
        let compiled = Arc::new(compile_ws_rules(&rules)?);
        *self
            .inner
            .rules
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = WsRuleSet { rules, compiled };
        Ok(())
    }

    /// Payload after the enabled rules for `direction`, or `None` when nothing changed.
    /// `in_scope`: the workspace scope includes the connection's URL (rules marked in-scope
    /// only skip it otherwise).
    #[must_use]
    pub fn rewrite(
        &self,
        direction: WsDirection,
        payload: &[u8],
        in_scope: bool,
    ) -> Option<Vec<u8>> {
        let compiled = Arc::clone(
            &self
                .inner
                .rules
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .compiled,
        );
        apply_ws_rules(&compiled, direction, payload, in_scope)
    }

    /// Hold a message until the operator decides; forwards at once when holding is off for
    /// `direction` or the queue is full. Dropping the returned future (the connection closed)
    /// takes the message out of the queue.
    pub async fn hold(
        &self,
        connection_id: Option<i64>,
        url: &str,
        direction: WsDirection,
        opcode: WsOpcode,
        payload: Vec<u8>,
    ) -> WsHoldDecision {
        let id = self.inner.next_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        {
            let mut held = self.lock_held();
            // Checked under the queue lock so a concurrent disable cannot strand this frame.
            if !self.is_intercepting(direction) || held.len() >= self.inner.max_held {
                return WsHoldDecision::Forward(payload);
            }
            let frame = HeldWsFrame {
                id,
                connection_id,
                url: url.to_string(),
                direction,
                opcode,
                payload,
                held_at_ms: now_ms(),
            };
            held.insert(id, HeldEntry { frame, tx });
        }
        let _guard = HeldGuard { control: self, id };
        self.inner.bus.publish_with_payload(
            Actor::System,
            EventKind::TrafficInterceptPaused,
            format!("WebSocket frame #{id} held ({})", direction.as_str()),
            json!({
                "channel": "websocket",
                "held_id": id,
                "connection_id": connection_id,
                "direction": direction,
            }),
        );
        // The sender only disappears together with the queue entry's controller.
        rx.await.unwrap_or(WsHoldDecision::Drop)
    }

    fn lock_held(&self) -> std::sync::MutexGuard<'_, BTreeMap<u64, HeldEntry>> {
        self.inner
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// `forward == None` drops; `Some(None)` forwards the held payload; `Some(Some(p))` sends `p`.
    fn finish(&self, entry: HeldEntry, forward: Option<Option<Vec<u8>>>, actor: Actor) {
        let id = entry.frame.id;
        let (decision, action) = match forward {
            Some(edit) => (
                WsHoldDecision::Forward(edit.unwrap_or(entry.frame.payload)),
                "forward",
            ),
            None => (WsHoldDecision::Drop, "drop"),
        };
        let _ = entry.tx.send(decision);
        self.inner.bus.publish_with_payload(
            actor,
            EventKind::TrafficInterceptResolved,
            format!("WebSocket frame #{id} {action}ed"),
            json!({ "channel": "websocket", "held_id": id, "action": action }),
        );
    }
}

// ============================================================================
// Frame-level relay for proxied upgrades
// ============================================================================

/// Everything the relay needs to record and control one proxied WebSocket connection.
#[derive(Debug, Clone)]
pub struct WsRelayContext {
    pub store: WorkspaceStore,
    pub blobs: BlobStore,
    pub bus: EventBus,
    pub control: WsInterceptController,
    /// Handshake exchange in traffic history.
    pub traffic_id: Option<i64>,
    /// `ws://` or `wss://` URL of the upgrade.
    pub url: String,
    pub request_headers_json: String,
    /// False for connections the scope keeps out of history: frames are still rewritten and
    /// intercepted, but neither the connection nor its frames are stored.
    pub record: bool,
    /// The workspace scope includes `url`: rewrite rules marked in-scope only apply.
    pub in_scope: bool,
    /// Opened by Penta's own browser crawl: recorded as its traffic, and no frame is held.
    pub from_crawler: bool,
}

impl WsRelayContext {
    /// Leave a `notice` row in the connection's message list, and an event.
    fn notice(&self, owner: WsFrameOwner, direction: WsDirection, text: &str) {
        // Listed before it is told, so that who reads the list on the event finds it.
        if self.record {
            record_ws_notice(
                &self.store,
                &self.blobs,
                &self.bus,
                owner,
                direction.as_str(),
                text,
            );
        }
        self.bus
            .publish(Actor::System, EventKind::WebSocketFrameCaptured, text);
    }
}

struct PumpState<'a> {
    ctx: Arc<WsRelayContext>,
    owner: WsFrameOwner,
    direction: WsDirection,
    /// Pauses the workspace's limit on silence while a message is held.
    pauses: Pauses,
    /// Set once the limit on silence closed the connection and said so.
    closed_by_silence: Arc<AtomicBool>,
    /// Why the connection may not go on now.
    refusal: &'a (dyn Fn() -> Option<String> + Sync),
    /// To call when the sender closes while its message is held.
    sender_gone: &'a (dyn Fn() + Sync),
    /// Told once the receiver has closed: nobody is left to take what is held.
    receiver_gone: &'a Notify,
}

/// Puts the fragments of one direction's messages together.
#[derive(Default)]
struct Fragments {
    assembler: WsFrameDecoder,
    /// What comes is the rest of a message that could not be put together.
    skipping: bool,
}

impl Fragments {
    /// As [`WsFrameDecoder::assemble`], but an error is only for the message `frame` belongs to.
    fn put(&mut self, frame: ParsedWsFrame) -> Result<Option<ParsedWsFrame>, WsDecodeError> {
        let (fin, opcode) = (frame.fin, frame.opcode);
        if self.skipping && opcode == 0x0 {
            self.skipping = !fin;
            return Ok(None);
        }
        if opcode < 0x8 {
            self.skipping = false;
        }
        let put = self.assembler.assemble(frame);
        if put.is_err() {
            self.assembler = WsFrameDecoder::new();
            self.skipping = !fin;
        }
        put
    }
}

enum FrameOutcome {
    Original,
    Replaced(Vec<u8>),
    Dropped,
}

/// What a connection's message list says when the workspace's limit on silence closed it.
pub(crate) fn closed_by_limit(late: WaitedTooLong) -> String {
    format!("Penta closed this connection: {late}")
}

/// Relay an upgraded connection frame by frame until both sides finish, until neither has sent
/// anything for the limit in `timeouts`, or until `refused` resolves with why it may not stay
/// open. `refusal` gives that reason at any moment, for a message that was held meanwhile.
/// `upstream_initial` holds server bytes that arrived together with the 101 response.
pub async fn relay_ws_connection<C, U>(
    client: C,
    upstream: U,
    timeouts: TargetTimeouts,
    upstream_initial: Vec<u8>,
    ctx: WsRelayContext,
    refusal: &(dyn Fn() -> Option<String> + Sync),
    refused: impl Future<Output = String>,
) where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let connection_id = if ctx.record {
        ctx.store
            .open_ws_connection(&NewWsConnection {
                traffic_id: ctx.traffic_id,
                url: ctx.url.clone(),
                tool: crate::traffic_tool(ctx.from_crawler),
                source_connection_id: None,
                opened_ms: now_ms(),
                request_headers_json: ctx.request_headers_json.clone(),
            })
            .ok()
    } else {
        None
    };
    let owner = WsFrameOwner {
        connection_id,
        traffic_id: ctx.traffic_id,
    };
    let ctx = Arc::new(ctx);
    let upstream = TimedStream::new(upstream, timeouts);
    let pauses = upstream.pauses();
    let (mut c_read, c_write) = tokio::io::split(client);
    let (mut u_read, u_write) = tokio::io::split(upstream);
    let closed_by_silence = Arc::new(AtomicBool::new(false));
    // The connection counts as closed as soon as either side is gone.
    let mark_closed = || {
        if let Some(id) = connection_id {
            let _ = ctx.store.close_ws_connection(id, now_ms());
        }
    };
    let (client_gone, server_gone) = (Notify::new(), Notify::new());
    let client_left = || {
        client_gone.notify_one();
        mark_closed();
    };
    let server_left = || {
        server_gone.notify_one();
        mark_closed();
    };
    let to_server = PumpState {
        ctx: Arc::clone(&ctx),
        owner,
        direction: WsDirection::ClientToServer,
        pauses: pauses.clone(),
        closed_by_silence: Arc::clone(&closed_by_silence),
        refusal,
        sender_gone: &client_left,
        receiver_gone: &server_gone,
    };
    let to_client = PumpState {
        ctx: Arc::clone(&ctx),
        owner,
        direction: WsDirection::ServerToClient,
        pauses,
        closed_by_silence: Arc::clone(&closed_by_silence),
        refusal,
        sender_gone: &server_left,
        receiver_gone: &client_gone,
    };
    let closed = Notify::new();
    let (to_server_over, to_client_over) = (Notify::new(), Notify::new());
    let relayed = async {
        tokio::join!(
            async {
                tokio::select! {
                    _ = pump(&mut c_read, u_write, Vec::new(), to_server) => {}
                    () = closed.notified() => {}
                }
                mark_closed();
                to_server_over.notify_one();
                read_out(&mut c_read, &to_client_over).await;
                client_gone.notify_one();
            },
            async {
                let by_limit = pump(&mut u_read, c_write, upstream_initial, to_client).await;
                mark_closed();
                to_client_over.notify_one();
                if by_limit {
                    closed.notify_one();
                    return;
                }
                read_out(&mut u_read, &to_server_over).await;
                server_gone.notify_one();
            },
        );
    };
    tokio::select! {
        () = relayed => {}
        reason = refused => {
            // Silence may have closed it just before, and one reason is enough.
            if !closed_by_silence.load(Ordering::Relaxed) {
                ctx.notice(
                    owner,
                    WsDirection::ClientToServer,
                    &format!("Penta closed this connection: {reason}"),
                );
            }
            mark_closed();
        }
    }
}

/// Read on from a side whose own direction is over, for its close: the other direction may hold
/// a message for it. Nothing that still comes is used, and once the other direction is `over`
/// too there is nothing to wait for.
async fn read_out<R: AsyncRead + Unpin>(reader: &mut R, over: &Notify) {
    let mut chunk = vec![0_u8; 1024];
    let to_the_end = async { while matches!(reader.read(&mut chunk).await, Ok(n) if n > 0) {} };
    tokio::select! {
        () = to_the_end => {}
        () = over.notified() => {}
    }
}

/// Relay one direction until it ends; `true` when the workspace's limit on silence ended it.
async fn pump<R, W>(mut reader: R, mut writer: W, mut buf: Vec<u8>, state: PumpState<'_>) -> bool
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut fragments = Fragments::default();
    // Cleared once the stream stops parsing as RFC 6455 (or a frame exceeds the bound); the
    // rest of the connection is then copied byte for byte.
    let mut framing = true;
    let mut chunk = vec![0_u8; 16 * 1024];
    loop {
        if framing {
            loop {
                match parse_wire_frame(&buf, DEFAULT_MAX_WS_FRAME_BYTES) {
                    Ok(Some(frame)) => {
                        let wire_len = frame.wire_len;
                        let decided = {
                            let mut deciding = std::pin::pin!(state.process(frame, &mut fragments));
                            let mut sender_open = true;
                            let mut flushed = false;
                            loop {
                                // Only a held message waits here. It goes when its receiver
                                // closes, and can still be forwarded when only its sender has.
                                tokio::select! {
                                    biased;
                                    outcome = deciding.as_mut() => break Some(outcome),
                                    () = state.receiver_gone.notified() => break None,
                                    // What went before it does not wait with it.
                                    sent = writer.flush(), if !flushed => {
                                        if sent.is_err() {
                                            break None;
                                        }
                                        flushed = true;
                                    }
                                    read = reader.read(&mut chunk),
                                        if sender_open
                                            && buf.len() < wire_len + MAX_BEHIND_HELD_BYTES =>
                                    {
                                        match read {
                                            Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                                            _ => {
                                                sender_open = false;
                                                (state.sender_gone)();
                                            }
                                        }
                                    }
                                }
                            }
                        };
                        let Some(decided) = decided else {
                            let _ = writer.shutdown().await;
                            return false;
                        };
                        let written = match decided {
                            FrameOutcome::Original => writer.write_all(&buf[..wire_len]).await,
                            FrameOutcome::Replaced(bytes) => writer.write_all(&bytes).await,
                            FrameOutcome::Dropped => Ok(()),
                        };
                        buf.drain(..wire_len);
                        if written.is_err() {
                            return false;
                        }
                    }
                    Ok(None) => break,
                    Err(err) => {
                        state.record_framing_stopped(&err.to_string());
                        framing = false;
                        break;
                    }
                }
            }
            if !framing {
                if writer.write_all(&buf).await.is_err() {
                    return false;
                }
                buf = Vec::new();
            }
        }
        // TLS may still hold the end of what it took, and nothing else may come to push it out.
        if writer.flush().await.is_err() {
            return false;
        }
        let n = match reader.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) => {
                let Some(late) = WaitedTooLong::behind(&err) else {
                    break;
                };
                state.closed_by_silence.store(true, Ordering::Relaxed);
                state.notice(&closed_by_limit(late));
                let _ = writer.shutdown().await;
                return true;
            }
        };
        if framing {
            buf.extend_from_slice(&chunk[..n]);
        } else if writer.write_all(&chunk[..n]).await.is_err() {
            return false;
        }
    }
    let _ = writer.shutdown().await;
    false
}

impl PumpState<'_> {
    fn record(&self, opcode: u8, payload: &[u8], edited: bool) {
        if !self.ctx.record {
            return;
        }
        record_ws_frame(
            &self.ctx.store,
            &self.ctx.blobs,
            &self.ctx.bus,
            self.owner,
            self.direction,
            opcode,
            payload,
            // The proxy takes the extension offer out of the handshake.
            None,
            edited,
        );
    }

    /// Say why the rest of this direction is relayed raw, unrecorded and not interceptable.
    fn record_framing_stopped(&self, reason: &str) {
        self.notice(&format!(
            "Penta stopped reading {} messages on {}: {reason}. The rest of this direction is relayed unchanged and is not recorded, rewritten or intercepted.",
            self.direction.as_str(),
            self.ctx.url
        ));
    }

    fn notice(&self, text: &str) {
        self.ctx.notice(self.owner, self.direction, text);
    }

    async fn process(&self, frame: WireWsFrame, fragments: &mut Fragments) -> FrameOutcome {
        // Only whole, uncompressed text/binary messages can be rewritten or held; fragments,
        // compressed (RSV1) and control frames pass through untouched and are still recorded.
        let opcode = WsOpcode::from_raw(frame.opcode)
            .filter(|op| matches!(op, WsOpcode::Text | WsOpcode::Binary));
        let Some(opcode) = opcode.filter(|_| frame.fin && frame.rsv == 0) else {
            let parsed = ParsedWsFrame {
                fin: frame.fin,
                opcode: frame.opcode,
                masked: frame.mask_key.is_some(),
                compressed: frame.is_compressed(),
                payload: frame.payload,
            };
            match fragments.put(parsed) {
                Ok(Some(message)) => self.record(message.opcode, &message.payload, false),
                Ok(None) => {}
                Err(err) if self.ctx.record => self.notice(&format!(
                    "Penta did not record a {} message on {}: {err}. It was passed on unchanged.",
                    self.direction.as_str(),
                    self.ctx.url
                )),
                Err(_) => {}
            }
            return FrameOutcome::Original;
        };

        let original = frame.payload;
        let rewritten = self
            .ctx
            .control
            .rewrite(self.direction, &original, self.ctx.in_scope);
        let hold = !self.ctx.from_crawler && self.ctx.control.is_intercepting(self.direction);
        let decided = if hold {
            let candidate = rewritten.unwrap_or_else(|| original.clone());
            let _paused = self.pauses.pause();
            match self
                .ctx
                .control
                .hold(
                    self.owner.connection_id,
                    &self.ctx.url,
                    self.direction,
                    opcode,
                    candidate,
                )
                .await
            {
                WsHoldDecision::Forward(payload) => {
                    // The scope may have changed meanwhile. The relay closes the connection
                    // within a second, during this wait, unless it is allowed again.
                    while (self.refusal)().is_some() {
                        tokio::time::sleep(policy::SENDING_CHECK).await;
                    }
                    Some(payload).filter(|p| *p != original)
                }
                WsHoldDecision::Drop => return FrameOutcome::Dropped,
            }
        } else {
            rewritten
        };
        match decided {
            None => {
                self.record(frame.opcode, &original, false);
                FrameOutcome::Original
            }
            Some(payload) => {
                self.record(frame.opcode, &payload, true);
                FrameOutcome::Replaced(encode_ws_frame(
                    true,
                    0,
                    frame.opcode,
                    frame.mask_key,
                    &payload,
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn silence_and_the_scope_in_one_moment_give_one_reason()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        // Which of the two is asked first changes from run to run.
        for record in [true, false].repeat(10) {
            let (bus, store) = (EventBus::new(), WorkspaceStore::open_in_memory()?);
            let ctx = WsRelayContext {
                store: store.clone(),
                blobs: BlobStore::open(dir.path().join("blobs"))?,
                bus: bus.clone(),
                control: WsInterceptController::new(bus.clone()),
                traffic_id: None,
                url: "ws://app.test/".to_string(),
                request_headers_json: "[]".to_string(),
                record,
                in_scope: true,
                from_crawler: false,
            };
            let (client, _client_end) = tokio::io::duplex(1024);
            let (upstream, _upstream_end) = tokio::io::duplex(1024);
            let timeouts = TargetTimeouts {
                idle: Some(1),
                ..TargetTimeouts::default()
            };
            let refused = async {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                "outside".to_string()
            };
            let open = || None;
            relay_ws_connection(client, upstream, timeouts, Vec::new(), ctx, &open, refused).await;
            let said = bus.snapshot();
            assert_eq!(said.len(), 1, "{said:?}");
            assert!(said[0].summary.starts_with("Penta closed this connection"));
            let connections = store.list_ws_connections(10)?;
            assert_eq!(connections.len(), usize::from(record));
            for one in connections {
                assert!(one.closed_ms.is_some());
                let frames = store.list_ws_connection_frames(one.id, None, 10)?;
                assert_eq!(frames.len(), 1, "{frames:?}");
            }
        }
        Ok(())
    }

    fn unrecorded(dir: &std::path::Path) -> Result<WsRelayContext, Box<dyn std::error::Error>> {
        let bus = EventBus::new();
        Ok(WsRelayContext {
            store: WorkspaceStore::open_in_memory()?,
            blobs: BlobStore::open(dir.join("blobs"))?,
            control: WsInterceptController::new(bus.clone()),
            bus,
            traffic_id: None,
            url: "ws://app.test/".to_string(),
            request_headers_json: "[]".to_string(),
            record: false,
            in_scope: true,
            from_crawler: false,
        })
    }

    async fn until_held(control: &WsInterceptController, count: usize) {
        while control.held().len() != count {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    /// Relay between two ends that `watched` gets, until both are done.
    async fn relayed(
        ctx: WsRelayContext,
        watched: impl AsyncFnOnce(
            tokio::io::DuplexStream,
            tokio::io::DuplexStream,
        ) -> std::io::Result<()>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (client, client_end) = tokio::io::duplex(1024);
        let (upstream, upstream_end) = tokio::io::duplex(1024);
        let open = || None;
        let relay = relay_ws_connection(
            client,
            upstream,
            TargetTimeouts::default(),
            Vec::new(),
            ctx,
            &open,
            std::future::pending(),
        );
        let both = async { tokio::join!(relay, watched(client_end, upstream_end)) };
        let ((), done) = tokio::time::timeout(std::time::Duration::from_secs(10), both).await?;
        Ok(done?)
    }

    #[tokio::test(start_paused = true)]
    async fn a_held_message_leaves_when_its_receiver_closes()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        for direction in [WsDirection::ClientToServer, WsDirection::ServerToClient] {
            let ctx = unrecorded(dir.path())?;
            let (bus, control) = (ctx.bus.clone(), ctx.control.clone());
            control.set_intercept(direction, true);
            relayed(ctx, async |client, server| {
                let (mut sender, receiver) = match direction {
                    WsDirection::ClientToServer => (client, server),
                    WsDirection::ServerToClient => (server, client),
                };
                let message = encode_frame(true, 0x1, None, b"held");
                sender.write_all(&message).await?;
                until_held(&control, 1).await;
                drop(receiver);
                until_held(&control, 0).await;
                Ok(())
            })
            .await?;
            let resolved: Vec<String> = bus
                .snapshot()
                .into_iter()
                .filter(|e| e.kind == EventKind::TrafficInterceptResolved)
                .map(|e| e.summary)
                .collect();
            assert_eq!(resolved.len(), 1, "{resolved:?}");
            assert!(
                resolved[0].ends_with("released: its connection closed"),
                "{resolved:?}"
            );
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_held_message_can_be_forwarded_after_its_sender_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        for direction in [WsDirection::ClientToServer, WsDirection::ServerToClient] {
            let ctx = unrecorded(dir.path())?;
            let control = ctx.control.clone();
            control.set_intercept(direction, true);
            relayed(ctx, async |client, server| {
                let (mut sender, mut receiver) = match direction {
                    WsDirection::ClientToServer => (client, server),
                    WsDirection::ServerToClient => (server, client),
                };
                let mut messages = encode_frame(true, 0x1, None, b"held");
                sender.write_all(&messages).await?;
                until_held(&control, 1).await;
                let behind = encode_frame(true, 0x1, None, b"behind");
                sender.write_all(&behind).await?;
                messages.extend(behind);
                drop(sender);
                for payload in [&b"held"[..], b"behind"] {
                    until_held(&control, 1).await;
                    // Time enough for the relay to see the close.
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    let held = control.held();
                    assert_eq!(held.len(), 1);
                    assert_eq!(held[0].payload, payload);
                    assert!(control.forward(held[0].id, None));
                    let mut sent = vec![0_u8; payload.len() + 2];
                    receiver.read_exact(&mut sent).await?;
                    assert_eq!(sent, messages.drain(..sent.len()).collect::<Vec<u8>>());
                }
                assert_eq!(receiver.read(&mut [0_u8; 1]).await?, 0);
                Ok(())
            })
            .await?;
        }
        Ok(())
    }

    /// Both directions hold a message and one end closes: what was for it leaves, and what it
    /// sent stays until it is forwarded or the other end closes too.
    #[tokio::test(start_paused = true)]
    async fn one_end_closing_takes_only_the_message_held_for_it()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        for (client_closes, forwards) in
            [(true, true), (true, false), (false, true), (false, false)]
        {
            let ctx = unrecorded(dir.path())?;
            let control = ctx.control.clone();
            control.set_intercept(WsDirection::ClientToServer, true);
            control.set_intercept(WsDirection::ServerToClient, true);
            relayed(ctx, async |mut client, mut server| {
                let message = encode_frame(true, 0x1, None, b"held");
                client.write_all(&message).await?;
                server.write_all(&message).await?;
                until_held(&control, 2).await;
                let (gone, mut left, sent_by_gone) = if client_closes {
                    (client, server, WsDirection::ClientToServer)
                } else {
                    (server, client, WsDirection::ServerToClient)
                };
                drop(gone);
                until_held(&control, 1).await;
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                let held = control.held();
                assert_eq!(held.len(), 1);
                assert_eq!(held[0].direction, sent_by_gone);
                if forwards {
                    assert!(control.forward(held[0].id, None));
                    let mut sent = Vec::new();
                    left.read_to_end(&mut sent).await?;
                    assert_eq!(sent, message);
                } else {
                    drop(left);
                    until_held(&control, 0).await;
                }
                Ok(())
            })
            .await?;
        }
        Ok(())
    }

    /// As over TLS, where what is written may stay behind until it is flushed.
    #[tokio::test(start_paused = true)]
    async fn a_message_arrives_whole_while_nothing_follows_it()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        for direction in [WsDirection::ClientToServer, WsDirection::ServerToClient] {
            let ctx = unrecorded(dir.path())?;
            let control = ctx.control.clone();
            control.set_intercept(direction, true);
            let (client, client_end) = tokio::io::duplex(1024);
            let (upstream, upstream_end) = tokio::io::duplex(1024);
            let open = || None;
            let relay = relay_ws_connection(
                tokio::io::BufStream::new(client),
                tokio::io::BufStream::new(upstream),
                TargetTimeouts::default(),
                Vec::new(),
                ctx,
                &open,
                std::future::pending(),
            );
            let watched = async {
                let (mut sender, mut receiver) = match direction {
                    WsDirection::ClientToServer => (client_end, upstream_end),
                    WsDirection::ServerToClient => (upstream_end, client_end),
                };
                // A ping is never held; the message right behind it is.
                let mut sent = encode_frame(true, 0x9, None, b"ping");
                let ping = sent.len();
                sent.extend(encode_frame(true, 0x1, None, b"held"));
                sender.write_all(&sent).await?;
                let mut got = vec![0_u8; sent.len()];
                receiver.read_exact(&mut got[..ping]).await?;
                until_held(&control, 1).await;
                assert!(control.forward(control.held()[0].id, None));
                receiver.read_exact(&mut got[ping..]).await?;
                assert_eq!(got, sent);
                Ok::<_, std::io::Error>(())
            };
            let long = std::time::Duration::from_secs(10);
            tokio::select! {
                () = relay => return Err("the relay ended".into()),
                done = tokio::time::timeout(long, watched) => done??,
            }
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_message_too_large_to_put_together_is_told_and_later_ones_are_recorded()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let ctx = WsRelayContext {
            record: true,
            ..unrecorded(dir.path())?
        };
        let store = ctx.store.clone();
        let part = vec![b'a'; DEFAULT_MAX_WS_FRAME_BYTES];
        let mut wire = encode_frame(false, 0x1, None, &part);
        for _ in 1..DEFAULT_MAX_WS_MESSAGE_BYTES / DEFAULT_MAX_WS_FRAME_BYTES {
            wire.extend(encode_frame(false, 0x0, None, &part));
        }
        wire.extend(encode_frame(false, 0x0, None, b"one too many"));
        wire.extend(encode_frame(true, 0x0, None, b"its end"));
        wire.extend(encode_frame(false, 0x1, None, b"hel"));
        wire.extend(encode_frame(true, 0x0, None, b"lo"));
        wire.extend(encode_frame(true, 0x9, None, b"ping"));
        relayed(ctx, async |mut client, mut server| {
            let mut got = Vec::new();
            let send = async {
                client.write_all(&wire).await?;
                client.shutdown().await
            };
            let (sent, read) = tokio::join!(send, server.read_to_end(&mut got));
            sent?;
            read?;
            assert!(got == wire, "{} of {} bytes", got.len(), wire.len());
            Ok(())
        })
        .await?;
        let connection = store.list_ws_connections(10)?[0].id;
        let frames = store.list_ws_connection_frames(connection, None, 10)?;
        let listed: Vec<(&str, &str)> = frames
            .iter()
            .map(|f| (f.opcode.as_str(), f.payload_preview.as_str()))
            .collect();
        assert_eq!(listed.len(), 3, "{listed:?}");
        assert_eq!(listed[0].0, WS_NOTICE_OPCODE);
        assert!(listed[0].1.contains("exceeds limit"), "{listed:?}");
        assert_eq!(listed[1..], [("text", "hello"), ("ping", "ping")]);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_released_message_waits_while_the_scope_refuses_it()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let ctx = unrecorded(dir.path())?;
        let control = ctx.control.clone();
        control.set_intercept(WsDirection::ClientToServer, true);
        let (client, mut client_end) = tokio::io::duplex(1024);
        let (upstream, mut upstream_end) = tokio::io::duplex(1024);
        let message = encode_frame(true, 0x1, Some([1, 2, 3, 4]), b"held");
        client_end.write_all(&message).await?;
        let refuses = AtomicBool::new(false);
        let refusal = || {
            refuses
                .load(Ordering::SeqCst)
                .then(|| "outside".to_string())
        };
        let relay = relay_ws_connection(
            client,
            upstream,
            TargetTimeouts::default(),
            Vec::new(),
            ctx,
            &refusal,
            std::future::pending(),
        );
        let watched = async {
            while control.held().is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            refuses.store(true, Ordering::SeqCst);
            assert!(control.forward(control.held()[0].id, None));
            let mut sent = vec![0_u8; message.len()];
            let long = std::time::Duration::from_secs(10);
            let early = tokio::time::timeout(long, upstream_end.read_exact(&mut sent)).await;
            assert!(early.is_err(), "sent although refused");
            refuses.store(false, Ordering::SeqCst);
            upstream_end.read_exact(&mut sent).await?;
            assert_eq!(sent, message);
            Ok::<_, std::io::Error>(())
        };
        tokio::select! {
            () = relay => Err("the relay ended".into()),
            done = watched => Ok(done?),
        }
    }

    #[tokio::test]
    async fn turning_interception_off_sends_what_was_held() {
        let control = WsInterceptController::new(EventBus::new());
        let direction = WsDirection::ClientToServer;
        control.set_intercept(direction, true);
        let held = control.hold(
            None,
            "ws://app.test/",
            direction,
            WsOpcode::Text,
            b"kept".to_vec(),
        );
        let off = async {
            assert_eq!(control.held().len(), 1);
            control.set_intercept(direction, false);
        };
        // In this order: the message is held before it is turned off.
        let (decision, ()) = tokio::join!(biased; held, off);
        assert_eq!(decision, WsHoldDecision::Forward(b"kept".to_vec()));
        assert!(control.held().is_empty());
    }

    #[test]
    fn ws_rewrite_in_scope_only_rules_skip_out_of_scope_connections() -> Result<(), WsRuleError> {
        let control = WsInterceptController::new(EventBus::new());
        let rule = |id: &str, pattern: &str, in_scope_only| WsRewriteRule {
            id: id.to_string(),
            enabled: true,
            direction: WsRuleDirection::Both,
            kind: WsMatchKind::Literal,
            pattern: pattern.to_string(),
            replacement: "X".to_string(),
            comment: String::new(),
            in_scope_only,
        };
        control.set_rules(vec![rule("s", "a", true), rule("any", "b", false)])?;
        let dir = WsDirection::ClientToServer;
        assert_eq!(control.rewrite(dir, b"ab", true), Some(b"XX".to_vec()));
        assert_eq!(control.rewrite(dir, b"ab", false), Some(b"aX".to_vec()));
        assert_eq!(control.rewrite(dir, b"a", false), None);
        let old: Result<WsRewriteRule, _> = serde_json::from_str(
            r#"{"id":"o","enabled":true,"direction":"both","kind":"literal","pattern":"p"}"#,
        );
        assert!(old.is_ok_and(|r| !r.in_scope_only));
        Ok(())
    }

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
    fn an_oversized_message_is_passed_over_and_the_stream_goes_on() -> Result<(), WsDecodeError> {
        let big: Vec<u8> = (0..=255).cycle().take(70_000).collect();
        let mut wire = encode_frame(true, 0x1, None, b"before");
        wire.extend(encode_frame(true, 0x1, None, &big));
        wire.extend(encode_frame(true, 0x1, None, &big[..65]));
        wire.extend(encode_frame(true, 0x1, None, b"after"));
        // In pieces that end inside the headers, and whole.
        for piece in [1, 7, 1000, wire.len()] {
            let mut dec = WsFrameDecoder::with_limits(64, 64).skipping_oversized();
            let mut read = Vec::new();
            for bytes in wire.chunks(piece) {
                read.extend(dec.push_and_drain(bytes)?.into_iter().map(|f| f.payload));
            }
            assert_eq!(read, [b"before".to_vec(), b"after".to_vec()], "{piece}");
            assert_eq!(dec.take_skipped(), [&big[..64], &big[..64]], "{piece}");
        }
        // A message in several frames still ends the stream.
        let mut dec = WsFrameDecoder::with_limits(64, 64).skipping_oversized();
        let part = encode_frame(false, 0x1, None, &big);
        assert!(dec.push_and_drain(&part).is_err());
        Ok(())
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
