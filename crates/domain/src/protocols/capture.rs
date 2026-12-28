//! A capture loaded for study: its flows, the payload bytes of every segment, and the messages
//! a framing makes of them.
//!
//! [`Capture::from_bytes`] reads a pcap or pcapng file (Ethernet, Null, Raw and Linux cooked
//! links; IPv4 and IPv6; TCP and UDP) or takes the bytes as one raw stream. It keeps no
//! packet header: only each flow, each direction's payload, and when it arrived. TCP payload
//! is put back in sequence order per direction (a retransmission is dropped; a gap is noted,
//! not repaired). IP fragments are skipped and counted, as is any link type it cannot read.
//!
//! Every loop is bounded: [`MAX_CAPTURE_BYTES`], [`MAX_PACKETS`], [`MAX_FLOWS`] and
//! [`super::framing::MAX_MESSAGES`]. Bad lengths are an error, not a panic or an allocation.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use super::framing::{Framing, MAX_MESSAGES};
use super::{
    Endian, LINKTYPE_ETHERNET, LINKTYPE_LINUX_SLL, LINKTYPE_NULL, LINKTYPE_RAW, MAX_CAPTURE_BYTES,
    MAX_PACKETS, PCAP_MAGIC_BE_NSEC, PCAP_MAGIC_BE_USEC, PCAP_MAGIC_LE_NSEC, PCAP_MAGIC_LE_USEC,
    PCAPNG_BLOCK_EPB, PCAPNG_BLOCK_IDB, PCAPNG_BLOCK_SHB, PCAPNG_BLOCK_SPB, PCAPNG_BOM_BE,
    PCAPNG_BOM_LE, PCAPNG_SHB_TYPE, ProtocolError, read_u16, read_u32,
};

/// Most flows one capture keeps; more are counted and dropped.
pub const MAX_FLOWS: usize = 4_096;
/// The longest classic pcap record taken in (the usual snap length is 262 144).
const MAX_RECORD_BYTES: usize = 1 << 20;
const MAX_PCAPNG_BLOCKS: usize = MAX_PACKETS * 4;
const MAX_NOTES: usize = 16;

/// How a flow carries its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Udp,
    /// Bytes pasted or loaded as one stream.
    Stream,
    /// Whole messages with their own boundaries (WebSocket frames).
    Messages,
}

impl Transport {
    /// Whether the bytes of a direction are one stream a framing has to cut.
    #[must_use]
    pub fn is_stream(self) -> bool {
        matches!(self, Self::Tcp | Self::Stream)
    }

    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
            Self::Stream => "stream",
            Self::Messages => "messages",
        }
    }
}

/// Which way a message went: from the side that sent the flow's first packet, or back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Dir {
    Forward,
    Reverse,
}

impl Dir {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Forward => "to server",
            Self::Reverse => "to client",
        }
    }
}

/// One conversation: `a` sent the first packet seen, `b` is the other side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flow {
    pub transport: Transport,
    pub a: String,
    pub b: String,
}

/// The payload of one TCP segment or UDP datagram (or one pasted stream, or one frame).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    pub ts_us: u64,
    pub flow: u32,
    pub dir: Dir,
    pub data: Vec<u8>,
}

/// One message: a cut of a flow's direction, or a datagram, or a frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub ts_us: u64,
    pub flow: u32,
    pub dir: Dir,
    pub data: Vec<u8>,
}

/// A capture as loaded.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Capture {
    pub flows: Vec<Flow>,
    pub segments: Vec<Segment>,
    /// Packets read, with or without payload.
    pub packet_count: usize,
    /// The file ends inside a record, or a bound cut the reading short.
    pub truncated: bool,
    /// Plain-words remarks on what was skipped or not repaired.
    pub notes: Vec<String>,
}

/// The bytes of one direction of one flow, in order, with where each segment began.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stream {
    pub flow: u32,
    pub dir: Dir,
    pub data: Vec<u8>,
    /// `(offset in data, time)` of each segment's first byte.
    pub starts: Vec<(usize, u64)>,
}

/// What a framing made of a capture.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Messages {
    pub list: Vec<Message>,
    /// Remarks on a framing that stopped early or left a cut-off last message.
    pub notes: Vec<String>,
}

impl Capture {
    /// A capture from the bytes of a file or a paste: a pcap or pcapng file, else one raw
    /// stream.
    pub fn from_bytes(bytes: &[u8]) -> Result<Capture, ProtocolError> {
        if bytes.len() > MAX_CAPTURE_BYTES {
            return Err(ProtocolError::InputTooLarge {
                size: bytes.len(),
                max: MAX_CAPTURE_BYTES,
            });
        }
        let magic = bytes.get(0..4);
        let be = [PCAP_MAGIC_BE_USEC, PCAP_MAGIC_BE_NSEC];
        let le = [PCAP_MAGIC_LE_USEC, PCAP_MAGIC_LE_NSEC];
        if let Some(m) = magic {
            if be.iter().any(|b| b == m) {
                return read_classic(bytes, Endian::Big, m == PCAP_MAGIC_BE_NSEC);
            }
            if le.iter().any(|b| b == m) {
                return read_classic(bytes, Endian::Little, m == PCAP_MAGIC_LE_NSEC);
            }
            if m == PCAPNG_SHB_TYPE {
                return read_pcapng(bytes);
            }
        }
        Ok(Capture::from_stream(bytes.to_vec(), "pasted bytes"))
    }

    /// `bytes` as one raw stream in one direction.
    #[must_use]
    pub fn from_stream(bytes: Vec<u8>, name: &str) -> Capture {
        Capture {
            flows: vec![Flow {
                transport: Transport::Stream,
                a: name.to_string(),
                b: String::new(),
            }],
            segments: vec![Segment {
                ts_us: 0,
                flow: 0,
                dir: Dir::Forward,
                data: bytes,
            }],
            packet_count: 1,
            truncated: false,
            notes: Vec::new(),
        }
    }

    /// Whole messages of one flow, each with its time and direction (WebSocket frames).
    #[must_use]
    pub fn from_messages(
        frames: impl IntoIterator<Item = (u64, Dir, Vec<u8>)>,
        client: &str,
        server: &str,
    ) -> Capture {
        let mut capture = Capture {
            flows: vec![Flow {
                transport: Transport::Messages,
                a: client.to_string(),
                b: server.to_string(),
            }],
            ..Capture::default()
        };
        for (ts_us, dir, data) in frames {
            if capture.segments.len() >= MAX_MESSAGES {
                capture.truncated = true;
                break;
            }
            capture.segments.push(Segment {
                ts_us,
                flow: 0,
                dir,
                data,
            });
        }
        capture.packet_count = capture.segments.len();
        capture
    }

    /// The bytes of each stream direction (TCP and raw streams), in the order they began.
    #[must_use]
    pub fn streams(&self) -> Vec<Stream> {
        let mut index: HashMap<(u32, Dir), usize> = HashMap::new();
        let mut out: Vec<Stream> = Vec::new();
        for seg in &self.segments {
            let Some(flow) = self.flows.get(seg.flow as usize) else {
                continue;
            };
            if !flow.transport.is_stream() || seg.data.is_empty() {
                continue;
            }
            let at = *index.entry((seg.flow, seg.dir)).or_insert_with(|| {
                out.push(Stream {
                    flow: seg.flow,
                    dir: seg.dir,
                    data: Vec::new(),
                    starts: Vec::new(),
                });
                out.len() - 1
            });
            let stream = &mut out[at];
            stream.starts.push((stream.data.len(), seg.ts_us));
            stream.data.extend_from_slice(&seg.data);
        }
        out
    }

    /// The messages `framing` makes: datagrams and frames stay whole; a stream is cut by the
    /// framing, or left as its segments when there is none.
    #[must_use]
    pub fn messages(&self, framing: &Framing) -> Messages {
        let mut out = Messages::default();
        let mut streams = self.streams();
        streams.sort_by_key(|s| s.starts.first().map_or(0, |&(_, t)| t));
        if matches!(framing, Framing::AsCaptured) {
            for seg in &self.segments {
                if !seg.data.is_empty() {
                    push_message(&mut out, seg.ts_us, seg.flow, seg.dir, seg.data.clone());
                }
            }
        } else {
            for seg in &self.segments {
                let whole = self
                    .flows
                    .get(seg.flow as usize)
                    .is_some_and(|f| !f.transport.is_stream());
                if whole && !seg.data.is_empty() {
                    push_message(&mut out, seg.ts_us, seg.flow, seg.dir, seg.data.clone());
                }
            }
            for stream in &streams {
                let split = framing.split(&stream.data);
                if let Some(problem) = split.problem {
                    out.notes.push(format!(
                        "Flow {} {}: {problem}",
                        stream.flow + 1,
                        stream.dir.label()
                    ));
                }
                for range in split.ranges {
                    let ts = stream
                        .starts
                        .iter()
                        .rev()
                        .find(|&&(at, _)| at <= range.start)
                        .map_or(0, |&(_, t)| t);
                    push_message(
                        &mut out,
                        ts,
                        stream.flow,
                        stream.dir,
                        stream.data[range].to_vec(),
                    );
                }
            }
        }
        // A stable sort keeps a stream's own order for equal times.
        out.list.sort_by_key(|m| m.ts_us);
        out
    }
}

fn push_message(out: &mut Messages, ts_us: u64, flow: u32, dir: Dir, data: Vec<u8>) {
    if out.list.len() >= MAX_MESSAGES {
        if out.notes.len() < MAX_NOTES && !out.notes.iter().any(|n| n.starts_with("More than")) {
            out.notes.push(format!(
                "More than {MAX_MESSAGES} messages: the rest are not listed."
            ));
        }
        return;
    }
    out.list.push(Message {
        ts_us,
        flow,
        dir,
        data,
    });
}

// ---- Reading the file ------------------------------------------------------------------

/// Packets are fed in one by one; this holds the flows being built.
struct Builder {
    capture: Capture,
    flows: HashMap<FlowKey, u32>,
    /// Next expected TCP sequence number per flow direction.
    next_seq: HashMap<(u32, Dir), u32>,
    retransmits: usize,
    gaps: usize,
    fragments: usize,
    skipped_links: Vec<u32>,
    dropped_flows: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FlowKey {
    tcp: bool,
    low: (Vec<u8>, u16),
    high: (Vec<u8>, u16),
}

#[derive(Clone)]
struct Addr {
    ip: Vec<u8>,
    port: u16,
}

impl Addr {
    fn show(&self) -> String {
        match <[u8; 4]>::try_from(self.ip.as_slice()) {
            Ok(v4) => format!("{}:{}", Ipv4Addr::from(v4), self.port),
            Err(_) => match <[u8; 16]>::try_from(self.ip.as_slice()) {
                Ok(v6) => format!("[{}]:{}", Ipv6Addr::from(v6), self.port),
                Err(_) => format!("?:{}", self.port),
            },
        }
    }
}

impl Builder {
    fn new() -> Builder {
        Builder {
            capture: Capture::default(),
            flows: HashMap::new(),
            next_seq: HashMap::new(),
            retransmits: 0,
            gaps: 0,
            fragments: 0,
            skipped_links: Vec::new(),
            dropped_flows: 0,
        }
    }

    fn note(&mut self, text: String) {
        if self.capture.notes.len() < MAX_NOTES {
            self.capture.notes.push(text);
        }
    }

    fn finish(mut self) -> Capture {
        if self.retransmits > 0 {
            self.note(format!(
                "{} retransmitted TCP segments were dropped.",
                self.retransmits
            ));
        }
        if self.gaps > 0 {
            self.note(format!(
                "{} TCP segments arrived with bytes missing before them (loss or reordering); the stream is not repaired.",
                self.gaps
            ));
        }
        if self.fragments > 0 {
            self.note(format!(
                "{} IP fragments were skipped: fragments are not reassembled.",
                self.fragments
            ));
        }
        for link in std::mem::take(&mut self.skipped_links) {
            self.note(format!(
                "Link type {link} is not read; its packets were skipped."
            ));
        }
        if self.dropped_flows > 0 {
            self.note(format!(
                "More than {MAX_FLOWS} flows: {} packets of later flows were dropped.",
                self.dropped_flows
            ));
        }
        self.capture
    }

    fn packet(&mut self, ts_us: u64, link: u32, frame: &[u8]) {
        self.capture.packet_count += 1;
        let ip = match link {
            LINKTYPE_ETHERNET => ethernet_payload(frame),
            LINKTYPE_RAW => Some(frame),
            LINKTYPE_NULL => frame.get(4..),
            LINKTYPE_LINUX_SLL => match read_u16(frame, 14, Endian::Big) {
                Some(0x0800 | 0x86dd) => frame.get(16..),
                _ => None,
            },
            other => {
                if !self.skipped_links.contains(&other) {
                    self.skipped_links.push(other);
                }
                None
            }
        };
        if let Some(ip) = ip {
            self.ip_packet(ts_us, ip);
        }
    }

    fn ip_packet(&mut self, ts_us: u64, ip: &[u8]) {
        let Some(&first) = ip.first() else { return };
        let (src, dst, proto, l4) = match first >> 4 {
            4 => {
                let ihl = usize::from(first & 0x0f) * 4;
                let (Some(total), Some(frag)) =
                    (read_u16(ip, 2, Endian::Big), read_u16(ip, 6, Endian::Big))
                else {
                    return;
                };
                if ihl < 20 || ip.len() < ihl {
                    return;
                }
                if frag & 0x3fff != 0 {
                    self.fragments += 1;
                    return;
                }
                let end = usize::from(total).clamp(ihl, ip.len());
                let (Some(src), Some(dst), Some(l4)) =
                    (ip.get(12..16), ip.get(16..20), ip.get(ihl..end))
                else {
                    return;
                };
                (src.to_vec(), dst.to_vec(), ip[9], l4)
            }
            6 => {
                if ip.len() < 40 {
                    return;
                }
                let payload = usize::from(read_u16(ip, 4, Endian::Big).unwrap_or(0));
                let end = (40 + payload).min(ip.len());
                let mut next = ip[6];
                let mut at = 40usize;
                for _ in 0..8 {
                    match next {
                        0 | 43 | 60 => {
                            let (Some(&n), Some(&len)) = (ip.get(at), ip.get(at + 1)) else {
                                return;
                            };
                            next = n;
                            at += (usize::from(len) + 1) * 8;
                        }
                        44 => {
                            self.fragments += 1;
                            return;
                        }
                        _ => break,
                    }
                }
                let (Some(src), Some(dst), Some(l4)) =
                    (ip.get(8..24), ip.get(24..40), ip.get(at..end))
                else {
                    return;
                };
                (src.to_vec(), dst.to_vec(), next, l4)
            }
            _ => return,
        };
        match proto {
            6 => self.tcp(ts_us, src, dst, l4),
            17 => self.udp(ts_us, src, dst, l4),
            _ => {}
        }
    }

    fn tcp(&mut self, ts_us: u64, src: Vec<u8>, dst: Vec<u8>, seg: &[u8]) {
        let (Some(sp), Some(dp), Some(seq), Some(&off), Some(&flags)) = (
            read_u16(seg, 0, Endian::Big),
            read_u16(seg, 2, Endian::Big),
            read_u32(seg, 4, Endian::Big),
            seg.get(12),
            seg.get(13),
        ) else {
            return;
        };
        let header = usize::from(off >> 4) * 4;
        let Some(payload) = seg.get(header..).filter(|_| header >= 20) else {
            return;
        };
        let from = Addr { ip: src, port: sp };
        let to = Addr { ip: dst, port: dp };
        let syn = flags & 0x02 != 0;
        if payload.is_empty() && !syn {
            return;
        }
        let Some((flow, dir)) = self.flow(true, &from, &to) else {
            return;
        };
        let key = (flow, dir);
        if syn {
            self.next_seq.insert(key, seq.wrapping_add(1));
            return;
        }
        let mut data = payload;
        match self.next_seq.get(&key).copied() {
            None => {}
            Some(next) => {
                let delta = seq.wrapping_sub(next) as i32;
                if delta < 0 {
                    let overlap = delta.unsigned_abs() as usize;
                    if overlap >= data.len() {
                        self.retransmits += 1;
                        return;
                    }
                    data = &data[overlap..];
                } else if delta > 0 {
                    self.gaps += 1;
                }
            }
        }
        self.next_seq
            .insert(key, seq.wrapping_add(payload.len() as u32));
        self.push(ts_us, flow, dir, data);
    }

    fn udp(&mut self, ts_us: u64, src: Vec<u8>, dst: Vec<u8>, dgram: &[u8]) {
        let (Some(sp), Some(dp), Some(len)) = (
            read_u16(dgram, 0, Endian::Big),
            read_u16(dgram, 2, Endian::Big),
            read_u16(dgram, 4, Endian::Big),
        ) else {
            return;
        };
        let end = usize::from(len).clamp(8, dgram.len().max(8));
        let Some(payload) = dgram.get(8..end) else {
            return;
        };
        if payload.is_empty() {
            return;
        }
        let from = Addr { ip: src, port: sp };
        let to = Addr { ip: dst, port: dp };
        if let Some((flow, dir)) = self.flow(false, &from, &to) {
            self.push(ts_us, flow, dir, payload);
        }
    }

    fn push(&mut self, ts_us: u64, flow: u32, dir: Dir, data: &[u8]) {
        self.capture.segments.push(Segment {
            ts_us,
            flow,
            dir,
            data: data.to_vec(),
        });
    }

    /// The flow of a packet and its direction; the sender of the first packet is `a`.
    fn flow(&mut self, tcp: bool, from: &Addr, to: &Addr) -> Option<(u32, Dir)> {
        let f = (from.ip.clone(), from.port);
        let t = (to.ip.clone(), to.port);
        let forward = f <= t;
        let (low, high) = if forward { (f, t) } else { (t, f) };
        let key = FlowKey { tcp, low, high };
        if let Some(&id) = self.flows.get(&key) {
            let flow = &self.capture.flows[id as usize];
            let dir = if flow.a == from.show() {
                Dir::Forward
            } else {
                Dir::Reverse
            };
            return Some((id, dir));
        }
        if self.capture.flows.len() >= MAX_FLOWS {
            self.dropped_flows += 1;
            self.capture.truncated = true;
            return None;
        }
        let id = self.capture.flows.len() as u32;
        self.capture.flows.push(Flow {
            transport: if tcp { Transport::Tcp } else { Transport::Udp },
            a: from.show(),
            b: to.show(),
        });
        self.flows.insert(key, id);
        Some((id, Dir::Forward))
    }
}

/// The IP packet in an Ethernet frame, after any VLAN tags.
fn ethernet_payload(frame: &[u8]) -> Option<&[u8]> {
    let mut at = 12usize;
    let mut ethertype = read_u16(frame, at, Endian::Big)?;
    for _ in 0..2 {
        if matches!(ethertype, 0x8100 | 0x88a8) {
            at += 4;
            ethertype = read_u16(frame, at, Endian::Big)?;
        }
    }
    matches!(ethertype, 0x0800 | 0x86dd).then(|| frame.get(at + 2..))?
}

fn finish(builder: Builder, truncated: bool) -> Result<Capture, ProtocolError> {
    let mut capture = builder.finish();
    capture.truncated |= truncated;
    if capture.packet_count == 0 && truncated {
        return Err(ProtocolError::Malformed(
            "the capture ends inside its first record".to_string(),
        ));
    }
    if capture.truncated
        && !capture.notes.iter().any(|n| n.starts_with("The capture"))
        && capture.notes.len() < MAX_NOTES
    {
        capture.notes.push(format!(
            "The capture is cut short (a record runs past the end of the file or a bound of {MAX_PACKETS} packets was reached)."
        ));
    }
    Ok(capture)
}

fn read_classic(bytes: &[u8], endian: Endian, nanos: bool) -> Result<Capture, ProtocolError> {
    let link = read_u32(bytes, 20, endian).ok_or_else(|| {
        ProtocolError::Malformed("classic pcap global header is shorter than 24 bytes".into())
    })?;
    let mut builder = Builder::new();
    let mut truncated = false;
    let mut at = 24usize;
    while at < bytes.len() {
        if builder.capture.packet_count >= MAX_PACKETS {
            truncated = true;
            break;
        }
        let (Some(sec), Some(frac), Some(incl)) = (
            read_u32(bytes, at, endian),
            read_u32(bytes, at + 4, endian),
            read_u32(bytes, at + 8, endian),
        ) else {
            truncated = true;
            break;
        };
        let incl = incl as usize;
        if incl > MAX_RECORD_BYTES {
            return Err(ProtocolError::Malformed(format!(
                "pcap record at byte {at} claims {incl} bytes, more than the {MAX_RECORD_BYTES} a record may hold"
            )));
        }
        let start = at + 16;
        let Some(frame) = bytes.get(start..start + incl) else {
            truncated = true;
            break;
        };
        let frac = u64::from(frac);
        let ts_us = u64::from(sec) * 1_000_000 + if nanos { frac / 1_000 } else { frac };
        builder.packet(ts_us, link, frame);
        at = start + incl;
    }
    finish(builder, truncated)
}

fn read_pcapng(bytes: &[u8]) -> Result<Capture, ProtocolError> {
    let bad = |m: &str| ProtocolError::Malformed(m.to_string());
    if bytes.len() < 28 {
        return Err(bad("pcapng section header is shorter than 28 bytes"));
    }
    let mut endian = Endian::Little;
    // (link type, timestamp units per second)
    let mut interfaces: Vec<(u32, u64)> = Vec::new();
    let mut builder = Builder::new();
    let mut truncated = false;
    let mut at = 0usize;
    let mut blocks = 0usize;
    while at < bytes.len() {
        if builder.capture.packet_count >= MAX_PACKETS || blocks >= MAX_PCAPNG_BLOCKS {
            truncated = true;
            break;
        }
        if bytes.len() - at < 12 {
            truncated = true;
            break;
        }
        if bytes.get(at..at + 4) == Some(&PCAPNG_SHB_TYPE) {
            endian = match bytes.get(at + 8..at + 12) {
                Some(b) if b == PCAPNG_BOM_BE => Endian::Big,
                Some(b) if b == PCAPNG_BOM_LE => Endian::Little,
                _ => return Err(bad("pcapng byte-order magic is not valid")),
            };
            interfaces.clear();
        } else if at == 0 {
            return Err(bad("pcapng file does not start with a section header"));
        }
        let (Some(kind), Some(len)) =
            (read_u32(bytes, at, endian), read_u32(bytes, at + 4, endian))
        else {
            truncated = true;
            break;
        };
        let len = len as usize;
        if len < 12 || !len.is_multiple_of(4) {
            return Err(ProtocolError::Malformed(format!(
                "pcapng block at byte {at} has length {len}, which is not a block length"
            )));
        }
        let end = at.saturating_add(len);
        if end > bytes.len() {
            truncated = true;
            break;
        }
        blocks += 1;
        let body = &bytes[at + 8..end - 4];
        match kind {
            PCAPNG_BLOCK_SHB => {}
            PCAPNG_BLOCK_IDB => {
                if let Some(link) = read_u16(body, 0, endian) {
                    interfaces.push((
                        u32::from(link),
                        tsresol(body.get(8..).unwrap_or(&[]), endian),
                    ));
                }
            }
            PCAPNG_BLOCK_EPB => {
                if let (Some(iface), Some(hi), Some(lo), Some(cap)) = (
                    read_u32(body, 0, endian),
                    read_u32(body, 4, endian),
                    read_u32(body, 8, endian),
                    read_u32(body, 12, endian),
                ) && let Some(frame) = body.get(20..20usize.saturating_add(cap as usize))
                {
                    let (link, units) = interfaces
                        .get(iface as usize)
                        .copied()
                        .unwrap_or((LINKTYPE_ETHERNET, 1_000_000));
                    let ticks = (u64::from(hi) << 32) | u64::from(lo);
                    let ts_us = u64::try_from(u128::from(ticks) * 1_000_000 / u128::from(units))
                        .unwrap_or(u64::MAX);
                    builder.packet(ts_us, link, frame);
                }
            }
            PCAPNG_BLOCK_SPB => {
                if let Some(frame) = body.get(4..) {
                    let link = interfaces.first().map_or(LINKTYPE_ETHERNET, |i| i.0);
                    builder.packet(0, link, frame);
                }
            }
            _ => {}
        }
        at = end;
    }
    finish(builder, truncated)
}

/// Timestamp ticks per second from an interface block's options (default: microseconds).
fn tsresol(options: &[u8], endian: Endian) -> u64 {
    let mut at = 0usize;
    for _ in 0..32 {
        let (Some(code), Some(len)) = (
            read_u16(options, at, endian),
            read_u16(options, at + 2, endian),
        ) else {
            break;
        };
        if code == 0 {
            break;
        }
        if code == 9 && len >= 1 {
            return match options.get(at + 4) {
                Some(&r) if r & 0x80 == 0 && r <= 18 => 10u64.pow(u32::from(r)),
                Some(&r) if r & 0x80 != 0 && (r & 0x7f) <= 62 => 1u64 << (r & 0x7f),
                _ => 1_000_000,
            };
        }
        at += 4 + usize::from(len).div_ceil(4) * 4;
    }
    1_000_000
}
