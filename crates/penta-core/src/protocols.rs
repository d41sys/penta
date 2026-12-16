//! Zero-`unsafe`, strictly bounds-checked pure-Rust protocol capture dissectors for
//! PCAP/PCAPNG, BLE GATT, CAN bus (`candump` & Linux `can_frame`), and Modbus/TCP.
//!
//! All parsers enforce hard size and packet limits ([`MAX_CAPTURE_BYTES`], [`MAX_PACKETS`])
//! and use checked slicing and arithmetic so truncated, fuzzed, or hostile captures never
//! panic, loop infinitely, or trigger unbounded allocations.

use std::collections::{BTreeSet, HashSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod capture;
pub mod fields;
pub mod framing;
pub mod fuzz;

#[cfg(test)]
mod flow_tests;

/// Maximum accepted raw capture size (16 MiB).
pub const MAX_CAPTURE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum number of packets, frames, or GATT entries dissected per capture.
pub const MAX_PACKETS: usize = 10_000;

const MAX_FINDINGS: usize = 2_048;
const MAX_PCAPNG_BLOCKS: usize = MAX_PACKETS * 4;
const MAX_PAYLOAD_INSPECT_BYTES: usize = 8_192;
const MAX_IPV6_EXT_HEADERS: usize = 8;

const PCAP_MAGIC_BE_USEC: [u8; 4] = [0xa1, 0xb2, 0xc3, 0xd4];
const PCAP_MAGIC_LE_USEC: [u8; 4] = [0xd4, 0xc3, 0xb2, 0xa1];
const PCAP_MAGIC_BE_NSEC: [u8; 4] = [0xa1, 0xb2, 0x3c, 0x4d];
const PCAP_MAGIC_LE_NSEC: [u8; 4] = [0x4d, 0x3c, 0xb2, 0xa1];
const PCAPNG_SHB_TYPE: [u8; 4] = [0x0a, 0x0d, 0x0d, 0x0a];
const PCAPNG_BOM_BE: [u8; 4] = [0x1a, 0x2b, 0x3c, 0x4d];
const PCAPNG_BOM_LE: [u8; 4] = [0x4d, 0x3c, 0x2b, 0x1a];

const PCAPNG_BLOCK_SHB: u32 = 0x0a0d_0d0a;
const PCAPNG_BLOCK_IDB: u32 = 0x0000_0001;
const PCAPNG_BLOCK_SPB: u32 = 0x0000_0003;
const PCAPNG_BLOCK_EPB: u32 = 0x0000_0006;

const LINKTYPE_NULL: u32 = 0;
const LINKTYPE_ETHERNET: u32 = 1;
const LINKTYPE_RAW: u32 = 101;
const LINKTYPE_LINUX_SLL: u32 = 113;

/// Errors returned by protocol capture dissectors.
#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("capture input too large: {size} bytes exceeds maximum {max} bytes")]
    InputTooLarge { size: usize, max: usize },
    #[error("malformed protocol capture: {0}")]
    Malformed(String),
}

/// Supported capture formats for [`dissect_capture`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureFormat {
    Pcap,
    BleGatt,
    CanBus,
    ModbusTcp,
}

/// Security finding discovered while dissecting a protocol capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolFinding {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub cwe: String,
    pub summary: String,
    pub offset: usize,
}

/// Summary report produced by [`dissect_capture`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolCaptureReport {
    pub format: CaptureFormat,
    pub packet_count: usize,
    pub protocols_seen: Vec<String>,
    pub findings: Vec<ProtocolFinding>,
    pub truncated: bool,
}

/// The bytes a pasted capture stands for: hex (spaces, colons, commas, `0x` prefixes and
/// `#` or `//` comments allowed), else base64.
pub fn text_to_bytes(text: &str) -> Result<Vec<u8>, ProtocolError> {
    use base64::Engine as _;
    let mut cleaned = String::new();
    let mut hex_ok = true;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        for token in line.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ':')) {
            let t = token
                .strip_prefix("0x")
                .or_else(|| token.strip_prefix("0X"))
                .unwrap_or(token);
            hex_ok &= t.bytes().all(|b| b.is_ascii_hexdigit());
            cleaned.push_str(t);
        }
    }
    if cleaned.is_empty() {
        return Err(ProtocolError::Malformed("the pasted text is empty".into()));
    }
    if hex_ok
        && cleaned.len().is_multiple_of(2)
        && let Some(bytes) = decode_hex_bytes(&cleaned)
    {
        return Ok(bytes);
    }
    base64::engine::general_purpose::STANDARD
        .decode(text.split_whitespace().collect::<String>())
        .map_err(|_| {
            ProtocolError::Malformed(
                "the text is neither hex (an even number of digits) nor base64".into(),
            )
        })
}

/// Dissect a raw protocol capture in the specified [`CaptureFormat`].
///
/// Enforces [`MAX_CAPTURE_BYTES`] and [`MAX_PACKETS`] and never panics on truncated or
/// malformed byte streams.
pub fn dissect_capture(
    format: CaptureFormat,
    bytes: &[u8],
) -> Result<ProtocolCaptureReport, ProtocolError> {
    if bytes.len() > MAX_CAPTURE_BYTES {
        return Err(ProtocolError::InputTooLarge {
            size: bytes.len(),
            max: MAX_CAPTURE_BYTES,
        });
    }

    match format {
        CaptureFormat::Pcap => dissect_pcap_or_pcapng(bytes),
        CaptureFormat::BleGatt => dissect_ble_gatt(bytes),
        CaptureFormat::CanBus => dissect_can_bus(bytes),
        CaptureFormat::ModbusTcp => dissect_modbus_tcp(bytes),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Endian {
    Big,
    Little,
}

fn read_u16(bytes: &[u8], offset: usize, endian: Endian) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let slice = bytes.get(offset..end)?;
    let arr: [u8; 2] = slice.try_into().ok()?;
    Some(match endian {
        Endian::Big => u16::from_be_bytes(arr),
        Endian::Little => u16::from_le_bytes(arr),
    })
}

fn read_u32(bytes: &[u8], offset: usize, endian: Endian) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(match endian {
        Endian::Big => u32::from_be_bytes(arr),
        Endian::Little => u32::from_le_bytes(arr),
    })
}

struct ReportBuilder {
    format: CaptureFormat,
    packet_count: usize,
    protocols: BTreeSet<String>,
    findings: Vec<ProtocolFinding>,
    dedup_keys: HashSet<String>,
    truncated: bool,
}

impl ReportBuilder {
    fn new(format: CaptureFormat) -> Self {
        Self {
            format,
            packet_count: 0,
            protocols: BTreeSet::new(),
            findings: Vec::new(),
            dedup_keys: HashSet::new(),
            truncated: false,
        }
    }

    fn note_protocol(&mut self, proto: &str) {
        self.protocols.insert(proto.to_string());
    }

    fn push_finding(&mut self, dedup_key: String, finding: ProtocolFinding) {
        if self.findings.len() >= MAX_FINDINGS {
            self.truncated = true;
            return;
        }
        if !self.dedup_keys.insert(dedup_key) {
            return;
        }
        self.findings.push(finding);
    }

    fn finish(self) -> ProtocolCaptureReport {
        ProtocolCaptureReport {
            format: self.format,
            packet_count: self.packet_count,
            protocols_seen: self.protocols.into_iter().collect(),
            findings: self.findings,
            truncated: self.truncated,
        }
    }
}

// ---------------------------------------------------------------------------
// PCAP / PCAPNG dissector
// ---------------------------------------------------------------------------

fn dissect_pcap_or_pcapng(bytes: &[u8]) -> Result<ProtocolCaptureReport, ProtocolError> {
    let Some(magic) = bytes.get(0..4) else {
        return Err(ProtocolError::Malformed(
            "PCAP capture shorter than 4-byte magic header".to_string(),
        ));
    };

    if magic == PCAP_MAGIC_BE_USEC || magic == PCAP_MAGIC_BE_NSEC {
        dissect_classic_pcap(bytes, Endian::Big)
    } else if magic == PCAP_MAGIC_LE_USEC || magic == PCAP_MAGIC_LE_NSEC {
        dissect_classic_pcap(bytes, Endian::Little)
    } else if magic == PCAPNG_SHB_TYPE {
        dissect_pcapng(bytes)
    } else {
        Err(ProtocolError::Malformed(
            "unrecognized PCAP/PCAPNG magic header".to_string(),
        ))
    }
}

fn dissect_classic_pcap(
    bytes: &[u8],
    endian: Endian,
) -> Result<ProtocolCaptureReport, ProtocolError> {
    if bytes.len() < 24 {
        return Err(ProtocolError::Malformed(
            "classic PCAP global header truncated (< 24 bytes)".to_string(),
        ));
    }

    let Some(link_type) = read_u32(bytes, 20, endian) else {
        return Err(ProtocolError::Malformed(
            "missing PCAP link-layer type".to_string(),
        ));
    };

    let mut report = ReportBuilder::new(CaptureFormat::Pcap);
    report.note_protocol("pcap");

    let mut offset = 24usize;
    while offset < bytes.len() {
        if report.packet_count >= MAX_PACKETS {
            report.truncated = true;
            break;
        }
        let Some(data_start) = offset.checked_add(16) else {
            report.truncated = true;
            break;
        };
        if data_start > bytes.len() {
            report.truncated = true;
            break;
        }
        let Some(incl_len_u32) = read_u32(bytes, offset + 8, endian) else {
            report.truncated = true;
            break;
        };
        let incl_len = incl_len_u32 as usize;
        let Some(data_end) = data_start.checked_add(incl_len) else {
            report.truncated = true;
            break;
        };
        if data_end > bytes.len() {
            report.truncated = true;
            break;
        }

        if let Some(frame) = bytes.get(data_start..data_end) {
            report.packet_count += 1;
            dissect_link_frame(&mut report, link_type, frame, data_start);
        }
        offset = data_end;
    }

    Ok(report.finish())
}

fn dissect_pcapng(bytes: &[u8]) -> Result<ProtocolCaptureReport, ProtocolError> {
    if bytes.len() < 28 {
        return Err(ProtocolError::Malformed(
            "PCAPNG Section Header Block truncated (< 28 bytes)".to_string(),
        ));
    }

    let mut endian = match bytes.get(8..12) {
        Some(b) if b == PCAPNG_BOM_BE => Endian::Big,
        Some(b) if b == PCAPNG_BOM_LE => Endian::Little,
        _ => {
            return Err(ProtocolError::Malformed(
                "invalid PCAPNG byte-order magic".to_string(),
            ));
        }
    };

    let mut report = ReportBuilder::new(CaptureFormat::Pcap);
    report.note_protocol("pcapng");

    let mut interfaces: Vec<u32> = Vec::new();
    let mut offset = 0usize;
    let mut blocks_seen = 0usize;

    while offset < bytes.len() {
        if report.packet_count >= MAX_PACKETS || blocks_seen >= MAX_PCAPNG_BLOCKS {
            report.truncated = true;
            break;
        }
        if bytes.len().saturating_sub(offset) < 12 {
            report.truncated = true;
            break;
        }

        // Check if this block is a new Section Header Block before reading length,
        // because each SHB can switch endianness.
        if bytes.get(offset..offset + 4) == Some(&PCAPNG_SHB_TYPE) {
            match bytes.get(offset + 8..offset + 12) {
                Some(b) if b == PCAPNG_BOM_BE => endian = Endian::Big,
                Some(b) if b == PCAPNG_BOM_LE => endian = Endian::Little,
                _ => {
                    return Err(ProtocolError::Malformed(format!(
                        "invalid PCAPNG SHB byte-order magic at offset {offset}"
                    )));
                }
            }
            interfaces.clear();
        }

        let Some(block_type) = read_u32(bytes, offset, endian) else {
            report.truncated = true;
            break;
        };
        let Some(block_len_u32) = read_u32(bytes, offset + 4, endian) else {
            report.truncated = true;
            break;
        };
        let block_len = block_len_u32 as usize;
        if block_len < 12 || !block_len.is_multiple_of(4) {
            return Err(ProtocolError::Malformed(format!(
                "invalid PCAPNG block length {block_len} at offset {offset}"
            )));
        }

        let Some(block_end) = offset.checked_add(block_len) else {
            report.truncated = true;
            break;
        };
        if block_end > bytes.len() {
            report.truncated = true;
            break;
        }

        blocks_seen += 1;

        match block_type {
            PCAPNG_BLOCK_SHB => {}
            PCAPNG_BLOCK_IDB => {
                if block_len >= 20
                    && let Some(link_type) = read_u16(bytes, offset + 8, endian)
                {
                    interfaces.push(u32::from(link_type));
                }
            }
            PCAPNG_BLOCK_EPB => {
                if block_len >= 32
                    && let (Some(iface_id), Some(cap_len_u32)) = (
                        read_u32(bytes, offset + 8, endian),
                        read_u32(bytes, offset + 20, endian),
                    )
                {
                    let cap_len = cap_len_u32 as usize;
                    let pkt_start = offset + 28;
                    let max_body_end = block_end - 4;
                    if let Some(pkt_end) = pkt_start.checked_add(cap_len)
                        && pkt_end <= max_body_end
                        && let Some(frame) = bytes.get(pkt_start..pkt_end)
                    {
                        let link_type = interfaces
                            .get(iface_id as usize)
                            .copied()
                            .unwrap_or(LINKTYPE_ETHERNET);
                        report.packet_count += 1;
                        dissect_link_frame(&mut report, link_type, frame, pkt_start);
                    }
                }
            }
            PCAPNG_BLOCK_SPB if block_len >= 16 => {
                let pkt_start = offset + 12;
                let pkt_end = block_end - 4;
                if let Some(frame) = bytes.get(pkt_start..pkt_end) {
                    let link_type = interfaces.first().copied().unwrap_or(LINKTYPE_ETHERNET);
                    report.packet_count += 1;
                    dissect_link_frame(&mut report, link_type, frame, pkt_start);
                }
            }
            _ => {}
        }

        offset = block_end;
    }

    Ok(report.finish())
}

fn dissect_link_frame(
    report: &mut ReportBuilder,
    link_type: u32,
    frame: &[u8],
    frame_offset: usize,
) {
    match link_type {
        LINKTYPE_ETHERNET => dissect_ethernet(report, frame, frame_offset),
        LINKTYPE_RAW => {
            if let Some(&first) = frame.first() {
                match first >> 4 {
                    4 => dissect_ipv4(report, frame, frame_offset),
                    6 => dissect_ipv6(report, frame, frame_offset),
                    _ => {}
                }
            }
        }
        LINKTYPE_NULL => {
            if let Some(payload) = frame.get(4..)
                && let Some(&first) = payload.first()
            {
                match first >> 4 {
                    4 => dissect_ipv4(report, payload, frame_offset + 4),
                    6 => dissect_ipv6(report, payload, frame_offset + 4),
                    _ => {}
                }
            }
        }
        LINKTYPE_LINUX_SLL => {
            if let Some(proto) = read_u16(frame, 14, Endian::Big)
                && let Some(payload) = frame.get(16..)
            {
                dissect_ethertype(report, proto, payload, frame_offset + 16);
            }
        }
        _ => {
            if frame.len() >= 14 {
                dissect_ethernet(report, frame, frame_offset);
            }
        }
    }
}

fn dissect_ethernet(report: &mut ReportBuilder, frame: &[u8], frame_offset: usize) {
    let Some(mut ethertype) = read_u16(frame, 12, Endian::Big) else {
        return;
    };
    report.note_protocol("ethernet");

    let mut pos = 14usize;
    let mut vlan_tags = 0usize;
    while (ethertype == 0x8100 || ethertype == 0x88a8) && vlan_tags < 2 {
        let Some(next_type) = read_u16(frame, pos + 2, Endian::Big) else {
            return;
        };
        ethertype = next_type;
        pos += 4;
        vlan_tags += 1;
    }

    if let Some(payload) = frame.get(pos..) {
        dissect_ethertype(report, ethertype, payload, frame_offset + pos);
    }
}

fn dissect_ethertype(
    report: &mut ReportBuilder,
    ethertype: u16,
    payload: &[u8],
    payload_offset: usize,
) {
    match ethertype {
        0x0800 => dissect_ipv4(report, payload, payload_offset),
        0x86dd => dissect_ipv6(report, payload, payload_offset),
        0x0806 => report.note_protocol("arp"),
        _ => {}
    }
}

fn dissect_ipv4(report: &mut ReportBuilder, packet: &[u8], packet_offset: usize) {
    let Some(&ver_ihl) = packet.first() else {
        return;
    };
    if (ver_ihl >> 4) != 4 {
        return;
    }
    let ihl = usize::from(ver_ihl & 0x0f) * 4;
    if ihl < 20 || ihl > packet.len() {
        return;
    }
    let Some(total_len_u16) = read_u16(packet, 2, Endian::Big) else {
        return;
    };
    let total_len = usize::from(total_len_u16);
    let end = if total_len >= ihl {
        packet.len().min(total_len)
    } else {
        packet.len()
    };
    let Some(&proto) = packet.get(9) else {
        return;
    };

    report.note_protocol("ipv4");

    if let Some(l4) = packet.get(ihl..end) {
        dissect_l4(report, proto, l4, packet_offset + ihl);
    }
}

fn dissect_ipv6(report: &mut ReportBuilder, packet: &[u8], packet_offset: usize) {
    let Some(&first) = packet.first() else {
        return;
    };
    if (first >> 4) != 6 || packet.len() < 40 {
        return;
    }
    let Some(payload_len_u16) = read_u16(packet, 4, Endian::Big) else {
        return;
    };
    let Some(mut next_hdr) = packet.get(6).copied() else {
        return;
    };

    report.note_protocol("ipv6");

    let end = packet.len().min(40 + usize::from(payload_len_u16));
    let mut pos = 40usize;
    let mut hops = 0usize;

    while hops < MAX_IPV6_EXT_HEADERS && pos < end {
        match next_hdr {
            0 | 43 | 60 => {
                // Hop-by-Hop, Routing, Destination Options
                let Some(nh) = packet.get(pos).copied() else {
                    return;
                };
                let Some(hdr_ext_len) = packet.get(pos + 1).copied() else {
                    return;
                };
                let step = (usize::from(hdr_ext_len) + 1) * 8;
                let Some(next_pos) = pos.checked_add(step) else {
                    return;
                };
                if next_pos > end {
                    return;
                }
                next_hdr = nh;
                pos = next_pos;
                hops += 1;
            }
            44 => {
                // Fragment header (fixed 8 bytes)
                let Some(nh) = packet.get(pos).copied() else {
                    return;
                };
                let Some(next_pos) = pos.checked_add(8) else {
                    return;
                };
                if next_pos > end {
                    return;
                }
                next_hdr = nh;
                pos = next_pos;
                hops += 1;
            }
            _ => break,
        }
    }

    if let Some(l4) = packet.get(pos..end) {
        dissect_l4(report, next_hdr, l4, packet_offset + pos);
    }
}

fn dissect_l4(report: &mut ReportBuilder, proto: u8, l4: &[u8], l4_offset: usize) {
    match proto {
        6 => dissect_tcp(report, l4, l4_offset),
        17 => dissect_udp(report, l4, l4_offset),
        1 => report.note_protocol("icmp"),
        58 => report.note_protocol("icmpv6"),
        _ => {}
    }
}

fn dissect_tcp(report: &mut ReportBuilder, seg: &[u8], seg_offset: usize) {
    let (Some(src_port), Some(dst_port), Some(&off_byte)) = (
        read_u16(seg, 0, Endian::Big),
        read_u16(seg, 2, Endian::Big),
        seg.get(12),
    ) else {
        return;
    };
    let data_offset = usize::from(off_byte >> 4) * 4;
    if data_offset < 20 || data_offset > seg.len() {
        return;
    }

    report.note_protocol("tcp");
    let payload = seg.get(data_offset..).unwrap_or(&[]);
    let payload_offset = seg_offset + data_offset;

    inspect_transport_payload(
        report,
        "tcp",
        src_port,
        dst_port,
        payload,
        payload_offset,
        seg_offset,
    );
}

fn dissect_udp(report: &mut ReportBuilder, datagram: &[u8], dgram_offset: usize) {
    let (Some(src_port), Some(dst_port)) = (
        read_u16(datagram, 0, Endian::Big),
        read_u16(datagram, 2, Endian::Big),
    ) else {
        return;
    };
    if datagram.len() < 8 {
        return;
    }

    report.note_protocol("udp");
    let payload = datagram.get(8..).unwrap_or(&[]);
    let payload_offset = dgram_offset + 8;

    inspect_transport_payload(
        report,
        "udp",
        src_port,
        dst_port,
        payload,
        payload_offset,
        dgram_offset,
    );
}

fn inspect_transport_payload(
    report: &mut ReportBuilder,
    transport: &str,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    payload_offset: usize,
    segment_offset: usize,
) {
    let has_port = |p: u16| src_port == p || dst_port == p;

    if has_port(23) {
        report.note_protocol("telnet");
        report.push_finding(
            format!("pcap:telnet:{src_port}:{dst_port}"),
            ProtocolFinding {
                id: format!("pcap-telnet-{segment_offset}"),
                title: "Cleartext Telnet Traffic Detected".to_string(),
                severity: "high".to_string(),
                cwe: "CWE-319".to_string(),
                summary: format!(
                    "Unencrypted Telnet traffic observed on {transport} ports {src_port} -> {dst_port}."
                ),
                offset: segment_offset,
            },
        );
    }

    if has_port(21) {
        report.note_protocol("ftp");
        let cred_hint = payload_has_ftp_creds(payload);
        let summary = if cred_hint {
            format!(
                "Unencrypted FTP credentials (USER/PASS) observed on {transport} ports {src_port} -> {dst_port}."
            )
        } else {
            format!(
                "Unencrypted FTP control traffic observed on {transport} ports {src_port} -> {dst_port}."
            )
        };
        report.push_finding(
            format!("pcap:ftp:{src_port}:{dst_port}:{cred_hint}"),
            ProtocolFinding {
                id: format!("pcap-ftp-{segment_offset}"),
                title: "Cleartext FTP Traffic Detected".to_string(),
                severity: "high".to_string(),
                cwe: "CWE-319".to_string(),
                summary,
                offset: segment_offset,
            },
        );
    }

    if has_port(1883) {
        report.note_protocol("mqtt");
        let has_connect_creds = payload_has_mqtt_connect_creds(payload);
        let severity = if has_connect_creds { "high" } else { "medium" };
        let summary = if has_connect_creds {
            format!(
                "Unencrypted MQTT CONNECT packet carrying credentials on {transport} ports {src_port} -> {dst_port}."
            )
        } else {
            format!(
                "Unencrypted MQTT traffic observed on {transport} port 1883 ({src_port} -> {dst_port})."
            )
        };
        report.push_finding(
            format!("pcap:mqtt:{src_port}:{dst_port}:{has_connect_creds}"),
            ProtocolFinding {
                id: format!("pcap-mqtt-{segment_offset}"),
                title: "Unencrypted MQTT Broker Traffic".to_string(),
                severity: severity.to_string(),
                cwe: "CWE-319".to_string(),
                summary,
                offset: segment_offset,
            },
        );
    }

    if has_port(53) {
        report.note_protocol("dns");
    }

    if has_port(502) {
        report.note_protocol("modbus_tcp");
    }

    if has_port(443) && payload.get(0..2) == Some(&[0x16, 0x03]) {
        report.note_protocol("tls");
        return;
    }

    if payload.is_empty() {
        return;
    }

    let inspect_len = payload.len().min(MAX_PAYLOAD_INSPECT_BYTES);
    let slice = payload.get(..inspect_len).unwrap_or(&[]);
    let text = String::from_utf8_lossy(slice);

    if has_port(80) || has_port(8080) || has_port(8000) || looks_like_http(&text) {
        report.note_protocol("http");
        inspect_http_auth_headers(report, &text, src_port, dst_port, payload_offset);
    }

    if let Some(secret_kind) = detect_embedded_secret(&text) {
        report.push_finding(
            format!("pcap:secret:{secret_kind}:{src_port}:{dst_port}"),
            ProtocolFinding {
                id: format!("pcap-secret-{payload_offset}"),
                title: format!("Cleartext Embedded Secret ({secret_kind})"),
                severity: "high".to_string(),
                cwe: "CWE-319".to_string(),
                summary: format!(
                    "Cleartext {secret_kind} observed in {transport} payload ({src_port} -> {dst_port})."
                ),
                offset: payload_offset,
            },
        );
    }
}

fn looks_like_http(text: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HEAD ", "OPTIONS ", "HTTP/1.",
    ];
    PREFIXES.iter().any(|p| text.starts_with(p))
}

fn inspect_http_auth_headers(
    report: &mut ReportBuilder,
    text: &str,
    src_port: u16,
    dst_port: u16,
    payload_offset: usize,
) {
    for line in text.lines().take(64) {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("authorization:") {
            let scheme = rest.split_whitespace().next().unwrap_or("");
            if scheme == "basic" {
                report.push_finding(
                    format!("pcap:http-basic:{src_port}:{dst_port}"),
                    ProtocolFinding {
                        id: format!("pcap-http-basic-{payload_offset}"),
                        title: "Cleartext HTTP Basic Authentication".to_string(),
                        severity: "high".to_string(),
                        cwe: "CWE-319".to_string(),
                        summary: format!(
                            "HTTP Authorization: Basic header transmitted in cleartext ({src_port} -> {dst_port})."
                        ),
                        offset: payload_offset,
                    },
                );
            } else if !scheme.is_empty() {
                report.push_finding(
                    format!("pcap:http-auth:{scheme}:{src_port}:{dst_port}"),
                    ProtocolFinding {
                        id: format!("pcap-http-auth-{payload_offset}"),
                        title: "Cleartext HTTP Authorization Header".to_string(),
                        severity: "high".to_string(),
                        cwe: "CWE-319".to_string(),
                        summary: format!(
                            "HTTP Authorization header (scheme '{scheme}') transmitted in cleartext ({src_port} -> {dst_port})."
                        ),
                        offset: payload_offset,
                    },
                );
            }
        }
    }
}

fn payload_has_ftp_creds(payload: &[u8]) -> bool {
    let slice = payload.get(..payload.len().min(512)).unwrap_or(&[]);
    let text = String::from_utf8_lossy(slice);
    text.lines().any(|l| {
        let up = l.trim_start().to_ascii_uppercase();
        up.starts_with("USER ") || up.starts_with("PASS ")
    })
}

fn payload_has_mqtt_connect_creds(payload: &[u8]) -> bool {
    // MQTT CONNECT control packet type = 0x10; variable header contains "MQTT" or "MQIsdp"
    // followed by protocol level (1 byte) and connect flags (1 byte: bit 7=username, bit 6=password).
    if payload.first().copied().map(|b| b & 0xF0) != Some(0x10) {
        return false;
    }
    // Skip remaining length varint (1..=4 bytes).
    let mut idx = 1usize;
    let mut steps = 0usize;
    while steps < 4 {
        let Some(&b) = payload.get(idx) else {
            return false;
        };
        idx += 1;
        steps += 1;
        if (b & 0x80) == 0 {
            break;
        }
    }
    let Some(proto_len) = read_u16(payload, idx, Endian::Big) else {
        return false;
    };
    let flags_idx = idx + 2 + usize::from(proto_len) + 1;
    payload
        .get(flags_idx)
        .is_some_and(|&flags| (flags & 0xC0) != 0)
}

fn detect_embedded_secret(text: &str) -> Option<&'static str> {
    if contains_prefixed_token(text, "AKIA", 16, |c| {
        c.is_ascii_uppercase() || c.is_ascii_digit()
    }) {
        return Some("AWS Access Key ID");
    }
    if contains_prefixed_token(text, "ghp_", 20, |c| c.is_ascii_alphanumeric())
        || contains_prefixed_token(text, "github_pat_", 20, |c| {
            c.is_ascii_alphanumeric() || c == '_'
        })
    {
        return Some("GitHub Personal Access Token");
    }
    if contains_prefixed_token(text, "sk_live_", 16, |c| c.is_ascii_alphanumeric())
        || contains_prefixed_token(text, "sk-", 20, |c| {
            c.is_ascii_alphanumeric() || c == '-' || c == '_'
        })
    {
        return Some("API Secret Key");
    }
    if contains_prefixed_token(text, "xoxb-", 10, |c| c.is_ascii_alphanumeric() || c == '-')
        || contains_prefixed_token(text, "xoxp-", 10, |c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Some("Slack API Token");
    }
    if text.contains("-----BEGIN PRIVATE KEY-----")
        || text.contains("-----BEGIN RSA PRIVATE KEY-----")
        || text.contains("-----BEGIN EC PRIVATE KEY-----")
        || text.contains("-----BEGIN OPENSSH PRIVATE KEY-----")
    {
        return Some("PEM Private Key");
    }
    if contains_jwt(text) {
        return Some("Cleartext JWT Token");
    }
    if contains_key_value_secret(text) {
        return Some("Cleartext Credential Parameter");
    }
    None
}

fn contains_prefixed_token(
    text: &str,
    prefix: &str,
    min_suffix_len: usize,
    is_valid: impl Fn(char) -> bool,
) -> bool {
    let mut search_from = 0usize;
    while let Some(slice) = text.get(search_from..) {
        let Some(pos) = slice.find(prefix) else {
            break;
        };
        let after_start = search_from + pos + prefix.len();
        if let Some(rest) = text.get(after_start..) {
            let count = rest.chars().take_while(|&c| is_valid(c)).count();
            if count >= min_suffix_len {
                return true;
            }
        }
        search_from = after_start;
    }
    false
}

fn is_jwt_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
}

/// Linear `O(N)` zero-allocation scan for a three-segment JWT starting with `"eyJ"`.
fn contains_jwt(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if !is_jwt_byte(bytes[i]) {
            i += 1;
            continue;
        }
        let run_start = i;
        while i < bytes.len() && is_jwt_byte(bytes[i]) {
            i += 1;
        }
        let Some(run) = text.get(run_start..i) else {
            continue;
        };
        if let Some(rel) = run.find("eyJ")
            && let Some(candidate) = run.get(rel..)
        {
            let mut parts = candidate.split('.');
            if let (Some(h), Some(p), Some(s), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
                && h.len() >= 10
                && p.len() >= 10
                && s.len() >= 10
            {
                return true;
            }
        }
    }
    false
}

fn contains_key_value_secret(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    const KEYS: &[&str] = &["password=", "passwd=", "api_key=", "apikey=", "secret="];
    for key in KEYS {
        let mut search_from = 0usize;
        while let Some(slice) = lower.get(search_from..) {
            let Some(pos) = slice.find(key) else {
                break;
            };
            let val_start = search_from + pos + key.len();
            if let Some(rest) = lower.get(val_start..) {
                let val_len = rest
                    .chars()
                    .take_while(|&c| {
                        !c.is_ascii_whitespace()
                            && c != '&'
                            && c != ';'
                            && c != '"'
                            && c != '\''
                            && c != ','
                    })
                    .count();
                if val_len >= 4 {
                    return true;
                }
            }
            search_from = val_start;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// BLE GATT dissector
// ---------------------------------------------------------------------------

struct BleGattEntry {
    handle: String,
    uuid: String,
    properties: Vec<String>,
    value: String,
    authenticated: Option<bool>,
    encrypted: Option<bool>,
    mitm: Option<bool>,
    bonding: Option<bool>,
    offset: usize,
}

struct ParsedBleGatt {
    entries: Vec<BleGattEntry>,
    global_mitm: Option<bool>,
    global_bonding: Option<bool>,
    truncated: bool,
}

fn dissect_ble_gatt(bytes: &[u8]) -> Result<ProtocolCaptureReport, ProtocolError> {
    let text = std::str::from_utf8(bytes).map_err(|_| {
        ProtocolError::Malformed("BLE GATT capture must be valid UTF-8".to_string())
    })?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(ProtocolError::Malformed(
            "empty BLE GATT capture".to_string(),
        ));
    }

    let mut report = ReportBuilder::new(CaptureFormat::BleGatt);
    report.note_protocol("ble_gatt");

    let parsed = if trimmed.starts_with('{') || trimmed.starts_with('[') {
        parse_ble_gatt_json(trimmed)?
    } else {
        parse_ble_gatt_lines(text)?
    };

    if parsed.truncated {
        report.truncated = true;
    }
    if parsed.entries.is_empty() {
        return Err(ProtocolError::Malformed(
            "BLE GATT capture contained no valid attribute entries".to_string(),
        ));
    }

    if parsed.global_mitm == Some(false) || parsed.global_bonding == Some(false) {
        report.push_finding(
            "ble:global:mitm-bonding".to_string(),
            ProtocolFinding {
                id: "ble-pairing-no-mitm-0".to_string(),
                title: "Missing BLE MITM Protection or Bonding".to_string(),
                severity: "medium".to_string(),
                cwe: "CWE-300".to_string(),
                summary: format!(
                    "BLE pairing metadata indicates weak link security (mitm={:?}, bonding={:?}).",
                    parsed.global_mitm, parsed.global_bonding
                ),
                offset: 0,
            },
        );
    }

    for entry in parsed.entries {
        report.packet_count += 1;
        analyze_ble_entry(
            &mut report,
            &entry,
            parsed.global_mitm,
            parsed.global_bonding,
        );
    }

    Ok(report.finish())
}

fn parse_ble_gatt_json(text: &str) -> Result<ParsedBleGatt, ProtocolError> {
    let val: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| ProtocolError::Malformed(format!("invalid BLE GATT JSON: {e}")))?;

    let mut global_mitm = None;
    let mut global_bonding = None;

    let items: &[serde_json::Value] = match &val {
        serde_json::Value::Array(arr) => arr.as_slice(),
        serde_json::Value::Object(obj) => {
            global_mitm = obj.get("mitm").and_then(serde_json::Value::as_bool);
            global_bonding = obj.get("bonding").and_then(serde_json::Value::as_bool);
            if let Some(pairing) = obj.get("pairing").and_then(serde_json::Value::as_object) {
                if global_mitm.is_none() {
                    global_mitm = pairing.get("mitm").and_then(serde_json::Value::as_bool);
                }
                if global_bonding.is_none() {
                    global_bonding = pairing.get("bonding").and_then(serde_json::Value::as_bool);
                }
            }
            obj.get("characteristics")
                .or_else(|| obj.get("attributes"))
                .or_else(|| obj.get("entries"))
                .or_else(|| obj.get("packets"))
                .and_then(serde_json::Value::as_array)
                .map(Vec::as_slice)
                .ok_or_else(|| {
                    ProtocolError::Malformed(
                        "BLE GATT JSON object missing characteristics/attributes array".to_string(),
                    )
                })?
        }
        _ => {
            return Err(ProtocolError::Malformed(
                "BLE GATT JSON must be an object or array".to_string(),
            ));
        }
    };

    let mut out = Vec::new();
    let mut truncated = false;

    for (idx, item) in items.iter().enumerate() {
        if out.len() >= MAX_PACKETS {
            truncated = true;
            break;
        }
        let Some(obj) = item.as_object() else {
            return Err(ProtocolError::Malformed(format!(
                "BLE GATT JSON entry {idx} is not an object"
            )));
        };

        let handle = match obj.get("handle") {
            Some(serde_json::Value::String(s)) => s.trim().to_string(),
            Some(serde_json::Value::Number(n)) => format!("0x{:04x}", n.as_u64().unwrap_or(0)),
            _ => format!("0x{idx:04x}"),
        };
        let uuid = obj
            .get("uuid")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ProtocolError::Malformed(format!("BLE GATT JSON entry {idx} missing 'uuid'"))
            })?
            .to_string();

        let mut properties = Vec::new();
        match obj.get("properties").or_else(|| obj.get("props")) {
            Some(serde_json::Value::Array(arr)) => {
                for p in arr {
                    if let Some(s) = p.as_str() {
                        properties.extend(split_ble_props(s));
                    }
                }
            }
            Some(serde_json::Value::String(s)) => {
                properties.extend(split_ble_props(s));
            }
            _ => {}
        }
        if let Some(perms) = obj.get("permissions").or_else(|| obj.get("flags")) {
            match perms {
                serde_json::Value::Array(arr) => {
                    for p in arr {
                        if let Some(s) = p.as_str() {
                            properties.extend(split_ble_props(s));
                        }
                    }
                }
                serde_json::Value::String(s) => {
                    properties.extend(split_ble_props(s));
                }
                _ => {}
            }
        }

        let value = obj
            .get("value")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();

        let authenticated = obj
            .get("authenticated")
            .and_then(serde_json::Value::as_bool);
        let encrypted = obj.get("encrypted").and_then(serde_json::Value::as_bool);
        let mitm = obj.get("mitm").and_then(serde_json::Value::as_bool);
        let bonding = obj.get("bonding").and_then(serde_json::Value::as_bool);

        out.push(BleGattEntry {
            handle,
            uuid,
            properties,
            value,
            authenticated,
            encrypted,
            mitm,
            bonding,
            offset: idx,
        });
    }

    Ok(ParsedBleGatt {
        entries: out,
        global_mitm,
        global_bonding,
        truncated,
    })
}

fn parse_ble_gatt_lines(text: &str) -> Result<ParsedBleGatt, ProtocolError> {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut line_offset = 0usize;

    for raw_line in text.split_inclusive('\n') {
        let offset = line_offset;
        line_offset += raw_line.len();
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        if out.len() >= MAX_PACKETS {
            truncated = true;
            break;
        }

        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 3 {
            return Err(ProtocolError::Malformed(format!(
                "BLE GATT line at offset {offset} requires at least 'handle uuid properties'"
            )));
        }

        let handle = tokens[0];
        let uuid = tokens[1];
        if !looks_like_ble_handle(handle) || !looks_like_ble_uuid(uuid) {
            return Err(ProtocolError::Malformed(format!(
                "invalid BLE GATT handle/uuid at offset {offset}"
            )));
        }

        let mut properties = split_ble_props(tokens[2]);
        let mut value_parts = Vec::new();
        let mut mitm = None;
        let mut bonding = None;
        let mut authenticated = None;
        let mut encrypted = None;

        for &tok in tokens.get(3..).unwrap_or(&[]) {
            let lower = tok.to_ascii_lowercase();
            if let Some(v) = lower.strip_prefix("mitm=") {
                mitm = parse_bool_flag(v);
            } else if let Some(v) = lower.strip_prefix("bonding=") {
                bonding = parse_bool_flag(v);
            } else if let Some(v) = lower.strip_prefix("auth=") {
                authenticated = parse_bool_flag(v);
            } else if let Some(v) = lower.strip_prefix("encrypted=") {
                encrypted = parse_bool_flag(v);
            } else if lower == "no_mitm" || lower == "no_bonding" || lower == "just_works" {
                properties.push(lower);
            } else {
                value_parts.push(tok);
            }
        }

        out.push(BleGattEntry {
            handle: handle.to_string(),
            uuid: uuid.to_string(),
            properties,
            value: value_parts.join(" "),
            authenticated,
            encrypted,
            mitm,
            bonding,
            offset,
        });
    }

    Ok(ParsedBleGatt {
        entries: out,
        global_mitm: None,
        global_bonding: None,
        truncated,
    })
}

fn split_ble_props(raw: &str) -> Vec<String> {
    raw.split([',', '|', ';', '+'])
        .map(|s| s.trim().to_ascii_lowercase().replace('-', "_"))
        .filter(|s| !s.is_empty())
        .collect()
}

fn looks_like_ble_handle(raw: &str) -> bool {
    let stripped = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    !stripped.is_empty() && stripped.len() <= 8 && stripped.chars().all(|c| c.is_ascii_hexdigit())
}

fn looks_like_ble_uuid(raw: &str) -> bool {
    let stripped = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    stripped.len() >= 4
        && stripped.len() <= 36
        && stripped.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
}

fn parse_bool_flag(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    }
}

fn analyze_ble_entry(
    report: &mut ReportBuilder,
    entry: &BleGattEntry,
    global_mitm: Option<bool>,
    global_bonding: Option<bool>,
) {
    let has_prop = |needle: &str| entry.properties.iter().any(|p| p == needle);
    let has_write_no_resp = has_prop("write_without_response")
        || has_prop("write_no_resp")
        || has_prop("write_cmd")
        || has_prop("write_no_response");
    let has_write = has_write_no_resp || has_prop("write") || has_prop("write_req");

    let is_authenticated = entry.authenticated == Some(true)
        || has_prop("authenticated")
        || has_prop("auth_write")
        || has_prop("authenticated_signed_writes")
        || has_prop("signed_write");
    let is_encrypted =
        entry.encrypted == Some(true) || has_prop("encrypted") || has_prop("enc_write");
    let has_mitm = entry.mitm.or(global_mitm) == Some(true) || has_prop("mitm");
    let has_bonding = entry.bonding.or(global_bonding) == Some(true) || has_prop("bonding");

    let explicit_no_mitm = entry.mitm == Some(false)
        || has_prop("no_mitm")
        || has_prop("just_works")
        || has_prop("sec_level_1");
    let explicit_no_bonding =
        entry.bonding == Some(false) || has_prop("no_bonding") || has_prop("unbonded");

    if has_write && !is_authenticated && !is_encrypted {
        let title = if has_write_no_resp {
            "Unauthenticated BLE GATT Write-Without-Response Characteristic"
        } else {
            "Unauthenticated BLE GATT Write Characteristic"
        };
        report.push_finding(
            format!("ble:unauth-write:{}:{}", entry.handle, entry.uuid),
            ProtocolFinding {
                id: format!("ble-unauth-write-{}", entry.offset),
                title: title.to_string(),
                severity: "high".to_string(),
                cwe: "CWE-306".to_string(),
                summary: format!(
                    "Characteristic handle {} (UUID {}) permits unauthenticated writes (properties: {}).",
                    entry.handle,
                    entry.uuid,
                    entry.properties.join(", ")
                ),
                offset: entry.offset,
            },
        );
    }

    if !is_encrypted
        && !entry.value.is_empty()
        && let Some(indicator) = detect_ble_sensitive_value(&entry.value)
    {
        report.push_finding(
            format!("ble:cleartext:{}:{}", entry.handle, entry.uuid),
            ProtocolFinding {
                id: format!("ble-cleartext-{}", entry.offset),
                title: "Cleartext Sensitive BLE GATT Characteristic Value".to_string(),
                severity: "high".to_string(),
                cwe: "CWE-319".to_string(),
                summary: format!(
                    "Characteristic handle {} (UUID {}) exposes cleartext sensitive data ({indicator}).",
                    entry.handle, entry.uuid
                ),
                offset: entry.offset,
            },
        );
    }

    if explicit_no_mitm
        || explicit_no_bonding
        || (has_write && !has_mitm && !has_bonding && !is_authenticated)
    {
        report.push_finding(
            format!("ble:no-mitm-bond:{}:{}", entry.handle, entry.uuid),
            ProtocolFinding {
                id: format!("ble-no-mitm-{}", entry.offset),
                title: "Missing BLE MITM Protection or Bonding".to_string(),
                severity: "medium".to_string(),
                cwe: "CWE-300".to_string(),
                summary: format!(
                    "Characteristic handle {} (UUID {}) lacks MITM protection or bonding flags.",
                    entry.handle, entry.uuid
                ),
                offset: entry.offset,
            },
        );
    }
}

fn utf8_prefix_up_to(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or("")
}

fn detect_ble_sensitive_value(raw_value: &str) -> Option<&'static str> {
    let bounded_text = utf8_prefix_up_to(raw_value, MAX_PAYLOAD_INSPECT_BYTES);
    if let Some(hit) = scan_ble_text_for_sensitive(bounded_text) {
        return Some(hit);
    }
    let bounded_hex = utf8_prefix_up_to(raw_value, MAX_PAYLOAD_INSPECT_BYTES.saturating_mul(2));
    if let Some(decoded) = try_decode_hex_ascii(bounded_hex)
        && let Some(hit) =
            scan_ble_text_for_sensitive(utf8_prefix_up_to(&decoded, MAX_PAYLOAD_INSPECT_BYTES))
    {
        return Some(hit);
    }
    None
}

fn scan_ble_text_for_sensitive(text: &str) -> Option<&'static str> {
    if let Some(secret_kind) = detect_embedded_secret(text) {
        return Some(secret_kind);
    }
    let lower = text.to_ascii_lowercase();
    const KEYWORDS: &[(&str, &str)] = &[
        ("password", "password material"),
        ("passwd", "password material"),
        ("secret", "secret value"),
        ("token", "authentication token"),
        ("psk", "pre-shared key"),
        ("wifi", "Wi-Fi credential"),
        ("ssid", "Wi-Fi SSID/credential"),
        ("pin:", "PIN code"),
        ("pin=", "PIN code"),
        ("bearer ", "Bearer token"),
        ("apikey", "API key"),
        ("api_key", "API key"),
    ];
    for &(needle, label) in KEYWORDS {
        if lower.contains(needle) {
            return Some(label);
        }
    }
    None
}

fn try_decode_hex_ascii(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim())
        .chars()
        .filter(|&c| c != ':' && c != ' ' && c != '-')
        .collect();
    if cleaned.len() < 4 || !cleaned.len().is_multiple_of(2) {
        return None;
    }
    let bytes = decode_hex_bytes(&cleaned)?;
    String::from_utf8(bytes).ok()
}

fn decode_hex_bytes(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let raw = hex.as_bytes();
    let mut out = Vec::with_capacity(raw.len() / 2);
    let mut i = 0usize;
    while i < raw.len() {
        let hi = hex_nibble(*raw.get(i)?)?;
        let lo = hex_nibble(*raw.get(i + 1)?)?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// CAN bus (candump text + Linux 16-byte struct can_frame) dissector
// ---------------------------------------------------------------------------

fn dissect_can_bus(bytes: &[u8]) -> Result<ProtocolCaptureReport, ProtocolError> {
    if bytes.is_empty() {
        return Err(ProtocolError::Malformed(
            "empty CAN bus capture".to_string(),
        ));
    }

    if let Ok(text) = std::str::from_utf8(bytes)
        && looks_like_candump_text(text)
    {
        return dissect_candump_text(text);
    }

    dissect_raw_can_frames(bytes)
}

fn looks_like_candump_text(text: &str) -> bool {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .take(4)
        .any(|l| l.contains('#') || (l.contains('[') && l.contains(']')))
}

fn dissect_candump_text(text: &str) -> Result<ProtocolCaptureReport, ProtocolError> {
    let mut report = ReportBuilder::new(CaptureFormat::CanBus);
    report.note_protocol("can");

    let mut line_offset = 0usize;
    for raw_line in text.split_inclusive('\n') {
        let offset = line_offset;
        line_offset += raw_line.len();
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if report.packet_count >= MAX_PACKETS {
            report.truncated = true;
            break;
        }

        let (can_id, is_fd, data) = parse_candump_line(line, offset)?;
        if is_fd {
            report.note_protocol("can_fd");
        }
        report.packet_count += 1;
        inspect_can_uds(&mut report, can_id, &data, offset);
    }

    if report.packet_count == 0 {
        return Err(ProtocolError::Malformed(
            "candump text contained no valid CAN frames".to_string(),
        ));
    }

    Ok(report.finish())
}

fn parse_candump_line(line: &str, offset: usize) -> Result<(u32, bool, Vec<u8>), ProtocolError> {
    let tokens: Vec<&str> = line.split_whitespace().collect();

    // Standard candump compact syntax: `[timestamp] [iface] <ID>#<HEX>` or `<ID>##<FLAGS><HEX>`
    if let Some(&frame_tok) = tokens.iter().find(|t| t.contains('#')) {
        let (id_str, is_fd, data_hex) = if let Some((id_part, fd_rest)) = frame_tok.split_once("##")
        {
            // CAN-FD: first hex char after `##` is the flags nibble, followed by payload hex.
            let mut chars = fd_rest.chars();
            let Some(flag_char) = chars.next() else {
                return Err(ProtocolError::Malformed(format!(
                    "CAN-FD frame missing flags nibble at offset {offset}"
                )));
            };
            if !flag_char.is_ascii_hexdigit() {
                return Err(ProtocolError::Malformed(format!(
                    "invalid CAN-FD flags nibble at offset {offset}"
                )));
            }
            (id_part, true, chars.as_str())
        } else if let Some((id_part, data_part)) = frame_tok.split_once('#') {
            (id_part, false, data_part)
        } else {
            return Err(ProtocolError::Malformed(format!(
                "invalid candump frame token at offset {offset}"
            )));
        };

        let can_id = u32::from_str_radix(id_str, 16).map_err(|_| {
            ProtocolError::Malformed(format!("invalid CAN ID '{id_str}' at offset {offset}"))
        })?;
        if can_id > 0x1FFF_FFFF {
            return Err(ProtocolError::Malformed(format!(
                "CAN ID 0x{can_id:X} exceeds 29-bit extended limit at offset {offset}"
            )));
        }
        if can_id > 0x1FFF_FFFF {
            return Err(ProtocolError::Malformed(format!(
                "CAN ID {can_id:#x} exceeds 29-bit maximum at offset {offset}"
            )));
        }

        // Ignore trailing `R` (RTR) marker when data is empty.
        let cleaned_hex = if data_hex.eq_ignore_ascii_case("R") {
            ""
        } else {
            data_hex
        };
        let data = decode_hex_bytes(cleaned_hex).ok_or_else(|| {
            ProtocolError::Malformed(format!("invalid CAN payload hex at offset {offset}"))
        })?;

        let max_dlc = if is_fd { 64 } else { 8 };
        if data.len() > max_dlc {
            return Err(ProtocolError::Malformed(format!(
                "CAN frame DLC {} exceeds maximum {max_dlc} at offset {offset}",
                data.len()
            )));
        }

        return Ok((can_id, is_fd, data));
    }

    // Human-readable bracket syntax: `can0 7E0 [8] 02 27 01 00 00 00 00 00`
    if let Some(bracket_idx) = tokens
        .iter()
        .position(|t| t.starts_with('[') && t.ends_with(']'))
    {
        if bracket_idx == 0 {
            return Err(ProtocolError::Malformed(format!(
                "missing CAN ID before DLC bracket at offset {offset}"
            )));
        }
        let id_str = tokens[bracket_idx - 1];
        let can_id = u32::from_str_radix(id_str, 16).map_err(|_| {
            ProtocolError::Malformed(format!("invalid CAN ID '{id_str}' at offset {offset}"))
        })?;
        if can_id > 0x1FFF_FFFF {
            return Err(ProtocolError::Malformed(format!(
                "CAN ID 0x{can_id:X} exceeds 29-bit extended limit at offset {offset}"
            )));
        }
        let bracket_tok = tokens[bracket_idx];
        let dlc_str = bracket_tok
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or("");
        let dlc: usize = dlc_str.parse().map_err(|_| {
            ProtocolError::Malformed(format!("invalid CAN DLC '[{dlc_str}]' at offset {offset}"))
        })?;
        let is_fd =
            tokens.iter().any(|t| t.eq_ignore_ascii_case("FD")) || bracket_tok.starts_with("[0");
        let max_dlc = if is_fd { 64 } else { 8 };
        if dlc > max_dlc {
            return Err(ProtocolError::Malformed(format!(
                "CAN frame DLC {dlc} exceeds maximum {max_dlc} at offset {offset}"
            )));
        }
        let mut data = Vec::with_capacity(dlc);
        for &byte_tok in tokens.get(bracket_idx + 1..).unwrap_or(&[]) {
            if data.len() >= dlc {
                break;
            }
            let b = u8::from_str_radix(byte_tok, 16).map_err(|_| {
                ProtocolError::Malformed(format!(
                    "invalid CAN byte '{byte_tok}' at offset {offset}"
                ))
            })?;
            data.push(b);
        }
        if data.len() != dlc {
            return Err(ProtocolError::Malformed(format!(
                "CAN frame byte count {} does not match DLC {dlc} at offset {offset}",
                data.len()
            )));
        }
        return Ok((can_id, is_fd, data));
    }

    Err(ProtocolError::Malformed(format!(
        "unrecognized candump line at offset {offset}"
    )))
}

fn dissect_raw_can_frames(bytes: &[u8]) -> Result<ProtocolCaptureReport, ProtocolError> {
    if bytes.len() < 16 {
        return Err(ProtocolError::Malformed(
            "raw CAN capture shorter than 16-byte Linux can_frame record".to_string(),
        ));
    }

    let mut report = ReportBuilder::new(CaptureFormat::CanBus);
    report.note_protocol("can");

    let mut offset = 0usize;
    while offset < bytes.len() {
        if report.packet_count >= MAX_PACKETS {
            report.truncated = true;
            break;
        }
        let Some(frame_end) = offset.checked_add(16) else {
            report.truncated = true;
            break;
        };
        if frame_end > bytes.len() {
            report.truncated = true;
            break;
        }

        let Some(raw_id) = read_u32(bytes, offset, Endian::Little) else {
            report.truncated = true;
            break;
        };
        let can_id = raw_id & 0x1FFF_FFFF;
        let Some(&dlc_u8) = bytes.get(offset + 4) else {
            report.truncated = true;
            break;
        };
        let dlc = usize::from(dlc_u8);
        if dlc > 8 {
            return Err(ProtocolError::Malformed(format!(
                "raw Linux can_frame DLC {dlc} exceeds maximum 8 at offset {offset}"
            )));
        }

        let Some(data) = bytes.get(offset + 8..offset + 8 + dlc) else {
            report.truncated = true;
            break;
        };

        report.packet_count += 1;
        inspect_can_uds(&mut report, can_id, data, offset);
        offset = frame_end;
    }

    Ok(report.finish())
}

fn inspect_can_uds(report: &mut ReportBuilder, can_id: u32, data: &[u8], offset: usize) {
    let Some((sid, sub_byte)) = extract_isotp_uds_sid(data) else {
        return;
    };

    let (title, severity, cwe, desc) = match sid {
        0x27 => (
            "UDS SecurityAccess Diagnostic Service (0x27)",
            "high",
            "CWE-287",
            format!(
                "UDS SecurityAccess (SID 0x27, sub-function {sub_byte:#04x}) observed on CAN ID {can_id:#05x}."
            ),
        ),
        0x2E => (
            "UDS WriteDataByIdentifier Diagnostic Service (0x2E)",
            "high",
            "CWE-285",
            format!("UDS WriteDataByIdentifier (SID 0x2E) observed on CAN ID {can_id:#05x}."),
        ),
        0x11 => (
            "UDS ECUReset Diagnostic Service (0x11)",
            "high",
            "CWE-284",
            format!(
                "UDS ECUReset (SID 0x11, reset type {sub_byte:#04x}) observed on CAN ID {can_id:#05x}."
            ),
        ),
        0x34 => (
            "UDS RequestDownload Firmware Transfer Service (0x34)",
            "critical",
            "CWE-494",
            format!("UDS RequestDownload (SID 0x34) observed on CAN ID {can_id:#05x}."),
        ),
        _ => return,
    };

    report.note_protocol("iso_tp");
    report.note_protocol("uds");
    report.push_finding(
        format!("can:uds:{can_id:#x}:{sid:#x}:{offset}"),
        ProtocolFinding {
            id: format!("can-uds-{sid:02x}-{offset}"),
            title: title.to_string(),
            severity: severity.to_string(),
            cwe: cwe.to_string(),
            summary: desc,
            offset,
        },
    );
}

fn extract_isotp_uds_sid(data: &[u8]) -> Option<(u8, u8)> {
    let &pci = data.first()?;
    let frame_type = pci >> 4;
    match frame_type {
        // ISO-TP Single Frame
        0x0 => {
            let sf_len = usize::from(pci & 0x0F);
            if sf_len == 0 {
                // CAN-FD Single Frame escape: byte 1 is extended SF_DL, byte 2 is SID.
                let ext_len = usize::from(*data.get(1)?);
                if ext_len >= 1 && ext_len <= data.len().saturating_sub(2) {
                    let sid = *data.get(2)?;
                    let sub = data.get(3).copied().unwrap_or(0);
                    Some((sid, sub))
                } else {
                    None
                }
            } else if sf_len <= data.len().saturating_sub(1) {
                let sid = *data.get(1)?;
                let sub = data.get(2).copied().unwrap_or(0);
                Some((sid, sub))
            } else {
                None
            }
        }
        // ISO-TP First Frame
        0x1 => {
            if pci == 0x10 && data.get(1).copied() == Some(0x00) {
                // 32-bit FF_DL: bytes 2..6 are length, byte 6 is SID.
                let sid = *data.get(6)?;
                let sub = data.get(7).copied().unwrap_or(0);
                Some((sid, sub))
            } else {
                let sid = *data.get(2)?;
                let sub = data.get(3).copied().unwrap_or(0);
                Some((sid, sub))
            }
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Modbus/TCP dissector
// ---------------------------------------------------------------------------

fn dissect_modbus_tcp(bytes: &[u8]) -> Result<ProtocolCaptureReport, ProtocolError> {
    if bytes.len() < 8 {
        return Err(ProtocolError::Malformed(
            "Modbus/TCP capture shorter than 8-byte minimum ADU".to_string(),
        ));
    }

    let mut report = ReportBuilder::new(CaptureFormat::ModbusTcp);
    report.note_protocol("modbus_tcp");

    let mut offset = 0usize;
    while offset < bytes.len() {
        if report.packet_count >= MAX_PACKETS {
            report.truncated = true;
            break;
        }
        let remaining = bytes.len().saturating_sub(offset);
        if remaining < 8 {
            if report.packet_count == 0 {
                return Err(ProtocolError::Malformed(format!(
                    "truncated Modbus/TCP MBAP header at offset {offset}"
                )));
            }
            report.truncated = true;
            break;
        }

        let (Some(tx_id), Some(protocol_id), Some(mbap_len_u16), Some(&unit_id)) = (
            read_u16(bytes, offset, Endian::Big),
            read_u16(bytes, offset + 2, Endian::Big),
            read_u16(bytes, offset + 4, Endian::Big),
            bytes.get(offset + 6),
        ) else {
            report.truncated = true;
            break;
        };

        if protocol_id != 0 {
            return Err(ProtocolError::Malformed(format!(
                "invalid Modbus/TCP protocol_id {protocol_id:#06x} (expected 0x0000) at offset {offset}"
            )));
        }

        let mbap_len = usize::from(mbap_len_u16);
        // Modbus/TCP MBAP length covers unit_id (1 byte) + PDU (1..=253 bytes).
        if !(2..=254).contains(&mbap_len) {
            return Err(ProtocolError::Malformed(format!(
                "Modbus/TCP MBAP length {mbap_len} out of bounds (2..=254) at offset {offset}"
            )));
        }

        let Some(adu_end) = offset.checked_add(6).and_then(|v| v.checked_add(mbap_len)) else {
            report.truncated = true;
            break;
        };
        if adu_end > bytes.len() {
            if report.packet_count == 0 {
                return Err(ProtocolError::Malformed(format!(
                    "truncated Modbus/TCP PDU at offset {offset}: expected {} bytes, got {remaining}",
                    6 + mbap_len
                )));
            }
            report.truncated = true;
            break;
        }

        let Some(&fc) = bytes.get(offset + 7) else {
            report.truncated = true;
            break;
        };
        let pdu_data = bytes.get(offset + 8..adu_end).unwrap_or(&[]);

        report.packet_count += 1;
        inspect_modbus_pdu(&mut report, tx_id, unit_id, fc, pdu_data, offset);

        offset = adu_end;
    }

    Ok(report.finish())
}

fn inspect_modbus_pdu(
    report: &mut ReportBuilder,
    tx_id: u16,
    unit_id: u8,
    fc: u8,
    pdu_data: &[u8],
    offset: usize,
) {
    let addr = read_u16(pdu_data, 0, Endian::Big);
    let target_desc = match addr {
        Some(a) => format!("address/subfunction {a:#06x}"),
        None => "no target address".to_string(),
    };

    let (title, severity, cwe, desc) = match fc {
        0x05 => (
            "Unauthenticated Modbus Write Single Coil (FC 0x05)",
            "high",
            "CWE-306",
            format!(
                "Modbus/TCP tx={tx_id} unit={unit_id} performs state-changing Write Single Coil ({target_desc}) without authentication."
            ),
        ),
        0x06 => (
            "Unauthenticated Modbus Write Single Register (FC 0x06)",
            "high",
            "CWE-306",
            format!(
                "Modbus/TCP tx={tx_id} unit={unit_id} performs state-changing Write Single Register ({target_desc}) without authentication."
            ),
        ),
        0x0F => (
            "Unauthenticated Modbus Write Multiple Coils (FC 0x0F)",
            "high",
            "CWE-306",
            format!(
                "Modbus/TCP tx={tx_id} unit={unit_id} performs state-changing Write Multiple Coils ({target_desc}) without authentication."
            ),
        ),
        0x10 => (
            "Unauthenticated Modbus Write Multiple Registers (FC 0x10)",
            "high",
            "CWE-306",
            format!(
                "Modbus/TCP tx={tx_id} unit={unit_id} performs state-changing Write Multiple Registers ({target_desc}) without authentication."
            ),
        ),
        0x08 => (
            "Unauthenticated Modbus Diagnostics Request (FC 0x08)",
            "medium",
            "CWE-306",
            format!(
                "Modbus/TCP tx={tx_id} unit={unit_id} invokes Diagnostics FC 0x08 ({target_desc}) without authentication."
            ),
        ),
        _ => return,
    };

    report.push_finding(
        format!("modbus:{unit_id}:{fc:#x}:{offset}"),
        ProtocolFinding {
            id: format!("modbus-fc-{fc:02x}-{offset}"),
            title: title.to_string(),
            severity: severity.to_string(),
            cwe: cwe.to_string(),
            summary: desc,
            offset,
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_eth_ipv4_tcp_frame(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        // Ethernet header (14 bytes): dst MAC, src MAC, EtherType IPv4 (0x0800)
        frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());

        // IPv4 header (20 bytes)
        let ip_total_len = (20 + 20 + payload.len()) as u16;
        frame.push(0x45); // version=4, ihl=5
        frame.push(0x00);
        frame.extend_from_slice(&ip_total_len.to_be_bytes());
        frame.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]);
        frame.push(64); // TTL
        frame.push(6); // TCP
        frame.extend_from_slice(&[0x00, 0x00]); // checksum
        frame.extend_from_slice(&[192, 168, 1, 10]);
        frame.extend_from_slice(&[192, 168, 1, 20]);

        // TCP header (20 bytes)
        frame.extend_from_slice(&src_port.to_be_bytes());
        frame.extend_from_slice(&dst_port.to_be_bytes());
        frame.extend_from_slice(&1u32.to_be_bytes()); // seq
        frame.extend_from_slice(&0u32.to_be_bytes()); // ack
        frame.push(0x50); // data offset = 5 (20 bytes)
        frame.push(0x18); // PSH + ACK
        frame.extend_from_slice(&4096u16.to_be_bytes());
        frame.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);

        frame.extend_from_slice(payload);
        frame
    }

    fn build_eth_ipv6_udp_frame(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0x00; 12]);
        frame.extend_from_slice(&0x86ddu16.to_be_bytes());

        let udp_len = (8 + payload.len()) as u16;
        // IPv6 header (40 bytes)
        frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
        frame.extend_from_slice(&udp_len.to_be_bytes());
        frame.push(17); // UDP
        frame.push(64);
        frame.extend_from_slice(&[0; 16]);
        frame.extend_from_slice(&[0; 16]);

        // UDP header (8 bytes)
        frame.extend_from_slice(&src_port.to_be_bytes());
        frame.extend_from_slice(&dst_port.to_be_bytes());
        frame.extend_from_slice(&udp_len.to_be_bytes());
        frame.extend_from_slice(&[0x00, 0x00]);
        frame.extend_from_slice(payload);
        frame
    }

    fn build_classic_pcap(frames: &[Vec<u8>], big_endian: bool) -> Vec<u8> {
        let mut buf = Vec::new();
        if big_endian {
            buf.extend_from_slice(&PCAP_MAGIC_BE_USEC);
            buf.extend_from_slice(&2u16.to_be_bytes());
            buf.extend_from_slice(&4u16.to_be_bytes());
            buf.extend_from_slice(&0u32.to_be_bytes());
            buf.extend_from_slice(&0u32.to_be_bytes());
            buf.extend_from_slice(&65535u32.to_be_bytes());
            buf.extend_from_slice(&LINKTYPE_ETHERNET.to_be_bytes());
        } else {
            buf.extend_from_slice(&PCAP_MAGIC_LE_USEC);
            buf.extend_from_slice(&2u16.to_le_bytes());
            buf.extend_from_slice(&4u16.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&65535u32.to_le_bytes());
            buf.extend_from_slice(&LINKTYPE_ETHERNET.to_le_bytes());
        }

        for frame in frames {
            let len = frame.len() as u32;
            if big_endian {
                buf.extend_from_slice(&1_700_000_000u32.to_be_bytes());
                buf.extend_from_slice(&0u32.to_be_bytes());
                buf.extend_from_slice(&len.to_be_bytes());
                buf.extend_from_slice(&len.to_be_bytes());
            } else {
                buf.extend_from_slice(&1_700_000_000u32.to_le_bytes());
                buf.extend_from_slice(&0u32.to_le_bytes());
                buf.extend_from_slice(&len.to_le_bytes());
                buf.extend_from_slice(&len.to_le_bytes());
            }
            buf.extend_from_slice(frame);
        }
        buf
    }

    fn build_pcapng(frames: &[Vec<u8>]) -> Vec<u8> {
        let mut buf = Vec::new();
        // SHB (28 bytes, LE)
        buf.extend_from_slice(&PCAPNG_SHB_TYPE);
        buf.extend_from_slice(&28u32.to_le_bytes());
        buf.extend_from_slice(&PCAPNG_BOM_LE);
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&(-1i64).to_le_bytes());
        buf.extend_from_slice(&28u32.to_le_bytes());

        // IDB (20 bytes, Ethernet)
        buf.extend_from_slice(&PCAPNG_BLOCK_IDB.to_le_bytes());
        buf.extend_from_slice(&20u32.to_le_bytes());
        buf.extend_from_slice(&(LINKTYPE_ETHERNET as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&65535u32.to_le_bytes());
        buf.extend_from_slice(&20u32.to_le_bytes());

        // EPB per frame
        for frame in frames {
            let padded_len = (frame.len() + 3) & !3;
            let block_len = (32 + padded_len) as u32;
            buf.extend_from_slice(&PCAPNG_BLOCK_EPB.to_le_bytes());
            buf.extend_from_slice(&block_len.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes()); // interface_id
            buf.extend_from_slice(&0u32.to_le_bytes()); // ts_high
            buf.extend_from_slice(&0u32.to_le_bytes()); // ts_low
            buf.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            buf.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            buf.extend_from_slice(frame);
            buf.resize(buf.len() + (padded_len - frame.len()), 0);
            buf.extend_from_slice(&block_len.to_le_bytes());
        }
        buf
    }

    #[test]
    fn pcap_classic_detects_cleartext_http_telnet_ftp_mqtt_and_secrets()
    -> Result<(), Box<dyn std::error::Error>> {
        let http = build_eth_ipv4_tcp_frame(
            51234,
            80,
            b"GET /admin HTTP/1.1\r\nHost: lab.local\r\nAuthorization: Basic YWRtaW46c2VjcmV0\r\n\r\n",
        );
        let telnet = build_eth_ipv4_tcp_frame(51235, 23, b"login: root\r\n");
        let ftp = build_eth_ipv4_tcp_frame(51236, 21, b"PASS hunter2\r\n");
        let mqtt = build_eth_ipv4_tcp_frame(
            51237,
            1883,
            &[
                0x10, 0x0c, 0x00, 0x04, b'M', b'Q', b'T', b'T', 0x04, 0xc2, 0x00, 0x3c,
            ],
        );
        let secret = build_eth_ipv6_udp_frame(40000, 9000, b"aws=AKIAIOSFODNN7EXAMPLE1");

        let pcap = build_classic_pcap(&[http, telnet, ftp, mqtt, secret], false);
        let report = dissect_capture(CaptureFormat::Pcap, &pcap)?;

        assert_eq!(report.format, CaptureFormat::Pcap);
        assert_eq!(report.packet_count, 5);
        assert!(!report.truncated);
        assert!(report.protocols_seen.contains(&"ethernet".to_string()));
        assert!(report.protocols_seen.contains(&"ipv4".to_string()));
        assert!(report.protocols_seen.contains(&"ipv6".to_string()));
        assert!(report.protocols_seen.contains(&"tcp".to_string()));
        assert!(report.protocols_seen.contains(&"udp".to_string()));
        assert!(report.protocols_seen.contains(&"http".to_string()));
        assert!(report.protocols_seen.contains(&"telnet".to_string()));
        assert!(report.protocols_seen.contains(&"ftp".to_string()));
        assert!(report.protocols_seen.contains(&"mqtt".to_string()));

        assert!(report.findings.iter().any(|f| f.title.contains("Basic")));
        assert!(report.findings.iter().any(|f| f.title.contains("Telnet")));
        assert!(report.findings.iter().any(|f| f.title.contains("FTP")));
        assert!(report.findings.iter().any(|f| f.title.contains("MQTT")));
        assert!(report.findings.iter().any(|f| f.title.contains("AWS")));

        // Nanosecond PCAP magic should also parse cleanly.
        let mut nsec_pcap = pcap;
        nsec_pcap[0..4].copy_from_slice(&PCAP_MAGIC_LE_NSEC);
        let nsec_report = dissect_capture(CaptureFormat::Pcap, &nsec_pcap)?;
        assert_eq!(nsec_report.packet_count, 5);
        Ok(())
    }

    #[test]
    fn pcapng_dissects_epb_blocks_and_handles_truncation() -> Result<(), Box<dyn std::error::Error>>
    {
        let http = build_eth_ipv4_tcp_frame(
            41000,
            8080,
            b"GET /api HTTP/1.1\r\nAuthorization: Bearer topsecret\r\n\r\n",
        );
        let ng = build_pcapng(&[http]);
        let report = dissect_capture(CaptureFormat::Pcap, &ng)?;
        assert_eq!(report.packet_count, 1);
        assert!(report.protocols_seen.contains(&"pcapng".to_string()));
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.title.contains("Authorization"))
        );

        // Truncated trailing bytes should never panic and should mark truncated = true.
        let mut truncated_ng = ng.clone();
        truncated_ng.extend_from_slice(&[0x06, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00]);
        let trunc_report = dissect_capture(CaptureFormat::Pcap, &truncated_ng)?;
        assert_eq!(trunc_report.packet_count, 1);
        assert!(trunc_report.truncated);

        // Zero-length trailing block must be rejected without infinite loop.
        let mut zero_block_ng = ng;
        zero_block_ng
            .extend_from_slice(&[0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0, 0, 0, 0]);
        assert!(matches!(
            dissect_capture(CaptureFormat::Pcap, &zero_block_ng),
            Err(ProtocolError::Malformed(_))
        ));
        Ok(())
    }

    #[test]
    fn ble_gatt_json_and_line_dumps_flag_writes_cleartext_and_missing_mitm()
    -> Result<(), Box<dyn std::error::Error>> {
        let json_capture = r#"{
            "mitm": false,
            "bonding": false,
            "characteristics": [
                {
                    "handle": "0x0012",
                    "uuid": "0000fff1-0000-1000-8000-00805f9b34fb",
                    "properties": ["read", "write-without-response"],
                    "value": "70617373776f72643d61646d696e313233"
                },
                {
                    "handle": "0x0014",
                    "uuid": "0000fff2-0000-1000-8000-00805f9b34fb",
                    "properties": ["read"],
                    "encrypted": true,
                    "authenticated": true,
                    "mitm": true,
                    "bonding": true,
                    "value": "01020304"
                }
            ]
        }"#;

        let report = dissect_capture(CaptureFormat::BleGatt, json_capture.as_bytes())?;
        assert_eq!(report.packet_count, 2);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.title.contains("Write-Without-Response"))
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.title.contains("Cleartext Sensitive"))
        );
        assert!(report.findings.iter().any(|f| f.title.contains("MITM")));

        let line_dump = "# GATT dump\n0x0021 fff1 read,write wifi_ssid=CorpNet mitm=false\n";
        let line_report = dissect_capture(CaptureFormat::BleGatt, line_dump.as_bytes())?;
        assert_eq!(line_report.packet_count, 1);
        assert!(
            line_report
                .findings
                .iter()
                .any(|f| f.cwe == "CWE-306" && f.title.contains("Write"))
        );
        assert!(line_report.findings.iter().any(|f| f.cwe == "CWE-319"));
        assert!(line_report.findings.iter().any(|f| f.cwe == "CWE-300"));
        Ok(())
    }

    #[test]
    fn can_bus_candump_canfd_and_raw_frames_flag_uds_and_enforce_dlc()
    -> Result<(), Box<dyn std::error::Error>> {
        let candump = "\
(1700.000000) can0 7E0#0227010000000000
(1700.010000) can0 7E0#042EF190AA000000
(1700.020000) can0 7E0#0211010000000000
(1700.030000) can0 7E0##100043400112233445566778899AABBCC
";
        let report = dissect_capture(CaptureFormat::CanBus, candump.as_bytes())?;
        assert_eq!(report.packet_count, 4);
        assert!(report.protocols_seen.contains(&"can".to_string()));
        assert!(report.protocols_seen.contains(&"can_fd".to_string()));
        assert!(report.protocols_seen.contains(&"uds".to_string()));
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.title.contains("SecurityAccess"))
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.title.contains("WriteDataByIdentifier"))
        );
        assert!(report.findings.iter().any(|f| f.title.contains("ECUReset")));
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.title.contains("RequestDownload") && f.severity == "critical")
        );

        // Classic CAN DLC > 8 must be rejected.
        let bad_classic = "(1700.0) can0 7E0#010203040506070809\n";
        assert!(matches!(
            dissect_capture(CaptureFormat::CanBus, bad_classic.as_bytes()),
            Err(ProtocolError::Malformed(_))
        ));

        // CAN-FD DLC > 64 must be rejected.
        let bad_fd = format!("(1700.0) can0 7E0##1{}\n", "AA".repeat(65));
        assert!(matches!(
            dissect_capture(CaptureFormat::CanBus, bad_fd.as_bytes()),
            Err(ProtocolError::Malformed(_))
        ));

        // Raw 16-byte Linux can_frame with UDS SecurityAccess (0x27).
        let mut raw_frame = [0u8; 16];
        raw_frame[0..4].copy_from_slice(&0x7E0u32.to_le_bytes());
        raw_frame[4] = 8; // DLC
        raw_frame[8..16].copy_from_slice(&[0x02, 0x27, 0x01, 0, 0, 0, 0, 0]);
        let raw_report = dissect_capture(CaptureFormat::CanBus, &raw_frame)?;
        assert_eq!(raw_report.packet_count, 1);
        assert_eq!(raw_report.findings.len(), 1);
        assert!(raw_report.findings[0].title.contains("SecurityAccess"));

        // Raw Linux can_frame with DLC > 8 must fail cleanly.
        let mut bad_raw = raw_frame;
        bad_raw[4] = 9;
        assert!(matches!(
            dissect_capture(CaptureFormat::CanBus, &bad_raw),
            Err(ProtocolError::Malformed(_))
        ));
        Ok(())
    }

    #[test]
    fn modbus_tcp_flags_state_changing_writes_and_diagnostics()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut capture = Vec::new();
        let frames: &[(u16, u8, &[u8])] = &[
            (1, 0x03, &[0x00, 0x00, 0x00, 0x02]), // Read Holding Registers (benign)
            (2, 0x05, &[0x00, 0x01, 0xFF, 0x00]), // Write Single Coil
            (3, 0x06, &[0x00, 0x10, 0x00, 0x2A]), // Write Single Register
            (4, 0x08, &[0x00, 0x00, 0x12, 0x34]), // Diagnostics
            (5, 0x0F, &[0x00, 0x00, 0x00, 0x08, 0x01, 0xFF]), // Write Multiple Coils
            (6, 0x10, &[0x00, 0x01, 0x00, 0x01, 0x02, 0x00, 0x0A]), // Write Multiple Registers
        ];
        for &(tx_id, fc, data) in frames {
            let mbap_len = (2 + data.len()) as u16;
            capture.extend_from_slice(&tx_id.to_be_bytes());
            capture.extend_from_slice(&0u16.to_be_bytes()); // protocol_id == 0
            capture.extend_from_slice(&mbap_len.to_be_bytes());
            capture.push(1); // unit_id
            capture.push(fc);
            capture.extend_from_slice(data);
        }

        let report = dissect_capture(CaptureFormat::ModbusTcp, &capture)?;
        assert_eq!(report.packet_count, 6);
        assert_eq!(report.findings.len(), 5);
        assert!(report.findings.iter().any(|f| f.title.contains("0x05")));
        assert!(report.findings.iter().any(|f| f.title.contains("0x06")));
        assert!(report.findings.iter().any(|f| f.title.contains("0x08")));
        assert!(report.findings.iter().any(|f| f.title.contains("0x0F")));
        assert!(report.findings.iter().any(|f| f.title.contains("0x10")));

        // Invalid protocol_id must be rejected.
        let bad_proto = [0x00, 0x01, 0x00, 0x01, 0x00, 0x06, 0x01, 0x05, 0, 0, 0, 0];
        assert!(matches!(
            dissect_capture(CaptureFormat::ModbusTcp, &bad_proto),
            Err(ProtocolError::Malformed(_))
        ));

        // MBAP length > 254 and < 2 must be rejected.
        let bad_len_hi = [0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x05, 0, 0, 0, 0];
        assert!(matches!(
            dissect_capture(CaptureFormat::ModbusTcp, &bad_len_hi),
            Err(ProtocolError::Malformed(_))
        ));
        let bad_len_lo = [0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x01, 0x05];
        assert!(matches!(
            dissect_capture(CaptureFormat::ModbusTcp, &bad_len_lo),
            Err(ProtocolError::Malformed(_))
        ));
        Ok(())
    }

    #[test]
    fn oversize_and_corrupt_inputs_never_panic() -> Result<(), Box<dyn std::error::Error>> {
        let huge = vec![0u8; MAX_CAPTURE_BYTES + 1];
        for fmt in [
            CaptureFormat::Pcap,
            CaptureFormat::BleGatt,
            CaptureFormat::CanBus,
            CaptureFormat::ModbusTcp,
        ] {
            assert!(matches!(
                dissect_capture(fmt, &huge),
                Err(ProtocolError::InputTooLarge { .. })
            ));
            assert!(dissect_capture(fmt, &[]).is_err());
            assert!(dissect_capture(fmt, &[0xff, 0xfe, 0x00]).is_err());
        }

        // Big-endian PCAP with truncated record should mark truncated without panic.
        let mut be_pcap = build_classic_pcap(&[], true);
        be_pcap.extend_from_slice(&[0x00, 0x01, 0x02, 0x03, 0x04]);
        let r = dissect_capture(CaptureFormat::Pcap, &be_pcap)?;
        assert_eq!(r.packet_count, 0);
        assert!(r.truncated);
        Ok(())
    }

    #[test]
    fn large_repeated_jwt_prefix_ble_capture_completes_linearly()
    -> Result<(), Box<dyn std::error::Error>> {
        // Adversarial input: 1 MiB contiguous run of "eyJ" with no dots inside BLE JSON value.
        let payload = "eyJ".repeat(350_000);
        let json = format!(
            r#"{{"characteristics":[{{"handle":"0x0010","uuid":"0x2a00","properties":["read"],"value":"{payload}"}}]}}"#
        );
        let started = std::time::Instant::now();
        let report = dissect_capture(CaptureFormat::BleGatt, json.as_bytes())?;
        assert_eq!(report.packet_count, 1);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "BLE JWT scan took too long: {:?}",
            started.elapsed()
        );
        Ok(())
    }
}
