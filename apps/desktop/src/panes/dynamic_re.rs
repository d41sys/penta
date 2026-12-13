//! Native Dynamic RE & Protocols (`W15`) pane.
//!
//! Wires directly in-process to `penta-core` (`protocols`, `crash_triage`, `WorkspaceStore`),
//! `penta-plugins` (`dynamic_re`), `penta-workflow` (`dynamic-re-fuzz-firmware`), and the
//! Track 3 binary/fuzz/firmware plugin registry (`frida`, `ghidra`, `aflpp`, `foundry`,
//! `binwalk`, `qemu`).

use std::collections::BTreeMap;

use penta_core::crash_triage::{CrashTriageReport, parse_crash_trace, promote_crash_to_finding};
use penta_core::protocols::{
    CaptureFormat, ProtocolCaptureReport, ProtocolError, ProtocolFinding, dissect_capture,
};
use penta_core::{Actor, EventKind, FindingRecord};
use penta_plugins::{
    DebuggerBatchPlan, DebuggerKind, DynamicReError, FirmwareAuditCheckItem,
    FirmwareAuditChecklist, FuzzRunConfig, FuzzerEngine, HardeningCategory, HardeningSeverity,
    MAX_DEBUGGER_TIMEOUT_SECS, MAX_FUZZ_CORPUS_INPUTS, MAX_FUZZ_RSS_MIB, MAX_FUZZ_TIME_SECS,
    MIN_FUZZ_RSS_MIB, RenderedTelemetryObserver, TelemetryObserverTemplate,
    build_debugger_batch_argv, build_fuzzer_argv, default_firmware_hardening_checklist,
    render_telemetry_observer, validate_symbol_identifier,
};
use penta_policy::ActionRisk;
use penta_workflow::{WorkflowSpec, find_builtin_workflow};
use weft::kit::{Banner, CodeEditor, MenuOption, Textarea, Tone};
use weft::{Act, Align, Builtin, Cx, El, col, row, wrap_row};

use crate::App;
use crate::panes::{Pane, tools};
use crate::ui::{self, Item, Kind, Size, Tokens, space};

const TAB_LABELS: [&str; 3] = ["Protocol Dissector", "Crash Triage", "Analysis & Firmware"];

const PROTOCOL_FORMAT_LABELS: [&str; 4] = [
    "CAN-bus (candump / UDS)",
    "BLE GATT (JSON / dump)",
    "Modbus TCP (Hex ADU)",
    "PCAP Hex (Ethernet / TCP)",
];

const CRASH_SAMPLE_LABELS: [&str; 5] = [
    "ASan Heap-Use-After-Free (CWE-416)",
    "ASan Heap-Buffer-Overflow (CWE-122)",
    "UBSan Signed Integer Overflow (CWE-190)",
    "Frida Native Exception JSON (CWE-476)",
    "GDB SIGSEGV Backtrace (CWE-476)",
];

const OBSERVER_TEMPLATE_LABELS: [&str; 4] = [
    "TLS Pinning Audit",
    "Crypto API Inventory",
    "File I/O Boundary Audit",
    "Symbol Call Observer",
];

const DEBUGGER_KIND_LABELS: [&str; 2] = ["GDB (--batch --nx)", "LLDB (--batch --no-lldbinit)"];

const FUZZER_ENGINE_LABELS: [&str; 5] = [
    "libFuzzer",
    "AFL++",
    "cargo-fuzz",
    "Foundry (forge)",
    "Echidna",
];

const TRACK3_PLUGIN_IDS: [&str; 6] = ["frida", "ghidra", "aflpp", "foundry", "binwalk", "qemu"];

// ---- Domain Types & Tab Selectors ---------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DynamicReTab {
    #[default]
    Protocols,
    CrashTriage,
    AnalysisFirmware,
}

impl DynamicReTab {
    fn index(self) -> usize {
        match self {
            Self::Protocols => 0,
            Self::CrashTriage => 1,
            Self::AnalysisFirmware => 2,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::CrashTriage,
            2 => Self::AnalysisFirmware,
            _ => Self::Protocols,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProtocolPreset {
    #[default]
    CanBus,
    BleGatt,
    ModbusTcp,
    PcapHex,
}

impl ProtocolPreset {
    fn index(self) -> usize {
        match self {
            Self::CanBus => 0,
            Self::BleGatt => 1,
            Self::ModbusTcp => 2,
            Self::PcapHex => 3,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::BleGatt,
            2 => Self::ModbusTcp,
            3 => Self::PcapHex,
            _ => Self::CanBus,
        }
    }

    #[must_use]
    pub const fn capture_format(self) -> CaptureFormat {
        match self {
            Self::CanBus => CaptureFormat::CanBus,
            Self::BleGatt => CaptureFormat::BleGatt,
            Self::ModbusTcp => CaptureFormat::ModbusTcp,
            Self::PcapHex => CaptureFormat::Pcap,
        }
    }

    const fn label(self) -> &'static str {
        PROTOCOL_FORMAT_LABELS[match self {
            Self::CanBus => 0,
            Self::BleGatt => 1,
            Self::ModbusTcp => 2,
            Self::PcapHex => 3,
        }]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CrashSample {
    #[default]
    AsanUaf,
    AsanHeapOverflow,
    UbsanSignedOverflow,
    FridaJson,
    GdbSegv,
}

impl CrashSample {
    fn index(self) -> usize {
        match self {
            Self::AsanUaf => 0,
            Self::AsanHeapOverflow => 1,
            Self::UbsanSignedOverflow => 2,
            Self::FridaJson => 3,
            Self::GdbSegv => 4,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::AsanHeapOverflow,
            2 => Self::UbsanSignedOverflow,
            3 => Self::FridaJson,
            4 => Self::GdbSegv,
            _ => Self::AsanUaf,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Track3PluginSummary {
    pub id: String,
    pub name: String,
    pub version: String,
    pub tier: u8,
    pub risk: ActionRisk,
    pub summary: String,
    pub capabilities: Vec<String>,
    pub installed_on_path: bool,
}

// ---- Sample Captures, Hex Decoding & Domain Bridges ---------------------------------------

/// Built-in deterministic sample capture payloads for each supported protocol format.
#[must_use]
pub fn sample_protocol_capture(preset: ProtocolPreset) -> String {
    match preset {
        ProtocolPreset::CanBus => "\
# Automotive CAN / CAN-FD UDS diagnostic capture
(1700.000000) can0 7E0#0227010000000000
(1700.010000) can0 7E0#042EF190AA000000
(1700.020000) can0 7E0#0211010000000000
(1700.030000) can0 7E0##100043400112233445566778899AABBCC
"
        .to_string(),
        ProtocolPreset::BleGatt => r#"{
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
}"#
        .to_string(),
        ProtocolPreset::ModbusTcp => "\
# Modbus/TCP ADU stream (Read Holding 0x03, Write Coil 0x05, Write Reg 0x06, Diagnostics 0x08, Write Multi Reg 0x10)
00 01 00 00 00 06 01 03 00 00 00 02
00 02 00 00 00 06 01 05 00 01 FF 00
00 03 00 00 00 06 01 06 00 10 00 2A
00 04 00 00 00 06 01 08 00 00 12 34
00 05 00 00 00 09 01 10 00 01 00 01 02 00 0A
"
        .to_string(),
        ProtocolPreset::PcapHex => build_sample_pcap_hex(),
    }
}

fn build_sample_pcap_hex() -> String {
    let http_frame = build_eth_ipv4_tcp_frame(
        51234,
        80,
        b"GET /admin HTTP/1.1\r\nHost: gateway.local\r\nAuthorization: Basic YWRtaW46c2VjcmV0\r\n\r\n",
    );
    let telnet_frame = build_eth_ipv4_tcp_frame(51235, 23, b"login: root\r\n");
    let mqtt_frame = build_eth_ipv4_tcp_frame(
        51237,
        1883,
        &[
            0x10, 0x0c, 0x00, 0x04, b'M', b'Q', b'T', b'T', 0x04, 0xc2, 0x00, 0x3c,
        ],
    );

    let mut pcap = Vec::new();
    // Classic little-endian microsecond PCAP global header (24 bytes, Ethernet linktype=1)
    pcap.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
    pcap.extend_from_slice(&2u16.to_le_bytes());
    pcap.extend_from_slice(&4u16.to_le_bytes());
    pcap.extend_from_slice(&0u32.to_le_bytes());
    pcap.extend_from_slice(&0u32.to_le_bytes());
    pcap.extend_from_slice(&65535u32.to_le_bytes());
    pcap.extend_from_slice(&1u32.to_le_bytes());

    for frame in [&http_frame, &telnet_frame, &mqtt_frame] {
        let len = u32::try_from(frame.len()).unwrap_or(u32::MAX);
        pcap.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&len.to_le_bytes());
        pcap.extend_from_slice(&len.to_le_bytes());
        pcap.extend_from_slice(frame);
    }

    let mut out = String::from("# Classic PCAP hex (HTTP Basic Auth, Telnet, MQTT CONNECT)\n");
    for (idx, chunk) in pcap.chunks(16).enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        for (bi, b) in chunk.iter().enumerate() {
            if bi > 0 {
                out.push(' ');
            }
            out.push_str(&format!("{b:02x}"));
        }
    }
    out
}

fn build_eth_ipv4_tcp_frame(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(54 + payload.len());
    // Ethernet header (14 bytes)
    frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());

    // IPv4 header (20 bytes)
    let ip_total_len = u16::try_from(20 + 20 + payload.len()).unwrap_or(u16::MAX);
    frame.push(0x45);
    frame.push(0x00);
    frame.extend_from_slice(&ip_total_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]);
    frame.push(64);
    frame.push(6); // TCP
    frame.extend_from_slice(&[0x00, 0x00]);
    frame.extend_from_slice(&[192, 168, 1, 10]);
    frame.extend_from_slice(&[192, 168, 1, 20]);

    // TCP header (20 bytes)
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&1u32.to_be_bytes());
    frame.extend_from_slice(&0u32.to_be_bytes());
    frame.push(0x50);
    frame.push(0x18);
    frame.extend_from_slice(&4096u16.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);

    frame.extend_from_slice(payload);
    frame
}

/// Decode hex bytes ignoring `#`/`//` comments, `0x` prefixes, whitespace, colons, and commas.
pub fn decode_hex_capture(raw: &str) -> Result<Vec<u8>, String> {
    let mut cleaned = String::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        let body = trimmed.split('#').next().unwrap_or(trimmed);
        for token in body.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ':')) {
            let stripped = token
                .strip_prefix("0x")
                .or_else(|| token.strip_prefix("0X"))
                .unwrap_or(token);
            if stripped.is_empty() {
                continue;
            }
            if !stripped.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "Invalid hex token '{}' in binary capture input.",
                    truncate_chars(token, 24)
                ));
            }
            cleaned.push_str(stripped);
        }
    }

    if cleaned.is_empty() {
        return Err("Hex capture input is empty.".to_string());
    }
    if !cleaned.len().is_multiple_of(2) {
        return Err(format!(
            "Hex capture has odd number of hex digits ({}).",
            cleaned.len()
        ));
    }

    let raw_bytes = cleaned.as_bytes();
    let mut out = Vec::with_capacity(raw_bytes.len() / 2);
    let mut idx = 0usize;
    while idx < raw_bytes.len() {
        let hi = hex_nibble(raw_bytes[idx])
            .ok_or_else(|| "Invalid high hex nibble in capture.".to_string())?;
        let lo = hex_nibble(raw_bytes[idx + 1])
            .ok_or_else(|| "Invalid low hex nibble in capture.".to_string())?;
        out.push((hi << 4) | lo);
        idx += 2;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Dissect a user-provided protocol capture (text or hex depending on preset) via `penta-core`.
pub fn dissect_protocol_input(
    preset: ProtocolPreset,
    raw: &str,
) -> Result<ProtocolCaptureReport, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Protocol capture input is empty.".to_string());
    }
    let bytes: Vec<u8> = match preset {
        ProtocolPreset::CanBus => {
            if let Some(hex_body) = trimmed
                .strip_prefix("hex:")
                .or_else(|| trimmed.strip_prefix("HEX:"))
            {
                decode_hex_capture(hex_body)?
            } else {
                raw.as_bytes().to_vec()
            }
        }
        ProtocolPreset::BleGatt => raw.as_bytes().to_vec(),
        ProtocolPreset::ModbusTcp | ProtocolPreset::PcapHex => decode_hex_capture(raw)?,
    };

    dissect_capture(preset.capture_format(), &bytes).map_err(|e: ProtocolError| e.to_string())
}

/// Built-in deterministic sample crash traces covering ASan, UBSan, Frida JSON, and GDB.
#[must_use]
pub fn sample_crash_trace(sample: CrashSample) -> &'static str {
    match sample {
        CrashSample::AsanUaf => {
            "\
=================================================================
==44210==ERROR: AddressSanitizer: heap-use-after-free on address 0x602000000050 at pc 0x555555555269 bp 0x7fffffffdc10 sp 0x7fffffffdc08
READ of size 8 at 0x602000000050 thread T0
    #0 0x555555555269 in decode_tlv_frame /tmp/fuzz-run-01/src/parser.c:77:13
    #1 0x555555555410 in dispatch_pdu /tmp/fuzz-run-01/src/dispatch.c:112:5
    #2 0x555555555520 in main /tmp/fuzz-run-01/src/main.c:24:9

SUMMARY: AddressSanitizer: heap-use-after-free /tmp/fuzz-run-01/src/parser.c:77:13 in decode_tlv_frame"
        }
        CrashSample::AsanHeapOverflow => {
            "\
=================================================================
==11223==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000030 at pc 0x555555555269 bp 0x7fffffffdc10 sp 0x7fffffffdc08
WRITE of size 8 at 0x602000000030 thread T0
    #0 0x555555555269 in parse_packet /tmp/fuzz-run-111/src/parser.c:42:13
    #1 0x555555555410 in dispatch_frame /tmp/fuzz-run-111/src/dispatch.c:105:5
    #2 0x555555555520 in main /tmp/fuzz-run-111/src/main.c:19:9

SUMMARY: AddressSanitizer: heap-buffer-overflow /tmp/fuzz-run-111/src/parser.c:42:13 in parse_packet"
        }
        CrashSample::UbsanSignedOverflow => {
            "\
/tmp/run1/src/length_calc.c:18:15: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'
    #0 0x5555555551a0 in calc_frame_offset /tmp/run1/src/length_calc.c:18:15
    #1 0x555555555320 in parse_header /tmp/run1/src/parser.c:61:9"
        }
        CrashSample::FridaJson => {
            r#"{
  "type": "access-violation",
  "address": "0x7f1100112233",
  "memory": { "operation": "read", "address": "0x0" },
  "backtrace": [
    "0x7f1100112233 libparser.so!parse_header+0x1c",
    "0x7f1100114400 libparser.so!handle_msg+0x44"
  ]
}"#
        }
        CrashSample::GdbSegv => {
            "\
Program received signal SIGSEGV, Segmentation fault.
#0  0x00005555555551a9 in parse_pkt (buf=0x7fffffffe120, len=16) at /tmp/run-a/src/parser.c:88
#1  0x00005555555552b0 in main (argc=2, argv=0x7fffffffe308) at /tmp/run-a/src/main.c:12"
        }
    }
}

/// Render a defensive read-only runtime telemetry observer with strict symbol validation.
pub fn render_observer_template(
    template: TelemetryObserverTemplate,
    raw_symbol: &str,
) -> Result<RenderedTelemetryObserver, DynamicReError> {
    let trimmed = raw_symbol.trim();
    let sym_opt = if trimmed.is_empty() {
        None
    } else {
        Some(validate_symbol_identifier(trimmed)?)
    };
    render_telemetry_observer(template, sym_opt)
}

/// Load status summaries for the 6 Track 3 Dynamic RE & Firmware plugins.
#[must_use]
pub fn load_track3_plugins_summary() -> Vec<Track3PluginSummary> {
    let (_, loaded) = tools::load_registry_plugins(tools::resolve_registry_path().as_deref());
    let mut by_id: BTreeMap<String, tools::LoadedPlugin> = loaded
        .into_iter()
        .map(|p| (p.id.to_ascii_lowercase(), p))
        .collect();

    TRACK3_PLUGIN_IDS
        .iter()
        .map(|&id| {
            if let Some(p) = by_id.remove(id) {
                Track3PluginSummary {
                    id: p.id,
                    name: p.name,
                    version: p.version,
                    tier: p.tier,
                    risk: p.risk,
                    summary: p.summary,
                    capabilities: p.capabilities,
                    installed_on_path: p.installed_on_path,
                }
            } else {
                fallback_track3_plugin(id)
            }
        })
        .collect()
}

fn fallback_track3_plugin(id: &str) -> Track3PluginSummary {
    let (version, risk, summary, caps): (&str, ActionRisk, &str, &[&str]) = match id {
        "frida" => (
            "16.6.6",
            ActionRisk::Active,
            "Read-only runtime telemetry observer for TLS pinning, crypto APIs, and sandbox boundaries.",
            &[
                "runtime-telemetry",
                "tls-pinning-audit",
                "crypto-api-inventory",
            ],
        ),
        "ghidra" => (
            "11.2.1",
            ActionRisk::Passive,
            "Headless static decompiler and symbol/section analyzer for ELF, PE, Mach-O, and firmware.",
            &["static-decompile", "symbol-audit", "binary-re"],
        ),
        "aflpp" => (
            "4.21.0",
            ActionRisk::Active,
            "Bounded coverage-guided binary fuzzer for QA crash discovery and corpus minimization.",
            &["coverage-fuzzing", "crash-triage", "binary-qa"],
        ),
        "foundry" => (
            "0.3.0",
            ActionRisk::Passive,
            "Offline Foundry property-based and invariant testing suite for smart contracts.",
            &[
                "invariant-testing",
                "smart-contract-audit",
                "formal-property-check",
            ],
        ),
        "binwalk" => (
            "3.1.0",
            ActionRisk::Passive,
            "Firmware signature scanner and confined filesystem extractor for embedded image audits.",
            &["firmware-integrity", "filesystem-extract", "embedded-audit"],
        ),
        _ => (
            "9.2.0",
            ActionRisk::Active,
            "Cross-architecture user-mode emulator for bounded ARM/MIPS/RISC-V binary QA.",
            &["cross-arch-emulation", "binary-qa", "embedded-audit"],
        ),
    };
    Track3PluginSummary {
        id: id.to_string(),
        name: id.to_string(),
        version: version.to_string(),
        tier: 2,
        risk,
        summary: summary.to_string(),
        capabilities: caps.iter().map(|s| (*s).to_string()).collect(),
        installed_on_path: tools::is_binary_on_path(id),
    }
}

/// Fetch the canonical `W15` (`dynamic-re-fuzz-firmware`) workflow DAG spec from `penta-workflow`.
#[must_use]
pub fn w15_workflow_summary() -> Option<WorkflowSpec> {
    find_builtin_workflow("dynamic-re-fuzz-firmware")
}

fn observer_template_index(t: TelemetryObserverTemplate) -> usize {
    match t {
        TelemetryObserverTemplate::TlsPinningAudit => 0,
        TelemetryObserverTemplate::CryptoApiInventory => 1,
        TelemetryObserverTemplate::FileIoBoundaryAudit => 2,
        TelemetryObserverTemplate::SymbolCallObserver => 3,
    }
}

fn observer_template_from_index(idx: usize) -> TelemetryObserverTemplate {
    match idx {
        1 => TelemetryObserverTemplate::CryptoApiInventory,
        2 => TelemetryObserverTemplate::FileIoBoundaryAudit,
        3 => TelemetryObserverTemplate::SymbolCallObserver,
        _ => TelemetryObserverTemplate::TlsPinningAudit,
    }
}

fn debugger_kind_index(k: DebuggerKind) -> usize {
    match k {
        DebuggerKind::Gdb => 0,
        DebuggerKind::Lldb => 1,
    }
}

fn debugger_kind_from_index(idx: usize) -> DebuggerKind {
    match idx {
        1 => DebuggerKind::Lldb,
        _ => DebuggerKind::Gdb,
    }
}

fn fuzzer_engine_index(e: FuzzerEngine) -> usize {
    match e {
        FuzzerEngine::LibFuzzer => 0,
        FuzzerEngine::AflPlusPlus => 1,
        FuzzerEngine::CargoFuzz => 2,
        FuzzerEngine::Foundry => 3,
        FuzzerEngine::Echidna => 4,
    }
}

fn fuzzer_engine_from_index(idx: usize) -> FuzzerEngine {
    match idx {
        1 => FuzzerEngine::AflPlusPlus,
        2 => FuzzerEngine::CargoFuzz,
        3 => FuzzerEngine::Foundry,
        4 => FuzzerEngine::Echidna,
        _ => FuzzerEngine::LibFuzzer,
    }
}

fn format_argv_shell_preview(argv: &[String]) -> String {
    argv.iter()
        .map(|arg| {
            if arg.is_empty()
                || arg.chars().any(|c| {
                    c.is_whitespace()
                        || matches!(c, '\'' | '"' | '$' | '`' | '\\' | ';' | '&' | '|')
                })
            {
                let escaped = arg.replace('\'', "'\\''");
                format!("'{escaped}'")
            } else {
                arg.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

// ---- Pane State ---------------------------------------------------------------------------

pub struct State {
    loaded: bool,
    tab: DynamicReTab,
    tab_menu_open: bool,

    // Tab 1: Protocol Dissector
    protocol_preset: ProtocolPreset,
    protocol_format_open: bool,
    protocol_input: String,
    protocol_report: Option<ProtocolCaptureReport>,
    protocol_error: Option<String>,

    // Tab 2: Crash Triage
    crash_sample: CrashSample,
    crash_sample_open: bool,
    crash_target_label: String,
    crash_input: String,
    crash_report: Option<CrashTriageReport>,
    crash_error: Option<String>,
    promoting_crash: bool,
    promoted_finding: Option<FindingRecord>,

    // Tab 3: Analysis & Firmware
    observer_template: TelemetryObserverTemplate,
    observer_template_open: bool,
    observer_symbol_input: String,
    observer_rendered: Option<RenderedTelemetryObserver>,
    observer_error: Option<String>,

    debugger_kind: DebuggerKind,
    debugger_kind_open: bool,
    debugger_binary_input: String,
    debugger_core_input: String,
    debugger_timeout_input: String,
    debugger_args_input: String,
    debugger_argv: Option<Vec<String>>,
    debugger_error: Option<String>,

    fuzzer_engine: FuzzerEngine,
    fuzzer_engine_open: bool,
    fuzzer_target_input: String,
    fuzzer_corpus_input: String,
    fuzzer_output_input: String,
    fuzzer_time_input: String,
    fuzzer_rss_input: String,
    fuzzer_runs_input: String,
    fuzzer_minimize: bool,
    fuzzer_argv: Option<Vec<String>>,
    fuzzer_error: Option<String>,

    firmware_checklist: FirmwareAuditChecklist,
    track3_plugins: Vec<Track3PluginSummary>,
    w15_workflow: Option<WorkflowSpec>,
}

impl Default for State {
    fn default() -> Self {
        let protocol_preset = ProtocolPreset::CanBus;
        let protocol_input = sample_protocol_capture(protocol_preset);
        let protocol_report = dissect_protocol_input(protocol_preset, &protocol_input).ok();

        let crash_sample = CrashSample::AsanUaf;
        let crash_input = sample_crash_trace(crash_sample).to_string();
        let crash_report = parse_crash_trace(&crash_input).ok();

        let observer_template = TelemetryObserverTemplate::TlsPinningAudit;
        let observer_rendered = render_observer_template(observer_template, "").ok();

        let default_dbg_plan = DebuggerBatchPlan {
            debugger: DebuggerKind::Gdb,
            binary_path: "bin/firmware-parser".to_string(),
            core_dump_path: None,
            target_args: vec!["--input".to_string(), "samples/crash.bin".to_string()],
            timeout_secs: 120,
        };
        let debugger_argv = build_debugger_batch_argv(&default_dbg_plan).ok();

        let default_fuzz_cfg = FuzzRunConfig {
            engine: FuzzerEngine::AflPlusPlus,
            target: "bin/fuzz_protocol_parser".to_string(),
            corpus_dir: "corpus/protocols".to_string(),
            output_dir: "artifacts/crashes".to_string(),
            max_time_secs: 300,
            max_rss_mib: 1024,
            max_corpus_inputs: 10_000,
            minimize_crashes: true,
        };
        let fuzzer_argv = build_fuzzer_argv(&default_fuzz_cfg).ok();

        Self {
            loaded: false,
            tab: DynamicReTab::Protocols,
            tab_menu_open: false,

            protocol_preset,
            protocol_format_open: false,
            protocol_input,
            protocol_report,
            protocol_error: None,

            crash_sample,
            crash_sample_open: false,
            crash_target_label: "firmware-parser".to_string(),
            crash_input,
            crash_report,
            crash_error: None,
            promoting_crash: false,
            promoted_finding: None,

            observer_template,
            observer_template_open: false,
            observer_symbol_input: String::new(),
            observer_rendered,
            observer_error: None,

            debugger_kind: DebuggerKind::Gdb,
            debugger_kind_open: false,
            debugger_binary_input: "bin/firmware-parser".to_string(),
            debugger_core_input: String::new(),
            debugger_timeout_input: "120".to_string(),
            debugger_args_input: "--input samples/crash.bin".to_string(),
            debugger_argv,
            debugger_error: None,

            fuzzer_engine: FuzzerEngine::AflPlusPlus,
            fuzzer_engine_open: false,
            fuzzer_target_input: "bin/fuzz_protocol_parser".to_string(),
            fuzzer_corpus_input: "corpus/protocols".to_string(),
            fuzzer_output_input: "artifacts/crashes".to_string(),
            fuzzer_time_input: "300".to_string(),
            fuzzer_rss_input: "1024".to_string(),
            fuzzer_runs_input: "10000".to_string(),
            fuzzer_minimize: true,
            fuzzer_argv,
            fuzzer_error: None,

            firmware_checklist: default_firmware_hardening_checklist(),
            track3_plugins: Vec::new(),
            w15_workflow: w15_workflow_summary(),
        }
    }
}

// ---- Lifecycle & Actions ------------------------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    if app.dynamic_re.loaded {
        return;
    }
    app.dynamic_re.loaded = true;
    app.dynamic_re.w15_workflow = w15_workflow_summary();
    refresh_plugins_action(app);
}

fn refresh_plugins_action(app: &mut App) {
    app.dynamic_re.track3_plugins = load_track3_plugins_summary();
}

/// Pick the format the pasted capture is in. The paste stays; a report or error from the
/// previous format no longer describes it.
fn choose_protocol_format(st: &mut State, preset: ProtocolPreset) {
    st.protocol_format_open = false;
    if st.protocol_preset != preset {
        st.protocol_preset = preset;
        st.protocol_report = None;
        st.protocol_error = None;
    }
}

fn load_protocol_sample_action(app: &mut App, preset: ProtocolPreset) {
    let sample = sample_protocol_capture(preset);
    app.dynamic_re.protocol_preset = preset;
    app.dynamic_re.protocol_input = sample;
    app.dynamic_re.protocol_format_open = false;
    dissect_protocol_action(app);
}

fn dissect_protocol_action(app: &mut App) {
    let preset = app.dynamic_re.protocol_preset;
    let raw = app.dynamic_re.protocol_input.clone();
    match dissect_protocol_input(preset, &raw) {
        Ok(report) => {
            let packets = report.packet_count;
            let findings = report.findings.len();
            app.dynamic_re.protocol_report = Some(report);
            app.dynamic_re.protocol_error = None;
            app.toast(
                Tone::Success,
                format!(
                    "Dissected {} ({packets} packet(s), {findings} finding(s)).",
                    preset.label()
                ),
            );
        }
        Err(err) => {
            app.dynamic_re.protocol_report = None;
            app.dynamic_re.protocol_error = Some(err.clone());
            app.toast(Tone::Danger, format!("Dissection failed: {err}"));
        }
    }
}

fn load_crash_sample_action(app: &mut App, sample: CrashSample) {
    app.dynamic_re.crash_sample = sample;
    app.dynamic_re.crash_sample_open = false;
    app.dynamic_re.crash_input = sample_crash_trace(sample).to_string();
    app.dynamic_re.promoted_finding = None;
    parse_crash_action(app);
}

fn parse_crash_action(app: &mut App) {
    let raw = app.dynamic_re.crash_input.clone();
    match parse_crash_trace(&raw) {
        Ok(report) => {
            let bug = report.bug_class.clone();
            let cwe = report.cwe.clone();
            app.dynamic_re.crash_report = Some(report);
            app.dynamic_re.crash_error = None;
            app.dynamic_re.promoted_finding = None;
            app.toast(Tone::Success, format!("Parsed crash trace: {bug} ({cwe})."));
        }
        Err(err) => {
            let msg = err.to_string();
            app.dynamic_re.crash_report = None;
            app.dynamic_re.crash_error = Some(msg.clone());
            app.dynamic_re.promoted_finding = None;
            app.toast(Tone::Danger, format!("Crash parse error: {msg}"));
        }
    }
}

fn promote_crash_action(app: &mut App) {
    let Some(report) = app.dynamic_re.crash_report.clone() else {
        app.toast(Tone::Warning, "Parse a crash trace before promoting.");
        return;
    };
    let Some(host) = app.host.clone() else {
        app.toast(
            Tone::Danger,
            "No active workspace is open to persist findings.",
        );
        return;
    };

    let target_label = app.dynamic_re.crash_target_label.trim().to_string();
    app.dynamic_re.promoting_crash = true;
    app.dynamic_re.crash_error = None;

    app.spawn(
        async move {
            let rec = promote_crash_to_finding(&host.store, &report, &target_label)
                .map_err(|e| e.to_string())?;
            host.bus().publish(
                Actor::Operator,
                EventKind::FindingCandidate,
                format!("Promoted crash finding {} ({})", rec.id, rec.vuln_class),
            );
            Ok::<_, String>(rec)
        },
        |app, _, res| {
            app.dynamic_re.promoting_crash = false;
            match res {
                Ok(rec) => {
                    let id = rec.id.clone();
                    let cwe = rec.vuln_class.clone();
                    app.dynamic_re.promoted_finding = Some(rec);
                    app.toast(
                        Tone::Success,
                        format!("Promoted deduplicated finding {id} ({cwe}) to workspace."),
                    );
                }
                Err(err) => {
                    app.dynamic_re.crash_error = Some(err.clone());
                    app.toast(Tone::Danger, format!("Promote to finding failed: {err}"));
                }
            }
        },
    );
}

fn render_observer_action(app: &mut App) {
    let template = app.dynamic_re.observer_template;
    let symbol = app.dynamic_re.observer_symbol_input.clone();
    match render_observer_template(template, &symbol) {
        Ok(rendered) => {
            let sym = rendered.target_symbol.clone();
            app.dynamic_re.observer_rendered = Some(rendered);
            app.dynamic_re.observer_error = None;
            app.toast(
                Tone::Success,
                format!("Rendered read-only observer for symbol '{sym}'."),
            );
        }
        Err(err) => {
            let msg = err.to_string();
            app.dynamic_re.observer_rendered = None;
            app.dynamic_re.observer_error = Some(msg.clone());
            app.toast(Tone::Danger, format!("Observer validation failed: {msg}"));
        }
    }
}

fn build_debugger_plan_action(app: &mut App) {
    let timeout_secs = match app.dynamic_re.debugger_timeout_input.trim().parse::<u64>() {
        Ok(v) => v,
        Err(err) => {
            let msg = format!(
                "Invalid timeout_secs '{}' (must be 1..={MAX_DEBUGGER_TIMEOUT_SECS}): {err}",
                app.dynamic_re.debugger_timeout_input.trim()
            );
            app.dynamic_re.debugger_argv = None;
            app.dynamic_re.debugger_error = Some(msg.clone());
            app.toast(Tone::Danger, msg);
            return;
        }
    };

    let core_trimmed = app.dynamic_re.debugger_core_input.trim();
    let core_dump_path = if core_trimmed.is_empty() {
        None
    } else {
        Some(core_trimmed.to_string())
    };
    let target_args: Vec<String> = app
        .dynamic_re
        .debugger_args_input
        .split_whitespace()
        .map(str::to_string)
        .collect();

    let plan = DebuggerBatchPlan {
        debugger: app.dynamic_re.debugger_kind,
        binary_path: app.dynamic_re.debugger_binary_input.clone(),
        core_dump_path,
        target_args,
        timeout_secs,
    };

    match build_debugger_batch_argv(&plan) {
        Ok(argv) => {
            let count = argv.len();
            app.dynamic_re.debugger_argv = Some(argv);
            app.dynamic_re.debugger_error = None;
            app.toast(
                Tone::Success,
                format!("Built bounded debugger argv plan ({count} args)."),
            );
        }
        Err(err) => {
            let msg = err.to_string();
            app.dynamic_re.debugger_argv = None;
            app.dynamic_re.debugger_error = Some(msg.clone());
            app.toast(Tone::Danger, format!("Debugger plan rejected: {msg}"));
        }
    }
}

fn build_fuzzer_plan_action(app: &mut App) {
    let max_time_secs = match app.dynamic_re.fuzzer_time_input.trim().parse::<u64>() {
        Ok(v) => v,
        Err(err) => {
            let msg = format!(
                "Invalid max_time_secs '{}' (1..={MAX_FUZZ_TIME_SECS}): {err}",
                app.dynamic_re.fuzzer_time_input.trim()
            );
            app.dynamic_re.fuzzer_argv = None;
            app.dynamic_re.fuzzer_error = Some(msg.clone());
            app.toast(Tone::Danger, msg);
            return;
        }
    };
    let max_rss_mib = match app.dynamic_re.fuzzer_rss_input.trim().parse::<u64>() {
        Ok(v) => v,
        Err(err) => {
            let msg = format!(
                "Invalid max_rss_mib '{}' ({MIN_FUZZ_RSS_MIB}..={MAX_FUZZ_RSS_MIB}): {err}",
                app.dynamic_re.fuzzer_rss_input.trim()
            );
            app.dynamic_re.fuzzer_argv = None;
            app.dynamic_re.fuzzer_error = Some(msg.clone());
            app.toast(Tone::Danger, msg);
            return;
        }
    };
    let max_corpus_inputs = match app.dynamic_re.fuzzer_runs_input.trim().parse::<u64>() {
        Ok(v) => v,
        Err(err) => {
            let msg = format!(
                "Invalid max_corpus_inputs '{}' (1..={MAX_FUZZ_CORPUS_INPUTS}): {err}",
                app.dynamic_re.fuzzer_runs_input.trim()
            );
            app.dynamic_re.fuzzer_argv = None;
            app.dynamic_re.fuzzer_error = Some(msg.clone());
            app.toast(Tone::Danger, msg);
            return;
        }
    };

    let cfg = FuzzRunConfig {
        engine: app.dynamic_re.fuzzer_engine,
        target: app.dynamic_re.fuzzer_target_input.clone(),
        corpus_dir: app.dynamic_re.fuzzer_corpus_input.clone(),
        output_dir: app.dynamic_re.fuzzer_output_input.clone(),
        max_time_secs,
        max_rss_mib,
        max_corpus_inputs,
        minimize_crashes: app.dynamic_re.fuzzer_minimize,
    };

    match build_fuzzer_argv(&cfg) {
        Ok(argv) => {
            let count = argv.len();
            app.dynamic_re.fuzzer_argv = Some(argv);
            app.dynamic_re.fuzzer_error = None;
            app.toast(
                Tone::Success,
                format!("Built bounded fuzzer argv plan ({count} args)."),
            );
        }
        Err(err) => {
            let msg = err.to_string();
            app.dynamic_re.fuzzer_argv = None;
            app.dynamic_re.fuzzer_error = Some(msg.clone());
            app.toast(Tone::Danger, format!("Fuzzer plan rejected: {msg}"));
        }
    }
}

// ---- UTF-8 Safe Formatting & Visual Helpers -----------------------------------------------

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push('…');
    }
    out
}

/// A word the product stores in any case ("critical", "HIGH"), as a sentence-case label.
fn sentence_case(word: &str) -> String {
    let mut chars = word.chars();
    match chars.next() {
        Some(first) => first
            .to_uppercase()
            .chain(chars.flat_map(char::to_lowercase))
            .collect(),
        None => String::new(),
    }
}

fn severity_tone(severity: &str) -> Tone {
    match severity.trim().to_ascii_lowercase().as_str() {
        "critical" | "high" => Tone::Danger,
        "medium" => Tone::Warning,
        _ => Tone::Neutral,
    }
}

fn hardening_severity_tone(sev: HardeningSeverity) -> Tone {
    match sev {
        HardeningSeverity::Critical | HardeningSeverity::High => Tone::Danger,
        HardeningSeverity::Medium => Tone::Warning,
    }
}

fn hardening_severity_label(sev: HardeningSeverity) -> &'static str {
    match sev {
        HardeningSeverity::Critical => "critical",
        HardeningSeverity::High => "high",
        HardeningSeverity::Medium => "medium",
    }
}

fn hardening_category_label(cat: HardeningCategory) -> &'static str {
    match cat {
        HardeningCategory::FilesystemIntegrity => "filesystem-integrity",
        HardeningCategory::CredentialHygiene => "credential-hygiene",
        HardeningCategory::PrivilegeMinimization => "privilege-minimization",
        HardeningCategory::SyscallConfinement => "syscall-confinement",
        HardeningCategory::RootfsImmutability => "rootfs-immutability",
    }
}

fn risk_tone(risk: ActionRisk) -> Tone {
    match risk {
        ActionRisk::Passive => Tone::Neutral,
        ActionRisk::Active => Tone::Warning,
        ActionRisk::Intrusive => Tone::Danger,
    }
}

fn risk_label(risk: ActionRisk) -> &'static str {
    match risk {
        ActionRisk::Passive => "passive",
        ActionRisk::Active => "active",
        ActionRisk::Intrusive => "intrusive",
    }
}

fn metric_tile(
    cx: &Cx,
    key: &str,
    title: &str,
    value: String,
    caption: String,
    tone: Tone,
) -> El<App> {
    let t = cx.theme();
    col()
        .key(key)
        .min_w(140.0)
        .gap(space::XXS)
        .child(
            row()
                .gap(space::XS)
                .align(Align::Center)
                .child(
                    ui::text::label(t, title)
                        .min_w(0.0)
                        .tooltip(title.to_string()),
                )
                .child(ui::tag(cx, value, tone)),
        )
        .child(
            ui::text::caption(t, caption.clone())
                .min_w(0.0)
                .tooltip(caption),
        )
}

// ---- Main View ----------------------------------------------------------------------------

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let pane_w = app.pane_width(cx, Pane::DynamicRe);
    let size = app.pane_size(cx, Pane::DynamicRe);
    let tab_fold_size = if pane_w > 0.0 && pane_w < 700.0 {
        Size::Compact
    } else {
        size
    };

    let tabs = ui::segmented(
        "dynamic-re-tabs",
        "Dynamic RE & Protocols sections",
        TAB_LABELS,
    )
    .selected(Some(app.dynamic_re.tab.index()))
    .on_select(|s, _, idx| {
        s.dynamic_re.tab = DynamicReTab::from_index(idx);
        s.dynamic_re.tab_menu_open = false;
    })
    .fold(tab_fold_size, app.dynamic_re.tab_menu_open, |s, open| {
        s.dynamic_re.tab_menu_open = open;
    })
    .build(cx);

    let tabs_w = if tab_fold_size == Size::Compact {
        212.0
    } else {
        444.0
    };

    let mut tb = ui::toolbar("dynamic-re-toolbar", pane_w).start(Item::new(tabs, tabs_w));

    match app.dynamic_re.tab {
        DynamicReTab::Protocols => {
            let active_preset = app.dynamic_re.protocol_preset;
            tb = tb
                .end(
                    Item::new(
                        ui::button(
                            cx,
                            "dynamic-re-proto-load-sample",
                            "Load Sample",
                            Kind::Quiet,
                        )
                        .icon(Builtin::Download)
                        .on_press(move |s: &mut App, _| {
                            load_protocol_sample_action(s, active_preset)
                        })
                        .build(cx),
                        126.0,
                    )
                    .fold(
                        1,
                        MenuOption::new("Load Sample Capture").on_press(move |s: &mut App, _| {
                            load_protocol_sample_action(s, active_preset);
                        }),
                    ),
                )
                .end(Item::new(
                    ui::button(
                        cx,
                        "dynamic-re-proto-dissect",
                        "Dissect Capture",
                        Kind::Primary,
                    )
                    .icon(Builtin::Play)
                    .on_press(|s: &mut App, _| dissect_protocol_action(s))
                    .build(cx),
                    148.0,
                ));
        }
        DynamicReTab::CrashTriage => {
            let promote_label = if app.dynamic_re.promoting_crash {
                "Promoting…"
            } else {
                "Promote to Finding"
            };
            let can_promote =
                app.dynamic_re.crash_report.is_some() && !app.dynamic_re.promoting_crash;
            tb = tb
                .end(
                    Item::new(
                        ui::button(cx, "dynamic-re-crash-parse", "Parse Trace", Kind::Quiet)
                            .icon(Builtin::Search)
                            .on_press(|s: &mut App, _| parse_crash_action(s))
                            .build(cx),
                        120.0,
                    )
                    .fold(
                        1,
                        MenuOption::new("Parse Crash Trace").on_press(|s: &mut App, _| {
                            parse_crash_action(s);
                        }),
                    ),
                )
                .end(Item::new(
                    ui::button(cx, "dynamic-re-crash-promote", promote_label, Kind::Primary)
                        .icon(Builtin::Bug)
                        .disabled(!can_promote)
                        .on_press(|s: &mut App, _| promote_crash_action(s))
                        .build(cx),
                    166.0,
                ));
        }
        DynamicReTab::AnalysisFirmware => {
            tb = tb
                .end(
                    Item::new(
                        ui::button(
                            cx,
                            "dynamic-re-refresh-plugins",
                            "Refresh Plugins",
                            Kind::Quiet,
                        )
                        .icon(Builtin::Refresh)
                        .on_press(|s: &mut App, _| refresh_plugins_action(s))
                        .build(cx),
                        144.0,
                    )
                    .fold(
                        1,
                        MenuOption::new("Refresh Track 3 Plugins").on_press(|s: &mut App, _| {
                            refresh_plugins_action(s);
                        }),
                    ),
                )
                .end(Item::new(
                    ui::button(
                        cx,
                        "dynamic-re-rebuild-plans",
                        "Rebuild Plans",
                        Kind::Primary,
                    )
                    .icon(Builtin::Check)
                    .on_press(|s: &mut App, _| {
                        render_observer_action(s);
                        build_debugger_plan_action(s);
                        build_fuzzer_plan_action(s);
                    })
                    .build(cx),
                    136.0,
                ));
        }
    }

    let body = match app.dynamic_re.tab {
        DynamicReTab::Protocols => view_protocols_tab(app, cx, size),
        DynamicReTab::CrashTriage => view_crash_triage_tab(app, cx, size),
        DynamicReTab::AnalysisFirmware => view_analysis_firmware_tab(app, cx, size),
    };

    col()
        .key("dynamic-re-root")
        .w_full()
        .h_full()
        .child(tb.build(app, cx))
        .child(ui::divider(t))
        .child(body)
}

// ---- Tab 1: Protocol Dissector ------------------------------------------------------------

fn view_protocols_tab(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.dynamic_re;

    let format_select = ui::select("dynamic-re-proto-format", "Capture format")
        .options(PROTOCOL_FORMAT_LABELS)
        .selected(Some(st.protocol_preset.index()))
        .open(st.protocol_format_open)
        .on_open(|s, open| s.dynamic_re.protocol_format_open = open)
        .on_choose(|s, idx| {
            choose_protocol_format(&mut s.dynamic_re, ProtocolPreset::from_index(idx))
        })
        .max_w(280.0)
        .build(cx);

    let quick_samples = wrap_row()
        .gap(space::XS)
        .align(Align::Center)
        .child(
            ui::button(cx, "dynamic-re-sample-can", "CAN-bus", Kind::Ghost)
                .on_press(|s: &mut App, _| load_protocol_sample_action(s, ProtocolPreset::CanBus))
                .build(cx),
        )
        .child(
            ui::button(cx, "dynamic-re-sample-ble", "BLE GATT", Kind::Ghost)
                .on_press(|s: &mut App, _| load_protocol_sample_action(s, ProtocolPreset::BleGatt))
                .build(cx),
        )
        .child(
            ui::button(cx, "dynamic-re-sample-modbus", "Modbus TCP", Kind::Ghost)
                .on_press(|s: &mut App, _| {
                    load_protocol_sample_action(s, ProtocolPreset::ModbusTcp)
                })
                .build(cx),
        )
        .child(
            ui::button(cx, "dynamic-re-sample-pcap", "PCAP Hex", Kind::Ghost)
                .on_press(|s: &mut App, _| load_protocol_sample_action(s, ProtocolPreset::PcapHex))
                .build(cx),
        );

    let input_hint = match st.protocol_preset {
        ProtocolPreset::CanBus => {
            "Paste candump lines (e.g. can0 7E0#0227010000000000) or prefix with 'hex:' for raw 16-byte Linux can_frame records."
        }
        ProtocolPreset::BleGatt => {
            "Paste BLE GATT JSON ({ \"mitm\": false, \"characteristics\": [...] }) or line dump (0x0012 fff1 read,write value)."
        }
        ProtocolPreset::ModbusTcp => {
            "Paste Modbus/TCP ADU bytes in hex (comments starting with # are ignored)."
        }
        ProtocolPreset::PcapHex => {
            "Paste classic PCAP or PCAPNG bytes in hex (comments starting with # are ignored)."
        }
    };

    let mut left_scroll = col()
        .key("dynamic-re-proto-editor-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(
            wrap_row()
                .gap(space::SM)
                .align(Align::Center)
                .child(format_select)
                .child(quick_samples),
        )
        .child(ui::text::body(t, input_hint).color(t.colors.text_muted))
        .child(
            Textarea::new(
                "dynamic-re-proto-input",
                "Protocol capture input",
                st.protocol_input.clone(),
            )
            .min_height(260.0)
            .on_change(|s: &mut App, _, v| s.dynamic_re.protocol_input = v)
            .build(cx),
        );

    if let Some(err) = &st.protocol_error {
        left_scroll = left_scroll
            .child(Banner::callout("dynamic-re-proto-error", Tone::Danger, err.clone()).build(cx));
    }

    let left_col = col()
        .key("dynamic-re-proto-left")
        .child(ui::section_header(
            cx,
            "dynamic-re-proto-input-head",
            "Protocol Capture Input",
            std::iter::empty::<El<App>>(),
        ))
        .child(left_scroll);

    let mut right_scroll = col()
        .key("dynamic-re-proto-report-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block);

    if let Some(report) = &st.protocol_report {
        let finding_tone = if report.findings.is_empty() {
            Tone::Success
        } else if report.findings.iter().any(|f| {
            f.severity.eq_ignore_ascii_case("critical") || f.severity.eq_ignore_ascii_case("high")
        }) {
            Tone::Danger
        } else {
            Tone::Warning
        };

        let metrics_row = wrap_row()
            .key("dynamic-re-proto-metrics")
            .gap(space::LG)
            .child(metric_tile(
                cx,
                "dynamic-re-proto-packets",
                "Packets / Frames",
                report.packet_count.to_string(),
                format!("Format: {:?}", report.format),
                Tone::Neutral,
            ))
            .child(metric_tile(
                cx,
                "dynamic-re-proto-findings-count",
                "Security Findings",
                report.findings.len().to_string(),
                if report.findings.is_empty() {
                    "No protocol anomalies flagged".to_string()
                } else {
                    "Deduplicated with CWE & offset".to_string()
                },
                finding_tone,
            ))
            .child(metric_tile(
                cx,
                "dynamic-re-proto-truncated",
                "Capture Bounds",
                if report.truncated {
                    "Truncated".to_string()
                } else {
                    "Complete".to_string()
                },
                "Zero-unsafe bounded parser".to_string(),
                if report.truncated {
                    Tone::Warning
                } else {
                    Tone::Success
                },
            ));

        let mut seen_row = wrap_row()
            .key("dynamic-re-proto-seen")
            .gap(space::XS)
            .align(Align::Center)
            .child(ui::text::label(t, "Protocols seen:"));
        if report.protocols_seen.is_empty() {
            seen_row = seen_row.child(ui::tag(cx, "none", Tone::Neutral));
        } else {
            for proto in &report.protocols_seen {
                seen_row = seen_row.child(ui::tag(cx, proto.clone(), Tone::Neutral));
            }
        }

        right_scroll = right_scroll.child(metrics_row).child(seen_row);

        if report.findings.is_empty() {
            right_scroll = right_scroll.child(ui::empty_state(
                cx,
                "dynamic-re-proto-clean",
                "No protocol findings detected",
                Some("Capture parsed cleanly without plaintext credentials, unauthenticated writes, or privileged UDS services."),
                None,
            ));
        } else {
            right_scroll = right_scroll.child(ui::text::body_strong(
                t,
                format!("Protocol Findings ({})", report.findings.len()),
            ));
            for (idx, finding) in report.findings.iter().enumerate() {
                right_scroll = right_scroll
                    .child(ui::divider(t))
                    .child(view_protocol_finding_card(cx, idx, finding));
            }
        }
    } else {
        right_scroll = right_scroll.child(ui::empty_state(
            cx,
            "dynamic-re-proto-empty",
            "No capture dissected yet",
            Some("Choose CAN-bus, BLE GATT, Modbus TCP, or PCAP Hex and press Dissect Capture."),
            None,
        ));
    }

    let right_col = col()
        .key("dynamic-re-proto-right")
        .child(ui::section_header(
            cx,
            "dynamic-re-proto-report-head",
            "Dissection Report & Findings",
            std::iter::empty::<El<App>>(),
        ))
        .child(right_scroll);

    if size == Size::Wide {
        row()
            .key("dynamic-re-proto-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_col.w(440.0).shrink(0.0).h_full())
            .child(ui::vdivider(t))
            .child(right_col.grow(1.0).w(0.0).h_full())
    } else {
        col()
            .key("dynamic-re-proto-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_col.h(300.0).shrink(0.0))
            .child(ui::divider(t))
            .child(right_col.grow(1.0).h(0.0))
    }
}

fn view_protocol_finding_card(cx: &Cx, idx: usize, finding: &ProtocolFinding) -> El<App> {
    let t = cx.theme();
    col()
        .key(format!("dynamic-re-proto-finding-{idx}"))
        .w_full()
        .gap(space::XS)
        .child(
            wrap_row()
                .gap(space::XS)
                .align(Align::Center)
                .child(ui::tag(
                    cx,
                    sentence_case(&finding.severity),
                    severity_tone(&finding.severity),
                ))
                .child(ui::tag(cx, finding.cwe.clone(), Tone::Neutral))
                .child(ui::tag(
                    cx,
                    format!("offset {}", finding.offset),
                    Tone::Neutral,
                ))
                .child(
                    ui::tag(cx, truncate_chars(&finding.id, 28), Tone::Neutral)
                        .tooltip(finding.id.clone()),
                ),
        )
        .child(
            ui::text::body_strong(t, finding.title.as_str())
                .min_w(0.0)
                .tooltip(finding.title.clone()),
        )
        .child(ui::text::body(t, finding.summary.as_str()).align_self(Align::Start))
}

// ---- Tab 2: Crash Triage & Finding Promotion ----------------------------------------------

fn view_crash_triage_tab(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.dynamic_re;

    let sample_select = ui::select("dynamic-re-crash-sample", "Sample crash trace")
        .options(CRASH_SAMPLE_LABELS)
        .selected(Some(st.crash_sample.index()))
        .open(st.crash_sample_open)
        .on_open(|s, open| s.dynamic_re.crash_sample_open = open)
        .on_choose(|s, idx| load_crash_sample_action(s, CrashSample::from_index(idx)))
        .max_w(320.0)
        .build(cx);

    let target_field = ui::labeled_field(
        cx,
        "Target",
        ui::field(
            cx,
            "dynamic-re-crash-target",
            "Target label",
            st.crash_target_label.clone(),
        )
        .on_change(|s: &mut App, _, v| s.dynamic_re.crash_target_label = v)
        .build(cx)
        .w(180.0),
    );

    let mut left_scroll = col()
        .key("dynamic-re-crash-input-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(
            wrap_row()
                .gap(space::SM)
                .align(Align::Center)
                .child(sample_select)
                .child(target_field),
        )
        .child(
            ui::text::body(
                t,
                "Paste an ASan, UBSan, Frida native exception (JSON or text), GDB, or LLDB backtrace.",
            )
            .color(t.colors.text_muted),
        )
        .child(
            Textarea::new(
                "dynamic-re-crash-input",
                "Crash trace input",
                st.crash_input.clone(),
            )
            .min_height(260.0)
            .on_change(|s: &mut App, _, v| s.dynamic_re.crash_input = v)
            .build(cx),
        );

    if let Some(err) = &st.crash_error {
        left_scroll = left_scroll
            .child(Banner::callout("dynamic-re-crash-error", Tone::Danger, err.clone()).build(cx));
    }

    let left_col = col()
        .key("dynamic-re-crash-left")
        .child(ui::section_header(
            cx,
            "dynamic-re-crash-input-head",
            "Crash Trace Input",
            std::iter::empty::<El<App>>(),
        ))
        .child(left_scroll);

    let mut right_scroll = col()
        .key("dynamic-re-crash-report-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block);

    if let Some(promoted) = &st.promoted_finding {
        right_scroll = right_scroll
            .child(
                Banner::callout(
                    "dynamic-re-crash-promoted-banner",
                    Tone::Success,
                    format!(
                        "Promoted finding '{}' ({} · {}) to active workspace ledger.",
                        promoted.id, promoted.vuln_class, promoted.severity
                    ),
                )
                .build(cx),
            )
            .child(
                wrap_row().gap(space::SM).align(Align::Center).child(
                    ui::button(cx, "dynamic-re-open-findings", "Open Findings", Kind::Quiet)
                        .icon(Builtin::Bug)
                        .on_press(|s: &mut App, act: &mut Act| s.open_pane(act, Pane::Findings))
                        .build(cx),
                ),
            );
    }

    if let Some(report) = &st.crash_report {
        let fp_copy = report.fingerprint.clone();
        let fp_short = truncate_chars(&report.fingerprint, 20);

        let badges = wrap_row()
            .key("dynamic-re-crash-badges")
            .gap(space::XS)
            .align(Align::Center)
            .child(ui::tag(
                cx,
                sentence_case(&report.severity),
                severity_tone(&report.severity),
            ))
            .child(ui::tag(cx, report.cwe.clone(), Tone::Neutral))
            .child(ui::tag(cx, report.bug_class.clone(), Tone::Warning))
            .child(ui::tag(
                cx,
                format!("sanitizer: {}", report.sanitizer),
                Tone::Neutral,
            ))
            .child(ui::tag(
                cx,
                format!("{} frame(s)", report.frames.len()),
                Tone::Neutral,
            ));

        let fp_card = col()
            .key("dynamic-re-crash-fingerprint")
            .w_full()
            .gap(space::XS)
            .child(
                row()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(
                        ui::text::body_strong(t, "BLAKE3 Deduplication Fingerprint")
                            .grow(1.0)
                            .min_w(0.0)
                            .tooltip(
                                "ASLR- and temp-path-normalized BLAKE3 crash fingerprint"
                                    .to_string(),
                            ),
                    )
                    .child(ui::tag(cx, fp_short, Tone::Success).tooltip(report.fingerprint.clone()))
                    .child(
                        ui::button(cx, "dynamic-re-copy-fp", "Copy Hash", Kind::Ghost)
                            .icon(Builtin::Copy)
                            .on_press(move |s: &mut App, act: &mut Act| {
                                act.copy(fp_copy.clone());
                                s.toast(Tone::Success, "Copied BLAKE3 crash fingerprint.");
                            })
                            .build(cx),
                    ),
            )
            .child(
                ui::text::data_muted(t, report.fingerprint.clone())
                    .min_w(0.0)
                    .tooltip(report.fingerprint.clone()),
            )
            .child(ui::text::body(t, report.summary.as_str()).align_self(Align::Start));

        right_scroll = right_scroll
            .child(badges)
            .child(ui::divider(t))
            .child(fp_card)
            .child(ui::divider(t))
            .child(ui::text::body_strong(
                t,
                format!("Normalized Stack Frames ({})", report.frames.len()),
            ));

        let mut frames_col = col().key("dynamic-re-crash-frames").w_full().gap(space::SM);
        for frame in &report.frames {
            frames_col = frames_col.child(ui::divider(t)).child(
                col()
                    .key(format!("dynamic-re-crash-frame-{}", frame.index))
                    .w_full()
                    .gap(space::XXS)
                    .child(
                        wrap_row()
                            .gap(space::XS)
                            .align(Align::Center)
                            .child(ui::tag(cx, format!("#{}", frame.index), Tone::Neutral))
                            .child(
                                ui::text::body_strong(t, frame.function.as_str())
                                    .min_w(0.0)
                                    .tooltip(frame.function.clone()),
                            ),
                    )
                    .child(
                        ui::text::data_muted(t, frame.location.as_str())
                            .min_w(0.0)
                            .tooltip(frame.location.clone()),
                    ),
            );
        }
        right_scroll = right_scroll.child(frames_col);
    } else {
        right_scroll = right_scroll.child(ui::empty_state(
            cx,
            "dynamic-re-crash-empty",
            "No crash triaged yet",
            Some("Load a sample ASan/UBSan/Frida/GDB trace or paste your own, then press Parse Trace."),
            None,
        ));
    }

    let right_col = col()
        .key("dynamic-re-crash-right")
        .child(ui::section_header(
            cx,
            "dynamic-re-crash-report-head",
            "Triage Classification & Stack Frames",
            std::iter::empty::<El<App>>(),
        ))
        .child(right_scroll);

    if size == Size::Wide {
        row()
            .key("dynamic-re-crash-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_col.w(440.0).shrink(0.0).h_full())
            .child(ui::vdivider(t))
            .child(right_col.grow(1.0).w(0.0).h_full())
    } else {
        col()
            .key("dynamic-re-crash-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_col.h(300.0).shrink(0.0))
            .child(ui::divider(t))
            .child(right_col.grow(1.0).h(0.0))
    }
}

// ---- Tab 3: Analysis, Bounded Argv Plans, Firmware Checklist & Track 3 Plugins ------------

fn view_analysis_firmware_tab(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.dynamic_re;

    // --- Left Column: Observer Generator + Debugger Argv + Fuzzer Argv ---
    let observer_select = ui::select("dynamic-re-observer-template", "Observer template")
        .options(OBSERVER_TEMPLATE_LABELS)
        .selected(Some(observer_template_index(st.observer_template)))
        .open(st.observer_template_open)
        .on_open(|s, open| s.dynamic_re.observer_template_open = open)
        .on_choose(|s, idx| {
            let tmpl = observer_template_from_index(idx);
            s.dynamic_re.observer_template = tmpl;
            s.dynamic_re.observer_template_open = false;
            if tmpl == TelemetryObserverTemplate::SymbolCallObserver
                && s.dynamic_re.observer_symbol_input.trim().is_empty()
            {
                s.dynamic_re.observer_symbol_input = "parse_packet".to_string();
            }
            render_observer_action(s);
        })
        .max_w(240.0)
        .build(cx);

    let observer_sym_field = ui::labeled_field(
        cx,
        "Symbol",
        ui::field(
            cx,
            "dynamic-re-observer-symbol",
            "Symbol override (optional)",
            st.observer_symbol_input.clone(),
        )
        .on_change(|s: &mut App, _, v| s.dynamic_re.observer_symbol_input = v)
        .build(cx)
        .w(200.0),
    );

    let observer_script_copy = st
        .observer_rendered
        .as_ref()
        .map(|r| r.observer_script.clone())
        .unwrap_or_default();

    let mut left_scroll = col()
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(ui::text::body_strong(
            t,
            "Read-Only Telemetry Observer Template",
        ))
        .child(
            wrap_row()
                .gap(space::SM)
                .align(Align::Center)
                .child(observer_select)
                .child(observer_sym_field)
                .child(
                    ui::button(
                        cx,
                        "dynamic-re-observer-render",
                        "Render Observer",
                        Kind::Quiet,
                    )
                    .icon(Builtin::CodeXml)
                    .on_press(|s: &mut App, _| render_observer_action(s))
                    .build(cx),
                )
                .child(
                    ui::button(cx, "dynamic-re-observer-copy", "Copy Script", Kind::Ghost)
                        .icon(Builtin::Copy)
                        .disabled(observer_script_copy.is_empty())
                        .on_press(move |s: &mut App, act: &mut Act| {
                            act.copy(observer_script_copy.clone());
                            s.toast(Tone::Success, "Copied read-only telemetry observer script.");
                        })
                        .build(cx),
                ),
        );

    let mut observer_editor = None;
    if let Some(err) = &st.observer_error {
        left_scroll = left_scroll.child(
            Banner::callout("dynamic-re-observer-error", Tone::Danger, err.clone()).build(cx),
        );
    } else if let Some(rendered) = &st.observer_rendered {
        let editor = CodeEditor::new(
            "dynamic-re-observer-editor",
            "Read-only telemetry observer script",
            rendered.observer_script.clone(),
        )
        .language("javascript")
        .read_only(true)
        .line_numbers(false)
        .min_height(150.0);

        left_scroll = left_scroll.child(
            col()
                .key("dynamic-re-observer-preview")
                .w_full()
                .gap(space::XS)
                .child(
                    wrap_row()
                        .gap(space::XS)
                        .align(Align::Center)
                        .child(ui::tag(
                            cx,
                            if rendered.read_only {
                                "read_only: true"
                            } else {
                                "read_only: false"
                            },
                            Tone::Success,
                        ))
                        .child(ui::tag(cx, rendered.target_symbol.clone(), Tone::Neutral))
                        .child(ui::tag(cx, rendered.template.as_str(), Tone::Neutral)),
                )
                .child(
                    ui::text::body(t, rendered.description.as_str())
                        .color(t.colors.text_muted)
                        .align_self(Align::Start),
                ),
        );
        observer_editor = Some(ui::code_editor(cx, "dynamic-re-observer-code", editor));
    }

    // The observer script is an editor region: edge to edge between hairlines.
    let mut plans_scroll = col()
        .key("dynamic-re-plans-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .child(left_scroll);
    if let Some(editor) = observer_editor {
        plans_scroll = plans_scroll
            .child(ui::divider(t))
            .child(col().w_full().h(176.0).shrink(0.0).child(editor));
    }
    plans_scroll = plans_scroll.child(ui::divider(t));

    // Bounded Debugger Batch Plan
    let mut left_scroll = col()
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(ui::text::body_strong(
            t,
            "Bounded Batch Debugger Plan (GDB / LLDB)",
        ));

    let dbg_select = ui::select("dynamic-re-debugger-kind", "Debugger engine")
        .options(DEBUGGER_KIND_LABELS)
        .selected(Some(debugger_kind_index(st.debugger_kind)))
        .open(st.debugger_kind_open)
        .on_open(|s, open| s.dynamic_re.debugger_kind_open = open)
        .on_choose(|s, idx| {
            s.dynamic_re.debugger_kind = debugger_kind_from_index(idx);
            s.dynamic_re.debugger_kind_open = false;
            build_debugger_plan_action(s);
        })
        .max_w(240.0)
        .build(cx);

    let dbg_bin_field = ui::labeled_field(
        cx,
        "Binary",
        ui::field(
            cx,
            "dynamic-re-debugger-binary",
            "Relative binary path",
            st.debugger_binary_input.clone(),
        )
        .on_change(|s: &mut App, _, v| s.dynamic_re.debugger_binary_input = v)
        .build(cx)
        .w(190.0),
    );

    let dbg_core_field = ui::labeled_field(
        cx,
        "Core",
        ui::field(
            cx,
            "dynamic-re-debugger-core",
            "Core dump path (optional)",
            st.debugger_core_input.clone(),
        )
        .on_change(|s: &mut App, _, v| s.dynamic_re.debugger_core_input = v)
        .build(cx)
        .w(190.0),
    );

    let dbg_timeout_field = ui::labeled_field(
        cx,
        "Timeout",
        ui::field(
            cx,
            "dynamic-re-debugger-timeout",
            "Timeout s",
            st.debugger_timeout_input.clone(),
        )
        .on_change(|s: &mut App, _, v| s.dynamic_re.debugger_timeout_input = v)
        .build(cx)
        .w(96.0),
    );

    let dbg_args_field = ui::labeled_field(
        cx,
        "Args",
        ui::field(
            cx,
            "dynamic-re-debugger-args",
            "Target args",
            st.debugger_args_input.clone(),
        )
        .on_change(|s: &mut App, _, v| s.dynamic_re.debugger_args_input = v)
        .build(cx)
        .w(200.0),
    );

    let dbg_copy = st
        .debugger_argv
        .as_deref()
        .map(format_argv_shell_preview)
        .unwrap_or_default();

    left_scroll = left_scroll
        .child(
            wrap_row()
                .gap(space::SM)
                .align(Align::Center)
                .child(dbg_select)
                .child(dbg_bin_field)
                .child(dbg_timeout_field),
        )
        .child(
            wrap_row()
                .gap(space::SM)
                .align(Align::Center)
                .child(dbg_core_field)
                .child(dbg_args_field)
                .child(
                    ui::button(
                        cx,
                        "dynamic-re-debugger-build",
                        "Preview Debugger",
                        Kind::Quiet,
                    )
                    .icon(Builtin::SquareTerminal)
                    .on_press(|s: &mut App, _| build_debugger_plan_action(s))
                    .build(cx),
                )
                .child(
                    ui::button(cx, "dynamic-re-debugger-copy", "Copy", Kind::Ghost)
                        .icon(Builtin::Copy)
                        .disabled(dbg_copy.is_empty())
                        .on_press(move |s: &mut App, act: &mut Act| {
                            act.copy(dbg_copy.clone());
                            s.toast(Tone::Success, "Copied bounded debugger command.");
                        })
                        .build(cx),
                ),
        );

    if let Some(err) = &st.debugger_error {
        left_scroll = left_scroll.child(
            Banner::callout("dynamic-re-debugger-error", Tone::Danger, err.clone()).build(cx),
        );
    } else if let Some(argv) = &st.debugger_argv {
        let preview = format_argv_shell_preview(argv);
        left_scroll = left_scroll.child(
            col()
                .key("dynamic-re-debugger-preview")
                .w_full()
                .gap(space::XS)
                .child(
                    wrap_row()
                        .gap(space::XS)
                        .align(Align::Center)
                        .child(ui::tag(cx, "non-shell argv", Tone::Success))
                        .child(ui::tag(cx, format!("{} args", argv.len()), Tone::Neutral))
                        .child(ui::tag(
                            cx,
                            format!("max {MAX_DEBUGGER_TIMEOUT_SECS}s"),
                            Tone::Neutral,
                        )),
                )
                .child(
                    ui::text::data(t, preview.clone())
                        .min_w(0.0)
                        .tooltip(preview),
                ),
        );
    }

    // Bounded QA Fuzzer Plan
    left_scroll = left_scroll.child(ui::divider(t)).child(
        ui::text::body_strong(
            t,
            "Bounded QA Fuzzer Plan (libFuzzer / AFL++ / cargo-fuzz / Foundry / Echidna)",
        )
        .min_w(0.0)
        .tooltip("Bounded QA Fuzzer Plan (libFuzzer / AFL++ / cargo-fuzz / Foundry / Echidna)"),
    );

    let fuzz_select = ui::select("dynamic-re-fuzzer-engine", "Fuzzer engine")
        .options(FUZZER_ENGINE_LABELS)
        .selected(Some(fuzzer_engine_index(st.fuzzer_engine)))
        .open(st.fuzzer_engine_open)
        .on_open(|s, open| s.dynamic_re.fuzzer_engine_open = open)
        .on_choose(|s, idx| {
            s.dynamic_re.fuzzer_engine = fuzzer_engine_from_index(idx);
            s.dynamic_re.fuzzer_engine_open = false;
            build_fuzzer_plan_action(s);
        })
        .max_w(190.0)
        .build(cx);

    let fuzz_target_field = ui::labeled_field(
        cx,
        "Target",
        ui::field(
            cx,
            "dynamic-re-fuzzer-target",
            "Relative target",
            st.fuzzer_target_input.clone(),
        )
        .on_change(|s: &mut App, _, v| s.dynamic_re.fuzzer_target_input = v)
        .build(cx)
        .w(190.0),
    );

    let fuzz_corpus_field = ui::labeled_field(
        cx,
        "Corpus",
        ui::field(
            cx,
            "dynamic-re-fuzzer-corpus",
            "Corpus dir",
            st.fuzzer_corpus_input.clone(),
        )
        .on_change(|s: &mut App, _, v| s.dynamic_re.fuzzer_corpus_input = v)
        .build(cx)
        .w(170.0),
    );

    let fuzz_out_field = ui::labeled_field(
        cx,
        "Output",
        ui::field(
            cx,
            "dynamic-re-fuzzer-output",
            "Output dir",
            st.fuzzer_output_input.clone(),
        )
        .on_change(|s: &mut App, _, v| s.dynamic_re.fuzzer_output_input = v)
        .build(cx)
        .w(160.0),
    );

    let fuzz_time_field = ui::labeled_field(
        cx,
        "Max sec",
        ui::field(
            cx,
            "dynamic-re-fuzzer-time",
            "Max sec",
            st.fuzzer_time_input.clone(),
        )
        .on_change(|s: &mut App, _, v| s.dynamic_re.fuzzer_time_input = v)
        .build(cx)
        .w(96.0),
    );

    let fuzz_rss_field = ui::labeled_field(
        cx,
        "RSS MiB",
        ui::field(
            cx,
            "dynamic-re-fuzzer-rss",
            "RSS MiB",
            st.fuzzer_rss_input.clone(),
        )
        .on_change(|s: &mut App, _, v| s.dynamic_re.fuzzer_rss_input = v)
        .build(cx)
        .w(96.0),
    );

    let fuzz_runs_field = ui::labeled_field(
        cx,
        "Runs",
        ui::field(
            cx,
            "dynamic-re-fuzzer-runs",
            "Max runs",
            st.fuzzer_runs_input.clone(),
        )
        .on_change(|s: &mut App, _, v| s.dynamic_re.fuzzer_runs_input = v)
        .build(cx)
        .w(108.0),
    );

    let fuzz_copy = st
        .fuzzer_argv
        .as_deref()
        .map(format_argv_shell_preview)
        .unwrap_or_default();

    left_scroll = left_scroll
        .child(
            wrap_row()
                .gap(space::SM)
                .align(Align::Center)
                .child(fuzz_select)
                .child(fuzz_target_field),
        )
        .child(
            wrap_row()
                .gap(space::SM)
                .align(Align::Center)
                .child(fuzz_corpus_field)
                .child(fuzz_out_field),
        )
        .child(
            wrap_row()
                .gap(space::SM)
                .align(Align::Center)
                .child(fuzz_time_field)
                .child(fuzz_rss_field)
                .child(fuzz_runs_field)
                .child(
                    ui::chip_toggle(
                        cx,
                        "dynamic-re-fuzzer-minimize",
                        "Minimize Crashes",
                        st.fuzzer_minimize,
                    )
                    .on_change(|s: &mut App, _, on| {
                        s.dynamic_re.fuzzer_minimize = on;
                        build_fuzzer_plan_action(s);
                    })
                    .build(cx),
                )
                .child(
                    ui::button(cx, "dynamic-re-fuzzer-build", "Preview Fuzzer", Kind::Quiet)
                        .icon(Builtin::Zap)
                        .on_press(|s: &mut App, _| build_fuzzer_plan_action(s))
                        .build(cx),
                )
                .child(
                    ui::button(cx, "dynamic-re-fuzzer-copy", "Copy", Kind::Ghost)
                        .icon(Builtin::Copy)
                        .disabled(fuzz_copy.is_empty())
                        .on_press(move |s: &mut App, act: &mut Act| {
                            act.copy(fuzz_copy.clone());
                            s.toast(Tone::Success, "Copied bounded fuzzer command.");
                        })
                        .build(cx),
                ),
        );

    if let Some(err) = &st.fuzzer_error {
        left_scroll = left_scroll
            .child(Banner::callout("dynamic-re-fuzzer-error", Tone::Danger, err.clone()).build(cx));
    } else if let Some(argv) = &st.fuzzer_argv {
        let preview = format_argv_shell_preview(argv);
        left_scroll = left_scroll.child(
            col()
                .key("dynamic-re-fuzzer-preview")
                .w_full()
                .gap(space::XS)
                .child(
                    wrap_row()
                        .gap(space::XS)
                        .align(Align::Center)
                        .child(ui::tag(cx, "bounded non-shell argv", Tone::Success))
                        .child(ui::tag(cx, format!("{} args", argv.len()), Tone::Neutral))
                        .child(ui::tag(
                            cx,
                            format!(
                                "caps: <= {MAX_FUZZ_TIME_SECS}s · <= {MAX_FUZZ_RSS_MIB} MiB · <= {MAX_FUZZ_CORPUS_INPUTS} runs"
                            ),
                            Tone::Neutral,
                        )),
                )
                .child(
                    ui::text::data(t, preview.clone())
                        .min_w(0.0)
                        .tooltip(preview),
                ),
        );
    }

    let left_col = col()
        .key("dynamic-re-analysis-left")
        .child(ui::section_header(
            cx,
            "dynamic-re-plans-head",
            "Observer Templates & Bounded Argv Plans",
            std::iter::empty::<El<App>>(),
        ))
        .child(plans_scroll.child(left_scroll));

    // --- Right Column: Firmware Hardening Checklist + 6 Track 3 Plugins + W15 Workflow ---
    let mut right_scroll = col()
        .key("dynamic-re-firmware-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block);

    let fw_heading = format!(
        "Firmware & Isolation Hardening Checklist ({})",
        st.firmware_checklist.items.len()
    );
    right_scroll = right_scroll.child(
        wrap_row()
            .gap(space::SM)
            .align(Align::Center)
            .child(
                ui::text::body_strong(t, fw_heading.clone())
                    .min_w(0.0)
                    .tooltip(fw_heading),
            )
            .child(ui::tag(
                cx,
                format!("schema v{}", st.firmware_checklist.schema_version),
                Tone::Neutral,
            )),
    );

    for (idx, item) in st.firmware_checklist.items.iter().enumerate() {
        if idx > 0 {
            right_scroll = right_scroll.child(ui::divider(t));
        }
        right_scroll = right_scroll.child(view_firmware_check_card(cx, item));
    }

    right_scroll = right_scroll.child(ui::divider(t));

    let plugins = if st.track3_plugins.is_empty() {
        load_track3_plugins_summary()
    } else {
        st.track3_plugins.clone()
    };

    right_scroll = right_scroll.child(
        row()
            .gap(space::SM)
            .align(Align::Center)
            .child(
                ui::text::body_strong(t, format!("Track 3 Dynamic RE Plugins ({})", plugins.len()))
                    .grow(1.0)
                    .min_w(0.0)
                    .tooltip("frida, ghidra, aflpp, foundry, binwalk, qemu".to_string()),
            )
            .child(
                ui::button(cx, "dynamic-re-open-tools", "Open Tools", Kind::Quiet)
                    .icon(Builtin::Wrench)
                    .on_press(|s: &mut App, act: &mut Act| s.open_pane(act, Pane::Tools))
                    .build(cx),
            ),
    );

    for (idx, plugin) in plugins.iter().enumerate() {
        if idx > 0 {
            right_scroll = right_scroll.child(ui::divider(t));
        }
        let mut tags = wrap_row()
            .gap(space::XS)
            .align(Align::Center)
            .child(ui::tag(cx, format!("v{}", plugin.version), Tone::Neutral))
            .child(ui::tag(cx, format!("Tier {}", plugin.tier), Tone::Neutral))
            .child(ui::tag(cx, risk_label(plugin.risk), risk_tone(plugin.risk)))
            .child(ui::tag(
                cx,
                if plugin.installed_on_path {
                    "On PATH"
                } else {
                    "Not installed"
                },
                if plugin.installed_on_path {
                    Tone::Success
                } else {
                    Tone::Neutral
                },
            ));
        for cap in &plugin.capabilities {
            tags = tags.child(ui::tag(cx, cap.clone(), Tone::Neutral));
        }

        right_scroll = right_scroll.child(
            col()
                .key(format!("dynamic-re-plugin-{}", plugin.id))
                .w_full()
                .gap(space::XS)
                .child(
                    ui::text::body_strong(t, plugin.name.as_str())
                        .min_w(0.0)
                        .tooltip(plugin.name.clone()),
                )
                .child(tags)
                .child(ui::text::body(t, plugin.summary.as_str()).align_self(Align::Start)),
        );
    }

    right_scroll = right_scroll.child(ui::divider(t));

    if let Some(wf) = &st.w15_workflow {
        let mut wf_tags = wrap_row()
            .gap(space::XS)
            .align(Align::Center)
            .child(ui::tag(cx, wf.id.clone(), Tone::Neutral))
            .child(ui::tag(
                cx,
                format!("{} nodes", wf.nodes.len()),
                Tone::Neutral,
            ))
            .child(ui::tag(
                cx,
                format!("max_risk: {}", risk_label(wf.safety.max_risk)),
                risk_tone(wf.safety.max_risk),
            ));
        for std_ref in &wf.standards {
            wf_tags = wf_tags.child(ui::tag(cx, std_ref.clone(), Tone::Neutral));
        }

        right_scroll = right_scroll
            .child(
                row()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(
                        ui::text::body_strong(t, wf.name.as_str())
                            .grow(1.0)
                            .min_w(0.0)
                            .tooltip(wf.name.clone()),
                    )
                    .child(
                        ui::button(
                            cx,
                            "dynamic-re-open-workflows",
                            "Open Workflows",
                            Kind::Quiet,
                        )
                        .icon(Builtin::ListChecks)
                        .on_press(|s: &mut App, act: &mut Act| s.open_pane(act, Pane::Workflows))
                        .build(cx),
                    ),
            )
            .child(wf_tags)
            .child(ui::text::body(t, wf.summary.as_str()).align_self(Align::Start));

        for (idx, node) in wf.nodes.iter().enumerate() {
            if idx > 0 {
                right_scroll = right_scroll.child(ui::divider(t));
            }
            let next_str = if node.next.is_empty() {
                "terminal".to_string()
            } else {
                format!("-> {}", node.next.join(", "))
            };
            right_scroll = right_scroll.child(
                col()
                    .key(format!("dynamic-re-w15-node-{idx}"))
                    .w_full()
                    .gap(space::XXS)
                    .child(
                        wrap_row()
                            .gap(space::XS)
                            .align(Align::Center)
                            .child(ui::tag(cx, node.id.clone(), Tone::Neutral))
                            .child(ui::tag(cx, risk_label(node.risk), risk_tone(node.risk)))
                            .child(ui::tag(cx, next_str, Tone::Neutral)),
                    )
                    .child(
                        ui::text::body_strong(t, node.title.as_str())
                            .min_w(0.0)
                            .tooltip(node.title.clone()),
                    ),
            );
        }
    }

    let right_col = col()
        .key("dynamic-re-analysis-right")
        .child(ui::section_header(
            cx,
            "dynamic-re-firmware-head",
            "Firmware Checklist, Track 3 Plugins & W15 DAG",
            std::iter::empty::<El<App>>(),
        ))
        .child(right_scroll);

    if size == Size::Wide {
        row()
            .key("dynamic-re-analysis-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_col.w(470.0).shrink(0.0).h_full())
            .child(ui::vdivider(t))
            .child(right_col.grow(1.0).w(0.0).h_full())
    } else {
        col()
            .key("dynamic-re-analysis-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_col.h(340.0).shrink(0.0))
            .child(ui::divider(t))
            .child(right_col.grow(1.0).h(0.0))
    }
}

fn view_firmware_check_card(cx: &Cx, item: &FirmwareAuditCheckItem) -> El<App> {
    let t = cx.theme();
    col()
        .key(format!("dynamic-re-fw-check-{}", item.id))
        .w_full()
        .gap(space::XS)
        .child(
            wrap_row()
                .gap(space::XS)
                .align(Align::Center)
                .child(ui::tag(
                    cx,
                    sentence_case(hardening_severity_label(item.severity)),
                    hardening_severity_tone(item.severity),
                ))
                .child(ui::tag(
                    cx,
                    hardening_category_label(item.category),
                    Tone::Neutral,
                ))
                .child(ui::tag(cx, item.standard_ref.clone(), Tone::Neutral))
                .child(ui::tag(cx, item.id.clone(), Tone::Neutral)),
        )
        .child(
            ui::text::body_strong(t, item.title.as_str())
                .min_w(0.0)
                .tooltip(item.title.clone()),
        )
        .child(ui::text::body(t, item.verification_goal.as_str()).align_self(Align::Start))
}

// ---- Unit Tests ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use penta_core::WorkspaceStore;

    use super::*;

    #[test]
    fn protocol_dissector_parses_all_four_sample_formats_and_rejects_corrupt_hex()
    -> Result<(), Box<dyn std::error::Error>> {
        // CAN-bus candump + CAN-FD UDS
        let can_raw = sample_protocol_capture(ProtocolPreset::CanBus);
        let can_rep = dissect_protocol_input(ProtocolPreset::CanBus, &can_raw)?;
        assert_eq!(can_rep.format, CaptureFormat::CanBus);
        assert_eq!(can_rep.packet_count, 4);
        assert!(can_rep.protocols_seen.iter().any(|p| p == "uds"));
        assert!(
            can_rep
                .findings
                .iter()
                .any(|f| f.cwe == "CWE-494" && f.severity == "critical")
        );

        // BLE GATT JSON
        let ble_raw = sample_protocol_capture(ProtocolPreset::BleGatt);
        let ble_rep = dissect_protocol_input(ProtocolPreset::BleGatt, &ble_raw)?;
        assert_eq!(ble_rep.format, CaptureFormat::BleGatt);
        assert_eq!(ble_rep.packet_count, 2);
        assert!(ble_rep.findings.iter().any(|f| f.cwe == "CWE-306"));
        assert!(ble_rep.findings.iter().any(|f| f.cwe == "CWE-319"));

        // Modbus TCP hex
        let modbus_raw = sample_protocol_capture(ProtocolPreset::ModbusTcp);
        let modbus_rep = dissect_protocol_input(ProtocolPreset::ModbusTcp, &modbus_raw)?;
        assert_eq!(modbus_rep.format, CaptureFormat::ModbusTcp);
        assert_eq!(modbus_rep.packet_count, 5);
        assert_eq!(modbus_rep.findings.len(), 4);

        // PCAP hex
        let pcap_raw = sample_protocol_capture(ProtocolPreset::PcapHex);
        let pcap_rep = dissect_protocol_input(ProtocolPreset::PcapHex, &pcap_raw)?;
        assert_eq!(pcap_rep.format, CaptureFormat::Pcap);
        assert_eq!(pcap_rep.packet_count, 3);
        assert!(pcap_rep.protocols_seen.iter().any(|p| p == "http"));
        assert!(pcap_rep.protocols_seen.iter().any(|p| p == "telnet"));
        assert!(pcap_rep.protocols_seen.iter().any(|p| p == "mqtt"));
        assert!(pcap_rep.findings.len() >= 3);

        // Odd-length or invalid hex fails cleanly
        assert!(dissect_protocol_input(ProtocolPreset::ModbusTcp, "00 01 0").is_err());
        assert!(dissect_protocol_input(ProtocolPreset::PcapHex, "ZZ YY").is_err());
        Ok(())
    }

    #[test]
    fn crash_triage_parses_all_samples_and_promotes_deduplicated_finding()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;

        for sample in [
            CrashSample::AsanUaf,
            CrashSample::AsanHeapOverflow,
            CrashSample::UbsanSignedOverflow,
            CrashSample::FridaJson,
            CrashSample::GdbSegv,
        ] {
            let report = parse_crash_trace(sample_crash_trace(sample))?;
            assert_eq!(report.fingerprint.len(), 64);
            assert!(!report.frames.is_empty());
            assert!(report.cwe.starts_with("CWE-"));
        }

        let uaf_report = parse_crash_trace(sample_crash_trace(CrashSample::AsanUaf))?;
        assert_eq!(uaf_report.cwe, "CWE-416");
        assert_eq!(uaf_report.severity, "critical");

        let first = promote_crash_to_finding(&store, &uaf_report, "firmware-parser")?;
        let second = promote_crash_to_finding(&store, &uaf_report, "firmware-parser")?;
        assert_eq!(first.id, second.id);
        assert!(first.id.starts_with("crash-"));
        assert_eq!(first.vuln_class, "CWE-416");
        assert_eq!(first.asset_id.as_deref(), Some("target:firmware-parser"));
        assert_eq!(store.list_findings()?.len(), 1);
        Ok(())
    }

    #[test]
    fn observer_template_validates_symbols_and_rejects_script_injection()
    -> Result<(), Box<dyn std::error::Error>> {
        let default_tls = render_observer_template(TelemetryObserverTemplate::TlsPinningAudit, "")?;
        assert!(default_tls.read_only);
        assert_eq!(default_tls.target_symbol, "SSL_CTX_set_verify");
        assert!(default_tls.observer_script.contains("read_only_audit"));

        let custom = render_observer_template(
            TelemetryObserverTemplate::SymbolCallObserver,
            "ns::parse_frame_v2",
        )?;
        assert!(custom.read_only);
        assert_eq!(custom.target_symbol, "ns::parse_frame_v2");

        // Reject missing symbol for SymbolCallObserver
        assert!(
            render_observer_template(TelemetryObserverTemplate::SymbolCallObserver, "  ").is_err()
        );

        // Reject script injection characters
        assert!(
            render_observer_template(
                TelemetryObserverTemplate::TlsPinningAudit,
                "SSL_read\"; process.exit(1);//"
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn debugger_and_fuzzer_argv_builders_enforce_safety_bounds()
    -> Result<(), Box<dyn std::error::Error>> {
        let gdb_argv = build_debugger_batch_argv(&DebuggerBatchPlan {
            debugger: DebuggerKind::Gdb,
            binary_path: "bin/target".to_string(),
            core_dump_path: None,
            target_args: vec!["--input".to_string(), "samples/in.bin".to_string()],
            timeout_secs: 60,
        })?;
        assert_eq!(gdb_argv.first().map(String::as_str), Some("gdb"));
        assert!(gdb_argv.contains(&"--nx".to_string()));
        assert!(gdb_argv.contains(&"--batch".to_string()));

        let lldb_argv = build_debugger_batch_argv(&DebuggerBatchPlan {
            debugger: DebuggerKind::Lldb,
            binary_path: "bin/target".to_string(),
            core_dump_path: Some("crashes/core.1".to_string()),
            target_args: Vec::new(),
            timeout_secs: 90,
        })?;
        assert_eq!(lldb_argv.first().map(String::as_str), Some("lldb"));
        assert!(lldb_argv.contains(&"--no-lldbinit".to_string()));

        // Path traversal & unbounded timeout must be rejected
        assert!(
            build_debugger_batch_argv(&DebuggerBatchPlan {
                debugger: DebuggerKind::Gdb,
                binary_path: "../etc/passwd".to_string(),
                core_dump_path: None,
                target_args: Vec::new(),
                timeout_secs: 60,
            })
            .is_err()
        );
        assert!(
            build_debugger_batch_argv(&DebuggerBatchPlan {
                debugger: DebuggerKind::Gdb,
                binary_path: "bin/target".to_string(),
                core_dump_path: None,
                target_args: Vec::new(),
                timeout_secs: MAX_DEBUGGER_TIMEOUT_SECS + 1,
            })
            .is_err()
        );

        // Bounded fuzzer argv across engines
        for engine in [
            FuzzerEngine::LibFuzzer,
            FuzzerEngine::AflPlusPlus,
            FuzzerEngine::CargoFuzz,
            FuzzerEngine::Foundry,
            FuzzerEngine::Echidna,
        ] {
            let argv = build_fuzzer_argv(&FuzzRunConfig {
                engine,
                target: "bin/fuzz_target".to_string(),
                corpus_dir: "corpus/seed".to_string(),
                output_dir: "artifacts/out".to_string(),
                max_time_secs: 120,
                max_rss_mib: 512,
                max_corpus_inputs: 5_000,
                minimize_crashes: true,
            })?;
            assert!(!argv.is_empty());
        }

        // Unbounded fuzzer RSS must fail
        assert!(
            build_fuzzer_argv(&FuzzRunConfig {
                engine: FuzzerEngine::AflPlusPlus,
                target: "bin/fuzz_target".to_string(),
                corpus_dir: "corpus/seed".to_string(),
                output_dir: "artifacts/out".to_string(),
                max_time_secs: 120,
                max_rss_mib: MAX_FUZZ_RSS_MIB + 1,
                max_corpus_inputs: 1_000,
                minimize_crashes: false,
            })
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn firmware_checklist_track3_plugins_and_w15_workflow_are_populated()
    -> Result<(), Box<dyn std::error::Error>> {
        let checklist = default_firmware_hardening_checklist();
        assert_eq!(checklist.schema_version, "1.0.0");
        assert!(checklist.items.len() >= 5);
        assert!(
            checklist
                .items
                .iter()
                .any(|item| item.category == HardeningCategory::CredentialHygiene)
        );

        let plugins = load_track3_plugins_summary();
        let ids: Vec<&str> = plugins.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["frida", "ghidra", "aflpp", "foundry", "binwalk", "qemu"]
        );
        assert!(plugins.iter().all(|p| p.tier == 2));

        let wf = w15_workflow_summary().ok_or("W15 dynamic-re-fuzz-firmware must exist")?;
        assert_eq!(wf.id, "dynamic-re-fuzz-firmware");
        assert!(!wf.nodes.is_empty());
        Ok(())
    }

    #[test]
    fn utf8_truncation_and_state_defaults_are_safe() {
        let multibyte = "αβγδεζηθικλμνξο";
        assert_eq!(truncate_chars(multibyte, 5), "αβγδε…");
        assert_eq!(truncate_chars("short", 10), "short");

        let st = State::default();
        assert!(st.protocol_report.is_some());
        assert!(st.crash_report.is_some());
        assert!(st.observer_rendered.is_some());
        assert!(st.debugger_argv.is_some());
        assert!(st.fuzzer_argv.is_some());
        assert!(st.w15_workflow.is_some());
    }

    #[test]
    fn choosing_a_format_keeps_the_paste_and_drops_the_old_report() {
        let mut st = State {
            protocol_input: "00 01 00 00 00 06 01 03 00 00 00 01".to_string(),
            ..State::default()
        };
        choose_protocol_format(&mut st, ProtocolPreset::ModbusTcp);
        assert_eq!(st.protocol_preset, ProtocolPreset::ModbusTcp);
        assert_eq!(st.protocol_input, "00 01 00 00 00 06 01 03 00 00 00 01");
        assert!(st.protocol_report.is_none());
    }

    #[test]
    fn severity_tags_are_sentence_case() {
        assert_eq!(sentence_case("CRITICAL"), "Critical");
        assert_eq!(sentence_case("high"), "High");
        assert_eq!(sentence_case(""), "");
    }
}
