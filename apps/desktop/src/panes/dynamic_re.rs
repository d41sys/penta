//! Native Dynamic RE & Protocols (`W15`) pane.
//!
//! Wires directly in-process to `penta-core` (`protocols`, `crash_triage`, `WorkspaceStore`),
//! `penta-plugins` (`dynamic_re`), `penta-workflow` (`dynamic-re-fuzz-firmware`), and the
//! Track 3 binary/fuzz/firmware plugin registry (`frida`, `ghidra`, `aflpp`, `foundry`,
//! `binwalk`, `qemu`).

use std::collections::BTreeMap;

use penta_core::crash_triage::{CrashTriageReport, parse_crash_trace, promote_crash_to_finding};
use penta_core::protocols::{CaptureFormat, ProtocolCaptureReport, ProtocolError, dissect_capture};
use penta_core::{Actor, EventKind, FindingRecord};
use penta_plugins::{
    DebuggerBatchPlan, DebuggerKind, DynamicReError, FirmwareAuditChecklist, FuzzRunConfig,
    FuzzerEngine, HardeningCategory, HardeningSeverity, MAX_DEBUGGER_TIMEOUT_SECS,
    MAX_FUZZ_CORPUS_INPUTS, MAX_FUZZ_RSS_MIB, MAX_FUZZ_TIME_SECS, MIN_FUZZ_RSS_MIB,
    RenderedTelemetryObserver, TelemetryObserverTemplate, build_debugger_batch_argv,
    build_fuzzer_argv, default_firmware_hardening_checklist, render_telemetry_observer,
    validate_symbol_identifier,
};
use penta_policy::ActionRisk;
use penta_workflow::{WorkflowSpec, find_builtin_workflow};
use weft::kit::{Banner, CodeEditor, MenuOption, Tone};
use weft::{Act, Builtin, Cx, El, col};

use crate::App;
use crate::panes::{Pane, tools};
use crate::ui::{self, FadeScroll, Item, Kind, Size, Tokens, grid};

const TAB_LABELS: [&str; 7] = [
    "Protocols",
    "Crash triage",
    "Observer",
    "Debugger",
    "Fuzzer",
    "Firmware",
    "Toolchain",
];

const PROTOCOL_FORMAT_LABELS: [&str; 4] = [
    "CAN bus (candump, UDS)",
    "BLE GATT (JSON, dump)",
    "Modbus TCP (hex ADU)",
    "PCAP hex (Ethernet, TCP)",
];

const CRASH_SAMPLE_LABELS: [&str; 5] = [
    "ASan heap use-after-free (CWE-416)",
    "ASan heap buffer overflow (CWE-122)",
    "UBSan signed integer overflow (CWE-190)",
    "Frida native exception JSON (CWE-476)",
    "GDB SIGSEGV backtrace (CWE-476)",
];

const OBSERVER_TEMPLATE_LABELS: [&str; 4] = [
    "TLS pinning audit",
    "Crypto API inventory",
    "File I/O boundary audit",
    "Symbol call observer",
];

/// An external tool a plan runs, and how to install it when it is not on PATH.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MissingTool {
    pub bin: &'static str,
    pub install: &'static str,
}

/// The tool `argv` runs and how to install it; `None` when `argv` runs the target itself
/// (libFuzzer) or a program this pane does not know.
#[must_use]
pub fn required_tool(argv: &[String]) -> Option<MissingTool> {
    let tool = |bin, install| Some(MissingTool { bin, install });
    match argv.first().map(String::as_str)? {
        "gdb" => tool("gdb", "brew install gdb"),
        "lldb" => tool("lldb", "xcode-select --install"),
        "afl-fuzz" => tool("afl-fuzz", "brew install afl++"),
        "cargo" if argv.get(1).is_some_and(|a| a == "fuzz") => {
            tool("cargo-fuzz", "cargo install cargo-fuzz")
        }
        "forge" => tool(
            "forge",
            "curl -L https://foundry.paradigm.xyz | bash, then foundryup",
        ),
        "echidna" => tool("echidna", "brew install echidna"),
        _ => None,
    }
}

/// The tool `argv` needs when it is not on PATH.
fn missing_tool(argv: &[String]) -> Option<MissingTool> {
    required_tool(argv).filter(|t| !tools::is_binary_on_path(t.bin))
}

/// Frida, which runs an observer script, when it is not on PATH.
fn missing_frida() -> Option<MissingTool> {
    (!tools::is_binary_on_path("frida")).then_some(MissingTool {
        bin: "frida",
        install: "pip install frida-tools",
    })
}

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
    Observer,
    Debugger,
    Fuzzer,
    Firmware,
    Toolchain,
}

impl DynamicReTab {
    fn index(self) -> usize {
        match self {
            Self::Protocols => 0,
            Self::CrashTriage => 1,
            Self::Observer => 2,
            Self::Debugger => 3,
            Self::Fuzzer => 4,
            Self::Firmware => 5,
            Self::Toolchain => 6,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::CrashTriage,
            2 => Self::Observer,
            3 => Self::Debugger,
            4 => Self::Fuzzer,
            5 => Self::Firmware,
            6 => Self::Toolchain,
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

    // Tab 1: Protocol Dissector
    protocol_preset: ProtocolPreset,
    protocol_format_open: bool,
    protocol_input: String,
    protocol_report: Option<ProtocolCaptureReport>,
    protocol_error: Option<String>,
    selected_proto_finding: Option<usize>,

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
    observer_missing: Option<MissingTool>,

    debugger_kind: DebuggerKind,
    debugger_kind_open: bool,
    debugger_binary_input: String,
    debugger_core_input: String,
    debugger_timeout_input: String,
    debugger_args_input: String,
    debugger_argv: Option<Vec<String>>,
    debugger_error: Option<String>,
    debugger_missing: Option<MissingTool>,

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
    fuzzer_missing: Option<MissingTool>,

    firmware_checklist: FirmwareAuditChecklist,
    selected_check: Option<usize>,
    /// Where each split's divider was left.
    splits: ui::Splits,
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

            protocol_preset,
            protocol_format_open: false,
            protocol_input,
            protocol_report,
            protocol_error: None,
            selected_proto_finding: None,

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
            observer_missing: None,

            debugger_kind: DebuggerKind::Gdb,
            debugger_kind_open: false,
            debugger_binary_input: "bin/firmware-parser".to_string(),
            debugger_core_input: String::new(),
            debugger_timeout_input: "120".to_string(),
            debugger_args_input: "--input samples/crash.bin".to_string(),
            debugger_argv,
            debugger_error: None,
            debugger_missing: None,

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
            fuzzer_missing: None,

            firmware_checklist: default_firmware_hardening_checklist(),
            selected_check: None,
            splits: ui::Splits::default(),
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
    let st = &mut app.dynamic_re;
    st.observer_missing = missing_frida();
    st.debugger_missing = st.debugger_argv.as_deref().and_then(missing_tool);
    st.fuzzer_missing = st.fuzzer_argv.as_deref().and_then(missing_tool);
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
        st.selected_proto_finding = None;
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
            app.dynamic_re.selected_proto_finding = (findings > 0).then_some(0);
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
            app.dynamic_re.observer_missing = missing_frida();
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
            app.dynamic_re.debugger_missing = missing_tool(&argv);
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
            app.dynamic_re.fuzzer_missing = missing_tool(&argv);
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

// ---- Main View ----------------------------------------------------------------------------

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<super::SubTab> {
    super::sections("dynamic-re-tabs", TAB_LABELS, app.dynamic_re.tab.index())
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.dynamic_re.tab = DynamicReTab::from_index(index);
}

/// The island header's actions (`panes::header_actions`): the Run of a section whose only
/// control it is (Observer, Debugger, Fuzzer); the other sections keep theirs at the end of
/// their toolbar.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    let (key, label, run): (&str, &str, fn(&mut App)) = match app.dynamic_re.tab {
        DynamicReTab::Observer => (
            "dynamic-re-observer-render",
            "Render",
            render_observer_action,
        ),
        DynamicReTab::Debugger => (
            "dynamic-re-debugger-build",
            "Build plan",
            build_debugger_plan_action,
        ),
        DynamicReTab::Fuzzer => (
            "dynamic-re-fuzzer-build",
            "Build plan",
            build_fuzzer_plan_action,
        ),
        _ => return Vec::new(),
    };
    vec![
        ui::chrome_button(key, label, Builtin::Play)
            .on_press(move |s: &mut App, _| run(s))
            .build(cx)
            .tooltip(label),
    ]
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let pane_w = app.pane_width(cx, Pane::DynamicRe);
    let size = app.pane_size(cx, Pane::DynamicRe);
    let st = &app.dynamic_re;
    let (bar, body) = match st.tab {
        DynamicReTab::Protocols => (
            Some(protocols_toolbar(app, cx, pane_w)),
            view_protocols(app, cx),
        ),
        DynamicReTab::CrashTriage => (
            Some(crash_toolbar(app, cx, pane_w)),
            view_crash(app, cx, size),
        ),
        DynamicReTab::Observer => (None, view_observer(app, cx, size)),
        DynamicReTab::Debugger => (None, view_debugger(app, cx, size)),
        DynamicReTab::Fuzzer => (None, view_fuzzer(app, cx, size)),
        DynamicReTab::Firmware => (None, view_firmware(app, cx)),
        DynamicReTab::Toolchain => (None, view_toolchain(app, cx)),
    };
    let mut root = col().key("dynamic-re-root").w_full().h_full();
    if let Some(bar) = bar {
        root = root.child(bar).child(ui::divider(t));
    }
    root.child(body)
}

/// The accent Run button at the end of a section's toolbar.
fn run_button(cx: &Cx, key: &str, label: &str, run: fn(&mut App)) -> (El<App>, f32) {
    let w = ui::control_w(cx.theme(), label, true);
    (
        ui::button(cx, key, label, Kind::Primary)
            .icon(Builtin::Play)
            .on_press(move |s: &mut App, _| run(s))
            .build(cx),
        w,
    )
}

/// A form that scrolls inside its region, on the region's inset.
fn form_body(cx: &Cx, scroll_key: &str, form: El<App>) -> El<App> {
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, scroll_key, ui::Surface::Island)
        .child(inset(cx, form))
}

/// `el` on the region's side inset.
fn inset(cx: &Cx, el: El<App>) -> El<App> {
    col()
        .w_full()
        .pad_xy(Tokens::of(cx.theme()).inset, 0.0)
        .child(el)
}

/// The least width that keeps a form row's label (200) and a 208-wide control on one line,
/// with the gap and the side insets.
const FORM_MIN_W: f32 = ui::form::LABEL_MIN_W + 208.0 + 48.0;

/// A form beside its output: the form side wide enough for one-line rows.
fn form_split(app: &App, cx: &Cx, key: &'static str, form: El<App>, output: El<App>) -> El<App> {
    place(app, cx, key)
        .list_detail(FORM_MIN_W, 0.0)
        .build(cx, form, output, move |s| s.dynamic_re.splits.at(key))
        .grow(1.0)
        .h(0.0)
}

/// A split of this pane under its toolbar (stacked when compact), its divider kept in the
/// pane's state.
fn place(app: &App, cx: &Cx, key: &'static str) -> ui::Split {
    ui::split(
        key,
        "Resize the two sides",
        &app.dynamic_re.splits.get(key),
        (
            app.pane_width(cx, Pane::DynamicRe),
            app.below_toolbar(cx, Pane::DynamicRe),
        ),
    )
    .stack(app.pane_size(cx, Pane::DynamicRe) == Size::Compact)
}

/// The line saying a plan's tool is not on PATH, and how to install it.
fn missing_line(cx: &Cx, key: &str, tool: MissingTool) -> El<App> {
    let tk = Tokens::of(cx.theme());
    col().w_full().shrink(0.0).pad_xy(tk.inset, tk.block).child(
        Banner::callout(
            key,
            Tone::Warning,
            format!(
                "{} is not on PATH, so this plan cannot run here. Install it with: {}",
                tool.bin, tool.install
            ),
        )
        .build(cx),
    )
}

fn text_field(
    cx: &Cx,
    key: &str,
    label: &str,
    value: &str,
    w: f32,
    set: fn(&mut State, String),
) -> El<App> {
    ui::field(cx, key, label, value.to_string())
        .on_change(move |s: &mut App, _, v| set(&mut s.dynamic_re, v))
        .build(cx)
        .w(w)
}

// ---- Protocols ----------------------------------------------------------------------------

fn protocols_toolbar(app: &App, cx: &Cx, pane_w: f32) -> El<App> {
    let st = &app.dynamic_re;
    let format = ui::select("dynamic-re-proto-format", "Capture format")
        .options(PROTOCOL_FORMAT_LABELS)
        .selected(Some(st.protocol_preset.index()))
        .open(st.protocol_format_open)
        .on_open(|s, open| s.dynamic_re.protocol_format_open = open)
        .on_choose(|s, idx| {
            choose_protocol_format(&mut s.dynamic_re, ProtocolPreset::from_index(idx))
        })
        .build(cx);
    let (run, run_w) = run_button(
        cx,
        "dynamic-re-proto-dissect",
        "Dissect",
        dissect_protocol_action,
    );
    let mut bar = ui::toolbar("dynamic-re-toolbar", pane_w)
        .start(Item::new(format, 220.0))
        .end(Item::new(run, run_w));
    for (idx, label) in PROTOCOL_FORMAT_LABELS.iter().enumerate() {
        bar = bar.more(MenuOption::new(format!("Load {label} sample")).on_press(
            move |s: &mut App, _| {
                load_protocol_sample_action(s, ProtocolPreset::from_index(idx));
            },
        ));
    }
    bar.build(app, cx)
}

const PROTO_COLS: [grid::Col<'static>; 5] = [
    grid::Col::text("Severity", 88.0),
    grid::Col::text("Id", 96.0),
    grid::Col::fill("Finding", 140.0),
    grid::Col::text("CWE", 88.0),
    grid::Col::num("Offset", 64.0),
];

fn view_protocols(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let st = &app.dynamic_re;
    let capture = ui::region(
        cx,
        "dynamic-re-proto-left",
        "Capture",
        Vec::new(),
        ui::text_area(
            "dynamic-re-proto-input",
            "Capture",
            st.protocol_input.clone(),
        )
        .placeholder("Paste a candump log, BLE GATT JSON, Modbus ADU hex or PCAP hex…")
        .mono()
        .fill()
        .on_change(|s: &mut App, _, v| s.dynamic_re.protocol_input = v)
        .build(cx),
    );
    let caption = st
        .protocol_report
        .as_ref()
        .map(|r| {
            let mut words = format!("{} packets", r.packet_count);
            if !r.protocols_seen.is_empty() {
                words.push_str(&format!(", {}", r.protocols_seen.join(", ")));
            }
            if r.truncated {
                words.push_str(", truncated");
            }
            words
        })
        .unwrap_or_default();
    let findings = ui::region(
        cx,
        "dynamic-re-proto-right",
        "Findings",
        vec![
            ui::text::caption(t, caption.clone())
                .key("dynamic-re-proto-metrics")
                .min_w(0.0)
                .shrink(1.0)
                .tooltip(caption),
        ],
        protocol_findings(app, cx),
    );
    place(app, cx, "dynamic-re-proto-body")
        .list_detail(240.0, grid::cols_w(&PROTO_COLS))
        .build(cx, capture, findings, |s| {
            s.dynamic_re.splits.at("dynamic-re-proto-body")
        })
        .grow(1.0)
        .h(0.0)
}

fn protocol_findings(app: &App, cx: &Cx) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let t = cx.theme();
    let st = &app.dynamic_re;
    if let Some(err) = &st.protocol_error {
        return ui::error_state(cx, "dynamic-re-proto-error", err, |s: &mut App, _| {
            dissect_protocol_action(s)
        });
    }
    let Some(report) = &st.protocol_report else {
        return ui::empty_state(
            cx,
            "dynamic-re-proto-empty",
            "Not dissected yet",
            Some("Paste a capture in the chosen format, then choose Dissect."),
            None,
        );
    };
    if report.findings.is_empty() {
        return ui::empty_state(
            cx,
            "dynamic-re-proto-clean",
            "No findings",
            Some("The dissector flagged nothing in this capture."),
            None,
        );
    }
    let rows = report
        .findings
        .iter()
        .enumerate()
        .map(|(idx, f)| {
            grid::Table::new(&ink, &PROTO_COLS)
                .row(
                    st.selected_proto_finding == Some(idx),
                    vec![
                        Some(ui::tag(
                            cx,
                            sentence_case(&f.severity),
                            severity_tone(&f.severity),
                        )),
                        Some(grid::mono(&ink, f.id.clone(), ink.body)),
                        Some(grid::words(&ink, f.title.clone(), ink.body)),
                        Some(grid::mono(&ink, f.cwe.clone(), ink.body)),
                        Some(grid::figure(&ink, f.offset.to_string())),
                    ],
                )
                .key(format!("dynamic-re-proto-finding-{idx}"))
                .on_press(move |s: &mut App| s.dynamic_re.selected_proto_finding = Some(idx))
        })
        .collect();
    let table = grid::Table::new(&ink, &PROTO_COLS).list(
        cx,
        "dynamic-re-proto-findings",
        "dynamic-re-proto-report-scroll",
        rows,
        None,
    );
    let Some(f) = st
        .selected_proto_finding
        .and_then(|i| report.findings.get(i))
    else {
        return table;
    };
    let strip = ui::strip(cx, "dynamic-re-proto-detail")
        .child(
            ui::text::body_strong(t, f.title.as_str())
                .min_w(0.0)
                .tooltip(f.title.clone()),
        )
        .child(ui::text::body(t, f.summary.as_str()));
    place(app, cx, "dynamic-re-proto-split")
        .over(0.62)
        .build(
            cx,
            table,
            col()
                .fade_scroll_y(cx, "dynamic-re-proto-split-scroll", ui::Surface::Island)
                .child(strip),
            |s| s.dynamic_re.splits.at("dynamic-re-proto-split"),
        )
        .grow(1.0)
        .h(0.0)
}

// ---- Crash triage -------------------------------------------------------------------------

fn crash_toolbar(app: &App, cx: &Cx, pane_w: f32) -> El<App> {
    let st = &app.dynamic_re;
    let sample = ui::select("dynamic-re-crash-sample", "Sample trace")
        .options(CRASH_SAMPLE_LABELS)
        .selected(Some(st.crash_sample.index()))
        .open(st.crash_sample_open)
        .on_open(|s, open| s.dynamic_re.crash_sample_open = open)
        .on_choose(|s, idx| load_crash_sample_action(s, CrashSample::from_index(idx)))
        .build(cx);
    let (run, run_w) = run_button(cx, "dynamic-re-crash-parse", "Parse", parse_crash_action);
    ui::toolbar("dynamic-re-toolbar", pane_w)
        .start(Item::new(sample, 280.0))
        .end(Item::new(run, run_w))
        .build(app, cx)
}

const FRAME_COLS: [grid::Col<'static>; 3] = [
    grid::Col::num("#", 48.0),
    grid::Col::fill("Function", 140.0),
    grid::Col::text("Location", 200.0),
];

fn view_crash(app: &App, cx: &Cx, size: Size) -> El<App> {
    let st = &app.dynamic_re;
    let form = ui::form::rows(
        cx,
        "dynamic-re-crash-form",
        [ui::form::row(
            cx,
            "dynamic-re-crash-target-row",
            size,
            "Target",
            "The name the promoted finding is filed under.",
            text_field(
                cx,
                "dynamic-re-crash-target",
                "Target label",
                &st.crash_target_label,
                200.0,
                |s, v| s.crash_target_label = v,
            ),
        )],
    );
    let trace = ui::region(
        cx,
        "dynamic-re-crash-left",
        "Trace",
        Vec::new(),
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(inset(cx, form))
            .child(
                ui::text_area(
                    "dynamic-re-crash-input",
                    "Crash trace",
                    st.crash_input.clone(),
                )
                .placeholder("Paste an ASan, UBSan, Frida or GDB crash trace…")
                .mono()
                .fill()
                .on_change(|s: &mut App, _, v| s.dynamic_re.crash_input = v)
                .build(cx),
            ),
    );
    let title = st
        .crash_report
        .as_ref()
        .map_or("Crash", |r| r.bug_class.as_str());
    let can_promote = st.crash_report.is_some() && !st.promoting_crash;
    let promote = ui::button(
        cx,
        "dynamic-re-crash-promote",
        if st.promoting_crash {
            "Promoting…"
        } else {
            "Promote to finding"
        },
        Kind::Quiet,
    )
    .icon(Builtin::Bug)
    .disabled(!can_promote)
    .on_press(|s: &mut App, _| promote_crash_action(s))
    .build(cx);
    let report = ui::region(
        cx,
        "dynamic-re-crash-right",
        title,
        vec![promote],
        crash_body(app, cx),
    );
    form_split(app, cx, "dynamic-re-crash-body", trace, report)
}

fn crash_body(app: &App, cx: &Cx) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let t = cx.theme();
    let st = &app.dynamic_re;
    if let Some(err) = &st.crash_error {
        return ui::error_state(cx, "dynamic-re-crash-error", err, |s: &mut App, _| {
            parse_crash_action(s)
        });
    }
    let Some(report) = &st.crash_report else {
        return ui::empty_state(
            cx,
            "dynamic-re-crash-empty",
            "Not parsed yet",
            Some("Paste a crash trace, then choose Parse."),
            None,
        );
    };
    let fp = report.fingerprint.clone();
    let mut strip = ui::strip(cx, "dynamic-re-crash-badges")
        .child(ui::strip_head(
            cx,
            vec![
                ui::tag(
                    cx,
                    sentence_case(&report.severity),
                    severity_tone(&report.severity),
                ),
                ui::text::label(t, format!("{}, {}", report.sanitizer, report.cwe)),
                ui::text::data_muted(t, report.fingerprint.as_str())
                    .key("dynamic-re-crash-fingerprint")
                    .min_w(0.0)
                    .shrink(1.0)
                    .tooltip(report.fingerprint.clone()),
            ],
            vec![
                ui::icon_button(cx, "dynamic-re-copy-fp", "Copy fingerprint", Builtin::Copy)
                    .on_press(move |s: &mut App, act: &mut Act| {
                        act.copy(fp.clone());
                        s.toast(Tone::Success, "Copied the crash fingerprint.");
                    })
                    .build(cx)
                    .tooltip("Copy fingerprint"),
            ],
        ))
        .child(ui::text::body(t, report.summary.as_str()));
    if let Some(promoted) = &st.promoted_finding {
        strip = strip.child(ui::strip_head(
            cx,
            vec![{
                let filed = format!(
                    "Filed as finding {} ({}, {}).",
                    promoted.id, promoted.vuln_class, promoted.severity
                );
                ui::text::caption(t, filed.clone())
                    .key("dynamic-re-crash-promoted-banner")
                    .min_w(0.0)
                    .shrink(1.0)
                    .tooltip(filed)
            }],
            vec![
                ui::button(cx, "dynamic-re-open-findings", "Open Findings", Kind::Ghost)
                    .on_press(|s: &mut App, act: &mut Act| s.open_pane(act, Pane::Findings))
                    .build(cx),
            ],
        ));
    }
    let rows = report
        .frames
        .iter()
        .map(|f| {
            grid::Table::new(&ink, &FRAME_COLS)
                .row(
                    false,
                    vec![
                        Some(grid::figure(&ink, f.index.to_string())),
                        Some(grid::mono(&ink, f.function.clone(), ink.body)),
                        Some(grid::mono(&ink, f.location.clone(), ink.body)),
                    ],
                )
                .key(format!("dynamic-re-crash-frame-{}", f.index))
        })
        .collect();
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(strip)
        .child(ui::divider(t))
        .child(grid::Table::new(&ink, &FRAME_COLS).list(
            cx,
            "dynamic-re-crash-frames",
            "dynamic-re-crash-report-scroll",
            rows,
            None,
        ))
}

// ---- Observer -----------------------------------------------------------------------------

fn view_observer(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let st = &app.dynamic_re;
    let form = ui::form::rows(
        cx,
        "dynamic-re-observer-form",
        [
            ui::form::row(
                cx,
                "dynamic-re-observer-template-row",
                size,
                "Template",
                "What the read-only script records.",
                ui::select("dynamic-re-observer-template", "Observer template")
                    .options(OBSERVER_TEMPLATE_LABELS)
                    .selected(Some(observer_template_index(st.observer_template)))
                    .open(st.observer_template_open)
                    .on_open(|s, open| s.dynamic_re.observer_template_open = open)
                    .on_choose(|s, idx| {
                        s.dynamic_re.observer_template = observer_template_from_index(idx);
                    })
                    .build(cx),
            ),
            ui::form::row(
                cx,
                "dynamic-re-observer-symbol-row",
                size,
                "Symbol",
                "An identifier such as SSL_write; empty uses the template's own.",
                text_field(
                    cx,
                    "dynamic-re-observer-symbol",
                    "Target symbol",
                    &st.observer_symbol_input,
                    200.0,
                    |s, v| s.observer_symbol_input = v,
                ),
            ),
        ],
    );
    let input = ui::region(
        cx,
        "dynamic-re-observer-left",
        "Input",
        Vec::new(),
        form_body(cx, "dynamic-re-observer-scroll", form),
    );
    let mut trailing = Vec::new();
    if let Some(r) = &st.observer_rendered {
        let script = r.observer_script.clone();
        trailing.push(
            ui::icon_button(cx, "dynamic-re-observer-copy", "Copy script", Builtin::Copy)
                .on_press(move |s: &mut App, act: &mut Act| {
                    act.copy(script.clone());
                    s.toast(Tone::Success, "Copied the observer script.");
                })
                .build(cx)
                .tooltip("Copy script"),
        );
    }
    let body = if let Some(err) = &st.observer_error {
        ui::error_state(cx, "dynamic-re-observer-error", err, |s: &mut App, _| {
            render_observer_action(s)
        })
    } else if let Some(r) = &st.observer_rendered {
        let editor = CodeEditor::new(
            "dynamic-re-observer-editor",
            "Frida observer script",
            r.observer_script.clone(),
        )
        .language("javascript")
        .read_only(true);
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .children(
                st.observer_missing
                    .map(|m| missing_line(cx, "dynamic-re-observer-missing", m)),
            )
            .child(
                ui::strip(cx, "dynamic-re-observer-preview")
                    .child(ui::text::body(t, r.description.as_str()))
                    .child(ui::text::caption(
                        t,
                        format!(
                            "Hooks {}{}",
                            r.target_symbol,
                            if r.read_only { ", read-only" } else { "" }
                        ),
                    )),
            )
            .child(ui::divider(t))
            .child(ui::code_editor(cx, "dynamic-re-observer-code", editor))
    } else {
        ui::empty_state(
            cx,
            "dynamic-re-observer-empty",
            "No script yet",
            Some("Pick a template and a symbol, then choose Render."),
            None,
        )
    };
    let output = ui::region(cx, "dynamic-re-observer-right", "Script", trailing, body);
    form_split(app, cx, "dynamic-re-observer-body", input, output)
}

// ---- Debugger and fuzzer plans ------------------------------------------------------------

/// A bounded argv plan as text: the shell line, then each argument on its own numbered line.
fn plan_text(argv: &[String]) -> String {
    let mut out = format_argv_shell_preview(argv);
    out.push_str("\n\n");
    for (i, arg) in argv.iter().enumerate() {
        out.push_str(&format!("{i:>3}  {arg}\n"));
    }
    out.truncate(out.trim_end().len());
    out
}

/// A plan's output region: the missing-tool line, then the plan, or its error with Retry.
fn plan_region(
    cx: &Cx,
    key: &str,
    argv: Option<&[String]>,
    error: Option<&str>,
    missing: Option<MissingTool>,
    retry: fn(&mut App),
) -> El<App> {
    let mut trailing = Vec::new();
    if let Some(argv) = argv {
        let line = format_argv_shell_preview(argv);
        trailing.push(
            ui::icon_button(cx, &format!("{key}-copy"), "Copy command", Builtin::Copy)
                .on_press(move |s: &mut App, act: &mut Act| {
                    act.copy(line.clone());
                    s.toast(Tone::Success, "Copied the command.");
                })
                .build(cx)
                .tooltip("Copy command"),
        );
    }
    let body = if let Some(err) = error {
        ui::error_state(cx, &format!("{key}-error"), err, move |s: &mut App, _| {
            retry(s)
        })
    } else if let Some(argv) = argv {
        let text = plan_text(argv);
        let version = ui::text_version(&text);
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .children(missing.map(|m| missing_line(cx, &format!("{key}-missing"), m)))
            .child(ui::code_view(format!("{key}-preview"), text, version).build(cx))
    } else {
        ui::empty_state(
            cx,
            &format!("{key}-empty"),
            "No plan yet",
            Some("Fill in the form, then choose Build plan."),
            None,
        )
    };
    ui::region(cx, &format!("{key}-right"), "Plan", trailing, body)
}

fn view_debugger(app: &App, cx: &Cx, size: Size) -> El<App> {
    let st = &app.dynamic_re;
    let form = ui::form::rows(
        cx,
        "dynamic-re-debugger-form",
        [
            ui::form::row(
                cx,
                "dynamic-re-debugger-kind-row",
                size,
                "Debugger",
                "Runs in batch mode with no init files.",
                ui::select("dynamic-re-debugger-kind", "Debugger")
                    .options(DEBUGGER_KIND_LABELS)
                    .selected(Some(debugger_kind_index(st.debugger_kind)))
                    .open(st.debugger_kind_open)
                    .on_open(|s, open| s.dynamic_re.debugger_kind_open = open)
                    .on_choose(|s, idx| s.dynamic_re.debugger_kind = debugger_kind_from_index(idx))
                    .build(cx),
            ),
            ui::form::row(
                cx,
                "dynamic-re-debugger-binary-row",
                size,
                "Binary",
                "",
                text_field(
                    cx,
                    "dynamic-re-debugger-binary",
                    "Binary path",
                    &st.debugger_binary_input,
                    208.0,
                    |s, v| s.debugger_binary_input = v,
                ),
            ),
            ui::form::row(
                cx,
                "dynamic-re-debugger-core-row",
                size,
                "Core dump",
                "Optional.",
                text_field(
                    cx,
                    "dynamic-re-debugger-core",
                    "Core dump path",
                    &st.debugger_core_input,
                    208.0,
                    |s, v| s.debugger_core_input = v,
                ),
            ),
            ui::form::row(
                cx,
                "dynamic-re-debugger-timeout-row",
                size,
                "Timeout",
                format!("Seconds, 1 to {MAX_DEBUGGER_TIMEOUT_SECS}."),
                text_field(
                    cx,
                    "dynamic-re-debugger-timeout",
                    "Timeout seconds",
                    &st.debugger_timeout_input,
                    96.0,
                    |s, v| s.debugger_timeout_input = v,
                ),
            ),
            ui::form::row(
                cx,
                "dynamic-re-debugger-args-row",
                size,
                "Arguments",
                "Passed to the binary, split on spaces.",
                text_field(
                    cx,
                    "dynamic-re-debugger-args",
                    "Target arguments",
                    &st.debugger_args_input,
                    208.0,
                    |s, v| s.debugger_args_input = v,
                ),
            ),
        ],
    );
    let input = ui::region(
        cx,
        "dynamic-re-debugger-left",
        "Input",
        Vec::new(),
        form_body(cx, "dynamic-re-debugger-scroll", form),
    );
    let output = plan_region(
        cx,
        "dynamic-re-debugger",
        st.debugger_argv.as_deref(),
        st.debugger_error.as_deref(),
        st.debugger_missing,
        build_debugger_plan_action,
    );
    form_split(app, cx, "dynamic-re-debugger-body", input, output)
}

fn view_fuzzer(app: &App, cx: &Cx, size: Size) -> El<App> {
    let st = &app.dynamic_re;
    let form = ui::form::rows(
        cx,
        "dynamic-re-fuzzer-form",
        [
            ui::form::row(
                cx,
                "dynamic-re-fuzzer-engine-row",
                size,
                "Engine",
                "",
                ui::select("dynamic-re-fuzzer-engine", "Fuzzer engine")
                    .options(FUZZER_ENGINE_LABELS)
                    .selected(Some(fuzzer_engine_index(st.fuzzer_engine)))
                    .open(st.fuzzer_engine_open)
                    .on_open(|s, open| s.dynamic_re.fuzzer_engine_open = open)
                    .on_choose(|s, idx| s.dynamic_re.fuzzer_engine = fuzzer_engine_from_index(idx))
                    .build(cx),
            ),
            ui::form::row(
                cx,
                "dynamic-re-fuzzer-target-row",
                size,
                "Target",
                "The harness binary or project.",
                text_field(
                    cx,
                    "dynamic-re-fuzzer-target",
                    "Fuzz target",
                    &st.fuzzer_target_input,
                    208.0,
                    |s, v| s.fuzzer_target_input = v,
                ),
            ),
            ui::form::row(
                cx,
                "dynamic-re-fuzzer-corpus-row",
                size,
                "Corpus",
                "",
                text_field(
                    cx,
                    "dynamic-re-fuzzer-corpus",
                    "Corpus folder",
                    &st.fuzzer_corpus_input,
                    208.0,
                    |s, v| s.fuzzer_corpus_input = v,
                ),
            ),
            ui::form::row(
                cx,
                "dynamic-re-fuzzer-output-row",
                size,
                "Output",
                "Where crashes are written.",
                text_field(
                    cx,
                    "dynamic-re-fuzzer-output",
                    "Output folder",
                    &st.fuzzer_output_input,
                    208.0,
                    |s, v| s.fuzzer_output_input = v,
                ),
            ),
            ui::form::row(
                cx,
                "dynamic-re-fuzzer-time-row",
                size,
                "Time limit",
                format!("Seconds, 1 to {MAX_FUZZ_TIME_SECS}."),
                text_field(
                    cx,
                    "dynamic-re-fuzzer-time",
                    "Max time seconds",
                    &st.fuzzer_time_input,
                    96.0,
                    |s, v| s.fuzzer_time_input = v,
                ),
            ),
            ui::form::row(
                cx,
                "dynamic-re-fuzzer-rss-row",
                size,
                "Memory limit",
                format!("MiB, {MIN_FUZZ_RSS_MIB} to {MAX_FUZZ_RSS_MIB}."),
                text_field(
                    cx,
                    "dynamic-re-fuzzer-rss",
                    "Max RSS MiB",
                    &st.fuzzer_rss_input,
                    96.0,
                    |s, v| s.fuzzer_rss_input = v,
                ),
            ),
            ui::form::row(
                cx,
                "dynamic-re-fuzzer-runs-row",
                size,
                "Corpus limit",
                format!("Inputs, 1 to {MAX_FUZZ_CORPUS_INPUTS}."),
                text_field(
                    cx,
                    "dynamic-re-fuzzer-runs",
                    "Max corpus inputs",
                    &st.fuzzer_runs_input,
                    96.0,
                    |s, v| s.fuzzer_runs_input = v,
                ),
            ),
            ui::form::row(
                cx,
                "dynamic-re-fuzzer-minimize-row",
                size,
                "Minimize",
                "Shrink each crash to its smallest input.",
                ui::chip_toggle(
                    cx,
                    "dynamic-re-fuzzer-minimize",
                    "Minimize crashes",
                    st.fuzzer_minimize,
                )
                .on_change(|s: &mut App, _, on| s.dynamic_re.fuzzer_minimize = on)
                .build(cx),
            ),
        ],
    );
    let input = ui::region(
        cx,
        "dynamic-re-fuzzer-left",
        "Input",
        Vec::new(),
        form_body(cx, "dynamic-re-fuzzer-scroll", form),
    );
    let output = plan_region(
        cx,
        "dynamic-re-fuzzer",
        st.fuzzer_argv.as_deref(),
        st.fuzzer_error.as_deref(),
        st.fuzzer_missing,
        build_fuzzer_plan_action,
    );
    form_split(app, cx, "dynamic-re-fuzzer-body", input, output)
}

// ---- Firmware -----------------------------------------------------------------------------

const CHECK_COLS: [grid::Col<'static>; 4] = [
    grid::Col::text("Severity", 88.0),
    grid::Col::text("Category", 160.0),
    grid::Col::fill("Check", 140.0),
    grid::Col::text("Standard", 120.0),
];

fn view_firmware(app: &App, cx: &Cx) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let t = cx.theme();
    let st = &app.dynamic_re;
    let items = &st.firmware_checklist.items;
    let list_body = if items.is_empty() {
        ui::empty_state(
            cx,
            "dynamic-re-firmware-empty",
            "No checks",
            Some("This build ships no firmware hardening checklist."),
            None,
        )
    } else {
        let rows = items
            .iter()
            .enumerate()
            .map(|(idx, item)| {
                grid::Table::new(&ink, &CHECK_COLS)
                    .row(
                        st.selected_check == Some(idx),
                        vec![
                            Some(ui::tag(
                                cx,
                                sentence_case(hardening_severity_label(item.severity)),
                                hardening_severity_tone(item.severity),
                            )),
                            Some(grid::words(
                                &ink,
                                sentence_case(
                                    &hardening_category_label(item.category).replace('-', " "),
                                ),
                                ink.body,
                            )),
                            Some(grid::words(&ink, item.title.clone(), ink.body)),
                            Some(grid::mono(&ink, item.standard_ref.clone(), ink.body)),
                        ],
                    )
                    .key(format!("dynamic-re-fw-check-{}", item.id))
                    .on_press(move |s: &mut App| s.dynamic_re.selected_check = Some(idx))
            })
            .collect();
        grid::Table::new(&ink, &CHECK_COLS).list(
            cx,
            "dynamic-re-firmware",
            "dynamic-re-firmware-scroll",
            rows,
            None,
        )
    };
    let list = ui::region(
        cx,
        "dynamic-re-firmware-left",
        "Hardening checklist",
        vec![
            ui::text::caption(t, format!("{} checks", items.len())),
            ui::icon_button(
                cx,
                "dynamic-re-firmware-copy",
                "Copy checklist",
                Builtin::Copy,
            )
            .on_press(|s: &mut App, act: &mut Act| {
                let text = s
                    .dynamic_re
                    .firmware_checklist
                    .items
                    .iter()
                    .map(|i| {
                        format!(
                            "{}\t{}\t{}\t{}",
                            i.id,
                            hardening_severity_label(i.severity),
                            i.title,
                            i.standard_ref
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                act.copy(text);
                s.toast(Tone::Success, "Copied the hardening checklist.");
            })
            .build(cx)
            .tooltip("Copy checklist"),
        ],
        list_body,
    );
    let detail_body = match st.selected_check.and_then(|i| items.get(i)) {
        Some(item) => col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "dynamic-re-firmware-detail-scroll", ui::Surface::Island)
            .child(
                ui::strip(cx, "dynamic-re-firmware-detail")
                    .child(ui::text::data_muted(
                        t,
                        format!("{}, {}", item.id, item.standard_ref),
                    ))
                    .child(ui::text::body(t, item.verification_goal.as_str())),
            ),
        None => ui::empty_state(
            cx,
            "dynamic-re-firmware-none",
            "No check chosen",
            Some("Pick a check to read how to verify it."),
            None,
        ),
    };
    let title = st
        .selected_check
        .and_then(|i| items.get(i))
        .map_or("Check", |item| item.title.as_str());
    let detail = ui::region(
        cx,
        "dynamic-re-firmware-right",
        title,
        Vec::new(),
        detail_body,
    );
    place(app, cx, "dynamic-re-firmware-body")
        .over(0.62)
        .build(cx, list, detail, |s| {
            s.dynamic_re.splits.at("dynamic-re-firmware-body")
        })
        .grow(1.0)
        .h(0.0)
}

// ---- Toolchain ----------------------------------------------------------------------------

const PLUGIN_COLS: [grid::Col<'static>; 5] = [
    grid::Col::fill("Plugin", 120.0),
    grid::Col::text("Version", 72.0),
    grid::Col::num("Tier", 48.0),
    grid::Col::text("Risk", 88.0),
    grid::Col::text("Status", 112.0),
];

const NODE_COLS: [grid::Col<'static>; 4] = [
    grid::Col::fill("Step", 120.0),
    grid::Col::text("Id", 120.0),
    grid::Col::text("Risk", 88.0),
    grid::Col::text("Next", 120.0),
];

fn view_toolchain(app: &App, cx: &Cx) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let st = &app.dynamic_re;
    let loaded;
    let plugins = if st.track3_plugins.is_empty() {
        loaded = load_track3_plugins_summary();
        &loaded
    } else {
        &st.track3_plugins
    };
    let rows = plugins
        .iter()
        .map(|p| {
            let (status, tone) = if p.installed_on_path {
                ("On PATH", Tone::Success)
            } else {
                ("Not installed", Tone::Neutral)
            };
            grid::Table::new(&ink, &PLUGIN_COLS)
                .row(
                    false,
                    vec![
                        Some(grid::words(&ink, p.name.clone(), ink.body)),
                        Some(grid::mono(&ink, p.version.clone(), ink.body)),
                        Some(grid::figure(&ink, p.tier.to_string())),
                        Some(ui::tag(
                            cx,
                            sentence_case(risk_label(p.risk)),
                            risk_tone(p.risk),
                        )),
                        Some(ui::tag(cx, status.to_string(), tone)),
                    ],
                )
                .key(format!("dynamic-re-plugin-{}", p.id))
                .tooltip(format!("{} Can: {}.", p.summary, p.capabilities.join(", ")))
        })
        .collect();
    let plugins = ui::region(
        cx,
        "dynamic-re-analysis-left",
        "Track 3 plugins",
        vec![
            ui::icon_button(
                cx,
                "dynamic-re-refresh-plugins",
                "Refresh plugins",
                Builtin::Refresh,
            )
            .on_press(|s: &mut App, _| refresh_plugins_action(s))
            .build(cx)
            .tooltip("Refresh plugins"),
            ui::icon_button(cx, "dynamic-re-open-tools", "Open Tools", Builtin::Wrench)
                .on_press(|s: &mut App, act: &mut Act| s.open_pane(act, Pane::Tools))
                .build(cx)
                .tooltip("Open Tools"),
        ],
        grid::Table::new(&ink, &PLUGIN_COLS).list(
            cx,
            "dynamic-re-plugins",
            "dynamic-re-plugins-scroll",
            rows,
            None,
        ),
    );
    let workflow_body = match &st.w15_workflow {
        Some(wf) => {
            let rows = wf
                .nodes
                .iter()
                .enumerate()
                .map(|(idx, node)| {
                    let next = if node.next.is_empty() {
                        "End".to_string()
                    } else {
                        node.next.join(", ")
                    };
                    grid::Table::new(&ink, &NODE_COLS)
                        .row(
                            false,
                            vec![
                                Some(grid::words(&ink, node.title.clone(), ink.body)),
                                Some(grid::mono(&ink, node.id.clone(), ink.body)),
                                Some(ui::tag(
                                    cx,
                                    sentence_case(risk_label(node.risk)),
                                    risk_tone(node.risk),
                                )),
                                Some(grid::mono(&ink, next, ink.body)),
                            ],
                        )
                        .key(format!("dynamic-re-w15-node-{idx}"))
                })
                .collect();
            grid::Table::new(&ink, &NODE_COLS).list(
                cx,
                "dynamic-re-w15",
                "dynamic-re-plans-scroll",
                rows,
                Some(format!(
                    "{}. Standards: {}. Highest risk: {}.",
                    wf.summary.trim_end_matches('.'),
                    wf.standards.join(", "),
                    risk_label(wf.safety.max_risk)
                )),
            )
        }
        None => ui::empty_state(
            cx,
            "dynamic-re-w15-empty",
            "No workflow",
            Some("The W15 workflow is not in this build's catalog."),
            None,
        ),
    };
    let title = st
        .w15_workflow
        .as_ref()
        .map_or("Workflow", |wf| wf.name.as_str());
    let workflow = ui::region(
        cx,
        "dynamic-re-analysis-right",
        title,
        vec![
            ui::icon_button(
                cx,
                "dynamic-re-open-workflows",
                "Open Workflows",
                Builtin::ListChecks,
            )
            .on_press(|s: &mut App, act: &mut Act| s.open_pane(act, Pane::Workflows))
            .build(cx)
            .tooltip("Open Workflows"),
        ],
        workflow_body,
    );
    place(app, cx, "dynamic-re-analysis-body")
        .over(0.5)
        .build(cx, plugins, workflow, |s| {
            s.dynamic_re.splits.at("dynamic-re-analysis-body")
        })
        .grow(1.0)
        .h(0.0)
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
    fn each_plan_names_the_tool_it_needs_and_how_to_install_it()
    -> Result<(), Box<dyn std::error::Error>> {
        let fuzz = |engine| {
            build_fuzzer_argv(&FuzzRunConfig {
                engine,
                target: "fuzz_target".to_string(),
                corpus_dir: "corpus".to_string(),
                output_dir: "out".to_string(),
                max_time_secs: 60,
                max_rss_mib: 1024,
                max_corpus_inputs: 100,
                minimize_crashes: false,
            })
        };
        let bin = |argv: Vec<String>| required_tool(&argv).map(|t| t.bin);
        assert_eq!(bin(fuzz(FuzzerEngine::AflPlusPlus)?), Some("afl-fuzz"));
        assert_eq!(bin(fuzz(FuzzerEngine::CargoFuzz)?), Some("cargo-fuzz"));
        assert_eq!(bin(fuzz(FuzzerEngine::Foundry)?), Some("forge"));
        assert_eq!(bin(fuzz(FuzzerEngine::Echidna)?), Some("echidna"));
        // libFuzzer runs the target binary itself: there is no tool to install.
        assert_eq!(bin(fuzz(FuzzerEngine::LibFuzzer)?), None);
        let debug = |debugger| {
            build_debugger_batch_argv(&DebuggerBatchPlan {
                debugger,
                binary_path: "bin/target".to_string(),
                core_dump_path: None,
                target_args: Vec::new(),
                timeout_secs: 30,
            })
        };
        assert_eq!(
            required_tool(&debug(DebuggerKind::Gdb)?).map(|t| t.install),
            Some("brew install gdb")
        );
        assert_eq!(
            required_tool(&debug(DebuggerKind::Lldb)?).map(|t| t.install),
            Some("xcode-select --install")
        );
        // A plain `cargo` command is not cargo-fuzz.
        assert_eq!(bin(vec!["cargo".to_string(), "build".to_string()]), None);
        Ok(())
    }

    #[test]
    fn severity_tags_are_sentence_case() {
        assert_eq!(sentence_case("CRITICAL"), "Critical");
        assert_eq!(sentence_case("high"), "High");
        assert_eq!(sentence_case(""), "");
    }
}
