//! What `examples/juice-shop/samples/binary/index.json` promises Penta's own parsers report.
//! Build the samples with `build.sh` and point `PENTA_JUICE_SAMPLES` at the output directory.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use domain::apk_axml::parse_apk_manifest_axml;
use domain::crash_triage::parse_crash_trace;
use domain::protocols::{CaptureFormat, ProtocolCaptureReport, dissect_capture};
use domain::static_re::{BinaryFormat, StaticTriageReport, TriageAnomaly, triage_binary};
use domain::wasm_re::analyze_wasm_binary;
use serde_json::Value;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const XOR_URL: &str = "http://c2.lab.invalid/gate";

fn samples() -> Result<PathBuf, Box<dyn std::error::Error>> {
    Ok(std::env::var_os("PENTA_JUICE_SAMPLES")
        .ok_or("PENTA_JUICE_SAMPLES is not set")?
        .into())
}

fn read(name: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    fs::read(samples()?.join(name)).map_err(|e| format!("{name}: {e}").into())
}

fn triage(name: &str) -> Result<StaticTriageReport, Box<dyn std::error::Error>> {
    Ok(triage_binary(&read(name)?)?)
}

fn has_string(report: &StaticTriageReport, needle: &str) -> bool {
    report.strings.iter().any(|s| s.value.contains(needle))
}

fn capture(
    format: CaptureFormat,
    name: &str,
) -> Result<ProtocolCaptureReport, Box<dyn std::error::Error>> {
    Ok(dissect_capture(format, &read(name)?)?)
}

fn titles(report: &ProtocolCaptureReport) -> BTreeSet<&str> {
    report.findings.iter().map(|f| f.title.as_str()).collect()
}

#[test]
#[ignore = "needs built samples (PENTA_JUICE_SAMPLES)"]
fn every_indexed_file_exists() -> TestResult {
    let dir = samples()?;
    let index: Vec<Value> = serde_json::from_slice(&read("index.json")?)?;
    assert!(!index.is_empty());
    for entry in index {
        let file = entry["file"].as_str().ok_or("entry without file")?;
        assert!(dir.join(file).is_file(), "{file} is listed but missing");
    }
    Ok(())
}

#[test]
#[ignore = "needs built samples (PENTA_JUICE_SAMPLES)"]
fn native_binaries_show_the_indexed_facts() -> TestResult {
    for (name, format, arch) in [
        ("vulnparser-x86_64", BinaryFormat::Elf, "x86_64"),
        ("vulnparser-aarch64", BinaryFormat::Elf, "aarch64"),
        ("vulnparser.exe", BinaryFormat::Pe, "x86_64"),
        ("vulnparser-macho", BinaryFormat::MachO, "aarch64"),
    ] {
        let report = triage(name)?;
        assert_eq!(report.format, format, "{name}");
        assert_eq!(report.architecture, arch, "{name}");
        assert!(
            report
                .xor_hits
                .iter()
                .any(|h| h.xor_key == 0x5a && h.decoded_preview.contains(XOR_URL)),
            "{name}: XOR hits {:?}",
            report.xor_hits
        );
        assert!(!has_string(&report, XOR_URL), "{name}: URL is in clear");
        assert!(report.has_llm_injection, "{name}");
        assert!(has_string(&report, "not-a-real-password"), "{name}");
    }

    for (name, wanted) in [
        ("vulnparser.exe", "!system"),
        ("vulnparser-macho", "_system"),
    ] {
        let imports = triage(name)?.imports;
        assert!(
            imports.iter().any(|i| i.ends_with(wanted)),
            "{name}: {imports:?}"
        );
    }

    for (name, rwx) in [("vulnparser-x86_64", true), ("vulnparser-aarch64", false)] {
        let report = triage(name)?;
        assert_eq!(report.mitigations.pie, Some(false), "{name}");
        assert_eq!(
            report
                .anomalies
                .iter()
                .any(|a| matches!(a, TriageAnomaly::RwxSection { .. })),
            rwx,
            "{name}: {:?}",
            report.anomalies
        );
    }

    assert!(has_string(&triage("vulnparser.exe")?, "system"));
    Ok(())
}

#[test]
#[ignore = "needs built samples (PENTA_JUICE_SAMPLES)"]
fn wasm_and_dex_show_the_indexed_facts() -> TestResult {
    let wasm = analyze_wasm_binary(&read("module.wasm")?)?;
    let imports: BTreeSet<&str> = wasm.imports.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(imports, BTreeSet::from(["fetch", "host_exec"]));
    assert!(wasm.has_llm_injection);
    assert!(
        wasm.embedded_urls
            .iter()
            .any(|u| u.contains("http://c2.lab.invalid/wasm")),
        "URLs: {:?}",
        wasm.embedded_urls
    );

    let report = triage("classes.dex")?;
    assert_eq!(report.format, BinaryFormat::Dex);
    assert!(report.dex.as_ref().is_some_and(|d| d.adler32_valid));
    assert!(has_string(&report, "http://10.0.2.2:3000/lab/"));
    assert!(has_string(&report, "FAKE_API_KEY_DO_NOT_USE_0000"));
    Ok(())
}

#[test]
#[ignore = "needs built samples (PENTA_JUICE_SAMPLES)"]
fn android_manifest_shows_the_indexed_facts() -> TestResult {
    let report = parse_apk_manifest_axml(&read("AndroidManifest.axml")?)?;
    assert_eq!(report.package.as_deref(), Some("lab.app"));
    assert_eq!(report.min_sdk, Some(23));
    assert!(report.debuggable);
    assert!(report.allow_backup);
    assert_eq!(report.uses_cleartext_traffic, Some(true));
    let exported: BTreeSet<(&str, &str)> = report
        .exported_components
        .iter()
        .filter(|c| c.permission.is_none())
        .map(|c| (c.kind.as_str(), c.name.as_str()))
        .collect();
    assert_eq!(
        exported,
        BTreeSet::from([
            ("activity", "lab.app.MainActivity"),
            ("service", "lab.app.SyncService"),
        ])
    );
    Ok(())
}

#[test]
#[ignore = "needs built samples (PENTA_JUICE_SAMPLES)"]
fn asan_report_triages_as_a_stack_overflow() -> TestResult {
    let report = parse_crash_trace(&String::from_utf8(read("crash/asan.txt")?)?)?;
    assert_eq!(report.sanitizer, "asan");
    assert_eq!(report.bug_class, "stack-buffer-overflow");
    assert_eq!(report.cwe, "CWE-121");
    assert_eq!(report.severity, "critical");
    assert!(
        report
            .frames
            .iter()
            .any(|f| f.function.contains("cmd_name")),
        "frames: {:?}",
        report.frames
    );
    Ok(())
}

#[test]
#[ignore = "needs built samples (PENTA_JUICE_SAMPLES)"]
fn captures_show_the_indexed_findings() -> TestResult {
    let pcap = capture(CaptureFormat::Pcap, "captures/lab.pcap")?;
    assert!(!pcap.truncated);
    assert!(titles(&pcap).contains("Cleartext HTTP Basic Authentication"));
    assert!(
        pcap.findings
            .iter()
            .any(|f| f.summary.contains("FTP credentials (USER/PASS)")),
        "{:?}",
        pcap.findings
    );
    for protocol in ["http", "dns", "ftp", "modbus_tcp"] {
        assert!(
            pcap.protocols_seen.iter().any(|p| p == protocol),
            "{protocol} not in {:?}",
            pcap.protocols_seen
        );
    }

    let modbus = capture(CaptureFormat::ModbusTcp, "captures/modbus.bin")?;
    assert_eq!(modbus.packet_count, 4);
    for code in ["0x05", "0x06", "0x0F", "0x10"] {
        assert!(
            modbus.findings.iter().any(|f| f.title.contains(code)),
            "FC {code}: {:?}",
            modbus.findings
        );
    }

    let can = capture(CaptureFormat::CanBus, "captures/can.log")?;
    for service in ["(0x27)", "(0x2E)", "(0x11)", "(0x34)"] {
        assert!(
            can.findings.iter().any(|f| f.title.contains(service)),
            "{service}: {:?}",
            can.findings
        );
    }

    let ble = capture(CaptureFormat::BleGatt, "captures/ble_gatt.txt")?;
    let ble_titles = titles(&ble);
    for title in [
        "Unauthenticated BLE GATT Write-Without-Response Characteristic",
        "Cleartext Sensitive BLE GATT Characteristic Value",
        "Missing BLE MITM Protection or Bonding",
    ] {
        assert!(ble_titles.contains(title), "{title}: {ble_titles:?}");
    }
    Ok(())
}
