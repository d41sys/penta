use penta_core::{
    ApkManifestReport, AxmlError, BinaryFormat, BinaryMitigations, ChaffCorpus, CorpusPivotIndex,
    DiffStatus, Endianness, ExtractedString, MAX_AXML_ATTRS_PER_ELEM, MAX_AXML_BYTES,
    MAX_AXML_CHUNKS, MAX_AXML_DEPTH, MAX_AXML_STRINGS, MAX_CORPUS_SAMPLES,
    MAX_FAMILY_YARA_INDICATORS, RES_STRING_POOL_TYPE, RES_XML_END_ELEMENT_TYPE,
    RES_XML_RESOURCE_MAP_TYPE, RES_XML_START_ELEMENT_TYPE, RES_XML_TYPE, SectionSummary,
    StaticReError, StaticTriageReport, StringEncoding, TYPE_INT_BOOLEAN, TYPE_INT_DEC, TYPE_STRING,
    UTF8_FLAG, diff_binary_reports, parse_apk_manifest_axml, sha256_hex, triage_binary,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

// ---------------------------------------------------------------------------
// Synthetic Binary Report & ELF Builders
// ---------------------------------------------------------------------------

fn make_section(
    name: &str,
    file_size: u64,
    entropy: f64,
    writable: bool,
    executable: bool,
) -> SectionSummary {
    SectionSummary {
        name: name.to_string(),
        file_offset: 0x1000,
        file_size,
        virtual_address: 0x401000,
        virtual_size: file_size,
        readable: true,
        writable,
        executable,
        entropy,
    }
}

fn make_string(offset: u64, value: &str, is_chaff: bool) -> ExtractedString {
    ExtractedString {
        offset,
        encoding: StringEncoding::Ascii,
        value: value.to_string(),
        prevalence: None,
        is_chaff,
    }
}

struct SyntheticReportSpec<'a> {
    format: BinaryFormat,
    seed: &'a str,
    size_bytes: u64,
    overall_entropy: f64,
    mitigations: BinaryMitigations,
    sections: Vec<SectionSummary>,
    imports: Vec<&'a str>,
    strings: Vec<(&'a str, bool)>,
}

fn make_triage_report(spec: SyntheticReportSpec<'_>) -> StaticTriageReport {
    let sha256 = sha256_hex(spec.seed.as_bytes());
    let blake3 = blake3::hash(spec.seed.as_bytes()).to_hex().to_string();
    StaticTriageReport {
        format: spec.format,
        architecture: "x86_64".to_string(),
        bits: Some(64),
        endianness: Endianness::Little,
        size_bytes: spec.size_bytes,
        sha256,
        blake3,
        overall_entropy: spec.overall_entropy,
        mitigations: spec.mitigations,
        sections: spec.sections,
        overlay_size: 0,
        imports: spec.imports.into_iter().map(str::to_string).collect(),
        exports: Vec::new(),
        fat_arches: Vec::new(),
        wasm: None,
        dex: None,
        anomalies: Vec::new(),
        strings: spec
            .strings
            .into_iter()
            .enumerate()
            .map(|(i, (val, chaff))| make_string((i as u64) * 16, val, chaff))
            .collect(),
        xor_hits: Vec::new(),
        evidence: Vec::new(),
        has_llm_injection: false,
    }
}

/// Build a minimal valid ELF64 little-endian binary containing embedded ASCII strings.
fn build_minimal_elf64(e_type: u16, payload_strings: &[&str]) -> Vec<u8> {
    let mut buf = vec![0u8; 64];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&e_type.to_le_bytes());
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    for s in payload_strings {
        buf.extend_from_slice(s.as_bytes());
        buf.push(0);
    }
    buf
}

// ---------------------------------------------------------------------------
// Binary Diff & Corpus Pivot Tests
// ---------------------------------------------------------------------------

#[test]
fn binary_diff_computes_deltas_sections_strings_imports_mitigations_and_jaccard() {
    let left = make_triage_report(SyntheticReportSpec {
        format: BinaryFormat::Elf,
        seed: "sample-left-v1",
        size_bytes: 12_000,
        overall_entropy: 5.25,
        mitigations: BinaryMitigations {
            pie: Some(true),
            nx: Some(true),
            relro: Some(true),
            ..BinaryMitigations::default()
        },
        sections: vec![
            make_section(".text", 4_096, 6.10, false, true),
            make_section(".rodata", 1_024, 4.20, false, false),
            make_section(".note", 64, 1.50, false, false),
        ],
        imports: vec!["connect", "open", "read"],
        strings: vec![
            ("https://c2.family.invalid/v1", false),
            ("shared_mutex_9981", false),
            ("legacy_banner_only_left", false),
        ],
    });

    let right = make_triage_report(SyntheticReportSpec {
        format: BinaryFormat::Elf,
        seed: "sample-right-v2",
        size_bytes: 18_500,
        overall_entropy: 7.15,
        mitigations: BinaryMitigations {
            pie: Some(false),
            nx: Some(true),
            relro: Some(false),
            ..BinaryMitigations::default()
        },
        sections: vec![
            make_section(".text", 5_120, 6.45, false, true),
            make_section(".rodata", 1_024, 4.20, false, false),
            make_section(".packed", 4_096, 7.92, true, true),
        ],
        imports: vec!["connect", "dlopen", "read"],
        strings: vec![
            ("https://c2.family.invalid/v2", false),
            ("shared_mutex_9981", false),
            ("added_stage2_loader", false),
        ],
    });

    let diff = diff_binary_reports(&left, &right);

    assert_eq!(diff.left_sha256, left.sha256);
    assert_eq!(diff.right_sha256, right.sha256);
    assert!(!diff.format_changed);
    assert_eq!(diff.size_delta, 6_500);
    assert!((diff.entropy_delta - 1.90).abs() < 1e-6);

    // Deterministic sorted section diffs: .note (Removed), .packed (Added), .rodata (Unchanged), .text (Modified)
    assert_eq!(diff.section_diffs.len(), 4);
    assert_eq!(diff.section_diffs[0].name, ".note");
    assert_eq!(diff.section_diffs[0].status, DiffStatus::Removed);
    assert_eq!(diff.section_diffs[0].left_size, Some(64));
    assert_eq!(diff.section_diffs[0].right_size, None);
    assert!((diff.section_diffs[0].entropy_delta - (-1.50)).abs() < 1e-6);

    assert_eq!(diff.section_diffs[1].name, ".packed");
    assert_eq!(diff.section_diffs[1].status, DiffStatus::Added);
    assert_eq!(diff.section_diffs[1].left_size, None);
    assert_eq!(diff.section_diffs[1].right_size, Some(4_096));
    assert!((diff.section_diffs[1].entropy_delta - 7.92).abs() < 1e-6);

    assert_eq!(diff.section_diffs[2].name, ".rodata");
    assert_eq!(diff.section_diffs[2].status, DiffStatus::Unchanged);

    assert_eq!(diff.section_diffs[3].name, ".text");
    assert_eq!(diff.section_diffs[3].status, DiffStatus::Modified);
    assert_eq!(diff.section_diffs[3].left_size, Some(4_096));
    assert_eq!(diff.section_diffs[3].right_size, Some(5_120));
    assert!((diff.section_diffs[3].entropy_delta - 0.35).abs() < 1e-6);

    assert_eq!(
        diff.added_strings,
        vec![
            "added_stage2_loader".to_string(),
            "https://c2.family.invalid/v2".to_string(),
        ]
    );
    assert_eq!(
        diff.removed_strings,
        vec![
            "https://c2.family.invalid/v1".to_string(),
            "legacy_banner_only_left".to_string(),
        ]
    );
    assert_eq!(diff.common_strings, vec!["shared_mutex_9981".to_string()]);

    assert_eq!(diff.added_imports, vec!["dlopen".to_string()]);
    assert_eq!(diff.removed_imports, vec!["open".to_string()]);
    assert_eq!(
        diff.common_imports,
        vec!["connect".to_string(), "read".to_string()]
    );

    assert_eq!(diff.mitigation_deltas.len(), 2);
    assert_eq!(diff.mitigation_deltas[0].mitigation, "pie");
    assert_eq!(diff.mitigation_deltas[0].left, Some(true));
    assert_eq!(diff.mitigation_deltas[0].right, Some(false));
    assert_eq!(diff.mitigation_deltas[1].mitigation, "relro");
    assert_eq!(diff.mitigation_deltas[1].left, Some(true));
    assert_eq!(diff.mitigation_deltas[1].right, Some(false));

    // Strings: 1/5, Imports: 2/4, Sections: 2/4 -> total 5/13
    let expected_jaccard = 5.0 / 13.0;
    assert!((diff.jaccard_similarity - expected_jaccard).abs() < 1e-6);

    // Self-diff produces exact Jaccard 1.0 and zero deltas
    let self_diff = diff_binary_reports(&left, &left);
    assert!((self_diff.jaccard_similarity - 1.0).abs() < 1e-9);
    assert_eq!(self_diff.size_delta, 0);
    assert!(self_diff.mitigation_deltas.is_empty());
    assert!(
        self_diff
            .section_diffs
            .iter()
            .all(|s| s.status == DiffStatus::Unchanged)
    );
}

#[test]
fn binary_diff_detects_format_change_between_elf_and_pe() -> TestResult {
    let elf_bytes = build_minimal_elf64(3, &["https://alpha.invalid/gate", "common_token_777"]);
    let elf_report = triage_binary(&elf_bytes)?;

    let pe_report = make_triage_report(SyntheticReportSpec {
        format: BinaryFormat::Pe,
        seed: "pe-counterpart",
        size_bytes: 2048,
        overall_entropy: 4.8,
        mitigations: BinaryMitigations {
            aslr: Some(true),
            dep: Some(true),
            cfg: Some(false),
            ..BinaryMitigations::default()
        },
        sections: vec![make_section(".text", 1024, 5.5, false, true)],
        imports: vec!["KERNEL32.dll!VirtualAlloc"],
        strings: vec![("common_token_777", false), ("win32_loader_stub", false)],
    });

    let diff = diff_binary_reports(&elf_report, &pe_report);
    assert!(diff.format_changed);
    assert_eq!(diff.common_strings, vec!["common_token_777".to_string()]);
    assert!(diff.mitigation_deltas.iter().any(|m| m.mitigation == "pie"));
    assert!(
        diff.mitigation_deltas
            .iter()
            .any(|m| m.mitigation == "aslr")
    );
    Ok(())
}

#[test]
fn corpus_pivot_index_pivots_intersects_filters_chaff_and_generates_yara_x() -> TestResult {
    let mut chaff = ChaffCorpus::new(5);
    chaff.record_goodware("GCC: (GNU) 13.2.0", 50);
    chaff.record_goodware("libc.so.6", 120);
    chaff.record_goodware(".text", 200);
    chaff.record_malware("penta_implant_mutex_v9", 3);

    let mut index = CorpusPivotIndex::with_chaff_corpus(chaff);

    let fam_a = make_triage_report(SyntheticReportSpec {
        format: BinaryFormat::Elf,
        seed: "family-sample-a",
        size_bytes: 4096,
        overall_entropy: 6.1,
        mitigations: BinaryMitigations::default(),
        sections: vec![
            make_section(".text", 2048, 6.0, false, true),
            make_section(".implant", 512, 7.1, false, true),
        ],
        imports: vec!["libc.so.6", "ptrace"],
        strings: vec![
            ("GCC: (GNU) 13.2.0", false),
            ("penta_implant_mutex_v9", false),
            ("https://c2.shadow.invalid/checkin", false),
            ("unique_sample_a_marker", false),
        ],
    });
    let fam_b = make_triage_report(SyntheticReportSpec {
        format: BinaryFormat::Elf,
        seed: "family-sample-b",
        size_bytes: 4200,
        overall_entropy: 6.3,
        mitigations: BinaryMitigations::default(),
        sections: vec![
            make_section(".text", 2100, 6.1, false, true),
            make_section(".implant", 512, 7.2, false, true),
        ],
        imports: vec!["libc.so.6", "ptrace"],
        strings: vec![
            ("GCC: (GNU) 13.2.0", false),
            ("penta_implant_mutex_v9", false),
            ("https://c2.shadow.invalid/checkin", false),
            ("unique_sample_b_marker", false),
        ],
    });
    let unrelated = make_triage_report(SyntheticReportSpec {
        format: BinaryFormat::Elf,
        seed: "unrelated-tool",
        size_bytes: 2048,
        overall_entropy: 4.0,
        mitigations: BinaryMitigations::default(),
        sections: vec![make_section(".text", 1024, 5.0, false, true)],
        imports: vec!["libc.so.6", "ptrace"],
        strings: vec![("GCC: (GNU) 13.2.0", false), ("benign_cli_help", false)],
    });

    index.insert_report(&fam_a)?;
    index.insert_report(&fam_b)?;
    index.insert_report(&unrelated)?;
    assert_eq!(index.len(), 3);

    // Pivoting on family indicator returns sorted SHA-256s of fam_a and fam_b only
    let mut expected_family = vec![fam_a.sha256.clone(), fam_b.sha256.clone()];
    expected_family.sort();
    assert_eq!(
        index.pivot_by_indicator("https://c2.shadow.invalid/checkin"),
        expected_family
    );
    assert!(index.pivot_by_indicator("nonexistent_token").is_empty());

    // Common indicators across fam_a and fam_b exclude goodware chaff ("GCC: (GNU) 13.2.0", "libc.so.6", ".text")
    let common = index.common_indicators(&[fam_a.sha256.as_str(), fam_b.sha256.as_str()]);
    assert_eq!(
        common,
        vec![
            ".implant".to_string(),
            "https://c2.shadow.invalid/checkin".to_string(),
            "penta_implant_mutex_v9".to_string(),
            "ptrace".to_string(),
        ]
    );

    // Intersection with unknown sample returns empty
    assert!(
        index
            .common_indicators(&[fam_a.sha256.as_str(), "deadbeef"])
            .is_empty()
    );

    // Family YARA-X rule delegates cleanly to static_re::generate_yara_x_rule
    let yara = index.generate_family_yara_x_rule(
        "ShadowImplant_Family",
        &[fam_a.sha256.as_str(), fam_b.sha256.as_str()],
    )?;
    assert!(yara.starts_with("rule ShadowImplant_Family {\n"));
    assert!(yara.contains("source = \"penta-static-re\""));
    assert!(yara.contains("format = \"elf\""));
    assert!(yara.contains("\"https://c2.shadow.invalid/checkin\" ascii"));
    assert!(yara.contains("\"penta_implant_mutex_v9\" ascii"));
    assert!(yara.contains("all of them"));
    assert!(!yara.contains("GCC: (GNU) 13.2.0"));
    assert!(!yara.contains("libc.so.6"));

    // Invalid rule name and empty intersection propagate StaticReError cleanly
    let bad_name = index
        .generate_family_yara_x_rule("123-bad", &[fam_a.sha256.as_str(), fam_b.sha256.as_str()]);
    assert!(matches!(bad_name, Err(StaticReError::InvalidRuleName(_))));

    let empty_err =
        index.generate_family_yara_x_rule("EmptyFamily", &[fam_a.sha256.as_str(), "missing"]);
    assert_eq!(empty_err, Err(StaticReError::EmptyYaraCart));

    Ok(())
}

#[test]
fn corpus_pivot_caps_family_yara_indicators_and_enforces_capacity_limit() -> TestResult {
    // 1. Verify family YARA-X caps at MAX_FAMILY_YARA_INDICATORS (16)
    let mut index = CorpusPivotIndex::new();
    let many: Vec<String> = (0..32)
        .map(|i| format!("family_shared_ind_{i:02}"))
        .collect();
    let pairs: Vec<(&str, bool)> = many.iter().map(|s| (s.as_str(), false)).collect();
    let s1 = make_triage_report(SyntheticReportSpec {
        format: BinaryFormat::Elf,
        seed: "cap-a",
        size_bytes: 512,
        overall_entropy: 5.0,
        mitigations: BinaryMitigations::default(),
        sections: Vec::new(),
        imports: Vec::new(),
        strings: pairs.clone(),
    });
    let s2 = make_triage_report(SyntheticReportSpec {
        format: BinaryFormat::Elf,
        seed: "cap-b",
        size_bytes: 512,
        overall_entropy: 5.0,
        mitigations: BinaryMitigations::default(),
        sections: Vec::new(),
        imports: Vec::new(),
        strings: pairs,
    });
    index.insert_report(&s1)?;
    index.insert_report(&s2)?;
    let rule = index
        .generate_family_yara_x_rule("CappedFamily", &[s1.sha256.as_str(), s2.sha256.as_str()])?;
    let string_defs = rule
        .lines()
        .filter(|line| line.trim_start().starts_with("$s"))
        .count();
    assert_eq!(string_defs, MAX_FAMILY_YARA_INDICATORS);

    // 2. Verify MAX_CORPUS_SAMPLES capacity enforcement and idempotent re-insert
    let mut full = CorpusPivotIndex::new();
    for i in 0..MAX_CORPUS_SAMPLES {
        let mut rep = make_triage_report(SyntheticReportSpec {
            format: BinaryFormat::Unknown,
            seed: "stub",
            size_bytes: 1,
            overall_entropy: 0.0,
            mitigations: BinaryMitigations::default(),
            sections: Vec::new(),
            imports: Vec::new(),
            strings: Vec::new(),
        });
        rep.sha256 = format!("{i:064x}");
        full.insert_report(&rep)?;
    }
    assert_eq!(full.len(), MAX_CORPUS_SAMPLES);

    // Updating an existing SHA-256 still succeeds at capacity
    let mut existing = make_triage_report(SyntheticReportSpec {
        format: BinaryFormat::Unknown,
        seed: "stub-existing",
        size_bytes: 1,
        overall_entropy: 0.0,
        mitigations: BinaryMitigations::default(),
        sections: Vec::new(),
        imports: Vec::new(),
        strings: vec![("updated_indicator", false)],
    });
    existing.sha256 = format!("{:064x}", 0usize);
    full.insert_report(&existing)?;
    assert_eq!(
        full.pivot_by_indicator("updated_indicator"),
        vec![existing.sha256.clone()]
    );

    // Inserting one beyond MAX_CORPUS_SAMPLES fails cleanly
    let mut overflow = existing;
    overflow.sha256 = format!("{:064x}", MAX_CORPUS_SAMPLES + 1);
    assert!(full.insert_report(&overflow).is_err());
    Ok(())
}

// ---------------------------------------------------------------------------
// Synthetic Android Binary XML (AXML) Encoder for Tests
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum PoolEncoding {
    Utf16Le,
    Utf8,
}

enum SyntheticAttrVal {
    Str(String),
    Int(u32),
    Bool(bool),
}

struct AxmlBuilder {
    encoding: PoolEncoding,
    strings: Vec<String>,
    resource_ids: Vec<u32>,
    body: Vec<u8>,
}

impl AxmlBuilder {
    fn new(encoding: PoolEncoding) -> Self {
        Self {
            encoding,
            strings: Vec::new(),
            resource_ids: Vec::new(),
            body: Vec::new(),
        }
    }

    fn intern(&mut self, s: &str) -> u32 {
        if let Some(pos) = self.strings.iter().position(|existing| existing == s) {
            return pos as u32;
        }
        let idx = self.strings.len() as u32;
        self.strings.push(s.to_string());
        idx
    }

    fn intern_with_res_id(&mut self, s: &str, res_id: u32) -> u32 {
        let idx = self.strings.len() as u32;
        self.strings.push(s.to_string());
        if self.resource_ids.len() < self.strings.len() {
            self.resource_ids.resize(self.strings.len(), 0);
        }
        self.resource_ids[idx as usize] = res_id;
        idx
    }

    fn start_element(&mut self, tag: &str, attrs: &[(&str, SyntheticAttrVal)]) {
        let name_idx = self.intern(tag);
        let mut prepared = Vec::with_capacity(attrs.len());
        for (attr_name, val) in attrs {
            let attr_idx = self.intern(attr_name);
            let encoded_val = match val {
                SyntheticAttrVal::Str(s) => {
                    let s_idx = self.intern(s);
                    (s_idx, TYPE_STRING, s_idx)
                }
                SyntheticAttrVal::Int(v) => (0xFFFF_FFFF, TYPE_INT_DEC, *v),
                SyntheticAttrVal::Bool(b) => (
                    0xFFFF_FFFF,
                    TYPE_INT_BOOLEAN,
                    if *b { 0xFFFF_FFFF } else { 0 },
                ),
            };
            prepared.push((attr_idx, encoded_val));
        }
        self.push_start_element_raw(name_idx, &prepared);
    }

    fn push_start_element_raw(&mut self, name_idx: u32, attrs: &[(u32, (u32, u8, u32))]) {
        let chunk_size = 16 + 20 + attrs.len() * 20;
        self.body
            .extend_from_slice(&RES_XML_START_ELEMENT_TYPE.to_le_bytes());
        self.body.extend_from_slice(&16u16.to_le_bytes()); // header_size
        self.body
            .extend_from_slice(&(chunk_size as u32).to_le_bytes());
        self.body.extend_from_slice(&1u32.to_le_bytes()); // line_number
        self.body.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // comment

        // ResXMLTree_attrExt (20 bytes)
        self.body.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // ns
        self.body.extend_from_slice(&name_idx.to_le_bytes());
        self.body.extend_from_slice(&20u16.to_le_bytes()); // attributeStart
        self.body.extend_from_slice(&20u16.to_le_bytes()); // attributeSize
        self.body
            .extend_from_slice(&(attrs.len() as u16).to_le_bytes());
        self.body.extend_from_slice(&0u16.to_le_bytes()); // idIndex
        self.body.extend_from_slice(&0u16.to_le_bytes()); // classIndex
        self.body.extend_from_slice(&0u16.to_le_bytes()); // styleIndex

        for &(attr_name_idx, (raw_val_idx, data_type, data)) in attrs {
            self.body.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // ns
            self.body.extend_from_slice(&attr_name_idx.to_le_bytes());
            self.body.extend_from_slice(&raw_val_idx.to_le_bytes());
            self.body.extend_from_slice(&8u16.to_le_bytes()); // Res_value.size
            self.body.push(0); // res0
            self.body.push(data_type);
            self.body.extend_from_slice(&data.to_le_bytes());
        }
    }

    fn end_element(&mut self, tag: &str) {
        let name_idx = self.intern(tag);
        let chunk_size = 24u32;
        self.body
            .extend_from_slice(&RES_XML_END_ELEMENT_TYPE.to_le_bytes());
        self.body.extend_from_slice(&16u16.to_le_bytes());
        self.body.extend_from_slice(&chunk_size.to_le_bytes());
        self.body.extend_from_slice(&1u32.to_le_bytes());
        self.body.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        self.body.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // ns
        self.body.extend_from_slice(&name_idx.to_le_bytes());
    }

    fn build(&self) -> Vec<u8> {
        let string_pool_chunk = self.encode_string_pool();
        let res_map_chunk = if self.resource_ids.is_empty() {
            Vec::new()
        } else {
            let size = 8 + self.resource_ids.len() * 4;
            let mut out = Vec::with_capacity(size);
            out.extend_from_slice(&RES_XML_RESOURCE_MAP_TYPE.to_le_bytes());
            out.extend_from_slice(&8u16.to_le_bytes());
            out.extend_from_slice(&(size as u32).to_le_bytes());
            for &id in &self.resource_ids {
                out.extend_from_slice(&id.to_le_bytes());
            }
            out
        };

        let total_size = 8 + string_pool_chunk.len() + res_map_chunk.len() + self.body.len();
        let mut doc = Vec::with_capacity(total_size);
        doc.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
        doc.extend_from_slice(&8u16.to_le_bytes());
        doc.extend_from_slice(&(total_size as u32).to_le_bytes());
        doc.extend_from_slice(&string_pool_chunk);
        doc.extend_from_slice(&res_map_chunk);
        doc.extend_from_slice(&self.body);
        doc
    }

    fn encode_string_pool(&self) -> Vec<u8> {
        let mut offsets = Vec::with_capacity(self.strings.len() * 4);
        let mut data = Vec::new();
        for s in &self.strings {
            offsets.extend_from_slice(&(data.len() as u32).to_le_bytes());
            match self.encoding {
                PoolEncoding::Utf8 => {
                    let utf16_len = s.encode_utf16().count();
                    let utf8_bytes = s.as_bytes();
                    push_utf8_len(&mut data, utf16_len);
                    push_utf8_len(&mut data, utf8_bytes.len());
                    data.extend_from_slice(utf8_bytes);
                    data.push(0);
                }
                PoolEncoding::Utf16Le => {
                    let units: Vec<u16> = s.encode_utf16().collect();
                    push_utf16_len(&mut data, units.len());
                    for u in units {
                        data.extend_from_slice(&u.to_le_bytes());
                    }
                    data.extend_from_slice(&0u16.to_le_bytes());
                }
            }
        }
        while !data.len().is_multiple_of(4) {
            data.push(0);
        }

        let header_size = 28usize;
        let strings_start = header_size + offsets.len();
        let chunk_size = strings_start + data.len();
        let flags = match self.encoding {
            PoolEncoding::Utf8 => UTF8_FLAG,
            PoolEncoding::Utf16Le => 0,
        };

        let mut chunk = Vec::with_capacity(chunk_size);
        chunk.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
        chunk.extend_from_slice(&(header_size as u16).to_le_bytes());
        chunk.extend_from_slice(&(chunk_size as u32).to_le_bytes());
        chunk.extend_from_slice(&(self.strings.len() as u32).to_le_bytes());
        chunk.extend_from_slice(&0u32.to_le_bytes()); // styleCount
        chunk.extend_from_slice(&flags.to_le_bytes());
        chunk.extend_from_slice(&(strings_start as u32).to_le_bytes());
        chunk.extend_from_slice(&0u32.to_le_bytes()); // stylesStart
        chunk.extend_from_slice(&offsets);
        chunk.extend_from_slice(&data);
        chunk
    }
}

fn push_utf8_len(out: &mut Vec<u8>, len: usize) {
    if len >= 0x80 {
        out.push(((len >> 8) as u8) | 0x80);
        out.push((len & 0xFF) as u8);
    } else {
        out.push(len as u8);
    }
}

fn push_utf16_len(out: &mut Vec<u8>, len: usize) {
    if len >= 0x8000 {
        let hi = (((len >> 16) as u16) | 0x8000).to_le_bytes();
        let lo = ((len & 0xFFFF) as u16).to_le_bytes();
        out.extend_from_slice(&hi);
        out.extend_from_slice(&lo);
    } else {
        out.extend_from_slice(&(len as u16).to_le_bytes());
    }
}

fn build_insecure_manifest_axml(encoding: PoolEncoding) -> Vec<u8> {
    let mut b = AxmlBuilder::new(encoding);
    b.start_element(
        "manifest",
        &[(
            "package",
            SyntheticAttrVal::Str("com.acme.insecurebank".to_string()),
        )],
    );
    b.start_element(
        "uses-sdk",
        &[
            ("minSdkVersion", SyntheticAttrVal::Int(19)),
            ("targetSdkVersion", SyntheticAttrVal::Int(34)),
        ],
    );
    b.end_element("uses-sdk");

    for perm in [
        "android.permission.INTERNET",
        "android.permission.READ_SMS",
        "android.permission.READ_CONTACTS",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.CAMERA",
    ] {
        b.start_element(
            "uses-permission",
            &[("name", SyntheticAttrVal::Str(perm.to_string()))],
        );
        b.end_element("uses-permission");
    }

    b.start_element(
        "application",
        &[
            ("debuggable", SyntheticAttrVal::Bool(true)),
            ("allowBackup", SyntheticAttrVal::Bool(true)),
            ("usesCleartextTraffic", SyntheticAttrVal::Bool(true)),
        ],
    );

    // 1. Launcher activity (implicitly exported via MAIN+LAUNCHER -> NOT a CWE-926 finding)
    b.start_element(
        "activity",
        &[("name", SyntheticAttrVal::Str(".MainActivity".to_string()))],
    );
    b.start_element("intent-filter", &[]);
    b.start_element(
        "action",
        &[(
            "name",
            SyntheticAttrVal::Str("android.intent.action.MAIN".to_string()),
        )],
    );
    b.end_element("action");
    b.start_element(
        "category",
        &[(
            "name",
            SyntheticAttrVal::Str("android.intent.category.LAUNCHER".to_string()),
        )],
    );
    b.end_element("category");
    b.end_element("intent-filter");
    b.end_element("activity");

    // 2. Explicitly exported activity with no permission -> CWE-926 finding
    b.start_element(
        "activity",
        &[
            (
                "name",
                SyntheticAttrVal::Str(".DebugExportedActivity".to_string()),
            ),
            ("exported", SyntheticAttrVal::Bool(true)),
        ],
    );
    b.end_element("activity");

    // 3. Implicitly exported service via non-launcher intent-filter with no permission -> CWE-926
    b.start_element(
        "service",
        &[(
            "name",
            SyntheticAttrVal::Str(".DeepLinkSyncService".to_string()),
        )],
    );
    b.start_element("intent-filter", &[]);
    b.start_element(
        "action",
        &[(
            "name",
            SyntheticAttrVal::Str("com.acme.SYNC_NOW".to_string()),
        )],
    );
    b.end_element("action");
    b.end_element("intent-filter");
    b.end_element("service");

    // 4. Exported receiver protected by android:permission -> listed, NOT a CWE-926 finding
    b.start_element(
        "receiver",
        &[
            (
                "name",
                SyntheticAttrVal::Str(".GuardedReceiver".to_string()),
            ),
            ("exported", SyntheticAttrVal::Bool(true)),
            (
                "permission",
                SyntheticAttrVal::Str("com.acme.INTERNAL_PERM".to_string()),
            ),
        ],
    );
    b.end_element("receiver");

    // 5. Explicitly non-exported activity despite intent-filter -> NOT exported, NOT flagged
    b.start_element(
        "activity",
        &[
            (
                "name",
                SyntheticAttrVal::Str(".PrivateActivity".to_string()),
            ),
            ("exported", SyntheticAttrVal::Bool(false)),
        ],
    );
    b.start_element("intent-filter", &[]);
    b.start_element(
        "action",
        &[(
            "name",
            SyntheticAttrVal::Str("com.acme.PRIVATE".to_string()),
        )],
    );
    b.end_element("action");
    b.end_element("intent-filter");
    b.end_element("activity");

    b.end_element("application");
    b.end_element("manifest");
    b.build()
}

fn assert_insecure_manifest_report(report: &ApkManifestReport) {
    assert_eq!(report.package.as_deref(), Some("com.acme.insecurebank"));
    assert_eq!(report.min_sdk, Some(19));
    assert_eq!(report.target_sdk, Some(34));
    assert!(report.debuggable);
    assert!(report.allow_backup);
    assert_eq!(report.uses_cleartext_traffic, Some(true));

    assert_eq!(report.permissions.len(), 5);
    assert_eq!(
        report.dangerous_permissions,
        vec![
            "android.permission.ACCESS_FINE_LOCATION".to_string(),
            "android.permission.CAMERA".to_string(),
            "android.permission.READ_CONTACTS".to_string(),
            "android.permission.READ_SMS".to_string(),
        ]
    );

    assert_eq!(report.exported_components.len(), 4);
    assert!(
        !report
            .exported_components
            .iter()
            .any(|c| c.name == ".PrivateActivity")
    );

    // Exact OWASP MASVS / CWE checks
    assert!(
        report
            .security_findings
            .iter()
            .any(|f| f.masvs_ref == "MASVS-RESILIENCE-1" && f.cwe == "CWE-489")
    );
    assert!(
        report
            .security_findings
            .iter()
            .any(|f| f.masvs_ref == "MASVS-NETWORK-1" && f.cwe == "CWE-319")
    );
    assert!(
        report
            .security_findings
            .iter()
            .any(|f| f.masvs_ref == "MASVS-STORAGE-2" && f.cwe == "CWE-921")
    );

    let cwe926: Vec<&str> = report
        .security_findings
        .iter()
        .filter(|f| f.masvs_ref == "MASVS-PLATFORM-1" && f.cwe == "CWE-926")
        .map(|f| f.title.as_str())
        .collect();
    assert_eq!(cwe926.len(), 2);
    assert!(cwe926.iter().any(|t| t.contains(".DebugExportedActivity")));
    assert!(cwe926.iter().any(|t| t.contains(".DeepLinkSyncService")));

    let cwe250: Vec<&str> = report
        .security_findings
        .iter()
        .filter(|f| f.masvs_ref == "MASVS-PLATFORM-1" && f.cwe == "CWE-250")
        .map(|f| f.id.as_str())
        .collect();
    assert_eq!(
        cwe250,
        vec!["APK-LOW-MIN-SDK", "APK-EXCESSIVE-DANGEROUS-PERMISSIONS"]
    );
}

#[test]
fn axml_parses_both_utf16le_and_utf8_manifests_with_exact_masvs_findings() -> TestResult {
    let utf16_bytes = build_insecure_manifest_axml(PoolEncoding::Utf16Le);
    let utf8_bytes = build_insecure_manifest_axml(PoolEncoding::Utf8);

    let utf16_report = parse_apk_manifest_axml(&utf16_bytes)?;
    let utf8_report = parse_apk_manifest_axml(&utf8_bytes)?;

    assert_insecure_manifest_report(&utf16_report);
    assert_eq!(utf16_report, utf8_report);
    Ok(())
}

#[test]
fn axml_hardened_manifest_reports_zero_findings() -> TestResult {
    let mut b = AxmlBuilder::new(PoolEncoding::Utf8);
    // Include a >128-byte package name to exercise 2-byte UTF-8 string pool length varints too
    let long_pkg = format!("com.acme.{}", "secure".repeat(25));
    b.start_element(
        "manifest",
        &[("package", SyntheticAttrVal::Str(long_pkg.clone()))],
    );
    b.start_element(
        "uses-sdk",
        &[
            ("minSdkVersion", SyntheticAttrVal::Int(28)),
            ("targetSdkVersion", SyntheticAttrVal::Int(35)),
        ],
    );
    b.end_element("uses-sdk");
    b.start_element(
        "uses-permission",
        &[(
            "name",
            SyntheticAttrVal::Str("android.permission.INTERNET".to_string()),
        )],
    );
    b.end_element("uses-permission");
    b.start_element(
        "application",
        &[
            ("debuggable", SyntheticAttrVal::Bool(false)),
            ("allowBackup", SyntheticAttrVal::Bool(false)),
            ("usesCleartextTraffic", SyntheticAttrVal::Bool(false)),
        ],
    );
    b.start_element(
        "service",
        &[
            ("name", SyntheticAttrVal::Str(".InternalWorker".to_string())),
            ("exported", SyntheticAttrVal::Bool(false)),
        ],
    );
    b.end_element("service");
    b.end_element("application");
    b.end_element("manifest");

    let report = parse_apk_manifest_axml(&b.build())?;
    assert_eq!(report.package.as_deref(), Some(long_pkg.as_str()));
    assert!(!report.debuggable);
    assert!(!report.allow_backup);
    assert_eq!(report.uses_cleartext_traffic, Some(false));
    assert!(report.dangerous_permissions.is_empty());
    assert!(report.exported_components.is_empty());
    assert!(report.security_findings.is_empty());
    Ok(())
}

#[test]
fn axml_resolves_obfuscated_attributes_via_resource_map_ids() -> TestResult {
    let mut b = AxmlBuilder::new(PoolEncoding::Utf16Le);
    // Stripped attribute names in string pool, resolved strictly via RES_XML_RESOURCE_MAP_TYPE
    let debug_idx = b.intern_with_res_id("", 0x0101_000f);
    let backup_idx = b.intern_with_res_id("", 0x0101_0280);
    let cleartext_idx = b.intern_with_res_id("", 0x0101_04ec);
    let app_tag = b.intern("application");

    b.push_start_element_raw(
        app_tag,
        &[
            (debug_idx, (0xFFFF_FFFF, TYPE_INT_BOOLEAN, 1)),
            (backup_idx, (0xFFFF_FFFF, TYPE_INT_BOOLEAN, 1)),
            (cleartext_idx, (0xFFFF_FFFF, TYPE_INT_BOOLEAN, 1)),
        ],
    );
    b.end_element("application");

    let report = parse_apk_manifest_axml(&b.build())?;
    assert!(report.debuggable);
    assert!(report.allow_backup);
    assert_eq!(report.uses_cleartext_traffic, Some(true));
    assert_eq!(report.security_findings.len(), 3);
    Ok(())
}

// ---------------------------------------------------------------------------
// Hostile AXML Adversarial & Mutation-Fuzz Tests (100+ deterministic cases)
// ---------------------------------------------------------------------------

#[test]
fn axml_rejects_hostile_limits_and_dos_vectors_without_panicking() {
    // 1. Oversized input > MAX_AXML_BYTES
    let oversized = vec![0u8; MAX_AXML_BYTES + 1];
    assert_eq!(
        parse_apk_manifest_axml(&oversized),
        Err(AxmlError::InputTooLarge {
            actual: MAX_AXML_BYTES + 1,
            max: MAX_AXML_BYTES,
        })
    );

    // 2. Zero chunk size (classic infinite-loop bug in naive parsers)
    let mut zero_chunk = Vec::new();
    zero_chunk.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
    zero_chunk.extend_from_slice(&8u16.to_le_bytes());
    zero_chunk.extend_from_slice(&16u32.to_le_bytes());
    zero_chunk.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
    zero_chunk.extend_from_slice(&8u16.to_le_bytes());
    zero_chunk.extend_from_slice(&0u32.to_le_bytes()); // size == 0!
    assert_eq!(
        parse_apk_manifest_axml(&zero_chunk),
        Err(AxmlError::InvalidChunkSize { offset: 8, size: 0 })
    );

    // 3. Overflowing string count (OOM trap)
    let mut huge_strings = Vec::new();
    huge_strings.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
    huge_strings.extend_from_slice(&8u16.to_le_bytes());
    huge_strings.extend_from_slice(&36u32.to_le_bytes());
    huge_strings.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
    huge_strings.extend_from_slice(&28u16.to_le_bytes());
    huge_strings.extend_from_slice(&28u32.to_le_bytes());
    huge_strings.extend_from_slice(&u32::MAX.to_le_bytes()); // stringCount = 4B
    huge_strings.extend_from_slice(&0u32.to_le_bytes());
    huge_strings.extend_from_slice(&0u32.to_le_bytes());
    huge_strings.extend_from_slice(&28u32.to_le_bytes());
    huge_strings.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        parse_apk_manifest_axml(&huge_strings),
        Err(AxmlError::TooManyStrings {
            actual: u32::MAX,
            max: MAX_AXML_STRINGS,
        })
    );

    // 4. Deep nesting (> MAX_AXML_DEPTH)
    let mut deep = AxmlBuilder::new(PoolEncoding::Utf8);
    for _ in 0..=MAX_AXML_DEPTH {
        deep.start_element("manifest", &[]);
    }
    assert_eq!(
        parse_apk_manifest_axml(&deep.build()),
        Err(AxmlError::MaxDepthExceeded {
            max: MAX_AXML_DEPTH,
        })
    );

    // 5. Too many attributes on a single element (> MAX_AXML_ATTRS_PER_ELEM)
    let mut too_many_attrs = Vec::new();
    let elem_size = 36u32;
    let total_size = 8 + elem_size;
    too_many_attrs.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
    too_many_attrs.extend_from_slice(&8u16.to_le_bytes());
    too_many_attrs.extend_from_slice(&total_size.to_le_bytes());
    too_many_attrs.extend_from_slice(&RES_XML_START_ELEMENT_TYPE.to_le_bytes());
    too_many_attrs.extend_from_slice(&16u16.to_le_bytes());
    too_many_attrs.extend_from_slice(&elem_size.to_le_bytes());
    too_many_attrs.extend_from_slice(&1u32.to_le_bytes());
    too_many_attrs.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    too_many_attrs.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    too_many_attrs.extend_from_slice(&0u32.to_le_bytes());
    too_many_attrs.extend_from_slice(&20u16.to_le_bytes());
    too_many_attrs.extend_from_slice(&20u16.to_le_bytes());
    too_many_attrs.extend_from_slice(&((MAX_AXML_ATTRS_PER_ELEM + 1) as u16).to_le_bytes());
    too_many_attrs.extend_from_slice(&[0u8; 6]);
    assert_eq!(
        parse_apk_manifest_axml(&too_many_attrs),
        Err(AxmlError::TooManyAttributes {
            actual: (MAX_AXML_ATTRS_PER_ELEM + 1) as u16,
            max: MAX_AXML_ATTRS_PER_ELEM,
        })
    );

    // 6. Too many chunks (> MAX_AXML_CHUNKS)
    let chunk_count = MAX_AXML_CHUNKS + 1;
    let total = 8 + chunk_count * 8;
    let mut many_chunks = Vec::with_capacity(total);
    many_chunks.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
    many_chunks.extend_from_slice(&8u16.to_le_bytes());
    many_chunks.extend_from_slice(&(total as u32).to_le_bytes());
    for _ in 0..chunk_count {
        many_chunks.extend_from_slice(&0x0100u16.to_le_bytes()); // start namespace
        many_chunks.extend_from_slice(&8u16.to_le_bytes());
        many_chunks.extend_from_slice(&8u32.to_le_bytes());
    }
    assert_eq!(
        parse_apk_manifest_axml(&many_chunks),
        Err(AxmlError::TooManyChunks {
            max: MAX_AXML_CHUNKS,
        })
    );

    // 7. String-aliasing memory bomb (2,048 string offsets all pointing to one 8 KiB string -> 16 MiB > 8 MiB budget)
    let alias_count = 2_048usize;
    let payload_str_len = 8_192usize;
    let offsets_len = alias_count * 4;
    let strings_start = 28 + offsets_len;
    let mut data_block = Vec::with_capacity(payload_str_len + 8);
    push_utf8_len(&mut data_block, payload_str_len);
    push_utf8_len(&mut data_block, payload_str_len);
    data_block.resize(data_block.len() + payload_str_len, b'A');
    data_block.push(0);
    let sp_size = strings_start + data_block.len();
    let bomb_total = 8 + sp_size;
    let mut bomb = Vec::with_capacity(bomb_total);
    bomb.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
    bomb.extend_from_slice(&8u16.to_le_bytes());
    bomb.extend_from_slice(&(bomb_total as u32).to_le_bytes());
    bomb.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
    bomb.extend_from_slice(&28u16.to_le_bytes());
    bomb.extend_from_slice(&(sp_size as u32).to_le_bytes());
    bomb.extend_from_slice(&(alias_count as u32).to_le_bytes());
    bomb.extend_from_slice(&0u32.to_le_bytes());
    bomb.extend_from_slice(&UTF8_FLAG.to_le_bytes());
    bomb.extend_from_slice(&(strings_start as u32).to_le_bytes());
    bomb.extend_from_slice(&0u32.to_le_bytes());
    bomb.resize(bomb.len() + offsets_len, 0); // every string offset == 0
    bomb.extend_from_slice(&data_block);
    assert!(matches!(
        parse_apk_manifest_axml(&bomb),
        Err(AxmlError::MalformedStringPool { .. })
    ));
}

#[test]
fn axml_survives_160_deterministic_hostile_mutations_with_zero_panics() {
    let corpus_utf16 = build_insecure_manifest_axml(PoolEncoding::Utf16Le);
    let corpus_utf8 = build_insecure_manifest_axml(PoolEncoding::Utf8);

    // Simple deterministic xorshift64 PRNG (zero external deps)
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_u64 = || -> u64 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    for case in 0..160usize {
        let base = if case.is_multiple_of(2) {
            &corpus_utf16
        } else {
            &corpus_utf8
        };
        let mut mutated = base.clone();

        match case % 5 {
            0 => {
                // Truncate at deterministic cut point
                let cut = (next_u64() as usize) % mutated.len().max(1);
                mutated.truncate(cut);
            }
            1 => {
                // Flip 1..=8 bytes across headers and string pool
                let flips = 1 + ((next_u64() as usize) % 8);
                for _ in 0..flips {
                    let idx = (next_u64() as usize) % mutated.len();
                    mutated[idx] ^= (next_u64() as u8) | 1;
                }
            }
            2 => {
                // Overwrite a 4-byte word with extreme boundary values (0, 1, 7, u32::MAX, 0x8000_0000)
                let extremes: [u32; 5] = [0, 1, 7, u32::MAX, 0x8000_0000];
                let val = extremes[(next_u64() as usize) % extremes.len()];
                if mutated.len() >= 12 {
                    let off = 4 + ((next_u64() as usize) % (mutated.len() - 8));
                    mutated[off..off + 4].copy_from_slice(&val.to_le_bytes());
                }
            }
            3 => {
                // Corrupt string pool data with invalid UTF-8 / lone UTF-16 surrogates
                if mutated.len() > 64 {
                    let off = 36 + ((next_u64() as usize) % (mutated.len() - 40));
                    mutated[off] = 0xFF;
                    mutated[off + 1] = 0xD8; // lone high surrogate in UTF-16LE / invalid UTF-8
                }
            }
            _ => {
                // Pure random payload prefixed with RES_XML_TYPE magic
                let len = 8 + ((next_u64() as usize) % 256);
                mutated.clear();
                mutated.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
                mutated.extend_from_slice(&8u16.to_le_bytes());
                mutated.extend_from_slice(&(len as u32).to_le_bytes());
                while mutated.len() < len {
                    mutated.push(next_u64() as u8);
                }
            }
        }

        // Must never panic or hang — either returns Ok(report) or Err(AxmlError)
        let _ = parse_apk_manifest_axml(&mutated);
    }
}
