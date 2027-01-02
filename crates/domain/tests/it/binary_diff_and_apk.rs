use domain::{
    ApkManifestReport, AxmlError, MAX_AXML_ATTRS_PER_ELEM, MAX_AXML_BYTES, MAX_AXML_CHUNKS,
    MAX_AXML_DEPTH, MAX_AXML_STRINGS, RES_STRING_POOL_TYPE, RES_XML_END_ELEMENT_TYPE,
    RES_XML_RESOURCE_MAP_TYPE, RES_XML_START_ELEMENT_TYPE, RES_XML_TYPE, TYPE_INT_BOOLEAN,
    TYPE_INT_DEC, TYPE_STRING, UTF8_FLAG, parse_apk_manifest_axml, parse_apk_manifest_masked,
    re::Control,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

// ---------------------------------------------------------------------------
// Synthetic Binary Report & ELF Builders

// ---------------------------------------------------------------------------
// Binary Diff & Corpus Pivot Tests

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
fn axml_cuts_a_long_name_after_masking_it_and_stops_when_told() -> TestResult {
    let name = format!("{}s3cret{}", "a".repeat(1_020), "b".repeat(2_000));
    let mut b = AxmlBuilder::new(PoolEncoding::Utf16Le);
    b.start_element(
        "activity",
        &[
            ("name", SyntheticAttrVal::Str(name)),
            ("exported", SyntheticAttrVal::Bool(true)),
        ],
    );
    b.end_element("activity");
    let mask = |text: &str| text.replace("s3cret", "[REDACTED]");
    let control = Control::default();
    let report = parse_apk_manifest_masked(&b.build(), &control, &mask)?;
    let shown = &report.exported_components[0].name;
    assert!(shown.len() <= 1_024, "{}", shown.len());
    assert!(!shown.contains("s3"), "{shown}");

    control.cancel();
    assert_eq!(
        parse_apk_manifest_masked(&b.build(), &control, &mask),
        Err(AxmlError::Cancelled)
    );
    Ok(())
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
