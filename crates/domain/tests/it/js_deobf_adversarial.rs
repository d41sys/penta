use std::error::Error;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use domain::js_deobf::{
    JsDeobfError, JsSinkKind, MAX_DEOBF_STEPS, MAX_EXTRACTED_ITEMS, MAX_JS_INPUT_BYTES,
    MAX_OUTPUT_BYTES, MAX_STRING_TABLE_ENTRIES, deobfuscate_and_analyze_js, deobfuscate_js_masked,
};
use domain::re::Control;

/// Texts of which a part is looked through again from each place in it: reading them took hours.
#[test]
fn a_script_full_of_open_quotes_or_open_arrays_is_read_in_time() -> Result<(), Box<dyn Error>> {
    for piece in [
        "\\\"",
        "\\\"\\\n",
        "postMessage(\\\"",
        "var a=[",
        "function a(b,",
        "AGFzbQ=A",
    ] {
        let script = piece.repeat(MAX_JS_INPUT_BYTES / piece.len());
        let started = std::time::Instant::now();
        deobfuscate_and_analyze_js(&script)?;
        let took = started.elapsed();
        assert!(took.as_secs() < 60, "{piece:?} took {took:?}");
    }

    let stopped = Control::default();
    stopped.cancel();
    assert_eq!(
        deobfuscate_js_masked("var a = 1;", &stopped, &str::to_string),
        Err(JsDeobfError::Cancelled)
    );
    Ok(())
}

#[test]
fn two_slashes_in_a_string_template_or_regex_hide_no_sink() -> Result<(), Box<dyn Error>> {
    for script in [
        "var u=\"http://x\";el.innerHTML=q",
        "var u=`https://x/${id}`;el.innerHTML=q",
        "var r=/^https?:\\/\\//;el.innerHTML=q",
    ] {
        let report = deobfuscate_js_masked(script, &Control::default(), &str::to_string)?;
        assert!(!report.dom_sinks.is_empty(), "{script}");
    }
    Ok(())
}

#[test]
fn a_shadowed_or_changed_array_is_not_looked_up() -> Result<(), Box<dyn Error>> {
    for script in [
        "var t=[\"a\"];function f(t){el.innerHTML=t[0]}",
        "var t=[\"a\",\"b\"];t.push(t.shift());el.innerHTML=t[0]",
        "var t=[\"a\"];t[0]=name;el.innerHTML=t[0]",
    ] {
        let report = deobfuscate_js_masked(script, &Control::default(), &str::to_string)?;
        assert!(
            report.deobfuscated_source.contains("innerHTML=t[0]"),
            "{}",
            report.deobfuscated_source
        );
    }
    Ok(())
}

/// The cut at 256 bytes falls into the secret, which the source spells with an escape.
#[test]
fn a_secret_written_in_escapes_is_masked_in_a_text_for_a_model() -> Result<(), Box<dyn Error>> {
    let secret = ["sk_", "live_", "Zq81LmPw"].concat();
    let escaped = secret.replacen('s', "\\x73", 1);
    let text = format!("system prompt {}{escaped}", ". ".repeat(118));
    let mask = |text: &str| text.replace(&secret, "[REDACTED]");
    for quote in ['"', '\'', '`'] {
        let script = format!("var a = {quote}{text}{quote};");
        let report = deobfuscate_js_masked(&script, &Control::default(), &mask)?;
        assert!(!report.llm_injection_strings.is_empty(), "{script}");
        for shown in &report.llm_injection_strings {
            assert!(shown.contains("[RED"), "{shown}");
            assert!(!shown.contains("k_l"), "{shown}");
        }
    }
    Ok(())
}

#[test]
fn multi_layer_obfuscated_js_recovers_urls_routes_and_sinks() -> Result<(), Box<dyn Error>> {
    // Combine all 4 obfuscation layers:
    // - Pass 1: \xNN / \uNNNN / \u{NNNN} escapes inside string literals and string table
    // - Pass 2: _0x4f2a static string array + hex index + shift wrapper + atob wrapper
    // - Pass 3: String.fromCharCode(...) + multi-segment string concatenation
    // - Pass 4: atob("...") unpacking (including concatenated base64 chunks)
    let b64_host = STANDARD.encode("api.shadow-target.example");
    let b64_route = STANDARD.encode("/api/v1/admin/export");
    let b64_eval_body = STANDARD.encode("document.getElementById('out').innerHTML = payload;");

    let js = format!(
        r#"
        const _0x4f2a = [
            "\x68\x74\x74\x70\x73\x3a\x2f\x2f",
            "\u0077\u0073\u0073://stream.\u{{65}}xample.net/v2/feed",
            "{b64_host}",
            "{b64_route}",
            "ev",
            "al"
        ];
        function _0xdec(i) {{
            return _0x4f2a[i - 0x10];
        }}
        const _0xdec64 = (idx) => atob(_0x4f2a[idx - 0x20]);

        const proto = _0x4f2a[0];
        const host = _0xdec64(0x22);
        const route = atob(_0x4f2a[0x3]);
        const fullUrl = proto + host + route;
        const wsUrl = _0xdec(0x11);
        const gqlPath = String.fromCharCode(47, 103, 114, 97, 112, 104, 113, 108);
        const assembled = "ht" + "tps://" + "collector.example.org" + "/v1/telemetry";
        const sinkName = _0x4f2a[4] + _0x4f2a[5];
        window[sinkName](atob("{b64_eval_body}"));
        eval(atob("Y29uc29sZS5sb2coMSk="));
        "#
    );

    let report = deobfuscate_and_analyze_js(&js)?;

    assert!(
        report.transforms_applied.escapes_decoded >= 10,
        "expected hex/unicode escapes decoded, got {:?}",
        report.transforms_applied
    );
    assert!(
        report.transforms_applied.array_lookups_resolved >= 5,
        "expected array lookups resolved, got {:?}",
        report.transforms_applied
    );
    assert!(
        report.transforms_applied.from_char_code_folded >= 1,
        "expected String.fromCharCode folded, got {:?}",
        report.transforms_applied
    );
    assert!(
        report.transforms_applied.concats_folded >= 3,
        "expected string concats folded, got {:?}",
        report.transforms_applied
    );
    assert!(
        report.transforms_applied.base64_decoded >= 3,
        "expected atob payloads decoded, got {:?}",
        report.transforms_applied
    );
    assert!(!report.transforms_applied.truncated);

    // Recovered URLs
    assert!(
        report
            .urls
            .iter()
            .any(|u| u == "https://collector.example.org/v1/telemetry"),
        "missing concatenated https URL in {:?}",
        report.urls
    );
    assert!(
        report
            .urls
            .iter()
            .any(|u| u == "wss://stream.example.net/v2/feed"),
        "missing unescaped wss URL in {:?}",
        report.urls
    );

    // Recovered API routes
    assert!(
        report
            .api_routes
            .iter()
            .any(|r| r == "/api/v1/admin/export"),
        "missing /api/v1/admin/export in {:?}",
        report.api_routes
    );
    assert!(
        report.api_routes.iter().any(|r| r == "/graphql"),
        "missing /graphql in {:?}",
        report.api_routes
    );
    assert!(
        report.api_routes.iter().any(|r| r == "/v1/telemetry"),
        "missing /v1/telemetry in {:?}",
        report.api_routes
    );
    assert!(
        report.api_routes.iter().any(|r| r == "/v2/feed"),
        "missing /v2/feed in {:?}",
        report.api_routes
    );

    // Recovered DOM sinks (both eval and innerHTML revealed from atob!)
    assert!(
        report
            .dom_sinks
            .iter()
            .any(|hit| hit.kind == JsSinkKind::Eval),
        "expected Eval sink hit in {:?}",
        report.dom_sinks
    );
    assert!(
        report
            .dom_sinks
            .iter()
            .any(|hit| hit.kind == JsSinkKind::InnerHtml),
        "expected InnerHtml sink hit in {:?}",
        report.dom_sinks
    );

    // Inline concatenation of host + route via literals works directly too
    let chained = format!(
        r#"const endpoint = "\x68\x74\x74\x70\x73://" + atob("{b64_host}") + atob("{b64_route}");"#
    );
    let chained_report = deobfuscate_and_analyze_js(&chained)?;
    assert!(
        chained_report
            .urls
            .iter()
            .any(|u| u == "https://api.shadow-target.example/api/v1/admin/export"),
        "expected full folded URL, got {:?}",
        chained_report.urls
    );
    assert!(
        chained_report
            .api_routes
            .iter()
            .any(|r| r == "/api/v1/admin/export"),
        "expected /api/v1/admin/export from URL path, got {:?}",
        chained_report.api_routes
    );

    Ok(())
}

#[test]
fn hard_dos_bounds_reject_oversized_and_cap_giant_expansions() -> Result<(), Box<dyn Error>> {
    // 1. Oversized input (> 4 MiB) is rejected cleanly with JsDeobfError::InputTooLarge.
    let oversized = "a".repeat(MAX_JS_INPUT_BYTES + 1);
    let err = deobfuscate_and_analyze_js(&oversized);
    assert_eq!(
        err,
        Err(JsDeobfError::InputTooLarge {
            actual: MAX_JS_INPUT_BYTES + 1,
            max: MAX_JS_INPUT_BYTES,
        })
    );

    // 2. Giant concatenation chain exceeding MAX_DEOBF_STEPS (50,000) stays bounded & fast.
    let mut giant_concat = String::with_capacity(60_000 * 4 + 16);
    giant_concat.push_str("const x = ");
    for i in 0..60_000 {
        if i > 0 {
            giant_concat.push('+');
        }
        giant_concat.push_str("\"a\"");
    }
    giant_concat.push(';');
    let concat_report = deobfuscate_and_analyze_js(&giant_concat)?;
    assert!(concat_report.transforms_applied.truncated);
    assert!(concat_report.transforms_applied.steps_executed <= MAX_DEOBF_STEPS);
    assert!(concat_report.deobfuscated_source.len() <= MAX_OUTPUT_BYTES);

    // 3. String-table amplification / doubling DoS is capped at MAX_OUTPUT_BYTES.
    let big_chunk = "B".repeat(16 * 1024);
    let mut bomb = format!("const _0xb = [\"{big_chunk}\"];\nlet s = ");
    for i in 0..400 {
        if i > 0 {
            bomb.push('+');
        }
        bomb.push_str("_0xb[0]");
    }
    bomb.push(';');
    let bomb_report = deobfuscate_and_analyze_js(&bomb)?;
    assert!(bomb_report.transforms_applied.truncated);
    assert!(bomb_report.deobfuscated_source.len() <= MAX_OUTPUT_BYTES);

    // 4. Oversized string table (> MAX_STRING_TABLE_ENTRIES) caps cleanly.
    let mut huge_table = String::from("const _0xt = [");
    for i in 0..(MAX_STRING_TABLE_ENTRIES + 50) {
        if i > 0 {
            huge_table.push(',');
        }
        huge_table.push_str("\"x\"");
    }
    huge_table.push_str("]; const y = _0xt[0];");
    let table_report = deobfuscate_and_analyze_js(&huge_table)?;
    assert!(table_report.transforms_applied.truncated);
    assert!(table_report.deobfuscated_source.len() <= MAX_OUTPUT_BYTES);

    // 5. MAX_EXTRACTED_ITEMS cap on URLs.
    let mut many_urls = String::new();
    for i in 0..(MAX_EXTRACTED_ITEMS + 200) {
        many_urls.push_str(&format!("const u{i} = \"https://host{i}.example.com/\";\n"));
    }
    let url_report = deobfuscate_and_analyze_js(&many_urls)?;
    assert_eq!(url_report.urls.len(), MAX_EXTRACTED_ITEMS);

    Ok(())
}
