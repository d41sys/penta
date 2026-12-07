use penta_pty::{
    BoundedTranscriptLog, MAX_ESCAPE_SEQ_BYTES, MAX_SINGLE_ENTRY_BYTES, MAX_TRANSCRIPT_ENTRIES,
    MAX_TRANSCRIPT_TOTAL_BYTES, MIN_TRANSCRIPT_TOTAL_BYTES, SanitizeMode, SanitizeStats,
    TerminalStreamSanitizer, TranscriptDirection, redact_terminal_secrets, sanitize_terminal_text,
};

#[test]
fn strips_osc_52_8_0_2_7_and_1337_sequences() {
    let payload = concat!(
        "start ",
        "\x1b]52;c;cHduZWQ=\x07",
        "mid1 ",
        "\x1b]52;p;ZGF0YQ==\x1b\\",
        "mid2 ",
        "\x1b]8;;https://evil.invalid/phish\x07click-here\x1b]8;;\x07",
        " mid3 ",
        "\x1b]0;Fake Window Title\x07",
        "\x1b]2;Another Title\x1b\\",
        "\x1b]7;file://attacker/etc\x07",
        "\x1b]1337;SetUserVar=exploit=MQ==\x07",
        "\x1b]1337;CopyToClipboard=general\x1b\\",
        "end"
    );

    let (clean, stats) = sanitize_terminal_text(payload, SanitizeMode::PlainText);
    assert_eq!(clean, "start mid1 mid2 click-here mid3 end");
    assert_eq!(stats.stripped_escapes, 9);
    assert_eq!(stats.aborted_overlong_escapes, 0);
    assert!(!clean.contains("evil.invalid"));
    assert!(!clean.contains("cHduZWQ="));
    assert!(!clean.contains("SetUserVar"));
    assert!(!clean.contains('\x1b'));
}

#[test]
fn strips_dcs_apc_pm_sos_and_8bit_c1_sequences() {
    let payload = concat!(
        "A",
        "\x1bP+q544e\x07still_inside_dcs\x1b\\",
        "B",
        "\x1b_Gi=1,a=T;AAAA\x1b\\",
        "C",
        "\x1b^private_msg\x1b\\",
        "D",
        "\x1bXsos_payload\x1b\\",
        "E",
        "\u{009B}2J",
        "F",
        "\u{009D}52;c;cHdu\u{009C}",
        "G",
        "\u{0090}dcs8bit\u{009C}",
        "H",
        "\u{0098}sos8bit\u{009C}",
        "I",
        "\u{009E}pm8bit\u{009C}",
        "J",
        "\u{009F}apc8bit\u{009C}",
        "K",
        "\x1bc",
        "L",
        "\x1b(B",
        "M"
    );

    let (clean, stats) = sanitize_terminal_text(payload, SanitizeMode::PlainText);
    assert_eq!(clean, "ABCDEFGHIJKLM");
    assert_eq!(stats.stripped_escapes, 12);
    assert!(!clean.contains("still_inside_dcs"));
    assert!(!clean.contains("private_msg"));
    assert!(!clean.contains("dcs8bit"));
}

#[test]
fn strips_all_bidi_overrides_and_unsafe_controls_preserving_safe_whitespace() {
    let bidi_chars = [
        '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}',
        '\u{2068}', '\u{2069}', '\u{200E}', '\u{200F}', '\u{061C}',
    ];
    let mut payload = String::from("safe\tline\r\n");
    for ch in bidi_chars {
        payload.push(ch);
    }
    payload.push_str("ok");
    // Unsafe C0, DEL, and non-introducer C1 controls.
    payload.push_str("\x00\x01\x07\x08\x0B\x0C\x0E\x1A\x1F\x7F\u{0080}\u{0085}\u{009C}");
    payload.push_str("tail");

    let (clean, stats) = sanitize_terminal_text(&payload, SanitizeMode::PlainText);
    assert_eq!(clean, "safe\tline\r\noktail");
    assert_eq!(stats.stripped_bidi, bidi_chars.len());
    assert_eq!(stats.stripped_controls, 13);
}

#[test]
fn handles_split_escape_sequences_identically_across_arbitrary_chunk_sizes() {
    let payload = concat!(
        "hello ",
        "\x1b]52;c;ZGF0YQ==\x07",
        "\x1b]0;split_st_title\x1b\\",
        "\x1b[32mgreen\x1b[0m ",
        "\x1b[6n",
        "\x1bP1$r0m\x1b\\",
        "\x1b_apc\x1b\\",
        "\x1bc",
        "\u{202E}bidi",
        "\u{009B}31m8bit",
        " world"
    );

    for mode in [SanitizeMode::PlainText, SanitizeMode::PreserveSafeSgr] {
        let (expected_out, expected_stats) = sanitize_terminal_text(payload, mode);
        let chars: Vec<char> = payload.chars().collect();

        for chunk_len in [1usize, 2, 3, 5, 7, 13] {
            let mut sanitizer = TerminalStreamSanitizer::new(mode);
            let mut combined = String::new();
            let mut total_stats = SanitizeStats::default();

            for group in chars.chunks(chunk_len) {
                let chunk: String = group.iter().collect();
                let (part, st) = sanitizer.push_chunk(&chunk);
                combined.push_str(&part);
                total_stats.merge(st);
            }
            let (tail, tail_stats) = sanitizer.finish();
            combined.push_str(&tail);
            total_stats.merge(tail_stats);

            assert_eq!(
                combined, expected_out,
                "output mismatch for mode={mode:?} chunk_len={chunk_len}"
            );
            assert_eq!(
                total_stats, expected_stats,
                "stats mismatch for mode={mode:?} chunk_len={chunk_len}"
            );
        }
    }
}

#[test]
fn split_osc_52_across_two_chunks_leaks_nothing() {
    let mut sanitizer = TerminalStreamSanitizer::new(SanitizeMode::PlainText);
    let (out1, stats1) = sanitizer.push_chunk("before\x1b]52;c;");
    let (out2, stats2) = sanitizer.push_chunk("ZGF0YQ==\x07after");
    let (out3, stats3) = sanitizer.finish();

    assert_eq!(out1, "before");
    assert_eq!(stats1.stripped_escapes, 0);
    assert_eq!(out2, "after");
    assert_eq!(stats2.stripped_escapes, 1);
    assert!(out3.is_empty());
    assert_eq!(stats3.stripped_escapes, 0);
}

#[test]
fn dangling_escape_at_eof_is_discarded_on_finish() {
    let mut sanitizer = TerminalStreamSanitizer::new(SanitizeMode::PreserveSafeSgr);
    let (out1, _) = sanitizer.push_chunk("clean\x1b[32");
    assert_eq!(out1, "clean");
    let (tail, stats) = sanitizer.finish();
    assert!(tail.is_empty());
    assert_eq!(stats.stripped_escapes, 1);
}

#[test]
fn overlong_unterminated_escape_sequences_abort_at_hard_bound() {
    // Unterminated OSC > 4 KiB
    let mut osc_dos = String::from("pre\x1b]52;c;");
    osc_dos.push_str(&"A".repeat(MAX_ESCAPE_SEQ_BYTES + 128));
    osc_dos.push_str("POST_MARKER");

    let (clean, stats) = sanitize_terminal_text(&osc_dos, SanitizeMode::PlainText);
    assert!(clean.starts_with("pre"));
    assert!(clean.ends_with("POST_MARKER"));
    assert!(!clean.contains('\x1b'));
    assert!(!clean.contains("]52;c;"));
    assert_eq!(stats.aborted_overlong_escapes, 1);
    assert_eq!(stats.stripped_escapes, 1);

    // Unterminated DCS > 4 KiB
    let mut dcs_dos = String::from("\x1bP");
    dcs_dos.push_str(&"B".repeat(MAX_ESCAPE_SEQ_BYTES + 64));
    dcs_dos.push_str("DCS_RECOVERED");

    let (clean_dcs, stats_dcs) = sanitize_terminal_text(&dcs_dos, SanitizeMode::PlainText);
    assert!(clean_dcs.ends_with("DCS_RECOVERED"));
    assert!(!clean_dcs.contains('\x1b'));
    assert_eq!(stats_dcs.aborted_overlong_escapes, 1);

    // Unterminated CSI > 4 KiB
    let mut csi_dos = String::from("\x1b[");
    csi_dos.push_str(&"1".repeat(MAX_ESCAPE_SEQ_BYTES + 32));
    csi_dos.push_str("CSI_RECOVERED");

    let (clean_csi, stats_csi) = sanitize_terminal_text(&csi_dos, SanitizeMode::PreserveSafeSgr);
    assert!(clean_csi.ends_with("CSI_RECOVERED"));
    assert!(!clean_csi.contains('\x1b'));
    assert_eq!(stats_csi.aborted_overlong_escapes, 1);
}

#[test]
fn preserve_safe_sgr_allows_color_codes_but_blocks_dangerous_sequences() {
    let overlong_sgr = format!("\x1b[{}m", "1;".repeat(20)); // 40 param bytes (> 32)
    let payload = format!(
        "\x1b[32mOK\x1b[0m \x1b[1;38;2;255;128;0mRGB\x1b[m \x1b[6n\x1b[c\x1b[?2004h\x1b[2J\u{009B}31mNO8BIT\x1b]52;c;eHl6\x07{overlong_sgr}END"
    );

    let (clean, stats) = sanitize_terminal_text(&payload, SanitizeMode::PreserveSafeSgr);
    assert_eq!(
        clean,
        "\x1b[32mOK\x1b[0m \x1b[1;38;2;255;128;0mRGB\x1b[m NO8BITEND"
    );
    // Stripped: CSI 6n, CSI c, CSI ?2004h, CSI 2J, 8-bit CSI 31m, OSC 52, overlong SGR = 7.
    assert_eq!(stats.stripped_escapes, 7);
    assert!(!clean.contains("[6n"));
    assert!(!clean.contains("2004h"));
    assert!(!clean.contains("52;c;"));
}

#[test]
fn redacts_all_supported_secret_classes_with_zero_leakage() -> Result<(), Box<dyn std::error::Error>>
{
    let raw_secrets = [
        [
            "eyJ",
            "hbGciOiJI",
            "UzI1NiIs",
            "InR5cCI6",
            "IkpXVCJ9.",
            "payload.",
            "sig123",
        ]
        .concat(),
        ["dXNl", "cjpz", "dXBl", "cl9z", "ZWNy", "ZXQ="].concat(),
        ["AK", "IA", "IOSF", "ODNN", "7EXA", "MPLE"].concat(),
        ["AS", "IA", "1234", "5678", "90AB", "CDEF"].concat(),
        [
            "gh", "p_", "123456", "7890ab", "cdefAB", "CDEF12", "34567890",
        ]
        .concat(),
        ["gh", "o_", "abcdef", "123456", "7890"].concat(),
        ["gh", "s_", "abcdef", "123456", "7890"].concat(),
        ["gh", "u_", "abcdef", "123456", "7890"].concat(),
        ["gh", "r_", "abcdef", "123456", "7890"].concat(),
        [
            "github_",
            "pat_",
            "11AAAA",
            "AA0123",
            "456789_",
            "abcdef",
            "ghijklmnop",
        ]
        .concat(),
        ["sk_", "live_", "51H123", "4567890", "abcdef"].concat(),
        ["rk_", "live_", "51H123", "4567890", "abcdef"].concat(),
        ["sk-", "ant-", "api03-", "123456", "7890abcdef"].concat(),
        ["sk-", "proj-", "123456", "7890abcdef"].concat(),
        ["sk-", "123456", "7890ab", "cdefghij", "KLMNOP"].concat(),
        ["xox", "b-", "1234567890", "-abcdef1234"].concat(),
        ["xox", "p-", "1234567890", "-abcdef1234"].concat(),
        ["xox", "a-", "1234567890", "-abcdef1234"].concat(),
        ["xox", "r-", "1234567890", "-abcdef1234"].concat(),
        [
            "MIIEpAIB",
            "AAKCAQEA",
            "0Z3VS5JJ",
            "cds3xfn/",
            "ygWyF8Pb",
            "nGy0AHB7M",
        ]
        .concat(),
        ["TRUNCATED_", "PRIVATE_KEY_", "BODY_SECRET_", "999999"].concat(),
        ["hunter2_", "unquoted"].concat(),
        ["letmein_", "passwd"].concat(),
        ["tok_inline", "_999"].concat(),
        ["my_quoted_", "api_key"].concat(),
        ["single_quoted", "_apikey"].concat(),
        ["yaml_secret", "_value"].concat(),
        ["json_access", "_token_val"].concat(),
        ["client_secret", "_val_42"].concat(),
        ["wJalrXUtn", "FEMI/K7MD", "ENG/bPxRf", "iCYEXAMPL", "EKEY"].concat(),
        ["url_secret", "_pass_77"].concat(),
        ["pg_secret", "_pw_88"].concat(),
    ];
    let pem_kind = ["PRIVATE", " KEY"].concat();

    let lines = [
        format!("Authorization: Bearer {}", raw_secrets[0]),
        format!(
            "curl -H 'authorization: basic {}' https://api.example.com",
            raw_secrets[1]
        ),
        format!("aws_id={} temp_id={}", raw_secrets[2], raw_secrets[3]),
        format!(
            "gh: {} {} {} {} {} {}",
            raw_secrets[4],
            raw_secrets[5],
            raw_secrets[6],
            raw_secrets[7],
            raw_secrets[8],
            raw_secrets[9]
        ),
        format!(
            "apis: {} {} {} {} {} {} {} {} {}",
            raw_secrets[10],
            raw_secrets[11],
            raw_secrets[12],
            raw_secrets[13],
            raw_secrets[14],
            raw_secrets[15],
            raw_secrets[16],
            raw_secrets[17],
            raw_secrets[18]
        ),
        format!(
            "-----BEGIN RSA {pem_kind}-----\n{}\n-----END RSA {pem_kind}-----\nafter_pem",
            raw_secrets[19]
        ),
        format!(
            "prefix -----BEGIN OPENSSH {pem_kind}-----\n{}",
            raw_secrets[20]
        ),
        format!(
            "password={} passwd={} token={} api_key=\"{}\" apikey='{}'",
            raw_secrets[21], raw_secrets[22], raw_secrets[23], raw_secrets[24], raw_secrets[25]
        ),
        format!(
            "secret: {} {{\"access_token\": \"{}\", \"client_secret\": \"{}\"}}",
            raw_secrets[26], raw_secrets[27], raw_secrets[28]
        ),
        format!("export AWS_SECRET_ACCESS_KEY={}", raw_secrets[29]),
        format!(
            "https://alice:{}@api.example.com/v1 postgres://dbadmin:{}@db.internal:5432/prod",
            raw_secrets[30], raw_secrets[31]
        ),
    ];

    let mut log = BoundedTranscriptLog::default();
    for (idx, line) in lines.iter().enumerate() {
        let dir = if idx % 2 == 0 {
            TranscriptDirection::Input
        } else {
            TranscriptDirection::Output
        };
        let entry = log.record_chunk(dir, (idx as u64 + 1) * 100, line);
        assert!(
            entry.redacted_secret_count > 0,
            "expected at least one redaction for line {idx}: {line}"
        );
    }

    let plain_export = log.export_plain_text();
    let json_export = log.export_json()?;
    let debug_export = format!("{log:?}");

    for secret in &raw_secrets {
        assert!(
            !plain_export.contains(secret.as_str()),
            "raw secret leaked in export_plain_text: {secret}"
        );
        assert!(
            !json_export.contains(secret.as_str()),
            "raw secret leaked in export_json: {secret}"
        );
        assert!(
            !debug_export.contains(secret.as_str()),
            "raw secret leaked in Debug output: {secret}"
        );
        for entry in log.entries() {
            assert!(
                !entry.text.contains(secret.as_str()),
                "raw secret leaked in stored TranscriptEntry: {secret}"
            );
        }
    }

    // Verify key names and URL structure are preserved cleanly.
    assert!(plain_export.contains("Authorization: Bearer [REDACTED]"));
    assert!(plain_export.contains("authorization: basic [REDACTED]"));
    assert!(plain_export.contains("password=[REDACTED]"));
    assert!(plain_export.contains("passwd=[REDACTED]"));
    assert!(plain_export.contains("token=[REDACTED]"));
    assert!(plain_export.contains("api_key=\"[REDACTED]\""));
    assert!(plain_export.contains("apikey='[REDACTED]'"));
    assert!(plain_export.contains("secret: [REDACTED]"));
    assert!(plain_export.contains("\"access_token\": \"[REDACTED]\""));
    assert!(plain_export.contains("\"client_secret\": \"[REDACTED]\""));
    assert!(plain_export.contains("export AWS_SECRET_ACCESS_KEY=[REDACTED]"));
    assert!(plain_export.contains("https://<redacted>@api.example.com/v1"));
    assert!(plain_export.contains("postgres://<redacted>@db.internal:5432/prod"));
    assert!(plain_export.contains("after_pem"));

    // Verify JSON export is structurally valid and reflects redaction counts.
    let parsed: serde_json::Value = serde_json::from_str(&json_export)?;
    assert_eq!(
        parsed["entries"].as_array().map(Vec::len),
        Some(lines.len())
    );
    assert!(log.stats().total_redacted_secrets >= raw_secrets.len() as u64);
    Ok(())
}

#[test]
fn redactor_avoids_false_positives_and_handles_sgr_and_utf8() {
    let benign = concat!(
        "Basic usage: penta scan https://example.com/path?email=user@example.com\n",
        "ssh://git@github.com/org/repo.git\n",
        "max_tokens=4096 tokenizer=bpe\n",
        "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEF\n-----END CERTIFICATE-----\n"
    );
    let (out, count) = redact_terminal_secrets(benign);
    assert_eq!(out, benign);
    assert_eq!(count, 0);

    // Secrets wrapped in preserved safe SGR codes and surrounded by multi-byte UTF-8.
    let styled_aws = ["AK", "IA", "IOSF", "ODNN", "7EXA", "MPLE"].concat();
    let styled_pw = ["s3c", "r3t"].concat();
    let styled = format!("🔑\x1b[32m{styled_aws}\x1b[0m 密码 \x1b[31mpassword={styled_pw}\x1b[0m");
    let (redacted, redactions) = redact_terminal_secrets(&styled);
    assert_eq!(
        redacted,
        "🔑\x1b[32m[REDACTED]\x1b[0m 密码 \x1b[31mpassword=[REDACTED]\x1b[0m"
    );
    assert_eq!(redactions, 2);
}

#[test]
fn bounded_log_isolates_input_and_output_sanitizer_state() {
    let mut log = BoundedTranscriptLog::new(16, 4096, SanitizeMode::PlainText);

    // Start an OSC sequence on Output without closing it.
    let e1 = log.record_chunk(TranscriptDirection::Output, 10, "out1\x1b]52;c;");
    assert_eq!(e1.text, "out1");

    // Interleaved Input chunk must NOT be swallowed by Output's open OSC state.
    let e2 = log.record_chunk(TranscriptDirection::Input, 20, "echo hi\n");
    assert_eq!(e2.text, "echo hi\n");
    assert_eq!(e2.stripped_escape_count, 0);

    // Finish the OSC sequence on Output.
    let e3 = log.record_chunk(TranscriptDirection::Output, 30, "ZGF0YQ==\x07out2");
    assert_eq!(e3.text, "out2");
    assert_eq!(e3.stripped_escape_count, 1);
}

#[test]
fn bounded_log_enforces_entry_count_and_byte_budgets_with_o1_eviction() {
    // Clamping checks.
    let min_clamped = BoundedTranscriptLog::new(0, 10, SanitizeMode::PlainText);
    assert_eq!(min_clamped.stats().max_entries, 1);
    assert_eq!(
        min_clamped.stats().max_total_bytes,
        MIN_TRANSCRIPT_TOTAL_BYTES
    );

    let max_clamped = BoundedTranscriptLog::new(
        MAX_TRANSCRIPT_ENTRIES + 500,
        MAX_TRANSCRIPT_TOTAL_BYTES + 1024,
        SanitizeMode::PlainText,
    );
    assert_eq!(max_clamped.stats().max_entries, MAX_TRANSCRIPT_ENTRIES);
    assert_eq!(
        max_clamped.stats().max_total_bytes,
        MAX_TRANSCRIPT_TOTAL_BYTES
    );

    // Entry-count eviction: retain only last 3 entries.
    let mut entry_bounded = BoundedTranscriptLog::new(3, 4096, SanitizeMode::PlainText);
    for seq in 1..=10u64 {
        entry_bounded.record_chunk(TranscriptDirection::Output, seq * 10, &format!("msg-{seq}"));
    }
    assert_eq!(entry_bounded.len(), 3);
    assert_eq!(entry_bounded.stats().evicted_entries, 7);
    let seqs: Vec<u64> = entry_bounded.entries().iter().map(|e| e.seq).collect();
    assert_eq!(seqs, vec![8, 9, 10]);

    // Byte-budget eviction: max 256 bytes, each chunk 100 bytes => at most 2 entries retained.
    let mut byte_bounded = BoundedTranscriptLog::new(100, 256, SanitizeMode::PlainText);
    for idx in 1..=6u64 {
        let chunk = format!("{idx:04}:{}", "x".repeat(95));
        byte_bounded.record_chunk(TranscriptDirection::Output, idx, &chunk);
        assert!(byte_bounded.stats().total_bytes <= 256);
    }
    assert_eq!(byte_bounded.len(), 2);
    assert_eq!(byte_bounded.stats().total_bytes, 200);
    assert_eq!(byte_bounded.stats().evicted_entries, 4);
    assert_eq!(byte_bounded.stats().evicted_bytes, 400);
    let kept_seqs: Vec<u64> = byte_bounded.entries().iter().map(|e| e.seq).collect();
    assert_eq!(kept_seqs, vec![5, 6]);
}

#[test]
fn bounded_log_truncates_oversized_entries_on_utf8_boundaries() {
    // 1. Cap against MAX_SINGLE_ENTRY_BYTES using 4-byte emojis ('🦀').
    let mut large_log = BoundedTranscriptLog::default();
    let emoji_count = (MAX_SINGLE_ENTRY_BYTES / 4) + 100;
    let huge_utf8 = "🦀".repeat(emoji_count);
    // Offset by 1 ASCII byte so MAX_SINGLE_ENTRY_BYTES falls in the middle of a 4-byte emoji.
    let mut misaligned = String::with_capacity(huge_utf8.len() + 1);
    misaligned.push('a');
    misaligned.push_str(&huge_utf8);

    let entry = large_log.record_chunk(TranscriptDirection::Output, 1, &misaligned);
    assert!(entry.truncated);
    assert!(entry.text.len() <= MAX_SINGLE_ENTRY_BYTES);
    // 1 byte for 'a' + 4 * N bytes of '🦀' => max is 1 + 4 * ((262144 - 1) / 4) = 262141.
    assert_eq!(entry.text.len(), 1 + 4 * ((MAX_SINGLE_ENTRY_BYTES - 1) / 4));
    assert!(entry.text.starts_with("a🦀"));
    assert!(entry.text.ends_with('🦀'));
    assert_eq!(large_log.stats().truncated_entries, 1);

    // 2. Cap against smaller max_total_bytes (256 bytes) using 3-byte CJK chars ('密').
    let mut small_log = BoundedTranscriptLog::new(10, 256, SanitizeMode::PlainText);
    let cjk = "密".repeat(120); // 360 bytes
    let small_entry = small_log.record_chunk(TranscriptDirection::Output, 2, &cjk);
    assert!(small_entry.truncated);
    assert!(small_entry.text.len() <= 256);
    assert_eq!(small_entry.text.len(), 255); // 85 * 3 bytes
    assert_eq!(small_log.stats().total_bytes, 255);
}

#[test]
fn export_plain_text_strips_sgr_even_in_preserve_safe_sgr_mode() {
    let mut log = BoundedTranscriptLog::new(16, 4096, SanitizeMode::PreserveSafeSgr);
    let entry = log.record_chunk(
        TranscriptDirection::Output,
        42,
        "\x1b[32mPASS\x1b[0m \x1b]52;c;ZXZpbA==\x07",
    );
    assert_eq!(entry.text, "\x1b[32mPASS\x1b[0m ");
    assert_eq!(entry.stripped_escape_count, 1);

    let plain = log.export_plain_text();
    assert!(!plain.contains('\x1b'));
    assert!(plain.contains("[1 42 OUT] PASS "));
}

#[test]
fn adversarial_obfuscated_secrets_escaped_quotes_url_query_and_finish_streams() {
    // 1. ANSI-obfuscated AWS key and inline secret must be sanitized BEFORE redaction in PlainText mode.
    let mut log = BoundedTranscriptLog::default();
    let obf_chunk = format!(
        "{}\x1b]52;c;ZGF0YQ==\x07{} pass\x1b[31mword={}\x1b[0m",
        ["AK", "IA"].concat(),
        ["IOSF", "ODNN", "7EXA", "MPLE"].concat(),
        ["hunter2", "_obf"].concat()
    );
    let e1 = log.record_chunk(TranscriptDirection::Output, 1, &obf_chunk);
    assert_eq!(e1.text, "[REDACTED] password=[REDACTED]");
    assert_eq!(e1.redacted_secret_count, 2);
    assert_eq!(e1.stripped_escape_count, 3);

    // 2. Quoted password containing escaped quotes and UTF-8, plus URL userinfo + query param secret.
    let url_chunk = format!(
        "{}=\"my \\\"secret\\\" 🦀\" https://bob:{}@host.test/p?api_key={}&mode=fast",
        "password",
        ["pw", "99"].concat(),
        ["k_", "secret_", "1"].concat()
    );
    let e2 = log.record_chunk(TranscriptDirection::Input, 2, &url_chunk);
    assert_eq!(
        e2.text,
        "password=\"[REDACTED]\" https://<redacted>@host.test/p?api_key=[REDACTED]&mode=fast"
    );
    assert_eq!(e2.redacted_secret_count, 3);
    assert!(!e2.text.contains("secret"));
    assert!(!e2.text.contains("pw99"));
    assert!(!e2.text.contains("k_secret_1"));

    // 3. Dangling escapes left open on both input and output streams are finalized by finish_streams().
    log.record_chunk(TranscriptDirection::Input, 3, "in_ok\x1b]0;unterminated");
    log.record_chunk(TranscriptDirection::Output, 4, "out_ok\x1bPunderway");
    let before = log.stats().total_stripped_escapes;
    let (in_fin, out_fin) = log.finish_streams();
    assert_eq!(in_fin.stripped_escapes, 1);
    assert_eq!(out_fin.stripped_escapes, 1);
    assert_eq!(log.stats().total_stripped_escapes, before + 2);
}

#[test]
fn preserve_safe_sgr_truncation_never_leaves_dangling_escape_prefix() {
    // Case 1: Truncation right after ESC (255 'A's + "\x1b[32mhi" capped at 256 bytes).
    let mut log1 = BoundedTranscriptLog::new(16, 256, SanitizeMode::PreserveSafeSgr);
    let payload1 = format!("{}\x1b[32mhi", "A".repeat(255));
    let entry1 = log1
        .record_chunk(TranscriptDirection::Output, 1, &payload1)
        .clone();
    assert!(entry1.truncated);
    assert_eq!(entry1.text, "A".repeat(255));
    assert!(!entry1.text.contains('\x1b'));

    let entry2 = log1
        .record_chunk(TranscriptDirection::Output, 2, "[6n")
        .clone();
    let replayed = format!("{}{}", entry1.text, entry2.text);
    assert!(!replayed.contains("\x1b[6n"));
    assert!(!replayed.contains('\x1b'));

    // Case 2: Truncation mid-CSI (253 'A's + "\x1b[32mhi" -> cut after "\x1b[3").
    let mut log2 = BoundedTranscriptLog::new(16, 256, SanitizeMode::PreserveSafeSgr);
    let payload2 = format!("{}\x1b[32mhi", "A".repeat(253));
    let e2_1 = log2
        .record_chunk(TranscriptDirection::Output, 1, &payload2)
        .clone();
    assert!(e2_1.truncated);
    assert_eq!(e2_1.text, "A".repeat(253));
    assert!(!e2_1.text.contains('\x1b'));

    let e2_2 = log2
        .record_chunk(TranscriptDirection::Output, 2, "n")
        .clone();
    let replayed2 = format!("{}{}", e2_1.text, e2_2.text);
    assert!(!replayed2.contains("\x1b[3n"));
    assert!(!replayed2.contains('\x1b'));

    // Case 3: Max-length 32-byte safe SGR params cut right before final 'm' (222 + 34 = 256 bytes).
    let mut log3 = BoundedTranscriptLog::new(16, 256, SanitizeMode::PreserveSafeSgr);
    let payload3 = format!("{}\x1b[{}mhi", "A".repeat(222), "1;".repeat(16));
    let e3 = log3
        .record_chunk(TranscriptDirection::Output, 1, &payload3)
        .clone();
    assert!(e3.truncated);
    assert_eq!(e3.text, "A".repeat(222));
    assert!(!e3.text.contains('\x1b'));

    // Case 4: Earlier complete safe SGR is preserved while only the trailing incomplete ESC is stripped.
    let mut log4 = BoundedTranscriptLog::new(16, 256, SanitizeMode::PreserveSafeSgr);
    let payload4 = format!("\x1b[32m{}\x1b[31mhi", "A".repeat(250));
    let e4 = log4
        .record_chunk(TranscriptDirection::Output, 1, &payload4)
        .clone();
    assert!(e4.truncated);
    assert_eq!(e4.text, format!("\x1b[32m{}", "A".repeat(250)));
    assert_eq!(e4.text.matches('\x1b').count(), 1);
}

#[test]
fn exact_4096_byte_osc_and_dcs_followed_by_escape_sequence_are_both_stripped() {
    // Exact 4096-byte OSC (`\x1b]0;` is 4 bytes + 4092 'A's = 4096 bytes) followed immediately by CSI 6n.
    let osc_then_csi = format!("\x1b]0;{}\x1b[6nSAFE", "A".repeat(MAX_ESCAPE_SEQ_BYTES - 4));
    let (clean_csi, stats_csi) = sanitize_terminal_text(&osc_then_csi, SanitizeMode::PlainText);
    assert_eq!(clean_csi, "SAFE");
    assert_eq!(stats_csi.aborted_overlong_escapes, 1);
    assert_eq!(stats_csi.stripped_escapes, 2);
    assert!(!clean_csi.contains('\x1b'));
    assert!(!clean_csi.contains("[6n"));

    // Exact 4096-byte OSC followed immediately by OSC 52 clipboard hijack.
    let osc_then_osc52 = format!(
        "\x1b]0;{}\x1b]52;c;EVIL\x07SAFE",
        "A".repeat(MAX_ESCAPE_SEQ_BYTES - 4)
    );
    let (clean_osc, stats_osc) =
        sanitize_terminal_text(&osc_then_osc52, SanitizeMode::PreserveSafeSgr);
    assert_eq!(clean_osc, "SAFE");
    assert_eq!(stats_osc.aborted_overlong_escapes, 1);
    assert_eq!(stats_osc.stripped_escapes, 2);
    assert!(!clean_osc.contains("EVIL"));
    assert!(!clean_osc.contains('\x1b'));

    // Exact 4096-byte DCS (`\x1bP` is 2 bytes + 4094 'B's = 4096 bytes) followed immediately by CSI 6n.
    let dcs_then_csi = format!("\x1bP{}\x1b[6nSAFE", "B".repeat(MAX_ESCAPE_SEQ_BYTES - 2));
    let (clean_dcs, stats_dcs) = sanitize_terminal_text(&dcs_then_csi, SanitizeMode::PlainText);
    assert_eq!(clean_dcs, "SAFE");
    assert_eq!(stats_dcs.aborted_overlong_escapes, 1);
    assert_eq!(stats_dcs.stripped_escapes, 2);
    assert!(!clean_dcs.contains('\x1b'));
}
