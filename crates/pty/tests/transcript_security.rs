use pty::clean_transcript;

#[test]
fn a_transcript_holds_no_credential_and_no_control_character() {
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

    let plain_export = clean_transcript(&format!(
        "\x1b[31mred\x1b[0m \u{9b}2J \u{202e}txt.exe\n{}",
        lines.join("\n")
    ));
    for secret in &raw_secrets {
        assert!(!plain_export.contains(secret.as_str()), "{secret} is left");
    }
    assert!(
        !plain_export.contains(
            |c: char| c.is_control() && c != '\n' || ('\u{202a}'..='\u{202e}').contains(&c)
        ),
        "{plain_export:?}"
    );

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
}

#[test]
fn a_private_key_with_an_end_missing_is_masked_and_what_is_around_it_stays() {
    let kind = ["PRIVATE", " KEY"].concat();
    let body = "MIIEpAIBAAKCAQEA0Z3VS5JJ\n  7\tcds3xfnygWyF8PbnGy0AHB7M\nQw==\n";
    for cut in [
        // The first line left the scrollback.
        format!("$ cat old notes\n{body}-----END RSA {kind}-----\n$ echo still here\n"),
        // `head key.pem`.
        format!("$ cat old notes\n-----BEGIN RSA {kind}-----\n{body}$ echo still here\n"),
    ] {
        let clean = clean_transcript(&cut);
        assert_eq!(
            clean,
            "$ cat old notes\n[REDACTED_PRIVATE_KEY]\n$ echo still here\n"
        );
    }
}
