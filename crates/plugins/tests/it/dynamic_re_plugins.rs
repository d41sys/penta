//! Integration and security tests for Sprint 5 Track 3 OCI plugins (`frida`, `ghidra`,
//! `aflpp`, `foundry`, `binwalk`, `qemu`) and `plugins::dynamic_re` defensive helpers.

use plugins::{
    DynamicReError, MAX_SYMBOL_IDENTIFIER_LEN, TelemetryObserverTemplate,
    render_telemetry_observer, validate_symbol_identifier,
};

#[test]
fn telemetry_observer_validates_symbols_and_generates_read_only_templates()
-> Result<(), Box<dyn std::error::Error>> {
    for valid_sym in [
        "SSL_CTX_set_verify",
        "java.security.MessageDigest",
        "std::fs::File::open",
        "$s4main3foo",
        &"A".repeat(MAX_SYMBOL_IDENTIFIER_LEN),
    ] {
        assert_eq!(validate_symbol_identifier(valid_sym)?, valid_sym);
    }

    let overlong = "a".repeat(MAX_SYMBOL_IDENTIFIER_LEN + 1);
    let invalid_symbols = [
        "",
        " ",
        "foo bar",
        "foo;bar",
        "foo'bar",
        "foo\"bar",
        "foo`id`",
        "foo\nbar",
        "foo\rbar",
        "foo\0bar",
        "$(id)",
        "ssl_verify()",
        "path/to/sym",
        "sym\\esc",
        "café",
        overlong.as_str(),
    ];
    for bad in invalid_symbols {
        assert!(
            matches!(
                validate_symbol_identifier(bad),
                Err(DynamicReError::InvalidSymbolIdentifier { .. })
            ),
            "expected symbol '{bad}' to be rejected"
        );
    }

    for tpl in [
        TelemetryObserverTemplate::TlsPinningAudit,
        TelemetryObserverTemplate::CryptoApiInventory,
        TelemetryObserverTemplate::FileIoBoundaryAudit,
    ] {
        let rendered = tpl.render(None)?;
        assert!(rendered.read_only);
        assert!(rendered.observer_script.contains("read_only_audit"));
        assert!(!rendered.observer_script.contains("retval.replace"));
        assert!(!rendered.observer_script.contains("Memory.write"));
    }

    assert!(matches!(
        render_telemetry_observer(TelemetryObserverTemplate::SymbolCallObserver, None),
        Err(DynamicReError::MissingSymbolIdentifier(
            "symbol_call_observer"
        ))
    ));
    let custom = render_telemetry_observer(
        TelemetryObserverTemplate::SymbolCallObserver,
        Some("app::tls::verify_chain"),
    )?;
    assert!(custom.read_only);
    assert_eq!(custom.target_symbol, "app::tls::verify_chain");
    assert!(
        custom
            .observer_script
            .contains("const TARGET_SYMBOL = \"app::tls::verify_chain\";")
    );

    assert!(matches!(
        TelemetryObserverTemplate::TlsPinningAudit.render(Some("SSL_read\";alert(1)//")),
        Err(DynamicReError::InvalidSymbolIdentifier { .. })
    ));

    Ok(())
}
