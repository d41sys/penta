//! The text samples of the Juice Shop lab. Where Penta has a parser or rule engine for a sample,
//! the flawed file raises the findings `index.json` promises and its safe twin raises none. The
//! `fixture_` tests only check that samples for outside tools still carry their flaw.

use std::fs;
use std::path::{Path, PathBuf};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/juice-shop/samples/text")
}

fn read(rel: &str) -> TestResult<String> {
    fs::read_to_string(root().join(rel)).map_err(|e| format!("{rel}: {e}").into())
}

#[test]
fn zeroization_audit_flags_the_c_key_buffer() -> TestResult {
    let ids: Vec<String> = proxy::audit_key_zeroization_source(&read("source/session_token.c")?)
        .into_iter()
        .map(|f| f.id)
        .collect();
    assert!(
        ids.iter().any(|i| i.starts_with("crypto-elidable-memset-")),
        "{ids:?}"
    );
    assert!(
        ids.contains(&"crypto-missing-zeroize-session_key".to_string()),
        "{ids:?}"
    );
    assert!(proxy::audit_key_zeroization_source(&read("source/safe.c")?).is_empty());
    Ok(())
}
