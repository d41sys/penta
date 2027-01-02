//! `penta-cli re`: a file is read as what its content is, and two builds are compared.

use std::fs;

use domain::re::samples::macho_arm64;
use serde_json::Value;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn json(args: &[&str]) -> Result<Value, Box<dyn std::error::Error>> {
    let out = crate::cli().args(args).arg("--json").output()?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

#[test]
fn a_file_is_read_by_its_content_and_a_new_import_shows_in_a_comparison() -> TestResult {
    let dir = tempfile::tempdir()?;
    let file = |name: &str, bytes: &[u8]| -> Result<String, std::io::Error> {
        let path = dir.path().join(name);
        fs::write(&path, bytes)?;
        Ok(path.to_string_lossy().into_owned())
    };
    let old = macho_arm64();
    let mut new = old.clone();
    let name = new
        .windows(5)
        .position(|w| w == b"_puts")
        .ok_or("no import in the sample")?;
    new[name..name + 5].copy_from_slice(b"_gets");

    // The names say nothing true about the content.
    for (bytes, kind) in [
        (&b"\0asm\x01\0\0\0"[..], "wasm"),
        (b"var a = 'x' + 'y';", "javascript"),
        // It starts with the two letters that an archive starts with.
        (b"PKCE = 'x' + 'y';", "javascript"),
        (&old, "executable"),
    ] {
        let path = file("sample.txt", bytes)?;
        assert_eq!(json(&["re", "inspect", &path])?["kind"], kind);
    }

    let (old, new) = (file("old", &old)?, file("new", &new)?);
    let diff = json(&["re", "compare", &old, &new])?;
    assert_eq!(diff["added_imports"], serde_json::json!(["_gets"]));
    assert_eq!(diff["removed_imports"], serde_json::json!(["_puts"]));

    let words = crate::cli().args(["re", "compare", &old, &new]).output()?;
    assert!(String::from_utf8_lossy(&words.stdout).contains("added imports: 1\n  _gets"));
    Ok(())
}
