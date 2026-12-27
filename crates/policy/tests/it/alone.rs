//! A Global Stop ends everything in the process, so a test that makes one runs in its own.

use std::error::Error;

/// `true` in that process. Elsewhere it starts it, running only the calling test, checks
/// that the test passed, and answers `false`: the caller then returns.
pub fn alone() -> Result<bool, Box<dyn Error>> {
    if std::env::var_os("PENTA_STOP_ALONE").is_some() {
        return Ok(true);
    }
    let thread = std::thread::current();
    let name = thread.name().ok_or("the test has no name")?;
    let out = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", name])
        .env("PENTA_STOP_ALONE", "1")
        .output()?;
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && said.contains("1 passed"),
        "{said}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(false)
}
