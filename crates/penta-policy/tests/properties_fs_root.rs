//! Property tests for workspace confinement: no path, traversal or symlink lets a read or a
//! write reach anything outside the workspace root.
#![cfg(unix)]

use std::fs;
use std::io;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use penta_policy::{FsConfinementError, WorkspaceRoot};
use proptest::prelude::*;
use proptest::test_runner::TestCaseError;

const SECRET: &str = "host-secret";
/// Directories between the scratch base and the workspace, so `../` chains stay observable.
const WORKSPACE_DEPTH: usize = 3;

static NEXT_SANDBOX: AtomicU64 = AtomicU64::new(0);

/// Scratch tree `base/{jail/deep/ws, outside/secret.txt}`, removed on drop.
struct Sandbox {
    base: PathBuf,
}

impl Sandbox {
    fn new() -> io::Result<Self> {
        let base = std::env::temp_dir().join(format!(
            "penta-fsroot-prop-{}-{}",
            std::process::id(),
            NEXT_SANDBOX.fetch_add(1, Ordering::Relaxed)
        ));
        let sandbox = Self { base };
        fs::create_dir_all(sandbox.workspace())?;
        fs::create_dir_all(sandbox.outside())?;
        fs::write(sandbox.secret(), SECRET)?;
        Ok(sandbox)
    }

    fn workspace(&self) -> PathBuf {
        self.base.join("jail/deep/ws")
    }

    fn outside(&self) -> PathBuf {
        self.base.join("outside")
    }

    fn secret(&self) -> PathBuf {
        self.outside().join("secret.txt")
    }

    /// Every entry under the scratch base that is not inside the workspace, with file contents.
    fn outside_world(&self) -> io::Result<Vec<(PathBuf, Option<Vec<u8>>)>> {
        let mut entries = Vec::new();
        collect(&self.base, &self.workspace(), &mut entries)?;
        entries.sort();
        Ok(entries)
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn collect(
    dir: &Path,
    skip: &Path,
    entries: &mut Vec<(PathBuf, Option<Vec<u8>>)>,
) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path == skip {
            continue;
        }
        if fs::symlink_metadata(&path)?.is_dir() {
            entries.push((path.clone(), None));
            collect(&path, skip, entries)?;
        } else {
            let content = fs::read(&path)?;
            entries.push((path, Some(content)));
        }
    }
    Ok(())
}

fn io_ok<T>(result: io::Result<T>) -> Result<T, TestCaseError> {
    result.map_err(|e| TestCaseError::fail(e.to_string()))
}

fn open(sandbox: &Sandbox) -> Result<WorkspaceRoot, TestCaseError> {
    WorkspaceRoot::open(sandbox.workspace()).map_err(|e| TestCaseError::fail(e.to_string()))
}

const fn is_escape_blocked<T>(result: &Result<T, FsConfinementError>) -> bool {
    matches!(result, Err(FsConfinementError::EscapeBlocked { .. }))
}

fn name() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9_-]{1,8}"
}

fn relative_path() -> impl Strategy<Value = String> {
    prop::collection::vec(name(), 1..=3).prop_map(|parts| format!("{}.txt", parts.join("/")))
}

/// A path with at least one `..` component, optionally rooted at `/`.
fn traversal_path() -> impl Strategy<Value = String> {
    (
        any::<bool>(),
        prop::collection::vec(
            prop::sample::select(vec!["..", ".", "", "a", "sub", "outside", "secret.txt"]),
            1..=6,
        ),
    )
        .prop_filter("needs a parent component", |(_, parts)| {
            parts.contains(&"..")
        })
        .prop_map(|(rooted, parts)| {
            let joined = parts.join("/");
            if rooted { format!("/{joined}") } else { joined }
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn write_then_read_round_trips_and_stays_inside_the_workspace(
        rel in relative_path(),
        content in ".{0,64}",
    ) {
        let sandbox = io_ok(Sandbox::new())?;
        let before = io_ok(sandbox.outside_world())?;
        let root = open(&sandbox)?;

        prop_assert!(root.write_bytes(&rel, content.as_bytes()).is_ok(), "write '{rel}' failed");
        prop_assert_eq!(root.read_to_string(&rel).ok(), Some(content.clone()));
        prop_assert_eq!(
            io_ok(fs::read(sandbox.workspace().join(&rel)))?,
            content.into_bytes(),
            "'{}' did not land under the workspace root", rel
        );
        prop_assert_eq!(io_ok(sandbox.outside_world())?, before);
    }

    #[test]
    fn parent_traversal_and_absolute_paths_are_blocked(path in traversal_path()) {
        let sandbox = io_ok(Sandbox::new())?;
        let before = io_ok(sandbox.outside_world())?;
        let root = open(&sandbox)?;
        let absolute_secret = sandbox.secret();

        for target in [Path::new(&path), absolute_secret.as_path()] {
            prop_assert!(
                is_escape_blocked(&root.read_to_string(target)),
                "read '{}' not blocked", target.display()
            );
            prop_assert!(
                is_escape_blocked(&root.write_bytes(target, b"overwritten")),
                "write '{}' not blocked", target.display()
            );
        }
        prop_assert_eq!(io_ok(sandbox.outside_world())?, before);
    }

    #[test]
    fn symlinks_never_lead_out_of_the_workspace(
        dirs in prop::collection::vec(name(), 0..=2),
        link_kind in 0u8..4,
        leaf in prop::sample::select(vec!["secret.txt", "new.txt", "sub/new.txt"]),
    ) {
        let sandbox = io_ok(Sandbox::new())?;
        let link_parent = dirs.iter().fold(sandbox.workspace(), |dir, part| dir.join(part));
        io_ok(fs::create_dir_all(&link_parent))?;
        let up_to_base = "../".repeat(dirs.len() + WORKSPACE_DEPTH);
        let (link_target, through_link) = match link_kind {
            0 => (sandbox.outside(), true),
            1 => (PathBuf::from(format!("{up_to_base}outside")), true),
            2 => (sandbox.secret(), false),
            _ => (PathBuf::from(format!("{up_to_base}outside/secret.txt")), false),
        };
        io_ok(symlink(&link_target, link_parent.join("link")))?;
        let before = io_ok(sandbox.outside_world())?;
        let root = open(&sandbox)?;

        let mut rel = dirs.iter().fold(PathBuf::new(), |path, part| path.join(part)).join("link");
        if through_link {
            rel.push(leaf);
        }

        let read = root.read_to_string(&rel);
        prop_assert!(read.is_err(), "read through '{}' returned {read:?}", rel.display());
        let write = root.write_bytes(&rel, b"overwritten");
        prop_assert!(write.is_err(), "write through '{}' succeeded", rel.display());
        prop_assert_eq!(io_ok(sandbox.outside_world())?, before, "'{}' changed the outside", rel.display());
    }
}
