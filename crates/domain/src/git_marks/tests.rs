#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::Command;

use super::*;

/// A scratch folder removed when the test ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("penta-gitmarks-{label}-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir.canonicalize().unwrap())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "protocol.file.allow=always"])
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A repository with one committed file under `app/`.
fn repo(scratch: &Scratch) -> PathBuf {
    let repo = scratch.0.join("repo");
    std::fs::create_dir_all(repo.join("app/src")).unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["config", "user.email", "t@example.test"]);
    git(&repo, &["config", "user.name", "t"]);
    std::fs::write(repo.join("app/src/a.rs"), "one").unwrap();
    std::fs::write(repo.join("top.txt"), "x").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-q", "-m", "init"]);
    repo
}

fn marks_of(dir: &Path) -> Result<GitMarks, CodeReviewError> {
    status(&ConfinedRepo::open(dir).unwrap(), &GitRun::default())
}

fn append_config(repo: &Path, text: &str) {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(repo.join(".git/config"))
        .unwrap();
    f.write_all(text.as_bytes()).unwrap();
}

/// A folder inside a repository sees its own changes, with paths relative to itself, and
/// the ignored entries; a folder outside any repository is an error with nothing to say.
#[test]
fn marks_changes_and_ignored_paths_below_the_root() {
    let scratch = Scratch::new("marks");
    let repo = repo(&scratch);
    std::fs::write(repo.join("app/src/a.rs"), "two").unwrap();
    std::fs::write(repo.join("app/new.md"), "n").unwrap();
    std::fs::write(repo.join("top.txt"), "changed").unwrap();
    std::fs::create_dir_all(repo.join("app/build")).unwrap();
    std::fs::write(repo.join("app/build/out"), "o").unwrap();
    std::fs::write(repo.join("app/.gitignore"), "build/\n").unwrap();

    let marks = marks_of(&repo.join("app")).unwrap();
    assert!(marks.changed.contains(&("src/a.rs".to_string(), 'M')));
    assert!(marks.changed.contains(&("new.md".to_string(), '?')));
    assert!(
        marks.changed.iter().all(|(p, _)| p != "top.txt"),
        "outside the root"
    );
    assert!(marks.ignored.iter().any(|p| p == "build/"));
    assert!(!marks.truncated);

    let bare = Scratch::new("bare");
    assert!(matches!(
        marks_of(&bare.0),
        Err(CodeReviewError::GitCommandFailed { .. })
    ));
}

/// Rewrites `path` with other bytes of the same length and a modification time well after the
/// index's. Git then cannot tell from its stat data whether the file changed, so it hashes it,
/// which runs a clean filter (a different length would be called a change without hashing).
fn change_clearly(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    let later = std::time::SystemTime::now() + Duration::from_secs(10);
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(later)
        .unwrap();
}

/// Hostile configurations that make plain `git status` run `touch <marker>`: a filter, and the
/// same filter hidden behind a comment that ends in a backslash.
fn attacks(marker: &Path) -> Vec<String> {
    let m = marker.display();
    vec![
        format!("[filter \"x\"]\n\tclean = touch {m}\n"),
        format!("# a comment \\\n[filter \"x\"]\n\tclean = touch {m}\n"),
        format!("[core]\n\tbare = false # c \\\n[filter \"x\"]\n\tclean = touch {m}\n"),
    ]
}

/// A filter in the repository's own configuration would run when status re-hashes a changed
/// file. Plain `git status` does run it here; ours is refused before git starts.
#[test]
fn a_filter_in_the_repository_configuration_never_runs() {
    for n in 0..3 {
        let scratch = Scratch::new("filter");
        let repo = repo(&scratch);
        let marker = scratch.0.join("PWNED");
        std::fs::write(repo.join(".gitattributes"), "* filter=x\n").unwrap();
        append_config(&repo, &attacks(&marker)[n]);
        change_clearly(&repo.join("top.txt"), "y");

        // The danger is real: git on its own runs the filter.
        git(&repo, &["status", "--porcelain"]);
        assert!(
            marker.exists(),
            "attack {n}: the control run must show the filter runs"
        );
        std::fs::remove_file(&marker).unwrap();

        match marks_of(&repo) {
            Err(CodeReviewError::GitMarksOff { .. }) => {}
            other => panic!("attack {n}: marks must be off, got {other:?}"),
        }
        assert!(!marker.exists(), "attack {n}: no program ran");
    }
}

/// Whenever git itself lists a key that can run a program or pull in a file, the parser says
/// the configuration is risky; a configuration it does not fully recognise is risky too.
#[test]
fn the_parser_never_misses_a_risky_key_that_git_lists() {
    let table: &[&str] = &[
        "# x \\\n[filter \"x\"]\n\tclean = x\n",
        "[core]\n\tbare = false # c \\\n[filter \"x\"]\n\tclean = x\n",
        "[core]\r\n\tfsmonitor = x\r\n",
        "[filter \"x\"]\r\n\tclean = x\r\n",
        "[core]\n\t\tfsmonitor\t=\tx\n",
        "[core]\n  pager   =   x   \n",
        "[alias]\n\ta = \"# not a comment\"\n[filter \"y\"]\n\tsmudge = x\n",
        "[section \"sub\\\"x\"]\n\tk = v\n[filter \"q\"]\n\tclean = x\n",
        "[filter \"a\\\"b\"]\n\tclean = x\n",
        "[diff.d]\n\ttextconv = x\n",
        "[diff \"d\"]\n\ttextconv = x\n",
        "[core] fsmonitor = x\n",
        "[core] # c\n\tfsmonitor = x\n",
        "[core]\n\tfsmonitor = a \\\\\n[filter \"x\"]\n\tclean = x\n",
        "[core]\n\tx = a \\\\\\\n[filter \"x\"]\n\tclean = x\n",
        "[core]\n\tx = a \\ \n[filter \"x\"]\n\tclean = x\n",
        "[core]\n\tx = \"a # b\"\n[include]\n\tpath = /tmp/x\n",
        "[INCLUDEIF \"onbranch:x\"]\n\tPath = /tmp/x\n",
        "; c\n[Core]\n\tFsMonitor = x\n",
        "[extensions]\n\tworktreeConfig = true\n",
        "[core]\n\tpager\n",
        "\u{feff}[filter \"x\"]\n\tclean = x\n",
        "[core]\n\tx = \"a\\\n\"\n[filter \"x\"]\n\tclean = x\n",
    ];
    let scratch = Scratch::new("agree");
    let file = scratch.0.join("config");
    let mut listed_risky = 0;
    for text in table {
        std::fs::write(&file, text).unwrap();
        let out = Command::new("git")
            .args(["config", "--file"])
            .arg(&file)
            .args(["--list", "--name-only"])
            .output()
            .unwrap();
        let ours = config_risk(text).is_some();
        if !out.status.success() {
            continue;
        }
        let risky = String::from_utf8_lossy(&out.stdout).lines().any(|name| {
            let (section, rest) = name.split_once('.').unwrap_or((name, ""));
            let (sub, key) = rest
                .rsplit_once('.')
                .map_or((None, rest), |(s, k)| (Some(s), k));
            let section = section.to_ascii_lowercase();
            section_risk(&section).is_some()
                || key_risk(&section, sub, &key.to_ascii_lowercase()).is_some()
        });
        if risky {
            listed_risky += 1;
            assert!(
                ours,
                "git lists a risky key but the parser does not: {text:?}"
            );
        }
    }
    assert!(
        listed_risky >= 10,
        "the table must exercise git ({listed_risky})"
    );
}

#[test]
fn a_configuration_that_includes_a_file_or_names_a_program_turns_marks_off() {
    let hostile = [
        "[include]\n\tpath = /tmp/hostile\n",
        "[includeIf \"gitdir:/\"]\n\tpath = hostile\n",
        "[core]\n\tfsmonitor = /tmp/x\n",
        "[core]\n\tworktree = /\n",
        "[core]\n\tsshCommand = x\n",
        "[core]\n\tpager = x\n",
        "[core]\n\teditor = x\n",
        "[core]\n\tattributesFile = /tmp/a\n",
        "[core] fsmonitor = x\n",
        "[diff \"d\"]\n\ttextconv = x\n",
        "[diff]\n\texternal = x\n",
        "[extensions]\n\tworktreeConfig = true\n",
        "[remote \"o\"]\n\tpromisor = true\n",
        "[trace2]\n\teventTarget = /tmp/t\n",
        "[core]\n\tbare = false\n\tfsmonitor = \\\n\tx\n",
        "[FILTER.x]\n\tclean = x\n",
        "[unterminated\n",
    ];
    for text in hostile {
        let config = format!("[core]\n\tbare = false\n{text}");
        assert!(config_risk(&config).is_some(), "must refuse: {text:?}");
    }
    assert!(config_risk("key = outside a section\n").is_some());
    let harmless = "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\
        # a comment\n[remote \"origin\"]\n\turl = https://example.test/x.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n\
        [branch \"main\"]\n\tremote = origin\n[user]\n\tname = t\n[extensions]\n\tobjectformat = sha1\n";
    assert_eq!(config_risk(harmless), None);

    // Through git: an include of a hostile file is refused and nothing runs.
    let scratch = Scratch::new("include");
    let repo = repo(&scratch);
    let marker = scratch.0.join("PWNED");
    let evil = scratch.0.join("evil");
    std::fs::write(
        &evil,
        format!("[core]\n\tfsmonitor = touch {}\n", marker.display()),
    )
    .unwrap();
    append_config(&repo, &format!("[include]\n\tpath = {}\n", evil.display()));
    assert!(matches!(
        marks_of(&repo),
        Err(CodeReviewError::GitMarksOff { .. })
    ));
    assert!(!marker.exists());
}

/// A submodule is not descended into: its changes make no marks and its own configuration is
/// never read by git.
#[test]
fn a_submodule_is_left_alone() {
    let scratch = Scratch::new("submodule");
    let repo = repo(&scratch);
    let sub = repo.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    git(&sub, &["init", "-q"]);
    git(&sub, &["config", "user.email", "t@example.test"]);
    git(&sub, &["config", "user.name", "t"]);
    std::fs::write(sub.join("inner.txt"), "in").unwrap();
    git(&sub, &["add", "."]);
    git(&sub, &["commit", "-q", "-m", "inner"]);
    git(&repo, &["add", "sub"]);
    git(&repo, &["commit", "-q", "-m", "sub"]);
    std::fs::write(sub.join("inner.txt"), "changed inside").unwrap();
    std::fs::write(sub.join("new-inside.txt"), "n").unwrap();
    std::fs::write(repo.join("top.txt"), "changed").unwrap();

    let marks = marks_of(&repo).unwrap();
    assert!(marks.changed.contains(&("top.txt".to_string(), 'M')));
    assert!(
        marks.changed.iter().all(|(p, _)| !p.starts_with("sub")),
        "nothing from inside the submodule: {marks:?}"
    );
}

/// A status longer than the cap is cut at a whole entry, never inside one.
#[test]
fn a_status_over_the_cap_is_cut_at_an_entry() {
    let scratch = Scratch::new("cap");
    let repo = repo(&scratch);
    for i in 0..200 {
        std::fs::write(repo.join(format!("untracked-file-number-{i:03}.txt")), "x").unwrap();
    }
    let run = GitRun {
        cap: 300,
        ..GitRun::default()
    };
    let marks = status(&ConfinedRepo::open(&repo).unwrap(), &run).unwrap();
    assert!(marks.truncated);
    assert!(!marks.changed.is_empty() && marks.changed.len() < 200);
    for (path, mark) in &marks.changed {
        assert_eq!(*mark, '?');
        assert!(repo.join(path).exists(), "{path} is a whole name");
    }
    let whole = status(&ConfinedRepo::open(&repo).unwrap(), &GitRun::default()).unwrap();
    assert!(!whole.truncated);
    assert_eq!(whole.changed.len(), 200);
}

/// A git that never answers is killed at the timeout.
#[cfg(unix)]
#[test]
fn a_git_that_hangs_is_killed_at_the_timeout() {
    use std::os::unix::fs::PermissionsExt;
    let scratch = Scratch::new("hang");
    let repo = repo(&scratch);
    let bin = scratch.0.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let pid_file = scratch.0.join("pid");
    let script = bin.join("git");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\necho $$ > {}\nexec sleep 60\n",
            pid_file.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let run = GitRun {
        path: format!("{}:/usr/bin:/bin", bin.display()).into(),
        timeout: Duration::from_millis(1500),
        ..GitRun::default()
    };
    let started = Instant::now();
    let err = status(&ConfinedRepo::open(&repo).unwrap(), &run).unwrap_err();
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(matches!(err, CodeReviewError::Io(e) if e.kind() == io::ErrorKind::TimedOut));
    let until = Instant::now() + Duration::from_secs(5);
    while !pid_file.exists() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
    let pid = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .to_string();
    let alive = || {
        Command::new("kill")
            .args(["-0", &pid])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    };
    let until = Instant::now() + Duration::from_secs(3);
    while alive() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!alive(), "the git process was killed");
}

/// A configuration changed after the check and before git starts is not seen; one changed while
/// git ran is, and the marks are dropped.
#[cfg(unix)]
#[test]
fn a_config_swapped_before_git_starts_is_not_seen_but_one_changed_while_it_ran_is_dropped() {
    use std::os::unix::fs::PermissionsExt;
    let scratch = Scratch::new("swap");
    let repo = repo(&scratch);
    let bin = scratch.0.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let script = bin.join("git");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\nprintf '# touched\\n' >> {}\nprintf '?? a.txt\\0'\n",
            repo.join(".git/config").display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let run = GitRun {
        path: format!("{}:/usr/bin:/bin", bin.display()).into(),
        ..GitRun::default()
    };
    match status(&ConfinedRepo::open(&repo).unwrap(), &run) {
        Err(CodeReviewError::GitMarksOff { reason }) => assert!(reason.contains("changed")),
        other => panic!("marks must be dropped, got {other:?}"),
    }
}

#[test]
fn a_repository_that_borrows_objects_from_elsewhere_is_refused() {
    let s = Scratch::new("alternates");
    let dir = repo(&s);
    assert!(marks_of(&dir).is_ok());
    let info = dir.join(".git/objects/info");
    std::fs::create_dir_all(&info).unwrap();
    std::fs::write(info.join("alternates"), "/elsewhere/objects\n").unwrap();
    let err = marks_of(&dir).unwrap_err().to_string();
    assert!(err.contains("another repository"), "{err}");
    let repo_handle = ConfinedRepo::open(&dir).unwrap();
    assert!(diff(&repo_handle, "HEAD", Some("HEAD"), &GitRun::default()).is_err());
}
