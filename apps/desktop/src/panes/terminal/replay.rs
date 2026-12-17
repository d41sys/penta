//! A session replayed from a recorded stream instead of a shell: for the layout pages, which
//! must not depend on how fast a shell starts. A run that is headless and names a folder in
//! `PENTA_TERMINAL_REPLAY` opens one tab per `*.session` file in it, in name order, each fed to
//! the screen and its marks as the shell's hooks would have sent them. Nothing is spawned.
//!
//! A file is lines of `<word> <rest>`; `#` starts a comment:
//! - `tab checked|nested|exited`: how the strip reads, or that the shell ended.
//! - `text <bytes>`: screen bytes, with `\e`, `\r`, `\n`, `\\` and `\xHH` escapes.
//! - `promptstart`, `promptend`, `output`: the marks of that name, at this point in the bytes.
//! - `start <line>`, `refused <line> | <reason>`, `end <status> <ms>` (divided by a space).
//! - `prompt <cwd> | <status> | <ms> | <branch>` and `native <home>`: the prompt data.

use std::path::Path;

use penta_pty::{Checking, Unchecked};

use super::blocks::{Git, Mark, Prompt};
use super::{Life, TerminalTab};
use crate::App;

/// A parsed recording.
struct Replay {
    bytes: Vec<u8>,
    marks: Vec<(usize, Mark)>,
    checking: Option<Checking>,
    exited: bool,
}

fn unescape(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            continue;
        }
        match chars.next() {
            Some('e') => out.push(0x1b),
            Some('r') => out.push(b'\r'),
            Some('n') => out.push(b'\n'),
            Some('\\') => out.push(b'\\'),
            Some('x') => {
                let hex: String = chars.by_ref().take(2).collect();
                out.push(u8::from_str_radix(&hex, 16).map_err(|e| format!("\\x{hex}: {e}"))?);
            }
            other => return Err(format!("unknown escape \\{}", other.unwrap_or(' '))),
        }
    }
    Ok(out)
}

fn parse(src: &str) -> Result<Replay, String> {
    let mut replay = Replay {
        bytes: Vec::new(),
        marks: Vec::new(),
        checking: Some(Checking::Checked),
        exited: false,
    };
    for (n, line) in src.lines().enumerate() {
        let at = |e: String| format!("line {}: {e}", n + 1);
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
        let parts = |count: usize| -> Result<Vec<&str>, String> {
            let p: Vec<&str> = rest.splitn(count, '|').map(str::trim).collect();
            if p.len() == count {
                Ok(p)
            } else {
                Err(at(format!("`{word}` wants {count} parts divided by |")))
            }
        };
        let num = |s: &str| s.parse::<u64>().map_err(|e| at(format!("{s}: {e}")));
        let mark = match word {
            "tab" => {
                match rest {
                    "checked" => {}
                    "nested" => {
                        replay.checking = Some(Checking::Unchecked(Unchecked::NestedShell(
                            "bash".to_string(),
                        )));
                    }
                    "exited" => {
                        replay.checking = None;
                        replay.exited = true;
                    }
                    other => return Err(at(format!("unknown tab kind `{other}`"))),
                }
                continue;
            }
            "text" => {
                replay.bytes.extend(unescape(rest).map_err(at)?);
                continue;
            }
            "promptstart" => Mark::PromptStart,
            "promptend" => Mark::PromptEnd,
            "output" => Mark::OutputStart,
            "start" => Mark::CommandStart { line: rest.into() },
            "refused" => {
                let p = parts(2)?;
                Mark::CommandRefused {
                    line: p[0].into(),
                    reason: p[1].into(),
                }
            }
            "end" => {
                let (status, ms) = rest
                    .split_once(' ')
                    .ok_or_else(|| at("`end` wants a status and milliseconds".into()))?;
                Mark::CommandEnd {
                    status: Some(status.parse().map_err(|e| at(format!("{status}: {e}")))?),
                    duration_ms: Some(num(ms)?),
                }
            }
            "prompt" => {
                let p = parts(4)?;
                Mark::Prompt(Box::new(Prompt {
                    cwd: p[0].into(),
                    status: i32::try_from(num(p[1])?).map_err(|e| at(e.to_string()))?,
                    duration_ms: num(p[2])?,
                    git: (p[3] != "-").then(|| Git {
                        branch: p[3].into(),
                        dirty: Some(false),
                    }),
                    ..Prompt::default()
                }))
            }
            "native" => Mark::Native {
                home: Some(rest.into()),
                node: None,
            },
            other => return Err(at(format!("unknown word `{other}`"))),
        };
        replay.marks.push((replay.bytes.len(), mark));
    }
    Ok(replay)
}

/// Opens the replay tabs of `dir` (or one more of the first when they are open already) and
/// returns the id of the last. A file that cannot be read or parsed is a failed tab that says
/// why, so the page shows it.
pub(super) fn open(app: &mut App, dir: &Path) -> String {
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .map(|d| {
            d.filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "session"))
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    let first_open = app.terminal.tabs.is_empty();
    if !first_open {
        files.truncate(1);
    }
    let wd = app
        .host
        .as_ref()
        .map(|h| h.folder.display().to_string())
        .unwrap_or_default();
    let scrollback = super::screen::SCROLLBACK_ROWS;
    let mut last = String::new();
    for file in files {
        app.terminal.next_shell_num += 1;
        let id = format!("replay-{}", app.terminal.next_shell_num);
        let title = format!("Shell {}", app.terminal.next_shell_num);
        let mut tab = TerminalTab::new(id.clone(), title, wd.clone(), None, scrollback);
        match std::fs::read_to_string(&file)
            .map_err(|e| e.to_string())
            .and_then(|s| parse(&s))
        {
            Ok(replay) => {
                tab.screen.feed_marked(&replay.bytes, replay.marks);
                tab.checking = replay.checking;
                tab.shell_in_foreground = Some(true);
                tab.life = if replay.exited {
                    Life::Exited
                } else {
                    Life::Running
                };
            }
            Err(e) => tab.life = Life::Failed(format!("{}: {e}", file.display())),
        }
        app.terminal.tabs.push(tab);
        last = id;
    }
    app.terminal.active_idx = if first_open {
        0
    } else {
        app.terminal.tabs.len().saturating_sub(1)
    };
    last
}
