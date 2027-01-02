//! Save transcript: what the terminal's screen and scrollback hold, as a file in the
//! workspace's `exports` folder.
//!
//! Nothing is recorded while the terminal runs: the file is made from the rows the terminal
//! keeps anyway (as many as Settings › Terminal says), when it is asked for. They come after the
//! emulator, which has carried out the escape sequences and joined what came in pieces, and the
//! rows it wrapped are put together again, so a secret is whole when it is looked for. A line of
//! which that cannot be said is left out.

use std::ops::Range;

use protect::ModelVisibleScrubber;
use serde::Serialize;
use weft::kit::Tone;

use super::TerminalTab;
use super::blocks::MAX_TEXT;
use super::screen::Rows;
use crate::App;
use crate::host::{Host, now_ms};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Format {
    Text,
    Json,
}

#[derive(Serialize)]
pub(super) struct Transcript {
    terminal: String,
    saved_at_ms: i64,
    /// The oldest lines are not here: the scrollback did not keep them.
    older_lines_gone: bool,
    /// Lines are missing: the window was resized over them under a full-screen program.
    lines_left_out: bool,
    /// The commands the shell's hooks reported; empty for a shell without them.
    commands: Vec<Command>,
    text: String,
    /// What the texts are made from.
    #[serde(skip)]
    rows: Rows,
}

/// How a save ended.
enum Saved {
    File {
        path: String,
        lines_left_out: bool,
    },
    /// There was nothing to write, or only pieces of lines.
    Nothing {
        held_back: bool,
    },
}

#[derive(Serialize)]
struct Command {
    folder: String,
    command: String,
    /// Penta's check refused it, for this reason: it never ran.
    refused: Option<String>,
    exit_status: Option<i32>,
    duration_ms: Option<u64>,
    output: String,
    #[serde(skip)]
    output_rows: Range<u64>,
}

/// A command as the block keeps it. One cut at the length a block keeps loses its last word,
/// which can be the first half of a secret.
fn whole_words(command: &str) -> String {
    if command.len() + char::MAX.len_utf8() <= MAX_TEXT {
        return command.to_string();
    }
    let kept = command
        .rfind(char::is_whitespace)
        .map_or("", |at| &command[..at]);
    format!("{kept} …")
}

impl Transcript {
    /// What `tab` holds now. Its texts are made by [`Transcript::render`].
    fn of(tab: &TerminalTab, format: Format) -> Self {
        let screen = &tab.screen;
        let rows = screen.rows();
        let commands = screen.blocks().list().iter().filter_map(|b| {
            let refused = b.refused.as_ref();
            // A refused line is kept cut; an allowed one is whole.
            let command = b
                .command
                .clone()
                .or_else(|| refused.map(|r| whole_words(&r.command)))?;
            Some(Command {
                folder: b.prompt.as_ref().map(|p| p.cwd.clone()).unwrap_or_default(),
                command,
                refused: refused.map(|r| r.reason.clone()),
                exit_status: b.status,
                duration_ms: b.duration_ms,
                output: String::new(),
                output_rows: b
                    .out_start
                    .map_or(0..0, |from| from..b.end.unwrap_or(u64::MAX)),
            })
        });
        Self {
            terminal: tab.title.clone(),
            saved_at_ms: now_ms(),
            older_lines_gone: screen.first_row() > 0,
            lines_left_out: rows.resized(),
            commands: match format {
                Format::Text => Vec::new(),
                Format::Json => commands.collect(),
            },
            text: String::new(),
            rows,
        }
    }

    /// The file's words: no control character, no secret of the vault, nothing that looks like
    /// a credential. `None` when there are none. It takes long for a long scrollback.
    fn render(mut self, format: Format, host: &Host) -> Result<Option<String>, String> {
        self.text = self.rows.text(0..u64::MAX);
        if self.text.is_empty() {
            return Ok(None);
        }
        let scrubber = ModelVisibleScrubber::new(Some(&host.vault));
        let clean = |text: &mut String| {
            // The vault's own secrets first, while they are whole.
            *text = pty::clean_transcript(&scrubber.scrub(text));
        };
        clean(&mut self.text);
        if format == Format::Text {
            return Ok(Some(self.text));
        }
        clean(&mut self.terminal);
        for c in &mut self.commands {
            clean(&mut c.folder);
            clean(&mut c.command);
            c.output = self.rows.text(c.output_rows.clone());
            clean(&mut c.output);
            if let Some(reason) = &mut c.refused {
                clean(reason);
            }
        }
        serde_json::to_string(&self)
            .map(Some)
            .map_err(|e| e.to_string())
    }
}

/// Saves the current terminal's transcript and says where it is.
pub(super) fn save(app: &mut App, format: Format) {
    let Some(host) = app.host.clone() else { return };
    let Some(tab) = app.terminal.active_tab() else {
        return;
    };
    if tab.screen.alternate() {
        // The rows of a full-screen program are its picture, and the shell's are not at hand.
        app.toast(Tone::Warning, app.text("terminal.transcript.full_screen"));
        return;
    }
    let transcript = Transcript::of(tab, format);
    app.spawn(
        async move {
            let file = format!(
                "terminal-{}.{}",
                transcript.saved_at_ms,
                match format {
                    Format::Text => "txt",
                    Format::Json => "json",
                }
            );
            let lines_left_out = transcript.lines_left_out;
            let held_back = transcript.rows.leaves_out();
            let words = tokio::task::spawn_blocking({
                let host = host.clone();
                move || transcript.render(format, &host)
            })
            .await
            .map_err(|e| e.to_string())??;
            let Some(words) = words else {
                return Ok(Saved::Nothing { held_back });
            };
            let path = host.save_export(file, words).await?;
            Ok(Saved::File {
                path,
                lines_left_out,
            })
        },
        |app, _, result: Result<Saved, String>| match result {
            Ok(Saved::File {
                path,
                lines_left_out,
            }) => {
                let key = if lines_left_out {
                    "terminal.transcript.saved_in_part"
                } else {
                    "terminal.transcript.saved"
                };
                app.toast(Tone::Success, app.format(key, &[("path", &path)]));
            }
            Ok(Saved::Nothing { held_back: true }) => {
                app.toast(Tone::Warning, app.text("terminal.transcript.held_back"));
            }
            Ok(Saved::Nothing { held_back: false }) => {
                app.toast(Tone::Neutral, app.text("terminal.transcript.empty"));
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("terminal.transcript.not_saved", &[("error", &e)]),
            ),
        },
    );
}
