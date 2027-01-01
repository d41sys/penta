//! Save transcript: what the terminal's screen and scrollback hold, as a file in the
//! workspace's `exports` folder.
//!
//! Nothing is recorded while the terminal runs: the file is made from the rows the terminal
//! keeps anyway (as many as Settings › Terminal says), when it is asked for. They come after the
//! emulator, which has carried out the escape sequences and joined what came in pieces, and the
//! rows it wrapped are put together again, so a secret is whole when it is looked for.

use std::sync::Arc;

use protect::ModelVisibleScrubber;
use serde::Serialize;
use weft::kit::Tone;

use super::TerminalTab;
use super::blocks::MAX_TEXT;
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
    /// The commands the shell's hooks reported; empty for a shell without them.
    commands: Vec<Command>,
    text: String,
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
    /// What `tab` holds now, not cleaned yet.
    pub(super) fn of(tab: &TerminalTab, format: Format) -> Self {
        let screen = &tab.screen;
        let first = screen.first_whole_row();
        let commands = screen.blocks().list().iter().filter_map(|b| {
            let refused = b.refused.as_ref();
            let command = b.command.as_deref().or(refused.map(|r| &*r.command))?;
            let out = b.out_start.map(|from| {
                let to = b.end.unwrap_or(u64::MAX);
                screen.unwrapped(from.max(first), to)
            });
            Some(Command {
                folder: b.prompt.as_ref().map(|p| p.cwd.clone()).unwrap_or_default(),
                command: whole_words(command),
                refused: refused.map(|r| r.reason.clone()),
                exit_status: b.status,
                duration_ms: b.duration_ms,
                output: out.unwrap_or_default(),
            })
        });
        Self {
            terminal: tab.title.clone(),
            saved_at_ms: now_ms(),
            older_lines_gone: screen.first_row() > 0,
            commands: match format {
                Format::Text => Vec::new(),
                Format::Json => commands.collect(),
            },
            text: screen.unwrapped(first, u64::MAX),
        }
    }

    /// The file's words: no control character, no secret of the vault, nothing that looks like
    /// a credential.
    pub(super) fn render(mut self, format: Format, host: &Host) -> Result<String, String> {
        let scrubber = ModelVisibleScrubber::new(Some(&host.vault));
        let clean = |text: &mut String| {
            // The vault's own secrets first, while they are whole.
            *text = pty::clean_transcript(&scrubber.scrub(text));
        };
        clean(&mut self.text);
        if format == Format::Text {
            return Ok(self.text);
        }
        clean(&mut self.terminal);
        for c in &mut self.commands {
            clean(&mut c.folder);
            clean(&mut c.command);
            clean(&mut c.output);
            if let Some(reason) = &mut c.refused {
                clean(reason);
            }
        }
        serde_json::to_string(&self).map_err(|e| e.to_string())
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
    if transcript.text.is_empty() {
        app.toast(Tone::Neutral, app.text("terminal.transcript.empty"));
        return;
    }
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
            let words = tokio::task::spawn_blocking({
                let host = Arc::clone(&host);
                move || transcript.render(format, &host)
            })
            .await
            .map_err(|e| e.to_string())??;
            host.save_export(file, words).await
        },
        |app, _, result| match result {
            Ok(path) => app.toast(
                Tone::Success,
                app.format("terminal.transcript.saved", &[("path", &path)]),
            ),
            Err(e) => app.toast(
                Tone::Danger,
                app.format("terminal.transcript.not_saved", &[("error", &e)]),
            ),
        },
    );
}
