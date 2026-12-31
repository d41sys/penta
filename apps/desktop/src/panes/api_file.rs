//! An API definition chosen in the system's file panel, read off the UI thread into the box it
//! would otherwise be pasted in.

use std::path::PathBuf;

use weft::kit::Tone;
use weft::{Act, Cx, El, FileChoice};

use crate::App;

/// The box a chosen file fills.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Target {
    Scan,
    Graph,
}

impl Target {
    const fn tag(self) -> &'static str {
        match self {
            Target::Scan => "api-file-scan",
            Target::Graph => "api-file-graph",
        }
    }
}

pub(crate) fn button(cx: &Cx, into: Target) -> El<App> {
    ui::button(cx, into.tag(), cx.text("api_file.choose"), ui::Kind::Quiet)
        .on_press(move |app: &mut App, act: &mut Act| {
            act.open_panel(
                into.tag(),
                weft::OpenOptions::new().title(app.text("api_file.title")),
            );
        })
        .build(cx)
}

/// The chosen file fills its box; no file (cancelled) changes nothing, and neither does one
/// that cannot be taken, which is said.
pub(crate) fn on_file_choice(app: &mut App, choice: &FileChoice) {
    let Some(into) = [Target::Scan, Target::Graph]
        .into_iter()
        .find(|into| choice.tag == into.tag())
    else {
        return;
    };
    let Some(path) = choice.paths.first() else {
        return;
    };
    app.spawn(read(path.clone()), move |app, _, outcome| match outcome {
        Ok(text) => match into {
            Target::Scan => app.scans.wizard.api_spec_text = text,
            Target::Graph => app.graph.ingest_payload = text,
        },
        Err(error) => app.toast(
            Tone::Danger,
            app.format("api_file.failed", &[("error", &error)]),
        ),
    });
}

async fn read(path: PathBuf) -> Result<String, String> {
    tokio::task::spawn_blocking(move || proxy::read_api_file(&path))
        .await
        .map_err(|e| e.to_string())?
}
