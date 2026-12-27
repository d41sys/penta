//! Getting a capture into the pane: a file, pasted text, or the frames of a stored WebSocket
//! connection. Reading, parsing, framing and guessing run off the UI thread; a result that
//! arrives after a newer load was asked for (or after the workspace changed) is dropped.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use domain::protocols::capture::{Capture, Dir};
use domain::protocols::{CaptureFormat, MAX_CAPTURE_BYTES};

use super::model::{Analysis, Choice, Input, analyse};
use crate::App;
use ui::Held;

/// What the pasted text is.
pub(super) const PASTE_FORMATS: [&str; 4] = [
    "dynamic_re.protocols.paste_bytes",
    "dynamic_re.protocols.paste_modbus",
    "dynamic_re.protocols.paste_can",
    "dynamic_re.protocols.paste_ble",
];
/// What the capture of pasted text is named; the view says it in the window's language.
pub(super) const PASTED: &str = "pasted text";

/// Where a load comes from.
#[derive(Debug, Clone)]
pub(super) enum Source {
    File(PathBuf),
    Paste {
        text: String,
        format: usize,
    },
    WebSocket {
        id: i64,
        label: String,
    },
    /// The loaded capture, cut by another framing.
    Reframe(Choice),
}

#[derive(Debug, Clone, Default)]
pub(super) enum Load {
    #[default]
    Idle,
    Running {
        token: u64,
        name: String,
    },
    Failed {
        message: String,
        /// What Try again repeats.
        source: Option<Source>,
    },
}

/// Reads the file the user picked: by the policy's picked-file read (a regular file, no
/// symbolic link, never more than the capture bound), so a 200 MB capture is refused before a
/// byte of it is read.
pub(super) fn read_file(path: &Path) -> Result<Vec<u8>, String> {
    policy::read_picked_file(path, MAX_CAPTURE_BYTES as u64).map_err(|e| e.to_string())
}

fn file_name(path: &Path) -> String {
    path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    )
}

/// The findings dissector a pcap file gets.
fn file_format(bytes: &[u8]) -> Option<CaptureFormat> {
    let magic = bytes.get(0..4)?;
    let pcap = [
        [0xa1, 0xb2, 0xc3, 0xd4],
        [0xd4, 0xc3, 0xb2, 0xa1],
        [0xa1, 0xb2, 0x3c, 0x4d],
        [0x4d, 0x3c, 0xb2, 0xa1],
        [0x0a, 0x0d, 0x0d, 0x0a],
    ];
    pcap.iter()
        .any(|m| m == magic)
        .then_some(CaptureFormat::Pcap)
}

/// The input of a pasted text in `format` (an index of [`PASTE_FORMATS`]).
pub(super) fn paste_input(text: &str, format: usize) -> Result<Input, String> {
    let name = PASTED.to_string();
    match format {
        0 | 1 => {
            let bytes = domain::protocols::text_to_bytes(text).map_err(|e| e.to_string())?;
            let format = if format == 1 {
                Some(CaptureFormat::ModbusTcp)
            } else {
                file_format(&bytes)
            };
            Ok(Input::Bytes {
                bytes,
                name,
                format,
            })
        }
        2 | 3 => {
            let format = if format == 2 {
                CaptureFormat::CanBus
            } else {
                CaptureFormat::BleGatt
            };
            Ok(Input::Findings {
                bytes: text.as_bytes().to_vec(),
                name,
                format,
            })
        }
        _ => Err("Unknown paste format.".to_string()),
    }
}

/// The input for a file's bytes.
pub(super) fn file_input(path: &Path, bytes: Vec<u8>) -> Input {
    Input::Bytes {
        name: file_name(path),
        format: file_format(&bytes),
        bytes,
    }
}

/// Asks for `source` to be loaded and shown; `choice` is the framing to cut it by.
pub(super) fn start(app: &mut App, source: Source, choice: Choice) {
    let st = &mut app.dynamic_re.protocols;
    // A reframe cuts the capture already loaded.
    let again = match (&source, &st.analysis) {
        (Source::Reframe(_), Some(a)) => {
            Some((Arc::clone(&a.capture), a.report.clone(), a.source.clone()))
        }
        (Source::Reframe(_), None) => return,
        _ => None,
    };
    st.token += 1;
    let token = st.token;
    let name = match &source {
        Source::File(p) => file_name(p),
        Source::Paste { .. } => PASTED.to_string(),
        Source::WebSocket { label, .. } => label.clone(),
        Source::Reframe(_) => again
            .as_ref()
            .map_or_else(String::new, |(_, _, n)| n.clone()),
    };
    st.load = Load::Running { token, name };
    let host = app.host.clone();
    let retry = source.clone();
    let no_workspace = app.text("dynamic_re.observer.no_workspace");
    let nothing_loaded = app.text("dynamic_re.protocols.nothing_loaded");
    let work = async move {
        let input: Input = match source {
            Source::File(path) => {
                let bytes = tokio::task::spawn_blocking({
                    let path = path.clone();
                    move || read_file(&path)
                })
                .await
                .map_err(|e| e.to_string())??;
                file_input(&path, bytes)
            }
            Source::Paste { text, format } => paste_input(&text, format)?,
            Source::WebSocket { id, label } => {
                let host = host.ok_or(no_workspace)?;
                let frames = host.ws_connection_frames(id).await?;
                let blobs = host.blobs.clone();
                let name = label.clone();
                let capture = tokio::task::spawn_blocking(move || {
                    let mut out = Vec::with_capacity(frames.len());
                    for f in &frames {
                        let data = match &f.payload_blob_hash {
                            Some(hash) => blobs.get(hash).map_err(|e| e.to_string())?,
                            None => Vec::new(),
                        };
                        let dir = if f.direction == "server_to_client" {
                            Dir::Reverse
                        } else {
                            Dir::Forward
                        };
                        out.push((
                            u64::try_from(f.timestamp_ms).unwrap_or(0) * 1_000,
                            dir,
                            data,
                        ));
                    }
                    Ok::<_, String>(Capture::from_messages(out, "browser", &label))
                })
                .await
                .map_err(|e| e.to_string())??;
                Input::Capture(capture, name)
            }
            Source::Reframe(_) => {
                let (capture, report, name) = again.ok_or(nothing_loaded)?;
                return run_analysis(Input::Reframe(capture, name), choice, report).await;
            }
        };
        run_analysis(input, choice, None).await
    };
    app.spawn(work, move |app, _, result| {
        finished(app, token, retry, result)
    });
}

async fn run_analysis(
    input: Input,
    choice: Choice,
    keep: Option<domain::protocols::ProtocolCaptureReport>,
) -> Result<Analysis, String> {
    tokio::task::spawn_blocking(move || analyse(input, &choice, keep))
        .await
        .map_err(|e| e.to_string())?
}

fn finished(app: &mut App, token: u64, retry: Source, result: Result<Analysis, String>) {
    let st = &mut app.dynamic_re.protocols;
    if !matches!(&st.load, Load::Running { token: t, .. } if *t == token) {
        return;
    }
    match result {
        Ok(analysis) => {
            st.load = Load::Idle;
            let reframed = matches!(retry, Source::Reframe(_));
            let held = Held::new(analysis);
            let keep = reframed.then_some(st.selected).flatten();
            st.analysis = Some(held);
            st.view = None;
            st.selected = None;
            st.field = None;
            st.finding = None;
            st.run.reset_for_message();
            if !reframed {
                st.run.clear_rows();
            }
            let has_messages = st.analysis.as_ref().is_some_and(|a| !a.messages.is_empty());
            st.left = usize::from(
                !has_messages && st.analysis.as_ref().is_some_and(|a| a.report.is_some()),
            );
            if let Some(at) = keep {
                super::select_message(app, at);
            } else if app
                .dynamic_re
                .protocols
                .analysis
                .as_ref()
                .is_some_and(|a| !a.messages.is_empty())
            {
                super::select_message(app, 0);
            }
        }
        Err(message) => {
            st.load = Load::Failed {
                message,
                source: Some(retry),
            };
        }
    }
}
