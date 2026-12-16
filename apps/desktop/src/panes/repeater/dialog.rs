//! New tab from cURL: a small dialog with the command, what was read from it and Open.

use weft::kit::{Banner, Tone};
use weft::{Cx, El};

use super::{curl, import_curl};
use crate::App;
use crate::ui::{self, Tokens, form};

pub(super) fn curl_dialog(command: &str, cx: &Cx) -> Vec<El<App>> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let parsed = (!command.trim().is_empty()).then(|| curl::parse_curl(command));
    let command_field = form::field(
        cx,
        "repeater-curl-command-field",
        "curl command",
        ui::text_area("repeater-curl-command", "curl command", command.to_string())
            .placeholder(
                "curl 'https://example.com/api' -H 'Accept: application/json' --data-raw '…'",
            )
            .mono()
            .min_height(tk.control_h * 5.0)
            .on_change(|s: &mut App, _, v| s.repeater.curl = Some(v))
            .build(cx),
    );
    let mut dialog = ui::dialog("repeater-curl", "New tab from cURL")
        .field(command_field)
        .focus("repeater-curl-command:area")
        .on_dismiss(|s: &mut App, _| s.repeater.curl = None);
    let mut ok = false;
    match &parsed {
        Some(Err(e)) => {
            dialog = dialog.field(
                Banner::callout("repeater-curl-error", Tone::Danger, e.clone())
                    .title("Cannot import")
                    .build(cx),
            );
        }
        Some(Ok(import)) => {
            ok = true;
            if !import.warnings.is_empty() {
                dialog = dialog.field(
                    Banner::callout(
                        "repeater-curl-warnings",
                        Tone::Warning,
                        import.warnings.join("\n"),
                    )
                    .title("Imported with warnings")
                    .build(cx),
                );
            }
            let req = &import.request;
            let summary = format!(
                "{} {}, {} headers, {} byte body",
                req.method,
                req.url,
                req.headers.len(),
                req.body.len()
            );
            dialog = dialog.field(
                ui::text::data_muted(t, summary.clone())
                    .key("repeater-curl-summary")
                    .max_lines(3)
                    .wrap(true)
                    .break_words(true)
                    .tooltip(summary),
            );
        }
        None => {}
    }
    dialog
        .primary("Open in Repeater", |s: &mut App, _| import_curl(s))
        .primary_enabled(ok)
        .build(cx)
}
