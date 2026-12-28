//! New tab from cURL: a small dialog with the command, what was read from it and Open.

use weft::{Cx, El};

use super::{curl, import_curl};
use crate::App;
use ui::{self, Tokens, form};

pub(super) fn curl_dialog(command: &str, cx: &Cx) -> Vec<El<App>> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let parsed = (!command.trim().is_empty()).then(|| curl::parse_curl(command));
    let command_field = form::field(
        cx,
        "repeater-curl-command-field",
        cx.text("repeater.curl.command"),
        ui::text_area(
            "repeater-curl-command",
            cx.text("repeater.curl.command"),
            command.to_string(),
        )
        .placeholder("curl 'https://example.com/api' -H 'Accept: application/json' --data-raw '…'")
        .mono()
        .min_height(tk.control_h * 5.0)
        .on_change(|s: &mut App, _, v| s.repeater.curl = Some(v))
        .build(cx),
    );
    let mut dialog = ui::dialog("repeater-curl", cx.text("repeater.curl.title"))
        .field(command_field)
        .focus("repeater-curl-command:area")
        .on_dismiss(|s: &mut App, _| s.repeater.curl = None);
    let mut ok = false;
    match &parsed {
        Some(Err(e)) => {
            let mut why: Vec<char> = e.chars().collect();
            if let Some(first) = why.first_mut() {
                *first = first.to_uppercase().next().unwrap_or(*first);
            }
            let mut why: String = why.into_iter().collect();
            if !why.ends_with('.') {
                why.push('.');
            }
            dialog = dialog.field(form::error(t, "repeater-curl-error", &why).w_full());
        }
        Some(Ok(import)) => {
            ok = true;
            if !import.warnings.is_empty() {
                dialog = dialog.field(
                    ui::text::label(t, import.warnings.join("\n"))
                        .key("repeater-curl-warnings")
                        .color(t.colors.warning)
                        .w_full()
                        .max_lines(6),
                );
            }
            let req = &import.request;
            let summary = cx.format(
                "repeater.curl.summary",
                &[
                    ("method", &req.method),
                    ("url", &req.url),
                    ("headers", &req.headers.len()),
                    ("bytes", &req.body.len()),
                ],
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
        .primary(cx.text("repeater.curl.open"), |s: &mut App, _| {
            import_curl(s)
        })
        .primary_enabled(ok)
        .build(cx)
}
