//! The selected exchange under the grid: the shared message pair ([`pair`]) over what the grid
//! read, with History's status lines, message menus and Hide (which also clears the
//! selection). Every view of both sides is laid out once, off the UI thread, when the exchange
//! is read (`DetailView::new`).

use domain::{TrafficRecord, TrafficState};
use weft::kit::ContextMenuModel;
use weft::{Cx, El};

use super::Log;
use super::grid::{format_bytes, format_duration};
use super::host::HistoryDetail;
use crate::App;
use crate::panes::editor::pair::{Half, Pair, Status, Which, failed_words};

/// The detail just read becomes the shown one.
pub fn show(app: &mut App, log: Log, d: HistoryDetail) {
    let h = log.of_mut(app);
    h.detail_rev = h.detail_rev.wrapping_add(1);
    h.detail = Some(d);
}

/// What only the grid's row knows of an exchange; an exchange read alone has none of it.
#[derive(Default)]
pub(crate) struct Timing<'a> {
    pub duration_ms: Option<u64>,
    pub response_length: Option<u64>,
    pub remote_ip: &'a str,
}

/// The status line of one half of an exchange: the response's status and then its time,
/// protocol, size and the address it came from; the request's host, protocol and body size
/// (`request_body` bytes). A note takes the room left when the exchange has no status to show
/// (pending, failed, dropped). The one status line every pane shows an exchange with.
pub(crate) fn status_of(
    cx: &Cx,
    r: &TrafficRecord,
    request_body: usize,
    timing: &Timing,
    which: Which,
) -> Status {
    let mut facts = Vec::new();
    match which {
        Which::Request => {
            facts.push(r.host.clone());
            facts.push(r.http_version.clone());
            if request_body > 0 {
                facts.push(format_bytes(Some(request_body as u64)));
            }
        }
        Which::Response => {
            // First and short, so it shows in a narrow strip: no server said this.
            if r.state_reason.starts_with(domain::ANSWERED_REASON) {
                facts.push(cx.text("history.note.answered").to_string());
            }
            facts.push(format_duration(timing.duration_ms));
            facts.push(r.http_version.clone());
            facts.push(format_bytes(timing.response_length));
            facts.push(timing.remote_ip.to_string());
        }
    }
    facts.retain(|f| !f.is_empty());
    if which == Which::Request {
        return Status {
            code: None,
            facts,
            note: None,
        };
    }
    let word = |s: TrafficState| {
        cx.text(match s {
            TrafficState::Pending => "history.note.pending",
            TrafficState::Complete => "history.note.complete",
            TrafficState::Failed => "history.note.failed",
            TrafficState::Dropped => "history.note.dropped",
            TrafficState::Interrupted => "history.note.interrupted",
        })
    };
    let note = match r.state {
        TrafficState::Pending if r.state_reason.is_empty() => {
            Some(cx.text("history.note.waiting").to_string())
        }
        TrafficState::Complete if r.status_code == 0 => {
            Some(cx.text("history.note.no_response").to_string())
        }
        // A complete exchange has a reason when a body was too large to store.
        TrafficState::Complete => Some(r.state_reason.clone()).filter(|why| !why.is_empty()),
        s if r.state_reason.is_empty() => Some(word(s).to_string()),
        s => Some(format!("{}: {}", word(s), r.state_reason)),
    };
    Status {
        code: Some(r.status_code),
        facts,
        note,
    }
}

fn status(app: &App, cx: &Cx, log: Log, which: Which) -> Status {
    let h = log.of(app);
    let Some(row) = h.selected_row() else {
        return Status::default();
    };
    let body = h.detail.as_ref().map_or(0, |d| d.detail.request_body.len());
    let timing = Timing {
        duration_ms: row.duration_ms,
        response_length: row.response_length,
        remote_ip: &row.remote_ip,
    };
    status_of(cx, &row.record, body, &timing, which)
}

/// Hide: the pair goes and the row is no longer chosen.
pub fn hide(app: &mut App, act: &mut weft::Act, log: Log) {
    log.of_mut(app).grid.clear();
    super::actions::on_selection(app, act, log, true);
}

/// The pair of the selected exchange, `width` wide.
pub fn pair(app: &App, cx: &Cx, width: f32, log: Log) -> El<App> {
    let h = log.of(app);
    let shown = h.detail.as_ref().filter(|_| h.selected().is_some());
    let id = shown.map(|d| d.detail.record.id);
    // Why the chosen exchange has no response, when it failed.
    let broke = shown
        .and(h.selected_row())
        .filter(|row| row.record.state == TrafficState::Failed)
        .map(|row| failed_words(&row.record.state_reason));
    let half = |which: Which| {
        let (words, model, get): (_, _, fn(&mut App) -> &mut ContextMenuModel) = match which {
            Which::Request => (
                cx.text("history.detail.reading_request"),
                &h.request_menu,
                log.request_menu_get(),
            ),
            Which::Response => (
                cx.text("history.detail.reading_response"),
                &h.response_menu,
                log.response_menu_get(),
            ),
        };
        let words = match (which, shown, &broke) {
            (Which::Response, _, Some(why)) => why.as_str(),
            (Which::Response, Some(_), None) => cx.text("history.detail.no_response"),
            _ => words,
        };
        let half = match shown {
            Some(d) => Half::read(&d.view, which, h.detail_rev, words),
            None => Half::empty(words),
        }
        .failed(broke.is_some() && which == Which::Response)
        .status(status(app, cx, log, which))
        .marks(crate::shell::find::marks(
            app,
            log.pane(),
            usize::from(which == Which::Response),
        ));
        // The message's menu is built only while it is open.
        match id.filter(|_| model.is_open()) {
            Some(id) => half.menu(model, get, super::actions::menu(app, cx, log, id)),
            None if shown.is_some() => half.menu(model, get, Vec::new()),
            None => half,
        }
    };
    Pair::new(log.prefix(), &h.pair, log.pair_get())
        .width(width)
        .hide(move |s, a| hide(s, a, log))
        .request(half(Which::Request))
        .response(half(Which::Response))
        .build(app, cx)
}

/// The shown request or response as find reads it, built when called; `None` while there is
/// none.
pub(crate) fn find_text(app: &App, log: Log, request: bool) -> Option<impl Fn() -> String + '_> {
    let h = log.of(app);
    let d = h.detail.as_ref().filter(|_| h.selected().is_some())?;
    let (which, side) = if request {
        (Which::Request, &d.view.request)
    } else {
        (Which::Response, &d.view.response)
    };
    (!side.empty).then_some(move || h.pair.find_text(which, &d.view))
}
