//! Held WebSocket frames: the proxy's live frame interception (directions, the frames it holds,
//! each frame's edited payload as text or hex) and Forward, Drop and Forward all. The frames
//! stand in Intercept's queue with the held HTTP messages.

use std::collections::HashMap;

use proxy::{HeldWsFrame, WsDirection};
use weft::kit::{CodeEditor, Tone};
use weft::{Cx, El, col};

use super::table::note;
use crate::App;
use crate::panes::websockets::host::WsInterceptSnapshot;
use crate::panes::websockets::{
    PayloadViewMode, decode_hex, hex_error, hex_to_text, spaced_hex, text_to_hex,
};

#[derive(Clone, Debug)]
pub struct HeldDraft {
    pub mode: PayloadViewMode,
    pub value: String,
    pub original_mode: PayloadViewMode,
    pub original_value: String,
}

impl HeldDraft {
    fn from_frame(frame: &HeldWsFrame) -> Self {
        let (mode, value) = match std::str::from_utf8(&frame.payload) {
            Ok(text) => (PayloadViewMode::Text, text.to_string()),
            Err(_) => (
                PayloadViewMode::Hex,
                spaced_hex(&text_to_hex_bytes(&frame.payload)),
            ),
        };
        Self {
            mode,
            original_mode: mode,
            original_value: value.clone(),
            value,
        }
    }

    fn is_modified(&self) -> bool {
        self.mode != self.original_mode || self.value != self.original_value
    }

    fn edited_bytes(&self) -> Result<Option<Vec<u8>>, String> {
        if !self.is_modified() {
            return Ok(None);
        }
        match self.mode {
            PayloadViewMode::Text => Ok(Some(self.value.as_bytes().to_vec())),
            PayloadViewMode::Hex => decode_hex(&self.value).map(Some),
        }
    }
}

fn text_to_hex_bytes(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[derive(Default)]
pub struct State {
    pub proxy_running: bool,
    pub to_server: bool,
    pub to_client: bool,
    pub held: Vec<HeldWsFrame>,
    pub selected: Option<u64>,
    drafts: HashMap<u64, HeldDraft>,
    /// A forward, drop or bulk action is in flight.
    pub busy: bool,
    reading: bool,
    again: bool,
}

impl State {
    fn apply_snapshot(&mut self, snap: WsInterceptSnapshot) {
        self.proxy_running = snap.proxy_running;
        self.to_server = snap.to_server;
        self.to_client = snap.to_client;
        let ids: std::collections::HashSet<u64> = snap.held.iter().map(|f| f.id).collect();
        self.drafts.retain(|id, _| ids.contains(id));
        for frame in &snap.held {
            self.drafts
                .entry(frame.id)
                .or_insert_with(|| HeldDraft::from_frame(frame));
        }
        self.held = snap.held;
        if self.selected.is_none_or(|id| !ids.contains(&id)) {
            self.selected = self.held.first().map(|f| f.id);
        }
    }

    pub fn selected_frame(&self) -> Option<&HeldWsFrame> {
        let id = self.selected?;
        self.held.iter().find(|f| f.id == id)
    }

    /// The selected frame's payload as edited, and the hex error that stops its Forward.
    pub fn draft_error(&self) -> Option<String> {
        let draft = self.drafts.get(&self.selected?)?;
        (draft.mode == PayloadViewMode::Hex)
            .then(|| hex_error(&draft.value))
            .flatten()
    }

    pub fn draft_mode(&self, id: u64) -> PayloadViewMode {
        self.drafts
            .get(&id)
            .map_or(PayloadViewMode::Text, |d| d.mode)
    }
}

fn apply(app: &mut App, snap: WsInterceptSnapshot) {
    app.intercept.ws.apply_snapshot(snap);
    app.intercept.recount();
}

/// Read the WebSocket interception state again: one read at a time, one more queued behind it.
pub fn refresh(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let s = &mut app.intercept.ws;
    if s.reading {
        s.again = true;
        return;
    }
    s.reading = true;
    app.spawn(host.ws_intercept_state(), |app, _, snap| {
        app.intercept.ws.reading = false;
        apply(app, snap);
        if std::mem::take(&mut app.intercept.ws.again) {
            refresh(app);
        }
    });
}

/// Hold frames going `dir`, or stop holding them.
pub fn set_direction(app: &mut App, dir: WsDirection, enabled: bool) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        host.set_ws_intercept_direction(dir, enabled),
        |app, _, res| match res {
            Ok(snap) => apply(app, snap),
            Err(e) => app.toast(Tone::Danger, e),
        },
    );
}

/// After a resolve: the frame is off the list at once, then the state is read again.
fn settled(app: &mut App, id: u64) {
    let s = &mut app.intercept.ws;
    s.busy = false;
    s.held.retain(|f| f.id != id);
    s.drafts.remove(&id);
    if s.selected == Some(id) {
        s.selected = s.held.first().map(|f| f.id);
    }
    app.intercept.recount();
    refresh(app);
}

/// Forward the selected frame, with its edited payload when it changed.
pub fn forward(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let s = &app.intercept.ws;
    let Some(id) = s.selected.filter(|_| !s.busy) else {
        return;
    };
    let edited = match s.drafts.get(&id).map(HeldDraft::edited_bytes) {
        Some(Err(e)) => {
            app.toast(Tone::Danger, e);
            return;
        }
        Some(Ok(bytes)) => bytes,
        None => None,
    };
    app.intercept.ws.busy = true;
    app.spawn(host.forward_ws_frame(id, edited), move |app, _, res| {
        if let Err(e) = res {
            app.toast(Tone::Danger, e);
        }
        settled(app, id);
    });
}

/// Drop the selected frame.
pub fn drop_selected(app: &mut App) {
    let Some(id) = app.intercept.ws.selected else {
        return;
    };
    drop_frame(app, id);
}

fn drop_frame(app: &mut App, id: u64) {
    let Some(host) = app.host.clone() else { return };
    if app.intercept.ws.busy {
        return;
    }
    app.intercept.ws.busy = true;
    app.spawn(host.drop_ws_frame(id), move |app, _, res| {
        if let Err(e) = res {
            app.toast(Tone::Danger, e);
        }
        settled(app, id);
    });
}

/// Forward every held frame unchanged.
pub fn forward_all(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.intercept.ws.held.is_empty() {
        return;
    }
    app.spawn(host.forward_all_ws_frames(), |app, _, res| {
        if let Err(e) = res {
            app.toast(Tone::Danger, e);
        }
        refresh(app);
    });
}

/// Drop every held frame, one after another.
pub fn drop_all(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let ids: Vec<u64> = app.intercept.ws.held.iter().map(|f| f.id).collect();
    if ids.is_empty() {
        return;
    }
    let drops: Vec<_> = ids.into_iter().map(|id| host.drop_ws_frame(id)).collect();
    app.spawn(
        async move {
            let mut failed = None;
            for d in drops {
                if let Err(e) = d.await {
                    failed = Some(e);
                }
            }
            failed
        },
        |app, _, failed| {
            if let Some(e) = failed {
                app.toast(Tone::Danger, e);
            }
            refresh(app);
        },
    );
}

/// Show the selected frame's payload as `next` (text or hex), converting the edit.
pub fn switch_mode(app: &mut App, id: u64, next: PayloadViewMode) {
    let Some(draft) = app.intercept.ws.drafts.get_mut(&id) else {
        return;
    };
    if draft.mode == next {
        return;
    }
    match next {
        PayloadViewMode::Hex => {
            draft.value = spaced_hex(&text_to_hex(&draft.value));
            draft.mode = PayloadViewMode::Hex;
        }
        PayloadViewMode::Text => {
            if let Some(text) = hex_to_text(&draft.value) {
                draft.value = text;
                draft.mode = PayloadViewMode::Text;
            } else {
                app.toast(Tone::Warning, app.text("intercept.editor.not_utf8"));
            }
        }
    }
}

/// The held frame's payload, editable as text or hex, and the hex error under it.
pub fn editor(app: &App, cx: &Cx, frame: &HeldWsFrame) -> El<App> {
    let t = cx.theme();
    let id = frame.id;
    let draft = app
        .intercept
        .ws
        .drafts
        .get(&id)
        .cloned()
        .unwrap_or_else(|| HeldDraft::from_frame(frame));
    let hex_err = (draft.mode == PayloadViewMode::Hex)
        .then(|| hex_error(&draft.value))
        .flatten();
    let mut body = col()
        .key(format!("intercept-ws-editor-{id}"))
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(ui::code_editor(
            cx,
            &format!("intercept-ws-code-{id}"),
            CodeEditor::new(
                format!("intercept-ws-payload-{id}"),
                cx.text("intercept.editor.frame_payload"),
                draft.value,
            )
            .language("text")
            .on_change(move |s: &mut App, _, next| {
                if let Some(d) = s.intercept.ws.drafts.get_mut(&id) {
                    d.value = next;
                }
            }),
        ));
    if let Some(err) = hex_err {
        body = body.child(note(cx, "intercept-ws-hex-error", err, t.colors.danger));
    }
    body
}

/// The message key of where a held frame is going.
pub fn direction_key(dir: WsDirection) -> &'static str {
    match dir {
        WsDirection::ClientToServer => "intercept.direction.to_server",
        WsDirection::ServerToClient => "intercept.direction.to_client",
    }
}
