//! Intercept sub-tab of WebSockets: master WS intercept toggle, direction filters
//! (Client -> server / Server -> client), live held frames queue, editable payload, and
//! Forward / Drop / Forward all actions.

use std::collections::HashMap;

use penta_proxy::{HeldWsFrame, WsDirection};
use weft::kit::{Banner, CodeEditor, MenuOption, Switch, Tone};
use weft::{Align, Cx, El, col, el, list, row};

use super::host::WsInterceptSnapshot;
use super::{
    PayloadViewMode, W, cell, control_w, data, decode_hex, direction_arrow, direction_label, fit,
    format_clock, hex_error, hex_to_text, spaced_hex, table_head, table_row, text_to_hex,
};
use crate::App;
use crate::ui::{self, Item, Kind, Size, Tokens, grid, space, text as role, text_w};

#[derive(Clone, Debug)]
pub struct HeldDraft {
    pub mode: PayloadViewMode,
    pub value: String,
    pub original_mode: PayloadViewMode,
    pub original_value: String,
}

impl HeldDraft {
    fn from_frame(frame: &HeldWsFrame) -> Self {
        match std::str::from_utf8(&frame.payload) {
            Ok(text) => Self {
                mode: PayloadViewMode::Text,
                value: text.to_string(),
                original_mode: PayloadViewMode::Text,
                original_value: text.to_string(),
            },
            Err(_) => {
                let hex = spaced_hex(&bytes_to_hex(&frame.payload));
                Self {
                    mode: PayloadViewMode::Hex,
                    value: hex.clone(),
                    original_mode: PayloadViewMode::Hex,
                    original_value: hex,
                }
            }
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

fn bytes_to_hex(bytes: &[u8]) -> String {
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
    /// Preferred directions remembered when toggling the master switch back on.
    pub pref_to_server: bool,
    pub pref_to_client: bool,
    pub held: Vec<HeldWsFrame>,
    pub selected: Option<u64>,
    pub drafts: HashMap<u64, HeldDraft>,
    pub mode_open: bool,
    reading: bool,
    again: bool,
}

impl State {
    pub fn master_enabled(&self) -> bool {
        self.to_server || self.to_client
    }

    fn apply_snapshot(&mut self, snap: WsInterceptSnapshot) {
        self.proxy_running = snap.proxy_running;
        self.to_server = snap.to_server;
        self.to_client = snap.to_client;
        if snap.to_server || snap.to_client {
            self.pref_to_server = snap.to_server;
            self.pref_to_client = snap.to_client;
        }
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
}

pub fn refresh(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let s = &mut app.websockets.intercept;
    if s.reading {
        s.again = true;
        return;
    }
    s.reading = true;
    app.spawn(host.ws_intercept_state(), |app, _, snap| {
        app.websockets.intercept.reading = false;
        app.websockets.intercept.apply_snapshot(snap);
        if std::mem::take(&mut app.websockets.intercept.again) {
            refresh(app);
        }
    });
}

fn toggle_master(app: &mut App, enabled: bool) {
    let Some(host) = app.host.clone() else { return };
    let (c2s, s2c) = (
        app.websockets.intercept.pref_to_server,
        app.websockets.intercept.pref_to_client,
    );
    app.spawn(
        host.set_ws_intercept_master(enabled, c2s, s2c),
        |app, _, res| match res {
            Ok(snap) => app.websockets.intercept.apply_snapshot(snap),
            Err(e) => app.toast(Tone::Danger, e),
        },
    );
}

fn toggle_direction(app: &mut App, dir: WsDirection, enabled: bool) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        host.set_ws_intercept_direction(dir, enabled),
        |app, _, res| match res {
            Ok(snap) => app.websockets.intercept.apply_snapshot(snap),
            Err(e) => app.toast(Tone::Danger, e),
        },
    );
}

fn forward_frame(app: &mut App, id: u64) {
    let Some(host) = app.host.clone() else { return };
    let edited = match app.websockets.intercept.drafts.get(&id) {
        Some(draft) => match draft.edited_bytes() {
            Ok(bytes) => bytes,
            Err(e) => {
                app.toast(Tone::Danger, e);
                return;
            }
        },
        None => None,
    };
    app.spawn(host.forward_ws_frame(id, edited), move |app, _, res| {
        if let Err(e) = res {
            app.toast(Tone::Danger, e);
        }
        refresh(app);
    });
}

fn drop_frame(app: &mut App, id: u64) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.drop_ws_frame(id), move |app, _, res| {
        if let Err(e) = res {
            app.toast(Tone::Danger, e);
        }
        refresh(app);
    });
}

fn forward_all(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.forward_all_ws_frames(), |app, _, res| {
        match res {
            Ok(n) if n > 0 => app.toast(Tone::Neutral, format!("Forwarded {n} held WS frame(s).")),
            Ok(_) => {}
            Err(e) => app.toast(Tone::Danger, e),
        }
        refresh(app);
    });
}

fn switch_draft_mode(app: &mut App, id: u64, next: PayloadViewMode) {
    let Some(draft) = app.websockets.intercept.drafts.get_mut(&id) else {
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
                app.toast(Tone::Warning, "These bytes are not valid UTF-8 text.");
            }
        }
    }
}

fn held_cols(ink: &grid::Ink, size: Size) -> Vec<(&'static str, W)> {
    if size == Size::Compact {
        return vec![
            ("Dir", fit(ink, 0, "→")),
            ("Type", fit(ink, 1, "binary")),
            ("URL", W::Share(1.0)),
        ];
    }
    vec![
        ("Dir", fit(ink, 0, "→")),
        ("Type", fit(ink, 1, "binary")),
        ("Held", fit(ink, 2, "00:00:00.000")),
        ("URL", W::Share(1.0)),
    ]
}

fn held_row(app: &App, cx: &Cx, i: usize, size: Size) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let Some(f) = app.websockets.intercept.held.get(i) else {
        return el();
    };
    let id = f.id;
    let selected = app.websockets.intercept.selected == Some(id);
    let cols = held_cols(&ink, size);
    let dir_str = f.direction.as_str();
    let dir_el = data(&ink, direction_arrow(dir_str), ink.strong).tooltip(direction_label(dir_str));
    let cells = if size == Size::Compact {
        vec![
            cell(&ink, 0, cols[0].1, dir_el),
            cell(&ink, 1, cols[1].1, data(&ink, f.opcode.as_str(), ink.body)),
            cell(&ink, 2, cols[2].1, data(&ink, f.url.clone(), ink.body)),
        ]
    } else {
        vec![
            cell(&ink, 0, cols[0].1, dir_el),
            cell(&ink, 1, cols[1].1, data(&ink, f.opcode.as_str(), ink.body)),
            cell(
                &ink,
                2,
                cols[2].1,
                data(&ink, format_clock(f.held_at_ms), ink.muted),
            ),
            cell(&ink, 3, cols[3].1, data(&ink, f.url.clone(), ink.body)),
        ]
    };
    table_row(format!("websockets-held-{id}"), &ink, selected, cells)
        .on_press(move |s: &mut App| s.websockets.intercept.selected = Some(id))
}

fn held_editor(app: &App, cx: &Cx, frame: &HeldWsFrame, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let id = frame.id;
    let draft = app
        .websockets
        .intercept
        .drafts
        .get(&id)
        .cloned()
        .unwrap_or_else(|| HeldDraft::from_frame(frame));
    let hex_err = if draft.mode == PayloadViewMode::Hex {
        hex_error(&draft.value)
    } else {
        None
    };
    let mode_idx = usize::from(draft.mode == PayloadViewMode::Hex);
    let mode_seg = ui::segmented("websockets-held-mode", "Payload encoding", ["Text", "Hex"])
        .selected(Some(mode_idx))
        .on_select(move |s: &mut App, _, i| {
            s.websockets.intercept.mode_open = false;
            switch_draft_mode(
                s,
                id,
                if i == 1 {
                    PayloadViewMode::Hex
                } else {
                    PayloadViewMode::Text
                },
            );
        })
        .fold(
            size,
            app.websockets.intercept.mode_open,
            |s: &mut App, open| {
                s.websockets.intercept.mode_open = open;
            },
        )
        .build(cx);

    let meta = format!(
        "{} · {} · {}",
        direction_label(frame.direction.as_str()),
        frame.opcode.as_str(),
        frame.url
    );

    let forward_btn = ui::button(cx, "websockets-held-forward", "Forward", Kind::Primary)
        .disabled(hex_err.is_some())
        .on_press(move |s: &mut App, _| forward_frame(s, id))
        .build(cx);
    let drop_btn = ui::button(cx, "websockets-held-drop", "Drop", Kind::Danger)
        .on_press(move |s: &mut App, _| drop_frame(s, id))
        .build(cx);

    let mut panel = col()
        .key(format!("websockets-held-editor-{id}"))
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(ui::section_header(
            cx,
            "websockets-held-head",
            "Held frame",
            [mode_seg, forward_btn, drop_btn],
        ))
        .child(
            row()
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, space::XS)
                .child(
                    role::data_muted(t, meta.clone())
                        .tooltip(meta)
                        .min_w(0.0)
                        .grow(1.0),
                ),
        )
        .child(ui::divider(t));

    if let Some(err) = hex_err {
        panel = panel.child(
            col()
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, space::XS)
                .child(Banner::callout("websockets-held-hex-err", Tone::Danger, err).build(cx)),
        );
    }

    panel.child(ui::code_editor(
        cx,
        &format!("websockets-held-code-{id}"),
        CodeEditor::new(
            format!("websockets-held-textarea-{id}"),
            "Held frame payload",
            draft.value,
        )
        .language("text")
        .on_change(move |s: &mut App, _, next| {
            if let Some(d) = s.websockets.intercept.drafts.get_mut(&id) {
                d.value = next;
            }
        }),
    ))
}

pub fn view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let ink = grid::Ink::of(t);
    let s = &app.websockets.intercept;
    let master_on = s.master_enabled();
    let master_words = if master_on {
        "Intercept on"
    } else {
        "Intercept off"
    };
    let master_el = row()
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            Switch::new("websockets-intercept-master", "WebSocket intercept")
                .on(master_on)
                .hide_label()
                .on_change(|app: &mut App, _, on| toggle_master(app, on))
                .build(cx),
        )
        .child(role::label(t, master_words).color(if master_on {
            t.colors.text_strong
        } else {
            t.colors.text_muted
        }));
    let master_w = tk.control_h + space::XS + tk.gap + text_w(tk.text.label.size, "Intercept off");

    let c2s = s.to_server;
    let s2c = s.to_client;
    let c2s_chip = ui::chip_toggle(cx, "websockets-dir-c2s", "Client → server", c2s)
        .on_change(|app: &mut App, _, on| toggle_direction(app, WsDirection::ClientToServer, on))
        .build(cx);
    let s2c_chip = ui::chip_toggle(cx, "websockets-dir-s2c", "Server → client", s2c)
        .on_change(|app: &mut App, _, on| toggle_direction(app, WsDirection::ServerToClient, on))
        .build(cx);

    let held_label = format!("{} held", s.held.len());
    let held_tag = ui::tag(
        cx,
        held_label.clone(),
        if s.held.is_empty() {
            Tone::Neutral
        } else {
            Tone::Warning
        },
    );
    let held_tag_w = text_w(tk.text.label.size, &held_label) + space::LG;
    let fwd_all = ui::button(cx, "websockets-forward-all", "Forward all", Kind::Quiet)
        .disabled(s.held.is_empty())
        .on_press(|app: &mut App, _| forward_all(app))
        .build(cx);
    let has_held = !s.held.is_empty();

    let bar = ui::toolbar("websockets-intercept-bar", width)
        .start(Item::new(master_el, master_w))
        .start(
            Item::new(c2s_chip, control_w(t, "Client → server", false)).fold(
                2,
                MenuOption::new("Client → server")
                    .checked(c2s)
                    .on_press(move |app, _| {
                        toggle_direction(app, WsDirection::ClientToServer, !c2s)
                    }),
            ),
        )
        .start(
            Item::new(s2c_chip, control_w(t, "Server → client", false)).fold(
                1,
                MenuOption::new("Server → client")
                    .checked(s2c)
                    .on_press(move |app, _| {
                        toggle_direction(app, WsDirection::ServerToClient, !s2c)
                    }),
            ),
        )
        .end(Item::new(held_tag, held_tag_w))
        .end(
            Item::new(fwd_all, control_w(t, "Forward all", false)).fold(
                3,
                MenuOption::new("Forward all")
                    .disabled(!has_held)
                    .on_press(|app, _| forward_all(app)),
            ),
        )
        .build(app, cx);

    let mut out = col()
        .key("websockets-intercept")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(bar)
        .child(ui::divider(t));

    if !s.proxy_running {
        out = out.child(
            col()
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, space::SM)
                .child(
                    Banner::callout(
                        "websockets-intercept-stopped",
                        Tone::Neutral,
                        "Start the proxy to intercept and hold live WebSocket frames.",
                    )
                    .build(cx),
                ),
        );
    }

    if s.held.is_empty() {
        return out.child(ui::empty_state(
            cx,
            "websockets-held-empty",
            "No frames held",
            Some(
                "Enable WebSocket interception and a direction above. Whole text and binary messages pause here until forwarded, edited or dropped.",
            ),
            None,
        ));
    }

    let ids: Vec<u64> = s.held.iter().map(|f| f.id).collect();
    let cols = held_cols(&ink, size);
    let queue_list = col()
        .key("websockets-held-list")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(table_head("websockets-held-table-head", cx, &ink, &cols))
        .child(
            col()
                .key("websockets-held-scroll")
                .w_full()
                .grow(1.0)
                .h(0.0)
                .scroll_y()
                .child(
                    list(
                        "websockets-held-rows",
                        ids.len(),
                        move |i| ids.get(i).copied().unwrap_or_default() as i64,
                        move |a, c, i| held_row(a, c, i, size),
                    )
                    .w_full(),
                ),
        );

    let current = s
        .selected
        .and_then(|id| s.held.iter().find(|f| f.id == id))
        .or_else(|| s.held.first());
    let editor_panel = match current {
        Some(frame) => held_editor(app, cx, frame, size),
        None => ui::empty_state(
            cx,
            "websockets-held-none",
            "Select a held frame",
            None,
            None,
        ),
    };

    let split = if size == Size::Compact {
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(col().w_full().grow(0.4).h(0.0).child(queue_list))
            .child(ui::divider(t))
            .child(col().w_full().grow(0.6).h(0.0).child(editor_panel))
    } else {
        row()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(col().w(0.0).grow(0.42).h_full().child(queue_list))
            .child(ui::vdivider(t))
            .child(col().w(0.0).grow(0.58).h_full().child(editor_panel))
    };

    out.child(split)
}
