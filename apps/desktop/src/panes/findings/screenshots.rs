//! The screenshots of the chosen finding: attach a PNG or JPEG, see it as an export will hold
//! it, draw, move and delete masks on it, and give it a caption and a description.
//!
//! The picture shown is made by the sanitizer the reports use, so what is masked on screen is
//! what is masked in an export. It is decoded off the UI thread, by the host call and then by
//! Weft's picture decoder.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use domain::{FindingAttachment, MAX_ATTACHMENT_BYTES, MaskRect, NewAttachment, WorkspaceStore};
use protect::screenshot::ScreenshotSanitizer;
use weft::kit::Tone;
use weft::{
    Act, Builtin, Cursor, Cx, DragEvent, DragPhase, DropAction, DropPayload, DropPhase, El,
    FileChoice, KeyEvent, Picture, Role, col, el, row, wrap_row,
};

use super::detail::section;
use super::{IssueRow, Panel, reload};
use crate::App;
use crate::host::{Host, now_ms};
use ui::{self, FadeScroll, Kind, Surface, Tokens, space, text as role};

/// The start of the tag of the open panel; the finding's id follows it.
const ATTACH_TAG: &str = "findings-attach:";
/// The tallest the picture is shown, px: fitted to it, or scrolled inside it at its own size.
const MAX_PICTURE_H: f32 = 360.0;
/// A press that moved less than this, in screen px, draws no mask.
const MIN_DRAG: f32 = 3.0;
/// What an arrow key moves or sizes a mask by with Shift held, image px; 1 without it.
const COARSE_STEP: i64 = 10;

/// The picture of one screenshot as an export holds it, with the masks it was made with.
#[derive(Clone, Debug)]
struct Preview {
    id: String,
    masks: Vec<MaskRect>,
    picture: Result<Picture, String>,
}

/// Mask changes on their way to the store. They outlive the editor they were made in.
#[derive(Default)]
struct Saves {
    /// Masks as last changed, by screenshot: newer than the row read while a save is on its
    /// way, so what its editor opens with.
    edited: BTreeMap<String, Vec<MaskRect>>,
    /// Screenshots whose masks are still to be stored.
    queued: BTreeSet<String>,
    /// The one being stored.
    storing: Option<String>,
    /// The number of the last write asked for, and the order writes are made in.
    seq: u64,
    gate: Gate,
}

/// The number of the newest write of each screenshot's masks that was made. A write holds it
/// while it writes, so an older one, late, is dropped and never puts older masks back.
type Gate = Arc<Mutex<BTreeMap<String, u64>>>;

fn write_masks(
    gate: &Gate,
    store: &WorkspaceStore,
    id: &str,
    masks: &[MaskRect],
    seq: u64,
) -> Result<(), String> {
    let mut made = gate.lock().unwrap_or_else(PoisonError::into_inner);
    if made.get(id).is_some_and(|&newer| newer > seq) {
        return Ok(());
    }
    store
        .set_attachment_masks(id, masks)
        .map_err(|e| e.to_string())?;
    made.insert(id.to_string(), seq);
    Ok(())
}

impl Saves {
    fn change(&mut self, id: &str, masks: &[MaskRect]) {
        self.edited.insert(id.to_string(), masks.to_vec());
        self.queued.insert(id.to_string());
    }

    /// What to store now, unless a save is on its way: one at a time, so the last change of a
    /// screenshot is the one that stays.
    fn next(&mut self) -> Option<(String, Vec<MaskRect>)> {
        if self.storing.is_some() {
            return None;
        }
        let id = self.queued.pop_first()?;
        let masks = self.edited.get(&id)?.clone();
        self.storing = Some(id.clone());
        Some((id, masks))
    }

    /// Every change the store may not hold yet, for a write that cannot wait its turn.
    fn unstored(&mut self) -> Vec<(String, Vec<MaskRect>)> {
        let mut ids = std::mem::take(&mut self.queued);
        ids.extend(self.storing.clone());
        ids.into_iter()
            .filter_map(|id| self.edited.get(&id).map(|masks| (id, masks.clone())))
            .collect()
    }

    fn forget(&mut self, id: &str) {
        self.edited.remove(id);
        self.queued.remove(id);
    }

    /// Whether the store does not yet hold the masks of `id`.
    fn pending(&self, id: &str) -> bool {
        self.queued.contains(id) || self.storing.as_deref() == Some(id)
    }

    fn masks<'a>(&'a self, shot: &'a FindingAttachment) -> &'a [MaskRect] {
        self.edited.get(&shot.id).unwrap_or(&shot.masks)
    }
}

/// The editor of one screenshot.
#[derive(Default)]
pub(super) struct State {
    /// The screenshot being edited.
    open: Option<String>,
    /// Its masks as edited; stored after each change.
    masks: Vec<MaskRect>,
    /// The masks before the last change, which Undo puts back.
    before: Option<Vec<MaskRect>>,
    /// The mask the keyboard and Delete act on.
    chosen: Option<usize>,
    caption: String,
    alt_text: String,
    preview: Option<Preview>,
    /// The screenshot and masks whose picture is being made.
    loading: Option<(String, Vec<MaskRect>)>,
    /// The mask being drawn, or where the one being moved started.
    drag: Option<Drag>,
    saves: Saves,
    /// The picture is shown at its own size and scrolls, not fitted.
    actual: bool,
    attaching: bool,
    /// The screenshot the remove dialog asks about.
    removing: Option<(String, String)>,
}

#[derive(Clone, Copy, Debug)]
enum Drag {
    /// A new mask, between two image points.
    Draw((u32, u32), (u32, u32)),
    /// The chosen mask as it was when taken hold of.
    Move(MaskRect),
}

impl State {
    fn close(&mut self) {
        *self = State {
            saves: std::mem::take(&mut self.saves),
            actual: self.actual,
            attaching: self.attaching,
            ..State::default()
        };
    }

    /// Edit `shot`, or close its editor when it is open.
    fn toggle(&mut self, shot: &FindingAttachment) {
        let close = self.open.as_deref() == Some(&shot.id);
        self.close();
        if !close {
            self.open = Some(shot.id.clone());
            self.masks = self.saves.masks(shot).to_vec();
            self.caption.clone_from(&shot.caption);
            self.alt_text.clone_from(&shot.alt_text);
        }
    }
}

impl Host {
    /// Attach the file at `path`, picked by the person, to the finding `finding_id`.
    pub(super) fn findings_attach_screenshot(
        &self,
        finding_id: String,
        path: PathBuf,
    ) -> impl Future<Output = Result<FindingAttachment, String>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let bytes = policy::read_picked_file(&path, MAX_ATTACHMENT_BYTES as u64)
                    .map_err(|e| e.to_string())?;
                let file_name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default();
                store
                    .add_finding_attachment(
                        NewAttachment {
                            finding_id: &finding_id,
                            file_name,
                            bytes: &bytes,
                        },
                        &blobs,
                        &ScreenshotSanitizer,
                        now_ms(),
                    )
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// The PNG an export of the screenshot `id` holds.
    pub(super) fn findings_screenshot_preview(
        &self,
        id: String,
    ) -> impl Future<Output = Result<Vec<u8>, String>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let shot = store
                    .finding_attachment(&id)
                    .and_then(|a| a.sanitized(&blobs, &ScreenshotSanitizer))
                    .map_err(|e| e.to_string())?;
                Ok(shot.image.bytes().to_vec())
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    pub(super) fn findings_set_masks(
        &self,
        id: String,
        masks: Vec<MaskRect>,
        gate: Gate,
        seq: u64,
    ) -> impl Future<Output = Result<(), String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || write_masks(&gate, &store, &id, &masks, seq))
                .await
                .map_err(|e| e.to_string())?
        }
    }

    pub(super) fn findings_set_screenshot_text(
        &self,
        id: String,
        caption: String,
        alt_text: String,
    ) -> impl Future<Output = Result<(), String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                store
                    .set_attachment_text(&id, &caption, &alt_text)
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    pub(super) fn findings_remove_screenshot(
        &self,
        id: String,
    ) -> impl Future<Output = Result<(), String>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                // A file that could not be deleted now stays queued for the next clean-up.
                store
                    .remove_finding_attachment(&id, &blobs)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }
}

fn choose(act: &mut Act, finding_id: &str, title: &str) {
    act.open_panel(
        format!("{ATTACH_TAG}{finding_id}"),
        weft::OpenOptions::new().title(title),
    );
}

/// The file the open panel chose is attached; no file (cancelled) changes nothing.
pub fn on_file_choice(app: &mut App, choice: &FileChoice) {
    let Some(finding_id) = choice.tag.strip_prefix(ATTACH_TAG) else {
        return;
    };
    if let Some(path) = choice.paths.first() {
        attach(app, finding_id.to_string(), path.clone());
    }
}

fn attach(app: &mut App, finding_id: String, path: PathBuf) {
    let Some(host) = app.host.clone() else { return };
    if app.findings.shots.attaching {
        app.toast(Tone::Warning, app.text("findings.shots.busy"));
        return;
    }
    app.findings.shots.attaching = true;
    app.spawn(
        host.findings_attach_screenshot(finding_id, path),
        |app, _, result| {
            app.findings.shots.attaching = false;
            match result {
                Ok(shot) => {
                    app.findings.shots.close();
                    app.findings.shots.toggle(&shot);
                    app.toast(
                        Tone::Success,
                        app.format("findings.shots.attached", &[("name", &shot.file_name)]),
                    );
                    reload(app);
                    load_preview(app);
                }
                Err(e) => app.toast(
                    Tone::Danger,
                    app.format("findings.shots.attach_failed", &[("error", &e)]),
                ),
            }
        },
    );
}

/// Make the picture of the open screenshot, unless the one held or being made is it.
fn load_preview(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let shots = &mut app.findings.shots;
    let Some(id) = shots.open.clone() else { return };
    // The store is read, so the picture waits until the masks shown are in it.
    if shots.saves.pending(&id) {
        return;
    }
    let want = (id, shots.masks.clone());
    let held = shots
        .preview
        .as_ref()
        .is_some_and(|p| p.id == want.0 && p.masks == want.1);
    if held || shots.loading.as_ref() == Some(&want) {
        return;
    }
    shots.loading = Some(want.clone());
    app.spawn(
        host.findings_screenshot_preview(want.0.clone()),
        move |app, _, result| {
            let shots = &mut app.findings.shots;
            if shots.loading.as_ref() != Some(&want) {
                return;
            }
            shots.loading = None;
            shots.preview = Some(Preview {
                id: want.0,
                masks: want.1,
                picture: result.map(Picture::from_bytes),
            });
        },
    );
}

/// The masks were changed from `before`: store them, then show the picture they make.
fn changed(app: &mut App, before: Vec<MaskRect>) {
    let shots = &mut app.findings.shots;
    let Some(id) = &shots.open else { return };
    shots.before = Some(before);
    shots.saves.change(id, &shots.masks);
    store_masks(app);
}

fn undo(app: &mut App) {
    let shots = &mut app.findings.shots;
    let Some(masks) = shots.before.take() else {
        return;
    };
    shots.masks = masks;
    shots.chosen = None;
    let Some(id) = &shots.open else { return };
    shots.saves.change(id, &shots.masks);
    store_masks(app);
}

fn store_masks(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let saves = &mut app.findings.shots.saves;
    let Some((id, masks)) = saves.next() else {
        return;
    };
    saves.seq += 1;
    let (gate, seq) = (Arc::clone(&saves.gate), saves.seq);
    app.spawn(
        host.findings_set_masks(id.clone(), masks, gate, seq),
        move |app, _, result| {
            let shots = &mut app.findings.shots;
            shots.saves.storing = None;
            match result {
                Ok(()) => {
                    reload(app);
                    load_preview(app);
                    super::export::changed(app);
                }
                Err(e) => {
                    // What is stored is shown again.
                    shots.saves.forget(&id);
                    if shots.open.as_ref() == Some(&id) {
                        shots.close();
                    }
                    app.toast(
                        Tone::Danger,
                        app.format("findings.shots.mask_failed", &[("error", &e)]),
                    );
                }
            }
            store_masks(app);
        },
    );
}

/// Store the mask changes still waiting, before the app exits or leaves the workspace.
pub fn flush_pending(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let saves = &mut app.findings.shots.saves;
    let gate = Arc::clone(&saves.gate);
    for (id, masks) in saves.unstored() {
        let saves = &mut app.findings.shots.saves;
        saves.seq += 1;
        if let Err(e) = write_masks(&gate, &host.store, &id, &masks, saves.seq) {
            app.toast(
                Tone::Danger,
                app.format("findings.shots.mask_failed", &[("error", &e)]),
            );
        }
    }
}

fn save_text(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let shots = &app.findings.shots;
    let Some(id) = shots.open.clone() else { return };
    app.spawn(
        host.findings_set_screenshot_text(id, shots.caption.clone(), shots.alt_text.clone()),
        |app, _, result| match result {
            Ok(()) => {
                app.toast(Tone::Success, app.text("findings.shots.text_saved"));
                reload(app);
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("findings.shots.not_saved", &[("error", &e)]),
            ),
        },
    );
}

fn delete_mask(app: &mut App) {
    let shots = &mut app.findings.shots;
    if let Some(i) = shots.chosen.take()
        && i < shots.masks.len()
    {
        let before = shots.masks.clone();
        shots.masks.remove(i);
        changed(app, before);
    }
}

/// A mask a third of the picture, in its middle, to be moved and sized with the keyboard.
fn add_mask(app: &mut App, width: u32, height: u32) {
    let shots = &mut app.findings.shots;
    let (w, h) = ((width / 3).max(1), (height / 3).max(1));
    let before = shots.masks.clone();
    shots.masks.push(MaskRect {
        x: (width - w) / 2,
        y: (height - h) / 2,
        width: w,
        height: h,
    });
    shots.chosen = Some(shots.masks.len() - 1);
    changed(app, before);
}

/// `mask` moved by `(dx, dy)` image px, kept inside the image.
fn moved(mask: MaskRect, dx: i64, dy: i64, width: u32, height: u32) -> MaskRect {
    let shift = |at: u32, by: i64, room: u32| {
        u32::try_from((i64::from(at) + by).clamp(0, i64::from(room))).unwrap_or(0)
    };
    MaskRect {
        x: shift(mask.x, dx, width - mask.width),
        y: shift(mask.y, dy, height - mask.height),
        ..mask
    }
}

/// `mask` grown by `(dw, dh)` image px from its lower right corner, kept inside the image.
fn sized(mask: MaskRect, dw: i64, dh: i64, width: u32, height: u32) -> MaskRect {
    let grow = |len: u32, by: i64, room: u32| {
        u32::try_from((i64::from(len) + by).clamp(1, i64::from(room))).unwrap_or(1)
    };
    MaskRect {
        width: grow(mask.width, dw, width - mask.x),
        height: grow(mask.height, dh, height - mask.y),
        ..mask
    }
}

/// The mask between two image points, when it has any area.
fn between(a: (u32, u32), b: (u32, u32)) -> Option<MaskRect> {
    let mask = MaskRect {
        x: a.0.min(b.0),
        y: a.1.min(b.1),
        width: a.0.abs_diff(b.0),
        height: a.1.abs_diff(b.1),
    };
    (mask.width > 0 && mask.height > 0).then_some(mask)
}

/// Arrows move mask `i`, with Option they size it; Shift makes the step coarse; Delete removes.
fn on_mask_key(app: &mut App, ev: &KeyEvent, i: usize, width: u32, height: u32) -> bool {
    if ev.mods.cmd || ev.mods.ctrl {
        return false;
    }
    let step = if ev.mods.shift { COARSE_STEP } else { 1 };
    let (dx, dy) = match ev.key.as_str() {
        "ArrowLeft" => (-step, 0),
        "ArrowRight" => (step, 0),
        "ArrowUp" => (0, -step),
        "ArrowDown" => (0, step),
        "Delete" | "Backspace" => {
            app.findings.shots.chosen = Some(i);
            delete_mask(app);
            return true;
        }
        _ => return false,
    };
    let shots = &mut app.findings.shots;
    let Some(mask) = shots.masks.get_mut(i) else {
        return false;
    };
    shots.chosen = Some(i);
    let next = if ev.mods.alt {
        sized(*mask, dx, dy, width, height)
    } else {
        moved(*mask, dx, dy, width, height)
    };
    if next != *mask {
        let before = shots.masks.clone();
        shots.masks[i] = next;
        changed(app, before);
    }
    true
}

/// An image pixel's edge for a point `at` screen px along a side `len` image px long.
fn to_image(at: f32, scale: f32, len: u32) -> u32 {
    // Clamped to the image first; sides are far below f32's exact range.
    (at / scale).round().clamp(0.0, len as f32) as u32
}

/// The picture with its masks over it, `scale` screen px to an image px.
fn canvas(
    cx: &Cx,
    state: &State,
    shot: &FindingAttachment,
    picture: &Picture,
    scale: f32,
) -> El<App> {
    let t = cx.theme();
    let (width, height) = (shot.width, shot.height);
    let (w, h) = (width as f32 * scale, height as f32 * scale);
    let at = move |mask: MaskRect| {
        el().absolute()
            .left(mask.x as f32 * scale)
            .top(mask.y as f32 * scale)
            .size(mask.width as f32 * scale, mask.height as f32 * scale)
    };
    let mut canvas = el()
        .key("findings-shot-canvas")
        .size(w, h)
        .shrink(0.0)
        .cursor(Cursor::Crosshair)
        .role(Role::Group)
        .label(cx.text("findings.shots.as_exported"))
        .on_drag_with(move |app: &mut App, _, ev: DragEvent| {
            let shots = &mut app.findings.shots;
            let here = (
                to_image(ev.at.x, scale, width),
                to_image(ev.at.y, scale, height),
            );
            match ev.phase {
                DragPhase::Start => {
                    shots.chosen = None;
                    shots.drag = Some(Drag::Draw(here, here));
                }
                DragPhase::Move => {
                    if let Some(Drag::Draw(_, to)) = &mut shots.drag {
                        *to = here;
                    }
                }
                DragPhase::End => {
                    if let Some(Drag::Draw(from, _)) = shots.drag.take()
                        && ev.dx.abs().max(ev.dy.abs()) >= MIN_DRAG
                        && let Some(mask) = between(from, here)
                    {
                        let before = shots.masks.clone();
                        shots.masks.push(mask);
                        shots.chosen = Some(shots.masks.len() - 1);
                        changed(app, before);
                    }
                }
            }
        })
        .child(
            weft::image(picture)
                .size(w, h)
                .label(if state.alt_text.is_empty() {
                    shot.file_name.clone()
                } else {
                    state.alt_text.clone()
                }),
        );
    for (i, &mask) in state.masks.iter().enumerate() {
        let chosen = state.chosen == Some(i);
        canvas = canvas.child(
            at(mask)
                .key(format!("findings-shot-mask-{i}"))
                // An area of the picture, not a control of a row's height.
                .role(Role::Group)
                .label(cx.format(
                    "findings.shots.mask_label",
                    &[
                        ("n", &(i + 1)),
                        ("total", &state.masks.len()),
                        ("width", &mask.width),
                        ("height", &mask.height),
                        ("x", &mask.x),
                        ("y", &mask.y),
                    ],
                ))
                .focusable()
                .focus_ring(t.colors.focus_ring)
                .border(if chosen { 2.0 } else { 1.0 }, t.colors.accent)
                .cursor(Cursor::Grab)
                .on_press(move |app: &mut App| app.findings.shots.chosen = Some(i))
                .on_drag_with(move |app: &mut App, _, ev: DragEvent| {
                    let shots = &mut app.findings.shots;
                    match ev.phase {
                        DragPhase::Start => {
                            shots.chosen = Some(i);
                            shots.drag = shots.masks.get(i).copied().map(Drag::Move);
                        }
                        DragPhase::Move | DragPhase::End => {
                            let Some(Drag::Move(from)) = shots.drag else {
                                return;
                            };
                            let by = |d: f32| (d / scale).round() as i64;
                            if let Some(mask) = shots.masks.get_mut(i) {
                                *mask = moved(from, by(ev.dx), by(ev.dy), width, height);
                            }
                            if ev.phase == DragPhase::End {
                                shots.drag = None;
                                if shots.masks.get(i) != Some(&from) {
                                    let mut before = shots.masks.clone();
                                    if let Some(mask) = before.get_mut(i) {
                                        *mask = from;
                                    }
                                    changed(app, before);
                                }
                            }
                        }
                    }
                })
                .on_key(move |app: &mut App, ev| on_mask_key(app, ev, i, width, height)),
        );
    }
    if let Some(Drag::Draw(a, b)) = state.drag
        && let Some(mask) = between(a, b)
    {
        canvas = canvas.child(at(mask).border(1.0, t.colors.accent));
    }
    canvas
}

/// The open screenshot: its picture, what acts on its masks, and its words.
fn editor(app: &App, cx: &Cx, shot: &FindingAttachment, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let state = &app.findings.shots;
    let avail = (width - 2.0 * tk.inset).max(80.0);
    let scale = if state.actual {
        1.0
    } else {
        (avail / shot.width as f32)
            .min(MAX_PICTURE_H / shot.height as f32)
            .min(1.0)
    };
    let shown = state.preview.as_ref().filter(|p| p.id == shot.id);
    let picture = match shown.map(|p| &p.picture) {
        Some(Ok(picture)) => {
            let canvas = canvas(cx, state, shot, picture, scale);
            if state.actual {
                el().w_full()
                    .h((shot.height as f32).min(MAX_PICTURE_H))
                    .fade_scroll(cx, "findings-shot-view", Surface::Island)
                    .child(canvas)
            } else {
                canvas
            }
        }
        Some(Err(e)) => role::body(t, e.clone())
            .key("findings-shot-error")
            .color(t.colors.danger),
        None => role::body(t, cx.text("findings.shots.reading")).color(t.colors.text_muted),
    };
    let (w, h) = (shot.width, shot.height);
    let add = ui::button(
        cx,
        "findings-shot-add-mask",
        cx.text("findings.shots.add_mask"),
        Kind::Quiet,
    )
    .on_press(move |app: &mut App, _| add_mask(app, w, h))
    .build(cx);
    let delete = ui::button(
        cx,
        "findings-shot-delete-mask",
        cx.text("findings.shots.delete_mask"),
        Kind::Quiet,
    )
    .disabled(state.chosen.is_none())
    .on_press(|app: &mut App, _| delete_mask(app))
    .build(cx);
    let words = |key: &str, label: &str, value: &str, set: fn(&mut State, String)| {
        ui::form::field(
            cx,
            &format!("{key}-field"),
            label,
            ui::field(cx, key, label, value.to_string())
                .on_change(move |app: &mut App, _, v| set(&mut app.findings.shots, v))
                .on_submit(|app: &mut App, _| save_text(app))
                .build(cx)
                .w_full(),
        )
        .w_full()
    };
    let changed = state.caption != shot.caption || state.alt_text != shot.alt_text;
    let save = ui::button(cx, "findings-shot-save", cx.text("ui.save"), Kind::Primary)
        .disabled(!changed)
        .on_press(|app: &mut App, _| save_text(app))
        .build(cx);
    let id = shot.id.clone();
    let name = shot.file_name.clone();
    let remove = ui::button(
        cx,
        "findings-shot-remove",
        cx.text("ui.remove"),
        Kind::Danger,
    )
    .on_press(move |app: &mut App, _| {
        app.findings.shots.removing = Some((id.clone(), name.clone()));
        app.findings.panel = Some(Panel::RemoveScreenshot);
    })
    .build(cx);
    let undo_btn = ui::button(
        cx,
        "findings-shot-undo",
        cx.text("findings.shots.undo"),
        Kind::Quiet,
    )
    .disabled(state.before.is_none())
    .on_press(|app: &mut App, _| undo(app))
    .build(cx);
    let zoom = ui::segmented(
        "findings-shot-zoom",
        cx.text("findings.shots.picture_size"),
        [
            cx.text("findings.shots.fit"),
            cx.text("findings.shots.actual_size"),
        ],
    )
    .selected(Some(usize::from(state.actual)))
    .on_select(|app: &mut App, _, i| app.findings.shots.actual = i == 1)
    .build(cx);
    col()
        .key("findings-shot-editor")
        .w_full()
        .gap(space::SM)
        .child(row().w_full().child(zoom))
        .child(picture)
        .child(
            wrap_row()
                .w_full()
                .gap(tk.gap)
                .child(add)
                .child(delete)
                .child(undo_btn),
        )
        .child(
            role::body(t, cx.text("findings.shots.mask_help"))
                .key("findings-shot-note")
                .color(t.colors.text_muted),
        )
        .child(words(
            "findings-shot-caption",
            cx.text("findings.shots.caption"),
            &state.caption,
            |s, v| {
                s.caption = v;
            },
        ))
        .child(words(
            "findings-shot-alt",
            cx.text("findings.field.description"),
            &state.alt_text,
            |s, v| s.alt_text = v,
        ))
        .child(wrap_row().w_full().gap(tk.gap).child(save).child(remove))
}

/// The Screenshots section of the finding's detail, `width` wide.
pub(super) fn view(app: &App, cx: &Cx, issue: &IssueRow, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let state = &app.findings.shots;
    let finding_id = issue.finding.id.clone();
    let title = cx.text("findings.shots.attach").to_string();
    let attach_btn = ui::button(cx, "findings-shot-attach", &title, Kind::Quiet)
        .icon(Builtin::Folder)
        .disabled(state.attaching)
        .on_press(move |_: &mut App, act| choose(act, &finding_id, &title))
        .build(cx);
    let mut body: Vec<El<App>> = Vec::new();
    if issue.screenshots.is_empty() {
        body.push(role::body(t, cx.text("findings.shots.none")).color(t.colors.text_muted));
    }
    for shot in &issue.screenshots {
        let open = state.open.as_deref() == Some(&shot.id);
        let toggled = shot.clone();
        let masks = if open {
            state.masks.len()
        } else {
            state.saves.masks(shot).len()
        };
        body.push(
            row()
                .key(format!("findings-shot-{}", shot.id))
                .w_full()
                .gap(tk.gap)
                .align(weft::Align::Center)
                .child(
                    role::body(t, shot.file_name.clone())
                        .tooltip(shot.file_name.clone())
                        .max_lines(1)
                        .min_w(0.0)
                        .grow(1.0),
                )
                .child(
                    role::data_muted(
                        t,
                        cx.plural("findings.count.masks", masks as f64, &[("count", &masks)]),
                    )
                    .shrink(0.0),
                )
                .child(
                    ui::button(
                        cx,
                        &format!("findings-shot-open-{}", shot.id),
                        if open {
                            cx.text("ui.close")
                        } else {
                            cx.text("ui.edit")
                        },
                        Kind::Ghost,
                    )
                    .on_press(move |app: &mut App, _| {
                        app.findings.shots.toggle(&toggled);
                        load_preview(app);
                    })
                    .build(cx),
                ),
        );
        if open {
            body.push(editor(app, cx, shot, width));
        }
    }
    let finding_id = issue.finding.id.clone();
    section(
        cx,
        "findings-sec-screenshots",
        cx.text("findings.shots.title"),
        vec![attach_btn],
        body,
    )
    .accepts_drop(|p| matches!(p, DropPayload::Files(_)).then_some(DropAction::Copy))
    .on_drop(move |app: &mut App, ev| {
        if ev.phase == DropPhase::Drop
            && let Some(path) = ev.paths.first()
        {
            attach(app, finding_id.clone(), path.clone());
        }
    })
}

/// The question Remove asks: the image file goes with it.
pub(super) fn remove_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let t = cx.theme();
    let name = app
        .findings
        .shots
        .removing
        .as_ref()
        .map_or_else(String::new, |(_, name)| name.clone());
    ui::dialog(
        "findings-shot-remove-dialog",
        cx.text("findings.shots.remove_title"),
    )
    .field(role::body(
        t,
        cx.format("findings.shots.remove_help", &[("name", &name)]),
    ))
    .danger(true)
    .primary(cx.text("ui.remove"), |app: &mut App, _| {
        let removing = app.findings.shots.removing.take();
        app.findings.panel = None;
        let (Some(host), Some((id, name))) = (app.host.clone(), removing) else {
            return;
        };
        app.findings.shots.saves.forget(&id);
        app.spawn(
            host.findings_remove_screenshot(id),
            move |app, _, result| match result {
                Ok(()) => {
                    app.findings.shots.close();
                    app.toast(
                        Tone::Success,
                        app.format("findings.shots.removed", &[("name", &name)]),
                    );
                    reload(app);
                }
                Err(e) => app.toast(
                    Tone::Danger,
                    app.format("findings.shots.remove_failed", &[("error", &e)]),
                ),
            },
        );
    })
    .on_dismiss(|app: &mut App, _| {
        app.findings.shots.removing = None;
        app.findings.panel = None;
    })
    .build(cx)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{between, changed, moved, sized};
    use crate::App;
    use crate::backend::workspace_catalog::create_workspace_dir;
    use domain::MaskRect;
    use weft::Runtime;

    const MASK: MaskRect = MaskRect {
        x: 1,
        y: 1,
        width: 4,
        height: 4,
    };

    /// Two mask changes, the second while the first is still on its way, then `leave`: what the
    /// workspace in `dir` holds for the screenshot afterwards.
    fn masks_after(leave: impl FnOnce(&mut Runtime<App>, &std::path::Path)) -> Vec<MaskRect> {
        let temp = tempfile::tempdir().unwrap();
        let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        let mut rt = Runtime::new(
            App::new(&dir, true),
            crate::view,
            (1280.0, 800.0),
            1.0,
            false,
        );
        crate::setup(&mut rt, true);
        let host = rt.state().host.clone().unwrap();
        host.store
            .upsert_finding(
                &crate::panes::findings::tests::issue("F-1", "IDOR", "high", "verified").finding,
                domain::VerdictSource::Scan,
            )
            .unwrap();
        let shot = host
            .store
            .add_finding_attachment(
                domain::NewAttachment {
                    finding_id: "F-1",
                    file_name: "s.png",
                    bytes: include_bytes!("../../../tests/fixtures/screenshot.png"),
                },
                &host.blobs,
                &::protect::screenshot::ScreenshotSanitizer,
                1,
            )
            .unwrap();
        rt.update(|app, _| {
            app.findings.shots.open = Some(shot.id.clone());
            app.findings.shots.masks = vec![MASK];
            changed(app, Vec::new());
            let second = MaskRect { x: 8, ..MASK };
            app.findings.shots.masks.push(second);
            changed(app, vec![MASK]);
        });
        leave(&mut rt, temp.path());
        drop(rt);
        drop(host);
        let host = crate::host::Host::open(&dir).unwrap();
        host.store.finding_attachment(&shot.id).unwrap().masks
    }

    #[test]
    fn a_mask_still_queued_when_the_app_quits_is_stored() {
        let masks = masks_after(|rt, _| rt.update(|app, _| app.shutdown_for_exit()));
        assert_eq!(masks, [MASK, MaskRect { x: 8, ..MASK }]);
    }

    #[test]
    fn a_mask_still_queued_when_the_workspace_is_switched_is_stored() {
        let masks = masks_after(|rt, temp| {
            let other = create_workspace_dir(&temp.join("other"), "Other").unwrap();
            rt.update(|app, act| app.switch_workspace(act, other));
        });
        assert_eq!(masks, [MASK, MaskRect { x: 8, ..MASK }]);
    }

    #[test]
    fn masks_moved_or_sized_by_keys_stay_inside_the_image() {
        let mask = MaskRect {
            x: 90,
            y: 0,
            width: 10,
            height: 10,
        };
        assert_eq!(moved(mask, 10, -10, 100, 50), mask);
        assert_eq!(
            moved(mask, -200, 100, 100, 50),
            MaskRect {
                x: 0,
                y: 40,
                ..mask
            }
        );
        assert_eq!(
            sized(mask, 10, -20, 100, 50),
            MaskRect { height: 1, ..mask }
        );
        assert_eq!(between((5, 5), (5, 9)), None);
        assert_eq!(
            between((9, 8), (1, 2)),
            Some(MaskRect {
                x: 1,
                y: 2,
                width: 8,
                height: 6
            })
        );
    }
}
