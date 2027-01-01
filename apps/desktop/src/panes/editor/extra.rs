//! The views of a message besides Pretty, Headers, Raw and Hex: the built-in ones
//! ([`proxy::viewers`]) and the workspace's view hooks, each only for a message it has
//! something to show for.
//!
//! Both are read off the UI thread, each on its own, so that no script holds up a built-in
//! view. A [`Slot`] in the pair's state holds what the last reads made; until the next land
//! their tabs stay, so that a chosen view does not blink to Pretty between two messages that
//! both have it.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use domain::WorkspaceStore;
use proxy::viewers::{self, Head, Note, Stop, View};
use weft::Strings;

use super::pair::{State, Which};
use super::view::{DetailView, SideView};
use crate::App;
use crate::panes::repeater::wire::body_text_unedited;

/// Characters of a view's name on its tab at most: a hook's name can be any length.
const NAME_CHARS: usize = 18;

/// One view a message has, laid out.
pub struct Extra {
    pub id: String,
    pub label: String,
    pub view: Arc<DetailView>,
    /// Its own number: a view laid out again is drawn again.
    pub serial: u64,
}

/// What one of the two reads made.
#[derive(Default)]
struct Part {
    /// The message, and for hooks the hooks, it was made of.
    of: (u64, u64),
    /// A read is under way.
    reading: bool,
    views: Vec<Arc<Extra>>,
}

#[derive(Default)]
pub struct Slot {
    /// The message the half shows now; 0 when it shows none.
    message: u64,
    native: Part,
    hooks: Part,
    /// The last held text seen, the bytes its sender keeps, and their number: comparing costs
    /// far less than hashing a large body every frame, and the readers share these copies.
    text: Arc<str>,
    held: Option<(Arc<str>, Arc<[u8]>)>,
    text_rev: u64,
}

impl Slot {
    /// The view `id` as last read, and whether it is of the message shown now.
    pub(super) fn find(&self, id: &str) -> Option<(&Arc<Extra>, bool)> {
        [&self.native, &self.hooks].into_iter().find_map(|part| {
            let view = part.views.iter().find(|e| e.id == id)?;
            Some((view, part.of.0 == self.message))
        })
    }

    fn views(&self) -> Vec<Arc<Extra>> {
        self.native
            .views
            .iter()
            .chain(&self.hooks.views)
            .cloned()
            .collect()
    }
}

/// Where a half's message is.
pub enum Source<'a> {
    /// A read exchange's side, and the revision the pane counts for it.
    Read(&'a Arc<DetailView>, u64),
    /// A message held as text.
    Text {
        text: &'a str,
        /// The body the sender keeps beside the text, and the text it stands for: those bytes
        /// are the message while the text's body is still that.
        held: Option<(&'a str, &'a [u8])>,
    },
}

/// [`Source`], owned, for the threads that read it.
#[derive(Clone)]
enum Held {
    Read(Arc<DetailView>),
    Text(Arc<str>, Option<(Arc<str>, Arc<[u8]>)>),
}

type Get = fn(&mut App) -> &mut State;

/// The extra views of `which` half's message, as far as they are read. A read is started for
/// what is not of the message, or of the view hooks as they are now.
pub(super) fn of(
    app: &App,
    language: &str,
    (state, get): (&State, Get),
    which: Which,
    source: Option<Source<'_>>,
) -> Vec<Arc<Extra>> {
    let mut slot = state.slot(which).borrow_mut();
    let Some(source) = source else {
        slot.message = 0;
        return Vec::new();
    };
    let mut h = DefaultHasher::new();
    // Another language words the notes again.
    language.hash(&mut h);
    match &source {
        Source::Read(view, rev) => (0, rev, Arc::as_ptr(view) as usize).hash(&mut h),
        Source::Text { text, held } => {
            if &*slot.text != *text {
                slot.text = Arc::from(*text);
                slot.text_rev += 1;
            }
            // By content: a freed buffer's address is given to the next message's bytes.
            let kept = slot
                .held
                .as_ref()
                .map(|(shown, bytes)| (&**shown, &**bytes));
            if kept != *held {
                slot.held = held.map(|(shown, bytes)| (Arc::from(shown), Arc::from(bytes)));
                slot.text_rev += 1;
            }
            (1, slot.text_rev).hash(&mut h);
        }
    }
    // 0 is no message.
    slot.message = h.finish().max(1);

    let native = (slot.message, 0);
    let hooks = (slot.message, app.view_hooks_rev);
    let due = |part: &Part, want| !part.reading && part.of != want;
    let due = (due(&slot.native, native), due(&slot.hooks, hooks));
    if due != (false, false)
        && let Some(host) = &app.host
    {
        let held = match source {
            Source::Read(view, _) => Held::Read(Arc::clone(view)),
            Source::Text { .. } => Held::Text(Arc::clone(&slot.text), slot.held.clone()),
        };
        if due.0 {
            slot.native.reading = true;
            let (held, words) = (held.clone(), crate::i18n::words());
            spawn(
                app,
                get,
                which,
                native,
                |slot| &mut slot.native,
                move || native_views(&held, which, &words),
            );
        }
        if due.1 {
            slot.hooks.reading = true;
            let (store, words) = (host.store.clone(), crate::i18n::words());
            spawn(
                app,
                get,
                which,
                hooks,
                |slot| &mut slot.hooks,
                move || hook_views(&held, which, &store, &words),
            );
        }
    }
    slot.views()
}

fn spawn(
    app: &App,
    get: Get,
    which: Which,
    of: (u64, u64),
    part: fn(&mut Slot) -> &mut Part,
    read: impl FnOnce() -> Vec<Arc<Extra>> + Send + 'static,
) {
    app.spawn(
        async move { tokio::task::spawn_blocking(read).await.unwrap_or_default() },
        move |app, _, views| {
            *part(&mut get(app).slot(which).borrow_mut()) = Part {
                of,
                reading: false,
                views,
            };
        },
    );
}

/// The workspace's view hooks may have changed, here, in Settings or in another process:
/// when they have, the messages shown are read by them again.
pub fn hooks_changed(app: &mut App) {
    let Some(host) = &app.host else { return };
    let store = host.store.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                // What may not run reads as off.
                let hooks = store.list_luau_hooks().ok()?;
                let mut h = DefaultHasher::new();
                for hook in hooks.iter().filter(|h| h.enabled && h.phase == "view") {
                    (&hook.id, &hook.name, &hook.script, hook.version).hash(&mut h);
                }
                Some(h.finish())
            })
            .await
            .ok()
            .flatten()
        },
        |app, _, mark| {
            if let Some(mark) = mark {
                app.view_hooks_rev = mark;
            }
        },
    );
}

/// The note a holder of a binary body puts where the body would be.
pub fn is_binary_placeholder(body: &str) -> bool {
    body.trim()
        .strip_prefix("[Binary body, ")
        .and_then(|rest| rest.strip_suffix(" bytes]"))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// A message's head and body bytes.
struct Message<'a> {
    head: Head,
    body: viewers::Plain<'a>,
    /// Bytes that are not text were lost on the way here.
    lossy: bool,
}

/// `None` when the bytes are not to be had: a binary body's note is not the body.
fn message(held: &Held, which: Which) -> Option<Message<'_>> {
    let (head, body, lossy) = match held {
        Held::Read(view) => {
            let side = match which {
                Which::Request => &view.request,
                Which::Response => &view.response,
            };
            let mut head = Head::parse(&side.start_line);
            for (name, value) in &side.headers {
                head.headers.push(name.as_str(), value.as_str());
            }
            (head, side.body.as_slice(), false)
        }
        Held::Text(text, kept) => {
            let (head, body) = split(text);
            let head = Head::parse(head);
            match kept {
                Some((shown, bytes)) if body_text_unedited(body, shown) => (head, &**bytes, false),
                _ if is_binary_placeholder(body) => return None,
                _ => (
                    head,
                    body.as_bytes(),
                    body.contains(char::REPLACEMENT_CHARACTER),
                ),
            }
        }
    };
    let body = viewers::plain_body(&head.headers, body);
    Some(Message { head, body, lossy })
}

fn native_views(held: &Held, which: Which, words: &Strings) -> Vec<Arc<Extra>> {
    let Some(message) = message(held, which) else {
        return Vec::new();
    };
    viewers::views(&message.head, &message.body)
        .into_iter()
        .map(|view| {
            let id = view.kind.name().to_string();
            let lines = native_lines(view, message.lossy, words);
            extra(id.clone(), &id, lines, which)
        })
        .collect()
}

fn hook_views(
    held: &Held,
    which: Which,
    store: &WorkspaceStore,
    words: &Strings,
) -> Vec<Arc<Extra>> {
    let Some(message) = message(held, which) else {
        return Vec::new();
    };
    let hooks = match plugins::view_hooks(store, &message.head, &message.body) {
        Ok(hooks) => hooks,
        Err(e) => {
            eprintln!("penta: view hooks not read: {e}");
            return Vec::new();
        }
    };
    hooks
        .into_iter()
        .map(|hook| {
            let text = hook
                .text
                .unwrap_or_else(|why| words.format("editor.view.script_failed", &[("why", &why)]));
            let lines = message
                .lossy
                .then(|| words.get("editor.view.lossy").to_string())
                .into_iter()
                .chain(text.lines().map(printable))
                .collect();
            extra(format!("hook:{}", hook.id), &hook.name, lines, which)
        })
        .collect()
}

/// A message held as text, at the blank line after its head.
fn split(text: &str) -> (&str, &str) {
    let lf = text.find("\n\n").map(|at| (at, 2));
    let crlf = text.find("\r\n\r\n").map(|at| (at, 4));
    match [lf, crlf].into_iter().flatten().min() {
        Some((at, gap)) => (&text[..at], &text[at + gap..]),
        None => (text, ""),
    }
}

/// A script's line with its control characters written out.
fn printable(line: &str) -> String {
    line.chars()
        .map(|c| match c {
            '\t' => ' ',
            c if c.is_control() => char::REPLACEMENT_CHARACTER,
            c => c,
        })
        .collect()
}

fn extra(id: String, name: &str, lines: Vec<String>, which: Which) -> Arc<Extra> {
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    let label = match name.char_indices().nth(NAME_CHARS) {
        Some((end, _)) => format!("{}…", &name[..end]),
        None => name.to_string(),
    };
    let side = SideView::of_lines(lines);
    let view = match which {
        Which::Request => DetailView {
            request: side,
            response: SideView::default(),
        },
        Which::Response => DetailView {
            request: SideView::default(),
            response: side,
        },
    };
    Arc::new(Extra {
        id,
        label,
        view: Arc::new(view),
        serial: SERIAL.fetch_add(1, Ordering::Relaxed),
    })
}

fn native_lines(view: View, lossy: bool, words: &Strings) -> Vec<String> {
    let mut lines: Vec<String> = lossy
        .then(|| words.get("editor.view.lossy").to_string())
        .into_iter()
        .chain(view.notes.iter().map(|note| say(note, words)))
        .collect();
    if !lines.is_empty() && !view.lines.is_empty() {
        lines.push(String::new());
    }
    lines.extend(view.lines);
    lines
}

fn say(note: &Note, words: &Strings) -> String {
    match note {
        Note::InputCut { read, total } => {
            words.format("editor.view.input_cut", &[("read", read), ("total", total)])
        }
        Note::UnpackedCut { read } => words.format("editor.view.unpacked_cut", &[("read", read)]),
        Note::NotUnpacked {
            coding,
            unsupported,
        } => words.format(
            if *unsupported {
                "editor.view.unsupported_coding"
            } else {
                "editor.view.broken_coding"
            },
            &[("coding", coding)],
        ),
        Note::Repeated { name } => words.format("editor.view.repeated", &[("name", name)]),
        Note::BatchCut { shown, total } => words.format(
            "editor.view.batch_cut",
            &[("shown", shown), ("total", total)],
        ),
        Note::OutputCut => {
            words.format("editor.view.output_cut", &[("lines", &viewers::MAX_LINES)])
        }
        Note::Stopped { at, why } => {
            let why = words.get(match why {
                Stop::Truncated => "editor.view.why.truncated",
                Stop::BadNumber => "editor.view.why.number",
                Stop::BadTag => "editor.view.why.tag",
                Stop::TooDeep => "editor.view.why.deep",
                Stop::BadBase64 => "editor.view.why.base64",
            });
            words.format("editor.view.stopped", &[("at", at), ("why", &why)])
        }
        Note::NoSchema => words.get("editor.view.no_schema").to_string(),
        Note::BadJson { line, column } => words.format(
            "editor.view.bad_json",
            &[("line", line), ("column", column)],
        ),
        Note::Unclosed { open } => words.format("editor.view.unclosed", &[("open", open)]),
        Note::ExtraClose => words.get("editor.view.extra_close").to_string(),
        Note::NotADocument => words.get("editor.view.not_document").to_string(),
        Note::Persisted => words.get("editor.view.persisted").to_string(),
        Note::Mac { bytes, digest } => {
            words.format("editor.view.mac", &[("bytes", bytes), ("digest", digest)])
        }
        Note::NoMac => words.get("editor.view.no_mac").to_string(),
        Note::Trailing { bytes } => words.format("editor.view.trailing", &[("bytes", bytes)]),
        Note::Encrypted => words.get("editor.view.encrypted").to_string(),
        Note::DeclaredEncrypted => words.get("editor.view.declared_encrypted").to_string(),
        Note::OldViewState => words.get("editor.view.old_viewstate").to_string(),
        Note::Split { fields } => words.format("editor.view.split", &[("fields", fields)]),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::cell::RefCell;

    use domain::LuauHookRecord;
    use weft::{Cx, El, Runtime};

    use super::super::pair::{Half, Pair};
    use super::*;

    const GRAPHQL: &str = "POST /graphql HTTP/1.1\nContent-Type: application/json\n\n{\"query\":\"query Me { me { id } }\"}";
    const PLAIN: &str = "POST /plain HTTP/1.1\nContent-Type: text/plain\n\nhello";

    const BINARY: &str =
        "POST /rpc HTTP/1.1\nContent-Type: application/x-protobuf\n\n[Binary body, 3 bytes]";

    thread_local! {
        static KEPT: RefCell<bool> = const { RefCell::new(false) };
        static REQUEST: RefCell<&'static str> = const { RefCell::new(GRAPHQL) };
        static RESPONSE: RefCell<Option<Arc<DetailView>>> = const { RefCell::new(None) };
    }

    fn view(app: &App, cx: &Cx) -> El<App> {
        let response = RESPONSE.with(|r| r.borrow().clone()).unwrap();
        let mut request = Half::text(REQUEST.with(|r| *r.borrow()), |_| String::new());
        if KEPT.with(|k| *k.borrow()) {
            request = request.held_body("[Binary body, 3 bytes]", &[0x08, 0x96, 0x01]);
        }
        Pair::new("t", &app.history.pair, |s| &mut s.history.pair)
            .width(2400.0)
            .request(request)
            .response(Half::read(&response, Which::Response, 1, ""))
            .build(app, cx)
    }

    /// A response whose body is Protobuf and not UTF-8: field 1 = 150, field 2 = `ff 00`.
    fn protobuf() -> Arc<DetailView> {
        let body = [0x08, 0x96, 0x01, 0x12, 0x02, 0xff, 0x00];
        let side = SideView::new(
            "HTTP/1.1 200 OK\nContent-Type: application/x-protobuf\n\n[Binary body, 7 bytes]",
            &body,
            true,
        );
        Arc::new(DetailView {
            request: SideView::default(),
            response: SideView {
                body: Arc::new(body.to_vec()),
                ..side
            },
        })
    }

    fn hook(store: &WorkspaceStore, name: &str, script: &str, on: bool) {
        let hook = LuauHookRecord {
            id: name.to_string(),
            name: name.to_string(),
            phase: "view".to_string(),
            enabled: false,
            version: 1,
            script: script.to_string(),
            updated_at_ms: i64::from(name != "Sizes"),
        };
        plugins::save_hook(store, &hook).unwrap();
        plugins::switch_hook(store, name, on).unwrap();
    }

    fn window(width: f32) -> (tempfile::TempDir, Runtime<App>) {
        REQUEST.with(|r| *r.borrow_mut() = GRAPHQL);
        RESPONSE.with(|r| *r.borrow_mut() = Some(protobuf()));
        let temp = tempfile::tempdir().unwrap();
        let dir =
            crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
                .unwrap();
        let mut rt = Runtime::new(App::new(&dir, true), view, (width, 700.0), 1.0, false);
        crate::setup(&mut rt, true);
        (temp, rt)
    }

    fn settle(rt: &mut Runtime<App>) {
        for _ in 0..6 {
            rt.run_proxied();
            rt.advance(0.1);
            rt.frame();
        }
    }

    fn words(rt: &mut Runtime<App>) -> String {
        rt.tree().to_string()
    }

    #[test]
    fn a_message_offers_its_views_and_one_without_them_falls_back_to_pretty() {
        let (_temp, mut rt) = window(2400.0);
        settle(&mut rt);
        assert!(rt.press_key("t-request-mode:4"), "GraphQL");
        settle(&mut rt);
        assert!(words(&mut rt).contains("operation: query Me"));
        // The response's bytes reach the view as they are.
        assert!(rt.press_key("t-response-mode:4"), "Protobuf");
        settle(&mut rt);
        let shown = words(&mut rt);
        assert!(shown.contains("1: varint 150"), "{shown}");
        assert!(shown.contains("2: bytes[2] ff00"), "{shown}");
        // Find reads what is shown.
        rt.update(|app, _| {
            let view = protobuf();
            let text = app.history.pair.find_text(Which::Response, &view);
            assert!(text.contains("1: varint 150"), "{text}");
        });

        REQUEST.with(|r| *r.borrow_mut() = PLAIN);
        rt.update(|_, _| {});
        settle(&mut rt);
        assert!(rt.rect_of("t-request-mode:4").is_none(), "nothing extra");
        let shown = words(&mut rt);
        assert!(
            shown.contains("/plain") && !shown.contains("operation:"),
            "{shown}"
        );

        REQUEST.with(|r| *r.borrow_mut() = GRAPHQL);
        rt.update(|_, _| {});
        settle(&mut rt);
        assert!(
            words(&mut rt).contains("operation: query Me"),
            "chosen still"
        );
        assert!(rt.press_key("t-request-mode:2"), "Raw");
        settle(&mut rt);
        assert!(!words(&mut rt).contains("operation: query Me"));
    }

    #[test]
    fn a_view_hook_is_shown_by_its_name_and_a_failing_one_says_why() {
        let (_temp, mut rt) = window(2400.0);
        rt.update(|app, _| {
            let store = &app.host.as_ref().unwrap().store;
            hook(
                store,
                "Sizes",
                "function on_view(msg) return 'bytes ' .. #msg.body end",
                true,
            );
            hook(
                store,
                "Broken",
                "function on_view() error('no luck') end",
                true,
            );
            hook(store, "Off", "function on_view() return 'x' end", false);
            super::hooks_changed(app);
        });
        settle(&mut rt);
        // After the built-in view, the hooks in the order saved; the one off is not there.
        assert!(rt.rect_of("t-response-mode:6").is_some());
        assert!(rt.rect_of("t-response-mode:7").is_none());
        assert!(rt.press_key("t-response-mode:5"));
        settle(&mut rt);
        assert!(words(&mut rt).contains("bytes 7"), "the body's own bytes");
        assert!(rt.press_key("t-response-mode:6"));
        settle(&mut rt);
        assert!(words(&mut rt).contains("no luck"));
        // The failure hides nothing.
        assert!(rt.press_key("t-response-mode:4"));
        settle(&mut rt);
        assert!(words(&mut rt).contains("1: varint 150"));

        rt.update(|app, _| {
            let store = &app.host.as_ref().unwrap().store;
            plugins::switch_hook(store, "Sizes", false).unwrap();
            plugins::switch_hook(store, "Broken", false).unwrap();
            super::hooks_changed(app);
        });
        settle(&mut rt);
        assert!(rt.rect_of("t-response-mode:5").is_none());
    }

    #[test]
    fn a_binary_bodys_note_is_never_read_as_the_body() {
        let (_temp, mut rt) = window(2400.0);
        rt.update(|app, _| {
            let store = &app.host.as_ref().unwrap().store;
            hook(store, "Sizes", "function on_view() return 'ran' end", true);
            super::hooks_changed(app);
        });
        REQUEST.with(|r| *r.borrow_mut() = BINARY);
        rt.update(|_, _| {});
        settle(&mut rt);
        assert!(rt.rect_of("t-request-mode:4").is_none(), "no byte view");
        // With the bytes the sender keeps, they are what is read.
        KEPT.with(|k| *k.borrow_mut() = true);
        rt.update(|_, _| {});
        settle(&mut rt);
        assert!(rt.press_key("t-request-mode:4"), "Protobuf");
        settle(&mut rt);
        assert!(words(&mut rt).contains("1: varint 150"));
        KEPT.with(|k| *k.borrow_mut() = false);
    }

    #[test]
    fn while_the_next_message_is_read_find_has_nothing_of_the_last_ones() {
        let (_temp, mut rt) = window(2400.0);
        settle(&mut rt);
        assert!(rt.press_key("t-request-mode:4"));
        settle(&mut rt);
        let reading = |rt: &mut Runtime<App>, on: bool| {
            rt.update(|app, _| {
                let slot = app.history.pair.slot(Which::Request);
                slot.borrow_mut().native.reading = on;
            });
        };
        // A read under way, as for a large message: none other starts until it lands.
        reading(&mut rt, true);
        REQUEST.with(|r| {
            *r.borrow_mut() = "POST /graphql HTTP/1.1\n\n{\"query\":\"query Next { a }\"}";
        });
        rt.update(|_, _| {});
        settle(&mut rt);
        let shown = words(&mut rt);
        assert!(
            shown.contains("Reading") && !shown.contains("operation: query Me"),
            "{shown}"
        );
        rt.update(|app, _| {
            let view = protobuf();
            assert_eq!(app.history.pair.find_text(Which::Request, &view), "");
        });
        reading(&mut rt, false);
        settle(&mut rt);
        assert!(words(&mut rt).contains("operation: query Next"));
    }

    #[test]
    fn an_edited_view_hook_shows_its_new_text() {
        let (_temp, mut rt) = window(2400.0);
        let save = |rt: &mut Runtime<App>, text: &str| {
            let script = format!("function on_view() return '{text}' end");
            rt.update(|app, _| {
                let store = &app.host.as_ref().unwrap().store;
                hook(store, "Sizes", &script, true);
                super::hooks_changed(app);
            });
            settle(rt);
        };
        save(&mut rt, "first words");
        assert!(rt.press_key("t-response-mode:5"));
        settle(&mut rt);
        assert!(words(&mut rt).contains("first words"));
        save(&mut rt, "second words");
        let shown = words(&mut rt);
        assert!(
            shown.contains("second words") && !shown.contains("first words"),
            "{shown}"
        );
    }
}
