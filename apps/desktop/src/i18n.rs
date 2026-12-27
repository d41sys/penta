//! The words of the window: the catalogs in `locales/`, and the words a handler says where there
//! is no `Cx` (a toast, a status line).
//!
//! A view reads `cx.text("key")`. A handler has no `cx`, so it reads `app.text("key")`, from a copy
//! of the window's words that the root view refreshes whenever the window's language changes.

use std::cell::RefCell;
use std::fmt::Display;
use std::sync::LazyLock;

use weft::locale::Catalogs;
use weft::{Cx, Strings};

use crate::App;

weft::include_catalogs!();

static PARSED: LazyLock<Option<Catalogs>> = LazyLock::new(|| Catalogs::parse(CATALOGS, "en").ok());

/// The catalogs, checked by `build.rs` when the app is built.
pub fn catalogs() -> Result<&'static Catalogs, String> {
    PARSED
        .as_ref()
        .ok_or_else(|| "the message catalogs in locales/ do not read".to_string())
}

thread_local! {
    /// The window's words, as of the last view.
    static WORDS: RefCell<Strings> = RefCell::new(
        PARSED.as_ref().map_or_else(Strings::new, |c| c.strings_for::<&str>(&[])),
    );
}

/// Keeps the words a handler says the same as the window's. Run at the top of the root view.
pub fn sync(cx: &Cx) {
    WORDS.with(|words| {
        let mut words = words.borrow_mut();
        if words.language() != cx.language() {
            *words = cx.strings().clone();
        }
    });
}

/// Make this thread's window speak `language`.
#[cfg(test)]
pub(crate) fn speak(language: &str) {
    if let Some(catalogs) = PARSED.as_ref() {
        WORDS.with(|words| *words.borrow_mut() = catalogs.strings_for(&[language]));
    }
}

/// The window's words, for work that goes to another thread and words what it says there.
pub(crate) fn words() -> Strings {
    WORDS.with(|words| words.borrow().clone())
}

/// What `key` says in the window's language, for a function with neither `Cx` nor `App`. Words
/// are the window's on the UI thread only: another thread gets English.
pub fn text(key: &str) -> String {
    WORDS.with(|words| words.borrow().get(key).to_string())
}

/// What `key` says with each `{name}` filled from `args`.
pub fn format(key: &str, args: &[(&str, &dyn Display)]) -> String {
    WORDS.with(|words| words.borrow().format(key, args))
}

/// The form of `key` that `count` takes.
pub fn plural(key: &str, count: f64, args: &[(&str, &dyn Display)]) -> String {
    WORDS.with(|words| words.borrow().plural(key, count, args))
}

/// What this system calls showing a file where it is, in the window's language.
pub fn file_manager_label() -> String {
    text(match os::current_os_capabilities().file_manager_label {
        "Show in Finder" => "shell.file_manager.finder",
        "Show in Explorer" => "shell.file_manager.explorer",
        "Show in Files" => "shell.file_manager.files",
        _ => "shell.file_manager.folder",
    })
}

impl App {
    /// [`text`], from a handler.
    pub fn text(&self, key: &str) -> String {
        text(key)
    }

    /// [`format`](self::format), from a handler.
    pub fn format(&self, key: &str, args: &[(&str, &dyn Display)]) -> String {
        self::format(key, args)
    }

    /// [`plural`], from a handler.
    pub fn plural(&self, key: &str, count: f64, args: &[(&str, &dyn Display)]) -> String {
        plural(key, count, args)
    }
}
