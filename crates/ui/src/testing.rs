//! What the kit's tests share: a state to draw over, a headless window of one view, and a
//! scene to compare.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use weft::kit::Tone;
use weft::{Cx, El, Runtime};

use crate::theme::{Look, penta_pair};
use crate::{Parts, SplitState, UiState};

/// The state the kit's tests draw over: only what the components ask of an app.
#[derive(Default)]
pub struct Demo {
    pub overflow: Option<String>,
    pub toasts: Vec<String>,
    pub split: SplitState,
}

impl UiState for Demo {
    fn open_overflow(&self) -> Option<&str> {
        self.overflow.as_deref()
    }

    fn set_open_overflow(&mut self, key: Option<String>) {
        self.overflow = key;
    }

    fn toast(&mut self, _: Tone, words: String) {
        self.toasts.push(words);
    }
}

/// The words the app ships in English: the kit's words are keys of the app's catalogs.
pub fn english<S: 'static>(rt: &mut Runtime<S>) {
    let en = include_str!("../../../apps/desktop/locales/en.json");
    rt.set_catalogs(weft::locale::Catalogs::parse(&[("en", en)], "en").expect("en.json reads"));
}

/// A window of `view` at `size`, in the dark or light theme and the `parts` look.
pub fn window(
    view: fn(&Demo, &Cx) -> El<Demo>,
    size: (f32, f32),
    dark: bool,
    parts: Parts,
) -> Runtime<Demo> {
    let mut rt = Runtime::new(Demo::default(), view, size, 1.0, false);
    rt.set_fonts(crate::fonts());
    english(&mut rt);
    let (light, darker) = penta_pair(Look {
        parts,
        ..Look::default()
    });
    rt.set_themes(light, darker);
    rt.set_dark(dark);
    rt.advance(0.5);
    rt
}
