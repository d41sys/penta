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

/// Every element's role, key and bounds, and where every text and picture is drawn, as
/// strings: two equal scenes have nothing moved.
pub fn scene(rt: &mut Runtime<Demo>) -> Vec<String> {
    fn walk(v: &serde_json::Value, path: &str, out: &mut Vec<String>) {
        let at = |k: &str| v.get(k).map(ToString::to_string).unwrap_or_default();
        out.push(format!(
            "{path} {} {} {}",
            at("role"),
            at("key"),
            at("bounds")
        ));
        if let Some(kids) = v.get("children").and_then(|c| c.as_array()) {
            for (i, k) in kids.iter().enumerate() {
                walk(k, &format!("{path}/{i}"), out);
            }
        }
    }
    let mut out = Vec::new();
    walk(&rt.tree(), "", &mut out);
    for c in &rt.frame().cmds {
        let d = format!("{c:?}");
        if d.starts_with("Text {") {
            out.push(d.split(" layout:").next().unwrap_or_default().to_string());
        } else if d.starts_with("Image {") {
            out.push(d.split(" radii:").next().unwrap_or_default().to_string());
        }
    }
    out
}

/// The node with `key` in the tree, as JSON.
pub fn node(rt: &mut Runtime<Demo>, key: &str) -> Option<serde_json::Value> {
    fn find(v: &serde_json::Value, key: &str) -> Option<serde_json::Value> {
        if v.get("key").and_then(|k| k.as_str()) == Some(key) {
            return Some(v.clone());
        }
        v.get("children")?
            .as_array()?
            .iter()
            .find_map(|k| find(k, key))
    }
    find(&rt.tree(), key)
}

/// Whether the frame draws a filled rectangle at exactly `rect` in `color`.
pub fn fills(rt: &mut Runtime<Demo>, rect: weft::Rect, color: weft::Color) -> bool {
    let (at, ink) = (format!("rect: {rect:?}"), format!("{color:?}"));
    rt.frame()
        .cmds
        .iter()
        .map(|c| format!("{c:?}"))
        .any(|c| c.starts_with("Rect {") && c.contains(&at) && c.contains(&ink))
}

/// Whether the frame draws any filled rectangle at exactly `rect`.
pub fn filled(rt: &mut Runtime<Demo>, rect: weft::Rect) -> bool {
    let at = format!("rect: {rect:?}");
    rt.frame()
        .cmds
        .iter()
        .map(|c| format!("{c:?}"))
        .any(|c| c.starts_with("Rect {") && c.contains(&at))
}
