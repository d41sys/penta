//! What the app's tests share: a headless window of one view over the app's state, and a
//! scene to compare.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use weft::{Cx, El, Runtime};

use crate::App;
use crate::backend::workspace_catalog::create_workspace_dir;
use crate::shell::appearance::Appearance;
use ui::Parts;

/// A window of `view` at `size`, in the dark or light theme and the `parts` look.
pub fn window(
    view: fn(&App, &Cx) -> El<App>,
    size: (f32, f32),
    dark: bool,
    parts: Parts,
) -> (tempfile::TempDir, Runtime<App>) {
    let temp = tempfile::tempdir().unwrap();
    let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
    let mut rt = Runtime::new(App::new(&dir, true), view, size, 1.0, false);
    rt.set_fonts(ui::fonts());
    if let Ok(catalogs) = crate::i18n::catalogs() {
        rt.set_catalogs(catalogs.clone());
    }
    let mut a = Appearance::default();
    a.look.parts = parts;
    let (light, darker) = a.themes();
    rt.set_themes(light, darker);
    rt.set_dark(dark);
    rt.advance(0.5);
    (temp, rt)
}

/// The node with `key` in the tree, as JSON.
pub fn node(rt: &mut Runtime<App>, key: &str) -> Option<serde_json::Value> {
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
