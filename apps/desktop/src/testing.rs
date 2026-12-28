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

/// Every element's role, key and bounds, and where every text and picture is drawn, as
/// strings: two equal scenes have nothing moved.
pub fn scene(rt: &mut Runtime<App>) -> Vec<String> {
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
