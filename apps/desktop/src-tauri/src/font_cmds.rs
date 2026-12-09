//! Installed fonts for the Terminal. WKWebView hides fonts in `~/Library/Fonts` from pages, so
//! the frontend lists fonts here and registers a chosen one from its file bytes as a web font.

use fontdb::{Database, FaceInfo, Style};
use tauri::ipc::Response;

/// Larger files are not fonts anyone sets for a terminal (CJK collections run to tens of MB).
const MAX_FONT_BYTES: usize = 32 * 1024 * 1024;

fn system_fonts() -> Database {
    let mut db = Database::new();
    db.load_system_fonts();
    db
}

fn family_name(face: &FaceInfo) -> Option<&str> {
    face.families.first().map(|(name, _)| name.as_str())
}

/// Monospaced font families installed on this machine, sorted, without hidden (`.`) system and
/// `#` template families.
#[tauri::command]
pub(crate) async fn list_terminal_fonts() -> Result<Vec<String>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let db = system_fonts();
        let mut names: Vec<String> = db
            .faces()
            .filter(|face| face.monospaced)
            .filter_map(family_name)
            .filter(|name| !name.starts_with(['.', '#']))
            .map(str::to_owned)
            .collect();
        names.sort_unstable_by_key(|name| name.to_lowercase());
        names.dedup();
        names
    })
    .await
    .map_err(|err| err.to_string())
}

/// The file bytes of `family`'s upright face nearest to regular (or bold) weight. A bold request
/// returns no bytes when the family has no face of weight 600 or more.
#[tauri::command]
pub(crate) async fn terminal_font_face(family: String, bold: bool) -> Result<Response, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let db = system_fonts();
        let target: u16 = if bold { 700 } else { 400 };
        let face = db
            .faces()
            .filter(|face| face.style == Style::Normal && face.index == 0)
            .filter(|face| family_name(face).is_some_and(|name| name.eq_ignore_ascii_case(&family)))
            .min_by_key(|face| face.weight.0.abs_diff(target))
            .ok_or_else(|| format!("\"{family}\" is not installed."))?;
        if bold && face.weight.0 < 600 {
            return Ok(Vec::new());
        }
        let bytes = db
            .with_face_data(face.id, |data, _| {
                (data.len() <= MAX_FONT_BYTES).then(|| data.to_vec())
            })
            .flatten()
            .ok_or_else(|| format!("\"{family}\" could not be read."))?;
        Ok(bytes)
    })
    .await
    .map_err(|err| err.to_string())?
    .map(Response::new)
}
