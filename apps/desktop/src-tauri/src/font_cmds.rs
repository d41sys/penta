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

/// The face to send among one family's `(weight, italic)` faces: the italic (or upright) face
/// nearest to regular (or bold) weight. None when the family has no face of that slant, or for a
/// bold request when its nearest face is lighter than 600: the caller then draws another face
/// as it is rather than have the engine synthesize one.
fn pick_face(faces: &[(u16, bool)], bold: bool, italic: bool) -> Option<usize> {
    let target: u16 = if bold { 700 } else { 400 };
    let (index, weight) = faces
        .iter()
        .enumerate()
        .filter(|(_, (_, slanted))| *slanted == italic)
        .map(|(index, (weight, _))| (index, *weight))
        .min_by_key(|(_, weight)| weight.abs_diff(target))?;
    (!bold || weight >= 600).then_some(index)
}

/// The file bytes of `family`'s face nearest to regular (or bold) weight, upright or italic
/// (oblique counts as italic). No bytes when the family has no face of that slant, or for a
/// bold request when it has no face of weight 600 or more.
#[tauri::command]
pub(crate) async fn terminal_font_face(
    family: String,
    bold: bool,
    italic: bool,
) -> Result<Response, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let db = system_fonts();
        let faces: Vec<&FaceInfo> = db
            .faces()
            .filter(|face| face.index == 0)
            .filter(|face| family_name(face).is_some_and(|name| name.eq_ignore_ascii_case(&family)))
            .collect();
        if faces.is_empty() {
            return Err(format!("\"{family}\" is not installed."));
        }
        let kinds: Vec<(u16, bool)> = faces
            .iter()
            .map(|face| (face.weight.0, face.style != Style::Normal))
            .collect();
        let Some(face) = pick_face(&kinds, bold, italic).and_then(|index| faces.get(index)) else {
            return Ok(Vec::new());
        };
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

#[cfg(test)]
mod tests {
    use super::pick_face;

    const FAMILY: &[(u16, bool)] = &[(300, false), (400, false), (700, false), (400, true)];

    #[test]
    fn italic_picks_the_italic_face_even_for_bold() {
        assert_eq!(pick_face(FAMILY, false, true), Some(3));
        // The only italic is regular weight: bold italic gets no bytes and draws another face.
        assert_eq!(pick_face(FAMILY, true, true), None);
    }

    #[test]
    fn upright_requests_never_get_the_italic_face() {
        assert_eq!(pick_face(FAMILY, false, false), Some(1));
        assert_eq!(pick_face(FAMILY, true, false), Some(2));
    }

    #[test]
    fn a_family_without_italic_or_bold_gets_no_bytes() {
        let upright = &[(400, false), (500, false)];
        assert_eq!(pick_face(upright, false, true), None);
        assert_eq!(pick_face(upright, true, false), None);
    }
}
