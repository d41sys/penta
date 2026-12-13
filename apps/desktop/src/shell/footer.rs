//! The status bar under the stage: the workspace path, its git branch and the memory in use, and
//! the proxy listener's state at its end.

use std::path::{Path, PathBuf};

use penta_policy::WorkspaceRoot;
use weft::{Align, Builtin, Cx, El, el, icon, row};

use crate::App;
use crate::ui::{self, Tokens, space, text};

/// A path as a person reads it: the home folder as `~`. A headless run (a script, a snapshot)
/// shows `…/` and the last name alone, since the rest names the computer and its user.
pub(super) fn shown_path(app: &App, path: &std::path::Path) -> String {
    if app.headless() {
        let name = path
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        return format!("…/{name}");
    }
    let rest = std::env::var_os("HOME").and_then(|home| {
        path.strip_prefix(home)
            .ok()
            .map(|p| p.display().to_string())
    });
    match rest {
        Some(rest) if rest.is_empty() => "~".to_string(),
        Some(rest) => format!("~/{rest}"),
        None => path.display().to_string(),
    }
}

/// The bar's height.
const BAR_H: f32 = 24.0;
/// How often the memory and the branch are read again, in seconds.
const EVERY: f32 = 5.0;
/// The path never takes more than this share of the bar.
const PATH_SHARE: f32 = 0.5;
const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

/// What the bar shows that is read from the system.
#[derive(Debug, Default)]
pub struct Status {
    /// Bytes of memory in use and in all.
    memory: Option<(u64, u64)>,
    /// The workspace's branch (or short commit when detached), and the folder it was read for.
    branch: Option<String>,
    branch_of: Option<PathBuf>,
}

/// The branch `HEAD` names: `ref: refs/heads/main` is `main`, a detached commit its first 7
/// hex digits.
fn head_branch(head: &str) -> Option<String> {
    let head = head.trim();
    if let Some(r) = head.strip_prefix("ref:") {
        let r = r.trim();
        return Some(r.strip_prefix("refs/heads/").unwrap_or(r).to_string())
            .filter(|b| !b.is_empty());
    }
    (head.len() >= 7 && head.chars().all(|c| c.is_ascii_hexdigit())).then(|| head[..7].to_string())
}

/// The branch of the git work tree at `folder`, read through the workspace root.
fn branch_of(folder: &Path) -> Option<String> {
    let root = WorkspaceRoot::open(folder).ok()?;
    head_branch(&root.read_to_string(".git/HEAD").ok()?)
}

/// Read the memory and the branch again. Headless runs read no memory, so their pictures and
/// trees stay the same from run to run.
pub fn refresh(app: &mut App) {
    let memory = !app.headless();
    let folder = app.host.as_ref().map(|h| h.folder.clone());
    let status = &mut app.shell.chrome.status;
    if memory {
        let mut sys = sysinfo::System::new();
        sys.refresh_memory();
        status.memory = Some((sys.used_memory(), sys.total_memory())).filter(|(_, all)| *all > 0);
    }
    status.branch = folder.as_deref().and_then(branch_of);
    status.branch_of = folder;
}

/// `s` cut in the middle with an ellipsis so it fits in `max_w` at `size`.
pub(super) fn fit_middle(s: &str, size: f32, max_w: f32) -> String {
    if ui::text_w(size, s) <= max_w {
        return s.to_string();
    }
    let chars: Vec<char> = s.chars().collect();
    let cut = |keep: usize| -> String {
        let head = keep / 2;
        let tail = keep - head;
        let mut out: String = chars[..head].iter().collect();
        out.push('…');
        out.extend(&chars[chars.len() - tail..]);
        out
    };
    let (mut lo, mut hi) = (0, chars.len());
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if ui::text_w(size, &cut(mid)) <= max_w {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    cut(lo)
}

fn gib(bytes: u64) -> String {
    let g = bytes as f64 / GIB;
    format!("{g:.1}")
}

/// The bar's height, 0 while it is hidden: the stage leaves this much room.
pub fn height(app: &App, _cx: &Cx) -> f32 {
    if app.shell.appearance.status_bar {
        BAR_H
    } else {
        0.0
    }
}

pub fn footer(app: &App, cx: &Cx) -> Option<El<App>> {
    if !app.shell.appearance.status_bar {
        return None;
    }
    let t = cx.theme();
    let tk = Tokens::of(t);
    let status = &app.shell.chrome.status;
    let glyph = |g: Builtin| {
        icon(g)
            .size(tk.text.caption.line)
            .color(t.colors.text_muted)
            .el()
    };
    let item = |key: &str, g: Builtin, words: El<App>| {
        row()
            .key(key)
            .shrink(0.0)
            .gap(space::XS)
            .align(Align::Center)
            .child(glyph(g))
            .child(words)
    };
    let mut bar = row()
        .key("shell-footer")
        .role(weft::Role::Status)
        .label("Status bar")
        .w_full()
        .h(BAR_H)
        .shrink(0.0)
        .pad_xy(tk.inset, 0.0)
        .gap(space::MD)
        .align(Align::Center)
        .child(
            el().absolute()
                .left(0.0)
                .right(0.0)
                .top(0.0)
                .h(1.0)
                .fill(ui::color::hairline(t)),
        );
    if !app.headless() {
        bar = bar.on_interval_with(EVERY, |s: &mut App, _| refresh(s));
    }
    let path = match (&app.host, &app.open_error) {
        (Some(h), _) => Some(shown_path(app, &h.folder)),
        (None, Some(_)) => Some("No workspace".to_string()),
        (None, None) => None,
    };
    if let Some(path) = path {
        let max = (cx.size().0 * PATH_SHARE).max(0.0);
        bar = bar.child(
            item(
                "shell-footer-path",
                Builtin::Folder,
                text::caption(t, fit_middle(&path, tk.text.caption.size, max))
                    .max_lines(1)
                    .tooltip(path.as_str()),
            )
            .shrink(1.0)
            .min_w(0.0),
        );
    }
    let fresh = status.branch_of.as_deref() == app.host.as_ref().map(|h| h.folder.as_path());
    if let Some(branch) = status.branch.as_deref().filter(|_| fresh) {
        bar = bar.child(item(
            "shell-footer-branch",
            Builtin::GitFork,
            text::caption(t, branch)
                .max_lines(1)
                .tooltip(format!("Git branch {branch}")),
        ));
    }
    bar = bar.child(el().grow(1.0));
    if let Some((used, all)) = status.memory {
        let words = format!("{} of {} GB", gib(used), gib(all));
        bar = bar.child(item(
            "shell-footer-memory",
            Builtin::Monitor,
            text::caption(t, words.as_str()).tooltip(format!("Memory in use: {words}")),
        ));
    }
    let (proxy, ink) = match &app.proxy_addr {
        Some(addr) => (format!("Proxy on {addr}"), t.colors.success),
        None => ("Proxy off".to_string(), t.colors.text_muted),
    };
    bar = bar.child(
        row()
            .key("shell-footer-proxy")
            .shrink(0.0)
            .gap(space::XS)
            .align(Align::Center)
            .child(
                icon(Builtin::Wifi)
                    .size(tk.text.caption.line)
                    .color(ink)
                    .el(),
            )
            .child(text::caption(t, proxy).color(ink)),
    );
    Some(bar)
}

#[cfg(test)]
mod tests {
    use super::{fit_middle, head_branch};
    use crate::ui;

    #[test]
    fn head_names_the_branch_or_the_short_commit() {
        assert_eq!(
            head_branch("ref: refs/heads/main\n").as_deref(),
            Some("main")
        );
        assert_eq!(
            head_branch("ref: refs/heads/redesign/01-shell").as_deref(),
            Some("redesign/01-shell")
        );
        assert_eq!(
            head_branch("3f2a9c1d0e4b5a6978877665544332211aabbccd\n").as_deref(),
            Some("3f2a9c1")
        );
        assert_eq!(head_branch("garbage"), None);
        assert_eq!(head_branch("ref: "), None);
    }

    #[test]
    fn a_long_path_is_cut_in_the_middle_to_fit() {
        let path = "/Users/someone/engagements/acme-shop-2026/web/workspace";
        assert_eq!(fit_middle(path, 11.0, 1000.0), path);
        let max = 160.0;
        let cut = fit_middle(path, 11.0, max);
        assert!(ui::text_w(11.0, &cut) <= max);
        assert!(cut.starts_with("/Users"));
        assert!(cut.ends_with("workspace"));
        assert!(cut.contains('…'));
    }
}
