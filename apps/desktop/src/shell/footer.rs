//! The status bar under the stage: the workspace path, its git branch and the memory in use, and
//! the proxy listener's state at its end.

use std::path::{Path, PathBuf};
use std::time::Duration;

use policy::WorkspaceRoot;
use weft::{Align, Builtin, Cursor, Cx, El, Proxy, el, icon, row};

use crate::App;
use crate::host::Host;
use ui::{self, Tokens, space, text};

/// A path as a person reads it: the home folder as `~`. A headless run (a script, a snapshot)
/// shows `…/` and the last name alone, since the rest names the computer and its user.
pub(crate) fn shown_path(app: &App, path: &std::path::Path) -> String {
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

/// The bar's height: the 14 px line of its 11 px words and 4 px each side.
const BAR_H: f32 = 22.0;
/// How often the memory and the branch are read again.
const EVERY: Duration = Duration::from_secs(10);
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

/// Bytes of memory in use and in all, as the system says now.
fn memory_now() -> Option<(u64, u64)> {
    let mut sys = sysinfo::System::new();
    sys.refresh_memory();
    Some((sys.used_memory(), sys.total_memory())).filter(|(_, all)| *all > 0)
}

impl Status {
    /// Takes what was read; whether what the bar shows changed. Memory is shown in tenths of a
    /// GiB, so the bytes in between are no change.
    fn take(
        &mut self,
        memory: Option<(u64, u64)>,
        branch: Option<String>,
        folder: Option<PathBuf>,
    ) -> bool {
        let shown = |m: Option<(u64, u64)>| m.map(|(u, a)| (gib(u), gib(a)));
        let changed = shown(self.memory) != shown(memory)
            || self.branch != branch
            || self.branch_of != folder;
        self.memory = memory;
        self.branch = branch;
        self.branch_of = folder;
        changed
    }
}

/// Read the memory and the branch now, on the calling thread: at start and when a workspace
/// opens, so the bar is right at once. Headless runs read no memory, so their pictures and trees
/// stay the same from run to run. Later reads are [`watch`]'s.
pub fn refresh(app: &mut App) {
    let memory = if app.headless() { None } else { memory_now() };
    let folder = app.host.as_ref().map(|h| h.folder.clone());
    let branch = folder.as_deref().and_then(branch_of);
    app.shell.chrome.status.take(memory, branch, folder);
}

/// Reads the memory and the branch of `host`'s workspace every [`EVERY`] on a blocking thread,
/// and tells the window when the bar would show something else: a read that changes nothing
/// runs no view. Ends with the host's runtime; what it reads for a workspace that is no longer
/// the open one (`epoch`) is dropped.
pub fn watch(host: &Host, ui: &Proxy<App>, epoch: u64) {
    super::recording::watch(host, ui, epoch);
    super::backups::watch(host, ui, epoch);
    super::elsewhere::watch(host, ui, epoch);
    let folder = host.folder.clone();
    let ui = ui.clone();
    host.runtime().spawn(async move {
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + EVERY, EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let at = folder.clone();
            let Ok((memory, branch)) =
                tokio::task::spawn_blocking(move || (memory_now(), branch_of(&at))).await
            else {
                return;
            };
            let at = folder.clone();
            ui.send(move |app: &mut App, act| {
                let here = app.host.as_ref().map(|h| h.folder.as_path());
                if app.workspace_epoch != epoch || here != Some(at.as_path()) {
                    act.view_unchanged();
                    return;
                }
                if !app.shell.chrome.status.take(memory, branch, Some(at)) {
                    act.view_unchanged();
                }
            });
        }
    });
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

/// What the bar shows even when it is switched off.
fn has_news(app: &App) -> bool {
    super::recording::has_news(app) || super::backups::has_news(app)
}

/// The bar's height, 0 while it is hidden: the stage leaves this much room.
/// The widest the last command is drawn in the bar.
const COMMAND_W: f32 = 360.0;

pub fn height(app: &App, _cx: &Cx) -> f32 {
    if app.shell.appearance.status_bar || has_news(app) {
        BAR_H
    } else {
        0.0
    }
}

pub fn footer(app: &App, cx: &Cx) -> Option<El<App>> {
    if !app.shell.appearance.status_bar && !has_news(app) {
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
        .label(cx.text("shell.footer.status_bar"))
        .w_full()
        .h(BAR_H)
        .shrink(0.0)
        .fill(t.colors.page)
        .pad_xy(tk.inset, 0.0)
        .gap(space::MD)
        .align(Align::Center);
    let path = match (&app.host, &app.open_error) {
        (Some(h), _) => Some(shown_path(app, &h.folder)),
        (None, Some(_)) => Some(cx.text("shell.footer.no_workspace").to_string()),
        (None, None) => None,
    };
    let widgets = app.shell.appearance.footer;
    let layout_prefs = &app.shell.layout_prefs;
    let fresh = status.branch_of.as_deref() == app.host.as_ref().map(|h| h.folder.as_path());
    let terminal = app
        .shell
        .active_tab()
        .filter(|tab| tab.focus.kind == crate::panes::Pane::Terminal)
        .and_then(|_| crate::panes::terminal::footer_info(app));
    let seg_enabled = |kind: super::layout_state::StatusSegmentKind| -> bool {
        layout_prefs
            .status_segments
            .iter()
            .find(|s| s.kind == kind)
            .is_some_and(|s| s.enabled)
    };
    let mut left_items: Vec<El<App>> = Vec::new();
    let mut right_items: Vec<El<App>> = Vec::new();
    // Always there, and not a segment the layout can drop: it ends everything Penta is doing.
    let stop_words = cx.text("shell.footer.stop_all");
    right_items.push(
        row()
            .key("shell-footer-stop-all")
            .role(weft::Role::Button)
            .label(stop_words)
            .shrink(0.0)
            // As tall as the bar, so it never reaches into the pane above.
            .h(BAR_H)
            .pad_xy(space::SM, 0.0)
            .gap(space::XS)
            .align(Align::Center)
            .cursor(Cursor::Pointer)
            .focusable()
            .focus_ring(t.colors.focus_ring)
            .hover_fill(ui::color::hover(t))
            .tooltip(cx.text("shell.footer.stop_all_tooltip"))
            .on_press_with(|app: &mut App, _| super::stop::stop_everything(app))
            .child(
                el().size(space::SM, space::SM)
                    .shrink(0.0)
                    .fill(t.colors.text_muted),
            )
            .child(text::caption(t, stop_words).color(t.colors.text_muted)),
    );
    right_items.extend(super::recording::item(app, cx));
    right_items.extend(super::backups::item(app, cx));
    // Not a segment the layout can drop: requests are going to targets while this shows.
    if app.host.as_ref().is_some_and(|h| h.authz.is_on()) {
        let ink = t.colors.warning;
        right_items.push(
            row()
                .key("shell-footer-authz")
                .shrink(0.0)
                .gap(space::XS)
                .align(Align::Center)
                .child(
                    icon(Builtin::Shield)
                        .size(tk.text.caption.line)
                        .color(ink)
                        .el(),
                )
                .child(text::caption(t, cx.text("shell.footer.authz_live")).color(ink))
                .child(
                    ui::chrome_button(
                        "shell-footer-authz-stop",
                        cx.text("shell.footer.stop_authz_live"),
                        Builtin::Stop,
                    )
                    .on_press(|app: &mut App, _| crate::panes::authz::stop_live(app))
                    .build(cx),
                ),
        );
    }
    for seg in &layout_prefs.status_segments {
        // The proxy's state is switched under Appearance only; the layout keeps its place.
        if !seg.enabled && seg.kind != super::layout_state::StatusSegmentKind::ProxyState {
            continue;
        }
        match seg.kind {
            super::layout_state::StatusSegmentKind::WorkspacePath => {
                if let Some(path) = path.as_ref().filter(|_| widgets.path) {
                    let max = (cx.size().0 * PATH_SHARE).max(0.0);
                    left_items.push(
                        item(
                            "shell-footer-path",
                            Builtin::Folder,
                            text::caption(t, fit_middle(path, tk.text.caption.size, max))
                                .max_lines(1)
                                .shrink(1.0)
                                .min_w(0.0)
                                .tooltip(path.as_str()),
                        )
                        .shrink(1.0)
                        .min_w(0.0)
                        .clip(),
                    );
                }
            }
            super::layout_state::StatusSegmentKind::GitBranch => {
                if let Some(branch) = status.branch.as_deref().filter(|_| fresh && widgets.branch) {
                    left_items.push(item(
                        "shell-footer-branch",
                        Builtin::GitFork,
                        text::caption(t, branch)
                            .max_lines(1)
                            .tooltip(cx.format("shell.footer.git_branch", &[("branch", &branch)])),
                    ));
                }
            }
            super::layout_state::StatusSegmentKind::SessionName => {
                let name = crate::panes::settings::active_session_label(app);
                left_items.push(item(
                    "shell-footer-session",
                    Builtin::Layers,
                    text::caption(t, name.as_str())
                        .max_lines(1)
                        .tooltip(cx.format("shell.footer.active_session", &[("name", &name)])),
                ));
            }
            super::layout_state::StatusSegmentKind::ActiveHost => {
                let host_label = crate::panes::settings::active_host_label(app);
                left_items.push(item(
                    "shell-footer-host",
                    Builtin::Monitor,
                    text::caption(t, host_label.as_str()).max_lines(1).tooltip(
                        cx.format("shell.footer.target_host", &[("host_label", &host_label)]),
                    ),
                ));
            }
            super::layout_state::StatusSegmentKind::MemoryUsage => {
                if let Some((used, all)) = status.memory.filter(|_| widgets.memory) {
                    let words = cx.format(
                        "shell.footer.of_gb",
                        &[("used", &(gib(used))), ("all", &(gib(all)))],
                    );
                    right_items.push(item(
                        "shell-footer-memory",
                        Builtin::Monitor,
                        text::caption(t, words.as_str())
                            .tooltip(cx.format("shell.footer.memory_in_use", &[("words", &words)])),
                    ));
                }
            }
            super::layout_state::StatusSegmentKind::ProxyState => {
                if widgets.proxy {
                    let (proxy, ink) = match &app.proxy_addr {
                        Some(addr) => (
                            cx.format("shell.footer.proxy_on", &[("addr", &addr)]),
                            t.colors.success,
                        ),
                        None => (
                            cx.text("shell.footer.proxy_off").to_string(),
                            t.colors.text_muted,
                        ),
                    };
                    right_items.push(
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
                }
            }
            super::layout_state::StatusSegmentKind::FrameStats => {
                let snap = app.shell.perf_monitor.summary();
                let words = cx.format(
                    "shell.footer.fps_ms",
                    &[
                        ("current_fps", &(format!("{:.0}", snap.current_fps))),
                        ("p95_frame_ms", &(format!("{:.1}", snap.p95_frame_ms))),
                    ],
                );
                right_items.push(item(
                    "shell-footer-perf",
                    Builtin::ChartLine,
                    text::caption(t, words.as_str())
                        .tooltip(cx.text("shell.footer.rolling_frame_rate_and_p95")),
                ));
            }
            super::layout_state::StatusSegmentKind::LogAlerts => {
                let (errs, warns, total) = app.shell.app_logs.counts();
                let words = if errs > 0 || warns > 0 {
                    cx.format(
                        "shell.footer.err_warn",
                        &[("errs", &errs), ("warns", &warns)],
                    )
                } else {
                    cx.format("shell.footer.logs", &[("total", &total)])
                };
                right_items.push(item(
                    "shell-footer-logs",
                    Builtin::Info,
                    text::caption(t, words.as_str())
                        .tooltip(cx.text("shell.footer.buffered_application_log_entries")),
                ));
            }
        }
    }
    let sep = |key: &str| {
        el().key(key)
            .w(1.0)
            .h(10.0)
            .shrink(0.0)
            .fill(ui::color::hairline(t))
    };
    let separated = layout_prefs.status_bar_style == super::layout_state::StatusBarStyle::Separated;
    for (idx, seg_el) in left_items.into_iter().enumerate() {
        if separated && idx > 0 {
            bar = bar.child(sep(&format!("shell-footer-sep-l-{idx}")));
        }
        bar = bar.child(seg_el);
    }
    // Following the terminal: its folder, branch and last command.
    if let Some(info) = terminal {
        if let Some(dir) = info.directory.filter(|_| {
            widgets.path && seg_enabled(super::layout_state::StatusSegmentKind::WorkspacePath)
        }) {
            bar = bar.child(
                item(
                    "shell-footer-terminal-dir",
                    Builtin::SquareTerminal,
                    text::caption(t, dir.as_str())
                        .max_lines(1)
                        .shrink(1.0)
                        .min_w(0.0)
                        .tooltip(dir.as_str()),
                )
                .shrink(1.0)
                .min_w(0.0)
                .clip(),
            );
        }
        if let Some(branch) = info.branch.filter(|_| {
            widgets.branch && seg_enabled(super::layout_state::StatusSegmentKind::GitBranch)
        }) {
            let words = if info.dirty {
                format!("{branch}*")
            } else {
                branch
            };
            bar = bar.child(item(
                "shell-footer-terminal-branch",
                Builtin::GitFork,
                text::caption(t, words.as_str())
                    .tooltip(cx.format("shell.footer.git_branch_2", &[("words", &words)])),
            ));
        }
        if let Some(cmd) = info.last_command {
            let (glyph, ink, state) = match (info.running, info.last_status) {
                (true, _) => (
                    Builtin::Play,
                    t.colors.text_muted,
                    cx.text("shell.footer.command_running").to_string(),
                ),
                (false, Some(0)) => (
                    Builtin::CircleCheck,
                    t.colors.success,
                    cx.text("shell.footer.exit_0").to_string(),
                ),
                (false, Some(n)) => (
                    Builtin::CircleX,
                    t.colors.danger,
                    cx.format("shell.footer.exit", &[("n", &n)]),
                ),
                (false, None) => (
                    Builtin::Play,
                    t.colors.text_muted,
                    cx.text("shell.footer.exited").to_string(),
                ),
            };
            bar = bar.child(
                row()
                    .key("shell-footer-terminal-command")
                    .shrink(1.0)
                    .min_w(0.0)
                    // A long line is cut: the whole of it is in the tooltip.
                    .max_w(COMMAND_W)
                    .gap(space::XS)
                    .align(Align::Center)
                    .child(icon(glyph).size(tk.text.caption.line).color(ink).el())
                    .child(
                        text::caption(t, format!("{cmd} · {state}"))
                            .max_lines(1)
                            .shrink(1.0)
                            .min_w(0.0)
                            .tooltip(format!("{cmd} ({state})")),
                    ),
            );
        }
    }
    bar = bar.child(el().grow(1.0));
    for (idx, seg_el) in right_items.into_iter().enumerate() {
        if separated && idx > 0 {
            bar = bar.child(sep(&format!("shell-footer-sep-r-{idx}")));
        }
        bar = bar.child(seg_el);
    }
    Some(bar)
}

#[cfg(test)]
mod tests {
    use super::{GIB, Status, fit_middle, head_branch};

    #[test]
    fn a_read_that_shows_the_same_words_is_no_change() {
        let gib = |g: f64| (g * GIB) as u64;
        let folder = Some(std::path::PathBuf::from("/w"));
        let mut s = Status::default();
        let first = s.take(
            Some((gib(8.01), gib(16.0))),
            Some("main".into()),
            folder.clone(),
        );
        assert!(first, "the first read shows something new");
        // Bytes in between the tenths of a GiB the bar shows.
        let same = s.take(
            Some((gib(8.03), gib(16.0))),
            Some("main".into()),
            folder.clone(),
        );
        assert!(!same);
        let more = s.take(
            Some((gib(8.2), gib(16.0))),
            Some("main".into()),
            folder.clone(),
        );
        assert!(more, "a tenth more memory is shown");
        let moved = s.take(Some((gib(8.2), gib(16.0))), Some("dev".into()), folder);
        assert!(moved, "another branch is shown");
    }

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
