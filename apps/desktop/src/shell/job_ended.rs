//! A notification of the system when a long job ends while the person is in another app. It can
//! show on a locked screen, so it names the kind of job, how it ended and a count: no host, no
//! address and no value.

use std::cell::Cell;
use std::time::Duration;

use agent::AgentNotificationPrefs;
use weft::{Cx, NotificationPermission};

use crate::App;
use crate::host::now_ms;

/// A job that took less is not worth calling the person back.
const LONG: Duration = Duration::from_secs(30);
/// Jobs that end within this of each other share one notification.
const TOGETHER: Duration = Duration::from_secs(2);
/// The jobs a notification names one by one.
const NAMED: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Job {
    Scan,
    Crawl,
    Attack,
    Retest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    Finished,
    Incomplete,
    Stopped,
    Failed,
}

/// What a job came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Count {
    Issues(usize),
    Requests(usize),
    Paths(usize),
    Parameters(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ended {
    pub job: Job,
    pub end: End,
    pub count: Option<Count>,
}

#[derive(Debug, Default)]
pub struct State {
    /// The window has the keys, as the last frame or the loss of them told.
    in_front: Cell<bool>,
    /// What ended and is not told yet.
    ended: Vec<Ended>,
    /// The person was asked whether Penta may notify them, since it started.
    asked: Cell<bool>,
    /// The system said that Penta may not notify the person.
    refused: bool,
    /// The Dock icon has the mark of an agent that waits.
    marked: bool,
}

impl State {
    pub fn left(&self) {
        self.in_front.set(false);
    }

    pub fn in_front(&self) -> bool {
        self.in_front.get()
    }

    pub fn marked(&mut self) {
        self.marked = true;
    }

    pub fn answered(&mut self, answer: NotificationPermission) {
        self.refused = answer == NotificationPermission::Denied;
    }

    /// What is said beside the switches while the system shows none of Penta's notifications.
    pub fn refusal(&self, cx: &Cx) -> Option<String> {
        self.refused
            .then(|| cx.text("settings.notifications_refused").to_string())
    }

    #[cfg(test)]
    pub fn returned(&self) {
        self.in_front.set(true);
    }

    #[cfg(test)]
    pub fn asked(&self) -> bool {
        self.asked.get()
    }
}

/// Whether the person wants to be told of an agent now: of one that waits for them
/// (`needs_attention`), or of a turn that ended.
pub fn tells_of_agent(
    prefs: &AgentNotificationPrefs,
    needs_attention: bool,
    in_front: bool,
) -> bool {
    let wanted = if needs_attention {
        prefs.notify_needs_attention
    } else {
        prefs.notify_turn_finished
    };
    wanted && !(prefs.notify_in_background_only && in_front)
}

impl App {
    /// Called by every frame. A window that is not seen may draw none: `State::left` tells that.
    pub fn look_at_front(&self, cx: &Cx) {
        let (before, now) = (&self.shell.job_ended.in_front, cx.window().focused);
        if now && !before.replace(now) && !self.headless() {
            self.later(Duration::ZERO, |app, act| {
                if std::mem::take(&mut app.shell.job_ended.marked) {
                    act.set_badge("");
                }
                // They may have been in the system's settings.
                if app.scope.open {
                    act.notification_permission();
                }
            });
        }
        before.set(now);
    }

    /// A job that took `took` has ended: told by the system when the person is not looking. Not
    /// for one the person stopped.
    pub fn job_ended(&mut self, ended: Ended, took: Duration) {
        if self.keep_ended(ended, took) {
            // The first to come tells them all; the others then find nothing.
            self.later(TOGETHER, |app, act| {
                if let Some((title, body)) = app.take_ended()
                    && !app.headless()
                {
                    // One with the name of an earlier one would take its place.
                    act.notify(format!("penta-jobs-{}", now_ms()), title, body);
                }
            });
        }
    }

    /// Asks the person once whether Penta may notify them: the system shows nothing before they
    /// said yes. Asked as a job begins, while they are at the window.
    pub fn may_notify(&self) {
        let prefs = crate::panes::settings::agent_notification_prefs(self);
        let wanted = self.shell.appearance.notify_jobs
            || prefs.notify_turn_finished
            || prefs.notify_needs_attention;
        if wanted && !self.shell.job_ended.asked.replace(true) && !self.headless() {
            self.later(Duration::ZERO, |_, act| {
                act.request_notification_permission();
            });
        }
    }

    /// Whether `ended` is to be told, and is kept for it.
    fn keep_ended(&mut self, ended: Ended, took: Duration) -> bool {
        let tell =
            took >= LONG && self.shell.appearance.notify_jobs && !self.shell.job_ended.in_front();
        if tell {
            self.shell.job_ended.ended.push(ended);
        }
        tell
    }

    /// The title and the words for what ended; `None` when it was told, or the person is back.
    fn take_ended(&mut self) -> Option<(String, String)> {
        let ended = std::mem::take(&mut self.shell.job_ended.ended);
        if self.shell.job_ended.in_front() {
            return None;
        }
        match ended.as_slice() {
            [] => None,
            [one] => {
                let body = one.count.map_or_else(
                    || self.text("job_ended.open").to_string(),
                    |count| self.count_words(count),
                );
                Some((self.job_words(*one), body))
            }
            several => {
                let n = several.len();
                let mut lines: Vec<String> = several
                    .iter()
                    .take(NAMED)
                    .map(|one| match one.count {
                        Some(count) => {
                            format!("{} · {}", self.job_words(*one), self.count_words(count))
                        }
                        None => self.job_words(*one),
                    })
                    .collect();
                if n > NAMED {
                    let more = n - NAMED;
                    lines.push(self.plural("job_ended.more", more as f64, &[("count", &more)]));
                }
                let title = self.plural("job_ended.several", n as f64, &[("count", &n)]);
                Some((title, lines.join("\n")))
            }
        }
    }

    fn job_words(&self, ended: Ended) -> String {
        let job = self.text(match ended.job {
            Job::Scan => "job_ended.scan",
            Job::Crawl => "job_ended.crawl",
            Job::Attack => "job_ended.attack",
            Job::Retest => "job_ended.retest",
        });
        let key = match ended.end {
            End::Finished => "job_ended.finished",
            End::Incomplete => "job_ended.incomplete",
            End::Stopped => "job_ended.stopped",
            End::Failed => "job_ended.failed",
        };
        self.format(key, &[("job", &job)])
    }

    fn count_words(&self, count: Count) -> String {
        let (key, n) = match count {
            Count::Issues(n) => ("job_ended.issues", n),
            Count::Requests(n) => ("job_ended.requests", n),
            Count::Paths(n) => ("job_ended.paths", n),
            Count::Parameters(n) => ("job_ended.parameters", n),
        };
        self.plural(key, n as f64, &[("count", &n)])
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn runtime() -> (tempfile::TempDir, weft::Runtime<App>) {
        let dir = tempfile::tempdir().unwrap();
        let folder =
            crate::backend::workspace_catalog::create_workspace_dir(&dir.path().join("w"), "W")
                .unwrap();
        let app = App::new(&folder, true);
        let mut rt = weft::Runtime::new(app, crate::view, (1280.0, 800.0), 1.0, false);
        crate::setup(&mut rt, true);
        (dir, rt)
    }

    const SCAN: Ended = Ended {
        job: Job::Scan,
        end: End::Finished,
        count: Some(Count::Issues(3)),
    };

    #[test]
    fn a_long_job_is_told_once_and_only_to_a_person_who_is_elsewhere() {
        let (_dir, mut rt) = runtime();
        rt.update(|app, _| {
            app.shell.job_ended.left();
            assert!(!app.keep_ended(SCAN, LONG - Duration::from_millis(1)));
            assert!(app.keep_ended(SCAN, LONG));
            let told = app.take_ended().unwrap();
            assert_eq!(told, ("Scan finished".into(), "3 issues found".into()));
            assert_eq!(app.take_ended(), None);

            app.shell.appearance.notify_jobs = false;
            assert!(!app.keep_ended(SCAN, LONG));
            app.shell.appearance.notify_jobs = true;

            // Back at the window before it was told, and at the window when a job ends.
            assert!(app.keep_ended(SCAN, LONG));
            app.shell.job_ended.in_front.set(true);
            assert_eq!(app.take_ended(), None);
            assert!(!app.keep_ended(SCAN, LONG));
        });
    }

    #[test]
    fn jobs_that_end_together_are_one_notification() {
        let (_dir, mut rt) = runtime();
        rt.update(|app, _| {
            app.shell.job_ended.left();
            let attack = Ended {
                job: Job::Attack,
                end: End::Stopped,
                count: Some(Count::Requests(1)),
            };
            let retest = Ended {
                job: Job::Retest,
                end: End::Failed,
                count: None,
            };
            for one in [SCAN, attack, retest] {
                assert!(app.keep_ended(one, LONG));
            }
            let (title, body) = app.take_ended().unwrap();
            assert_eq!(title, "3 jobs ended");
            assert_eq!(
                body,
                "Scan finished · 3 issues found\nIntruder attack stopped · 1 request sent\n\
                 Retest failed"
            );
            for _ in 0..6 {
                app.keep_ended(retest, LONG);
            }
            let (_, body) = app.take_ended().unwrap();
            assert_eq!(body.lines().count(), NAMED + 1);
            assert!(body.ends_with("and 2 more"), "{body}");
        });
    }

    #[test]
    fn a_scan_of_a_message_and_one_run_again_ask_to_notify() {
        use crate::panes::message::Message;
        use crate::panes::scans;

        let (_dir, mut rt) = runtime();
        rt.update(|app, act| {
            let mut msg = Message::from_raw(
                "http://127.0.0.1:9/",
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n".into(),
                None,
                "Test",
            );
            // No scan starts: a passive one needs a response.
            scans::scan_message(app, act, &msg, false);
            assert!(!app.shell.job_ended.asked());
            msg.response = Some("HTTP/1.1 200 OK\r\n\r\nhi".into());
            scans::scan_message(app, act, &msg, false);
            assert!(app.shell.job_ended.asked());

            app.shell.job_ended.asked.set(false);
            let id = app.scans.tasks[0].id;
            scans::rerun_task(app, id);
            assert!(app.shell.job_ended.asked());
            // A script that started them reads scans that have ended.
            let tasks = app.host.as_ref().unwrap().list_scan_tasks();
            assert_eq!(tasks.len(), 2);
            assert!(tasks.iter().all(|t| !t.state.is_running()));
        });
    }

    #[test]
    fn an_agent_is_told_of_as_its_switches_say() {
        let prefs = AgentNotificationPrefs {
            notify_turn_finished: false,
            notify_needs_attention: true,
            notify_in_background_only: true,
        };
        assert!(!tells_of_agent(&prefs, false, false));
        assert!(tells_of_agent(&prefs, true, false));
        assert!(!tells_of_agent(&prefs, true, true));
        let always = AgentNotificationPrefs {
            notify_in_background_only: false,
            ..prefs
        };
        assert!(tells_of_agent(&always, true, true));
    }

    #[test]
    fn a_refusal_of_the_system_is_said_in_settings_until_it_is_taken_back() {
        let (_dir, mut rt) = runtime();
        for (answer, said) in [
            (NotificationPermission::Denied, true),
            (NotificationPermission::Granted, false),
        ] {
            rt.set_notification_permission(answer);
            rt.update(crate::panes::settings::open);
            rt.frame();
            assert_eq!(rt.state().shell.job_ended.refused, said, "{answer:?}");
        }
    }

    #[test]
    fn the_window_says_whether_the_person_is_there() {
        let (_dir, mut rt) = runtime();
        rt.window_focus(true);
        rt.frame();
        assert!(rt.state().shell.job_ended.in_front());
        rt.window_focus(false);
        assert!(!rt.state().shell.job_ended.in_front());
    }
}
