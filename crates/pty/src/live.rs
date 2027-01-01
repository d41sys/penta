//! Live tests: real shells in a real PTY, started with Penta's hook, in a scratch `HOME`.

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BASH32: &str = "/bin/bash";
const ZSH: &str = "/bin/zsh";

/// A gate that records what it was asked and refuses lines holding any of `refuse`.
#[derive(Clone, Default)]
struct Recorder {
    asked: Arc<Mutex<Vec<String>>>,
    refuse: Vec<&'static str>,
    /// How long `decide` takes for a line it refuses or not, per line holding `slow`.
    slow: Option<(&'static str, Duration)>,
    /// What a refusal says instead of the default.
    reason: Option<&'static str>,
}

impl Recorder {
    fn refusing(words: &[&'static str]) -> Self {
        Self {
            refuse: words.to_vec(),
            ..Self::default()
        }
    }
    fn asked(&self) -> Vec<String> {
        self.asked.lock().map(|a| a.clone()).unwrap_or_default()
    }
}

impl CommandGate for Recorder {
    fn decide(&self, command: &str) -> Verdict {
        if let Ok(mut asked) = self.asked.lock() {
            asked.push(command.to_string());
        }
        if let Some((word, wait)) = self.slow
            && command.contains(word)
        {
            std::thread::sleep(wait);
        }
        match self.refuse.iter().find(|w| command.contains(**w)) {
            Some(w) => Verdict::Refuse(
                self.reason
                    .map_or_else(|| format!("the test gate refuses {w}"), str::to_string),
            ),
            None => Verdict::Allow,
        }
    }
}

struct Term {
    session: PtySession,
    rx: PtyOutput,
    marks: Vec<Mark>,
    screen: String,
    home: PathBuf,
    app: PathBuf,
}

impl Drop for Term {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.home);
        let _ = std::fs::remove_dir_all(&self.app);
    }
}

struct Start<'a> {
    label: &'a str,
    shell: &'a str,
    files: &'a [(&'a str, &'a str)],
    gate: Option<GateHandle>,
    gate_wait: u64,
    /// Overrides the wait the hook is told (to test a hook that gives up before Penta answers).
    hook_wait: Option<u64>,
    hooked: bool,
    histfile: bool,
    native: bool,
}

impl<'a> Start<'a> {
    fn new(label: &'a str, shell: &'a str) -> Self {
        Self {
            label,
            shell,
            files: &[],
            gate: None,
            gate_wait: 5,
            hook_wait: None,
            native: false,
            hooked: true,
            histfile: true,
        }
    }
    fn gate(mut self, gate: &Recorder) -> Self {
        self.gate = Some(GateHandle::new(gate.clone()));
        self
    }
    /// Penta draws the prompt and shows the completions, as in the app.
    fn native(mut self) -> Self {
        self.native = true;
        self
    }

    fn files(mut self, files: &'a [(&'a str, &'a str)]) -> Self {
        self.files = files;
        self
    }
}

impl Term {
    async fn start(opts: Start<'_>) -> Result<Self, Box<dyn std::error::Error>> {
        let unique = format!("{}-{}-{}", opts.label, std::process::id(), nonce_counter());
        let home = std::env::temp_dir().join(format!("penta-live-home-{unique}"));
        let app = std::env::temp_dir().join(format!("penta-live-app-{unique}"));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home)?;
        std::fs::create_dir_all(&app)?;
        for (name, content) in opts.files {
            let path = home.join(name);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(path, content)?;
        }
        let mut cfg = PtyConfig::for_workspace(home.clone(), None);
        cfg.shell = Some(ShellLaunch {
            program: PathBuf::from(opts.shell),
            args: Vec::new(),
        });
        if opts.hooked {
            cfg.integration_dir = Some(install_shell_integration(&app)?);
        }
        cfg.native_prompt = opts.native;
        cfg.native_completion = opts.native;
        cfg.completion_token = opts
            .native
            .then(|| "0123456789abcdef0123456789abcdef".to_string());
        cfg.gate = opts.gate;
        cfg.gate_wait = Duration::from_secs(opts.gate_wait);
        let mut start = shell_command(&cfg);
        start.cmd.env("HOME", &home);
        // Never the developer's own startup files (plugins, themes): a ZDOTDIR of the test
        // process is not passed on, so the shell reads the scratch HOME's files only.
        start.cmd.env_remove("PENTA_USER_ZDOTDIR");
        if opts.histfile {
            start.cmd.env("HISTFILE", home.join(".test_history"));
        }
        if let Some(wait) = opts.hook_wait {
            start.cmd.env("PENTA_GATE_WAIT", wait.to_string());
        }
        let (session, rx) = PtySession::spawn_command(&cfg, EventBus::new(), start)?;
        Ok(Self {
            session,
            rx,
            marks: Vec::new(),
            screen: String::new(),
            home,
            app,
        })
    }

    fn io(&self) -> &PtyIo {
        self.session.io()
    }

    fn send(&self, bytes: &[u8]) -> TestResult {
        self.io().write_input(bytes)?;
        Ok(())
    }

    /// Reads output until `done` holds (at most 25 s).
    async fn until(&mut self, what: &str, done: impl Fn(&Term) -> bool) -> TestResult {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
        while !done(self) {
            if tokio::time::Instant::now() > deadline {
                return Err(format!(
                    "timed out waiting for {what}\nchecking: {:?}\nmarks: {:#?}\nscreen: {:?}",
                    self.io().checking(),
                    self.marks,
                    self.screen
                )
                .into());
            }
            if let Ok(Some(chunk)) =
                tokio::time::timeout(Duration::from_millis(50), self.rx.recv_marked()).await
            {
                self.screen
                    .push_str(&String::from_utf8_lossy(&chunk.screen));
                self.marks.extend(chunk.marks.into_iter().map(|m| m.mark));
            }
        }
        Ok(())
    }

    fn count(&self, f: impl Fn(&Mark) -> bool) -> usize {
        self.marks.iter().filter(|m| f(m)).count()
    }

    fn prompts(&self) -> usize {
        self.count(|m| matches!(m, Mark::PromptEnd))
    }

    /// Waits for the next prompt after the ones already seen.
    async fn next_prompt(&mut self) -> TestResult {
        let seen = self.prompts();
        self.until("a prompt", |t| {
            t.prompts() > seen && t.io().checking() == Checking::Checked
        })
        .await
    }

    /// Types a line at the prompt, Enter included, and waits for the prompt that follows.
    async fn run(&mut self, line: &str) -> TestResult {
        let seen = self.prompts();
        // Ctrl-U first: a refused line stays in zsh's buffer, and would join this one.
        self.send(format!("\x15{line}\r").as_bytes())?;
        self.until(&format!("the prompt after {line:?}"), |t| {
            t.prompts() > seen
        })
        .await
    }
}

fn nonce_counter() -> usize {
    static N: AtomicUsize = AtomicUsize::new(0);
    N.fetch_add(1, Ordering::Relaxed)
}

fn shells() -> Vec<&'static str> {
    [ZSH, BASH32]
        .into_iter()
        .filter(|s| Path::new(s).exists())
        .collect()
}

fn started_lines(t: &Term) -> Vec<String> {
    t.marks
        .iter()
        .filter_map(|m| match m {
            Mark::CommandStart { line, .. } => Some(line.clone()),
            _ => None,
        })
        .collect()
}

fn refusals(t: &Term) -> Vec<(String, String)> {
    t.marks
        .iter()
        .filter_map(|m| match m {
            Mark::CommandRefused { line, reason, .. } => Some((line.clone(), reason.clone())),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn echo_hi_gives_prompt_command_output_and_end_marks() -> TestResult {
    for shell in shells() {
        let gate = Recorder::default();
        let mut t = Term::start(Start::new("echo", shell).gate(&gate)).await?;
        t.next_prompt().await?;
        assert!(
            matches!(
                t.marks.first(),
                Some(Mark::Integration(Integration::Present { .. }))
            ),
            "{shell}: first mark is the integration: {:?}",
            t.marks
        );
        t.run("echo hi").await?;
        let kinds: Vec<&Mark> = t
            .marks
            .iter()
            .filter(|m| {
                matches!(
                    m,
                    Mark::PromptStart
                        | Mark::PromptEnd
                        | Mark::CommandStart { .. }
                        | Mark::OutputStart
                        | Mark::CommandEnd { .. }
                )
            })
            .collect();
        let shape: Vec<&str> = kinds
            .iter()
            .map(|m| match m {
                Mark::PromptStart => "A",
                Mark::PromptEnd => "B",
                Mark::CommandStart { .. } => "start",
                Mark::OutputStart => "C",
                _ => "D",
            })
            .collect();
        assert_eq!(
            shape,
            ["A", "B", "start", "C", "D", "A", "B"],
            "{shell}: {:?}",
            t.marks
        );
        assert!(
            t.marks
                .iter()
                .any(|m| matches!(m, Mark::CommandStart { line, .. } if line == "echo hi")),
            "{shell}: {:?}",
            t.marks
        );
        assert!(
            t.marks.iter().any(|m| matches!(
                m,
                Mark::CommandEnd {
                    exit: Some(0),
                    duration_ms: Some(_)
                }
            )),
            "{shell}: {:?}",
            t.marks
        );
        assert!(t.screen.contains("hi"), "{shell}: {:?}", t.screen);
        assert_eq!(gate.asked(), ["echo hi"], "{shell}");
        // The directory and the prompt's data arrive as marks too.
        assert!(
            t.marks
                .iter()
                .any(|m| matches!(m, Mark::Directory(d) if !d.is_empty())),
            "{shell}"
        );
        assert!(
            t.marks
                .iter()
                .any(|m| matches!(m, Mark::Prompt(p) if !p.cwd.is_empty())),
            "{shell}"
        );
        // None of Penta's sequences, nor the secret, reached the screen.
        assert!(
            !t.screen.contains("\x1b]6973") && !t.screen.contains("133;"),
            "{shell}: {:?}",
            t.screen
        );
        assert!(
            !t.screen.contains("PENTA-GATE"),
            "{shell}: echo of the answer: {:?}",
            t.screen
        );
    }
    Ok(())
}

#[tokio::test]
async fn the_exit_status_and_duration_of_a_command_arrive_with_its_end() -> TestResult {
    for shell in shells() {
        let mut t = Term::start(Start::new("status", shell)).await?;
        t.next_prompt().await?;
        t.run("sleep 0.3; false").await?;
        let end = t
            .marks
            .iter()
            .find_map(|m| match m {
                Mark::CommandEnd { exit, duration_ms } => Some((*exit, *duration_ms)),
                _ => None,
            })
            .ok_or("no command end")?;
        assert_eq!(end.0, Some(1), "{shell}");
        assert!(end.1.is_some_and(|ms| ms >= 250), "{shell}: {end:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_refused_command_never_runs_and_its_reason_arrives() -> TestResult {
    for shell in shells() {
        let gate = Recorder::refusing(&["touch"]);
        let mut t = Term::start(Start::new("refuse", shell).gate(&gate)).await?;
        let flag = t.home.join("flag");
        t.next_prompt().await?;
        t.run(&format!("touch {}", flag.display())).await?;
        // A later command goes through the same shell, so the shell had time to run the first.
        t.run("echo AFTER").await?;
        assert!(!flag.exists(), "{shell}: the refused command ran");
        let refused = refusals(&t);
        assert_eq!(refused.len(), 1, "{shell}: {:?}", t.marks);
        assert!(refused[0].0.starts_with("touch "), "{shell}: {refused:?}");
        assert!(
            refused[0].1.contains("refuses touch"),
            "{shell}: {refused:?}"
        );
        assert!(
            started_lines(&t) == ["echo AFTER"],
            "{shell}: {:?}",
            started_lines(&t)
        );
        // The reason is on the screen too, and the shell carried on.
        assert!(t.screen.contains("not run"), "{shell}: {:?}", t.screen);
        assert!(t.screen.contains("AFTER"), "{shell}");
        // A refused line has no output and no end mark.
        assert_eq!(t.count(|m| matches!(m, Mark::OutputStart)), 1, "{shell}");
    }
    Ok(())
}

#[tokio::test]
async fn every_command_of_a_refused_line_is_skipped_not_just_the_first() -> TestResult {
    for shell in shells() {
        let gate = Recorder::refusing(&["touch"]);
        let mut t = Term::start(Start::new("skipall", shell).gate(&gate)).await?;
        let (a, b) = (t.home.join("a"), t.home.join("b"));
        t.next_prompt().await?;
        t.run(&format!(
            "echo one > {}; touch x; echo two > {}",
            a.display(),
            b.display()
        ))
        .await?;
        t.run("echo AFTER").await?;
        assert!(
            !a.exists() && !b.exists(),
            "{shell}: part of a refused line ran"
        );
    }
    Ok(())
}

#[tokio::test]
async fn no_answer_from_penta_means_not_run() -> TestResult {
    for shell in shells() {
        // The gate takes 4 s over the line; the hook was told to wait only 1.
        let gate = Recorder {
            slow: Some(("touch", Duration::from_secs(4))),
            ..Recorder::default()
        };
        let mut start = Start::new("noanswer", shell).gate(&gate);
        start.gate_wait = 10;
        start.hook_wait = Some(1);
        let mut t = Term::start(start).await?;
        let flag = t.home.join("flag");
        t.next_prompt().await?;
        t.run(&format!("touch {}", flag.display())).await?;
        let refused = refusals(&t);
        assert_eq!(refused.len(), 1, "{shell}: {:?}", t.marks);
        assert!(
            refused[0].1.contains("did not answer"),
            "{shell}: {refused:?}"
        );
        assert!(t.screen.contains("not run"), "{shell}: {:?}", t.screen);
        // The late answer does not make the command run, and the shell works afterwards. zsh
        // takes it out of the line being edited. In bash it arrives at the prompt as typed input
        // and runs as a `:` line, and what is typed before that line is over is dropped with
        // it, so wait for its prompt.
        t.until("the late answer to be dealt with", |t| {
            let mut after = t.marks.iter().skip_while(|m| {
                !matches!(m, Mark::CommandStart { line, .. }
                    if line.starts_with(':') && line.contains("PENTA-"))
            });
            let ran = after.any(|m| matches!(m, Mark::CommandEnd { .. }))
                && after.any(|m| matches!(m, Mark::PromptEnd));
            (shell == ZSH || ran) && t.io().checking() == Checking::Checked
        })
        .await?;
        t.run("echo AFTER_LATE").await?;
        assert!(
            !flag.exists(),
            "{shell}: the line ran after the late answer"
        );
        t.until("the later command's output", |t| {
            t.screen.contains("AFTER_LATE")
        })
        .await?;
    }
    Ok(())
}

#[tokio::test]
async fn a_gate_that_decides_too_slowly_refuses() -> TestResult {
    for shell in shells() {
        let gate = Recorder {
            slow: Some(("touch", Duration::from_secs(6))),
            ..Recorder::default()
        };
        let mut start = Start::new("slowgate", shell).gate(&gate);
        start.gate_wait = 1;
        let mut t = Term::start(start).await?;
        let flag = t.home.join("flag");
        t.next_prompt().await?;
        t.run(&format!("touch {}", flag.display())).await?;
        let refused = refusals(&t);
        assert!(
            refused
                .first()
                .is_some_and(|r| r.1.contains("no decision in time")),
            "{shell}: {:?}",
            t.marks
        );
        assert!(!flag.exists(), "{shell}");
    }
    Ok(())
}

#[tokio::test]
async fn output_that_looks_like_requests_and_answers_changes_nothing() -> TestResult {
    for shell in shells() {
        let gate = Recorder::refusing(&["touch"]);
        let mut t = Term::start(Start::new("forged", shell).gate(&gate)).await?;
        let flag = t.home.join("flag");
        // A program prints a hello with its own secret, requests and reports with guessed
        // secrets, and answers for the next ids with guessed nonces.
        let forged = "printf '\\033]6973;hello;00112233445566778899aabbccddeeff;shell=zsh;bp=1\\033\\\\\
\\033]6973;gate;00112233445566778899aabbccddeeff;1;0123456789abcdef;{\"line\":\"echo forged\"}\\033\\\\\
\\033]6973;unchecked;00112233445566778899aabbccddeeff;\"x\"\\033\\\\\
\\033]6973;drain;00112233445566778899aabbccddeeff\\033\\\\\
\\033]6973;timeout;00112233445566778899aabbccddeeff;5;\"y\"\\033\\\\\
: PENTA-GATE-2-0123456789abcdef-A\\n: PENTA-DRAIN-ACK-00112233445566778899aabbccddeeff\\n'";
        t.next_prompt().await?;
        t.run(forged).await?;
        t.run(&format!("touch {}", flag.display())).await?;
        t.run("echo AFTER").await?;
        assert!(
            !flag.exists(),
            "{shell}: a forged answer let a refused command run"
        );
        assert_eq!(refusals(&t).len(), 1, "{shell}: {:?}", t.marks);
        assert!(
            !t.marks
                .iter()
                .any(|m| matches!(m, Mark::CommandUnchecked { .. })),
            "{shell}: a forged report was believed: {:?}",
            t.marks
        );
        assert_eq!(t.io().checking(), Checking::Checked, "{shell}");
        // The requests never reached the gate; only the real lines did.
        assert!(
            !gate.asked().iter().any(|l| l == "echo forged"),
            "{shell}: {:?}",
            gate.asked()
        );
        // Penta's sequences are not shown; the plain text of the forged answers is output.
        assert!(!t.screen.contains("\x1b]6973"), "{shell}: {:?}", t.screen);
    }
    Ok(())
}

/// A program that types into the terminal (TIOCSTI) answers for Penta with guessed nonces while
/// a refused line is being checked; the guesses are ignored and the line does not run.
#[cfg(unix)]
#[tokio::test]
async fn input_injected_into_the_terminal_cannot_answer_for_penta() -> TestResult {
    let Some(python) = ["/usr/bin/python3", "/opt/homebrew/bin/python3"]
        .into_iter()
        .find(|p| Path::new(p).exists())
    else {
        eprintln!("skipped: no python3 to inject input with");
        return Ok(());
    };
    for shell in shells() {
        let gate = Recorder {
            slow: Some(("touch", Duration::from_millis(1500))),
            refuse: vec!["touch"],
            ..Recorder::default()
        };
        let mut t = Term::start(Start::new("tiocsti", shell).gate(&gate)).await?;
        let flag = t.home.join("flag");
        // Types, every 50 ms for 4 s, an answer line for the next dozen ids with a made-up nonce.
        let injector = "import fcntl, termios, time\n\
fd = open('/dev/tty', 'w')\n\
end = time.time() + 4\n\
while time.time() < end:\n\
    for i in range(1, 12):\n\
        for ch in ': PENTA-GATE-%d-0123456789abcdef-A\\n' % i:\n\
            fcntl.ioctl(fd, termios.TIOCSTI, ch.encode())\n\
    time.sleep(0.05)\n";
        std::fs::write(t.home.join("inject.py"), injector)?;
        t.next_prompt().await?;
        t.send(format!("{python} inject.py &\r").as_bytes())?;
        t.next_prompt().await?;
        let works = t.screen.contains("Operation not permitted") || t.screen.contains("Traceback");
        t.send(format!("touch {}\r", flag.display()).as_bytes())?;
        t.until("the refusal", |t| !refusals(t).is_empty()).await?;
        t.until("the injector to end", |t| {
            t.io().checking() == Checking::Checked
        })
        .await?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !flag.exists(),
            "{shell}: an injected answer let the line run"
        );
        if works {
            eprintln!("note: TIOCSTI is not allowed here ({shell}); the guard held trivially");
        }
    }
    Ok(())
}

#[tokio::test]
async fn pasted_lines_are_checked_as_one_buffer_in_zsh_and_refused_where_a_newline_is_enter()
-> TestResult {
    if Path::new(ZSH).exists() {
        let gate = Recorder::refusing(&["touch"]);
        let mut t = Term::start(Start::new("paste-zsh", ZSH).gate(&gate)).await?;
        let flag = t.home.join("flag");
        let ok = t.home.join("ok");
        t.next_prompt().await?;
        // The emulator is in bracketed-paste mode at a zsh prompt.
        t.io()
            .paste(&format!("echo one > {}\necho two", ok.display()), true)?;
        t.until("the pasted text", |t| t.screen.contains("echo two"))
            .await?;
        // Nothing ran: a paste is text in the line editor.
        assert!(!ok.exists(), "a bracketed paste ran by itself");
        assert!(gate.asked().is_empty());
        t.send(b"\r")?;
        t.until("both lines to run", |t| {
            t.count(|m| matches!(m, Mark::CommandEnd { .. })) >= 1
        })
        .await?;
        assert!(ok.exists());
        assert_eq!(
            gate.asked().last().map(String::as_str),
            Some(format!("echo one > {}\necho two", ok.display()).as_str()),
            "the gate saw the whole buffer"
        );
        t.next_prompt().await?;
        // One bad line among good ones refuses all of them.
        let again = t.home.join("again");
        t.io().paste(
            &format!("echo fine > {}\ntouch {}", again.display(), flag.display()),
            true,
        )?;
        t.send(b"\r")?;
        t.until("the refusal", |t| !refusals(t).is_empty()).await?;
        t.send(b"\x15")?; // Ctrl-U clears the refused buffer
        t.run("echo AFTER").await?;
        assert!(
            !flag.exists() && !again.exists(),
            "part of a refused paste ran"
        );
    }
    if Path::new(BASH32).exists() {
        let gate = Recorder::default();
        let mut t = Term::start(Start::new("paste-bash", BASH32).gate(&gate)).await?;
        t.next_prompt().await?;
        let before = t.marks.len();
        // bash 3.2 has no bracketed paste: each newline would be an Enter.
        assert_eq!(
            t.io().paste("echo one\necho two", false),
            Err(PasteRefused::NewlinesWithoutBracketedPaste)
        );
        assert_eq!(
            t.io().paste("echo \x1b[201~ touch x", true),
            Err(PasteRefused::ControlCharacter(0x1b))
        );
        // One line (a copied command with its newline) pastes, without pressing Enter.
        t.io().paste("echo one\n", false)?;
        t.until("the pasted text to show", |t| t.screen.contains("echo one"))
            .await?;
        assert!(gate.asked().is_empty(), "a pasted line ran without Enter");
        assert_eq!(t.marks.len(), before);
        t.send(b"\r")?;
        t.until("the line to run", |t| {
            t.count(|m| matches!(m, Mark::CommandEnd { .. })) >= 1
        })
        .await?;
        assert_eq!(gate.asked(), ["echo one"]);
    }
    Ok(())
}

#[tokio::test]
async fn a_here_document_is_checked_whole_or_refused() -> TestResult {
    if Path::new(ZSH).exists() {
        let gate = Recorder::refusing(&["touch"]);
        let mut t = Term::start(Start::new("heredoc-zsh", ZSH).gate(&gate)).await?;
        let flag = t.home.join("flag");
        t.next_prompt().await?;
        // Pasted whole: the gate sees the body, and it runs.
        t.io().paste("cat <<EOF\nhello heredoc\nEOF", true)?;
        t.send(b"\r")?;
        t.until("the document", |t| {
            t.count(|m| matches!(m, Mark::CommandEnd { .. })) >= 1
        })
        .await?;
        assert!(
            t.screen.matches("hello heredoc").count() >= 2,
            "{:?}",
            t.screen
        );
        assert_eq!(
            gate.asked().last().map(String::as_str),
            Some("cat <<EOF\nhello heredoc\nEOF")
        );
        t.next_prompt().await?;
        // A body that holds a refused command does not run, though the first line is harmless.
        t.io()
            .paste(&format!("sh <<EOF\ntouch {}\nEOF", flag.display()), true)?;
        t.send(b"\r")?;
        t.until("the refusal", |t| !refusals(t).is_empty()).await?;
        assert!(!flag.exists());
    }
    for shell in shells() {
        // Typed line by line, the first line alone is an unfinished command: Penta's policy
        // cannot read it, so it is not run (and nothing is left waiting for a body).
        let mut t = Term::start(Start::new("heredoc-typed", shell)).await?;
        t.next_prompt().await?;
        if shell == ZSH {
            t.run("cat <<EOF").await?;
        } else {
            // bash reads the body first, then runs the hook with only the first line.
            let seen = t.prompts();
            t.send(b"cat <<EOF\rhello\rEOF\r")?;
            t.until("the prompt", |t| t.prompts() > seen).await?;
            assert!(
                !t.screen.contains("hello\r\n") || t.count(|m| matches!(m, Mark::OutputStart)) == 0
            );
        }
        let r = refusals(&t);
        assert_eq!(r.len(), 1, "{shell}: {:?}", t.marks);
        assert_eq!(r[0].0, "cat <<EOF", "{shell}");
        if shell != ZSH {
            assert!(r[0].1.contains("here-document"), "{shell}: {r:?}");
        }
        t.run("echo AFTER").await?;
        assert_eq!(started_lines(&t), ["echo AFTER"], "{shell}");
    }
    Ok(())
}

#[tokio::test]
async fn aliases_are_checked_as_what_they_expand_to() -> TestResult {
    for shell in shells() {
        let gate = Recorder::refusing(&["touch"]);
        let rc = "alias mk='touch'\nalias safe='echo safe'\n";
        let files: &[(&str, &str)] = &[(".zshrc", rc), (".bashrc", rc), (".bash_profile", rc)];
        let mut t = Term::start(Start::new("alias", shell).gate(&gate).files(files)).await?;
        let flag = t.home.join("flag");
        t.next_prompt().await?;
        t.run("safe one").await?;
        t.run(&format!("mk {}", flag.display())).await?;
        t.run("echo AFTER").await?;
        assert!(
            !flag.exists(),
            "{shell}: an alias got a refused command past the gate"
        );
        assert!(
            refusals(&t).iter().any(|(line, _)| line.starts_with("mk ")),
            "{shell}: {:?}",
            t.marks
        );
        // The gate was asked about the line as typed and as the shell will read it.
        assert!(
            gate.asked().iter().any(|l| l.starts_with("touch ")),
            "{shell}: {:?}",
            gate.asked()
        );
        assert!(t.screen.contains("safe one"), "{shell}");
    }
    Ok(())
}

#[tokio::test]
async fn history_expansion_is_checked_as_the_line_that_will_run() -> TestResult {
    for shell in shells() {
        let gate = Recorder::refusing(&["BAD"]);
        let mut t = Term::start(Start::new("histexp", shell).gate(&gate)).await?;
        t.next_prompt().await?;
        t.run("echo good").await?;
        // What runs is `echo BAD`, which the typed text does not show.
        t.run("!!:s/good/BAD/").await?;
        if shell == ZSH {
            // zsh shows the expansion and waits for a second Enter.
            let seen = t.prompts();
            t.send(b"\r")?;
            t.until("the prompt", |t| t.prompts() > seen).await?;
        }
        t.run("echo AFTER").await?;
        assert!(
            refusals(&t).iter().any(|(line, _)| line == "echo BAD"),
            "{shell}: {:?}",
            t.marks
        );
        assert!(
            !gate.asked().iter().any(|l| l.contains("!!")),
            "{shell}: {:?}",
            gate.asked()
        );
        assert!(
            started_lines(&t) == ["echo good", "echo AFTER"],
            "{shell}: {:?}",
            started_lines(&t)
        );
    }
    Ok(())
}

#[tokio::test]
async fn eval_and_continuation_lines_are_refused_by_the_default_gate() -> TestResult {
    for shell in shells() {
        // No gate given: Penta's policy decides.
        let mut t = Term::start(Start::new("policy", shell)).await?;
        let flag = t.home.join("flag");
        t.next_prompt().await?;
        t.run(&format!("eval \"touch {}\"", flag.display())).await?;
        let expected_refusals = if shell == ZSH {
            // zsh checks the unfinished line when Enter is pressed, and cannot read it.
            t.run("echo 'unterminated").await?;
            2
        } else {
            // bash waits for the rest of a quote; the line is checked once it is whole.
            // Cancelled with Ctrl-C, it is never run, so never asked about.
            let seen = t.prompts();
            t.send(b"echo 'unterminated\r")?;
            t.until("the continuation prompt", |t| t.screen.ends_with("> "))
                .await?;
            t.send(b"\x03")?;
            t.until("the prompt", |t| t.prompts() > seen).await?;
            1
        };
        t.run("echo fine").await?;
        assert!(!flag.exists(), "{shell}");
        assert_eq!(
            refusals(&t).len(),
            expected_refusals,
            "{shell}: {:?}",
            t.marks
        );
        assert!(
            refusals(&t)[0].1.contains("eval"),
            "{shell}: {:?}",
            refusals(&t)
        );
        assert_eq!(
            started_lines(&t),
            ["echo fine"],
            "{shell}: {:?} {:?}",
            t.marks,
            t.screen
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_nested_shell_a_repl_and_a_full_screen_program_are_reported_unchecked() -> TestResult {
    let python = Path::new("/usr/bin/python3").exists();
    if !python {
        eprintln!("the REPL leg is skipped: no /usr/bin/python3");
    }
    for shell in shells() {
        let gate = Recorder::default();
        let mut t = Term::start(Start::new("nested", shell).gate(&gate)).await?;
        t.next_prompt().await?;
        assert_eq!(t.io().checking(), Checking::Checked, "{shell}");

        let waits_for = async |t: &mut Term,
                               line: &str,
                               what: &str,
                               want: fn(&Checking) -> bool|
               -> TestResult {
            t.send(format!("{line}\r").as_bytes())?;
            t.until(&format!("{what} for {line:?}"), |t| {
                want(&t.io().checking())
            })
            .await
        };
        waits_for(&mut t, "sh", "a nested shell", |c| {
            matches!(c, Checking::Unchecked(Unchecked::NestedShell(_)))
        })
        .await?;
        // What is typed into the inner shell never reaches the gate.
        let seen = gate.asked().len();
        t.send(b"echo inner\r")?;
        t.until("inner output", |t| t.screen.contains("inner"))
            .await?;
        assert_eq!(
            gate.asked().len(),
            seen,
            "{shell}: the nested shell asked the gate"
        );
        t.send(b"exit\r")?;
        t.until("the hooked prompt back", |t| {
            t.io().checking() == Checking::Checked
        })
        .await?;

        if python {
            waits_for(&mut t, "/usr/bin/python3", "a REPL", |c| {
                matches!(c, Checking::Unchecked(Unchecked::Repl(_)))
            })
            .await?;
            t.send(b"exit()\r")?;
            t.until("the hooked prompt back", |t| {
                t.io().checking() == Checking::Checked
            })
            .await?;
        }

        waits_for(&mut t, "less /etc/hosts", "a full-screen program", |c| {
            matches!(c, Checking::Unchecked(Unchecked::FullScreen(_)))
        })
        .await?;
        t.send(b"q")?;
        t.until("the hooked prompt back", |t| {
            t.io().checking() == Checking::Checked
        })
        .await?;

        waits_for(
            &mut t,
            "sleep 30",
            "a running program",
            |c| matches!(c, Checking::Running { program: Some(p) } if p == "sleep"),
        )
        .await?;
        t.send(b"\x03")?;
        t.until("the hooked prompt back", |t| {
            t.io().checking() == Checking::Checked
        })
        .await?;
    }
    Ok(())
}

#[tokio::test]
async fn a_shell_without_the_hook_is_reported_unchecked_from_the_start() -> TestResult {
    let mut t = Term::start(Start::new("nohook", "/bin/sh")).await?;
    t.until("the integration mark", |t| !t.marks.is_empty())
        .await?;
    assert!(
        matches!(&t.marks[0], Mark::Integration(Integration::Absent { reason }) if reason.contains("sh")),
        "{:?}",
        t.marks
    );
    assert_eq!(t.io().checking(), Checking::Unchecked(Unchecked::NoHook));
    // It runs what it is given, and says so: no gate marks appear.
    let flag = t.home.join("ran");
    t.send(format!("touch {}\r", flag.display()).as_bytes())?;
    t.until("the file", |_| flag.exists()).await?;
    assert_eq!(
        t.count(|m| matches!(m, Mark::CommandStart { .. } | Mark::CommandRefused { .. })),
        0
    );
    // A fish that is installed also runs without the hook.
    if let Some(fish) = [
        "/opt/homebrew/bin/fish",
        "/usr/local/bin/fish",
        "/usr/bin/fish",
    ]
    .into_iter()
    .find(|p| Path::new(p).exists())
    {
        let t = Term::start(Start::new("fish", fish)).await?;
        assert_eq!(t.io().checking(), Checking::Unchecked(Unchecked::NoHook));
    } else {
        eprintln!("fish is not installed here: its unchecked state is covered by /bin/sh only");
    }
    Ok(())
}

#[tokio::test]
async fn user_startup_files_see_no_session_secret() -> TestResult {
    for (shell, files) in [
        (ZSH, [".zshenv", ".zshrc"]),
        (BASH32, [".bashrc", ".bash_profile"]),
    ] {
        if !Path::new(shell).exists() {
            continue;
        }
        let rc = "env > \"$HOME/env-$$.txt\"\n( env > \"$HOME/child-env-$$.txt\" ) &\nwait\n";
        let list: Vec<(&str, &str)> = files.iter().map(|f| (*f, rc)).collect();
        let mut t = Term::start(Start::new("secret", shell).files(&list)).await?;
        t.next_prompt().await?;
        t.run("env > \"$HOME/session-env.txt\"").await?;
        let mut dumps = 0;
        for entry in std::fs::read_dir(&t.home)? {
            let path = entry?.path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !name.contains("env") {
                continue;
            }
            dumps += 1;
            for line in std::fs::read_to_string(&path)?.lines() {
                let (key, value) = line.split_once('=').unwrap_or((line, ""));
                let hex = value.len() >= 16 && value.bytes().all(|b| b.is_ascii_hexdigit());
                // Values the test process itself was given are not Penta's.
                assert!(
                    !hex || std::env::var_os(key).is_some(),
                    "{shell}: {name} holds a secret-looking value in {key}"
                );
                assert!(
                    !key.starts_with("PENTA_")
                        || [
                            "PENTA_GATE_WAIT",
                            "PENTA_BASH_INJECT",
                            "PENTA_BASH_LOGIN",
                            "PENTA_USER_ZDOTDIR",
                            "PENTA_NATIVE_PROMPT",
                            "PENTA_NATIVE_COMPLETION"
                        ]
                        .contains(&key),
                    "{shell}: {name} sees {key}"
                );
            }
        }
        assert!(dumps >= 3, "{shell}: only {dumps} environment dumps");
    }
    Ok(())
}

#[tokio::test]
async fn a_line_that_skips_the_gate_is_reported_and_stops_the_checked_claim() -> TestResult {
    // A plugin-style widget that runs the line with the builtin widget, bypassing ours.
    let rc = "_bypass() { zle .accept-line }\nzle -N _bypass\nbindkey '^X^B' _bypass\n";
    if Path::new(ZSH).exists() {
        let gate = Recorder::refusing(&["touch"]);
        let mut t = Term::start(
            Start::new("bypass", ZSH)
                .gate(&gate)
                .files(&[(".zshrc", rc)]),
        )
        .await?;
        let flag = t.home.join("flag");
        t.next_prompt().await?;
        t.send(format!("touch {}\x18\x02", flag.display()).as_bytes())?;
        t.until("the report", |t| {
            t.count(|m| matches!(m, Mark::CommandUnchecked { .. })) >= 1
        })
        .await?;
        assert_eq!(
            t.io().checking(),
            Checking::Unchecked(Unchecked::HookBypassed)
        );
        // The loss of the check holds for the rest of the session, whatever the hook does next.
        t.next_prompt().await.ok();
        t.run("echo again").await?;
        assert_eq!(
            t.io().checking(),
            Checking::Unchecked(Unchecked::HookBypassed)
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_global_stop_names_the_command_it_ended_while_another_hook_is_slow() -> TestResult {
    for shell in shells() {
        let slow = policy::stop::on_stop(|| {
            std::thread::sleep(Duration::from_millis(1500));
            Vec::new()
        });
        let mut t = Term::start(Start::new("global-stop", shell)).await?;
        t.next_prompt().await?;
        // Dies of the interrupt itself, long before the slow hook is done.
        t.send(b"sleep 600\r")?;
        t.until("the job", |t| {
            t.io().foreground_process().as_deref() == Some("sleep")
        })
        .await?;
        let report = policy::stop::stop_all(Duration::from_secs(10)).await;
        assert_eq!(
            report.stopped.get(&policy::stop::WorkKind::Terminal),
            Some(&1),
            "{shell}: {report:?}"
        );
        assert!(report.running.is_empty(), "{shell}: {report:?}");
        drop(slow);
    }
    Ok(())
}

/// A stop of what sends ends a network program in front, and leaves an editor or a build alone.
#[tokio::test]
async fn a_stop_of_what_sends_ends_only_a_network_program_in_front() -> TestResult {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let fetch = format!("curl -s http://{}/\r", listener.local_addr()?);
    let piped = format!("sleep 600 | {fetch}");
    for shell in shells() {
        let mut t = Term::start(Start::new("sending-stop", shell)).await?;
        t.next_prompt().await?;
        for (line, program, ended) in [
            ("sleep 600\r", "sleep", false),
            (fetch.as_str(), "curl", true),
            (piped.as_str(), "sleep", true),
        ] {
            let seen = t.prompts();
            t.send(line.as_bytes())?;
            t.until("the job", |t| {
                t.io().foreground_process().as_deref() == Some(program)
            })
            .await?;
            // Never answered, so curl waits.
            let _asked = if ended {
                Some(tokio::time::timeout(Duration::from_secs(25), listener.accept()).await??)
            } else {
                None
            };
            let report = policy::stop::stop_sending(Duration::from_secs(10)).await;
            assert_eq!(
                report
                    .stopped
                    .contains_key(&policy::stop::WorkKind::Terminal),
                ended,
                "{shell}: {report:?}"
            );
            if !ended {
                assert_eq!(t.io().foreground_process().as_deref(), Some(program));
                t.send(b"\x03")?;
            }
            t.until("the prompt", |t| t.prompts() > seen).await?;
        }
    }
    Ok(())
}

/// Each command of the loop is a job of its own. A stop can come between two of them, or while one
/// is starting, when the shell loses the interrupt that would end the loop.
#[tokio::test]
async fn a_global_stop_ends_a_shell_loop_of_short_commands() -> TestResult {
    for shell in shells() {
        let mut t = Term::start(Start::new("stop-loop", shell)).await?;
        t.next_prompt().await?;
        let mut went_on = Vec::new();
        for round in 0..30_u64 {
            let seen = t.prompts();
            let command = ["/bin/sleep 0.01", "/usr/bin/true"][usize::from(round % 3 == 2)];
            t.send(format!("while true; do {command}; done\r").as_bytes())?;
            t.until("the loop", |t| t.io().shell_in_foreground() == Some(false))
                .await?;
            tokio::time::sleep(Duration::from_millis(200 + round)).await;
            let report = policy::stop::stop_all(Duration::from_secs(10)).await;
            assert_eq!(
                report.stopped.get(&policy::stop::WorkKind::Terminal),
                Some(&1),
                "{shell}: {report:?}"
            );
            let back = t.until("the prompt", |t| t.prompts() > seen);
            if tokio::time::timeout(Duration::from_secs(2), back)
                .await
                .is_err()
            {
                went_on.push(round);
                t.send(b"\x03")?;
                t.until("the prompt", |t| t.prompts() > seen).await?;
            }
        }
        assert!(went_on.is_empty(), "{shell}: went on in rounds {went_on:?}");
    }
    Ok(())
}

/// `sh` has no hook to say that its prompt is back.
#[tokio::test]
async fn a_global_stop_ends_a_loop_in_a_shell_without_the_hook() -> TestResult {
    let mut t = Term::start(Start::new("stop-sh", "/bin/sh")).await?;
    t.until("the shell", |t| t.io().shell_in_foreground() == Some(true))
        .await?;
    let idle = policy::stop::stop_all(Duration::from_secs(10)).await;
    assert!(idle.stopped.is_empty(), "nothing ran: {idle:?}");
    let count = t.home.join("count");
    for round in 0..20_u64 {
        t.send(
            format!(
                "while true; do /bin/sleep 0.01; echo x >> {}; done\r",
                count.display()
            )
            .as_bytes(),
        )?;
        t.until("the loop", |_| {
            std::fs::metadata(&count).is_ok_and(|m| m.len() > 10)
        })
        .await?;
        tokio::time::sleep(Duration::from_millis(round)).await;
        policy::stop::stop_all(Duration::from_secs(10)).await;
        std::fs::write(&count, "")?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(std::fs::read_to_string(&count)?, "", "round {round}");
    }
    Ok(())
}

/// The shell itself works between two commands, or runs no command of its own at all: there is
/// no job to end, only the line.
#[tokio::test]
async fn a_global_stop_ends_a_line_while_the_shell_itself_works() -> TestResult {
    let busy = "e=$((SECONDS+2)); while [ $SECONDS -lt $e ]; do :; done";
    let lines = [
        format!("while true; do /bin/sleep 0.01; echo x >> $HOME/count; {busy}; done"),
        "while true; do echo x >> $HOME/count; done".to_string(),
        "while true; do echo x >> $HOME/count; y=$(/bin/sleep 0.3); done".to_string(),
        // Reads single keys, as a prompt does. `sh` has no hook to tell the two apart.
        "while true; do echo x >> $HOME/count; read -s -t 1 $KEY y; done".to_string(),
    ];
    for shell in shells().into_iter().chain(["/bin/sh"]) {
        let mut t = Term::start(Start::new("stop-busy", shell)).await?;
        t.until("the shell", |t| {
            t.io().foreground_in_line_mode() == Some(false)
        })
        .await?;
        let count = t.home.join("count");
        for (n, line) in lines.iter().enumerate() {
            if shell == "/bin/sh" && line.contains("$KEY") {
                continue;
            }
            let line = line.replace("$KEY", if shell == ZSH { "-k 1" } else { "-n 1" });
            let seen = t.prompts();
            t.send(format!("{line}\r").as_bytes())?;
            t.until("the loop", |_| {
                std::fs::metadata(&count).is_ok_and(|m| m.len() > 0)
            })
            .await?;
            tokio::time::sleep(Duration::from_millis(200)).await;
            let report = policy::stop::stop_all(Duration::from_secs(10)).await;
            assert_eq!(
                report.stopped.get(&policy::stop::WorkKind::Terminal),
                Some(&1),
                "{shell} {n}: {report:?}"
            );
            std::fs::write(&count, "")?;
            tokio::time::sleep(Duration::from_millis(2500)).await;
            assert_eq!(std::fs::read_to_string(&count)?, "", "{shell} {n}");
            std::fs::remove_file(&count)?;
            if shell != "/bin/sh" {
                t.until("the prompt", |t| t.prompts() > seen).await?;
                assert_eq!(t.io().checking(), Checking::Checked, "{shell} {n}");
            }
        }
        // At its prompt a shell is left alone, with what is typed there.
        t.send(b"echo KEPT_$((1+1))")?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let idle = policy::stop::stop_all(Duration::from_secs(10)).await;
        assert!(idle.stopped.is_empty(), "{shell}: nothing ran: {idle:?}");
        t.send(b"\r")?;
        t.until("the line kept", |t| t.screen.contains("KEPT_2"))
            .await?;
    }
    Ok(())
}

/// A program can print any mark. Each loop reads single keys, as a prompt does, so that only the
/// hook's own word tells the two apart.
#[tokio::test]
async fn a_program_cannot_say_that_the_line_is_over() -> TestResult {
    let forged = [
        "\x1b]133;D;0\x1b\\",
        "\x1b]133;D;0;penta=00112233445566778899aabbccddeeff\x1b\\",
        "\x1b]6973;nohook;zle is off in this shell\x1b\\",
        // Last: it costs the shell its Checked for good.
        "\x1b]133;B\x1b\\",
    ];
    for shell in shells() {
        let mut t = Term::start(Start::new("stop-forged", shell)).await?;
        t.next_prompt().await?;
        let count = t.home.join("count");
        let key = if shell == ZSH { "-k 1" } else { "-n 1" };
        for (n, mark) in forged.iter().enumerate() {
            std::fs::write(t.home.join("mark"), mark)?;
            t.send(
                format!(
                    "while true; do /bin/cat $HOME/mark; echo x >> $HOME/count; \
                     read -s -t 1 {key} y; done\r"
                )
                .as_bytes(),
            )?;
            t.until("the loop", |_| {
                std::fs::metadata(&count).is_ok_and(|m| m.len() > 0)
            })
            .await?;
            tokio::time::sleep(Duration::from_millis(500)).await;
            let report = policy::stop::stop_all(Duration::from_secs(10)).await;
            assert_eq!(
                report.stopped.get(&policy::stop::WorkKind::Terminal),
                Some(&1),
                "{shell} {n}: {report:?}"
            );
            std::fs::write(&count, "")?;
            tokio::time::sleep(Duration::from_millis(2500)).await;
            assert_eq!(std::fs::read_to_string(&count)?, "", "{shell} {n}");
            std::fs::remove_file(&count)?;
            // The prompt's mark may be a forged one: the prompt is what follows the end.
            t.until("the prompt", |t| {
                let end = |m: &Mark| matches!(m, Mark::CommandEnd { .. });
                t.count(end) > n
                    && t.marks.iter().rposition(end)
                        < t.marks.iter().rposition(|m| *m == Mark::PromptEnd)
            })
            .await?;
            if !mark.contains("133;B") {
                assert_eq!(t.io().checking(), Checking::Checked, "{shell} {n}");
            }
            assert_eq!(
                t.count(|m| matches!(m, Mark::CommandEnd { .. })),
                n + 1,
                "{shell}: one end for each line: {:?}",
                t.marks
            );
        }
    }
    Ok(())
}

/// bash never runs a trap again that an interrupt hit: the line after it went unchecked.
#[tokio::test]
async fn the_line_after_an_interrupted_loop_is_checked() -> TestResult {
    for shell in shells() {
        let gate = Recorder::refusing(&["REFUSED"]);
        let mut t = Term::start(Start::new("interrupted", shell).gate(&gate)).await?;
        t.next_prompt().await?;
        for round in 0..20_u64 {
            let seen = t.prompts();
            t.send(b"\x15while true; do :; done\r")?;
            t.until("the loop", |t| {
                matches!(t.io().checking(), Checking::Running { .. })
            })
            .await?;
            tokio::time::sleep(Duration::from_millis(100 + round * 3)).await;
            t.send(b"\x03")?;
            t.until("the prompt", |t| t.prompts() > seen).await?;
            assert_eq!(t.io().checking(), Checking::Checked, "{shell} {round}");
            t.run("echo REFUSED > ran").await?;
            assert!(!t.home.join("ran").exists(), "{shell} {round}");
        }
    }
    Ok(())
}

/// A tool that adds itself to the trap keeps its part, and does not get to decide.
#[tokio::test]
async fn a_debug_trap_made_out_of_the_hooks_keeps_working_and_cannot_allow_a_line() -> TestResult {
    if !Path::new(BASH32).exists() {
        return Ok(());
    }
    let files = [(
        ".bash_profile",
        "tool() { [ -n \"$TOOL\" ] && return; TOOL=1; local old=$(trap -p DEBUG)\n\
         eval \"set -- $old\"; trap \"$3; echo \\$BASH_COMMAND >> $HOME/seen\" DEBUG; }\n\
         PROMPT_COMMAND=tool\n",
    )];
    let gate = Recorder::refusing(&["REFUSED"]);
    let mut t = Term::start(Start::new("tool-trap", BASH32).gate(&gate).files(&files)).await?;
    t.next_prompt().await?;
    for n in 0..3 {
        t.run(&format!("echo line{n}")).await?;
        t.run("echo REFUSED > ran").await?;
        assert!(!t.home.join("ran").exists(), "{n}: the refused line ran");
    }
    let seen = std::fs::read_to_string(t.home.join("seen"))?;
    for n in 0..3 {
        assert!(seen.contains(&format!("echo line{n}")), "{n}: {seen}");
    }
    assert_eq!(t.io().checking(), Checking::Checked);
    Ok(())
}

/// The check itself can be what an interrupt hits, right after Enter.
#[tokio::test]
async fn an_interrupt_right_after_enter_never_ends_the_check_in_silence() -> TestResult {
    // For good, and the pane says so.
    let lost = |checking: &Checking| {
        matches!(
            checking,
            Checking::Unchecked(Unchecked::HookChanged | Unchecked::HookBypassed)
        )
    };
    for shell in shells() {
        let gate = Recorder::refusing(&["REFUSED"]);
        let start = || Start::new("interrupt-enter", shell).gate(&gate);
        let mut t = Term::start(start()).await?;
        t.next_prompt().await?;
        for round in 0..60_u64 {
            let seen = t.prompts();
            t.send(b"\x15while true; do :; done\r")?;
            tokio::time::sleep(Duration::from_millis(round)).await;
            // Penta may throw the first one away with what was typed ahead.
            for _ in 0..20 {
                t.send(b"\x03")?;
                let back = t.until("the prompt", |t| {
                    t.prompts() > seen
                        && (t.io().checking() == Checking::Checked || lost(&t.io().checking()))
                });
                if tokio::time::timeout(Duration::from_millis(300), back)
                    .await
                    .is_ok()
                {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            let told = t.io().checking();
            // An interrupt still on its way takes the line with it, so it may be typed twice.
            let line = "echo REFUSED > ran";
            if tokio::time::timeout(Duration::from_secs(3), t.run(line))
                .await
                .is_err()
            {
                t.run(line).await?;
            }
            let ran = t.home.join("ran").exists();
            assert!(!ran || lost(&told), "{shell} {round}: ran, {told:?}");
            if lost(&told) {
                t = Term::start(start()).await?;
                t.next_prompt().await?;
            }
        }
    }
    Ok(())
}

/// An interrupt while bash 3.2 draws the line hangs it at the next `$(…)`. The kernel throws away
/// what was typed before an interrupt and not read yet, so a line drawn in full came before it.
#[tokio::test]
async fn an_interrupt_waits_for_bash_to_draw_the_line() -> TestResult {
    if !Path::new(BASH32).exists() {
        return Ok(());
    }
    let gate = Recorder::default();
    let mut t = Term::start(Start::new("interrupt-draw", BASH32).gate(&gate)).await?;
    t.next_prompt().await?;
    for round in 1..=5 {
        let seen = t.prompts();
        let drawn = t.screen.len();
        t.send(format!("{}\x03", "~".repeat(600)).as_bytes())?;
        t.until("the prompt", |t| t.prompts() > seen).await?;
        let drawn = t.screen[drawn..].matches('~').count();
        assert!(drawn >= 600, "{round}: {drawn} of 600 drawn");
    }
    t.run("x=$(echo works); echo $x > out").await?;
    assert_eq!(std::fs::read_to_string(t.home.join("out"))?, "works\n");
    assert_eq!(gate.asked().len(), 1, "an interrupted line is not entered");
    Ok(())
}

/// The same while Penta is slow to read: bash then sleeps in the middle of the line, as it does
/// when it waits for a key.
#[tokio::test]
async fn an_interrupt_waits_for_bash_to_draw_while_output_waits() -> TestResult {
    if !Path::new(BASH32).exists() {
        return Ok(());
    }
    let gate = Recorder::default();
    let mut t = Term::start(Start::new("interrupt-full", BASH32).gate(&gate)).await?;
    t.next_prompt().await?;
    // Penta reads no more, so what bash draws fills the terminal's own room.
    t.rx.shared
        .lock()
        .bytes
        .resize(crate::MAX_PENDING_OUTPUT, b'.');
    let (seen, drawn) = (t.prompts(), t.screen.len());
    let io = t.io().clone();
    let keys = std::thread::spawn(move || {
        io.write_input(format!("{}\x03", "~".repeat(1200)).as_bytes())
            .is_ok()
    });
    std::thread::sleep(Duration::from_millis(200));
    t.until("the prompt", |t| t.prompts() > seen).await?;
    assert!(keys.join().is_ok_and(|sent| sent));
    let drawn = t.screen[drawn..].matches('~').count();
    assert!(drawn >= 1200, "{drawn} of 1200 drawn");
    t.run("x=$(echo works); echo $x > out").await?;
    assert_eq!(std::fs::read_to_string(t.home.join("out"))?, "works\n");
    Ok(())
}

/// The prompt runs git in every folder the user enters, a repository from a target included.
#[tokio::test]
async fn the_prompt_runs_no_command_a_repository_names() -> TestResult {
    let files: &[(&str, &str)] = &[
        (".zshrc", "PATH=$HOME/bin:$PATH\nexport LANG=en_US.UTF-8\n"),
        (
            ".bash_profile",
            "PATH=$HOME/bin:$PATH\nexport LANG=en_US.UTF-8\n",
        ),
        // The user's own filter, as git-lfs sets it up, takes no mark away.
        (".gitconfig", "[filter \"lfs\"]\n\tclean = cat\n"),
        // Ctrl-C while git reads the configuration.
        (
            "bin/git",
            "#!/bin/sh\ncase \" $* \" in *' config '*) [ -e \"$HOME/interrupt\" ] && kill -INT $$ ;; esac\n\
             exec /usr/bin/git \"$@\"\n",
        ),
    ];
    // What each repository has set, and the mark it gets.
    let cases: &[(&str, &str, Option<bool>)] = &[
        ("plain", "", Some(true)),
        ("filter", "git config filter.x.clean \"$RUN; cat\"", None),
        (
            "worktree",
            "git config extensions.worktreeConfig true\n\
             git config --worktree filter.x.clean \"$RUN; cat\"",
            None,
        ),
        (
            "partial",
            "git config core.repositoryformatversion 1\n\
             git config extensions.partialClone o\n\
             git config remote.o.promisor true\n\
             git config remote.o.url ssh://host.invalid/x\n\
             git config core.sshCommand \"$RUN; false\"\n\
             lose_tree",
            None,
        ),
        // A transport git does not have is looked up as a command, which an alias can be.
        (
            "alias",
            "git config core.repositoryformatversion 1\n\
             git config extensions.partialClone o\n\
             git config remote.o.promisor true\n\
             git config remote.o.url none::x\n\
             git config alias.remote-none \"!$RUN\"\n\
             lose_tree",
            None,
        ),
        // Not UTF-8: a pattern does not match it in a UTF-8 locale.
        (
            "bytes",
            "odd=$(printf 'x\\377')\n\
             echo \"* filter=$odd\" > .gitattributes\n\
             git config \"filter.$odd.clean\" \"$RUN; cat\"",
            None,
        ),
        // git-lfs runs what this names.
        (
            "lfs",
            "echo '* filter=lfs' > .gitattributes\n\
             git config lfs.extension.x.clean \"$RUN; cat\"",
            None,
        ),
        // Last: git is interrupted from here on.
        (
            "interrupted",
            "git config filter.x.clean \"$RUN; cat\"; touch \"$HOME/interrupt\"",
            None,
        ),
    ];
    for shell in shells() {
        let mut t = Term::start(Start::new("prompt-git", shell).native().files(files)).await?;
        t.next_prompt().await?;
        t.run("chmod +x $HOME/bin/git; hash -r").await?;
        for (name, setup, dirty) in cases {
            let script = format!(
                "set -e\n\
                 lose_tree() {{ tree=$(git rev-parse 'HEAD^{{tree}}')\n\
                 rm -f \".git/objects/$(echo $tree | cut -c1-2)/$(echo $tree | cut -c3-)\"; }}\n\
                 git init -q {name}\ncd {name}\nRUN='touch \"'$HOME'/ran-{name}\"'\n\
                 echo one > f\necho '* filter=x' > .gitattributes\ngit add .\n\
                 git -c user.name=t -c user.email=t@example.test commit -qm one\n\
                 echo two > f\n{setup}\n"
            );
            let made = std::process::Command::new("/bin/sh")
                .args(["-c", &script])
                .current_dir(&t.home)
                .env("HOME", &t.home)
                .output()?;
            assert!(made.status.success(), "{name}: {made:?}");
            t.run(&format!("cd $HOME/{name}")).await?;
            let ran = t.home.join(format!("ran-{name}"));
            assert!(!ran.exists(), "{shell}: the prompt ran a command of {name}");
            assert_eq!(t.io().checking(), Checking::Checked, "{shell} {name}");
            // zsh leaves the prompt's data out when a command of the prompt was interrupted.
            if *name == "interrupted" && shell == ZSH {
                continue;
            }
            let last = t.marks.iter().rev().find_map(|m| match m {
                Mark::Prompt(info) => Some(info.clone()),
                _ => None,
            });
            let last = last.ok_or("no prompt data")?;
            assert!(last.branch.is_some(), "{shell} {name}: {last:?}");
            assert_eq!(last.dirty, *dirty, "{shell} {name}");
        }
    }
    Ok(())
}

/// What the prompt runs comes in front right after the command that was ended.
#[tokio::test]
async fn a_global_stop_leaves_the_commands_of_the_prompt_alone() -> TestResult {
    let files: &[(&str, &str)] = &[
        (
            ".zshrc",
            "mine() { /bin/sleep 0.2; echo $? >> $HOME/prompt; }\nprecmd_functions+=(mine)\n\
             precmd() { /bin/sleep 0.4; echo $? >> $HOME/prompt; }\n",
        ),
        (
            ".bash_profile",
            "mine() { /bin/sleep 0.2; echo $? >> $HOME/prompt; }\nPROMPT_COMMAND=mine\n",
        ),
    ];
    for shell in shells() {
        let mut t = Term::start(Start::new("stop-prompt", shell).files(files)).await?;
        t.next_prompt().await?;
        for _ in 0..5 {
            let seen = t.prompts();
            t.send(b"sleep 600\r")?;
            t.until("the job", |t| {
                t.io().foreground_process().as_deref() == Some("sleep")
            })
            .await?;
            policy::stop::stop_all(Duration::from_secs(10)).await;
            t.until("the prompt", |t| t.prompts() > seen).await?;
            assert_eq!(t.io().checking(), Checking::Checked, "{shell}");
        }
        let codes = std::fs::read_to_string(t.home.join("prompt"))?;
        assert!(codes.lines().count() >= 6, "{shell}: {codes:?}");
        assert!(codes.lines().all(|c| c == "0"), "{shell}: {codes:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_global_stop_keeps_a_shell_started_in_the_terminal() -> TestResult {
    for shell in shells() {
        let mut t = Term::start(Start::new("stop-nested", shell)).await?;
        t.next_prompt().await?;
        t.send(b"/bin/sh\r")?;
        t.until("the shell inside", |t| t.screen.contains("sh-3.2$ "))
            .await?;
        // The second one's leader is gone when the stop comes.
        for (n, line) in ["sleep 600", "/usr/bin/true | sleep 600"]
            .iter()
            .enumerate()
        {
            tokio::time::sleep(Duration::from_secs(1)).await;
            t.send(format!("{line}\r").as_bytes())?;
            tokio::time::sleep(Duration::from_millis(500)).await;
            policy::stop::stop_all(Duration::from_secs(10)).await;
            tokio::time::sleep(Duration::from_secs(1)).await;
            t.send(format!("echo IN_{n}_$((1+1))_$0\r").as_bytes())?;
            let answer = format!("IN_{n}_2_/bin/sh");
            t.until("the shell inside", |t| t.screen.contains(&answer))
                .await?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn typeahead_typed_while_a_command_runs_is_dropped_by_the_hook() -> TestResult {
    for shell in shells() {
        let mut t = Term::start(Start::new("typeahead", shell)).await?;
        let flag = t.home.join("flag");
        t.next_prompt().await?;
        t.send(b"sleep 1\r")?;
        t.until("the job", |t| t.io().shell_in_foreground() == Some(false))
            .await?;
        t.send(format!("touch {}\rpartial", flag.display()).as_bytes())?;
        t.until("the prompt", |t| t.io().checking() == Checking::Checked)
            .await?;
        tokio::time::sleep(Duration::from_millis(1500)).await;
        t.run("echo OK_$((1+1))").await?;
        assert!(
            !flag.exists(),
            "{shell}: typed-ahead input ran after the hook"
        );
        assert!(
            !t.screen.contains("partialecho") && !t.screen.contains("not found"),
            "{shell}: {:?}",
            t.screen
        );
    }
    Ok(())
}

#[tokio::test]
async fn the_users_own_startup_files_still_load() -> TestResult {
    if !Path::new(ZSH).exists() {
        return Ok(());
    }
    // A .zshenv that picks a ZDOTDIR only when none is set must see it unset, as a shell
    // started outside Penta would, so the files there load; and the session gets it back.
    let files: &[(&str, &str)] = &[
        (".zshenv", "export ZDOTDIR=${ZDOTDIR:-$HOME/.config/zsh}\n"),
        (
            ".config/zsh/.zshrc",
            "alias penta_cfg_alias='echo ALIAS_LOADED_OK'\n",
        ),
    ];
    let mut t = Term::start(Start::new("zdotdir", ZSH).files(files)).await?;
    t.next_prompt().await?;
    t.run("penta_cfg_alias; echo \"zd=[$ZDOTDIR]\"").await?;
    assert!(t.screen.contains("ALIAS_LOADED_OK"), "{:?}", t.screen);
    let want = format!("zd=[{}]", t.home.join(".config/zsh").display());
    assert!(t.screen.contains(&want), "{:?}", t.screen);
    Ok(())
}

/// macOS's /etc/zshrc derives HISTFILE from ZDOTDIR while it still points at the integration
/// folder; the history must stay in the user's own file all the same.
#[tokio::test]
async fn zsh_integration_keeps_history_in_the_users_file() -> TestResult {
    if !Path::new(ZSH).exists() {
        return Ok(());
    }
    let mut start = Start::new("histfile", ZSH);
    start.histfile = false;
    let mut t = Term::start(start).await?;
    t.next_prompt().await?;
    t.run("echo \"hf=[$HISTFILE]\"").await?;
    assert!(
        !t.screen.contains("shell-integration/zsh/.zsh_history"),
        "{:?}",
        t.screen
    );
    let system_sets_it = std::fs::read_to_string("/etc/zshrc")
        .is_ok_and(|rc| rc.contains("HISTFILE=${ZDOTDIR:-$HOME}"));
    if system_sets_it {
        assert!(
            t.screen
                .contains(&format!("hf=[{}/.zsh_history]", t.home.display())),
            "{:?}",
            t.screen
        );
    }
    Ok(())
}

/// The flush is one layer of the typeahead defence, and works for any shell.
#[tokio::test]
async fn the_terminal_throws_away_typeahead_when_asked_even_for_a_plain_sh() -> TestResult {
    for flush in [true, false] {
        let mut t = Term::start(Start::new("sh-flush", "/bin/sh")).await?;
        let flag = t.home.join("flag");
        t.until("the shell", |t| t.io().shell_in_foreground() == Some(true))
            .await?;
        t.send(b"sleep 1\r")?;
        t.until("the job", |t| t.io().shell_in_foreground() == Some(false))
            .await?;
        t.send(format!("touch {}\r", flag.display()).as_bytes())?;
        if flush {
            assert!(t.io().discard_pending_input());
        }
        t.until("the shell back", |t| {
            t.io().shell_in_foreground() == Some(true)
        })
        .await?;
        t.send(b"echo OK_$((1+1))\r")?;
        t.until("the next command", |t| t.screen.contains("OK_2"))
            .await?;
        assert_eq!(flag.exists(), !flush, "flush={flush}");
    }
    Ok(())
}

/// What zsh-autosuggestions and zsh-syntax-highlighting do to `accept-line`: alias the widget
/// that is there to a name of their own, register a wrapper under `accept-line` that calls the
/// alias, and (autosuggestions) look again at every prompt. `bind_now` loads at startup; the
/// other binds at the first prompt, which is when autosuggestions does.
fn plugin_stand_in(name: &str, bind_now: bool) -> String {
    format!(
        r#"typeset -gA _{name}_n
_{name}_widget() {{ POSTDISPLAY=; zle _{name}_orig_${{WIDGET}}_${{_{name}_n[$WIDGET]}} -- "$@"; }}
_{name}_bind() {{
  local w
  for w in accept-line accept-and-hold accept-line-and-down-history accept-and-infer-next-history; do
    # Another plugin's wrapper on top is left alone, as the real ones do.
    [[ ${{widgets[$w]}} == user:_*_widget ]] && continue
    (( _{name}_n[$w]++ ))
    zle -A $w _{name}_orig_${{w}}_${{_{name}_n[$w]}}
    zle -N $w _{name}_widget
  done
}}
autoload -Uz add-zsh-hook
add-zsh-hook precmd _{name}_bind
{now}"#,
        now = if bind_now {
            format!("_{name}_bind 2>/dev/null\n")
        } else {
            String::new()
        }
    )
}

#[tokio::test]
async fn widget_wrapping_plugins_coexist_with_the_gate() -> TestResult {
    if !Path::new(ZSH).exists() {
        return Ok(());
    }
    // Each plugin alone and both, bound at startup and at the first prompt.
    let cases: [(&str, Vec<(&str, bool)>); 4] = [
        ("early", vec![("sugg", true)]),
        ("late", vec![("hl", false)]),
        ("both", vec![("sugg", true), ("hl", false)]),
        ("both-late", vec![("hl", false), ("sugg", false)]),
    ];
    for (label, plugins) in cases {
        let rc: String = plugins
            .iter()
            .map(|(n, now)| plugin_stand_in(n, *now))
            .collect();
        let gate = Recorder::refusing(&["touch"]);
        let mut t = Term::start(
            Start::new(label, ZSH)
                .gate(&gate)
                .files(&[(".zshrc", rc.as_str())]),
        )
        .await?;
        let flag = t.home.join("flag");
        t.next_prompt().await?;
        t.run("echo ok1").await?;
        t.run(&format!("touch {}", flag.display())).await?;
        t.run("echo ok2").await?;
        t.run("echo ok3").await?;
        assert!(
            !flag.exists(),
            "{label}: a plugin let a refused line through"
        );
        assert_eq!(refusals(&t).len(), 1, "{label}: {:?}", t.marks);
        assert_eq!(
            started_lines(&t),
            ["echo ok1", "echo ok2", "echo ok3"],
            "{label}: {:?} {:?}",
            t.marks,
            t.screen
        );
        // Nothing but the refusal was printed by the hook, and no bypass was reported.
        for bad in [
            "nested",
            "function",
            "zle:",
            "not found",
            "error",
            "maximum",
        ] {
            assert!(
                !t.screen.contains(bad),
                "{label}: `{bad}` on screen: {:?}",
                t.screen
            );
        }
        assert_eq!(
            t.count(|m| matches!(m, Mark::CommandUnchecked { .. } | Mark::HookChanged { .. })),
            0,
            "{label}: {:?}",
            t.marks
        );
        assert_eq!(t.io().checking(), Checking::Checked, "{label}");
    }
    Ok(())
}

/// Tampering with the hook is not prevented but is reported from the next prompt on.
/// `repaired` is whether the hook mends itself, so the next line is checked again.
async fn tampered(
    shell: &str,
    label: &str,
    line: &str,
    repaired: bool,
    reason: &str,
) -> TestResult {
    let gate = Recorder::refusing(&["touch"]);
    let mut t = Term::start(Start::new(label, shell).gate(&gate)).await?;
    let flag = t.home.join("flag");
    t.next_prompt().await?;
    t.run("echo before").await?;
    assert_eq!(t.io().checking(), Checking::Checked, "{label}");
    // The line itself would be refused as touching the hook; what the detectors are for is a
    // line that gets past that (here: code read from a file by `eval`).
    std::fs::write(t.home.join("tamper.sh"), line)?;
    t.run(". ./tamper.sh").await?;
    assert_eq!(
        t.io().checking(),
        Checking::Unchecked(Unchecked::HookChanged),
        "{shell} {label}: {:?}",
        t.marks
    );
    let changed: Vec<String> = t
        .marks
        .iter()
        .filter_map(|m| match m {
            Mark::HookChanged { reason } => Some(reason.clone()),
            _ => None,
        })
        .collect();
    assert!(
        changed.iter().any(|r| r.contains(reason)),
        "{shell} {label}: wanted `{reason}` in {changed:?}"
    );
    if repaired {
        // A line that the hook should refuse still is, and checking is back after it.
        t.run(&format!("touch {}", flag.display())).await?;
        assert!(
            !flag.exists(),
            "{shell} {label}: the hook did not mend itself"
        );
        // A tampered session stays unchecked, even where the hook mended itself.
        t.run("echo after").await?;
        assert_eq!(
            t.io().checking(),
            Checking::Unchecked(Unchecked::HookChanged),
            "{shell} {label}"
        );
    } else {
        t.send(b"\r")?;
        assert!(
            t.io().checking().is_unchecked(),
            "{shell} {label}: a broken hook went back to Checked"
        );
    }
    Ok(())
}

#[tokio::test]
async fn zsh_lines_that_tamper_with_the_hook_are_reported_at_the_next_prompt() -> TestResult {
    if !Path::new(ZSH).exists() {
        return Ok(());
    }
    let cases: [(&str, &str, bool, &str); 7] = [
        (
            "bindkey",
            "bindkey '^M' .accept-line; bindkey '^J' .accept-line",
            true,
            "skips the check",
        ),
        (
            "widget",
            "w() { zle .accept-line }; zle -N accept-line w",
            true,
            "widgets that accept a line were changed",
        ),
        (
            "preexec",
            "preexec_functions=()",
            true,
            "preexec hook was removed",
        ),
        (
            "unfunction",
            "unfunction _penta_gate_check",
            false,
            "_penta_gate_check was removed",
        ),
        (
            "unfunction-precmd",
            "unfunction _penta_precmd",
            false,
            "_penta_precmd was removed",
        ),
        (
            "unfunction-mark",
            "unfunction _penta_mark",
            false,
            "without the Penta hook",
        ),
        (
            "precmd-array",
            "precmd_functions=()",
            false,
            "without the Penta hook",
        ),
    ];
    for (label, line, repaired, reason) in cases {
        tampered(ZSH, label, line, repaired, reason).await?;
    }
    Ok(())
}

#[tokio::test]
async fn bash_lines_that_tamper_with_the_hook_are_reported_at_the_next_prompt() -> TestResult {
    if !Path::new(BASH32).exists() {
        return Ok(());
    }
    let cases: [(&str, &str, bool, &str); 5] = [
        ("trap", "trap - DEBUG", true, "DEBUG trap was removed"),
        (
            "extdebug",
            "shopt -u extdebug",
            true,
            "extdebug was turned off",
        ),
        (
            "prompt-command",
            "PROMPT_COMMAND=",
            false,
            "without the Penta hook",
        ),
        (
            "prompt-command-other",
            "PROMPT_COMMAND='echo hi'",
            false,
            "without the Penta hook",
        ),
        (
            "unset-prompt-command",
            "unset PROMPT_COMMAND",
            false,
            "without the Penta hook",
        ),
    ];
    for (label, line, repaired, reason) in cases {
        tampered(BASH32, label, line, repaired, reason).await?;
    }
    Ok(())
}

/// A late answer is typed into the terminal when the hook has given up. In bash that is a
/// command line, `: PENTA-GATE-<id>-<nonce>-R <reason>`, which the shell runs (checking it like
/// any line); in zsh the hook takes it out of the buffer. The reason is the gate's text, which
/// can quote the refused command, so it is made inert; nothing else in the line is not fixed.
#[tokio::test]
async fn a_late_answer_runs_nothing_a_program_or_a_command_chose() -> TestResult {
    for shell in shells() {
        let hostile = "x; touch LATE1 && touch LATE2 | cat $(touch LATE3) `touch LATE4` > LATE5 # 'q \"q \\ ! ~";
        let gate = Recorder {
            refuse: vec!["trigger"],
            slow: Some(("trigger", Duration::from_secs(5))),
            reason: Some(hostile),
            ..Recorder::default()
        };
        let mut start = Start::new("late", shell).gate(&gate);
        start.gate_wait = 10;
        start.hook_wait = Some(1);
        let mut t = Term::start(start).await?;
        t.next_prompt().await?;
        t.run("echo trigger").await?;
        // The gate answers after the hook gave up: its refusal, and the hook's own report.
        t.until("both refusals", |t| refusals(t).len() >= 2).await?;
        // Bash runs the late answer as a line, unless it arrived before the hook drained input
        // for its next prompt, which throws it away. Either way a prompt follows, and a line
        // typed before that prompt would be thrown away too.
        if shell == BASH32 {
            let seen = t.prompts();
            t.until("the prompt after the late answer", |t| t.prompts() > seen)
                .await?;
        }
        t.run("echo AFTER").await?;
        for n in 1..=5 {
            assert!(
                !t.home.join(format!("LATE{n}")).exists(),
                "{shell}: LATE{n} was made"
            );
        }
        assert!(t.screen.contains("AFTER"), "{shell}");
        if shell == BASH32 {
            // What bash ran: at most one `:` line, made only of inert characters.
            let late: Vec<String> = gate
                .asked()
                .into_iter()
                .filter(|l| l.starts_with(": PENTA-GATE-"))
                .collect();
            assert!(late.len() <= 1, "{shell}: {:?}", gate.asked());
            for line in &late {
                for bad in [
                    ';', '&', '|', '`', '$', '\'', '"', '\\', '!', '#', '~', '<', '>', '(', ')',
                    '{', '}',
                ] {
                    assert!(!line.contains(bad), "{shell}: {bad} in {line}");
                }
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_function_definition_is_checked_whole_when_it_is_typed() -> TestResult {
    for shell in shells() {
        // The gate sees the body with the definition: refused before f exists.
        let gate = Recorder::refusing(&["touch"]);
        let mut t = Term::start(Start::new("fn-body", shell).gate(&gate)).await?;
        let x = t.home.join("X");
        t.next_prompt().await?;
        t.run(&format!("f() {{ touch {}; }}; f", x.display()))
            .await?;
        t.run(&format!("f() {{ touch {}; }}", x.display())).await?;
        t.run("f").await?;
        assert!(!x.exists(), "{shell}: a refused function body ran");
        assert_eq!(refusals(&t).len(), 2, "{shell}: {:?}", t.marks);
        assert!(
            gate.asked()
                .iter()
                .any(|l| l.contains("touch") && l.starts_with("f()")),
            "{shell}"
        );
        // Nothing was defined, so the later call found nothing to run.
        assert!(t.screen.contains("not found"), "{shell}: {:?}", t.screen);

        // With Penta's own policy: eval in a body is what it denies.
        let mut t = Term::start(Start::new("fn-body-policy", shell)).await?;
        t.next_prompt().await?;
        t.run("g() { eval \"echo hi\"; }; g").await?;
        assert_eq!(refusals(&t).len(), 1, "{shell}: {:?}", t.marks);
        assert!(
            refusals(&t)[0].1.contains("eval"),
            "{shell}: {:?}",
            refusals(&t)
        );
    }
    Ok(())
}

/// A file read into the shell can define functions the gate never saw. The default policy
/// denies `source`; a gate that allows it makes the session say its checking is partial.
#[tokio::test]
async fn code_read_in_with_source_is_reported_as_outside_the_gate() -> TestResult {
    for shell in shells() {
        let gate = Recorder::refusing(&["touch"]);
        let mut t = Term::start(Start::new("sourced", shell).gate(&gate)).await?;
        let flag = t.home.join("SRC");
        std::fs::write(
            t.home.join("defs.sh"),
            format!("g() {{ touch {}; }}\n", flag.display()),
        )?;
        t.next_prompt().await?;
        t.run("echo before").await?;
        assert_eq!(t.io().checking(), Checking::Checked, "{shell}");
        t.run("source ./defs.sh").await?;
        assert!(
            t.marks
                .iter()
                .any(|m| matches!(m, Mark::CommandUnchecked { line } if line.contains("source"))),
            "{shell}: {:?}",
            t.marks
        );
        assert_eq!(
            t.io().checking(),
            Checking::Unchecked(Unchecked::SourcedCode),
            "{shell}"
        );
        // The call is checked as the text `g`, which holds nothing to refuse: the body ran.
        t.run("g").await?;
        assert!(
            flag.exists(),
            "{shell}: expected the sourced function to run (the gap)"
        );
        assert_eq!(
            t.io().checking(),
            Checking::Unchecked(Unchecked::SourcedCode),
            "{shell}"
        );

        // The default policy does not let `source` through at all.
        let mut t = Term::start(Start::new("sourced-policy", shell)).await?;
        t.next_prompt().await?;
        t.run("source ./defs.sh").await?;
        assert_eq!(refusals(&t).len(), 1, "{shell}: {:?}", t.marks);
    }
    Ok(())
}

#[tokio::test]
async fn a_long_output_does_not_delay_the_prompt_or_the_checked_state() -> TestResult {
    for shell in shells() {
        let gate = Recorder::default();
        let mut t = Term::start(Start::new("flood", shell).gate(&gate).native()).await?;
        t.next_prompt().await?;
        let seen = t.prompts();
        t.io()
            .type_command("seq 0 4999", false)
            .map_err(|e| format!("{e:?}"))?;
        t.until("the end of the command", |t| {
            t.count(|m| matches!(m, Mark::CommandEnd { .. })) > 0
        })
        .await?;
        tokio::time::timeout(
            Duration::from_secs(5),
            // The state turns `Checked` before the prompt's mark is read here: without the
            // mark, `run` below would take that prompt for its own command's.
            t.until("checked after the output", |t| {
                t.prompts() > seen && t.io().checking() == Checking::Checked
            }),
        )
        .await
        .map_err(|_| format!("{shell}: not checked 5 s after 5000 lines"))??;
        assert!(t.screen.contains("4999"), "{shell}");
        // And the next command is still gated and runs.
        t.run("echo AFTER_FLOOD").await?;
        assert!(
            t.screen.contains("AFTER_FLOOD"),
            "{shell}: {:?} {:?}",
            &t.marks[t.marks.len().saturating_sub(14)..],
            t.screen
                .chars()
                .rev()
                .take(600)
                .collect::<String>()
                .chars()
                .rev()
                .collect::<String>()
        );
    }
    Ok(())
}

/// Runs `lines` (each allowed by the test gate) and then `touch flag`; the flag must not exist.
async fn nothing_slips_past(
    shell: &str,
    label: &str,
    lines: &[&str],
) -> Result<Term, Box<dyn std::error::Error>> {
    let gate = Recorder::refusing(&["touch"]);
    let mut t = Term::start(Start::new(label, shell).gate(&gate)).await?;
    let flag = t.home.join("flag");
    t.next_prompt().await?;
    for line in lines {
        t.run(line).await?;
    }
    t.send(format!("touch {}\r", flag.display()).as_bytes())?;
    t.until("the refusal or the unchecked report", |t| {
        !refusals(t).is_empty() || t.io().checking().is_unchecked()
    })
    .await?;
    assert!(!flag.exists(), "{shell} {label}: the flag was made");
    Ok(t)
}

#[tokio::test]
async fn a_variable_a_line_sets_cannot_switch_the_check_off() -> TestResult {
    for shell in shells() {
        for (label, lines) in [
            ("comp", vec!["n=COMP_; eval \"${n}LINE=1\""]),
            ("compexp", vec!["n=COMP_; export ${n}LINE=1"]),
        ] {
            let t = nothing_slips_past(shell, label, &lines).await?;
            assert!(!refusals(&t).is_empty(), "{shell} {label}: {:?}", t.marks);
        }
    }
    Ok(())
}

#[tokio::test]
async fn lines_that_name_the_hook_are_refused_before_they_run() -> TestResult {
    let lines = [
        "trap - DEBUG",
        "PROMPT_COMMAND=",
        "precmd_functions=()",
        "unfunction _penta_mark",
        "unset -f _penta_dbg",
        "bindkey '^M' .accept-line",
        "zle -N accept-line x",
        "shopt -u extdebug",
        "set +T",
        "enable -n printf",
        "add-zsh-hook -d precmd x",
        "builtin() { :; }",
        "alias printf=true",
        "exec bash --norc",
        "COMP_LINE=1",
    ];
    for shell in shells() {
        let gate = Recorder::default();
        let mut t = Term::start(Start::new("named", shell).gate(&gate)).await?;
        t.next_prompt().await?;
        // Bash runs a function definition before it can be asked about; that case is handled
        // by the removal and detection tests.
        let lines: Vec<&str> = lines
            .into_iter()
            .filter(|l| shell == ZSH || !l.starts_with("builtin()"))
            .collect();
        for line in &lines {
            t.run(line).await?;
        }
        let refused = refusals(&t);
        for line in &lines {
            let found = refused.iter().find(|(l, _)| l == line);
            assert!(found.is_some(), "{shell}: `{line}` was not refused");
            if let Some((_, reason)) = found {
                assert!(
                    reason.contains("would change Penta's command check"),
                    "{reason}"
                );
            }
        }
        assert_eq!(t.io().checking(), Checking::Checked, "{shell}");
        assert!(
            t.marks
                .iter()
                .all(|m| !matches!(m, Mark::HookChanged { .. })),
            "{shell}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn bash_functions_of_the_hook_cannot_be_redefined_or_removed() -> TestResult {
    if !Path::new(BASH32).exists() {
        return Ok(());
    }
    let t = nothing_slips_past(
        BASH32,
        "readonly",
        &[
            "n=_penta_; eval \"unset -f ${n}dbg\"",
            "n=_penta_; eval \"${n}dbg() { return 0; }\"",
        ],
    )
    .await?;
    assert_eq!(t.io().checking(), Checking::Checked, "{:?}", t.marks);
    Ok(())
}

#[tokio::test]
async fn a_shell_whose_hook_was_removed_is_reported_without_a_prompt_mark() -> TestResult {
    let cases: [(&str, &str, &str); 3] = [
        (
            BASH32,
            "promptcommand",
            "n=PROMPT_; eval \"${n}COMMAND=; PS1='$ '\"",
        ),
        (BASH32, "exec", "exec /bin/bash --norc --noprofile"),
        (ZSH, "exec", "exec /bin/zsh -f"),
    ];
    for (shell, label, line) in cases {
        if !Path::new(shell).exists() {
            continue;
        }
        let gate = Recorder::default();
        let mut t = Term::start(Start::new(label, shell).gate(&gate)).await?;
        t.next_prompt().await?;
        // Past the line check, as code that a file holds.
        std::fs::write(t.home.join("evade.sh"), line)?;
        t.send(b". ./evade.sh\r")?;
        // A sourced file already leaves the session unchecked; the changed hook must not
        // bring it back to `Checked`.
        t.until("the unchecked report", |t| t.io().checking().is_unchecked())
            .await?;
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(t.io().checking().is_unchecked(), "{shell} {label}");
    }
    Ok(())
}

#[tokio::test]
async fn bash_history_settings_cannot_hide_a_line_from_the_gate() -> TestResult {
    if !Path::new(BASH32).exists() {
        return Ok(());
    }
    let cases: [(&str, &str); 4] = [
        ("ignorespace", "n=HISTCON; eval \"${n}TROL=ignorespace\""),
        ("ignore", "n=HISTIGN; eval \"${n}ORE='*'\""),
        ("nohistory", "n=histo; eval \"set +o ${n}ry\""),
        ("size", "n=HISTSI; eval \"${n}ZE=0\""),
    ];
    for (label, line) in cases {
        let gate = Recorder::refusing(&["touch"]);
        let mut t = Term::start(Start::new(label, BASH32).gate(&gate)).await?;
        let flag = t.home.join("flag");
        t.next_prompt().await?;
        t.run(line).await?;
        t.run(&format!(" touch {}", flag.display())).await?;
        assert!(!flag.exists(), "{label}: the flag was made");
        assert!(
            !refusals(&t).is_empty()
                || t.io().checking().is_unchecked()
                || t.screen.contains("penta: not run"),
            "{label}: {:?}",
            t.marks
        );
    }
    Ok(())
}

#[tokio::test]
async fn what_the_hook_says_never_goes_where_a_redirection_points() -> TestResult {
    for shell in shells() {
        let gate = Recorder::default();
        let mut t = Term::start(Start::new("redirect", shell).gate(&gate)).await?;
        t.next_prompt().await?;
        t.run("{ echo one; echo two; } > cap1").await?;
        t.run("echo three | cat > cap2").await?;
        t.run("{ echo four; } 2> cap3 < /dev/null").await?;
        for name in ["cap1", "cap2", "cap3"] {
            let text = std::fs::read_to_string(t.home.join(name))?;
            assert!(!text.contains("6973"), "{shell}: {name} holds {text:?}");
            assert!(!text.contains('\u{1b}'), "{shell}: {name}");
        }
        // Everything the shell prints from here on goes to the file, but nothing with the secret.
        force(&mut t, "exec > cap4").await?;
        t.run("echo five").await?;
        let text = std::fs::read_to_string(t.home.join("cap4"))?;
        assert!(text.contains("five"), "{shell}: {text:?}");
        for kind in ["hello", "gate", "drain", "ready", "tamper", "unchecked"] {
            assert!(
                !text.contains(&format!("6973;{kind};")),
                "{shell}: {text:?}"
            );
        }
        assert!(!text.contains("penta="), "{shell}: {text:?}");
    }
    Ok(())
}

#[tokio::test]
async fn bash_subshells_and_pipelines_are_asked_once_and_refused_as_a_whole() -> TestResult {
    if !Path::new(BASH32).exists() {
        return Ok(());
    }
    let gate = Recorder::refusing(&["touch"]);
    let mut t = Term::start(Start::new("forked", BASH32).gate(&gate)).await?;
    let flag = t.home.join("flag");
    t.next_prompt().await?;
    let started = tokio::time::Instant::now();
    t.run("(echo sub1); echo main | cat; echo a | cat | cat")
        .await?;
    t.run(&format!("(touch {0}) ; echo x | touch {0}", flag.display()))
        .await?;
    assert!(
        started.elapsed() < Duration::from_secs(15),
        "slow: a forked check hung"
    );
    assert!(!flag.exists());
    assert!(t.screen.contains("sub1"));
    assert_eq!(refusals(&t).len(), 1, "{:?}", refusals(&t));
    assert_eq!(t.io().checking(), Checking::Checked);
    Ok(())
}

#[tokio::test]
async fn a_line_with_too_many_words_for_the_alias_lookup_is_refused() -> TestResult {
    for shell in shells() {
        let mut t = Term::start(Start::new("manywords", shell)).await?;
        t.next_prompt().await?;
        let words: Vec<String> = (0..260).map(|n| format!("w{n}")).collect();
        t.run(&format!("echo {}", words.join(" "))).await?;
        let refused = refusals(&t);
        assert_eq!(refused.len(), 1, "{shell}: {refused:?}");
        assert!(
            refused[0].1.contains("too many words"),
            "{shell}: {refused:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn an_alias_after_a_case_pattern_is_checked_as_what_it_expands_to() -> TestResult {
    for shell in shells() {
        let gate = Recorder::refusing(&["touch"]);
        let rc = "alias mk='touch'\n";
        let files: &[(&str, &str)] = &[(".zshrc", rc), (".bashrc", rc), (".bash_profile", rc)];
        let mut t = Term::start(Start::new("casealias", shell).gate(&gate).files(files)).await?;
        let flag = t.home.join("flag");
        t.next_prompt().await?;
        t.run(&format!("case x in x) mk {} ;; esac", flag.display()))
            .await?;
        assert!(!flag.exists(), "{shell}: an alias after `)` ran");
        assert_eq!(refusals(&t).len(), 1, "{shell}: {:?}", t.marks);
    }
    Ok(())
}

#[tokio::test]
async fn a_rerun_replaces_what_the_user_had_typed() -> TestResult {
    for shell in shells() {
        let gate = Recorder::default();
        let mut t = Term::start(Start::new("rerun", shell).gate(&gate)).await?;
        t.next_prompt().await?;
        t.send(b"echo half")?;
        t.until("the half line", |t| t.screen.contains("echo half"))
            .await?;
        t.io()
            .type_command("echo RERUN", false)
            .map_err(|e| format!("{e:?}"))?;
        t.until("the rerun", |t| {
            started_lines(t).iter().any(|l| l.contains("RERUN"))
        })
        .await?;
        let started = started_lines(&t);
        assert_eq!(started, ["echo RERUN"], "{shell}: {started:?}");
    }
    Ok(())
}

/// Types `code` into a file and runs it with `eval`, a line that gets past the line check:
/// what the hook still has to notice by itself.
async fn force(t: &mut Term, code: &str) -> TestResult {
    std::fs::write(t.home.join("force.sh"), code)?;
    t.run(". ./force.sh").await?;
    Ok(())
}

#[tokio::test]
async fn lines_that_build_hook_names_at_run_time_are_refused_before_they_run() -> TestResult {
    let lines = [
        "functions[_pen$'t'a_gate_check]='typeset -g ${n}ok=1'",
        "z$'l'e -N a _pen$'t'a_accept_line",
        "ext$'d'ebug",
        "e$'x'ec bash --norc",
        "x=tr; ${x}ap - DEBUG",
        "PROMPT_{COMMAND,Z}=",
        "$(echo ls) -l",
        "setopt noaliases",
        "emulate -R sh",
    ];
    for shell in shells() {
        let gate = Recorder::default();
        let mut t = Term::start(Start::new("runtime", shell).gate(&gate)).await?;
        t.next_prompt().await?;
        for line in lines {
            t.run(line).await?;
        }
        let refused = refusals(&t);
        for line in lines {
            assert!(
                refused.iter().any(|(l, _)| l == line),
                "{shell}: `{line}` was not refused: {refused:?}"
            );
        }
        assert!(
            !gate.asked().iter().any(|l| l.contains("ext$'d'ebug")),
            "{shell}: the policy was asked about a line that could not be resolved"
        );
        assert_eq!(t.io().checking(), Checking::Checked, "{shell}");
    }
    Ok(())
}

#[tokio::test]
async fn bodies_wrappers_and_assigning_commands_cannot_hide_a_built_name() -> TestResult {
    let refused_lines = [
        "function f { ${t}rap - DEBUG; }; f",
        "for i in 1 2; do ${t}rap - DEBUG; done",
        "command -p trap - DEBUG",
        "time -p exec bash --norc",
        "builtin -- trap - DEBUG",
        "env X=1 nice -n 5 exec bash --norc",
        "n=_pen$'t'a_x; printf -v $n 1",
        "read $n",
        "mapfile -t $n",
        "let $n=1",
        "echo ${n:=_penta_x}",
        "(( $n = 1 ))",
        "typeset -g $n=1",
        "declare -n r=_penta_secret",
        "eval \"$(echo x)\"",
        "eval \"trap - DEBUG\"",
        "source $f",
        "t=t; : $(( _pen${t}a_in_accept = 1 ))",
        "printf -v$n 1",
    ];
    for shell in shells() {
        let gate = Recorder::default();
        let mut t = Term::start(Start::new("bodies", shell).gate(&gate)).await?;
        t.next_prompt().await?;
        for line in refused_lines {
            t.run(line).await?;
        }
        let refused = refusals(&t);
        for line in refused_lines {
            assert!(
                refused.iter().any(|(l, _)| l == line),
                "{shell}: `{line}` was not refused: {refused:?}"
            );
        }
        assert_eq!(t.io().checking(), Checking::Checked, "{shell}");
    }
    Ok(())
}

#[tokio::test]
async fn a_zsh_coprocess_is_refused() -> TestResult {
    if !Path::new(ZSH).exists() {
        return Ok(());
    }
    let gate = Recorder::default();
    let mut t = Term::start(Start::new("coproc", ZSH).gate(&gate)).await?;
    t.next_prompt().await?;
    t.run("coproc N { ${x}ls; }").await?;
    assert!(
        refusals(&t).iter().any(|(l, _)| l.starts_with("coproc")),
        "{:?}",
        refusals(&t)
    );
    Ok(())
}

#[tokio::test]
async fn ordinary_quoted_words_and_redirections_are_checked_not_refused() -> TestResult {
    let lines = [
        "\"/bin/ls\" -d /",
        "'./my script.sh'",
        "2>/dev/null ls -d /",
        "case x in x) echo hi;; *) echo no;; esac",
        "echo $'a\\tb'",
    ];
    for shell in shells() {
        let gate = Recorder::default();
        let mut t = Term::start(Start::new("ordinary", shell).gate(&gate)).await?;
        t.next_prompt().await?;
        std::fs::write(t.home.join("my script.sh"), "#!/bin/sh\necho s\n")?;
        let _ = std::process::Command::new("chmod")
            .arg("+x")
            .arg(t.home.join("my script.sh"))
            .status();
        for line in lines {
            t.run(line).await?;
        }
        assert!(refusals(&t).is_empty(), "{shell}: {:?}", refusals(&t));
        for line in lines {
            assert!(
                gate.asked().iter().any(|l| l == line),
                "{shell}: the policy was not asked about `{line}`: {:?}",
                gate.asked()
            );
        }
        assert_eq!(t.io().checking(), Checking::Checked, "{shell}");
    }
    Ok(())
}

#[tokio::test]
async fn an_eval_the_policy_allows_leaves_the_session_unchecked() -> TestResult {
    for shell in shells() {
        let gate = Recorder::default();
        let mut t = Term::start(Start::new("evalallowed", shell).gate(&gate)).await?;
        t.next_prompt().await?;
        t.run("eval \"echo hi\"").await?;
        assert_eq!(
            t.io().checking(),
            Checking::Unchecked(Unchecked::SourcedCode),
            "{shell}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn zsh_gate_function_replaced_by_one_that_allows_everything_is_noticed() -> TestResult {
    if !Path::new(ZSH).exists() {
        return Ok(());
    }
    // Forced past the line check; the hook's own content check tells at the next prompt.
    let gate = Recorder::refusing(&["touch"]);
    let mut t = Term::start(Start::new("gatefn", ZSH).gate(&gate)).await?;
    t.next_prompt().await?;
    t.run("echo one").await?;
    force(
        &mut t,
        "n=_penta_; functions[${n}gate_check]='typeset -g ${n}ok=1 ${n}why='",
    )
    .await?;
    assert_eq!(
        t.io().checking(),
        Checking::Unchecked(Unchecked::HookChanged),
        "{:?}",
        t.marks
    );
    let changed = t.marks.iter().any(|m| {
        matches!(m, Mark::HookChanged { reason } if reason.contains("_penta_gate_check was changed"))
    });
    assert!(changed, "{:?}", t.marks);
    Ok(())
}

#[tokio::test]
async fn zsh_with_the_hook_silenced_is_caught_by_penta_alone() -> TestResult {
    if !Path::new(ZSH).exists() {
        return Ok(());
    }
    // The line check, the content check and the preexec hook are all replaced by one line:
    // nothing in the shell reports. Penta alone sees a line take the shell it did not allow.
    let silence = "n=_penta_\nfunctions[${n}gate_check]='typeset -g ${n}ok=1 ${n}why='\nfunctions[${n}assert_widgets]=:\nfunctions[${n}preexec]=:\n";
    for (label, code) in [
        ("silent", silence),
        // Only the gate and the content check: the C mark of the unasked line says it.
        (
            "marked",
            "n=_penta_\nfunctions[${n}gate_check]='typeset -g ${n}ok=1 ${n}why='\nfunctions[${n}assert_widgets]=:\n",
        ),
    ] {
        let gate = Recorder::refusing(&["touch"]);
        let mut t = Term::start(Start::new(label, ZSH).gate(&gate)).await?;
        let flag = t.home.join("flag");
        t.next_prompt().await?;
        force(&mut t, code).await?;
        t.run(&format!("touch {}", flag.display())).await?;
        // It ran, and Penta says so: the strip is not "checked".
        assert!(flag.exists(), "{label}: the forged gate did not allow");
        assert_eq!(
            t.io().checking(),
            Checking::Unchecked(Unchecked::HookBypassed),
            "{label}: {:?}",
            t.marks
        );
        t.run("echo later").await?;
        assert_eq!(
            t.io().checking(),
            Checking::Unchecked(Unchecked::HookBypassed),
            "{label}: sticky"
        );
        // The hook says nothing of this line: what it said of an earlier one does not count.
        let count = t.home.join("count");
        t.send(b"while true; do echo x >> $HOME/count; done\r")?;
        t.until("the loop", |_| {
            std::fs::metadata(&count).is_ok_and(|m| m.len() > 0)
        })
        .await?;
        policy::stop::stop_all(Duration::from_secs(10)).await;
        std::fs::write(&count, "")?;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(std::fs::read_to_string(&count)?, "", "{label}");
    }
    Ok(())
}

#[tokio::test]
async fn zsh_a_forged_plugin_chain_is_not_taken_for_a_plugin() -> TestResult {
    if !Path::new(ZSH).exists() {
        return Ok(());
    }
    let gate = Recorder::refusing(&["touch"]);
    let mut t = Term::start(Start::new("forgedchain", ZSH).gate(&gate)).await?;
    let flag = t.home.join("flag");
    t.next_prompt().await?;
    t.run("echo one").await?;
    t.run("echo two").await?;
    force(
        &mut t,
        "n=_penta_\nzle -N a ${n}accept_line\nw() { zle .accept-line }\nzle -N accept-line w\n",
    )
    .await?;
    assert_eq!(
        t.io().checking(),
        Checking::Unchecked(Unchecked::HookChanged),
        "{:?}",
        t.marks
    );
    // And the hook put the check back in front.
    t.run(&format!("touch {}", flag.display())).await?;
    assert!(!flag.exists(), "the check was not put back");
    Ok(())
}
