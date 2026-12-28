//! The command each session stands for: the tool's own arguments, each quoted the way a POSIX
//! shell reads it (`quote_command`), so a value with a space or a `;` stays one argument when
//! the line is pasted at the Terminal prompt. Penta only builds the line; the user reads it and
//! presses Return in the Terminal.
//!
//! A value holding a character [`pty::first_unreviewable_char`] refuses is refused here
//! with the same rule, so what the preview accepts is exactly what the paste accepts. A value
//! that begins with `-` where a tool would read it as an option is refused as well.

use std::fmt::Display;

use plugins::{quote_command, validate_symbol_identifier};

/// The window's words for a key with its `{name}` places filled, so that what is still to fill
/// in reads in the window's language. The command itself is never translated.
pub type Say<'a> = dyn Fn(&str, &[(&str, &dyn Display)]) -> String + 'a;

/// What a session starts or watches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Kind {
    #[default]
    LldbLaunch,
    LldbAttach,
    FridaTrace,
    Frida,
    Dtruss,
    Dtrace,
    Sample,
    FsUsage,
    LogStream,
}

impl Kind {
    pub const ALL: [Kind; 9] = [
        Kind::LldbLaunch,
        Kind::LldbAttach,
        Kind::FridaTrace,
        Kind::Frida,
        Kind::Dtruss,
        Kind::Dtrace,
        Kind::Sample,
        Kind::FsUsage,
        Kind::LogStream,
    ];

    /// The catalog key of its name.
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::LldbLaunch => "dynamic_re.kind.lldb_launch",
            Self::LldbAttach => "dynamic_re.kind.lldb_attach",
            Self::FridaTrace => "dynamic_re.kind.frida_trace",
            Self::Frida => "dynamic_re.kind.frida",
            Self::Dtruss => "dynamic_re.kind.dtruss",
            Self::Dtrace => "dynamic_re.kind.dtrace",
            Self::Sample => "dynamic_re.kind.sample",
            Self::FsUsage => "dynamic_re.kind.fs_usage",
            Self::LogStream => "dynamic_re.kind.log_stream",
        }
    }

    /// The program that has to be on PATH.
    pub const fn bin(self) -> &'static str {
        match self {
            Self::LldbLaunch | Self::LldbAttach => "lldb",
            Self::FridaTrace => "frida-trace",
            Self::Frida => "frida",
            Self::Dtruss => "dtruss",
            Self::Dtrace => "dtrace",
            Self::Sample => "sample",
            Self::FsUsage => "fs_usage",
            Self::LogStream => "log",
        }
    }

    /// Whether macOS runs it for root only: the line starts with `sudo`.
    pub const fn root(self) -> bool {
        matches!(self, Self::Dtruss | Self::Dtrace | Self::FsUsage)
    }
}

pub const FS_MODES: [&str; 6] = ["all", "filesys", "pathname", "network", "exec", "diskio"];
pub const LOG_STYLES: [&str; 3] = ["compact", "ndjson", "syslog"];
pub const LOG_LEVELS: [&str; 3] = ["default", "info", "debug"];
/// How a frida or dtruss session reaches its target.
pub const REACH: [&str; 2] = ["dynamic_re.reach.start", "dynamic_re.reach.attach"];

/// What the form holds, as typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Form {
    pub kind: Kind,
    /// The program to start.
    pub target: String,
    /// Its arguments, one per line.
    pub args: String,
    /// A process id or a name.
    pub process: String,
    /// Index into [`REACH`].
    pub reach: usize,
    /// lldb: a symbol to stop at.
    pub symbol: String,
    pub backtrace: bool,
    pub images: bool,
    /// frida-trace: functions (`-i`) and modules (`-I`), one per line.
    pub functions: String,
    pub modules: String,
    /// frida: the script file.
    pub script: String,
    /// dtruss.
    pub follow: bool,
    pub relative: bool,
    pub syscall: String,
    /// dtrace: the probe.
    pub probe: String,
    /// sample and fs_usage: seconds; log stream: minutes. Blank leaves it out of fs_usage and
    /// log stream.
    pub duration: String,
    pub file: String,
    pub wait: bool,
    /// Indexes into [`FS_MODES`], [`LOG_STYLES`], [`LOG_LEVELS`].
    pub fs_mode: usize,
    pub style: usize,
    pub level: usize,
    pub predicate: String,
    /// A file the output is also written to (`| tee`).
    pub save: String,
}

impl Default for Form {
    fn default() -> Self {
        Self {
            kind: Kind::default(),
            target: String::new(),
            args: String::new(),
            process: String::new(),
            reach: 0,
            symbol: String::new(),
            backtrace: true,
            images: false,
            functions: String::new(),
            modules: String::new(),
            script: String::new(),
            follow: true,
            relative: false,
            syscall: String::new(),
            probe: String::new(),
            duration: String::new(),
            file: String::new(),
            wait: false,
            fs_mode: 0,
            style: 0,
            level: 0,
            predicate: String::new(),
            save: String::new(),
        }
    }
}

impl Form {
    #[cfg(test)]
    pub fn new(kind: Kind) -> Self {
        Self {
            kind,
            ..Self::default()
        }
    }
}

/// One line of text of a field: refused when it holds a character nobody can read, and the
/// reason names the field.
fn checked<'a>(say: &Say<'_>, label: &str, value: &'a str) -> Result<&'a str, String> {
    if let Some((at, c)) = pty::first_unreviewable_char(value) {
        return Err(say(
            "dynamic_re.build.hidden",
            &[
                ("label", &say(label, &[])),
                ("code", &format!("{:04X}", u32::from(c))),
                ("at", &at),
            ],
        ));
    }
    Ok(value.trim())
}

/// A required value that is no option.
fn word<'a>(say: &Say<'_>, label: &str, value: &'a str) -> Result<&'a str, String> {
    let v = checked(say, label, value)?;
    if v.is_empty() {
        let name = say(label, &[]).to_lowercase();
        return Err(say("dynamic_re.build.fill", &[("name", &name)]));
    }
    if v.starts_with('-') {
        return Err(say(
            "dynamic_re.build.option",
            &[("label", &say(label, &[]))],
        ));
    }
    Ok(v)
}

/// An optional value, left out when blank.
fn optional<'a>(say: &Say<'_>, label: &str, value: &'a str) -> Result<Option<&'a str>, String> {
    let v = checked(say, label, value)?;
    if v.starts_with('-') {
        return Err(say(
            "dynamic_re.build.option",
            &[("label", &say(label, &[]))],
        ));
    }
    Ok((!v.is_empty()).then_some(v))
}

/// The lines of a list field, blanks left out; each is checked.
fn lines<'a>(say: &Say<'_>, label: &str, value: &'a str) -> Result<Vec<&'a str>, String> {
    let mut out = Vec::new();
    for line in value.split('\n') {
        let line = line.trim_end_matches('\r');
        let v = checked(say, label, line)?;
        if !v.is_empty() {
            out.push(v);
        }
    }
    Ok(out)
}

/// A list whose items an option would swallow: no item begins with `-`.
fn option_lines<'a>(say: &Say<'_>, label: &str, value: &'a str) -> Result<Vec<&'a str>, String> {
    let items = lines(say, label, value)?;
    if items.iter().any(|i| i.starts_with('-')) {
        return Err(say(
            "dynamic_re.build.option",
            &[("label", &say(label, &[]))],
        ));
    }
    Ok(items)
}

fn whole(say: &Say<'_>, label: &str, value: &str, min: u64, max: u64) -> Result<u64, String> {
    let v = word(say, label, value)?;
    match v.parse::<u64>() {
        Ok(n) if (min..=max).contains(&n) => Ok(n),
        _ => Err(say(
            "dynamic_re.build.whole",
            &[("label", &say(label, &[])), ("min", &min), ("max", &max)],
        )),
    }
}

/// A process id or a name, as the flag and the value a tool takes: `-p 123`, `-n name`.
fn process(say: &Say<'_>, label: &str, value: &str) -> Result<(&'static str, String), String> {
    let v = word(say, label, value)?;
    if v.bytes().all(|b| b.is_ascii_digit()) {
        let pid = whole(say, label, v, 1, u64::from(u32::MAX))?;
        Ok(("-p", pid.to_string()))
    } else {
        Ok(("-n", v.to_string()))
    }
}

fn s(v: &str) -> String {
    v.to_string()
}

/// `tee` for the copy of the output kept in `save`, when there is one.
fn with_copy(say: &Say<'_>, line: String, save: &str) -> Result<String, String> {
    match optional(say, "dynamic_re.field.save_copy", save)? {
        Some(path) => Ok(format!(
            "{line} 2>&1 | {}",
            quote_command("tee", &[path.to_string()])
        )),
        None => Ok(line),
    }
}

/// The command line the form stands for, or what is still to fill in or to fix.
pub fn build(form: &Form, say: &Say<'_>) -> Result<String, String> {
    let mut args: Vec<String> = Vec::new();
    let program = if form.kind.root() {
        "sudo"
    } else {
        form.kind.bin()
    };
    if form.kind.root() {
        args.push(s(form.kind.bin()));
    }
    match form.kind {
        Kind::LldbLaunch => {
            let target = word(say, "dynamic_re.field.program", &form.target)?;
            let program_args = lines(say, "dynamic_re.field.arguments", &form.args)?;
            args.extend([s("--batch"), s("--no-lldbinit")]);
            if let Some(sym) = optional(say, "dynamic_re.field.symbol", &form.symbol)? {
                let sym = validate_symbol_identifier(sym).map_err(|e| e.to_string())?;
                args.extend([s("-o"), format!("breakpoint set -n {sym}")]);
            }
            args.extend([s("-o"), s("run")]);
            if form.backtrace {
                args.extend([s("-o"), s("bt")]);
            }
            if form.images {
                args.extend([s("-o"), s("image list")]);
            }
            args.push(s("--"));
            args.push(s(target));
            args.extend(program_args.into_iter().map(s));
        }
        Kind::LldbAttach => {
            let (flag, value) = process(say, "dynamic_re.field.process", &form.process)?;
            args.extend([s("--batch"), s("--no-lldbinit"), s(flag), value]);
            if form.backtrace {
                args.extend([s("-o"), s("bt")]);
            }
            if form.images {
                args.extend([s("-o"), s("image list")]);
            }
        }
        Kind::FridaTrace => {
            let functions = option_lines(say, "dynamic_re.field.functions", &form.functions)?;
            let modules = option_lines(say, "dynamic_re.field.modules", &form.modules)?;
            if functions.is_empty() && modules.is_empty() {
                return Err(say("dynamic_re.build.trace", &[]));
            }
            let rest = reach(say, form, &mut args)?;
            for f in functions {
                args.extend([s("-i"), s(f)]);
            }
            for m in modules {
                args.extend([s("-I"), s(m)]);
            }
            args.extend(rest);
        }
        Kind::Frida => {
            let script = word(say, "dynamic_re.field.script", &form.script)?;
            let rest = reach(say, form, &mut args)?;
            args.extend([s("-l"), s(script)]);
            if form.reach == 0 {
                args.push(s("--no-pause"));
            }
            args.extend(rest);
        }
        Kind::Dtruss => {
            if form.follow {
                args.push(s("-f"));
            }
            if form.relative {
                args.push(s("-d"));
            }
            if let Some(call) = optional(say, "dynamic_re.field.system_call", &form.syscall)? {
                if !call.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                    return Err(say("dynamic_re.build.syscall_chars", &[]));
                }
                args.extend([s("-t"), s(call)]);
            }
            if form.reach == 0 {
                let target = word(say, "dynamic_re.field.program", &form.target)?;
                let program_args = lines(say, "dynamic_re.field.arguments", &form.args)?;
                args.push(s(target));
                args.extend(program_args.into_iter().map(s));
            } else {
                let (flag, value) = process(say, "dynamic_re.field.process", &form.process)?;
                args.extend([s(flag), value]);
            }
        }
        Kind::Dtrace => {
            let probe = word(say, "dynamic_re.field.probe", &form.probe)?;
            args.extend([s("-n"), s(probe)]);
            if let Some(pid) = optional(say, "dynamic_re.field.process_id", &form.process)? {
                args.extend([
                    s("-p"),
                    whole(
                        say,
                        "dynamic_re.field.process_id",
                        pid,
                        1,
                        u64::from(u32::MAX),
                    )?
                    .to_string(),
                ]);
            }
        }
        Kind::Sample => {
            let target = word(say, "dynamic_re.field.process", &form.process)?;
            let secs = if form.duration.trim().is_empty() {
                10
            } else {
                whole(say, "dynamic_re.field.seconds", &form.duration, 1, 300)?
            };
            args.extend([s(target), secs.to_string()]);
            if let Some(file) = optional(say, "dynamic_re.field.report_file", &form.file)? {
                args.extend([s("-file"), s(file)]);
            }
            if form.wait {
                args.push(s("-wait"));
            }
        }
        Kind::FsUsage => {
            args.push(s("-w"));
            if form.fs_mode > 0 {
                let mode = FS_MODES.get(form.fs_mode).copied().unwrap_or("filesys");
                args.extend([s("-f"), s(mode)]);
            }
            if !form.duration.trim().is_empty() {
                args.extend([
                    s("-t"),
                    whole(say, "dynamic_re.field.seconds", &form.duration, 1, 3600)?.to_string(),
                ]);
            }
            args.extend(
                option_lines(say, "dynamic_re.field.processes", &form.args)?
                    .into_iter()
                    .map(s),
            );
        }
        Kind::LogStream => {
            args.push(s("stream"));
            let style = LOG_STYLES.get(form.style).copied().unwrap_or("compact");
            let level = LOG_LEVELS.get(form.level).copied().unwrap_or("default");
            args.extend([s("--style"), s(style)]);
            if level != "default" {
                args.extend([s("--level"), s(level)]);
            }
            if let Some(p) = optional(say, "dynamic_re.field.process", &form.process)? {
                args.extend([s("--process"), s(p)]);
            }
            if let Some(p) = optional(say, "dynamic_re.field.predicate", &form.predicate)? {
                args.extend([s("--predicate"), s(p)]);
            }
            if !form.duration.trim().is_empty() {
                let minutes = whole(say, "dynamic_re.field.minutes", &form.duration, 1, 1440)?;
                args.extend([s("--timeout"), format!("{minutes}m")]);
            }
        }
    }
    with_copy(say, quote_command(program, &args), &form.save)
}

/// The target of a frida session: `-f program` or `-p`/`-n process`. Returns what goes at the
/// end of the line (`-- arguments` of a started program).
fn reach(say: &Say<'_>, form: &Form, args: &mut Vec<String>) -> Result<Vec<String>, String> {
    if form.reach == 0 {
        let target = word(say, "dynamic_re.field.program", &form.target)?;
        let program_args = lines(say, "dynamic_re.field.arguments", &form.args)?;
        args.extend([s("-f"), s(target)]);
        if program_args.is_empty() {
            Ok(Vec::new())
        } else {
            let mut rest = vec![s("--")];
            rest.extend(program_args.into_iter().map(s));
            Ok(rest)
        }
    } else {
        let (flag, value) = process(say, "dynamic_re.field.process", &form.process)?;
        args.extend([s(flag), value]);
        Ok(Vec::new())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn build(f: &Form) -> Result<String, String> {
        let words = crate::i18n::catalogs()
            .unwrap_or_else(|e| panic!("{e}"))
            .strings_for(&["en"]);
        super::build(f, &|key, args| words.format(key, args))
    }

    fn form(kind: Kind) -> Form {
        Form::new(kind)
    }

    fn line(f: &Form) -> String {
        build(f).unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn lldb_launch_runs_the_program_in_batch_mode() {
        let f = Form {
            target: "./hello".into(),
            args: "--input\nmy file; id".into(),
            symbol: "ns::parse".into(),
            images: true,
            ..form(Kind::LldbLaunch)
        };
        assert_eq!(
            line(&f),
            "lldb --batch --no-lldbinit -o 'breakpoint set -n ns::parse' -o run -o bt -o 'image list' -- ./hello --input 'my file; id'"
        );
        let plain = Form {
            target: "./hello".into(),
            backtrace: false,
            ..form(Kind::LldbLaunch)
        };
        assert_eq!(line(&plain), "lldb --batch --no-lldbinit -o run -- ./hello");
    }

    #[test]
    fn lldb_attach_takes_a_pid_or_a_name() {
        let pid = Form {
            process: "4242".into(),
            ..form(Kind::LldbAttach)
        };
        assert_eq!(line(&pid), "lldb --batch --no-lldbinit -p 4242 -o bt");
        let name = Form {
            process: "My App".into(),
            backtrace: false,
            ..form(Kind::LldbAttach)
        };
        assert_eq!(line(&name), "lldb --batch --no-lldbinit -n 'My App'");
    }

    #[test]
    fn frida_trace_and_frida_start_or_attach() {
        let f = Form {
            target: "/tmp/app".into(),
            args: "x y".into(),
            functions: "open*\nread".into(),
            modules: "libc.dylib".into(),
            ..form(Kind::FridaTrace)
        };
        assert_eq!(
            line(&f),
            "frida-trace -f /tmp/app -i 'open*' -i read -I libc.dylib -- 'x y'"
        );
        let attach = Form {
            reach: 1,
            process: "99".into(),
            functions: "open*".into(),
            ..form(Kind::FridaTrace)
        };
        assert_eq!(line(&attach), "frida-trace -p 99 -i 'open*'");
        let script = Form {
            target: "/tmp/app".into(),
            script: "hooks.js".into(),
            ..form(Kind::Frida)
        };
        assert_eq!(line(&script), "frida -f /tmp/app -l hooks.js --no-pause");
        let attach = Form {
            reach: 1,
            process: "app".into(),
            script: "hooks.js".into(),
            ..form(Kind::Frida)
        };
        assert_eq!(line(&attach), "frida -n app -l hooks.js");
    }

    #[test]
    fn root_tools_start_with_sudo() {
        let run = Form {
            target: "/bin/ls".into(),
            args: "-l".into(),
            syscall: "open".into(),
            relative: true,
            ..form(Kind::Dtruss)
        };
        assert_eq!(line(&run), "sudo dtruss -f -d -t open /bin/ls -l");
        let attach = Form {
            reach: 1,
            process: "77".into(),
            follow: false,
            ..form(Kind::Dtruss)
        };
        assert_eq!(line(&attach), "sudo dtruss -p 77");
        let probe = Form {
            probe: "syscall::open*:entry { trace(execname); }".into(),
            process: "5".into(),
            ..form(Kind::Dtrace)
        };
        assert_eq!(
            line(&probe),
            "sudo dtrace -n 'syscall::open*:entry { trace(execname); }' -p 5"
        );
        let fs = Form {
            fs_mode: 1,
            duration: "30".into(),
            args: "Safari\n123".into(),
            ..form(Kind::FsUsage)
        };
        assert_eq!(line(&fs), "sudo fs_usage -w -f filesys -t 30 Safari 123");
    }

    #[test]
    fn sample_and_log_stream() {
        let sample = Form {
            process: "Safari".into(),
            duration: "5".into(),
            file: "/tmp/s.txt".into(),
            wait: true,
            ..form(Kind::Sample)
        };
        assert_eq!(line(&sample), "sample Safari 5 -file /tmp/s.txt -wait");
        let default_secs = Form {
            process: "12".into(),
            ..form(Kind::Sample)
        };
        assert_eq!(line(&default_secs), "sample 12 10");
        let log = Form {
            process: "Mail".into(),
            predicate: "subsystem == \"com.apple.mail\"".into(),
            level: 2,
            duration: "2".into(),
            ..form(Kind::LogStream)
        };
        assert_eq!(
            line(&log),
            "log stream --style compact --level debug --process Mail --predicate 'subsystem == \"com.apple.mail\"' --timeout 2m"
        );
    }

    #[test]
    fn a_copy_of_the_output_goes_through_tee_with_the_path_quoted() {
        let f = Form {
            target: "./hello".into(),
            save: "/tmp/my trace.txt".into(),
            ..form(Kind::LldbLaunch)
        };
        assert_eq!(
            line(&f),
            "lldb --batch --no-lldbinit -o run -o bt -- ./hello 2>&1 | tee '/tmp/my trace.txt'"
        );
        let option = Form {
            save: "-a".into(),
            target: "./hello".into(),
            ..form(Kind::LldbLaunch)
        };
        assert!(build(&option).is_err());
    }

    #[test]
    fn what_the_terminal_paste_refuses_is_refused_in_every_field() {
        // A bidi override, a zero-width space, a tab, a line break inside a one-line field.
        for bad in ["a\u{202e}b", "a\u{200b}b", "a\tb", "a\u{a0}b", "a\u{feff}b"] {
            let mut forms = vec![
                Form {
                    target: bad.into(),
                    ..form(Kind::LldbLaunch)
                },
                Form {
                    target: "x".into(),
                    args: bad.into(),
                    ..form(Kind::LldbLaunch)
                },
                Form {
                    target: "x".into(),
                    save: bad.into(),
                    ..form(Kind::LldbLaunch)
                },
                Form {
                    process: bad.into(),
                    ..form(Kind::LldbAttach)
                },
                Form {
                    functions: bad.into(),
                    target: "x".into(),
                    ..form(Kind::FridaTrace)
                },
                Form {
                    script: bad.into(),
                    target: "x".into(),
                    ..form(Kind::Frida)
                },
                Form {
                    target: bad.into(),
                    ..form(Kind::Dtruss)
                },
                Form {
                    probe: bad.into(),
                    ..form(Kind::Dtrace)
                },
                Form {
                    process: bad.into(),
                    ..form(Kind::Sample)
                },
                Form {
                    args: bad.into(),
                    ..form(Kind::FsUsage)
                },
                Form {
                    predicate: bad.into(),
                    ..form(Kind::LogStream)
                },
            ];
            forms.push(Form {
                symbol: bad.into(),
                target: "x".into(),
                ..form(Kind::LldbLaunch)
            });
            for f in forms {
                let err = build(&f).expect_err(&format!("{:?} {bad:?}", f.kind));
                assert!(
                    err.contains("control or invisible") || err.contains("only letters"),
                    "{err}"
                );
            }
        }
        // Anything the builder accepts is something the paste accepts.
        let ok = Form {
            target: "./h\u{e9}llo".into(),
            ..form(Kind::LldbLaunch)
        };
        let cmd = build(&ok).unwrap();
        assert_eq!(pty::first_unreviewable_char(&cmd), None);
    }

    #[test]
    fn missing_and_option_like_values_say_what_to_fix() {
        assert_eq!(
            build(&form(Kind::LldbLaunch)),
            Err("Fill in program.".to_string())
        );
        let dash = Form {
            target: "-x".into(),
            ..form(Kind::LldbLaunch)
        };
        assert!(build(&dash).unwrap_err().contains("option"));
        let bad_sym = Form {
            target: "x".into(),
            symbol: "a;b".into(),
            ..form(Kind::LldbLaunch)
        };
        assert!(build(&bad_sym).is_err());
        let secs = Form {
            process: "1".into(),
            duration: "0".into(),
            ..form(Kind::Sample)
        };
        assert!(build(&secs).unwrap_err().contains("1 to 300"));
        assert!(build(&form(Kind::FridaTrace)).is_err());
        let pid = Form {
            process: "99999999999".into(),
            ..form(Kind::LldbAttach)
        };
        assert!(build(&pid).is_err());
    }
}
