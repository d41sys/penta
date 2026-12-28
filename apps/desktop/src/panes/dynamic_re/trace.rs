//! Trace and log output as a table: the lines of `dtruss`, `frida-trace`, `lldb`, `fs_usage` and
//! `log stream --style compact` become rows of time, process, call, arguments and result, and
//! the quoted strings and paths in the arguments become a list of runtime strings.
//!
//! The text is cut at [`MAX_BYTES`] and the rows at [`MAX_ROWS`], each field at [`MAX_FIELD`]
//! characters, so what a 50 MB trace costs is fixed. Call this off the UI thread.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;

/// The most text read; the rest of a longer trace is left out and the table says so.
pub const MAX_BYTES: usize = 16 * 1024 * 1024;
/// The most rows kept.
pub const MAX_ROWS: usize = 100_000;
/// The most characters of one field kept.
pub const MAX_FIELD: usize = 512;
/// The most runtime strings kept.
pub const MAX_STRINGS: usize = 5_000;
/// The longest line looked at; the rest of it is ignored.
const MAX_LINE: usize = 8 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    Dtruss,
    FridaTrace,
    Lldb,
    FsUsage,
    LogStream,
}

impl Format {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Dtruss => "dtruss",
            Self::FridaTrace => "frida-trace",
            Self::Lldb => "lldb",
            Self::FsUsage => "fs_usage",
            Self::LogStream => "log stream",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub time: String,
    pub process: String,
    pub call: String,
    pub args: String,
    pub result: String,
}

impl Row {
    /// Whether `needle` (lower case) is in the process, call, arguments or result.
    pub fn matches(&self, needle: &str) -> bool {
        [&self.process, &self.call, &self.args, &self.result]
            .iter()
            .any(|f| f.to_lowercase().contains(needle))
    }
}

/// A string seen in the arguments, with how often and the call it was first seen in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeString {
    pub value: String,
    pub count: u32,
    pub call: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Parsed {
    pub rows: Vec<Row>,
    pub strings: Vec<RuntimeString>,
    /// Lines read, and how many of them were no row.
    pub lines: usize,
    pub skipped: usize,
    /// Rows per format, in the order first seen.
    pub formats: Vec<(Format, usize)>,
    /// Text or rows were left out because of the bounds.
    pub truncated: bool,
}

macro_rules! re {
    ($name:ident, $pat:expr) => {
        static $name: LazyLock<Regex> = LazyLock::new(|| match Regex::new($pat) {
            Ok(re) => re,
            // A pattern written here that does not compile is a bug found by the first test.
            Err(e) => panic!("trace pattern {}: {e}", stringify!($name)),
        });
    };
}

re!(
    LOG,
    r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+)(?:[+-]\d{4})?\s+([A-Z][a-z]?)\s+([^\s\[]+)\[(\d+):\w+\]\s+(?:\[([^\]]+)\]\s+)?(.*)$"
);
re!(
    FS,
    r"^(\d\d:\d\d:\d\d\.\d+)\s+(\S+)\s+(.*?)\s+(\d+\.\d+)(?:\s+W)?\s+(\S+)\s*$"
);
re!(FRIDA_TID, r"^\s*/\*\s*TID\s+(0x[0-9a-fA-F]+|\d+)\s*\*/\s*$");
re!(
    FRIDA,
    r"^\s*(\d+) ms\s+(?:\|\s*)*([A-Za-z_][\w$.:]*)\((.*?)\)(?:\s*=>\s*(.*?))?\s*$"
);
re!(
    LLDB_FRAME,
    r"^\s*\*?\s*frame #(\d+): (0x[0-9a-fA-F]+)(?:\s+(.*?))?\s*$"
);
re!(
    LLDB_PROCESS,
    r"^Process (\d+) (launched|stopped|resuming|exited|detached)(?::?\s*(.*))?$"
);
re!(
    LLDB_STOP,
    r"^\s*\*?\s*thread #(\d+)\b.*stop reason = (.*?)\s*$"
);
re!(
    LLDB_IMAGE,
    r"^\[\s*(\d+)\]\s+[0-9A-Fa-f-]{8,}\s+(0x[0-9a-fA-F]+)\s+(\S.*?)\s*$"
);
re!(
    DTRUSS,
    r"^\s*(?:(\d+)/(?:0x[0-9a-fA-F]+|\d+):?\s+)?(?:(\d+(?:\.\d+)?)\s+)?([A-Za-z_][\w$]*)\((.*)\)\s+=\s+(.*?)\s*$"
);
re!(QUOTED, r#""((?:[^"\\]|\\.)+)""#);
re!(PATH, r"(?:^|\s)(/[^\s]+)");

fn cut(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((at, _)) => format!("{}…", &s[..at]),
        None => s.to_string(),
    }
}

fn row(time: &str, process: &str, call: &str, args: &str, result: &str) -> Row {
    Row {
        time: cut(time, MAX_FIELD),
        process: cut(process, MAX_FIELD),
        call: cut(call, MAX_FIELD),
        args: cut(args, MAX_FIELD),
        result: cut(result, MAX_FIELD),
    }
}

/// Reads per-line state across the text: frida-trace names the thread on its own line.
#[derive(Default)]
struct Context {
    thread: String,
}

fn parse_line(line: &str, ctx: &mut Context) -> Option<(Format, Row)> {
    let line = line.trim_end();
    if line.trim().is_empty() {
        return None;
    }
    let first = line.trim_start().as_bytes().first().copied()?;
    if first.is_ascii_digit() {
        if let Some(c) = LOG.captures(line) {
            let subsystem = c.get(5).map_or("log", |m| m.as_str());
            let process = format!("{}[{}]", &c[3], &c[4]);
            return Some((
                Format::LogStream,
                row(&c[1], &process, subsystem, &c[6], &c[2]),
            ));
        }
        if let Some(c) = FS.captures(line) {
            let args = c[3].trim();
            let result = match args.strip_prefix('[').and_then(|r| r.split_once(']')) {
                Some((errno, _)) => format!("errno {}", errno.trim()),
                None => format!("{}s", &c[4]),
            };
            return Some((Format::FsUsage, row(&c[1], &c[5], &c[2], args, &result)));
        }
    }
    if let Some(c) = FRIDA_TID.captures(line) {
        ctx.thread = format!("tid {}", &c[1]);
        return None;
    }
    if let Some(c) = FRIDA.captures(line) {
        let time = format!("{} ms", &c[1]);
        return Some((
            Format::FridaTrace,
            row(
                &time,
                &ctx.thread,
                &c[2],
                &c[3],
                c.get(4).map_or("", |m| m.as_str()),
            ),
        ));
    }
    if let Some(c) = LLDB_FRAME.captures(line) {
        let rest = c.get(3).map_or("", |m| m.as_str());
        let (module, rest) = match rest.split_once('`') {
            Some((m, r)) if !m.contains(' ') => (m, r),
            _ => ("", rest),
        };
        let (call, at) = match rest.split_once(" at ") {
            Some((f, loc)) => (f.trim(), Some(loc.trim())),
            None => (rest.trim(), None),
        };
        let args = match at {
            Some(loc) => format!("{} at {loc}", &c[2]),
            None => c[2].to_string(),
        };
        let call = if call.is_empty() { "frame" } else { call };
        let result = format!("frame #{}", &c[1]);
        return Some((Format::Lldb, row("", module, call, &args, &result)));
    }
    if let Some(c) = LLDB_PROCESS.captures(line) {
        let detail = c.get(3).map_or("", |m| m.as_str());
        let (args, result) = if &c[2] == "exited" {
            ("", detail)
        } else {
            (detail, "")
        };
        return Some((Format::Lldb, row("", &c[1], &c[2], args, result)));
    }
    if let Some(c) = LLDB_STOP.captures(line) {
        let process = format!("thread #{}", &c[1]);
        return Some((Format::Lldb, row("", &process, "stop", &c[2], "")));
    }
    if let Some(c) = LLDB_IMAGE.captures(line) {
        let name = c[3].rsplit('/').next().unwrap_or(&c[3]);
        return Some((Format::Lldb, row("", name, "image", &c[3], &c[2])));
    }
    if line.contains("SYSCALL(args)") {
        return None;
    }
    if let Some(c) = DTRUSS.captures(line) {
        let time = c.get(2).map_or("", |m| m.as_str());
        let process = c.get(1).map_or("", |m| m.as_str());
        return Some((
            Format::Dtruss,
            row(time, process, &c[3], &c[4], c[5].trim()),
        ));
    }
    None
}

/// The strings in `args`: what is between double quotes (a trailing `\0` is the end of a C
/// string, not part of it), and for `fs_usage` the paths.
fn strings_of(format: Format, args: &str) -> Vec<String> {
    let found: Vec<String> = match format {
        Format::FsUsage => PATH.captures_iter(args).map(|c| c[1].to_string()).collect(),
        Format::LogStream | Format::Lldb => Vec::new(),
        Format::Dtruss | Format::FridaTrace => QUOTED
            .captures_iter(args)
            .map(|c| c[1].trim_end_matches("\\0").to_string())
            .collect(),
    };
    found
        .into_iter()
        .filter(|s| s.chars().count() >= 4 && s.chars().all(|c| !c.is_control()))
        .collect()
}

/// Reads `text` (at most [`MAX_BYTES`] of it) into rows and runtime strings.
pub fn parse(text: &str) -> Parsed {
    let mut out = Parsed::default();
    let mut end = text.len().min(MAX_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    out.truncated = end < text.len();
    let mut ctx = Context::default();
    let mut counts: HashMap<Format, usize> = HashMap::new();
    let mut order: Vec<Format> = Vec::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    for raw in text[..end].lines() {
        out.lines += 1;
        let line = match raw.char_indices().nth(MAX_LINE) {
            Some((at, _)) => &raw[..at],
            None => raw,
        };
        let Some((format, row)) = parse_line(line, &mut ctx) else {
            if !line.trim().is_empty() {
                out.skipped += 1;
            }
            continue;
        };
        if out.rows.len() >= MAX_ROWS {
            out.truncated = true;
            break;
        }
        for s in strings_of(format, &row.args) {
            let s = cut(&s, MAX_FIELD);
            if let Some(&at) = seen.get(&s) {
                out.strings[at].count += 1;
            } else if out.strings.len() < MAX_STRINGS {
                seen.insert(s.clone(), out.strings.len());
                out.strings.push(RuntimeString {
                    value: s,
                    count: 1,
                    call: row.call.clone(),
                });
            }
        }
        let n = counts.entry(format).or_insert(0);
        if *n == 0 {
            order.push(format);
        }
        *n += 1;
        out.rows.push(row);
    }
    out.formats = order.into_iter().map(|f| (f, counts[&f])).collect();
    out
}

/// The rows (places in `rows`) whose process, call, arguments or result hold `filter`, in
/// order; every row for an empty filter.
pub fn filtered(rows: &[Row], filter: &str) -> Vec<u32> {
    let needle = filter.trim().to_lowercase();
    rows.iter()
        .enumerate()
        .filter(|(_, r)| needle.is_empty() || r.matches(&needle))
        .map(|(i, _)| i as u32)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DTRUSS: &str = "  PID/THRD  RELATIVE  SYSCALL(args) \t\t = return\n\
  4242/0x1f2:  open(\"/etc/hosts\\0\", 0x0, 0x0)\t\t = 3 0\n\
  4242/0x1f2:  read(0x3, 0x7ffee1c0, 0x1000)\t\t = 512 0\n\
  4242/0x1f2:  open(\"/nope/file\\0\", 0x0, 0x0)\t\t = -1 Err#2\n";

    const FRIDA: &str = "Instrumenting...\n\
open: Auto-generated handler at \"/tmp/__handlers__/libc.so/open.js\"\n\
Started tracing 2 functions. Press Ctrl+C to stop.\n\
           /* TID 0x103 */\n\
  6045 ms  open(path=\"/etc/hosts\", oflag=0x0)\n\
  6046 ms     | read(fd=3, buf=0x7ff0, count=4096) => 512\n";

    const LLDB: &str = "(lldb) target create \"hello\"\n\
Process 777 launched: '/tmp/hello' (arm64)\n\
* thread #1, queue = 'com.apple.main-thread', stop reason = EXC_BAD_ACCESS (code=1, address=0x0)\n\
  * frame #0: 0x0000000100003f50 hello`crash_here + 16 at main.c:5:3\n\
    frame #1: 0x0000000100003f8c hello`main + 28 at main.c:9:5\n\
    frame #2: 0x000000019b5c0274 dyld`start + 2840\n\
[  0] 5B3C0000-0000-0000-0000-000000000000 0x0000000100000000 /tmp/hello\n\
Process 777 exited with status = 0 (0x00000000)\n";

    #[test]
    fn dtruss_lines_become_calls_with_their_results_and_strings() {
        let p = parse(DTRUSS);
        assert_eq!(p.rows.len(), 3, "{p:?}");
        let open = &p.rows[0];
        assert_eq!(open.process, "4242");
        assert_eq!(open.call, "open");
        assert_eq!(open.args, "\"/etc/hosts\\0\", 0x0, 0x0");
        assert_eq!(open.result, "3 0");
        assert_eq!(p.rows[2].result, "-1 Err#2");
        let values: Vec<&str> = p.strings.iter().map(|s| s.value.as_str()).collect();
        assert_eq!(values, ["/etc/hosts", "/nope/file"]);
        assert_eq!(p.formats, vec![(Format::Dtruss, 3)]);
        // The header line is no row, and it counts as one that was not understood.
        assert_eq!(p.skipped, 1);
    }

    #[test]
    fn frida_trace_lines_take_the_thread_and_the_return_value() {
        let p = parse(FRIDA);
        assert_eq!(p.rows.len(), 2, "{p:?}");
        assert_eq!(
            p.rows[0],
            Row {
                time: "6045 ms".into(),
                process: "tid 0x103".into(),
                call: "open".into(),
                args: "path=\"/etc/hosts\", oflag=0x0".into(),
                result: String::new(),
            }
        );
        assert_eq!(p.rows[1].call, "read");
        assert_eq!(p.rows[1].result, "512");
        assert_eq!(p.strings.len(), 1);
        assert_eq!(p.strings[0].value, "/etc/hosts");
    }

    #[test]
    fn lldb_output_gives_launch_stop_frames_images_and_exit() {
        let p = parse(LLDB);
        let calls: Vec<&str> = p.rows.iter().map(|r| r.call.as_str()).collect();
        assert_eq!(
            calls,
            [
                "launched",
                "stop",
                "crash_here + 16",
                "main + 28",
                "start + 2840",
                "image",
                "exited"
            ],
            "{p:?}"
        );
        assert_eq!(p.rows[0].process, "777");
        assert_eq!(p.rows[0].args, "'/tmp/hello' (arm64)");
        assert!(p.rows[1].args.starts_with("EXC_BAD_ACCESS"));
        assert_eq!(p.rows[2].process, "hello");
        assert_eq!(p.rows[2].args, "0x0000000100003f50 at main.c:5:3");
        assert_eq!(p.rows[2].result, "frame #0");
        assert_eq!(p.rows[4].args, "0x000000019b5c0274");
        assert_eq!(p.rows[5].args, "/tmp/hello");
        assert!(p.rows[6].result.starts_with("with status = 0"));
        // The echoed command is the one line that is no row.
        assert_eq!(p.skipped, 1);
    }

    #[test]
    fn fs_usage_and_log_stream_lines_are_rows() {
        let text = "12:34:56.789  open   F=4  (R_____)  /etc/hosts   0.000123 W cat.4242\n\
12:34:56.790  stat   [  2] No such file or directory  /nope   0.000010 W cat.4242\n\
2026-12-16 10:11:12.123 Df  syslogd[88:1f] [com.apple.asl:db] opened store\n";
        let p = parse(text);
        assert_eq!(p.rows.len(), 3, "{p:?}");
        assert_eq!(p.rows[0].call, "open");
        assert_eq!(p.rows[0].process, "cat.4242");
        assert_eq!(p.rows[0].result, "0.000123s");
        assert_eq!(p.rows[1].result, "errno 2");
        assert_eq!(p.rows[2].process, "syslogd[88]");
        assert_eq!(p.rows[2].call, "com.apple.asl:db");
        assert_eq!(p.rows[2].args, "opened store");
        assert_eq!(p.rows[2].result, "Df");
        let values: Vec<&str> = p.strings.iter().map(|s| s.value.as_str()).collect();
        assert_eq!(values, ["/etc/hosts", "/nope"]);
    }

    #[test]
    fn a_repeated_string_is_counted_once() {
        let text = "  1/0x1:  open(\"/etc/hosts\\0\", 0x0)\t = 3 0\n\
  1/0x1:  stat(\"/etc/hosts\\0\", 0x0)\t = 0 0\n";
        let p = parse(text);
        assert_eq!(p.strings.len(), 1);
        assert_eq!(p.strings[0].count, 2);
        assert_eq!(p.strings[0].call, "open");
    }

    #[test]
    fn the_filter_keeps_matching_rows_in_order() {
        let p = parse(DTRUSS);
        assert_eq!(filtered(&p.rows, "READ"), vec![1]);
        assert_eq!(filtered(&p.rows, "open"), vec![0, 2]);
        assert_eq!(filtered(&p.rows, "  "), vec![0, 1, 2]);
        assert!(filtered(&p.rows, "zzz").is_empty());
    }

    #[test]
    fn a_50_mb_trace_is_cut_at_the_bounds() {
        let line = "  4242/0x1f2:  open(\"/etc/hosts\\0\", 0x0, 0x0)\t\t = 3 0\n";
        let text = line.repeat(50 * 1024 * 1024 / line.len());
        assert!(text.len() >= 50 * 1024 * 1024 - line.len());
        let started = std::time::Instant::now();
        let p = parse(&text);
        assert!(p.truncated);
        assert_eq!(p.rows.len(), MAX_ROWS);
        assert!(p.lines <= MAX_BYTES / line.len() + 1);
        assert_eq!(p.strings.len(), 1);
        assert_eq!(p.strings[0].count as usize, MAX_ROWS);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_very_long_field_is_cut() {
        let text = format!("  1/0x1:  write(\"{}\", 0x1)\t = 1 0\n", "a".repeat(5000));
        let p = parse(&text);
        assert!(p.rows[0].args.chars().count() <= MAX_FIELD + 1);
    }
}
