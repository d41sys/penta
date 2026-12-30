//! What the command line prints. These stand in for the standard macros, which panic when
//! the pipe they write into is closed: the words are dropped and the command goes on, so
//! `penta-cli proxy | head -1` keeps proxying and a command that only prints ends quietly.

use std::fmt::Arguments;
use std::io::{ErrorKind, Write};
use std::sync::atomic::{AtomicBool, Ordering};

/// Set when output was lost to something other than a closed pipe, a full disk say.
static LOST: AtomicBool = AtomicBool::new(false);

pub(crate) fn write(mut to: impl Write, words: Arguments<'_>) {
    if let Err(e) = to.write_fmt(words)
        && e.kind() != ErrorKind::BrokenPipe
    {
        LOST.store(true, Ordering::Relaxed);
    }
}

/// Whether the command must fail because its output did not all arrive.
pub(crate) fn lost() -> bool {
    LOST.load(Ordering::Relaxed)
}

macro_rules! print {
    ($($words:tt)*) => {
        $crate::out::write(std::io::stdout().lock(), format_args!($($words)*))
    };
}

macro_rules! println {
    () => {
        print!("\n")
    };
    ($($words:tt)*) => {
        print!("{}\n", format_args!($($words)*))
    };
}

macro_rules! eprintln {
    ($($words:tt)*) => {
        $crate::out::write(
            std::io::stderr().lock(),
            format_args!("{}\n", format_args!($($words)*)),
        )
    };
}
