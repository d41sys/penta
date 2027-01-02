//! The terminal's screen: a VT emulator (`vt100`) fed with the PTY's bytes, and the rows that
//! scrolled off the top of its main screen, kept as styled runs so the pane can draw them
//! without asking the emulator again.

use std::collections::VecDeque;
use std::num::NonZeroU16;
use std::ops::Range;
use std::sync::Arc;

use super::blocks::{Blocks, Mark, Placed};

/// Rows of scrollback a session keeps unless Settings › Terminal says otherwise.
pub(crate) use settings::terminal::SCROLLBACK_ROWS;
/// Answers given at most per `Screen::feed`: a stream of questions gets this many.
pub(super) const MAX_REPLIES: usize = 16;

/// A colour as the program asked for it: the terminal's default, one of the 256 indexed colours
/// (0..16 are the ANSI ones the theme draws), or an exact RGB.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Ink {
    #[default]
    Default,
    Index(u8),
    Rgb(u8, u8, u8),
}

impl From<vt100::Color> for Ink {
    fn from(c: vt100::Color) -> Ink {
        match c {
            vt100::Color::Default => Ink::Default,
            vt100::Color::Idx(i) => Ink::Index(i),
            vt100::Color::Rgb(r, g, b) => Ink::Rgb(r, g, b),
        }
    }
}

/// How a run of cells is drawn.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Style {
    pub fg: Ink,
    pub bg: Ink,
    pub bold: bool,
    pub dim: bool,
    pub italic: bool,
    pub underline: bool,
    pub inverse: bool,
}

impl Style {
    fn of(cell: &vt100::Cell) -> Style {
        Style {
            fg: cell.fgcolor().into(),
            bg: cell.bgcolor().into(),
            bold: cell.bold(),
            dim: cell.dim(),
            italic: cell.italic(),
            underline: cell.underline(),
            inverse: cell.inverse(),
        }
    }

    /// Whether a blank cell of this style shows anything (a fill, an underline).
    fn marks_blank(self) -> bool {
        self.bg != Ink::Default || self.inverse || self.underline
    }
}

/// Neighbouring cells of one style: one text element when drawn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Run {
    pub text: String,
    /// How many columns the run covers (a wide character takes two).
    pub cells: u16,
    pub style: Style,
    /// The run is the one cell under the cursor.
    pub cursor: bool,
}

/// One row of the screen or the scrollback.
pub(super) type Line = Vec<Run>;

/// A row of the scrollback or the screen.
#[derive(Debug)]
struct HRow {
    line: Line,
    /// The terminal wrapped it: its text goes on in the next row.
    wrapped: bool,
    /// Only its last cell is empty. A wide character that does not fit there goes to the next
    /// row, and the emulator does not count that as wrapped.
    gap: bool,
    /// The columns where its wide characters start.
    wide: Vec<u16>,
}

/// Whether the text of `rows[i]` may go on in the row after it although the emulator did not
/// wrap it: a wide character did not fit in its last cell. A line that ends one cell before the
/// edge, with a wide character first on the next line, looks the same. So only a transcript
/// takes the two for one line, where a secret must not be cut in two, and the terminal does not.
/// `parted` has the rows, by absolute number, that this was true of in a grid of another width;
/// `first` is the number of `rows[0]`.
fn parts(rows: &[Arc<HRow>], parted: &[u64], first: u64, i: usize) -> bool {
    let ends = |row: &Arc<HRow>| row.gap || parted.binary_search(&(first + i as u64)).is_ok();
    rows.get(i).is_some_and(ends)
        && rows
            .get(i + 1)
            .is_some_and(|next| next.wide.first() == Some(&0))
}

/// A row whose text may go on in the next one (see [`parts`]), which its width no longer tells
/// since the grid got another.
struct Parted {
    /// Its absolute number then. A program that inserts or deletes rows moves it, and nothing
    /// says so, so both texts are kept to know the two rows by.
    row: u64,
    before: String,
    after: String,
}

impl Parted {
    /// Whether `row` and `next` are still the two rows. More may have been typed after them, or
    /// taken back.
    fn is(&self, row: Option<&Arc<HRow>>, next: Option<&Arc<HRow>>) -> bool {
        let (Some(row), Some(next)) = (row, next) else {
            return false;
        };
        let after = line_text(&next.line);
        line_text(&row.line) == self.before
            && !after.is_empty()
            && (after.starts_with(&self.after) || self.after.starts_with(&after))
    }
}

/// Which of the `parted` rows still go on in the next one, and the rows to leave out because of
/// the others: those at their place when they may still be one line, and the rows that have the
/// text of one half, at most `height` rows away: a program moves rows only within the screen.
/// `first` is the number of `rows[0]`.
fn settle(
    parted: &[Parted],
    rows: &[Arc<HRow>],
    first: u64,
    height: u16,
) -> (Vec<u64>, Vec<Range<u64>>) {
    let (mut joined, mut out) = (Vec::new(), Vec::new());
    let height = u64::from(height);
    for p in parted {
        let at = p.row.checked_sub(first).map(|i| i as usize);
        let row = |after: usize| at.and_then(|i| rows.get(i + after));
        if p.is(row(0), row(1)) {
            joined.push(p.row);
            continue;
        }
        if row(1).is_some_and(|next| next.wide.first() == Some(&0)) {
            out.push(p.row..p.row + 2);
        }
        let from = p.row.saturating_sub(height).max(first);
        let near = rows.iter().zip(first..).skip((from - first) as usize);
        for (row, abs) in near.take_while(|(_, abs)| *abs <= p.row + 1 + height) {
            let text = line_text(&row.line);
            if !p.before.is_empty() && text == p.before
                || !p.after.is_empty() && text.starts_with(&p.after)
            {
                out.push(abs..abs + 1);
            }
        }
    }
    (joined, out)
}

/// A logical line that is put out again: the row it started at, the one it starts at now, and
/// the cells its wide characters start at.
struct Start {
    old: u64,
    new: u64,
    wide: Vec<usize>,
}

/// The cell of a line in a grid of `cols` columns that holds the line's cell `offset`. A wide
/// character (`wide` has the cell each starts at) that would start in the last column goes to
/// the next row, and everything after it moves on by one.
fn landed(wide: &[usize], offset: usize, cols: usize) -> usize {
    let mut moved = 0;
    for at in wide.iter().take_while(|at| **at <= offset) {
        if (at + moved) % cols == cols - 1 {
            moved += 1;
        }
    }
    offset + moved
}

/// The rows a screen held when it was asked, to be read away from the UI thread.
pub(super) struct Rows {
    /// The absolute number of `rows[0]`.
    first: u64,
    rows: Vec<Arc<HRow>>,
    /// The rows of [`Screen::parted`] that still go on in the next one.
    parted: Vec<u64>,
    /// Lines that are not whole any more, by their rows: those of [`Screen::torn`], the halves
    /// of [`Screen::parted`] that were moved or changed, and the rest of a line whose start is
    /// gone.
    torn: Vec<Range<u64>>,
    /// Some of them are of the first two kinds.
    resized: bool,
}

impl Rows {
    /// Whether the line of `rows[i]` goes on in the row after it.
    fn goes_on(&self, i: usize) -> bool {
        self.rows.get(i).is_some_and(|row| row.wrapped)
            || parts(&self.rows, &self.parted, self.first, i)
    }

    /// The text of the lines that have a row in `range`, each with the rows the terminal
    /// wrapped put together again, so that what was printed as one line is one line. A line that
    /// is not whole is left out: half a secret would not be known for one.
    pub fn text(&self, range: Range<u64>) -> String {
        let mut out = String::new();
        let mut line_start = 0;
        let at = |abs: u64| (abs.saturating_sub(self.first) as usize).min(self.rows.len());
        let (mut from, mut to) = (at(range.start), at(range.end));
        if from >= to {
            return out;
        }
        while from > 0 && self.goes_on(from - 1) {
            from -= 1;
        }
        while to < self.rows.len() && self.goes_on(to - 1) {
            to += 1;
        }
        for (i, row) in self.rows.iter().enumerate().take(to).skip(from) {
            let abs = self.first + i as u64;
            if self.torn.iter().any(|t| t.contains(&abs)) {
                continue;
            }
            out.extend(row.line.iter().map(|run| run.text.as_str()));
            if !self.goes_on(i) {
                let kept = out[line_start..].trim_end().len();
                out.truncate(line_start + kept);
                out.push('\n');
                line_start = out.len();
            }
        }
        out.truncate(out.trim_end().len());
        if !out.is_empty() {
            out.push('\n');
        }
        out
    }

    /// Whether lines are left out because they may not be whole since the grid was resized.
    pub fn resized(&self) -> bool {
        self.resized
    }

    /// Whether anything is left out.
    pub fn leaves_out(&self) -> bool {
        !self.torn.is_empty()
    }
}

/// The plain text of `line`, without the blanks at its end.
pub(super) fn line_text(line: &[Run]) -> String {
    let mut s: String = line.iter().map(|r| r.text.as_str()).collect();
    s.truncate(s.trim_end().len());
    s
}

/// What the emulator tells the screen as it parses.
#[derive(Default)]
struct Hooks {
    /// The main screen's scrollback rows the emulator let go of (the oldest past the bound, or
    /// all of them on `CSI 3 J`).
    dropped: usize,
    /// Answers to the program's questions, in the order asked, for the PTY.
    replies: Vec<u8>,
    /// How many answers `replies` holds.
    answered: usize,
    /// `Screen::gone` as of the last sync: with the rows the emulator holds and the ones it let
    /// go of since, it gives the absolute number of the screen's first row.
    gone: u64,
}

impl Hooks {
    /// The absolute number of the emulator's row `row` right now.
    fn absolute(&self, screen: &vt100::Screen, row: u16) -> u64 {
        self.gone + screen.scrollback_len() as u64 + self.dropped as u64 + u64::from(row)
    }
}

impl vt100::Callbacks for Hooks {
    fn on_scroll(&mut self, _: vt100::capture::RowContents<'_>, alternate_screen: bool) {
        if !alternate_screen {
            self.dropped += 1;
        }
    }

    // The emulator's parser keeps a sequence split across reads until its last byte, so each
    // question is seen whole, and at the point in the stream where it was asked: a cursor
    // position is where the cursor was then.
    fn unhandled_csi(
        &mut self,
        screen: &mut vt100::Screen,
        i1: Option<u8>,
        _i2: Option<u8>,
        params: &[&[u16]],
        c: char,
    ) {
        if self.answered < MAX_REPLIES
            && let Some(reply) = reply_to(screen, i1, params, c)
        {
            self.replies.extend_from_slice(reply.as_bytes());
            self.answered += 1;
        }
    }
}

/// The cursor's (row, column), inside the grid. After a character in the last column the
/// emulator holds the column one past the edge until the next character wraps; an xterm
/// shows and reports the cursor in the last column then, and so does this.
fn cursor_on_grid(screen: &vt100::Screen) -> (u16, u16) {
    let (rows, cols) = screen.size();
    let (row, col) = screen.cursor_position();
    (row.min(rows.get() - 1), col.min(cols.get() - 1))
}

/// The answer an xterm gives to the query `CSI <i1> <params> <c>`, or `None` when it is not
/// a query this terminal answers.
fn reply_to(screen: &vt100::Screen, i1: Option<u8>, params: &[&[u16]], c: char) -> Option<String> {
    let first = params.first().and_then(|p| p.first()).copied().unwrap_or(0);
    let (row, col) = cursor_on_grid(screen);
    match (i1, c, first) {
        // Device status: all is well.
        (None, 'n', 5) => Some("\x1b[0n".into()),
        // Cursor position, from 1, and the DEC private form.
        (None, 'n', 6) => Some(format!("\x1b[{};{}R", row + 1, col + 1)),
        (Some(b'?'), 'n', 6) => Some(format!("\x1b[?{};{}R", row + 1, col + 1)),
        // Primary device attributes: a VT100 with advanced video.
        (None, 'c', 0) => Some("\x1b[?1;2c".into()),
        // Secondary device attributes: terminal type 0 (VT100), version 10, no ROM cartridge.
        (Some(b'>'), 'c', 0) => Some("\x1b[>0;10;0c".into()),
        _ => None,
    }
}

pub(super) struct Screen {
    parser: vt100::Parser<Hooks>,
    /// The scrollback the emulator keeps, in rows.
    cap: usize,
    /// What the shell's hooks said: one block per command.
    blocks: Blocks,
    /// The main screen's scrollback, oldest first, mirrored from the emulator's.
    history: VecDeque<Arc<HRow>>,
    /// How many rows have left the front of `history`: the absolute number of `history[0]`.
    gone: u64,
    /// The last row that left was (or may have been) wrapped: the oldest row kept is the rest of
    /// a line whose start is gone.
    cut: bool,
    /// Rows the emulator may have cut, or whose wrap mark it may have dropped, as it resized
    /// them under a full-screen program: where a line ends is not known there. They are known by
    /// their numbers only: a program that inserts or deletes rows later moves them out of these.
    torn: Vec<Range<u64>>,
    /// The halves of lines that only their text tells, in the order of their rows.
    parted: Vec<Parted>,
    /// The first of such rows while the full-screen program is still up.
    tearing: Option<u64>,
    /// Rows of the emulator's main grid or scrollback may be of another width than the grid.
    /// It drops a row's wrap mark when it gives the row another width, and it does that to
    /// every row it holds on, or takes back to, a grid that is resized. So while this is false
    /// a change of height alone is harmless, and while it is true no resize is.
    uneven: bool,
    /// How many rows taller grids may have taken back from the scrollback in that time.
    pulled: u64,
    /// The emulator's main scrollback length when `history` was last brought in line with it.
    /// While the alternate screen is up the emulator reports that screen's (none), so the main
    /// screen's is caught up with when it comes back.
    main_len: usize,
    /// The end of the last chunk, kept back because it may be the start of `CSI 3 J` (see
    /// [`Screen::process`]); it is put in front of the next chunk.
    held: Vec<u8>,
}

/// Where the first `CSI 3 J` in `bytes` starts.
fn find_erase_saved(bytes: &[u8]) -> Option<usize> {
    let mut from = 0;
    while let Some(p) = bytes[from..].iter().position(|&b| b == 0x1b) {
        let i = from + p;
        if bytes[i..].starts_with(b"\x1b[3J") {
            return Some(i);
        }
        from = i + 1;
    }
    None
}

/// How many bytes at the end of `bytes` are the start of a `CSI 3 J` that the next chunk may
/// finish.
fn erase_saved_prefix_len(bytes: &[u8]) -> usize {
    (1..=3.min(bytes.len()))
        .rev()
        .find(|&k| b"\x1b[3J".starts_with(&bytes[bytes.len() - k..]))
        .unwrap_or(0)
}

fn dim(v: u16) -> NonZeroU16 {
    NonZeroU16::new(v).unwrap_or(NonZeroU16::MIN)
}

impl Screen {
    /// A screen of `cols` x `rows` keeping `scrollback` rows of history.
    pub fn new(cols: u16, rows: u16, scrollback: usize) -> Screen {
        Screen {
            parser: vt100::Parser::new_with_callbacks(
                dim(rows),
                dim(cols),
                scrollback,
                Hooks::default(),
            ),
            cap: scrollback,
            blocks: Blocks::default(),
            history: VecDeque::new(),
            gone: 0,
            cut: false,
            torn: Vec::new(),
            parted: Vec::new(),
            tearing: None,
            uneven: false,
            pulled: 0,
            main_len: 0,
            held: Vec::new(),
        }
    }

    pub fn blocks(&self) -> &Blocks {
        &self.blocks
    }

    pub fn blocks_mut(&mut self) -> &mut Blocks {
        &mut self.blocks
    }

    /// The absolute number of the screen's first row.
    pub fn first_screen_row(&self) -> u64 {
        self.gone + self.history_len() as u64
    }

    /// The absolute number of the oldest row kept.
    pub fn first_row(&self) -> u64 {
        self.gone
    }

    /// The absolute number of the row the cursor is on.
    pub fn cursor_row(&self) -> u64 {
        self.first_screen_row() + u64::from(self.cursor_position().0)
    }

    /// Runs the PTY's `bytes` through the emulator. Escape sequences and UTF-8 characters split
    /// across calls are carried over. Returns the answers to the questions the bytes asked
    /// (cursor position, device status, device attributes), to be written back to the PTY.
    /// At most `MAX_REPLIES` answers per call.
    #[cfg(test)]
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<u8> {
        self.feed_marked(bytes, Vec::new())
    }

    /// [`feed`](Screen::feed) with the marks the shell's hooks made, each at the byte offset
    /// in `bytes` where it was printed (ascending): it lands on the row the cursor is on there.
    pub fn feed_marked(&mut self, bytes: &[u8], marks: Vec<(usize, Mark)>) -> Vec<u8> {
        // What a sequence split across two chunks left at the end of the last one goes first.
        let joined;
        let (bytes, shift) = if self.held.is_empty() {
            (bytes, 0)
        } else {
            let shift = self.held.len();
            joined = [self.held.as_slice(), bytes].concat();
            (joined.as_slice(), shift)
        };
        let end = bytes.len() - erase_saved_prefix_len(bytes);
        let held = bytes[end..].to_vec();
        let bytes = &bytes[..end];
        let mut at = 0;
        for (offset, mark) in marks {
            let offset = (offset + shift).clamp(at, bytes.len());
            self.process(&bytes[at..offset]);
            at = offset;
            // A full-screen program is not at a prompt.
            if !self.alternate() {
                let (row, col) = cursor_on_grid(self.parser.screen());
                let row = self.parser.callbacks().absolute(self.parser.screen(), row);
                self.blocks.apply(Placed { mark, row, col });
            }
        }
        self.process(&bytes[at..]);
        self.held = held;
        self.sync();
        self.blocks.forget_before(self.gone);
        let hooks = self.parser.callbacks_mut();
        hooks.answered = 0;
        std::mem::take(&mut hooks.replies)
    }

    /// Runs `bytes` through the emulator, except that the scrollback is the user's record, not
    /// the program's: `CSI 3 J` (what `clear` sends first, to erase it) does not erase it but
    /// moves what the screen holds up into it, so the blocks before a `clear` stay reachable by
    /// scrolling up while the `CSI 2 J` after it empties the screen. The toolbar's Clear erases
    /// the scrollback.
    fn process(&mut self, bytes: &[u8]) {
        let mut rest = bytes;
        while let Some(i) = find_erase_saved(rest) {
            self.parser.process(&rest[..i]);
            rest = &rest[i + 4..];
            if !self.alternate() {
                self.push_screen_up();
            }
        }
        self.parser.process(rest);
    }

    /// Scrolls every row of the screen down to the last one with text, and the cursor's, up into
    /// the scrollback and puts the cursor back where it was on the blank screen.
    fn push_screen_up(&mut self) {
        let rows = self.size().1;
        let (row, col) = cursor_on_grid(self.parser.screen());
        let used = self.used_rows().max(row + 1);
        self.parser
            .process(format!("\x1b[{rows};1H{}", "\n".repeat(usize::from(used))).as_bytes());
        self.parser
            .process(format!("\x1b[{};{}H", row + 1, col + 1).as_bytes());
    }

    /// Takes back the modes a program sets up for itself while it holds the terminal: the
    /// alternate screen, mouse reports, bracketed paste and application cursor keys. Only the
    /// modes that are on are turned off, so the shell's own screen and cursor are left as they
    /// are.
    pub fn end_program_modes(&mut self) {
        let screen = self.parser.screen();
        let mut off: Vec<&[u8]> = Vec::new();
        if screen.alternate_screen() {
            off.push(b"\x1b[?1049l");
        }
        if screen.mouse_protocol_mode() != vt100::MouseProtocolMode::None {
            off.push(b"\x1b[?9l\x1b[?1000l\x1b[?1002l\x1b[?1003l");
        }
        if screen.mouse_protocol_encoding() != vt100::MouseProtocolEncoding::Default {
            off.push(b"\x1b[?1005l\x1b[?1006l");
        }
        if screen.bracketed_paste() {
            off.push(b"\x1b[?2004l");
        }
        if screen.application_cursor() {
            off.push(b"\x1b[?1l");
        }
        if !off.is_empty() {
            self.parser.process(&off.concat());
            self.sync();
        }
    }

    /// The grid is now `cols` x `rows`, as the PTY's is. The main screen is reflowed where its
    /// lines would not stay whole otherwise. Under a full-screen program the emulator cuts or
    /// pads the rows of both screens, and the program redraws its own when the PTY tells it of
    /// the new size; the main screen's are kept as [torn](Screen::torn). A shorter grid pushes
    /// the top rows into the scrollback; a taller one takes them back. The cursor stays inside
    /// the grid.
    pub fn resize(&mut self, cols: u16, rows: u16) {
        let (old_cols, old_rows) = self.size();
        if (cols, rows) == (old_cols, old_rows) {
            return;
        }
        let taller = u64::from(rows.saturating_sub(old_rows));
        // Once rows were let go of, a grid that grows by more rows than are kept gets blank ones
        // above them, and every row's number is another.
        let shifts = |pulled: u64| self.gone > 0 && pulled > self.history.len() as u64;
        if self.alternate() {
            self.pulled += taller;
            self.uneven |= cols != old_cols;
            // A shorter grid may also drop the rows below the main screen's cursor. And when rows
            // were let go of since the last look, it is not known afterwards how many of the
            // missing ones a taller grid took back instead.
            let unseen = self.pulled > 0 && self.parser.callbacks().dropped > 0;
            if self.uneven || rows < old_rows || shifts(self.pulled) || unseen {
                // `history` stands still meanwhile: its end is where the main screen began.
                let first = self.gone + self.history.len() as u64;
                self.tearing = Some(first.saturating_sub(self.pulled).max(self.gone));
            }
        } else {
            let drops_text = rows < old_rows && self.filled_rows() > self.cursor_position().0 + 1;
            if cols != old_cols
                || self.uneven
                || !self.torn.is_empty()
                || !self.parted.is_empty()
                || drops_text
                || shifts(taller)
            {
                self.reflow(cols, rows);
                return;
            }
        }
        self.parser.set_size(dim(rows), dim(cols));
        self.sync();
    }

    /// A new grid: every logical line (rows the terminal wrapped, joined) is put out again at
    /// its width, so wrapped text flows to the new edge and nothing is cut. The marks follow
    /// their rows. The cursor keeps its place in its line. What a program turned on (cursor
    /// keys, paste and mouse modes) is kept.
    fn reflow(&mut self, cols: u16, rows: u16) {
        let (old_cols, old_rows) = self.size();
        let (cur_row, cur_col) = cursor_on_grid(self.parser.screen());
        let used = self.used_rows().max(cur_row + 1).min(old_rows);
        // Every row from the oldest kept, with the absolute number of the first.
        let first = self.gone;
        let mut phys: Vec<Arc<HRow>> = std::mem::take(&mut self.history).into();
        let screen = self.parser.screen();
        phys.extend((0..used).map(|r| Arc::new(row_of(screen, r))));
        let cursor_abs = first + (phys.len() - usize::from(used - cur_row)) as u64;
        let modes = screen.input_mode_formatted();
        let hide = screen.hide_cursor();

        let mut parser = vt100::Parser::new_with_callbacks(
            dim(rows),
            dim(cols),
            self.cap,
            Hooks {
                gone: self.gone,
                ..Hooks::default()
            },
        );
        parser.process(modes.as_bytes());
        let (joined, moved) = settle(&self.parted, &phys, first, old_rows);
        self.torn.extend(moved);
        let mut starts: Vec<Start> = Vec::new();
        let mut parted = Vec::new();
        let mut at = 0;
        while at < phys.len() {
            let mut end = at;
            while end + 1 < phys.len() && phys[end].wrapped {
                end += 1;
            }
            let hooks = parser.callbacks();
            let mut start = Start {
                old: first + at as u64,
                new: hooks.absolute(parser.screen(), parser.screen().cursor_position().0),
                wide: Vec::new(),
            };
            let mut bytes = String::new();
            for (i, row) in phys[at..=end].iter().enumerate() {
                let before = i * usize::from(old_cols);
                let wide = row.wide.iter().map(|col| before + usize::from(*col));
                start.wide.extend(wide);
                for run in &row.line {
                    bytes.push_str(&sgr(run.style));
                    bytes.push_str(&run.text);
                }
            }
            bytes.push_str("\x1b[0m");
            parser.process(bytes.as_bytes());
            starts.push(start);
            if parts(&phys, &joined, first, end) {
                let (row, _) = cursor_on_grid(parser.screen());
                parted.push(parser.callbacks().absolute(parser.screen(), row));
            }
            if end + 1 < phys.len() {
                parser.process(b"\r\n");
            }
            at = end + 1;
        }
        let end_row = {
            let (row, _) = cursor_on_grid(parser.screen());
            parser.callbacks().absolute(parser.screen(), row) + 1
        };
        for torn in &mut self.torn {
            let line = starts.partition_point(|s| s.old <= torn.start);
            let after = starts.partition_point(|s| s.old < torn.end);
            *torn = line.checked_sub(1).map_or(0, |i| starts[i].new)
                ..starts.get(after).map_or(end_row, |s| s.new);
        }
        // Where the cell at an old row and column is now.
        let place = |abs: u64, col: u16| {
            let line = starts.partition_point(|s| s.old <= abs).checked_sub(1);
            let Some(start) = line.map(|i| &starts[i]) else {
                return (0, col);
            };
            let offset = (abs - start.old) as usize * usize::from(old_cols) + usize::from(col);
            let cell = landed(&start.wide, offset, usize::from(cols));
            (
                start.new + (cell / usize::from(cols)) as u64,
                (cell % usize::from(cols)) as u16,
            )
        };
        let (row, col) = place(cursor_abs, cur_col);
        let first_screen = parser.callbacks().absolute(parser.screen(), 0);
        let row = row.saturating_sub(first_screen).min(u64::from(rows) - 1);
        parser.process(format!("\x1b[{};{}H", row + 1, col + 1).as_bytes());
        if hide {
            parser.process(b"\x1b[?25l");
        }
        self.parser = parser;
        self.uneven = false;
        self.parted.clear();
        self.history.clear();
        self.main_len = 0;
        self.sync();
        if !parted.is_empty() {
            let rows = self.held_rows();
            let text = |abs: u64| {
                let i = abs.checked_sub(self.gone)? as usize;
                rows.get(i).map(|row| line_text(&row.line))
            };
            let halves = parted.into_iter().filter_map(|row| {
                Some(Parted {
                    row,
                    before: text(row)?,
                    after: text(row + 1)?,
                })
            });
            self.parted = halves.collect();
        }
        self.blocks.remap(place);
        self.blocks.forget_before(self.gone);
    }

    /// (columns, rows).
    pub fn size(&self) -> (u16, u16) {
        let (rows, cols) = self.parser.screen().size();
        (cols.get(), rows.get())
    }

    /// Whether the text of scrollback row `i` may go on in the row after it.
    fn may_go_on(&self, i: usize) -> bool {
        self.history
            .get(i)
            .is_some_and(|row| row.wrapped || row.gap)
            || self
                .parted
                .binary_search_by_key(&(self.gone + i as u64), |p| p.row)
                .is_ok()
    }

    /// Forgets the halves among the `leaving` oldest rows of the scrollback that are where they
    /// were: they go with their rows. The others may be further down.
    fn forget_parted(&mut self, leaving: usize) {
        let (gone, history) = (self.gone, &self.history);
        self.parted.retain(|p| {
            let at = p.row.checked_sub(gone).map(|i| i as usize);
            at.is_none_or(|i| i >= leaving || !p.is(history.get(i), history.get(i + 1)))
        });
    }

    /// Forgets the scrollback. The alternate screen has none, so it is kept while that is up.
    pub fn clear_history(&mut self) {
        if self.alternate() {
            return;
        }
        self.parser.screen_mut().clear_scrollback();
        self.parser.callbacks_mut().dropped = 0;
        if let Some(last) = self.history.len().checked_sub(1) {
            self.cut = self.may_go_on(last);
        }
        self.forget_parted(self.history.len());
        self.gone += self.history.len() as u64;
        self.parser.callbacks_mut().gone = self.gone;
        self.history.clear();
        self.main_len = 0;
        self.torn.retain(|t| t.end > self.gone);
        self.blocks.forget_before(self.gone);
    }

    /// Brings `history` in line with the emulator's main scrollback.
    fn sync(&mut self) {
        if self.alternate() {
            return;
        }
        let dropped = std::mem::take(&mut self.parser.callbacks_mut().dropped);
        let len = self.parser.screen().scrollback_len();
        if dropped == 0 && len < self.main_len {
            // A taller grid took its newest rows back onto the screen.
            self.history.truncate(len);
        } else {
            // Rows that went up into the scrollback since the last look; of a burst longer
            // than the bound, only the newest are still there.
            let entered = (len + dropped).saturating_sub(self.main_len);
            let fresh = entered.min(len);
            let stale = (self.history.len() + fresh).saturating_sub(len);
            let leaving = stale.min(self.history.len());
            if entered > fresh {
                // Rows went by unseen: how the last of them ended is not known.
                self.cut = true;
            } else if let Some(last) = leaving.checked_sub(1) {
                self.cut = self.may_go_on(last);
            }
            self.forget_parted(leaving);
            self.history.drain(..leaving);
            self.gone += (stale + entered - fresh) as u64;
            let rows = self.scrollback_rows(len - fresh, len);
            self.history.extend(rows);
        }
        self.main_len = len;
        self.parser.callbacks_mut().gone = self.gone;
        self.pulled = 0;
        if let Some(from) = self.tearing.take() {
            let to = self.first_screen_row() + u64::from(self.filled_rows());
            self.torn.push(from..to);
        }
        self.torn.retain(|t| t.start < t.end && t.end > self.gone);
        // A half that was moved down can outlive its place, by no more than `settle` looks for.
        let height = u64::from(self.size().1);
        self.parted.retain(|p| p.row + 1 + height >= self.gone);
    }

    /// The emulator's scrollback rows `from..len` (`len` is its length), read by scrolling its
    /// view back over them a screenful at a time.
    fn scrollback_rows(&mut self, from: usize, len: usize) -> Vec<Arc<HRow>> {
        if from >= len {
            return Vec::new();
        }
        let height = usize::from(self.size().1);
        let mut out = Vec::with_capacity(len - from);
        let mut at = from;
        while at < len {
            // Scrolled back by `len - at`, the view's first row is scrollback row `at`.
            self.parser.screen_mut().set_scrollback(len - at);
            let take = (len - at).min(height);
            let screen = self.parser.screen();
            out.extend((0..take).map(|r| Arc::new(row_of(screen, r as u16))));
            at += take;
        }
        self.parser.screen_mut().set_scrollback(0);
        out
    }

    pub fn alternate(&self) -> bool {
        self.parser.screen().alternate_screen()
    }

    pub fn application_cursor(&self) -> bool {
        self.parser.screen().application_cursor()
    }

    pub fn bracketed_paste(&self) -> bool {
        self.parser.screen().bracketed_paste()
    }

    /// Which pointer events the program asked to be told of, and how to encode them.
    pub fn mouse(&self) -> (vt100::MouseProtocolMode, vt100::MouseProtocolEncoding) {
        let screen = self.parser.screen();
        (
            screen.mouse_protocol_mode(),
            screen.mouse_protocol_encoding(),
        )
    }

    /// The cursor's (row, column) on the screen, or `None` while the program hides it.
    pub fn cursor(&self) -> Option<(u16, u16)> {
        let screen = self.parser.screen();
        (!screen.hide_cursor()).then(|| cursor_on_grid(screen))
    }

    /// The cursor's (row, column), shown or not: where typed text lands.
    pub fn cursor_position(&self) -> (u16, u16) {
        cursor_on_grid(self.parser.screen())
    }

    /// The scrollback rows drawn above the screen: none while the alternate screen is up.
    pub fn history_len(&self) -> usize {
        if self.alternate() {
            0
        } else {
            self.history.len()
        }
    }

    /// The absolute number of scrollback row `i`, stable while the row is kept.
    #[cfg(test)]
    pub fn history_id(&self, i: usize) -> u64 {
        self.gone + i as u64
    }

    pub fn history_line(&self, i: usize) -> Option<&Line> {
        self.history.get(i).map(|h| &h.line)
    }

    /// The text of the row with absolute number `abs`, as the screen or the scrollback holds it.
    pub fn row_text(&self, abs: u64) -> Option<String> {
        let at = abs.checked_sub(self.gone)? as usize;
        let hist = self.history_len();
        if at < hist {
            self.history.get(at).map(|h| line_text(&h.line))
        } else {
            let r = at - hist;
            (r < usize::from(self.size().1)).then(|| line_text(&self.line(r as u16, None)))
        }
    }

    /// The scrollback's rows, shared and not copied, and the main screen's.
    fn held_rows(&self) -> Vec<Arc<HRow>> {
        let screen = self.parser.screen();
        let on_screen = (0..self.size().1).map(|r| Arc::new(row_of(screen, r)));
        self.history.iter().cloned().chain(on_screen).collect()
    }

    /// The rows of the scrollback and the screen, as they are now.
    pub fn rows(&self) -> Rows {
        let held = self.held_rows();
        let (parted, moved) = settle(&self.parted, &held, self.gone, self.size().1);
        let mut torn = self.torn.clone();
        torn.extend(moved);
        let mut rows = Rows {
            first: self.gone,
            rows: held,
            parted,
            torn: Vec::new(),
            resized: !torn.is_empty(),
        };
        let goes_on = |abs: u64| {
            abs.checked_sub(self.gone)
                .is_some_and(|i| rows.goes_on(i as usize))
        };
        // A line that starts above torn rows, or goes on below them, is not whole either.
        if self.cut {
            torn.push(self.gone..self.gone + 1);
        }
        for t in &mut torn {
            while t.start.checked_sub(1).is_some_and(goes_on) {
                t.start -= 1;
            }
            while goes_on(t.end - 1) {
                t.end += 1;
            }
        }
        rows.torn = torn;
        rows
    }

    /// The screen's rows down to the last one with something on it.
    fn filled_rows(&self) -> u16 {
        let screen = self.parser.screen();
        (0..self.size().1)
            .rev()
            .find(|r| !line_of(screen, *r, None, None).is_empty())
            .map_or(0, |r| r + 1)
    }

    /// As [`Screen::filled_rows`], but at least one: what is worth showing of a screen nobody
    /// writes to any more.
    pub fn used_rows(&self) -> u16 {
        self.filled_rows().max(1)
    }

    /// Screen row `row`, with the cell at `cursor` (a column) as a run of its own.
    pub fn line(&self, row: u16, cursor: Option<u16>) -> Line {
        line_of(self.parser.screen(), row, cursor, None)
    }

    /// Everything the view draws, as plain text: the scrollback, then the screen down to its
    /// last row with text.
    pub fn text(&self) -> String {
        let rows = self.size().1;
        let mut lines: Vec<String> = (0..self.history_len())
            .filter_map(|i| self.history.get(i))
            .map(|h| line_text(&h.line))
            .chain((0..rows).map(|r| line_text(&self.line(r, None))))
            .collect();
        while lines.last().is_some_and(String::is_empty) {
            lines.pop();
        }
        let mut out = lines.join("\n");
        if !out.is_empty() {
            out.push('\n');
        }
        out
    }
}

/// Whether `c` is an invisible format character: a direction override or isolate (U+202A..E,
/// U+2066..9, U+200E/F, U+061C), a zero-width space or joiner-less mark (U+200B/C, U+2060..4,
/// U+FEFF). Printed text could hide or reorder what it shows with them (`invoice\u{202E}fdp.exe`
/// reads `invoiceexe.pdf`), so cells drop them: the screen and a copy show the characters in
/// the order they came. The zero-width joiner (U+200D) stays, for emoji.
fn invisible(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200B}'
            | '\u{200C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// A cell's text without its invisible format characters.
fn visible(text: &str) -> std::borrow::Cow<'_, str> {
    if text.chars().any(invisible) {
        text.chars()
            .filter(|c| !invisible(*c))
            .collect::<String>()
            .into()
    } else {
        text.into()
    }
}

/// The runs of `screen`'s visible row `row`. Blank cells at its end are left out, except up to
/// `cursor`, whose cell is a run of its own.
fn line_of(screen: &vt100::Screen, row: u16, cursor: Option<u16>, full: Option<u16>) -> Line {
    let cols = screen.size().1.get();
    let mut end = 0;
    for c in 0..cols {
        if let Some(cell) = screen.cell(row, c)
            && (cell.has_contents() || Style::of(cell).marks_blank())
        {
            end = c + if cell.is_wide() { 2 } else { 1 };
        }
    }
    // The blanks at the end of a full row are part of the text.
    if let Some(full) = full {
        end = full;
    }
    if let Some(at) = cursor {
        end = end.max(at + 1);
    }
    let end = end.min(cols);
    let mut runs: Line = Vec::new();
    let mut c = 0;
    while c < end {
        let Some(cell) = screen.cell(row, c) else {
            break;
        };
        if cell.is_wide_continuation() {
            c += 1;
            continue;
        }
        let width = if cell.is_wide() { 2 } else { 1 };
        let style = Style::of(cell);
        let shown = visible(cell.contents());
        let text = if shown.is_empty() { " " } else { &shown };
        let at_cursor = cursor.is_some_and(|at| (c..c + width).contains(&at));
        match runs.last_mut() {
            Some(run) if run.style == style && !run.cursor && !at_cursor => {
                run.text.push_str(text);
                run.cells += width;
            }
            _ => runs.push(Run {
                text: text.to_string(),
                cells: width,
                style,
                cursor: at_cursor,
            }),
        }
        c += width;
    }
    runs
}

/// Row `row` of the view, with how it joins the rows around it.
fn row_of(screen: &vt100::Screen, row: u16) -> HRow {
    let cols = screen.size().1.get();
    let filled = |col: Option<u16>| {
        col.and_then(|c| screen.cell(row, c))
            .is_some_and(|cell| cell.has_contents() || cell.is_wide_continuation())
    };
    let wrapped = screen.row_wrapped(row);
    let gap = !wrapped && !filled(cols.checked_sub(1)) && filled(cols.checked_sub(2));
    let full = if wrapped {
        Some(cols)
    } else {
        gap.then(|| cols - 1)
    };
    HRow {
        line: line_of(screen, row, None, full),
        wrapped,
        gap,
        wide: (0..cols)
            .filter(|col| screen.cell(row, *col).is_some_and(vt100::Cell::is_wide))
            .collect(),
    }
}

/// The escape sequence that sets `style` from the default one.
fn sgr(style: Style) -> String {
    let mut p: Vec<String> = vec!["0".into()];
    for (on, code) in [
        (style.bold, "1"),
        (style.dim, "2"),
        (style.italic, "3"),
        (style.underline, "4"),
        (style.inverse, "7"),
    ] {
        if on {
            p.push(code.into());
        }
    }
    for (ink, base, bright, extended) in [(style.fg, 30, 90, 38), (style.bg, 40, 100, 48)] {
        match ink {
            Ink::Default => {}
            Ink::Index(i) if i < 8 => p.push((base + u16::from(i)).to_string()),
            Ink::Index(i) if i < 16 => p.push((bright + u16::from(i) - 8).to_string()),
            Ink::Index(i) => p.push(format!("{extended};5;{i}")),
            Ink::Rgb(r, g, b) => p.push(format!("{extended};2;{r};{g};{b}")),
        }
    }
    format!("\x1b[{}m", p.join(";"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn text_rows(s: &Screen) -> Vec<String> {
        s.text().lines().map(str::to_string).collect()
    }

    #[test]
    fn a_resize_reflows_wrapped_text_and_keeps_the_prompt_and_cursor() {
        let mut s = Screen::new(10, 4, 100);
        s.feed(b"aaaa bbbb cccc dddd\r\n$ ls");
        assert_eq!(text_rows(&s), ["aaaa bbbb", "cccc dddd", "$ ls"]);
        s.resize(20, 4);
        assert_eq!(text_rows(&s), ["aaaa bbbb cccc dddd", "$ ls"]);
        assert_eq!(
            s.cursor_position(),
            (1, 4),
            "the cursor stays after the typed text"
        );
        s.resize(6, 4);
        // Narrower: the line flows over more rows, the prompt line is still the last.
        let narrow = text_rows(&s);
        assert!(narrow.len() > 3, "{narrow:?}");
        assert_eq!(narrow.last().unwrap(), "$ ls");
        s.resize(30, 4);
        assert_eq!(text_rows(&s), ["aaaa bbbb cccc dddd", "$ ls"]);
        assert_eq!(s.cursor_position(), (1, 4));
    }

    /// What a person can do to the window in one step, with or without a full-screen program.
    #[derive(Clone, Copy, Debug)]
    enum Step {
        Cols(u16),
        Rows(u16),
        /// A full-screen program starts, or ends if one is up.
        Program,
    }

    #[test]
    fn no_sequence_of_resizes_leaves_a_piece_of_a_line_in_the_text() {
        use Step::{Cols, Program, Rows as Height};
        const STEPS: [Step; 7] = [
            Program,
            Cols(12),
            Cols(20),
            Cols(30),
            Height(3),
            Height(6),
            Height(9),
        ];
        const LENGTH: u32 = 4;
        let secret = "abcdefghijklmnopqrstuvwxyz0123456789ABCD";
        let pieces: Vec<&str> = (0..=secret.len() - 6).map(|i| &secret[i..i + 6]).collect();
        // A scrollback that keeps everything, and one that the lines run out of. The cursor
        // under the text, and moved up into it.
        let below = "\r\n\r\n\r\n\r\n\r\n";
        for (kept, up) in [(100, below), (4, below), (100, "\r\n\r\n\r\n\x1b[4A")] {
            for n in 0..STEPS.len().pow(LENGTH) {
                let steps: Vec<Step> = (0..LENGTH)
                    .map(|i| STEPS[n / STEPS.len().pow(i) % STEPS.len()])
                    .collect();
                let mut s = Screen::new(20, 6, kept);
                s.feed(b"early\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n");
                // The line starts in the scrollback and ends on the screen.
                let line = format!("key {secret}{up}");
                let output = vec![
                    (0, Mark::PromptStart),
                    (0, Mark::CommandStart { line: "x".into() }),
                    (0, Mark::OutputStart),
                ];
                s.feed_marked(line.as_bytes(), output);
                let mut resized_under_a_program = false;
                for step in &steps {
                    let (cols, rows) = s.size();
                    match *step {
                        Program if s.alternate() => drop(s.feed(b"\x1b[?1049l")),
                        Program => drop(s.feed(b"\x1b[?1049h\x1b[Hfull screen")),
                        Cols(cols) => s.resize(cols, rows),
                        Height(rows) => s.resize(cols, rows),
                    }
                    resized_under_a_program |= s.alternate() && s.size() != (cols, rows);
                }
                if s.alternate() {
                    s.feed(b"\x1b[?1049l");
                }
                let held = s.rows();
                let blocks = s.blocks().list();
                let output = blocks.iter().filter_map(|b| b.out_start);
                for from in output.chain([0]) {
                    // What a mask that knows the whole secret leaves.
                    let text = held.text(from..u64::MAX).replace(secret, "");
                    for piece in &pieces {
                        assert!(
                            !text.contains(piece),
                            "{kept} {up:?} {steps:?}, from {from}: {text}"
                        );
                    }
                }
                if kept == 100 && !resized_under_a_program {
                    let text = held.text(0..u64::MAX);
                    assert!(text.contains(secret), "{up:?} {steps:?}: {text}");
                }
            }
        }
    }

    #[test]
    fn a_taller_grid_after_unseen_output_leaves_no_piece_of_a_line_in_the_text() {
        let secret = "abcdefghijklmnopqrstuvwxyz0123456789ABCD";
        let mut s = Screen::new(20, 6, 6);
        s.feed("\r\n".repeat(12).as_bytes());
        s.feed(format!("key {secret}\r\n\r\n\r\n\r\n\r\n").as_bytes());
        // The full scrollback lets a row go in the same read that starts the program.
        s.feed(b"\r\n\x1b[?1049h");
        s.resize(20, 9);
        s.feed(b"\x1b[?1049l");
        let text = s.rows().text(0..u64::MAX).replace(secret, "");
        assert!(!text.contains(&secret[..8]), "{text}");
    }

    #[test]
    fn a_line_wrapped_before_a_wide_character_is_one_line_in_the_text() {
        // The 20th column is too narrow for the first wide character.
        let line = "key abcdefghijklmno秘密の鍵xyz";
        let mut s = Screen::new(20, 6, 100);
        s.feed(format!("{line}\r\nabcdefghijklmnopqrs\r\nnext\r\n").as_bytes());
        let whole = format!("{line}\nabcdefghijklmnopqrs\nnext\n");
        assert_eq!(s.rows().text(0..u64::MAX), whole);
        for cols in [30, 12, 20] {
            s.resize(cols, 6);
            assert_eq!(s.rows().text(0..u64::MAX), whole, "{cols} columns");
        }
    }

    #[test]
    fn a_line_cut_before_a_wide_character_and_then_moved_leaves_no_piece_in_the_text() {
        let line = "key abcdefghijklmno秘密の鍵xyz";
        let halves = ["abcdefghijklmno", "鍵xyz"];
        // A row inserted above both halves and between them, one deleted above them, and the
        // lines scrolled back down.
        for moved in [
            "\x1b[H\x1b[L",
            "\x1b[3;1H\x1b[L",
            "\x1b[H\x1b[M",
            "\x1b[H\x1bM",
        ] {
            let mut s = Screen::new(20, 6, 100);
            s.feed(format!("first\r\n{line}\r\nlast").as_bytes());
            s.resize(30, 6);
            s.feed(moved.as_bytes());
            for cols in [30, 25, 40] {
                s.resize(cols, 6);
                let held = s.rows();
                let text = held.text(0..u64::MAX);
                assert!(text.ends_with("last\n"), "{moved:?} at {cols}: {text}");
                assert!(!halves.iter().any(|half| text.contains(half)), "{text}");
                assert!(held.resized());
            }
        }
        // A later line that starts like a half is not one.
        let mut s = Screen::new(20, 6, 100);
        s.feed(line.as_bytes());
        s.resize(30, 6);
        s.feed("\x1b[H\x1b[L\x1b[6;1H\r\n\r\n\r\n\r\n\r\n\r\n秘密の鍵xyz again".as_bytes());
        assert!(s.rows().text(0..u64::MAX).ends_with("秘密の鍵xyz again\n"));
        // Typing on does not move it.
        let mut s = Screen::new(20, 6, 100);
        s.feed(line.as_bytes());
        s.resize(30, 6);
        s.feed(b"more");
        assert_eq!(s.rows().text(0..u64::MAX), format!("{line}more\n"));
    }

    #[test]
    fn a_resize_keeps_the_cursor_after_wide_characters_and_joins_no_lines() {
        // The prompt's wide character does not fit on the first row of 20.
        let apart = "key abcdefghijklmno秘密の鍵xyz";
        let wrapped = format!("{}秘{}", "a".repeat(11), "b".repeat(9));
        for (line, cols, rows, cursor) in [
            (apart, 40, 2, (1, 11)),
            (apart, 30, 2, (1, 11)),
            (apart, 12, 3, (2, 11)),
            // Wrapped at 20; at 12 the wide character starts the second row.
            (wrapped.as_str(), 12, 2, (1, 11)),
        ] {
            let mut s = Screen::new(20, 6, 100);
            s.feed(line.as_bytes());
            s.resize(cols, 6);
            assert_eq!(text_rows(&s).len(), rows, "{line} at {cols}");
            assert_eq!(s.cursor_position(), cursor, "{line} at {cols}");
            assert_eq!(s.rows().text(0..u64::MAX), format!("{line}\n"));
        }
    }

    #[test]
    fn what_is_above_and_below_torn_lines_stays_in_the_text() {
        let mut s = Screen::new(20, 6, 100);
        s.feed(b"early\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n");
        s.feed(b"torn\r\n\r\n\r\n\x1b[?1049h");
        s.resize(30, 6);
        s.feed(b"\x1b[?1049l");
        s.feed(b"\r\nafter\r\n");
        let held = s.rows();
        assert!(held.resized());
        let text = held.text(0..u64::MAX);
        assert!(text.starts_with("early\n") && text.ends_with("after\n"));
        assert!(!text.contains("torn"), "{text}");
    }

    #[test]
    fn marks_land_on_the_cursor_row_and_follow_a_reflow() {
        let mut s = Screen::new(10, 6, 100);
        s.feed_marked(
            b"\r\nhello world!\r\n$ ",
            vec![
                (0, Mark::PromptStart),
                (2, Mark::CommandStart { line: "x".into() }),
                (2, Mark::OutputStart),
                (
                    16,
                    Mark::CommandEnd {
                        status: Some(0),
                        duration_ms: Some(3),
                    },
                ),
            ],
        );
        let b = &s.blocks().list()[0];
        assert_eq!((b.start, b.out_start, b.end), (0, Some(1), Some(3)));
        // `hello world!` wrapped over two rows; widened it takes one, so the end moves up.
        s.resize(30, 6);
        let b = &s.blocks().list()[0];
        assert_eq!((b.start, b.out_start, b.end), (0, Some(1), Some(2)));
    }

    #[test]
    fn clear_empties_the_screen_and_keeps_what_was_on_it_in_the_scrollback() {
        // What `clear` sends: erase the scrollback, home, erase the screen.
        let mut s = Screen::new(10, 4, 100);
        s.feed(b"one\r\ntwo\r\n$ clear");
        s.feed(b"\x1b[3J\x1b[H\x1b[2J");
        s.feed(b"$ ");
        assert_eq!(s.text().trim_end(), "one\ntwo\n$ clear\n$");
        assert_eq!(s.history_len(), 3);
        assert_eq!(s.cursor_position(), (0, 2));
        assert_eq!(line_text(&s.line(0, None)), "$");
        assert_eq!(s.row_text(0).as_deref(), Some("one"));
    }

    #[test]
    fn a_clear_split_between_two_reads_is_kept_the_same() {
        let mut whole = Screen::new(10, 4, 100);
        whole.feed(b"one\r\n$ clear\x1b[3J\x1b[H\x1b[2J$ ");
        for cut in 1..8 {
            let bytes = b"one\r\n$ clear\x1b[3J\x1b[H\x1b[2J$ ";
            let at = 14 + cut;
            let mut s = Screen::new(10, 4, 100);
            s.feed(&bytes[..at]);
            s.feed(&bytes[at..]);
            assert_eq!(s.text(), whole.text(), "cut {cut}");
            assert_eq!(s.history_len(), whole.history_len(), "cut {cut}");
        }
    }
}
