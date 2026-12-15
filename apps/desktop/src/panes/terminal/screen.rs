//! The terminal's screen: a VT emulator (`vt100`) fed with the PTY's bytes, and the rows that
//! scrolled off the top of its main screen, kept as styled runs so the pane can draw them
//! without asking the emulator again.

use std::collections::VecDeque;
use std::num::NonZeroU16;

/// Rows of scrollback a session keeps unless Settings › Terminal says otherwise.
pub(crate) const SCROLLBACK_ROWS: usize = 2_000;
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
    /// The main screen's scrollback, oldest first, mirrored from the emulator's.
    history: VecDeque<Line>,
    /// How many rows have left the front of `history`: the absolute number of `history[0]`.
    gone: u64,
    /// The emulator's main scrollback length when `history` was last brought in line with it.
    /// While the alternate screen is up the emulator reports that screen's (none), so the main
    /// screen's is caught up with when it comes back.
    main_len: usize,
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
            history: VecDeque::new(),
            gone: 0,
            main_len: 0,
        }
    }

    /// Runs the PTY's `bytes` through the emulator. Escape sequences and UTF-8 characters split
    /// across calls are carried over. Returns the answers to the questions the bytes asked
    /// (cursor position, device status, device attributes), to be written back to the PTY.
    /// At most `MAX_REPLIES` answers per call.
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<u8> {
        self.parser.process(bytes);
        self.sync();
        let hooks = self.parser.callbacks_mut();
        hooks.answered = 0;
        std::mem::take(&mut hooks.replies)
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

    /// The grid is now `cols` x `rows`, as the PTY's is. Rows are cut or padded, not reflowed:
    /// a narrower grid drops the screen cells past its edge (a long line does not wrap onto the
    /// next row, and the cells do not come back when it widens again; scrollback rows keep
    /// theirs and are drawn cut at the edge), and the program redraws what it
    /// owns (the shell its prompt, a full-screen program its screen) when the PTY tells it of
    /// the new size. A shorter grid pushes the top rows into the scrollback; a taller one takes
    /// them back. The cursor stays inside the grid.
    pub fn resize(&mut self, cols: u16, rows: u16) {
        self.parser.set_size(dim(rows), dim(cols));
        self.sync();
    }

    /// (columns, rows).
    pub fn size(&self) -> (u16, u16) {
        let (rows, cols) = self.parser.screen().size();
        (cols.get(), rows.get())
    }

    /// Forgets the scrollback. The alternate screen has none, so it is kept while that is up.
    pub fn clear_history(&mut self) {
        if self.alternate() {
            return;
        }
        self.parser.screen_mut().clear_scrollback();
        self.parser.callbacks_mut().dropped = 0;
        self.gone += self.history.len() as u64;
        self.history.clear();
        self.main_len = 0;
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
            self.history.drain(..stale.min(self.history.len()));
            self.gone += (stale + entered - fresh) as u64;
            let rows = self.scrollback_rows(len - fresh, len);
            self.history.extend(rows);
        }
        self.main_len = len;
    }

    /// The emulator's scrollback rows `from..len` (`len` is its length), read by scrolling its
    /// view back over them a screenful at a time.
    fn scrollback_rows(&mut self, from: usize, len: usize) -> Vec<Line> {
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
            out.extend((0..take).map(|r| line_of(screen, r as u16, None)));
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
    pub fn history_id(&self, i: usize) -> u64 {
        self.gone + i as u64
    }

    pub fn history_line(&self, i: usize) -> Option<&Line> {
        self.history.get(i)
    }

    /// The screen's rows down to the last one with something on it (at least one): what is
    /// worth showing of a screen nobody writes to any more.
    pub fn used_rows(&self) -> u16 {
        let screen = self.parser.screen();
        (0..self.size().1)
            .rev()
            .find(|r| !line_of(screen, *r, None).is_empty())
            .map_or(1, |r| r + 1)
    }

    /// Screen row `row`, with the cell at `cursor` (a column) as a run of its own.
    pub fn line(&self, row: u16, cursor: Option<u16>) -> Line {
        line_of(self.parser.screen(), row, cursor)
    }

    /// Everything the view draws, as plain text: the scrollback, then the screen down to its
    /// last row with text.
    pub fn text(&self) -> String {
        let rows = self.size().1;
        let mut lines: Vec<String> = (0..self.history_len())
            .filter_map(|i| self.history.get(i))
            .map(|l| line_text(l))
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
fn line_of(screen: &vt100::Screen, row: u16, cursor: Option<u16>) -> Line {
    let cols = screen.size().1.get();
    let mut end = 0;
    for c in 0..cols {
        if let Some(cell) = screen.cell(row, c)
            && (cell.has_contents() || Style::of(cell).marks_blank())
        {
            end = c + if cell.is_wide() { 2 } else { 1 };
        }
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
