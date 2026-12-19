//! Command blocks: what the shell's hooks say about a session (OSC 133 marks and Penta's
//! OSC 6973 prompt data), turned into one block per command with its prompt, command line,
//! output rows, exit status and duration.
//!
//! Rows are absolute: row `n` is the `n`th row the session ever scrolled past, so a block keeps
//! its place while the screen scrolls. A reflow renumbers them (`Blocks::remap`).
//!
//! The marks are hints for drawing, never a decision: a program that prints the same escape
//! sequences can only make a block look odd, and nothing here lets a command run.

/// The longest text taken from a hook.
const MAX_TEXT: usize = 512;
/// Output shorter than this many rows is not offered for folding.
pub(super) const FOLD_FROM: u64 = 6;

/// What the shell reported before drawing a prompt.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Prompt {
    pub cwd: String,
    /// The last command's exit status.
    pub status: i32,
    pub duration_ms: u64,
    pub jobs: u32,
    pub venv: Option<String>,
    pub user: String,
    pub host: String,
    pub git: Option<Git>,
    /// The home folder and the node version, from the native prompt's own report.
    pub home: Option<String>,
    pub node: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Git {
    pub branch: String,
    /// `None` when the shell did not look (only the native prompt asks).
    pub dirty: Option<bool>,
}

/// What a mark says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Mark {
    /// A prompt starts on this row.
    PromptStart,
    /// The prompt ended, the command line starts here.
    PromptEnd,
    /// The check allowed this line.
    CommandStart {
        line: String,
    },
    /// The check refused this line: it never ran.
    CommandRefused {
        line: String,
        reason: String,
    },
    /// The command's output starts on this row.
    OutputStart,
    /// The command ended.
    CommandEnd {
        status: Option<i32>,
        duration_ms: Option<u64>,
    },
    Prompt(Box<Prompt>),
    /// What the native prompt adds to the prompt data.
    Native {
        home: Option<String>,
        node: Option<String>,
    },
    Directory(String),
}

/// A mark with the place it was printed at: an absolute row and a column.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Placed {
    pub mark: Mark,
    pub row: u64,
    pub col: u16,
}

fn clip(mut s: String) -> String {
    s.retain(|c| !c.is_control());
    if s.len() > MAX_TEXT {
        let mut cut = MAX_TEXT;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
    s
}

/// A command the check refused: it never ran.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Refusal {
    pub command: String,
    pub reason: String,
}

/// One prompt, and the command typed at it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Block {
    pub id: u64,
    /// The prompt's first row.
    pub start: u64,
    /// Where the command line starts (row, column).
    pub input: Option<(u64, u16)>,
    /// What the shell reported for this prompt (the folder, branch and last status).
    pub prompt: Option<Prompt>,
    pub command: Option<String>,
    /// The first row of the output.
    pub out_start: Option<u64>,
    /// The row after the last row of output, once the command ended.
    pub end: Option<u64>,
    pub status: Option<i32>,
    pub duration_ms: Option<u64>,
    pub folded: bool,
    pub refused: Option<Refusal>,
}

impl Block {
    /// The command has been accepted and has not ended.
    pub fn running(&self) -> bool {
        self.command.is_some() && self.end.is_none()
    }

    pub fn finished(&self) -> bool {
        self.command.is_some() && self.end.is_some()
    }

    /// How many rows of output, once it ended.
    pub fn output_rows(&self) -> u64 {
        match (self.out_start, self.end) {
            (Some(a), Some(b)) => b.saturating_sub(a),
            _ => 0,
        }
    }

    pub fn can_fold(&self) -> bool {
        self.can_fold_at(FOLD_FROM as u32)
    }

    pub fn can_fold_at(&self, threshold: u32) -> bool {
        threshold > 0 && self.finished() && self.output_rows() >= u64::from(threshold)
    }

    /// The rows that hide while the block is folded: all of the output.
    pub fn hidden(&self) -> Option<std::ops::Range<u64>> {
        match (self.folded, self.out_start, self.end) {
            (true, Some(a), Some(b)) if b > a => Some(a..b),
            _ => None,
        }
    }
}

/// What the shell last said about itself: the folder, branch and the last command.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Shell {
    pub cwd: Option<String>,
    pub branch: Option<String>,
    pub dirty: Option<bool>,
    pub last_command: Option<String>,
    pub last_status: Option<i32>,
    pub last_duration_ms: Option<u64>,
}

#[derive(Debug, Default)]
pub(super) struct Blocks {
    list: Vec<Block>,
    next_id: u64,
    /// The prompt data that arrived since the last prompt started.
    pending: Option<Prompt>,
    /// Whether any mark of the hook has been seen: the shell has Penta's hooks and they run.
    pub hooked: bool,
    /// The shell runs Penta's native prompt script (its prompt row is left for Penta to draw).
    pub native: bool,
    pub shell: Shell,
}

impl Blocks {
    pub fn list(&self) -> &[Block] {
        &self.list
    }

    pub fn get_mut(&mut self, id: u64) -> Option<&mut Block> {
        self.list.iter_mut().find(|b| b.id == id)
    }

    pub fn get(&self, id: u64) -> Option<&Block> {
        self.list.iter().find(|b| b.id == id)
    }

    /// The block whose rows hold absolute `row`: from its prompt down to its output's end.
    pub fn at(&self, row: u64) -> Option<&Block> {
        let i = self
            .list
            .partition_point(|b| b.start <= row)
            .checked_sub(1)?;
        let b = &self.list[i];
        (row < b.end.unwrap_or(u64::MAX)).then_some(b)
    }

    /// The command that is running now.
    pub fn running(&self) -> Option<&Block> {
        self.list.iter().rev().find(|b| b.running())
    }

    pub fn apply(&mut self, placed: Placed) {
        let Placed { mark, row, col } = placed;
        self.hooked = true;
        match mark {
            Mark::Directory(path) => self.shell.cwd = Some(clip(path)),
            Mark::Prompt(p) => {
                if !p.cwd.is_empty() {
                    self.shell.cwd = Some(p.cwd.clone());
                }
                self.shell.branch = p.git.as_ref().map(|g| g.branch.clone());
                self.shell.dirty = p.git.as_ref().and_then(|g| g.dirty);
                self.pending = Some(*p);
            }
            Mark::Native { home, node } => {
                self.native = true;
                if let Some(p) = &mut self.pending {
                    p.home = home;
                    p.node = node;
                }
            }
            Mark::PromptStart => {
                // The line editor redrawing the prompt of a command that was just accepted
                // (its output has not begun): the same prompt, not a new one.
                if self
                    .list
                    .last()
                    .is_some_and(|b| b.running() && b.out_start.is_none())
                {
                    return;
                }
                // What stood on these rows or below is gone: the screen was cleared, or the
                // shell redrew its prompt over them (which keeps what it reported).
                let redrawn = self.forget_from(row);
                // The id is the number of commands before it, so a prompt drawn again keeps
                // its id and the nth command is always block n - 1.
                let id = self.next_id;
                // A prompt nobody ran anything at is replaced by the next, except one
                // whose command was refused: that stays, with its reason.
                if self
                    .list
                    .last()
                    .is_some_and(|b| b.command.is_none() && b.refused.is_none())
                {
                    self.list.pop();
                }
                if let Some(last) = self.list.last_mut()
                    && last.command.is_none()
                    && last.end.is_none()
                {
                    last.end = Some(row);
                }
                let reported = self.pending.take().or(redrawn);
                let prompt = self.carry_directory(reported);
                self.list.push(Block {
                    id,
                    start: row,
                    input: None,
                    prompt,
                    command: None,
                    out_start: None,
                    end: None,
                    status: None,
                    duration_ms: None,
                    folded: false,
                    refused: None,
                });
            }
            Mark::PromptEnd => {
                if let Some(b) = self.list.last_mut()
                    && b.command.is_none()
                {
                    b.input = Some((row, col));
                }
            }
            Mark::CommandStart { line } => {
                if let Some(b) = self.list.last_mut()
                    && b.command.is_none()
                {
                    let line = clip(line.trim().to_string());
                    b.command = Some(line.clone());
                    self.next_id += 1;
                    self.shell.last_command = Some(line);
                    self.shell.last_status = None;
                }
            }
            Mark::CommandRefused { line, reason } => {
                if let Some(b) = self.list.last_mut()
                    && b.command.is_none()
                    && b.refused.is_none()
                {
                    b.refused = Some(Refusal {
                        command: clip(line),
                        reason: clip(reason),
                    });
                    self.next_id += 1;
                    // The block is over: the shell draws its prompt again, and the line it
                    // left to edit belongs to that one.
                    b.end = Some(row);
                }
            }
            Mark::OutputStart => {
                if let Some(b) = self.list.last_mut()
                    && b.command.is_some()
                    && b.out_start.is_none()
                {
                    b.out_start = Some(row);
                }
            }
            Mark::CommandEnd {
                status,
                duration_ms,
            } => {
                if let Some(b) = self.list.iter_mut().rev().find(|b| b.running()) {
                    // A last line with no newline ends on the row the cursor is on.
                    b.end = Some(if col > 0 { row + 1 } else { row });
                    b.status = status;
                    b.duration_ms = duration_ms;
                    b.out_start.get_or_insert(row);
                    self.shell.last_status = status;
                    self.shell.last_duration_ms = duration_ms;
                }
            }
        }
    }

    /// The prompt data of a new block with its folder filled in: a prompt the shell sent no data
    /// for (or sent with no folder) takes the last folder the shell reported, by prompt data or
    /// OSC 7. With none ever reported there is no prompt data, so the bar has no folder slot.
    fn carry_directory(&self, prompt: Option<Prompt>) -> Option<Prompt> {
        let known = self.shell.cwd.clone().filter(|c| !c.is_empty());
        match prompt {
            Some(p) if !p.cwd.is_empty() => Some(p),
            Some(p) => Some(Prompt {
                cwd: known.unwrap_or_default(),
                ..p
            }),
            None => known.map(|cwd| Prompt {
                cwd,
                ..Prompt::default()
            }),
        }
    }

    /// Takes away the blocks that start at `row` or below. Returns the prompt data of the
    /// first of them, when that was a prompt nobody ran anything at (a redraw of it).
    fn forget_from(&mut self, row: u64) -> Option<Prompt> {
        let mut redrawn = None;
        // A refused line stays when the prompt is drawn again where it began: the line is
        // still there to edit, and the reason with it.
        while self
            .list
            .last()
            .is_some_and(|b| b.start > row || (b.start == row && b.refused.is_none()))
        {
            if let Some(b) = self.list.pop() {
                redrawn = b.prompt.filter(|_| b.command.is_none());
            }
        }
        // A block above that ran on past `row` was cut by the same redraw.
        if let Some(b) = self.list.last_mut()
            && b.end.is_some_and(|e| e > row)
        {
            b.end = Some(row);
        }
        redrawn
    }

    /// Forgets the blocks whose rows are all above `first`, the oldest row still kept.
    pub fn forget_before(&mut self, first: u64) {
        let keep = self.list.partition_point(|b| {
            let last = b.end.or(b.out_start).unwrap_or(b.start);
            last < first
        });
        self.list.drain(..keep);
        for b in &mut self.list {
            // A block cut at its top keeps what is left of it.
            b.start = b.start.max(first);
        }
    }

    /// Moves every mark with `map` (absolute row, column) -> (row, column), after a reflow.
    pub fn remap(&mut self, map: impl Fn(u64, u16) -> (u64, u16)) {
        let row = |r: u64| map(r, 0).0;
        for b in &mut self.list {
            b.start = row(b.start);
            b.input = b.input.map(|(r, c)| map(r, c));
            b.out_start = b.out_start.map(row);
            b.end = b.end.map(row);
        }
    }

    /// The start of the prompt before `row` (the nearest above), for "previous prompt".
    pub fn prompt_before(&self, row: u64) -> Option<&Block> {
        self.list.iter().rev().find(|b| b.start < row)
    }

    /// The start of the prompt after `row`.
    pub fn prompt_after(&self, row: u64) -> Option<&Block> {
        self.list.iter().find(|b| b.start > row)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn at(mark: Mark, row: u64, col: u16) -> Placed {
        Placed { mark, row, col }
    }

    fn prompt(status: i32, ms: u64) -> Mark {
        Mark::Prompt(Box::new(Prompt {
            cwd: "/lab".into(),
            status,
            duration_ms: ms,
            git: Some(Git {
                branch: "main".into(),
                dirty: Some(false),
            }),
            ..Prompt::default()
        }))
    }

    fn command(b: &mut Blocks, row: u64, line: &str, status: i32, ms: u64, out: u64) -> u64 {
        b.apply(at(Mark::PromptStart, row, 0));
        b.apply(at(Mark::PromptEnd, row + 1, 2));
        b.apply(at(Mark::CommandStart { line: line.into() }, row + 2, 0));
        b.apply(at(Mark::OutputStart, row + 2, 0));
        b.apply(at(
            Mark::CommandEnd {
                status: Some(status),
                duration_ms: Some(ms),
            },
            row + 2 + out,
            0,
        ));
        b.apply(at(prompt(status, ms), row + 2 + out, 0));
        row + 2 + out
    }

    #[test]
    fn a_command_becomes_a_block_with_its_status_and_time() {
        let mut b = Blocks::default();
        b.apply(at(prompt(0, 0), 0, 0));
        let next = command(&mut b, 0, "echo hi", 0, 12, 1);
        assert_eq!(next, 3);
        let first = &b.list()[0];
        assert_eq!(first.command.as_deref(), Some("echo hi"));
        assert_eq!((first.out_start, first.end), (Some(2), Some(3)));
        assert_eq!(first.status, Some(0));
        assert_eq!(first.duration_ms, Some(12));
        assert_eq!(
            first.prompt.as_ref().unwrap().git.as_ref().unwrap().branch,
            "main"
        );
        assert_eq!(b.shell.last_command.as_deref(), Some("echo hi"));
        assert!(b.hooked);
    }

    #[test]
    fn a_block_with_no_prompt_data_carries_the_last_known_folder() {
        let mut b = Blocks::default();
        // Nothing was ever reported: the bar has no folder to show.
        b.apply(at(Mark::PromptStart, 0, 0));
        assert!(b.list()[0].prompt.is_none());
        // The shell reports its folder by prompt data once ...
        b.apply(at(prompt(0, 0), 0, 0));
        let row = command(&mut b, 0, "echo hi", 0, 1, 0);
        b.apply(at(Mark::PromptStart, row, 0));
        assert_eq!(
            b.list().last().unwrap().prompt.as_ref().unwrap().cwd,
            "/lab"
        );
        // ... then moves with OSC 7 only, and the next prompt carries no data.
        b.apply(at(Mark::Directory("/lab/src".into()), row, 0));
        b.apply(at(Mark::PromptEnd, row + 1, 2));
        b.apply(at(
            Mark::CommandStart {
                line: "cd src".into(),
            },
            row + 2,
            0,
        ));
        b.apply(at(Mark::OutputStart, row + 2, 0));
        b.apply(at(
            Mark::CommandEnd {
                status: Some(0),
                duration_ms: Some(1),
            },
            row + 2,
            0,
        ));
        let row = row + 2;
        b.apply(at(Mark::PromptStart, row, 0));
        let last = b.list().last().unwrap();
        let carried = last.prompt.as_ref().expect("the folder is carried forward");
        assert_eq!(carried.cwd, "/lab/src");
        assert!(carried.git.is_none(), "only the folder is carried");
        // A prompt sent with an empty folder takes it too.
        b.apply(at(
            Mark::Prompt(Box::new(Prompt {
                git: Some(Git {
                    branch: "dev".into(),
                    dirty: None,
                }),
                ..Prompt::default()
            })),
            row,
            0,
        ));
        b.apply(at(Mark::PromptStart, row + 1, 0));
        let last = b.list().last().unwrap().prompt.as_ref().unwrap();
        assert_eq!(last.cwd, "/lab/src");
        assert_eq!(last.git.as_ref().unwrap().branch, "dev");
    }

    #[test]
    fn a_prompt_nobody_ran_anything_at_is_replaced_but_a_refused_one_stays() {
        let mut b = Blocks::default();
        b.apply(at(Mark::PromptStart, 0, 0));
        b.apply(at(Mark::PromptStart, 2, 0));
        assert_eq!(b.list().len(), 1, "an empty Enter leaves no block");
        b.apply(at(
            Mark::CommandRefused {
                line: "rm -rf /".into(),
                reason: "blocked".into(),
            },
            3,
            0,
        ));
        b.apply(at(Mark::PromptStart, 4, 0));
        assert_eq!(b.list().len(), 2);
        assert_eq!(b.list()[0].refused.as_ref().unwrap().reason, "blocked");
        assert_eq!(b.list()[0].end, Some(3));
        assert!(!b.list()[0].finished(), "it never ran");
    }

    #[test]
    fn a_redrawn_prompt_takes_away_the_blocks_it_covers() {
        let mut b = Blocks::default();
        let mut row = 0;
        for i in 0..3 {
            row = command(&mut b, row, &format!("c{i}"), 0, 1, 2);
        }
        // `clear`: the screen was wiped and the next prompt starts at row 5 again.
        b.apply(at(Mark::PromptStart, 5, 0));
        assert_eq!(
            b.list().iter().map(|x| x.start).collect::<Vec<_>>(),
            [0, 4, 5]
        );
        assert_eq!(
            b.list()[1].end,
            Some(5),
            "the block above is cut where the new prompt starts"
        );
    }

    #[test]
    fn output_without_a_final_newline_ends_on_its_own_row() {
        let mut b = Blocks::default();
        b.apply(at(Mark::PromptStart, 0, 0));
        b.apply(at(
            Mark::CommandStart {
                line: "printf x".into(),
            },
            1,
            0,
        ));
        b.apply(at(Mark::OutputStart, 1, 0));
        b.apply(at(
            Mark::CommandEnd {
                status: Some(0),
                duration_ms: Some(1),
            },
            1,
            1,
        ));
        assert_eq!(b.list()[0].end, Some(2));
        assert_eq!(b.list()[0].output_rows(), 1);
    }

    #[test]
    fn folding_hides_only_long_finished_output() {
        let mut b = Blocks::default();
        command(&mut b, 0, "seq 3", 0, 1, 3);
        command(&mut b, 5, "seq 30", 0, 1, 30);
        let (short, long) = (&b.list()[0], &b.list()[1]);
        assert!(!short.can_fold());
        assert!(long.can_fold());
        let id = long.id;
        b.get_mut(id).unwrap().folded = true;
        assert_eq!(b.get(id).unwrap().hidden(), Some(7..37));
    }

    #[test]
    fn prompt_jumps_find_the_neighbours() {
        let mut b = Blocks::default();
        let mut row = 0;
        for _ in 0..3 {
            row = command(&mut b, row, "x", 0, 1, 1);
        }
        assert_eq!(b.prompt_before(4).unwrap().start, 3);
        assert_eq!(b.prompt_before(3).unwrap().start, 0);
        assert!(b.prompt_before(0).is_none());
        assert_eq!(b.prompt_after(3).unwrap().start, 6);
        assert_eq!(b.prompt_after(0).unwrap().start, 3);
    }

    #[test]
    fn a_reflow_moves_the_blocks_with_their_rows() {
        let mut b = Blocks::default();
        command(&mut b, 0, "echo", 0, 1, 2);
        b.remap(|row, col| (row * 2, col));
        let first = &b.list()[0];
        assert_eq!(
            (first.start, first.out_start, first.end),
            (0, Some(4), Some(8))
        );
        assert_eq!(first.input, Some((2, 2)));
    }

    #[test]
    fn blocks_scrolled_out_of_the_scrollback_are_forgotten() {
        let mut b = Blocks::default();
        let mut row = 0;
        for _ in 0..4 {
            row = command(&mut b, row, "x", 0, 1, 1);
        }
        b.forget_before(7);
        assert_eq!(b.list().iter().map(|x| x.start).collect::<Vec<_>>(), [7, 9]);
    }
}
