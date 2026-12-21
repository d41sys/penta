//! A root cause as a set of claims, each of which says where it comes from.
//!
//! A claim is either *read* (it cites a source line range, a byte range of a binary, a recorded
//! exchange, a configuration key or a crash-report frame) or *inferred* (it names the claims it
//! follows from and the rule that connects them). [`check_claims`] re-reads every citation
//! against the real evidence; a claim whose citation does not hold, or whose premises do not,
//! is not shown by [`super::walkthrough`] at all.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::code_review::ConfinedRepo;
use crate::crash_triage::CrashTriageReport;
use crate::static_re::{ByteGroundProof, compute_byte_ground_proof, verify_byte_ground_proof};

/// A cited source range may not cover more lines than this.
pub const MAX_CITED_LINES: u32 = 200;
/// Largest source file read to check a citation.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Where a read claim looked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Citation {
    /// Lines `line_start..=line_end` (1-based) of `file`, with the BLAKE3 of their text.
    Source {
        file: String,
        line_start: u32,
        line_end: u32,
        range_blake3: String,
    },
    Bytes(ByteGroundProof),
    Traffic {
        traffic_id: i64,
    },
    /// A key named in a configuration file.
    Config {
        file: String,
        key: String,
    },
    /// Frame `frame` of the crash report with this fingerprint.
    Crash {
        fingerprint: String,
        frame: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "basis", rename_all = "snake_case")]
pub enum Basis {
    Read { cite: Citation },
    Inferred { from: Vec<String>, rule: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    /// `C1`, `C2`, …
    pub id: String,
    pub text: String,
    pub basis: Basis,
    /// The cited text, for a source citation: shown at depth three.
    #[serde(default)]
    pub excerpt: Option<String>,
    /// What the cited material must contain for the claim to be true (the sink's name, the
    /// route's last segment, a frame's function). A read claim with none is not checkable.
    #[serde(default)]
    pub needs: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HopKind {
    Request,
    Route,
    Handler,
    Step,
    Function,
    Sink,
    /// The analysis could not follow the data here.
    NotAnalysed,
}

/// One stop on the way from the request to the bug, backed by a claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hop {
    pub kind: HopKind,
    pub claim: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinkRef {
    pub rule_id: String,
    pub file: String,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RootCause {
    pub poc_id: String,
    #[serde(default)]
    pub finding_id: Option<String>,
    pub hops: Vec<Hop>,
    pub claims: Vec<Claim>,
    #[serde(default)]
    pub sink: Option<SinkRef>,
    #[serde(default)]
    pub cwe: Option<String>,
    /// The commit that fixed the bug, when an advisory names one.
    #[serde(default)]
    pub fix_commit: Option<String>,
    /// Knowledge-base concepts the walkthrough links to (`CWE-89`, …).
    #[serde(default)]
    pub concepts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimCheck {
    Verified,
    /// The cited evidence does not say what the claim says.
    Mismatch(String),
    /// The evidence could not be reached, or the claim cites nothing.
    Unciteable(String),
}

impl ClaimCheck {
    #[must_use]
    pub const fn ok(&self) -> bool {
        matches!(self, Self::Verified)
    }
}

/// What citations are checked against.
pub struct CheckCtx<'a> {
    pub repo: Option<&'a ConfinedRepo>,
    pub binary: Option<&'a [u8]>,
    pub crash: Option<&'a CrashTriageReport>,
    /// The text of a recorded exchange (`METHOD host path status`), when it exists.
    pub traffic_text: &'a dyn Fn(i64) -> Option<String>,
}

impl std::fmt::Debug for CheckCtx<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckCtx")
            .field("repo", &self.repo.is_some())
            .field("binary", &self.binary.map(<[u8]>::len))
            .field("crash", &self.crash.is_some())
            .finish_non_exhaustive()
    }
}

fn range_text(text: &str, start: u32, end: u32) -> Option<String> {
    if start == 0 || end < start || end - start >= MAX_CITED_LINES {
        return None;
    }
    let lines: Vec<&str> = text.lines().collect();
    let slice = lines.get(start as usize - 1..end as usize)?;
    Some(slice.join("\n"))
}

fn hash_text(text: &str) -> String {
    blake3::hash(text.as_bytes()).to_hex().to_string()
}

impl Citation {
    /// A citation of `file` lines `start..=end` as the repository holds them now, with the text.
    pub fn source(
        repo: &ConfinedRepo,
        file: &str,
        start: u32,
        end: u32,
    ) -> Result<(Self, String), String> {
        let text = repo
            .read_file_to_string_with_limit(file, MAX_FILE_BYTES)
            .map_err(|e| format!("{file}: {e}"))?;
        let excerpt = range_text(&text, start, end)
            .ok_or_else(|| format!("{file}:{start}-{end} is not a range of that file"))?;
        Ok((
            Self::Source {
                file: file.to_string(),
                line_start: start,
                line_end: end,
                range_blake3: hash_text(&excerpt),
            },
            excerpt,
        ))
    }

    /// A citation of `binary[offset..offset + len]`.
    pub fn bytes(binary: &[u8], offset: usize, len: usize) -> Result<Self, String> {
        compute_byte_ground_proof(binary, offset, len)
            .map(Self::Bytes)
            .map_err(|e| e.to_string())
    }
}

/// Builds a [`RootCause`] one claim at a time, numbering them.
#[derive(Debug, Default)]
pub struct Builder {
    pub rc: RootCause,
}

impl Builder {
    #[must_use]
    pub fn new(poc_id: &str) -> Self {
        Self {
            rc: RootCause {
                poc_id: poc_id.to_string(),
                ..RootCause::default()
            },
        }
    }

    fn push(
        &mut self,
        text: String,
        basis: Basis,
        excerpt: Option<String>,
        needs: &[&str],
    ) -> String {
        let id = format!("C{}", self.rc.claims.len() + 1);
        self.rc.claims.push(Claim {
            id: id.clone(),
            text,
            basis,
            excerpt,
            needs: needs.iter().map(|n| (*n).to_string()).collect(),
        });
        id
    }

    /// A claim read from `file:start-end`.
    pub fn read_source(
        &mut self,
        repo: &ConfinedRepo,
        text: &str,
        file: &str,
        start: u32,
        end: u32,
        needs: &[&str],
    ) -> Result<String, String> {
        let (cite, excerpt) = Citation::source(repo, file, start, end)?;
        if let Some(missing) = needs.iter().find(|n| !excerpt.contains(**n)) {
            return Err(format!(
                "{file}:{start}-{end} does not contain `{missing}`, which the claim rests on"
            ));
        }
        Ok(self.push(text.to_string(), Basis::Read { cite }, Some(excerpt), needs))
    }

    pub fn read(&mut self, text: &str, cite: Citation, needs: &[&str]) -> String {
        self.push(text.to_string(), Basis::Read { cite }, None, needs)
    }

    pub fn infer(&mut self, text: &str, from: &[&str], rule: &str) -> String {
        self.push(
            text.to_string(),
            Basis::Inferred {
                from: from.iter().map(|s| (*s).to_string()).collect(),
                rule: rule.to_string(),
            },
            None,
            &[],
        )
    }

    pub fn hop(&mut self, kind: HopKind, claim: &str) {
        self.rc.hops.push(Hop {
            kind,
            claim: claim.to_string(),
        });
    }

    #[must_use]
    pub fn finish(self) -> RootCause {
        self.rc
    }
}

fn missing_need<'a>(needs: &'a [String], text: &str) -> Option<&'a str> {
    needs
        .iter()
        .map(String::as_str)
        .find(|n| !text.contains(*n))
}

/// Whether `key` starts a line of `text` (after indentation) as a key: followed by `=`, `:`,
/// whitespace or the end of the line. Returns that line.
fn config_line<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find(|l| {
        let l = l.trim_start();
        l.strip_prefix(key)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(['=', ':', ' ', '\t']))
    })
}

fn check_read(
    cite: &Citation,
    excerpt: Option<&str>,
    needs: &[String],
    ctx: &CheckCtx<'_>,
) -> ClaimCheck {
    if needs.is_empty() && !matches!(cite, Citation::Bytes(_)) {
        return ClaimCheck::Mismatch(
            "the claim states nothing the cited text must contain, so the citation proves nothing"
                .into(),
        );
    }
    match cite {
        Citation::Source {
            file,
            line_start,
            line_end,
            range_blake3,
        } => {
            let Some(repo) = ctx.repo else {
                return ClaimCheck::Unciteable("no source folder to check against".into());
            };
            let text = match repo.read_file_to_string_with_limit(file, MAX_FILE_BYTES) {
                Ok(t) => t,
                Err(e) => return ClaimCheck::Unciteable(format!("{file}: {e}")),
            };
            let Some(range) = range_text(&text, *line_start, *line_end) else {
                return ClaimCheck::Mismatch(format!(
                    "{file} has no lines {line_start}-{line_end}"
                ));
            };
            if hash_text(&range) != *range_blake3 {
                return ClaimCheck::Mismatch(format!(
                    "{file}:{line_start}-{line_end} no longer has the cited text"
                ));
            }
            let Some(excerpt) = excerpt else {
                return ClaimCheck::Mismatch("a source claim carries no excerpt".into());
            };
            if !range.contains(excerpt) {
                return ClaimCheck::Mismatch("the excerpt is not in the cited range".into());
            }
            if let Some(n) = missing_need(needs, &range) {
                return ClaimCheck::Mismatch(format!(
                    "{file}:{line_start}-{line_end} does not contain `{n}`"
                ));
            }
            ClaimCheck::Verified
        }
        Citation::Bytes(proof) => match ctx.binary {
            None => ClaimCheck::Unciteable("no binary to check against".into()),
            Some(bin) if verify_byte_ground_proof(bin, proof) => {
                // What the claim says the bytes are must be the bytes cited.
                let held: Option<String> = proof
                    .file_offset
                    .checked_add(proof.byte_len)
                    .and_then(|end| bin.get(proof.file_offset..end))
                    .map(|b| {
                        b.iter()
                            .map(|x| format!("{x:02x}"))
                            .collect::<Vec<_>>()
                            .join(" ")
                    });
                match (
                    needs.iter().find(|n| Some(n.as_str()) != held.as_deref()),
                    held,
                ) {
                    (Some(said), Some(held)) => ClaimCheck::Mismatch(format!(
                        "the claim says the bytes are `{said}`; {:#x}+{} holds `{held}`",
                        proof.file_offset, proof.byte_len
                    )),
                    _ => ClaimCheck::Verified,
                }
            }
            Some(_) => ClaimCheck::Mismatch(format!(
                "bytes {:#x}+{} do not match their proof",
                proof.file_offset, proof.byte_len
            )),
        },
        Citation::Traffic { traffic_id } => match (ctx.traffic_text)(*traffic_id) {
            None => ClaimCheck::Mismatch(format!("no recorded exchange #{traffic_id}")),
            Some(t) => missing_need(needs, &t).map_or(ClaimCheck::Verified, |n| {
                ClaimCheck::Mismatch(format!("exchange #{traffic_id} does not contain `{n}`"))
            }),
        },
        Citation::Config { file, key } => {
            let Some(repo) = ctx.repo else {
                return ClaimCheck::Unciteable("no source folder to check against".into());
            };
            match repo.read_file_to_string_with_limit(file, MAX_FILE_BYTES) {
                Ok(t) => match config_line(&t, key) {
                    None => ClaimCheck::Mismatch(format!("{file} has no `{key}` key")),
                    Some(line) => missing_need(needs, line).map_or(ClaimCheck::Verified, |n| {
                        ClaimCheck::Mismatch(format!("the `{key}` line does not contain `{n}`"))
                    }),
                },
                Err(e) => ClaimCheck::Unciteable(format!("{file}: {e}")),
            }
        }
        Citation::Crash { fingerprint, frame } => match ctx.crash {
            None => ClaimCheck::Unciteable("no crash report to check against".into()),
            Some(c) if c.fingerprint == *fingerprint => {
                match c.frames.iter().find(|f| f.index == *frame) {
                    None => ClaimCheck::Mismatch("the crash report has no such frame".into()),
                    Some(f) => {
                        let text = format!("{} {}", f.function, f.location);
                        missing_need(needs, &text).map_or(ClaimCheck::Verified, |n| {
                            ClaimCheck::Mismatch(format!("frame #{frame} does not contain `{n}`"))
                        })
                    }
                }
            }
            Some(_) => ClaimCheck::Mismatch("the crash report has another fingerprint".into()),
        },
    }
}

/// Check every claim of `rc`. An inferred claim holds only when it names at least one premise,
/// every premise exists, and every premise holds.
#[must_use]
pub fn check_claims(rc: &RootCause, ctx: &CheckCtx<'_>) -> Vec<(String, ClaimCheck)> {
    let by_id: HashMap<&str, &Claim> = rc.claims.iter().map(|c| (c.id.as_str(), c)).collect();
    let mut done: HashMap<String, ClaimCheck> = HashMap::new();

    fn resolve(
        id: &str,
        by_id: &HashMap<&str, &Claim>,
        ctx: &CheckCtx<'_>,
        done: &mut HashMap<String, ClaimCheck>,
        visiting: &mut HashSet<String>,
    ) -> ClaimCheck {
        if let Some(r) = done.get(id) {
            return r.clone();
        }
        let Some(claim) = by_id.get(id) else {
            return ClaimCheck::Mismatch(format!("no claim {id}"));
        };
        if !visiting.insert(id.to_string()) {
            return ClaimCheck::Mismatch(format!("{id} depends on itself"));
        }
        let result = match &claim.basis {
            Basis::Read { cite } => check_read(cite, claim.excerpt.as_deref(), &claim.needs, ctx),
            Basis::Inferred { from, rule } => {
                if from.is_empty() || rule.trim().is_empty() {
                    ClaimCheck::Unciteable("an inference names no premise or no rule".into())
                } else {
                    let mut bad = None;
                    for p in from {
                        let r = resolve(p, by_id, ctx, done, visiting);
                        if !r.ok() {
                            bad = Some(format!("premise {p} does not hold"));
                            break;
                        }
                    }
                    bad.map_or(ClaimCheck::Verified, ClaimCheck::Mismatch)
                }
            }
        };
        visiting.remove(id);
        done.insert(id.to_string(), result.clone());
        result
    }

    let mut visiting = HashSet::new();
    rc.claims
        .iter()
        .map(|c| {
            let r = resolve(&c.id, &by_id, ctx, &mut done, &mut visiting);
            (c.id.clone(), r)
        })
        .collect()
}

/// The module offset a frame's location ends in (`/path/prog+0x1269`), when it has one.
fn module_offset(location: &str) -> Option<u64> {
    let (_, hex) = location.rsplit_once("+0x")?;
    let digits: String = hex.chars().take_while(char::is_ascii_hexdigit).collect();
    u64::from_str_radix(&digits, 16).ok()
}

/// The instruction a crash frame stands at, and how its address was found.
struct Site {
    insn: crate::re::InsnCite,
    note: &'static str,
}

/// The instruction frame `frame` stands at: for the top frame the one at its program counter,
/// for the others the call that the return address follows. The address is tried as printed,
/// then as a module offset from the image base, then, inside the frame's own function, by its
/// page offset when that picks exactly one instruction.
fn locate(
    bin: &crate::re::Binary,
    project: &crate::re::Project,
    frame: &crate::crash_triage::CrashFrame,
    symbol: Option<&crate::re::Symbol>,
    faulting: bool,
) -> Option<Site> {
    let find = |addr: u64| {
        if faulting {
            bin.instruction_at(project, addr)
        } else {
            bin.instruction_before(project, addr)
        }
    };
    let in_frame_function = |start: u64| symbol.is_none_or(|s| s.addr == start);
    let direct = frame.pc.map(|pc| (pc, ""));
    // A module offset is the analysed binary's only when the frame's function is one of its
    // symbols: a library's offset can land on unrelated code here.
    let by_module = module_offset(&frame.location)
        .filter(|_| symbol.is_some())
        .map(|off| {
            (
                bin.image_base().wrapping_add(off),
                " (the address is the module offset added to the image base)",
            )
        });
    for (addr, note) in [direct, by_module].into_iter().flatten() {
        if let Some((insn, start)) = find(addr)
            && in_frame_function(start)
        {
            return Some(Site { insn, note });
        }
    }
    let (pc, s) = (frame.pc?, symbol?);
    bin.instruction_by_page_offset(project, s.addr, pc, !faulting)
        .map(|insn| Site {
            insn,
            note: " (the address is matched inside the function by its page offset; the load address is not known)",
        })
}

/// A root cause for a crash in a native binary: one claim per frame, grounded in the crash
/// report. The top frame's program counter is placed in `bin` and the instruction there is
/// cited by its bytes; each caller frame cites the call instruction its return address follows;
/// where the function is a symbol its whole byte range is cited as well. A frame whose address
/// cannot be placed is a not-analysed hop, never a guessed citation. The bug class is inferred
/// from the sanitizer's report and the faulting instruction, and marked so.
pub fn trace_binary(poc_id: &str, crash: &CrashTriageReport, bin: &crate::re::Binary) -> RootCause {
    let project = crate::re::Project::new(bin.blake3());
    let file = bin.file_bytes(0, usize::try_from(bin.file_len()).unwrap_or(usize::MAX));
    let mut b = Builder::new(poc_id);
    let mut top: Option<String> = None;
    let mut top_insn: Option<(String, String)> = None;
    for frame in &crash.frames {
        let cite = Citation::Crash {
            fingerprint: crash.fingerprint.clone(),
            frame: frame.index,
        };
        let id = b.read(
            &format!(
                "Frame #{} is `{}` at {}",
                frame.index, frame.function, frame.location
            ),
            cite,
            &[&frame.function],
        );
        let faulting = top.is_none();
        let symbol = bin.function_symbol(&frame.function);
        let range = symbol.and_then(|s| {
            let off = usize::try_from(bin.file_offset_of(s.addr)?).ok()?;
            let len = usize::try_from(s.size).ok()?;
            Citation::bytes(file, off, len)
                .ok()
                .map(|c| (s, off, len, c))
        });
        let site = locate(bin, &project, frame, symbol, faulting);
        let insn = site.as_ref().and_then(|s| {
            let off = usize::try_from(s.insn.file_offset?).ok()?;
            let c = Citation::bytes(file, off, usize::from(s.insn.size)).ok()?;
            Some((s, c))
        });
        let analysed = range.is_some() || insn.is_some();
        b.hop(
            if !analysed {
                HopKind::NotAnalysed
            } else if faulting {
                HopKind::Sink
            } else {
                HopKind::Function
            },
            &id,
        );
        if let Some((s, c)) = insn {
            let text = if faulting {
                format!(
                    "The top frame stands at {:#x}: `{}` (bytes {}){}",
                    s.insn.addr, s.insn.text, s.insn.bytes, s.note
                )
            } else {
                format!(
                    "Frame #{} calls the frame above it at {:#x}: `{}` (bytes {}){}",
                    frame.index, s.insn.addr, s.insn.text, s.insn.bytes, s.note
                )
            };
            let claim = b.read(&text, c, &[&s.insn.bytes]);
            if faulting {
                top_insn = Some((
                    claim.clone(),
                    format!("{:#x}: {}", s.insn.addr, s.insn.text),
                ));
            }
            b.hop(
                if faulting {
                    HopKind::Sink
                } else {
                    HopKind::Function
                },
                &claim,
            );
        }
        if let Some((s, off, len, c)) = range {
            let code = b.read(
                &format!("`{}` occupies {len} bytes at file offset {off:#x}", s.name),
                c,
                &[],
            );
            b.hop(HopKind::Function, &code);
        }
        if top.is_none() {
            top = Some(id);
        }
    }
    if let Some(t) = top {
        let mut premises = vec![t.as_str()];
        let place = match &top_insn {
            Some((claim, at)) => {
                premises.push(claim.as_str());
                format!("at {at}")
            }
            None => "in the top frame".to_string(),
        };
        let class = b.infer(
            &format!(
                "The bug is a {} ({}), triggered {place}",
                crash.bug_class, crash.cwe
            ),
            &premises,
            "sanitizer report class applied to the faulting instruction",
        );
        b.rc.cwe = Some(crash.cwe.clone());
        b.rc.sink = crash.frames.first().map(|f| SinkRef {
            rule_id: crash.bug_class.clone(),
            file: f.location.clone(),
            line: 0,
        });
        b.hop(HopKind::Sink, &class);
    }
    b.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crash_triage::parse_crash_trace;

    fn dir_with(file: &str, text: &str) -> (std::path::PathBuf, ConfinedRepo) {
        let dir = std::env::temp_dir().join(format!(
            "penta-rc-{}-{}",
            std::process::id(),
            blake3::hash(text.as_bytes()).to_hex()
        ));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(dir.join(file), text).unwrap_or_else(|e| panic!("{e}"));
        let repo = ConfinedRepo::open(&dir).unwrap_or_else(|e| panic!("{e}"));
        (dir, repo)
    }

    fn ctx<'a>(
        repo: Option<&'a ConfinedRepo>,
        bin: Option<&'a [u8]>,
        crash: Option<&'a CrashTriageReport>,
    ) -> CheckCtx<'a> {
        CheckCtx {
            repo,
            binary: bin,
            crash,
            traffic_text: &|id| (id == 7).then(|| "GET 127.0.0.1 /x 500".to_string()),
        }
    }

    #[test]
    fn read_claims_hold_until_the_file_changes_and_inferences_need_their_premises() {
        let src = "a\nconst q = \"SELECT \" + id;\ndb.query(q);\n";
        let (dir, repo) = dir_with("app.js", src);
        let mut b = Builder::new("poc-1");
        let c1 = b
            .read_source(
                &repo,
                "The query concatenates `id`",
                "app.js",
                2,
                2,
                &["SELECT"],
            )
            .unwrap_or_else(|e| panic!("{e}"));
        let c2 = b
            .read_source(
                &repo,
                "It is passed to db.query",
                "app.js",
                3,
                3,
                &["db.query"],
            )
            .unwrap_or_else(|e| panic!("{e}"));
        let c3 = b.read(
            "The exchange returned the error",
            Citation::Traffic { traffic_id: 7 },
            &["500"],
        );
        let c4 = b.infer(
            "So the input reaches the query unescaped",
            &[&c1, &c2],
            "concatenation then execution",
        );
        let c5 = b.infer("Because of #9", &["C99"], "dangling premise");
        let c6 = b.infer("Nothing behind it", &[], "no premise");
        let rc = b.finish();
        let res = check_claims(&rc, &ctx(Some(&repo), None, None));
        let get = |id: &str| {
            res.iter()
                .find(|(i, _)| i == id)
                .map(|(_, r)| r.clone())
                .unwrap_or(ClaimCheck::Unciteable("missing".into()))
        };
        for id in [&c1, &c2, &c3, &c4] {
            assert!(get(id).ok(), "{id}: {:?}", get(id));
        }
        assert!(matches!(get(&c5), ClaimCheck::Mismatch(_)));
        assert!(matches!(get(&c6), ClaimCheck::Unciteable(_)));
        // The file moves on: the claims that cite it fail, and so does what follows from them.
        std::fs::write(dir.join("app.js"), "x\ny\nz\n").unwrap_or_else(|e| panic!("{e}"));
        let res = check_claims(&rc, &ctx(Some(&repo), None, None));
        let get = |id: &str| {
            res.iter()
                .find(|(i, _)| i == id)
                .map(|(_, r)| r.ok())
                .unwrap_or(true)
        };
        assert!(!get(&c1) && !get(&c2) && !get(&c4) && get(&c3));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_citation_must_back_what_the_claim_says() {
        let src = "const a = 1;\nconfig = {}\n# retries=3\nretries = 5\n";
        let (dir, repo) = dir_with("app.js", src);
        let mut b = Builder::new("poc-c");
        // The cited line exists but is not about what the claim says: refused when built.
        assert!(
            b.read_source(&repo, "It calls db.query", "app.js", 1, 1, &["db.query"])
                .is_err()
        );
        // A read claim that names nothing the text must contain proves nothing.
        let vague = b
            .read_source(&repo, "Something happens", "app.js", 1, 1, &[])
            .unwrap_or_else(|e| panic!("{e}"));
        // A source claim without its excerpt cannot be re-checked.
        let good = b
            .read_source(&repo, "It sets a", "app.js", 1, 1, &["const a"])
            .unwrap_or_else(|e| panic!("{e}"));
        let mut rc = b.finish();
        if let Some(c) = rc.claims.iter_mut().find(|c| c.id == good) {
            c.excerpt = None;
        }
        let res = check_claims(&rc, &ctx(Some(&repo), None, None));
        let get = |id: &str| res.iter().find(|(i, _)| i == id).map(|(_, r)| r.clone());
        assert!(matches!(get(&vague), Some(ClaimCheck::Mismatch(_))));
        assert!(matches!(get(&good), Some(ClaimCheck::Mismatch(m)) if m.contains("excerpt")));
        // A key counts only where it starts a line; a comment or a value does not.
        let cfg = |key: &str, needs: &[&str]| {
            let mut b = Builder::new("p");
            b.read(
                "retries is set",
                Citation::Config {
                    file: "app.js".into(),
                    key: key.into(),
                },
                needs,
            );
            let rc = b.finish();
            check_claims(&rc, &ctx(Some(&repo), None, None)).remove(0).1
        };
        assert!(cfg("retries", &["5"]).ok());
        assert!(
            !cfg("retries", &["3"]).ok(),
            "the comment's line is not the key's line"
        );
        assert!(
            !cfg("a", &["1"]).ok(),
            "`a` is inside a line, not at its start"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_range_that_does_not_exist_or_is_huge_cannot_be_cited() {
        let (dir, repo) = dir_with("a.py", "one\ntwo\n");
        assert!(Citation::source(&repo, "a.py", 3, 3).is_err());
        assert!(Citation::source(&repo, "a.py", 0, 1).is_err());
        assert!(Citation::source(&repo, "../etc/passwd", 1, 1).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    use crate::re::samples::{ELF_TEXT, elf64};
    use crate::re::{Binary, Control};

    /// `copy_name` writes through `rdi` at `+4`; `parse_record` calls it; `main` calls that.
    struct Crashing {
        elf: Vec<u8>,
        fault_pc: u64,
        copy_call_ret: u64,
        parse_call_ret: u64,
    }

    fn crashing() -> Crashing {
        let copy = ELF_TEXT;
        let parse = ELF_TEXT + 0x20;
        let main = ELF_TEXT + 0x40;
        let mut code = vec![0xcc; 0x60];
        // copy_name: push rbp; mov rbp, rsp; mov [rdi], rsi; pop rbp; ret
        code[..11].copy_from_slice(&[
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x89, 0x37, 0x5d, 0xc3, 0x90, 0x90,
        ]);
        // parse_record: push rbp; mov rbp, rsp; call copy_name; pop rbp; ret
        let call_at = parse + 4;
        let mut p = vec![0x55, 0x48, 0x89, 0xe5, 0xe8];
        p.extend(crate::re::samples::rel32(call_at + 5, copy));
        p.extend([0x5d, 0xc3]);
        code[0x20..0x20 + p.len()].copy_from_slice(&p);
        // main: push rbp; mov rbp, rsp; call parse_record; pop rbp; ret
        let main_call = main + 4;
        let mut m = vec![0x55, 0x48, 0x89, 0xe5, 0xe8];
        m.extend(crate::re::samples::rel32(main_call + 5, parse));
        m.extend([0x5d, 0xc3]);
        code[0x40..0x40 + m.len()].copy_from_slice(&m);
        let symbols = [
            ("copy_name", copy, 2u8),
            ("parse_record", parse, 2),
            ("main", main, 2),
        ];
        Crashing {
            elf: elf64(0x3e, main, &code, b"pad\0", &symbols),
            fault_pc: copy + 4,
            copy_call_ret: call_at + 5,
            parse_call_ret: main_call + 5,
        }
    }

    fn trace_text(c: &Crashing) -> String {
        format!(
            "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020 at pc {:#x}\nWRITE of size 8 at 0x6020\n    #0 {:#x} in copy_name /src/parse.c:41:5\n    #1 {:#x} in parse_record /src/parse.c:88:9\n    #2 {:#x} in main /src/main.c:12:3\n    #3 0xdeadbeef in ghost /src/ghost.c:1:1\n",
            c.fault_pc, c.fault_pc, c.copy_call_ret, c.parse_call_ret
        )
    }

    #[test]
    fn a_memory_bug_is_traced_to_the_faulting_instruction_and_the_calls_above_it() {
        let c = crashing();
        let crash = parse_crash_trace(&trace_text(&c)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(crash.frames[0].pc, Some(c.fault_pc));
        let bin =
            Binary::analyze(c.elf.clone(), &Control::default()).unwrap_or_else(|e| panic!("{e}"));
        let rc = trace_binary("poc-2", &crash, &bin);
        let res = check_claims(&rc, &ctx(None, Some(&c.elf), Some(&crash)));
        assert!(res.iter().all(|(_, r)| r.ok()), "{res:?}");

        let byte_claims: Vec<(&Claim, &crate::static_re::ByteGroundProof)> = rc
            .claims
            .iter()
            .filter_map(|c| match &c.basis {
                Basis::Read {
                    cite: Citation::Bytes(p),
                } => Some((c, p)),
                _ => None,
            })
            .collect();
        // The faulting instruction is `mov [rdi], rsi`: three bytes at its own file offset,
        // not the sixteen of the function.
        let fault = byte_claims
            .iter()
            .find(|(c, _)| c.text.starts_with("The top frame stands at"))
            .unwrap_or_else(|| panic!("{byte_claims:?}"));
        assert_eq!(fault.1.byte_len, 3);
        assert_eq!(
            Some(fault.1.file_offset as u64),
            bin.file_offset_of(c.fault_pc)
        );
        assert!(fault.0.text.contains("48 89 37"), "{}", fault.0.text);
        assert!(fault.0.text.contains("mov"), "{}", fault.0.text);
        // The caller frames cite the call instructions (five bytes each).
        let calls: Vec<_> = byte_claims
            .iter()
            .filter(|(c, _)| c.text.contains("calls the frame above"))
            .collect();
        assert_eq!(calls.len(), 2, "{byte_claims:?}");
        assert!(calls.iter().all(|(_, p)| p.byte_len == 5));
        assert_eq!(
            calls[0].1.file_offset as u64,
            bin.file_offset_of(c.copy_call_ret - 5).unwrap_or(0)
        );
        // The class claim stands on the frame and on the instruction.
        let class = rc
            .claims
            .iter()
            .find(|c| matches!(c.basis, Basis::Inferred { .. }))
            .unwrap_or_else(|| panic!("no inference"));
        match &class.basis {
            Basis::Inferred { from, .. } => assert_eq!(from.len(), 2),
            Basis::Read { .. } => {}
        }
        assert!(
            class.text.contains(&format!("{:#x}", c.fault_pc)),
            "{}",
            class.text
        );
        // `ghost` is nowhere in the binary: not analysed, and nothing is cited for it.
        let ghost = rc
            .hops
            .iter()
            .find(|h| {
                rc.claims
                    .iter()
                    .any(|c| c.id == h.claim && c.text.contains("ghost"))
            })
            .unwrap_or_else(|| panic!("ghost hop"));
        assert_eq!(ghost.kind, HopKind::NotAnalysed);
        // Another binary: the byte claims fail and so does the inference built on them.
        let other = vec![0u8; c.elf.len()];
        let res = check_claims(&rc, &ctx(None, Some(&other), Some(&crash)));
        assert!(res.iter().any(|(_, r)| !r.ok()));
    }

    #[test]
    fn a_runtime_address_from_a_shifted_load_is_matched_inside_its_function_or_not_at_all() {
        let c = crashing();
        let slide = 0x5555_0000_0000_u64;
        let text = trace_text(&c)
            .replace(
                &format!("{:#x}", c.fault_pc),
                &format!("{:#x}", c.fault_pc + slide),
            )
            .replace(
                &format!("{:#x}", c.copy_call_ret),
                &format!("{:#x}", c.copy_call_ret + slide),
            );
        let crash = parse_crash_trace(&text).unwrap_or_else(|e| panic!("{e}"));
        let bin =
            Binary::analyze(c.elf.clone(), &Control::default()).unwrap_or_else(|e| panic!("{e}"));
        let rc = trace_binary("poc-3", &crash, &bin);
        let fault = rc
            .claims
            .iter()
            .find(|c| c.text.starts_with("The top frame stands at"))
            .unwrap_or_else(|| panic!("{:?}", rc.claims));
        assert!(fault.text.contains("page offset"), "{}", fault.text);
        assert!(fault.text.contains("48 89 37"), "{}", fault.text);
        let res = check_claims(&rc, &ctx(None, Some(&c.elf), Some(&crash)));
        assert!(res.iter().all(|(_, r)| r.ok()), "{res:?}");
    }

    #[test]
    fn a_library_frame_is_not_placed_in_the_binary_by_its_module_offset() {
        let c = crashing();
        let bin =
            Binary::analyze(c.elf.clone(), &Control::default()).unwrap_or_else(|e| panic!("{e}"));
        // An offset into libc that, added to this binary's image base, lands inside its code.
        let off = c.fault_pc - bin.image_base();
        let text = format!(
            "{}    #4 0x7f0000001234 in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+{off:#x})\n",
            trace_text(&c)
        );
        let crash = parse_crash_trace(&text).unwrap_or_else(|e| panic!("{e}"));
        let frame = crash.frames.last().unwrap_or_else(|| panic!("no frames"));
        assert!(frame.location.contains("libc.so.6+"), "{frame:?}");
        let rc = trace_binary("poc-4", &crash, &bin);
        assert!(
            !rc.claims
                .iter()
                .any(|c| c.text.starts_with("Frame #4 calls the frame above it")),
            "{:?}",
            rc.claims
        );
        // The binary's own frames are still placed.
        assert!(
            rc.claims
                .iter()
                .any(|c| c.text.starts_with("Frame #1 calls the frame above it"))
        );
    }

    #[test]
    fn a_claim_whose_bytes_are_not_the_bytes_it_cites_fails_the_check() {
        let c = crashing();
        let crash = parse_crash_trace(&trace_text(&c)).unwrap_or_else(|e| panic!("{e}"));
        let bin =
            Binary::analyze(c.elf.clone(), &Control::default()).unwrap_or_else(|e| panic!("{e}"));
        let mut rc = trace_binary("poc-5", &crash, &bin);
        let res = check_claims(&rc, &ctx(None, Some(&c.elf), Some(&crash)));
        assert!(res.iter().all(|(_, r)| r.ok()), "{res:?}");
        // Point the faulting-instruction claim at other (valid) bytes, keeping its words.
        let claim = rc
            .claims
            .iter_mut()
            .find(|c| c.text.starts_with("The top frame stands at"))
            .unwrap_or_else(|| panic!("no instruction claim"));
        let off = 0x1000 + 0x20;
        claim.basis = Basis::Read {
            cite: Citation::bytes(&c.elf, off, 3).unwrap_or_else(|e| panic!("{e}")),
        };
        let id = claim.id.clone();
        let res = check_claims(&rc, &ctx(None, Some(&c.elf), Some(&crash)));
        let verdict = res.iter().find(|(i, _)| *i == id).map(|(_, r)| r);
        assert!(
            matches!(verdict, Some(ClaimCheck::Mismatch(m)) if m.contains("holds")),
            "{verdict:?}"
        );
    }
}
