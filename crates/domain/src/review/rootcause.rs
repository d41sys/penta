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
            Some(bin) if verify_byte_ground_proof(bin, proof) => ClaimCheck::Verified,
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

/// A function of a binary: where its code lies in the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryFunction {
    pub name: String,
    pub file_offset: usize,
    pub byte_len: usize,
}

/// The functions `binary` names in its symbol table, with where their code lies in the file.
/// An error when the file is not a loadable executable.
pub fn binary_functions(binary: &[u8]) -> Result<Vec<BinaryFunction>, String> {
    use crate::re::{Binary, Control, SymbolKind};
    let bin = Binary::analyze(binary.to_vec(), &Control::default()).map_err(|e| e.to_string())?;
    Ok(bin
        .symbol_table()
        .iter()
        .filter(|s| s.kind == SymbolKind::Function && s.size > 0)
        .filter_map(|s| {
            Some(BinaryFunction {
                name: s.name.clone(),
                file_offset: usize::try_from(bin.file_offset_of(s.addr)?).ok()?,
                byte_len: usize::try_from(s.size).ok()?,
            })
        })
        .collect())
}

/// A root cause for a crash in a native binary: one claim per frame, grounded in the crash
/// report and, where the function's bytes are known, in a byte range of the binary. The bug
/// class is inferred from the sanitizer's report and the top frame, and marked so.
pub fn trace_binary(
    poc_id: &str,
    crash: &CrashTriageReport,
    binary: &[u8],
    functions: &[BinaryFunction],
) -> RootCause {
    let mut b = Builder::new(poc_id);
    let mut top: Option<String> = None;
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
        let span = functions.iter().find(|f| f.name == frame.function);
        let (kind, code) = match span.and_then(|f| {
            Citation::bytes(binary, f.file_offset, f.byte_len)
                .ok()
                .map(|c| (f, c))
        }) {
            Some((f, c)) => {
                let code = b.read(
                    &format!(
                        "`{}` occupies {} bytes at file offset {:#x}",
                        f.name, f.byte_len, f.file_offset
                    ),
                    c,
                    &[],
                );
                (
                    if top.is_none() {
                        HopKind::Sink
                    } else {
                        HopKind::Function
                    },
                    Some(code),
                )
            }
            None => (HopKind::NotAnalysed, None),
        };
        b.hop(
            if top.is_none() && kind == HopKind::NotAnalysed {
                HopKind::NotAnalysed
            } else {
                kind
            },
            &id,
        );
        if let Some(c) = code {
            b.hop(HopKind::Function, &c);
        }
        if top.is_none() {
            top = Some(id);
        }
    }
    if let Some(t) = top {
        let class = b.infer(
            &format!(
                "The bug is a {} ({}), triggered in the top frame",
                crash.bug_class, crash.cwe
            ),
            &[&t],
            "sanitizer report class applied to its top frame",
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

    #[test]
    fn a_memory_bug_is_traced_from_the_crash_report_to_cited_bytes() {
        let trace = "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020 at pc 0x1\nWRITE of size 8 at 0x6020\n    #0 0x1 in copy_name /src/parse.c:41:5\n    #1 0x2 in parse_record /src/parse.c:88:9\n    #2 0x3 in main /src/main.c:12:3\n";
        let crash = parse_crash_trace(trace).unwrap_or_else(|e| panic!("{e}"));
        let binary: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        let fns = [
            BinaryFunction {
                name: "copy_name".into(),
                file_offset: 0x100,
                byte_len: 64,
            },
            BinaryFunction {
                name: "parse_record".into(),
                file_offset: 0x200,
                byte_len: 128,
            },
        ];
        let rc = trace_binary("poc-2", &crash, &binary, &fns);
        assert!(
            rc.hops.iter().any(|h| h.kind == HopKind::NotAnalysed),
            "main has no bytes: {:?}",
            rc.hops
        );
        assert!(rc.hops.iter().any(|h| h.kind == HopKind::Sink));
        let res = check_claims(&rc, &ctx(None, Some(&binary), Some(&crash)));
        assert!(res.iter().all(|(_, r)| r.ok()), "{res:?}");
        assert!(
            rc.claims
                .iter()
                .any(|c| matches!(c.basis, Basis::Inferred { .. }))
        );
        // Another binary: the byte claims fail and so does the inference built on frame 0.
        let other = vec![0u8; 4096];
        let res = check_claims(&rc, &ctx(None, Some(&other), Some(&crash)));
        assert!(res.iter().any(|(_, r)| !r.ok()));
    }
}
