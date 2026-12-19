//! A root cause told at three depths. Only claims that [`super::rootcause::check_claims`]
//! verified are shown, each with the evidence it was read from or the claims it was inferred
//! from; the rest are counted and left out.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use super::rootcause::{Basis, Citation, Claim, ClaimCheck, HopKind, RootCause};

/// Most lines the shortest depth shows.
pub const MAX_SUMMARY_LINES: usize = 8;
/// Most lines of code a depth-three excerpt shows.
pub const MAX_EXCERPT_LINES: usize = 40;

/// One line of a walkthrough.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalkLine {
    /// The claim the line states; `None` for a heading, an excerpt line or a count.
    pub claim: Option<String>,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Walkthrough {
    pub depth: u8,
    pub lines: Vec<WalkLine>,
    /// Claims left out because their citation or premises did not hold.
    pub dropped: usize,
}

impl Walkthrough {
    #[must_use]
    pub fn text(&self) -> String {
        self.lines
            .iter()
            .map(|l| l.text.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

fn cite_label(c: &Citation) -> String {
    match c {
        Citation::Source {
            file,
            line_start,
            line_end,
            ..
        } if line_start == line_end => format!("{file}:{line_start}"),
        Citation::Source {
            file,
            line_start,
            line_end,
            ..
        } => format!("{file}:{line_start}-{line_end}"),
        Citation::Bytes(p) => format!("bytes {:#x}+{}", p.file_offset, p.byte_len),
        Citation::Traffic { traffic_id } => format!("traffic #{traffic_id}"),
        Citation::Config { file, key } => format!("{file} `{key}`"),
        Citation::Crash { frame, .. } => format!("crash frame #{frame}"),
    }
}

/// The tag every claim line ends with.
#[must_use]
pub fn basis_tag(c: &Claim) -> String {
    match &c.basis {
        Basis::Read { cite } => format!("[read {}]", cite_label(cite)),
        Basis::Inferred { from, .. } => format!("[inferred from {}]", from.join(",")),
    }
}

fn claim_line(c: &Claim, prefix: &str) -> WalkLine {
    WalkLine {
        claim: Some(c.id.clone()),
        text: format!("{prefix}{} {}", c.text, basis_tag(c)),
    }
}

/// Render `rc` at `depth` 1 (a summary), 2 (the path, in order) or 3 (the path with the code).
#[must_use]
pub fn render(rc: &RootCause, checks: &[(String, ClaimCheck)], depth: u8) -> Walkthrough {
    let depth = depth.clamp(1, 3);
    let ok: HashMap<&str, bool> = checks.iter().map(|(i, r)| (i.as_str(), r.ok())).collect();
    let by_id: HashMap<&str, &Claim> = rc.claims.iter().map(|c| (c.id.as_str(), c)).collect();
    let dropped = rc
        .claims
        .iter()
        .filter(|c| !ok.get(c.id.as_str()).copied().unwrap_or(false))
        .count();
    let shown_hops: Vec<(HopKind, &Claim)> = rc
        .hops
        .iter()
        .filter_map(|h| {
            let c = by_id.get(h.claim.as_str())?;
            ok.get(c.id.as_str())
                .copied()
                .unwrap_or(false)
                .then_some((h.kind, *c))
        })
        .collect();

    let mut lines = Vec::new();
    let title = match &rc.cwe {
        Some(cwe) => format!("Root cause ({cwe})"),
        None => "Root cause".to_string(),
    };
    lines.push(WalkLine {
        claim: None,
        text: title,
    });
    match depth {
        1 => {
            let pick = |k: HopKind| shown_hops.iter().find(|(h, _)| *h == k).map(|(_, c)| *c);
            let sink = shown_hops
                .iter()
                .rev()
                .find(|(h, _)| *h == HopKind::Sink)
                .map(|(_, c)| *c);
            for c in [pick(HopKind::Request), pick(HopKind::Handler), sink]
                .into_iter()
                .flatten()
            {
                lines.push(claim_line(c, "- "));
            }
        }
        _ => {
            for (i, (kind, c)) in shown_hops.iter().enumerate() {
                let tag = if *kind == HopKind::NotAnalysed {
                    " (not analysed)"
                } else {
                    ""
                };
                lines.push(claim_line(c, &format!("{}. ", i + 1)));
                if let Some(last) = lines.last_mut()
                    && !tag.is_empty()
                {
                    last.text.push_str(tag);
                }
                if depth == 3
                    && let Some(code) = c.excerpt.as_deref()
                {
                    for l in code.lines().take(MAX_EXCERPT_LINES) {
                        lines.push(WalkLine {
                            claim: None,
                            text: format!("     | {l}"),
                        });
                    }
                    if code.lines().count() > MAX_EXCERPT_LINES {
                        lines.push(WalkLine {
                            claim: None,
                            text: "     | …".to_string(),
                        });
                    }
                }
            }
        }
    }
    if !rc.concepts.is_empty() {
        lines.push(WalkLine {
            claim: None,
            text: format!("Concepts: {}", rc.concepts.join(", ")),
        });
    }
    if dropped > 0 {
        lines.push(WalkLine {
            claim: None,
            text: format!("{dropped} claim(s) could not be verified and are left out."),
        });
    }
    if depth == 1 && lines.len() > MAX_SUMMARY_LINES {
        let tail = lines.split_off(MAX_SUMMARY_LINES - 1);
        lines.extend(tail.into_iter().rev().take(1));
    }
    Walkthrough {
        depth,
        lines,
        dropped,
    }
}

#[cfg(test)]
mod tests {
    use super::super::rootcause::{Builder, CheckCtx, Citation, check_claims};
    use super::*;
    use crate::code_review::ConfinedRepo;

    fn seeded() -> (std::path::PathBuf, RootCause, ConfinedRepo) {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("penta-wt-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        let src = "app.get('/s', (req, res) => {\n  const q = \"SELECT * FROM p WHERE n='\" + req.query.q + \"'\";\n  db.query(q);\n});\n";
        std::fs::write(dir.join("app.js"), src).unwrap_or_else(|e| panic!("{e}"));
        let repo = ConfinedRepo::open(&dir).unwrap_or_else(|e| panic!("{e}"));
        let mut b = Builder::new("poc-x");
        let req = b.read(
            "The PoC sends `q=%27` to /s",
            Citation::Traffic { traffic_id: 3 },
            &["/s"],
        );
        let handler = b
            .read_source(
                &repo,
                "The route /s is handled here",
                "app.js",
                1,
                1,
                &["'/s'"],
            )
            .unwrap_or_else(|e| panic!("{e}"));
        let step = b
            .read_source(
                &repo,
                "`q` is concatenated into the SQL text",
                "app.js",
                2,
                2,
                &["req.query.q"],
            )
            .unwrap_or_else(|e| panic!("{e}"));
        let sink = b
            .read_source(&repo, "The text is executed", "app.js", 3, 3, &["db.query"])
            .unwrap_or_else(|e| panic!("{e}"));
        let why = b.infer(
            "So request data changes the query's structure",
            &[&step, &sink],
            "concatenation reaches an executing call",
        );
        for (k, c) in [
            (HopKind::Request, &req),
            (HopKind::Handler, &handler),
            (HopKind::Step, &step),
            (HopKind::Sink, &sink),
            (HopKind::Sink, &why),
        ] {
            b.hop(k, c);
        }
        let mut rc = b.finish();
        rc.cwe = Some("CWE-89".into());
        rc.concepts = vec!["CWE-89".into()];
        (dir, rc, repo)
    }

    #[test]
    fn every_claim_line_at_every_depth_carries_its_basis() {
        let (dir, rc, repo) = seeded();
        let checks = check_claims(
            &rc,
            &CheckCtx {
                repo: Some(&repo),
                binary: None,
                crash: None,
                traffic_text: &|id| (id == 3).then(|| "GET h /s 200".to_string()),
            },
        );
        let d1 = render(&rc, &checks, 1);
        let d2 = render(&rc, &checks, 2);
        let d3 = render(&rc, &checks, 3);
        assert!(d1.lines.len() <= MAX_SUMMARY_LINES, "{}", d1.text());
        assert!(d3.lines.len() > d2.lines.len(), "depth three adds the code");
        for w in [&d1, &d2, &d3] {
            for l in w.lines.iter().filter(|l| l.claim.is_some()) {
                assert!(
                    l.text.contains("[read ") || l.text.contains("[inferred from "),
                    "uncited: {}",
                    l.text
                );
            }
        }
        assert!(d2.text().contains("[read app.js:2]"));
        assert!(d2.text().contains("[inferred from C3,C4]"));
        assert!(d3.text().contains("     | "));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_claim_that_fails_its_check_is_left_out_and_counted() {
        let (dir, rc, repo) = seeded();
        // The traffic row is gone: the request claim fails, the rest stand.
        let checks = check_claims(
            &rc,
            &CheckCtx {
                repo: Some(&repo),
                binary: None,
                crash: None,
                traffic_text: &|_| None,
            },
        );
        let w = render(&rc, &checks, 2);
        assert_eq!(w.dropped, 1);
        assert!(!w.text().contains("The PoC sends"));
        assert!(w.text().contains("1 claim(s) could not be verified"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
