//! Parsers for the OWASP sets (WSTG, ASVS, API Top 10, MASTG, LLM Top 10). These feeds are
//! checked out from the official repositories at pinned commits.

use std::path::{Path, PathBuf};

use serde_json::Value;

use super::fetch::Feeds;
use super::{Record, SetInfo};

const ATTRIBUTION: &str = "OWASP Foundation, licensed CC BY-SA 4.0 (https://creativecommons.org/licenses/by-sa/4.0/). Titles are reproduced and descriptions are shortened excerpts.";
const LICENSE_FILE: &str = "licenses/owasp-cc-by-sa-4.0.txt";

struct Source {
    set: &'static str,
    name: &'static str,
    site: &'static str,
    repo: &'static str,
    rev: &'static str,
    label: &'static str,
    version: &'static str,
    patterns: &'static [&'static str],
}

const SOURCES: &[Source] = &[
    Source {
        set: "wstg",
        name: "OWASP Web Security Testing Guide",
        site: "https://owasp.org/www-project-web-security-testing-guide/",
        repo: "https://github.com/OWASP/wstg",
        rev: "dd33419e10edb22b78d89325a6c2aad9f184e3a2",
        label: "v4.2",
        version: "4.2",
        patterns: &["checklist/checklist.json"],
    },
    Source {
        set: "asvs",
        name: "OWASP Application Security Verification Standard",
        site: "https://owasp.org/www-project-application-security-verification-standard/",
        repo: "https://github.com/OWASP/ASVS",
        rev: "5cf9b032440be53ce345ab3c130fda46ba1ce7a2",
        label: "v5.0.0_release",
        version: "5.0.0",
        patterns: &["5.0/docs_en/*_en.flat.json"],
    },
    Source {
        set: "api_top10",
        name: "OWASP API Security Top 10",
        site: "https://owasp.org/API-Security/",
        repo: "https://github.com/OWASP/API-Security",
        rev: "c697e4d031b7a4966863a4923f46d9c666c4b449",
        label: "v2.7.0",
        version: "2023",
        patterns: &["editions/2023/en/0xa*.md"],
    },
    Source {
        set: "mastg",
        name: "OWASP Mobile Application Security Testing Guide",
        site: "https://mas.owasp.org/MASTG/",
        repo: "https://github.com/OWASP/mastg",
        rev: "990472dbcffe126f5556045d60270c4ffdfdde72",
        label: "v2.0.0",
        version: "2.0.0",
        patterns: &["tests/**/MASTG-TEST-*.md", "tests-beta/**/MASTG-TEST-*.md"],
    },
    Source {
        set: "llm_top10",
        name: "OWASP Top 10 for LLM Applications",
        site: "https://genai.owasp.org/llm-top-10/",
        repo: "https://github.com/OWASP/www-project-top-10-for-large-language-model-applications",
        rev: "015452af4fff135ed4d6f07f6f3de8cfcb46c38f",
        label: "2024",
        version: "2025",
        patterns: &["2_0_vulns/LLM*.md"],
    },
];

pub(crate) fn parse_all(
    feeds: &Feeds,
    records: &mut Vec<Record>,
    sets: &mut Vec<SetInfo>,
) -> Result<(), String> {
    for s in SOURCES {
        let dir = feeds.git(s.set, s.repo, s.rev, s.patterns)?;
        let parsed = match s.set {
            "wstg" => parse_wstg(&read(&dir.join("checklist/checklist.json"))?)?,
            "asvs" => parse_asvs(&read(&single(&dir.join("5.0/docs_en"), "flat.json")?)?)?,
            "api_top10" => parse_markdown_dir(&dir.join("editions/2023/en"), parse_api_page)?,
            "mastg" => {
                let mut all = Vec::new();
                for sub in ["tests", "tests-beta"] {
                    all.extend(parse_markdown_dir(&dir.join(sub), parse_mastg_page)?);
                }
                all
            }
            "llm_top10" => parse_markdown_dir(&dir.join("2_0_vulns"), parse_llm_page)?,
            other => return Err(format!("no parser for {other}")),
        };
        records.extend(parsed);
        sets.push(SetInfo {
            set: s.set,
            name: s.name,
            source: s.site,
            feeds: vec![format!("{} @ {}", s.repo, s.label)],
            version: s.version.to_string(),
            pin: Some(s.rev.to_string()),
            license: "CC-BY-SA-4.0",
            license_file: LICENSE_FILE,
            attribution: ATTRIBUTION,
        });
    }
    Ok(())
}

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
}

/// The one file in `dir` whose name ends with `suffix`.
fn single(dir: &Path, suffix: &str) -> Result<PathBuf, String> {
    let mut found = std::fs::read_dir(dir)
        .map_err(|e| format!("cannot list {}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.to_string_lossy().ends_with(suffix));
    let first = found
        .next()
        .ok_or_else(|| format!("no *{suffix} in {}", dir.display()))?;
    Ok(first)
}

pub(crate) fn parse_wstg(json: &str) -> Result<Vec<Record>, String> {
    let doc: Value = serde_json::from_str(json).map_err(|e| format!("WSTG checklist: {e}"))?;
    let categories = doc["categories"]
        .as_object()
        .ok_or("WSTG checklist has no categories")?;
    let mut out = Vec::new();
    for (name, cat) in categories {
        let Some(cat_id) = cat["id"].as_str() else {
            continue;
        };
        out.push(Record::new("wstg", cat_id.to_string(), name, ""));
        for test in cat["tests"].as_array().into_iter().flatten() {
            let (Some(id), Some(title)) = (test["id"].as_str(), test["name"].as_str()) else {
                continue;
            };
            let objectives: Vec<&str> = test["objectives"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            let mut rec = Record::new("wstg", id.to_string(), title, &objectives.join(" "));
            rec.link("child_of", "wstg", cat_id.to_string());
            out.push(rec);
        }
    }
    Ok(out)
}

pub(crate) fn parse_asvs(json: &str) -> Result<Vec<Record>, String> {
    let doc: Value = serde_json::from_str(json).map_err(|e| format!("ASVS json: {e}"))?;
    let reqs = doc["requirements"]
        .as_array()
        .ok_or("ASVS json has no requirements")?;
    Ok(reqs
        .iter()
        .filter_map(|r| {
            let id = r["req_id"].as_str()?;
            let desc = r["req_description"].as_str()?;
            let section = r["section_name"].as_str().unwrap_or("");
            let chapter = r["chapter_name"].as_str().unwrap_or("");
            Some(Record::new(
                "asvs",
                id.to_string(),
                &format!("{chapter}: {section}"),
                desc,
            ))
        })
        .collect())
}

fn parse_markdown_dir(
    dir: &Path,
    page: fn(&str, &str) -> Option<Record>,
) -> Result<Vec<Record>, String> {
    let mut files = Vec::new();
    collect_md(dir, &mut files)?;
    files.sort();
    let mut out = Vec::new();
    for f in files {
        let stem = f
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        if let Some(rec) = page(&stem, &read(&f)?) {
            out.push(rec);
        }
    }
    Ok(out)
}

fn collect_md(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    for entry in
        std::fs::read_dir(dir).map_err(|e| format!("cannot list {}: {e}", dir.display()))?
    {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.is_dir() {
            collect_md(&path, out)?;
        } else if path.extension().is_some_and(|e| e == "md") {
            out.push(path);
        }
    }
    Ok(())
}

/// First paragraph below the first heading whose text contains one of `names` (case-insensitive).
fn section_paragraph(md: &str, names: &[&str]) -> String {
    let mut lines = md.lines().peekable();
    while let Some(line) = lines.next() {
        let lower = line.trim_start_matches('#').trim().to_lowercase();
        if line.starts_with('#') && names.iter().any(|n| lower.contains(n)) {
            let mut para = Vec::new();
            for l in lines.by_ref() {
                let t = l.trim();
                if t.starts_with('#') {
                    break;
                }
                if t.is_empty() {
                    if para.is_empty() {
                        continue;
                    }
                    break;
                }
                if t.starts_with('|') || t.starts_with("```") {
                    continue;
                }
                para.push(t);
            }
            return para.join(" ");
        }
    }
    String::new()
}

/// `key: value` pairs of a leading `---` front-matter block, and the body after it.
fn front_matter(md: &str) -> (Vec<(String, String)>, &str) {
    let Some(rest) = md.strip_prefix("---\n") else {
        return (Vec::new(), md);
    };
    let Some(end) = rest.find("\n---") else {
        return (Vec::new(), md);
    };
    let pairs = rest[..end]
        .lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| {
            (
                k.trim().to_string(),
                v.trim().trim_matches(['"', '\'']).to_string(),
            )
        })
        .collect();
    let body = rest[end + 4..].trim_start_matches('-');
    (pairs, body)
}

fn first_paragraph_of(md: &str) -> String {
    md.replace("\r\n", "\n")
        .split("\n\n")
        .map(str::trim)
        .find(|p| !p.is_empty() && !p.starts_with('#') && !p.starts_with('|'))
        .unwrap_or("")
        .to_string()
}

/// `# API1:2023 Broken Object Level Authorization`
pub(crate) fn parse_api_page(_stem: &str, md: &str) -> Option<Record> {
    let heading = md
        .lines()
        .find(|l| l.starts_with("# "))?
        .trim_start_matches("# ");
    let (id, title) = heading.split_once(' ')?;
    if !id.starts_with("API") || !id.contains(':') {
        return None;
    }
    let summary = section_paragraph(md, &["is the api vulnerable"]);
    Some(Record::new("api_top10", id.to_string(), title, &summary))
}

/// `## LLM01:2025 Prompt Injection`
pub(crate) fn parse_llm_page(_stem: &str, md: &str) -> Option<Record> {
    let heading = md
        .lines()
        .find(|l| l.starts_with("## "))?
        .trim_start_matches("## ");
    let (id, title) = heading.split_once(' ')?;
    if !id.starts_with("LLM") || !id.contains(':') {
        return None;
    }
    let summary = section_paragraph(md, &["description"]);
    Some(Record::new("llm_top10", id.to_string(), title, &summary))
}

pub(crate) fn parse_mastg_page(stem: &str, md: &str) -> Option<Record> {
    if !stem.starts_with("MASTG-TEST-") {
        return None;
    }
    let (fm, body) = front_matter(md);
    let get = |k: &str| fm.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_str());
    let title = get("title")?;
    let id = get("id").filter(|i| !i.is_empty()).unwrap_or(stem);
    let overview = section_paragraph(body, &["overview"]);
    let summary = if overview.is_empty() {
        first_paragraph_of(body)
    } else {
        overview
    };
    let title = match get("platform") {
        Some(p) if !p.is_empty() => format!("{title} ({p})"),
        _ => title.to_string(),
    };
    Some(Record::new("mastg", id.to_string(), &title, &summary))
}
