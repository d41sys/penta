//! What the pane reads from a binary once, off the UI thread: the file through the policy's
//! picked-file read, the analysis, and the lists the navigator draws. Every function here is
//! pure over its inputs, so a result that arrives after the input changed is simply dropped by
//! the caller.

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use domain::re::{
    Binary, Control, Export, Import, MAX_RE_BINARY_BYTES, Project, ReError, ReString, Section,
    Segment, Summary, Symbol,
};
use domain::static_re::{MAX_RE_PAGE_LIMIT, PagedReQuery, PagedReResult};
use plugins::load_re_project;
use policy::{WorkspaceRoot, read_picked_file};
use weft::Cx;

/// A function the navigator lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct FnRow {
    pub addr: u64,
    /// The name as the file or the project gives it; [`demangle`] it to show it.
    pub name: String,
    pub size: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SymKind {
    Import,
    Export,
    Defined,
}

/// One entry of the symbol table the navigator lists: which table, and where in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SymRef {
    pub kind: SymKind,
    pub idx: u32,
}

/// Which symbols the navigator lists.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(super) enum SymFilter {
    #[default]
    All,
    Imports,
    Exports,
    Defined,
}

impl SymFilter {
    pub(super) const ALL: [SymFilter; 4] = [Self::All, Self::Imports, Self::Exports, Self::Defined];

    pub(super) fn words<'a>(self, cx: &'a Cx) -> &'a str {
        cx.text(match self {
            Self::All => "ui.all",
            Self::Imports => "reverse.sym.imports",
            Self::Exports => "reverse.sym.exports",
            Self::Defined => "reverse.sym.defined_only",
        })
    }

    fn takes(self, kind: SymKind) -> bool {
        matches!(
            (self, kind),
            (Self::All, _)
                | (Self::Imports, SymKind::Import)
                | (Self::Exports, SymKind::Export)
                | (Self::Defined, SymKind::Defined)
        )
    }
}

/// Which strings the navigator lists.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(super) enum StringEnc {
    #[default]
    All,
    Ascii,
    Utf16,
}

impl StringEnc {
    pub(super) const ALL: [StringEnc; 3] = [Self::All, Self::Ascii, Self::Utf16];

    pub(super) fn words<'a>(self, cx: &'a Cx) -> &'a str {
        match self {
            Self::All => cx.text("ui.all"),
            Self::Ascii => "ASCII",
            Self::Utf16 => "UTF-16",
        }
    }

    fn takes(self, s: &ReString) -> bool {
        match self {
            Self::All => true,
            Self::Ascii => !s.utf16,
            Self::Utf16 => s.utf16,
        }
    }
}

/// A symbol table entry read from the binary.
pub(super) struct SymView<'a> {
    pub kind: SymKind,
    pub name: &'a str,
    pub library: Option<&'a str>,
    /// Where a press goes: an export's or symbol's address, an import's stub.
    pub addr: Option<u64>,
    /// How many bytes it covers, when the container says.
    pub size: u64,
}

pub(super) fn sym_view(bin: &Binary, r: SymRef) -> Option<SymView<'_>> {
    let i = r.idx as usize;
    Some(match r.kind {
        SymKind::Import => {
            let m: &Import = bin.import_table().get(i)?;
            SymView {
                kind: r.kind,
                name: &m.name,
                library: m.library.as_deref(),
                addr: m.stub.or(m.slot),
                size: 0,
            }
        }
        SymKind::Export => {
            let e: &Export = bin.export_table().get(i)?;
            SymView {
                kind: r.kind,
                name: &e.name,
                library: None,
                addr: Some(e.addr),
                size: 0,
            }
        }
        SymKind::Defined => {
            let s: &Symbol = bin.symbol_table().get(i)?;
            SymView {
                kind: r.kind,
                name: &s.name,
                library: None,
                addr: Some(s.addr),
                size: s.size,
            }
        }
    })
}

/// Everything the pane keeps of one analysed binary, built off the UI thread.
pub(super) struct Loaded {
    pub path: PathBuf,
    pub bin: Arc<Binary>,
    pub project: Project,
    pub summary: Summary,
    pub sections: Vec<Section>,
    pub segments: Vec<Segment>,
    pub functions: Vec<FnRow>,
    pub symbols: Vec<SymRef>,
    pub sym_rows: Vec<u32>,
    pub string_rows: Vec<u32>,
}

/// Every page of a paged engine query, in order.
pub(super) fn all_pages<T>(
    mut page: impl FnMut(PagedReQuery) -> Result<PagedReResult<T>, ReError>,
) -> Result<Vec<T>, ReError> {
    let mut out = Vec::new();
    loop {
        let r = page(PagedReQuery::clamped(out.len(), MAX_RE_PAGE_LIMIT))?;
        let more = r.has_more && !r.items.is_empty();
        out.extend(r.items);
        if !more {
            return Ok(out);
        }
    }
}

/// Read `path` through the policy's picked-file read, analyse it (slice `slice` of a universal
/// file, or the default one), and read the project's names and comments from `workspace_dir`.
pub(super) fn analyse(
    workspace_dir: &Path,
    path: &Path,
    slice: Option<usize>,
    ctl: &Control,
) -> Result<Loaded, String> {
    let bytes = read_picked_file(path, MAX_RE_BINARY_BYTES as u64).map_err(|e| e.to_string())?;
    let bin = Binary::analyze_slice(bytes, slice, ctl).map_err(|e| e.to_string())?;
    let root = WorkspaceRoot::open(workspace_dir).map_err(|e| e.to_string())?;
    let project = load_re_project(&root, bin.blake3()).map_err(|e| e.to_string())?;
    let sections = all_pages(|q| bin.sections(q)).map_err(|e| e.to_string())?;
    let segments = all_pages(|q| bin.segments(q)).map_err(|e| e.to_string())?;
    let functions = list_functions(&bin, &project, "").map_err(|e| e.to_string())?;
    let symbols = symbol_refs(&bin);
    let sym_rows = filter_symbols(&bin, &symbols, SymFilter::All, "");
    let string_rows = filter_strings(&bin, StringEnc::All, "");
    Ok(Loaded {
        path: path.to_path_buf(),
        summary: bin.summary(),
        bin: Arc::new(bin),
        project,
        sections,
        segments,
        functions,
        symbols,
        sym_rows,
        string_rows,
    })
}

/// The functions whose name or address contains `query` (all of them when it is empty).
pub(super) fn list_functions(
    bin: &Binary,
    project: &Project,
    query: &str,
) -> Result<Vec<FnRow>, ReError> {
    let query = query.trim();
    let filter = (!query.is_empty()).then_some(query);
    Ok(all_pages(|q| bin.functions(project, filter, q))?
        .into_iter()
        .map(|f| FnRow {
            addr: f.addr,
            name: f.name,
            size: f.size,
        })
        .collect())
}

/// Every import, export and defined symbol, as places in the engine's tables.
pub(super) fn symbol_refs(bin: &Binary) -> Vec<SymRef> {
    let at = |kind, n: usize| {
        (0..n).map(move |i| SymRef {
            kind,
            idx: i as u32,
        })
    };
    at(SymKind::Import, bin.import_table().len())
        .chain(at(SymKind::Export, bin.export_table().len()))
        .chain(at(SymKind::Defined, bin.symbol_table().len()))
        .collect()
}

/// The symbols of `kind` whose name, demangled name or library contains `query`, as places in
/// `all`.
pub(super) fn filter_symbols(
    bin: &Binary,
    all: &[SymRef],
    kind: SymFilter,
    query: &str,
) -> Vec<u32> {
    let needle = query.trim().to_ascii_lowercase();
    all.iter()
        .enumerate()
        .filter(|(_, r)| kind.takes(r.kind))
        .filter(|(_, r)| {
            needle.is_empty()
                || sym_view(bin, **r).is_some_and(|s| {
                    contains_ci(s.name, &needle)
                        || s.library.is_some_and(|l| contains_ci(l, &needle))
                        || matches!(demangle(s.name), Cow::Owned(d) if contains_ci(&d, &needle))
                })
        })
        .map(|(i, _)| i as u32)
        .collect()
}

/// The strings of the encoding `enc` that contain `query`, as places in the engine's string table.
pub(super) fn filter_strings(bin: &Binary, enc: StringEnc, query: &str) -> Vec<u32> {
    let needle = query.trim().to_ascii_lowercase();
    bin.string_table()
        .iter()
        .enumerate()
        .filter(|(_, s)| enc.takes(s) && (needle.is_empty() || contains_ci(&s.value, &needle)))
        .map(|(i, _)| i as u32)
        .collect()
}

/// Whether `hay` contains `needle_lower` (already lower case), ignoring ASCII case, without
/// allocating.
fn contains_ci(hay: &str, needle_lower: &str) -> bool {
    let (h, n) = (hay.as_bytes(), needle_lower.as_bytes());
    n.is_empty() || h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

/// A symbol name as it is written in source: Rust (legacy and v0) and Itanium C++ names are
/// demangled, anything else (C, Swift, Objective-C) is the name as the file has it. Mach-O puts
/// one more underscore in front of every name.
pub(super) fn demangle(raw: &str) -> Cow<'_, str> {
    let name = match raw.strip_prefix('_') {
        Some(rest) if rest.starts_with("_Z") || rest.starts_with("_R") => rest,
        _ => raw,
    };
    if !(name.starts_with("_Z") || name.starts_with("_R")) {
        return Cow::Borrowed(raw);
    }
    if let Ok(d) = rustc_demangle::try_demangle(name) {
        return Cow::Owned(format!("{d:#}"));
    }
    if name.starts_with("_Z")
        && let Ok(sym) = cpp_demangle::Symbol::new(name)
        && let Ok(text) = sym.demangle()
    {
        return Cow::Owned(text);
    }
    Cow::Borrowed(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_demangled_for_rust_and_cpp_and_left_alone_otherwise() {
        assert_eq!(
            demangle("_ZN4core3fmt5Write9write_fmt17h0123456789abcdefE"),
            "core::fmt::Write::write_fmt"
        );
        assert_eq!(demangle("_ZN3foo3barEv"), "foo::bar()");
        // Mach-O's extra underscore.
        assert_eq!(demangle("__ZN3foo3barEv"), "foo::bar()");
        assert_eq!(demangle("_main"), "_main");
        assert_eq!(demangle("$s4main3fooyyF"), "$s4main3fooyyF");
        assert_eq!(demangle("_Znot a name"), "_Znot a name");
        assert_eq!(demangle(""), "");
    }

    #[test]
    fn a_case_blind_search_needs_no_copy_of_the_text() {
        assert!(contains_ci("Hello Penta", "penta"));
        assert!(contains_ci("anything", ""));
        assert!(!contains_ci("abc", "abcd"));
        assert!(!contains_ci("", "a"));
    }
}
