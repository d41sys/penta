//! Taint rules on syntax trees (tree-sitter) for JavaScript, TypeScript and Python.
//!
//! One function at a time. A value is tainted when it is a source (request data, the command
//! line, the page address) or is built from a tainted value by assignment, concatenation, a
//! template, a format call or a method called on it. A sanitiser (`int`, `basename`, `escape`...)
//! clears it. A sink call whose dangerous argument is tainted is a finding, with the path as its
//! trace. Statements are read in source order and branches are not merged: a later assignment
//! replaces an earlier one. A nested function starts with the taint its outer function had where
//! it was written. Nothing is followed into another function or file.

use std::collections::{BTreeMap, HashMap};

use tree_sitter::{Node, Parser};

use super::rules::LineIndex;
use super::{Engine, MAX_TRACE_STEPS, ReviewFinding, StepRole, TraceStep, rule_info};

/// Deepest syntax tree level read; a deeper one (minified or generated code) is cut there.
const MAX_DEPTH: usize = 220;
/// Longest a parse may take.
const PARSE_TIMEOUT_MICROS: u64 = 3_000_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lang {
    Js,
    Ts,
    Tsx,
    Py,
}

impl Lang {
    fn of(path: &str) -> Option<Self> {
        let ext = path.rsplit('.').next()?.to_ascii_lowercase();
        match ext.as_str() {
            "js" | "jsx" | "mjs" | "cjs" => Some(Self::Js),
            "ts" | "mts" | "cts" => Some(Self::Ts),
            "tsx" => Some(Self::Tsx),
            "py" => Some(Self::Py),
            _ => None,
        }
    }

    fn py(self) -> bool {
        self == Self::Py
    }

    fn grammar(self) -> tree_sitter::Language {
        match self {
            Self::Js => tree_sitter_javascript::LANGUAGE.into(),
            Self::Ts => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            Self::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            Self::Py => tree_sitter_python::LANGUAGE.into(),
        }
    }
}

#[derive(Clone, Copy)]
enum Arg {
    /// The first argument, or a keyword argument that names the thing.
    First,
    Index(usize),
    Any,
}

struct Sink {
    rule: &'static str,
    /// Full names after import resolution; one starting with `.` is a method on any object.
    names: &'static [&'static str],
    arg: Arg,
    what: &'static str,
    /// Python: only when the call passes `shell=True`.
    needs_shell: bool,
}

const fn sink(
    rule: &'static str,
    names: &'static [&'static str],
    arg: Arg,
    what: &'static str,
) -> Sink {
    Sink {
        rule,
        names,
        arg,
        what,
        needs_shell: false,
    }
}

const JS_SINKS: &[Sink] = &[
    sink(
        "penta.sql-injection",
        &[
            ".query",
            ".execute",
            ".raw",
            ".queryRawUnsafe",
            ".$queryRawUnsafe",
            ".$executeRawUnsafe",
        ],
        Arg::First,
        "builds SQL from request data",
    ),
    sink(
        "penta.code-injection",
        &[
            "eval",
            "vm.runInThisContext",
            "vm.runInNewContext",
            "vm.runInContext",
            "setTimeout",
            "setInterval",
        ],
        Arg::First,
        "runs code built from request data",
    ),
    sink(
        "penta.code-injection",
        &["Function"],
        Arg::Any,
        "runs code built from request data",
    ),
    sink(
        "penta.command-injection",
        &[
            "child_process.exec",
            "child_process.execSync",
            "exec",
            "execSync",
        ],
        Arg::First,
        "runs a shell command built from request data",
    ),
    sink(
        "penta.xss",
        &["document.write", "document.writeln"],
        Arg::First,
        "writes request data into the page as markup",
    ),
    sink(
        "penta.xss",
        &[".insertAdjacentHTML"],
        Arg::Index(1),
        "writes request data into the page as markup",
    ),
    sink(
        "penta.path-traversal",
        &[
            "fs.readFile",
            "fs.readFileSync",
            "fs.createReadStream",
            "fs.writeFile",
            "fs.writeFileSync",
            "fs.appendFile",
            "fs.createWriteStream",
            "fs.unlink",
            "fs.unlinkSync",
            "fs.readdir",
            "fs.readdirSync",
            "fs.rm",
            "fs.rmSync",
            "fs.promises.readFile",
            "fs.promises.writeFile",
            ".sendFile",
            ".download",
        ],
        Arg::First,
        "uses a file path built from request data",
    ),
    sink(
        "penta.ssrf",
        &[
            "fetch",
            "axios",
            "axios.get",
            "axios.post",
            "axios.put",
            "axios.delete",
            "axios.head",
            "axios.request",
            "http.get",
            "http.request",
            "https.get",
            "https.request",
            "got",
            "got.get",
            "got.post",
        ],
        Arg::First,
        "requests an address built from request data",
    ),
];

const PY_SINKS: &[Sink] = &[
    sink(
        "penta.sql-injection",
        &[
            ".execute",
            ".executemany",
            ".executescript",
            ".raw",
            "sqlalchemy.text",
        ],
        Arg::First,
        "builds SQL from request data",
    ),
    sink(
        "penta.code-injection",
        &[
            "eval",
            "exec",
            "compile",
            "render_template_string",
            "flask.render_template_string",
        ],
        Arg::First,
        "runs code or a template built from request data",
    ),
    sink(
        "penta.command-injection",
        &[
            "os.system",
            "os.popen",
            "commands.getoutput",
            "subprocess.getoutput",
            "subprocess.getstatusoutput",
        ],
        Arg::First,
        "runs a shell command built from request data",
    ),
    Sink {
        needs_shell: true,
        ..sink(
            "penta.command-injection",
            &[
                "subprocess.run",
                "subprocess.call",
                "subprocess.check_call",
                "subprocess.check_output",
                "subprocess.Popen",
            ],
            Arg::First,
            "runs a shell command built from request data",
        )
    },
    sink(
        "penta.xss",
        &[
            "Markup",
            "flask.Markup",
            "markupsafe.Markup",
            "mark_safe",
            "django.utils.safestring.mark_safe",
            "HttpResponse",
            "django.http.HttpResponse",
        ],
        Arg::First,
        "writes request data into the page as markup",
    ),
    sink(
        "penta.path-traversal",
        &[
            "open",
            "io.open",
            "send_file",
            "flask.send_file",
            "os.remove",
            "os.unlink",
            "os.rmdir",
            "os.listdir",
            "os.makedirs",
            "shutil.rmtree",
            "shutil.copy",
            "shutil.move",
        ],
        Arg::First,
        "uses a file path built from request data",
    ),
    sink(
        "penta.path-traversal",
        &["send_from_directory", "flask.send_from_directory"],
        Arg::Index(1),
        "uses a file path built from request data",
    ),
    sink(
        "penta.ssrf",
        &[
            "requests.get",
            "requests.post",
            "requests.put",
            "requests.delete",
            "requests.head",
            "requests.patch",
            "requests.options",
            "httpx.get",
            "httpx.post",
            "httpx.put",
            "httpx.delete",
            "httpx.head",
            "httpx.patch",
            "urllib.request.urlopen",
            "urlopen",
            "urllib.request.Request",
        ],
        Arg::First,
        "requests an address built from request data",
    ),
    sink(
        "penta.ssrf",
        &["requests.request", "httpx.request"],
        Arg::Index(1),
        "requests an address built from request data",
    ),
    sink(
        "penta.unsafe-deserialization",
        &[
            "pickle.loads",
            "pickle.load",
            "cPickle.loads",
            "marshal.loads",
            "dill.loads",
            "jsonpickle.decode",
            "yaml.unsafe_load",
            "yaml.load",
        ],
        Arg::First,
        "loads request data into live objects",
    ),
];

const JS_SOURCE_ROOTS: &[&str] = &["req", "request"];
const JS_SOURCE_PROPS: &[&str] = &[
    "query",
    "body",
    "params",
    "headers",
    "cookies",
    "signedCookies",
    "url",
    "originalUrl",
    "files",
    "file",
];
const JS_SOURCE_EXACT: &[&str] = &[
    "process.argv",
    "location.search",
    "location.hash",
    "location.href",
    "document.URL",
    "document.referrer",
    "document.cookie",
    "window.name",
    "window.location.search",
    "window.location.hash",
    "window.location.href",
    "document.location.search",
    "document.location.hash",
    "document.location.href",
];
const JS_SOURCE_CALLS: &[&str] = &["get", "header", "param"];

const PY_SOURCE_ROOTS: &[&str] = &["request", "flask.request", "req"];
const PY_SOURCE_PROPS: &[&str] = &[
    "args",
    "form",
    "values",
    "json",
    "data",
    "cookies",
    "headers",
    "files",
    "GET",
    "POST",
    "body",
    "query_params",
    "path",
    "path_info",
    "query_string",
    "view_args",
    "environ",
];
const PY_SOURCE_EXACT: &[&str] = &["sys.argv", "input"];
const PY_SOURCE_CALLS: &[&str] = &["get_json", "get_data"];

const JS_SANITIZERS: &[&str] = &[
    "parseInt",
    "parseFloat",
    "Number",
    "Boolean",
    "encodeURIComponent",
    "encodeURI",
    "escape",
    "path.basename",
    "escapeHtml",
    "validator.escape",
    "DOMPurify.sanitize",
    "sqlstring.escape",
    "mysql.escape",
    "shellescape",
    ".escape",
    "Math.floor",
    "Math.round",
    "Math.abs",
];
const PY_SANITIZERS: &[&str] = &[
    "int",
    "float",
    "bool",
    "os.path.basename",
    "secure_filename",
    "werkzeug.utils.secure_filename",
    "shlex.quote",
    "pipes.quote",
    "html.escape",
    "markupsafe.escape",
    "escape",
    "quote",
    "urllib.parse.quote",
    "bleach.clean",
    "uuid.UUID",
    "ipaddress.ip_address",
    "re.escape",
];

/// A call to one of these is as tainted as its arguments.
const JS_PROPAGATORS: &[&str] = &[
    "String",
    "decodeURIComponent",
    "decodeURI",
    "JSON.parse",
    "JSON.stringify",
    "path.join",
    "path.resolve",
    "path.normalize",
    "Buffer.from",
    "atob",
    "btoa",
    "unescape",
];
const PY_PROPAGATORS: &[&str] = &[
    "str",
    "bytes",
    "os.path.join",
    "os.path.normpath",
    "os.path.abspath",
    "pathlib.Path",
    "Path",
    "urllib.parse.unquote",
    "unquote",
    "json.loads",
    "base64.b64decode",
    "format",
    "repr",
    "list",
    "tuple",
    "dict",
];
/// A method with one of these names on any receiver is tainted when an argument is.
const CARRIER_METHODS: &[&str] = &[
    "concat",
    "join",
    "replace",
    "replaceAll",
    "padStart",
    "padEnd",
    "format",
    "format_map",
];

type Origin = Vec<TraceStep>;

/// The most work one file gets: tree nodes visited plus the size of every scope copied.
const MAX_STEPS: u64 = 3_000_000;
/// The longest one file may take.
const FILE_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);

struct Cx<'a> {
    steps: std::cell::Cell<u64>,
    stopped: std::cell::Cell<bool>,
    deadline: std::time::Instant,
    cancel: &'a std::sync::atomic::AtomicBool,
    lang: Lang,
    src: &'a str,
    file: &'a str,
    idx: LineIndex<'a>,
    imports: HashMap<String, String>,
    out: Vec<ReviewFinding>,
    /// Calls followed into same-file functions: how deep, and the state of the walk.
    calls: Calls<'a>,
}

/// State of call-through: functions are entered only when a tainted argument is passed.
struct Calls<'a> {
    max_depth: usize,
    depth: usize,
    /// Functions defined once in the file, by name; `None` when the name is defined twice.
    defs: HashMap<String, Option<Node<'a>>>,
    /// Functions being walked now, so recursion stops.
    active: Vec<String>,
    notes: Vec<CallNote>,
}

/// Why a call that was given request data was not followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallNoteKind {
    /// No single definition in this file: imported, a method on something else, or defined twice.
    Unresolved,
    /// The call is deeper than the depth limit.
    DepthLimit,
}

/// A call that received tainted data and was not analysed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallNote {
    pub line: u32,
    pub callee: String,
    pub kind: CallNoteKind,
}

/// The extent of one function in a file, 1-based inclusive lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FnSpan {
    pub name: String,
    pub start_line: u32,
    pub end_line: u32,
}

/// What [`analyze_calls`] found.
#[derive(Debug, Clone, Default)]
pub struct CallAnalysis {
    pub findings: Vec<ReviewFinding>,
    pub notes: Vec<CallNote>,
    pub functions: Vec<FnSpan>,
}

#[derive(Clone, Default)]
struct Scope {
    tainted: HashMap<String, Origin>,
}

pub(super) fn analyze(
    file: &str,
    text: &str,
    cancel: &std::sync::atomic::AtomicBool,
) -> Vec<ReviewFinding> {
    run(file, text, cancel, 0).findings
}

/// The taint analysis with calls followed into functions of the same file, up to
/// `max_call_depth` calls deep, so request data handed from a handler through helpers to a sink
/// is traced across them. Calls that could not be followed are listed in `notes`.
pub fn analyze_calls(
    file: &str,
    text: &str,
    cancel: &std::sync::atomic::AtomicBool,
    max_call_depth: usize,
) -> CallAnalysis {
    run(file, text, cancel, max_call_depth)
}

fn run(
    file: &str,
    text: &str,
    cancel: &std::sync::atomic::AtomicBool,
    max_call_depth: usize,
) -> CallAnalysis {
    let Some(lang) = Lang::of(file) else {
        return CallAnalysis::default();
    };
    let mut parser = Parser::new();
    if parser.set_language(&lang.grammar()).is_err() {
        return CallAnalysis::default();
    }
    #[allow(deprecated)]
    parser.set_timeout_micros(PARSE_TIMEOUT_MICROS);
    let Some(tree) = parser.parse(text, None) else {
        return CallAnalysis::default();
    };
    let mut cx = Cx {
        steps: std::cell::Cell::new(0),
        stopped: std::cell::Cell::new(false),
        deadline: std::time::Instant::now() + FILE_BUDGET,
        cancel,
        lang,
        src: text,
        file,
        idx: LineIndex::new(text),
        imports: HashMap::new(),
        out: Vec::new(),
        calls: Calls {
            max_depth: max_call_depth,
            depth: 0,
            defs: HashMap::new(),
            active: Vec::new(),
            notes: Vec::new(),
        },
    };
    cx.collect_imports(tree.root_node(), 0);
    let mut functions = Vec::new();
    if max_call_depth > 0 {
        cx.collect_defs(tree.root_node(), 0, &mut functions);
    }
    cx.walk(tree.root_node(), &mut Scope::default(), 0);
    CallAnalysis {
        findings: dedup_findings(cx.out),
        notes: cx.calls.notes,
        functions,
    }
}

/// One finding per (rule, position); of duplicates found by walking a function both on its own
/// and as a callee, the one with the longer trace.
fn dedup_findings(found: Vec<ReviewFinding>) -> Vec<ReviewFinding> {
    let mut best: Vec<ReviewFinding> = Vec::with_capacity(found.len());
    let mut at: HashMap<(String, u32, u32), usize> = HashMap::new();
    for f in found {
        let key = (f.rule_id.clone(), f.line, f.col);
        match at.get(&key) {
            Some(&i) if best[i].trace.len() >= f.trace.len() => {}
            Some(&i) => best[i] = f,
            None => {
                at.insert(key, best.len());
                best.push(f);
            }
        }
    }
    best
}

fn is_function(kind: &str) -> bool {
    matches!(
        kind,
        "function_declaration"
            | "function_expression"
            | "function"
            | "generator_function"
            | "generator_function_declaration"
            | "arrow_function"
            | "method_definition"
            | "function_definition"
            | "lambda"
    )
}

impl<'a> Cx<'a> {
    fn text(&self, n: Node) -> &'a str {
        self.src.get(n.byte_range()).unwrap_or("")
    }

    fn named_children<'t>(n: Node<'t>) -> Vec<Node<'t>> {
        let mut c = n.walk();
        n.named_children(&mut c)
            .filter(|k| k.kind() != "comment")
            .collect()
    }

    // ----- imports ------------------------------------------------------------------------

    fn collect_imports(&mut self, node: Node, depth: usize) {
        if depth > 6 {
            return;
        }
        match node.kind() {
            "variable_declarator" if !self.lang.py() => self.js_require(node),
            "import_statement" if !self.lang.py() => self.js_import(node),
            "import_statement" => self.py_import(node),
            "import_from_statement" => self.py_import_from(node),
            _ => {}
        }
        for child in Self::named_children(node) {
            if matches!(
                child.kind(),
                "lexical_declaration"
                    | "variable_declaration"
                    | "variable_declarator"
                    | "import_statement"
                    | "import_from_statement"
                    | "program"
                    | "module"
                    | "expression_statement"
                    | "export_statement"
            ) {
                self.collect_imports(child, depth + 1);
            }
        }
    }

    fn string_value(&self, n: Node) -> Option<String> {
        let t = self.text(n);
        let t = t.trim_matches(|c| c == '"' || c == '\'' || c == '`');
        (!t.is_empty()).then(|| t.strip_prefix("node:").unwrap_or(t).to_string())
    }

    fn js_require(&mut self, decl: Node) {
        let (Some(name), Some(value)) = (
            decl.child_by_field_name("name"),
            decl.child_by_field_name("value"),
        ) else {
            return;
        };
        if value.kind() != "call_expression" {
            return;
        }
        let is_require = value
            .child_by_field_name("function")
            .is_some_and(|f| self.text(f) == "require");
        let module = value
            .child_by_field_name("arguments")
            .and_then(|a| Self::named_children(a).first().copied())
            .and_then(|a| self.string_value(a));
        let (true, Some(module)) = (is_require, module) else {
            return;
        };
        match name.kind() {
            "identifier" => {
                self.imports.insert(self.text(name).to_string(), module);
            }
            "object_pattern" => {
                for p in Self::named_children(name) {
                    match p.kind() {
                        "shorthand_property_identifier_pattern" => {
                            let n = self.text(p).to_string();
                            self.imports.insert(n.clone(), format!("{module}.{n}"));
                        }
                        "pair_pattern" => {
                            if let (Some(k), Some(v)) =
                                (p.child_by_field_name("key"), p.child_by_field_name("value"))
                                && v.kind() == "identifier"
                            {
                                self.imports.insert(
                                    self.text(v).to_string(),
                                    format!("{module}.{}", self.text(k)),
                                );
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    fn js_import(&mut self, stmt: Node) {
        let Some(module) = stmt
            .child_by_field_name("source")
            .and_then(|s| self.string_value(s))
        else {
            return;
        };
        for clause in Self::named_children(stmt) {
            if clause.kind() != "import_clause" {
                continue;
            }
            for part in Self::named_children(clause) {
                match part.kind() {
                    "identifier" => {
                        self.imports
                            .insert(self.text(part).to_string(), module.clone());
                    }
                    "namespace_import" => {
                        if let Some(id) = Self::named_children(part).first() {
                            self.imports
                                .insert(self.text(*id).to_string(), module.clone());
                        }
                    }
                    "named_imports" => {
                        for spec in Self::named_children(part) {
                            let Some(name) = spec.child_by_field_name("name") else {
                                continue;
                            };
                            let local = spec.child_by_field_name("alias").unwrap_or(name);
                            self.imports.insert(
                                self.text(local).to_string(),
                                format!("{module}.{}", self.text(name)),
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    fn py_import(&mut self, stmt: Node) {
        let mut c = stmt.walk();
        for part in stmt.children_by_field_name("name", &mut c) {
            if part.kind() == "aliased_import"
                && let (Some(n), Some(a)) = (
                    part.child_by_field_name("name"),
                    part.child_by_field_name("alias"),
                )
            {
                self.imports
                    .insert(self.text(a).to_string(), self.text(n).to_string());
            }
        }
    }

    fn py_import_from(&mut self, stmt: Node) {
        let Some(module) = stmt
            .child_by_field_name("module_name")
            .map(|m| self.text(m).to_string())
        else {
            return;
        };
        let mut c = stmt.walk();
        for part in stmt.children_by_field_name("name", &mut c) {
            let (name, local) = match part.kind() {
                "aliased_import" => {
                    let (Some(n), Some(a)) = (
                        part.child_by_field_name("name"),
                        part.child_by_field_name("alias"),
                    ) else {
                        continue;
                    };
                    (self.text(n).to_string(), self.text(a).to_string())
                }
                "dotted_name" | "identifier" => {
                    (self.text(part).to_string(), self.text(part).to_string())
                }
                _ => continue,
            };
            self.imports.insert(local, format!("{module}.{name}"));
        }
    }

    // ----- names --------------------------------------------------------------------------

    /// `a.b.c` for an identifier / member chain with its first name resolved through the imports.
    fn dotted(&self, n: Node, depth: usize) -> Option<String> {
        if depth > 24 {
            return None;
        }
        match n.kind() {
            "identifier" | "this" => {
                let name = self.text(n);
                Some(
                    self.imports
                        .get(name)
                        .cloned()
                        .unwrap_or_else(|| name.to_string()),
                )
            }
            "member_expression" | "attribute" => {
                let obj = n.child_by_field_name("object")?;
                let prop = n
                    .child_by_field_name("property")
                    .or_else(|| n.child_by_field_name("attribute"))?;
                Some(format!(
                    "{}.{}",
                    self.dotted(obj, depth + 1)?,
                    self.text(prop)
                ))
            }
            "parenthesized_expression" => self.dotted(*Self::named_children(n).first()?, depth + 1),
            _ => None,
        }
    }

    fn matches_name(canon: &str, names: &[&str]) -> bool {
        names.iter().any(|n| match n.strip_prefix('.') {
            Some(method) => canon
                .rsplit_once('.')
                .is_some_and(|(_, last)| last == method),
            None => canon == *n,
        })
    }

    fn source_prefix(&self, canon: &str) -> Option<String> {
        let (roots, props, exact) = if self.lang.py() {
            (PY_SOURCE_ROOTS, PY_SOURCE_PROPS, PY_SOURCE_EXACT)
        } else {
            (JS_SOURCE_ROOTS, JS_SOURCE_PROPS, JS_SOURCE_EXACT)
        };
        for e in exact {
            if canon == *e || canon.starts_with(&format!("{e}.")) {
                return Some((*e).to_string());
            }
        }
        for r in roots {
            for p in props {
                let prefix = format!("{r}.{p}");
                if canon == prefix || canon.starts_with(&format!("{prefix}.")) {
                    return Some(prefix);
                }
            }
        }
        None
    }

    // ----- positions ----------------------------------------------------------------------

    fn step(&self, n: Node, role: StepRole, message: String) -> TraceStep {
        let (line, col) = self.idx.pos(n.start_byte());
        TraceStep {
            file: self.file.to_string(),
            line,
            col,
            message,
            role,
        }
    }

    fn extend(&self, origin: &Origin, n: Node, message: String) -> Origin {
        let mut next = origin.clone();
        let step = self.step(n, StepRole::Step, message);
        if next
            .last()
            .is_none_or(|l| (l.line, l.col) != (step.line, step.col))
            && next.len() < MAX_TRACE_STEPS - 1
        {
            next.push(step);
        }
        next
    }

    // ----- taint of an expression ---------------------------------------------------------

    fn taint_of(&self, n: Node, scope: &Scope, depth: usize) -> Option<Origin> {
        if !self.spend(1) {
            return None;
        }
        if depth > MAX_DEPTH {
            return None;
        }
        let kids = || Self::named_children(n);
        let first_tainted = |nodes: Vec<Node>| {
            nodes
                .into_iter()
                .find_map(|k| self.taint_of(k, scope, depth + 1))
        };
        match n.kind() {
            "identifier" => scope.tainted.get(self.text(n)).cloned(),
            "member_expression" | "attribute" | "subscript_expression" | "subscript" => {
                if let Some(canon) = self.dotted(n, 0)
                    && let Some(prefix) = self.source_prefix(&canon)
                {
                    return Some(vec![self.step(
                        n,
                        StepRole::Source,
                        format!("Request data: `{prefix}`"),
                    )]);
                }
                let obj = n
                    .child_by_field_name("object")
                    .or_else(|| n.child_by_field_name("value"))?;
                self.taint_of(obj, scope, depth + 1)
            }
            "call_expression" | "call" => self.call_taint(n, scope, depth),
            "new_expression" => {
                let ctor = n.child_by_field_name("constructor")?;
                if matches!(self.text(ctor), "URL" | "Buffer" | "String") {
                    n.child_by_field_name("arguments")
                        .and_then(|a| first_tainted(Self::named_children(a)))
                } else {
                    None
                }
            }
            "binary_expression" | "binary_operator" => {
                let op = n
                    .child_by_field_name("operator")
                    .map_or("", |o| self.text(o));
                if matches!(op, "+" | "%" | "||" | "&&" | "??" | "or" | "and") {
                    first_tainted(kids())
                } else {
                    None
                }
            }
            "template_string" => first_tainted(
                kids()
                    .into_iter()
                    .filter(|k| k.kind() == "template_substitution")
                    .collect(),
            ),
            "template_substitution" => first_tainted(kids()),
            "string" if self.lang.py() => first_tainted(
                kids()
                    .into_iter()
                    .filter(|k| k.kind() == "interpolation")
                    .collect(),
            ),
            "interpolation" => n
                .child_by_field_name("expression")
                .and_then(|e| self.taint_of(e, scope, depth + 1)),
            "concatenated_string"
            | "parenthesized_expression"
            | "await_expression"
            | "await"
            | "as_expression"
            | "non_null_expression"
            | "type_assertion"
            | "satisfies_expression"
            | "spread_element"
            | "list_splat"
            | "array"
            | "list"
            | "tuple"
            | "object"
            | "dictionary"
            | "pair"
            | "set"
            | "ternary_expression"
            | "conditional_expression"
            | "argument_list"
            | "arguments" => first_tainted(kids()),
            _ => None,
        }
    }

    fn call_taint(&self, n: Node, scope: &Scope, depth: usize) -> Option<Origin> {
        let callee = n.child_by_field_name("function")?;
        let args = n.child_by_field_name("arguments");
        let arg_nodes = args.map(Self::named_children).unwrap_or_default();
        let any_arg = || {
            arg_nodes.iter().find_map(|a| {
                let v = if a.kind() == "keyword_argument" {
                    a.child_by_field_name("value").unwrap_or(*a)
                } else {
                    *a
                };
                self.taint_of(v, scope, depth + 1)
            })
        };
        let canon = self.dotted(callee, 0);
        if let Some(canon) = &canon {
            let (sanitizers, propagators, source_calls) = if self.lang.py() {
                (PY_SANITIZERS, PY_PROPAGATORS, PY_SOURCE_CALLS)
            } else {
                (JS_SANITIZERS, JS_PROPAGATORS, JS_SOURCE_CALLS)
            };
            if Self::matches_name(canon, sanitizers) {
                return None;
            }
            if let Some(prefix) = self.source_prefix(canon) {
                return Some(vec![self.step(
                    n,
                    StepRole::Source,
                    format!("Request data: `{prefix}`"),
                )]);
            }
            if let Some((obj, method)) = canon.rsplit_once('.')
                && source_calls.contains(&method)
                && self.source_roots().contains(&obj)
            {
                return Some(vec![self.step(
                    n,
                    StepRole::Source,
                    format!("Request data: `{canon}`"),
                )]);
            }
            if Self::matches_name(canon, propagators) {
                return any_arg();
            }
        }
        // A method called on a tainted receiver, or a carrier method given tainted data.
        if matches!(callee.kind(), "member_expression" | "attribute") {
            let obj = callee.child_by_field_name("object")?;
            if let Some(o) = self.taint_of(obj, scope, depth + 1) {
                return Some(o);
            }
            let method = callee
                .child_by_field_name("property")
                .or_else(|| callee.child_by_field_name("attribute"))
                .map_or("", |m| self.text(m));
            if CARRIER_METHODS.contains(&method) {
                return any_arg();
            }
        }
        None
    }

    fn source_roots(&self) -> &'static [&'static str] {
        if self.lang.py() {
            PY_SOURCE_ROOTS
        } else {
            JS_SOURCE_ROOTS
        }
    }

    // ----- the walk -----------------------------------------------------------------------

    fn bind(&self, pattern: Node, origin: Option<&Origin>, scope: &mut Scope, depth: usize) {
        if depth > 12 {
            return;
        }
        match pattern.kind() {
            "identifier" | "shorthand_property_identifier_pattern" => {
                let name = self.text(pattern).to_string();
                match origin {
                    Some(o) => {
                        let o = self.extend(o, pattern, format!("`{name}` holds that data"));
                        scope.tainted.insert(name, o);
                    }
                    None => {
                        scope.tainted.remove(&name);
                    }
                }
            }
            "object_pattern"
            | "array_pattern"
            | "pattern_list"
            | "tuple_pattern"
            | "list_pattern"
            | "assignment_pattern"
            | "rest_pattern"
            | "pair_pattern"
            | "list_splat_pattern"
            | "object_assignment_pattern" => {
                for k in Self::named_children(pattern) {
                    // For `{ a: b }` only the value binds; for `a = 1` only the name.
                    if pattern.kind() == "pair_pattern"
                        && pattern.child_by_field_name("key") == Some(k)
                    {
                        continue;
                    }
                    if matches!(
                        pattern.kind(),
                        "assignment_pattern" | "object_assignment_pattern"
                    ) && pattern.child_by_field_name("right") == Some(k)
                    {
                        continue;
                    }
                    self.bind(k, origin, scope, depth + 1);
                }
            }
            _ => {}
        }
    }

    /// Pays `n` steps of this file's budget; false once the file has used it, the time is up
    /// or the scan was cancelled: what is found so far stays, the rest is not looked at.
    fn spend(&self, n: u64) -> bool {
        if self.stopped.get() {
            return false;
        }
        let steps = self.steps.get() + n;
        self.steps.set(steps);
        if steps > MAX_STEPS
            || self.cancel.load(std::sync::atomic::Ordering::Relaxed)
            || std::time::Instant::now() > self.deadline
        {
            self.stopped.set(true);
            return false;
        }
        true
    }

    fn walk(&mut self, n: Node<'a>, scope: &mut Scope, depth: usize) {
        if depth > MAX_DEPTH || !self.spend(1) {
            return;
        }
        let kind = n.kind();
        if is_function(kind) {
            let copy: usize =
                scope.tainted.values().map(Vec::len).sum::<usize>() + scope.tainted.len();
            if !self.spend(copy as u64) {
                return;
            }
            let mut inner = scope.clone();
            if let Some(params) = n
                .child_by_field_name("parameters")
                .or_else(|| n.child_by_field_name("parameter"))
            {
                self.shadow(params, &mut inner, 0);
            }
            for k in Self::named_children(n) {
                self.walk(k, &mut inner, depth + 1);
            }
            return;
        }
        match kind {
            "variable_declarator"
            | "assignment"
            | "assignment_expression"
            | "augmented_assignment"
            | "augmented_assignment_expression" => {
                self.assignment(n, scope, depth);
                return;
            }
            "call_expression" | "call" | "new_expression" => {
                for k in Self::named_children(n) {
                    self.walk(k, scope, depth + 1);
                }
                self.check_sink(n, scope, depth);
                if self.calls.max_depth > 0 && matches!(kind, "call_expression" | "call") {
                    self.follow_call(n, scope);
                }
                return;
            }
            "for_statement" if self.lang.py() => {
                if let (Some(l), Some(r)) = (
                    n.child_by_field_name("left"),
                    n.child_by_field_name("right"),
                ) {
                    self.walk(r, scope, depth + 1);
                    let t = self.taint_of(r, scope, 0);
                    self.bind(l, t.as_ref(), scope, 0);
                }
                if let Some(b) = n.child_by_field_name("body") {
                    self.walk(b, scope, depth + 1);
                }
                return;
            }
            "for_in_statement" => {
                if let (Some(l), Some(r)) = (
                    n.child_by_field_name("left"),
                    n.child_by_field_name("right"),
                ) {
                    self.walk(r, scope, depth + 1);
                    let t = self.taint_of(r, scope, 0);
                    self.bind(l, t.as_ref(), scope, 0);
                }
                if let Some(b) = n.child_by_field_name("body") {
                    self.walk(b, scope, depth + 1);
                }
                return;
            }
            _ => {}
        }
        for k in Self::named_children(n) {
            self.walk(k, scope, depth + 1);
        }
    }

    // ----- calls --------------------------------------------------------------------------

    fn collect_defs(&mut self, n: Node<'a>, depth: usize, spans: &mut Vec<FnSpan>) {
        if depth > MAX_DEPTH {
            return;
        }
        let named = match n.kind() {
            "function_declaration"
            | "function_definition"
            | "method_definition"
            | "generator_function_declaration" => n
                .child_by_field_name("name")
                .map(|x| (self.text(x).to_string(), n)),
            "variable_declarator" => n
                .child_by_field_name("value")
                .filter(|v| is_function(v.kind()))
                .and_then(|v| {
                    let name = n.child_by_field_name("name")?;
                    (name.kind() == "identifier").then(|| (self.text(name).to_string(), v))
                }),
            _ => None,
        };
        if let Some((name, f)) = named {
            let (start, _) = self.idx.pos(n.start_byte());
            let (end, _) = self.idx.pos(n.end_byte());
            spans.push(FnSpan {
                name: name.clone(),
                start_line: start,
                end_line: end,
            });
            self.calls
                .defs
                .entry(name)
                .and_modify(|d| *d = None)
                .or_insert(Some(f));
        }
        for k in Self::named_children(n) {
            self.collect_defs(k, depth + 1, spans);
        }
    }

    /// Parameter names in order; an unnamed (destructured) parameter keeps its place as `""`.
    fn param_names(&self, f: Node) -> Vec<String> {
        let Some(params) = f
            .child_by_field_name("parameters")
            .or_else(|| f.child_by_field_name("parameter"))
        else {
            return Vec::new();
        };
        if params.kind() == "identifier" {
            return vec![self.text(params).to_string()];
        }
        Self::named_children(params)
            .into_iter()
            .map(|p| {
                let id = if p.kind() == "identifier" {
                    Some(p)
                } else {
                    p.child_by_field_name("name")
                        .or_else(|| p.child_by_field_name("left"))
                        .or_else(|| {
                            Self::named_children(p)
                                .into_iter()
                                .find(|k| k.kind() == "identifier")
                        })
                };
                id.filter(|i| i.kind() == "identifier")
                    .map_or_else(String::new, |i| self.text(i).to_string())
            })
            .collect()
    }

    /// A call that passes request data to a function of this file: walk that function with the
    /// parameters holding the data.
    fn follow_call(&mut self, n: Node<'a>, scope: &Scope) {
        let Some(callee) = n.child_by_field_name("function") else {
            return;
        };
        let (name, method) = match callee.kind() {
            "identifier" => (self.text(callee).to_string(), false),
            "member_expression" | "attribute" => {
                let obj = callee.child_by_field_name("object");
                let prop = callee
                    .child_by_field_name("property")
                    .or_else(|| callee.child_by_field_name("attribute"));
                match (obj, prop) {
                    (Some(o), Some(p)) if matches!(self.text(o), "this" | "self") => {
                        (self.text(p).to_string(), true)
                    }
                    _ => return,
                }
            }
            _ => return,
        };
        let args = n
            .child_by_field_name("arguments")
            .map(Self::named_children)
            .unwrap_or_default();
        let seeds: Vec<(usize, Origin)> = args
            .iter()
            .enumerate()
            .filter(|(_, a)| a.kind() != "keyword_argument")
            .filter_map(|(i, a)| self.taint_of(*a, scope, 1).map(|o| (i, o)))
            .collect();
        if seeds.is_empty() {
            return;
        }
        let (line, _) = self.idx.pos(n.start_byte());
        let note = |cx: &mut Self, kind| {
            cx.calls.notes.push(CallNote {
                line,
                callee: name.clone(),
                kind,
            });
        };
        let Some(Some(def)) = self.calls.defs.get(&name).copied() else {
            if !self.is_known_call(&name) {
                note(self, CallNoteKind::Unresolved);
            }
            return;
        };
        if self.calls.active.contains(&name) {
            return;
        }
        if self.calls.depth >= self.calls.max_depth {
            note(self, CallNoteKind::DepthLimit);
            return;
        }
        let names = self.param_names(def);
        let skip = usize::from(
            method && self.lang.py() && names.first().is_some_and(|p| p == "self" || p == "cls"),
        );
        let mut inner = Scope::default();
        let params_node = def
            .child_by_field_name("parameters")
            .or_else(|| def.child_by_field_name("parameter"))
            .unwrap_or(def);
        for (i, origin) in seeds {
            let Some(pname) = names.get(i + skip).filter(|p| !p.is_empty()) else {
                continue;
            };
            let o = self.extend(
                &origin,
                params_node,
                format!("passed to `{pname}` of `{name}()`"),
            );
            inner.tainted.insert(pname.clone(), o);
        }
        if inner.tainted.is_empty() {
            return;
        }
        let Some(body) = def.child_by_field_name("body") else {
            return;
        };
        self.calls.depth += 1;
        self.calls.active.push(name.clone());
        self.walk(body, &mut inner, 1);
        self.calls.active.pop();
        self.calls.depth -= 1;
    }

    /// Names a tainted argument is routinely handed to without a definition in the file.
    fn is_known_call(&self, name: &str) -> bool {
        matches!(
            name,
            "String" | "Number" | "parseInt" | "parseFloat" | "require" | "str" | "int" | "len"
        )
    }

    /// Parameters hide an outer variable of the same name.
    fn shadow(&self, params: Node, scope: &mut Scope, depth: usize) {
        if depth > 8 {
            return;
        }
        if params.kind() == "identifier" {
            scope.tainted.remove(self.text(params));
            return;
        }
        for k in Self::named_children(params) {
            self.shadow(k, scope, depth + 1);
        }
    }

    fn assignment(&mut self, n: Node<'a>, scope: &mut Scope, depth: usize) {
        let left = n
            .child_by_field_name("left")
            .or_else(|| n.child_by_field_name("name"));
        let right = n
            .child_by_field_name("right")
            .or_else(|| n.child_by_field_name("value"));
        let (Some(left), Some(right)) = (left, right) else {
            for k in Self::named_children(n) {
                self.walk(k, scope, depth + 1);
            }
            return;
        };
        self.walk(right, scope, depth + 1);
        let taint = self.taint_of(right, scope, 0);
        let augmented = n.kind().starts_with("augmented");
        // innerHTML / outerHTML assignment is a sink.
        if matches!(left.kind(), "member_expression") {
            if let (Some(prop), Some(origin)) =
                (left.child_by_field_name("property"), taint.as_ref())
                && matches!(self.text(prop), "innerHTML" | "outerHTML")
            {
                let target = self.text(left).to_string();
                self.emit(
                    "penta.xss",
                    n,
                    Some(origin),
                    "writes request data into the page as markup",
                    &target,
                );
            }
            return;
        }
        if augmented && taint.is_none() {
            return;
        }
        self.bind(left, taint.as_ref(), scope, 0);
    }

    // ----- sinks --------------------------------------------------------------------------

    fn check_sink(&mut self, n: Node, scope: &Scope, depth: usize) {
        let Some(callee) = n
            .child_by_field_name("function")
            .or_else(|| n.child_by_field_name("constructor"))
        else {
            return;
        };
        // A method on something that is not a plain name (`getDb().query(q)`) keeps its name.
        let Some(canon) = self.dotted(callee, 0).or_else(|| {
            let prop = callee
                .child_by_field_name("property")
                .or_else(|| callee.child_by_field_name("attribute"))?;
            Some(format!("(expr).{}", self.text(prop)))
        }) else {
            return;
        };
        let table = if self.lang.py() { PY_SINKS } else { JS_SINKS };
        let args = n
            .child_by_field_name("arguments")
            .map(Self::named_children)
            .unwrap_or_default();
        let shell = args.iter().any(|a| {
            a.kind() == "keyword_argument"
                && a.child_by_field_name("name")
                    .is_some_and(|k| self.text(k) == "shell")
                && a.child_by_field_name("value")
                    .is_some_and(|v| self.text(v) == "True")
        });
        for s in table {
            if !Self::matches_name(&canon, s.names) || (s.needs_shell && !shell) {
                continue;
            }
            // setTimeout(fn) is not code; only a string is.
            if matches!(canon.as_str(), "setTimeout" | "setInterval")
                && args.first().is_some_and(|a| is_function(a.kind()))
            {
                continue;
            }
            // yaml.load names no Safe loader: reported whatever it reads.
            if canon == "yaml.load" {
                let safe = args.iter().skip(1).any(|a| self.text(*a).contains("Safe"));
                if safe {
                    continue;
                }
                let origin = args
                    .first()
                    .and_then(|a| self.taint_of(*a, scope, depth + 1));
                self.emit(
                    s.rule,
                    n,
                    origin.as_ref(),
                    "loads YAML with a loader that can build any object; pass SafeLoader or use safe_load",
                    &canon,
                );
                continue;
            }
            if canon == "yaml.unsafe_load" {
                let origin = args
                    .first()
                    .and_then(|a| self.taint_of(*a, scope, depth + 1));
                self.emit(
                    s.rule,
                    n,
                    origin.as_ref(),
                    "loads YAML with a loader that can build any object",
                    &canon,
                );
                continue;
            }
            let picked: Vec<Node> = match s.arg {
                Arg::First => args
                    .iter()
                    .copied()
                    .filter(|a| a.kind() != "keyword_argument")
                    .take(1)
                    .chain(args.iter().copied().filter(|a| {
                        a.kind() == "keyword_argument"
                            && a.child_by_field_name("name").is_some_and(|k| {
                                matches!(
                                    self.text(k),
                                    "url"
                                        | "file"
                                        | "path"
                                        | "command"
                                        | "cmd"
                                        | "sql"
                                        | "query"
                                        | "source"
                                        | "filename"
                                        | "uri"
                                        | "args"
                                )
                            })
                    }))
                    .collect(),
                Arg::Index(i) => args
                    .iter()
                    .copied()
                    .filter(|a| a.kind() != "keyword_argument")
                    .skip(i)
                    .take(1)
                    .collect(),
                Arg::Any => args.clone(),
            };
            for a in picked {
                let value = if a.kind() == "keyword_argument" {
                    a.child_by_field_name("value").unwrap_or(a)
                } else {
                    a
                };
                let Some(origin) = self.taint_of(value, scope, depth + 1) else {
                    continue;
                };
                if s.rule == "penta.ssrf" && self.fixed_host(value) {
                    continue;
                }
                self.emit(s.rule, n, Some(&origin), s.what, &canon);
                break;
            }
        }
    }

    /// An address that starts with `https://host/` has a fixed host; the data only picks a path.
    fn fixed_host(&self, value: Node) -> bool {
        let mut first = value;
        for _ in 0..8 {
            match first.kind() {
                "binary_expression" | "binary_operator" => {
                    match first.child_by_field_name("left") {
                        Some(l) => first = l,
                        None => return false,
                    }
                }
                "template_string" | "string" | "concatenated_string" => break,
                _ => return false,
            }
        }
        let text = self.text(first);
        let body = text
            .trim_start_matches(|c: char| c.is_ascii_alphabetic() && self.lang.py())
            .trim_start_matches(['"', '\'', '`']);
        let lower = body.to_ascii_lowercase();
        let Some(rest) = lower
            .strip_prefix("https://")
            .or_else(|| lower.strip_prefix("http://"))
        else {
            return false;
        };
        rest.find('/')
            .is_some_and(|slash| !rest[..slash].contains(['{', '$', '%']))
    }

    fn emit(&mut self, rule: &str, n: Node, origin: Option<&Origin>, what: &str, callee: &str) {
        let Some(info) = rule_info(rule) else { return };
        let (line, col) = self.idx.pos(n.start_byte());
        let (end_line, end_col) = self.idx.pos(n.end_byte());
        let mut trace = origin.cloned().unwrap_or_default();
        if origin.is_some() {
            let shown: String = callee.chars().take(60).collect();
            trace.push(self.step(n, StepRole::Sink, format!("Reaches `{shown}`")));
        }
        let message = format!("`{}` {what}.", callee.chars().take(60).collect::<String>());
        self.out.push(ReviewFinding {
            fingerprint: String::new(),
            rule_id: rule.to_string(),
            level: info.level,
            cwe: Some(info.cwe.to_string()),
            message,
            file: self.file.to_string(),
            line,
            col,
            end_line,
            end_col,
            trace,
            engine: Engine::Builtin,
            tool: String::new(),
            in_diff: false,
            partial_fingerprints: BTreeMap::new(),
            suppression: None,
        });
    }
}
