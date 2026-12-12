/**
 * Shared syntax highlighting for program surfaces: highlight.js grammars (registered statically)
 * mapped onto Tern's `.tk-*` token classes
 * (https://docs.stencil.so/tern/elements/text.html#code). Pure: no view imports.
 */

import hljs from "highlight.js/lib/core";
import bash from "highlight.js/lib/languages/bash";
import c from "highlight.js/lib/languages/c";
import cpp from "highlight.js/lib/languages/cpp";
import csharp from "highlight.js/lib/languages/csharp";
import css from "highlight.js/lib/languages/css";
import diff from "highlight.js/lib/languages/diff";
import dockerfile from "highlight.js/lib/languages/dockerfile";
import go from "highlight.js/lib/languages/go";
import graphql from "highlight.js/lib/languages/graphql";
import ini from "highlight.js/lib/languages/ini";
import java from "highlight.js/lib/languages/java";
import javascript from "highlight.js/lib/languages/javascript";
import json from "highlight.js/lib/languages/json";
import kotlin from "highlight.js/lib/languages/kotlin";
import less from "highlight.js/lib/languages/less";
import lua from "highlight.js/lib/languages/lua";
import makefile from "highlight.js/lib/languages/makefile";
import markdown from "highlight.js/lib/languages/markdown";
import objectivec from "highlight.js/lib/languages/objectivec";
import perl from "highlight.js/lib/languages/perl";
import php from "highlight.js/lib/languages/php";
import plaintext from "highlight.js/lib/languages/plaintext";
import powershell from "highlight.js/lib/languages/powershell";
import protobuf from "highlight.js/lib/languages/protobuf";
import python from "highlight.js/lib/languages/python";
import r from "highlight.js/lib/languages/r";
import ruby from "highlight.js/lib/languages/ruby";
import rust from "highlight.js/lib/languages/rust";
import scala from "highlight.js/lib/languages/scala";
import scss from "highlight.js/lib/languages/scss";
import shell from "highlight.js/lib/languages/shell";
import sql from "highlight.js/lib/languages/sql";
import swift from "highlight.js/lib/languages/swift";
import typescript from "highlight.js/lib/languages/typescript";
import xml from "highlight.js/lib/languages/xml";
import yaml from "highlight.js/lib/languages/yaml";

const GRAMMARS = {
  bash,
  c,
  cpp,
  csharp,
  css,
  diff,
  dockerfile,
  go,
  graphql,
  ini,
  java,
  javascript,
  json,
  kotlin,
  less,
  lua,
  makefile,
  markdown,
  objectivec,
  perl,
  php,
  plaintext,
  powershell,
  protobuf,
  python,
  r,
  ruby,
  rust,
  scala,
  scss,
  shell,
  sql,
  swift,
  typescript,
  xml,
  yaml,
};
for (const [name, grammar] of Object.entries(GRAMMARS)) {
  hljs.registerLanguage(name, grammar);
}

/** Names and extensions highlight.js has no alias for. */
const EXTRA_NAMES: Readonly<Record<string, string>> = {
  jsx: "javascript",
  mjs: "javascript",
  cjs: "javascript",
  tsx: "typescript",
  mts: "typescript",
  cts: "typescript",
  h: "c",
  hh: "cpp",
  hpp: "cpp",
  cc: "cpp",
  cxx: "cpp",
  m: "objectivec",
  mm: "objectivec",
  toml: "ini",
  conf: "ini",
  cfg: "ini",
  zsh: "bash",
  fish: "bash",
  ksh: "bash",
  jsonc: "json",
  json5: "json",
  jsonl: "json",
  html: "xml",
  htm: "xml",
  svg: "xml",
  vue: "xml",
  svelte: "xml",
  plist: "xml",
  mdx: "markdown",
  kts: "kotlin",
  ps1: "powershell",
  proto: "protobuf",
  sc: "scala",
  console: "shell",
  sh: "bash",
  text: "plaintext",
  txt: "plaintext",
};

/** File names that pick a grammar by themselves. */
const FILE_NAMES: Readonly<Record<string, string>> = {
  dockerfile: "dockerfile",
  containerfile: "dockerfile",
  makefile: "makefile",
  gnumakefile: "makefile",
  gemfile: "ruby",
  rakefile: "ruby",
  ".bashrc": "bash",
  ".zshrc": "bash",
  ".profile": "bash",
};

function grammarOf(name: string): string | undefined {
  const lower = name.toLowerCase();
  const mapped = EXTRA_NAMES[lower] ?? lower;
  return hljs.getLanguage(mapped) ? mapped : undefined;
}

/** The grammar for a language name or extension (`lang` wins), else a file path's name. */
export function grammarFor(lang?: string, path?: string): string | undefined {
  if (lang?.trim()) {
    return grammarOf(lang.trim());
  }
  if (!path) {
    return undefined;
  }
  const base = path.slice(path.lastIndexOf("/") + 1);
  const named = FILE_NAMES[base.toLowerCase()];
  if (named) {
    return named;
  }
  const dot = base.lastIndexOf(".");
  return dot >= 0 ? grammarOf(base.slice(dot + 1)) : undefined;
}

/** highlight.js scopes → Tern token names (the `tk-<name>` classes). */
const SCOPE_TOKENS: Readonly<Record<string, string>> = {
  comment: "comment",
  quote: "comment",
  doctag: "doc",
  keyword: "keyword",
  "variable.language": "keyword",
  "selector-pseudo": "keyword",
  built_in: "type",
  type: "type",
  "title.class": "type",
  "title.class.inherited": "type",
  class: "type",
  "selector-class": "type",
  "selector-id": "type",
  literal: "constant",
  symbol: "constant",
  "variable.constant": "constant",
  number: "number",
  operator: "operator",
  punctuation: "punct",
  bullet: "punct",
  property: "property",
  attr: "property",
  attribute: "property",
  "selector-attr": "property",
  string: "string",
  regexp: "string",
  char: "string",
  code: "string",
  "char.escape": "escape",
  subst: "escape",
  "template-variable": "escape",
  title: "function",
  function: "function",
  "title.function": "function",
  "title.function.invoke": "function",
  variable: "variable",
  params: "variable",
  "template-tag": "macro",
  meta: "macro",
  "meta.keyword": "macro",
  "meta.string": "string",
  "meta.prompt": "punct",
  section: "heading",
  tag: "tag",
  name: "tag",
  "selector-tag": "tag",
  link: "link",
  addition: "inserted",
  deletion: "deleted",
};

/** The token of a scope, trying `a.b.c`, then `a.b`, then `a`. */
function tokenOf(scope: string): string | undefined {
  let name = scope;
  for (;;) {
    const token = SCOPE_TOKENS[name];
    if (token) return token;
    const dot = name.lastIndexOf(".");
    if (dot < 0) return undefined;
    name = name.slice(0, dot);
  }
}

/** A highlighted range of source text: UTF-16 `[from, to)` drawn as `tk-<tk>`. */
interface HlRange {
  from: number;
  to: number;
  tk: string;
}

const ENTITIES: Readonly<Record<string, string>> = {
  "&amp;": "&",
  "&lt;": "<",
  "&gt;": ">",
  "&quot;": '"',
  "&#x27;": "'",
  "&#39;": "'",
};
const HTML_PART = /<span class="([^"]*)">|<\/span>|&(?:amp|lt|gt|quot|#x27|#39);|[^<&]+/g;

/** The scope a highlight.js class list names (`hljs-title function_` → `title.function`). */
function scopeOf(classes: string): string | undefined {
  const parts = classes.split(" ");
  const head = parts[0];
  if (!head?.startsWith("hljs-")) return undefined;
  return [head.slice(5), ...parts.slice(1).map((part) => part.replace(/_+$/, ""))].join(".");
}

/** Highlighted ranges of `text` in grammar `lang` (a name or extension); none without a grammar. */
export function highlightRanges(text: string, lang: string | undefined): HlRange[] {
  const grammar = lang ? grammarOf(lang) : undefined;
  if (!grammar || grammar === "plaintext" || text === "") {
    return [];
  }
  const html = hljs.highlight(text, { language: grammar, ignoreIllegals: true }).value;
  const ranges: HlRange[] = [];
  const stack: Array<string | undefined> = [];
  let at = 0;
  for (const match of html.matchAll(HTML_PART)) {
    const part = match[0];
    if (match[1] !== undefined) {
      const scope = scopeOf(match[1]);
      stack.push(scope ? tokenOf(scope) : undefined);
    } else if (part === "</span>") {
      stack.pop();
    } else {
      const value = ENTITIES[part] ?? part;
      let tk: string | undefined;
      for (let depth = stack.length - 1; depth >= 0 && !tk; depth -= 1) tk = stack[depth];
      if (tk) {
        const last = ranges[ranges.length - 1];
        if (last && last.tk === tk && last.to === at) last.to = at + value.length;
        else ranges.push({ from: at, to: at + value.length, tk });
      }
      at += value.length;
    }
  }
  return ranges;
}

/** One run of a highlighted line. */
export interface HlRun {
  t: string;
  tk?: string;
}

/** `text` cut into lines (on `\n`) of highlighted runs; plain runs without a grammar. */
export function highlightLines(text: string, lang: string | undefined): HlRun[][] {
  return rangesToLines(text, highlightRanges(text, lang));
}

/** Cuts `text` into lines of runs, each run carrying the token of the range it falls in. */
export function rangesToLines(text: string, ranges: readonly HlRange[]): HlRun[][] {
  const lines: HlRun[][] = [[]];
  const push = (from: number, to: number, tk: string | undefined) => {
    let start = from;
    while (start < to) {
      const nl = text.indexOf("\n", start);
      const breaks = nl >= 0 && nl < to;
      const end = breaks ? nl : to;
      if (end > start) {
        lines[lines.length - 1]?.push(
          tk ? { t: text.slice(start, end), tk } : { t: text.slice(start, end) },
        );
      }
      if (breaks) {
        lines.push([]);
        start = end + 1;
      } else {
        start = end;
      }
    }
  };
  let at = 0;
  for (const range of ranges) {
    push(at, range.from, undefined);
    push(range.from, range.to, range.tk);
    at = range.to;
  }
  push(at, text.length, undefined);
  return lines;
}
