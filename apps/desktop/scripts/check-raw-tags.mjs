#!/usr/bin/env node
// Fails (exit 1) when a .tsx file outside src/components/ui uses a raw form or table element
// instead of the components/ui primitives; prints one `file:line: <tag>` per hit.
// Usage: node scripts/check-raw-tags.mjs [file-or-dir ...]   (default: src)
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const appRoot = resolve(fileURLToPath(new URL("..", import.meta.url)));
const uiDir = join(appRoot, "src", "components", "ui") + sep;
const RAW_TAG = /<(button|input|textarea|select|label|table)(?=[\s>/]|$)/g;

function* tsxFiles(path) {
  if (statSync(path).isDirectory()) {
    for (const entry of readdirSync(path)) {
      if (entry !== "node_modules") yield* tsxFiles(join(path, entry));
    }
  } else if (path.endsWith(".tsx") && !path.endsWith(".test.tsx") && !path.startsWith(uiDir)) {
    yield path;
  }
}

const roots = process.argv.slice(2);
const hits = [];
for (const root of roots.length > 0 ? roots : [join(appRoot, "src")]) {
  for (const file of tsxFiles(resolve(root))) {
    const lines = readFileSync(file, "utf8").split("\n");
    lines.forEach((line, i) => {
      const code = line.trimStart();
      // Comments and JSDoc may name a tag; only markup counts.
      if (code.startsWith("//") || code.startsWith("*") || code.startsWith("/*")) return;
      for (const match of code.matchAll(RAW_TAG)) {
        hits.push(`${relative(appRoot, file)}:${i + 1}: <${match[1]}>`);
      }
    });
  }
}

if (hits.length > 0) {
  console.error(hits.join("\n"));
  console.error(
    `\n${hits.length} raw control/table tag(s): use the components/ui primitives (Button, TextInput, Select, Table, …).`,
  );
  process.exit(1);
}
