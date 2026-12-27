#!/usr/bin/env python3
"""Keep the desktop app's translations in step with its English words.

The catalogs are apps/desktop/locales/<tag>.json, one flat object of dotted keys; en.json is the
source. Weft's build check (apps/desktop/build.rs) already fails the build when a locale lacks a
key. This script covers what that cannot see: a key whose English changed after its translation
was written.

apps/desktop/locales/.ledger records, per locale, a hash of the English text each
translation was written against. `stale` lists the keys whose English differs from the ledger or
that the ledger has not seen; once a translator has read them, `ack` writes the current hashes.

    python3 scripts/i18n.py missing          keys a locale lacks (exit 1 when any)
    python3 scripts/i18n.py stale            keys whose English changed since their translation
    python3 scripts/i18n.py stale --check    the same, exit 1 when any (the `spec` gate)
    python3 scripts/i18n.py ack [KEY...]     record the current English as translated
                                             (every key, when none is named)
    python3 scripts/i18n.py add FILE         write {"key": ["English", "tiếng Việt"]} from FILE into
                                             every catalog and the ledger; safe to run side by side
    python3 scripts/i18n.py drop KEY...      take keys out of every catalog and the ledger
    python3 scripts/i18n.py literals PATH... string literals that read like words for a person and
                                             are not in a catalog yet (a guide, not a gate)
"""

import argparse
import contextlib
import fcntl
import hashlib
import json
import re
import sys
from pathlib import Path

LOCALES = Path(__file__).resolve().parent.parent / "apps" / "desktop" / "locales"
# Not `.json`: Weft reads every `*.json` in locales/ as a language.
LEDGER = LOCALES / ".ledger"
SOURCE = "en"


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def fingerprint(text):
    """A short hash of one English message (a string, or a plural's forms)."""
    canon = json.dumps(text, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()[:12]


def targets():
    """The tags of every locale but the source."""
    return sorted(p.stem for p in LOCALES.glob("*.json") if p.stem != SOURCE)


def ledger():
    return load(LEDGER) if LEDGER.exists() else {}


def missing(source, tag):
    have = load(LOCALES / f"{tag}.json")
    return sorted(k for k in source if k not in have)


def stale(source, tag, seen):
    """Keys with no ledger entry, or whose English no longer matches it."""
    return sorted(k for k, text in source.items() if seen.get(k) != fingerprint(text))


def report(title, tag, keys):
    if not keys:
        return
    print(f"{tag}: {len(keys)} {title}")
    for key in keys:
        print(f"  {key}")


def cmd_missing(source, _args):
    found = False
    for tag in targets():
        keys = missing(source, tag)
        found |= bool(keys)
        report("missing", tag, keys)
    if not found:
        print("no key is missing")
    return 1 if found else 0


def cmd_stale(source, args):
    book = ledger()
    found = False
    for tag in targets():
        keys = stale(source, tag, book.get(tag, {}))
        found |= bool(keys)
        report("to review (new, or English changed)", tag, keys)
    if not found:
        print("every translation matches its English")
    elif args.check:
        print("review the translations, then `python3 scripts/i18n.py ack`", file=sys.stderr)
        return 1
    return 0


def cmd_ack(source, args):
    unknown = [k for k in args.keys if k not in source]
    if unknown:
        print("not in en.json: " + ", ".join(unknown), file=sys.stderr)
        return 1
    book = ledger()
    for tag in targets():
        have = load(LOCALES / f"{tag}.json")
        seen = book.setdefault(tag, {})
        for key in args.keys or source:
            if key in have:
                seen[key] = fingerprint(source[key])
        # A key dropped from en.json leaves the ledger too.
        for key in [k for k in seen if k not in source]:
            del seen[key]
    LEDGER.write_text(json.dumps(book, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"ledger written for {', '.join(targets())}")
    return 0


@contextlib.contextmanager
def locked():
    """One writer of the catalogs at a time."""
    with open(__file__, "rb") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def write_catalog(tag, words):
    """One key a line, the keys of one area (the part before the first dot) side by side."""
    areas = {}
    for key, text in words.items():
        areas.setdefault(key.split(".")[0], []).append((key, text))
    lines = [
        f"  {json.dumps(key)}: {json.dumps(text, ensure_ascii=False)}"
        for area in areas.values()
        for key, text in area
    ]
    path = LOCALES / f"{tag}.json"
    part = path.with_name(f".{tag}.part")
    part.write_text("{\n" + ",\n".join(lines) + "\n}\n", encoding="utf-8")
    part.replace(path)


def cmd_add(_source, args):
    new = load(args.file)
    tags = [SOURCE, *targets()]
    bad = [k for k, texts in new.items() if not isinstance(texts, list) or len(texts) != len(tags)]
    if bad:
        print(f"each key takes [{', '.join(tags)}]: " + ", ".join(bad), file=sys.stderr)
        return 1
    with locked():
        for i, tag in enumerate(tags):
            write_catalog(tag, load(LOCALES / f"{tag}.json") | {k: texts[i] for k, texts in new.items()})
        return cmd_ack(load(LOCALES / f"{SOURCE}.json"), argparse.Namespace(keys=list(new)))


def cmd_drop(_source, args):
    with locked():
        for tag in [SOURCE, *targets()]:
            have = load(LOCALES / f"{tag}.json")
            write_catalog(tag, {k: text for k, text in have.items() if k not in args.keys})
        source = load(LOCALES / f"{SOURCE}.json")
        return cmd_ack(source, argparse.Namespace(keys=list(source)[:1]))


# A comment, a raw string, a character or a string: read in one pass, so none is taken for another.
TOKEN = re.compile(
    r'//[^\n]*|/\*.*?\*/|\bb?r(#*)"(?P<raw>.*?)"\1' r"|b?'(?:\\.[^']*|[^\\'])'" r'|"(?P<text>(?:[^"\\]|\\.)*)"', re.S
)
WORDS = re.compile(r"^[A-Z][a-z]+(?:$|[ .,:?!…])|[A-Za-z]{2,} [a-z]{2,}")
NOT_SHOWN = re.compile(r"(\b(trace|debug|info|warn|error)!\(|expect\(|\.english\(|assert\w*!\([^;]*)$", re.S)
TEST_MODULE = re.compile(r"\n#\[cfg\(test\)\]\s*(?:pub(?:\(\w+\))? )?mod \w+ \{.*?\n\}", re.S)


def cmd_literals(_source, args):
    files = [f for p in map(Path, args.paths) for f in (sorted(p.rglob("*.rs")) if p.is_dir() else [p])]
    total = 0
    for path in files:
        if "test" in path.stem or "live" in path.stem:
            continue
        code = TEST_MODULE.sub("\n", path.read_text(encoding="utf-8"))
        for m in TOKEN.finditer(code):
            words = m["text"]
            if words and WORDS.search(words) and not NOT_SHOWN.search(code[max(0, m.start() - 80) : m.start()].rstrip()):
                print(f"{path}: {words!r}")
                total += 1
    print(f"{total} literals")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("missing")
    check = sub.add_parser("stale")
    check.add_argument("--check", action="store_true")
    ack = sub.add_parser("ack")
    ack.add_argument("keys", nargs="*")
    sub.add_parser("add").add_argument("file", type=Path)
    sub.add_parser("drop").add_argument("keys", nargs="+")
    sub.add_parser("literals").add_argument("paths", nargs="+")
    args = parser.parse_args()
    source = load(LOCALES / f"{SOURCE}.json")
    run = {"missing": cmd_missing, "stale": cmd_stale, "ack": cmd_ack, "add": cmd_add, "drop": cmd_drop, "literals": cmd_literals}[args.command]
    return run(source, args)


if __name__ == "__main__":
    sys.exit(main())
