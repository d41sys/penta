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
"""

import argparse
import hashlib
import json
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


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("missing")
    check = sub.add_parser("stale")
    check.add_argument("--check", action="store_true")
    ack = sub.add_parser("ack")
    ack.add_argument("keys", nargs="*")
    args = parser.parse_args()
    source = load(LOCALES / f"{SOURCE}.json")
    run = {"missing": cmd_missing, "stale": cmd_stale, "ack": cmd_ack}[args.command]
    return run(source, args)


if __name__ == "__main__":
    sys.exit(main())
