#!/usr/bin/env python3
"""Writes crates/workflow/data/attack.tsv from MITRE D3FEND's public API, and the names of the
mobile and ICS techniques, which D3FEND does not cover, from MITRE's ATT&CK data.

    python3 scripts/attack_data.py                 download and write the file
    python3 scripts/attack_data.py check [COUNT]   ask D3FEND about COUNT techniques (60) one by
                                                   one, and fail when the file says otherwise

D3FEND gives its mappings for each technique by itself. A sub-technique does not inherit those of
its parent: when D3FEND maps nothing to it, the file lists nothing.
"""

import json
import pathlib
import random
import sys
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

API = "https://d3fend.mitre.org/api/"
ATTACK = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
OUT = pathlib.Path(__file__).resolve().parent.parent / "crates/workflow/data/attack.tsv"
DETECT, PREVENT = {"Detect"}, {"Harden", "Isolate"}


def get(path, base=API):
    with urllib.request.urlopen(base + path, timeout=300) as reply:
        return json.load(reply)


def mapped(technique):
    """What D3FEND maps to one technique: {(tactic, countermeasure id, name)}."""
    rows = get(f"offensive-technique/attack/{technique}.json")["off_to_def"]["results"]["bindings"]
    rows = [{k: v["value"] for k, v in row.items()} for row in rows]
    return {
        (r["def_tactic_label"], r["def_tech_id"], r["def_tech_label"])
        for r in rows
        if r.get("off_tech_id") == technique
        and r.get("def_tactic_label") in DETECT | PREVENT
        and "def_tech_id" in r
    }


def other_matrices():
    """The mobile and ICS techniques in use: id -> name."""
    names = {}
    for matrix in ("mobile-attack", "ics-attack"):
        for entry in get(f"{matrix}/{matrix}.json", ATTACK)["objects"]:
            gone = entry.get("revoked") or entry.get("x_mitre_deprecated")
            if entry["type"] == "attack-pattern" and not gone:
                names[entry["external_references"][0]["external_id"]] = entry["name"]
    return names


def write():
    version = get("version.json")
    names = {
        t["d3f:attack-id"]: t["rdfs:label"]
        for t in get("offensive-technique/all.json")["@graph"]
        if t.get("d3f:attack-id", "").startswith("T")
    }
    # One question for each technique: the table of all mappings in one file leaves many out.
    with ThreadPoolExecutor(8) as pool:
        counters = dict(zip(names, pool.map(mapped, names)))
    labels, reach = {}, Counter()
    for found in counters.values():
        labels.update({d: label for _, d, label in found})
        reach.update({d for _, d, _ in found})

    others = other_matrices()
    chosen = {}
    for technique, found in counters.items():
        ranked = sorted(found, key=lambda c: (reach[c[1]], c[1]))
        detect = [d for tactic, d, _ in ranked if tactic in DETECT][:2]
        prevent = [d for tactic, d, _ in ranked if tactic in PREVENT][:1]
        chosen[technique] = list(dict.fromkeys(detect + prevent))

    used = {d for picked in chosen.values() for d in picked}
    lines = [
        f"# Technique names and D3FEND countermeasures, from D3FEND {version['version']} of "
        f"{version['release_date'][:10]}",
        f"# ({API}), written by scripts/attack_data.py.",
        "# A technique lists at most two countermeasures that detect it and one that hardens or",
        "# isolates, those D3FEND maps to the fewest techniques first. D3FEND maps each technique",
        "# by itself: one it maps nothing to lists none, whatever its parent has.",
        "# Mobile and ICS techniques are not in D3FEND: their names are from MITRE's ATT&CK data.",
        "# MITRE ATT&CK and MITRE D3FEND: (c) The MITRE Corporation. This work is reproduced and",
        "# distributed with the permission of The MITRE Corporation.",
    ]
    lines += sorted(f"{d}\t{label}" for d, label in labels.items() if d in used)
    lines += [f"{t}\t{names[t]}\t{' '.join(chosen[t])}" for t in sorted(names)]
    lines += [f"{t}\t{others[t]}\t" for t in sorted(others.keys() - names.keys())]
    OUT.write_text("\n".join(lines) + "\n")
    print(f"{OUT}: {len(names)} techniques and {len(others.keys() - names.keys())} mobile or ICS, {sum(map(bool, chosen.values()))} with countermeasures")


def check(count):
    rows = [line.split("\t") for line in OUT.read_text().splitlines()]
    mobile_or_ics = other_matrices()
    techniques = [r for r in rows if len(r) == 3 and r[0] not in mobile_or_ics]
    wrong = 0
    for technique, name, listed in random.sample(techniques, min(count, len(techniques))):
        found = {d for _, d, _ in mapped(technique)}
        listed = set(listed.split())
        if not listed <= found or (found and not listed):
            wrong += 1
            print(f"{technique} {name}: the file lists {sorted(listed)}, D3FEND {sorted(found)}")
    print(f"{min(count, len(techniques))} techniques checked, {wrong} wrong")
    sys.exit(wrong > 0)


if __name__ == "__main__":
    if sys.argv[1:2] == ["check"]:
        check(int(sys.argv[2]) if len(sys.argv) > 2 else 60)
    else:
        write()
