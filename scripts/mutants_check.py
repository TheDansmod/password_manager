#!/usr/bin/env python3
"""T-MUT-1 gate (spec 14.11): every mutant that survived the full suite
(scripts/mutants.sh writes them to survivors.txt) must be justified in
docs/EXCEPTIONS.md, in the table under the heading "## Surviving mutants",
one row per mutant with its exact cargo-mutants name in backticks:

  | `src/store.rs:466:9: delete fsync in save` | 2026-11-20 | reason |

Usage:
  mutants_check.py docs/EXCEPTIONS.md SURVIVORS.txt...
      exit 1 if any survivor is not justified
  mutants_check.py --self-test
      the parser on fixed input, and docs/EXCEPTIONS.md: the heading exists
      and every row of its table names a mutant in cargo-mutants' form
"""

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HEADING = "## Surviving mutants"
# cargo-mutants' name: `src/<file>.rs:<line>:<column>: <description>`.
NAME = re.compile(r"^src/\w+\.rs:\d+:\d+: \S.*$")


def justified(text):
    """Mutant names in the tables under every heading that contains
    "Surviving mutants", up to the next heading."""
    names = set()
    for m in re.finditer(r"^#+ .*Surviving mutants.*$", text, re.M):
        for row in text[m.end():].split("\n"):
            row = row.strip()
            if row.startswith("#"):
                break
            r = re.match(r"^\|\s*`([^`]+)`\s*\|", row)
            if r:
                names.add(r.group(1))
    return names


def self_test():
    text = ("x\n## Surviving mutants\n\n| Mutant | Date | Reason |\n| --- | --- | --- |\n"
            "| `src/a.rs:1:2: replace + with * in f` | 2026-11-18 | r |\n\n"
            "## Next\n| `src/a.rs:9:9: not in the section` | d | r |\n")
    got = justified(text)
    assert got == {"src/a.rs:1:2: replace + with * in f"}, got
    assert justified("no heading\n| `src/a.rs:1:2: x` | d | r |\n") == set()
    assert NAME.match("src/vault.rs:390:40: replace + with * in rewrite")
    assert not NAME.match("vault.rs:390: replace")

    path = os.path.join(ROOT, "docs", "EXCEPTIONS.md")
    with open(path, encoding="utf-8") as f:
        doc = f.read()
    assert doc.split("\n").count(HEADING) == 1, f"{path}: one `{HEADING}` line"
    section = doc[doc.index(HEADING) + len(HEADING):]
    rows = []
    for row in section.split("\n"):
        row = row.strip()
        if row.startswith("#"):
            break
        if row.startswith("|") and not re.match(r"^\|\s*(Mutant|-+)\s*\|", row):
            r = re.match(r"^\|\s*`([^`]+)`\s*\|\s*\d{4}-\d{2}-\d{2}\s*\|\s*\S", row)
            assert r and NAME.match(r.group(1)), f"{path}: malformed row: {row}"
            rows.append(r.group(1))
    assert set(rows) == justified(doc), "every row must be read by the gate"
    print(f"mutants_check self-test ok ({len(rows)} justified mutants in docs/EXCEPTIONS.md)")


def main(argv):
    if argv == ["--self-test"]:
        self_test()
        return 0
    if len(argv) < 2:
        print(__doc__)
        return 2
    with open(argv[0], encoding="utf-8") as f:
        ok = justified(f.read())
    bad = 0
    for path in argv[1:]:
        with open(path, encoding="utf-8") as f:
            for name in (line.strip() for line in f):
                if not name:
                    continue
                if name in ok:
                    print(f"justified: {name}")
                else:
                    print(f"NOT JUSTIFIED: {name}")
                    bad += 1
    print(f"{bad} unjustified surviving mutants")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
