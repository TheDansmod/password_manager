#!/usr/bin/env python3
"""T-ENG-6: report the production line count per module group, using tokei.

Report only: the counts never fail a build. Counts production code only:
blank lines and comments are excluded by tokei (tokei 15 also excludes `///`
and `//!` doc comments, which it classifies as embedded Markdown), and every
`#[cfg(test)]` item (typically `mod tests { ... }`) is removed before
counting (the stripping is in prodcode.py, shared with the coverage report).

Prints the table to stdout and, when GITHUB_STEP_SUMMARY is set, appends it
to the job summary as Markdown. Exits 0 whatever the counts. Exits 1 only if
it cannot count: tokei missing or failing, tokei output it cannot parse, or
a source file that belongs to no group (its lines would be attributed
nowhere, here and in the coverage report). So the report cannot silently
disappear.

Usage: python3 -I scripts/loc_budget.py [path/to/src]
       python3 -I scripts/loc_budget.py --self-test   # needs tokei
"""

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile

# Shared with the coverage report (spec 14.13: the two definitions of
# production code must not drift apart). `python3 -I` does not put this
# directory on sys.path.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import prodcode  # noqa: E402

# (group name, files). lib.rs is crate glue and is counted with cli + main.
GROUPS = [
    ("sys + secmem + alloc", ["sys.rs", "secmem.rs", "alloc.rs"]),
    ("crypto + format", ["crypto.rs", "format.rs"]),
    ("store", ["store.rs"]),
    ("vault", ["vault.rs"]),
    ("gen", ["gen.rs"]),
    ("term + clip", ["term.rs", "clip.rs"]),
    ("cli + main", ["cli.rs", "main.rs", "lib.rs"]),
]


class CannotCount(Exception):
    """The line count could not be produced (the message says why)."""


def tokei_code_lines(directory: str, files: list) -> dict:
    """{file name: code lines} for every file in `files`, from tokei."""
    if shutil.which("tokei") is None:
        raise CannotCount("tokei not found on PATH (cargo install --locked tokei)")
    res = subprocess.run(
        ["tokei", "--output", "json", "--types", "Rust", directory],
        check=False,
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        raise CannotCount(f"tokei exited with status {res.returncode}")
    try:
        data = json.loads(res.stdout)
        counts = {}
        for report in data.get("Rust", {}).get("reports", []):
            counts[os.path.basename(report["name"])] = int(report["stats"]["code"])
    except (ValueError, KeyError, TypeError, AttributeError) as e:
        raise CannotCount(f"cannot parse tokei output ({type(e).__name__})") from None
    missing = [f for f in files if f not in counts]
    if missing:
        raise CannotCount(f"tokei did not report {missing}")
    return counts


def count(src: str) -> list:
    """[(group name, code lines)] for the `.rs` files in `src`."""
    files = sorted(f for f in os.listdir(src) if f.endswith(".rs"))
    known = {f for _, fs in GROUPS for f in fs}
    unknown = [f for f in files if f not in known]
    if unknown:
        raise CannotCount(f"source files not assigned to a group: {unknown}")
    with tempfile.TemporaryDirectory() as tmp:
        for f in files:
            with open(os.path.join(src, f), encoding="utf-8") as fh:
                text = fh.read()
            with open(os.path.join(tmp, f), "w", encoding="utf-8") as fh:
                fh.write(prodcode.strip_cfg_test(text))
        counts = tokei_code_lines(tmp, files)
    return [(name, sum(counts.get(f, 0) for f in fs)) for name, fs in GROUPS]


def text_table(rows: list) -> str:
    out = [f"{'group':<24}{'LOC':>6}"]
    out += [f"{name:<24}{loc:>6}" for name, loc in rows]
    out.append(f"{'total':<24}{sum(loc for _, loc in rows):>6}")
    return "\n".join(out) + "\n"


def markdown_table(rows: list) -> str:
    out = ["## LOC report (T-ENG-6, production lines)", "", "| Group | LOC |", "| --- | ---: |"]
    out += [f"| {name} | {loc} |" for name, loc in rows]
    out.append(f"| **total** | **{sum(loc for _, loc in rows)}** |")
    return "\n".join(out) + "\n\n"


def report(src: str) -> int:
    try:
        prodcode.self_test()
        rows = count(os.path.abspath(src))
    except (CannotCount, OSError, UnicodeDecodeError, AssertionError) as e:
        print(f"FAIL: cannot produce the LOC report: {e}")
        return 1
    table = text_table(rows)
    print(table, end="")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(markdown_table(rows))
    return 0


# ------------------------------------------------------------- self-test

def _run(src: str, env: dict) -> subprocess.CompletedProcess:
    """This script as a child (`python3 -I`), on `src`, with `env`."""
    return subprocess.run(
        [sys.executable, "-I", os.path.abspath(__file__), src],
        check=False, capture_output=True, text=True, env=env,
    )


def _fake_tokei(bindir: str, body: str) -> None:
    path = os.path.join(bindir, "tokei")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("#!/bin/sh\n" + body + "\n")
    os.chmod(path, stat.S_IRWXU)


def self_test() -> None:
    """T-ENG-6: the report exits 0 whatever the counts, and non-zero when it
    cannot count. Needs tokei on PATH (the lint job installs it)."""
    prodcode.self_test()
    assert shutil.which("tokei") is not None, "the self-test needs tokei on PATH"
    lines = 5000  # per group: above every former line cap of any group and of the total
    with tempfile.TemporaryDirectory() as t:
        src, empty, fake = (os.path.join(t, d) for d in ("src", "empty", "fake"))
        for d in (src, empty, fake):
            os.mkdir(d)
        for _, fs in GROUPS:
            for i, f in enumerate(fs):
                n = lines if i == 0 else 0
                body = "".join(f"fn f{k}() {{}}\n" for k in range(n))
                body += "\n// a comment\n#[cfg(test)]\nmod tests {\n    fn t() {}\n}\n"
                with open(os.path.join(src, f), "w", encoding="utf-8") as fh:
                    fh.write(body)
        env = dict(os.environ)
        env["GITHUB_STEP_SUMMARY"] = os.path.join(t, "summary.md")

        # 1. Far above every former cap: exit 0, a full table and a summary.
        r = _run(src, env)
        assert r.returncode == 0, (r.returncode, r.stdout, r.stderr)
        for name, _ in GROUPS:
            assert f"{name:<24}{lines:>6}" in r.stdout, (name, r.stdout)
        total = lines * len(GROUPS)
        assert f"{'total':<24}{total:>6}" in r.stdout, r.stdout
        assert "cap" not in r.stdout.lower() and "target" not in r.stdout, r.stdout
        with open(env["GITHUB_STEP_SUMMARY"], encoding="utf-8") as fh:
            md = fh.read()
        assert f"| **total** | **{total}** |" in md, md
        for name, _ in GROUPS:
            assert f"| {name} | {lines} |" in md, (name, md)

        # 2. A second run appends to the summary instead of replacing it.
        r = _run(src, env)
        assert r.returncode == 0, (r.returncode, r.stdout, r.stderr)
        with open(env["GITHUB_STEP_SUMMARY"], encoding="utf-8") as fh:
            assert fh.read().count("## LOC report") == 2

        # 3. Without GITHUB_STEP_SUMMARY: still exit 0, nothing else written.
        env.pop("GITHUB_STEP_SUMMARY")
        r = _run(src, env)
        assert r.returncode == 0 and f"{total:>6}" in r.stdout, (r.returncode, r.stdout)

        # 4. Without tokei: non-zero, with the reason.
        r = _run(src, dict(env, PATH=empty))
        assert r.returncode != 0 and "tokei not found" in r.stdout, (r.returncode, r.stdout)

        # 5. tokei failing, or printing what cannot be parsed: non-zero.
        for body, why in [("exit 3", "exited with status 3"),
                          ("echo not-json", "cannot parse tokei output"),
                          ("echo '{\"Rust\": {\"reports\": [{}]}}'", "cannot parse tokei output"),
                          ("echo '{}'", "tokei did not report")]:
            _fake_tokei(fake, body)
            r = _run(src, dict(env, PATH=fake))
            assert r.returncode != 0 and why in r.stdout, (body, r.returncode, r.stdout)

        # 6. A file in no group cannot be attributed: non-zero.
        with open(os.path.join(src, "extra.rs"), "w", encoding="utf-8") as fh:
            fh.write("fn x() {}\n")
        r = _run(src, env)
        assert r.returncode != 0 and "not assigned to a group" in r.stdout, r.stdout
    print("loc_budget self-test ok")


def main(argv: list) -> int:
    if "--self-test" in argv:
        self_test()
        return 0
    src = argv[0] if argv else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "src"
    )
    return report(src)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
