#!/usr/bin/env python3
"""Fully automated docs-number sweep (replaces manual token entry).

Pipeline:
1. Precheck (unless --skip-precheck for isolated fixture unit tests): run
   tools/run_tests.py and tools/run_scenarios.py. Any non-zero exit refuses
   the sweep loud ("sweep requires a fully green suite") before touching docs.
2. Compute authoritative numbers:
   - unit / scenarios / total + test-file count via subprocess
     `tools/test_inventory.py` (parsed output, cross-checked for consistency);
   - prove_red mutation-case count via importing tools/prove_red.py and reading
     `len(CASES)` (import only — never runs mutations).
3. Replace ONLY numeric tokens in README.md, docs/conformance/RESULTS.md
   (current section rows + non-history rerun comments) and
   docs/conformance/badge.svg. Every other character is preserved byte-for-byte.
   All patterns are validated in memory BEFORE any file is written: a missing
   expected token fails loud (non-zero exit) and leaves every file untouched.
4. Run the docs-number guard check and report/return its exit code.

Usage:
    python3 tools/sweep_docs.py
"""

import argparse
import contextlib
import importlib.util
import io
import os
import pathlib
import re
import subprocess
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
BADGE_PATH = "docs/conformance/badge.svg"
README_PATH = "README.md"
RESULTS_PATH = "docs/conformance/RESULTS.md"
G1_PATH = "docs/G1_ONBOARDING.md"
CURRENT_HEADING = "本頁結果"
HISTORY_HEADING = "歷次公開結果"


class SweepError(RuntimeError):
    """A required token or count source was missing or inconsistent."""


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def run_precheck(root):
    """Run unit + scenario suites; False (and loud stderr) on any non-zero."""
    root = pathlib.Path(root)
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    for script in ("tools/run_tests.py", "tools/run_scenarios.py"):
        proc = subprocess.run(
            [sys.executable, script],
            cwd=str(root),
            capture_output=True,
            text=True,
            env=env,
        )
        if proc.returncode != 0:
            # The docs-number guard is the very thing a sweep brings back
            # green: when docs are stale (the normal pre-sweep state) those
            # two tests fail while everything else is green. Tolerate ONLY
            # test_docs_numbers_guard failures here; any other failing test
            # refuses the sweep loud.
            allowed = "test_docs_numbers_guard::"
            failing = [
                line for line in (proc.stdout + "\n" + proc.stderr).splitlines()
                if line.startswith("FAIL ")
            ]
            unexpected = [f for f in failing if allowed not in f]
            if unexpected or not failing:
                tail = (proc.stdout + "\n" + proc.stderr).strip()[-3000:]
                print(
                    f"sweep requires a fully green suite: {script} exited "
                    f"{proc.returncode}\n{tail}",
                    file=sys.stderr,
                )
                return False
            print(
                "precheck: docs-number guard red (expected stale-docs state) "
                f"- {len(failing)} tolerated guard failure(s)",
                file=sys.stderr,
            )
    return True


def gather_counts(root=REPO_ROOT):
    """Return (unit, scenarios, test_files, prove_red_cases)."""
    root = pathlib.Path(root)
    proc = subprocess.run(
        [sys.executable, str(root / "tools" / "test_inventory.py")],
        cwd=str(root),
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise SweepError(
            f"tools/test_inventory.py failed ({proc.returncode}): {proc.stderr}"
        )
    out = proc.stdout

    def _one(pattern, label):
        m = re.search(pattern, out, re.M)
        if not m:
            raise SweepError(f"inventory output missing {label}: {pattern}")
        return int(m.group(1))

    unit = _one(r"^unit tests \(tests/test_\*\.py\): (\d+)$", "unit tests")
    scenarios = _one(
        r"^scenario files \(tests/scenarios\): (\d+)$", "scenario files"
    )
    total = _one(r"^total: (\d+)$", "total")
    per_file = re.findall(r"^  tests/test_[^:\n]+\.py: \d+$", out, re.M)
    test_files = len(per_file)
    if unit + scenarios != total or test_files < 1:
        raise SweepError(
            f"inconsistent inventory: unit={unit} scenarios={scenarios} "
            f"total={total} test_files={test_files}"
        )
    pr_mod = _load_module(
        f"_sweep_prove_red_{id(root)}", root / "tools" / "prove_red.py"
    )
    return unit, scenarios, test_files, len(pr_mod.CASES)


def _sub(pattern, text, repl, label, min_hits=1):
    new_text, hits = re.subn(pattern, repl, text, flags=re.M)
    if hits < min_hits:
        raise SweepError(
            f"expected token not found: {label} ({pattern!r}) matched "
            f"{hits} time(s), required >= {min_hits}"
        )
    return new_text


def _section_bounds(text, heading):
    m = re.search(rf"^##\s+{re.escape(heading)}\s*$", text, re.M)
    if not m:
        raise SweepError(f"section heading not found: ## {heading}")
    nxt = re.search(r"^##\s+", text[m.end():], re.M)
    end = m.end() + nxt.start() if nxt else len(text)
    return m.start(), end


def build_updates(root, unit, scenarios, test_files, pr_cases):
    """Compute all three updated texts in memory; write nothing on error."""
    root = pathlib.Path(root)
    total = unit + scenarios
    texts = {}
    for rel in (BADGE_PATH, README_PATH, RESULTS_PATH, G1_PATH):
        p = root / rel
        if not p.is_file():
            raise SweepError(f"missing doc file: {rel}")
        texts[rel] = p.read_bytes().decode("utf-8")

    # badge.svg: "<N> passing" -> total
    texts[BADGE_PATH] = _sub(
        r"(\d+)(?=\s+passing)",
        texts[BADGE_PATH],
        lambda m: str(total),
        "badge passing count",
        min_hits=1,
    )

    # README.md: unit tests (x2), conformance scenarios, optional pass/mutation counts
    texts[README_PATH] = _sub(
        r"(#\s*)(\d+)(\s+unit tests\b)",
        texts[README_PATH],
        lambda m: f"{m.group(1)}{unit}{m.group(3)}",
        "README unit test comments",
        min_hits=2,
    )
    texts[README_PATH] = _sub(
        r"(#\s*)(\d+)(\s+conformance scenarios\b)",
        texts[README_PATH],
        lambda m: f"{m.group(1)}{scenarios}{m.group(3)}",
        "README scenario comments",
        min_hits=1,
    )
    texts[README_PATH] = _sub(
        r"(\d+)(?=\s+passing\b)",
        texts[README_PATH],
        lambda m: str(total),
        "README passing mentions",
        min_hits=0,
    )
    texts[README_PATH] = _sub(
        r"(\d+)(?=\s+mutation cases)",
        texts[README_PATH],
        lambda m: str(pr_cases),
        "README mutation case mentions",
        min_hits=0,
    )

    # RESULTS.md: 本頁結果 table rows + non-history rerun comments
    res = texts[RESULTS_PATH]
    s, e = _section_bounds(res, CURRENT_HEADING)
    cur = res[s:e]
    cur = _sub(
        r"(\|\s*Unit tests\s*\|\s*\*\*)(\d+)(\s+passed\s*/\s*)(\d+)(\s+failed\*\*)",
        cur,
        lambda m: f"{m.group(1)}{unit}{m.group(3)}0{m.group(5)}",
        "RESULTS unit passed/failed row",
    )
    cur = _sub(
        r"（(\d+)(\s+個 test 檔）)",
        cur,
        lambda m: f"（{test_files}{m.group(2)}",
        "RESULTS test-file count",
    )
    cur = _sub(
        r"(\|\s*Conformance scenarios\s*\|\s*\*\*)(\d+)(\s+passed\s*/\s*)(\d+)(\s+failed\*\*)",
        cur,
        lambda m: f"{m.group(1)}{scenarios}{m.group(3)}0{m.group(5)}",
        "RESULTS scenario passed/failed row",
    )
    cur = _sub(
        r"(\|\s*合計\s*\|\s*\*\*)(\d+)(\s+deterministic cases)",
        cur,
        lambda m: f"{m.group(1)}{total}{m.group(3)}",
        "RESULTS total deterministic cases row",
    )
    res = res[:s] + cur + res[e:]

    h, _ = _section_bounds(res, HISTORY_HEADING)
    head, tail = res[:h], res[h:]
    head = _sub(
        r"(#\s*)(\d+)(\s+unit tests\b)",
        head,
        lambda m: f"{m.group(1)}{unit}{m.group(3)}",
        "RESULTS rerun unit comment",
        min_hits=1,
    )
    head = _sub(
        r"(#\s*)(\d+)(\s+conformance scenarios\b)",
        head,
        lambda m: f"{m.group(1)}{scenarios}{m.group(3)}",
        "RESULTS rerun scenario comment",
        min_hits=1,
    )
    head = _sub(
        r"(\d+)(?=\s+mutation cases)",
        head,
        lambda m: str(pr_cases),
        "RESULTS rerun mutation cases comment",
        min_hits=1,
    )
    texts[RESULTS_PATH] = head + tail

    # RESULTS.md: ACB roll-up line ("本頁現值") — same-page second number
    # block; audit M1 (2026-12-30) showed it was outside every previous
    # scope. Every non-history section is in range (the roll-up line lives
    # after the history heading).
    res = texts[RESULTS_PATH]
    h2, _ = _section_bounds(res, HISTORY_HEADING)
    tail2 = res[h2:]
    tail2 = _sub(
        r"(本頁現值：)(\d+)(\s+passed\s*/\s*)(\d+)(\s+failed)",
        tail2,
        lambda m: f"{m.group(1)}{unit}{m.group(3)}0{m.group(5)}",
        "RESULTS ACB roll-up unit row",
        min_hits=1,
    )
    tail2 = _sub(
        r"(本頁現值：\d+\s+passed\s*/\s*\d+\s+failed（)(\d+)(\s+個 test 檔）)",
        tail2,
        lambda m: f"{m.group(1)}{test_files}{m.group(3)}",
        "RESULTS ACB roll-up test-file count",
        min_hits=1,
    )
    tail2 = _sub(
        r"(、)(\d+)(\s+passed\s*/\s*)(\d+)(\s+failed（\d+\s+個 YAML scenario 檔）)",
        tail2,
        lambda m: f"{m.group(1)}{scenarios}{m.group(3)}0{m.group(5)}",
        "RESULTS ACB roll-up scenario row",
        min_hits=1,
    )
    tail2 = _sub(
        r"(合計 )(\d+)( deterministic cases)",
        tail2,
        lambda m: f"{m.group(1)}{total}{m.group(3)}",
        "RESULTS ACB roll-up total",
        min_hits=1,
    )
    texts[RESULTS_PATH] = res[:h2] + tail2

    # docs/G1_ONBOARDING.md: three-command comments (audit M3)
    texts[G1_PATH] = _sub(
        r"(#\s*)(\d+)(\s+unit tests\b)",
        texts[G1_PATH],
        lambda m: f"{m.group(1)}{unit}{m.group(3)}",
        "G1 unit test comment",
        min_hits=1,
    )
    texts[G1_PATH] = _sub(
        r"(#\s*)(\d+)(\s+conformance scenarios\b)",
        texts[G1_PATH],
        lambda m: f"{m.group(1)}{scenarios}{m.group(3)}",
        "G1 scenario comment",
        min_hits=1,
    )
    texts[G1_PATH] = _sub(
        r"(\d+)(?=\s+mutation cases)",
        texts[G1_PATH],
        lambda m: str(pr_cases),
        "G1 mutation case comment",
        min_hits=1,
    )
    return texts


def run_guard(root, unit, scenarios, test_files):
    """Invoke the docs-number guard check directly; return (rc, errors)."""
    guard = _load_module(
        "_sweep_docs_number_guard", REPO_ROOT / "tests" / "test_docs_numbers_guard.py"
    )
    errors = guard.check_docs(root, (unit, scenarios, test_files))
    return (1 if errors else 0), errors


def sweep(root=REPO_ROOT, *, precheck=True, counts=None):
    """Run the sweep; returns process exit code (0 only when guard green)."""
    root = pathlib.Path(root)
    if precheck and not run_precheck(root):
        return 2
    err_buf = io.StringIO()
    try:
        unit, scenarios, test_files, pr_cases = (
            counts if counts is not None else gather_counts(root)
        )
        with contextlib.redirect_stderr(err_buf):
            new_texts = build_updates(
                root, unit, scenarios, test_files, pr_cases
            )
    except SweepError as err:
        print(f"sweep error: {err}", file=sys.stderr)
        return 1
    # All tokens resolved: commit writes (number tokens only) together.
    for rel, text in new_texts.items():
        (root / rel).write_bytes(text.encode("utf-8"))
    rc, errors = run_guard(root, unit, scenarios, test_files)
    print(f"docs guard exit code: {rc}")
    for err in errors:
        print(f"docs guard error: {err}", file=sys.stderr)
    return rc


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=str(REPO_ROOT))
    parser.add_argument(
        "--skip-precheck",
        action="store_true",
        help="skip run_tests/run_scenarios precheck (fixture unit tests only)",
    )
    args = parser.parse_args(argv)
    return sweep(pathlib.Path(args.root), precheck=not args.skip_precheck)


if __name__ == "__main__":
    sys.exit(main())
