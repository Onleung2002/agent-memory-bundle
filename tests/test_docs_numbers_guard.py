#!/usr/bin/env python3
"""Human-facing suite-count guard: badge.svg, README.md, RESULTS.md.

Every round that adds cases used to leave stale numbers in the docs. This
meta-test imports tools/test_inventory.py directly so there is a single
counting rule, then checks every published occurrence of the suite counts:

- docs/conformance/badge.svg: every "<N> passing" equals unit + scenarios.
- README.md (full text): every "# <N> unit tests", "# <N> conformance
  scenarios", and "<N> passing" matches the corresponding inventory count.
- docs/conformance/RESULTS.md: the "## 本頁結果" section's unit / scenario /
  total / test-file counts match the inventory, and rerun command comments
  outside the history table match too.

Exemption: RESULTS.md's "## 歷次公開結果" section is bounded out by heading
(not by a hardcoded number whitelist) — historical rows are stated-commit
facts, not drift.

Usage:
  python3 tests/test_docs_numbers_guard.py [--self-test]
"""

import importlib.util
import re
import shutil
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BADGE_PATH = "docs/conformance/badge.svg"
README_PATH = "README.md"
G1_PATH = "docs/G1_ONBOARDING.md"
RESULTS_PATH = "docs/conformance/RESULTS.md"
CURRENT_HEADING = "本頁結果"
HISTORY_HEADING = "歷次公開結果"


def _load_inventory_module():
    path = REPO_ROOT / "tools" / "test_inventory.py"
    spec = importlib.util.spec_from_file_location("mbcp_test_inventory", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def inventory_counts():
    """Return (unit, scenarios, test_files) via tools/test_inventory.py."""
    inv = _load_inventory_module()
    files = sorted(inv.TESTS_DIR.glob("test_*.py"))
    unit = sum(inv.count_file(path) for path in files)
    scenarios = sum(
        1
        for path in inv.SCENARIOS_DIR.rglob("*")
        if path.suffix in (".yaml", ".yml")
    )
    return unit, scenarios, len(files)


def prove_red_case_count():
    """Count mutation cases from tools/prove_red.py CASES list (authoritative)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "mbcp_prove_red", str(REPO_ROOT / "tools" / "prove_red.py")
    )
    mod = importlib.util.module_from_spec(spec)
    # prove_red mutates files only when run(); importing for CASES is safe
    spec.loader.exec_module(mod)
    return len(mod.CASES)


def _split_sections(text):
    """Yield (heading_or_None, [(lineno, line), ...]) split on '## ' headings."""
    sections = []
    current_title = None
    current_lines = []
    for lineno, line in enumerate(text.splitlines(), 1):
        match = re.match(r"^##\s+(.+?)\s*$", line)
        if match:
            sections.append((current_title, current_lines))
            current_title = match.group(1)
            current_lines = [(lineno, line)]
        else:
            current_lines.append((lineno, line))
    sections.append((current_title, current_lines))
    return sections


def _numbered_lines(path):
    return list(enumerate(path.read_text(encoding="utf-8").splitlines(), 1))


def _check_pattern(rel_path, numbered_lines, pattern, expected, label, errors, min_hits=1):
    regex = re.compile(pattern)
    hits = 0
    for lineno, line in numbered_lines:
        for match in regex.finditer(line):
            hits += 1
            found = int(match.group(1))
            if found != expected:
                errors.append(
                    f"{rel_path}:{lineno}: {label} is {found}, expected {expected}"
                )
    if hits < min_hits:
        errors.append(
            f"{rel_path}: no '{label}' occurrence found — guard refuses a vacuous pass"
        )


def _check_results_row(section_lines, rel_path, label, pattern, expected, errors):
    regex = re.compile(pattern)
    hits = 0
    for lineno, line in section_lines:
        for match in regex.finditer(line):
            hits += 1
            found = int(match.group(1))
            if found != expected:
                errors.append(
                    f"{rel_path}:{lineno}: {label} is {found}, expected {expected}"
                )
    if hits == 0:
        errors.append(
            f"{rel_path}: missing or unparsable '{label}' row in {CURRENT_HEADING}"
        )


def check_docs(root, counts=None):
    """Return a list of human-readable mismatches (empty list means green)."""
    root = Path(root)
    unit, scenarios, test_files = counts if counts is not None else inventory_counts()
    total = unit + scenarios
    errors = []

    badge_lines = _numbered_lines(root / BADGE_PATH)
    _check_pattern(
        BADGE_PATH, badge_lines, r"(\d+)\s+passing", total,
        "badge passing count", errors,
    )

    readme_lines = _numbered_lines(root / README_PATH)
    _check_pattern(
        README_PATH, readme_lines, r"#\s*(\d+)\s+unit tests\b", unit,
        "README unit test count", errors,
    )
    _check_pattern(
        README_PATH, readme_lines, r"#\s*(\d+)\s+conformance scenarios\b", scenarios,
        "README scenario count", errors,
    )
    _check_pattern(
        README_PATH, readme_lines, r"(\d+)\s+passing\b", total,
        "README passing count", errors, min_hits=0,
    )

    results_lines = _numbered_lines(root / RESULTS_PATH)
    sections = _split_sections((root / RESULTS_PATH).read_text(encoding="utf-8"))
    current = next((lines for title, lines in sections if title == CURRENT_HEADING), None)
    if current is None:
        errors.append(f"{RESULTS_PATH}: missing '## {CURRENT_HEADING}' section")
    else:
        _check_results_row(
            current, RESULTS_PATH, "RESULTS unit passed count",
            r"\|\s*Unit tests\s*\|\s*\*\*(\d+)\s+passed", unit, errors,
        )
        _check_results_row(
            current, RESULTS_PATH, "RESULTS unit failed count",
            r"\|\s*Unit tests\s*\|\s*\*\*\d+\s+passed\s*/\s*(\d+)\s+failed\*\*", 0, errors,
        )
        _check_results_row(
            current, RESULTS_PATH, "RESULTS test-file count",
            r"（(\d+)\s+個 test 檔）", test_files, errors,
        )
        _check_results_row(
            current, RESULTS_PATH, "RESULTS scenario passed count",
            r"\|\s*Conformance scenarios\s*\|\s*\*\*(\d+)\s+passed", scenarios, errors,
        )
        _check_results_row(
            current, RESULTS_PATH, "RESULTS scenario failed count",
            r"\|\s*Conformance scenarios\s*\|\s*\*\*\d+\s+passed\s*/\s*(\d+)\s+failed\*\*", 0, errors,
        )
        _check_results_row(
            current, RESULTS_PATH, "RESULTS total cases",
            r"\|\s*合計\s*\|\s*\*\*(\d+)\s+deterministic cases", total, errors,
        )

    # Rerun command comments in RESULTS.md stay live outside the history table.
    rerun_lines = []
    for title, lines in sections:
        if title != HISTORY_HEADING:
            rerun_lines.extend(lines)
    _check_pattern(
        RESULTS_PATH, rerun_lines, r"#\s*(\d+)\s+unit tests\b", unit,
        "RESULTS rerun unit test count", errors,
    )
    _check_pattern(
        RESULTS_PATH, rerun_lines, r"#\s*(\d+)\s+conformance scenarios\b", scenarios,
        "RESULTS rerun scenario count", errors,
    )
    # prove_red mutation-case count: RESULTS rerun comment + README prose line
    pr_cases = prove_red_case_count()
    _check_pattern(
        RESULTS_PATH, rerun_lines, r"(\d+)\s+mutation cases", pr_cases,
        "RESULTS rerun prove_red case count", errors, min_hits=0,
    )
    _check_pattern(
        README_PATH, readme_lines, r"(\d+)\s+mutation cases", pr_cases,
        "README prove_red case count", errors, min_hits=0,
    )

    # ACB roll-up line ("本頁現值") in the Reporting-alignment section: the
    # 2026-12-30 audit (M1) showed this second same-page number block was a
    # guard blind spot. Every non-history section is in scope for it.
    acb_lines = []
    for title, lines in sections:
        if title != HISTORY_HEADING:
            acb_lines.extend(lines)
    _check_pattern(
        RESULTS_PATH, acb_lines,
        r"本頁現值：(\d+)\s+passed\s*/\s*\d+\s+failed", unit,
        "RESULTS ACB roll-up unit count", errors, min_hits=0,
    )
    _check_pattern(
        RESULTS_PATH, acb_lines,
        r"本頁現值：\d+\s+passed\s*/\s*\d+\s+failed（(\d+)\s+個 test 檔）", test_files,
        "RESULTS ACB roll-up test-file count", errors, min_hits=0,
    )
    _check_pattern(
        RESULTS_PATH, acb_lines,
        r"(\d+)\s+passed\s*/\s*0\s+failed（\d+\s+個 YAML scenario 檔）", scenarios,
        "RESULTS ACB roll-up scenario count", errors, min_hits=0,
    )
    _check_pattern(
        RESULTS_PATH, acb_lines,
        r"合計 (\d+) deterministic cases", total,
        "RESULTS ACB roll-up total", errors, min_hits=0,
    )

    # docs/G1_ONBOARDING.md command comments (audit M3: this file had no
    # guard coverage and drifted).
    g1_rel = "docs/G1_ONBOARDING.md"
    g1_lines = _numbered_lines(root / g1_rel)
    _check_pattern(
        g1_rel, g1_lines, r"#\s*(\d+)\s+unit tests\b", unit,
        "G1 unit test count", errors, min_hits=0,
    )
    _check_pattern(
        g1_rel, g1_lines, r"#\s*(\d+)\s+conformance scenarios\b", scenarios,
        "G1 scenario count", errors, min_hits=0,
    )
    _check_pattern(
        g1_rel, g1_lines, r"(\d+)\s+mutation cases", pr_cases,
        "G1 prove_red case count", errors, min_hits=0,
    )

    return errors


def run_self_test():
    """Prove the guard fires on stale badge/README/RESULTS numbers and spares history."""
    counts = inventory_counts()
    unit, scenarios, _ = counts
    total = unit + scenarios
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for rel in (BADGE_PATH, README_PATH, RESULTS_PATH, G1_PATH):
            dest = root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO_ROOT / rel, dest)

        clean = check_docs(root, counts)
        if clean:
            print("SELF-TEST ERROR: unmodified docs copy failed:", *clean, sep="\n  ")
            return 1

        injections = [
            (BADGE_PATH, f"{total} passing", f"{total - 1} passing", 1, BADGE_PATH),
            (README_PATH, f"# {unit} unit tests", f"# {unit - 1} unit tests", -1, README_PATH),
            (RESULTS_PATH, f"{unit} passed", f"{unit - 1} passed", 1, RESULTS_PATH),
            (RESULTS_PATH, f"{total} deterministic cases", f"{total - 1} deterministic cases", 1, RESULTS_PATH),
        ]
        for rel, old, new, which, expect_file in injections:
            target = root / rel
            original = target.read_text(encoding="utf-8")
            if which == 1:
                assert old in original, f"missing needle {old!r} in {rel}"
                doctored = original.replace(old, new, 1)
            else:
                idx = original.rfind(old)
                assert idx != -1, f"missing needle {old!r} in {rel}"
                doctored = original[:idx] + new + original[idx + len(old):]
            target.write_text(doctored, encoding="utf-8")
            errors = check_docs(root, counts)
            print(f"[fire-check] injected {old!r} -> {new!r} in {rel}:")
            for err in errors:
                print(f"  {err}")
            if not errors or not any(expect_file in err for err in errors):
                print(f"SELF-TEST FAIL: guard did not flag {rel} for {old!r} -> {new!r}")
                return 1
            target.write_text(original, encoding="utf-8")

        results_file = root / RESULTS_PATH
        original = results_file.read_text(encoding="utf-8")
        marker = f"## {HISTORY_HEADING}"
        head, sep, tail = original.partition(marker)
        assert sep, f"missing {marker} in {RESULTS_PATH}"
        history_doctored = head + sep + re.sub(r"\b436 passing\b", "999 passing", tail, count=1)
        assert history_doctored != original, "history injection needle missing"
        results_file.write_text(history_doctored, encoding="utf-8")
        spared = check_docs(root, counts)
        if spared:
            print("SELF-TEST FAIL: historical stated-commit row was not exempt:", *spared, sep="\n  ")
            return 1
        print("[fire-check] historical row 436 -> 999 under 歷次公開結果 correctly ignored")

    print("SELF-TEST OK: docs-number guard caught every stale count and spared history")
    return 0


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv == ["--self-test"]:
        return run_self_test()
    if argv:
        print("usage: python3 tests/test_docs_numbers_guard.py [--self-test]", file=sys.stderr)
        return 2
    unit, scenarios, test_files = inventory_counts()
    print(f"inventory: unit={unit} scenarios={scenarios} total={unit + scenarios} test_files={test_files}")
    errors = check_docs(REPO_ROOT, (unit, scenarios, test_files))
    for err in errors:
        print(f"::error::{err}", file=sys.stderr)
    if errors:
        return 1
    print("docs numbers OK: badge.svg, README.md, RESULTS.md match inventory")
    return 0


def test_docs_numbers_guard_clean_tree_matches_inventory():
    errors = check_docs(REPO_ROOT)
    assert errors == [], "docs/inventory count drift:\n" + "\n".join(errors)


def test_docs_numbers_guard_self_test_fires_on_doctored_copies():
    assert run_self_test() == 0


if __name__ == "__main__":
    sys.exit(main())
