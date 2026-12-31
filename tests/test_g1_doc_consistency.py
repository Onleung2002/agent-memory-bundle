"""Doc-consistency pin: G1_ONBOARDING's stated selfcheck expectation must
match what the selfcheck actually does (maintainer ruling 2026-12-31,
after the fourth claim-vs-diff miss: a doc said "exit 0 but reports
failures" while the real runner exits 1).

Same philosophy as prove_red, applied to prose: a document's stated
expectation is a pin, and this test runs the pinned command and compares.
Parses the stated expectation from docs/G1_ONBOARDING.md (never from a
constant here) so the doc remains the single source of truth.
"""

import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
G1 = REPO_ROOT / "docs" / "G1_ONBOARDING.md"


def _stated_expectation():
    """Pull (stated_exit_code, stated_failed, stated_passed) from the G1 doc."""
    text = G1.read_text(encoding="utf-8")
    m = re.search(
        r"呢個 command 會 exit (\d)\*\*.*?(\d+) failed / (\d+) passed 係預期",
        text, re.S,
    )
    assert m, "G1_ONBOARDING no longer states the selfcheck expectation "
    "in the pinned shape — update this parser with the doc"
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def test_g1_selfcheck_expectation_matches_reality():
    stated_exit, stated_failed, stated_passed = _stated_expectation()
    proc = subprocess.run(
        [sys.executable, "starter_kit/run_selfcheck.py",
         "--adapter", "starter_kit/adapter_demo.py"],
        cwd=str(REPO_ROOT), capture_output=True, text=True,
        env={"PATH": "/usr/bin:/bin:/usr/local/bin",
             "PYTHONDONTWRITEBYTECODE": "1"},
    )
    tail = proc.stdout.strip().splitlines()[-3:]
    joined = "\n".join(tail)
    m = re.search(
        r"(\d+) passed, (\d+) declared known-failures, (\d+) failed \((\d+) scenarios\)",
        joined,
    )
    assert m, f"selfcheck output shape changed, update parser:\n{joined}"
    real_passed, real_failed = int(m.group(1)), int(m.group(3))
    # exit code: runner exits 1 when unreported failures exist, 0 otherwise;
    # compare against the STATED code from the doc.
    assert proc.returncode == stated_exit, (
        f"G1_ONBOARDING states selfcheck exit {stated_exit}, "
        f"actual {proc.returncode}"
    )
    assert real_failed == stated_failed, (
        f"G1_ONBOARDING states {stated_failed} failed, actual {real_failed}"
    )
    assert real_passed == stated_passed, (
        f"G1_ONBOARDING states {stated_passed} passed, actual {real_passed}"
    )
