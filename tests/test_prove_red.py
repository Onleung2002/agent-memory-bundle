"""SC-PR-01/02/03: prove_red.py is itself exercised, not assumed.

Three checks, all real runs (no mocking of the tool under test):

1. Clean tree: a full run exits 0 and ends with the receipt line, and
   the receipt's case count equals the tool's own CASES table (a run
   that silently dropped cases would still say stayed_green=0 — the
   count pin closes that).
2. Doctored tree: a detached worktree at HEAD with one pin test
   neutralized (committed locally in the worktree) makes that case
   STAYED GREEN, and the tool must exit 1 — a mutation the suite cannot
   see has to fail the run, never pass silently. This is the same
   self-test shape as tools/test_count_guard.sh --self-test.
3. Dirty tree: the tool refuses to start (exit 2) when
   ``git status --porcelain`` is non-empty, so a per-case restore can
   never be confused with the user's own edits.
"""

import importlib.util
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PROVE_RED = REPO_ROOT / "tools" / "prove_red.py"

RECEIPT_RE = re.compile(
    r"prove-red v1 commit=([0-9a-f]{40}) cases=(\d+) red=(\d+) stayed_green=(\d+)"
)


def _load_tool():
    spec = importlib.util.spec_from_file_location("prove_red_under_test", PROVE_RED)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _git(*args, cwd=REPO_ROOT):
    return subprocess.run(
        ["git", *args], cwd=cwd, capture_output=True, text=True, check=True
    )


def _head_sha(cwd=REPO_ROOT):
    return _git("rev-parse", "HEAD", cwd=cwd).stdout.strip()


def test_sc_pr_01_clean_tree_full_run_all_red_receipt_matches_case_table():
    proc = subprocess.run(
        [sys.executable, str(PROVE_RED)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=2400,
    )
    assert proc.returncode == 0, (
        f"prove_red exited {proc.returncode}\n"
        + proc.stdout[-4000:]
        + proc.stderr[-2000:]
    )
    assert "STAYED GREEN" not in proc.stdout
    assert "ERROR" not in proc.stdout
    last = proc.stdout.strip().splitlines()[-1]
    match = RECEIPT_RE.fullmatch(last)
    assert match, f"last line is not the receipt: {last!r}"
    commit, cases, red, stayed = match.groups()
    tool = _load_tool()
    assert int(cases) == len(tool.CASES), (
        f"receipt says {cases} cases but the CASES table has "
        f"{len(tool.CASES)} — the run silently dropped cases"
    )
    assert cases == red
    assert stayed == "0"
    assert commit == _head_sha(), (
        "receipt commit does not match HEAD — the receipt must name the "
        "tree it actually ran against"
    )


def test_sc_pr_02_doctored_pin_turns_case_stayed_green_and_fails_run():
    # Build a detached worktree at HEAD, neutralize the F3 evidence-sort
    # pin (early return: the test passes without asserting anything),
    # commit that INSIDE the worktree (detached HEAD, never a branch), so
    # the tree is clean and prove_red will run — then the
    # evidence-removals-sort-reversed mutation is invisible to the
    # doctored suite and the tool must say so.
    tmp = Path(tempfile.mkdtemp(prefix="prove-red-selftest-"))
    wt = tmp / "wt"
    try:
        _git("worktree", "add", "-q", "--detach", str(wt), "HEAD")
        target = wt / "tests" / "test_mbcp_mini_pins.py"
        text = target.read_text(encoding="utf-8")
        # assembled literal: keep this file free of raw def/test lines (house inventory trap)
        # (tools/test_inventory.py counts them; see house inventory trap)
        anchor = "def " + "test_evidence_removals_written_in_canonical_sorted_order():\n"
        assert anchor in text, "doctor anchor moved — re-anchor this test"
        target.write_text(
            text.replace(
                anchor,
                anchor + "    return  # doctored: pin neutralized (self-test)\n",
                1,
            ),
            encoding="utf-8",
        )
        _git(
            "-c",
            "user.name=prove-red-selftest",
            "-c",
            "user.email=prove-red-selftest@localhost",
            "commit",
            "-aqm",
            "doctored pin (prove_red self-test, detached worktree only)",
            cwd=wt,
        )
        proc = subprocess.run(
            [
                sys.executable,
                str(wt / "tools" / "prove_red.py"),
                "--only",
                "evidence-removals-sort-reversed",
            ],
            cwd=wt,
            capture_output=True,
            text=True,
            timeout=600,
        )
        assert proc.returncode == 1, (
            f"doctored run must fail (exit 1), got {proc.returncode}\n"
            + proc.stdout[-2000:]
            + proc.stderr[-2000:]
        )
        assert "STAYED GREEN evidence-removals-sort-reversed" in proc.stdout
        last = proc.stdout.strip().splitlines()[-1]
        match = RECEIPT_RE.fullmatch(last)
        assert match, f"last line is not the receipt: {last!r}"
        assert match.group(4) == "1", "receipt must record the stayed-green"
    finally:
        subprocess.run(
            ["git", "worktree", "remove", "--force", str(wt)],
            cwd=REPO_ROOT,
            capture_output=True,
        )
        shutil.rmtree(tmp, ignore_errors=True)


def test_sc_pr_04_parameterized_spec_refused_as_harness_error():
    """A parameterized spec must be refused (harness error, exit 2), never
    counted RED — a TypeError-driven FAIL would be a fabricated-red channel."""
    proc = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "tools" / "prove_red.py"),
            "--run",
            "tests/fixtures/parameterized_probe.py::probe_needs_arg",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 2, (
        f"parameterized spec must be refused with exit 2, got {proc.returncode}\n"
        + proc.stdout[-800:]
        + proc.stderr[-800:]
    )
    assert "zero-argument" in proc.stdout


def test_sc_pr_03_dirty_tree_is_refused_with_exit_2():
    tmp = Path(tempfile.mkdtemp(prefix="prove-red-dirty-"))
    wt = tmp / "wt"
    try:
        _git("worktree", "add", "-q", "--detach", str(wt), "HEAD")
        readme = wt / "README.md"
        readme.write_text(
            readme.read_text(encoding="utf-8") + "\nself-test dirt\n",
            encoding="utf-8",
        )
        proc = subprocess.run(
            [sys.executable, str(wt / "tools" / "prove_red.py")],
            cwd=wt,
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert proc.returncode == 2, (
            f"dirty tree must be refused with exit 2, got {proc.returncode}\n"
            + proc.stdout[-1000:]
            + proc.stderr[-1000:]
        )
        assert "not clean" in proc.stderr
        # and nothing was mutated before the refusal
        assert "RED " not in proc.stdout
    finally:
        subprocess.run(
            ["git", "worktree", "remove", "--force", str(wt)],
            cwd=REPO_ROOT,
            capture_output=True,
        )
        shutil.rmtree(tmp, ignore_errors=True)
