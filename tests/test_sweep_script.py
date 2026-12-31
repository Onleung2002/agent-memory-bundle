"""Pins for tools/sweep_docs.py (opt2 automated sweep):

1. Doctored numbers in a fixture docs tree -> sweep fixes them, guard green.
2. Missing expected token -> non-zero exit, loud error, zero partial writes;
   failed suite precheck -> "sweep requires a fully green suite", no edits.
3. Non-digit characters are byte-identical before/after sweep (and re-sweep
   on clean docs is a byte-identical no-op).
"""

import contextlib
import io
import pathlib
import re
import shutil
import sys
import tempfile

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools"))
import sweep_docs  # noqa: E402

FILES = (
    sweep_docs.BADGE_PATH,
    sweep_docs.README_PATH,
    sweep_docs.RESULTS_PATH,
    sweep_docs.G1_PATH,
)


def _fixture_tree():
    tmp = pathlib.Path(tempfile.mkdtemp())
    for rel in FILES:
        dest = tmp / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO_ROOT / rel, dest)
    return tmp


def test_sweep_doctored_docs_become_guard_green():
    unit, scenarios, test_files, pr_cases = sweep_docs.gather_counts(REPO_ROOT)
    total = unit + scenarios
    tmp = _fixture_tree()
    counts = (unit, scenarios, test_files, pr_cases)
    # Normalize pristine (possibly stale-committed) copies to live inventory.
    assert sweep_docs.sweep(root=tmp, precheck=False, counts=counts) == 0
    rc0, errs0 = sweep_docs.run_guard(tmp, unit, scenarios, test_files)
    assert rc0 == 0 and errs0 == [], errs0

    # Audit M1/M3 (2026-12-30): ACB roll-up line and G1 comments are now in
    # scope - doctoring them must also be fixed by the sweep.
    results2 = tmp / sweep_docs.RESULTS_PATH
    results2.write_text(
        results2.read_text(encoding="utf-8").replace(
            f"本頁現值：{unit} passed", f"本頁現值：{unit - 21} passed", 1
        ),
        encoding="utf-8",
    )
    g1 = tmp / sweep_docs.G1_PATH
    g1.write_text(
        g1.read_text(encoding="utf-8").replace(
            f"# {unit} unit tests", f"# {unit - 10} unit tests", 1
        ),
        encoding="utf-8",
    )
    badge = tmp / sweep_docs.BADGE_PATH
    badge.write_text(
        badge.read_text(encoding="utf-8").replace(
            f"{total} passing", f"{total - 1} passing"
        ),
        encoding="utf-8",
    )
    readme = tmp / sweep_docs.README_PATH
    readme.write_text(
        readme.read_text(encoding="utf-8").replace(
            f"# {unit} unit tests", f"# {unit - 1} unit tests"
        ),
        encoding="utf-8",
    )
    results = tmp / sweep_docs.RESULTS_PATH
    results.write_text(
        results.read_text(encoding="utf-8")
        .replace(f"**{unit} passed", f"**{unit - 2} passed", 1)
        .replace(
            f"（{test_files} 個 test 檔）", f"（{test_files + 3} 個 test 檔）", 1
        )
        .replace(f"{pr_cases} mutation cases", f"{pr_cases - 1} mutation cases", 1),
        encoding="utf-8",
    )
    rc_dirty, _ = sweep_docs.run_guard(tmp, unit, scenarios, test_files)
    assert rc_dirty != 0  # fixture really was doctored

    rc = sweep_docs.sweep(
        root=tmp,
        precheck=False,
        counts=(unit, scenarios, test_files, pr_cases),
    )
    assert rc == 0
    rc_after, errors = sweep_docs.run_guard(tmp, unit, scenarios, test_files)
    assert rc_after == 0 and errors == [], errors


def test_sweep_missing_token_fails_loud_without_partial_writes():
    counts = sweep_docs.gather_counts(REPO_ROOT)
    tmp = _fixture_tree()
    readme_path = tmp / sweep_docs.README_PATH
    results_path = tmp / sweep_docs.RESULTS_PATH
    # Break README token only: RESULTS also left doctored to test atomicity.
    original_badge = (tmp / sweep_docs.BADGE_PATH).read_bytes()
    readme_path.write_text(
        readme_path.read_text(encoding="utf-8").replace(
            f"# {counts[0]} unit tests", f"# {counts[0] + 446} unit tests"
        ),
        encoding="utf-8",
    )
    original_readme = readme_path.read_bytes()
    results_path.write_text(
        results_path.read_text(encoding="utf-8").replace(
            " deterministic cases", " det cases", 1
        ),
        encoding="utf-8",
    )
    original_results = results_path.read_bytes()
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        rc = sweep_docs.sweep(root=tmp, precheck=False, counts=counts)
    assert rc != 0
    assert "expected token not found" in err.getvalue()
    # no partial write to README or badge when RESULTS token failed
    assert readme_path.read_bytes() == original_readme
    assert results_path.read_bytes() == original_results
    assert (tmp / sweep_docs.BADGE_PATH).read_bytes() == original_badge

    # Precheck refusal: tmp tree has no runnable suite -> fails loud pre-edit.
    before_all = {rel: (tmp / rel).read_bytes() for rel in FILES}
    err2 = io.StringIO()
    with contextlib.redirect_stderr(err2):
        rc_pre = sweep_docs.sweep(
            root=tmp, precheck=True, counts=counts
        )
    assert rc_pre != 0
    assert "sweep requires a fully green suite" in err2.getvalue()
    assert {rel: (tmp / rel).read_bytes() for rel in FILES} == before_all


def test_sweep_changes_only_numeric_tokens():
    unit, scenarios, test_files, pr_cases = sweep_docs.gather_counts(REPO_ROOT)
    total = unit + scenarios
    tmp = _fixture_tree()
    badge = tmp / sweep_docs.BADGE_PATH
    badge.write_text(
        badge.read_text(encoding="utf-8").replace(
            f"{total} passing", "1 passing"
        ),
        encoding="utf-8",
    )
    results = tmp / sweep_docs.RESULTS_PATH
    results.write_text(
        results.read_text(encoding="utf-8").replace(
            f"**{scenarios} passed", "**0 passed", 1
        ),
        encoding="utf-8",
    )
    before = {rel: (tmp / rel).read_bytes() for rel in FILES}
    rc = sweep_docs.sweep(
        root=tmp,
        precheck=False,
        counts=(unit, scenarios, test_files, pr_cases),
    )
    assert rc == 0
    for rel in FILES:
        after = (tmp / rel).read_bytes()
        strip_nums = lambda b: re.sub(rb"\d+", b"#", b)
        assert strip_nums(before[rel]) == strip_nums(after), rel

    # Idempotent re-sweep on clean docs: byte-for-byte identical.
    clean = {rel: (tmp / rel).read_bytes() for rel in FILES}
    assert sweep_docs.sweep(
        root=tmp,
        precheck=False,
        counts=(unit, scenarios, test_files, pr_cases),
    ) == 0
    for rel in FILES:
        assert (tmp / rel).read_bytes() == clean[rel], rel
