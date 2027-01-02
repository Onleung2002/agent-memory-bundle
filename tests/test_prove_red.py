"""SC-PR-01/02/03/04/05: prove_red.py is itself exercised, not assumed.

Five checks, all real runs (no mocking of the tool under test):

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
    # Declared field pair (on-list promise 2027-01-02, Re: Use-case
    # catalogue working draft 2): every case emits a per-case receipt
    # line rule_removed=<name> case_must_go_red=<specs> — the
    # rule->case binding must match the CASES table exactly (pin the
    # change; a receipt that names rules it does not remove, or cases
    # that would not go red, is a false receipt).
    emitted = {}
    for line in proc.stdout.splitlines():
        m2 = re.fullmatch(
            r"rule_removed=(\S+) case_must_go_red=(\S.*)", line.strip()
        )
        if m2:
            emitted[m2.group(1)] = m2.group(2)
    assert set(emitted) == {c["name"] for c in tool.CASES}, (
        "per-case receipt field pair missing or extra cases: "
        f"{sorted(set(emitted) ^ {c['name'] for c in tool.CASES})}"
    )
    for c in tool.CASES:
        expected = ",".join(c.get("specs", []))
        assert emitted[c["name"]] == expected, (
            f"{c['name']}: case_must_go_red {emitted[c['name']]!r} "
            f"!= CASES table {expected!r}"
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


_SMALL_ORDER_OLD = "    if _scalarmult(P, 8) == [0, 1]:\n"
_SMALL_ORDER_NEW = "    if False and _scalarmult(P, 8) == [0, 1]:\n"
_MAL_OLD = "    if S >= _l:\n"
_SMALL_ORDER_SPEC = (
    "tests/test_ed25519_hardening.py"
    "::test_decode_point_rejects_all_small_order_and_identity_encodings"
)


def _pycache_dir(worktree):
    return worktree / "mbcp" / "__pycache__"


def _seed_stale_pyc(worktree):
    """Recreate the CI 2026-12-19 poison: a .pyc compiled from a DIFFERENT
    same-size mutation of mbcp/_ed25519.py, with its (mtime, size) header
    doctored to match a source state it was never compiled from.

    Sequence inside the worktree:
    1. apply the malleability mutation (same +10-byte size delta), compile
       it to __pycache__ exactly like the unit-test/probe step would;
    2. restore the source (git restore — mtime becomes restore time);
    3. apply the small-order mutation (again +10 bytes, same total size);
    4. doctor the pyc header to the CURRENT source stat — the stale pyc
       now claims to be a valid cache of the small-order-mutated source
       while its bytecode still contains the intact small-order check.
    Returns the worktree source path. Caller must restore + clean up.
    """
    import py_compile
    import struct

    target = worktree / "mbcp" / "_ed25519.py"
    original = target.read_text(encoding="utf-8")
    mal_mutated = original.replace(
        _MAL_OLD,
        "    if False and " + _MAL_OLD.strip()[3:] + "\n",
        1,
    )
    so_mutated = original.replace(_SMALL_ORDER_OLD, _SMALL_ORDER_NEW, 1)
    assert len(mal_mutated) == len(so_mutated), "size-delta premise moved"
    target.write_text(mal_mutated, encoding="utf-8")
    py_compile.compile(str(target))
    target.write_text(so_mutated, encoding="utf-8")
    stat = target.stat()
    pycs = list(_pycache_dir(worktree).glob("_ed25519.*.pyc"))
    assert len(pycs) == 1, f"expected one pyc, got {pycs}"
    blob = bytearray(pycs[0].read_bytes())
    struct.pack_into("<II", blob, 8, int(stat.st_mtime), stat.st_size)
    pycs[0].write_bytes(bytes(blob))
    return target


def test_sc_pr_05_stale_bytecode_cannot_mask_mutation():
    """CI 2026-12-19 (run 50453736875) root cause, pinned.

    A stale .pyc whose (mtime, size) header coincidentally matches the
    mutated source (two same-size mutations of one file inside the same
    clock second) made a fresh interpreter execute PRE-mutation bytecode:
    the small-order-check mutation ran against a module that still had
    the check, and prove_red reported STAYED GREEN on a hardening pin.

    This test pins, inside a detached worktree, all three legs — real
    subprocess runs, no mocking:

    a. the channel: with the poisoned pyc present, `prove_red --run` on
       the small-order spec PASSES while the source is mutated (that is
       the exact CI failure mode, reproducible at will);
    b. the closure at interpreter level: deleting the pyc makes the same
       spec FAIL (the mutation is caught) — same tree, same source;
    c. the tool path: on a clean tree, `prove_red --only` with the poison
       re-seeded and PYTHONDONTWRITEBYTECODE stripped from the
       environment still reports RED, and the run purges the poisoned
       pyc (the tool's bytecode isolation actually fires).

    Leg (a)'s header match is exact by construction (doctored against the
    live stat after patching); leg (c)'s seeded header need not match —
    (a)+(b) carry the mechanism, (c) pins the tool's defence path.
    """
    import os

    tmp = Path(tempfile.mkdtemp(prefix="prove-red-stale-pyc-"))
    wt = tmp / "wt"
    try:
        _git("worktree", "add", "-q", "--detach", str(wt), "HEAD")
        stripped_env = {
            k: v
            for k, v in os.environ.items()
            if k.upper() != "PYTHONDONTWRITEBYTECODE"
        }

        # --- (a) the channel: stale pyc masks the mutation ---
        target = _seed_stale_pyc(wt)
        proc = subprocess.run(
            [sys.executable, str(wt / "tools" / "prove_red.py"), "--run",
             _SMALL_ORDER_SPEC],
            cwd=wt, capture_output=True, text=True,
            env=stripped_env, timeout=300,
        )
        assert proc.returncode == 0, (
            "expected the CI failure mode (stale pyc masks the mutation: "
            "spec PASSES under mutated source)\n"
            + proc.stdout[-1500:] + proc.stderr[-800:]
        )
        assert "PASS" in proc.stdout

        # --- (b) closure at interpreter level: purge -> mutation caught ---
        for pyc in _pycache_dir(wt).glob("_ed25519.*.pyc"):
            pyc.unlink()
        proc = subprocess.run(
            [sys.executable, str(wt / "tools" / "prove_red.py"), "--run",
             _SMALL_ORDER_SPEC],
            cwd=wt, capture_output=True, text=True,
            env=stripped_env, timeout=300,
        )
        assert proc.returncode == 1, (
            "without the stale pyc the mutated source must be recompiled "
            "and the spec must FAIL\n" + proc.stdout[-1500:]
        )
        assert "FAIL" in proc.stdout

        # --- (c) the tool path: clean tree, poison re-seeded, RED + purge ---
        _git("restore", "--", "mbcp/_ed25519.py", cwd=wt)
        assert not subprocess.run(
            ["git", "status", "--porcelain"], cwd=wt,
            capture_output=True, text=True,
        ).stdout.strip(), "worktree must be clean before prove mode"
        _seed_stale_pyc(wt)
        # restore the source again: the seeder leaves it mutated; prove_red
        # requires a clean tree and applies its own mutation
        _git("restore", "--", "mbcp/_ed25519.py", cwd=wt)
        poisoned = sorted(_pycache_dir(wt).glob("_ed25519.*.pyc"))
        assert len(poisoned) == 1, "poison pyc must be present for leg (c)"
        proc = subprocess.run(
            [sys.executable, str(wt / "tools" / "prove_red.py"), "--only",
             "ed25519-decode-small-order-check-off"],
            cwd=wt, capture_output=True, text=True,
            env=stripped_env, timeout=600,
        )
        assert proc.returncode == 0, (
            "prove_red must report RED under the poisoned-cache scenario\n"
            + proc.stdout[-2500:] + proc.stderr[-1000:]
        )
        assert "RED ed25519-decode-small-order-check-off" in proc.stdout
        assert "STAYED GREEN" not in proc.stdout
        assert not any(_pycache_dir(wt).glob("_ed25519.*.pyc")), (
            "the run must purge the poisoned pyc for the patched file"
        )
        last = proc.stdout.strip().splitlines()[-1]
        assert RECEIPT_RE.fullmatch(last), f"no receipt: {last!r}"
    finally:
        subprocess.run(
            ["git", "worktree", "remove", "--force", str(wt)],
            cwd=REPO_ROOT, capture_output=True,
        )
        shutil.rmtree(tmp, ignore_errors=True)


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
