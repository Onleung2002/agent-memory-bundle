#!/usr/bin/env python3
"""Unit pin for the requirement-coverage gate (Registry v0.2 piece 1).

Legs:
  1. The shipped register passes the gate (clean tree).
  2. A register row citing an unknown check id must fail the gate.
  3. An S/S+ row with no check must fail the gate.
  4. An orphan vector (row dropped) must fail the gate.
  5. The silent-failure register: every position cites a real red case
     and no red case is uncited (via the gate's SF phase); 51+ rows.
  6. A missing silent-failure register must fail the gate.

Mutation probes run against a TEMP COPY of the repo tree — the working
tree is never mutated by these tests (working-tree mutation with its
own isolation is prove_red's job).
"""

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
GATE = REPO_ROOT / "tools" / "check_coverage.py"


def _run_gate(root: Path) -> subprocess.CompletedProcess:
    env = {"PYTHONDONTWRITEBYTECODE": "1", "PATH": "/usr/bin:/bin:/usr/local/bin"}
    return subprocess.run(
        [sys.executable, str(GATE), str(root)],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
    )


def _temp_repo() -> Path:
    """Materialize the gate-relevant subset of the tree in a temp dir."""
    tmp = Path(tempfile.mkdtemp(prefix="coverage_gate_pin_"))
    for rel in (
        "tools/check_coverage.py",
        "docs/conformance/requirement_register.md",
        "docs/conformance/silent_failures.md",
        "tools/prove_red.py",
    ):
        src = REPO_ROOT / rel
        dst = tmp / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(src, dst)
    (tmp / "tests").mkdir(exist_ok=True)
    shutil.copytree(REPO_ROOT / "tests" / "scenarios", tmp / "tests" / "scenarios")
    for p in sorted((REPO_ROOT / "tests").glob("test_*.py")):
        shutil.copy(p, tmp / "tests" / p.name)
    return tmp


def test_gate_bare_invocation_no_name_error():
    """Pin the no-arg invocation path (what CI actually runs)."""
    env = {"PYTHONDONTWRITEBYTECODE": "1", "PATH": "/usr/bin:/bin:/usr/local/bin"}
    proc = subprocess.run(
        [sys.executable, str(GATE)],
        capture_output=True, text=True, timeout=120, env=env,
    )
    assert proc.returncode == 0, f"bare invocation must pass:\n{proc.stdout}\n{proc.stderr}"
    assert "coverage gate: PASS" in proc.stdout


def test_gate_shipped_register_passes():
    proc = _run_gate(REPO_ROOT)
    assert proc.returncode == 0, f"gate must pass on shipped register:\n{proc.stdout}\n{proc.stderr}"
    assert "coverage gate: PASS" in proc.stdout


def test_gate_fails_on_unknown_check_id():
    repo = _temp_repo()
    try:
        reg = repo / "docs" / "conformance" / "requirement_register.md"
        text = reg.read_text(encoding="utf-8")
        old = "| REQ-001 |"
        assert old in text
        start = text.find(old)
        end = text.find("\n", start)
        line = text[start:end]
        # append a second, nonexistent check id to the checks column
        doctored = line.rstrip()[:-1].rstrip() + ", PR:no-such-case-anywhere |"
        reg.write_text(text[:start] + doctored + text[end:], encoding="utf-8")
        proc = _run_gate(repo)
        assert proc.returncode != 0
        assert "unknown prove-red case 'no-such-case" in proc.stdout
    finally:
        shutil.rmtree(repo, ignore_errors=True)


def test_gate_fails_on_unchecked_s_requirement():
    repo = _temp_repo()
    try:
        reg = repo / "docs" / "conformance" / "requirement_register.md"
        text = reg.read_text(encoding="utf-8")
        assert "| REQ-001 |" in text
        start = text.find("| REQ-001 |")
        end = text.find("\n", start)
        line = text[start:end]
        parts = line.split("|")
        parts[-2] = "  "  # empty the checks column
        reg.write_text(text[:start] + "|".join(parts) + text[end:], encoding="utf-8")
        proc = _run_gate(repo)
        assert proc.returncode != 0
        assert "no check — coverage gate fail" in proc.stdout
    finally:
        shutil.rmtree(repo, ignore_errors=True)


def test_gate_fails_on_orphan_vector():
    repo = _temp_repo()
    try:
        reg = repo / "docs" / "conformance" / "requirement_register.md"
        text = reg.read_text(encoding="utf-8")
        line = next(
            l for l in text.splitlines()
            if "SC:LOAD-01" in l and l.startswith("| REQ-")
        )
        text2 = text.replace(line + "\n", "")
        assert "SC:LOAD-01" not in text2
        reg.write_text(text2, encoding="utf-8")
        proc = _run_gate(repo)
        assert proc.returncode != 0
        assert "orphan vector" in proc.stdout
    finally:
        shutil.rmtree(repo, ignore_errors=True)


def test_every_silent_failure_position_has_red_case():
    proc = _run_gate(REPO_ROOT)
    assert proc.returncode == 0, proc.stdout
    sf = (REPO_ROOT / "docs" / "conformance" / "silent_failures.md").read_text(
        encoding="utf-8"
    )
    body = sf.split("## Provenance")[0]
    assert body.count("| SF-") >= 51, "silent-failure register must list all positions"


def test_gate_fails_on_missing_silent_failures_register():
    repo = _temp_repo()
    try:
        (repo / "docs" / "conformance" / "silent_failures.md").unlink()
        proc = _run_gate(repo)
        assert proc.returncode != 0
        assert "silent-failure register missing" in proc.stdout
    finally:
        shutil.rmtree(repo, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(0)
