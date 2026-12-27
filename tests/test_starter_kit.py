"""SC-KIT-10..: starter kit K1 — tier split, self-check runner, manifest.

Acceptance pins for the A-42 disposition (ii) runner split and the K1
kit deliverables:

- the core tier runs against an implementation exposing ONLY the four
  SPEC 3a callables (the pre-split runner died at import time on such
  an implementation — ext-sim finding f01 / blocker (a));
- tier selection and the reference implementation stay green;
- the kit self-check runner implements the SPEC 3 R1 expected-failures
  baseline with both-direction checking;
- KIT_MANIFEST.json values are recomputed from the tree (git-derived,
  never hand-filled) and the scenario snapshot matches the repo's
  core-tier scenarios byte for byte.
"""

import functools
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
RUNNER = REPO_ROOT / "tools" / "run_scenarios.py"
STUB = REPO_ROOT / "tests" / "fixtures" / "starter_kit_stub" / "stub_adapter.py"
KIT = REPO_ROOT / "starter_kit"
SELFCHECK = KIT / "run_selfcheck.py"
MANIFEST_PATH = KIT / "KIT_MANIFEST.json"
SNAPSHOT_DIR = KIT / "scenarios"
REPO_SCENARIO_DIR = REPO_ROOT / "tests" / "scenarios"

# R3-b2 re-pin (declared): LOAD-13/14/15/16 joined the core tier, so the
# repo-side core count moves 23 -> 27. The kit self-check runs the KIT
# SNAPSHOT (starter_kit/scenarios/, 23 files) — that snapshot is out of
# scope for this round (kit convergence is R3-c), so the self-check pins
# keep their own SNAPSHOT_COUNT and test_sc_kit_31 (repo-core vs snapshot
# set equality) is EXPECTED RED until the snapshot regen — see the R3-b2
# worker report.
# R3-b3 re-pin (declared): the five R3-b3 harness scenarios
# (RET-01/02/03, EPR-01/02) joined the harness tier, so the repo-side
# harness count moves 7 -> 12. Core is untouched (27) and the kit
# snapshot is untouched (R3-c scope) — sc_kit_31 stays green.
# R3-c re-pin (declared): the A-44 fixture PRP-05 (reversed re-signed
# pack queue order applies identically) joined the harness tier, so the
# repo-side harness count moves 12 -> 13. Core untouched (27); the kit
# snapshot stays 27 because PRP-05 is harness tier (f21).
CORE_COUNT = 27
HARNESS_COUNT = 13
SNAPSHOT_COUNT = 27


def _run(cmd, env=None):
    full_env = dict(os.environ)
    if env:
        full_env.update(env)
    return subprocess.run(
        cmd, capture_output=True, text=True, cwd=REPO_ROOT, env=full_env
    )


def _summary(stdout):
    line = stdout.strip().splitlines()[-1]
    # "N passed, M failed[, K skipped] (T scenarios)"
    parts = line.split("(")
    counts = parts[0]
    total = int(parts[1].split(" ")[0])
    numbers = [int(tok) for tok in counts.replace(",", " ").split() if tok.isdigit()]
    return numbers, total, line


# ----------------------------------------------------------- tier split


def _make_sandbox(tmp):
    """An ext-sim-style sandbox: the runner plus an implementation
    package that exposes ONLY the four SPEC 3a callables (the stub as
    `mbcp.py`), with no access to the repo's real implementation."""
    root = Path(tmp)
    (root / "tools").mkdir()
    (root / "tools" / "run_scenarios.py").write_bytes(RUNNER.read_bytes())
    (root / "mbcp.py").write_bytes(STUB.read_bytes())
    return root


def test_sc_kit_10_core_tier_runs_in_sandbox_without_harness_surface():
    # the acceptance test for the runner split, reproducing the ext-sim
    # sandbox: the only implementation importable is a module exposing
    # exactly the four SPEC 3a callables. The pre-split runner died at
    # import time here (ImportError, 0/30 — finding f01 / blocker (a)).
    with tempfile.TemporaryDirectory() as tmp:
        root = _make_sandbox(tmp)
        proc = subprocess.run(
            [
                sys.executable,
                str(root / "tools" / "run_scenarios.py"),
                "--tier",
                "core",
                "--scenarios-dir",
                str(REPO_SCENARIO_DIR),
            ],
            capture_output=True,
            text=True,
            cwd=root,
        )
        output = proc.stdout + proc.stderr
        assert proc.returncode in (0, 1), (
            f"core tier did not run to completion in the sandbox "
            f"(exit {proc.returncode}):\n{output}"
        )
        assert "Traceback" not in output, output
        assert "ImportError" not in output, output
        assert "ModuleNotFoundError" not in output, output
        numbers, total, line = _summary(proc.stdout)
        assert total == CORE_COUNT, line
        assert numbers[0] + numbers[1] == CORE_COUNT, line
        verdicts = [
            l
            for l in proc.stdout.splitlines()
            if l.startswith(("PASS ", "FAIL "))
        ]
        assert len(verdicts) == CORE_COUNT
        for harness_id in ("DEL-07", "DEL-08", "DEL-10", "PRP-01"):
            assert harness_id not in proc.stdout


def test_sc_kit_10b_sandbox_default_run_skips_harness_honestly():
    # same sandbox, default tier: core scenarios run, harness scenarios
    # are reported as skipped (optional tier, surface absent) — never an
    # import-time death, and never silent.
    with tempfile.TemporaryDirectory() as tmp:
        root = _make_sandbox(tmp)
        proc = subprocess.run(
            [
                sys.executable,
                str(root / "tools" / "run_scenarios.py"),
                "--scenarios-dir",
                str(REPO_SCENARIO_DIR),
            ],
            capture_output=True,
            text=True,
            cwd=root,
        )
        output = proc.stdout + proc.stderr
        assert "Traceback" not in output, output
        assert "ImportError" not in output, output
        skipped = [l for l in proc.stdout.splitlines() if l.startswith("SKIP ")]
        assert len(skipped) == HARNESS_COUNT, proc.stdout
        _, total, line = _summary(proc.stdout)
        assert total == CORE_COUNT + HARNESS_COUNT, line
        # explicit harness request in the sandbox is a contract error
        proc = subprocess.run(
            [
                sys.executable,
                str(root / "tools" / "run_scenarios.py"),
                "--tier",
                "harness",
                "--scenarios-dir",
                str(REPO_SCENARIO_DIR),
            ],
            capture_output=True,
            text=True,
            cwd=root,
        )
        assert proc.returncode == 2, proc.stdout + proc.stderr


def test_sc_kit_10c_core_tier_runs_against_s3a_only_stub_adapter():
    # the --adapter entry path (form (i)) against the same stub
    proc = _run(
        [sys.executable, str(RUNNER), "--tier", "core", "--adapter", str(STUB)]
    )
    output = proc.stdout + proc.stderr
    assert proc.returncode in (0, 1), (
        f"core tier did not run to completion against the stub "
        f"(exit {proc.returncode}):\n{output}"
    )
    assert "Traceback" not in output, output
    assert "ImportError" not in output, output
    numbers, total, line = _summary(proc.stdout)
    assert total == CORE_COUNT, line
    assert numbers[0] + numbers[1] == CORE_COUNT, line


def test_sc_kit_11_core_tier_reference_impl_green():
    proc = _run([sys.executable, str(RUNNER), "--tier", "core"])
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert f"{CORE_COUNT} passed, 0 failed ({CORE_COUNT} scenarios)" in proc.stdout


def test_sc_kit_12_harness_tier_reference_impl_green():
    proc = _run([sys.executable, str(RUNNER), "--tier", "harness"])
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert (
        f"{HARNESS_COUNT} passed, 0 failed ({HARNESS_COUNT} scenarios)"
        in proc.stdout
    )


def test_sc_kit_13_default_run_all_tiers_green_summary_format_stable():
    # tools/make_registry_record.py parses the "N passed, M failed"
    # summary of the default invocation — pin both the result and the
    # format.
    proc = _run([sys.executable, str(RUNNER)])
    assert proc.returncode == 0, proc.stdout + proc.stderr
    total = CORE_COUNT + HARNESS_COUNT
    assert f"{total} passed, 0 failed ({total} scenarios)" in proc.stdout
    assert "skipped" not in proc.stdout


def test_sc_kit_14_adapter_rejected_for_harness_tier():
    proc = _run(
        [sys.executable, str(RUNNER), "--tier", "harness", "--adapter", str(STUB)]
    )
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert "entry contract" in proc.stderr


def test_sc_kit_15_missing_or_mismatched_level_rejected():
    with tempfile.TemporaryDirectory() as tmp:
        good = json.loads(
            (REPO_SCENARIO_DIR / "load-01.yaml").read_text(encoding="utf-8")
        )
        no_level = dict(good)
        del no_level["level"]
        (Path(tmp) / "nolevel-01.yaml").write_text(json.dumps(no_level))
        proc = _run(
            [sys.executable, str(RUNNER), "--scenarios-dir", tmp]
        )
        assert proc.returncode == 2, proc.stdout + proc.stderr
        assert "level" in proc.stderr

        wrong_level = dict(good)
        wrong_level["level"] = "harness"  # op load is core-tier
        (Path(tmp) / "nolevel-01.yaml").write_text(json.dumps(wrong_level))
        proc = _run(
            [sys.executable, str(RUNNER), "--scenarios-dir", tmp]
        )
        assert proc.returncode == 2, proc.stdout + proc.stderr
        assert "tier" in proc.stderr

        # unknown op is a contract error too (fail-closed): the runner
        # must refuse to guess a tier for an op it does not know.
        unknown_op = dict(good)  # legal level: "core"
        unknown_op["op"] = "regen-copy"
        (Path(tmp) / "nolevel-01.yaml").write_text(json.dumps(unknown_op))
        proc = _run(
            [sys.executable, str(RUNNER), "--scenarios-dir", tmp]
        )
        assert proc.returncode == 2, proc.stdout + proc.stderr
        assert "unknown op" in proc.stderr


# ------------------------------------------------------ kit self-check


def _selfcheck(adapter, baseline=None, report=None):
    cmd = [sys.executable, str(SELFCHECK), "--adapter", str(adapter)]
    if baseline is not None:
        cmd += ["--expected-failures", str(baseline)]
    if report is not None:
        cmd += ["--report", str(report)]
    env = {"PYTHONPATH": str(REPO_ROOT)}
    return _run(cmd, env=env)


@functools.lru_cache(maxsize=1)
def _stub_failed_ids():
    with tempfile.TemporaryDirectory() as tmp:
        report_path = Path(tmp) / "report.json"
        _selfcheck(STUB, report=report_path)
        report = json.loads(report_path.read_text(encoding="utf-8"))
    return [
        r["id"] for r in report["results"] if r["status"] == "fail"
    ]


def _baseline_file(tmp, ids):
    path = Path(tmp) / "baseline.json"
    path.write_text(
        json.dumps(
            {
                "implementation": "stub",
                "expected_failures": [
                    {
                        "scenario": sid,
                        "reason": "shape stub: semantics out of scope",
                        "date": "2026-12-08",
                    }
                    for sid in ids
                ],
            }
        )
    )
    return path


def test_sc_kit_20_selfcheck_reference_adapter_green():
    with tempfile.TemporaryDirectory() as tmp:
        report_path = Path(tmp) / "report.json"
        proc = _selfcheck("mbcp", report=report_path)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert "self-check (with declared known-failures)" in proc.stdout
        assert "badge-eligible" in proc.stdout
        report = json.loads(report_path.read_text(encoding="utf-8"))
        section = report["self_check_with_declared_known_failures"]
        assert section["label"] == "self-check (with declared known-failures)"
        assert section["passed"] == SNAPSHOT_COUNT
        assert section["failed"] == 0
        assert section["ok"] is True
        assert report["badge_eligible"]["eligible"] is True
        assert report["honesty"]


def test_sc_kit_21_selfcheck_demo_adapter_fails_honestly():
    proc = _selfcheck(KIT / "adapter_demo.py")
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "shape-demo adapter" in proc.stdout
    assert f"({SNAPSHOT_COUNT} scenarios)" in proc.stdout
    # fail count derived from the snapshot size minus the scenarios the
    # shape-demo can honestly pass (LOAD-03/14/16 canonical-only legs) -
    # never hand-copied, so the pin tracks the snapshot mechanically
    # (R3-b2 close-out: snapshot sync pulled forward from R3-c, maintainer
    # approved 2026-12-23)
    import re as _re
    _m = _re.search(r"(\d+) failed", proc.stdout)
    assert _m, proc.stdout[-400:]
    _failed = int(_m.group(1))
    assert _failed == SNAPSHOT_COUNT - 3, (
        f"demo adapter failed {_failed}, expected SNAPSHOT_COUNT-3 "
        f"({SNAPSHOT_COUNT - 3}) - the shape-demo passes exactly the three "
        "canonical-only scenarios (LOAD-03/14/16)"
    )
    assert "badge-eligible: no" in proc.stdout


def test_sc_kit_22_baseline_declared_failures_green_not_badge_eligible():
    failed_ids = _stub_failed_ids()
    assert failed_ids, "stub should fail some core scenarios"
    with tempfile.TemporaryDirectory() as tmp:
        baseline = _baseline_file(tmp, failed_ids)
        report_path = Path(tmp) / "report.json"
        proc = _selfcheck(STUB, baseline=baseline, report=report_path)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert (
            f"{len(failed_ids)} declared known-failures" in proc.stdout
        ), proc.stdout
        report = json.loads(report_path.read_text(encoding="utf-8"))
        assert report["badge_eligible"]["eligible"] is False
        statuses = {r["status"] for r in report["results"]}
        assert "declared-known-failure" in statuses
        assert "fail" not in statuses


def test_sc_kit_23_baseline_undeclared_failure_fails():
    failed_ids = _stub_failed_ids()
    with tempfile.TemporaryDirectory() as tmp:
        baseline = _baseline_file(tmp, failed_ids[1:])  # drop one
        proc = _selfcheck(STUB, baseline=baseline)
        assert proc.returncode == 1, proc.stdout + proc.stderr


def test_sc_kit_24_baseline_stale_declaration_fails():
    failed_ids = _stub_failed_ids()
    with tempfile.TemporaryDirectory() as tmp:
        baseline = _baseline_file(tmp, failed_ids + ["LOAD-03"])  # passes
        proc = _selfcheck(STUB, baseline=baseline)
        assert proc.returncode == 1, proc.stdout + proc.stderr
        assert "stale baseline entry" in proc.stdout


def test_sc_kit_25_baseline_unknown_id_fails():
    failed_ids = _stub_failed_ids()
    with tempfile.TemporaryDirectory() as tmp:
        baseline = _baseline_file(tmp, failed_ids + ["NOPE-99"])
        proc = _selfcheck(STUB, baseline=baseline)
        assert proc.returncode == 1, proc.stdout + proc.stderr
        assert "unknown scenario id" in proc.stdout

        # real-case variant: an id that exists in the repo suite but at
        # harness tier is still unknown to the core-tier snapshot —
        # same code path as NOPE-99, pinned by name.
        baseline = _baseline_file(tmp, failed_ids + ["DEL-07"])
        proc = _selfcheck(STUB, baseline=baseline)
        assert proc.returncode != 0, proc.stdout + proc.stderr
        assert "BASELINE-PROBLEM" in proc.stdout
        assert "'DEL-07'" in proc.stdout


# ---------------------------------------------------- manifest + pins


def _sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def test_sc_kit_30_manifest_cross_check_recomputed_from_tree():
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    assert manifest["kit"] == "mbcp-starter-kit"
    assert manifest["kit_version"] == "0.2.0"

    # spec_commit: last commit touching SPEC.md, recomputed live
    out = subprocess.run(
        ["git", "log", "-1", "--format=%H", "--", "SPEC.md"],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    assert manifest["spec_commit"] == out.stdout.strip()

    # scenario snapshot: per-file + combined digest recomputed
    files = {}
    for path in sorted(SNAPSHOT_DIR.glob("*.yaml")):
        files[path.name] = _sha256_bytes(path.read_bytes())
    snapshot = manifest["scenario_snapshot"]
    assert snapshot["algorithm"] == "sha256"
    assert snapshot["files"] == files
    lines = "\n".join(f"{n}:{d}" for n, d in sorted(files.items()))
    assert snapshot["combined_digest"] == _sha256_bytes(lines.encode("utf-8"))

    # protocol pin
    protocol = manifest["protocol"]
    assert protocol["name"] == "mbcp-starter-kit-subprocess-json"
    assert protocol["protocol_md_sha256"] == _sha256_bytes(
        (KIT / "PROTOCOL.md").read_bytes()
    )

    # spec_version consistency across the snapshot
    assert manifest["spec_version"] == "0.1"
    for path in sorted(SNAPSHOT_DIR.glob("*.yaml")):
        scenario = json.loads(path.read_text(encoding="utf-8"))
        assert scenario["spec_version"] == manifest["spec_version"], path.name


def test_sc_kit_31_snapshot_matches_repo_core_scenarios():
    repo_core = {}
    for path in sorted(REPO_SCENARIO_DIR.glob("*.yaml")):
        scenario = json.loads(path.read_text(encoding="utf-8"))
        if scenario.get("level") == "core":
            repo_core[path.name] = path.read_bytes()
    snapshot = {p.name: p.read_bytes() for p in sorted(SNAPSHOT_DIR.glob("*.yaml"))}
    assert len(repo_core) == CORE_COUNT
    assert set(snapshot) == set(repo_core), (
        "snapshot set differs from repo core-tier set: "
        f"only-in-snapshot {sorted(set(snapshot) - set(repo_core))}, "
        f"only-in-repo {sorted(set(repo_core) - set(snapshot))}"
    )
    for name, data in snapshot.items():
        assert data == repo_core[name], f"{name}: snapshot drifted from repo"


def test_sc_kit_32_snapshot_drift_rejected_fire_check():
    # the snapshot pin must FIRE: a kit copy with one flipped scenario
    # byte must be refused as a contract error (exit 2), not run.
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "starter_kit"
        shutil.copytree(KIT, copy)
        target = copy / "scenarios" / "load-01.yaml"
        data = bytearray(target.read_bytes())
        data[-2] ^= 0x01  # flip one bit near the end, keep it valid-ish
        target.write_bytes(bytes(data))
        proc = subprocess.run(
            [sys.executable, str(copy / "run_selfcheck.py")],
            capture_output=True,
            text=True,
            cwd=tmp,
        )
        assert proc.returncode == 2, proc.stdout + proc.stderr
        assert "scenario snapshot drift" in proc.stderr
