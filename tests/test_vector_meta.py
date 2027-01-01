"""Round C (2026-12-31): declared vector metadata pins.

Every conformance vector declares five fields plus a pin revision
(for_check, rule_expected_to_fail, verdict, cause, evidence_gap,
pin_revision). cause and verdict are deliberately separate: NOT
EVALUABLE is not REFUSE. pin_revision forces re-declaration after a
spec change instead of silently inheriting a stale verdict.
"""

import copy
import json
from pathlib import Path

import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

import run_scenarios as rs  # noqa: E402

SCENARIOS = Path(__file__).resolve().parent.parent / "tests" / "scenarios"
META_FIELDS = ("for_check", "rule_expected_to_fail", "verdict", "cause", "evidence_gap", "pin_revision")


def test_all_vectors_carry_complete_meta():
    names = sorted(p.name for p in SCENARIOS.glob("*.yaml"))
    assert names, "no scenarios found"
    for p in sorted(SCENARIOS.glob("*.yaml")):
        scenario = json.loads(p.read_text(encoding="utf-8"))
        # no ContractError raised => valid
        rs._check_vector_meta(p, scenario)
        meta = scenario["meta"]
        for field in META_FIELDS:
            assert isinstance(meta[field], str) or meta[field] is None or field == "pin_revision", (
                f"{p.name}: field {field!r} has unexpected type"
            )
        assert meta["for_check"], f"{p.name}: empty for_check"
        assert meta["rule_expected_to_fail"], f"{p.name}: empty rule_expected_to_fail"
        assert meta["cause"], f"{p.name}: empty cause"


def test_not_evaluable_is_rare_and_listed():
    rare = []
    for p in sorted(SCENARIOS.glob("*.yaml")):
        scenario = json.loads(p.read_text(encoding="utf-8"))
        if scenario["meta"]["verdict"] == "not_evaluable":
            rare.append(p.name)
    # a vector without real discriminating power is the exception, not
    # the rule; if this list grows past five the suite has a honesty
    # problem, not a metadata problem
    assert len(rare) <= 5, f"too many not_evaluable vectors: {rare}"


def test_pin_revision_is_positive_on_every_vector():
    for p in sorted(SCENARIOS.glob("*.yaml")):
        scenario = json.loads(p.read_text(encoding="utf-8"))
        assert isinstance(scenario["meta"]["pin_revision"], int), p.name
        assert scenario["meta"]["pin_revision"] >= 1, p.name


def test_runner_fails_loud_without_meta():
    # Pin the RUNNER call site, not the helper: the enforcement branch
    # lives in _load_scenario (require_meta=True). Calling
    # _check_vector_meta directly would keep passing even if the
    # runner stopped invoking the check - the exact vacuous-protection
    # shape caught by R3-c probe 11 (protect the output's dependence
    # on the stimulus, not the helper's existence).
    import tempfile
    p = SCENARIOS / "load-16.yaml"
    scenario = json.loads(p.read_text(encoding="utf-8"))
    stripped = copy.deepcopy(scenario)
    del stripped["meta"]
    with tempfile.TemporaryDirectory() as tmp:
        probe = Path(tmp) / "load-16.yaml"
        probe.write_text(json.dumps(stripped), encoding="utf-8")
        try:
            rs._load_scenario(probe, require_meta=True)
        except rs.ContractError:
            pass
        else:
            raise AssertionError("runner accepted a vector without declared metadata")
        # also: malformed verdict through the same runner path
        bad = copy.deepcopy(scenario)
        bad["meta"]["verdict"] = "priority_1_maybe"
        probe.write_text(json.dumps(bad), encoding="utf-8")
        try:
            rs._load_scenario(probe, require_meta=True)
        except rs.ContractError:
            pass
        else:
            raise AssertionError("runner accepted an out-of-enum verdict")
