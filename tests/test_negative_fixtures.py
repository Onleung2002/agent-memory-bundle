"""K2 negative fixtures — must-fail contract cases over the starter kit.

Loads tests/negative_fixtures/cases.json and asserts that each invalid input
is refused for its declared ``expected_rejection_reason``.

Layer distinction (PROTOCOL.md section 6): a negative fixture's expected
rejection is the CONTRACT expectation — this suite is GREEN only when the
bad input is refused. That is orthogonal to ``EXPECTED_FAILURES.json``,
which declares an implementation's known-failing scenarios under the
bidirectional baseline check. A negative fixture must never be declared in
a baseline to excuse a regression.

Blind-written against starter_kit/reference_store.py + kit runners only;
zero implementation-package imports. Every fixture carries a K1-style
``level``: ``core`` cases run on the SPEC 3a surface (or the kit runners);
``harness`` cases reference L1-L4 behavior outside the stdlib demo's scope.
"""

import copy
import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CORPUS_PATH = REPO_ROOT / "tests" / "negative_fixtures" / "cases.json"
REFERENCE_STORE_PATH = REPO_ROOT / "starter_kit" / "reference_store.py"
SELFCHECK_PATH = REPO_ROOT / "starter_kit" / "run_selfcheck.py"
RUNNER_PATH = REPO_ROOT / "tools" / "run_scenarios.py"

CORE_TARGETS = {"load", "import_bundle", "make_record", "verify_receipt_digest",
                "run_selfcheck", "run_scenarios"}


def _load_refstore():
    spec = importlib.util.spec_from_file_location("k2_reference_store", REFERENCE_STORE_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _cases(category=None):
    corpus = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    cases = corpus["cases"]
    return [c for c in cases if category is None or c["category"] == category]


def _expect_error(fn, expected_name):
    try:
        fn()
    except Exception as err:  # noqa: BLE001
        assert type(err).__name__ == expected_name, (
            f"expected {expected_name}, got {type(err).__name__}: {err}"
        )
        return err
    raise AssertionError(f"expected {expected_name}, no exception raised")


def test_neg_corpus_shape_levels_and_baseline_layering():
    corpus = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    assert "CONTRACT expectation" in corpus["baseline_distinction"]
    cases = corpus["cases"]
    assert len(cases) >= 10
    ids = [c["id"] for c in cases]
    assert len(ids) == len(set(ids)), "duplicate fixture ids"
    for case in cases:
        assert case["level"] in ("core", "harness"), case["id"]
        assert case["expected_rejection_reason"].strip(), case["id"]
        assert case["expect"], case["id"]
        if case["level"] == "core":
            assert case["target"] in CORE_TARGETS, case["id"]


def test_neg_tampered_record_digest_dropped_and_reported():
    rs = _load_refstore()
    cases = [c for c in _cases("tampered_digest") if c["target"] == "load"]
    assert len(cases) == 2
    for case in cases:
        result = rs.load(case["input"]["bundles"])
        ids = [r["id"] for r in result.records]
        assert ids == case["expect"]["record_ids"], case["id"]
        assert result.dropped_ids == case["expect"]["dropped_ids"], case["id"]
        # Recompute the loaded survivor's digest to confirm integrity held.
        for record in result.records:
            assert rs.canonical_sha256(record["body"]) == record["integrity"]["digest"]


def test_neg_tampered_receipt_digest_rejected():
    rs = _load_refstore()
    case = next(c for c in _cases("tampered_digest") if c["target"] == "verify_receipt_digest")
    envelope = rs.demo_state()["receipt"]
    assert rs.verify_receipt_digest(envelope) is True
    tampered = copy.deepcopy(envelope)
    reason = tampered["receipt"]["reason"]
    tampered["receipt"]["reason"] = ("!" if not reason.endswith("!") else "?") + reason[1:]
    assert rs.verify_receipt_digest(tampered) is case["expect"]["verified"], case["id"]


def test_neg_tombstone_write_boundary_rejects_resurrection():
    rs = _load_refstore()
    for case in _cases("tombstone_write_boundary"):
        if case["target"] == "import_bundle":
            err = _expect_error(
                lambda: rs.import_bundle(case["input"]["store"], case["input"]["bundle"]),
                case["expect"]["error"],
            )
            assert case["expect"]["names_id"] in str(err), case["id"]
        else:
            _expect_error(lambda: rs.load(case["input"]["bundles"]), case["expect"]["error"])


def test_neg_tombstone_absent_and_duplicate_target_control():
    # f12 control: unknown-target and duplicate-target tombstones are ACCEPTED
    # and unioned (DEL-02/DEL-04/DEL-06) — rejecting them would break SPEC 1.2.
    rs = _load_refstore()
    t1 = rs.make_tombstone("ghost", "2026-01-01T00:00:00Z", "first", ["chunk:0"])
    t2 = rs.make_tombstone("GHOST", "2026-01-02T00:00:00Z", "second", ["emb:0"])
    bundle = rs.make_manifest("control-bundle", tombstones=[t1, t2])
    merged = rs.import_bundle({"records": [], "tombstones": []}, bundle)
    assert merged["records"] == []
    assert len(merged["tombstones"]) == 1
    assert merged["tombstones"][0]["reason"] == "second"
    assert merged["tombstones"][0]["derived_artifacts"] == ["chunk:0", "emb:0"]


def test_neg_baseline_unknown_id_fail_closed():
    # Reuses K1's run_selfcheck.py pin; no new baseline mechanism.
    for case in _cases("baseline_unknown_id"):
        with tempfile.TemporaryDirectory() as tmp:
            baseline = Path(tmp) / "EXPECTED_FAILURES.json"
            baseline.write_text(json.dumps({
                "implementation": "k2-negative-fixture",
                "expected_failures": [
                    {"scenario": sid, "reason": "deliberately unknown id", "date": "2026-12-13"}
                    for sid in case["input"]["baseline_ids"]
                ],
            }), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(SELFCHECK_PATH),
                 "--adapter", str(REFERENCE_STORE_PATH),
                 "--expected-failures", str(baseline)],
                capture_output=True, text=True, cwd=REPO_ROOT,
            )
            assert proc.returncode == case["expect"]["returncode"], proc.stdout + proc.stderr
            for needle in case["expect"]["stdout_contains"]:
                assert needle in proc.stdout, f"{case['id']}: missing {needle!r} in {proc.stdout}"


def test_neg_unknown_op_fail_closed():
    # Reuses K1's run_scenarios.py unknown-op pin with the stdlib shape adapter.
    for case in _cases("unknown_op"):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "neg-op.yaml").write_text(
                json.dumps(case["input"]["scenario"]), encoding="utf-8"
            )
            proc = subprocess.run(
                [sys.executable, str(RUNNER_PATH), "--tier", "core",
                 "--adapter", str(REFERENCE_STORE_PATH), "--scenarios-dir", tmp],
                capture_output=True, text=True, cwd=REPO_ROOT,
            )
            assert proc.returncode == case["expect"]["returncode"], proc.stdout + proc.stderr
            for needle in case["expect"]["stderr_contains"]:
                assert needle in proc.stderr, f"{case['id']}: missing {needle!r} in {proc.stderr}"


def test_neg_missing_required_fields_rejected():
    rs = _load_refstore()
    cases = [c for c in _cases("missing_required_field") if c["target"] == "load"]
    cases += [c for c in _cases("tombstone_write_boundary") if c["expect"]["error"] == "LoadValidationError"]
    assert len(cases) == 3
    for case in cases:
        _expect_error(lambda: rs.load(case["input"]["bundles"]), case["expect"]["error"])
    for case in _cases("missing_required_field"):
        if case["target"] == "import_bundle":
            _expect_error(
                lambda: rs.import_bundle(case["input"]["store"], case["input"]["bundle"]),
                case["expect"]["error"],
            )


def test_neg_consent_invariant_and_harness_auth_reference():
    rs = _load_refstore()
    for case in _cases("consent_authorization"):
        if case["target"] == "make_record":
            inp = case["input"]
            _expect_error(
                lambda: rs.make_record(
                    inp["record_id"], inp["body"],
                    sensitivity=inp["sensitivity"], exportable=inp["exportable"],
                ),
                case["expect"]["error"],
            )
        elif case["target"] == "scenario_reference":
            # Harness-tier contract reference: PRP-04 pins fail-closed auth.
            scenario = json.loads((REPO_ROOT / case["input"]["scenario_path"]).read_text(encoding="utf-8"))
            assert scenario["level"] == "harness"
            assert scenario["expect"]["error"] == case["expect"]["error"]
        else:
            raise AssertionError(f"unexpected target {case['target']}")
