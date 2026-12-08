#!/usr/bin/env python3
"""MBCP starter kit self-check runner — core tier, single command.

Runs the kit's pinned core-tier scenario snapshot against an
implementation's SPEC 3a entry-contract callables and prints a
PASS/FAIL report plus a JSON report (--report).

HONESTY (RFC R1 Q6, binding): a starter kit self-check is a
SELF-DECLARATION tool, not a conformance proof. Recognized status
requires a full suite run record plus a registry Evidence Pack. The
kit and the MBCP main implementation are same-project artifacts, so a
green run here is not independence evidence.

Usage:
    python3 starter_kit/run_selfcheck.py                 # shape-demo adapter
    python3 starter_kit/run_selfcheck.py --adapter my_adapter.py
    python3 starter_kit/run_selfcheck.py --adapter mypkg.adapter \
        --expected-failures EXPECTED_FAILURES.json --report report.json

--adapter names a Python module (dotted name or .py file path) exposing
the four SPEC 3a callables (PROTOCOL.md §2). Without --adapter the
bundled shape-demo adapter runs — it is NOT a reference implementation
and most scenarios fail against it; that failure is honest, not a kit
defect.

Expected-failures baseline (SPEC 3 R1, PROTOCOL.md §6): checked in both
directions — undeclared failure = fail, declared-but-passing = fail
(stale), baseline id not in the suite = fail.

Exit codes: 0 = self-check ok (possibly with declared known-failures);
1 = self-check failed; 2 = contract/usage error (adapter surface,
snapshot integrity, baseline shape).
"""

import argparse
import hashlib
import importlib
import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

KIT_ROOT = Path(__file__).resolve().parent
SCENARIO_DIR = KIT_ROOT / "scenarios"
MANIFEST_PATH = KIT_ROOT / "KIT_MANIFEST.json"
DEFAULT_BASELINE = KIT_ROOT / "EXPECTED_FAILURES.json"
DEMO_ADAPTER = KIT_ROOT / "adapter_demo.py"

CORE_API = ("load", "import_bundle", "canonical_bytes", "canonical_sha256")
KIT_VERSION = "0.1.0"
SELF_CHECK_LABEL = "self-check (with declared known-failures)"
HONESTY_NOTE = (
    "starter kit self-check is a self-declaration tool, not a conformance "
    "proof; recognized status requires a full suite run record plus a "
    "registry Evidence Pack"
)
BADGE_SCOPE_NOTE = (
    "badge-eligibility assessed on the core subset only; a P2 (badge-level) "
    "claim additionally requires the full-suite P2 subset with zero declared "
    "known-failures (SPEC 3)"
)


class ContractError(Exception):
    """Usage/contract failure (exit 2), not a scenario failure."""


# ---------------------------------------------------------------- adapter


def _import_adapter(spec):
    if spec.endswith(".py") or "/" in spec or "\\" in spec:
        path = Path(spec)
        if not path.is_file():
            raise ContractError(f"adapter file not found: {spec}")
        mod_spec = importlib.util.spec_from_file_location("kit_adapter", path)
        module = importlib.util.module_from_spec(mod_spec)
        sys.modules[mod_spec.name] = module
        mod_spec.loader.exec_module(module)
        return module
    return importlib.import_module(spec)


def _load_adapter(spec):
    module = _import_adapter(spec)
    missing = [n for n in CORE_API if not callable(getattr(module, n, None))]
    if missing:
        raise ContractError(
            f"adapter {spec!r} does not expose the SPEC 3a callables: "
            + ", ".join(missing)
        )
    return SimpleNamespace(**{n: getattr(module, n) for n in CORE_API})


# ------------------------------------------------------- snapshot + pins


def _sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _combined_digest(files):
    lines = "\n".join(f"{name}:{digest}" for name, digest in sorted(files.items()))
    return _sha256_bytes(lines.encode("utf-8"))


def _verify_snapshot(manifest):
    """Recompute the scenario snapshot digests; mismatch = tamper/rot."""
    files = {}
    for path in sorted(SCENARIO_DIR.glob("*.yaml")):
        files[path.name] = _sha256_bytes(path.read_bytes())
    snapshot = manifest.get("scenario_snapshot", {})
    recorded = snapshot.get("files", {})
    if files != recorded:
        raise ContractError(
            "scenario snapshot drift: starter_kit/scenarios/ does not match "
            "KIT_MANIFEST.json (recompute with build_manifest.py or restore "
            "the pinned snapshot)"
        )
    if _combined_digest(files) != snapshot.get("combined_digest"):
        raise ContractError(
            "scenario snapshot combined digest mismatch against "
            "KIT_MANIFEST.json"
        )
    return files


def _load_scenarios(manifest):
    scenarios = []
    want_version = manifest.get("spec_version") if manifest else None
    for path in sorted(SCENARIO_DIR.glob("*.yaml")):
        scenario = json.loads(path.read_text(encoding="utf-8"))
        if scenario.get("level") != "core":
            raise ContractError(
                f"{path.name}: kit snapshot carries a non-core scenario "
                f"(level {scenario.get('level')!r})"
            )
        op = scenario.get("op", "load")
        if op not in ("load", "import"):
            raise ContractError(
                f"{path.name}: op {op!r} is not runnable on the core tier"
            )
        if want_version is not None and scenario.get("spec_version") != want_version:
            raise ContractError(
                f"{path.name}: spec_version {scenario.get('spec_version')!r} "
                f"!= manifest spec_version {want_version!r}"
            )
        scenarios.append((scenario, path))
    if not scenarios:
        raise ContractError(f"no scenarios found in {SCENARIO_DIR}")
    return scenarios


# ------------------------------------------------------------ checkers
# Compare semantics per SPEC 3: only the keys named in expect are
# compared; record_ids exact ordered; bodies per id; digests_valid =
# every output digest matches its body; digests = per-id exact;
# dropped_ids exact; truncated exact ordered; tombstones only on the
# declared compare keys.


def _check_load(api, scenario, expect):
    failures = []
    try:
        result = api.load(scenario["input"]["bundles"])
    except Exception as err:  # noqa: BLE001
        if expect.get("error") == type(err).__name__:
            return []
        return [f"unexpected {type(err).__name__}: {err}"]
    if expect.get("error"):
        return [f"expected error {expect['error']}, none raised"]

    records = getattr(result, "records", None)
    dropped = getattr(result, "dropped_ids", None)
    if records is None or dropped is None:
        return ["load() did not return a LoadResult with records/dropped_ids"]

    ids = [r["id"] for r in records]
    if "record_ids" in expect and ids != expect["record_ids"]:
        failures.append(f"record_ids: want {expect['record_ids']}, got {ids}")

    if "dropped_ids" in expect and dropped != expect["dropped_ids"]:
        failures.append(f"dropped_ids: want {expect['dropped_ids']}, got {dropped}")

    by_id = {r["id"]: r for r in records}
    for rid, body in expect.get("bodies", {}).items():
        got = by_id.get(rid, {}).get("body")
        if got != body:
            failures.append(f"body[{rid}]: want {body!r}, got {got!r}")

    if expect.get("digests_valid"):
        for r in records:
            digest = hashlib.sha256(api.canonical_bytes(r["body"])).hexdigest()
            if digest != r["integrity"]["digest"]:
                failures.append(f"{r['id']}: digest does not match body")

    for rid, want_hex in expect.get("digests", {}).items():
        got_hex = by_id.get(rid, {}).get("integrity", {}).get("digest")
        if got_hex != want_hex:
            failures.append(f"digest[{rid}]: want {want_hex}, got {got_hex}")

    if "truncated" in expect:
        marked = [
            r["id"] for r in records if r["integrity"].get("truncated", False)
        ]
        if marked != expect["truncated"]:
            failures.append(
                f"truncated: want {expect['truncated']}, got {marked}"
            )
    return failures


def _check_import(api, scenario, expect):
    failures = []
    try:
        merged = api.import_bundle(
            scenario["input"]["store"], scenario["input"]["bundle"]
        )
    except Exception as err:  # noqa: BLE001
        if expect.get("error") == type(err).__name__:
            return []
        return [f"unexpected {type(err).__name__}: {err}"]
    if expect.get("error"):
        return [f"expected error {expect['error']}, none raised"]

    if "record_ids" in expect:
        ids = [r["id"] for r in merged["records"]]
        if ids != expect["record_ids"]:
            failures.append(f"record_ids: want {expect['record_ids']}, got {ids}")

    if "tombstones" in expect:
        compare = expect.get("compare")
        if not compare:
            failures.append(
                "tombstones: scenario must declare an explicit compare key list"
            )
        else:

            def _project(t, side):
                proj = {}
                for k in compare:
                    if k not in t:
                        failures.append(
                            f"tombstones: {side} tombstone missing "
                            f"compare key {k!r}"
                        )
                        continue
                    proj[k] = t[k]
                if "derived_artifacts" in proj:
                    proj["derived_artifacts"] = sorted(proj["derived_artifacts"])
                return proj

            got = [_project(t, "got") for t in merged["tombstones"]]
            want = [_project(e, "expected") for e in expect["tombstones"]]
            if got != want:
                failures.append(f"tombstones: want {want}, got {got}")
    return failures


# ------------------------------------------------------------- baseline


def _load_baseline(path):
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as err:
        raise ContractError(f"baseline file {path} is not valid JSON: {err}")
    entries = data.get("expected_failures")
    if not isinstance(entries, list):
        raise ContractError(
            f"baseline file {path} must carry an expected_failures list"
        )
    for entry in entries:
        if not isinstance(entry, dict) or not all(
            isinstance(entry.get(k), str) for k in ("scenario", "reason", "date")
        ):
            raise ContractError(
                f"baseline entry {entry!r} must carry string scenario/reason/date"
            )
    return entries


# ----------------------------------------------------------------- main


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="MBCP starter kit self-check (core tier; "
        "self-declaration, not a conformance proof)"
    )
    parser.add_argument(
        "--adapter",
        default=str(DEMO_ADAPTER),
        help="implementation adapter: dotted module name or .py path "
        "(default: the bundled shape-demo adapter)",
    )
    parser.add_argument(
        "--expected-failures",
        default=str(DEFAULT_BASELINE),
        help="expected-failures baseline JSON (default: the kit template)",
    )
    parser.add_argument("--report", default=None, help="write a JSON report here")
    args = parser.parse_args(argv)

    manifest = None
    if MANIFEST_PATH.exists():
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        if manifest.get("kit_version") != KIT_VERSION:
            print(
                f"error: KIT_MANIFEST.json kit_version "
                f"{manifest.get('kit_version')!r} != runner {KIT_VERSION!r}",
                file=sys.stderr,
            )
            return 2

    try:
        if manifest is not None:
            _verify_snapshot(manifest)
        scenarios = _load_scenarios(manifest)
        api = _load_adapter(args.adapter)
        baseline = _load_baseline(Path(args.expected_failures))
    except ContractError as err:
        print(f"error: {err}", file=sys.stderr)
        return 2

    using_demo = Path(args.adapter).resolve() == DEMO_ADAPTER.resolve()
    if using_demo:
        print(
            "note: running the bundled shape-demo adapter (not a reference "
            "implementation); failures against it are expected"
        )

    suite_ids = {scenario["id"] for scenario, _ in scenarios}
    declared = {entry["scenario"]: entry for entry in baseline}
    baseline_problems = []
    for sid in declared:
        if sid not in suite_ids:
            baseline_problems.append(
                f"baseline entry names unknown scenario id {sid!r}"
            )

    results = []
    passed = failed = declared_failed = 0
    for scenario, path in scenarios:
        sid = scenario["id"]
        op = scenario.get("op", "load")
        checker = _check_import if op == "import" else _check_load
        failures = checker(api, scenario, scenario.get("expect", {}))
        if failures and sid in declared:
            status = "declared-known-failure"
            declared_failed += 1
        elif failures:
            status = "fail"
            failed += 1
        elif sid in declared:
            status = "stale-declaration"
            baseline_problems.append(
                f"baseline declares {sid!r} but the scenario passed "
                "(stale baseline entry)"
            )
        else:
            status = "pass"
            passed += 1
        results.append(
            {
                "id": sid,
                "file": path.name,
                "status": status,
                "failures": failures,
            }
        )
        label = {"pass": "PASS", "fail": "FAIL"}.get(status, "DECLARED")
        print(f"{label} {sid} ({path.name})")
        for line in failures:
            print(f"  - {line}")

    ok = failed == 0 and not baseline_problems
    eligible = ok and declared_failed == 0
    badge_reason = (
        "zero failures and zero declared known-failures in this run; "
        + BADGE_SCOPE_NOTE
        if eligible
        else "declared known-failures or failures present; " + BADGE_SCOPE_NOTE
    )

    print()
    print(
        f"{SELF_CHECK_LABEL}: {passed} passed, {declared_failed} declared "
        f"known-failures, {failed} failed ({len(scenarios)} scenarios)"
    )
    for problem in baseline_problems:
        print(f"BASELINE-PROBLEM {problem}")
    print(f"badge-eligible: {'yes' if eligible else 'no'} — {badge_reason}")
    print(f"honesty: {HONESTY_NOTE}")

    if args.report:
        report = {
            "tool": "mbcp-starter-kit-selfcheck",
            "kit_version": KIT_VERSION,
            "adapter": args.adapter,
            "tier": "core",
            "scenarios_total": len(scenarios),
            "results": results,
            "self_check_with_declared_known_failures": {
                "label": SELF_CHECK_LABEL,
                "passed": passed,
                "declared_known_failures": declared_failed,
                "failed": failed,
                "ok": ok,
            },
            "badge_eligible": {"eligible": eligible, "reason": badge_reason},
            "baseline_problems": baseline_problems,
            "honesty": HONESTY_NOTE,
        }
        Path(args.report).write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
