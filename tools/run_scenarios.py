#!/usr/bin/env python3
"""SC-SUITE-01: versioned conformance scenarios, public API only.

Executes tests/scenarios/*.yaml against the public MBCP API — no
white-box imports — and checks the deterministic expected outcome.

Two tiers (A-42 disposition (ii) "graded entry", Isaac ruling; the
SPEC 3 R1 amendment adds the per-scenario ``level`` field):

- **core tier** — scenarios whose whole run needs only the SPEC 3a
  entry contract: the four callables ``load`` / ``import_bundle`` /
  ``canonical_bytes`` / ``canonical_sha256``. This is the tier an
  external implementation runs on day one (entry contract form (i),
  SPEC 3a); the starter kit's P0 self-check subset is drawn from it.
- **harness tier** — scenarios that exercise the L1-L4 reference
  surface: ``L1DeletionService``, ``authorize_source``,
  ``export_propagation_pack``, ``import_propagation_pack``,
  ``read_propagation_journal``, ``generate_keypair`` and
  ``mbcp.attestation.key_id_for_pubkey``. The harness tier is OPTIONAL
  for external implementations and is NOT part of the 3a entry
  contract; it validates the reference implementation's L1-L4
  behaviour (badge-level evidence runs the full suite).

Tier import surfaces are normative: the core tier must never touch the
harness surface (an implementation exposing only the four 3a callables
must be able to run every core scenario), and the harness surface is
resolved lazily so this module imports cleanly even where no ``mbcp``
package exists at all.

Every scenario file carries a top-level ``level`` field ("core" |
"harness", SPEC 3 R1 amendment). The runner refuses (exit 2) files
with a missing/unknown level, an unknown op, or an op/level mismatch
(load/import are core; supersede/regen/propagate are harness).

Scenario files are YAML 1.2 documents in JSON syntax (JSON is a subset
of YAML 1.2), so the runner stays pure-stdlib. Format:

    {
      "id": "DEL-01",
      "spec_version": "0.1",
      "level": "core",
      "title": "...",
      "op": "load" | "import",          # default "load"
      "input": {"bundles": [...]},      # load
      "input": {"store": {...}, "bundle": {...}},   # import
      "expect": {
        "error": null | "ExceptionName",
        "record_ids": [...],            # exact ordered ids (both ops)
        "bodies": {"id": "..."},        # exact body per id (load)
        "digests_valid": true,          # every digest matches its body (load)
        "digests": {"id": "hex..."},    # explicit expected digest per id (load)
        "dropped_ids": [...],           # exact LoadResult.dropped_ids (load,
                                        # SPEC 3a A-05: declared keys only,
                                        # exact compare, no implicit subset)
        "truncated": ["id"],            # ids marked integrity.truncated (load)
        "tombstones": [{...}],          # import
        "compare": ["k", ...]           # tombstone keys to compare (import,
                                        # SPEC 3 A-05: declared keys only)
      }
    }

    {
      "id": "PRP-01",
      "level": "harness",
      "title": "cross-root propagation removes a stale destination copy",
      "op": "propagate",
      "input": {
        "source_bundles": [...],   # manifests put_bundle'd into the source root
        "dest_bundles": [...],     # manifests put_bundle'd into the dest root
        "delete": [{"bundle_id": "...", "target_id": "...", "reason": "..."}],
        "export_targets": [...],   # optional target_id filter for the pack
        "tamper": "first-tombstone-reason"  # optional forgery injection
      },
      "expect": {
        "error": "PackValidationError",   # optional: import must fail this way
        "dest_record_ids": [...],  # load() of dest manifests after import
        "journal_status": "acked"  # optional: last propagation.jsonl status
      }
    }

    {
      "id": "DEL-07",
      "level": "harness",
      "title": "receipt supersession: under-report retry re-issues a chain tail",
      "op": "supersede",
      "input": {
        "bundles": [...],       # manifests put_bundle'd into a fresh root
        "delete": {"bundle_id": "...", "target_id": "...", "reason": "..."},
        "resurrect": [...]      # manifests put AFTER the delete (novel
                                # digest), then recover() grows the log
      },
      "expect": {
        "first_receipt_ok": false,      # original receipt under-report
        "tail_ok": true,                # re-issued chain tail verifies ok
        "old_receipt_ok": false,        # superseded receipt stays ok:false
        "final_receipt_count": 2        # no-growth retries add nothing
      }
    }

The supersede op builds one real service root in a temp dir with a fixed
clock, runs the supersession story delete -> resurrect -> recover ->
retry through the public API, and checks the chain semantics end to end.

The propagate op builds two real service roots in a temp dir (a pure-data
scenario cannot express two roots), runs the deletes on the source, exports
a propagation pack, imports it into the destination, then re-reads the
destination manifests and load()s them — all through the public API.

The retention op (R3-b3, SPEC 1.3.1 / §3.1) builds one real service root;
input bundles carry a manifest-level retention_window. All time is
injected via ``input.now`` (no wall-clock reads):

    {
      "id": "RET-02",
      "level": "harness",
      "title": "active hold refuses destruction",
      "op": "retention",
      "input": {
        "now": "2026-12-25T00:00:00Z",          # injected clock
        "base_time": "...",                     # optional recompute base
        "bundles": [...],                       # put_bundle'd manifests
        "delete": {"bundle_id": "...", "target_id": "...", "reason": "..."},
        "checkpoint": true                       # optional checkpoint run
      },
      "expect": {
        "error": "RetentionRejectedError",      # optional delete refusal
        "retention": {"<bundle-id>": {"evidence_grade": "recomputed",
                                      "due_date": "...",
                                      "due_date_match": true,
                                      "overdue": false}},
        "overdue": {"<bundle-id>": {"overdue_since": "...",
                                    "overdue_alerts": ["..."]}},
        "load_warnings": 1                       # load(now=) warning count
      }
    }

The ereport op (R3-b3, SPEC 1.2.10 / 1.2.11) runs the delete through the
public API (declaration blocks ride in ``input.delete``), optionally
rewrites the journal out-of-band (``"journal_rewrite": "drop_middle"``
models a rollback of a 3-line journal), then compares the P1–P7
verdicts/causes and the erasure_class section (declared keys only):

    {
      "id": "EPR-01",
      "level": "harness",
      "op": "ereport",
      "input": {"bundles": [...], "delete": {...}},
      "expect": {
        "properties": {"P1": "pass", "P5": "not-exercised", ...},
        "causes": {"P5": "l3-not-implemented", ...},
        "erasure_class": {"class": "access_withdrawal",
                          "evidence_grade": "declared"}
      }
    }

Usage:
    python3 tools/run_scenarios.py            # all scenarios, reference impl
    python3 tools/run_scenarios.py --tier core
    python3 tools/run_scenarios.py --tier harness
    python3 tools/run_scenarios.py --tier core --adapter path/to/adapter.py
    python3 tools/run_scenarios.py --scenarios-dir DIR

--adapter names a Python module (dotted name or .py file path) exposing
the four SPEC 3a callables — entry contract form (i). With --adapter,
--tier harness is rejected (the harness surface is not part of the
entry contract); --tier all runs the core subset against the adapter
and reports harness scenarios as skipped. Without --adapter the
reference ``mbcp`` package is used and every tier runs.
"""

import argparse
import hashlib
import importlib
import importlib.util
import json
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

SCENARIO_DIR = REPO_ROOT / "tests" / "scenarios"

# Normative tier import surfaces (see module docstring). The core tier
# is exactly the SPEC 3a entry contract; nothing else may be required
# to run a core scenario.
CORE_API = ("load", "import_bundle", "canonical_bytes", "canonical_sha256")
HARNESS_API = (
    "L1DeletionService",
    "authorize_source",
    "export_propagation_pack",
    "import_propagation_pack",
    "read_propagation_journal",
    "generate_keypair",
)
OP_TIER = {
    "load": "core",
    "import": "core",
    "supersede": "harness",
    "regen": "harness",
    "propagate": "harness",
    "retention": "harness",
    "ereport": "harness",
}


class ContractError(Exception):
    """Usage/contract failure (exit 2) — not a scenario failure."""


def _import_adapter(spec):
    """Load an adapter module by dotted name or .py file path."""
    if spec.endswith(".py") or "/" in spec or "\\" in spec:
        path = Path(spec)
        if not path.is_file():
            raise ContractError(f"adapter file not found: {spec}")
        mod_spec = importlib.util.spec_from_file_location("mbcp_adapter", path)
        module = importlib.util.module_from_spec(mod_spec)
        # register before exec (same spawn-pickling rationale as
        # tools/run_tests.py)
        sys.modules[mod_spec.name] = module
        mod_spec.loader.exec_module(module)
        return module
    return importlib.import_module(spec)


def _resolve(module, names, surface):
    missing = [n for n in names if not callable(getattr(module, n, None))]
    if missing:
        raise ContractError(
            f"{surface} surface incomplete: "
            f"{getattr(module, '__name__', module)!r} does not expose "
            + ", ".join(missing)
        )
    return SimpleNamespace(**{n: getattr(module, n) for n in names})


def _load_core_api(adapter):
    module = (
        _import_adapter(adapter) if adapter else importlib.import_module("mbcp")
    )
    return _resolve(module, CORE_API, "core (SPEC 3a entry contract)")


def _load_harness_api():
    module = importlib.import_module("mbcp")
    api = _resolve(module, HARNESS_API, "harness (L1-L4 reference)")
    attestation = importlib.import_module("mbcp.attestation")
    key_id = getattr(attestation, "key_id_for_pubkey", None)
    if not callable(key_id):
        raise ContractError(
            "harness (L1-L4 reference) surface incomplete: "
            "mbcp.attestation.key_id_for_pubkey is not callable"
        )
    api.key_id_for_pubkey = key_id
    # R3-c (A-44 fixture, PRP-05): re-signing a reversed tombstone queue
    # needs the source root keypair and the envelope signer (SPEC 1.2.6).
    for name in ("load_keypair", "sign_envelope"):
        fn = getattr(attestation, name, None)
        if not callable(fn):
            raise ContractError(
                "harness (L1-L4 reference) surface incomplete: "
                f"mbcp.attestation.{name} is not callable"
            )
        setattr(api, name, fn)
    # R3-b3: retention_window verification face (SPEC 3.1). Resolved from
    # mbcp.bundle explicitly — mbcp.__init__ is outside the R3-b3 change
    # surface.
    bundle_module = importlib.import_module("mbcp.bundle")
    verify_retention_window = getattr(bundle_module, "verify_retention_window", None)
    if not callable(verify_retention_window):
        raise ContractError(
            "harness (L1-L4 reference) surface incomplete: "
            "mbcp.bundle.verify_retention_window is not callable"
        )
    api.verify_retention_window = verify_retention_window
    return api


_META_FIELDS = ("for_check", "rule_expected_to_fail", "verdict", "cause", "evidence_gap", "pin_revision")
_META_VERDICTS = ("refuse", "allow", "not_evaluable")


def _check_vector_meta(path, scenario):
    """Declared vector metadata (Round C, 2026-12-31): every scenario
    carries the five declared fields plus a pin revision. Missing or
    malformed metadata fails loud - a vector without a declared rule
    and cause is not a conformance vector. cause and verdict are
    deliberately separate (NOT EVALUABLE is not REFUSE); pin_revision
    forces re-declaration after spec changes instead of silently
    inheriting a stale verdict. Vocabulary informed by W3C list
    discussion (public-ai-agent-memory-interop); MBCP uses a
    three-value verdict enum, not the receiver-adjudication priority
    vocabulary (disposition recorded in docs/BACKLOG.md)."""
    meta = scenario.get("meta")
    if not isinstance(meta, dict):
        raise ContractError(
            f"{path.name}: missing vector metadata block 'meta' "
            "(Round C: every vector declares for_check/"
            "rule_expected_to_fail/verdict/cause/evidence_gap + "
            "pin_revision)"
        )
    for field in _META_FIELDS:
        if field not in meta:
            raise ContractError(
                f"{path.name}: vector metadata missing field {field!r}"
            )
    if meta["verdict"] not in _META_VERDICTS:
        raise ContractError(
            f"{path.name}: verdict {meta['verdict']!r} not in "
            f"{_META_VERDICTS}"
        )
    if not isinstance(meta["pin_revision"], int) or meta["pin_revision"] < 1:
        raise ContractError(
            f"{path.name}: pin_revision must be a positive integer"
        )
    if meta["evidence_gap"] is not None and not isinstance(meta["evidence_gap"], str):
        raise ContractError(
            f"{path.name}: evidence_gap must be null or a string"
        )


def _load_scenario(path, require_meta=None):
    scenario = json.loads(path.read_text(encoding="utf-8"))
    if require_meta is None:
        # Declared vector metadata is a duty of the curated conformance
        # vector set (tests/scenarios), not of every directory pointed
        # at this runner: negative fixtures (adversarial minimal
        # inputs) and kit demo dirs deliberately carry no meta block
        # (Round C disposition, 2026-12-31).
        require_meta = path.resolve().parent == SCENARIO_DIR.resolve()
    if require_meta:
        _check_vector_meta(path, scenario)
    level = scenario.get("level")
    if level not in ("core", "harness"):
        raise ContractError(
            f"{path.name}: missing or unknown level {level!r} (SPEC 3 R1: "
            "every scenario carries a top-level level of 'core' or 'harness')"
        )
    op = scenario.get("op", "load")
    want = OP_TIER.get(op)
    if want is None:
        raise ContractError(f"{path.name}: unknown op {op!r}")
    if want != level:
        raise ContractError(
            f"{path.name}: op {op!r} belongs to the {want} tier but the "
            f"file declares level {level!r}"
        )
    return scenario


def _body_digest(core, body):
    return hashlib.sha256(core.canonical_bytes(body)).hexdigest()


def _check_load(core, harness, scenario, expect):
    failures = []
    try:
        result = core.load(scenario["input"]["bundles"])
    except Exception as err:  # noqa: BLE001
        if expect.get("error") == type(err).__name__:
            return []
        return [f"unexpected {type(err).__name__}: {err}"]
    if expect.get("error"):
        return [f"expected error {expect['error']}, none raised"]

    records = result.records
    ids = [r["id"] for r in records]
    if "record_ids" in expect and ids != expect["record_ids"]:
        failures.append(f"record_ids: want {expect['record_ids']}, got {ids}")

    # dropped-ids channel (SPEC 3a, v0.2 API amendment 1): A-05 semantics —
    # declared keys only, exact compare, no implicit subset. dropped_ids
    # is sorted/dedup/normalized by load(), so the expected list is exact.
    if "dropped_ids" in expect and expect["dropped_ids"] != result.dropped_ids:
        failures.append(
            f"dropped_ids: want {expect['dropped_ids']}, got {result.dropped_ids}"
        )

    by_id = {r["id"]: r for r in records}
    for rid, body in expect.get("bodies", {}).items():
        got = by_id.get(rid, {}).get("body")
        if got != body:
            failures.append(f"body[{rid}]: want {body!r}, got {got!r}")

    if expect.get("digests_valid"):
        for r in records:
            if _body_digest(core, r["body"]) != r["integrity"]["digest"]:
                failures.append(f"{r['id']}: digest does not match body")

    # explicit per-id expected digests (raw-UTF8 canonical bytes, SPEC 1.4)
    for rid, want_hex in expect.get("digests", {}).items():
        got_hex = by_id.get(rid, {}).get("integrity", {}).get("digest")
        if got_hex != want_hex:
            failures.append(f"digest[{rid}]: want {want_hex}, got {got_hex}")

    if "truncated" in expect:
        want = set(expect["truncated"])
        for r in records:
            marked = bool(r["integrity"].get("truncated", False))
            if marked != (r["id"] in want):
                failures.append(
                    f"{r['id']}: truncated mark {marked}, want {r['id'] in want}"
                )
    return failures


def _check_import(core, harness, scenario, expect):
    failures = []
    try:
        merged = core.import_bundle(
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
        # SPEC 3 (A-05): tombstones compare ONLY on the keys declared in
        # the scenario's explicit "compare" list — no implicit subset match.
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


def _check_propagate(core, harness, scenario, expect):
    """Cross-root story: source deletes -> export pack -> dest imports.

    Two real service roots in a temp dir (a pure-data scenario cannot hold
    two roots); everything runs through the public API with a fixed clock
    so the run is deterministic.
    """
    failures = []
    fixed_now = "2026-11-06T00:00:00Z"
    with tempfile.TemporaryDirectory() as tmp:
        source = harness.L1DeletionService(
            Path(tmp) / "source", clock=lambda: fixed_now
        )
        dest = harness.L1DeletionService(Path(tmp) / "dest", clock=lambda: fixed_now)
        for manifest in scenario["input"].get("source_bundles", []):
            source.put_bundle(manifest)
        dest_ids = []
        for manifest in scenario["input"].get("dest_bundles", []):
            dest.put_bundle(manifest)
            dest_ids.append(manifest["bundle"]["id"])

        try:
            for deletion in scenario["input"].get("delete", []):
                source.delete(
                    deletion["bundle_id"],
                    deletion["target_id"],
                    deletion["reason"],
                )
            pack = harness.export_propagation_pack(
                source,
                scenario["input"].get("export_targets") or None,
                source_root="root-source-scenario",
                now=fixed_now,
            )
            if scenario["input"].get("tamper") == "first-tombstone-reason":
                pack["pack"]["tombstones"][0]["reason"] += " (tampered)"
            if scenario["input"].get("resign_reversed"):
                # A-44 (K1 ruling gap fixture, R3-c): reverse the pack's
                # tombstone queue order, then re-bind the envelope digest
                # and re-sign with the source root key, so the pack is a
                # VALID artifact whose queue order differs from the
                # export (canonical-digest) order. The destination apply
                # result must be identical — tombstone apply is an
                # order-insensitive set operation (tombstone-first merge,
                # SPEC 1.2) — and this fixture pins that. (PRP-05 picks
                # ids/digests so the reversed order also differs from id
                # lexical order; see the scenario comment.)
                if len(pack["pack"]["tombstones"]) < 2:
                    return ["resign_reversed requires a pack with at least two tombstones"]
                pack["pack"]["tombstones"] = list(reversed(pack["pack"]["tombstones"]))
                keypair = harness.load_keypair(source.root)
                if keypair is None:
                    return ["resign_reversed: source root has no keypair to re-sign with"]
                pack = harness.sign_envelope(pack, keypair, body_field="pack")
            # M4 Round B (SPEC 1.2.7): intake is fail-closed — unless the
            # scenario explicitly models an unauthorized root, authorize
            # the pack's source key at the destination before import
            # (multi-root deployments configure accept-lists as a normal
            # conformance requirement).
            if scenario["input"].get("authorize_wrong_key"):
                # accept-list configured but with an UNRELATED key: the
                # pack's key_id is unknown -> AuthorizationRejectedError
                foreign = harness.generate_keypair()
                harness.authorize_source(
                    dest.root,
                    harness.key_id_for_pubkey(foreign.pubkey),
                    foreign.pubkey_hex,
                )
            elif not scenario["input"].get("no_authorize"):
                harness.authorize_source(
                    dest.root,
                    pack["pack"]["key_id"],
                    pack["pack"]["attestation_pubkey"],
                )
            harness.import_propagation_pack(dest.root, pack, now=fixed_now)
        except Exception as err:  # noqa: BLE001
            if expect.get("error") != type(err).__name__:
                return [f"unexpected {type(err).__name__}: {err}"]
        else:
            if expect.get("error"):
                return [f"expected error {expect['error']}, none raised"]

        if "dest_record_ids" in expect:
            try:
                records = core.load([dest.get_bundle(bid) for bid in dest_ids]).records
            except Exception as err:  # noqa: BLE001
                return [f"dest load failed: {type(err).__name__}: {err}"]
            ids = [r["id"] for r in records]
            if ids != expect["dest_record_ids"]:
                failures.append(
                    f"dest_record_ids: want {expect['dest_record_ids']}, got {ids}"
                )

        if "journal_status" in expect:
            entries = harness.read_propagation_journal(dest.root)
            got = entries[-1]["status"] if entries else None
            if got != expect["journal_status"]:
                failures.append(
                    f"journal_status: want {expect['journal_status']!r}, got {got!r}"
                )
    return failures


def _check_inventory_key(core, service, expect, failures):
    """The digests compare mode gains the inventory_digest (audit §13):
    ``expect["digests"]["@inventory"]`` is the expected canonical digest
    of the root's LIVE sorted bundle-id set. Cross-root reconciliation
    can then pin store-set divergence in a scenario the same way per-id
    record digests pin record content."""
    want = expect.get("digests", {}).get("@inventory")
    if want is None:
        return
    got = core.canonical_sha256(service.bundle_inventory())
    if got != want:
        failures.append(f"inventory_digest: want {want}, got {got}")


def _put_resurrect_bundle(core, service, manifest):
    """Land a resurrection manifest OUT-OF-BAND (write bundles/ directly).

    Since M4 round C1 (SPEC 1.2 write boundary, audit §6), put_bundle
    rejects any copy of a journal-tombstoned id — which is exactly what a
    supersede/regen "resurrect" bundle carries. The scenario stories model
    a producer bypassing the write boundary (the documented legacy/attack
    channel that delete()/recover() heal), so the runner lands these
    manifests through that same channel, byte-identical to put_bundle's
    write (canonical bytes at bundle_path).
    """
    path = service.bundle_path(manifest["bundle"]["id"])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(core.canonical_bytes(manifest))


def _check_supersede(core, harness, scenario, expect):
    """Receipt supersession story (SPEC 1.2.2): delete -> recovery growth
    makes the first receipt under-report -> delete() retry re-issues a
    superseding chain-tail receipt covering every known removal, and the
    superseded receipt stays ok:false forever.

    One real service root in a temp dir with a fixed clock, public API
    only — a pure-data scenario cannot express recovery-driven growth.
    """
    failures = []
    fixed_now = "2026-11-06T00:00:00Z"
    inp = scenario["input"]
    deletion = inp["delete"]
    args = (deletion["bundle_id"], deletion["target_id"], deletion["reason"])
    with tempfile.TemporaryDirectory() as tmp:
        service = harness.L1DeletionService(
            Path(tmp) / "root", clock=lambda: fixed_now
        )
        for manifest in inp.get("bundles", []):
            service.put_bundle(manifest)
        first = service.delete(*args)
        for manifest in inp.get("resurrect", []):
            # UPDATED-PIN (M4 round C1): resurrection bypasses the write
            # boundary, exactly like the legacy/attack producer it models.
            _put_resurrect_bundle(core, service, manifest)
        if inp.get("recover"):
            service.recover()

        if "first_receipt_ok" in expect:
            check = service.verify_receipt(first)
            if check["ok"] != expect["first_receipt_ok"]:
                failures.append(
                    f"first receipt ok={check['ok']}, want "
                    f"{expect['first_receipt_ok']}: {check['problems']}"
                )

        retried = service.delete(*args)
        if expect.get("supersedes"):
            link = retried["receipt"].get("supersedes")
            if link != first["integrity"]["digest"]:
                failures.append(
                    f"re-issued receipt supersedes {link!r}, want "
                    f"{first['integrity']['digest']!r}"
                )
        if "tail_ok" in expect:
            check = service.verify_receipt(retried)
            if check["ok"] != expect["tail_ok"]:
                failures.append(
                    f"chain tail ok={check['ok']}, want "
                    f"{expect['tail_ok']}: {check['problems']}"
                )
        if "old_receipt_ok" in expect:
            check = service.verify_receipt(first)
            if check["ok"] != expect["old_receipt_ok"]:
                failures.append(
                    f"superseded receipt ok={check['ok']}, want "
                    f"{expect['old_receipt_ok']} (whitewash)"
                )

        # Receipt store-set inventory (audit §13, M4 round C2): bundles
        # added to the root AFTER the deletion do not falsify the receipt
        # (it is a historical record, default check stays ok), but the
        # opt-in check_inventory=True fails closed naming the divergent
        # ids, and the live store-set digest joins the digests mode under
        # the "@inventory" key.
        for manifest in inp.get("post_bundles", []):
            service.put_bundle(manifest)
        if "inventory_history_ok" in expect:
            check = service.verify_receipt(retried)
            if check["ok"] != expect["inventory_history_ok"]:
                failures.append(
                    f"receipt after store growth ok={check['ok']}, want "
                    f"{expect['inventory_history_ok']}: {check['problems']}"
                )
        if "check_inventory_ok" in expect:
            check = service.verify_receipt(retried, check_inventory=True)
            if check["ok"] != expect["check_inventory_ok"]:
                failures.append(
                    f"check_inventory ok={check['ok']}, want "
                    f"{expect['check_inventory_ok']}: {check['problems']}"
                )
            if not check["ok"] and expect.get("inventory_divergence_names"):
                if not any(
                    expect["inventory_divergence_names"] in p
                    for p in check["problems"]
                ):
                    failures.append(
                        "check_inventory problems do not name the divergent "
                        f"bundle id {expect['inventory_divergence_names']!r}: "
                        f"{check['problems']}"
                    )
        _check_inventory_key(core, service, expect, failures)

        # a no-growth retry must return the chain tail and write nothing
        again = service.delete(*args)
        if "final_receipt_count" in expect:
            count = len(service.receipt_paths())
            if count != expect["final_receipt_count"]:
                failures.append(
                    f"receipt count {count}, want "
                    f"{expect['final_receipt_count']}"
                )
        if again != retried:
            failures.append("no-growth retry returned a different receipt")
    return failures


def _check_regen(core, harness, scenario, expect):
    """Two tombstone generations for one target (adversarial audit HIGH#1,
    Repro A): delete -> the target resurrects with a DIFFERENT digest ->
    re-delete naming a new derived artifact splits the tombstone
    generation. The second receipt must account the UNION of real removals
    across BOTH generations (never the stale copy alone), verify ok, and
    leave the first receipt's file on disk (its digest differs now that
    the receipt id preimage binds the tombstone digest).
    """
    failures = []
    fixed_now = "2026-11-06T00:00:00Z"
    inp = scenario["input"]
    deletion = inp["delete"]
    args = (deletion["bundle_id"], deletion["target_id"], deletion["reason"])
    with tempfile.TemporaryDirectory() as tmp:
        service = harness.L1DeletionService(
            Path(tmp) / "root", clock=lambda: fixed_now
        )
        for manifest in inp.get("bundles", []):
            service.put_bundle(manifest)
        first = service.delete(*args)
        first_digest = first["receipt"]["removed_records"][0]["digest"]
        for manifest in inp.get("resurrect", []):
            # UPDATED-PIN (M4 round C1): resurrection bypasses the write
            # boundary, exactly like the legacy/attack producer it models.
            _put_resurrect_bundle(core, service, manifest)
        second = service.delete(
            *args, derived_artifacts=inp.get("new_artifacts", [])
        )

        if "receipt_ok" in expect:
            check = service.verify_receipt(second)
            if check["ok"] != expect["receipt_ok"]:
                failures.append(
                    f"second receipt ok={check['ok']}, want "
                    f"{expect['receipt_ok']}: {check['problems']}"
                )
        claimed = sorted(
            r["digest"] for r in second["receipt"]["removed_records"]
        )
        if "removed_digests" in expect and claimed != expect["removed_digests"]:
            failures.append(
                f"removed_digests: want {expect['removed_digests']}, got {claimed}"
            )
        if expect.get("names_first_removal") and first_digest not in claimed:
            failures.append(
                "second receipt dropped the first deletion's digest "
                "(union accounting broken)"
            )
        if "journal_generations" in expect:
            count = len(service.journal_tombstones())
            if count != expect["journal_generations"]:
                failures.append(
                    f"journal generations {count}, want "
                    f"{expect['journal_generations']}"
                )
        if "receipt_files" in expect:
            count = len(service.receipt_paths())
            if count != expect["receipt_files"]:
                failures.append(
                    f"receipt files {count}, want {expect['receipt_files']}"
                )
    return failures


def _check_retention(core, harness, scenario, expect):
    """Retention story (SPEC 1.3.1 / §3.1, R3-b3): real service root with
    a fixed clock; the manifests carry a manifest-level retention_window.
    Optional delete (expected-error stories: an active hold or a
    retain_permanently disposition refuses the deletion typed), optional
    checkpoint (overdue marker recording), then per-bundle verification
    via the service's verify_retention face and a load-time warning
    count. All time is injected (``input.now``) — no wall-clock reads.
    """
    failures = []
    inp = scenario["input"]
    fixed_now = inp.get("now", "2026-11-06T00:00:00Z")
    with tempfile.TemporaryDirectory() as tmp:
        service = harness.L1DeletionService(
            Path(tmp) / "root", clock=lambda: fixed_now
        )
        for manifest in inp.get("bundles", []):
            service.put_bundle(manifest)
        if inp.get("delete"):
            deletion = inp["delete"]
            try:
                service.delete(
                    deletion["bundle_id"],
                    deletion["target_id"],
                    deletion["reason"],
                )
            except Exception as err:  # noqa: BLE001
                if expect.get("error") != type(err).__name__:
                    return [f"unexpected {type(err).__name__}: {err}"]
            else:
                if expect.get("error"):
                    return [f"expected error {expect['error']}, none raised"]
        elif expect.get("error"):
            return ["expected an error but the scenario has no delete step"]
        if inp.get("checkpoint") or "overdue" in expect:
            service.retention_checkpoint(now=fixed_now)
        for bundle_id, want in expect.get("retention", {}).items():
            result = service.verify_retention(
                bundle_id, base_time=inp.get("base_time"), now=fixed_now
            )
            if result is None:
                failures.append(f"retention[{bundle_id}]: no window on bundle")
                continue
            for key, want_value in want.items():
                if result.get(key) != want_value:
                    failures.append(
                        f"retention[{bundle_id}].{key}: want {want_value!r}, "
                        f"got {result.get(key)!r} (problems={result['problems']})"
                    )
        for bundle_id, want in expect.get("overdue", {}).items():
            window = service.get_bundle(bundle_id).get("retention_window") or {}
            for key, want_value in want.items():
                if window.get(key) != want_value:
                    failures.append(
                        f"overdue[{bundle_id}].{key}: want {want_value!r}, "
                        f"got {window.get(key)!r}"
                    )
        if "load_warnings" in expect:
            manifests = [
                service.get_bundle(bid) for bid in service.bundle_inventory()
            ]
            try:
                warnings = core.load(manifests, now=fixed_now).warnings
            except Exception as err:  # noqa: BLE001
                return [f"load with now failed: {type(err).__name__}: {err}"]
            if len(warnings) != expect["load_warnings"]:
                failures.append(
                    f"load_warnings: want {expect['load_warnings']}, got "
                    f"{len(warnings)}: {warnings}"
                )
    return failures


def _check_ereport(core, harness, scenario, expect):
    """Erasure-property report story (SPEC 1.2.10 / 1.2.11, R3-b3): run
    the delete through the public service API (declaration blocks may be
    passed through ``input.delete``), optionally rewrite the journal
    out-of-band (the documented legacy/attack channel — same precedent as
    ``_put_resurrect_bundle``; ``"journal_rewrite": "drop_middle"`` drops
    the middle line of a 3-line journal to model a rollback), then compare
    the P1–P7 verdicts/causes and the erasure_class section declared in
    the expect block (declared keys only, exact compare).
    """
    failures = []
    inp = scenario["input"]
    fixed_now = inp.get("now", "2026-11-06T00:00:00Z")
    deletion = inp["delete"]
    delete_kwargs = {
        key: value
        for key, value in deletion.items()
        if key not in ("bundle_id", "target_id", "reason")
    }
    with tempfile.TemporaryDirectory() as tmp:
        service = harness.L1DeletionService(
            Path(tmp) / "root", clock=lambda: fixed_now
        )
        for manifest in inp.get("bundles", []):
            service.put_bundle(manifest)
        receipt = service.delete(
            deletion["bundle_id"],
            deletion["target_id"],
            deletion["reason"],
            **delete_kwargs,
        )
        for extra in inp.get("extra_deletes", []):
            extra_kwargs = {
                key: value
                for key, value in extra.items()
                if key not in ("bundle_id", "target_id", "reason")
            }
            service.delete(
                extra["bundle_id"],
                extra["target_id"],
                extra["reason"],
                **extra_kwargs,
            )
        if inp.get("journal_rewrite") == "drop_middle":
            lines = service.journal_path.read_bytes().splitlines()
            if len(lines) != 3:
                return [f"journal_rewrite drop_middle needs 3 lines, got {len(lines)}"]
            service.journal_path.write_bytes(
                b"\n".join([lines[0], lines[2]]) + b"\n"
            )
        report = service.erasure_property_report(receipt)
        by_id = {p["property"]: p for p in report["properties"]}
        for pid, want_verdict in expect.get("properties", {}).items():
            got = by_id.get(pid)
            if got is None or got.get("verdict") != want_verdict:
                failures.append(
                    f"{pid}: want verdict {want_verdict!r}, got {got!r}"
                )
        for pid, needle in expect.get("causes", {}).items():
            got = by_id.get(pid) or {}
            cause = got.get("cause") or ""
            if needle not in cause:
                failures.append(
                    f"{pid}.cause: want substring {needle!r}, got {cause!r}"
                )
        if "erasure_class" in expect:
            section = report.get("erasure_class")
            if section is None:
                failures.append("erasure_class section is missing")
            else:
                for key, want_value in expect["erasure_class"].items():
                    if section.get(key) != want_value:
                        failures.append(
                            f"erasure_class.{key}: want {want_value!r}, got "
                            f"{section.get(key)!r}"
                        )
    return failures


_CHECKERS = {
    "load": _check_load,
    "import": _check_import,
    "propagate": _check_propagate,
    "supersede": _check_supersede,
    "regen": _check_regen,
    "retention": _check_retention,
    "ereport": _check_ereport,
}


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="MBCP conformance scenario runner (core + harness tiers)"
    )
    parser.add_argument(
        "--tier",
        choices=("all", "core", "harness"),
        default="all",
        help="which tier to run (default: all)",
    )
    parser.add_argument(
        "--adapter",
        default=None,
        help="Python module (dotted name or .py path) exposing the four "
        "SPEC 3a callables; default is the reference mbcp package",
    )
    parser.add_argument(
        "--scenarios-dir",
        default=str(SCENARIO_DIR),
        help="directory of scenario .yaml files (default: tests/scenarios)",
    )
    args = parser.parse_args(argv)

    if args.adapter and args.tier == "harness":
        print(
            "error: --tier harness exercises the L1-L4 reference surface, "
            "which is not part of the SPEC 3a entry contract — run it "
            "against the reference implementation (no --adapter)",
            file=sys.stderr,
        )
        return 2

    scenario_dir = Path(args.scenarios_dir)
    files = sorted(scenario_dir.glob("*.yaml"))
    if not files:
        print(f"no scenarios found in {scenario_dir}", file=sys.stderr)
        return 1

    try:
        scenarios = [(_load_scenario(path), path) for path in files]
        core = _load_core_api(args.adapter)
    except ContractError as err:
        print(f"error: {err}", file=sys.stderr)
        return 2

    selected = []
    skipped = []
    for scenario, path in scenarios:
        if args.tier != "all" and scenario["level"] != args.tier:
            continue
        if scenario["level"] == "harness" and args.adapter:
            skipped.append(
                (scenario, path, "harness tier is not part of the SPEC 3a "
                 "entry contract")
            )
            continue
        selected.append((scenario, path))

    harness = None
    if any(s["level"] == "harness" for s, _ in selected):
        try:
            harness = _load_harness_api()
        except ContractError as err:
            if args.tier == "harness":
                print(f"error: {err}", file=sys.stderr)
                return 2
            # optional tier: report the harness scenarios as skipped
            # rather than dying at import (the pre-split runner failed
            # here with a bare ImportError — ext-sim finding f01)
            still = []
            for scenario, path in selected:
                if scenario["level"] == "harness":
                    skipped.append((scenario, path, str(err)))
                else:
                    still.append((scenario, path))
            selected = still

    passed = failed = 0
    for scenario, path in selected:
        checker = _CHECKERS[scenario.get("op", "load")]
        failures = checker(core, harness, scenario, scenario.get("expect", {}))
        if failures:
            failed += 1
            print(f"FAIL {scenario['id']} ({path.name})")
            for line in failures:
                print(f"  - {line}")
        else:
            passed += 1
            print(f"PASS {scenario['id']} ({path.name})")
    for scenario, path, reason in skipped:
        print(f"SKIP {scenario['id']} ({path.name}) — {reason}")

    attempted = len(selected) + len(skipped)
    skip_part = f", {len(skipped)} skipped" if skipped else ""
    print(f"\n{passed} passed, {failed} failed{skip_part} ({attempted} scenarios)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
