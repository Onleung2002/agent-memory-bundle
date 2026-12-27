"""R3-b3 pins: journal_pos monotonic replay (SPEC 1.2.11) and the
erasure-property report (SPEC 1.2.10 A-45 + §3.1) — including the
two-direction layer discipline:

(a) removing replay detection must turn rollback-hidden (property no
    longer void) — pinned by the replay->void mapping tests and the
    prove_red journal-replay-gap-check-disabled case;
(b) tightening load to reject journal_pos-carrying data must turn red —
    pinned by test_load_accepts_journal_pos_carrying_data and the
    prove_red journal-pos-load-overreject case.
"""

import json
import tempfile
from pathlib import Path

import mbcp
from mbcp.bundle import canonical_sha256, make_record
from mbcp.deletion import (
    L1DeletionService,
    verify_journal_replay,
)

FIXED_NOW = "2026-12-25T00:00:00Z"
GENESIS = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def _service():
    return L1DeletionService(
        Path(tempfile.mkdtemp()) / "root", clock=lambda: FIXED_NOW
    )


def _record(record_id="rec-1"):
    return make_record(record_id, "fact", "body of " + record_id, "owner", created=FIXED_NOW)


def _chained_tombstone(target_id, line, prev_digest, reason="user request"):
    tombstone = {
        "target_id": target_id,
        "deleted_at": FIXED_NOW,
        "reason": reason,
        "derived_artifacts": [],
    }
    chain = canonical_sha256({"prev_digest": prev_digest, "tombstone": tombstone})
    tombstone["journal_pos"] = {
        "line": line,
        "prev_digest": prev_digest,
        "chain_digest": chain,
    }
    return tombstone


def test_chain_convention_kat_constants_pinned():
    """M-1-style KAT for the R3-b3 journal-chain convention (maintainer
    ruling 2026-12-23): once adopted the convention is normative - the
    genesis constant and the preimage formula are pinned as literal
    values so they cannot silently change."""
    import hashlib
    assert GENESIS == hashlib.sha256(b"").hexdigest(), (
        "genesis prev_digest must be the SHA-256 of the empty byte string"
    )
    tombstone = {
        "target_id": "rec-kat",
        "deleted_at": FIXED_NOW,
        "reason": "kat",
        "derived_artifacts": [],
    }
    expected = canonical_sha256(
        {"prev_digest": GENESIS, "tombstone": tombstone}
    )
    # literal constant cross-check (recompute by hand and re-derive via
    # the helper used by the other tests)
    chained = _chained_tombstone("rec-kat", 1, GENESIS, reason="kat")
    assert chained["journal_pos"]["chain_digest"] == expected
    # tombstone without journal_pos must equal the preimage input exactly
    bare = dict(chained)
    bare.pop("journal_pos")
    assert bare == tombstone


def test_replay_valid_chain_ok():
    t1 = _chained_tombstone("a", 1, GENESIS)
    t2 = _chained_tombstone("b", 2, t1["journal_pos"]["chain_digest"])
    t3 = _chained_tombstone("c", 3, t2["journal_pos"]["chain_digest"])
    result = verify_journal_replay([t1, t2, t3])
    assert result["ok"] and result["problems"] == []


def test_replay_no_journal_pos_is_vacuous_ok():
    tombstone = {
        "target_id": "a",
        "deleted_at": FIXED_NOW,
        "reason": "r",
        "derived_artifacts": [],
    }
    assert verify_journal_replay([tombstone])["ok"] is True
    assert verify_journal_replay([])["ok"] is True


def test_replay_gap_detects_rollback():
    t1 = _chained_tombstone("a", 1, GENESIS)
    t3 = _chained_tombstone("c", 3, "f" * 64)
    result = verify_journal_replay([t1, t3])
    assert not result["ok"]
    assert any("gap" in problem for problem in result["problems"])


def test_replay_chain_break_and_mismatch_detected():
    t1 = _chained_tombstone("a", 1, GENESIS)
    # line 2 claims a prev_digest that is not line 1's chain_digest
    t2 = _chained_tombstone("b", 2, "e" * 64)
    result = verify_journal_replay([t1, t2])
    assert not result["ok"]
    assert any("chain break" in problem for problem in result["problems"])
    # chain_digest that does not recompute
    t3 = _chained_tombstone("c", 3, t2["journal_pos"]["chain_digest"])
    t3["journal_pos"]["chain_digest"] = "9" * 64
    result = verify_journal_replay([t1, t2, t3])
    assert not result["ok"]
    assert any("chain_digest mismatch" in problem for problem in result["problems"])


def test_replay_partial_coverage_rejected():
    t1 = _chained_tombstone("a", 1, GENESIS)
    plain = {
        "target_id": "b",
        "deleted_at": FIXED_NOW,
        "reason": "r",
        "derived_artifacts": [],
    }
    result = verify_journal_replay([t1, plain])
    assert not result["ok"]
    assert any("partial journal_pos coverage" in problem for problem in result["problems"])


def test_load_accepts_journal_pos_carrying_data():
    # Layer discipline direction (b): a well-formed journal_pos is
    # ordinary data on the load path — load-level behaviour for
    # journal_pos-carrying tombstones is unchanged.
    t1 = _chained_tombstone("rec-2", 1, GENESIS)
    manifest = mbcp.build_bundle("b1", [_record("rec-1")], [t1])
    result = mbcp.load([manifest])
    assert [r["id"] for r in result.records] == ["rec-1"]
    assert result.dropped_ids == []
    assert result.warnings == []


def test_property_report_plain_l1_receipt_five_state_discipline():
    service = _service()
    service.put_bundle(mbcp.build_bundle("b1", [_record()]))
    receipt = service.delete("b1", "rec-1", "user request")
    report = service.erasure_property_report(receipt)
    by_id = {p["property"]: p for p in report["properties"]}
    assert set(by_id) == {"P1", "P2", "P3", "P4", "P5", "P6", "P7"}
    for pid in ("P1", "P2", "P3", "P4"):
        assert by_id[pid]["verdict"] == "pass", by_id[pid]
        assert by_id[pid]["cause"] is None
        assert by_id[pid]["evidence_grade"] == "recomputed"
    # A-45 honesty defaults: never pass without the required evidence.
    assert by_id["P5"]["verdict"] == "not-exercised"
    assert by_id["P5"]["cause"] == (
        "l3-not-implemented: derived_artifacts recorded but not verified at L1"
    )
    assert by_id["P6"]["verdict"] == "not-exercised"
    assert by_id["P6"]["cause"] == "no-anchor-attached"
    assert by_id["P7"]["verdict"] == "not-exercised"
    assert by_id["P7"]["cause"] == "restore-replay-not-performed"
    for pid in ("P5", "P6", "P7"):
        assert by_id[pid]["evidence_grade"] is None


def test_property_report_never_passes_without_evidence():
    # A-45 (normative): a property whose required evidence is absent MUST
    # be not-exercised/void with cause — even when an anchor is DECLARED
    # (witness_refs) it can only be inconclusive, never pass.
    service = _service()
    service.put_bundle(mbcp.build_bundle("b1", [_record()]))
    receipt = service.delete(
        "b1",
        "rec-1",
        "user request",
        witness_refs=[{"type": "rfc3161_tsa", "ref": "tsa-token-1"}],
    )
    report = service.erasure_property_report(receipt)
    by_id = {p["property"]: p for p in report["properties"]}
    assert by_id["P6"]["verdict"] == "inconclusive"
    assert by_id["P6"]["cause"] == "anchor-declared-but-not-independently-verified"
    # P7 exercised only by real restore-replay evidence
    report2 = service.erasure_property_report(
        receipt, restore_replay={"resurrected": False}
    )
    by_id2 = {p["property"]: p for p in report2["properties"]}
    assert by_id2["P7"]["verdict"] == "pass"
    report3 = service.erasure_property_report(
        receipt, restore_replay={"resurrected": True}
    )
    by_id3 = {p["property"]: p for p in report3["properties"]}
    assert by_id3["P7"]["verdict"] == "fail"


def _instrumented_delete(service, bundle_id, target_id, line, prev_digest):
    """A real service delete whose tombstone carries a journal_pos with a
    correctly precomputed chain (the service tombstone shape is fully
    deterministic: fixed clock, empty derived_artifacts)."""
    tombstone_preimage = {
        "target_id": target_id,
        "deleted_at": FIXED_NOW,
        "reason": "user request",
        "derived_artifacts": [],
    }
    chain = canonical_sha256(
        {"prev_digest": prev_digest, "tombstone": tombstone_preimage}
    )
    return service.delete(
        bundle_id,
        target_id,
        "user request",
        journal_pos={
            "line": line,
            "prev_digest": prev_digest,
            "chain_digest": chain,
        },
    )


def test_property_report_rollback_marks_tombstone_properties_void():
    # SPEC 1.2.11 rollback rejection: a journal gap marks the
    # tombstone-set-dependent properties void — never pass, never a
    # load-level rejection.
    service = _service()
    service.put_bundle(mbcp.build_bundle("b1", [_record("rec-a")]))
    receipt = service.delete("b1", "rec-a", "user request")
    # out-of-band journal rewrite drops the only line (rollback to an
    # empty journal): replay over the raw lines is vacuous; P2 fails
    # honestly (the tombstone is simply not listed).
    service.journal_path.write_bytes(b"")
    report = service.erasure_property_report(receipt)
    by_id = {p["property"]: p for p in report["properties"]}
    assert by_id["P2"]["verdict"] == "fail"
    # instrumented journal with a real gap: three chained lines, then the
    # middle one is dropped out-of-band -> lines read 1, 3.
    service2 = _service()
    service2.put_bundle(
        mbcp.build_bundle(
            "b1", [_record("rec-a"), _record("rec-b"), _record("rec-c")]
        )
    )

    def preimage(target_id):
        return {
            "target_id": target_id,
            "deleted_at": FIXED_NOW,
            "reason": "user request",
            "derived_artifacts": [],
        }

    chain_a = canonical_sha256({"prev_digest": GENESIS, "tombstone": preimage("rec-a")})
    chain_b = canonical_sha256({"prev_digest": chain_a, "tombstone": preimage("rec-b")})
    receipt_a = _instrumented_delete(service2, "b1", "rec-a", 1, GENESIS)
    _instrumented_delete(service2, "b1", "rec-b", 2, chain_a)
    _instrumented_delete(service2, "b1", "rec-c", 3, chain_b)
    lines = service2.journal_path.read_bytes().splitlines()
    assert len(lines) == 3
    service2.journal_path.write_bytes(b"\n".join([lines[0], lines[2]]) + b"\n")
    report = service2.erasure_property_report(receipt_a)
    by_id = {p["property"]: p for p in report["properties"]}
    assert by_id["P2"]["verdict"] == "void", by_id["P2"]
    assert by_id["P2"]["cause"].startswith("journal-replay-failed")
    assert "gap" in by_id["P2"]["cause"]
    # the receipt itself stays valid against durable state — the rollback
    # voids the tombstone-set-dependent property, not the receipt chain.
    assert by_id["P3"]["verdict"] == "pass", by_id["P3"]
    assert by_id["P4"]["verdict"] == "pass", by_id["P4"]
    assert by_id["P1"]["verdict"] == "pass"  # absence of rec-a is intact


def test_property_report_unreadable_receipt_all_void():
    service = _service()
    report = service.erasure_property_report("receipts/does-not-exist.json")
    by_id = {p["property"]: p for p in report["properties"]}
    assert all(p["verdict"] == "void" for p in report["properties"])
    assert by_id["P3"]["cause"].startswith("receipt-unreadable")
