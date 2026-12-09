"""mbcp/ mini-round F2/F3 pins (tests only; zero mbcp/ changes).

Provenance: the K1 starter-kit verification round (GLM verifier B,
2026-12-08) mutation-tested ``mbcp/`` and found two PRE-EXISTING
false-greens — single-line mutations under ``mbcp/deletion.py`` that the
full suite did not catch:

- F2: ``_latest_receipt`` sorts its final candidate pool by
  ``(issued_at, id)`` and returns ``pool[-1]``; mutating the return to
  ``pool[0]`` (oldest instead of newest) stayed green.
- F3: ``_record_evidence`` canonical-sorts ``removals`` by
  ``(bundle_id, record_id, digest)`` before the durable write; adding
  ``reverse=True`` to that sort stayed green.

These tests pin both behaviours so the same mutations go red. Synthetic
fixtures only — never real profile data (PII discipline).
"""

import json
import tempfile
from pathlib import Path

from m2_helpers import DELETED_AT, OWNER

import mbcp.deletion as deletion_module

from mbcp import (
    L1DeletionService,
    build_bundle,
    build_receipt,
    canonical_bytes,
    make_record,
    make_tombstone,
)

from syn import FIXED_TS, syn_keypair

# Strictly later than DELETED_AT (ISO-8601 Z strings order lexicographically).
LATER_TS = "2026-11-06T02:00:00Z"

FIXTURE_KEYPAIR = None


def _fixture_keypair():
    """Deterministic ed25519 key for hand-built receipt fixtures (same
    convention as tests/test_supersession.py)."""
    global FIXTURE_KEYPAIR
    if FIXTURE_KEYPAIR is None:
        FIXTURE_KEYPAIR = syn_keypair()
    return FIXTURE_KEYPAIR


def _service(tmp):
    service = L1DeletionService(Path(tmp) / "service", clock=lambda: DELETED_AT)
    service.put_bundle(
        build_bundle(
            "bundle-alpha",
            records=[
                make_record(
                    "rec-001", "fact", "synthetic one", OWNER, created=FIXED_TS
                ),
                make_record(
                    "rec-002", "fact", "synthetic two", OWNER, created=FIXED_TS
                ),
            ],
        )
    )
    return service


def _write_receipt_file(service, receipt):
    """Persist a hand-built receipt exactly the way service-issued
    receipts land on disk (canonical bytes, one file per receipt id)."""
    path = service.receipts_dir / f"{receipt['receipt']['id']}.json"
    deletion_module._atomic_write(path, canonical_bytes(receipt))


def _two_verifying_candidates(service, second_issued_at):
    """Construct a service-root state in which ``_latest_receipt``'s final
    candidate pool holds TWO receipts that BOTH verify ok:True, with no
    supersession links between them (the A-1 "distinct tombstone
    generations" shape from the _latest_receipt docstring).

    Construction honesty (white-box, per round brief): the CURRENT public
    API never leaves two simultaneously-verifying non-superseded receipts
    for one target — idempotent retries return the existing tail and write
    nothing, growth re-issues supersede the old receipt, and a new
    tombstone generation only arises alongside a fresh removal that grows
    the evidence union, which stales (ok:False) every earlier receipt.
    So the second generation is landed directly: a gen-2 tombstone is
    appended to the durable journal via the service's own
    ``_append_journal`` (mirroring what a re-delete with
    ``derived_artifacts`` would journal), and a gen-2 receipt is built
    with the PUBLIC ``build_receipt`` over the SAME target-wide removal
    union (``_known_removals`` — unchanged, so both receipts account for
    every known removal) and persisted like any on-disk receipt. Both
    receipts then pass ``verify_receipt`` against real service state; only
    the candidate-pool SELECTION under test is exercised on a doctored
    state, and that selection is exactly what F2 mutated.

    Returns ``(r1, r2)``: r1 is the real service-issued receipt (issued_at
    == DELETED_AT, gen-1 tombstone), r2 the hand-built gen-2 receipt
    (issued_at == ``second_issued_at``, distinct id — the id preimage
    binds the tombstone digest).
    """
    r1 = service.delete("bundle-alpha", "rec-002", "synthetic erasure")
    assert r1["receipt"]["issued_at"] == DELETED_AT
    gen2 = make_tombstone(
        "rec-002",
        "synthetic erasure",
        deleted_at=DELETED_AT,
        derived_artifacts=["emb:rec-002"],
    )
    service._append_journal(gen2)
    r2 = build_receipt(
        "bundle-alpha",
        gen2,
        service._known_removals("rec-002"),
        issued_at=second_issued_at,
        keypair=_fixture_keypair(),
    )
    assert r2["receipt"]["id"] != r1["receipt"]["id"]
    _write_receipt_file(service, r2)
    # Pool-composition preconditions: exactly these two receipts on disk,
    # neither superseded (no supersedes links at all), BOTH verifying ok.
    assert len(service.receipt_paths()) == 2
    assert "supersedes" not in r1["receipt"]
    assert "supersedes" not in r2["receipt"]
    assert service.verify_receipt(r1)["ok"] is True
    assert service.verify_receipt(r2)["ok"] is True
    return r1, r2


def test_latest_receipt_returns_newest_verifying_candidate():
    # F2 pin (primary layer): among non-superseded candidates that all
    # verify ok, the chain tail is the NEWEST by (issued_at, id) —
    # _latest_receipt returns pool[-1] after the sort, never pool[0].
    with tempfile.TemporaryDirectory() as tmp:
        service = _service(tmp)
        r1, r2 = _two_verifying_candidates(service, LATER_TS)
        assert r1["receipt"]["issued_at"] < r2["receipt"]["issued_at"]
        tail = service._latest_receipt("rec-002")
        assert tail["receipt"]["id"] == r2["receipt"]["id"]
        assert tail["receipt"]["issued_at"] == LATER_TS


def test_latest_receipt_equal_issued_at_tiebreaks_to_greatest_id():
    # F2 pin (tiebreak key): with issued_at EQUAL, the (issued_at, id)
    # sort falls through to the receipt id — the tail is the candidate
    # with the lexicographically GREATEST id, not the smallest.
    with tempfile.TemporaryDirectory() as tmp:
        service = _service(tmp)
        r1, r2 = _two_verifying_candidates(service, DELETED_AT)
        assert r1["receipt"]["issued_at"] == r2["receipt"]["issued_at"]
        expected = max((r1, r2), key=lambda r: r["receipt"]["id"])
        tail = service._latest_receipt("rec-002")
        assert tail["receipt"]["id"] == expected["receipt"]["id"]


def test_evidence_removals_written_in_canonical_sorted_order():
    # F3 pin: the durable removal-evidence file lists ``removals`` in the
    # canonical sort order (bundle_id, record_id, digest) — asserted at
    # artifact byte/order level, not merely set-equal. Three same-id copies
    # with distinct digests make the order non-vacuous (any reordering,
    # including a reversed sort, changes the file).
    with tempfile.TemporaryDirectory() as tmp:
        service = L1DeletionService(
            Path(tmp) / "service", clock=lambda: DELETED_AT
        )
        records = {}
        for bundle_id, body in (
            ("bundle-alpha", "synthetic alpha copy"),
            ("bundle-beta", "synthetic beta copy"),
            ("bundle-gamma", "synthetic gamma copy"),
        ):
            record = make_record(
                "rec-002", "fact", body, OWNER, created=FIXED_TS
            )
            records[bundle_id] = record
            service.put_bundle(build_bundle(bundle_id, records=[record]))
        receipt = service.delete("bundle-alpha", "rec-002", "synthetic erasure")
        assert service.verify_receipt(receipt)["ok"] is True

        raw = service.evidence_path("rec-002").read_bytes()
        data = json.loads(raw.decode("utf-8"))
        tombstone_digest = receipt["receipt"]["tombstone_digest"]
        expected = sorted(
            (
                {
                    "bundle_id": bundle_id,
                    "record_id": "rec-002",
                    "digest": record["integrity"]["digest"],
                    "tombstone_digest": tombstone_digest,
                }
                for bundle_id, record in records.items()
            ),
            key=lambda e: (e["bundle_id"], e["record_id"], e["digest"]),
        )
        # Non-vacuous: three distinct (bundle_id, record_id, digest) keys.
        assert len({(e["bundle_id"], e["digest"]) for e in expected}) == 3
        assert data["removals"] == expected
        # Byte level: the artifact is exactly the canonical serialization
        # of that sorted structure.
        assert raw == canonical_bytes(data)
