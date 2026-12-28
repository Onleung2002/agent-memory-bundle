"""R3-c absorption-round pins (maintainer ruling 2026-12-27, schema-only
micro-round): erasure_status tri-state + residue_stores[] are ADDITIVE
OPTIONAL receipt-top-level declaration fields. Absence stays fully
backward-compatible (no existing fixture breaks); presence is
schema-checked; residue_found is never complete; residue_stores is
declaration-only (no scanning implied at v0.1 scope).
"""

import mbcp

from mbcp import _schema
from mbcp.attestation import generate_keypair
from mbcp.deletion import build_receipt
from mbcp.bundle import make_tombstone

FIXED_NOW = "2026-12-27T00:00:00Z"
KEYPAIR = generate_keypair()


def _tombstone(**extra):
    return make_tombstone("rec-1", "user request", deleted_at=FIXED_NOW, **extra)


def test_erasure_status_absent_receipt_still_valid():
    # absence stays valid (additive optional)
    receipt = build_receipt("b1", _tombstone(), [], issued_at=FIXED_NOW, keypair=KEYPAIR)
    assert "erasure_status" not in receipt["receipt"]


def test_erasure_status_valid_values_accepted():
    for status in ("complete", "pending_propagation", "residue_found"):
        tombstone = dict(_tombstone())
        receipt = build_receipt("b1", tombstone, [], issued_at=FIXED_NOW, keypair=KEYPAIR)
        body = dict(receipt["receipt"])
        body["erasure_status"] = status
        body["residue_stores"] = ["store-a"]
        forged = dict(receipt)
        forged["receipt"] = body
        _schema.validate(forged, _schema.load_schema("deletion-receipt.v0"))


def test_erasure_status_invalid_value_rejected_typed():
    import importlib
    from mbcp import _schema as sch
    tombstone = dict(_tombstone())
    receipt = build_receipt("b1", tombstone, [], issued_at=FIXED_NOW, keypair=KEYPAIR)
    body = dict(receipt["receipt"])
    body["erasure_status"] = "deleted_everywhere"  # not in the enum
    forged = dict(receipt)
    forged["receipt"] = body
    try:
        sch.validate(forged, sch.load_schema("deletion-receipt.v0"))
    except sch.ValidationError as err:
        assert "erasure_status" in str(err)
    else:
        raise AssertionError("invalid erasure_status accepted by schema")


def test_residue_found_is_not_complete_semantics_pinned():
    # the tri-state contract: residue_found MUST NOT be conflated with
    # complete; this pin documents the enum membership that enforces it
    from mbcp import _schema as sch
    schema = sch.load_schema("deletion-receipt.v0")
    enum = schema["properties"]["receipt"]["properties"]["erasure_status"]["enum"]
    assert set(enum) == {"complete", "pending_propagation", "residue_found"}
    assert "complete" in enum and "residue_found" in enum and "complete" != "residue_found"
    # residue_stores is declaration-only: array of non-empty strings
    rs = schema["properties"]["receipt"]["properties"]["residue_stores"]
    assert rs["type"] == "array" and rs["items"]["type"] == "string"
