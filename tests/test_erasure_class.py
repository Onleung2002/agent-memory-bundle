"""R3-b3 pins: erasure_class (SPEC 1.2.9) — enum, per-class preconditions,
downgrade rule, executing-root declaration discipline.

Three-way consistency pinned here: the enum values, the per-class
required precondition fields and the block shapes all mirror
schemas/tombstone.v0.json ($defs/erasure_preconditions) and the SPEC
1.2.9 clause. Absence of every optional block is fully
backward-compatible; presence is runtime-checked on both the build path
(typed _schema.ValidationError / ReceiptValidationError /
PackValidationError) and the load path (typed LoadValidationError).
"""

import tempfile
from pathlib import Path

import mbcp
from mbcp import _schema
from mbcp.attestation import generate_keypair
from mbcp.bundle import (
    canonical_sha256,
    make_record,
    make_tombstone,
    validate_tombstone,
)
from mbcp.deletion import L1DeletionService, ReceiptValidationError, build_receipt
from mbcp.propagation import PackValidationError, export_propagation_pack

FIXED_NOW = "2026-12-25T00:00:00Z"

ACCESS_PRECONDITIONS = {"key_material_retained": True}
CRYPTO_PRECONDITIONS = {
    "dek_destruction": True,
    "dek_random_and_independent_of_root_key": True,
    "surviving_plaintext_copies": "none",
}
MEDIA_PRECONDITIONS = {
    "method": "purge",
    "technique": "cryptographic erase",
    "tool": "sanitizer-pro-2",
    "verification_method": "re-read verification",
    "validated_by": "operator-7",
    "sanitization_record_ref": "san/2026/0042",
}


def _service(tmp_path, name="root"):
    return L1DeletionService(Path(tmp_path) / name, clock=lambda: FIXED_NOW)


def _bundle_with_record(bundle_id, record_id="rec-1"):
    record = make_record(
        record_id, "fact", "body of " + record_id, "owner", created=FIXED_NOW
    )
    return mbcp.build_bundle(bundle_id, [record])


def test_all_four_erasure_classes_validate_on_tombstone_and_receipt():
    keypair = generate_keypair()
    for erasure_class, preconditions in (
        ("logical_tombstone", None),
        ("access_withdrawal", ACCESS_PRECONDITIONS),
        ("cryptographic_erasure", CRYPTO_PRECONDITIONS),
        ("media_destruction", MEDIA_PRECONDITIONS),
    ):
        tombstone = make_tombstone(
            "rec-x",
            "user request",
            deleted_at=FIXED_NOW,
            erasure_class=erasure_class,
            erasure_preconditions=preconditions,
        )
        assert tombstone["erasure_class"] == erasure_class
        receipt = build_receipt(
            "b1",
            tombstone,
            [],
            issued_at=FIXED_NOW,
            keypair=keypair,
        )
        assert receipt["receipt"]["erasure_class"] == erasure_class
        if preconditions is not None:
            assert (
                receipt["receipt"]["erasure_preconditions"] == preconditions
            )
            # §1.2.9 downgrade rule: the limitations MUST name the
            # preconditions as declared-but-unverified.
            assert any(
                "not independently verified" in line and erasure_class in line
                for line in receipt["receipt"]["limitations"]
            )


def test_absent_blocks_fully_backward_compatible():
    tombstone = make_tombstone("rec-x", "user request", deleted_at=FIXED_NOW)
    for key in (
        "erasure_class",
        "erasure_preconditions",
        "actors",
        "change_reason",
        "journal_pos",
        "witness_refs",
    ):
        assert key not in tombstone
    receipt = build_receipt(
        "b1", tombstone, [], issued_at=FIXED_NOW, keypair=generate_keypair()
    )
    assert len(receipt["receipt"]["limitations"]) == 3  # plain L1 set


def test_invalid_erasure_class_enum_rejected_build_and_load():
    tombstone = make_tombstone("rec-x", "user request", deleted_at=FIXED_NOW)
    tombstone["erasure_class"] = " total_wipe "  # not in the enum
    try:
        validate_tombstone(tombstone)
    except _schema.ValidationError as err:
        assert "erasure_class" in str(err)
    else:
        raise AssertionError("invalid erasure_class accepted on build path")
    manifest = _bundle_with_record("b1")
    manifest["tombstones"] = [tombstone]
    try:
        mbcp.load([manifest])
    except mbcp.LoadValidationError as err:
        assert "erasure_class" in str(err)
    else:
        raise AssertionError("invalid erasure_class accepted on load path")


def test_access_withdrawal_requires_key_material_retained_true():
    for preconditions in (None, {}, {"key_material_retained": False}):
        try:
            make_tombstone(
                "rec-x",
                "user request",
                deleted_at=FIXED_NOW,
                erasure_class="access_withdrawal",
                erasure_preconditions=preconditions,
            )
        except _schema.ValidationError as err:
            assert "access_withdrawal" in str(err) or "key_material_retained" in str(err)
        else:
            raise AssertionError(
                f"access_withdrawal with {preconditions!r} accepted"
            )


def test_cryptographic_erasure_requires_full_preconditions_and_consistency():
    # missing fields
    try:
        make_tombstone(
            "rec-x",
            "user request",
            deleted_at=FIXED_NOW,
            erasure_class="cryptographic_erasure",
            erasure_preconditions={"dek_destruction": True},
        )
    except _schema.ValidationError as err:
        assert "dek_random_and_independent_of_root_key" in str(err)
    else:
        raise AssertionError("incomplete cryptographic_erasure accepted")
    # contradictory claims: dek not destroyed / not independent
    for contradictory in (
        dict(CRYPTO_PRECONDITIONS, dek_destruction=False),
        dict(CRYPTO_PRECONDITIONS, dek_random_and_independent_of_root_key=False),
    ):
        try:
            make_tombstone(
                "rec-x",
                "user request",
                deleted_at=FIXED_NOW,
                erasure_class="cryptographic_erasure",
                erasure_preconditions=contradictory,
            )
        except _schema.ValidationError as err:
            assert "internally inconsistent" in str(err)
        else:
            raise AssertionError(
                f"contradictory declaration accepted: {contradictory!r}"
            )


def test_media_destruction_requires_all_six_precondition_fields():
    for missing in ("technique", "tool", "verification_method", "validated_by", "sanitization_record_ref"):
        preconditions = {k: v for k, v in MEDIA_PRECONDITIONS.items() if k != missing}
        try:
            make_tombstone(
                "rec-x",
                "user request",
                deleted_at=FIXED_NOW,
                erasure_class="media_destruction",
                erasure_preconditions=preconditions,
            )
        except _schema.ValidationError as err:
            assert missing in str(err)
        else:
            raise AssertionError(
                f"media_destruction without {missing} accepted"
            )
    # bad method enum
    try:
        make_tombstone(
            "rec-x",
            "user request",
            deleted_at=FIXED_NOW,
            erasure_class="media_destruction",
            erasure_preconditions=dict(MEDIA_PRECONDITIONS, method="shred"),
        )
    except _schema.ValidationError as err:
        assert "method" in str(err)
    else:
        raise AssertionError("media_destruction with method='shred' accepted")


def test_orphan_preconditions_block_without_class_is_tolerated():
    # Schema-valid combination; with no declared class there is nothing
    # to be inconsistent with, so the runtime checker leaves it alone.
    tombstone = make_tombstone(
        "rec-x",
        "user request",
        deleted_at=FIXED_NOW,
        erasure_preconditions={"key_material_retained": True},
    )
    assert tombstone["erasure_preconditions"] == {"key_material_retained": True}


def test_precondition_field_types_rejected_on_load_path():
    tombstone = make_tombstone("rec-x", "user request", deleted_at=FIXED_NOW)
    tombstone["erasure_class"] = "access_withdrawal"
    tombstone["erasure_preconditions"] = {"key_material_retained": "yes"}
    manifest = _bundle_with_record("b1")
    manifest["tombstones"] = [tombstone]
    try:
        mbcp.load([manifest])
    except mbcp.LoadValidationError as err:
        assert "key_material_retained" in str(err)
    else:
        raise AssertionError("string-typed precondition accepted on load path")


def test_pack_intake_enforces_erasure_class_rules():
    # Honest forgery form: rebuild the pack with an internally
    # inconsistent class declaration and RE-SIGN it with the source key,
    # recomputing every digest layer — the attestation verifies, the
    # accept-list passes, and the R3-b3 runtime block check at intake
    # must still reject (PackValidationError, not AttestationError).
    tmp = tempfile.mkdtemp()
    source = _service(tmp, "source")
    source.put_bundle(_bundle_with_record("src-bundle", "rec-src"))
    source.delete("src-bundle", "rec-src", "user request")
    pack = export_propagation_pack(
        source, source_root="root-src", now=FIXED_NOW
    )
    keypair = source._attestation_keypair()
    body = pack["pack"]
    tombstone = dict(body["tombstones"][0])
    tombstone["erasure_class"] = "cryptographic_erasure"
    tombstone["erasure_preconditions"] = {"dek_destruction": True}
    tombstones = [tombstone]
    digests = sorted(canonical_sha256(t) for t in tombstones)
    pack_digest = canonical_sha256(
        {"source_root": body["source_root"], "tombstone_digests": digests}
    )
    new_body = {
        "source_root": body["source_root"],
        "issued_at": body["issued_at"],
        "tombstones": tombstones,
        "tombstone_digests": digests,
        "pack_digest": pack_digest,
        "attestation": {
            "source_root": body["source_root"],
            "pack_digest": pack_digest,
            "issued_at": body["attestation"]["issued_at"],
        },
        "key_id": body["key_id"],
        "attestation_pubkey": body["attestation_pubkey"],
    }
    from mbcp.attestation import sign_envelope
    from mbcp.propagation import import_propagation_pack
    from mbcp.attestation import authorize_source

    forged = sign_envelope(
        {
            "pack": new_body,
            "integrity": {"algo": "sha256", "digest": canonical_sha256(new_body)},
        },
        keypair,
        body_field="pack",
    )
    dest = _service(tmp, "dest")
    authorize_source(
        dest.root,
        forged["pack"]["key_id"],
        forged["pack"]["attestation_pubkey"],
    )
    try:
        import_propagation_pack(dest.root, forged, now=FIXED_NOW)
    except PackValidationError as err:
        assert "cryptographic_erasure" in str(err)
    else:
        raise AssertionError("inconsistent pack tombstone accepted at intake")


def test_property_report_erasure_class_section_downgrades_to_declared():
    service = _service(tempfile.mkdtemp())
    service.put_bundle(_bundle_with_record("b1"))
    service.delete(
        "b1",
        "rec-1",
        "user request",
        erasure_class="media_destruction",
        erasure_preconditions=dict(MEDIA_PRECONDITIONS),
    )
    receipt_path = service.receipt_paths()[0]
    import json

    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    report = service.erasure_property_report(receipt)
    section = report["erasure_class"]
    assert section["class"] == "media_destruction"
    assert section["evidence_grade"] == "declared"
    assert section["verified"] is False
    assert sorted(section["unverified_preconditions"]) == sorted(
        MEDIA_PRECONDITIONS
    )
    assert section["missing_preconditions"] == []


def test_client_side_class_assertion_not_adopted_by_verify_path():
    # SAIHM §8.6 discipline: only a class bound inside the root-signed
    # envelope is adopted. A class asserted on an unsigned side channel
    # (the raw journal line) but absent from the signed receipt is
    # ignored by the property report.
    service = _service(tempfile.mkdtemp())
    service.put_bundle(_bundle_with_record("b1"))
    service.delete("b1", "rec-1", "user request")
    import json

    receipt = json.loads(service.receipt_paths()[0].read_text(encoding="utf-8"))
    assert "erasure_class" not in receipt["receipt"]
    # out-of-band journal generation asserts a class WITHOUT a signature
    journal_line = make_tombstone(
        "rec-1",
        "user request (out-of-band rewrite)",
        deleted_at=FIXED_NOW,
        erasure_class="media_destruction",
        erasure_preconditions=dict(MEDIA_PRECONDITIONS),
    )
    service._append_journal(journal_line)
    report = service.erasure_property_report(receipt)
    assert report["erasure_class"] is None
    # the signed receipt still verifies (its own tombstone generation is
    # still in the journal); the forgery never enters the class channel.
    assert service.verify_receipt(receipt)["ok"]


def test_receipt_executor_must_match_signing_key():
    service = _service(tempfile.mkdtemp())
    service.put_bundle(_bundle_with_record("b1"))
    foreign = generate_keypair()
    actors = [
        {"role": "executor", "who": {"key_id": foreign.key_id}, "basis": "legal_obligation"}
    ]
    try:
        service.delete("b1", "rec-1", "user request", actors=actors)
    except ReceiptValidationError as err:
        assert "signing root key" in str(err)
    else:
        raise AssertionError("executor key mismatch accepted at receipt build")
