"""R3-b3 verifier-round pins (maintainer rulings 2026-12-26).

- B-F1 / B-F2 / B-F3 (verifier B): the L2+ executor<->signing-key binding
  on the VERIFY path and the PACK-INTAKE path, and the receipt<->tombstone
  ``erasure_class`` mirror, each pinned by an honest forgery -- a
  self-consistent, re-signed artifact whose tampered field must still be
  caught. Test-only: no production code changed.
- A-F1 (verifier A): the single-schedule discipline must not be
  bypassable by a two-step ``put(A) -> put(None) -> put(B)`` -- a re-put
  without a retention_window is a typed rejection.
"""

import json
import tempfile
from pathlib import Path

import mbcp
from mbcp.attestation import authorize_source, sign_envelope
from mbcp.bundle import canonical_sha256, make_record
from mbcp.deletion import L1DeletionService, RetentionRejectedError
from mbcp.propagation import (
    PackValidationError,
    export_propagation_pack,
    import_propagation_pack,
)

FIXED_NOW = "2026-12-25T00:00:00Z"


def _service(tmp, name="root"):
    return L1DeletionService(Path(tmp) / name, clock=lambda: FIXED_NOW)


def _bundle_with_record(bundle_id, record_id="rec-1"):
    record = make_record(
        record_id, "fact", "body of " + record_id, "owner", created=FIXED_NOW
    )
    return mbcp.build_bundle(bundle_id, [record])


# ---------------------------------------------------------------------------
# B-F1: verify-path L2+ executor binding
# ---------------------------------------------------------------------------


def test_verify_path_executor_binding_catches_resigned_forgery():
    # build-path first layer passes (executor == root key); the forgery
    # then swaps the executor key_id OUT-OF-BAND and re-signs with the
    # root key -- the verify path is the only remaining defence and must
    # reject (verifier B F-B1: previously unpinned).
    tmp = tempfile.mkdtemp()
    service = _service(tmp)
    service.put_bundle(_bundle_with_record("b1"))
    root_key = service._attestation_keypair()
    receipt = service.delete(
        "b1",
        "rec-1",
        "user request",
        actors=[
            {
                "role": "executor",
                "who": {"key_id": root_key.key_id},
                "basis": "legal_obligation",
            }
        ],
    )
    assert service.verify_receipt(receipt)["ok"]
    forged = json.loads(json.dumps(receipt))
    body = forged["receipt"]
    executors = [a for a in body["actors"] if a["role"] == "executor"]
    assert len(executors) == 1
    executors[0]["who"]["key_id"] = "key-not-the-signing-root"
    # re-signing with the ROOT key keeps the artifact self-consistent --
    # only the declaration check can catch the swapped attribution.
    resigned = sign_envelope(
        {
            "receipt": body,
            "integrity": {"algo": "sha256", "digest": "0" * 64},
        },
        root_key,
        body_field="receipt",
    )
    check = service.verify_receipt(resigned)
    assert not check["ok"]
    assert any(
        "L2+ binding" in problem or "signing" in problem
        for problem in check["problems"]
    )


# ---------------------------------------------------------------------------
# B-F2: pack-intake L2+ executor binding
# ---------------------------------------------------------------------------


def test_pack_intake_executor_binding_rejects_mismatched_signed_pack():
    # A genuinely signed pack (source key; signature + accept-list both
    # pass) whose tombstone names an executor key_id DIFFERENT from the
    # pack signing root key must be rejected at intake (verifier B F-B2:
    # previously unpinned).
    tmp = tempfile.mkdtemp()
    source = _service(tmp, "source")
    source.put_bundle(_bundle_with_record("src-bundle", "rec-src"))
    source_key = source._attestation_keypair()
    source.delete(
        "src-bundle",
        "rec-src",
        "user request",
        actors=[
            {
                "role": "executor",
                "who": {"key_id": source_key.key_id},
                "basis": "legal_obligation",
            }
        ],
    )
    pack = export_propagation_pack(source, source_root="root-src", now=FIXED_NOW)
    body = pack["pack"]
    tombstone = dict(body["tombstones"][0])
    tombstone["actors"] = [
        {
            "role": "executor",
            "who": {"key_id": "key-not-the-pack-signing-root"},
            "basis": "legal_obligation",
        }
    ]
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
    forged = sign_envelope(
        {
            "pack": new_body,
            "integrity": {"algo": "sha256", "digest": canonical_sha256(new_body)},
        },
        source_key,
        body_field="pack",
    )
    dest = _service(tmp, "dest")
    authorize_source(
        dest.root, forged["pack"]["key_id"], forged["pack"]["attestation_pubkey"]
    )
    try:
        import_propagation_pack(dest.root, forged, now=FIXED_NOW)
    except PackValidationError as err:
        assert "signing root key" in str(err)
    else:
        raise AssertionError("executor key mismatch accepted at pack intake")


# ---------------------------------------------------------------------------
# B-F3: receipt<->tombstone erasure_class mirror (verify path)
# ---------------------------------------------------------------------------


def test_erasure_class_mirror_forgery_detected_on_verify_path():
    # A re-signed receipt whose body erasure_class was DOWNGRADED
    # (media_destruction -> access_withdrawal) without touching the
    # embedded tombstone must be rejected by the mirror check (verifier
    # B F-B3: previously unpinned).
    tmp = tempfile.mkdtemp()
    service = _service(tmp)
    service.put_bundle(_bundle_with_record("b1"))
    service.delete(
        "b1",
        "rec-1",
        "user request",
        erasure_class="media_destruction",
        erasure_preconditions={
            "method": "purge",
            "technique": "cryptographic erase",
            "tool": "sanitizer-pro-2",
            "verification_method": "re-read verification",
            "validated_by": "operator-7",
            "sanitization_record_ref": "san/2026/0042",
        },
    )
    receipt_path = service.receipt_paths()[0]
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert service.verify_receipt(receipt)["ok"]
    body = dict(receipt["receipt"])
    assert body["erasure_class"] == "media_destruction"
    body["erasure_class"] = "access_withdrawal"
    body["erasure_preconditions"] = {"key_material_retained": True}
    root_key = service._attestation_keypair()
    resigned = sign_envelope(
        {
            "receipt": body,
            "integrity": {"algo": "sha256", "digest": "0" * 64},
        },
        root_key,
        body_field="receipt",
    )
    check = service.verify_receipt(resigned)
    assert not check["ok"]
    assert any(
        "erasure_class does not match the embedded tombstone" in problem
        for problem in check["problems"]
    )


# ---------------------------------------------------------------------------
# A-F1: single-schedule discipline -- the two-step bypass is closed
# ---------------------------------------------------------------------------


def _window(number=30, unit="days"):
    return {
        "trigger": {"type": "record_created"},
        "duration": {"number": number, "unit": unit, "none": False},
        "deadline_type": "relative_offset",
        "disposition": "erase",
    }


def test_reput_without_window_rejected_not_silent_removal():
    # verifier A F-1: put(A) -> put(None) used to silently remove the
    # only live schedule, opening the two-step definitional-core swap
    # put(A) -> put(None) -> put(B). Both legs must now be rejected.
    tmp = tempfile.mkdtemp()
    service = _service(tmp)
    manifest_a = _bundle_with_record("b1")
    manifest_a["retention_window"] = _window(number=30)
    service.put_bundle(manifest_a)
    # leg 1: re-put WITHOUT a retention_window -> typed rejection
    manifest_none = _bundle_with_record("b1")
    assert "retention_window" not in manifest_none
    try:
        service.put_bundle(manifest_none)
    except RetentionRejectedError as err:
        assert "silently remove" in str(err)
    else:
        raise AssertionError("re-put without window silently removed the schedule")
    # the original schedule survived the failed re-put
    stored = service.get_bundle("b1")
    assert stored["retention_window"]["duration"]["number"] == 30
    # leg 2: the two-step swap now fails end to end -- put(B) with a
    # different definitional core is still the second-live-schedule
    # rejection (the None step removed nothing).
    manifest_b = _bundle_with_record("b1")
    manifest_b["retention_window"] = _window(number=90)
    try:
        service.put_bundle(manifest_b)
    except RetentionRejectedError as err:
        assert "second live schedule" in str(err)
    else:
        raise AssertionError("two-step definitional-core swap succeeded")
    stored = service.get_bundle("b1")
    assert stored["retention_window"]["duration"]["number"] == 30


def test_reput_with_window_still_allows_annotation_evolution():
    # the A-F1 fix must not over-tighten: an identical definitional core
    # with EVOLVED annotation fields (hold state) still re-puts fine, and
    # an id without any existing window may be put freely.
    tmp = tempfile.mkdtemp()
    service = _service(tmp)
    manifest = _bundle_with_record("b1")
    manifest["retention_window"] = _window(number=30)
    service.put_bundle(manifest)
    manifest2 = json.loads(json.dumps(manifest))
    manifest2["retention_window"]["hold"] = {"active": True, "mandate": "litigation"}
    service.put_bundle(manifest2)
    stored = service.get_bundle("b1")
    assert stored["retention_window"]["hold"]["active"] is True
    # fresh id, no window: fine (nothing to remove)
    service.put_bundle(_bundle_with_record("b2"))
