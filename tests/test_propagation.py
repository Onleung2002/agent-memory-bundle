"""L2 propagation pack / ack contracts (M3 round 2, RFC Q1/Q2/Q3 + UC1).

Covers:

- export determinism (same journal state -> byte-identical pack);
- the pack digest chain (per-tombstone digest -> sorted-list pack digest
  -> attestation -> artifact integrity) and every forgery class that must
  be rejected: mutated tombstone with a stale digest list, pack_digest
  recomputed over the wrong set, missing attestation, tampered artifact;
- A-19 apply semantics: store records targeted by pack tombstones are
  removed through the tombstone-first machinery;
- idempotent re-import (no new journal lines, identical ack) and
  order-independence (same tombstones in a different pack order -> same
  final state, same ack);
- the pending->acked propagation.jsonl journal: line shape, fsync-before-
  return, corrupt line -> loud typed error;
- M4 Round B (SPEC 1.2.6/1.2.7): pack ed25519 attestation — the signature
  gate runs BEFORE the digest-chain gate and the fail-closed authorized-
  source accept-list; the explicit honesty contract on the ack limitations
  (mutation-checked: no overclaim).

UPDATED-PINS (M4 Round B): pack exports are signed with the SOURCE root's
per-root keypair, and intake is fail-closed against the destination root's
accept-list — every successful-import fixture now authorizes the source
key first, body-tampered forgeries now fail at the SIGNATURE layer
(AttestationVerifyError) instead of the digest chain, and export
determinism is pinned on ONE root (two distinct roots have distinct
attestation keys, so their packs differ even for identical journal
states).
"""

import builtins
import json
import os
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

from m2_helpers import DELETED_AT, OWNER

import mbcp.propagation as propagation_module

from mbcp import (
    ACK_LIMITATIONS,
    AttestationVerifyError,
    AuthorizationRejectedError,
    L1DeletionService,
    MissingAttestationError,
    PackValidationError,
    PropagationError,
    PropagationJournalError,
    authorize_source,
    build_bundle,
    canonical_bytes,
    canonical_sha256,
    export_propagation_pack,
    import_propagation_pack,
    load,
    make_record,
    read_propagation_journal,
    record_pending_propagation,
)

from syn import FIXED_TS, assert_raises

SOURCE_ROOT_ID = "root-source-synthetic"
DEST_ROOT_ID = "root-dest-synthetic"
IMPORTED_AT = "2026-11-06T02:00:00Z"


def _source_service(tmp, name="source"):
    """A source root with two bundles and two deletions in the journal."""
    service = L1DeletionService(Path(tmp) / name, clock=lambda: DELETED_AT)
    service.put_bundle(
        build_bundle(
            "bundle-alpha",
            records=[
                make_record("rec-001", "fact", "synthetic one", OWNER, created=FIXED_TS),
                make_record("rec-002", "fact", "synthetic two", OWNER, created=FIXED_TS),
            ],
        )
    )
    service.put_bundle(
        build_bundle(
            "bundle-beta",
            records=[
                make_record("rec-003", "fact", "synthetic three", OWNER, created=FIXED_TS),
            ],
        )
    )
    service.delete("bundle-alpha", "rec-002", "synthetic erasure one")
    service.delete("bundle-beta", "rec-003", "synthetic erasure two")
    return service


def _dest_service(tmp, name="dest"):
    """A destination root holding stale copies of every deleted id."""
    service = L1DeletionService(Path(tmp) / name, clock=lambda: DELETED_AT)
    service.put_bundle(
        build_bundle(
            "bundle-dest",
            records=[
                make_record("rec-001", "fact", "dest copy one", OWNER, created=FIXED_TS),
                make_record("rec-002", "fact", "dest stale copy two", OWNER, created=FIXED_TS),
                make_record("rec-003", "fact", "dest stale copy three", OWNER, created=FIXED_TS),
            ],
        )
    )
    return service


def _authorize(dest, pack):
    """M4 Round B (SPEC 1.2.7): intake is fail-closed — a successful
    import fixture must authorize the pack's source key at the
    destination root first (multi-root deployments configure accept-lists
    as a normal conformance requirement)."""
    authorize_source(
        dest.root, pack["pack"]["key_id"], pack["pack"]["attestation_pubkey"]
    )


def _pack(tmp, name="source", **kwargs):
    """Export a pack from a fresh source root at <tmp>/<name>.

    (Round C1: two exports of the SAME journal state must use DIFFERENT
    directories — the write boundary now refuses to re-put manifests whose
    records carry tombstoned ids, which is exactly what a second _pack on
    one root would attempt.)
    """
    service = _source_service(tmp, name)
    kwargs.setdefault("source_root", SOURCE_ROOT_ID)
    return export_propagation_pack(
        service, now=FIXED_TS, **kwargs
    )


# -- export -----------------------------------------------------------------

def test_export_pack_is_deterministic_byte_identical():
    # Same root + same journal state + same (source_root, now) ->
    # byte-identical packs, run twice against one root (export does not
    # mutate, and the write boundary only forbids RE-PUTTING manifests,
    # not re-exporting).
    #
    # UPDATED-PIN (M4 Round B, SPEC 1.2.6): the old pin exported from two
    # separate roots — that died with per-root attestation keys, since two
    # distinct roots sign with DIFFERENT keypairs and their packs differ
    # even for identical journal state (see
    # test_distinct_roots_sign_with_distinct_keys below). Export does not
    # mutate the root, so one root exported twice is the honest pin.
    with tempfile.TemporaryDirectory() as tmp:
        pack1 = _pack(tmp)
        service = L1DeletionService(Path(tmp) / "source", clock=lambda: DELETED_AT)
        pack2 = export_propagation_pack(
            service, source_root=SOURCE_ROOT_ID, now=FIXED_TS
        )
    assert canonical_bytes(pack1) == canonical_bytes(pack2)


def test_distinct_roots_sign_with_distinct_keys():
    # Round B corollary: per-root keypairs mean two roots exporting the
    # same tombstone state produce packs that differ EXACTLY in the
    # attestation block (key_id, attestation_pubkey, attestation_sig) —
    # the propagated tombstone content is unchanged.
    with tempfile.TemporaryDirectory() as tmp:
        pack1 = _pack(tmp, "source-1")
        pack2 = _pack(tmp, "source-2")
    assert pack1["pack"]["key_id"] != pack2["pack"]["key_id"]
    stripped1 = json.loads(json.dumps(pack1))
    stripped2 = json.loads(json.dumps(pack2))
    for artifact in (stripped1, stripped2):
        del artifact["attestation_sig"]
        del artifact["pack"]["key_id"]
        del artifact["pack"]["attestation_pubkey"]
        # the self-digest covered the key fields — recompute over the
        # stripped body so the comparison isolates the attestation block
        artifact["integrity"]["digest"] = canonical_sha256(artifact["pack"])
    assert stripped1 == stripped2


def test_export_pack_digest_chain_verifies():
    with tempfile.TemporaryDirectory() as tmp:
        pack = _pack(tmp)
    body = pack["pack"]
    digests = sorted(canonical_sha256(t) for t in body["tombstones"])
    assert body["tombstone_digests"] == digests
    # Round C1 (SPEC §2 audit-tightening, audit §7): the pack digest binds
    # the source root AND the sorted tombstone digest list.
    assert body["pack_digest"] == canonical_sha256({
        "source_root": SOURCE_ROOT_ID,
        "tombstone_digests": digests,
    })
    assert body["attestation"]["pack_digest"] == body["pack_digest"]
    assert body["attestation"]["source_root"] == SOURCE_ROOT_ID
    assert body["attestation"]["issued_at"] == FIXED_TS
    assert pack["integrity"]["digest"] == canonical_sha256(body)
    assert {t["target_id"] for t in body["tombstones"]} == {"rec-002", "rec-003"}


def test_same_tombstone_set_from_two_roots_is_different_packs():
    # audit §7 probe: two source roots holding the SAME tombstone set must
    # produce DIFFERENT pack digests, land on DIFFERENT ack paths, and
    # each ack must name its own for_source_root — the ack-attribution
    # collision across roots is closed.
    with tempfile.TemporaryDirectory() as tmp:
        pack_a = _pack(tmp, "source-a", source_root="root-a")
        pack_b = _pack(tmp, "source-b", source_root="root-b")
        assert (
            [t["target_id"] for t in pack_a["pack"]["tombstones"]]
            == [t["target_id"] for t in pack_b["pack"]["tombstones"]]
        )
        assert pack_a["pack"]["pack_digest"] != pack_b["pack"]["pack_digest"]

        dest = _dest_service(tmp, "dest")
        _authorize(dest, pack_a)
        _authorize(dest, pack_b)
        ack_a = import_propagation_pack(dest.root, pack_a, now=IMPORTED_AT)
        ack_b = import_propagation_pack(dest.root, pack_b, now=IMPORTED_AT)

        assert ack_a["ack"]["pack_digest"] == pack_a["pack"]["pack_digest"]
        assert ack_b["ack"]["pack_digest"] == pack_b["pack"]["pack_digest"]
        assert ack_a["ack"]["for_source_root"] == "root-a"
        assert ack_b["ack"]["for_source_root"] == "root-b"
        # separate ack artifacts, keyed by pack_digest[:16]
        assert pack_a["pack"]["pack_digest"][:16] != pack_b["pack"]["pack_digest"][:16]
        for pack in (pack_a, pack_b):
            ack_path = (
                dest.root / "propagation" / "acks"
                / f"{pack['pack']['pack_digest'][:16]}.json"
            )
            assert ack_path.exists()


def test_export_pack_target_ids_filter():
    with tempfile.TemporaryDirectory() as tmp:
        pack = _pack(tmp, target_ids=["rec-002"])
    assert [t["target_id"] for t in pack["pack"]["tombstones"]] == ["rec-002"]


# -- forgery rejection (digest-chain integrity layer only) ------------------

def test_import_rejects_mutated_tombstone_with_stale_digest_list():
    # UPDATED-PIN (M4 Round B): body tampering breaks the ed25519
    # signature, so the rejection now fires at the OUTERMOST layer
    # (AttestationVerifyError), before the digest chain is even reached.
    with tempfile.TemporaryDirectory() as tmp:
        pack = _pack(tmp)
        forged = json.loads(json.dumps(pack))
        forged["pack"]["tombstones"][0]["reason"] = "laundered reason"
        dest = _dest_service(tmp)
        before = dest.journal_path.read_bytes() if dest.journal_path.exists() else b""
        assert_raises(
            AttestationVerifyError,
            import_propagation_pack, dest.root, forged, now=IMPORTED_AT,
        )
        # nothing applied: journal untouched, record still present
        after = dest.journal_path.read_bytes() if dest.journal_path.exists() else b""
        assert before == after
        assert any(r["id"] == "rec-002" for r in dest.get_bundle("bundle-dest")["records"])


def test_import_rejects_pack_digest_recomputed_over_wrong_set():
    # UPDATED-PIN (M4 Round B): the recomputed integrity invalidates the
    # signature — rejected at the attestation layer.
    with tempfile.TemporaryDirectory() as tmp:
        pack = _pack(tmp)
        forged = json.loads(json.dumps(pack))
        # drop one tombstone AND its digest, but keep the ORIGINAL pack_digest
        # (recomputed over the full set, now the wrong set) + re-integrity.
        forged["pack"]["tombstones"] = forged["pack"]["tombstones"][1:]
        forged["pack"]["tombstone_digests"] = forged["pack"]["tombstone_digests"][1:]
        forged["integrity"]["digest"] = canonical_sha256(forged["pack"])
        dest = _dest_service(tmp)
        assert_raises(
            AttestationVerifyError,
            import_propagation_pack, dest.root, forged, now=IMPORTED_AT,
        )
        assert dest.get_bundle("bundle-dest")["records"], "forged partial pack applied"


def test_import_rejects_unsorted_tombstone_digests_r3b2_a49():
    # R3-b2 A-49 (SPEC §1.2.6): tombstone_digests must ARRIVE pre-sorted.
    # A mis-ordered list is a typed PackValidationError, not silently
    # sorted into place by the verifier. The forgery is otherwise fully
    # self-consistent (pack_digest still binds the SORTED digest list,
    # integrity redone, re-signed with the source keypair), so the sorted
    # gate is the ONLY check it can trip — restoring the old silent sort
    # lets it import (that is the prove_red mutation for this pin).
    with tempfile.TemporaryDirectory() as tmp:
        pack = _pack(tmp)
        from mbcp.attestation import load_keypair, sign_envelope
        source_key = load_keypair(Path(tmp) / "source")
        body = json.loads(json.dumps(pack["pack"]))
        body["tombstone_digests"] = list(reversed(body["tombstone_digests"]))
        artifact = {
            "pack": body,
            "integrity": {"algo": "sha256", "digest": canonical_sha256(body)},
        }
        forged = sign_envelope(artifact, source_key, body_field="pack")
        dest = _dest_service(tmp)
        _authorize(dest, forged)
        before = dest.journal_path.read_bytes() if dest.journal_path.exists() else b""
        try:
            import_propagation_pack(dest.root, forged, now=IMPORTED_AT)
        except PackValidationError as _err:
            # A-49 named-gate attribution (verifier B F3, 2026-12-19):
            # bind the pre-sorted gate's own diagnostic, not only the
            # content-mismatch backstop.
            assert "is not sorted" in str(_err), (
                "rejection must carry the A-49 pre-sorted gate diagnostic, "
                f"got: {_err}"
            )
        else:
            raise AssertionError("expected PackValidationError")
        # nothing applied: journal untouched, record still present
        after = dest.journal_path.read_bytes() if dest.journal_path.exists() else b""
        assert before == after
        assert any(r["id"] == "rec-002" for r in dest.get_bundle("bundle-dest")["records"])

        # positive control: the same pack with the digest list sorted
        # imports cleanly, and the ack binds the same pack_digest
        dest_ok = _dest_service(tmp, "dest-ok")
        _authorize(dest_ok, pack)
        ack_ok = import_propagation_pack(dest_ok.root, pack, now=IMPORTED_AT)
        assert ack_ok["ack"]["pack_digest"] == pack["pack"]["pack_digest"]


def test_import_rejects_missing_attestation():
    # UPDATED-PIN (M4 Round B): deleting the digest-chain attestation
    # block changes the signed body, so the signature layer rejects.
    with tempfile.TemporaryDirectory() as tmp:
        pack = _pack(tmp)
        del pack["pack"]["attestation"]
        dest = _dest_service(tmp)
        assert_raises(
            AttestationVerifyError,
            import_propagation_pack, dest.root, pack, now=IMPORTED_AT,
        )

def test_import_rejects_missing_attestation_sig_field():
    # SPEC 1.2.6 forgery mode (a): NO signature field at all — typed
    # reject naming the field, before anything else.
    with tempfile.TemporaryDirectory() as tmp:
        pack = _pack(tmp)
        del pack["attestation_sig"]
        dest = _dest_service(tmp)
        try:
            import_propagation_pack(dest.root, pack, now=IMPORTED_AT)
        except MissingAttestationError as err:
            assert "attestation_sig" in str(err)
        else:
            raise AssertionError("expected MissingAttestationError")

def test_import_rejects_pack_resigned_by_wrong_key():
    # SPEC 1.2.6 forgery mode (d), pack path: a pack tampered and then
    # RE-SIGNED by an attacker key verifies mathematically, but the
    # attacker key is not in the accept-list -> AuthorizationRejectedError.
    with tempfile.TemporaryDirectory() as tmp:
        pack = _pack(tmp)
        forged = json.loads(json.dumps(pack))
        forged["pack"]["tombstones"][0]["reason"] = "laundered reason"
        from syn import syn_keypair
        from mbcp.attestation import sign_envelope
        attacker = syn_keypair()
        # strip the attacker's key fields, re-sign over the tampered body
        del forged["attestation_sig"]
        del forged["pack"]["key_id"]
        del forged["pack"]["attestation_pubkey"]
        forged = sign_envelope(forged, attacker, body_field="pack")
        dest = _dest_service(tmp)
        _authorize(dest, pack)  # the REAL source key is authorized ...
        assert_raises(
            AuthorizationRejectedError,
            import_propagation_pack, dest.root, forged, now=IMPORTED_AT,
        )


def test_import_rejects_attestation_bound_to_other_pack():
    # UPDATED-PIN (M4 Round B): recomputed integrity invalidates the
    # signature — rejected at the attestation layer.
    with tempfile.TemporaryDirectory() as tmp:
        pack = _pack(tmp)
        other = _pack(tmp, "other-source", target_ids=["rec-002"])
        forged = json.loads(json.dumps(pack))
        forged["pack"]["attestation"] = other["pack"]["attestation"]
        forged["integrity"]["digest"] = canonical_sha256(forged["pack"])
        dest = _dest_service(tmp)
        assert_raises(
            AttestationVerifyError,
            import_propagation_pack, dest.root, forged, now=IMPORTED_AT,
        )


def test_import_rejects_tampered_artifact_integrity():
    # UPDATED-PIN (M4 Round B): a body change without re-signing fails at
    # the signature layer (this is exactly what the L4 attestation adds:
    # the destination writer can no longer forge a self-consistent pack).
    with tempfile.TemporaryDirectory() as tmp:
        pack = _pack(tmp)
        forged = json.loads(json.dumps(pack))
        forged["pack"]["source_root"] = "root-impostor"
        # integrity.digest NOT recomputed -> whole-artifact tampering
        dest = _dest_service(tmp)
        assert_raises(
            AttestationVerifyError,
            import_propagation_pack, dest.root, forged, now=IMPORTED_AT,
        )

def test_import_rejects_tampered_pack_that_was_resigned_with_source_key():
    # The digest-chain gate still exists UNDER the signature layer: a
    # pack tampered and re-signed with the SOURCE key (the destination
    # root cannot produce this — it proves the source key signed a pack
    # whose internal digest chain was then broken) passes attestation +
    # authorization and dies at the digest chain with PackValidationError.
    with tempfile.TemporaryDirectory() as tmp:
        pack = _pack(tmp)
        forged = json.loads(json.dumps(pack))
        forged["pack"]["tombstones"][0]["reason"] = "laundered reason"
        from mbcp.attestation import KeyPair, load_keypair
        source_key = load_keypair(Path(tmp) / "source")
        del forged["attestation_sig"]
        del forged["pack"]["key_id"]
        del forged["pack"]["attestation_pubkey"]
        from mbcp.attestation import sign_envelope
        forged = sign_envelope(forged, source_key, body_field="pack")
        dest = _dest_service(tmp)
        _authorize(dest, forged)  # authorizes under the source key_id
        assert_raises(
            PackValidationError,
            import_propagation_pack, dest.root, forged, now=IMPORTED_AT,
        )


# -- apply semantics (A-19) ---------------------------------------------------

def test_import_applies_tombstones_and_removes_targeted_records():
    with tempfile.TemporaryDirectory() as tmp:
        pack = _pack(tmp)
        dest = _dest_service(tmp)
        _authorize(dest, pack)
        ack = import_propagation_pack(dest.root, pack, now=IMPORTED_AT)

        # store records targeted by pack tombstones are gone (id-wide)
        manifest = dest.get_bundle("bundle-dest")
        assert sorted(r["id"] for r in manifest["records"]) == ["rec-001"]
        # journal + manifest both gained the tombstones
        assert {t["target_id"] for t in dest.journal_tombstones()} == {
            "rec-002",
            "rec-003",
        }
        assert {t["target_id"] for t in manifest["tombstones"]} == {
            "rec-002",
            "rec-003",
        }
        # a stale re-import of the dest bundle cannot resurrect the ids
        assert [r["id"] for r in load([dest.get_bundle("bundle-dest")]).records] == ["rec-001"]

        # ack artifact is on disk, schema-shaped, self-consistent
        ack_path = (
            dest.root / "propagation" / "acks" / f"{pack['pack']['pack_digest'][:16]}.json"
        )
        assert ack_path.exists()
        assert json.loads(ack_path.read_text(encoding="utf-8")) == ack
        assert ack["ack"]["pack_digest"] == pack["pack"]["pack_digest"]
        assert ack["ack"]["for_source_root"] == SOURCE_ROOT_ID
        assert ack["ack"]["imported_tombstone_digests"] == sorted(
            canonical_sha256(t) for t in pack["pack"]["tombstones"]
        )
        assert ack["integrity"]["digest"] == canonical_sha256(ack["ack"])


# -- idempotency + order independence -----------------------------------------

def test_import_is_idempotent_no_new_journal_lines_same_ack():
    with tempfile.TemporaryDirectory() as tmp:
        pack = _pack(tmp)
        dest = _dest_service(tmp)
        _authorize(dest, pack)
        ack1 = import_propagation_pack(dest.root, pack, now=IMPORTED_AT)
        journal_lines_1 = dest.journal_path.read_text(encoding="utf-8").count("\n")
        ack2 = import_propagation_pack(dest.root, pack, now=IMPORTED_AT)
        journal_lines_2 = dest.journal_path.read_text(encoding="utf-8").count("\n")
    assert journal_lines_1 == journal_lines_2
    assert ack1 == ack2


def _reversed_pack(pack, keypair):
    """Same tombstones in reverse pack order (integrity + SIGNATURE redone).

    The pack digest binds (source_root, SORTED tombstone digest list), so
    reordering the tombstones leaves it unchanged. Round B: reordering
    changes the signed bytes, so the pack must be RE-SIGNED with the
    source root's keypair for the fixture to reach intake."""
    from mbcp.attestation import sign_envelope
    body = json.loads(json.dumps(pack["pack"]))
    body["tombstones"] = list(reversed(body["tombstones"]))
    # A-49 (R3-b2): tombstone_digests must be pre-sorted on input, so the
    # digest list is kept sorted here. 2026-12-19 maintainer-approved
    # reshape: the pin under test is order-independence of the tombstones
    # array (same state, same ack); the old fixture accidentally relied on
    # import-time silent sorting of the digest list (removed in A-49).
    body["tombstone_digests"] = sorted(
        canonical_sha256(t) for t in body["tombstones"]
    )
    artifact = {
        "pack": body,
        "integrity": {"algo": "sha256", "digest": canonical_sha256(body)},
    }
    return sign_envelope(artifact, keypair, body_field="pack")


def test_import_is_order_independent_same_state_same_ack():
    with tempfile.TemporaryDirectory() as tmp:
        pack = _pack(tmp)
        dest_a = _dest_service(tmp, "dest-a")
        dest_b = _dest_service(tmp, "dest-b")
        _authorize(dest_a, pack)
        _authorize(dest_b, pack)
        ack_a = import_propagation_pack(dest_a.root, pack, now=IMPORTED_AT)
        from mbcp.attestation import load_keypair
        source_key = load_keypair(Path(tmp) / "source")
        ack_b = import_propagation_pack(
            dest_b.root, _reversed_pack(pack, source_key), now=IMPORTED_AT
        )
        assert ack_a == ack_b
        assert canonical_bytes(dest_a.get_bundle("bundle-dest")) == canonical_bytes(
            dest_b.get_bundle("bundle-dest")
        )


# -- propagation.jsonl journal -------------------------------------------------

def test_propagation_journal_records_acked_line_with_shape():
    with tempfile.TemporaryDirectory() as tmp:
        pack = _pack(tmp)
        dest = _dest_service(tmp)
        _authorize(dest, pack)
        ack = import_propagation_pack(dest.root, pack, now=IMPORTED_AT)
        entries = read_propagation_journal(dest.root)
    assert len(entries) == 1
    (entry,) = entries
    assert entry["status"] == "acked"
    assert entry["pack_digest"] == pack["pack"]["pack_digest"]
    assert entry["source_root"] == SOURCE_ROOT_ID
    assert entry["ack_digest"] == ack["integrity"]["digest"]
    assert entry["at"] == IMPORTED_AT


def test_pending_propagation_is_recorded_but_is_not_evidence():
    # UPDATED-PIN (M4 Round B, SPEC 1.2.8): the pending channel carries
    # the PACK (signature-verified at enqueue); retry_count/next_attempt_at
    # ride on the entry.
    with tempfile.TemporaryDirectory() as tmp:
        pack = _pack(tmp)
        dest = _dest_service(tmp)
        record_pending_propagation(dest.root, pack, now=IMPORTED_AT)
        entries = read_propagation_journal(dest.root)
        # fail-closed: nothing was applied, the line is explicitly pending
        assert [e["status"] for e in entries] == ["pending"]
        assert entries[0]["ack_digest"] is None
        assert entries[0]["retry_count"] == 0
        assert entries[0]["next_attempt_at"] == IMPORTED_AT
        assert {t["target_id"] for t in dest.journal_tombstones()} == set()
        assert len(dest.get_bundle("bundle-dest")["records"]) == 3


def test_propagation_journal_fsync_before_return():
    # The propagation.jsonl fd must be fsynced before import returns, and
    # only AFTER the ack artifact is durably written (fail-closed ordering).
    events = []
    journal_fds = set()
    real_open = builtins.open
    real_fsync = os.fsync
    real_atomic_write = propagation_module._atomic_write

    class _JournalFile:
        def __init__(self, fh):
            self._fh = fh
            self._fd = fh.fileno()

        def __enter__(self):
            self._fh.__enter__()
            return self

        def __exit__(self, *exc):
            try:
                return self._fh.__exit__(*exc)
            finally:
                journal_fds.discard(self._fd)

        def __getattr__(self, name):
            return getattr(self._fh, name)

        def fileno(self):
            return self._fd

        def close(self):
            try:
                return self._fh.close()
            finally:
                journal_fds.discard(self._fd)

    def tracking_open(path, mode="r", *args, **kwargs):
        fh = real_open(path, mode, *args, **kwargs)
        if "propagation.jsonl" in str(path) and "a" in mode:
            journal_fds.add(fh.fileno())
            return _JournalFile(fh)
        return fh

    def tracking_fsync(fd):
        events.append(("fsync", fd in journal_fds))
        return real_fsync(fd)

    def tracking_atomic_write(path, data):
        if str(path).endswith(".json") and "acks" in str(path):
            events.append(("ack-write", str(path)))
        return real_atomic_write(path, data)

    builtins.open = tracking_open
    os.fsync = tracking_fsync
    propagation_module._atomic_write = tracking_atomic_write
    try:
        with tempfile.TemporaryDirectory() as tmp:
            pack = _pack(tmp)
            dest = _dest_service(tmp)
            _authorize(dest, pack)
            baseline = len(events)
            import_propagation_pack(dest.root, pack, now=IMPORTED_AT)
    finally:
        builtins.open = real_open
        os.fsync = real_fsync
        propagation_module._atomic_write = real_atomic_write

    events = events[baseline:]
    ack_writes = [i for i, event in enumerate(events) if event[0] == "ack-write"]
    journal_fsyncs = [
        i for i, event in enumerate(events) if event == ("fsync", True)
    ]
    assert ack_writes, "ack artifact was never written"
    assert journal_fsyncs, "propagation.jsonl fd was never fsynced"
    assert max(ack_writes) < max(journal_fsyncs), events


def test_corrupt_propagation_journal_raises_typed_error():
    with tempfile.TemporaryDirectory() as tmp:
        dest = _dest_service(tmp)
        pack = _pack(tmp)
        # UPDATED-PIN (M4 Round B): the pending channel carries the signed
        # pack itself (SPEC 1.2.8) — enqueue a real export.
        record_pending_propagation(dest.root, pack, now=IMPORTED_AT)
        path = dest.root / "propagation.jsonl"
        with open(path, "ab") as fh:
            fh.write(b"this is not json\n")
        try:
            read_propagation_journal(dest.root)
        except PropagationJournalError as err:
            assert "propagation.jsonl" in str(err)
        else:
            raise AssertionError("expected PropagationJournalError")


def test_propagation_journal_is_attempts_audit_one_line_per_intake():
    # BACKLOG M3 round-2 advisory 1 (PIN, not a bug): propagation.jsonl is
    # an ATTEMPTS AUDIT — every successful intake, INCLUDING an idempotent
    # no-op re-import that applied nothing, appends exactly one acked line.
    # Growth per re-import is the specified behaviour; a future dedupe
    # refactor must change this test deliberately, not silently.
    with tempfile.TemporaryDirectory() as tmp:
        pack = _pack(tmp)
        dest = _dest_service(tmp)
        _authorize(dest, pack)
        import_propagation_pack(dest.root, pack, now=IMPORTED_AT)
        import_propagation_pack(dest.root, pack, now=IMPORTED_AT)
        entries = read_propagation_journal(dest.root)
    assert len(entries) == 2
    assert entries[0] == entries[1]
    assert all(e["status"] == "acked" for e in entries)


def test_propagation_journal_invalid_utf8_raises_typed_error():
    # BACKLOG M3 round-2 advisory 2: bytes are decoded explicitly per line;
    # invalid UTF-8 raises the typed error with path:lineno, never a bare
    # UnicodeDecodeError.
    with tempfile.TemporaryDirectory() as tmp:
        dest = _dest_service(tmp)
        pack = _pack(tmp)
        # UPDATED-PIN (M4 Round B): the pending channel carries the signed
        # pack itself (SPEC 1.2.8) — enqueue a real export.
        record_pending_propagation(dest.root, pack, now=IMPORTED_AT)
        path = dest.root / "propagation.jsonl"
        with open(path, "ab") as fh:
            fh.write(b"\xff\xfe\x00not-utf8\n")
        try:
            read_propagation_journal(dest.root)
        except PropagationJournalError as err:
            assert "propagation.jsonl" in str(err)
            assert "invalid UTF-8" in str(err)
        else:
            raise AssertionError("expected PropagationJournalError")


def test_noop_reimport_tampered_ack_is_reissued_not_returned():
    # BACKLOG M3 round-2 advisory 3: the no-op re-import read-back must not
    # return a tampered ack. The on-disk artifact's integrity.digest is
    # re-checked; a mismatch means the ack is re-issued from state (which
    # is idempotent — same content, correct integrity) and the tampered
    # bytes are overwritten.
    with tempfile.TemporaryDirectory() as tmp:
        pack = _pack(tmp)
        dest = _dest_service(tmp)
        _authorize(dest, pack)
        ack1 = import_propagation_pack(dest.root, pack, now=IMPORTED_AT)
        ack_path = (
            dest.root / "propagation" / "acks"
            / f"{pack['pack']['pack_digest'][:16]}.json"
        )
        tampered = json.loads(ack_path.read_text(encoding="utf-8"))
        tampered["ack"]["imported_at"] = "2031-01-01T00:00:00Z"
        ack_path.write_text(json.dumps(tampered), encoding="utf-8")

        ack2 = import_propagation_pack(dest.root, pack, now=IMPORTED_AT)

        assert ack2 == ack1
        assert ack2["ack"]["imported_at"] == IMPORTED_AT
        assert ack2["integrity"]["digest"] == canonical_sha256(ack2["ack"])
        assert json.loads(ack_path.read_text(encoding="utf-8")) == ack1


def test_noop_reimport_corrupt_ack_raises_typed_error():
    # Advisory 3, corrupt case: an unparseable ack artifact raises the
    # typed PropagationError naming the path — never a bare JSONDecodeError.
    with tempfile.TemporaryDirectory() as tmp:
        pack = _pack(tmp)
        dest = _dest_service(tmp)
        _authorize(dest, pack)
        import_propagation_pack(dest.root, pack, now=IMPORTED_AT)
        ack_path = (
            dest.root / "propagation" / "acks"
            / f"{pack['pack']['pack_digest'][:16]}.json"
        )
        ack_path.write_text("{not json", encoding="utf-8")
        try:
            import_propagation_pack(dest.root, pack, now=IMPORTED_AT)
        except PropagationError as err:
            assert "corrupt ack artifact" in str(err)
        else:
            raise AssertionError("expected PropagationError")


# -- honesty: the ack must not overclaim ---------------------------------------

def test_ack_limitations_state_verified_pack_unsigned_ack_wording():
    # UPDATED-PIN (M4 Round B, SPEC 1.2.6): the pack IS now signed, so the
    # old "no signatures, M4/L4 scope" wording would overclaim-in-reverse.
    # The mutation-checked honesty contract: the ack must say the PACK
    # attestation was verified at intake and that the ACK ARTIFACT itself
    # is not independently signed — it must not claim to be a signature.
    with tempfile.TemporaryDirectory() as tmp:
        pack = _pack(tmp)
        dest = _dest_service(tmp)
        _authorize(dest, pack)
        ack = import_propagation_pack(dest.root, pack, now=IMPORTED_AT)
    limitations = ack["ack"]["limitations"]
    assert limitations == ACK_LIMITATIONS
    joined = " ".join(limitations)
    assert "authorized-source accept-list" in joined
    assert "not independently signed" in joined
    assert "digest-chain integrity only" in joined


# -- A-44 (K1 ruling gap): queue order != id order fixture pin -----------------

def test_prp05_queue_order_reversal_scenario_shape_pinned():
    # PRP-05 is the R3-c A-44 fixture: a re-signed pack whose tombstone
    # queue order was reversed must apply identically at the destination.
    # Pin the scenario shape so it cannot be silently deleted, downgraded
    # to core, or stripped of its reversal flag (which would make the
    # fixture vacuous). The discriminating digest constants are pinned in
    # the scenario comment: export order is [rec-003, rec-002] (canonical
    # digest ascending), the reversed order is [rec-002, rec-003] — two
    # genuinely different queue orders, one apply result.
    scenario = json.loads(
        (REPO_ROOT / "tests" / "scenarios" / "prp-05.yaml").read_text(encoding="utf-8")
    )
    assert scenario["id"] == "PRP-05"
    assert scenario["level"] == "harness"
    assert scenario["op"] == "propagate"
    assert scenario["input"]["resign_reversed"] is True
    assert [d["target_id"] for d in scenario["input"]["delete"]] == ["rec-002", "rec-003"]
    assert scenario["expect"]["dest_record_ids"] == ["rec-001", "rec-004"]
    # B-F1 fix (verifier B probe 11, maintainer ruling 2026-12-26): the
    # reversal stimulus is pinned through its output dependence -- the
    # destination tombstone journal must record the REVERSED import
    # order; a runner that silently drops the resign_reversed block
    # writes the export order and this expect field (and the scenario)
    # goes red.
    assert scenario["expect"]["dest_journal_target_order"] == ["rec-002", "rec-003"]
