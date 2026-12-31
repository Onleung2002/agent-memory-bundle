"""R3-b3 pins: actors block / change_reason (SPEC 1.2.11) — shape, enums,
executor uniqueness, subject-initiated basis discipline, automated-policy
enforcement, journal_pos / witness_refs load-path behaviour.
"""

import tempfile
from pathlib import Path

import mbcp
from mbcp import _schema
from mbcp.attestation import generate_keypair
from mbcp.bundle import make_record, make_tombstone

FIXED_NOW = "2026-12-25T00:00:00Z"
GENESIS = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def _executor(key_id, basis="legal_obligation"):
    return {"role": "executor", "who": {"key_id": key_id}, "basis": basis}


def _witness(key_id):
    return {"role": "witness", "who": {"key_id": key_id}, "basis": "legal_obligation"}


def _requester(key_id, basis="consent_withdrawal"):
    return {"role": "requester", "who": {"key_id": key_id}, "basis": basis}


def test_valid_four_role_actors_block_validates():
    actors = [
        _requester("key-req"),
        {"role": "authorizer", "who": {"key_id": "key-auth"}, "basis": "legal_obligation"},
        _executor("key-exec"),
        _witness("key-wit"),
    ]
    tombstone = make_tombstone(
        "rec-x", "user request", deleted_at=FIXED_NOW, actors=actors
    )
    assert len(tombstone["actors"]) == 4


def test_actors_must_contain_exactly_one_executor():
    # zero executors
    for actors in (
        [_witness("key-wit")],
        [],
    ):
        try:
            make_tombstone(
                "rec-x", "user request", deleted_at=FIXED_NOW, actors=actors
            )
        except _schema.ValidationError as err:
            assert "exactly one executor" in str(err)
        else:
            raise AssertionError(f"actors without executor accepted: {actors!r}")
    # two executors
    try:
        make_tombstone(
            "rec-x",
            "user request",
            deleted_at=FIXED_NOW,
            actors=[_executor("k1"), _executor("k2"), _requester("k3")],
        )
    except _schema.ValidationError as err:
        assert "exactly one executor" in str(err)
    else:
        raise AssertionError("two executors accepted")


def test_actor_enum_and_shape_rejected_build_and_load():
    tombstone = make_tombstone("rec-x", "user request", deleted_at=FIXED_NOW)
    tombstone["actors"] = [
        {"role": "operator", "who": {"key_id": "k"}, "basis": "legal_obligation"}
    ]
    manifest = {"bundle": {"id": "b1"}, "mbcp_version": "0.1", "records": [], "tombstones": [tombstone]}
    try:
        mbcp.load([manifest])
    except mbcp.LoadValidationError as err:
        assert "role" in str(err)
    else:
        raise AssertionError("bad actor role accepted on load path")
    # invalid basis value
    tombstone2 = make_tombstone("rec-x", "user request", deleted_at=FIXED_NOW)
    tombstone2["actors"] = [
        {"role": "executor", "who": {"key_id": "k"}, "basis": "felt_like_it"}
    ]
    try:
        mbcp.load([{"bundle": {"id": "b1"}, "mbcp_version": "0.1", "records": [], "tombstones": [tombstone2]}])
    except mbcp.LoadValidationError as err:
        assert "basis" in str(err)
    else:
        raise AssertionError("bad actor basis accepted on load path")


def test_subject_initiated_basis_requires_requester_or_authorizer():
    # NOTE (R3-b3 verifier A F-6, maintainer ruling 2026-12-23): the
    # change_reason.code legs originally exceeded the SPEC literal. The
    # SPEC 1.2.11 clause was extended in R3-c (commit c0cda79, 2026-12-27)
    # to fold change_reason.code into the subject-initiated condition, so
    # this test is now exactly the SPEC behavior (audit i3 note resolved
    # 2026-12-30).
    # executor-only block with a subject-initiated basis -> reject
    try:
        make_tombstone(
            "rec-x",
            "user request",
            deleted_at=FIXED_NOW,
            actors=[_executor("key-exec", basis="consent_withdrawal")],
        )
    except _schema.ValidationError as err:
        assert "requester or authorizer" in str(err)
    else:
        raise AssertionError("subject-initiated basis without requester accepted")
    # with a requester present -> accepted
    tombstone = make_tombstone(
        "rec-x",
        "user request",
        deleted_at=FIXED_NOW,
        actors=[_executor("key-exec", basis="consent_withdrawal"), _requester("key-req")],
    )
    assert len(tombstone["actors"]) == 2
    # change_reason carrying a subject-initiated code with no actors block
    try:
        make_tombstone(
            "rec-x",
            "user request",
            deleted_at=FIXED_NOW,
            change_reason={"code": "objection", "text": "data subject objected"},
        )
    except _schema.ValidationError as err:
        assert "subject-initiated" in str(err)
    else:
        raise AssertionError("subject-initiated change_reason without actors accepted")


def test_change_reason_shape_and_enum():
    tombstone = make_tombstone(
        "rec-x",
        "user request",
        deleted_at=FIXED_NOW,
        change_reason={"code": "correction", "text": "correcting an import"},
    )
    assert tombstone["change_reason"]["code"] == "correction"
    tombstone2 = make_tombstone("rec-x", "user request", deleted_at=FIXED_NOW)
    tombstone2["change_reason"] = {"code": "nonsense", "text": "x"}
    manifest = {"bundle": {"id": "b1"}, "mbcp_version": "0.1", "records": [], "tombstones": [tombstone2]}
    try:
        mbcp.load([manifest])
    except mbcp.LoadValidationError as err:
        assert "change_reason.code" in str(err)
    else:
        raise AssertionError("bad change_reason code accepted on load path")


def test_journal_pos_shape_rejected_but_valid_data_accepted_on_load():
    record = make_record("rec-1", "fact", "body", "owner", created=FIXED_NOW)
    valid_pos = {
        "line": 1,
        "prev_digest": GENESIS,
        "chain_digest": "a" * 64,
    }
    good_tombstone = make_tombstone(
        "rec-2", "old delete", deleted_at=FIXED_NOW, journal_pos=valid_pos
    )
    manifest = mbcp.build_bundle("b1", [record], [good_tombstone])
    result = mbcp.load([manifest])
    assert [r["id"] for r in result.records] == ["rec-1"]
    # carrying journal_pos must NEVER be a load-level rejection
    for bad_pos in (
        {"line": 0, "prev_digest": GENESIS, "chain_digest": "a" * 64},
        {"line": 1, "prev_digest": "not-hex", "chain_digest": "a" * 64},
        {"line": True, "prev_digest": GENESIS, "chain_digest": "a" * 64},
        {"line": 1, "prev_digest": GENESIS},
    ):
        tombstone = make_tombstone("rec-3", "delete", deleted_at=FIXED_NOW)
        tombstone["journal_pos"] = bad_pos
        manifest = {
            "bundle": {"id": "b2"},
            "mbcp_version": "0.1",
            "records": [],
            "tombstones": [tombstone],
        }
        try:
            mbcp.load([manifest])
        except mbcp.LoadValidationError as err:
            assert "journal_pos" in str(err)
        else:
            raise AssertionError(f"malformed journal_pos accepted: {bad_pos!r}")


def test_witness_refs_enum_checked():
    tombstone = make_tombstone(
        "rec-x",
        "user request",
        deleted_at=FIXED_NOW,
        witness_refs=[{"type": "rfc3161_tsa", "ref": "tsa-token-123"}],
    )
    assert tombstone["witness_refs"][0]["type"] == "rfc3161_tsa"
    tombstone["witness_refs"] = [{"type": "my_blog", "ref": "x"}]
    manifest = {"bundle": {"id": "b1"}, "mbcp_version": "0.1", "records": [], "tombstones": [tombstone]}
    try:
        mbcp.load([manifest])
    except mbcp.LoadValidationError as err:
        assert "witness_refs" in str(err)
    else:
        raise AssertionError("bad witness_ref type accepted on load path")


def test_policy_evaluation_requires_obligation_ref_in_manifest():
    actors = [_executor("key-exec", basis="policy_evaluation")]
    tombstone = make_tombstone(
        "rec-x", "retention expiry", deleted_at=FIXED_NOW, actors=actors
    )
    window = {
        "trigger": {"type": "record_created"},
        "duration": {"number": 30, "unit": "days", "none": False},
        "deadline_type": "relative_offset",
        "disposition": "erase",
    }
    manifest = {
        "bundle": {"id": "b1"},
        "mbcp_version": "0.1",
        "records": [],
        "tombstones": [tombstone],
        "retention_window": window,
    }
    # missing obligation_ref -> build path reject
    try:
        mbcp.validate_bundle(manifest)
    except _schema.ValidationError as err:
        assert "obligation_ref" in str(err)
    else:
        raise AssertionError("policy_evaluation without obligation_ref accepted")
    # obligation_ref present -> accepted
    manifest["retention_window"] = dict(window, obligation_ref="obligation/42")
    mbcp.validate_bundle(manifest)
    # load path: same rule, typed LoadValidationError
    manifest2 = {
        "bundle": {"id": "b1"},
        "mbcp_version": "0.1",
        "records": [],
        "tombstones": [tombstone],
        "retention_window": window,
    }
    try:
        mbcp.load([manifest2])
    except mbcp.LoadValidationError as err:
        assert "obligation_ref" in str(err)
    else:
        raise AssertionError("policy_evaluation without obligation_ref loaded")


def test_policy_evaluation_receipt_carries_art22_declaration():
    from mbcp import attestation
    from mbcp.deletion import L1DeletionService
    import json
    import tempfile

    service = L1DeletionService(
        Path(tempfile.mkdtemp()) / "root", clock=lambda: FIXED_NOW
    )
    record = make_record("rec-1", "fact", "body", "owner", created=FIXED_NOW)
    window = {
        "trigger": {"type": "record_created"},
        "duration": {"number": 30, "unit": "days", "none": False},
        "deadline_type": "relative_offset",
        "disposition": "erase",
        "obligation_ref": "obligation/42",
    }
    manifest = {
        "bundle": {"id": "b1"},
        "mbcp_version": "0.1",
        "records": [record],
        "tombstones": [],
        "retention_window": window,
    }
    service.put_bundle(manifest)
    keypair = service._attestation_keypair()
    receipt = service.delete(
        "b1",
        "rec-1",
        "retention expiry",
        actors=[_executor(keypair.key_id, basis="policy_evaluation")],
    )
    assert any(
        "policy_evaluation" in line and "Art. 22" in line
        for line in receipt["receipt"]["limitations"]
    )
    assert service.verify_receipt(receipt)["ok"]
    # honest forgery: strip the Art. 22 declaration and RE-SIGN with the
    # root key, keeping the envelope self-consistent — the policy check
    # must still flag the missing declaration.
    stripped = json.loads(json.dumps(receipt))
    stripped["receipt"]["limitations"] = [
        line
        for line in stripped["receipt"]["limitations"]
        if not ("policy_evaluation" in line and "Art. 22" in line)
    ]
    stripped = attestation.sign_envelope(
        {
            "receipt": stripped["receipt"],
            "integrity": {"algo": "sha256", "digest": "0" * 64},
        },
        keypair,
        body_field="receipt",
    )
    check = service.verify_receipt(stripped)
    assert not check["ok"]
    assert any(
        "Art. 22" in problem for problem in check["problems"]
    ), check["problems"]
