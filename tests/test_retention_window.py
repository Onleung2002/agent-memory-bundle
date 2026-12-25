"""R3-b3 pins: retention_window (SPEC 1.3.1 + §3.1) — build/load validation,
single-schedule discipline, delete() hold boundary, fixed-on-apply
schedule_digest, checkpoint overdue recording, load-time warnings, and
the verification face (recompute grade).
"""

import tempfile
from pathlib import Path

import mbcp
from mbcp import _schema
from mbcp.bundle import (
    canonical_sha256,
    make_record,
    retention_due_date,
    verify_retention_window,
)
from mbcp.deletion import L1DeletionService, RetentionRejectedError

FIXED_NOW = "2026-12-25T00:00:00Z"


def _window(**overrides):
    window = {
        "trigger": {"type": "record_created"},
        "duration": {"number": 30, "unit": "days", "none": False},
        "deadline_type": "relative_offset",
        "disposition": "erase",
        "confirmation_period": {"number": 7, "unit": "days"},
    }
    window.update(overrides)
    return window


def _manifest(bundle_id, records=(), window=None):
    manifest = {
        "bundle": {"id": bundle_id},
        "mbcp_version": "0.1",
        "records": list(records),
        "tombstones": [],
    }
    if window is not None:
        manifest["retention_window"] = window
    return manifest


def _service(root_name="root"):
    return L1DeletionService(
        Path(tempfile.mkdtemp()) / root_name, clock=lambda: FIXED_NOW
    )


def test_valid_window_accepted_build_and_load():
    manifest = _manifest("b1", window=_window())
    mbcp.validate_bundle(manifest)
    result = mbcp.load([manifest])
    assert result.records == [] and result.warnings == []


def test_window_enum_and_shape_rejected_both_paths():
    for bad_window in (
        _window(disposition="shred_it"),
        _window(deadline_type="whenever"),
        {**_window(), "trigger": {"type": "sometime"}},
        _window(duration={"number": 30, "unit": "fortnights", "none": False}),
    ):
        manifest = _manifest("b1", window=bad_window)
        try:
            mbcp.validate_bundle(manifest)
        except _schema.ValidationError:
            pass
        else:
            raise AssertionError(f"bad window accepted on build: {bad_window!r}")
        try:
            mbcp.load([manifest])
        except mbcp.LoadValidationError:
            pass
        else:
            raise AssertionError(f"bad window accepted on load: {bad_window!r}")


def test_duration_internal_consistency_none_flag():
    # none=true must not carry a number/unit
    try:
        mbcp.validate_bundle(
            _manifest("b1", window=_window(duration={"number": 30, "unit": "days", "none": True}))
        )
    except _schema.ValidationError as err:
        assert "none=true" in str(err)
    else:
        raise AssertionError("none=true with number/unit accepted")
    # none=true clean is legal (NO RETENTION PERIOD)
    mbcp.validate_bundle(
        _manifest("b1", window=_window(duration={"number": None, "unit": None, "none": True}))
    )
    # none=false requires a positive number + unit
    try:
        mbcp.validate_bundle(
            _manifest("b1", window=_window(duration={"number": None, "unit": None, "none": False}))
        )
    except _schema.ValidationError as err:
        assert "duration.number" in str(err)
    else:
        raise AssertionError("none=false without number accepted")


def test_trigger_and_deadline_type_consistency_rules():
    # external_date / metadata_ref require trigger.ref
    for trigger_type in ("external_date", "metadata_ref"):
        try:
            mbcp.validate_bundle(
                _manifest("b1", window=_window(trigger={"type": trigger_type}))
            )
        except _schema.ValidationError as err:
            assert "trigger.ref" in str(err)
        else:
            raise AssertionError(f"{trigger_type} without ref accepted")
    # event_driven is a deadline_type, not a trigger type — an
    # event-driven deadline with an unresolvable trigger needs
    # external_date/metadata_ref + ref instead; a bad trigger enum is a
    # plain schema reject.
    try:
        mbcp.validate_bundle(
            _manifest("b1", window=_window(trigger={"type": "event_driven"}))
        )
    except _schema.ValidationError as err:
        assert "trigger.type" in str(err)
    else:
        raise AssertionError("bad trigger type accepted")
    # absolute_date requires due_date
    try:
        mbcp.validate_bundle(
            _manifest("b1", window=_window(deadline_type="absolute_date"))
        )
    except _schema.ValidationError as err:
        assert "due_date" in str(err)
    else:
        raise AssertionError("absolute_date without due_date accepted")
    mbcp.validate_bundle(
        _manifest(
            "b1",
            window=_window(
                deadline_type="absolute_date", due_date="2027-06-01T00:00:00Z"
            ),
        )
    )
    # statutory_external requires statutory_ref
    try:
        mbcp.validate_bundle(
            _manifest("b1", window=_window(deadline_type="statutory_external"))
        )
    except _schema.ValidationError as err:
        assert "statutory_ref" in str(err)
    else:
        raise AssertionError("statutory_external without statutory_ref accepted")


def test_due_date_computation_calendar_math():
    window = _window(duration={"number": 1, "unit": "months", "none": False})
    assert (
        retention_due_date(window, base_time="2026-01-31T12:00:00Z")
        == "2026-02-28T12:00:00Z"
    )
    window = _window(duration={"number": 1, "unit": "years", "none": False})
    assert (
        retention_due_date(window, base_time="2024-02-29T00:00:00Z")
        == "2025-02-28T00:00:00Z"
    )
    window = _window(duration={"number": 2, "unit": "weeks", "none": False})
    assert (
        retention_due_date(window, base_time="2026-01-01T00:00:00Z")
        == "2026-01-15T00:00:00Z"
    )
    window = _window(duration={"number": None, "unit": None, "none": True})
    assert retention_due_date(window, base_time="2026-01-01T00:00:00Z") is None


def test_verify_recomputes_due_date_match_grade():
    window = _window(
        due_date="2026-12-31T00:00:00Z",
        confirmation_due_date="2027-01-07T00:00:00Z",
    )
    result = verify_retention_window(
        window, base_time="2026-12-01T00:00:00Z", now="2026-12-25T00:00:00Z"
    )
    assert result["ok"] and result["evidence_grade"] == "recomputed"
    assert result["due_date_match"] is True
    assert result["due_date"] == "2026-12-31T00:00:00Z"
    # mismatch: declared-only grade, fail-closed problem
    bad = _window(
        due_date="2027-01-15T00:00:00Z",
        confirmation_due_date="2027-01-22T00:00:00Z",
    )
    result = verify_retention_window(bad, base_time="2026-12-01T00:00:00Z")
    assert not result["ok"]
    assert result["evidence_grade"] == "declared"
    assert result["due_date_match"] is False
    assert any("does not match" in p for p in result["problems"])
    # no base_time -> declared (only the producer's claim is visible)
    result = verify_retention_window(window)
    assert result["ok"] and result["evidence_grade"] == "declared"
    # absolute_date cannot be recomputed from trigger+duration -> declared
    absolute = _window(
        deadline_type="absolute_date", due_date="2027-06-01T00:00:00Z"
    )
    result = verify_retention_window(absolute, base_time="2026-12-01T00:00:00Z")
    assert result["ok"] and result["evidence_grade"] == "declared"


def test_single_schedule_discipline_put_bundle():
    service = _service()
    record = make_record("rec-1", "fact", "body", "owner", created=FIXED_NOW)
    service.put_bundle(_manifest("b1", [record], window=_window()))
    # annotation-only evolution (hold added) is the SAME schedule -> ok
    held = _window(hold={"active": True, "mandate": "litigation"})
    service.put_bundle(_manifest("b1", [record], window=held))
    # a different definitional schedule is a second live schedule -> typed reject
    different = _window(duration={"number": 90, "unit": "days", "none": False})
    try:
        service.put_bundle(_manifest("b1", [record], window=different))
    except RetentionRejectedError as err:
        assert "single-schedule" in str(err) or "second live schedule" in str(err)
    else:
        raise AssertionError("second live schedule accepted")
    # a different bundle id carrying its own window is fine
    service.put_bundle(_manifest("b2", window=_window(disposition="review")))


def test_delete_refused_under_active_hold_and_permanent_retention():
    record = make_record("rec-1", "fact", "body", "owner", created=FIXED_NOW)
    # active hold
    service = _service()
    service.put_bundle(
        _manifest("b1", [record], window=_window(hold={"active": True, "mandate": "m"}))
    )
    try:
        service.delete("b1", "rec-1", "user request")
    except RetentionRejectedError as err:
        assert "hold.active" in str(err)
    else:
        raise AssertionError("delete under active hold succeeded")
    # retain_permanently
    service2 = _service()
    service2.put_bundle(
        _manifest("b1", [record], window=_window(disposition="retain_permanently"))
    )
    try:
        service2.delete("b1", "rec-1", "user request")
    except RetentionRejectedError as err:
        assert "retain_permanently" in str(err)
    else:
        raise AssertionError("delete under retain_permanently succeeded")
    # inactive hold / action disposition: deletion proceeds normally
    service3 = _service()
    service3.put_bundle(
        _manifest(
            "b1", [record], window=_window(hold={"active": False, "mandate": "m"})
        )
    )
    receipt = service3.delete("b1", "rec-1", "user request")
    assert service3.verify_receipt(receipt)["ok"]


def test_schedule_digest_pinned_and_verified():
    service = _service()
    record = make_record("rec-1", "fact", "body", "owner", created=FIXED_NOW)
    window = _window()
    service.put_bundle(_manifest("b1", [record], window=window))
    digest = canonical_sha256(window)
    receipt = service.delete("b1", "rec-1", "user request", schedule_digest=digest)
    assert receipt["receipt"]["schedule_digest"] == digest
    assert service.verify_receipt(receipt)["ok"]
    # wrong digest -> verification problem naming the schedule
    import json

    forged = json.loads(json.dumps(receipt))
    forged["receipt"]["schedule_digest"] = "0" * 64
    from mbcp import attestation

    keypair = service._attestation_keypair()
    forged = attestation.sign_envelope(
        {
            "receipt": forged["receipt"],
            "integrity": {"algo": "sha256", "digest": "0" * 64},
        },
        keypair,
        body_field="receipt",
    )
    check = service.verify_receipt(forged)
    assert not check["ok"]
    assert any("schedule_digest" in p for p in check["problems"])
    # schedule_digest with no manifest window -> the service refuses to
    # issue (self-check, audit HIGH#2); the verify-path check is
    # demonstrable on a directly-built receipt.
    service2 = _service()
    service2.put_bundle(
        _manifest("b2", [make_record("rec-2", "fact", "b", "o", created=FIXED_NOW)])
    )
    try:
        service2.delete("b2", "rec-2", "req", schedule_digest=digest)
    except mbcp.deletion.DeletionIncompleteError as err:
        assert "schedule_digest" in str(err)
    else:
        raise AssertionError(
            "receipt with schedule_digest but no window was issued"
        )
    from mbcp.bundle import make_tombstone
    from mbcp.deletion import build_receipt

    receipt3 = build_receipt(
        "b2",
        make_tombstone("rec-x", "req", deleted_at=FIXED_NOW),
        [],
        issued_at=FIXED_NOW,
        keypair=service2._attestation_keypair(),
        schedule_digest=digest,
    )
    check3 = service2.verify_receipt(receipt3)
    assert not check3["ok"]
    assert any("no retention_window" in p for p in check3["problems"])


def test_checkpoint_records_overdue_markers_idempotently():
    service = _service()
    window = _window(
        due_date="2026-11-01T00:00:00Z",
        confirmation_due_date="2026-11-08T00:00:00Z",
    )
    service.put_bundle(_manifest("b1", window=window))
    report = service.retention_checkpoint(now="2026-12-25T00:00:00Z")
    assert report == [
        {
            "bundle_id": "b1",
            "overdue": True,
            "overdue_since": "2026-11-08T00:00:00Z",
            "overdue_alerts": ["2026-12-25T00:00:00Z"],
        }
    ]
    stored = service.get_bundle("b1")["retention_window"]
    assert stored["overdue_since"] == "2026-11-08T00:00:00Z"
    assert stored["overdue_alerts"] == ["2026-12-25T00:00:00Z"]
    # idempotent: a second checkpoint at the same now adds nothing
    service.retention_checkpoint(now="2026-12-25T00:00:00Z")
    assert service.get_bundle("b1")["retention_window"]["overdue_alerts"] == [
        "2026-12-25T00:00:00Z"
    ]
    # a later checkpoint appends a new alert
    service.retention_checkpoint(now="2026-12-26T00:00:00Z")
    assert service.get_bundle("b1")["retention_window"]["overdue_alerts"] == [
        "2026-12-25T00:00:00Z",
        "2026-12-26T00:00:00Z",
    ]


def test_checkpoint_skips_held_retained_and_not_yet_due():
    service = _service()
    service.put_bundle(
        _manifest(
            "held", window=_window(hold={"active": True, "mandate": "m"}, confirmation_due_date="2026-01-01T00:00:00Z")
        )
    )
    service.put_bundle(
        _manifest(
            "retained",
            window=_window(
                disposition="retain_permanently",
                confirmation_due_date="2026-01-01T00:00:00Z",
            ),
        )
    )
    service.put_bundle(
        _manifest(
            "future",
            window=_window(confirmation_due_date="2027-01-01T00:00:00Z"),
        )
    )
    report = service.retention_checkpoint(now="2026-12-25T00:00:00Z")
    assert all(not entry["overdue"] for entry in report)
    for bid in ("held", "retained", "future"):
        assert "overdue_since" not in service.get_bundle(bid)["retention_window"]


def test_load_warns_on_overdue_bundle_without_changing_records():
    record = make_record("rec-1", "fact", "body", "owner", created=FIXED_NOW)
    overdue_manifest = _manifest(
        "b1",
        [record],
        window=_window(confirmation_due_date="2026-01-01T00:00:00Z"),
    )
    # without now: no warnings, binary contract untouched
    result = mbcp.load([overdue_manifest])
    assert result.warnings == []
    # with now: warning channel populated, records unchanged
    result = mbcp.load([overdue_manifest], now="2026-12-25T00:00:00Z")
    assert len(result.warnings) == 1
    assert "b1" in result.warnings[0] and "overdue" in result.warnings[0]
    assert [r["id"] for r in result.records] == ["rec-1"]
    assert result.dropped_ids == []
    # determinism: same inputs -> identical warnings
    again = mbcp.load([overdue_manifest], now="2026-12-25T00:00:00Z")
    assert again.warnings == result.warnings
    # not-yet-due and held bundles do not warn
    ok_manifest = _manifest(
        "b2", window=_window(confirmation_due_date="2027-01-01T00:00:00Z")
    )
    held_manifest = _manifest(
        "b3",
        window=_window(
            hold={"active": True, "mandate": "m"},
            confirmation_due_date="2026-01-01T00:00:00Z",
        ),
    )
    result = mbcp.load([ok_manifest, held_manifest], now="2026-12-25T00:00:00Z")
    assert result.warnings == []


def test_service_verify_retention_lifted_by_resolution():
    service = _service()
    record = make_record("rec-1", "fact", "body", "owner", created=FIXED_NOW)
    # lifted_by dangling -> verification problem
    window = _window(hold={"active": False, "mandate": "m", "lifted_by": "0" * 64})
    service.put_bundle(_manifest("b1", [record], window=window))
    result = service.verify_retention("b1", base_time="2026-12-01T00:00:00Z")
    assert not result["ok"]
    assert result["lifted_by_resolvable"] is False
    assert any("lifted_by" in p for p in result["problems"])
    # lift referencing a real receipt digest -> resolvable
    service2 = _service()
    service2.put_bundle(_manifest("b1", [record], window=_window()))
    receipt = service2.delete("b1", "rec-1", "user request")
    window2 = _window(
        hold={
            "active": False,
            "mandate": "m",
            "lifted_by": receipt["integrity"]["digest"],
        }
    )
    service2.put_bundle(_manifest("b1", window=window2))
    result = service2.verify_retention("b1", base_time="2026-12-01T00:00:00Z")
    assert result["lifted_by_resolvable"] is True
    assert service2.verify_retention("b1") is not None
    # no window at all -> None
    service3 = _service()
    service3.put_bundle(_manifest("b2"))
    assert service3.verify_retention("b2") is None
