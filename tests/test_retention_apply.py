"""Opt2 (SPEC 3.1 point 2 / 1.3.1): fixed-on-apply apply leg for retention_window.

Pins the build/checkpoint apply face (compute + apply unfixed due_date and
confirmation_due_date, fix once, compute schedule_digest) and its receipt
binding — the apply-leg counterpart of verify_retention_window.
"""

import copy
import tempfile
from pathlib import Path

from mbcp.bundle import (
    apply_retention_window,
    canonical_sha256,
    make_record,
    verify_retention_window,
)
from mbcp.deletion import L1DeletionService, RetentionRejectedError

BASE_TIME = "2026-12-01T00:00:00Z"
LATER_TIME = "2027-06-01T00:00:00Z"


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


def _service():
    return L1DeletionService(
        Path(tempfile.mkdtemp()) / "root",
        clock=lambda: "2026-12-01T00:00:00Z",
    )


def test_apply_computes_due_and_confirmation_and_digest():
    original = _window()
    snapshot = copy.deepcopy(original)
    fixed, digest = apply_retention_window(original, base_time=BASE_TIME)
    # caller's dict is never mutated
    assert original == snapshot
    assert fixed["due_date"] == "2026-12-31T00:00:00Z"
    assert fixed["confirmation_due_date"] == "2027-01-07T00:00:00Z"
    assert digest == canonical_sha256(fixed) and len(digest) == 64
    # verify face agrees: recomputed grade, no problems
    check = verify_retention_window(fixed, base_time=BASE_TIME)
    assert check["ok"] and check["evidence_grade"] == "recomputed"


def test_fixed_once_is_never_rewritten_by_later_base_time():
    fixed1, digest1 = apply_retention_window(_window(), base_time=BASE_TIME)
    fixed2, digest2 = apply_retention_window(fixed1, base_time=LATER_TIME)
    assert fixed2["due_date"] == "2026-12-31T00:00:00Z"
    assert fixed2 == fixed1 and digest2 == digest1
    # an absolute_date window keeps its declared due_date, never recomputes
    absolute = _window(
        deadline_type="absolute_date", due_date="2027-01-15T00:00:00Z"
    )
    fixed_abs, _ = apply_retention_window(absolute, base_time=BASE_TIME)
    assert fixed_abs["due_date"] == "2027-01-15T00:00:00Z"
    assert fixed_abs["confirmation_due_date"] == "2027-01-22T00:00:00Z"


def test_put_bundle_base_time_fixes_schedule_build_face():
    service = _service()
    manifest = _manifest("b-build", window=_window())
    snapshot = copy.deepcopy(manifest)
    service.put_bundle(manifest, base_time=BASE_TIME)
    # caller's dict untouched, stored schedule fixed + digest computable
    assert manifest == snapshot
    stored = service.get_bundle("b-build")["retention_window"]
    assert stored["due_date"] == "2026-12-31T00:00:00Z"
    assert stored["confirmation_due_date"] == "2027-01-07T00:00:00Z"
    assert verify_retention_window(stored, base_time=BASE_TIME)["ok"]
    # default (no base_time) keeps legacy accept-as-declared behaviour
    service.put_bundle(_manifest("b-unfixed", window=_window()))
    assert "due_date" not in service.get_bundle("b-unfixed")["retention_window"]
    # unparseable base_time on an unfixed schedule -> typed RetentionRejectedError
    try:
        service.put_bundle(
            _manifest("b-bad-time", window=_window()), base_time="not-a-time"
        )
    except RetentionRejectedError as err:
        assert "base_time" in str(err) or "fix retention_window" in str(err)
    else:
        raise AssertionError("unparseable base_time accepted at build apply face")


def test_checkpoint_apply_fixes_due_and_binds_delete_receipt_digest():
    service = _service()
    record = make_record("rec-a", "fact", "body", "owner", created=BASE_TIME)
    service.put_bundle(_manifest("b1", [record], window=_window()))

    # unfixed schedule: duration 30d from checkpoint now -> due 2026-12-31,
    # confirmation_due 2027-01-07 (not overdue yet at now)
    report = service.retention_checkpoint(now=BASE_TIME)
    stored = service.get_bundle("b1")["retention_window"]
    assert stored["due_date"] == "2026-12-31T00:00:00Z"
    assert stored["confirmation_due_date"] == "2027-01-07T00:00:00Z"
    assert len(report) == 1 and report[0]["overdue"] is False
    digest = canonical_sha256(stored)
    assert report[0]["schedule_digest"] == digest

    # idempotent: later checkpoint never rewrites the fixed due_date/digest
    later = service.retention_checkpoint(now="2027-01-01T00:00:00Z")
    assert "schedule_digest" not in later[0]
    assert service.get_bundle("b1")["retention_window"]["due_date"] == (
        "2026-12-31T00:00:00Z"
    )

    # receipt binds to the fixed-on-apply schedule digest via schedule_digest
    receipt = service.delete(
        "b1", "rec-a", "retention disposal", schedule_digest=digest
    )
    assert receipt["receipt"]["schedule_digest"] == digest
    assert service.verify_receipt(receipt)["ok"]


def test_checkpoint_overdue_uses_newly_applied_confirmation_due():
    # Schedule has NO due_date / confirmation_due_date at ingest. Without the
    # apply leg, retention_overdue sees no confirmation_due_date and reports
    # (False, None); with apply, confirmation_due = 2026-11-13 is computed
    # and immediately drives overdue markers at now = 2026-12-25.
    window = _window(duration={"number": 5, "unit": "days", "none": False})
    service = _service()
    service.put_bundle(_manifest("b-over", window=window))
    report = service.retention_checkpoint(
        now="2026-12-25T00:00:00Z", base_time="2026-11-01T00:00:00Z"
    )
    assert report[0]["overdue"] is True
    assert report[0]["overdue_since"] == "2026-11-13T00:00:00Z"
    stored = service.get_bundle("b-over")["retention_window"]
    assert stored["due_date"] == "2026-11-06T00:00:00Z"
    assert stored["confirmation_due_date"] == "2026-11-13T00:00:00Z"
    assert report[0]["schedule_digest"] == canonical_sha256(stored)
