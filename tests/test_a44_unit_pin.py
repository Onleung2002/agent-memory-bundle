"""A-44 unit priority-sequence pin (maintainer ruling 2026-12-16 Phase 2,
reading_a; unit pin landed 2026-12-30 per opt2 follow-up).

Load output order = budget-consumption queue order: priority class
(critical > standard > opportunistic), then manifest key, then position
within the manifest -- NOT record id order. LOAD-05's surviving-id
sequence coincides with id order at scenario level (R3-b2 note); this
unit pin makes the two readings diverge on purpose.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from mbcp import build_bundle, load

from syn import syn_record


def _pin_manifests():
    # Two manifests, keys chosen so id order and queue order disagree:
    # bundle "b-z" holds rec-a (standard) and rec-c (critical);
    # bundle "b-a" holds rec-b (standard).
    # Queue order: critical first -> rec-c; then standard by manifest key
    # "b-a" -> rec-b, then "b-z" -> rec-a.
    # Id order would be rec-a, rec-b, rec-c -- the pin asserts the queue.
    return [
        build_bundle("b-z", records=[
            syn_record("rec-a", "z-a", priority="standard"),
            syn_record("rec-c", "z-c", priority="critical"),
        ]),
        build_bundle("b-a", records=[
            syn_record("rec-b", "a-b", priority="standard"),
        ]),
    ]


def test_a44_load_output_queue_order_not_id_order():
    result = load(_pin_manifests())
    ids = [r["id"] for r in result.records]
    assert ids == ["rec-c", "rec-b", "rec-a"], ids
    # explicit anti-reading_b pin: output is NOT id-sorted
    assert ids != sorted(ids)


def test_a44_position_within_manifest_follows_queue_key():
    # Same bundle, same priority: position inside the manifest breaks the
    # tie (position 0 before position 1), while ids point the other way.
    manifests = [build_bundle("b1", records=[
        syn_record("rec-y", "y", priority="standard"),
        syn_record("rec-x", "x", priority="standard"),
    ])]
    result = load(manifests)
    ids = [r["id"] for r in result.records]
    assert ids == ["rec-y", "rec-x"], ids
    assert ids != sorted(ids)
