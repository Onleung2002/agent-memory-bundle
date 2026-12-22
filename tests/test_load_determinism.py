"""SC-LOAD-02/14: duplicate bundle-id tiebreak is content-digest based.

LOAD-14 (A-35, SPEC 1.1, Isaac ruling 2026-12-16): manifests sharing one
bundle.id ALL participate in the load — the canonical SHA-256 is only the
(bundle.id, digest) ordering key, never an eviction criterion.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from mbcp import build_bundle, canonical_bytes, canonical_sha256, load, make_tombstone

from syn import FIXED_TS, syn_record


def _dup_manifests():
    m1 = build_bundle(
        "bundle-dup",
        records=[syn_record("rec-dup", "from manifest one", merge="append_last_wins")],
    )
    m2 = build_bundle(
        "bundle-dup",
        records=[syn_record("rec-dup", "from manifest two", merge="append_last_wins")],
        tombstones=[make_tombstone("unrelated", "x", deleted_at=FIXED_TS)],
    )
    assert canonical_sha256(m1) != canonical_sha256(m2)
    return m1, m2


def test_sc_load_02_duplicate_bundle_id_result_independent_of_input_order():
    m1, m2 = _dup_manifests()
    first = load([m1, m2]).records
    second = load([m2, m1]).records
    assert canonical_bytes(first) == canonical_bytes(second)


def test_sc_load_02_tiebreak_winner_is_greatest_content_digest():
    m1, m2 = _dup_manifests()
    # SPEC: ordering key is (bundle.id, canonical SHA-256 of the manifest);
    # append_last_wins therefore picks the copy from the manifest with the
    # lexicographically greatest digest.
    expected = m1 if canonical_sha256(m1) > canonical_sha256(m2) else m2
    records = load([m1, m2]).records
    assert len(records) == 1
    assert records[0]["body"] == expected["records"][0]["body"]


def test_all_duplicate_bundle_id_manifests_load_r3b2_a35():
    # A-35 (SPEC 1.1, Isaac ruling 2026-12-16; behavior mirror of scenario
    # LOAD-14): two manifests with the SAME bundle.id both participate in
    # the load — neither is evicted by the content digest. The digest is
    # only the deterministic (bundle.id, canonical SHA-256) ordering key,
    # so the result is input-order independent and the records appear in
    # manifest-digest order.
    m1 = build_bundle(
        "bundle-dup-all",
        records=[syn_record("rec-a35-one", "synthetic body a35 from manifest one")],
    )
    m2 = build_bundle(
        "bundle-dup-all",
        records=[syn_record("rec-a35-two", "synthetic body a35 from manifest two")],
    )
    d1, d2 = canonical_sha256(m1), canonical_sha256(m2)
    first = "rec-a35-one" if d1 < d2 else "rec-a35-two"
    second = "rec-a35-two" if d1 < d2 else "rec-a35-one"

    forward = load([m1, m2]).records
    backward = load([m2, m1]).records
    assert [r["id"] for r in forward] == [first, second]
    assert canonical_bytes(forward) == canonical_bytes(backward)
    assert sorted(r["id"] for r in forward) == ["rec-a35-one", "rec-a35-two"]
