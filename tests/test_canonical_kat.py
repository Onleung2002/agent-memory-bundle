"""M-1 object-level canonical known-answer vectors (KAT) — R3-b2.

K2 M-1 (docs/BACKLOG.md, Isaac rulings 2026-12-13 + 2026-12-16): the
kit-demo canonical-separator mutation went undetected because every
pinned digest preimage was a scalar string, and object-level digests
(bundle ordering, tombstone tiebreak, receipt envelope) stayed
self-consistent under the mutation. This module closes that gap for the
mbcp package at OBJECT level: real bundle / tombstone / receipt fixtures
with fixed hex64 digests (and one full pinned canonical-bytes hex), so a
separator / key-order / ensure-ascii mutation in mbcp/canonical.py turns
red immediately instead of drifting self-consistently.

Generation (documented, deterministic): every fixture is built by
_build_fixtures() below from fixed inputs (FIXED_TS timestamps, the RFC
8032 TEST 1 seed keypair), so the digests were computed ONCE by the R3-b2
worker and pinned by hand here. Regenerate/compare with:

    python3 tests/test_canonical_kat.py --generate
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from mbcp import (
    build_bundle,
    build_receipt,
    canonical_bytes,
    canonical_sha256,
    make_tombstone,
)

from syn import FIXED_TS, syn_keypair, syn_record

# ---------------------------------------------------------------------------
# Pinned known answers (hand-computed by the R3-b2 worker, 2026-12-19, via
# python3 tests/test_canonical_kat.py --generate at base 37e2153).
# ---------------------------------------------------------------------------

KAT_BUNDLE_BYTES_HEX = (
    "7b2262756e646c65223a7b226964223a2262756e646c652d6b6174227d2c226d626370"
    "5f76657273696f6e223a22302e31222c227265636f726473223a5b7b22626f6479223a"
    "2273796e74686574696320626f6479206b6174206f6e65222c22636f6e73656e74223a"
    "7b226578706f727461626c65223a747275657d2c226964223a227265632d6b61742d31"
    "222c22696e74656772697479223a7b22616c676f223a22736861323536222c22646967"
    "657374223a223539366338303231633563383330656261616165363333343033643463"
    "3537383935376566333234633163663266643139393539376561366233646466636337"
    "227d2c226b696e64223a2266616374222c226c6966656379636c65223a226163746976"
    "65222c226d626370223a7b226c6f61645f706f6c696379223a7b226d61785f63686172"
    "73223a343039362c226d65726765223a22617070656e645f66697273745f77696e7322"
    "2c226f6e5f6275646765745f657863656564223a22736b6970222c227072696f726974"
    "79223a22637269746963616c227d7d2c2270726f76656e616e6365223a7b22736f7572"
    "6365223a2273796e7468657469632d66697874757265227d2c2273636f7065223a7b22"
    "6f776e6572223a22757365722d73796e7468657469632d3031227d2c2274696d65223a"
    "7b2263726561746564223a22323032362d31312d30355430383a30303a30305a227d"
    "7d5d2c22746f6d6273746f6e6573223a5b5d7d"
)
KAT_BUNDLE_DIGEST = "68a0f9be60faf0fd1db949f0ef4857acaf7f2348e16a7d8841fd6dda0f1352b8"
KAT_TOMBSTONE_DIGEST = (
    "612871df6e2031c4c17738ec5db86e3367d2f0c2e63332b0a3d472bf761ad912"
)
KAT_RECEIPT_BODY_DIGEST = (
    "6cd4a00b17e61211b4238c7c909bd406a89e8ee2930502b71b5774460dd530a7"
)
KAT_RECEIPT_ID = "rcpt-772f8876493a6dec"
KAT_MIRROR = {
    "target_id": "rec-kat-1",
    "reason": "synthetic kat erasure",
    "derived_artifacts": ["chunk:rec-kat-1:0"],
}


def _build_fixtures():
    """The deterministic fixture builder (see module docstring)."""
    record = syn_record("rec-kat-1", "synthetic body kat one", priority="critical")
    bundle = build_bundle("bundle-kat", records=[record])
    tombstone = make_tombstone(
        "rec-kat-1",
        "synthetic kat erasure",
        deleted_at=FIXED_TS,
        derived_artifacts=["chunk:rec-kat-1:0"],
    )
    receipt = build_receipt(
        "bundle-kat",
        tombstone,
        [record],
        issued_at=FIXED_TS,
        keypair=syn_keypair(),
    )
    return bundle, tombstone, receipt


def test_m1_bundle_canonical_bytes_and_digest_kat():
    # Object-level: the WHOLE bundle object (nested record, sorted keys,
    # compact separators, raw UTF-8) — a separator or key-order mutation
    # breaks the pinned bytes hex before any digest is even compared.
    bundle, _t, _r = _build_fixtures()
    assert canonical_bytes(bundle).hex() == KAT_BUNDLE_BYTES_HEX
    assert canonical_sha256(bundle) == KAT_BUNDLE_DIGEST


def test_m1_tombstone_digest_preimage_kat():
    # Tombstone-level digest preimage (M-1 optional narrowing item 2):
    # the exact tombstone dict behind a pinned hex64.
    _b, tombstone, _r = _build_fixtures()
    assert canonical_sha256(tombstone) == KAT_TOMBSTONE_DIGEST


def test_m1_receipt_body_and_envelope_digest_kat():
    # Receipt object level: the L4-signed receipt body's canonical digest
    # is pinned, and the envelope integrity.digest recomputes to the same
    # value (A-47 inner-body preimage) — both die together under any
    # canonicalization mutation.
    _b, _t, receipt = _build_fixtures()
    assert receipt["receipt"]["id"] == KAT_RECEIPT_ID
    assert canonical_sha256(receipt["receipt"]) == KAT_RECEIPT_BODY_DIGEST
    assert receipt["integrity"]["digest"] == KAT_RECEIPT_BODY_DIGEST
    assert receipt["integrity"]["digest"] == canonical_sha256(receipt["receipt"])


def test_m1_receipt_three_field_exact_mirror_fixture():
    # The receipt three-field exact-mirror fixture (M-1 item 2): the
    # pinned values, and the exact-mirror identity between the receipt's
    # TOP-LEVEL fields and the embedded tombstone (A-49).
    _b, tombstone, receipt = _build_fixtures()
    body = receipt["receipt"]
    for field, value in KAT_MIRROR.items():
        assert body[field] == value, field
        assert body["tombstone"][field] == value, field
    assert body["tombstone"] == tombstone
    assert body["tombstone_digest"] == canonical_sha256(tombstone)


def _generate():
    bundle, tombstone, receipt = _build_fixtures()
    body = receipt["receipt"]
    print("KAT_BUNDLE_BYTES_HEX =", canonical_bytes(bundle).hex())
    print("KAT_BUNDLE_DIGEST =", canonical_sha256(bundle))
    print("KAT_TOMBSTONE_DIGEST =", canonical_sha256(tombstone))
    print("KAT_RECEIPT_BODY_DIGEST =", canonical_sha256(body))
    print("KAT_RECEIPT_ID =", body["id"])
    print(
        "KAT_MIRROR =",
        {
            "target_id": body["target_id"],
            "reason": body["reason"],
            "derived_artifacts": body["derived_artifacts"],
        },
    )


if __name__ == "__main__":
    _generate()
