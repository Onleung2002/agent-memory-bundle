"""R3-b1 (F-A11 route A) hardening pins for mbcp/_ed25519.py and L4 gates.

Level: harness — covers the vendored ed25519 primitive and the L4
attestation trust-anchor surface beyond the SPEC 3a four-callable core
surface (K1 A-42 core/harness ruling).

Covers:
- typed InvalidPointError (a ValueError subclass) on all 8 small-order /
  identity encodings, non-canonical encodings (y >= q, x == 0 with sign
  bit 1), and off-curve points — in _decode_point, in checkvalid's public
  key slot A, and in checkvalid's signature R slot;
- the RFC 8032 5.1.7 cofactored group equation [8][S]B == [8]R + [8][k]A
  on a non-small-order point of order 8L (demonstrating why decode-side
  rejection alone cannot preserve the cofactorless equation);
- regression: repo-helper keypairs and signed deletion receipts still
  verify, and the three L4 keypoint gates converge on the hardened core.

Pure stdlib, zero-argument test functions (pytest + tools/run_tests.py).
"""

import json
import tempfile
from pathlib import Path

from m2_helpers import DELETED_AT, OWNER

from mbcp import (
    KEY_FILE_NAME,
    InvalidKeypointError,
    L1DeletionService,
    authorize_source,
    build_bundle,
    canonical_bytes,
    canonical_sha256,
    load_keypair,
    make_record,
    validate_keypoint_pubkey,
)
from mbcp import _ed25519
from mbcp.attestation import attestation_problems, key_id_for_pubkey

from syn import FIXED_TS, assert_raises, syn_keypair

RFC_VECTOR = {
    "public": "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    "message": b"\x72",
    "signature": (
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb"
        "69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb"
        "0c00"
    ),
}


def _small_order_encodings():
    """All 8 points of the cofactor subgroup (orders 1, 2, 4, 8).

    y = 3 is on edwards25519; [L]P has order dividing 8, and for this y
    it has exact order 8, so its multiples k*T (k = 0..7) enumerate the
    entire small-order subgroup (including identity 0x01 || 0x00*31).
    """
    t8 = _ed25519._scalarmult(
        _ed25519._decode_point((3).to_bytes(32, "little")), _ed25519._l
    )
    assert _ed25519._scalarmult(t8, 4) != [0, 1]
    assert _ed25519._scalarmult(t8, 8) == [0, 1]
    encodings = [
        _ed25519._encode_point(_ed25519._scalarmult(t8, k))
        for k in range(8)
    ]
    assert len(set(encodings)) == 8
    return encodings


SMALL_ORDER_ENCODINGS = _small_order_encodings()
IDENTITY_ENCODING = (1).to_bytes(32, "little")
ORDER8_GENERATOR = SMALL_ORDER_ENCODINGS[1]


def _valid_fixture():
    return (
        bytes.fromhex(RFC_VECTOR["signature"]),
        RFC_VECTOR["message"],
        bytes.fromhex(RFC_VECTOR["public"]),
    )


def test_invalid_point_error_is_typed_valueerror_subclass():
    assert issubclass(_ed25519.InvalidPointError, ValueError)


def test_decode_point_rejects_all_small_order_and_identity_encodings():
    for idx, encoded in enumerate(SMALL_ORDER_ENCODINGS):
        assert_raises(_ed25519.InvalidPointError, _ed25519._decode_point, encoded)
        # sign-bit-flipped variants of the x == 0 points (k = 0 and k = 4)
        # must be refused as well: canonical identity is k = 0, while
        # 0x01 || 0x00*31 || 0x80 is the non-canonical x = 0, sign = 1 case.
        if idx in (0, 4):
            flipped = encoded[:31] + bytes([encoded[31] ^ 0x80])
            assert_raises(
                _ed25519.InvalidPointError, _ed25519._decode_point, flipped
            )


def test_checkvalid_rejects_small_order_and_identity_pubkeys():
    sig, message, _ = _valid_fixture()
    for encoded in SMALL_ORDER_ENCODINGS:
        assert_raises(
            _ed25519.InvalidPointError,
            _ed25519.checkvalid,
            sig,
            message,
            encoded,
        )
    # Classic zero-secret construction (R = B, S = 1) under identity A.
    zero_secret_sig = _ed25519._encode_point(_ed25519._B) + _ed25519._encode_int(1)
    assert_raises(
        _ed25519.InvalidPointError,
        _ed25519.checkvalid,
        zero_secret_sig,
        message,
        IDENTITY_ENCODING,
    )


def test_checkvalid_rejects_small_order_and_identity_r():
    _, message, public = _valid_fixture()
    for encoded in SMALL_ORDER_ENCODINGS:
        forged_sig = encoded + b"\x00" * 32
        assert_raises(
            _ed25519.InvalidPointError,
            _ed25519.checkvalid,
            forged_sig,
            message,
            public,
        )


def test_decode_point_rejects_noncanonical_y_and_x_zero_sign():
    # y in [q, 2^255 - 1] is out of range even when y mod q lands on the
    # curve: y = q (order-4 residue 0), y = q + 1 (identity residue 1),
    # and y = q + 3 (non-small-order residue 3).
    noncanonical_y = (
        _ed25519._q,
        _ed25519._q + 1,
        _ed25519._q + 3,
        (1 << 255) - 1,
    )
    for y in noncanonical_y:
        assert y >= _ed25519._q
        for sign in (0, 1):
            encoded = (y | (sign << 255)).to_bytes(32, "little")
            assert_raises(
                _ed25519.InvalidPointError, _ed25519._decode_point, encoded
            )
    # On edwards25519, x = 0 implies y^2 = 1 (y = 1 or y = q - 1), both of
    # which are ALSO small-order. Pin the canonical-branch diagnostic so a
    # mutation dropping the x == 0 / sign == 1 check cannot hide behind the
    # small-order check's exception type.
    for y in (1, _ed25519._q - 1):
        x_zero_sign_one = (y | (1 << 255)).to_bytes(32, "little")
        try:
            _ed25519._decode_point(x_zero_sign_one)
        except _ed25519.InvalidPointError as err:
            assert "x == 0" in str(err), f"wrong rejection branch: {err}"
        else:
            raise AssertionError("x == 0, sign == 1 encoding was accepted")


def test_checkvalid_rejects_noncanonical_and_offcurve_points_in_a_and_r():
    sig, message, public = _valid_fixture()
    hostile_encodings = [
        (_ed25519._q).to_bytes(32, "little"),
        (_ed25519._q + 3).to_bytes(32, "little"),
        (1 | (1 << 255)).to_bytes(32, "little"),
        (2).to_bytes(32, "little"),  # y = 2 is off-curve
    ]
    for encoded in hostile_encodings:
        assert_raises(
            _ed25519.InvalidPointError,
            _ed25519.checkvalid,
            sig,
            message,
            encoded,
        )
        forged_sig = encoded + sig[32:]
        assert_raises(
            _ed25519.InvalidPointError,
            _ed25519.checkvalid,
            forged_sig,
            message,
            public,
        )


def test_checkvalid_uses_cofactored_equation_on_order_8l_point():
    """Pin route (i): cofactored vs cofactorless still diverge after decode checks.

    Rejecting small-order/identity ([8]P == identity) and non-canonical
    encodings at decode does NOT make [S]B == R + [k]A equivalent to RFC
    8032 5.1.7's [8][S]B == [8]R + [8][k]A. Let A = B + T8 (T8 the order-8
    point at y = 3's torsion component) and R = B: both are canonical and
    non-small-order, yet A has order 8L and still carries an 8-torsion
    component. Choosing S = (1 + H(R || A || M)) mod L makes the cofactored
    equation hold for EVERY message, whereas the cofactorless equation
    holds only when 8 divides H (1/8 of messages). This test picks a
    message with H mod 8 != 0, asserts checkvalid accepts via the
    cofactored equation, and asserts the cofactorless equation is False
    on the very same bytes — so reverting to route (ii) turns this red.
    """
    # Recover the order-8 generator arithmetically (its own encoding is
    # small-order, so the hardened _decode_point rightly refuses it).
    t8_y = int.from_bytes(ORDER8_GENERATOR, "little") & ((1 << 255) - 1)
    t8_x = _ed25519._xrecover(t8_y)
    if t8_x & 1 != (ORDER8_GENERATOR[31] >> 7):
        t8_x = _ed25519._q - t8_x
    t8 = [t8_x, t8_y]
    assert _ed25519._encode_point(t8) == ORDER8_GENERATOR
    a_point = _ed25519._edwards_add(_ed25519._B, t8)
    assert _ed25519._scalarmult(a_point, 8) != [0, 1]
    a_enc = _ed25519._encode_point(a_point)
    assert _ed25519._decode_point(a_enc) == a_point  # canonical, non-small-order

    r_point = list(_ed25519._B)  # R = B: non-small-order, discrete log 1
    r_enc = _ed25519._encode_point(r_point)
    assert _ed25519._decode_point(r_enc) == r_point
    message = b"r3b1-order-8L"
    for nonce in range(32):
        candidate = message + b":" + str(nonce).encode("ascii")
        h = _ed25519._hint(r_enc + a_enc + candidate)
        if h % 8 != 0:
            message = candidate
            break
    else:
        raise AssertionError("expected an H mod 8 != 0 within 32 nonces")

    s_scalar = (1 + h) % _ed25519._l
    sig = r_enc + _ed25519._encode_int(s_scalar)
    assert _ed25519.checkvalid(sig, message, a_enc) is True

    # Directly exhibit the residual divergence on these exact bytes.
    lhs_cofactored = _ed25519._scalarmult(_ed25519._B, 8 * s_scalar)
    rhs_cofactored = _ed25519._edwards_add(
        _ed25519._scalarmult(r_point, 8), _ed25519._scalarmult(a_point, 8 * h)
    )
    lhs_cofactorless = _ed25519._scalarmult(_ed25519._B, s_scalar)
    rhs_cofactorless = _ed25519._edwards_add(
        r_point, _ed25519._scalarmult(a_point, h)
    )
    assert lhs_cofactored == rhs_cofactored
    assert lhs_cofactorless != rhs_cofactorless


def test_normal_repo_keypair_and_receipt_still_verify():
    keypair = syn_keypair()
    validate_keypoint_pubkey(keypair.pubkey)
    message = b"r3b1 normal-key regression"
    sig = _ed25519.signature(message, keypair.seed, keypair.pubkey)
    assert _ed25519.checkvalid(sig, message, keypair.pubkey) is True

    with tempfile.TemporaryDirectory() as tmp:
        service = L1DeletionService(Path(tmp) / "root", clock=lambda: DELETED_AT)
        service.put_bundle(
            build_bundle(
                "bundle-alpha",
                records=[
                    make_record(
                        "rec-001", "fact", "synthetic one", OWNER, created=FIXED_TS
                    )
                ],
            )
        )
        receipt = service.delete("bundle-alpha", "rec-001", "synthetic erasure")
        check = service.verify_receipt(receipt)
        assert check["ok"] is True, check["problems"]


def test_attestation_three_gates_converge_with_hardened_core():
    keypair = syn_keypair()
    hostile_pubkeys = [
        IDENTITY_ENCODING,
        ORDER8_GENERATOR,
        (_ed25519._q).to_bytes(32, "little"),
        (1 | (1 << 255)).to_bytes(32, "little"),
    ]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "root"
        for encoded in hostile_pubkeys:
            assert_raises(InvalidKeypointError, validate_keypoint_pubkey, encoded)
            assert_raises(
                InvalidKeypointError,
                authorize_source,
                root,
                key_id_for_pubkey(encoded),
                encoded.hex(),
            )
        assert not (root / ".mbcp.authorized_sources.json").exists()

        # load_keypair: a key file carrying a small-order pubkey fails typed.
        root.mkdir(parents=True, exist_ok=True)
        (root / KEY_FILE_NAME).write_text(
            canonical_bytes(
                {
                    "algo": "ed25519",
                    "seed_hex": keypair.seed.hex(),
                    "pubkey_hex": ORDER8_GENERATOR.hex(),
                    "key_id": key_id_for_pubkey(ORDER8_GENERATOR),
                }
            ).decode("utf-8"),
            encoding="utf-8",
        )
        assert_raises(InvalidKeypointError, load_keypair, root)

        # Embedded-pubkey gate + R-point decode: a real signed envelope with
        # R replaced by an identity/small-order/non-canonical encoding is
        # rejected with a named problem (never a raw crash or silent pass).
        service = L1DeletionService(root / "svc", clock=lambda: DELETED_AT)
        service.put_bundle(
            build_bundle(
                "bundle-alpha",
                records=[
                    make_record(
                        "rec-001", "fact", "synthetic one", OWNER, created=FIXED_TS
                    )
                ],
            )
        )
        receipt = service.delete("bundle-alpha", "rec-001", "synthetic erasure")
        assert attestation_problems(receipt, body_field="receipt") == []
        for encoded in hostile_pubkeys:
            # Hostile signature R slot: rejected by the hardened decode.
            forged_r = json.loads(canonical_bytes(receipt).decode("utf-8"))
            forged_r["attestation_sig"] = (encoded + b"\x00" * 32).hex()
            r_problems = attestation_problems(forged_r, body_field="receipt")
            assert any("malformed" in p for p in r_problems), r_problems
            assert service.verify_receipt(forged_r)["ok"] is False

            # Hostile embedded pubkey slot (self-consistent key_id + digest):
            # rejected by the L4 trust-anchor gate and by the core decode.
            forged_a = json.loads(canonical_bytes(receipt).decode("utf-8"))
            body = forged_a["receipt"]
            body["attestation_pubkey"] = encoded.hex()
            body["key_id"] = key_id_for_pubkey(encoded)
            forged_a["integrity"]["digest"] = canonical_sha256(body)
            a_problems = attestation_problems(forged_a, body_field="receipt")
            assert any("trust anchor" in p for p in a_problems), a_problems
            assert service.verify_receipt(forged_a)["ok"] is False
            assert_raises(
                _ed25519.InvalidPointError,
                _ed25519.checkvalid,
                bytes.fromhex(forged_a["attestation_sig"]),
                b"any message",
                encoded,
            )
