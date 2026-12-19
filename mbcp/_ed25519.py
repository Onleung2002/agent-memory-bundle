"""Pure-Python ed25519 (RFC 8032) — vendored reference implementation.

PROVENANCE: this module is the public-domain "slow" affine Python
reference for ed25519 (Bernstein, Duif, Lange, Schwabe, Yang —
ed25519.cr.yp.to), implementing the scheme RFC 8032 specifies in §5.1.
RFC 8032 carries its own Python listing in Appendix A, which implements
the SAME scheme in a different code style (``modp_*`` / ``secret_expand``
/ ``point_mul``); this module is NOT that listing. The conformance gate
is the RFC 8032 §7.1 vectors pinned in tests/test_ed25519.py. It is
vendored because this environment has no ``cryptography``/PyNaCl and no
network access; the MBCP L4 attestation layer (mbcp.attestation) needs a
self-contained ed25519.

Scope is deliberately minimal — the three primitives the profile uses:

- :func:`publickey` — derive the 32-byte public key from a 32-byte seed;
- :func:`signature` — deterministic ed25519 signature (64 bytes);
- :func:`checkvalid` — verify a signature against a public key.

Determinism (SPEC 1.2.6): ed25519 signatures are deterministic — the same
(seed, message) always produces the same signature; there is no nonce
randomness. Same envelope bytes + same key -> same attestation_sig.

Performance is not a design goal here (SPEC 1.2.6 Round B ruling): the
affine-coordinate reference with per-addition inversion is slow but short,
provenance-clean, and easy to audit against the RFC. Do NOT "optimize"
this file without re-pinning the RFC 8032 §7.1 known-answer vectors.

Security notes (honest framing):

- This is a signature scheme, not a trust root: verification proves a
  private key signed the bytes, not WHO that key belongs to. Binding a
  key to an identity needs an out-of-band anchor (SPEC 1.2.6).
- ``checkvalid`` raises on structurally invalid input (wrong lengths,
  non-canonical point encodings, off-curve points, small-order/identity
  points, non-canonical ``S``) rather than returning False, so callers
  must treat exceptions as verification failure — never as validity.
- ``checkvalid`` enforces the RFC 8032 §5.1.7 canonical-scalar check: a
  signature whose ``S`` decodes outside ``[0, L)`` raises instead of
  verifying. Without it, ``S + L`` / ``S + 2L`` malleations of a valid
  signature would ALSO verify (pinned in tests/test_ed25519.py).
- There is NO dom2/context support: only pure ed25519 (RFC 8032 §5.1) is
  implemented, so the §7.2 ``ctx`` variants are out of scope and none of
  those vectors apply to this module.
- Point decoding and verification equation (R3-b1, F-A11 route A):
  ``_decode_point`` now rejects non-canonical encodings (``y >= q`` and
  ``x == 0`` with sign bit 1, RFC 8032 §5.1.3) and small-order/identity
  points (``[8]P == identity``, the cofactor subgroup) with typed
  :class:`InvalidPointError`. Both the public key ``A`` and the
  signature's ``R`` pass through this decode, and ``checkvalid`` checks
  the cofactored group equation ``[8][S]B == [8]R + [8][k]A`` from RFC
  8032 §5.1.7 instead of the reference's cofactorless ``[S]B == R + [k]A``.
  Decode rejection alone does NOT make the two equations equivalent:
  non-small-order points of order ``8L`` still carry an 8-torsion
  component where the cofactored equation accepts signatures the
  cofactorless equation rejects (pinned in
  ``tests/test_ed25519_hardening.py``).
- Remaining limitations (recorded, not defended): this is variable-time
  pure-Python affine arithmetic (not constant-time, so no side-channel
  resistance for signing on shared/hostile hosts); it has no key
  rotation/revocation semantics; and verification proves only that the
  bytes were signed under the embedded public key in the cofactored
  sense — public keys carrying a non-trivial 8-torsion component (order
  ``8L``, e.g. ``B + T8``) have **no corresponding seed at all** (they
  are not in the prime-order subgroup) yet still pass both decoding and
  verification, so "the holder of the secret signed" is an overclaim for
  such keys; binding a key to a service identity therefore still
  requires an out-of-band anchor (SPEC 1.2.6), the key_id fingerprint,
  and the L4 accept-list gate (SPEC 1.2.7), which only admits listed
  ``(key_id, pubkey)`` pairs.
"""

import hashlib

# Curve parameters (RFC 8032):
#   edwards25519:  -x^2 + y^2 = 1 + d x^2 y^2  over GF(2^255 - 19)
_b = 256                      # bits per encoded element
_q = 2 ** 255 - 19            # field prime
_l = 2 ** 252 + 27742317777372353535851937790883648493  # group order


def _H(message):
    return hashlib.sha512(message).digest()


def _inv(z):
    """Multiplicative inverse mod q (Fermat's little theorem)."""
    return pow(z, _q - 2, _q)


_d = -121665 * _inv(121666) % _q
_I = pow(2, (_q - 1) // 4, _q)  # sqrt(-1) mod q


class InvalidPointError(ValueError):
    """A 32-byte compressed point is not a canonical, on-curve,
    non-small-order edwards25519 encoding (RFC 8032 §5.1.3 / SPEC 1.2.6).

    Subclasses ``ValueError`` so existing fail-closed ``except ValueError``
    callers treat it as verification failure without any change.
    """


def _xrecover(y):
    xx = (y * y - 1) * _inv(_d * y * y + 1)
    x = pow(xx, (_q + 3) // 8, _q)
    if (x * x - xx) % _q != 0:
        x = (x * _I) % _q
    if x % 2 != 0:
        x = _q - x
    return x


_BY = 4 * _inv(5) % _q
_Bx = _xrecover(_BY)
_B = [_Bx % _q, _BY % _q]  # the ed25519 base point


def _edwards_add(P, Q):
    """Edwards point addition (affine coordinates, reference form)."""
    x1, y1 = P
    x2, y2 = Q
    x3 = (x1 * y2 + x2 * y1) * _inv(1 + _d * x1 * x2 * y1 * y2)
    y3 = (y1 * y2 + x1 * x2) * _inv(1 - _d * x1 * x2 * y1 * y2)
    return [x3 % _q, y3 % _q]


def _scalarmult(P, e):
    if e == 0:
        return [0, 1]
    Q = _scalarmult(P, e // 2)
    Q = _edwards_add(Q, Q)
    if e & 1:
        Q = _edwards_add(Q, P)
    return Q


def _encode_int(y):
    bits = [(y >> i) & 1 for i in range(_b)]
    return bytes(
        [sum([bits[i * 8 + j] << j for j in range(8)]) for i in range(_b // 8)]
    )


def _encode_point(P):
    x, y = P
    bits = [(y >> i) & 1 for i in range(_b - 1)] + [x & 1]
    return bytes(
        [sum([bits[i * 8 + j] << j for j in range(8)]) for i in range(_b // 8)]
    )


def _bit(h, i):
    return (h[i // 8] >> (i % 8)) & 1


def _decode_int(s):
    return sum(2 ** i * _bit(s, i) for i in range(0, _b))


def _decode_point(s):
    """Decode a 32-byte compressed edwards25519 point (RFC 8032 §5.1.3).

    Rejects typed :class:`InvalidPointError` on non-canonical ``y >= q``,
    non-canonical ``x == 0`` with sign bit 1, off-curve encodings, and
    small-order/identity points (``[8]P == identity``, SPEC 1.2.6).
    """
    if not isinstance(s, (bytes, bytearray)) or len(s) != _b // 8:
        raise ValueError("encoded ed25519 point must be 32 bytes")
    s = bytes(s)
    y = sum(2 ** i * _bit(s, i) for i in range(0, _b - 1))
    if y >= _q:
        raise InvalidPointError(
            "non-canonical ed25519 point encoding (y >= q)"
        )
    sign = _bit(s, _b - 1)
    x = _xrecover(y)
    if x == 0 and sign == 1:
        raise InvalidPointError(
            "non-canonical ed25519 point encoding (x == 0, sign == 1)"
        )
    if x & 1 != sign:
        x = _q - x
    P = [x, y]
    if not _is_on_curve(P):
        raise InvalidPointError(
            "decoded point is not on the edwards25519 curve"
        )
    if _scalarmult(P, 8) == [0, 1]:
        raise InvalidPointError(
            "small-order or identity ed25519 point (8*P == identity)"
        )
    return P


def _is_on_curve(P):
    x, y = P
    return (-x * x + y * y - 1 - _d * x * x * y * y) % _q == 0


def _clamp_scalar(h):
    """Derive the signing scalar from the hashed seed (the reference's
    clamp — RFC 8032 §5.1 pruning)."""
    return 2 ** (_b - 2) + sum(
        2 ** i * _bit(h, i) for i in range(3, _b - 2)
    )


def _hint(m):
    h = _H(m)
    return sum(2 ** i * _bit(h, i) for i in range(2 * _b))


def publickey(seed):
    """Derive the 32-byte ed25519 public key from a 32-byte seed."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("ed25519 seed must be 32 bytes")
    h = _H(bytes(seed))
    a = _clamp_scalar(h)
    A = _scalarmult(_B, a)
    return _encode_point(A)


def signature(message, seed, public_key):
    """Deterministic ed25519 signature of ``message`` (64 bytes).

    ``seed`` is the 32-byte private seed; ``public_key`` its derived 32-byte
    public key (passed in, per the RFC 8032 reference shape, so callers pin
    the exact key the signature will be checked against).
    """
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError(f"message must be bytes, got {type(message).__name__}")
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("ed25519 seed must be 32 bytes")
    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != 32:
        raise ValueError("ed25519 public key must be 32 bytes")
    seed = bytes(seed)
    public_key = bytes(public_key)
    h = _H(seed)
    a = _clamp_scalar(h)
    r = _hint(bytes([h[i] for i in range(_b // 8, 2 * _b // 8)]) + bytes(message))
    R = _scalarmult(_B, r)
    S = (r + _hint(_encode_point(R) + public_key + bytes(message)) * a) % _l
    return _encode_point(R) + _encode_int(S)


def checkvalid(sig, message, public_key):
    """Verify ``sig`` over ``message`` against ``public_key``.

    Returns True only on a valid signature. Raises ValueError (including
    :class:`InvalidPointError`) on structurally invalid input — bad
    lengths, non-canonical or small-order ``R`` / ``public_key`` points,
    or a non-canonical ``S`` — so callers MUST treat any exception as
    verification failure (fail-closed), never as validity.
    """
    if not isinstance(sig, (bytes, bytearray)) or len(sig) != _b // 4:
        raise ValueError("ed25519 signature must be 64 bytes")
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError(f"message must be bytes, got {type(message).__name__}")
    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != 32:
        raise ValueError("ed25519 public key must be 32 bytes")
    sig = bytes(sig)
    message = bytes(message)
    public_key = bytes(public_key)
    R = _decode_point(sig[: _b // 8])
    A = _decode_point(public_key)
    S = _decode_int(sig[_b // 8: _b // 4])
    # RFC 8032 §5.1.7: S must decode into [0, L); a signature whose S is
    # out of range is invalid. The reference omits this check, which makes
    # it malleable: S + L and S + 2L verify just as well as S. Rejecting
    # here keeps one valid signature per (key, message).
    if S >= _l:
        raise ValueError(
            "ed25519 signature scalar S is not canonical (S >= L)"
        )
    h = _hint(_encode_point(R) + public_key + message)
    # RFC 8032 §5.1.7 cofactored equation [8][S]B == [8]R + [8][k]A
    # (multiplying by 8 is three doublings; [8*L]P == identity on the
    # full curve group, so unreduced h and h % L are equivalent here).
    return _scalarmult(_B, 8 * S) == _edwards_add(
        _scalarmult(R, 8), _scalarmult(A, 8 * h)
    )
