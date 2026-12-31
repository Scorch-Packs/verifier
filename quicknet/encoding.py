"""Compressed point encodings for G1 (48 bytes) and G2 (96 bytes).

Source: draft-irtf-cfrg-pairing-friendly-curves, "Serialization and
Validation" — the ZCash format, restated normatively. drand uses it for both
values this engine reads: a Quicknet signature is a compressed G1 point and the
group key a compressed G2 point.

The decoder follows the draft's "Point Deserialization" procedure step by step,
with two protocol decisions the draft leaves to the caller ("Requirements on
Calling Protocols") made explicitly:

* **Accepted form: compressed only.** drand publishes nothing else, and a
  second accepted form would give one point two encodings — which matters here
  more than almost anywhere, because the randomness is SHA-256 of the
  signature's BYTES. Two encodings of one valid signature would be two
  "verified" random values for one round.
* **Identity: rejected** — by the callers in ``bls.py``, not here, exactly as
  the draft prescribes ("Rejecting it is a step the calling protocol takes on
  the result"). This module returns ``None`` for the canonical identity
  encoding like any other group element.

**One encoding per point.** With the compressed form only, x reduced below p,
the sign bit fixed by y, and the identity's spare bits forced to zero, every
group element has exactly one accepted encoding and every accepted byte string
names exactly one element. ``tests/test_quicknet_encoding.py`` checks the
round trip in both directions.

Each refusal raises :class:`~quicknet.taxonomy.QuicknetInputError` with its own
:class:`~quicknet.taxonomy.Reason`, in the order the draft's steps reach them —
except that the length is checked before the metadata bits (see
:func:`_metadata` for why that changes a reason and never a verdict).
"""

from __future__ import annotations

from .curve import E1, E2, G1Point, G2Point, g1_in_subgroup, g2_in_subgroup
from .fields import P, fp2_neg, fp2_sign, fp2_sqrt, fp_sign, fp_sqrt
from .taxonomy import QuicknetInputError, Reason

#: n = ceil(381 / 8) bytes per GF(p) coordinate.
COORDINATE_BYTES = 48
G1_COMPRESSED_BYTES = COORDINATE_BYTES
G2_COMPRESSED_BYTES = 2 * COORDINATE_BYTES

_C_BIT = 0x80
_I_BIT = 0x40
_S_BIT = 0x20
_FLAG_MASK = 0xE0
#: Step 1 of the draft's procedure: these three metadata combinations are never
#: valid — 0x20 and 0x60 set the sign bit on an uncompressed point, 0xE0 sets it
#: on the point at infinity.
_FORBIDDEN_FLAGS = (0x20, 0x60, 0xE0)


def _metadata(data: bytes, expected_length: int, field: str):
    """Steps 1-4 shared by both groups: length, flags, and the identity.

    Returns (s_bit, body) where body is ``data`` with the three metadata bits
    cleared, or (None, None) for the canonical identity encoding.

    The length is checked first because this engine accepts exactly one length
    per group; the draft's step 2 rejects every other length too, so the order
    changes which reason is named and never what is accepted.
    """
    if not isinstance(data, (bytes, bytearray)):
        # Bytes are this layer's contract; text is parsed by ``beacon``.
        raise TypeError("%s must be bytes, got %s" % (field, type(data).__name__))
    if len(data) != expected_length:
        raise QuicknetInputError(
            Reason.WRONG_LENGTH,
            field,
            "%s must be a %d-byte compressed point, got %d bytes" % (field, expected_length, len(data)),
        )
    m_byte = data[0] & _FLAG_MASK
    if m_byte in _FORBIDDEN_FLAGS:
        raise QuicknetInputError(
            Reason.POINT_FLAGS_INVALID,
            field,
            "%s carries the forbidden metadata bits 0x%02x" % (field, m_byte),
        )
    if not m_byte & _C_BIT:
        raise QuicknetInputError(
            Reason.POINT_NOT_COMPRESSED,
            field,
            "%s has its compression bit clear; only the compressed form is accepted" % field,
        )
    body = bytes([data[0] & ~_FLAG_MASK & 0xFF]) + bytes(data[1:])
    if m_byte & _I_BIT:
        if any(body):
            raise QuicknetInputError(
                Reason.POINT_INFINITY_NONCANONICAL,
                field,
                "%s sets the infinity bit but is not otherwise all zero" % field,
            )
        return None, None
    return (1 if m_byte & _S_BIT else 0), body


def _coordinate(chunk: bytes, field: str) -> int:
    value = int.from_bytes(chunk, "big")
    if value >= P:
        raise QuicknetInputError(
            Reason.POINT_COORDINATE_NONCANONICAL,
            field,
            "%s encodes a coordinate >= p, which is not a canonical field element" % field,
        )
    return value


def decode_g1(data: bytes, field: str = "G1 point") -> G1Point:
    """octets_to_point_G1, compressed form only. Returns None for the identity."""
    s_bit, body = _metadata(data, G1_COMPRESSED_BYTES, field)
    if body is None:
        return None
    x = _coordinate(body, field)
    y = fp_sqrt(E1.rhs(x))
    if y is None:
        raise QuicknetInputError(
            Reason.POINT_NOT_ON_CURVE, field, "%s: no point of E has this x-coordinate" % field
        )
    if fp_sign(y) != s_bit:
        y = -y % P
    point = (x, y)
    if not g1_in_subgroup(point):
        raise QuicknetInputError(
            Reason.POINT_NOT_IN_SUBGROUP,
            field,
            "%s is on E but not in the prime-order subgroup G1" % field,
        )
    return point


def decode_g2(data: bytes, field: str = "G2 point") -> G2Point:
    """octets_to_point_G2, compressed form only. Returns None for the identity.

    The 96 bytes are x1 then x0 for x = x0 + x1 u — coefficients in DECREASING
    index order (the draft's OS2FE), which is the opposite of how the
    coordinate is written down and the classic way to decode the wrong point.
    """
    s_bit, body = _metadata(data, G2_COMPRESSED_BYTES, field)
    if body is None:
        return None
    x1 = _coordinate(body[:COORDINATE_BYTES], field)
    x0 = _coordinate(body[COORDINATE_BYTES:], field)
    x = (x0, x1)
    y = fp2_sqrt(E2.rhs(x))
    if y is None:
        raise QuicknetInputError(
            Reason.POINT_NOT_ON_CURVE, field, "%s: no point of E' has this x-coordinate" % field
        )
    if fp2_sign(y) != s_bit:
        y = fp2_neg(y)
    point = (x, y)
    if not g2_in_subgroup(point):
        raise QuicknetInputError(
            Reason.POINT_NOT_IN_SUBGROUP,
            field,
            "%s is on E' but not in the prime-order subgroup G2" % field,
        )
    return point


def encode_g1(point: G1Point) -> bytes:
    """point_to_octets_G1, compressed."""
    if point is None:
        return bytes([_C_BIT | _I_BIT]) + bytes(G1_COMPRESSED_BYTES - 1)
    x, y = point
    out = bytearray(x.to_bytes(COORDINATE_BYTES, "big"))
    out[0] |= _C_BIT | (_S_BIT if fp_sign(y) else 0)
    return bytes(out)


def encode_g2(point: G2Point) -> bytes:
    """point_to_octets_G2, compressed: x1 first, then x0."""
    if point is None:
        return bytes([_C_BIT | _I_BIT]) + bytes(G2_COMPRESSED_BYTES - 1)
    (x0, x1), y = point
    out = bytearray(x1.to_bytes(COORDINATE_BYTES, "big") + x0.to_bytes(COORDINATE_BYTES, "big"))
    out[0] |= _C_BIT | (_S_BIT if fp2_sign(y) else 0)
    return bytes(out)
