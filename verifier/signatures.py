"""SPEC §10.3.4 — the signature primitives an RFC 3161 token needs, and no others.

**Standard library only, as the rest of this package** (README; ``quicknet/``
implements BLS12-381 the same way). The standard library verifies no
signature: ``ssl`` checks a chain only inside a TLS handshake. And no library
this package could depend on verifies a CMS ``SignerInfo`` — measured,
``cryptography`` 50 has no CMS verification — so the token's structure would be
read here either way; what a library would have added is the two primitives
below, and they are small enough to read whole.

Both verify only, over public data: there is no secret here for a timing or
cache side channel to leak.

* **RSASSA-PKCS1-v1_5** (RFC 8017 §8.2.2) by *encode and compare*: the expected
  encoded message is rebuilt from the digest and compared byte for byte with
  ``s^e mod n``. Nothing in the recovered block is parsed, which is what keeps
  the 2006 forgeries against lax PKCS#1 parsers out (§10.3.4 step 6).
* **ECDSA** (SEC 1 v2 §4.1.4) on P-256 and P-384 (FIPS 186-5 / SEC 2): the key
  is checked to be a point on the curve, ``r`` and ``s`` to lie in ``[1, n-1]``
  — a verifier that skips that accepts ``r = s = 0`` for every message — and the
  digest is truncated to the bit length of ``n``.

The curve constants are recomputed against their own definitions at import —
the generator is on the curve and has order ``n``, and ``p`` is the
generalized-Mersenne form FIPS 186-5 states — so a mistyped digit refuses to load
rather than verifying nothing.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from .der import DerError, TAG_SEQUENCE, decode_integer, expect, read_exactly_one
from .display import shown

# ---------------------------------------------------------------------------
# Digests (§10.3.4 step 4)
# ---------------------------------------------------------------------------

OID_SHA1 = "1.3.14.3.2.26"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_SHA384 = "2.16.840.1.101.3.4.2.2"
OID_SHA512 = "2.16.840.1.101.3.4.2.3"

#: The digests a signature may be computed over. SHA-1 is deliberately absent:
#: §10.3.4 does not accept a signature over a SHA-1 digest.
SIGNATURE_DIGESTS: Dict[str, str] = {
    OID_SHA256: "sha256",
    OID_SHA384: "sha384",
    OID_SHA512: "sha512",
}

#: RFC 8017 §9.2 note 1: the DER of ``DigestInfo`` up to the digest itself, with
#: the AlgorithmIdentifier's parameters NULL — the encoding RSASSA-PKCS1-v1_5
#: signs and the only one this module rebuilds.
_DIGEST_INFO_PREFIX = {
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}


def digest(name: str, data: bytes) -> bytes:
    return hashlib.new(name, data).digest()


# ---------------------------------------------------------------------------
# RSASSA-PKCS1-v1_5
# ---------------------------------------------------------------------------

RSA_MIN_BITS = 2048
RSA_MAX_BITS = 16384

#: §10.3.4 (1.25): the public exponent is below 2^256, FIPS 186-5's upper limit. An
#: exponent as long as its modulus made ONE check of a 16,384-bit key take about ten
#: seconds here, and the key is whoever wrote the certificate's to choose.
RSA_MAX_EXPONENT_BITS = 256


@dataclass(frozen=True)
class RsaPublicKey:
    n: int
    e: int

    @property
    def bits(self) -> int:
        return self.n.bit_length()


def rsa_key_problem(key: RsaPublicKey) -> Optional[str]:
    """Why §10.3.4 does not define this key, or None when it does."""
    if not RSA_MIN_BITS <= key.bits <= RSA_MAX_BITS:
        return "an RSA modulus of %d bits (defined: %d to %d)" % (key.bits, RSA_MIN_BITS, RSA_MAX_BITS)
    if key.e < 3 or key.e % 2 == 0:
        return "an RSA public exponent of %s (defined: odd, at least 3)" % shown(key.e)
    if key.e.bit_length() > RSA_MAX_EXPONENT_BITS:
        return "an RSA public exponent of %d bits (defined: at most %d)" % (
            key.e.bit_length(), RSA_MAX_EXPONENT_BITS)
    return None


def rsa_check_cost(key: RsaPublicKey) -> int:
    """What one check under ``key`` costs, in a unit of this module's own: the
    square of the modulus's length by the exponent's, both in bits.

    ``s^e mod n`` is about one squaring per bit of ``e``, each of the order of
    ``bits(n)^2``. Measured, not only argued: from 2,048 to 16,384 bits, and from an
    exponent of 17 bits to one as long as its modulus, the time per unit stayed within a
    factor of two on one machine. A count and not a clock, so that
    two machines stop at the same check."""
    return key.bits * key.bits * key.e.bit_length()


#: The dearest check §10.3.4 defines: about 0.15 seconds where it was measured.
RSA_MAX_CHECK_COST = RSA_MAX_BITS * RSA_MAX_BITS * RSA_MAX_EXPONENT_BITS


def rsa_signature_fits(key: RsaPublicKey, signature: bytes) -> bool:
    """RFC 8017 §8.2.2 steps 1 and 2a: as long as the modulus, and below it. One that
    does not fit is refused before any power is computed, so refusing it is free."""
    return (len(signature) == (key.n.bit_length() + 7) // 8
            and int.from_bytes(signature, "big") < key.n)


def verify_rsa_pkcs1v15(key: RsaPublicKey, hash_name: str, message_digest: bytes,
                        signature: bytes) -> bool:
    """RFC 8017 §8.2.2, by rebuilding EMSA-PKCS1-v1_5 and comparing whole."""
    prefix = _DIGEST_INFO_PREFIX[hash_name]
    k = (key.n.bit_length() + 7) // 8
    if not rsa_signature_fits(key, signature):
        return False
    recovered = pow(int.from_bytes(signature, "big"), key.e, key.n).to_bytes(k, "big")
    t = prefix + message_digest
    if len(message_digest) != hashlib.new(hash_name).digest_size or k < len(t) + 11:
        return False
    expected = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return hmac.compare_digest(recovered, expected)


# ---------------------------------------------------------------------------
# ECDSA on the two NIST curves §10.3.4 defines
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Curve:
    name: str
    oid: str
    p: int
    a: int
    b: int
    gx: int
    gy: int
    n: int

    @property
    def byte_length(self) -> int:
        return (self.p.bit_length() + 7) // 8


P256 = Curve(
    name="P-256",
    oid="1.2.840.10045.3.1.7",
    p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    a=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
)

P384 = Curve(
    name="P-384",
    oid="1.3.132.0.34",
    p=int(
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff"
        "0000000000000000ffffffff", 16),
    a=int(
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff"
        "0000000000000000fffffffc", 16),
    b=int(
        "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d"
        "8a2ed19d2a85c8edd3ec2aef", 16),
    gx=int(
        "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25d"
        "bf55296c3a545e3872760ab7", 16),
    gy=int(
        "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce"
        "1d7e819d7a431d7c90ea0e5f", 16),
    n=int(
        "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db2"
        "48b0a77aecec196accc52973", 16),
)

CURVES_BY_OID: Dict[str, Curve] = {P256.oid: P256, P384.oid: P384}

#: A point in Jacobian coordinates (X, Y, Z), affine (X/Z^2, Y/Z^3); Z == 0 is
#: the point at infinity.
_Jacobian = Tuple[int, int, int]
_INFINITY: _Jacobian = (1, 1, 0)


def _double(curve: Curve, point: _Jacobian) -> _Jacobian:
    x, y, z = point
    p = curve.p
    if z == 0 or y == 0:
        return _INFINITY
    ysq = y * y % p
    s = 4 * x * ysq % p
    zsq = z * z % p
    m = (3 * x * x + curve.a * zsq * zsq) % p
    nx = (m * m - 2 * s) % p
    ny = (m * (s - nx) - 8 * ysq * ysq) % p
    nz = 2 * y * z % p
    return nx, ny, nz


def _add(curve: Curve, first: _Jacobian, second: _Jacobian) -> _Jacobian:
    x1, y1, z1 = first
    x2, y2, z2 = second
    p = curve.p
    if z1 == 0:
        return second
    if z2 == 0:
        return first
    z1sq = z1 * z1 % p
    z2sq = z2 * z2 % p
    u1 = x1 * z2sq % p
    u2 = x2 * z1sq % p
    s1 = y1 * z2sq * z2 % p
    s2 = y2 * z1sq * z1 % p
    if u1 == u2:
        if s1 != s2:
            return _INFINITY
        return _double(curve, first)
    h = (u2 - u1) % p
    r = (s2 - s1) % p
    hsq = h * h % p
    hcu = hsq * h % p
    u1hsq = u1 * hsq % p
    nx = (r * r - hcu - 2 * u1hsq) % p
    ny = (r * (u1hsq - nx) - s1 * hcu) % p
    nz = h * z1 * z2 % p
    return nx, ny, nz


def _to_affine(curve: Curve, point: _Jacobian) -> Optional[Tuple[int, int]]:
    x, y, z = point
    if z == 0:
        return None
    p = curve.p
    zinv = pow(z, -1, p)
    zinv2 = zinv * zinv % p
    return x * zinv2 % p, y * zinv2 * zinv % p


def _twin_multiply(curve: Curve, u1: int, g: _Jacobian, u2: int, q: _Jacobian) -> _Jacobian:
    """``u1*G + u2*Q`` by Shamir's trick: one shared doubling chain."""
    both = _add(curve, g, q)
    result = _INFINITY
    for bit in range(max(u1.bit_length(), u2.bit_length()) - 1, -1, -1):
        result = _double(curve, result)
        a = (u1 >> bit) & 1
        b = (u2 >> bit) & 1
        if a and b:
            result = _add(curve, result, both)
        elif a:
            result = _add(curve, result, g)
        elif b:
            result = _add(curve, result, q)
    return result


def _multiply(curve: Curve, k: int, point: _Jacobian) -> _Jacobian:
    result = _INFINITY
    for bit in range(k.bit_length() - 1, -1, -1):
        result = _double(curve, result)
        if (k >> bit) & 1:
            result = _add(curve, result, point)
    return result


def on_curve(curve: Curve, x: int, y: int) -> bool:
    if not (0 <= x < curve.p and 0 <= y < curve.p):
        return False
    return (y * y - (x * x * x + curve.a * x + curve.b)) % curve.p == 0


@dataclass(frozen=True)
class EcPublicKey:
    curve: Curve
    x: int
    y: int


#: What one ECDSA check costs, in :func:`rsa_check_cost`'s unit: the curve decides it, not
#: the certificate's author. Measured beside the RSA checks, and rounded up: about 0.002 and
#: 0.005 seconds, where the dearest RSA check takes 0.15.
ECDSA_CHECK_COST: Dict[str, int] = {P256.oid: 10 ** 9, P384.oid: 25 * 10 ** 8}
ECDSA_MAX_CHECK_COST = max(ECDSA_CHECK_COST.values())


def ecdsa_check_cost(key: EcPublicKey) -> int:
    return ECDSA_CHECK_COST[key.curve.oid]


def ec_point_from_bytes(curve: Curve, data: bytes) -> Tuple[int, int]:
    """An uncompressed SEC 1 point, ``04 || X || Y``, on the curve.

    Raises ValueError for anything else. A compressed point is a valid encoding
    §10.3.4 does not define; the caller decides what that is.
    """
    size = curve.byte_length
    if len(data) != 1 + 2 * size or data[0] != 0x04:
        raise ValueError("not an uncompressed point of %s" % curve.name)
    x = int.from_bytes(data[1:1 + size], "big")
    y = int.from_bytes(data[1 + size:], "big")
    if not on_curve(curve, x, y):
        raise ValueError("the point is not on %s" % curve.name)
    return x, y


def decode_ecdsa_signature(signature: bytes) -> Tuple[int, int]:
    """``ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }``, strict DER."""
    value = read_exactly_one(signature, "ECDSA signature")
    expect(value, TAG_SEQUENCE, "the ECDSA signature")
    parts = value.children()
    if len(parts) != 2:
        raise DerError("an ECDSA signature has %d members, not r and s" % len(parts))
    return decode_integer(parts[0], "r"), decode_integer(parts[1], "s")


def ecdsa_signature_limit(curve: Curve) -> int:
    """The longest DER ``ECDSA-Sig-Value`` whose r and s are below n: two INTEGERs of n's
    length and a sign octet, each behind two octets of header, in a SEQUENCE's two."""
    return 2 + 2 * (2 + 1 + (curve.n.bit_length() + 7) // 8)


def verify_ecdsa(key: EcPublicKey, message_digest: bytes, signature: bytes) -> bool:
    """SEC 1 v2 §4.1.4. A signature too long to hold an r and an s below n is refused
    before it is decoded: a certificate's author chooses its length, and a path search
    asks about one certificate a thousand times."""
    curve = key.curve
    if len(signature) > ecdsa_signature_limit(curve):
        return False
    try:
        r, s = decode_ecdsa_signature(signature)
    except DerError:
        return False
    n = curve.n
    if not (1 <= r < n and 1 <= s < n):
        return False
    if not on_curve(curve, key.x, key.y):
        return False
    e = int.from_bytes(message_digest, "big")
    excess = len(message_digest) * 8 - n.bit_length()
    if excess > 0:
        e >>= excess
    w = pow(s, -1, n)
    u1 = e * w % n
    u2 = r * w % n
    point = _twin_multiply(curve, u1, (curve.gx, curve.gy, 1), u2, (key.x, key.y, 1))
    affine = _to_affine(curve, point)
    if affine is None:
        return False
    return affine[0] % n == r


def _self_check(curve: Curve, p_from_definition: int) -> None:
    if curve.p != p_from_definition:
        raise ImportError("%s: p is not the value FIPS 186-5 defines" % curve.name)
    if curve.a != curve.p - 3:
        raise ImportError("%s: a is not p - 3" % curve.name)
    if not on_curve(curve, curve.gx, curve.gy):
        raise ImportError("%s: the generator is not on the curve" % curve.name)
    if _multiply(curve, curve.n, (curve.gx, curve.gy, 1))[2] != 0:
        raise ImportError("%s: the generator does not have order n" % curve.name)
    if _to_affine(curve, _multiply(curve, curve.n - 1, (curve.gx, curve.gy, 1))) != (
        curve.gx, (-curve.gy) % curve.p
    ):
        raise ImportError("%s: (n-1)G is not -G" % curve.name)


_self_check(P256, 2 ** 256 - 2 ** 224 + 2 ** 192 + 2 ** 96 - 1)
_self_check(P384, 2 ** 384 - 2 ** 128 - 2 ** 96 + 2 ** 32 - 1)
