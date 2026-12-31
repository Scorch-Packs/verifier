"""BLS signature verification, minimal-signature-size variant, basic scheme.

Source: draft-irtf-cfrg-bls-signature (github.com/cfrg/draft-irtf-cfrg-bls-signature,
commit e647d34fa2abbfcf75c04b9e00a918d700aaa776, draft 07), sections
"KeyValidate", "CoreVerify", "Variants", "Parameters" and the BLS12-381
"Basic" ciphersuite:

    BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_
      SV: minimal-signature-size   signatures in G1, public keys in G2
      hash_to_point: BLS12381G1_XMD:SHA-256_SSWU_RO_ with that string as DST
      pairing(U, V) := e(U, V)

drand's scheme ``bls-unchained-g1-rfc9380`` is this ciphersuite, applied to the
message SHA-256(uint64be(round)) (``beacon.py``).

CoreVerify(PK, message, signature):

    1-3. R = signature_to_point(signature), a G1 element, or INVALID
    4.   KeyValidate(PK): a G2 element, not the identity, or INVALID
    5-6. xP = pubkey_to_point(PK);  Q = hash_to_point(message)
    7-9. VALID iff e(Q, xP) == e(R, P2)

This module computes step 9 as e(Q, xP) * e(R, -P2) == 1, with one final
exponentiation. The two are equivalent: both sides lie in GT, and bilinearity
gives e(R, -P2) = e(R, P2)^-1.

**Steps 1-4 are separated from step 9 on purpose.** The draft's CoreVerify
returns one bit for every failure, and a verifier must not: a signature that is
not a group element and a group element that does not verify are different
claims (``taxonomy.py``). So decoding raises with a reason, and
:func:`pairing_check` answers only the question the pairing can answer.

**One policy decision beyond the draft:** a signature that decodes to the
identity is refused (``Reason.POINT_IS_IDENTITY``), as KeyValidate refuses an
identity key. CoreVerify would reject it anyway — e(O, P2) = 1 while
e(Q, xP) != 1 for a valid key — except in the negligible event that
hash_to_point returns the identity; refusing it outright makes the decision
explicit instead of probabilistic. draft-irtf-cfrg-pairing-friendly-curves
calls this choice "Reject identity" and leaves it to the calling protocol.
"""

from __future__ import annotations

from .curve import G2_GENERATOR, G1Point, G2Point, g2_neg
from .encoding import decode_g1, decode_g2
from .hash_to_curve import hash_to_curve
from .pairing import pairing_product_is_one
from .taxonomy import QuicknetInputError, Reason

#: The ciphersuite ID, which the draft RECOMMENDS as the hash-to-curve DST and
#: drand uses as such for ``bls-unchained-g1-rfc9380``.
DST_G1_NUL = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_"

_NEG_G2_GENERATOR = g2_neg(G2_GENERATOR)


def signature_to_point(signature: bytes, field: str = "signature") -> G1Point:
    """CoreVerify steps 1-3, plus the identity refusal. Raises with a reason."""
    point = decode_g1(signature, field)
    if point is None:
        raise QuicknetInputError(
            Reason.POINT_IS_IDENTITY, field, "%s is the identity element of G1" % field
        )
    return point


def key_validate(public_key: bytes, field: str = "public key") -> G2Point:
    """KeyValidate: a G2 element in the subgroup, and not the identity. Raises with a reason."""
    point = decode_g2(public_key, field)
    if point is None:
        raise QuicknetInputError(
            Reason.POINT_IS_IDENTITY,
            field,
            "%s is the identity element of G2: its secret key is zero, and under it the "
            "identity is a valid signature on every message" % field,
        )
    return point


def pairing_check(public_key: G2Point, message: bytes, signature: G1Point, dst: bytes) -> bool:
    """CoreVerify steps 6-9 on points that steps 1-5 already produced.

    Both points must have come from :func:`key_validate` and
    :func:`signature_to_point`; nothing here re-checks group membership.
    """
    if public_key is None or signature is None:
        raise ValueError("pairing_check needs validated, non-identity points")
    q = hash_to_curve(message, dst)
    return pairing_product_is_one(((q, public_key), (signature, _NEG_G2_GENERATOR)))


def core_verify(public_key: bytes, message: bytes, signature: bytes, dst: bytes = DST_G1_NUL) -> bool:
    """The draft's CoreVerify as one bit, for callers that want exactly that.

    Any decoding failure is INVALID here, as in the draft; use the functions
    above to learn which.
    """
    try:
        r = signature_to_point(signature)
        xp = key_validate(public_key)
    except QuicknetInputError:
        return False
    return pairing_check(xp, message, r, dst)
