"""BLS12-381's two groups: G1 on E over GF(p), and G2 on the twist E' over GF(p^2).

Source: draft-irtf-cfrg-pairing-friendly-curves, "BLS Curves for the 128-bit
Security Level (BLS12-381)", and its "Subgroup Membership" section.

    E  : y^2 = x^3 + 4                 G1 = the order-r subgroup of E(GF(p))
    E' : y^2 = x^3 + 4 (u + 1)         G2 is represented by the order-r subgroup
                                       of E'(GF(p^2)) (the draft's G'_2)

**Every published parameter is re-derived where it can be.** p, r and the G1
cofactor are polynomials in the BLS parameter t, so this module recomputes them
from t at import and refuses to load if the result differs from the constant
written below it. A transcription error in a 381-bit literal is otherwise
invisible until a vector fails, and then it fails as a wrong answer rather
than as the typo it is.

**Affine coordinates, with the textbook chord-and-tangent law.** A projective
formula saves inversions this program does not need to save — the pairing's
final exponentiation dominates everything here by an order of magnitude — and
costs a reviewer the job of matching a formula database entry. The special
cases (identity, P + (-P), doubling a point with y = 0) are explicit branches.
"""

from __future__ import annotations

from typing import Any, Callable, NamedTuple, Optional, Tuple

from .fields import (
    FP2_ZERO,
    Fp2,
    P,
    fp2,
    fp2_add,
    fp2_inv,
    fp2_mul,
    fp2_neg,
    fp2_sqr,
    fp2_sub,
    fp_inv,
)

#: (x, y) on E with x, y in GF(p); ``None`` is the point at infinity.
G1Point = Optional[Tuple[int, int]]
#: (x, y) on E' with x, y in GF(p^2); ``None`` is the point at infinity.
G2Point = Optional[Tuple[Fp2, Fp2]]

# ---------------------------------------------------------------------------
# Parameters
# ---------------------------------------------------------------------------

#: The BLS parameter. draft-irtf-cfrg-pairing-friendly-curves:
#: t = -2^63 - 2^62 - 2^60 - 2^57 - 2^48 - 2^16. Negative, which is why the
#: pairing conjugates its Miller loop output (``pairing.py``).
T = -(2**63 + 2**62 + 2**60 + 2**57 + 2**48 + 2**16)

#: The order of G1, G2 and GT. Published as
#: 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001.
R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001

#: The G1 cofactor, #E(GF(p)) / r. Published as 0x396c8c005555e1568c00aaab0000aaab.
H1 = 0x396C8C005555E1568C00AAAB0000AAAB

#: The G2 cofactor, #E'(GF(p^2)) / r, published value. Not derivable from t by a
#: one-line formula, so the tests check it on random points of E' instead.
H2 = 0x5D543A95414E7F1091D50792876A202CD91DE4547085ABAA68A205B2E5A7DDFA628F1CB4D9E82EF21537E293A6691AE1616EC6E786F0C70CF1C38E31C7238E5

B1 = 4
B2: Fp2 = (4, 4)

#: The G1 base point BP of the draft, and the G2 base point BP' (in E' form).
G1_GENERATOR: Tuple[int, int] = (
    0x17F1D3A73197D7942695638C4FA9AC0FC3688C4F9774B905A14E3A3F171BAC586C55E83FF97A1AEFFB3AF00ADB22C6BB,
    0x08B3F481E3AAA0F1A09E30ED741D8AE4FCF5E095D5D00AF600DB18CB2C04B3EDD03CC744A2888AE40CAA232946C5E7E1,
)
G2_GENERATOR: Tuple[Fp2, Fp2] = (
    (
        0x024AA2B2F08F0A91260805272DC51051C6E47AD4FA403B02B4510B647AE3D1770BAC0326A805BBEFD48056C8C121BDB8,
        0x13E02B6052719F607DACD3A088274F65596BD0D09920B61AB5DA61BBDC7F5049334CF11213945D57E5AC7D055D042B7E,
    ),
    (
        0x0CE5D527727D6E118CC9CDC6DA2E351AADFD9BAA8CBDD3A76D429A695160D12C923AC9CC3BACA289E193548608B82801,
        0x0606C4A02EA734CC32ACD2B02BC28B99CB3E287E85A763AF267492AB572E99AB3F370D275CEC1DA1AAA9075FF05F79BE,
    ),
)


def _check_parameters() -> None:
    """Refuse to import over a transcription error in p, r or h.

    For BLS12, r = t^4 - t^2 + 1 and p = (t - 1)^2 r / 3 + t, so the G1
    cofactor is (t - 1)^2 / 3 and #E(GF(p)) = h r = p - t (trace t + 1).
    ``raise`` rather than ``assert``, because ``python -O`` deletes asserts.
    """
    if T != -0xD201000000010000:
        raise RuntimeError("BLS parameter t is not the published value")
    if R != T**4 - T**2 + 1:
        raise RuntimeError("r does not equal t^4 - t^2 + 1")
    if (T - 1) ** 2 % 3 != 0 or P != (T - 1) ** 2 * R // 3 + T:
        raise RuntimeError("p does not equal (t - 1)^2 r / 3 + t")
    if H1 * 3 != (T - 1) ** 2 or H1 * R != P - T:
        raise RuntimeError("the G1 cofactor is not (t - 1)^2 / 3")


_check_parameters()


# ---------------------------------------------------------------------------
# The group law, written once over a field given by its operations
# ---------------------------------------------------------------------------


class _Field(NamedTuple):
    add: Callable[[Any, Any], Any]
    sub: Callable[[Any, Any], Any]
    mul: Callable[[Any, Any], Any]
    sqr: Callable[[Any], Any]
    neg: Callable[[Any], Any]
    inv: Callable[[Any], Any]
    zero: Any
    small: Callable[[int], Any]


_FP = _Field(
    add=lambda a, b: (a + b) % P,
    sub=lambda a, b: (a - b) % P,
    mul=lambda a, b: a * b % P,
    sqr=lambda a: a * a % P,
    neg=lambda a: -a % P,
    inv=fp_inv,
    zero=0,
    small=lambda k: k % P,
)

_FP2 = _Field(
    add=fp2_add,
    sub=fp2_sub,
    mul=fp2_mul,
    sqr=fp2_sqr,
    neg=fp2_neg,
    inv=fp2_inv,
    zero=FP2_ZERO,
    small=lambda k: fp2(k),
)


class _Curve:
    """y^2 = x^3 + b in affine coordinates; ``None`` is the point at infinity."""

    def __init__(self, field: _Field, b: Any) -> None:
        self.f = field
        self.b = b

    def rhs(self, x: Any) -> Any:
        """x^3 + b, the value y^2 must take."""
        f = self.f
        return f.add(f.mul(f.sqr(x), x), self.b)

    def on_curve(self, pt: Any) -> bool:
        if pt is None:
            return True
        x, y = pt
        return self.f.sqr(y) == self.rhs(x)

    def negate(self, pt: Any) -> Any:
        if pt is None:
            return None
        return (pt[0], self.f.neg(pt[1]))

    def double(self, pt: Any) -> Any:
        """Tangent rule: lambda = 3 x^2 / (2 y), x3 = lambda^2 - 2x, y3 = lambda (x - x3) - y."""
        if pt is None:
            return None
        f = self.f
        x, y = pt
        if y == f.zero:
            return None
        lam = f.mul(f.mul(f.small(3), f.sqr(x)), f.inv(f.add(y, y)))
        x3 = f.sub(f.sqr(lam), f.add(x, x))
        return (x3, f.sub(f.mul(lam, f.sub(x, x3)), y))

    def add(self, p1: Any, p2: Any) -> Any:
        """Chord rule, with the cases the chord does not cover made explicit."""
        if p1 is None:
            return p2
        if p2 is None:
            return p1
        f = self.f
        x1, y1 = p1
        x2, y2 = p2
        if x1 == x2:
            # Same x: either the same point (tangent) or mutual negations (sum O).
            return self.double(p1) if y1 == y2 else None
        lam = f.mul(f.sub(y2, y1), f.inv(f.sub(x2, x1)))
        x3 = f.sub(f.sub(f.sqr(lam), x1), x2)
        return (x3, f.sub(f.mul(lam, f.sub(x1, x3)), y1))

    def multiply(self, pt: Any, k: int) -> Any:
        """[k] pt by left-to-right double-and-add. ``k`` is public."""
        if k < 0:
            return self.multiply(self.negate(pt), -k)
        result = None
        for bit in bin(k)[2:]:
            result = self.double(result)
            if bit == "1":
                result = self.add(result, pt)
        return result


E1 = _Curve(_FP, B1)
E2 = _Curve(_FP2, B2)


# ---------------------------------------------------------------------------
# Named operations, so callers never reach for the wrong curve's method
# ---------------------------------------------------------------------------


def g1_on_curve(pt: G1Point) -> bool:
    return E1.on_curve(pt)


def g1_add(p1: G1Point, p2: G1Point) -> G1Point:
    return E1.add(p1, p2)


def g1_neg(pt: G1Point) -> G1Point:
    return E1.negate(pt)


def g1_mul(pt: G1Point, k: int) -> G1Point:
    return E1.multiply(pt, k)


def g1_in_subgroup(pt: G1Point) -> bool:
    """subgroup_check_G1: TRUE iff [r]P is the point at infinity.

    The draft's normative method. It is a complete test because r^2 does not
    divide #E(GF(p)) = h r (gcd(h, r) = 1), so every point of order dividing r
    lies in the one subgroup of order r. Faster endomorphism tests exist; this
    one has nothing to get wrong. The caller is expected to have checked that
    ``pt`` is on E — off the curve, the arithmetic here means nothing.
    """
    return E1.multiply(pt, R) is None


def g2_on_curve(pt: G2Point) -> bool:
    return E2.on_curve(pt)


def g2_add(p1: G2Point, p2: G2Point) -> G2Point:
    return E2.add(p1, p2)


def g2_neg(pt: G2Point) -> G2Point:
    return E2.negate(pt)


def g2_mul(pt: G2Point, k: int) -> G2Point:
    return E2.multiply(pt, k)


def g2_in_subgroup(pt: G2Point) -> bool:
    """subgroup_check_G2: TRUE iff [r]Q is the point at infinity of E'.

    Complete for the same reason as :func:`g1_in_subgroup`: gcd(h', r) = 1.
    """
    return E2.multiply(pt, R) is None
