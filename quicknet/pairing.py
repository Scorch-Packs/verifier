"""The optimal ate pairing on BLS12-381.

Source: draft-irtf-cfrg-pairing-friendly-curves, "Computing the Optimal Ate
Pairing" (the BLS-curve algorithm) and the BLS12-381 entry of "Test Vectors of
Optimal Ate Pairing", which ``tests/test_quicknet_pairing.py`` reproduces
coefficient for coefficient.

**This computes the draft's pairing exactly, not a power of it.** The draft
warns that libraries which evaluate a multiple of the final exponent (the
"alpha = 3" of its Implementation Notes) still verify signatures correctly but
do not reproduce its vector. This module raises to (p^12 - 1) / r itself, so the
published vector is a check on the whole computation rather than on its
bilinearity alone. Speed is not the point; a verification costs one final
exponentiation and that is acceptable (the README of this package measures it).

Three places where this differs from the draft's pseudocode on its face, and
why each gives the identical value:

1. **Lines are evaluated on the twist.** The pseudocode works on Q = psi(Q')
   in E(GF(p^12)). With psi(x', y') = (x' / w^2, y' / w^3), the line through
   psi(T') with slope lambda' / w (lambda' is the slope computed on E' — the
   same expression in both the chord and the tangent case), evaluated at
   P = (xP, yP), is

       lambda' xP / w - lambda' xT / w^3 + yT / w^3 - yP.

   This module multiplies it by w^3:

       (yT - lambda' xT) + (lambda' xP) w^2 - yP w^3
     = (yT - lambda' xT) + (lambda' xP) v + (-yP) v w.

   w^3 squares to xi, so it lies in GF(p^4), a proper subfield; and every
   element of a proper subfield GF(p^d) of GF(p^12) is sent to 1 by the final
   exponentiation, because r divides none of p^d - 1 (the embedding degree is
   12) and so p^d - 1 divides (p^12 - 1) / r. The factor is invisible in the
   output.

2. **t is negative and the loop runs over |t|, then conjugates.** The
   pseudocode handles the sign with signed digits (T := -T at the start, lines
   through -Q). Conjugation is the p^6-power Frobenius, which fixes P and sends
   psi(Q') to psi(-Q') (it negates w), so it maps every line of the |t| loop to
   the corresponding line of the signed loop: conj(f_|t|,Q(P)) IS the
   pseudocode's f. Exactly, not up to a factor.

3. **The final exponentiation is split** as (p^6 - 1)(p^2 + 1)(p^4 - p^2 + 1) / r,
   the first two factors by conjugation, inversion and Frobenius, the last by
   plain square-and-multiply with the exact integer quotient. The split is an
   identity of integers, checked at import.

Vertical lines never arise: for Q of order r, every T in the loop is [k]Q with
2 <= k <= |t| < r, so T is never +-Q and never has y = 0. If either ever
happens this module raises rather than return a value.
"""

from __future__ import annotations

from typing import Iterable, Tuple

from .curve import R, T, G1Point, G2Point
from .fields import (
    FP2_ZERO,
    FP12_ONE,
    P,
    Fp2,
    Fp12,
    fp2,
    fp2_add,
    fp2_inv,
    fp2_mul,
    fp2_mul_fp,
    fp2_sqr,
    fp2_sub,
    fp12_conj,
    fp12_frobenius,
    fp12_inv,
    fp12_mul,
    fp12_pow,
    fp12_sqr,
)

#: |t|. Its binary expansion drives the loop: 64 bits, six of them set.
ATE_LOOP_COUNT = -T

_P6_MINUS_1_TIMES_P2_PLUS_1 = (P**6 - 1) * (P**2 + 1)
#: The "hard part" of the final exponent, (p^4 - p^2 + 1) / r. An integer
#: because r divides the 12th cyclotomic polynomial evaluated at p.
HARD_EXPONENT, _remainder = divmod(P**4 - P**2 + 1, R)
if _remainder != 0 or _P6_MINUS_1_TIMES_P2_PLUS_1 * (P**4 - P**2 + 1) != P**12 - 1:
    raise RuntimeError("the final exponent does not split as (p^6-1)(p^2+1)(p^4-p^2+1)/r")
del _remainder


def _line(slope: Fp2, x_t: Fp2, y_t: Fp2, p: Tuple[int, int]) -> Fp12:
    """The line through T with ``slope`` (on E'), at P, times w^3 (see item 1 above)."""
    x_p, y_p = p
    c0 = (fp2_sub(y_t, fp2_mul(slope, x_t)), fp2_mul_fp(slope, x_p), FP2_ZERO)
    c1 = (FP2_ZERO, fp2(-y_p), FP2_ZERO)
    return (c0, c1)


def miller_loop(p: G1Point, q: G2Point) -> Fp12:
    """f_{t,Q}(P) up to subfield factors, for P in G1 and Q' in G2 (on E').

    Either argument the identity gives 1: e(O, Q) = e(P, O) = 1.
    """
    if p is None or q is None:
        return FP12_ONE
    x_q, y_q = q
    x_t, y_t = q
    f = FP12_ONE
    for bit in bin(ATE_LOOP_COUNT)[3:]:  # the leading 1 is the initial T = Q
        if y_t == FP2_ZERO:
            raise ArithmeticError("Miller loop met a point of order 2; Q is not in G2")
        slope = fp2_mul(fp2_mul_fp(fp2_sqr(x_t), 3), fp2_inv(fp2_add(y_t, y_t)))
        f = fp12_mul(fp12_sqr(f), _line(slope, x_t, y_t, p))
        x_next = fp2_sub(fp2_sqr(slope), fp2_add(x_t, x_t))
        x_t, y_t = x_next, fp2_sub(fp2_mul(slope, fp2_sub(x_t, x_next)), y_t)
        if bit == "1":
            if x_t == x_q:
                raise ArithmeticError("Miller loop met T = +-Q; Q is not in G2")
            slope = fp2_mul(fp2_sub(y_q, y_t), fp2_inv(fp2_sub(x_q, x_t)))
            f = fp12_mul(f, _line(slope, x_t, y_t, p))
            x_next = fp2_sub(fp2_sub(fp2_sqr(slope), x_t), x_q)
            x_t, y_t = x_next, fp2_sub(fp2_mul(slope, fp2_sub(x_t, x_next)), y_t)
    return fp12_conj(f)  # t < 0: item 2 of the module docstring


def final_exponentiation(f: Fp12) -> Fp12:
    """f^((p^12 - 1) / r), exactly."""
    f = fp12_mul(fp12_conj(f), fp12_inv(f))  # f^(p^6 - 1)
    f = fp12_mul(fp12_frobenius(fp12_frobenius(f)), f)  # ...^(p^2 + 1)
    return fp12_pow(f, HARD_EXPONENT)  # ...^((p^4 - p^2 + 1) / r)


def pairing(p: G1Point, q: G2Point) -> Fp12:
    """e(P, Q) for P in G1 and Q in G2 (Q given on E'). Inputs must be group members."""
    return final_exponentiation(miller_loop(p, q))


def pairing_product_is_one(pairs: Iterable[Tuple[G1Point, G2Point]]) -> bool:
    """prod e(P_i, Q_i) == 1, with one shared final exponentiation.

    Exponentiation is a homomorphism, so the final exponentiation of the
    product of Miller loop values is the product of the pairings.
    """
    f = FP12_ONE
    for p, q in pairs:
        f = fp12_mul(f, miller_loop(p, q))
    return final_exponentiation(f) == FP12_ONE
