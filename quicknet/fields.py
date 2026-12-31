"""The finite fields of BLS12-381: GF(p), and the tower GF(p^2), GF(p^6), GF(p^12).

Source: draft-irtf-cfrg-pairing-friendly-curves, "BLS Curves for the 128-bit
Security Level (BLS12-381)", which fixes both the prime and the tower:

    GF(p^2)  = GF(p)[u]   / (u^2 + 1)
    GF(p^6)  = GF(p^2)[v] / (v^3 - u - 1)
    GF(p^12) = GF(p^6)[w] / (w^2 - v)

The tower is not a free choice. RFC 9380's ``sgn0`` and the point-compression
sign bit are both defined on coefficients in THIS basis, and the pairing test
vector the tests check is printed coefficient by coefficient in it, so a
different but isomorphic tower would compute correct mathematics and the wrong
bytes.

**Representation.** No classes: every element is an int or a tuple, and every
operation is a plain function, so a reviewer can read each formula without
chasing operator overloads.

    GF(p)     int in [0, P)
    GF(p^2)   (c0, c1)          c0 + c1*u,               ci in GF(p)
    GF(p^6)   (c0, c1, c2)      c0 + c1*v + c2*v^2,      ci in GF(p^2)
    GF(p^12)  (c0, c1)          c0 + c1*w,               ci in GF(p^6)

Every function returns fully reduced coordinates, so tuple equality is field
equality.

**Nothing here is constant-time, deliberately.** A verifier handles only public
values — a published signature, a published group key, a round number — so
there is no secret for a timing side channel to leak. Do not reuse this module
for signing.
"""

from __future__ import annotations

from typing import Optional, Tuple

Fp2 = Tuple[int, int]
Fp6 = Tuple[Fp2, Fp2, Fp2]
Fp12 = Tuple[Fp6, Fp6]

#: The base-field prime. draft-irtf-cfrg-pairing-friendly-curves, BLS12-381 "p";
#: also RFC 9380 section 8.8.1. ``curve.py`` re-derives it from the curve
#: parameter t and refuses to import if the two disagree.
P = 0x1A0111EA397FE69A4B1BA7B6434BACD764774B84F38512BF6730D2A0F6B0F6241EABFFFEB153FFFFB9FEFFFFFFFFAAAB


# ---------------------------------------------------------------------------
# GF(p)
# ---------------------------------------------------------------------------


def fp_inv(a: int) -> int:
    """Multiplicative inverse in GF(p). Zero has none, and asking is a bug."""
    if a % P == 0:
        raise ZeroDivisionError("0 has no inverse in GF(p)")
    return pow(a, -1, P)


def fp_sqrt(a: int) -> Optional[int]:
    """A square root of ``a`` in GF(p), or None when ``a`` is not a square.

    p = 3 (mod 4), so RFC 9380 Appendix I.1 applies: ``a^((p+1)/4)`` is a root
    whenever one exists. When ``a`` is NOT a square the same power squares to
    ``-a`` rather than ``a``, so squaring the candidate back decides squareness
    exactly — one exponentiation instead of an Euler test plus a root.
    """
    a %= P
    root = pow(a, (P + 1) // 4, P)
    return root if root * root % P == a else None


def fp_is_square(a: int) -> bool:
    return fp_sqrt(a) is not None


def fp_sign(a: int) -> int:
    """``sign_GF_p`` of the point-serialization rule: 1 iff a > (p - 1) / 2.

    NOT RFC 9380's ``sgn0`` (a parity bit). The two are different functions in
    different standards, and swapping them decompresses the negation of every
    point whose two roots straddle the midpoint differently from their parity.
    """
    return 1 if a % P > (P - 1) // 2 else 0


def fp_sgn0(a: int) -> int:
    """RFC 9380 section 4.1, ``sgn0`` for m = 1: the parity of ``a``."""
    return a % P % 2


# ---------------------------------------------------------------------------
# GF(p^2) = GF(p)[u] / (u^2 + 1)
# ---------------------------------------------------------------------------

FP2_ZERO: Fp2 = (0, 0)
FP2_ONE: Fp2 = (1, 0)

#: xi = u + 1, the non-residue the next two levels of the tower are built on
#: (v^3 = xi, and therefore w^6 = xi).
XI: Fp2 = (1, 1)


def fp2(c0: int, c1: int = 0) -> Fp2:
    return (c0 % P, c1 % P)


def fp2_add(a: Fp2, b: Fp2) -> Fp2:
    return ((a[0] + b[0]) % P, (a[1] + b[1]) % P)


def fp2_sub(a: Fp2, b: Fp2) -> Fp2:
    return ((a[0] - b[0]) % P, (a[1] - b[1]) % P)


def fp2_neg(a: Fp2) -> Fp2:
    return (-a[0] % P, -a[1] % P)


def fp2_mul(a: Fp2, b: Fp2) -> Fp2:
    """(a0 + a1 u)(b0 + b1 u) = (a0 b0 - a1 b1) + (a0 b1 + a1 b0) u, as u^2 = -1.

    The u-coefficient uses Karatsuba: (a0 + a1)(b0 + b1) - a0 b0 - a1 b1.
    """
    a0, a1 = a
    b0, b1 = b
    t0 = a0 * b0
    t1 = a1 * b1
    return ((t0 - t1) % P, ((a0 + a1) * (b0 + b1) - t0 - t1) % P)


def fp2_sqr(a: Fp2) -> Fp2:
    """(a0 + a1 u)^2 = (a0 + a1)(a0 - a1) + 2 a0 a1 u."""
    a0, a1 = a
    return ((a0 + a1) * (a0 - a1) % P, 2 * a0 * a1 % P)


def fp2_mul_fp(a: Fp2, k: int) -> Fp2:
    """Multiply by an element of the base field."""
    return (a[0] * k % P, a[1] * k % P)


def fp2_mul_xi(a: Fp2) -> Fp2:
    """(a0 + a1 u)(1 + u) = (a0 - a1) + (a0 + a1) u."""
    a0, a1 = a
    return ((a0 - a1) % P, (a0 + a1) % P)


def fp2_conj(a: Fp2) -> Fp2:
    """The p-power Frobenius of GF(p^2): u^p = -u, because p = 3 (mod 4)."""
    return (a[0], -a[1] % P)


def fp2_inv(a: Fp2) -> Fp2:
    """1 / (a0 + a1 u) = (a0 - a1 u) / (a0^2 + a1^2)."""
    a0, a1 = a
    n = fp_inv(a0 * a0 + a1 * a1)
    return (a0 * n % P, -a1 * n % P)


def fp2_pow(a: Fp2, e: int) -> Fp2:
    if e < 0:
        return fp2_pow(fp2_inv(a), -e)
    result = FP2_ONE
    for bit in bin(e)[2:]:
        result = fp2_sqr(result)
        if bit == "1":
            result = fp2_mul(result, a)
    return result


def fp2_sqrt(a: Fp2) -> Optional[Fp2]:
    """A square root of ``a`` in GF(p^2), or None when ``a`` is not a square.

    By the norm, the method of the comment block below. RFC 9380 Appendix I.4
    gives a constant-time alternative this module does not need (see the module
    docstring). Whatever the derivation, the candidate is squared back before it
    is returned, so a wrong root can only ever come out as "not a square" and
    never as a wrong point.

    Write a = a0 + a1 u and the root x = x0 + x1 u, so x0^2 - x1^2 = a0 and
    2 x0 x1 = a1.

    * a1 = 0: a0 itself is a square in GF(p), or else -a0 is (p = 3 mod 4 makes
      -1 a non-square), and then (sqrt(-a0) u)^2 = a0.
    * a1 != 0: ``a`` is a square in GF(p^2) exactly when its norm
      N = a0^2 + a1^2 is a square in GF(p). With s = sqrt(N), x0^2 is one of
      (a0 + s)/2 and (a0 - s)/2; their product is -a1^2/4, a non-square, so
      exactly one of the two is a square. Then x1 = a1 / (2 x0).
    """
    a0, a1 = a[0] % P, a[1] % P
    candidate: Optional[Fp2] = None
    if a1 == 0:
        r = fp_sqrt(a0)
        if r is not None:
            candidate = (r, 0)
        else:
            r = fp_sqrt(-a0 % P)
            if r is not None:
                candidate = (0, r)
    else:
        s = fp_sqrt(a0 * a0 + a1 * a1)
        if s is not None:
            half = fp_inv(2)
            x0 = fp_sqrt((a0 + s) * half % P)
            if x0 is None:
                x0 = fp_sqrt((a0 - s) * half % P)
            if x0 is not None:
                candidate = (x0, a1 * fp_inv(2 * x0) % P)
    # The derivation above is an argument; this line is the check. Whatever
    # branch produced the candidate, nothing that fails to square back to ``a``
    # leaves this function as a root.
    if candidate is None or fp2_sqr(candidate) != (a0, a1):
        return None
    return candidate


def fp2_sign(a: Fp2) -> int:
    """``sign_GF_p^2`` of the point-serialization rule.

    draft-irtf-cfrg-pairing-friendly-curves: the sign of the highest-index
    nonzero coefficient, i.e. ``sign_GF_p(a1)`` unless a1 = 0, then
    ``sign_GF_p(a0)``. Lexicographic, imaginary part first. Not ``sgn0``.
    """
    return fp_sign(a[1]) if a[1] % P != 0 else fp_sign(a[0])


# ---------------------------------------------------------------------------
# GF(p^6) = GF(p^2)[v] / (v^3 - xi)
# ---------------------------------------------------------------------------

FP6_ZERO: Fp6 = (FP2_ZERO, FP2_ZERO, FP2_ZERO)
FP6_ONE: Fp6 = (FP2_ONE, FP2_ZERO, FP2_ZERO)


def fp6_add(a: Fp6, b: Fp6) -> Fp6:
    return (fp2_add(a[0], b[0]), fp2_add(a[1], b[1]), fp2_add(a[2], b[2]))


def fp6_sub(a: Fp6, b: Fp6) -> Fp6:
    return (fp2_sub(a[0], b[0]), fp2_sub(a[1], b[1]), fp2_sub(a[2], b[2]))


def fp6_neg(a: Fp6) -> Fp6:
    return (fp2_neg(a[0]), fp2_neg(a[1]), fp2_neg(a[2]))


def fp6_mul(a: Fp6, b: Fp6) -> Fp6:
    """Product modulo v^3 = xi.

    Schoolbook, the coefficients of v^3 and v^4 fold down multiplied by xi:

        c0 = a0 b0 + xi (a1 b2 + a2 b1)
        c1 = a0 b1 + a1 b0 + xi a2 b2
        c2 = a0 b2 + a1 b1 + a2 b0

    Each cross sum is computed by Karatsuba, e.g. a1 b2 + a2 b1 =
    (a1 + a2)(b1 + b2) - a1 b1 - a2 b2, which is six GF(p^2) products rather
    than nine. ``tests/test_quicknet_fields.py`` checks this against the
    schoolbook form above, written out separately.
    """
    a0, a1, a2 = a
    b0, b1, b2 = b
    t0 = fp2_mul(a0, b0)
    t1 = fp2_mul(a1, b1)
    t2 = fp2_mul(a2, b2)
    cross12 = fp2_sub(fp2_sub(fp2_mul(fp2_add(a1, a2), fp2_add(b1, b2)), t1), t2)
    cross01 = fp2_sub(fp2_sub(fp2_mul(fp2_add(a0, a1), fp2_add(b0, b1)), t0), t1)
    cross02 = fp2_sub(fp2_sub(fp2_mul(fp2_add(a0, a2), fp2_add(b0, b2)), t0), t2)
    return (
        fp2_add(t0, fp2_mul_xi(cross12)),
        fp2_add(cross01, fp2_mul_xi(t2)),
        fp2_add(cross02, t1),
    )


def fp6_mul_v(a: Fp6) -> Fp6:
    """(c0 + c1 v + c2 v^2) v = xi c2 + c0 v + c1 v^2."""
    return (fp2_mul_xi(a[2]), a[0], a[1])


def fp6_mul_fp2(a: Fp6, k: Fp2) -> Fp6:
    return (fp2_mul(a[0], k), fp2_mul(a[1], k), fp2_mul(a[2], k))


def fp6_inv(a: Fp6) -> Fp6:
    """Inverse in GF(p^6) via the adjugate of multiplication by ``a``.

    With A = a0^2 - xi a1 a2, B = xi a2^2 - a0 a1, C = a1^2 - a0 a2, the product
    a * (A + B v + C v^2) is the GF(p^2) scalar a0 A + xi (a2 B + a1 C), so
    inverting that one scalar inverts ``a``. The tests multiply back.
    """
    a0, a1, a2 = a
    c0 = fp2_sub(fp2_sqr(a0), fp2_mul_xi(fp2_mul(a1, a2)))
    c1 = fp2_sub(fp2_mul_xi(fp2_sqr(a2)), fp2_mul(a0, a1))
    c2 = fp2_sub(fp2_sqr(a1), fp2_mul(a0, a2))
    scalar = fp2_add(fp2_mul(a0, c0), fp2_mul_xi(fp2_add(fp2_mul(a2, c1), fp2_mul(a1, c2))))
    if scalar == FP2_ZERO:
        raise ZeroDivisionError("0 has no inverse in GF(p^6)")
    t = fp2_inv(scalar)
    return (fp2_mul(c0, t), fp2_mul(c1, t), fp2_mul(c2, t))


# ---------------------------------------------------------------------------
# GF(p^12) = GF(p^6)[w] / (w^2 - v)
# ---------------------------------------------------------------------------

FP12_ONE: Fp12 = (FP6_ONE, FP6_ZERO)


def fp12_mul(a: Fp12, b: Fp12) -> Fp12:
    """(a0 + a1 w)(b0 + b1 w) = (a0 b0 + v a1 b1) + (a0 b1 + a1 b0) w.

    w^2 = v. The w-coefficient by Karatsuba, three GF(p^6) products in all.
    """
    a0, a1 = a
    b0, b1 = b
    t0 = fp6_mul(a0, b0)
    t1 = fp6_mul(a1, b1)
    cross = fp6_sub(fp6_sub(fp6_mul(fp6_add(a0, a1), fp6_add(b0, b1)), t0), t1)
    return (fp6_add(t0, fp6_mul_v(t1)), cross)


def fp12_sqr(a: Fp12) -> Fp12:
    """(a0 + a1 w)^2 = (a0^2 + v a1^2) + 2 a0 a1 w, in two GF(p^6) products.

    a0^2 + v a1^2 = (a0 + a1)(a0 + v a1) - a0 a1 - v a0 a1.
    """
    a0, a1 = a
    t = fp6_mul(a0, a1)
    c0 = fp6_sub(fp6_sub(fp6_mul(fp6_add(a0, a1), fp6_add(a0, fp6_mul_v(a1))), t), fp6_mul_v(t))
    return (c0, fp6_add(t, t))


def fp12_conj(a: Fp12) -> Fp12:
    """a0 - a1 w: the p^6-power Frobenius, since w^(p^6) = -w (w^2 = v is a
    non-square in GF(p^6), which is what makes w^2 - v irreducible)."""
    return (a[0], fp6_neg(a[1]))


def fp12_inv(a: Fp12) -> Fp12:
    """1 / (a0 + a1 w) = (a0 - a1 w) / (a0^2 - v a1^2)."""
    a0, a1 = a
    t = fp6_inv(fp6_sub(fp6_mul(a0, a0), fp6_mul_v(fp6_mul(a1, a1))))
    return (fp6_mul(a0, t), fp6_neg(fp6_mul(a1, t)))


def fp12_pow(a: Fp12, e: int) -> Fp12:
    """Left-to-right square-and-multiply. ``e`` is public, so no ladder."""
    if e < 0:
        return fp12_pow(fp12_inv(a), -e)
    result = FP12_ONE
    for bit in bin(e)[2:]:
        result = fp12_sqr(result)
        if bit == "1":
            result = fp12_mul(result, a)
    return result


def _frobenius_coefficients() -> Tuple[Fp2, ...]:
    """gamma_i = xi^(i (p - 1) / 6) for i = 0..5, derived here rather than pasted.

    Viewing GF(p^12) as GF(p^2)[w] / (w^6 - xi), an element is sum c_i w^i and
    its p-th power is sum conj(c_i) w^(i p) = sum conj(c_i) gamma_i w^i, because
    w^(i p) = w^i (w^6)^(i (p - 1) / 6). That exponent is an integer because
    p = 1 (mod 6), which is checked rather than assumed.
    """
    if (P - 1) % 6 != 0:  # pragma: no cover - a property of the published prime
        raise RuntimeError("p - 1 is not divisible by 6; the Frobenius derivation does not apply")
    return tuple(fp2_pow(XI, i * (P - 1) // 6) for i in range(6))


_GAMMA = _frobenius_coefficients()


def fp12_frobenius(a: Fp12) -> Fp12:
    """a^p, coefficientwise (see :func:`_frobenius_coefficients`).

    In the (c0 + c1 w) layout, c0 = (a0, a2, a4) holds the coefficients of
    w^0, w^2, w^4 and c1 = (a1, a3, a5) those of w^1, w^3, w^5.
    """
    (c00, c01, c02), (c10, c11, c12) = a
    return (
        (fp2_conj(c00), fp2_mul(fp2_conj(c01), _GAMMA[2]), fp2_mul(fp2_conj(c02), _GAMMA[4])),
        (
            fp2_mul(fp2_conj(c10), _GAMMA[1]),
            fp2_mul(fp2_conj(c11), _GAMMA[3]),
            fp2_mul(fp2_conj(c12), _GAMMA[5]),
        ),
    )


def fp12_coefficients(a: Fp12) -> Tuple[int, ...]:
    """The twelve GF(p) coefficients in the order the pairing test vector prints them.

    draft-irtf-cfrg-pairing-friendly-curves, "Test Vectors of Optimal Ate
    Pairing": e_0 + e_1 u + e_2 v + e_3 u v + e_4 v^2 + e_5 u v^2 + e_6 w + ...
    + e_11 u v^2 w. That is exactly the nesting of this module's tuples.
    """
    return tuple(c for half in a for f2 in half for c in f2)
