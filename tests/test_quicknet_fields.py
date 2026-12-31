"""quicknet.fields — the tower, checked against restatements and against definitions.

The cheapest layer of the quicknet suite, and so the one where the arithmetic is
exercised most widely: random elements in bulk, a fixed seed.

1. **Schoolbook restatements.** Each product is recomputed here from its
   definition — the full coefficient expansion with u^2 = -1, v^3 = xi,
   w^2 = v — independently of the module's Karatsuba forms.
2. **Inverses multiplied back, roots squared back,** and non-squares refused.
3. **Frobenius against its definition,** a^p by plain exponentiation, rather
   than against a restatement of the module's derived coefficients.
"""

import unittest

from quicknet import fields as F

from quicknet_vectors import rng

P = F.P


def r_fp2(r):
    return (r.randrange(P), r.randrange(P))


def r_fp6(r):
    return (r_fp2(r), r_fp2(r), r_fp2(r))


def r_fp12(r):
    return (r_fp6(r), r_fp6(r))


def fp2_mul_schoolbook(a, b):
    return ((a[0] * b[0] - a[1] * b[1]) % P, (a[0] * b[1] + a[1] * b[0]) % P)


def fp6_mul_schoolbook(a, b):
    """All nine products, then v^3 -> xi and v^4 -> xi v."""
    prod = [F.FP2_ZERO] * 5
    for i in range(3):
        for j in range(3):
            prod[i + j] = F.fp2_add(prod[i + j], fp2_mul_schoolbook(a[i], b[j]))
    xi = (1, 1)
    return (
        F.fp2_add(prod[0], fp2_mul_schoolbook(xi, prod[3])),
        F.fp2_add(prod[1], fp2_mul_schoolbook(xi, prod[4])),
        prod[2],
    )


def fp12_mul_schoolbook(a, b):
    """(a0 + a1 w)(b0 + b1 w) with w^2 = v: v times a GF(p^6) element is a shift."""
    a1b1 = fp6_mul_schoolbook(a[1], b[1])
    v_a1b1 = fp6_mul_schoolbook(((0, 0), (1, 0), (0, 0)), a1b1)
    return (
        F.fp6_add(fp6_mul_schoolbook(a[0], b[0]), v_a1b1),
        F.fp6_add(fp6_mul_schoolbook(a[0], b[1]), fp6_mul_schoolbook(a[1], b[0])),
    )


class TowerRelations(unittest.TestCase):
    """The three defining relations of the draft's tower, in the module's own types."""

    def test_u_squared_is_minus_one(self):
        self.assertEqual(F.fp2_sqr((0, 1)), (P - 1, 0))

    def test_v_cubed_is_xi(self):
        v = (F.FP2_ZERO, F.FP2_ONE, F.FP2_ZERO)
        v2 = F.fp6_mul(v, v)
        self.assertEqual(F.fp6_mul(v2, v), ((1, 1), F.FP2_ZERO, F.FP2_ZERO))

    def test_w_squared_is_v(self):
        w = (F.FP6_ZERO, F.FP6_ONE)
        v = (F.FP2_ZERO, F.FP2_ONE, F.FP2_ZERO)
        self.assertEqual(F.fp12_sqr(w), (v, F.FP6_ZERO))
        self.assertEqual(F.fp12_mul(w, w), (v, F.FP6_ZERO))


class BaseField(unittest.TestCase):
    def test_inverse(self):
        r = rng(1)
        for _ in range(64):
            a = r.randrange(1, P)
            self.assertEqual(a * F.fp_inv(a) % P, 1)
        with self.assertRaises(ZeroDivisionError):
            F.fp_inv(0)
        with self.assertRaises(ZeroDivisionError):
            F.fp_inv(P)

    def test_square_roots_of_squares_and_refusal_of_non_squares(self):
        r = rng(2)
        for _ in range(32):
            a = r.randrange(1, P)
            root = F.fp_sqrt(a * a % P)
            self.assertIsNotNone(root)
            self.assertEqual(root * root % P, a * a % P)
            # p = 3 (mod 4): -1 is a non-square, so exactly one of a, -a is a square.
            self.assertNotEqual(F.fp_is_square(a), F.fp_is_square(P - a))
        self.assertIsNone(F.fp_sqrt(P - 1))
        self.assertEqual(F.fp_sqrt(0), 0)

    def test_serialization_sign_is_not_rfc9380_sgn0(self):
        """Two different "signs" in two standards; a swap would decompress -y."""
        self.assertEqual(F.fp_sign(P - 1), 1)
        self.assertEqual(F.fp_sgn0(P - 1), 0)  # p - 1 is even
        self.assertEqual(F.fp_sign(1), 0)
        self.assertEqual(F.fp_sgn0(1), 1)
        self.assertEqual(F.fp_sign((P - 1) // 2), 0)
        self.assertEqual(F.fp_sign((P + 1) // 2), 1)


class QuadraticExtension(unittest.TestCase):
    def test_products_match_the_schoolbook_expansion(self):
        r = rng(3)
        for _ in range(64):
            a, b = r_fp2(r), r_fp2(r)
            self.assertEqual(F.fp2_mul(a, b), fp2_mul_schoolbook(a, b))
            self.assertEqual(F.fp2_sqr(a), fp2_mul_schoolbook(a, a))
            self.assertEqual(F.fp2_mul_xi(a), fp2_mul_schoolbook(a, (1, 1)))
            k = r.randrange(P)
            self.assertEqual(F.fp2_mul_fp(a, k), fp2_mul_schoolbook(a, (k, 0)))

    def test_inverse(self):
        r = rng(4)
        for _ in range(32):
            a = r_fp2(r)
            self.assertEqual(F.fp2_mul(a, F.fp2_inv(a)), F.FP2_ONE)
        with self.assertRaises(ZeroDivisionError):
            F.fp2_inv(F.FP2_ZERO)

    def test_conjugation_is_the_frobenius(self):
        r = rng(5)
        for _ in range(3):
            a = r_fp2(r)
            self.assertEqual(F.fp2_conj(a), F.fp2_pow(a, P))

    def test_square_roots(self):
        r = rng(6)
        for _ in range(24):
            a = r_fp2(r)
            sq = F.fp2_sqr(a)
            root = F.fp2_sqrt(sq)
            self.assertIn(root, (a, F.fp2_neg(a)))
        # Both a1 == 0 branches: a square of GF(p), and a non-square of GF(p)
        # whose root is purely imaginary.
        self.assertEqual(F.fp2_sqr(F.fp2_sqrt((4, 0))), (4, 0))
        self.assertIn(F.fp2_sqrt((P - 4, 0)), ((0, 2), (0, P - 2)))

    def test_non_squares_are_refused(self):
        # xi = 1 + u has norm 2, and 2 is a non-residue mod p (p = 3 mod 8).
        self.assertEqual(P % 8, 3)
        self.assertIsNone(F.fp2_sqrt(F.XI))
        r = rng(7)
        refused = 0
        for _ in range(32):
            a = r_fp2(r)
            norm = (a[0] * a[0] + a[1] * a[1]) % P
            if not F.fp_is_square(norm):
                self.assertIsNone(F.fp2_sqrt(a))
                refused += 1
        self.assertGreater(refused, 0, "the sample contained no non-square; the refusal path went unexercised")

    def test_serialization_sign_reads_the_imaginary_part_first(self):
        half = (P - 1) // 2
        self.assertEqual(F.fp2_sign((0, half + 1)), 1)
        self.assertEqual(F.fp2_sign((half + 1, 1)), 0)
        self.assertEqual(F.fp2_sign((half + 1, 0)), 1)
        self.assertEqual(F.fp2_sign((0, 0)), 0)


class SexticAndDodecicExtensions(unittest.TestCase):
    def test_fp6_products_match_the_schoolbook_expansion(self):
        r = rng(8)
        for _ in range(32):
            a, b = r_fp6(r), r_fp6(r)
            self.assertEqual(F.fp6_mul(a, b), fp6_mul_schoolbook(a, b))
            self.assertEqual(F.fp6_mul_v(a), fp6_mul_schoolbook(a, (F.FP2_ZERO, F.FP2_ONE, F.FP2_ZERO)))

    def test_fp6_inverse(self):
        r = rng(9)
        for _ in range(16):
            a = r_fp6(r)
            self.assertEqual(F.fp6_mul(a, F.fp6_inv(a)), F.FP6_ONE)
        with self.assertRaises(ZeroDivisionError):
            F.fp6_inv(F.FP6_ZERO)

    def test_fp12_products_match_the_schoolbook_expansion(self):
        r = rng(10)
        for _ in range(16):
            a, b = r_fp12(r), r_fp12(r)
            self.assertEqual(F.fp12_mul(a, b), fp12_mul_schoolbook(a, b))
            self.assertEqual(F.fp12_sqr(a), fp12_mul_schoolbook(a, a))

    def test_fp12_inverse_and_conjugate(self):
        r = rng(11)
        for _ in range(8):
            a = r_fp12(r)
            self.assertEqual(F.fp12_mul(a, F.fp12_inv(a)), F.FP12_ONE)
            self.assertEqual(F.fp12_conj(F.fp12_conj(a)), a)

    def test_frobenius_is_the_p_th_power(self):
        """Against the definition, a^p by square-and-multiply — not a restatement."""
        r = rng(12)
        for _ in range(2):
            a = r_fp12(r)
            self.assertEqual(F.fp12_frobenius(a), F.fp12_pow(a, P))

    def test_frobenius_has_order_twelve_and_its_sixth_power_is_conjugation(self):
        r = rng(13)
        a = r_fp12(r)
        powers = [a]
        for _ in range(12):
            powers.append(F.fp12_frobenius(powers[-1]))
        self.assertEqual(powers[12], a)
        self.assertEqual(powers[6], F.fp12_conj(a))
        self.assertTrue(all(powers[k] != a for k in range(1, 12)))

    def test_pow_and_negative_exponents(self):
        r = rng(14)
        a = r_fp12(r)
        self.assertEqual(F.fp12_pow(a, 0), F.FP12_ONE)
        self.assertEqual(F.fp12_pow(a, 5), F.fp12_mul(F.fp12_sqr(F.fp12_sqr(a)), a))
        self.assertEqual(F.fp12_mul(F.fp12_pow(a, -3), F.fp12_pow(a, 3)), F.FP12_ONE)

    def test_coefficient_order_is_the_test_vector_order(self):
        """e_0 + e_1 u + e_2 v + e_3 uv + e_4 v^2 + e_5 uv^2 + e_6 w + ... + e_11 uv^2 w."""
        element = (((0, 1), (2, 3), (4, 5)), ((6, 7), (8, 9), (10, 11)))
        self.assertEqual(F.fp12_coefficients(element), tuple(range(12)))
        uvw = F.fp12_mul(
            F.fp12_mul((((0, 1), F.FP2_ZERO, F.FP2_ZERO), F.FP6_ZERO), ((F.FP2_ZERO, F.FP2_ONE, F.FP2_ZERO), F.FP6_ZERO)),
            (F.FP6_ZERO, F.FP6_ONE),
        )
        self.assertEqual(F.fp12_coefficients(uvw), (0,) * 9 + (1, 0, 0))


if __name__ == "__main__":
    unittest.main()
