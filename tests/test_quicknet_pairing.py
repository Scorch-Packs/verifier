"""quicknet.pairing — the draft's own test vector, coefficient for coefficient.

draft-irtf-cfrg-pairing-friendly-curves prints e(BP, BP') for BLS12-381 as twelve
GF(p) coefficients, computed by the literal pseudocode — and warns that a
library evaluating a multiple of the final exponent will NOT reproduce it. So
this vector checks the Miller loop, the sign handling for negative t, the twist
line scaling and the final exponentiation together, exactly, not merely up to
bilinearity. It is also the only test in this suite that would catch a pairing
inverted by a dropped conjugation, because e^-1 verifies signatures just as well.

Bilinearity and non-degeneracy are then checked on top, sparingly: each full
pairing costs ~0.12 s in CPython, and these are the most expensive tests here
after the beacon vectors.
"""

import unittest

from quicknet import curve as C
from quicknet import fields as F
from quicknet import pairing as PA

from quicknet_vectors import VECTORS, h

VECTOR = VECTORS["pairingFriendlyCurves"]["pairing"]


class DraftTestVector(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.e = PA.pairing(C.G1_GENERATOR, C.G2_GENERATOR)

    def test_inputs_are_the_base_points(self):
        self.assertEqual(C.G1_GENERATOR, tuple(h(c) for c in VECTOR["P"]))
        self.assertEqual(C.G2_GENERATOR, tuple(tuple(h(c) for c in pair) for pair in VECTOR["Q"]))

    def test_e_of_the_base_points_is_the_published_value(self):
        self.assertEqual(F.fp12_coefficients(self.e), tuple(h(c) for c in VECTOR["e"]))

    def test_the_vector_distinguishes_e_from_its_inverse(self):
        self.assertNotEqual(F.fp12_conj(self.e), self.e)

    def test_non_degenerate_and_of_order_r(self):
        self.assertNotEqual(self.e, F.FP12_ONE)
        self.assertEqual(F.fp12_pow(self.e, C.R), F.FP12_ONE)

    def test_bilinear_in_the_first_argument(self):
        self.assertEqual(PA.pairing(C.g1_mul(C.G1_GENERATOR, 2), C.G2_GENERATOR), F.fp12_sqr(self.e))


class ProductCheck(unittest.TestCase):
    """The form verification uses: prod e(P_i, Q_i) == 1 with one final exponentiation."""

    def test_moving_a_scalar_across_the_pairing(self):
        a = 0x9E3779B97F4A7C15
        a_p = C.g1_mul(C.G1_GENERATOR, a)
        a_q = C.g2_mul(C.G2_GENERATOR, a)
        self.assertTrue(PA.pairing_product_is_one([(a_p, C.G2_GENERATOR), (C.G1_GENERATOR, C.g2_neg(a_q))]))

    def test_a_scalar_off_by_one_is_detected(self):
        a = 0x9E3779B97F4A7C15
        a_p = C.g1_mul(C.G1_GENERATOR, a)
        b_q = C.g2_mul(C.G2_GENERATOR, a + 1)
        self.assertFalse(PA.pairing_product_is_one([(a_p, C.G2_GENERATOR), (C.G1_GENERATOR, C.g2_neg(b_q))]))

    def test_identity_arguments_contribute_one(self):
        self.assertEqual(PA.miller_loop(None, C.G2_GENERATOR), F.FP12_ONE)
        self.assertEqual(PA.miller_loop(C.G1_GENERATOR, None), F.FP12_ONE)
        self.assertTrue(PA.pairing_product_is_one([]))


class FinalExponent(unittest.TestCase):
    def test_the_split_is_an_identity_of_integers(self):
        p, r = F.P, C.R
        self.assertEqual(PA.HARD_EXPONENT * r, p**4 - p**2 + 1)
        self.assertEqual((p**6 - 1) * (p**2 + 1) * PA.HARD_EXPONENT, (p**12 - 1) // r)

    def test_the_loop_count_is_minus_t(self):
        self.assertEqual(PA.ATE_LOOP_COUNT, 0xD201000000010000)
        self.assertEqual(bin(PA.ATE_LOOP_COUNT).count("1"), 6)


if __name__ == "__main__":
    unittest.main()
