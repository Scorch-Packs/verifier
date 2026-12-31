"""quicknet.curve — parameters against the published draft, and the group law.

The parameters are compared with values extracted mechanically from
draft-irtf-cfrg-pairing-friendly-curves (``fixtures/quicknet/vectors.json``),
so a retyped constant cannot agree with itself. The cofactors are checked by
what they claim — [h r] kills every point of the curve — on points built from
the curve equation alone, which also yields the points OUTSIDE the prime-order
subgroups that the subgroup checks must refuse.

Scalar multiplications by r cost ~20-30 ms each here; there are about a dozen.
"""

import unittest

from quicknet import curve as C
from quicknet import fields as F

from quicknet_vectors import VECTORS, h, random_point_on_e, random_point_on_e2, rng

PUBLISHED = VECTORS["pairingFriendlyCurves"]["curve"]


def parse_t(text):
    """'-2^63 - 2^62 - ...' as the draft prints it."""
    terms = [term.strip() for term in text.split(" - ")]
    assert terms[0].startswith("-2^")
    terms[0] = terms[0][1:]
    return -sum(2 ** int(term[2:]) for term in terms)


class Parameters(unittest.TestCase):
    def test_every_constant_is_the_published_one(self):
        self.assertEqual(C.T, parse_t(PUBLISHED["t"]))
        self.assertEqual(F.P, h(PUBLISHED["p"]))
        self.assertEqual(C.R, h(PUBLISHED["r"]))
        self.assertEqual(C.H1, h(PUBLISHED["h"]))
        self.assertEqual(C.H2, h(PUBLISHED["h'"]))
        self.assertEqual(C.G1_GENERATOR, (h(PUBLISHED["x"]), h(PUBLISHED["y"])))
        self.assertEqual(
            C.G2_GENERATOR,
            ((h(PUBLISHED["x'_0"]), h(PUBLISHED["x'_1"])), (h(PUBLISHED["y'_0"]), h(PUBLISHED["y'_1"]))),
        )

    def test_the_polynomial_relations_hold(self):
        t = C.T
        self.assertEqual(C.R, t**4 - t**2 + 1)
        self.assertEqual(F.P, (t - 1) ** 2 * (t**4 - t**2 + 1) // 3 + t)
        self.assertEqual(C.H1 * C.R, F.P - t)


class Generators(unittest.TestCase):
    def test_generators_are_on_their_curves_and_of_order_r(self):
        self.assertTrue(C.g1_on_curve(C.G1_GENERATOR))
        self.assertTrue(C.g2_on_curve(C.G2_GENERATOR))
        self.assertTrue(C.g1_in_subgroup(C.G1_GENERATOR))
        self.assertTrue(C.g2_in_subgroup(C.G2_GENERATOR))
        self.assertIsNotNone(C.g1_mul(C.G1_GENERATOR, C.R - 1))


class Cofactors(unittest.TestCase):
    """h r is the curve order: it kills a random point. r alone does not."""

    def test_g1_cofactor_and_subgroup_check(self):
        point = random_point_on_e(rng(20))
        self.assertTrue(C.g1_on_curve(point))
        self.assertIsNone(C.g1_mul(point, C.H1 * C.R))
        self.assertFalse(C.g1_in_subgroup(point), "a random point of E landed in G1; pick another seed")
        self.assertTrue(C.g1_in_subgroup(C.g1_mul(point, C.H1)))

    def test_g2_cofactor_and_subgroup_check(self):
        point = random_point_on_e2(rng(21))
        self.assertTrue(C.g2_on_curve(point))
        self.assertIsNone(C.g2_mul(point, C.H2 * C.R))
        self.assertFalse(C.g2_in_subgroup(point), "a random point of E' landed in G2; pick another seed")
        self.assertTrue(C.g2_in_subgroup(C.g2_mul(point, C.H2)))


class GroupLaw(unittest.TestCase):
    def test_identity_inverse_and_doubling(self):
        r = rng(22)
        for build, add, neg, mul in (
            (random_point_on_e, C.g1_add, C.g1_neg, C.g1_mul),
            (random_point_on_e2, C.g2_add, C.g2_neg, C.g2_mul),
        ):
            p = build(r)
            self.assertEqual(add(p, None), p)
            self.assertEqual(add(None, p), p)
            self.assertIsNone(add(p, neg(p)))
            self.assertEqual(add(p, p), mul(p, 2))
            self.assertEqual(mul(p, 0), None)
            self.assertEqual(mul(p, -3), neg(mul(p, 3)))

    def test_associativity_and_scalar_distribution(self):
        r = rng(23)
        for build, add, mul, on_curve in (
            (random_point_on_e, C.g1_add, C.g1_mul, C.g1_on_curve),
            (random_point_on_e2, C.g2_add, C.g2_mul, C.g2_on_curve),
        ):
            p, q, s = build(r), build(r), build(r)
            self.assertEqual(add(add(p, q), s), add(p, add(q, s)))
            self.assertEqual(add(p, q), add(q, p))
            a, b = r.randrange(1, 2**64), r.randrange(1, 2**64)
            self.assertEqual(add(mul(p, a), mul(p, b)), mul(p, a + b))
            self.assertTrue(on_curve(add(p, q)))


if __name__ == "__main__":
    unittest.main()
