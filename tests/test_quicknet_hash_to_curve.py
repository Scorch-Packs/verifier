"""quicknet.hash_to_curve — RFC 9380's own vectors, at every intermediate value.

1. **Appendix J (BLS12381G1_XMD:SHA-256_SSWU_RO_)**, all five messages, checked
   at u0 and u1 (hash_to_field), Q0 and Q1 (map_to_curve, which runs SSWU and
   the 11-isogeny) and P (after clear_cofactor). A wrong constant anywhere in
   the 53-coefficient isogeny table, a wrong Z, L or h_eff, or a wrong sgn0
   fails at the first value that depends on it, which localises the fault.
2. **Appendix K.1**, expand_message_xmd with SHA-256, all ten.
3. **Structure** the vectors cannot show by themselves: the isogeny lands every
   point of E' on E; Z meets section 6.6.2's criteria; h_eff is not h.

The vector files are byte-for-byte copies of the CFRG repository's
``poc/vectors``; their blob hashes are in ``fixtures/quicknet/README.md``.
"""

import unittest

from quicknet import bls
from quicknet import curve as C
from quicknet import fields as F
from quicknet import hash_to_curve as H

from quicknet_vectors import RFC9380_G1_RO, RFC9380_XMD_SHA256, h, rng


def on_e_prime(point):
    x, y = point
    return y * y % F.P == (pow(x, 3, F.P) + H.ISO_A * x + H.ISO_B) % F.P


class SuiteParameters(unittest.TestCase):
    def test_the_vector_file_is_for_this_suite_and_agrees_on_its_parameters(self):
        v = RFC9380_G1_RO
        self.assertEqual(v["ciphersuite"], "BLS12381G1_XMD:SHA-256_SSWU_RO_")
        self.assertTrue(v["randomOracle"])
        self.assertEqual(h(v["field"]["p"]), F.P)
        self.assertEqual(h(v["L"]), H.L)
        self.assertEqual(h(v["Z"]), H.Z)
        self.assertEqual(h(v["field"]["m"]), 1)

    def test_z_meets_the_simplified_swu_criteria(self):
        """Section 6.6.2: Z non-square, Z != -1, g(B / (Z A)) square."""
        self.assertFalse(F.fp_is_square(H.Z))
        self.assertNotEqual(H.Z % F.P, F.P - 1)
        x = H.ISO_B * F.fp_inv(H.Z * H.ISO_A) % F.P
        self.assertTrue(F.fp_is_square((pow(x, 3, F.P) + H.ISO_A * x + H.ISO_B) % F.P))

    def test_h_eff_is_one_minus_t_and_not_the_cofactor(self):
        """Section 7: h_eff and h give different points, and h MUST NOT be substituted."""
        self.assertEqual(H.H_EFF, 1 - C.T)
        self.assertNotEqual(H.H_EFF, C.H1)
        point = H.map_to_curve(12345)
        self.assertNotEqual(C.g1_mul(point, H.H_EFF), C.g1_mul(point, C.H1))


class AppendixJ(unittest.TestCase):
    def test_every_vector_at_every_intermediate(self):
        dst = RFC9380_G1_RO["dst"].encode()
        self.assertEqual(len(RFC9380_G1_RO["vectors"]), 5)
        for vector in RFC9380_G1_RO["vectors"]:
            msg = vector["msg"].encode()
            with self.subTest(msg=vector["msg"][:16]):
                u0, u1 = H.hash_to_field(msg, 2, dst)
                self.assertEqual([u0, u1], [h(u) for u in vector["u"]])
                q0, q1 = H.map_to_curve(u0), H.map_to_curve(u1)
                self.assertEqual(q0, (h(vector["Q0"]["x"]), h(vector["Q0"]["y"])))
                self.assertEqual(q1, (h(vector["Q1"]["x"]), h(vector["Q1"]["y"])))
                self.assertEqual(H.hash_to_curve(msg, dst), (h(vector["P"]["x"]), h(vector["P"]["y"])))

    def test_the_output_is_in_g1(self):
        vector = RFC9380_G1_RO["vectors"][1]
        self.assertTrue(C.g1_in_subgroup((h(vector["P"]["x"]), h(vector["P"]["y"]))))


class AppendixK1(unittest.TestCase):
    def test_every_vector(self):
        v = RFC9380_XMD_SHA256
        self.assertEqual(v["hash"], "SHA256")
        dst = v["DST"].encode()
        self.assertEqual(len(v["tests"]), 10)
        for vector in v["tests"]:
            with self.subTest(msg=vector["msg"][:16], length=vector["len_in_bytes"]):
                out = H.expand_message_xmd(vector["msg"].encode(), dst, h(vector["len_in_bytes"]))
                self.assertEqual(out.hex(), vector["uniform_bytes"])

    def test_out_of_range_requests_are_refused(self):
        with self.assertRaises(ValueError):
            H.expand_message_xmd(b"", b"x" * 256, 32)
        with self.assertRaises(ValueError):
            H.expand_message_xmd(b"", b"dst", 256 * 32)


class Structure(unittest.TestCase):
    def test_simplified_swu_lands_on_e_prime_with_the_sign_of_u(self):
        r = rng(40)
        for u in [0, 1, F.P - 1] + [r.randrange(F.P) for _ in range(16)]:
            point = H.map_to_curve_simple_swu(u)
            self.assertTrue(on_e_prime(point))
            self.assertEqual(F.fp_sgn0(point[1]), F.fp_sgn0(u))

    def test_the_isogeny_lands_every_point_of_e_prime_on_e(self):
        """All 53 coefficients at once: one wrong digit leaves the curve."""
        r = rng(41)
        found = 0
        for _ in range(256):
            x = r.randrange(F.P)
            y = F.fp_sqrt((pow(x, 3, F.P) + H.ISO_A * x + H.ISO_B) % F.P)
            if y is None:
                continue
            self.assertTrue(on_e_prime((x, y)))
            self.assertTrue(C.g1_on_curve(H.iso_map(x, y)))
            found += 1
            if found == 16:
                break
        self.assertEqual(found, 16, "too few points of E' were found to exercise the map")

    def test_domain_separation(self):
        """The tag is an input: drand's G1 DST and the G2 one give different points."""
        msg = b"\x00" * 32
        g1_dst = H.hash_to_curve(msg, bls.DST_G1_NUL)
        g2_dst = H.hash_to_curve(msg, b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_")
        self.assertNotEqual(g1_dst, g2_dst)


if __name__ == "__main__":
    unittest.main()
