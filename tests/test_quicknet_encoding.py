"""quicknet.encoding — compressed points, against two outside sources and by construction.

1. **draft-irtf-cfrg-pairing-friendly-curves' serialization vectors**: the two
   base points, compressed, byte for byte.
2. **Ethereum's BLS12-381 deserialization suite** (ethereum/bls12-381-tests,
   ``case08``/``case09``): 34 encodings with the verdict Ethereum requires —
   off-curve, out-of-subgroup, x = p, x > p, every forbidden flag pattern, the
   infinity rules, wrong lengths. Ethereum's groups are swapped relative to
   drand's (its keys are in G1) but the encoding is the same one. Each refusal
   is pinned to the reason this engine gives for it, so a refusal for the wrong
   reason fails as surely as an acceptance.
3. **Constructed cases** the suites do not contain: a non-canonical second
   encoding of a valid point (x + p), and points of E and E' outside the
   subgroups, built from the curve equation.

**Why (3) matters more here than anywhere.** Quicknet's randomness is SHA-256 of
the signature's bytes, so a second accepted encoding of one valid signature
would be a second "verified" random value for the same round.
"""

import unittest

from quicknet import curve as C
from quicknet import encoding as E
from quicknet import fields as F
from quicknet.taxonomy import QuicknetInputError, Reason

from quicknet_vectors import VECTORS, random_point_on_e, random_point_on_e2, rng, x_not_on_e

SERIALIZATION = VECTORS["pairingFriendlyCurves"]["serialization"]

#: The reason each Ethereum refusal must carry. A case missing here fails the
#: test, so a new upstream case cannot pass by being ignored.
ETHEREUM_REASONS = {
    "deserialization_fails_not_in_G1": Reason.POINT_NOT_IN_SUBGROUP,
    "deserialization_fails_not_in_G2": Reason.POINT_NOT_IN_SUBGROUP,
    "deserialization_fails_not_in_curve": Reason.POINT_NOT_ON_CURVE,
    "deserialization_fails_x_equal_to_modulus": Reason.POINT_COORDINATE_NONCANONICAL,
    "deserialization_fails_x_greater_than_modulus": Reason.POINT_COORDINATE_NONCANONICAL,
    "deserialization_fails_xre_equal_to_modulus": Reason.POINT_COORDINATE_NONCANONICAL,
    "deserialization_fails_xim_equal_to_modulus": Reason.POINT_COORDINATE_NONCANONICAL,
    "deserialization_fails_xre_greater_than_modulus": Reason.POINT_COORDINATE_NONCANONICAL,
    "deserialization_fails_xim_greater_than_modulus": Reason.POINT_COORDINATE_NONCANONICAL,
    "deserialization_fails_too_few_bytes": Reason.WRONG_LENGTH,
    "deserialization_fails_too_many_bytes": Reason.WRONG_LENGTH,
    "deserialization_fails_infinity_with_true_b_flag": Reason.POINT_INFINITY_NONCANONICAL,
    "deserialization_fails_with_wrong_c_flag": Reason.POINT_NOT_COMPRESSED,
    "deserialization_fails_with_b_flag_and_x_nonzero": Reason.POINT_INFINITY_NONCANONICAL,
    "deserialization_fails_with_b_flag_and_a_flag_true": Reason.POINT_FLAGS_INVALID,
    "deserialization_fails_with_mask_bits_111": Reason.POINT_FLAGS_INVALID,
    "deserialization_fails_with_mask_bits_011": Reason.POINT_FLAGS_INVALID,
    "deserialization_fails_with_mask_bits_001": Reason.POINT_FLAGS_INVALID,
}
#: 0x80 followed by zeros: compressed, not infinity, x = 0. In G1 that is the
#: point (0, +-2) of order 3 — on E, outside G1. In G2, x = 0 gives
#: y^2 = 4(1 + u), which is not a square in GF(p^2): no point at all.
ETHEREUM_GROUP_SPECIFIC = {
    ("G1", "deserialization_fails_infinity_with_false_b_flag"): Reason.POINT_NOT_IN_SUBGROUP,
    ("G2", "deserialization_fails_infinity_with_false_b_flag"): Reason.POINT_NOT_ON_CURVE,
}


def reason_of(fn, data):
    try:
        fn(data)
    except QuicknetInputError as error:
        return error.reason
    return None


class DraftSerializationVectors(unittest.TestCase):
    def test_base_points_encode_to_the_published_bytes(self):
        self.assertEqual(E.encode_g1(C.G1_GENERATOR).hex(), SERIALIZATION["g1Compressed"])
        self.assertEqual(E.encode_g2(C.G2_GENERATOR).hex(), SERIALIZATION["g2Compressed"])

    def test_published_bytes_decode_to_the_base_points(self):
        self.assertEqual(E.decode_g1(bytes.fromhex(SERIALIZATION["g1Compressed"])), C.G1_GENERATOR)
        self.assertEqual(E.decode_g2(bytes.fromhex(SERIALIZATION["g2Compressed"])), C.G2_GENERATOR)

    def test_identity(self):
        self.assertEqual(E.encode_g1(None), bytes([0xC0]) + bytes(47))
        self.assertEqual(E.encode_g2(None), bytes([0xC0]) + bytes(95))
        self.assertIsNone(E.decode_g1(bytes([0xC0]) + bytes(47)))
        self.assertIsNone(E.decode_g2(bytes([0xC0]) + bytes(95)))


class EthereumDeserializationSuite(unittest.TestCase):
    def check_group(self, group, decode):
        cases = VECTORS["ethereumDeserialization"][group]
        self.assertGreaterEqual(len(cases), 16)
        for case in cases:
            with self.subTest(group=group, case=case["name"]):
                reason = reason_of(decode, bytes.fromhex(case["input"]))
                if case["valid"]:
                    self.assertIsNone(reason)
                else:
                    expected = ETHEREUM_GROUP_SPECIFIC.get((group, case["name"])) or ETHEREUM_REASONS[case["name"]]
                    self.assertIs(reason, expected)

    def test_g1(self):
        self.check_group("G1", E.decode_g1)

    def test_g2(self):
        self.check_group("G2", E.decode_g2)


class ConstructedCases(unittest.TestCase):
    def test_round_trips_are_exact_in_both_directions(self):
        r = rng(30)
        for _ in range(2):
            k = r.randrange(1, C.R)
            p1 = C.g1_mul(C.G1_GENERATOR, k)
            p2 = C.g2_mul(C.G2_GENERATOR, k)
            b1, b2 = E.encode_g1(p1), E.encode_g2(p2)
            self.assertEqual(E.decode_g1(b1), p1)
            self.assertEqual(E.decode_g2(b2), p2)
            self.assertEqual(E.encode_g1(E.decode_g1(b1)), b1)
            self.assertEqual(E.encode_g2(E.decode_g2(b2)), b2)

    def test_the_sign_bit_selects_the_negation(self):
        p1 = C.G1_GENERATOR
        flipped = bytearray(E.encode_g1(p1))
        flipped[0] ^= 0x20
        self.assertEqual(E.decode_g1(bytes(flipped)), C.g1_neg(p1))
        p2 = C.G2_GENERATOR
        flipped = bytearray(E.encode_g2(p2))
        flipped[0] ^= 0x20
        self.assertEqual(E.decode_g2(bytes(flipped)), C.g2_neg(p2))

    def test_x_plus_p_is_refused_rather_than_decoded_to_the_same_point(self):
        """The second encoding a lax decoder would accept for a valid signature."""
        r = rng(31)
        room = 2**381 - F.P  # x + p must still fit beneath the three flag bits
        for _ in range(64):  # each draw fits with probability ~0.23
            point = C.g1_mul(C.G1_GENERATOR, r.randrange(1, C.R))
            if point is not None and point[0] < room:
                break
        else:
            self.fail("no multiple of the generator had x below 2^381 - p in 64 draws")
        canonical = E.encode_g1(point)
        alias = bytearray((point[0] + F.P).to_bytes(48, "big"))
        alias[0] |= canonical[0] & 0xE0
        self.assertEqual(reason_of(E.decode_g1, bytes(alias)), Reason.POINT_COORDINATE_NONCANONICAL)
        self.assertEqual(E.decode_g1(canonical), point)

    def test_points_outside_the_subgroups_are_refused(self):
        r = rng(32)
        off_g1 = random_point_on_e(r)
        self.assertTrue(C.g1_on_curve(off_g1))
        self.assertIs(reason_of(E.decode_g1, E.encode_g1(off_g1)), Reason.POINT_NOT_IN_SUBGROUP)
        off_g2 = random_point_on_e2(r)
        self.assertTrue(C.g2_on_curve(off_g2))
        self.assertIs(reason_of(E.decode_g2, E.encode_g2(off_g2)), Reason.POINT_NOT_IN_SUBGROUP)

    def test_an_x_with_no_point_is_refused(self):
        x = x_not_on_e(rng(33))
        data = bytearray(x.to_bytes(48, "big"))
        data[0] |= 0x80
        self.assertIs(reason_of(E.decode_g1, bytes(data)), Reason.POINT_NOT_ON_CURVE)

    def test_every_forbidden_or_uncompressed_flag_pattern(self):
        good = E.encode_g1(C.G1_GENERATOR)
        for m_byte, reason in (
            (0x20, Reason.POINT_FLAGS_INVALID),
            (0x60, Reason.POINT_FLAGS_INVALID),
            (0xE0, Reason.POINT_FLAGS_INVALID),
            (0x00, Reason.POINT_NOT_COMPRESSED),
            (0x40, Reason.POINT_NOT_COMPRESSED),
        ):
            data = bytes([good[0] & 0x1F | m_byte]) + good[1:]
            with self.subTest(m_byte=hex(m_byte)):
                self.assertIs(reason_of(E.decode_g1, data), reason)

    def test_infinity_must_be_all_zero(self):
        for position in (0, 1, 47):
            data = bytearray([0xC0]) + bytearray(47)
            data[position] |= 0x01
            with self.subTest(position=position):
                self.assertIs(reason_of(E.decode_g1, bytes(data)), Reason.POINT_INFINITY_NONCANONICAL)

    def test_lengths_and_types(self):
        for size in (0, 47, 49, 96):
            with self.subTest(size=size):
                self.assertIs(reason_of(E.decode_g1, bytes([0x80]) + bytes(max(size - 1, 0)) if size else b""), Reason.WRONG_LENGTH)
        self.assertIs(reason_of(E.decode_g2, bytes(48)), Reason.WRONG_LENGTH)
        with self.assertRaises(TypeError):
            E.decode_g1(SERIALIZATION["g1Compressed"])


if __name__ == "__main__":
    unittest.main()
