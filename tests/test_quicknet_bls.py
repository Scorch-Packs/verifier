"""quicknet.bls — the domain separation tag decides the verdict, shown with real signatures.

drand ran an earlier G1-signature scheme, ``bls-unchained-on-g1`` (fastnet and
test networks), that hashed to G1 under the **G2** tag
``BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_`` — drand's own source says so
("this is the G2 DST instead of the G1 DST"). Its published signatures are the
sharpest wrong-DST vectors there can be: same curve, same message construction,
same encoding, and only the tag differs. So:

* **positive control** — under the G2 tag they verify, which shows this
  machinery accepts genuine signatures of that scheme;
* **the property** — under the G1 tag that Quicknet uses, the same bytes do not.

A verifier that ignored its DST, or had Quicknet's wrong, fails one side.

The same-scheme vectors with a non-Quicknet key (a local network's, from
noislabs/drand-verify) show the layer is not specialised to one key.
"""

import unittest

from quicknet import bls, encoding
from quicknet.beacon import QUICKNET, round_message
from quicknet.taxonomy import QuicknetInputError, Reason

from quicknet_vectors import VECTORS

G2_DST = VECTORS["g2DstOnG1"]["scheme"]["dst"].encode()


class DomainSeparationTag(unittest.TestCase):
    def test_the_tags_are_what_the_sources_say(self):
        self.assertEqual(bls.DST_G1_NUL, b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_")
        self.assertEqual(G2_DST, b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_")

    def test_fastnet_round_1_verifies_under_the_g2_tag_and_not_under_quicknets(self):
        fastnet = VECTORS["drandVerify"]["fastnet"]
        beacon = fastnet["beacons"][0]
        self.assertEqual(beacon["round"], 1)
        pk = bytes.fromhex(fastnet["publicKey"])
        sig = bytes.fromhex(beacon["signature"])
        msg = round_message(beacon["round"])
        self.assertTrue(bls.core_verify(pk, msg, sig, G2_DST))
        self.assertFalse(bls.core_verify(pk, msg, sig, bls.DST_G1_NUL))

    def test_drands_own_g2_tag_vector_verifies_under_the_g2_tag(self):
        vector = VECTORS["g2DstOnG1"]["drandSchemesTest"][0]
        self.assertTrue(
            bls.core_verify(
                bytes.fromhex(vector["publicKey"]),
                round_message(vector["round"]),
                bytes.fromhex(vector["signature"]),
                G2_DST,
            )
        )


class SameSchemeOtherKey(unittest.TestCase):
    def test_an_rfc9380_scheme_signature_under_a_local_networks_key(self):
        local = VECTORS["drandVerify"]["rfcLocal"]
        beacon = local["beacons"][0]
        self.assertTrue(
            bls.core_verify(
                bytes.fromhex(local["publicKey"]),
                round_message(beacon["round"]),
                bytes.fromhex(beacon["signature"]),
            )
        )


class Validation(unittest.TestCase):
    def test_the_quicknet_group_key_is_valid(self):
        self.assertIsNotNone(bls.key_validate(QUICKNET.public_key))

    def test_identity_key_and_identity_signature_are_refused(self):
        with self.assertRaises(QuicknetInputError) as ctx:
            bls.key_validate(encoding.encode_g2(None))
        self.assertIs(ctx.exception.reason, Reason.POINT_IS_IDENTITY)
        with self.assertRaises(QuicknetInputError) as ctx:
            bls.signature_to_point(encoding.encode_g1(None))
        self.assertIs(ctx.exception.reason, Reason.POINT_IS_IDENTITY)

    def test_core_verify_answers_one_bit_for_any_malformed_input(self):
        msg = round_message(1)
        self.assertFalse(bls.core_verify(QUICKNET.public_key, msg, bytes(48)))
        self.assertFalse(bls.core_verify(bytes(96), msg, encoding.encode_g1(None)))

    def test_pairing_check_refuses_unvalidated_identities(self):
        with self.assertRaises(ValueError):
            bls.pairing_check(None, b"", None, bls.DST_G1_NUL)


if __name__ == "__main__":
    unittest.main()
