"""quicknet.beacon — real Quicknet rounds, and every way a beacon can fail, each named.

1. **The chain.** Quicknet's parameters as drand's own repositories publish
   them (drand/drand and drand/drand-client, compared with each other), bound
   to the chain hash by RECOMPUTING it — and the same recomputation reproduces
   a second chain's independently published hash, so the formula is checked
   too, not just one output of it.
2. **Real Quicknet beacons.** Round 123 (noislabs/drand-verify, recorded from
   drand's API) and round 12,040,883 (drand/tlock's own tests). Two sources,
   one of them drand's; neither is Scorch.
3. **Published randomness.** drand-client's walkthrough beacon (same scheme,
   another key) publishes its randomness beside its signature, and the engine
   re-derives it from the verified signature. drand's published
   (signature, randomness) pairs for three other schemes show SHA-256 of the
   signature is the rule throughout.
4. **Every failure a record can have**, each pinned to its outcome AND
   reason: a bit-flipped signature (both kinds — see ``FlippedBits``), the
   wrong round, the wrong key, the wrong DST (``test_quicknet_bls``), malformed
   G1 and G2 encodings, subgroup-invalid points, randomness that is not
   SHA-256 of the signature, and inputs from chains this build cannot check.

Full verifications cost ~0.16 s each; there are eight in this module, each
result computed once per class.
"""

import hashlib
import json
import unittest

from quicknet import curve as C
from quicknet import encoding as E
from quicknet import fields as F
from quicknet.beacon import (
    QUICKNET,
    QUICKNET_CHAIN_HASH,
    ChainInfo,
    Step,
    parse_round,
    round_message,
    round_time,
    verify_beacon,
    verify_beacon_on_chain,
    verify_beacon_record,
)
from quicknet.taxonomy import REASON_OUTCOME, Outcome, QuicknetInputError, Reason

from quicknet_vectors import VECTORS, random_point_on_e, random_point_on_e2, rng, x_not_on_e2

ROUND_123, ROUND_12040883 = VECTORS["quicknetBeacons"]
SIG_123 = ROUND_123["signature"]
WALK = VECTORS["drandClient"]["walkthrough"]
WALKTHROUGH = ChainInfo(
    public_key=bytes.fromhex(WALK["chain"]["public_key"]),
    period=WALK["chain"]["period"],
    genesis_time=WALK["chain"]["genesis_time"],
    genesis_seed=bytes.fromhex(WALK["chain"]["groupHash"]),
    beacon_id=WALK["chain"]["beaconID"],
    scheme=WALK["chain"]["schemeID"],
)
ALL_STEPS_WITHOUT_CLAIM = tuple(s for s in Step if s is not Step.RANDOMNESS_TEXT)


def sha256_hex(signature_hex):
    return hashlib.sha256(bytes.fromhex(signature_hex)).hexdigest()


def with_first_byte(signature_hex, first):
    return "%02x" % first + signature_hex[2:]


class ChainParameters(unittest.TestCase):
    def test_quicknet_is_the_chain_drand_publishes(self):
        info = VECTORS["quicknetChainInfo"]["parsed"]
        self.assertEqual(QUICKNET.public_key.hex(), info["public_key"])
        self.assertEqual(QUICKNET.period, info["period"])
        self.assertEqual(QUICKNET.genesis_time, info["genesis_time"])
        self.assertEqual(QUICKNET.genesis_seed.hex(), info["genesis_seed"])
        self.assertEqual(QUICKNET.scheme, info["scheme"])
        self.assertEqual(QUICKNET.beacon_id, info["beacon_id"])
        self.assertEqual(QUICKNET_CHAIN_HASH, info["chain_hash"])

    def test_drand_client_publishes_the_same_chain(self):
        info = VECTORS["quicknetChainInfo"]["parsed"]
        cross = VECTORS["quicknetChainInfo"]["crossCheck"]["values"]
        self.assertEqual(
            (cross["public_key"], cross["period"], cross["genesis_time"], cross["hash"], cross["groupHash"],
             cross["schemeID"], cross["beaconID"]),
            (info["public_key"], info["period"], info["genesis_time"], info["chain_hash"], info["genesis_seed"],
             info["scheme"], info["beacon_id"]),
        )

    def test_the_chain_hash_is_recomputed_and_binds_every_parameter(self):
        self.assertEqual(QUICKNET.chain_hash().hex(), QUICKNET_CHAIN_HASH)
        for name, value in (
            ("public_key", WALKTHROUGH.public_key),
            ("period", 30),
            ("genesis_time", QUICKNET.genesis_time + 1),
            ("genesis_seed", bytes(32)),
            ("beacon_id", "default"),
        ):
            altered = ChainInfo(**dict(QUICKNET.__dict__, **{name: value}))
            with self.subTest(parameter=name):
                self.assertNotEqual(altered.chain_hash().hex(), QUICKNET_CHAIN_HASH)

    def test_the_formula_reproduces_another_chains_published_hash(self):
        self.assertEqual(WALKTHROUGH.chain_hash().hex(), WALK["chain"]["hash"])

    def test_chain_parameters_of_the_wrong_type_are_a_programming_error(self):
        for name, value in (
            ("public_key", QUICKNET.public_key.hex()),
            ("genesis_seed", None),
            ("period", 0),
            ("period", True),
            ("genesis_time", 2**63),
            ("beacon_id", b"quicknet"),
        ):
            with self.subTest(parameter=name, value=repr(value)[:12]):
                with self.assertRaises(TypeError):
                    ChainInfo(**dict(QUICKNET.__dict__, **{name: value}))


class RoundSchedule(unittest.TestCase):
    def test_the_signed_message_is_sha256_of_the_big_endian_round(self):
        self.assertEqual(round_message(1), hashlib.sha256(bytes(7) + b"\x01").digest())
        self.assertEqual(round_message(256), hashlib.sha256(bytes(6) + b"\x01\x00").digest())
        self.assertEqual(round_message(2**64 - 1), hashlib.sha256(b"\xff" * 8).digest())

    def test_round_one_is_at_genesis(self):
        self.assertEqual(round_time(QUICKNET, 1), 1692803367)
        self.assertEqual(round_time(QUICKNET, 123), 1692803367 + 122 * 3)


class RealQuicknetBeacons(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = [(b, verify_beacon(b["round"], b["signature"])) for b in (ROUND_123, ROUND_12040883)]

    def test_both_verify_and_the_randomness_is_derived(self):
        for beacon, result in self.results:
            with self.subTest(round=beacon["round"]):
                self.assertIs(result.outcome, Outcome.VERIFIED)
                self.assertTrue(result.verified)
                self.assertIsNone(result.reason)
                self.assertEqual(result.randomness, sha256_hex(beacon["signature"]))
                self.assertIsNone(result.claimed_randomness)
                self.assertEqual(result.chain_hash, QUICKNET_CHAIN_HASH)
                self.assertEqual(result.round_time, round_time(QUICKNET, beacon["round"]))
                self.assertEqual(result.established, ALL_STEPS_WITHOUT_CLAIM)

    def test_the_result_serialises(self):
        for _, result in self.results:
            data = json.loads(json.dumps(result.as_dict()))
            self.assertEqual(data["outcome"], "verified")
            self.assertEqual(data["randomness"], result.randomness)


class PublishedRandomness(unittest.TestCase):
    def test_walkthrough_round_38_reproduces_drands_published_randomness(self):
        beacon = WALK["beacon"]
        result = verify_beacon_on_chain(WALKTHROUGH, beacon["round"], beacon["signature"], beacon["randomness"])
        self.assertIs(result.outcome, Outcome.VERIFIED)
        self.assertEqual(result.randomness, beacon["randomness"])
        self.assertEqual(result.established, tuple(Step))

    def test_sha256_of_the_signature_is_drands_rule_across_its_schemes(self):
        pairs = VECTORS["drandClient"]["randomnessPairs"]
        self.assertEqual(len(pairs), 3)
        for pair in pairs:
            with self.subTest(scheme=pair["scheme"]):
                self.assertEqual(sha256_hex(pair["signature"]), pair["randomness"])

    def test_a_drand_api_record_with_its_randomness(self):
        record = {
            "round": ROUND_12040883["round"],
            "randomness": sha256_hex(ROUND_12040883["signature"]),
            "signature": ROUND_12040883["signature"],
        }
        result = verify_beacon_record(record, chain_hash=QUICKNET_CHAIN_HASH, scheme="bls-unchained-g1-rfc9380")
        self.assertIs(result.outcome, Outcome.VERIFIED)
        self.assertEqual(result.claimed_randomness, result.randomness)


class IntegrityFailures(unittest.TestCase):
    """Well-formed and checkable, and the cryptography does not hold."""

    def assertIntegrity(self, result, reason):
        self.assertIs(result.outcome, Outcome.INTEGRITY_FAILURE)
        self.assertIs(result.reason, reason)

    def test_the_wrong_round(self):
        result = verify_beacon(ROUND_123["round"] + 1, SIG_123)
        self.assertIntegrity(result, Reason.SIGNATURE_DOES_NOT_VERIFY)
        self.assertIsNone(result.randomness, "a signature that failed must not yield a randomness")
        self.assertEqual(result.established[-1], Step.SIGNATURE_POINT)

    def test_the_wrong_key(self):
        """Quicknet's round 123 checked against another network's (valid) key."""
        result = verify_beacon_on_chain(WALKTHROUGH, ROUND_123["round"], SIG_123)
        self.assertIntegrity(result, Reason.SIGNATURE_DOES_NOT_VERIFY)

    def test_randomness_that_is_not_sha256_of_the_signature(self):
        derived = sha256_hex(SIG_123)
        wrong = "%064x" % (int(derived, 16) ^ 1)
        result = verify_beacon(ROUND_123["round"], SIG_123, wrong)
        self.assertIntegrity(result, Reason.RANDOMNESS_MISMATCH)
        self.assertEqual(result.field, "randomness")
        self.assertEqual(result.randomness, derived, "the round's real randomness is reported beside the refusal")
        self.assertEqual(result.claimed_randomness, wrong)
        self.assertIn(Step.PAIRING, result.established)
        self.assertNotIn(Step.RANDOMNESS, result.established)


class FlippedBits(unittest.TestCase):
    """A flipped bit is MALFORMED or INTEGRITY_FAILURE depending on what it lands on.

    The sign bit turns the signature into its negation — a perfectly valid G1
    element — so the pairing is what refuses it. A flipped bit of x almost
    always leaves no point at all, or a point outside G1 (the cofactor is
    ~2^126), and then no pairing is ever computed: the input was never a
    candidate signature, and calling it "wrong randomness" would be false.
    """

    def test_the_sign_bit_gives_a_valid_point_that_does_not_verify(self):
        flipped = with_first_byte(SIG_123, int(SIG_123[:2], 16) ^ 0x20)
        result = verify_beacon(ROUND_123["round"], flipped)
        self.assertIs(result.outcome, Outcome.INTEGRITY_FAILURE)
        self.assertIs(result.reason, Reason.SIGNATURE_DOES_NOT_VERIFY)

    def test_bits_of_x_give_malformed_points_never_an_integrity_failure(self):
        sig = bytes.fromhex(SIG_123)
        seen = {}
        # From the last bit of x towards the first, until both kinds have
        # appeared. The first byte (the flags) is the other tests' subject.
        for position in range(len(sig) * 8 - 1, 7, -1):
            if len(seen) == 2:
                break
            data = bytearray(sig)
            data[position // 8] ^= 0x80 >> (position % 8)
            result = verify_beacon(ROUND_123["round"], data.hex())
            self.assertIs(result.outcome, Outcome.MALFORMED)
            self.assertIn(result.reason, (Reason.POINT_NOT_ON_CURVE, Reason.POINT_NOT_IN_SUBGROUP))
            self.assertIsNone(result.randomness)
            seen.setdefault(result.reason, position)
        self.assertEqual(set(seen), {Reason.POINT_NOT_ON_CURVE, Reason.POINT_NOT_IN_SUBGROUP})


class MalformedSignatures(unittest.TestCase):
    def assertMalformed(self, signature, reason, round_number=123):
        result = verify_beacon(round_number, signature)
        self.assertIs(result.outcome, Outcome.MALFORMED, result.detail)
        self.assertIs(result.reason, reason)
        self.assertEqual(result.field, "signature")
        self.assertIsNone(result.randomness)
        return result

    def test_compressed_g1_encodings_that_are_not_signatures(self):
        first = int(SIG_123[:2], 16)
        self.assertEqual(first & 0xE0, 0xA0, "round 123's signature has C and S set")
        # Clearing C alone would leave 0x20, a forbidden pattern; clear S too.
        self.assertMalformed(with_first_byte(SIG_123, first & 0x1F), Reason.POINT_NOT_COMPRESSED)
        self.assertMalformed(with_first_byte(SIG_123, first & 0x7F), Reason.POINT_FLAGS_INVALID)  # 0x20
        self.assertMalformed(with_first_byte(SIG_123, first | 0x40), Reason.POINT_FLAGS_INVALID)  # 0xE0
        self.assertMalformed(with_first_byte(SIG_123, (first | 0x40) & ~0x20), Reason.POINT_INFINITY_NONCANONICAL)
        self.assertMalformed(E.encode_g1(None).hex(), Reason.POINT_IS_IDENTITY)
        x_is_p = bytearray(F.P.to_bytes(48, "big"))
        x_is_p[0] |= 0x80
        self.assertMalformed(x_is_p.hex(), Reason.POINT_COORDINATE_NONCANONICAL)

    def test_a_point_of_e_outside_g1(self):
        off = random_point_on_e(rng(50))
        self.assertFalse(C.g1_in_subgroup(off))
        result = self.assertMalformed(E.encode_g1(off).hex(), Reason.POINT_NOT_IN_SUBGROUP)
        self.assertEqual(result.established[-1], Step.SIGNATURE_TEXT)

    def test_text_that_is_not_canonical_hex(self):
        self.assertMalformed(SIG_123.upper(), Reason.NOT_LOWERCASE_HEX)
        self.assertMalformed("0x" + SIG_123[2:], Reason.NOT_LOWERCASE_HEX)
        self.assertMalformed(SIG_123 + "\n", Reason.NOT_LOWERCASE_HEX)
        self.assertMalformed(SIG_123[:-2], Reason.WRONG_LENGTH)
        self.assertMalformed(SIG_123 * 2, Reason.WRONG_LENGTH)  # a G2-sized signature: another scheme's
        self.assertMalformed(bytes.fromhex(SIG_123), Reason.NOT_A_STRING)
        self.assertMalformed(None, Reason.NOT_A_STRING)


class MalformedOtherInputs(unittest.TestCase):
    def test_rounds(self):
        for label, value, reason in (
            ("0", 0, Reason.OUT_OF_RANGE),
            ("-1", -1, Reason.OUT_OF_RANGE),
            ("2^64", 2**64, Reason.OUT_OF_RANGE),
            # Past CPython's 4300-digit int -> str limit: the refusal must not
            # raise. The subtest is labelled, never given the value itself —
            # unittest would repr it on failure, and crash while reporting.
            ("10^5000", 10**5000, Reason.OUT_OF_RANGE),
            ("-10^5000", -(10**5000), Reason.OUT_OF_RANGE),
            ("True", True, Reason.NOT_AN_INTEGER),
            ("123.0", 123.0, Reason.NOT_AN_INTEGER),
            ("'123'", "123", Reason.NOT_AN_INTEGER),
            ("None", None, Reason.NOT_AN_INTEGER),
        ):
            with self.subTest(round=label):
                result = verify_beacon(value, SIG_123)
                self.assertIs(result.outcome, Outcome.MALFORMED)
                self.assertIs(result.reason, reason)
                self.assertEqual(result.established, (Step.CHAIN, Step.GROUP_KEY))
        self.assertEqual(parse_round(2**64 - 1), 2**64 - 1)

    def test_randomness_text_is_judged_before_any_cryptography(self):
        derived = sha256_hex(SIG_123)
        for value, reason in (
            (derived.upper(), Reason.NOT_LOWERCASE_HEX),
            (derived[:-2], Reason.WRONG_LENGTH),
            (int(derived, 16), Reason.NOT_A_STRING),
        ):
            with self.subTest(randomness=str(value)[:8]):
                result = verify_beacon(123, SIG_123, value)
                self.assertIs(result.outcome, Outcome.MALFORMED)
                self.assertIs(result.reason, reason)
                self.assertEqual(result.field, "randomness")
                self.assertNotIn(Step.SIGNATURE_POINT, result.established)

    def test_chain_hash_text(self):
        for value in (QUICKNET_CHAIN_HASH.upper(), QUICKNET_CHAIN_HASH[:-1], bytes.fromhex(QUICKNET_CHAIN_HASH)):
            with self.subTest(chain_hash=str(value)[:8]):
                result = verify_beacon(123, SIG_123, chain_hash=value)
                self.assertIs(result.outcome, Outcome.MALFORMED)
                self.assertEqual(result.field, "chain hash")
                self.assertEqual(result.established, ())

    def test_records(self):
        cases = (
            ([123, SIG_123], Reason.NOT_AN_OBJECT, "beacon"),
            ({"round": 123, "signature": SIG_123, "previous_signature": SIG_123}, Reason.UNKNOWN_MEMBER,
             "previous_signature"),
            ({"round": 123}, Reason.MISSING_MEMBER, "signature"),
            ({"signature": SIG_123}, Reason.MISSING_MEMBER, "round"),
        )
        for record, reason, field in cases:
            with self.subTest(reason=reason.value, field=field):
                result = verify_beacon_record(record)
                self.assertIs(result.outcome, Outcome.MALFORMED)
                self.assertIs(result.reason, reason)
                self.assertEqual(result.field, field)


class Unsupported(unittest.TestCase):
    """Another chain or scheme is UNSUPPORTED before anything scheme-specific is read."""

    def test_another_chain_is_unsupported_even_with_a_signature_this_scheme_would_refuse(self):
        result = verify_beacon(1, "zz", chain_hash=WALK["chain"]["hash"])
        self.assertIs(result.outcome, Outcome.UNSUPPORTED)
        self.assertIs(result.reason, Reason.UNSUPPORTED_CHAIN)
        self.assertEqual(result.established, ())

    def test_another_scheme_is_unsupported(self):
        result = verify_beacon(1, "a" * 192, scheme="pedersen-bls-chained")
        self.assertIs(result.reason, Reason.UNSUPPORTED_SCHEME)
        self.assertIs(result.outcome, Outcome.UNSUPPORTED)
        fastnet = VECTORS["drandVerify"]["fastnet"]
        chain = ChainInfo(
            public_key=bytes.fromhex(fastnet["publicKey"]), period=3, genesis_time=0,
            genesis_seed=bytes(32), beacon_id="fastnet", scheme="bls-unchained-on-g1",
        )
        result = verify_beacon_on_chain(chain, 1, fastnet["beacons"][0]["signature"])
        self.assertIs(result.reason, Reason.UNSUPPORTED_SCHEME)
        self.assertEqual(result.established, ())

    def test_naming_quicknet_explicitly_passes_the_gate(self):
        result = verify_beacon(0, SIG_123, chain_hash=QUICKNET_CHAIN_HASH, scheme="bls-unchained-g1-rfc9380")
        self.assertIs(result.reason, Reason.OUT_OF_RANGE)
        self.assertEqual(result.established, (Step.CHAIN, Step.GROUP_KEY))


class GroupKeyFaults(unittest.TestCase):
    """A caller-supplied key is judged with the chain, before any beacon is read."""

    def keyed(self, public_key):
        return verify_beacon_on_chain(ChainInfo(**dict(WALKTHROUGH.__dict__, public_key=public_key)), 38, SIG_123)

    def test_malformed_and_invalid_keys(self):
        r = rng(51)
        x = x_not_on_e2(r)
        no_point = bytearray(x[1].to_bytes(48, "big") + x[0].to_bytes(48, "big"))
        no_point[0] |= 0x80
        for key, reason in (
            (E.encode_g2(None), Reason.POINT_IS_IDENTITY),
            (E.encode_g2(random_point_on_e2(r)), Reason.POINT_NOT_IN_SUBGROUP),
            (bytes(no_point), Reason.POINT_NOT_ON_CURVE),
            (QUICKNET.public_key[:48], Reason.WRONG_LENGTH),
        ):
            with self.subTest(reason=reason.value):
                result = self.keyed(key)
                self.assertIs(result.outcome, Outcome.MALFORMED)
                self.assertIs(result.reason, reason)
                self.assertEqual(result.field, "group public key")
                self.assertEqual(result.established, (Step.CHAIN,))


class Taxonomy(unittest.TestCase):
    def test_every_reason_has_exactly_one_outcome_and_verified_has_none(self):
        self.assertEqual(set(REASON_OUTCOME), set(Reason))
        self.assertNotIn(Outcome.VERIFIED, set(REASON_OUTCOME.values()))
        for outcome in (Outcome.MALFORMED, Outcome.UNSUPPORTED, Outcome.INTEGRITY_FAILURE):
            self.assertTrue(any(o is outcome for o in REASON_OUTCOME.values()), outcome)
        self.assertEqual(len({o.value for o in Outcome}), 4)

    def test_the_point_reasons_are_malformed_and_never_integrity(self):
        for reason in Reason:
            if reason.value.startswith("point-"):
                self.assertIs(REASON_OUTCOME[reason], Outcome.MALFORMED, reason)

    def test_the_error_carries_its_outcome(self):
        error = QuicknetInputError(Reason.UNSUPPORTED_CHAIN, "chain hash", "x")
        self.assertIs(error.outcome, Outcome.UNSUPPORTED)

    def test_failures_serialise_with_their_reason(self):
        result = verify_beacon(0, SIG_123)
        data = json.loads(json.dumps(result.as_dict()))
        self.assertEqual((data["outcome"], data["reason"], data["field"]), ("malformed", "out-of-range", "round"))
        self.assertFalse(result.verified)


if __name__ == "__main__":
    unittest.main()
