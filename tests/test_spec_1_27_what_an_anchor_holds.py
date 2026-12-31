# -*- coding: utf-8 -*-
"""SPEC 1.27 — §13.32's cases, and what reading one RFC 3161 anchor may hold.

1. **Each case of §13.32**, made from an honest token by the change its row names.
2. **Every place a crowd of DER values can stand** is counted against one bound, the
   anchor's own (§10.3.10).
3. **What is kept follows what was read**: measured in bytes allocated, never in time.
"""

from __future__ import annotations

import base64
import json
import os
import re
import sys
import tracemalloc
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from tests.fixtures import (  # noqa: E402
    OID_TIME_STAMPING,
    SHA256_WITH_RSA,
    der,
    der_boolean,
    der_explicit,
    der_integer,
    der_null,
    der_octet_string,
    der_oid_dotted,
    der_sequence,
    der_set,
    ess_attribute,
    make_certificate,
    test_name,
    test_tsa,
)
from tests.test_spec_1_13_rfc3161 import (  # noqa: E402
    chain_json, classes, judge, messages, outcome, roots_of, row, token, tstinfo,
)
from tests.test_spec_1_25_precedence_and_cost import _between  # noqa: E402
from verifier import der as derlib, rfc3161, x509  # noqa: E402
from verifier.report import Kind, UsageError  # noqa: E402

CONFIRMED, CAPABILITY_2, CAPABILITY_5 = (
    (rfc3161.CONFIRMED, 0), (rfc3161.INCOMPLETE, 2), (rfc3161.INCOMPLETE, 5))
NULL, EMPTY = b"\x05\x00", b"\x30\x00"
CROWD = 70000


def own():
    tsa = test_tsa()
    return [tsa.tsa_der, tsa.root_der]


def distinct_oids(count):
    """``count`` different OBJECT IDENTIFIERs of six bytes."""
    return [der(0x06, bytes([0x2A, 0x81 + (i >> 14), 0x80 | (i >> 7 & 0x7F), i & 0x7F]))
            for i in range(count)]


def signed_by(cert, serial):
    return token(serial=serial, certificates=[cert, test_tsa().root_der], ess=[ess_attribute(cert)])


def signer(serial, *extensions, name=None, **knobs):
    """A token whose signer's certificate, issued by the test root, has ``extensions``."""
    tsa = test_tsa()
    return signed_by(make_certificate(tsa.root_key, tsa.root_name, tsa.tsa_key,
                                      name or test_name("Crafted TSA"), serial, False,
                                      extra=extensions, **knobs), serial)


def extension(dotted, value, critical=True):
    return der_sequence(der_oid_dotted(dotted), *([der_boolean(True)] if critical else []),
                        der_octet_string(value))


def with_key_usage(serial, bits):
    """As :func:`signer`, its three extensions written out and ``keyUsage`` this BIT STRING."""
    tsa = test_tsa()
    tbs = der_sequence(
        der_explicit(0, der_integer(2)), der_integer(serial), SHA256_WITH_RSA, tsa.root_name,
        der_sequence(der(0x17, b"000101000000Z"), der(0x18, b"20991231235959Z")),
        test_name("Crafted TSA"), tsa.tsa_key.spki(),
        der_explicit(3, der_sequence(
            extension("2.5.29.19", der_sequence()),
            extension("2.5.29.15", der(0x03, bits)),
            extension("2.5.29.37", der_sequence(der_oid_dotted(OID_TIME_STAMPING))))))
    return signed_by(der_sequence(tbs, SHA256_WITH_RSA,
                                  der(0x03, b"\x00" + tsa.root_key.sign_sha256(tbs))), serial)


def crowded(count=CROWD, **knobs):
    """An honest token and ``count`` NULLs after its certificates, which nothing signs."""
    return token(certificates=own() + [NULL * count], **knobs)


class TestSection1332(unittest.TestCase):
    def test_each_case_gets_its_rows_outcome(self):
        rows = {case: rest for case, *rest in re.findall(
            r"^\| \*\*(RV\d\d)\*\* \| .+? \| (.+?) \| (\w+) \| (\w+) \|$",
            _between("### 13.32 ", "**What these cases catch.**"), re.M)}
        chain = chain_json(b"".join(own()) + EMPTY * CROWD)
        cases = {
            "RV01": (judge(row(crowded())), 0, CAPABILITY_2),
            "RV02": (judge(row(token(), chain=chain)), 0, CAPABILITY_5),
            "RV03": (judge(row(crowded(signature=b"\x01" * 256))), 0, CAPABILITY_2),
            "RV04": (judge(row(crowded(9000))), 0, CONFIRMED),
            "RV05": (judge(row(crowded()), row(token())), 1, CONFIRMED),
            "RV06": (judge(row(with_key_usage(90, b"\x00" + b"\x80" + b"\xff" * 10000))), 0, CONFIRMED),
        }
        self.assertEqual(sorted(rows), sorted(cases))
        for case, (result, index, wanted) in cases.items():
            expected, _before, now = rows[case]
            with self.subTest(case=case):
                self.assertEqual(outcome(result, index), wanted, messages(result))
                self.assertEqual(now, wanted[0])
                self.assertTrue(expected.startswith(
                    "confirmed" if wanted == CONFIRMED else "capability, at check %d" % wanted[1]))

    def test_the_signature_RV03_alters_is_what_fails_without_the_crowd(self):
        self.assertEqual(outcome(judge(row(crowded(9, signature=b"\x01" * 256)))), (rfc3161.FAILED, 6))

    def test_what_is_said_is_a_limit_of_the_reader_and_accuses_nobody(self):
        for result in (judge(row(crowded())),
                       judge(row(token(), chain=chain_json(EMPTY * CROWD)))):
            self.assertEqual(classes(result), [Kind.CAPABILITY])
            said = messages(result, Kind.CAPABILITY)
            self.assertIn("more than 65536 DER values", said)
            self.assertIn("§10.3.10", said)
            self.assertIn("may be perfectly good", said)
            self.assertEqual(result.confirmed_external, 0)

    def test_a_row_not_marked_confirmed_is_reported_and_never_judged(self):
        result = judge(row(crowded(), state="pending", confirmed_at=None))
        self.assertEqual(outcome(result), (rfc3161.NOT_ASKED, 2))
        self.assertEqual(classes(result), [])
        self.assertIn("more than 65536 DER values", messages(result, Kind.NOTE))


class TestEveryPlaceACrowdCanStand(unittest.TestCase):
    """One bound, whatever the crowd is made of and however it is spread."""

    def test_in_the_token(self):
        good = ess_attribute(test_tsa().tsa_der)
        identifier = der_sequence(der_octet_string(b"\x00" * 32))
        many = der_sequence(der_oid_dotted("1.2.840.113549.1.9.16.2.47"),
                            der_set(der_sequence(der_sequence(*[identifier] * (CROWD // 2)))))
        unread = der_sequence(der_sequence(der_oid_dotted("1.2.3.4"), der_octet_string(b"")))
        for words, proof in (
            ("the values of a signed attribute nothing reads",
             token(ess=[good, der_sequence(der_oid_dotted("1.2.3.4"), der_set(NULL * CROWD))])),
            ("the signed attributes",
             token(ess=[good] + [der_sequence(o, der_set(NULL)) for o in distinct_oids(CROWD // 4)])),
            ("the ESS certificate identifiers", token(ess=[many])),
            ("the TSTInfo's extensions, none critical",
             token(tstinfo(tail=der(0xA1, unread[2:] * (CROWD // 3))))),
            ("the members of the ContentInfo", der_sequence(NULL * CROWD)),
        ):
            with self.subTest(words):
                self.assertEqual(outcome(judge(row(proof))), CAPABILITY_2)

    def test_in_the_certificates(self):
        rsa = der_sequence(der_oid_dotted("1.2.840.113549.1.1.1"), der_null())
        for words, proof in (
            ("a certificate's extensions",
             signer(91, *[der_sequence(o, der_octet_string(b"")) for o in distinct_oids(CROWD // 3)])),
            ("its purposes", signer(92, extension("2.5.29.37", der_sequence(
                *distinct_oids(CROWD))), eku=None)),
            ("its key's members", signer(93, spki=der_sequence(
                rsa, der(0x03, b"\x00" + der_sequence(NULL * CROWD))))),
            ("a certificate that is none", token(certificates=own() + [der_sequence(NULL * CROWD)])),
            ("small certificates, each of which reads",
             token(certificates=own() + [self.smallest(i) for i in range(CROWD // 10)])),
        ):
            with self.subTest(words):
                self.assertEqual(outcome(judge(row(proof))), CAPABILITY_5)

    @staticmethod
    def smallest(serial):
        algorithm = der_sequence(der(0x06, b"\x2a"))
        tbs = der_sequence(
            der(0x02, b"\x01" + serial.to_bytes(4, "big")), algorithm, EMPTY,
            der_sequence(der(0x17, b"000101000000Z"), der(0x17, b"400101000000Z")), EMPTY,
            der_sequence(algorithm, der(0x03, b"\x00")))
        return der_sequence(tbs, algorithm, der(0x03, b"\x00"))

    def test_the_smallest_certificate_is_one(self):
        """The control of the case above: it is a crowd of certificates, not of refusals."""
        reading = derlib.Reading()
        self.assertEqual(x509.parse_certificate(self.smallest(7), reading).serial, 0x0100000007)
        self.assertGreater(reading.limit - reading.left, 15)

    def test_spread_over_all_of_them_it_is_one_crowd(self):
        """No one place holds more than the bound; together they do."""
        part = CROWD // 3
        chain = chain_json(der_sequence(der_integer(1), NULL * part))
        proof = token(certificates=own() + [der_sequence(NULL * part), NULL * part])
        self.assertEqual(outcome(judge(row(proof, chain=chain))), CAPABILITY_5)
        self.assertEqual(outcome(judge(row(proof))), CONFIRMED)
        # The chain's elements count as they are split, however many are the same one.
        chain = chain_json(EMPTY * 40000)
        self.assertEqual(outcome(judge(row(crowded(30000), chain=chain))), CAPABILITY_5)
        self.assertEqual(outcome(judge(row(token(), chain=chain))), CONFIRMED)

    def test_a_name_too_long_to_show_is_not_shown_and_the_anchor_is_judged(self):
        """A name is compared as bytes (§10.3.6) and read only to be shown."""
        result = judge(row(signer(94, name=der_sequence(b"\x31\x00" * CROWD))))
        self.assertEqual(outcome(result), CONFIRMED)
        self.assertIn("(a name this program could not render)", messages(result))

    def test_a_trust_root_is_the_readers_and_spends_nothing_of_an_anchors(self):
        tsa = test_tsa()
        root = make_certificate(
            tsa.root_key, tsa.root_name, tsa.root_key, tsa.root_name, 95, True,
            extra=[der_sequence(o, der_octet_string(b"")) for o in distinct_oids(15000)])
        self.assertEqual(outcome(judge(row(crowded(30000)), roots=roots_of(root))), CONFIRMED)
        with self.assertRaises(UsageError) as caught:
            roots_of(der_sequence(NULL * CROWD))
        self.assertIn("trust root 1", caught.exception.message)


class TestTheBoundIsExact(unittest.TestCase):
    @staticmethod
    def dev_chain():
        folder = os.path.join(ROOT, "fixtures", "dev-chain")
        for name in sorted(os.listdir(folder)):
            if "anchor" in name:
                with open(os.path.join(folder, name), "rb") as handle:
                    for anchor in json.loads(handle.read().decode("utf-8"))["anchors"]:
                        if anchor["kind"] == "rfc3161":
                            yield anchor

    @staticmethod
    def confirm(anchor, limit):
        chain = anchor["certificateChain"]
        readings = []

        def reading():
            readings.append(derlib.Reading(limit))
            return readings[-1]

        with mock.patch.object(rfc3161, "Reading", reading):
            result = rfc3161.confirm(
                proof_b64=anchor["proof"], attested_hash=anchor["attestedHash"],
                target_hash=anchor["attestedHash"], recomputed=True,
                confirmed_at=anchor["confirmedAt"], published_at_ms=0,
                chain_der=base64.b64decode(chain["der"]) if chain else None,
                roots=rfc3161.TrustRoots(), where="dev chain")
        (one,) = readings
        return result, one.limit - one.left

    def test_a_real_authoritys_token_is_165_values(self):
        """What §10.3.10 and the report say of FreeTSA's, and the bound to the value."""
        tokens = list(self.dev_chain())
        self.assertEqual(len(tokens), 2)
        for anchor in tokens:
            result, used = self.confirm(anchor, derlib.MAX_VALUES)
            self.assertEqual((result.outcome, used), (rfc3161.UNTRUSTED, 165))
            self.assertEqual(self.confirm(anchor, 165)[0].outcome, rfc3161.UNTRUSTED)
            self.assertEqual(self.confirm(anchor, 164)[0].outcome, rfc3161.INCOMPLETE)

    def test_the_document_and_the_report_state_the_bound(self):
        from verifier.report import IMPLEMENTATION_LIMITS

        self.assertEqual(derlib.MAX_VALUES, 65536)
        self.assertIn("reads 65,536 values", _between("#### 10.3.10 ", "### 10.4 "))
        self.assertIn("at most 65,536 DER values", IMPLEMENTATION_LIMITS[0])

    def test_reading_past_it_is_no_statement_about_the_bytes(self):
        """Not a DerError: whatever reports malformed DER must not catch it."""
        self.assertFalse(issubclass(derlib.TooManyValues, (derlib.DerError, ValueError)))
        self.assertEqual(len(derlib.der_sequence(NULL * derlib.MAX_VALUES)), derlib.MAX_VALUES)
        with self.assertRaises(derlib.TooManyValues):
            derlib.der_sequence(NULL * (derlib.MAX_VALUES + 1))


class TestWhatIsKeptFollowsWhatWasRead(unittest.TestCase):
    """This is about memory. Each token below is about a megabyte; at 1.26 reading it took
    from 40 to 900 times that."""

    SIZE = 1000000

    def held(self, proof, **knobs):
        one = row(proof, **knobs)
        tracemalloc.start()
        try:
            result = judge(one)
            return result, tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()

    def test_whatever_it_is_made_of(self):
        size = self.SIZE
        policy = der_oid_dotted("1.3.6.1.4.1.99999.1")
        self.assertEqual(tstinfo().count(policy), 1)
        long_policy = der(0x06, b"\x2a" + b"\x01" * size)
        members = b"".join(v.encoded for v in derlib.read_exactly_one(tstinfo()).children())
        for words, proof, wanted in (
            ("NULLs", crowded(size // 2), CAPABILITY_2),
            ("a keyUsage of eight million bits",
             with_key_usage(96, b"\x00" + b"\xff" * size), CONFIRMED),
            ("a policy of a million arcs",
             token(der_sequence(members.replace(policy, long_policy))), CONFIRMED),
            ("one value of a megabyte",
             token(certificates=own() + [der_octet_string(b"\x00" * size)]), CONFIRMED),
        ):
            with self.subTest(words):
                result, peak = self.held(proof)
                self.assertEqual(outcome(result), wanted, messages(result))
                # Some copies of it, and 65,536 values of a hundred and fifty bytes or so: 9 to
                # 18 MB where it was written. The least of these took 35 at 1.26.
                self.assertLess(peak, 25 * size)

    def test_a_key_usage_is_read_as_far_as_it_has_names(self):
        proof = with_key_usage(97, b"\x00" + b"\xff" * 1000)
        signer_cert = x509.parse_certificate(rfc3161.parse_token(proof).certificates[0])
        self.assertEqual(signer_cert.key_usage, frozenset(range(9)))
        # And one that asserts only bits with no name certifies nothing.
        self.assertEqual(outcome(judge(row(with_key_usage(98, b"\x00\x00\x00" + b"\xff" * 9)))),
                         (rfc3161.FAILED, 9))

    def test_a_long_object_identifier_is_one_text_and_held_to_the_same_rules(self):
        limit = derlib.MAX_DOTTED_OID_OCTETS
        at, past = b"\x2a" + b"\x01" * (limit - 1), b"\x2a" + b"\x01" * limit
        self.assertEqual(derlib.decode_oid(at), "1.2" + ".1" * (limit - 1))
        self.assertEqual(derlib.decode_oid(past), "0x" + past.hex())
        for wrong in (past + b"\x80\x01", past + b"\x81"):  # a padded arc, and one that never ends
            with self.assertRaises(derlib.DerError):
                derlib.decode_oid(wrong)


if __name__ == "__main__":
    unittest.main()
