"""SPEC §10 — the anchor bundle, the RFC 3161 token, the .ots proof.

The DER and OpenTimestamps writers used here live in ``fixtures`` and were
written from the byte layouts in §10.3, §10.4 and RFC 5652/3161 rather than from
the readers they exercise, so a passing round trip is two transcriptions
agreeing rather than one talking to itself.

The OID vectors are hand-derived: ``1.2.840.113549.1.7.2`` encodes as
``2a 86 48 86 f7 0d 01 07 02`` (40*1+2 = 0x2a, then base-128 arcs), and
``2.16.840.1.101.3.4.2.1`` as ``60 86 48 01 65 03 04 02 01``.
"""

import base64
import copy
import unittest

from fixtures import (
    OTS_MAGIC,
    anchor_bundle,
    build_chain,
    ots_pending,
    test_tsa,
    timestamp_token,
    tstinfo_der,
    varbytes,
    varuint,
)
from verifier import rfc3161
from verifier.anchors import (
    BundleError,
    DerError,
    OtsError,
    decode_oid,
    parse_bundle,
    parse_ots,
    read_der,
    verify_bundle,
)
from verifier.report import CapabilityError, Kind


class TestDerReader(unittest.TestCase):
    def test_reads_a_short_form_sequence(self):
        value, offset = read_der(bytes.fromhex("3003020101"))
        self.assertTrue(value.constructed)
        self.assertEqual(value.tag_number, 0x10)
        self.assertEqual(offset, 5)
        children = value.children()
        self.assertEqual(len(children), 1)
        self.assertEqual(children[0].content, b"\x01")

    def test_reads_a_long_form_length(self):
        body = b"\x00" * 200
        encoded = bytes.fromhex("0481c8") + body
        value, _ = read_der(encoded)
        self.assertEqual(len(value.content), 200)

    def test_refuses_an_indefinite_length(self):
        with self.assertRaises(DerError):
            read_der(bytes.fromhex("3080020101 0000".replace(" ", "")))

    def test_refuses_a_length_that_overruns(self):
        with self.assertRaises(DerError):
            read_der(bytes.fromhex("3005020101"))

    def test_decodes_object_identifiers(self):
        self.assertEqual(decode_oid(bytes.fromhex("2a864886f70d010702")), "1.2.840.113549.1.7.2")
        self.assertEqual(decode_oid(bytes.fromhex("608648016503040201")), "2.16.840.1.101.3.4.2.1")
        self.assertEqual(decode_oid(bytes.fromhex("2a03")), "1.2.3")

    def test_refuses_an_oid_that_ends_mid_arc(self):
        with self.assertRaises(DerError):
            decode_oid(bytes.fromhex("2a86"))


class TestTstInfo(unittest.TestCase):
    DIGEST = bytes.fromhex("ab" * 32)

    def test_extracts_the_message_imprint_from_a_token(self):
        info = rfc3161.parse_token(timestamp_token(self.DIGEST)).tstinfo
        self.assertEqual(info.hash_algorithm.oid, "2.16.840.1.101.3.4.2.1")
        self.assertEqual(info.hashed_message.hex(), self.DIGEST.hex())

    def test_a_bare_tstinfo_is_refused_as_not_a_token(self):
        """SPEC 10.3.2: a bare TSTInfo carries no signature, so nothing in it is an
        authority's statement. 1.12's reader took one, noted that it was
        unsigned, and the anchor was counted."""
        with self.assertRaises(rfc3161.Problem) as caught:
            rfc3161.parse_token(tstinfo_der(self.DIGEST))
        self.assertIs(caught.exception.kind, Kind.INTEGRITY)
        self.assertEqual(caught.exception.check, 2)
        self.assertIn("not an RFC 3161 TimeStampToken", caught.exception.message)

    def test_refuses_bytes_that_are_not_der(self):
        with self.assertRaises(rfc3161.Problem) as caught:
            rfc3161.parse_token(b"clearly not der")
        self.assertIs(caught.exception.kind, Kind.INTEGRITY)


class TestOpenTimestamps(unittest.TestCase):
    DIGEST = bytes.fromhex("cd" * 32)

    def test_varuint_round_trip(self):
        self.assertEqual(varuint(0), b"\x00")
        self.assertEqual(varuint(127), b"\x7f")
        self.assertEqual(varuint(128), b"\x80\x01")

    def test_magic_is_thirty_one_bytes(self):
        self.assertEqual(len(OTS_MAGIC), 31)

    def test_reads_the_declared_digest_and_the_attestation(self):
        proof = parse_ots(ots_pending(self.DIGEST))
        self.assertEqual(proof.digest_hex, self.DIGEST.hex())
        self.assertEqual(proof.hash_op, "sha256")
        self.assertEqual(len(proof.attestations), 1)
        self.assertEqual(proof.attestations[0].name, "pending")
        self.assertIn("calendar.test", proof.attestations[0].detail)

    def test_refuses_a_file_without_the_magic(self):
        with self.assertRaises(OtsError):
            parse_ots(b"\x00not an ots file at all, but long enough to read")

    def test_an_unknown_file_hash_op_is_capability_not_integrity(self):
        """§10.4 is one rule with two halves and this half was inverted.

        An op byte outside the table has an unknowable digest width, so nothing
        after it can be read — but that is a statement about this READER, and it
        was raising ``OtsError``, which ``_check_ots`` reports as INTEGRITY. A
        file this program cannot parse is not a file that lies.

        A KNOWN but wrong op is a different matter and stays an integrity
        finding at the call site: §10.4 warns that 0x67 (keccak256) also yields
        32 bytes, so a proof stamping one is an attestation to another
        function's output. The test below pins that direction.
        """
        broken = bytearray(ots_pending(self.DIGEST))
        broken[len(OTS_MAGIC) + 1] = 0x99
        with self.assertRaises(CapabilityError) as caught:
            parse_ots(bytes(broken))
        # Pinned in both directions: OtsError is what `_check_ots` turns into an
        # INTEGRITY finding, so a CapabilityError that ALSO inherited from it
        # would still reach the wrong heading.
        self.assertNotIsInstance(caught.exception, OtsError)

    def test_a_known_but_wrong_file_hash_op_is_read_and_reported_as_such(self):
        keccak = bytearray(ots_pending(self.DIGEST))
        keccak[len(OTS_MAGIC) + 1] = 0x67
        parsed = parse_ots(bytes(keccak))
        self.assertEqual(parsed.hash_op, "keccak256")

    def test_an_unimplemented_major_version_is_a_capability_failure(self):
        broken = OTS_MAGIC + varuint(2) + b"\x08" + self.DIGEST
        with self.assertRaises(CapabilityError):
            parse_ots(broken)

    def test_reads_a_forked_timestamp(self):
        attestation = b"\x00" + bytes.fromhex("0588960d73d71901") + varbytes(varuint(800000))
        pending = (
            b"\x00" + bytes.fromhex("83dfe30d2ef90c8e") + varbytes(varbytes(b"https://x.test"))
        )
        timestamp = b"\xff" + b"\x08" + pending + b"\x08" + attestation
        proof = parse_ots(OTS_MAGIC + varuint(1) + b"\x08" + self.DIGEST + timestamp)
        names = sorted(a.name for a in proof.attestations)
        self.assertEqual(names, ["bitcoin", "pending"])
        self.assertIn("800000", [a.detail for a in proof.attestations][1])


class TestBundle(unittest.TestCase):
    def setUp(self):
        self.entries, _ = build_chain(1)
        self.entry = self.entries[0]
        self.bundle_json = anchor_bundle(self.entry)

    def test_a_good_bundle_checks_out(self):
        bundle = parse_bundle(self.bundle_json)
        roots = rfc3161.trust_roots_from_der([test_tsa().root_der], "the test suite")
        result = verify_bundle(bundle, self.entry.entry_hash, trust=roots)
        self.assertFalse(
            [f for f in result.findings if f.kind is Kind.INTEGRITY],
            [f.message for f in result.findings],
        )
        self.assertEqual(result.checked, 2)
        # The RFC 3161 anchor is confirmed — under the root the reader supplied
        # (SPEC 10.3.6); the .ots anchor is pending and MUST NOT count as an
        # external confirmation.
        self.assertEqual(result.confirmed_external, 1)
        # And with no root, the same bundle counts nothing and accuses nothing.
        bare = verify_bundle(parse_bundle(self.bundle_json), self.entry.entry_hash)
        self.assertEqual(bare.confirmed_external, 0)
        self.assertFalse([f for f in bare.findings if f.kind is Kind.INTEGRITY])

    def test_a_wrong_attested_hash_is_an_integrity_failure(self):
        broken = copy.deepcopy(self.bundle_json)
        broken["anchors"][0]["attestedHash"] = "00" * 32
        result = verify_bundle(parse_bundle(broken), self.entry.entry_hash)
        self.assertTrue([f for f in result.findings if f.kind is Kind.INTEGRITY])

    def test_the_comparison_is_against_a_recomputed_hash(self):
        # The bundle agreeing with itself proves nothing; §10.3 step 3 compares
        # against the entry hash the verifier recomputed from the preimage.
        broken = copy.deepcopy(self.bundle_json)
        result = verify_bundle(parse_bundle(broken), "11" * 32)
        self.assertTrue([f for f in result.findings if f.kind is Kind.INTEGRITY])

    def test_an_internally_consistent_bundle_over_the_wrong_entry_fails_per_anchor(self):
        # Every number inside this bundle agrees with every other one. What they
        # agree on is not the entry. A verifier that compared each anchor against
        # the bundle's own entryHash would pass it, so the assertion below is on
        # the ANCHOR-level finding rather than on the bundle-level one.
        result = verify_bundle(parse_bundle(self.bundle_json), "11" * 32)
        anchor_findings = [
            f
            for f in result.findings
            if "rfc3161" in f.where or "opentimestamps" in f.where
        ]
        self.assertTrue(
            any("is not the entry hash" in f.message for f in anchor_findings),
            [f.render() for f in result.findings],
        )
        self.assertEqual(
            len([f for f in anchor_findings if f.kind is Kind.INTEGRITY]), 2
        )

    def test_a_token_over_the_wrong_digest_is_caught(self):
        broken = copy.deepcopy(self.bundle_json)
        broken["anchors"][0]["proof"] = base64.b64encode(
            timestamp_token(bytes.fromhex("99" * 32))
        ).decode("ascii")
        result = verify_bundle(parse_bundle(broken), self.entry.entry_hash)
        self.assertTrue(
            any("timestamps" in f.message for f in result.findings),
            [f.message for f in result.findings],
        )

    def test_a_non_sha256_imprint_is_caught(self):
        broken = copy.deepcopy(self.bundle_json)
        broken["anchors"][0]["proof"] = base64.b64encode(
            timestamp_token(bytes.fromhex("ab" * 20), hash_oid_hex="2b0e03021a")  # sha1
        ).decode("ascii")
        result = verify_bundle(parse_bundle(broken), self.entry.entry_hash)
        self.assertTrue(any("id-sha256" in f.message for f in result.findings))

    def test_a_missing_chain_on_an_opentimestamps_anchor_is_not_a_defect(self):
        # §10.2 says so in terms.
        result = verify_bundle(parse_bundle(self.bundle_json), self.entry.entry_hash)
        ots_findings = [f for f in result.findings if "opentimestamps" in f.where]
        self.assertTrue(ots_findings)
        self.assertFalse([f for f in ots_findings if f.kind is Kind.INTEGRITY])
        self.assertFalse([f for f in ots_findings if "certificate" in f.message.lower()])

    def test_a_wrong_certificate_chain_digest_is_caught(self):
        broken = copy.deepcopy(self.bundle_json)
        broken["anchors"][0]["certificateChain"]["sha256"] = "00" * 32
        result = verify_bundle(parse_bundle(broken), self.entry.entry_hash)
        self.assertTrue(any("certificateChain.sha256" in f.message for f in result.findings))

    def test_a_note_on_a_good_revocation_status_is_expected(self):
        result = verify_bundle(parse_bundle(self.bundle_json), self.entry.entry_hash)
        self.assertTrue(any("revocation answer" in f.message for f in result.findings))
        self.assertFalse(
            [f for f in result.findings if f.kind is Kind.INTEGRITY]
        )

    def test_a_failed_anchor_is_served_and_not_counted(self):
        broken = copy.deepcopy(self.bundle_json)
        broken["anchors"][0]["state"] = "failed"
        result = verify_bundle(parse_bundle(broken), self.entry.entry_hash)
        self.assertEqual(result.confirmed_external, 0)
        self.assertTrue(any("'failed'" in f.message for f in result.findings))

    def test_an_empty_anchor_list_is_an_answer(self):
        empty = {
            "bundleFormatVersion": 1,
            "entry": {"seq": self.entry.seq, "entryHash": self.entry.entry_hash},
            "anchors": [],
        }
        result = verify_bundle(parse_bundle(empty), self.entry.entry_hash)
        self.assertFalse([f for f in result.findings if f.kind is Kind.INTEGRITY])
        self.assertTrue(any("nobody has recorded" in f.message for f in result.findings))

    def test_an_unimplemented_bundle_version_is_a_capability_failure(self):
        with self.assertRaises(CapabilityError):
            parse_bundle(dict(self.bundle_json, bundleFormatVersion=2))

    def test_an_unknown_kind_or_state_is_refused(self):
        broken = copy.deepcopy(self.bundle_json)
        broken["anchors"][0]["kind"] = "notary_public"
        with self.assertRaises(BundleError):
            parse_bundle(broken)
        broken = copy.deepcopy(self.bundle_json)
        broken["anchors"][0]["state"] = "probably_fine"
        with self.assertRaises(BundleError):
            parse_bundle(broken)


if __name__ == "__main__":
    unittest.main()
