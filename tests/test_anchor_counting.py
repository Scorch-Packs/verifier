"""SPEC §10.2 and §10.3 — what may be counted as an outside confirmation, and
what must be said when it may not.

Every test here pins a defect an independent review found in the previous
version. All four are the same shape: the program was taking the publisher's
word, or saying nothing, where the specification requires it to check or to
speak.
"""

import copy
import unittest

from verifier.anchors import parse_bundle, verify_bundle
from verifier.report import Kind
from verifier import rfc3161
from tests.fixtures import OTS_MAGIC, anchor_bundle, build_chain, ots_pending, test_tsa


def _root():
    """The test authority's root, handed over as a reader hands over theirs."""
    return rfc3161.trust_roots_from_der([test_tsa().root_der], "the test suite")


def _findings(result, kind):
    return [f for f in result.findings if f.kind is kind]


def _text(result):
    return " ".join(f.message for f in result.findings)


class TestWhatCountsAsExternalConfirmation(unittest.TestCase):
    def setUp(self):
        entries, _ = build_chain(1)
        self.entry = entries[0]
        self.bundle_json = anchor_bundle(self.entry)

    def _with_anchor(self, **overrides):
        document = copy.deepcopy(self.bundle_json)
        anchor = copy.deepcopy(document["anchors"][0])
        anchor.update(overrides)
        document["anchors"] = [anchor]
        return verify_bundle(parse_bundle(document), self.entry.entry_hash)

    def test_a_public_archive_row_is_NEVER_an_external_confirmation(self):
        """§10.2: 'public_archive ... MUST NEVER be counted as an external
        confirmation.' It is Scorch's own copy and corroborates nothing.

        The previous version counted `state == "confirmed"` and nothing else, so
        it reported the publisher's own archive as an outside party.
        """
        result = self._with_anchor(kind="public_archive", state="confirmed", proof=None)
        self.assertEqual(result.confirmed_external, 0)
        self.assertEqual(result.self_archived, 1)
        self.assertIn("forbids counting it as an external confirmation", _text(result))

    def test_confirmed_with_an_unreadable_token_is_NOT_counted(self):
        """§10.2: 'MUST NOT count `confirmed` on the strength of `state` alone,
        which is a publisher-written string.'"""
        result = self._with_anchor(kind="rfc3161", state="confirmed", proof="AAAA")
        self.assertEqual(result.confirmed_external, 0)
        self.assertEqual(result.claimed_but_unchecked, 1)
        self.assertIn("establishes nothing on", _text(result))

    def test_confirmed_with_no_proof_at_all_is_NOT_counted(self):
        result = self._with_anchor(kind="opentimestamps", state="confirmed", proof=None)
        self.assertEqual(result.confirmed_external, 0)

    def test_a_good_confirmed_anchor_IS_counted(self):
        """The control. Without it the three tests above would pass against a
        program that counted nothing at all.

        SPEC 10.3.6: it is counted only under a trust root the READER supplied —
        until 10.3.1 it was counted with none, and so was a token nobody signed.
        """
        result = verify_bundle(
            parse_bundle(self.bundle_json), self.entry.entry_hash, trust=_root()
        )
        self.assertGreaterEqual(result.confirmed_external, 1)
        self.assertEqual(result.confirmed_by_kind["rfc3161"], 1)
        self.assertEqual(result.claimed_but_unchecked, 0)

    def test_the_same_anchor_with_no_root_is_NOT_counted_and_is_not_a_failure(self):
        """10.3.6: with no root supplied, no rfc3161 anchor is counted — and the
        token, which is everything the format asks of one, is accused of
        nothing."""
        result = verify_bundle(parse_bundle(self.bundle_json), self.entry.entry_hash)
        self.assertEqual(result.confirmed_external, 0)
        self.assertEqual(result.claimed_but_unchecked, 1)
        self.assertEqual(
            [o.outcome for o in result.rfc3161], [rfc3161.UNTRUSTED]
        )
        self.assertEqual(_findings(result, Kind.INTEGRITY), [])
        self.assertEqual(_findings(result, Kind.CAPABILITY), [])
        self.assertIn("no trust root was supplied", _text(result).lower())
        self.assertNotIn("invalid", _text(result).lower())

    def test_pending_is_not_counted_and_is_not_a_failure(self):
        result = self._with_anchor(state="pending")
        self.assertEqual(result.confirmed_external, 0)
        self.assertEqual(_findings(result, Kind.INTEGRITY), [])


class TestThingsThatMustBeSaidOutLoud(unittest.TestCase):
    def setUp(self):
        entries, _ = build_chain(1)
        self.entry = entries[0]
        self.bundle_json = anchor_bundle(self.entry)

    def test_a_null_revocation_is_reported_as_NOT_CAPTURED(self):
        """§10.3: 'A verifier MUST report a null `revocation` as "no revocation
        answer was captured" — never as "the certificate was not revoked".'

        Nothing was printed at all before, which is the commonest real case:
        both dev-chain rfc3161 rows carry `revocation: null`.
        """
        document = copy.deepcopy(self.bundle_json)
        for anchor in document["anchors"]:
            if anchor["kind"] == "rfc3161":
                anchor["revocation"] = None
        result = verify_bundle(parse_bundle(document), self.entry.entry_hash)
        text = _text(result)
        self.assertIn("no revocation answer was captured", text)
        self.assertNotIn("was not revoked.", text)

    def test_without_a_recomputed_hash_the_note_does_not_claim_one(self):
        """§10.2: 'attestedHash proves nothing against entry.entryHash beside
        it. Both are publisher-written.'

        With no entries document (§9.1) no hash is recomputed, and a note claiming
        'the recomputed entry hash' was simply false there.
        """
        result = verify_bundle(parse_bundle(self.bundle_json), None)
        text = _text(result)
        self.assertIn("THE BUNDLE DECLARES", text)
        self.assertIn("two numbers the publisher wrote", text)
        self.assertNotIn("the entry hash this verifier recomputed", text)

    def test_with_a_recomputed_hash_it_does_claim_one(self):
        """The control for the test above."""
        result = verify_bundle(parse_bundle(self.bundle_json), self.entry.entry_hash)
        self.assertIn("the entry hash this verifier recomputed", _text(result))


class TestGenTime(unittest.TestCase):
    """§10.3 step 4, which 1.1 added and this program did not implement — since
    10.3.5, check 11, which allows a token with no accuracy the one second RFC
    3161 lets a genTime be coarse. The fixture's token states no accuracy and is
    stamped one second after its entry."""

    def setUp(self):
        entries, _ = build_chain(1)
        self.entry = entries[0]
        self.bundle_json = anchor_bundle(self.entry)

    def test_a_genTime_before_publishedAt_is_an_integrity_finding(self):
        far_future = self.entry.published_at + 10 ** 12
        result = verify_bundle(
            parse_bundle(self.bundle_json),
            self.entry.entry_hash,
            published_at_ms=far_future,
        )
        integrity = _findings(result, Kind.INTEGRITY)
        self.assertTrue(integrity, "a token stamped before its entry must be reported")
        self.assertIn("BEFORE the entry's own publishedAt", " ".join(f.message for f in integrity))

    def test_a_genTime_after_publishedAt_is_fine(self):
        result = verify_bundle(
            parse_bundle(self.bundle_json), self.entry.entry_hash, published_at_ms=0
        )
        self.assertEqual(_findings(result, Kind.INTEGRITY), [])

    def test_without_publishedAt_the_step_is_reported_as_not_run(self):
        """Not silently skipped. A MUST that quietly does nothing is the shape
        this whole repository exists to catch."""
        result = verify_bundle(parse_bundle(self.bundle_json), self.entry.entry_hash)
        self.assertIn("could not be compared", _text(result))

class TestNotFoundShapes(unittest.TestCase):
    """SPEC §8.1 renamed the key to `entrySeq` in 1.1. Both shapes must read."""

    def test_the_spec_shape_renders_its_seq(self):
        from verifier.proof import parse_proof, verify_proof
        document = parse_proof(
            {"found": False, "proofFormatVersion": 1, "entrySeq": 7, "reason": "revoked"}
        )
        self.assertEqual(document.not_found_entry, 7)
        self.assertIn("not in entry 7", _text(verify_proof(document)))

    def test_the_legacy_shape_still_reads_and_is_NOTED(self):
        from verifier.proof import parse_proof, verify_proof
        document = parse_proof({"found": False, "entry": 3, "reason": "fused"})
        self.assertEqual(document.not_found_entry, 3)
        text = _text(verify_proof(document))
        self.assertIn("not in entry 3", text)
        self.assertIn("pre-1.1 shape", text)
        self.assertIn("not a fault in the record", text)

class TestTwoGuardsThatHadNoTest(unittest.TestCase):
    """Both were found alive by mutation, in two separate runs, and both are
    load-bearing. A guard nobody has broken on purpose is a guard nobody has
    tested."""

    def setUp(self):
        entries, _ = build_chain(1)
        self.entry = entries[0]
        self.bundle_json = anchor_bundle(self.entry)

    def test_a_keccak256_ots_proof_is_refused(self):
        """SPEC §10.4: the file-hash op byte MUST be 0x08.

        `0x67` (keccak256) also yields 32 bytes, so a proof whose op byte is
        `0x67` and whose digest happens to equal `attestedHash` is an
        attestation to a different function's output. The existing test used
        `0x99`, which is refused earlier as an UNKNOWN op — so the op-byte check
        itself was never reached.
        """
        import base64

        # A WELL-FORMED proof with ONLY the op byte changed. My first attempt
        # hand-built the header and stopped there, so the reader refused it for
        # running off the end and never reached the op-byte check — a test
        # written to exercise a guard, which did not exercise it.
        document = copy.deepcopy(self.bundle_json)
        digest = bytes.fromhex(self.entry.entry_hash)
        proof = bytearray(ots_pending(digest))
        proof[len(OTS_MAGIC) + 1] = 0x67          # sha256 -> keccak256
        keccak = bytes(proof)
        for anchor in document["anchors"]:
            if anchor["kind"] == "opentimestamps":
                anchor["proof"] = base64.b64encode(keccak).decode("ascii")
        result = verify_bundle(parse_bundle(document), self.entry.entry_hash)
        text = _text(result)
        self.assertTrue(
            _findings(result, Kind.INTEGRITY),
            "a keccak256 proof must not pass as a SHA-256 attestation: %s" % text,
        )
        self.assertIn("keccak256", text)
        # Deliberately NOT asserting confirmed_external == 0: the bundle also
        # carries a perfectly good rfc3161 anchor, and asserting a whole-bundle
        # total here would pass or fail for reasons that have nothing to do with
        # the op byte. This test is about one guard.

    def test_a_bundle_whose_entryHash_is_not_the_recomputed_one_is_integrity(self):
        """C7's core comparison. §10.2: `attestedHash` proves nothing against
        `entry.entryHash` beside it — both are publisher-written — so the
        comparison that matters is against a hash recomputed from §6.3."""
        result = verify_bundle(parse_bundle(self.bundle_json), "11" * 32)
        integrity = _findings(result, Kind.INTEGRITY)
        self.assertTrue(integrity, "a bundle naming a different entry hash must be reported")
        self.assertIn("but that entry hashes to", " ".join(f.message for f in integrity))

if __name__ == "__main__":
    unittest.main()
