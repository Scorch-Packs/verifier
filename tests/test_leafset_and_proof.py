"""SPEC §7 and §8 — the leaf-set document and the inclusion-proof document.

The theme of both files is §7.3's warning: a document checked against itself has
not been checked. Several tests below exist only to prove that this verifier
refuses to call an unbound document verified.
"""

import copy
import json
import unittest

from fixtures import (
    build_chain,
    leaf_json,
    leaf_set_document,
    proof_document,
)
from verifier.canonical_json import scj_bytes
from verifier.hashes import sha256_hex
from verifier.leafset import LeafSetError, parse_leaf_set, verify_leaf_set
from verifier.proof import ProofError, parse_proof, verify_proof
from verifier.report import CapabilityError, Kind


def raw(document) -> bytes:
    return scj_bytes(document)


class TestLeafSetParsing(unittest.TestCase):
    def setUp(self):
        self.entries, self.leaf_sets = build_chain(2)
        self.entry = self.entries[1]
        self.document = leaf_set_document(self.entry, self.leaf_sets[self.entry.seq])

    def test_a_good_document_parses(self):
        parsed = parse_leaf_set(raw(self.document))
        self.assertEqual(parsed.seq, self.entry.seq)
        self.assertEqual(parsed.leaf_count, len(parsed.leaves))
        self.assertEqual(parsed.digest_hex, sha256_hex(raw(self.document)))

    def test_every_field_is_required(self):
        for field in list(self.document):
            broken = dict(self.document)
            del broken[field]
            with self.assertRaises((LeafSetError, CapabilityError)) as caught:
                parse_leaf_set(raw(broken))
            self.assertIn(field, str(caught.exception))

    def test_leaf_count_must_equal_the_array_it_carries(self):
        # §7.2 - the cheapest possible tamper.
        broken = dict(self.document, leafCount=len(self.document["leaves"]) + 1)
        with self.assertRaises(LeafSetError):
            parse_leaf_set(raw(broken))

    def test_a_missing_serial_is_not_read_as_zero(self):
        broken = copy.deepcopy(self.document)
        del broken["leaves"][0]["serialNo"]
        with self.assertRaises(LeafSetError):
            parse_leaf_set(raw(broken))

    def test_a_string_issued_at_is_not_read_as_a_date(self):
        broken = copy.deepcopy(self.document)
        broken["leaves"][0]["issuedAt"] = "2026-08-21T00:00:00Z"
        with self.assertRaises(LeafSetError):
            parse_leaf_set(raw(broken))

    def test_an_unimplemented_envelope_version_is_a_capability_failure(self):
        broken = dict(self.document, leafSetFormatVersion=2)
        with self.assertRaises(CapabilityError):
            parse_leaf_set(raw(broken))

    def test_an_unimplemented_leaf_encoder_is_a_capability_failure(self):
        # 2 is IMPLEMENTED now (SPEC 1.2), so the unimplemented case has to move
        # past it. A test pinned to a version number that later ships is a test
        # that stops testing its rule without failing.
        broken = dict(self.document, leafFormatVersion=99)
        with self.assertRaises(CapabilityError):
            parse_leaf_set(raw(broken))

    def test_an_unimplemented_leaf_set_envelope_is_a_capability_failure(self):
        # §0.3 keeps leafSetFormatVersion and leafFormatVersion independent, so
        # they get independent gates and independent tests.
        broken = dict(self.document, leafSetFormatVersion=2)
        with self.assertRaises(CapabilityError):
            parse_leaf_set(raw(broken))

    def test_a_json_array_is_not_a_leaf_set(self):
        with self.assertRaises(LeafSetError):
            parse_leaf_set(b"[]")

    def test_non_canonical_bytes_are_readable_and_only_noted(self):
        # §1 - a verifier MUST NOT require SCJ-canonical bytes in order to read
        # a document.
        loose = json.dumps(self.document, indent=2).encode("utf-8")
        parsed = parse_leaf_set(loose)
        self.assertEqual(parsed.seq, self.entry.seq)
        self.assertTrue(any("not SCJ-canonical" in note for note in parsed.notes))


class TestLeafSetVerification(unittest.TestCase):
    def setUp(self):
        self.entries, self.leaf_sets = build_chain(2)
        self.entry = self.entries[1]
        self.document = leaf_set_document(self.entry, self.leaf_sets[self.entry.seq])

    def test_a_bound_document_verifies(self):
        parsed = parse_leaf_set(raw(self.document))
        result = verify_leaf_set(parsed, self.entry)
        self.assertTrue(result.internally_consistent)
        self.assertTrue(result.bound_to_chain)
        self.assertFalse([f for f in result.findings if f.kind is Kind.INTEGRITY])

    def test_without_a_chain_entry_nothing_is_established(self):
        # §7.3 - regenerate a document with one leaf removed and a recomputed
        # root, and the internal check still passes. So an unbound document is
        # reported as an availability gap, never as a pass.
        parsed = parse_leaf_set(raw(self.document))
        result = verify_leaf_set(parsed, None)
        self.assertFalse(result.bound_to_chain)
        self.assertTrue([f for f in result.findings if f.kind is Kind.AVAILABILITY])

    def test_a_regenerated_document_is_internally_consistent_and_unbound(self):
        leaves = self.leaf_sets[self.entry.seq][:-1]
        from verifier.leaf import encode_leaf
        from verifier.merkle import leaf_hash, merkle_root

        forged = dict(
            self.document,
            leaves=[leaf_json(leaf) for leaf in leaves],
            leafCount=len(leaves),
            merkleRoot=merkle_root([leaf_hash(encode_leaf(leaf, 1)) for leaf in leaves]).hex(),
        )
        parsed = parse_leaf_set(raw(forged))
        self.assertTrue(verify_leaf_set(parsed, None).internally_consistent)
        result = verify_leaf_set(parsed, self.entry)
        self.assertFalse(result.bound_to_chain)
        self.assertTrue([f for f in result.findings if f.kind is Kind.INTEGRITY])

    def test_a_tampered_leaf_breaks_the_recomputed_root(self):
        broken = copy.deepcopy(self.document)
        broken["leaves"][0]["issuedAt"] += 1
        parsed = parse_leaf_set(raw(broken))
        result = verify_leaf_set(parsed, self.entry)
        self.assertFalse(result.internally_consistent)

    def test_duplicate_identities_fail(self):
        broken = copy.deepcopy(self.document)
        broken["leaves"].append(copy.deepcopy(broken["leaves"][0]))
        broken["leafCount"] += 1
        parsed = parse_leaf_set(raw(broken))
        result = verify_leaf_set(parsed, self.entry)
        self.assertTrue(
            any("duplicate leaf identity" in f.message for f in result.findings),
            [f.message for f in result.findings],
        )

    def test_leaves_out_of_canonical_order_are_reported_not_sorted(self):
        broken = copy.deepcopy(self.document)
        broken["leaves"][0], broken["leaves"][1] = broken["leaves"][1], broken["leaves"][0]
        parsed = parse_leaf_set(raw(broken))
        result = verify_leaf_set(parsed, self.entry)
        self.assertTrue(any("canonical order" in f.message for f in result.findings))
        self.assertFalse(result.internally_consistent)

    def test_a_disagreeing_salt_is_reported(self):
        broken = dict(self.document, salt="ee" * 32)
        parsed = parse_leaf_set(raw(broken))
        result = verify_leaf_set(parsed, self.entry)
        self.assertTrue(any("salt" in f.message for f in result.findings))


class TestProof(unittest.TestCase):
    def setUp(self):
        self.entries, self.leaf_sets = build_chain(3)
        self.entry = self.entries[-1]
        self.leaves = self.leaf_sets[self.entry.seq]
        self.document = proof_document(self.entry, self.leaves, 2)
        self.by_seq = {entry.seq: entry for entry in self.entries}
        self.digests = {
            entry.seq: sha256_hex(raw(leaf_set_document(entry, self.leaf_sets[entry.seq])))
            for entry in self.entries
        }

    def verify(self, document=None, **kwargs):
        parsed = parse_proof(document or self.document)
        arguments = {
            "chain_entries": self.by_seq,
            "chain_ok_from_genesis": True,
            "leaf_set_digests": self.digests,
        }
        arguments.update(kwargs)
        return verify_proof(parsed, **arguments)

    def test_all_four_steps_pass_on_a_good_proof(self):
        result = self.verify()
        self.assertTrue(result.ok, [f.message for f in result.findings])
        self.assertTrue(result.steps["leafHash"])
        self.assertTrue(result.steps["inclusion"])
        self.assertTrue(result.steps["entryHash"])
        self.assertTrue(result.steps["chainBinding"])
        self.assertTrue(result.steps["leafSetDigest"])

    def test_step_six_is_UNBOUND_without_the_entries_document_not_FAILED(self):
        """§8 step 6 and §12's "partly — step 6 needs §9.1".

        This used to write ``steps["chainBinding"] = False`` on the availability
        path, and ``ok = all(steps.values())`` turned three byte-identical
        proofs that reproduce every check this program CAN run into "3 proof(s)
        did not verify" — in a table that reported 0 integrity findings on the
        same run. Unbound and failed are different answers.
        """
        result = self.verify(chain_entries=None, chain_ok_from_genesis=None)
        self.assertNotIn("chainBinding", result.steps)
        self.assertFalse(result.bound)
        self.assertTrue(result.ok, [f.render() for f in result.findings])
        self.assertTrue([f for f in result.findings if f.kind is Kind.AVAILABILITY])
        # An unbindable proof is not an accusation.
        self.assertFalse([f for f in result.findings if f.kind is Kind.INTEGRITY])

    def test_a_tampered_leaf_fails_step_one(self):
        broken = copy.deepcopy(self.document)
        broken["leaf"]["serialNo"] += 1
        result = self.verify(broken)
        self.assertFalse(result.steps["leafHash"])

    def test_a_tampered_audit_path_fails_step_two(self):
        broken = copy.deepcopy(self.document)
        broken["auditPath"][0] = "00" * 32
        result = self.verify(broken)
        self.assertFalse(result.steps["inclusion"])

    def test_an_entry_that_disagrees_with_the_chain_fails_step_four(self):
        broken = copy.deepcopy(self.document)
        broken["entry"]["salt"] = "ab" * 32
        result = self.verify(broken)
        self.assertFalse(result.steps["chainBinding"])

    def test_a_tree_size_that_disagrees_with_the_leaf_count_is_reported(self):
        broken = copy.deepcopy(self.document)
        broken["treeSize"] = broken["treeSize"] + 1
        result = self.verify(broken)
        self.assertTrue(any("treeSize" in f.message for f in result.findings))

    def test_a_wrong_leaf_set_digest_is_reported(self):
        broken = copy.deepcopy(self.document)
        broken["leafSetSha256"] = "00" * 32
        result = self.verify(broken)
        self.assertFalse(result.steps["leafSetDigest"])

    def test_an_unimplemented_proof_version_is_a_capability_failure(self):
        broken = dict(self.document, proofFormatVersion=2)
        with self.assertRaises(CapabilityError):
            parse_proof(broken)

    def test_not_found_is_an_answer_not_an_error(self):
        parsed = parse_proof({"entry": 3, "found": False, "reason": "consumed by fusion"})
        result = verify_proof(parsed, self.by_seq, True, self.digests)
        self.assertTrue(result.ok)
        self.assertFalse([f for f in result.findings if f.kind is Kind.INTEGRITY])

    def test_a_missing_found_flag_is_refused(self):
        broken = dict(self.document)
        del broken["found"]
        with self.assertRaises(ProofError):
            parse_proof(broken)

    def test_every_index_of_the_published_set_verifies(self):
        for index in range(len(self.leaves)):
            document = proof_document(self.entry, self.leaves, index)
            self.assertTrue(self.verify(document).ok, "index %d" % index)


if __name__ == "__main__":
    unittest.main()
