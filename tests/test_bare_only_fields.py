"""SPEC §2.1 — the nine hex fields that are BARE, always.

    "Every other hex field is bare, always, and a `sha256:` prefix on one is an
     error. That is `entryHash`, `prevEntryHash`, `merkleRoot`,
     `holderCommitment`, `salt`, `leafHash`, every `auditPath` element,
     `leafSetSha256` and `certificateChain.sha256`. ... such a document is
     malformed."

Review round one wrote ``require_bare_hash`` and called it from **three** places
in ``chain.py``. Its own docstring named nine fields. Round two measured the
gap: a prefixed ``leafHash`` in a proof was accepted, a prefixed
``holderCommitment`` was accepted **with a note whose comment argued the
opposite of §2.1**, and a prefixed leaf-set ``entryHash`` was accepted. The rest
were refused, but with a message about the wrong thing.

**This file walks §2.1's list rather than sampling it.** A test that checks three
of nine fields is how the gap survived a round of review with a test suite
already passing. ``test_every_field_in_the_spec_list_has_a_case_here`` fails if a
field is added to :data:`BARE_ONLY_FIELDS` and no case is written for it.
"""

from __future__ import annotations

import copy
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fixtures import (  # noqa: E402
    anchor_bundle,
    build_chain,
    entry_json,
    leaf_json,
    leaf_set_document,
    proof_document,
)
from verifier.anchors import BundleError, parse_bundle, verify_bundle  # noqa: E402
from verifier.canonical_json import scj_bytes  # noqa: E402
from verifier.chain import EntryError, parse_entry  # noqa: E402
from verifier.hashes import BARE_ONLY_FIELDS, HashFormatError, require_bare_hash  # noqa: E402
from verifier.leaf import LeafError, parse_leaf  # noqa: E402
from verifier.leafset import LeafSetError, parse_leaf_set  # noqa: E402
from verifier.proof import ProofError, parse_proof  # noqa: E402
from verifier.report import Kind  # noqa: E402

PREFIX = "sha256:"


class TestThePrimitive(unittest.TestCase):
    def test_it_refuses_the_sha256_prefix_by_name(self):
        with self.assertRaises(HashFormatError) as caught:
            require_bare_hash(PREFIX + "ab" * 32, "field")
        message = str(caught.exception)
        self.assertIn("§2.1", message)
        self.assertIn("artworkContentHash", message)

    def test_it_refuses_any_other_prefix_too(self):
        with self.assertRaises(HashFormatError):
            require_bare_hash("sha512:" + "ab" * 32, "field")

    def test_it_accepts_the_bare_form(self):
        self.assertEqual(require_bare_hash("ab" * 32, "field"), "ab" * 32)


class TestEveryBareOnlyField(unittest.TestCase):
    """One case per field in §2.1's list. Each prefixes exactly one value."""

    def setUp(self):
        self.entries, self.leaf_sets = build_chain(2)
        self.entry = self.entries[1]
        self.leaves = self.leaf_sets[self.entry.seq]

    # -- the entries document (§9.1) ---------------------------------------

    def test_entryHash(self):
        document = dict(entry_json(self.entry), entryHash=PREFIX + self.entry.entry_hash)
        with self.assertRaises(EntryError):
            parse_entry(document)

    def test_prevEntryHash(self):
        document = dict(
            entry_json(self.entry), prevEntryHash=PREFIX + self.entry.prev_entry_hash
        )
        with self.assertRaises(EntryError):
            parse_entry(document)

    def test_merkleRoot(self):
        document = dict(entry_json(self.entry), merkleRoot=PREFIX + self.entry.merkle_root)
        with self.assertRaises(EntryError):
            parse_entry(document)

    def test_salt(self):
        document = dict(entry_json(self.entry), salt=PREFIX + self.entry.salt_hex)
        with self.assertRaises(EntryError) as caught:
            parse_entry(document)
        # salt was refused before, as "is not hex" — a message about the wrong
        # rule. §2.1 is what actually forbids it.
        self.assertIn("§2.1", str(caught.exception))

    # -- the leaf (§3.1) and the leaf-set document (§7) ---------------------

    def test_holderCommitment(self):
        leaf = dict(leaf_json(self.leaves[0]))
        leaf["holderCommitment"] = PREFIX + leaf["holderCommitment"]
        with self.assertRaises(LeafError):
            parse_leaf(leaf)

    def test_leafNonce(self):
        """SPEC 1.18: a leaf-format-4 leaf's nonce (§3.2, §6.2m) is bare ALWAYS.
        It is not a digest of anything and has one spelling, so a prefixed one is
        refused by name — never stripped, as a content hash's would be."""
        leaf = dict(leaf_json(self.leaves[0]), leafNonce="5e" * 32)
        parsed, _notes = parse_leaf(leaf, leaf_format=4)
        self.assertEqual(parsed.leaf_nonce, "5e" * 32)
        leaf["leafNonce"] = PREFIX + leaf["leafNonce"]
        with self.assertRaises(LeafError) as caught:
            parse_leaf(leaf, leaf_format=4)
        self.assertIn("§2.1", str(caught.exception))

    def test_entryHash_inside_a_leaf_set(self):
        """The measured one: accepted here while refused in chain.parse_entry,
        and §7.3 then compares the two for string equality."""
        document = dict(leaf_set_document(self.entry, self.leaves))
        document["entryHash"] = PREFIX + document["entryHash"]
        with self.assertRaises(LeafSetError):
            parse_leaf_set(scj_bytes(document))

    def test_merkleRoot_inside_a_leaf_set(self):
        document = dict(leaf_set_document(self.entry, self.leaves))
        document["merkleRoot"] = PREFIX + document["merkleRoot"]
        with self.assertRaises(LeafSetError):
            parse_leaf_set(scj_bytes(document))

    def test_salt_inside_a_leaf_set(self):
        document = dict(leaf_set_document(self.entry, self.leaves))
        document["salt"] = PREFIX + document["salt"]
        with self.assertRaises(LeafSetError):
            parse_leaf_set(scj_bytes(document))

    # -- the proof document (§8) -------------------------------------------

    def test_leafHash(self):
        document = proof_document(self.entry, self.leaves, 0)
        document["leafHash"] = PREFIX + document["leafHash"]
        with self.assertRaises(ProofError):
            parse_proof(document)

    def test_auditPath(self):
        document = proof_document(self.entry, self.leaves, 0)
        document["auditPath"][0] = PREFIX + document["auditPath"][0]
        with self.assertRaises(ProofError) as caught:
            parse_proof(document)
        self.assertIn("§2.1", str(caught.exception))

    def test_leafSetSha256(self):
        document = proof_document(self.entry, self.leaves, 0)
        document["leafSetSha256"] = PREFIX + document["leafSetSha256"]
        with self.assertRaises(ProofError) as caught:
            parse_proof(document)
        self.assertIn("§2.1", str(caught.exception))

    # -- the anchor bundle (§10.2) -----------------------------------------

    def test_certificateChain_sha256(self):
        bundle = copy.deepcopy(anchor_bundle(self.entry))
        for anchor in bundle["anchors"]:
            if anchor.get("certificateChain"):
                anchor["certificateChain"]["sha256"] = (
                    PREFIX + anchor["certificateChain"]["sha256"]
                )
        result = verify_bundle(parse_bundle(bundle), self.entry.entry_hash)
        messages = " ".join(
            f.message for f in result.findings if f.kind is Kind.INTEGRITY
        )
        # Nothing validated this field at all: a prefixed value simply failed the
        # DER/digest equality and was reported as a mismatch, which is a much
        # louder accusation than "this document is malformed".
        self.assertIn("§2.1", messages)
        self.assertNotIn("the DER it carries hashes to", messages)

    def test_bundle_entryHash(self):
        bundle = copy.deepcopy(anchor_bundle(self.entry))
        bundle["entry"]["entryHash"] = PREFIX + bundle["entry"]["entryHash"]
        with self.assertRaises(BundleError) as caught:
            parse_bundle(bundle)
        self.assertIn("§2.1", str(caught.exception))

    def test_attestedHash(self):
        """Not in §2.1's list by name, and covered by the sentence above it."""
        bundle = copy.deepcopy(anchor_bundle(self.entry))
        bundle["anchors"][0]["attestedHash"] = (
            PREFIX + bundle["anchors"][0]["attestedHash"]
        )
        with self.assertRaises(BundleError) as caught:
            parse_bundle(bundle)
        self.assertIn("§2.1", str(caught.exception))


class TestTheListIsWalkedNotSampled(unittest.TestCase):
    def test_every_field_in_the_spec_list_has_a_case_here(self):
        """Fails when §2.1's list grows and this file does not.

        The defect this whole file exists for was a rule reaching three of the
        nine fields its own docstring named, with a green suite the whole time.
        A coverage assertion is the cheap way that cannot happen twice.
        """
        cases = {
            name.split("test_")[1]
            for name in dir(TestEveryBareOnlyField)
            if name.startswith("test_")
        }
        # Each field name appears in at least one test method name.
        missing = [
            field
            for field in BARE_ONLY_FIELDS
            if not any(field.replace(".", "_") in case for case in cases)
        ]
        self.assertEqual(missing, [], "no §2.1 case for: %s" % missing)


class TestContentHashesStillAcceptBothSpellings(unittest.TestCase):
    """§2.1's other half, which must not be broken by tightening the first.

    ``artworkContentHash`` and ``metadataContentHash`` are the ONLY two fields
    where both spellings are valid, and Scorch publishes them prefixed.
    """

    def setUp(self):
        _entries, leaf_sets = build_chain(1)
        self.leaf = leaf_json(leaf_sets[1][0])

    def test_prefixed_is_accepted(self):
        leaf, _notes = parse_leaf(self.leaf)
        self.assertEqual(len(leaf.artwork_content_hash), 64)

    def test_bare_is_accepted_and_noted(self):
        bare = dict(self.leaf)
        bare["artworkContentHash"] = bare["artworkContentHash"].split(":", 1)[1]
        leaf, notes = parse_leaf(bare)
        self.assertEqual(len(leaf.artwork_content_hash), 64)
        self.assertTrue(any("prefixed sha256: form" in note for note in notes))

    def test_both_spellings_produce_the_same_leaf(self):
        bare = dict(self.leaf)
        bare["metadataContentHash"] = bare["metadataContentHash"].split(":", 1)[1]
        self.assertEqual(parse_leaf(self.leaf)[0], parse_leaf(bare)[0])


if __name__ == "__main__":
    unittest.main()
