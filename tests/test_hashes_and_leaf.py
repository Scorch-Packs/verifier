"""SPEC §0, §2 and §3 — byte primitives, content hashes, and the leaf encoder.

The ``encodeLeaf`` vector below is assembled by hand from §3.2's field list: each
piece is written out as hex or as an explicit big-endian conversion, and the
concatenation is compared against what the package produces.
"""

import hashlib
import unittest

from verifier.hashes import (
    HashFormatError,
    artwork_content_hash,
    hash_to_bytes32,
    lp,
    metadata_content_hash,
    normalize_content_hash,
    require_lower_hex,
    strip_hash_prefix,
    u32,
    u64,
    u8,
    validate_metadata,
)
from verifier.leaf import (
    Leaf,
    LeafError,
    duplicate_problems,
    encode_leaf,
    order_problems,
    parse_leaf,
    sort_leaves,
)
from verifier.report import CapabilityError

EDITION = "0f0e0d0c-0b0a-4908-8706-050403020100"


def sample_leaf(serial=7, holder="cc" * 32):
    return Leaf(
        edition_id=EDITION,
        serial_no=serial,
        issued_at=1_760_000_000_000,
        artwork_content_hash="aa" * 32,
        metadata_content_hash="bb" * 32,
        holder_commitment=holder,
    )


class TestIntegerPrimitives(unittest.TestCase):
    def test_widths_and_byte_order(self):
        self.assertEqual(u8(0), b"\x00")
        self.assertEqual(u8(255), b"\xff")
        self.assertEqual(u32(1), bytes.fromhex("00000001"))
        self.assertEqual(u32(0xFFFFFFFF), bytes.fromhex("ffffffff"))
        self.assertEqual(u64(7), bytes.fromhex("0000000000000007"))

    def test_out_of_range_is_rejected_rather_than_truncated(self):
        for call, value in ((u8, 256), (u8, -1), (u32, 1 << 32), (u32, -1), (u64, 1 << 64)):
            with self.assertRaises(HashFormatError):
                call(value)

    def test_booleans_are_not_integers(self):
        with self.assertRaises(HashFormatError):
            u32(True)

    def test_length_prefix_counts_bytes_not_characters(self):
        self.assertEqual(lp(b"abc"), bytes.fromhex("00000003") + b"abc")
        text = "héllo".encode("utf-8")  # 6 bytes, 5 characters
        self.assertEqual(lp(text)[:4], bytes.fromhex("00000006"))

    def test_a_str_is_refused_rather_than_encoded_with_a_default_codec(self):
        with self.assertRaises(HashFormatError):
            lp("abc")


class TestHexRules(unittest.TestCase):
    def test_uppercase_hex_is_invalid_input_everywhere(self):
        with self.assertRaises(HashFormatError) as caught:
            require_lower_hex("AB" * 32, "digest", 32)
        self.assertIn("uppercase", str(caught.exception))

    def test_odd_length_is_rejected(self):
        with self.assertRaises(HashFormatError):
            require_lower_hex("abc", "digest")

    def test_wrong_length_is_rejected(self):
        with self.assertRaises(HashFormatError):
            require_lower_hex("ab" * 31, "digest", 32)


class TestContentHashSpellings(unittest.TestCase):
    def test_both_spellings_normalise_to_the_same_bare_hex(self):
        bare = "ab" * 32
        self.assertEqual(normalize_content_hash(bare, "h"), bare)
        self.assertEqual(normalize_content_hash("sha256:" + bare, "h"), bare)

    def test_no_other_prefix_may_be_stripped(self):
        with self.assertRaises(HashFormatError):
            strip_hash_prefix("sha512:" + "ab" * 32, "h")

    def test_binary_form_is_thirty_two_raw_bytes(self):
        self.assertEqual(hash_to_bytes32("sha256:" + "ab" * 32, "h"), b"\xab" * 32)

    def test_a_short_hash_cannot_be_encoded(self):
        # §3.2 — a malformed hash would encode as fewer bytes and silently
        # change the leaf.
        with self.assertRaises(HashFormatError):
            hash_to_bytes32("ab" * 31, "h")


class TestMetadataRules(unittest.TestCase):
    BASE = {"formatVersion": 1, "name": "Ember", "rarity": "rare", "editionCap": 50}

    def test_absent_edition_cap_is_refused(self):
        metadata = dict(self.BASE)
        del metadata["editionCap"]
        with self.assertRaises(HashFormatError):
            validate_metadata(metadata)

    def test_zero_edition_cap_is_invalid_outright(self):
        with self.assertRaises(HashFormatError):
            validate_metadata(dict(self.BASE, editionCap=0))

    def test_explicit_null_is_the_only_open_edition(self):
        self.assertIsNotNone(validate_metadata(dict(self.BASE, editionCap=None)))

    def test_absent_null_and_zero_are_three_different_documents(self):
        absent = dict(self.BASE)
        del absent["editionCap"]
        with self.assertRaises(HashFormatError):
            metadata_content_hash(absent)
        self.assertNotEqual(
            metadata_content_hash(dict(self.BASE, editionCap=None)),
            metadata_content_hash(self.BASE),
        )

    def test_an_optional_text_field_may_not_be_null(self):
        with self.assertRaises(HashFormatError):
            validate_metadata(dict(self.BASE, lore=None))

    def test_an_unknown_key_is_refused(self):
        with self.assertRaises(HashFormatError):
            validate_metadata(dict(self.BASE, mintStatus="pending"))

    def test_an_unimplemented_format_version_is_a_capability_failure(self):
        # Not an integrity failure: §0.2 forbids reporting "I cannot read this"
        # as "this record is inconsistent". Until SPEC 1.22 this pinned version
        # 2; 1.22 defines 2, so the first version not implemented is 3.
        with self.assertRaises(CapabilityError):
            validate_metadata(dict(self.BASE, formatVersion=3))

    def test_a_version_one_body_under_version_two_is_malformed_not_capability(self):
        # SPEC 1.22 §2.2 (§13.27's MR05): version 2 is defined, so its schema
        # applies, and a body lacking the four identity members breaks it. It is
        # neither read as version 1 nor reported as an unsupported version.
        with self.assertRaises(HashFormatError) as caught:
            validate_metadata(dict(self.BASE, formatVersion=2))
        self.assertNotIsInstance(caught.exception, CapabilityError)


class TestArtworkHash(unittest.TestCase):
    def test_hashes_the_exact_bytes(self):
        data = b"\x89PNG\r\n\x1a\n and some pixels"
        self.assertEqual(
            artwork_content_hash(data), "sha256:" + hashlib.sha256(data).hexdigest()
        )


class TestEncodeLeaf(unittest.TestCase):
    def test_hand_assembled_vector(self):
        leaf = sample_leaf()
        expected = (
            bytes.fromhex("00000001")             # u32(formatVersion = 1)
            + bytes.fromhex("00000024")           # u32(36), the length of a UUID
            + EDITION.encode("ascii")
            + (7).to_bytes(8, "big")              # u64(serialNo)
            + (1_760_000_000_000).to_bytes(8, "big")  # u64(issuedAt)
            + bytes.fromhex("00000020") + b"\xaa" * 32
            + bytes.fromhex("00000020") + b"\xbb" * 32
            + bytes.fromhex("00000020") + b"\xcc" * 32
        )
        self.assertEqual(encode_leaf(leaf, 1), expected)
        self.assertEqual(len(expected), 4 + 4 + 36 + 8 + 8 + 3 * 36)

    def test_format_version_changes_the_bytes(self):
        leaf = sample_leaf()
        self.assertNotEqual(encode_leaf(leaf, 1), encode_leaf(leaf, 2))

    def test_a_non_canonical_uuid_is_refused(self):
        for bad in (EDITION.upper(), "not-a-uuid", EDITION.replace("-", "")):
            leaf = Leaf(
                edition_id=bad,
                serial_no=1,
                issued_at=1,
                artwork_content_hash="aa" * 32,
                metadata_content_hash="bb" * 32,
                holder_commitment="cc" * 32,
            )
            with self.assertRaises(LeafError):
                encode_leaf(leaf, 1)

    def test_a_negative_serial_is_refused(self):
        with self.assertRaises(LeafError):
            encode_leaf(sample_leaf(serial=-1), 1)

    def test_a_short_hash_is_refused(self):
        with self.assertRaises(LeafError):
            encode_leaf(sample_leaf(holder="cc" * 31), 1)


class TestParseLeaf(unittest.TestCase):
    GOOD = {
        "artworkContentHash": "sha256:" + "aa" * 32,
        "editionId": EDITION,
        "holderCommitment": "cc" * 32,
        "issuedAt": 1_760_000_000_000,
        "metadataContentHash": "sha256:" + "bb" * 32,
        "serialNo": 7,
    }

    def test_reads_the_published_spelling(self):
        leaf, notes = parse_leaf(self.GOOD)
        self.assertEqual(leaf.artwork_content_hash, "aa" * 32)
        self.assertEqual(notes, [])

    def test_every_field_is_required(self):
        for field in self.GOOD:
            broken = dict(self.GOOD)
            del broken[field]
            with self.assertRaises(LeafError) as caught:
                parse_leaf(broken)
            self.assertIn(field, str(caught.exception))

    def test_a_string_serial_is_not_coerced(self):
        with self.assertRaises(LeafError):
            parse_leaf(dict(self.GOOD, serialNo="7"))

    def test_a_boolean_is_not_an_integer(self):
        with self.assertRaises(LeafError):
            parse_leaf(dict(self.GOOD, serialNo=True))

    def test_a_prefixed_holder_commitment_is_REFUSED(self):
        """§2.1, and this test asserted the opposite until SPEC 1.2.

        The old wording — "both spellings normalise to the same 32 bytes, so the
        root is unaffected and calling this broken would accuse an honest log
        over a spelling" — is an argument against §2.1, not an application of
        it. §2.1 names ``holderCommitment`` among the fields that are bare
        ALWAYS and says such a document "is malformed", full stop. Two honest
        verifiers reading that sentence and reading the old comment reach
        opposite verdicts on the same document, which is the interop failure
        §2.1 exists to close. Found by review.
        """
        with self.assertRaises(LeafError) as caught:
            parse_leaf(dict(self.GOOD, holderCommitment="sha256:" + "cc" * 32))
        self.assertIn("§2.1", str(caught.exception))

    def test_a_bare_content_hash_is_noted(self):
        leaf, notes = parse_leaf(dict(self.GOOD, artworkContentHash="aa" * 32))
        self.assertEqual(leaf.artwork_content_hash, "aa" * 32)
        self.assertTrue(any("prefixed sha256: form" in note for note in notes))

    def test_a_holder_commitment_of_the_wrong_length_is_refused(self):
        with self.assertRaises(LeafError):
            parse_leaf(dict(self.GOOD, holderCommitment="cc" * 31))

    def test_an_unexpected_field_is_a_note_not_a_refusal(self):
        leaf, notes = parse_leaf(dict(self.GOOD, cardName="Ember"))
        self.assertEqual(leaf.serial_no, 7)
        self.assertTrue(any("cardName" in note for note in notes))


class TestOrderAndDuplicates(unittest.TestCase):
    def test_sorts_by_edition_then_serial(self):
        a2 = Leaf("0f0e0d0c-0b0a-4908-8706-050403020100", 2, 1, "aa" * 32, "bb" * 32, "cc" * 32)
        a10 = Leaf("0f0e0d0c-0b0a-4908-8706-050403020100", 10, 1, "aa" * 32, "bb" * 32, "cc" * 32)
        b1 = Leaf("1f1e1d1c-1b1a-4918-8716-151413121110", 1, 1, "aa" * 32, "bb" * 32, "cc" * 32)
        self.assertEqual(sort_leaves([b1, a10, a2]), [a2, a10, b1])

    def test_serials_sort_numerically_not_as_text(self):
        a2 = Leaf(EDITION, 2, 1, "aa" * 32, "bb" * 32, "cc" * 32)
        a10 = Leaf(EDITION, 10, 1, "aa" * 32, "bb" * 32, "cc" * 32)
        self.assertEqual(sort_leaves([a10, a2]), [a2, a10])

    def test_out_of_order_leaves_are_reported(self):
        a2 = Leaf(EDITION, 2, 1, "aa" * 32, "bb" * 32, "cc" * 32)
        a1 = Leaf(EDITION, 1, 1, "aa" * 32, "bb" * 32, "cc" * 32)
        self.assertEqual(order_problems([a1, a2]), [])
        self.assertEqual(len(order_problems([a2, a1])), 1)

    def test_a_duplicate_identity_must_fail(self):
        # §3.4 — two cards with one identity is impossible in a correct ledger.
        one = Leaf(EDITION, 1, 1, "aa" * 32, "bb" * 32, "cc" * 32)
        other = Leaf(EDITION, 1, 2, "aa" * 32, "bb" * 32, "dd" * 32)
        self.assertEqual(duplicate_problems([one]), [])
        self.assertEqual(len(duplicate_problems([one, other])), 1)


if __name__ == "__main__":
    unittest.main()
