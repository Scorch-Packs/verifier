"""SPEC §1 — SCJ.

Every expected string in this file was written out by hand from the prose of §1.
Where a SHA-256 is involved the *preimage* is the hand-written artifact and
``hashlib`` is the oracle, so nothing here is a digest this package produced and
then froze.
"""

import hashlib
import unittest

from verifier.canonical_json import (
    MAX_SAFE_INTEGER,
    SCJError,
    UNDEFINED,
    is_canonical,
    scj_bytes,
    scj_dumps,
    utf16_sort_key,
)
from verifier.hashes import metadata_content_hash


class TestStructure(unittest.TestCase):
    def test_object_members_are_sorted_and_unspaced(self):
        self.assertEqual(scj_dumps({"b": 1, "a": 2}), '{"a":2,"b":1}')

    def test_empty_object_and_array(self):
        self.assertEqual(scj_dumps({}), "{}")
        self.assertEqual(scj_dumps([]), "[]")

    def test_array_order_is_preserved_and_significant(self):
        self.assertEqual(scj_dumps({"a": [3, 1, 2]}), '{"a":[3,1,2]}')

    def test_explicit_null_is_preserved(self):
        self.assertEqual(scj_dumps({"a": None}), '{"a":null}')

    def test_undefined_member_is_omitted_entirely(self):
        # §1.3 — absent and null are not interchangeable and hash differently.
        self.assertEqual(scj_dumps({"a": UNDEFINED, "b": 1}), '{"b":1}')
        self.assertNotEqual(scj_dumps({"a": UNDEFINED, "b": 1}), scj_dumps({"a": None, "b": 1}))

    def test_undefined_inside_an_array_is_refused(self):
        with self.assertRaises(SCJError):
            scj_dumps([UNDEFINED])

    def test_booleans_render_as_words(self):
        self.assertEqual(scj_dumps({"t": True, "f": False}), '{"f":false,"t":true}')


class TestNumbers(unittest.TestCase):
    def test_integers_render_shortest_decimal(self):
        self.assertEqual(scj_dumps({"n": 1000}), '{"n":1000}')
        self.assertEqual(scj_dumps({"n": -7}), '{"n":-7}')
        self.assertEqual(scj_dumps({"n": 0}), '{"n":0}')

    def test_negative_zero_renders_as_zero(self):
        self.assertEqual(scj_dumps({"n": -0.0}), '{"n":0}')

    def test_integral_float_is_accepted_as_the_integer_it_denotes(self):
        self.assertEqual(scj_dumps({"n": 3.0}), '{"n":3}')

    def test_non_integer_is_rejected_rather_than_rounded(self):
        with self.assertRaises(SCJError):
            scj_dumps({"n": 1.5})

    def test_non_finite_is_rejected(self):
        for value in (float("inf"), float("-inf"), float("nan")):
            with self.assertRaises(SCJError):
                scj_dumps({"n": value})

    def test_integers_outside_the_safe_range_are_rejected(self):
        self.assertEqual(scj_dumps(MAX_SAFE_INTEGER), str(MAX_SAFE_INTEGER))
        with self.assertRaises(SCJError):
            scj_dumps(MAX_SAFE_INTEGER + 1)
        with self.assertRaises(SCJError):
            scj_dumps(-(MAX_SAFE_INTEGER + 1))

    def test_a_boolean_is_not_a_number(self):
        # bool is a subclass of int in Python; True must not render as 1.
        self.assertEqual(scj_dumps({"b": True}), '{"b":true}')


class TestStrings(unittest.TestCase):
    def test_the_escape_table_exactly(self):
        value = "a\"b\\c\t\n\r\b\f\x00\x1f\x0b"
        expected = '{"k":"a\\"b\\\\c\\t\\n\\r\\b\\f\\u0000\\u001f\\u000b"}'
        self.assertEqual(scj_dumps({"k": value}), expected)

    def test_nothing_else_is_escaped(self):
        # §1.7: / is not escaped, U+007F is not escaped, U+2028 and U+2029 are
        # not escaped, and everything at or above U+0080 is literal UTF-8.
        value = "/  é😀"
        self.assertEqual(scj_dumps({"k": value}), '{"k":"' + value + '"}')

    def test_non_ascii_is_emitted_as_utf8_not_as_escapes(self):
        raw = scj_bytes({"k": "é"})
        self.assertIn(b"\xc3\xa9", raw)
        self.assertNotIn(b"\\u", raw)

    def test_an_unpaired_surrogate_is_refused_not_escaped(self):
        # SPEC 1.0 specified an escape for one. 1.1 makes it invalid input,
        # because a string type in a UTF-8-native language cannot hold a lone
        # surrogate at all — so the rule was unimplementable in exactly the
        # languages the specification most wants to reach.
        for lone in ("\ud800", "\udfff", "a\ud83dz"):
            with self.subTest(lone=lone):
                with self.assertRaises(SCJError):
                    scj_dumps({"k": lone})

    def test_a_surrogate_pair_is_emitted_as_the_character_it_denotes(self):
        self.assertEqual(scj_dumps({"k": "😀"}), '{"k":"\U0001f600"}')

    def test_there_is_no_bom_and_no_trailing_newline(self):
        raw = scj_bytes({"a": 1})
        self.assertEqual(raw, b'{"a":1}')


class TestKeyOrder(unittest.TestCase):
    def test_ascii_keys_sort_in_byte_order(self):
        self.assertEqual(scj_dumps({"B": 1, "a": 2, "A": 3}), '{"A":3,"B":1,"a":2}')

    def test_supplementary_plane_keys_sort_by_utf16_code_unit(self):
        # §1.2 — a supplementary-plane character's UTF-16 code units begin at
        # 0xD800 and therefore sort BEFORE U+E000-U+FFFF, where UTF-8 byte order
        # sorts them after. This is the case that distinguishes the two rules.
        astral = "😀"      # UTF-16 code units: D83D DE00
        private_use = ""     # UTF-16 code unit: E000
        text = scj_dumps({private_use: 1, astral: 2})
        self.assertTrue(text.startswith('{"' + astral + '":2'), text)
        self.assertLess(utf16_sort_key(astral), utf16_sort_key(private_use))
        # ...while UTF-8 byte order puts them the other way round.
        self.assertGreater(astral.encode("utf-8"), private_use.encode("utf-8"))


class TestMetadataVector(unittest.TestCase):
    """SPEC §2.2 over §1 — the preimage is written out here by hand."""

    METADATA = {
        "formatVersion": 1,
        "name": "Ember Scorch",
        "rarity": "rare",
        "editionCap": 50,
        "flavorText": "Turn Ls into heat.",
    }
    EXPECTED_SCJ = (
        '{"editionCap":50,"flavorText":"Turn Ls into heat.","formatVersion":1,'
        '"name":"Ember Scorch","rarity":"rare"}'
    )

    def test_serialization_matches_the_hand_written_bytes(self):
        self.assertEqual(scj_dumps(self.METADATA), self.EXPECTED_SCJ)

    def test_content_hash_is_sha256_of_those_bytes(self):
        expected = hashlib.sha256(self.EXPECTED_SCJ.encode("utf-8")).hexdigest()
        self.assertEqual(metadata_content_hash(self.METADATA), "sha256:" + expected)

    def test_an_open_edition_carries_an_explicit_null(self):
        metadata = {"formatVersion": 1, "name": "Cinder", "rarity": "common", "editionCap": None}
        self.assertEqual(
            scj_dumps(metadata),
            '{"editionCap":null,"formatVersion":1,"name":"Cinder","rarity":"common"}',
        )


class TestIsCanonicalDiagnostic(unittest.TestCase):
    def test_recognises_canonical_and_non_canonical_bytes(self):
        self.assertTrue(is_canonical(b'{"a":1,"b":2}', {"a": 1, "b": 2}))
        self.assertFalse(is_canonical(b'{"b":2, "a":1}', {"a": 1, "b": 2}))


if __name__ == "__main__":
    unittest.main()
