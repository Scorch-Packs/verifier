"""SPEC §13 — every frozen test vector, transcribed from the document.

**These vectors are not this package's output.** Each was produced independently
by three implementations — two written in isolation from SPEC 1.0, one by the
document's author — and appears in §13 only where all three agreed byte for
byte. `CLEANROOM.md` records how. So a failure here means this package has
drifted from three witnesses, not that it disagrees with itself.

The values are transcribed from `SPEC.md` by hand. That is deliberate: a test
module that imported them from wherever the implementation keeps them would pass
whatever the implementation did.
"""

import hashlib
import unittest

from verifier.canonical_json import scj_bytes, scj_dumps
from verifier.chain import check_coherence, entry_hash, parse_entry
from verifier.commitment import holder_commitment
from verifier.hashes import metadata_content_hash
from verifier.leaf import encode_leaf, parse_leaf
from verifier.merkle import inclusion_proof, leaf_hash, merkle_root

CP = chr
Q, BS = chr(0x22), chr(0x5C)

# Leaf hashes used by §13.5 and §13.6: the byte (i+1) repeated 32 times.
H = [bytes([i]) * 32 for i in range(1, 9)]


class SpecSection13_1_CanonicalJson(unittest.TestCase):
    def test_empty_object(self):
        self.assertEqual(scj_dumps({}), "{}")

    def test_nested(self):
        self.assertEqual(scj_dumps({"z": [3, 2, 1], "a": {"n": None}}),
                         '{"a":{"n":null},"z":[3,2,1]}')

    def test_the_escape_table(self):
        value = "".join(CP(n) for n in (0, 8, 9, 10, 11, 12, 13, 0x1F)) + Q + BS
        self.assertEqual(
            scj_dumps({"k": value}),
            '{"k":"\\u0000\\b\\t\\n\\u000b\\f\\r\\u001f\\"\\\\"}',
        )

    def test_nothing_above_ascii_is_escaped(self):
        """The row that separates a conforming serializer from three library defaults.

        Python's ``ensure_ascii=True`` escapes the first three characters; Go's
        ``encoding/json`` escapes ``U+2028`` and would escape ``<>&`` here too.
        The byte string is quoted in §13.1 for exactly this reason.
        """
        value = CP(0xE9) + CP(0x6F22) + CP(0x1F600) + CP(0x7F) + CP(0x2028) + "/"
        self.assertEqual(
            scj_bytes({"k": value}).hex(),
            "7b226b223a22c3a9e6bca2f09f98807fe280a82f227d",
        )

    def test_key_order_is_utf16_code_units(self):
        """`😀` sorts BEFORE `U+FFFD`, which UTF-8 byte order would reverse."""
        self.assertEqual(
            scj_dumps({CP(0xE9): 1, "Z": 2, "a": 3, CP(0x1F600): 4, CP(0xFFFD): 5}),
            '{"Z":2,"a":3,"' + CP(0xE9) + '":1,"' + CP(0x1F600) + '":4,"' + CP(0xFFFD) + '":5}',
        )


class SpecSection13_2_MetadataHash(unittest.TestCase):
    def test_open_edition(self):
        """A real Scorch edition, so the platform is a fourth witness to it."""
        self.assertEqual(
            metadata_content_hash({
                "formatVersion": 1,
                "name": "Rehearsal Ember Grunt",
                "rarity": "common",
                "editionCap": None,
                "flavorText": "A fixture. Runs hot, means nothing.",
                "seriesLabel": "Rehearsal Series Zero",
            }),
            "sha256:350cde23dd59aa35fb4b7015a4e165b83811455aa75d317f4090323c3d0b324c",
        )

    def test_capped_with_every_optional_present(self):
        self.assertEqual(
            metadata_content_hash({
                "formatVersion": 1, "name": "Test Card", "rarity": "chase",
                "editionCap": 5, "flavorText": "flavour", "lore": "lore",
                "artist": "artist", "seriesLabel": "series",
            }),
            "sha256:f7a5bf32d654ff56d241c96cfdaa438e1d930e5f7ba7ac86fb227a9fad09db44",
        )


class SpecSection13_3_HolderCommitment(unittest.TestCase):
    """§13.3 is the vector that settles §0.1's hex-versus-raw-bytes trap.

    An implementation feeding the 64 hex characters instead of the 32 bytes they
    denote cannot reproduce either value. SPEC 1.0 never said which to use, and
    the wrong reading recomputes a different entryHash for every entry ever
    published — an honest log reading as forged.
    """

    HOLDER = "0198f0c1-2a3b-7c4d-8e5f-6a7b8c9d0e1f"

    def test_thirty_two_byte_salt(self):
        self.assertEqual(
            holder_commitment(1, self.HOLDER, bytes(range(32))),
            "a581e4c806e7811fda82d6a69408346a17717c8cc2a4b7621a6b9d06a8049f6e",
        )

    def test_sixteen_byte_salt(self):
        self.assertEqual(
            holder_commitment(1, self.HOLDER, bytes(range(16))),
            "810fa8b41d822e72ea9ca2a3c70446fe242b5036e65bd193edc4a42a4169364f",
        )

    def test_the_hex_text_does_not_reproduce_it(self):
        """The discriminating case, stated as a test rather than as a warning."""
        wrong = hashlib.sha256(
            b"scorch:holder:v1"
            + len(self.HOLDER).to_bytes(4, "big") + self.HOLDER.encode()
            + (64).to_bytes(4, "big") + bytes(range(32)).hex().encode()
        ).hexdigest()
        self.assertNotEqual(wrong, holder_commitment(1, self.HOLDER, bytes(range(32))))


LEAF = {
    "editionId": "399ce242-4d3e-817c-8461-327f3f706db6",
    "serialNo": 1,
    "issuedAt": 1785542400000,
    "artworkContentHash": "sha256:" + "ab" * 32,
    "metadataContentHash": "cd" * 32,          # bare, deliberately
    "holderCommitment": "ef" * 32,
}

ENCODED = (
    "00000001"
    "00000024"
    "33393963653234322d346433652d383137632d383436312d333237663366373036646236"
    "0000000000000001"
    "0000019fba9ed800"
    "00000020" + "ab" * 32 + "00000020" + "cd" * 32 + "00000020" + "ef" * 32
)


class SpecSection13_4_Leaf(unittest.TestCase):
    def test_encode_leaf(self):
        leaf, _notes = parse_leaf(LEAF)
        self.assertEqual(encode_leaf(leaf, 1).hex(), ENCODED)

    def test_both_hash_spellings_encode_identically(self):
        """§7.1 publishes content hashes prefixed; §2.1 accepts both. The leaf
        must be byte-identical either way or the two halves of the pipeline can
        disagree about what a card is."""
        swapped = dict(LEAF,
                       artworkContentHash="ab" * 32,
                       metadataContentHash="sha256:" + "cd" * 32)
        a, _ = parse_leaf(LEAF)
        b, _ = parse_leaf(swapped)
        self.assertEqual(encode_leaf(a, 1), encode_leaf(b, 1))

    def test_leaf_hash(self):
        leaf, _notes = parse_leaf(LEAF)
        self.assertEqual(
            leaf_hash(encode_leaf(leaf, 1)).hex(),
            "d79601e847d4edad2aabfa722324d2350a3b937447f897bd627b771dfaad595c",
        )


class SpecSection13_5_MerkleRoots(unittest.TestCase):
    ROOTS = {
        0: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        1: "0101010101010101010101010101010101010101010101010101010101010101",
        2: "b331da6ec49d4547d9942a6727e5123f69bed5a0b97ac171cfbfd6201431fcfa",
        3: "30a02c023aa9f351be86615ceedfd51bc34d9a2a003174b4132ea26e5c2d0417",
        4: "c3e6c58c4802de670cf839d693e04ffc7c0e91c32ea81586e0dcb9433a9a2c30",
        5: "6ff0c6808a81ea1b1baaf8ea3bba84644330f485b1b48f097bfde8b76fc02e7c",
        7: "17a416baf2f29bc1292680b445580b8051faccd249c97ff911da8a3e0343284f",
        8: "c44d7201ea1a82e72bed0ab8104c3b45c1395ac348bd4aa9cc1c8d2ae5d673e4",
    }

    def test_every_root(self):
        for n, want in self.ROOTS.items():
            with self.subTest(n=n):
                self.assertEqual(merkle_root(H[:n]).hex(), want)

    def test_the_empty_root_is_sha256_of_nothing(self):
        """Checks the IMPLEMENTATION, not this file's own table.

        The first version compared `self.ROOTS[0]` to `hashlib`, which touches no
        verifier code at all and survived every mutation — including one that
        broke `empty_root()` itself. A transcription check dressed as a
        behavioural one. Found by review.
        """
        self.assertEqual(merkle_root([]).hex(), hashlib.sha256(b"").hexdigest())
        self.assertEqual(merkle_root([]).hex(), self.ROOTS[0])

    def test_one_leaf_is_unwrapped(self):
        """Separates RFC 6962 from a tree that wraps a lone leaf in a node."""
        self.assertEqual(merkle_root(H[:1]), H[0])

    def test_three_is_not_the_duplicate_the_odd_node_tree(self):
        """CVE-2012-2459's shape. Bitcoin duplicates the lone final node; RFC
        6962 promotes it, which is why the leaf count is part of the root."""
        bitcoinish = hashlib.sha256(
            b"\x01" + merkle_root(H[:2]) + hashlib.sha256(b"\x01" + H[2] + H[2]).digest()
        ).hexdigest()
        self.assertNotEqual(merkle_root(H[:3]).hex(), bitcoinish)


class SpecSection13_6_AuditPaths(unittest.TestCase):
    PATHS = {
        (3, 0): ["02" * 32, "03" * 32],
        (3, 1): ["01" * 32, "03" * 32],
        (3, 2): ["b331da6ec49d4547d9942a6727e5123f69bed5a0b97ac171cfbfd6201431fcfa"],
        (5, 3): ["03" * 32,
                 "b331da6ec49d4547d9942a6727e5123f69bed5a0b97ac171cfbfd6201431fcfa",
                 "05" * 32],
        (7, 6): ["1c6837796d5cc9ba332d6fb7d52665c61658332880844e2d6e85e3c8eb0b6630",
                 "c3e6c58c4802de670cf839d693e04ffc7c0e91c32ea81586e0dcb9433a9a2c30"],
    }

    def test_every_path(self):
        for (n, i), want in self.PATHS.items():
            with self.subTest(n=n, i=i):
                self.assertEqual([x.hex() for x in inclusion_proof(i, H[:n])], want)


DAILY = {
    "seq": 1, "prevEntryHash": None, "merkleRoot": "11" * 32, "leafCount": 3,
    "salt": "22" * 32, "publishedAt": 1787260664590, "formatVersion": 1,
    "entryType": "daily_root", "correctsSeq": 0, "correctionReason": "",
    "entryHash": "00" * 32,
}


def _hash(overrides):
    entry = parse_entry(dict(DAILY, **overrides))
    check_coherence(entry)
    return entry_hash(entry)


class SpecSection13_7_EntryHashes(unittest.TestCase):
    def test_genesis_daily(self):
        self.assertEqual(
            _hash({}),
            "528fe9110758ff1476553d8bac371446169fd798de6f71d8ed90882c4dfa06f9",
        )

    def test_empty_tree(self):
        self.assertEqual(
            _hash({"leafCount": 0, "merkleRoot": hashlib.sha256(b"").hexdigest()}),
            "5bfbc354238f1dc7ed053145eb74b92c2f4fc6df6773aae3157b64795c57c7cb",
        )

    def test_correction_with_a_unicode_reason(self):
        """Pins the UTF-8 BYTE length prefix on correctionReason.

        The reason is 17 characters, 18 UTF-16 code units and 21 UTF-8 bytes.
        An implementation prefixing either of the first two produces a different
        hash, and §13.7 states all three numbers so the failure is legible.
        """
        reason = "omitted a card " + CP(0xE9) + CP(0x1F600)
        self.assertEqual((len(reason), len(reason.encode("utf-8"))), (17, 21))
        self.assertEqual(
            _hash({"seq": 5, "prevEntryHash": "33" * 32, "entryType": "correction",
                   "correctsSeq": 3, "correctionReason": reason}),
            "08cc0e8e5a10cabdebeb821d255e9899e5b5d3578c88289c383597c87a37a353",
        )

    def test_genesis_hashes_thirty_two_zero_bytes_not_an_absent_field(self):
        """§6.3: every entry hashes over the same field widths, so the first
        entry is not a special case a verifier has to be told about."""
        # `DAILY["seq"]` is already 1, so the first version of this compared
        # f(x) to f(x) and could not fail. Found by review.
        explicit_zero = _hash({})
        # And it is NOT what you get by omitting the predecessor's 32 bytes.
        without = hashlib.sha256(
            b"scorch:entry:v1"
            + bytes.fromhex(DAILY["merkleRoot"])
            + (1).to_bytes(8, "big") + (1787260664590).to_bytes(8, "big")
            + (3).to_bytes(8, "big") + (1).to_bytes(4, "big") + bytes([0])
            + (0).to_bytes(8, "big") + (0).to_bytes(4, "big")
            + (32).to_bytes(4, "big") + bytes.fromhex(DAILY["salt"])
        ).hexdigest()
        self.assertNotEqual(explicit_zero, without)


if __name__ == "__main__":
    unittest.main()
