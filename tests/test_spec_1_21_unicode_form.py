"""SPEC 1.21 - the Unicode form of hashed text (section 0, section 1 rules 8 and 9, section 2.2, section 6.3, section 13.26).

``fixtures/spec-1.21/vectors.json`` is the machine-readable half of section 13.26. Every
value in it was built from the prose with ``hashlib``, ``struct`` and ``json`` by
a script that imports neither this package nor the publisher's code, and that
wrote each SCJ document out by hand. This file holds the package to it.

Three things are held, and they are kept apart:

1. **This package hashes every string as received.** Two spellings of one text
   are two byte strings and two digests, in SCJ, as an object key, in card
   metadata, in an entry-set digest and in an entry preimage's
   ``correctionReason`` and tier names.
2. **This package asks nothing about a string's form.** It never normalises and
   never asks whether a string is normalised: the publisher's authoring rule
   (NFC, refused otherwise) is the publisher's, and a record that does not follow
   it is another record, never a finding. ``unicodedata`` is not imported
   anywhere in the package, and the hashes below are recomputed with
   ``unicodedata.normalize`` replaced by a function that raises.
3. **An unpaired surrogate has no bytes**, and is reported, not raised.

**No string in this file is pasted or written as an escape.** Each is built from
its code-point numbers, or read from the vectors file, which is pure ASCII: a
test about two spellings that render alike must not depend on what an editor, a
checkout or a tool did to the file on the way to the disk. The last class holds
this file, and the vectors, to that.
"""

import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import struct
import tempfile
import unicodedata
import unittest
from unittest import mock

import verifier
from verifier.__main__ import main
from verifier.canonical_json import SCJError, read_json, scj_bytes
from verifier.chain import MalformedEntry, check_coherence, entry_hash, parse_entry, unpaired_surrogate
from verifier.entry_set import entry_set_hash, entry_set_preimage
from verifier.hashes import HashFormatError, metadata_content_hash
from verifier.report import SPEC_VERSION

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS_PATH = os.path.join(ROOT, "fixtures", "spec-1.21", "vectors.json")

#: The SHA-256 of ``fixtures/spec-1.21/vectors.json``. The publisher's repository
#: holds a byte-for-byte copy and pins the same value, so the two cannot drift apart
#: unseen.
VECTORS_SHA256 = "274eaac18c2c1cbdcad69b962d6536a475dde8f2517d9695f9f364eace73ea47"

with io.open(VECTORS_PATH, "rb") as _handle:
    RAW = _handle.read()
VECTORS = json.loads(RAW.decode("ascii"))
STRING = {s["id"]: s for s in VECTORS["strings"]}


def text(string_id):
    return STRING[string_id]["text"]


def cp(*points):
    return "".join(chr(point) for point in points)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def _spec():
    with io.open(os.path.join(ROOT, "SPEC.md"), encoding="utf-8") as handle:
        return handle.read()


def _section(start, end):
    spec = _spec()
    return spec[spec.index(start):spec.index(end)] if end else spec[spec.index(start):]


COMPOSED = cp(0x4A, 0x6F, 0x73, 0xE9)            # Jos, then U+00E9
DECOMPOSED = cp(0x4A, 0x6F, 0x73, 0x65, 0x301)   # Jose, then U+0301
LONE = chr(0xD800)


# ---------------------------------------------------------------------------
# The vectors are what section 13.26 prints
# ---------------------------------------------------------------------------


class TestTheVectorsAreTheOnesSection13_26Prints(unittest.TestCase):
    def test_the_file_is_the_pinned_bytes_and_pure_ascii(self):
        self.assertEqual(sha256(RAW), VECTORS_SHA256)
        self.assertEqual([byte for byte in RAW if byte > 0x7E], [])

    def test_each_string_is_the_code_points_it_says(self):
        # The control for everything below: the JSON parser handed over the form
        # that was written, so a comparison of two spellings compares two spellings.
        self.assertEqual(len(VECTORS["strings"]), 14)
        for s in VECTORS["strings"]:
            with self.subTest(vector=s["id"]):
                self.assertEqual(["U+%04X" % ord(c) for c in s["text"]], s["codePoints"])

    def test_the_two_names_built_here_are_the_vectors_first_two(self):
        self.assertEqual(text("UT01"), COMPOSED)
        self.assertEqual(text("UT02"), DECOMPOSED)
        self.assertNotEqual(COMPOSED, DECOMPOSED)
        self.assertEqual(len(COMPOSED), 4)
        self.assertEqual(len(DECOMPOSED), 5)

    def test_every_string_row_of_the_section_is_the_manifest_s_in_order(self):
        section = _section("### 13.26 The Unicode form of hashed text (1.21)", None)
        rows = re.findall(r"^\| \*\*(UT\d\d)\*\* \| `([^`]+)` \| .*? \| `([0-9a-f]+)` \| `([0-9a-f]+)` \|", section, re.M)
        self.assertEqual([r[0] for r in rows], [s["id"] for s in VECTORS["strings"]])
        for (string_id, points, utf8_hex, lp_hex) in rows:
            with self.subTest(vector=string_id):
                self.assertEqual(points.split(" "), STRING[string_id]["codePoints"])
                self.assertEqual(utf8_hex, STRING[string_id]["utf8Hex"])
                self.assertEqual(lp_hex, STRING[string_id]["lpHex"])

    def test_every_metadata_and_entry_set_row_of_the_section_is_the_manifest_s(self):
        section = _section("### 13.26 The Unicode form of hashed text (1.21)", None)
        metadata = re.findall(r"^\| \*\*(UM\d\d)\*\* \| (UT\d\d) \| `(\w+)` \| `(sha256:[0-9a-f]{64})` \|", section, re.M)
        self.assertEqual(
            metadata,
            [(m["id"], m["uses"], m["field"], m["metadataContentHash"]) for m in VECTORS["metadata"]],
        )
        sets = re.findall(r"^\| \*\*(US\d\d)\*\* \| ([UT0-9, ]+) \| `([0-9a-f]+)` \| `(sha256:[0-9a-f]{64})` \|", section, re.M)
        self.assertEqual(
            sets,
            [(e["id"], ", ".join(e["identifiers"]), e["preimageHex"], e["entrySetHash"]) for e in VECTORS["entrySets"]],
        )

    def test_the_section_pastes_no_character_it_is_about(self):
        # section 13.1 records what happened when a vector table was pasted rather than
        # spelled: the vectors taught the opposite of the rule. Nothing above
        # U+007E in this section but the document's own punctuation.
        section = _section("### 13.26 The Unicode form of hashed text (1.21)", None)
        above = sorted({ch for ch in section if ord(ch) > 0x7E})
        self.assertEqual(above, sorted({chr(0xA7), chr(0x2014), chr(0x2013)}))
        for ch in section:
            self.assertEqual(unicodedata.combining(ch), 0)


# ---------------------------------------------------------------------------
# 1. Every string is hashed as received
# ---------------------------------------------------------------------------


class TestEveryStringIsHashedAsReceived(unittest.TestCase):
    def test_utf8_and_lp_are_the_string_s_code_points_as_they_are(self):
        for s in VECTORS["strings"]:
            with self.subTest(vector=s["id"]):
                data = s["text"].encode("utf-8")
                self.assertEqual(data.hex(), s["utf8Hex"])
                self.assertEqual((struct.pack(">I", len(data)) + data).hex(), s["lpHex"])

    def test_canonically_equivalent_spellings_are_different_bytes_every_pair(self):
        self.assertEqual(len(VECTORS["canonicallyEquivalent"]), 5)
        for group in VECTORS["canonicallyEquivalent"]:
            with self.subTest(group=group):
                self.assertEqual(len({STRING[i]["utf8Hex"] for i in group}), len(group))

    def test_the_groups_really_are_one_text_to_unicode(self):
        # The control: these are not arbitrary different strings. Under a Unicode
        # version that knows the characters, NFC maps every member to the first.
        # This is the only use of normalisation in this file, and it is a
        # statement about the vectors, never a step towards a hash.
        known = tuple(int(part) for part in unicodedata.unidata_version.split(".")[:2])
        for group in VECTORS["canonicallyEquivalent"]:
            if group == ["UT14", "UT13"] and known < (16, 0):
                continue
            with self.subTest(group=group):
                for member in group:
                    self.assertEqual(unicodedata.normalize("NFC", text(member)), text(group[0]))

    def test_scj_writes_every_metadata_document_as_received(self):
        self.assertEqual(len(VECTORS["metadata"]), 14)
        for m in VECTORS["metadata"]:
            with self.subTest(vector=m["id"]):
                self.assertEqual(scj_bytes(m["document"]).hex(), m["scjHex"])
                self.assertEqual("sha256:" + sha256(scj_bytes(m["document"])), m["metadataContentHash"])

    def test_the_metadata_hash_is_computed_for_every_document_whatever_the_publisher_would_do(self):
        # section 1 rule 9 (1.21): a verifier does not apply the publisher's rule. The
        # five documents a publisher refuses are hashed exactly like the rest.
        refused = [m for m in VECTORS["metadata"] if m["publisherIssues"] is False]
        self.assertEqual([m["id"] for m in refused], ["UM02", "UM04", "UM05", "UM07", "UM09"])
        for m in VECTORS["metadata"]:
            with self.subTest(vector=m["id"]):
                self.assertEqual(metadata_content_hash(m["document"]), m["metadataContentHash"])
        self.assertEqual(len({m["metadataContentHash"] for m in VECTORS["metadata"]}), 14)

    def test_a_metadata_document_read_from_json_bytes_keeps_its_form(self):
        # Through the package's own reader, as a document supplied by an operator
        # arrives: escaped JSON in, the same code points out, the same digest.
        for m in VECTORS["metadata"]:
            with self.subTest(vector=m["id"]):
                document = read_json(json.dumps(m["document"], ensure_ascii=True).encode("ascii"))
                self.assertEqual(metadata_content_hash(document), m["metadataContentHash"])
                literal = read_json(bytes.fromhex(m["scjHex"]))
                self.assertEqual(metadata_content_hash(literal), m["metadataContentHash"])

    def test_two_keys_that_render_alike_are_two_members(self):
        for v in VECTORS["scj"]:
            with self.subTest(vector=v["id"]):
                self.assertEqual(scj_bytes(v["value"]).hex(), v["scjHex"])
                self.assertEqual(sha256(scj_bytes(v["value"])), v["sha256"])
                self.assertEqual(len(v["value"]), 2)

    def test_an_entry_set_of_two_spellings_is_two_identifiers(self):
        for e in VECTORS["entrySets"]:
            with self.subTest(vector=e["id"]):
                identifiers = [text(i) for i in e["identifiers"]]
                self.assertEqual(
                    entry_set_preimage(e["entryType"], e["drawOpenSeq"], identifiers).hex(), e["preimageHex"]
                )
                self.assertEqual(entry_set_hash(e["entryType"], e["drawOpenSeq"], identifiers), e["entrySetHash"])
        self.assertEqual(len({e["entrySetHash"] for e in VECTORS["entrySets"]}), 3)

    def test_a_curly_and_a_straight_apostrophe_are_two_strings_under_every_form(self):
        for a, b in VECTORS["distinctCharacters"]:
            for form in ("NFC", "NFD", "NFKC", "NFKD"):
                with self.subTest(form=form):
                    self.assertNotEqual(unicodedata.normalize(form, text(a)), unicodedata.normalize(form, text(b)))
            by_use = {m["uses"]: m for m in VECTORS["metadata"]}
            self.assertNotEqual(by_use[a]["metadataContentHash"], by_use[b]["metadataContentHash"])


class TestACorrectionReasonAndATierNameAreHashedAsReceived(unittest.TestCase):
    """section 6.3 (1.21): text outside SCJ. The preimages are assembled here by hand,
    from section 6.3's prose, with ``hashlib`` as the oracle."""

    PREV = "ab" * 32
    ROOT_HEX = "cd" * 32
    SALT = "11" * 32

    def _correction(self, reason):
        # Entry format 1: section 6.3's base layout, no tierStats and no tail.
        preimage = (
            b"scorch:entry:v1"
            + bytes.fromhex(self.PREV)
            + bytes.fromhex(self.ROOT_HEX)
            + struct.pack(">Q", 2)          # seq
            + struct.pack(">Q", 1700000000000)  # publishedAt
            + struct.pack(">Q", 0)          # leafCount
            + struct.pack(">I", 1)          # formatVersion
            + bytes([1])                    # entryType: correction
            + struct.pack(">Q", 1)          # correctsSeq
            + struct.pack(">I", len(reason.encode("utf-8"))) + reason.encode("utf-8")
            + struct.pack(">I", 32) + bytes.fromhex(self.SALT)
        )
        entry = {
            "seq": 2,
            "entryHash": sha256(preimage),
            "prevEntryHash": self.PREV,
            "merkleRoot": self.ROOT_HEX,
            "leafCount": 0,
            "salt": self.SALT,
            "publishedAt": 1700000000000,
            "formatVersion": 1,
            "entryType": "correction",
            "correctsSeq": 1,
            "correctionReason": reason,
        }
        return entry, preimage

    def test_the_hand_built_preimage_is_the_package_s(self):
        # The control: if this layout were wrong, the two tests below would be
        # comparing this file with itself.
        entry, preimage = self._correction("a plain reason")
        self.assertEqual(entry_hash(parse_entry(entry, "entry")), sha256(preimage))

    def test_two_spellings_of_one_reason_are_two_entry_hashes(self):
        composed, composed_preimage = self._correction("reissued as " + COMPOSED)
        decomposed, decomposed_preimage = self._correction("reissued as " + DECOMPOSED)
        self.assertEqual(entry_hash(parse_entry(composed, "entry")), sha256(composed_preimage))
        self.assertEqual(entry_hash(parse_entry(decomposed, "entry")), sha256(decomposed_preimage))
        self.assertNotEqual(composed["entryHash"], decomposed["entryHash"])
        # The length prefix counts bytes: 17 against 18.
        self.assertIn(struct.pack(">I", 17) + ("reissued as " + COMPOSED).encode("utf-8"), composed_preimage)
        self.assertIn(struct.pack(">I", 18) + ("reissued as " + DECOMPOSED).encode("utf-8"), decomposed_preimage)

    def test_an_entry_published_with_one_spelling_does_not_verify_under_the_other(self):
        # What normalising before hashing would do to an honest entry: recompute
        # the hash of a reason the publisher never committed.
        decomposed, _ = self._correction("reissued as " + DECOMPOSED)
        swapped = dict(decomposed, correctionReason="reissued as " + COMPOSED)
        self.assertNotEqual(entry_hash(parse_entry(swapped, "entry")), decomposed["entryHash"])


# ---------------------------------------------------------------------------
# 2. Nothing is asked about a string's form
# ---------------------------------------------------------------------------


class TestThePackageNeverNormalises(unittest.TestCase):
    def test_no_module_of_the_package_imports_unicodedata(self):
        package = os.path.dirname(verifier.__file__)
        read = 0
        for directory, _, files in os.walk(package):
            for name in files:
                if not name.endswith(".py"):
                    continue
                read += 1
                with io.open(os.path.join(directory, name), encoding="utf-8") as handle:
                    source = handle.read()
                with self.subTest(module=name):
                    self.assertIsNone(re.search(r"^\s*(?:import|from)\s+unicodedata\b", source, re.M))
                    self.assertNotIn(".normalize(", source.replace("unicodedata.normalize``", ""))
        # The count: a walk that read nothing would pass the assertions above.
        self.assertGreater(read, 20)

    def test_the_pattern_above_sees_an_import_when_there_is_one(self):
        self.assertIsNotNone(re.search(r"^\s*(?:import|from)\s+unicodedata\b", "import os\nimport unicodedata\n", re.M))
        self.assertIsNotNone(re.search(r"^\s*(?:import|from)\s+unicodedata\b", "    from unicodedata import normalize\n", re.M))

    def test_every_hash_reproduces_with_normalisation_made_impossible(self):
        def refuse(*_args, **_kwargs):
            raise AssertionError("the verifier normalised a string")

        with mock.patch.object(unicodedata, "normalize", refuse):
            for m in VECTORS["metadata"]:
                self.assertEqual(metadata_content_hash(m["document"]), m["metadataContentHash"])
            for v in VECTORS["scj"]:
                self.assertEqual(scj_bytes(v["value"]).hex(), v["scjHex"])
            for e in VECTORS["entrySets"]:
                self.assertEqual(
                    entry_set_hash(e["entryType"], e["drawOpenSeq"], [text(i) for i in e["identifiers"]]),
                    e["entrySetHash"],
                )
            # And the control: the patch is live, so a call would have been seen.
            with self.assertRaises(AssertionError):
                unicodedata.normalize("NFC", "a")

    def test_text_that_is_not_nfc_is_never_refused(self):
        for m in VECTORS["metadata"]:
            if m["publisherIssues"] is not True:
                with self.subTest(vector=m["id"]):
                    # No HashFormatError, no SCJError: it is a record like any other.
                    self.assertEqual(metadata_content_hash(m["document"]), m["metadataContentHash"])
        # A set holding both spellings is two entries, not one identifier twice.
        both = next(e for e in VECTORS["entrySets"] if len(e["identifiers"]) == 2)
        self.assertEqual(
            entry_set_hash(both["entryType"], both["drawOpenSeq"], [text(i) for i in both["identifiers"]]),
            both["entrySetHash"],
        )

    def test_the_one_version_dependent_string_has_one_set_of_bytes(self):
        dependent = [s for s in VECTORS["strings"] if s["authoring"] == "depends_on_unicode_version"]
        self.assertEqual([s["id"] for s in dependent], ["UT13"])
        self.assertEqual(dependent[0]["text"].encode("utf-8").hex(), "f0909792cc87")
        # What this interpreter's own tables say of it depends on their version -
        # which is the reason no verdict here may ask them.
        known = tuple(int(part) for part in unicodedata.unidata_version.split(".")[:2])
        is_nfc = unicodedata.normalize("NFC", dependent[0]["text"]) == dependent[0]["text"]
        self.assertEqual(is_nfc, known < (16, 0))
        by_use = {m["uses"]: m for m in VECTORS["metadata"]}
        self.assertIsNone(by_use["UT13"]["publisherIssues"])
        self.assertEqual(metadata_content_hash(by_use["UT13"]["document"]), by_use["UT13"]["metadataContentHash"])


# ---------------------------------------------------------------------------
# 3. An unpaired surrogate has no bytes, and is reported
# ---------------------------------------------------------------------------


class TestAnUnpairedSurrogateIsReportedNotRaised(unittest.TestCase):
    def test_the_vectors_file_carries_one_and_an_ordinary_parser_hands_it_over(self):
        self.assertEqual(VECTORS["unpairedSurrogate"]["text"], LONE)
        self.assertEqual(read_json(b'"' + b"\\" + b'ud800"'), LONE)
        with self.assertRaises(UnicodeEncodeError):
            LONE.encode("utf-8")

    def test_the_question_is_asked_of_surrogates_only(self):
        self.assertIsNone(unpaired_surrogate(""))
        self.assertIsNone(unpaired_surrogate(COMPOSED))
        self.assertIsNone(unpaired_surrogate(DECOMPOSED))          # not NFC, and not this function's business
        self.assertIsNone(unpaired_surrogate(chr(0x1F600)))        # a supplementary character is one code point here
        self.assertEqual(unpaired_surrogate("ab" + LONE), "U+D800 at index 2")
        self.assertEqual(unpaired_surrogate(chr(0xDFFF)), "U+DFFF at index 0")

    def test_scj_and_the_metadata_hash_refuse_one(self):
        with self.assertRaises(SCJError):
            scj_bytes({"name": LONE})
        with self.assertRaises(HashFormatError):
            metadata_content_hash({"formatVersion": 1, "name": LONE, "rarity": "common", "editionCap": None})

    def test_an_entry_set_identifier_holding_one_is_refused(self):
        with self.assertRaises(ValueError):
            entry_set_hash("draw_snapshot", 2, [LONE])

    def test_a_correction_reason_holding_one_is_malformed(self):
        entry, _ = TestACorrectionReasonAndATierNameAreHashedAsReceived()._correction("a plain reason")
        entry["correctionReason"] = "reason " + LONE
        parsed = parse_entry(entry, "entry")
        with self.assertRaises(MalformedEntry) as raised:
            check_coherence(parsed)
        self.assertIn("correctionReason holds an unpaired surrogate (U+D800 at index 7)", str(raised.exception))
        with self.assertRaises(MalformedEntry):
            entry_hash(parsed)

    def _run(self, directory):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["--dir", directory, "--json"])
        return code, json.loads(out.getvalue()), err.getvalue()

    def _copy(self, relative):
        target = tempfile.mkdtemp(prefix="spec-1-21-")
        self.addCleanup(shutil.rmtree, target, ignore_errors=True)
        destination = os.path.join(target, "run")
        shutil.copytree(os.path.join(ROOT, "fixtures", relative), destination)
        return destination

    def _entries(self, directory):
        path = os.path.join(directory, "entries.json")
        with io.open(path, encoding="utf-8") as handle:
            document = json.load(handle)
        return path, document, (document["entries"] if isinstance(document, dict) else document)

    def _write(self, path, document):
        with io.open(path, "w", encoding="ascii") as handle:
            handle.write(json.dumps(document, ensure_ascii=True))

    def test_a_whole_run_reports_a_crafted_correction_reason_and_does_not_raise(self):
        # Until 1.21 this raised UnicodeEncodeError out of the run (section 8.2: a
        # crafted document MUST NOT be able to cause that).
        directory = self._copy("dev-chain")
        path, document, entries = self._entries(directory)
        entries[1]["entryType"] = "correction"
        entries[1]["correctsSeq"] = 1
        entries[1]["correctionReason"] = "reason " + LONE
        self._write(path, document)
        code, payload, _ = self._run(directory)
        self.assertEqual(payload["verdict"], "FAILED")
        self.assertEqual(code, payload["exitCode"])
        self.assertIn("correctionReason holds an unpaired surrogate", json.dumps(payload["findings"]))

    def test_a_whole_run_reports_a_crafted_tier_name_and_does_not_raise(self):
        directory = self._copy(os.path.join("spec-1.10", "r01-genesis-ladder-daily-root"))
        path, document, entries = self._entries(directory)
        target = [e for e in entries if e.get("tierStats")][-1]
        target["tierStats"][0]["tier"] = target["tierStats"][0]["tier"] + LONE
        self._write(path, document)
        code, payload, _ = self._run(directory)
        self.assertEqual(payload["verdict"], "FAILED")
        self.assertIn("tierStats[0].tier holds an unpaired surrogate", json.dumps(payload["findings"]))

    def test_the_same_runs_unedited_are_what_they_were(self):
        # The controls: the two refusals above come from the surrogate.
        for relative in ("dev-chain", os.path.join("spec-1.10", "r01-genesis-ladder-daily-root")):
            with self.subTest(fixture=relative):
                _, payload, _ = self._run(os.path.join(ROOT, "fixtures", relative))
                self.assertNotIn("unpaired surrogate", json.dumps(payload["findings"]))
                self.assertNotEqual(payload["verdict"], "FAILED")

    def test_a_tier_name_in_two_spellings_is_hashed_as_each(self):
        # Not a refusal: a tier name that is not NFC is a name, and the entry
        # hash is over its bytes. An unknown name skips the ladder check only.
        directory = self._copy(os.path.join("spec-1.10", "r01-genesis-ladder-daily-root"))
        _, _, entries = self._entries(directory)
        target = [e for e in entries if e.get("tierStats")][-1]
        hashes = []
        for name in (COMPOSED, DECOMPOSED):
            edited = json.loads(json.dumps(target))
            edited["tierStats"] = [dict(edited["tierStats"][0], tier=name, cards=edited["leafCount"])]
            hashes.append(entry_hash(parse_entry(edited, "entry")))
        self.assertNotEqual(hashes[0], hashes[1])


# ---------------------------------------------------------------------------
# The prose, the version, and this file
# ---------------------------------------------------------------------------


class TestTheProse(unittest.TestCase):
    def test_the_version_and_the_box(self):
        spec = _spec()
        self.assertEqual(SPEC_VERSION, "1.37")
        self.assertIn("**Version:** 1.37.", spec[:200])
        self.assertRegex(spec, r"(?m)^\| 1\.21 \| ")

    def test_section_0_defines_utf8_once_for_every_string(self):
        conventions = " ".join(_section("## 0. Conventions", "### 0.1 ").split())
        self.assertIn("`utf8(s)` is the UTF-8 encoding of the string `s`", conventions)
        self.assertIn("No Unicode normalisation (NFC, NFD, NFKC or NFKD)", conventions)
        self.assertIn("MUST be rejected wherever `utf8` is asked of it", conventions)

    def test_rule_9_keeps_its_first_sentences_and_states_the_publisher_s_form(self):
        rule = " ".join(_section("9. **No Unicode normalisation is applied.**", "10. The result is interpreted").split())
        # What 1.1 said, kept word for word.
        self.assertIn("**No Unicode normalisation is applied.** Strings are hashed as received.", rule)
        self.assertIn("A verifier MUST NOT normalise before hashing.", rule)
        self.assertIn("MUST NOT change the form of an already-issued card's text", rule)
        # What 1.21 adds.
        self.assertIn("a publisher MUST NOT issue a metadata object in which any string is not well-formed Unicode in Normalization Form C", rule)
        self.assertIn("MUST NOT convert", rule)
        self.assertIn("**NFC, and not NFKC.**", rule)
        self.assertIn("A verifier MUST NOT apply the publisher's rule.", rule)
        self.assertIn("No verdict this document defines depends on a Unicode version, and none may.", rule)
        # The SHOULD it replaced is gone as a rule and kept as history.
        self.assertNotIn("A publisher SHOULD emit NFC and MUST NOT", rule)
        self.assertIn("Until 1.21 this rule said only that a publisher SHOULD emit NFC", rule)

    def test_rule_9_holds_every_other_hashed_string_to_the_same_form_since_1_31(self):
        # Until 1.31 a SHOULD, "This document does not require it of them".
        rule = " ".join(_section("9. **No Unicode normalisation is applied.**", "10. The result is interpreted").split())
        self.assertIn("**MUST be issued the same way (1.31)**", rule)
        self.assertNotIn("SHOULD be issued the same way", rule)
        self.assertNotIn("does not require it of them", rule)
        # And it is still the publisher's rule alone.
        self.assertIn("A verifier relies on it for none.", rule)

    def test_no_earlier_section_13_heading_moved(self):
        headings = re.findall(r"^### (13\.\d+) ", _spec(), re.M)
        # 13.27 since SPEC 1.22; the twenty-six before it are where they were.
        # and 13.28 since SPEC 1.23, 13.29 since SPEC 1.24, 13.30 since SPEC 1.25
        # 13.31 since SPEC 1.26, 13.32 since SPEC 1.27, 13.33 since SPEC 1.28 and 13.34 since
        # SPEC 1.29, 13.35 since SPEC 1.32, 13.36 since SPEC 1.34, and 13.37 since SPEC 1.37.
        self.assertEqual(headings, ["13.%d" % n for n in range(1, 38)])

    def test_the_readme_and_the_fixture_readme_name_the_vectors(self):
        with io.open(os.path.join(ROOT, "IMPLEMENTATION.md"), encoding="utf-8") as handle:
            readme = handle.read()
        self.assertIn("`fixtures/spec-1.21/`", readme)
        self.assertIn("tests/test_spec_1_21_unicode_form.py", readme)
        with io.open(os.path.join(ROOT, "fixtures", "spec-1.21", "README.md"), encoding="utf-8") as handle:
            fixture_readme = handle.read()
        self.assertIn(VECTORS_SHA256, fixture_readme)


class TestThisFileCannotBeChangedByAToolThatRewritesText(unittest.TestCase):
    def test_this_file_is_pure_ascii(self):
        with io.open(os.path.abspath(__file__).replace(".pyc", ".py"), "rb") as handle:
            source = handle.read()
        self.assertEqual([offset for offset, byte in enumerate(source) if byte > 0x7E], [])


if __name__ == "__main__":
    unittest.main()
