"""SPEC 1.23 - the capped supply (sections 6.2p to 6.2u, 11.18, 12's C16 and C17, 13.28).

SPEC 1.23 is the document and its vectors. This file holds the vectors' own bytes and
implements nothing: there is no outcome engine here, and none of section 6.2s's order of
questions. The package implements 1.23 since it was written, and
``tests/test_spec_1_23_supply.py`` holds the runtime to these vectors; until then no
verifier in this repository implemented it. What is held here, kept apart:

1. **The vectors are the ones the document prints and the generator builds.** The
   manifest is pinned by digest, every file it lists is on disk with the digest it
   states, ``fixtures/spec-1.23/generate.py`` rebuilds all of them byte for byte, and
   every value section 13.28 prints is the manifest's.
2. **The arithmetic of the printed preimages**, recomputed here with ``hashlib`` alone
   from the segments the manifest gives: the three derived values of section 6.2p, the
   slot tree, the roster document and three format-6 entry hashes. This is a second
   construction by the same author - spec against code, not independence.
3. **What each defect is made of.** A repeated tag really is on the entries the
   manifest names; a forged tag really is not the secret's; a card rostered twice really
   is one series and card code under two editionIds and two metadata hashes; a
   supersession out of place really stands after no carrier. Structure, never a verdict.
4. **Nothing earlier moved, and the 1.22 package says so honestly.** While the package
   conforms to 1.22 it reads every honest format-6 directory as INCOMPLETE with no
   integrity finding - an unsupported format is capability, never a forged log.

This file is ASCII.
"""

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
import struct
import unittest

import verifier
from verifier.__main__ import main

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, "fixtures", "spec-1.23")
MANIFEST_PATH = os.path.join(FIXTURES, "MANIFEST.json")

#: The SHA-256 of ``fixtures/spec-1.23/MANIFEST.json``, as its README gives it. A
#: changed vector is a changed contract, and changes here first.
MANIFEST_SHA256 = "20b9a947037d7b182eb8e9fc7bd90652fd2b6411155d46715fc23155dfb7b364"

with io.open(MANIFEST_PATH, "rb") as _handle:
    RAW = _handle.read()
MANIFEST = json.loads(RAW.decode("ascii"))
VECTORS = MANIFEST["vectors"]
HASHES = MANIFEST["hashVectors"]
BY_ID = {v["id"]: v for v in VECTORS}

OUTCOMES = {
    "not_superseded", "superseded", "issued", "conflict", "failed", "malformed", "incomplete", "unavailable",
}
REASONS = {
    "failed": {
        "issuance-entry", "roster-entry", "predecessor-entry", "order", "slot", "slot-commitment",
        "predecessor-commitment", "opening-tag", "superseded-before-issue",
    },
    "conflict": {"opening-tag-repeated", "closing-tag-repeated", "edition-rostered-twice",
                 "card-rostered-twice", "roster-record"},
}


def _sha(data):
    return hashlib.sha256(data).digest()


def _read(case, name):
    with io.open(os.path.join(FIXTURES, case["dir"], name), "rb") as handle:
        return handle.read()


def _entries(case):
    return json.loads(_read(case, "entries.json"))["entries"]


def _spec():
    with io.open(os.path.join(ROOT, "SPEC.md"), encoding="utf-8") as handle:
        return handle.read()


def _section_13_28():
    spec = _spec()
    # To the end of the document until SPEC 1.24 put section 13.29 after it.
    return spec[spec.index("### 13.28 The capped supply (1.23)"):spec.index("### 13.29 ")]


def _generator():
    path = os.path.join(FIXTURES, "generate.py")
    spec = importlib.util.spec_from_file_location("spec_1_23_generate", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestTheFilesAreTheOnesPinned(unittest.TestCase):
    def test_the_manifest_is_the_one_its_readme_pins(self):
        self.assertEqual(hashlib.sha256(RAW).hexdigest(), MANIFEST_SHA256)
        with io.open(os.path.join(FIXTURES, "README.md"), encoding="utf-8") as handle:
            self.assertIn("`%s`" % MANIFEST_SHA256, handle.read())

    def test_every_listed_file_is_on_disk_with_its_digest_and_no_other_is(self):
        self.assertEqual(len(VECTORS), 76)
        self.assertEqual(sum(1 for v in VECTORS if v["id"].startswith("G")), 12)
        self.assertEqual(sum(1 for v in VECTORS if v["id"].startswith("X")), 64)
        # The cases added or changed for the findings of the two independent reviews.
        self.assertEqual(sorted(v["id"] for v in VECTORS if v["reviewFinding"] == "B1"),
                         ["G10", "X20b", "X20c", "X20d", "X20e", "X20f", "X20g", "X20h", "X20i", "X20j"])
        self.assertEqual(sorted(v["id"] for v in VECTORS if v["reviewFinding"] == "B2"),
                         ["G08", "G09", "X32", "X33"])
        self.assertEqual(sorted(v["id"] for v in VECTORS if v["reviewFinding"] == "R2-1"),
                         ["G11", "G12", "X33b"])
        self.assertEqual(sorted(v["id"] for v in VECTORS if v["reviewFinding"] == "R2-2"),
                         ["X30b", "X34", "X35", "X36", "X37"])
        for case in VECTORS:
            with self.subTest(vector=case["id"]):
                folder = os.path.join(FIXTURES, case["dir"])
                self.assertEqual(sorted(os.listdir(folder)), sorted(case["files"]))
                for name, digest in case["files"].items():
                    self.assertEqual(hashlib.sha256(_read(case, name)).hexdigest(), digest, name)
        on_disk = sorted(n for n in os.listdir(FIXTURES) if os.path.isdir(os.path.join(FIXTURES, n))
                         and n != "__pycache__")
        self.assertEqual(on_disk, sorted(v["dir"] for v in VECTORS))

    def test_the_generator_rebuilds_every_file_byte_for_byte(self):
        built = _generator().build()
        self.assertEqual(built["MANIFEST.json"], RAW)
        self.assertEqual(len(built), 1 + sum(len(v["files"]) for v in VECTORS))
        for rel, data in built.items():
            with io.open(os.path.join(FIXTURES, rel), "rb") as handle:
                self.assertEqual(handle.read(), data, rel)

    def test_the_generator_imports_neither_the_verifier_nor_a_publisher(self):
        with io.open(os.path.join(FIXTURES, "generate.py"), encoding="ascii") as handle:
            source = handle.read()
        imported = set(re.findall(r"^(?:import|from)\s+([A-Za-z_][\w.]*)", source, re.M))
        self.assertEqual(imported, {"hashlib", "json", "os", "struct", "sys"})

    def test_every_file_is_ascii(self):
        for case in VECTORS:
            for name in case["files"]:
                _read(case, name).decode("ascii")
        RAW.decode("ascii")

    def test_the_expectations_use_only_section_6_2s_s_words(self):
        for case in VECTORS:
            expect = case["expect"]
            self.assertEqual(expect["head"]["status"], "supplied", case["id"])
            self.assertIn(expect["verdict"], ("VERIFIED", "FAILED", "INCOMPLETE"))
            for row in expect["evidence"]:
                with self.subTest(vector=case["id"], file=row["file"]):
                    self.assertIn(row["outcome"], OUTCOMES)
                    if row["outcome"] in REASONS:
                        self.assertIn(row["reason"], REASONS[row["outcome"]])
                    else:
                        self.assertNotIn("reason", row)
                    self.assertIn(row["file"], case["files"])
                    self.assertEqual(row["issuanceSeq"] is None, row["outcome"] == "malformed")
        # Every outcome and every reason section 6.2s defines but two has a vector. The two:
        # issuance-entry and roster-entry, the type questions asked of Z and R, which
        # predecessor-entry (X12) asks of S in the same step.
        seen = {row["outcome"] for case in VECTORS for row in case["expect"]["evidence"]}
        self.assertEqual(seen, OUTCOMES)
        reasons = {row["reason"] for case in VECTORS for row in case["expect"]["evidence"] if "reason" in row}
        self.assertEqual((REASONS["failed"] | REASONS["conflict"]) - reasons, {"issuance-entry", "roster-entry"})


class TestTheArithmeticSection13_28Prints(unittest.TestCase):
    """Each printed digest, from the printed segments, with hashlib alone."""

    def _concat(self, block):
        data = b"".join(bytes.fromhex(hexed) for _, hexed in block["segments"])
        self.assertEqual(len(data), block["bytes"])
        return data

    def test_the_three_derived_values(self):
        tag, commit, generation = HASHES["openingTag"], HASHES["openingCommitment"], HASHES["generationCommitment"]
        secret = bytes.fromhex(tag["openingSecret"])
        self.assertEqual(len(secret), 32)
        self.assertEqual(self._concat(tag), b"scorch:supply:open-tag:v1" + secret)
        self.assertEqual(self._concat(commit), b"scorch:supply:open-commit:v1" + secret)
        self.assertEqual((tag["bytes"], commit["bytes"], generation["bytes"]), (57, 60, 147))
        self.assertEqual(_sha(self._concat(tag)).hex(), tag["openingTag"])
        self.assertEqual(_sha(self._concat(commit)).hex(), commit["openingCommitment"])
        slot = generation["slot"]
        expected = (
            b"scorch:supply:generation:v1"
            + struct.pack(">I", 36) + slot["editionId"].encode("ascii")
            + struct.pack(">Q", slot["serialNo"])
            + struct.pack(">Q", slot["generation"])
            + bytes.fromhex(commit["openingCommitment"])
            + bytes.fromhex(generation["segments"][5][1])
        )
        self.assertEqual(self._concat(generation), expected)
        self.assertEqual(_sha(expected).hex(), generation["generationCommitment"])
        # The two hashes of one secret are two values, and neither is the secret's own digest.
        self.assertEqual(len({tag["openingTag"], commit["openingCommitment"], _sha(secret).hex()}), 3)

    def test_the_slot_tree_and_every_audit_path(self):
        tree = HASHES["slotTree"]
        slots = tree["slots"]
        self.assertEqual([s["index"] for s in slots], list(range(tree["slotCount"])))
        leaves = [bytes.fromhex(s["slotLeafHash"]) for s in slots]
        for slot, leaf in zip(slots, leaves):
            self.assertEqual(_sha(b"\x00" + bytes.fromhex(slot["generationCommitment"])), leaf)

        def node(left, right):
            return _sha(b"\x01" + left + right)

        # Five leaves, section 5.1's split at 4: ((0,1),(2,3)),4.
        root = node(node(node(leaves[0], leaves[1]), node(leaves[2], leaves[3])), leaves[4])
        self.assertEqual(root.hex(), tree["slotRoot"])
        self.assertEqual(slots[4]["auditPath"], [node(node(leaves[0], leaves[1]), node(leaves[2], leaves[3])).hex()])
        self.assertEqual(slots[2]["auditPath"], [leaves[3].hex(), node(leaves[0], leaves[1]).hex(), leaves[4].hex()])

    def test_the_roster_document_and_its_digest(self):
        block = HASHES["rosterDocument"]
        data = block["text"].encode("ascii")
        self.assertEqual(len(data), block["bytes"])
        self.assertEqual(_sha(data).hex(), block["sha256"])
        self.assertEqual(data, _read(BY_ID["G01"], "commitment-2.json"))
        doc = json.loads(data)
        self.assertEqual(sorted(doc), ["commitment", "documentVersion", "editions", "slotCount", "slotRoot"])
        self.assertEqual(doc["slotCount"], sum(e["editionCap"] for e in doc["editions"]))
        self.assertEqual(doc["slotRoot"], HASHES["slotTree"]["slotRoot"])
        ids = [e["editionId"] for e in doc["editions"]]
        self.assertEqual(ids, sorted(ids))
        # Each row names its card, in the row's two alphabets, and no card is named twice.
        for row in doc["editions"]:
            self.assertEqual(sorted(row), ["artworkContentHash", "cardCode", "editionCap", "editionId",
                                           "metadataContentHash", "seriesSlug"])
            self.assertRegex(row["cardCode"], r"\A[A-Z0-9-]+\Z")
            self.assertRegex(row["seriesSlug"], r"\A[a-z0-9-]+\Z")
            stated = MANIFEST["editions"][row["editionId"]]["metadata"]
            self.assertEqual((row["seriesSlug"], row["cardCode"], row["editionCap"]),
                             (stated["seriesSlug"], stated["cardCode"], stated["editionCap"]))
        cards = [(e["seriesSlug"], e["cardCode"]) for e in doc["editions"]]
        self.assertEqual(len(set(cards)), len(cards))
        # It is its own SCJ serialization: sorted members, no whitespace.
        self.assertEqual(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("ascii"), data)
        self.assertEqual(HASHES["rosterEntry"]["entry"]["merkleRoot"], block["sha256"])

    def test_four_format_6_entry_hashes_of_204_bytes(self):
        for name, entry_type, byte in (("rosterEntry", "supply_roster", 8), ("issuanceEntry", "card_issuance", 5),
                                       ("supersessionEntry", "card_supersession", 9),
                                       ("coverSupersessionEntry", "card_supersession", 9)):
            with self.subTest(entry=name):
                block = HASHES[name]
                entry = block["entry"]
                self.assertEqual((entry["formatVersion"], entry["entryType"]), (6, entry_type))
                data = self._concat(block)
                self.assertEqual(len(data), 204)
                self.assertEqual(_sha(data).hex(), entry["entryHash"])
                segments = dict(block["segments"])
                self.assertEqual(segments["u32(formatVersion)"], "00000006")
                self.assertEqual(segments["u8(entryType)"], "%02x" % byte)
                self.assertEqual(segments["lp(bytes32(supplyTag))"], "00000020" + entry["supplyTag"])
                self.assertEqual(block["segments"][-1][0], "lp(bytes32(supplyTag))")
                self.assertEqual(block["segments"][-2], ["u64(drawOpenSeq)", "00" * 8])
        self.assertEqual(HASHES["rosterEntry"]["entry"]["supplyTag"], "00" * 32)
        self.assertEqual(HASHES["issuanceEntry"]["entry"]["supplyTag"], HASHES["openingTag"]["openingTag"])
        # A supersession and a cover are one type, one layout and one length: what tells them
        # apart is in no segment. The supersession's tag is a closing tag evidence names.
        real, cover = HASHES["supersessionEntry"], HASHES["coverSupersessionEntry"]
        self.assertEqual([name for name, _ in real["segments"]], [name for name, _ in cover["segments"]])
        self.assertEqual([len(h) for _, h in real["segments"]], [len(h) for _, h in cover["segments"]])
        chain = HASHES["evidenceOfGeneration3"]["chain"]
        self.assertEqual(real["entry"]["supplyTag"], chain[0]["closingTag"])
        self.assertEqual(real["entry"]["merkleRoot"], chain[1]["generationCommitment"])
        self.assertNotIn(cover["entry"]["supplyTag"], [g["closingTag"] for g in chain])

    def test_the_roster_record_comparisons_are_what_their_objects_hash_to(self):
        rows = {row["id"]: row for row in MANIFEST["rosterRecordComparisons"]}
        self.assertEqual(sorted(rows), ["Y01", "Y02", "Y03", "Y04", "Y05", "Y06"])
        seen = set()
        for row in rows.values():
            obj, stated = row["object"], row["rosterRow"]
            digest = "sha256:" + _sha(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("ascii")).hex()
            if digest != stated["metadataContentHash"]:
                expected, differs = "not compared", []
            elif obj["formatVersion"] != 2:
                expected, differs = "differs", ["formatVersion"]
            else:
                differs = [m for m in ("cardCode", "editionCap", "seriesSlug") if obj[m] != stated[m]]
                expected = "differs" if differs else "agrees"
            self.assertEqual((row["expect"], row["differs"]), (expected, differs), row["id"])
            seen.update(differs)
        # Every member the comparison reads has a row in which it alone differs.
        self.assertEqual(seen, {"formatVersion", "cardCode", "editionCap", "seriesSlug"})


class TestWhatEachDefectIsMadeOf(unittest.TestCase):
    """Structure only: what is in the files. Never an outcome."""

    def _tags(self, case):
        tags = {}
        for entry in _entries(case):
            if entry.get("formatVersion") == 6 and entry.get("entryType") in ("card_issuance", "card_supersession"):
                tags.setdefault(entry.get("supplyTag"), []).append(entry["seq"])
        return tags

    def test_a_repeated_tag_is_on_exactly_the_entries_named(self):
        with_repeats = 0
        for case in VECTORS:
            expected = {r["supplyTag"]: r["seqs"] for r in case["expect"]["supplyScan"]["repeatedSupplyTags"]}
            found = {tag: seqs for tag, seqs in self._tags(case).items() if len(seqs) > 1}
            if case["expect"]["supplyScan"]["complete"]:
                self.assertEqual(found, expected, case["id"])
            with_repeats += bool(expected)
        # X06, X07, X08, X09 - and X25b, whose scan is not complete and whose repeat stands.
        self.assertEqual(with_repeats, 5)

    def test_honest_evidence_opens_its_entry_s_tag_and_a_forged_tag_does_not(self):
        def opens(case, name):
            doc = json.loads(_read(case, name))
            entry = _entries(case)[doc["issuanceSeq"] - 1]
            tag = _sha(b"scorch:supply:open-tag:v1" + bytes.fromhex(doc["openingSecret"])).hex()
            return tag == entry["supplyTag"]

        for row in BY_ID["G01"]["expect"]["evidence"]:
            self.assertTrue(opens(BY_ID["G01"], row["file"]), row["file"])
        self.assertFalse(opens(BY_ID["X04"], "supply-evidence-9.json"))
        self.assertTrue(opens(BY_ID["X05"], "supply-evidence-9.json"))
        self.assertFalse(opens(BY_ID["X05"], "supply-evidence-9-forged.json"))

    def test_one_chain_at_two_heads_and_one_document_twice(self):
        long_run, short_run = _entries(BY_ID["G01"]), _entries(BY_ID["G02"])
        self.assertEqual(short_run, long_run[:9])
        self.assertEqual(_read(BY_ID["G01"], "supply-evidence-3.json"), _read(BY_ID["G02"], "supply-evidence-3.json"))
        by_file = lambda case: {r["file"]: r["outcome"] for r in case["expect"]["evidence"]}
        self.assertEqual(by_file(BY_ID["G01"])["supply-evidence-3.json"], "superseded")
        self.assertEqual(by_file(BY_ID["G02"])["supply-evidence-3.json"], "not_superseded")
        twice = BY_ID["G05"]
        self.assertEqual(_read(twice, "supply-evidence-9.json"), _read(twice, "supply-evidence-9-copy.json"))
        self.assertEqual(twice["expect"]["distinctIssuancesEstablished"], 1)

    def test_a_disclosed_card_s_files_hold_nothing_of_its_pack_siblings(self):
        case = BY_ID["G04"]
        disclosure = case["expect"]["disclosure"]
        self.assertEqual(sorted(case["files"]), ["commitment-2.json", "entries.json", "leaf-set-5.json",
                                                 "supply-evidence-5.json"])
        everything = b"".join(_read(case, name) for name in case["files"])
        checked = 0
        for values in disclosure["valuesOfTheSiblingsThatAppearNowhereInTheDisclosedFiles"].values():
            for value in values.values():
                self.assertNotIn(value.encode("ascii"), everything)
                checked += 1
        self.assertEqual(checked, 5)
        # What IS public and says nothing: entry 3 was superseded at entry 10, whose supplyTag
        # is entry 3's closing tag. Only entry 3's own evidence joins the two.
        self.assertIn("publicAndUnlinked", disclosure)
        # The positive control: the disclosed card's own secret is there.
        own = json.loads(_read(case, "supply-evidence-5.json"))["openingSecret"]
        self.assertIn(own.encode("ascii"), everything)
        # And the pack is three issuances in a row, which the walk has always shown - each
        # now with its companion after it.
        self.assertEqual(disclosure["packEntries"], [3, 5, 7])
        types = [e["entryType"] for e in _entries(case)[2:8]]
        self.assertEqual(types, ["card_issuance", "card_supersession"] * 3)

    def test_no_public_value_of_one_generation_is_in_a_later_generation_s_evidence(self):
        case = BY_ID["G01"]
        entries = _entries(case)
        later = _read(case, "supply-evidence-15.json")
        for seq in (3, 11):   # the two earlier issuances of the same card
            self.assertNotIn(entries[seq - 1]["supplyTag"].encode("ascii"), later)
        for seq in (10, 14):   # their supersessions are named by seq, and their tags are not restated
            self.assertNotIn(entries[seq - 1]["supplyTag"].encode("ascii"), later)
        self.assertEqual([p["supersessionSeq"] for p in json.loads(later)["predecessors"]], [10, 14])
        self.assertEqual(case["expect"]["companions"]["real"], [10, 14])

    def test_a_generation_nine_has_eight_predecessors(self):
        case = BY_ID["G06"]
        doc = json.loads(_read(case, "supply-evidence-23.json"))
        self.assertEqual(len(doc["predecessors"]), 8)
        # Its eight predecessors are the eight companions that supersede; the other three
        # companions of the run are covers, and no evidence names one.
        real = case["expect"]["companions"]["real"]
        self.assertEqual([p["supersessionSeq"] for p in doc["predecessors"]], real)
        kinds = [e["entryType"] for e in _entries(case)]
        self.assertEqual(kinds.count("card_supersession"), len(real) + len(case["expect"]["companions"]["cover"]))
        self.assertEqual(kinds.count("card_supersession"), kinds.count("card_issuance"))


class TestOneCardOneCap(unittest.TestCase):
    """Review finding B1, as structure: what is in the roster documents. Never an outcome."""

    def _rows(self, case, seq):
        return json.loads(_read(case, "commitment-%d.json" % seq))["editions"]

    @staticmethod
    def _card(row):
        return (row["seriesSlug"], row["cardCode"])

    def test_the_review_s_counterexample_repeats_nothing_but_the_card(self):
        for vector_id, differing in (("X20d", "flavorText"), ("X20e", "editionCap")):
            with self.subTest(vector=vector_id):
                case = BY_ID[vector_id]
                first, second = self._rows(case, 2), self._rows(case, 30)
                shared = lambda key: {r[key] for r in first} & {r[key] for r in second}
                self.assertEqual(shared("editionId"), set())
                self.assertEqual(shared("metadataContentHash"), set())
                self.assertEqual({self._card(r) for r in first} & {self._card(r) for r in second},
                                 {("vector-series", "VEC-E2")})
                named = case["expect"]["supplyScan"]["cardsRosteredMoreThanOnce"]
                self.assertEqual(named, [{"seriesSlug": "vector-series", "cardCode": "VEC-E2", "rosterSeqs": [2, 30]}])
                self.assertEqual(case["expect"]["supplyScan"]["metadataRosteredMoreThanOnce"], [])
                # The two metadata objects are two section 2.2 objects that differ in one member.
                one = MANIFEST["editions"][[r for r in first if self._card(r) == ("vector-series", "VEC-E2")][0]["editionId"]]
                two = MANIFEST["editions"][second[0]["editionId"]]
                self.assertNotEqual(one["metadataContentHash"], two["metadataContentHash"])
                keys = set(one["metadata"]) | set(two["metadata"])
                self.assertEqual({k for k in keys if one["metadata"].get(k, None) != two["metadata"].get(k, None)
                                  or (k in one["metadata"]) != (k in two["metadata"])}, {differing})
                for edition in (one, two):
                    digest = _sha(json.dumps(edition["metadata"], sort_keys=True, separators=(",", ":")).encode("ascii"))
                    self.assertEqual("sha256:" + digest.hex(), edition["metadataContentHash"])

    def test_one_metadata_object_under_two_ids_and_a_row_that_misnames_its_card(self):
        honest, misnamed = BY_ID["X20b"], BY_ID["X20f"]
        for case in (honest, misnamed):
            first, second = self._rows(case, 2), self._rows(case, 30)
            self.assertEqual(len({r["metadataContentHash"] for r in first} & {r["metadataContentHash"] for r in second}), 1)
        self.assertEqual(len(honest["expect"]["supplyScan"]["cardsRosteredMoreThanOnce"]), 1)
        self.assertEqual(misnamed["expect"]["supplyScan"]["cardsRosteredMoreThanOnce"], [])
        self.assertEqual(self._card(self._rows(misnamed, 30)[0]), ("vector-series", "VEC-E7"))

    def test_two_cards_that_are_not_one(self):
        case = BY_ID["G10"]
        first, second = self._rows(case, 2), self._rows(case, 30)
        self.assertEqual({self._card(r) for r in first} & {self._card(r) for r in second}, set())
        self.assertIn("VEC-E2", {r["cardCode"] for r in first} & {r["cardCode"] for r in second})
        self.assertEqual(len({r["artworkContentHash"] for r in first} & {r["artworkContentHash"] for r in second}), 1)
        scan = case["expect"]["supplyScan"]
        self.assertTrue(scan["complete"])
        for key in ("editionsRosteredMoreThanOnce", "metadataRosteredMoreThanOnce", "cardsRosteredMoreThanOnce"):
            self.assertEqual(scan[key], [], key)

    def test_a_card_has_one_spelling_in_a_roster(self):
        for vector_id, member, alphabet in (("X20h", "cardCode", r"[A-Z0-9-]+"), ("X20i", "seriesSlug", r"[a-z0-9-]+")):
            with self.subTest(vector=vector_id):
                rows = self._rows(BY_ID[vector_id], 2)
                outside = [r[member] for r in rows if not re.fullmatch(alphabet, r[member])]
                self.assertEqual(len(outside), 1)
                # Folded to the alphabet's case, it is a card the honest roster names.
                honest = {r[member].lower().replace(" ", "-") for r in self._rows(BY_ID["G01"], 2)}
                self.assertIn(outside[0].lower().replace(" ", "-"), honest)
                self.assertEqual(BY_ID[vector_id]["expect"]["rosters"], [{"seq": 2, "document": "malformed"}])
        twice = self._rows(BY_ID["X20g"], 2)
        self.assertEqual(len({self._card(r) for r in twice}), 1)
        self.assertEqual(len({r["metadataContentHash"] for r in twice}), 2)

    def test_a_supplied_metadata_object_opens_its_row_s_hash_and_names_another_card(self):
        case = BY_ID["X20j"]
        obj = json.loads(_read(case, "metadata-3.json"))
        self.assertEqual(_read(case, "metadata-3.json"), json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("ascii"))
        leaf = json.loads(_read(case, "leaf-set-3.json"))["leaves"][0]
        row = [r for r in self._rows(case, 2) if r["editionId"] == leaf["editionId"]][0]
        digest = "sha256:" + _sha(_read(case, "metadata-3.json")).hex()
        self.assertEqual(digest, row["metadataContentHash"])
        self.assertEqual(digest, leaf["metadataContentHash"])
        self.assertEqual((obj["cardCode"], row["cardCode"]), ("VEC-E2", "VEC-E3"))
        self.assertEqual((obj["seriesSlug"], obj["editionCap"]), (row["seriesSlug"], row["editionCap"]))
        # Nothing a stranger holds shows it: no card, hash or edition is named twice.
        self.assertTrue(case["expect"]["supplyScan"]["complete"])
        self.assertEqual(case["expect"]["supplyScan"]["cardsRosteredMoreThanOnce"], [])
        # The positive control: in G10 the supplied objects say what their rows say.
        good = BY_ID["G10"]
        for pairing in good["expect"]["metadataObjects"]:
            obj = json.loads(_read(good, pairing["file"]))
            leaf = json.loads(_read(good, "leaf-set-%d.json" % pairing["forIssuanceSeq"]))["leaves"][0]
            rows = self._rows(good, 2) + self._rows(good, 30)
            row = [r for r in rows if r["editionId"] == leaf["editionId"]][0]
            self.assertEqual("sha256:" + _sha(_read(good, pairing["file"])).hex(), row["metadataContentHash"])
            self.assertEqual((obj["seriesSlug"], obj["cardCode"], obj["editionCap"]),
                             (row["seriesSlug"], row["cardCode"], row["editionCap"]))


class TestWhereASupersessionStands(unittest.TestCase):
    """Review finding B2, as structure: which entry stands beside which. Never an outcome."""

    #: The members section 6.1 defines at entry format 6.
    FORMAT_6_MEMBERS = {"seq", "prevEntryHash", "merkleRoot", "leafCount", "salt", "publishedAt",
                        "formatVersion", "entryType", "correctsSeq", "correctionReason", "tierStats",
                        "drawOpenSeq", "supplyTag", "entryHash"}

    @classmethod
    def _positions(cls, entries):
        """Section 6.2r's companion rule and envelope, read off a whole run: one companion
        after a format-6 card_issuance and twelve after a whole-ledger entry, each stamped
        with its carrier's publishedAt, salted with 32 bytes, and carrying nothing more."""
        rosters = [e["seq"] for e in entries if e["entryType"] == "supply_roster"]
        first = min(rosters) if rosters else None

        def owed(entry):
            if first is None or entry["seq"] <= first:
                return 0
            if entry["entryType"] == "card_issuance":
                return 1 if entry["formatVersion"] == 6 else 0
            return 12 if entry["entryType"] in ("daily_root", "correction") else 0

        found, index = [], 0
        while index < len(entries):
            entry, count = entries[index], owed(entries[index])
            if not count:
                if entry["entryType"] == "card_supersession":
                    found.append({"seq": entry["seq"], "rule": "supersession-not-a-companion"})
                index += 1
                continue
            got, index = 0, index + 1
            while index < len(entries) and got < count and entries[index]["entryType"] == "card_supersession":
                companion = entries[index]
                if companion["publishedAt"] != entry["publishedAt"]:
                    found.append({"seq": companion["seq"], "rule": "companion-published-at"})
                if len(bytes.fromhex(companion["salt"])) != 32:
                    found.append({"seq": companion["seq"], "rule": "companion-salt"})
                extra = sorted(set(companion) - cls.FORMAT_6_MEMBERS)
                if extra:
                    found.append({"seq": companion["seq"], "rule": "companion-member", "member": extra[0]})
                got, index = got + 1, index + 1
            if got < count and index < len(entries):
                found.append({"seq": entry["seq"], "rule": "carrier-without-companion", "companions": got})
        return sorted(found, key=lambda f: f["seq"])

    def test_every_whole_run_stands_as_its_expectation_says(self):
        checked = with_findings = 0
        for case in VECTORS:
            rule = case["expect"]["supplyScan"]["companionRule"]
            if not rule["checked"]:
                # A run that is not whole: the rule is not asked of it, and nothing is claimed.
                self.assertEqual(rule["findings"], [], case["id"])
                self.assertEqual(case["expect"]["supplyScan"]["incompleteBecause"], "the run is not whole")
                continue
            with self.subTest(vector=case["id"]):
                self.assertEqual(self._positions(_entries(case)), rule["findings"])
            checked += 1
            with_findings += bool(rule["findings"])
        self.assertEqual((checked, with_findings), (64, 8))
        self.assertEqual([f["seq"] for f in BY_ID["X32"]["expect"]["supplyScan"]["companionRule"]["findings"]], [9, 10, 11])
        self.assertEqual(BY_ID["X33"]["expect"]["supplyScan"]["companionRule"]["findings"],
                         [{"seq": 3, "rule": "carrier-without-companion", "companions": 0}])
        self.assertEqual(BY_ID["X33b"]["expect"]["supplyScan"]["companionRule"]["findings"],
                         [{"seq": 17, "rule": "carrier-without-companion", "companions": 11}])
        rules = {f["rule"] for case in VECTORS for f in case["expect"]["supplyScan"]["companionRule"]["findings"]}
        self.assertEqual(rules, {"carrier-without-companion", "supersession-not-a-companion",
                                 "companion-published-at", "companion-salt", "companion-member"})

    def test_the_marked_companions_are_the_run_s_supersessions_and_only_the_real_ones_are_named(self):
        for vector_id in ("G01", "G06", "G08", "G09", "G11", "G12"):
            with self.subTest(vector=vector_id):
                case = BY_ID[vector_id]
                marked = case["expect"]["companions"]
                entries = _entries(case)
                supersessions = [e["seq"] for e in entries if e["entryType"] == "card_supersession"]
                self.assertEqual(sorted(marked["real"] + marked["cover"]), supersessions)
                named = set()
                closing = set()
                for name in case["files"]:
                    if name.startswith("supply-evidence-"):
                        doc = json.loads(_read(case, name))
                        named.update(p["supersessionSeq"] for p in doc["predecessors"])
                        closing.add(doc["closingTag"])
                self.assertLessEqual(named, set(marked["real"]))
                for seq in marked["cover"]:
                    self.assertNotIn(entries[seq - 1]["supplyTag"], closing)

    def test_an_unwound_pack_and_no_unwound_pack_are_one_public_shape(self):
        unwound, quiet = BY_ID["G08"], BY_ID["G09"]
        self.assertEqual(unwound["expect"]["publication"]["samePublicShapeAs"], quiet["dir"])
        self.assertEqual(quiet["expect"]["publication"]["samePublicShapeAs"], unwound["dir"])
        one, two = _entries(unwound), _entries(quiet)
        self.assertEqual(len(one), len(two))
        random_looking = {"merkleRoot", "supplyTag", "entryHash", "prevEntryHash"}
        differing = set()
        for left, right in zip(one, two):
            self.assertEqual(sorted(left), sorted(right))
            for member in left:
                if left[member] != right[member]:
                    differing.add(member)
                    self.assertEqual(len(left[member]), len(right[member]))
        # Every member that differs is 32 bytes of hash or of randomness; no seq, type, format,
        # count or time does.
        self.assertTrue(differing)
        self.assertLessEqual(differing, random_looking)
        # In the unwound run three companions supersede, and they are the companions of the
        # carrier pack and not of the unwound one.
        publication = unwound["expect"]["publication"]
        self.assertEqual(unwound["expect"]["companions"]["real"], [seq + 1 for seq in publication["carrierPackEntries"]])
        self.assertEqual(quiet["expect"]["companions"]["real"], [])
        closing = [json.loads(_read(unwound, "supply-evidence-%d.json" % seq))["closingTag"]
                   for seq in publication["unwoundPackEntries"]]
        self.assertEqual([one[seq - 1]["supplyTag"] for seq in unwound["expect"]["companions"]["real"]], closing)
        for entry in two:
            self.assertNotIn(entry.get("supplyTag"), closing)

    def test_a_release_with_nothing_sold_and_no_release_are_one_public_shape(self):
        released, quiet = BY_ID["G11"], BY_ID["G12"]
        self.assertEqual(released["expect"]["publication"]["samePublicShapeAs"], quiet["dir"])
        one, two = _entries(released), _entries(quiet)
        self.assertEqual(len(one), len(two))
        differing = set()
        for left, right in zip(one, two):
            self.assertEqual(sorted(left), sorted(right))
            self.assertEqual(len(left["salt"]), len(right["salt"]))
            differing.update(m for m in left if left[m] != right[m])
        self.assertLessEqual(differing, {"merkleRoot", "supplyTag", "entryHash", "prevEntryHash", "salt"})
        self.assertTrue({"merkleRoot", "supplyTag"} <= differing)
        # The two scheduled entries, 27 and 40, two days apart: day 2's instant was missed and
        # not made up. Nothing was issued between them, and entry 40's twelve companions are
        # the twelve supersessions, all stamped with its moment.
        kinds = [e["entryType"] for e in one]
        self.assertEqual((kinds[26], kinds[39]), ("daily_root", "daily_root"))
        self.assertEqual(one[39]["publishedAt"] - one[26]["publishedAt"], 2 * 86400000)
        self.assertEqual(kinds[27:39] + kinds[40:52], ["card_supersession"] * 24)
        self.assertEqual(released["expect"]["companions"]["real"], list(range(41, 53)))
        self.assertEqual({one[n - 1]["publishedAt"] for n in range(41, 53)}, {one[39]["publishedAt"]})
        closing = {json.loads(_read(released, name))["closingTag"]: name
                   for name in ("supply-evidence-3.json", "supply-evidence-25.json")}
        superseded_at = {row["file"]: row["supersededAtSeq"] for row in released["expect"]["evidence"]
                         if row["outcome"] == "superseded"}
        for tag, name in closing.items():
            self.assertEqual(one[superseded_at[name] - 1]["supplyTag"], tag)
            self.assertNotIn(tag, [e["supplyTag"] for e in two if "supplyTag" in e])
        # The unit issued again names the supersession that freed it.
        again = json.loads(_read(released, "supply-evidence-53.json"))
        self.assertEqual([p["supersessionSeq"] for p in again["predecessors"]], [superseded_at["supply-evidence-3.json"]])

    def test_each_envelope_defect_is_one_member_of_chain_c(self):
        honest = _entries(BY_ID["G01"])
        for vector_id, seq, member in (("X34", 10, "publishedAt"), ("X35", 14, "salt"), ("X37", 4, "kind")):
            with self.subTest(vector=vector_id):
                edited = _entries(BY_ID[vector_id])
                self.assertEqual(len(edited), len(honest))
                self.assertEqual(edited[seq - 1]["entryType"], "card_supersession")
                changed = {m for m in set(edited[seq - 1]) | set(honest[seq - 1])
                           if edited[seq - 1].get(m) != honest[seq - 1].get(m)}
                self.assertEqual(changed - {"entryHash"}, {member})
                for before, after in zip(honest[:seq - 1], edited[:seq - 1]):
                    self.assertEqual(before, after)
        self.assertEqual(_entries(BY_ID["X34"])[9]["publishedAt"], honest[8]["publishedAt"] + 1)
        self.assertEqual(len(_entries(BY_ID["X35"])[13]["salt"]), 32)
        # The undefined member is not hashed: the entry reproduces exactly as G01's does.
        self.assertEqual(_entries(BY_ID["X37"])[3]["entryHash"], honest[3]["entryHash"])

    def test_the_leak_is_three_entries_that_would_not_otherwise_exist(self):
        leak, kept = BY_ID["X32"], BY_ID["G08"]
        kinds = [e["entryType"] for e in _entries(leak)]
        self.assertEqual(kinds[8:11], ["card_supersession"] * 3)
        self.assertEqual(kinds[7], "card_supersession")   # the pack's last companion: not a carrier
        # The same three closing tags as the conforming trace publishes, in a burst of their own.
        burst = [e["supplyTag"] for e in _entries(leak)[8:11]]
        riding = [_entries(kept)[seq - 1]["supplyTag"] for seq in kept["expect"]["companions"]["real"]]
        self.assertEqual(burst, riding)
        # And the arithmetic is the same: generation 2 names its predecessor in both.
        self.assertEqual(json.loads(_read(leak, "supply-evidence-12.json"))["predecessors"][0]["supersessionSeq"], 9)
        self.assertEqual(json.loads(_read(kept, "supply-evidence-15.json"))["predecessors"][0]["supersessionSeq"], 10)


class TestTheDocumentPrintsTheManifest(unittest.TestCase):
    def test_every_hex_value_section_13_28_prints_is_in_the_fixtures(self):
        section = _section_13_28()
        # The manifest, and chain C itself, whose table the section prints from G01's walk.
        known = RAW.decode("ascii") + "".join(
            _read(BY_ID["G01"], name).decode("ascii") for name in BY_ID["G01"]["files"])
        printed = set(re.findall(r"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])", section))
        self.assertGreater(len(printed), 50)
        for value in sorted(printed):
            self.assertIn(value, known, value)

    def test_the_case_table_is_the_manifest_s(self):
        section = _section_13_28()
        rows = re.findall(r"^\| \*\*([GX]\d\d[a-j]?)\*\* \| (.*?) \| .* \| (VERIFIED|FAILED|INCOMPLETE) \|$",
                          section, re.M)
        self.assertEqual([r[0] for r in rows], [v["id"] for v in VECTORS])
        for (vector_id, title, verdict), case in zip(rows, VECTORS):
            self.assertEqual(title, case["title"], vector_id)
            self.assertEqual(verdict, case["expect"]["verdict"], vector_id)

    def test_the_section_keeps_to_ascii_and_the_document_s_own_punctuation(self):
        above = sorted({ch for ch in _section_13_28() if ord(ch) > 0x7E})
        self.assertEqual(above, sorted({chr(0xA7), chr(0x2014), chr(0x2013)}))

    def test_the_header_the_box_and_the_new_sections(self):
        spec = _spec()
        self.assertIn("**Version:** 1.33.", spec[:200])
        self.assertIn("at format 6 for `card_issuance`, `supply_roster` and `card_supersession`", spec[:600])
        self.assertRegex(spec, r"(?m)^\| 1\.23 \| ")
        headings = re.findall(r"^### (6\.2[p-u]) ", spec, re.M)
        self.assertEqual(headings, ["6.2p", "6.2q", "6.2r", "6.2s", "6.2t", "6.2u"])
        self.assertIn("| `supply_roster` | 8 | 6 |", spec)
        self.assertIn("| `card_supersession` | 9 | 6 |", spec)
        self.assertIn("\n18. **A supply result shows", spec)
        self.assertIn("| **C16** |", spec)
        self.assertIn("| **C17** |", spec)


class TestThePackageStillConformsToTheRevisionBefore(unittest.TestCase):
    """SPEC 1.23 is the document only. These hold until the package implements it."""

    def setUp(self):
        if verifier.SPEC_VERSION != "1.22":
            self.skipTest("the package no longer conforms to 1.22: WITNESS-1.22.json is history")

    def test_the_witness_names_every_case(self):
        with io.open(os.path.join(FIXTURES, "WITNESS-1.22.json"), encoding="ascii") as handle:
            witness = json.load(handle)["witness"]
        self.assertEqual(sorted(witness), sorted(v["id"] for v in VECTORS))
        failed = sorted(k for k, v in witness.items() if v["integrity"])
        # One directory holds an entry 1.22 can read and whose hash does not reproduce.
        self.assertEqual(failed, ["X29e"])
        # (X27b's edited entry is at format 6, which 1.22 does not hash: capability.)
        for vector_id, row in witness.items():
            if vector_id != "X29e":
                self.assertEqual((row["verdict"], row["exit"], row["integrity"]), ("INCOMPLETE", 2, 0), vector_id)

    def test_an_honest_format_6_log_is_capability_to_this_package_never_integrity(self):
        with io.open(os.path.join(FIXTURES, "WITNESS-1.22.json"), encoding="ascii") as handle:
            witness = json.load(handle)["witness"]
        for case in VECTORS:
            if not case["id"].startswith("G"):
                continue
            with self.subTest(vector=case["id"]):
                buffer = io.StringIO()
                with contextlib.redirect_stdout(buffer):
                    code = main(["--dir", os.path.join(FIXTURES, case["dir"]), "--json"])
                report = json.loads(buffer.getvalue())
                kinds = [f["kind"] for f in report["findings"]]
                self.assertEqual(code, 2)
                self.assertEqual(report["verdict"], "INCOMPLETE")
                self.assertEqual(kinds.count("integrity"), 0)
                self.assertEqual(kinds.count("capability"), witness[case["id"]]["capability"])


if __name__ == "__main__":
    unittest.main()
