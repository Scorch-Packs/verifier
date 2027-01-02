# -*- coding: utf-8 -*-
"""SPEC 1.32 §6.2x — ``pack_commitments``, byte 10, the daily pack line.

1. **The vectors.** Every directory of ``fixtures/spec-1.32/`` is held to its
   hand-written expectation in ``MANIFEST.json``, and that manifest to §13.35's
   table. Every value was built from the prose by ``generate.py``, which imports
   nothing of this package. A key the manifest omits is NOT SPECIFIED.
2. **The arithmetic, by hand.** PT01's tree and PL01's preimage are rebuilt here
   with ``hashlib`` and ``struct`` alone, and then asked of the package. Every
   member of the entry, changed, stops its hash reproducing or is refused.
3. **The type's rules, from the prose**, past the values the vectors chose: every
   size of tree, every format, and where the entry may stand in a run.
4. **What is under the root is published by nobody.** No leaf set, commitment
   document, entry set or proof is asked for, and one offered is refused.
5. **What the report does not say.** The entry shows neither fairness, nor the
   randomness a pack used, nor the order of events (limit 20), and no sentence of
   a report says it does.
6. **Mutations.** The implementation broken one rule at a time, and the vectors
   that notice, named.
"""

from __future__ import annotations

import ast
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from typing import Any, Dict, List
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from verifier import chain, fetch, leafset, merkle  # noqa: E402
from verifier import commitment_document as commitments  # noqa: E402
from verifier import entry_set_pages as pages  # noqa: E402
from verifier import proof as proofs  # noqa: E402
from verifier.__main__ import main, verify_artifacts  # noqa: E402
from verifier.chain import (  # noqa: E402
    MALFORMED,
    PACK_COMMITMENTS,
    SUPPORTED,
    UNSUPPORTED_TYPE,
    Category,
    entry_hash,
    parse_entries,
    parse_entry,
    verify_chain,
)
from verifier.fetch import load_from_directory, load_from_https  # noqa: E402
from verifier.report import LIMITS, PULL_RATES, SPEC_VERSION, Kind, Status, Verdict  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS = os.path.join(ROOT, "fixtures", "spec-1.32")

with open(os.path.join(VECTORS, "MANIFEST.json"), "rb") as _handle:
    MANIFEST = json.loads(_handle.read().decode("utf-8"))

BY_ID = {v["id"]: v for v in MANIFEST["vectors"]}
CLASSES = {SUPPORTED: "SUPPORTED", MALFORMED: "MALFORMED", UNSUPPORTED_TYPE: "UNSUPPORTED_TYPE"}
CATEGORIES = {Category.HASH: "hash", Category.MALFORMED: "malformed", Category.LINK: "link"}


def _read(name: str) -> str:
    with io.open(os.path.join(ROOT, name), encoding="utf-8") as handle:
        return handle.read()


def _flat(text: str) -> str:
    """Prose without its line breaks, quote marks, bold or code marks."""
    return " ".join(re.sub(r"^> ?", "", text, flags=re.M).replace("*", "").replace("`", "").split())


def _between(text: str, start: str, end: str) -> str:
    return text.split(start, 1)[1].split(end, 1)[0]


def section_13_35() -> str:
    return _read("SPEC.md").split("### 13.35 The pack line (1.32)", 1)[1]


def section_6_2x() -> str:
    return _between(_read("SPEC.md"), "### 6.2x ", "### 6.3 ")


def _dir(vector_id: str) -> str:
    return os.path.join(VECTORS, BY_ID[vector_id]["dir"])


def _elements(vector_id: str) -> List[Dict[str, Any]]:
    with open(os.path.join(_dir(vector_id), "entries.json"), "rb") as handle:
        return json.loads(handle.read())["entries"]


def _report(vector_id: str):
    return verify_artifacts(load_from_directory(_dir(vector_id)))


def _chain_of(elements):
    entries, _refused, _notes = parse_entries({"entriesFormatVersion": 1, "count": len(elements),
                                               "entries": elements}, "x")
    return entries, verify_chain(entries)


def _integrity(verdict):
    return [p for p in verdict.problems if p.category not in (Category.CAPABILITY, Category.LIMIT)]


def _by_hand(e: Dict[str, Any], byte: int = 10) -> bytes:
    """§6.3's preimage at format 4 with nothing but struct, for an entry that
    commits no tier. ``byte`` is the entry type's."""
    reason = e["correctionReason"].encode("utf-8")
    salt = bytes.fromhex(e["salt"])
    return (
        b"scorch:entry:v1"
        + (b"\x00" * 32 if e["prevEntryHash"] is None else bytes.fromhex(e["prevEntryHash"]))
        + bytes.fromhex(e["merkleRoot"])
        + struct.pack(">QQQ", e["seq"], e["publishedAt"], e["leafCount"])
        + struct.pack(">IB", e["formatVersion"], byte)
        + struct.pack(">Q", e["correctsSeq"])
        + struct.pack(">I", len(reason)) + reason
        + struct.pack(">I", len(salt)) + salt
        + struct.pack(">I", 0)
        + struct.pack(">Q", e["drawOpenSeq"])
    )


def _sealed(e: Dict[str, Any], **members) -> Dict[str, Any]:
    """PL01's members with some changed, under the hash those members have."""
    changed = dict(e, **members)
    changed["entryHash"] = hashlib.sha256(_by_hand(changed)).hexdigest()
    return changed


def _pl01(**members) -> Dict[str, Any]:
    return _sealed(_elements("PL01")[0], **members)


def answer(vector_id: str) -> Dict[str, Any]:
    """What this package says of a vector, in the shape of its ``expect`` block."""
    artifacts = load_from_directory(_dir(vector_id))
    report = verify_artifacts(artifacts)
    entries, _r, _n = parse_entries(artifacts.entries.parsed, artifacts.entries.origin)
    verdict = verify_chain(entries)
    integrity = _integrity(verdict)
    broken = {p.seq for p in integrity if p.category is Category.HASH}
    rows = []
    # The type is the element's own: a refused entry's is not kept by the package.
    names = [element["entryType"] for element in artifacts.entries.parsed["entries"]]
    for name, entry, kind in zip(names, entries, verdict.classes):
        row = {"seq": entry.seq, "cls": CLASSES.get(kind, kind), "formatVersion": entry.format_version,
               "entryType": name, "publishedEntryHash": entry.entry_hash}
        if kind == SUPPORTED:
            row["hash"] = "MISMATCH" if entry.seq in broken else "REPRODUCES"
            row["recomputedEntryHash"] = entry_hash(entry)
        else:
            row["hash"] = "NOT_COMPUTED"
        rows.append(row)
    by_seq = {e.seq: e for e in entries}
    sets = []
    for document in artifacts.leaf_sets:
        parsed = leafset.parse_leaf_set(document.raw)
        result = leafset.verify_leaf_set(parsed, by_seq.get(parsed.seq))
        sets.append({"seq": parsed.seq, "outcome": result.outcome.upper()})
    offered = []
    for document in artifacts.commitments:
        bound = [f for f in report.of_kind(Kind.INTEGRITY)
                 if "commitment document was offered for seq %d," % document.seq in f.message]
        offered.append({"seq": document.seq, "outcome": "FAILED" if bound else "NOT REFUSED"})
    return {
        "entries": rows,
        "chainProblems": [{"seq": p.seq, "category": CATEGORIES.get(p.category, str(p.category)),
                           "channel": "integrity"} for p in integrity],
        "leafSets": sorted(sets, key=lambda row: row["seq"]),
        "commitments": offered,
        "integrity": bool(report.of_kind(Kind.INTEGRITY)),
        "capability": bool(report.of_kind(Kind.CAPABILITY)),
        "availability": bool(report.of_kind(Kind.AVAILABILITY)),
        "referenceVerdict": report.verdict().value,
    }


def expected(vector_id: str) -> Dict[str, Any]:
    want = dict(BY_ID[vector_id]["expect"])
    want.pop("refusedMember", None)
    return want


def caught() -> List[str]:
    """The vectors the package, as it stands now, does not answer as expected."""
    out = []
    for vector_id in BY_ID:
        try:
            wrong = answer(vector_id) != expected(vector_id)
        except Exception:  # a mutation that raises is noticed too
            wrong = True
        if wrong:
            out.append(vector_id)
    return out


# ---------------------------------------------------------------------------
# 1. The vectors
# ---------------------------------------------------------------------------


class TestTheVectorsAreTheOnesSection13_35Prints(unittest.TestCase):
    def rows(self):
        return dict(re.findall(r"^\| \*\*(PL\d\d[a-z]?)\*\* \|(.*)\|$", section_13_35(), re.M))

    def test_every_row_is_a_vector_in_order_with_its_verdict(self):
        rows = self.rows()
        self.assertEqual(len(rows), 22, "§13.35's table was not found whole")
        self.assertEqual([v["id"] for v in MANIFEST["vectors"]], list(rows))
        for vector_id, row in rows.items():
            with self.subTest(vector=vector_id):
                self.assertEqual(row.rsplit("|", 1)[1].strip(),
                                 BY_ID[vector_id]["expect"]["referenceVerdict"])

    def test_the_hash_a_row_prints_is_its_entry_s(self):
        printed = {i: re.findall(r"`([0-9a-f]{64})`", row) for i, row in self.rows().items()}
        self.assertEqual(sorted(i for i, found in printed.items() if found),
                         ["PL03", "PL04a", "PL04b", "PL04c", "PL04d", "PL04e", "PL06a"])
        for vector_id, found in printed.items():
            if found:
                with self.subTest(vector=vector_id):
                    self.assertEqual(found, [_elements(vector_id)[0]["entryHash"]])

    def test_every_directory_holds_the_files_listed_and_their_bytes(self):
        listed = {v["dir"] for v in MANIFEST["vectors"]}
        present = {n for n in os.listdir(VECTORS) if os.path.isdir(os.path.join(VECTORS, n))}
        self.assertEqual(present, listed)
        for v in MANIFEST["vectors"]:
            with self.subTest(vector=v["id"]):
                self.assertEqual(sorted(os.listdir(_dir(v["id"]))), sorted(v["files"]))
                for name, digest in v["files"].items():
                    with open(os.path.join(_dir(v["id"]), name), "rb") as handle:
                        self.assertEqual(hashlib.sha256(handle.read()).hexdigest(), digest)

    def test_the_generator_rebuilds_every_file_and_imports_no_verifier(self):
        script = os.path.join(VECTORS, "generate.py")
        with io.open(script, encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module)
        self.assertEqual(imported, {"hashlib", "json", "os", "struct", "sys"})
        done = subprocess.run([sys.executable, "-I", "-B", script, "--check"],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual(done.returncode, 0, done.stdout.decode("utf-8", "replace"))

    def test_there_is_no_publisher_witness_and_the_manifest_says_so(self):
        self.assertIsNone(MANIFEST["publisherWitness"])

    def test_the_older_verifier_s_answers_are_recorded_for_every_vector(self):
        baseline = MANIFEST["baseline"]
        self.assertEqual(sorted(baseline["incomplete"] + baseline["failed"]), sorted(BY_ID))


class TestEveryVectorIsWhatTheManifestSays(unittest.TestCase):
    def test_every_answer(self):
        for vector_id in BY_ID:
            got, want = answer(vector_id), expected(vector_id)
            self.assertEqual(set(got), set(want))
            for key in want:
                with self.subTest(vector=vector_id, key=key):
                    self.assertEqual(got[key], want[key])

    def test_the_command_line_gives_the_same_verdict_and_its_exit_code(self):
        codes = {"VERIFIED": 0, "FAILED": 1, "INCOMPLETE": 2}
        for vector_id in ("PL01", "PL02", "PL04a", "PL09a", "PL10", "PL11a", "PL13"):
            with self.subTest(vector=vector_id):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = main(["--dir", _dir(vector_id), "--json"])
                printed = json.loads(out.getvalue())
                verdict = BY_ID[vector_id]["expect"]["referenceVerdict"]
                self.assertEqual((printed["verdict"], code), (verdict, codes[verdict]))

    def test_one_defect_is_one_finding_and_an_honest_run_has_none(self):
        for vector_id in BY_ID:
            with self.subTest(vector=vector_id):
                found = [f for f in _report(vector_id).findings if f.kind is not Kind.NOTE]
                verdict = BY_ID[vector_id]["expect"]["referenceVerdict"]
                self.assertEqual(len(found), 0 if verdict == "VERIFIED" else 1,
                                 [f.message for f in found])

    def test_a_malformed_entry_s_finding_names_the_member_it_breaks(self):
        named = 0
        for vector_id, v in BY_ID.items():
            member = v["expect"].get("refusedMember")
            if member is None:
                continue
            with self.subTest(vector=vector_id):
                (finding,) = _report(vector_id).of_kind(Kind.INTEGRITY)
                self.assertRegex(finding.message, r"\b%s\b" % member)
                named += 1
        self.assertEqual(named, 12)

    def test_the_hash_that_does_not_reproduce_is_reported_with_both_values(self):
        (finding,) = _report("PL10").of_kind(Kind.INTEGRITY)
        hashes = MANIFEST["hashVectors"][0]
        self.assertIn("v4 preimage", finding.message)
        self.assertIn("recomputed %s" % hashes["sha256"], finding.message)
        self.assertIn("published %s" % hashes["underByte9"], finding.message)

    def test_no_finding_says_the_second_line_covers_nothing(self):
        report = _report("PL02")
        # §9.9's note, that no pull rates document was given, is every folder's since 1.34.
        self.assertEqual([f for f in report.findings if f.where != PULL_RATES], [])
        self.assertIs(report.verdict(), Verdict.VERIFIED)

    def test_the_line_between_two_daily_roots_changes_no_answer_about_them(self):
        report = _report("PL13")
        self.assertIs(report.conformance["C3"].status, Status.CHECKED)
        for finding in report.findings:
            self.assertIs(finding.kind, Kind.NOTE)
            if finding.where == PULL_RATES:
                continue
            self.assertRegex(finding.message, r"^entry [13] publishes per-tier statistics")


# ---------------------------------------------------------------------------
# 2. The arithmetic, by hand
# ---------------------------------------------------------------------------


def sha(raw: bytes) -> bytes:
    return hashlib.sha256(raw).digest()


def hand_root(level: List[bytes]) -> bytes:
    """§5.1 for a power of two of leaf hashes, where every split is even."""
    while len(level) > 1:
        level = [sha(b"\x01" + level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


class TestTheTreeOfPT01(unittest.TestCase):
    """The construction vector. Nothing a verifier reads carries any of it, so
    the package is asked only for §5's own functions."""

    TAG = b"scorch:pack-line:leaf:v1"
    NONCES = {"one": bytes(range(0xA0, 0xC0)), "two": bytes(range(0x40, 0x60)),
              "three": bytes(range(0x10, 0x30))}

    def pack_value(self, name: str, nonce: bytes) -> bytes:
        result = ("spec-1.32 vector: the result document of pack %s" % name).encode("ascii")
        preimage = self.TAG + nonce + sha(result)
        self.assertEqual(len(preimage), 88)
        return sha(preimage)

    def setUp(self):
        self.tree = MANIFEST["tree"]
        self.packs = {n: self.pack_value(n, nonce) for n, nonce in self.NONCES.items()}
        pads = [sha(b"spec-1.32 vector padding" + struct.pack(">I", i)) for i in range(253)]
        self.values = sorted(list(self.packs.values()) + pads)
        self.hashes = [sha(b"\x00" + v) for v in self.values]

    def test_the_values_their_order_and_the_root(self):
        text = section_13_35()
        self.assertEqual(len(self.TAG), 24)
        self.assertEqual(len(set(self.values)), 256)
        for row in self.tree["packs"]:
            with self.subTest(pack=row["pack"]):
                value = self.packs[row["pack"]]
                self.assertEqual(value.hex(), row["packValue"])
                self.assertEqual(self.values.index(value), row["index"])
                self.assertIn("| `%s` | %d |" % (value.hex(), row["index"]), text)
        self.assertEqual(self.values[0].hex(), self.tree["firstValue"])
        self.assertEqual(self.values[-1].hex(), self.tree["lastValue"])
        root = hand_root(self.hashes)
        self.assertEqual(root.hex(), self.tree["merkleRoot"])
        self.assertIn("merkleRoot -> %s" % root.hex(), text)
        self.assertEqual(root.hex(), _elements("PL01")[0]["merkleRoot"])
        self.assertEqual(merkle.merkle_root([merkle.leaf_hash(v) for v in self.values]), root)

    def test_the_second_line_s_root_is_padding_alone(self):
        prefix = b"spec-1.32 vector padding, second line"
        values = sorted(sha(prefix + struct.pack(">I", i)) for i in range(512))
        root = hand_root([sha(b"\x00" + v) for v in values]).hex()
        second = _elements("PL02")[1]
        self.assertEqual((second["merkleRoot"], second["leafCount"]), (root, 512))

    def test_pack_one_s_path_and_the_three_ways_it_fails(self):
        index = self.tree["packs"][0]["index"]
        path = merkle.inclusion_proof(index, self.hashes)
        self.assertEqual([p.hex() for p in path], self.tree["packOne"]["auditPath"])
        self.assertEqual(len(path), 8)
        for sibling in path:
            self.assertIn("\n%s\n" % sibling.hex(), section_13_35())
        root = bytes.fromhex(self.tree["merkleRoot"])
        leaf = merkle.leaf_hash(self.packs["one"])
        self.assertEqual(leaf.hex(), self.tree["packOne"]["leafHash"])
        self.assertTrue(merkle.verify_inclusion(leaf, index, 256, path, root))
        self.assertFalse(merkle.verify_inclusion(leaf, index - 1, 256, path, root))
        self.assertFalse(merkle.verify_inclusion(leaf, index, 512, path, root))
        nonce = b"\xa1" + self.NONCES["one"][1:]
        other = merkle.leaf_hash(self.pack_value("one", nonce))
        self.assertFalse(merkle.verify_inclusion(other, index, 256, path, root))


class TestThePreimageOfPL01(unittest.TestCase):
    def test_rebuilt_by_hand_and_printed_segment_by_segment(self):
        (h,) = MANIFEST["hashVectors"]
        entry = _elements("PL01")[0]
        raw = _by_hand(entry)
        self.assertEqual(len(raw), 168)
        self.assertEqual(raw.hex(), "".join(value for _label, value in h["segments"]))
        block = _between(section_13_35(), "**Its preimage** (168 bytes):", "entryHash ->")
        self.assertEqual("".join(re.findall(r"^([0-9a-f]+)(?=\s{2,})", block, re.M)), raw.hex())
        digest = hashlib.sha256(raw).hexdigest()
        self.assertIn("entryHash -> %s" % digest, section_13_35())
        self.assertEqual(digest, entry["entryHash"])
        self.assertEqual(entry_hash(parse_entry(entry)), digest)

    def test_the_two_hashes_that_are_not_this_entry_s(self):
        entry = _elements("PL01")[0]
        text = section_13_35()
        under_9 = hashlib.sha256(_by_hand(entry, byte=9)).hexdigest()
        at_5 = hashlib.sha256(_by_hand(dict(entry, formatVersion=5))).hexdigest()
        for other in (under_9, at_5):
            self.assertIn("`%s`" % other, text)
            self.assertNotEqual(other, entry_hash(parse_entry(entry)))
        self.assertEqual(_elements("PL10")[0]["entryHash"], under_9)
        self.assertEqual(_elements("PL09a")[0]["entryHash"], at_5)

    def test_every_member_changed_stops_the_hash_reproducing_or_is_refused(self):
        """The stored hash is PL02's second entry's. A change the type's rules
        allow is a hash mismatch; one they refuse is malformed. None passes."""
        first, second = _elements("PL02")
        allowed = {
            "merkleRoot": "00" * 32, "publishedAt": second["publishedAt"] + 1,
            "leafCount": 1024, "salt": "e1" + second["salt"][2:],
        }
        refused = {
            "leafCount": 513, "tierStats": None, "drawOpenSeq": 1, "correctsSeq": 1,
            "correctionReason": "x", "salt": second["salt"][:30], "merkleRoot": "00" * 31,
            "formatVersion": 3,
        }
        for table, category in ((allowed, Category.HASH), (refused, Category.MALFORMED)):
            for member, value in table.items():
                with self.subTest(member=member, category=category):
                    _entries, verdict = _chain_of([first, dict(second, **{member: value})])
                    self.assertEqual([(p.seq, p.category) for p in _integrity(verdict)],
                                     [(2, category)])
        for member, value in (("seq", 3), ("prevEntryHash", "11" * 32)):
            with self.subTest(member=member):
                _entries, verdict = _chain_of([first, dict(second, **{member: value})])
                self.assertIn(Category.HASH, [p.category for p in _integrity(verdict)])
        for kind in ("card_issuance", "draw_open", "draw_void", "draw_reschedule", "daily_root"):
            with self.subTest(entryType=kind):
                _entries, verdict = _chain_of([first, dict(second, entryType=kind)])
                self.assertEqual(verdict.hashes_reproduced, 1)


# ---------------------------------------------------------------------------
# 3. The type's rules
# ---------------------------------------------------------------------------


class TestTheTypeSRules(unittest.TestCase):
    def test_every_size_of_tree_and_its_neighbours(self):
        for power in range(0, 54):
            for size in {(1 << power) - 1, 1 << power, (1 << power) + 1}:
                if size > (1 << 53) - 1:
                    continue
                with self.subTest(leafCount=size):
                    _entries, verdict = _chain_of([_pl01(leafCount=size)])
                    honest = size in {1 << n for n in range(8, 31)}
                    self.assertEqual(verdict.classes, [SUPPORTED if honest else MALFORMED])
                    self.assertEqual(verdict.hashes_reproduced, 1 if honest else 0)

    def test_a_multiple_of_256_is_not_enough(self):
        for size in (768, 1280, (1 << 30) - 256):
            with self.subTest(leafCount=size):
                self.assertEqual(_chain_of([_pl01(leafCount=size)])[1].classes, [MALFORMED])

    def test_the_salt_is_at_least_16_bytes_and_may_be_longer(self):
        for length, kind in ((15, MALFORMED), (16, SUPPORTED), (32, SUPPORTED), (64, SUPPORTED)):
            with self.subTest(length=length):
                self.assertEqual(_chain_of([_pl01(salt="ab" * length)])[1].classes, [kind])

    def test_tier_stats_absent_and_null_are_refused(self):
        without = _elements("PL01")[0]
        del without["tierStats"]
        for element in (without, dict(_elements("PL01")[0], tierStats=None)):
            self.assertEqual(_chain_of([element])[1].classes, [MALFORMED])

    def test_draw_open_seq_is_the_integer_0_and_nothing_like_it(self):
        for value in (None, False, "0", 0.5, -1, 1, 2):
            with self.subTest(value=value):
                _entries, verdict = _chain_of([dict(_elements("PL01")[0], drawOpenSeq=value)])
                self.assertEqual(verdict.classes, [MALFORMED])

    def test_an_absent_draw_open_seq_is_required_and_never_supplied(self):
        (finding,) = _report("PL06b").of_kind(Kind.INTEGRITY)
        self.assertIn("MUST publish drawOpenSeq", finding.message)

    def test_the_class_at_every_format(self):
        for version, kind in ((1, MALFORMED), (2, MALFORMED), (3, MALFORMED), (4, SUPPORTED),
                              (5, UNSUPPORTED_TYPE), (6, UNSUPPORTED_TYPE)):
            with self.subTest(formatVersion=version):
                element = dict(_elements("PL01")[0], formatVersion=version)
                if version == 6:
                    element["supplyTag"] = "00" * 32
                if version < 4:
                    del element["drawOpenSeq"]
                if version == 1:
                    del element["tierStats"]
                _entries, verdict = _chain_of([element])
                self.assertEqual(verdict.classes, [kind])
                self.assertEqual(verdict.hashes_reproduced, 1 if version == 4 else 0)

    def test_the_tables(self):
        self.assertEqual(chain.ENTRY_TYPE_CODES[PACK_COMMITMENTS], 10)
        self.assertEqual(max(chain.ENTRY_TYPE_CODES.values()), 10)
        self.assertEqual((chain.MIN_PACK_TREE, chain.MAX_PACK_TREE), (256, 2 ** 30))
        for version in (4, 5, 6):
            self.assertIn(PACK_COMMITMENTS, chain.registered_entry_types(version))
        for version in (1, 2, 3):
            self.assertNotIn(PACK_COMMITMENTS, chain.registered_entry_types(version))
        self.assertEqual([v for v, types in chain.ENTRY_TYPES_BY_FORMAT.items()
                          if PACK_COMMITMENTS in types], [4])
        self.assertIsNone(chain.leaf_format_for(4, PACK_COMMITMENTS))
        self.assertFalse(chain.commits_document(4, PACK_COMMITMENTS))
        self.assertFalse(chain.commits_nothing(4, PACK_COMMITMENTS))
        self.assertTrue(chain.leafless_type(4, PACK_COMMITMENTS))
        self.assertFalse(chain.leafless_type(5, PACK_COMMITMENTS))

    def test_any_number_may_stand_in_a_run_and_two_on_one_day(self):
        run: List[Dict[str, Any]] = []
        for seq in range(1, 6):
            run.append(_pl01(seq=seq, prevEntryHash=run[-1]["entryHash"] if run else None,
                             salt=("%02x" % seq) * 32))
        entries, verdict = _chain_of(run)
        self.assertEqual(verdict.problems, [])
        self.assertEqual(verdict.hashes_reproduced, 5)
        self.assertEqual(len({e.published_at for e in entries}), 1)


class TestTheSupplyScan(unittest.TestCase):
    """At format 6 a whole-ledger entry is a carrier and owes twelve companions
    (§6.2r). A pack line is not one, wherever it stands."""

    BASE = os.path.join(ROOT, "fixtures", "spec-1.23", "g03-the-public-walk-alone")

    def report_of(self, run):
        directory = tempfile.mkdtemp(prefix="spec-1-32-")
        self.addCleanup(shutil.rmtree, directory, True)
        for name in os.listdir(self.BASE):
            shutil.copy(os.path.join(self.BASE, name), directory)
        path = os.path.join(directory, "entries.json")
        with open(path, "rb") as handle:
            document = json.loads(handle.read())
        document.update(entries=run, count=len(run))
        with open(path, "w") as handle:
            json.dump(document, handle)
        return verify_artifacts(load_from_directory(directory))

    def report_with_two_lines_after(self, kept: int):
        with open(os.path.join(self.BASE, "entries.json"), "rb") as handle:
            run = json.loads(handle.read())["entries"][:kept]
        # Two, so that the run goes on past the first: a carrier's companions beyond
        # the head are no finding, and one line alone could hide a carrier.
        for salt in ("d1", "d2"):
            run.append(_pl01(seq=len(run) + 1, prevEntryHash=run[-1]["entryHash"],
                             publishedAt=run[-1]["publishedAt"], salt=salt * 32))
        return self.report_of(run)

    def test_after_a_daily_root_and_its_twelve_companions_it_owes_none(self):
        report = self.report_with_two_lines_after(29)
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [])
        self.assertIs(report.verdict(), Verdict.VERIFIED)

    def test_it_is_no_companion_of_the_carrier_it_follows(self):
        """§6.2r: a carrier's companions stand immediately after it, so the line that
        parts them is found, as any other entry there is, and on the carrier."""
        (finding,) = self.report_with_two_lines_after(17).of_kind(Kind.INTEGRITY)
        self.assertRegex(finding.message, r"^seq 17: SUPPLY SCAN, rule 5 .*0 of its 12 companion")


    def test_among_the_companions_it_parts_the_carrier_from_the_rest(self):
        """§6.2x: the carrier is left short, and every ``card_supersession`` after the
        line is no carrier's. After the last companion there is nothing to part."""
        with open(os.path.join(self.BASE, "entries.json"), "rb") as handle:
            whole = json.loads(handle.read())["entries"]
        for companions in range(13):
            with self.subTest(companions=companions):
                at = 17 + companions
                run = whole[:at] + [_pl01(seq=at + 1, prevEntryHash=whole[at - 1]["entryHash"],
                                          publishedAt=whole[at - 1]["publishedAt"])]
                for element in whole[at:]:
                    moved = dict(element, seq=len(run) + 1, prevEntryHash=run[-1]["entryHash"])
                    moved["entryHash"] = entry_hash(parse_entry(moved))
                    run.append(moved)
                found = [f.message for f in self.report_of(run).of_kind(Kind.INTEGRITY)]
                if companions == 12:
                    self.assertEqual(found, [])
                    continue
                self.assertEqual(len(found), 1 + 12 - companions)
                self.assertTrue(all("SUPPLY SCAN, rule 5" in message for message in found))
                (short,) = [m for m in found if m.startswith("seq 17: ")]
                self.assertIn("%d of its 12 companion" % companions, short)
                self.assertEqual(sum("after no carrier" in m for m in found), 12 - companions)


# ---------------------------------------------------------------------------
# 4. Nothing under the root is published
# ---------------------------------------------------------------------------


class TestNothingUnderTheRootIsPublished(unittest.TestCase):
    def entry(self):
        return parse_entry(_elements("PL01")[0])

    def test_a_walk_asks_for_no_document_of_a_line(self):
        """Its anchors are asked for, as any entry's are (§9.4), and nothing else."""
        requested: List[str] = []

        def get(url, timeout=30.0, max_bytes=0):
            requested.append(url.split("https://example.test", 1)[1])
            name = {"/api/transparency/entries": "entries.json",
                    "/api/transparency/leaf-sets/1": "leaf-set-1.json",
                    "/api/transparency/leaf-sets/3": "leaf-set-3.json"}.get(requested[-1])
            if name is None:
                raise fetch.classify_status(404, url)
            with open(os.path.join(_dir("PL13"), name), "rb") as handle:
                return handle.read(), {}

        with mock.patch.object(fetch, "http_get", get):
            report = verify_artifacts(load_from_https("https://example.test"))
        self.assertEqual([p for p in requested if re.search(r"/2(\D|$)", p)],
                         ["/api/transparency/anchors/2"])
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [])
        self.assertEqual(report.conformance["C3"].status, Status.CHECKED)

    def test_the_selectors(self):
        parsed = {"entriesFormatVersion": 1, "count": 2, "entries": _elements("PL02")}
        self.assertEqual(fetch.leafless_seqs(parsed), {1, 2})
        self.assertEqual(fetch.commitment_seqs(parsed), [])
        self.assertEqual(fetch.entry_set_seqs(parsed), [])

    def test_a_leaf_set_offered_is_refused_and_nothing_in_it_is_compared(self):
        (finding,) = _report("PL11a").of_kind(Kind.INTEGRITY)
        self.assertIn("commits no leaves", finding.message)
        self.assertIn("nothing in it was compared", finding.message)
        self.assertNotIn("not a Merkle root", finding.message)

    def test_a_leaf_set_is_refused_even_where_its_root_and_count_are_the_entry_s(self):
        with open(os.path.join(_dir("PL11a"), "leaf-set-1.json"), "rb") as handle:
            document = leafset.parse_leaf_set(handle.read())
        entry = parse_entry(_pl01(merkleRoot=leafset.recompute_root(document)))
        self.assertEqual(entry.leaf_count, len(document.leaves))
        result = leafset.verify_leaf_set(document, entry)
        self.assertEqual(result.outcome, leafset.FAILED)
        self.assertFalse(result.bound_to_chain)

    def test_a_commitment_document_offered_is_refused(self):
        (finding,) = _report("PL11b").of_kind(Kind.INTEGRITY)
        self.assertIn("that type commits no document", finding.message)
        self.assertIn("a Merkle root over values nothing publishes (§6.2x)", finding.message)
        result = commitments.verify_stray_commitment_document(1, self.entry(), "doc")
        self.assertEqual(result.outcome, commitments.FAILED)

    def test_a_found_proof_naming_one_is_malformed(self):
        element = _elements("PL01")[0]
        result = proofs.classify_proof({
            "found": True, "proofFormatVersion": 1, "leafFormatVersion": 3, "entry": element,
            "leaf": {"editionId": "399ce242-4d3e-817c-8461-327f3f706db6", "serialNo": 7,
                     "issuedAt": 1792022400121, "artworkContentHash": "sha256:" + "ab" * 32,
                     "metadataContentHash": "sha256:" + "cd" * 32, "holderCommitment": "ef" * 32},
            "leafHash": element["merkleRoot"], "leafIndex": 0, "treeSize": 256,
            "auditPath": ["00" * 32] * 8, "leafSetSha256": "00" * 32,
        }, None, None)
        self.assertEqual(result.proof_class, proofs.MALFORMED)
        self.assertIn("commits no leaves", " ".join(f.message for f in result.findings))

    def test_no_holder_commitment_is_derived_and_that_is_no_capability_finding(self):
        report = verify_artifacts(load_from_directory(_dir("PL01")),
                                  holder_ids=["0198f0c1-2a3b-7c4d-8e5f-6a7b8c9d0e1f"])
        self.assertEqual(report.of_kind(Kind.CAPABILITY), [])
        self.assertIs(report.verdict(), Verdict.VERIFIED)


# ---------------------------------------------------------------------------
# 5. What the report says, and does not
# ---------------------------------------------------------------------------


class TestWhatTheReportDoesNotSay(unittest.TestCase):
    CLAIMS = re.compile(r"\b(fair\w*|random\w*|beacon\w*|drand|drawn|odds|honest\w*|resolved|"
                        r"before|after|earlier|order of|in time)\b", re.I)

    def line(self, report, seq=1):
        (found,) = [l for l in report.lines if l.startswith("entry %d is" % seq)]
        return " ".join(found.split())

    def test_no_sentence_about_the_run_claims_fairness_randomness_or_order(self):
        """Limit 20 is printed on every run and names each of them to deny it. What
        is written about THIS run names none."""
        for vector_id in ("PL01", "PL02", "PL04e"):
            report = _report(vector_id)
            for line in report.lines + [f.message for f in report.findings]:
                if "pack_commitments" in line:
                    with self.subTest(vector=vector_id):
                        self.assertIsNone(self.CLAIMS.search(line), line)

    def test_the_entry_s_own_line_says_what_leaf_count_is_not(self):
        line = self.line(_report("PL02"), 2)
        for phrase in ("one root over 512 values", "not a number of cards", "not a supply count",
                       "not a number of packs", "does not say that it covers any",
                       "nothing about any pack", "limit 20"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, line)

    def test_its_size_is_never_a_count_of_the_report(self):
        report = _report("PL04e")
        self.assertNotIn(1 << 30, report.counters.values())
        self.assertEqual(report.counters, {"entries read": 1, "entry hashes reproduced": 1})

    def test_limit_20_is_section_11_s_and_is_printed(self):
        eleven = _between(_read("SPEC.md"), "\n## 11. ", "\n## 12. ")
        self.assertEqual(len(LIMITS), 21)
        self.assertEqual([t.split(".", 1)[0] for t in LIMITS], [str(n) for n in range(1, 22)])
        specified = _flat(eleven[eleven.index("\n20. "):].split("\n21. ", 1)[0])
        ours = _flat(LIMITS[19])

        def words(text):
            text = text.lower().replace("the specification defines", "this document defines")
            return re.findall(r"[a-z0-9§.']+", re.sub(r"[.:](?=\s|$)", "", text))

        self.assertEqual(words(ours), words(specified))
        for sentence in ("Nothing published shows that the pack was bound to that randomness "
                         "before it was known.",
                         "The publisher makes none.",
                         "the list of cards a pack was drawn from is not published."):
            self.assertIn(sentence, specified)
            self.assertIn(sentence, ours)
        self.assertIn("NOT THE ORDER OF EVENTS", _report("PL01").render())


class TestTheDocumentAndTheVersion(unittest.TestCase):
    def test_the_version_everywhere(self):
        self.assertEqual(SPEC_VERSION, "1.36")
        self.assertIn("**Version:** 1.36.", _read("SPEC.md")[:400])
        readme = _read("README.md")
        self.assertIn("**version 1.36**", readme)
        self.assertIn("**This implementation conforms to 1.36**", readme)
        notes = _read("IMPLEMENTATION.md")
        self.assertIn("`fixtures/spec-1.32/`", notes)
        self.assertIn("test_spec_1_32_pack_commitments.py", notes)

    def test_the_document_states_the_rows_the_tables_hold(self):
        spec = _read("SPEC.md")
        self.assertRegex(spec, r"(?m)^\| `pack_commitments` \| 10 \| 4 \|")
        self.assertRegex(spec, r"(?m)^\| 4 \| `pack_commitments` \| \*\*none\*\*")
        text = _flat(section_6_2x())
        self.assertIn("a power of two, 256 ≤ leafCount ≤ 2^30", text)
        self.assertIn("At formats 5 and 6 the type is registered and not implemented", text)

    def test_the_record_says_who_wrote_what(self):
        record = _read("CLEANROOM.md")
        self.assertRegex(record, r"(?m)^\| 1\.32 \| .*opened none of the publisher's code")

    def test_the_document_says_where_a_line_may_not_stand(self):
        """The first words said "anywhere in a run", which §6.2r denies."""
        self.assertIn("anywhere except between a carrier and the last of its companions",
                      _flat(section_6_2x()))
        self.assertNotIn("stand anywhere in a run", _flat(_read("SPEC.md")))

    def test_section_6_2c_s_counts_are_the_registries(self):
        text = _flat(_between(_read("SPEC.md"), "### 6.2c ", "### 6.2d "))
        self.assertEqual(len(chain.registered_entry_types(5)), 9)
        self.assertEqual(len(chain.registered_entry_types(6)), 11)
        self.assertIn("Format 5 registers nine types", text)
        self.assertIn("It registers all eleven and is open", text)


# ---------------------------------------------------------------------------
# 6. Mutations
# ---------------------------------------------------------------------------


class TestEveryMutationIsCaught(unittest.TestCase):
    """One rule of the implementation broken at a time, in memory. The vectors
    that answer differently are listed, so that a vector which stops noticing
    is itself a failure."""

    HONEST_LINES = ["PL01", "PL02", "PL04e", "PL10", "PL11a", "PL11b", "PL12", "PL13"]

    def assertCaughtBy(self, expected_ids, *patches):
        with contextlib.ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            self.assertEqual(caught(), expected_ids)

    def test_unmutated_nothing_is_caught(self):
        self.assertEqual(caught(), [])

    def test_byte_10_unregistered(self):
        """1.31's reading. Only the closed format still refuses the name."""
        without = {k: v for k, v in chain.ENTRY_TYPE_CODES.items() if k != PACK_COMMITMENTS}
        first = {k: v for k, v in chain.FIRST_FORMAT_OF_TYPE.items() if k != PACK_COMMITMENTS}
        implemented = tuple(p for p in chain.IMPLEMENTED_ENTRY_TYPES if p[1] != PACK_COMMITMENTS)
        self.assertCaughtBy(
            [v for v in BY_ID if v not in ("PL09a", "PL09b", "PL09c")],
            mock.patch.object(chain, "ENTRY_TYPE_CODES", without),
            mock.patch.object(chain, "FIRST_FORMAT_OF_TYPE", first),
            mock.patch.object(chain, "IMPLEMENTED_ENTRY_TYPES", implemented),
        )

    def test_hashed_under_byte_9(self):
        self.assertCaughtBy(
            sorted(self.HONEST_LINES + ["PL07a"], key=list(BY_ID).index),
            mock.patch.dict(chain.ENTRY_TYPE_CODES, {PACK_COMMITMENTS: 9}))

    def test_the_lower_bound_dropped(self):
        self.assertCaughtBy(["PL04b"], mock.patch.object(chain, "MIN_PACK_TREE", 1))

    def test_the_lower_bound_dropped_and_zero_taken(self):
        self.assertCaughtBy(["PL03", "PL04b"], mock.patch.object(chain, "MIN_PACK_TREE", 0))

    def test_the_upper_bound_raised(self):
        self.assertCaughtBy(["PL04d"], mock.patch.object(chain, "MAX_PACK_TREE", 1 << 31))

    def test_the_upper_bound_made_exclusive(self):
        self.assertCaughtBy(["PL04e"], mock.patch.object(chain, "MAX_PACK_TREE", (1 << 30) - 1))

    def test_any_count_between_the_bounds_taken(self):
        original = chain._check_pack_commitments

        def without_the_power_of_two(entry):
            if 255 <= entry.leaf_count <= 257:
                from dataclasses import replace
                entry = replace(entry, leaf_count=256)
            original(entry)

        self.assertCaughtBy(["PL04a", "PL04c"],
                            mock.patch.object(chain, "_check_pack_commitments",
                                              without_the_power_of_two))

    def test_the_type_s_own_rules_never_asked(self):
        self.assertCaughtBy(
            ["PL03", "PL04a", "PL04b", "PL04c", "PL04d", "PL05", "PL06a", "PL06b"],
            mock.patch.object(chain, "_check_pack_commitments", lambda entry: None))

    def test_implemented_wherever_it_is_registered(self):
        everywhere = chain.IMPLEMENTED_ENTRY_TYPES + ((5, PACK_COMMITMENTS), (6, PACK_COMMITMENTS))
        self.assertCaughtBy(["PL09a", "PL09b"],
                            mock.patch.object(chain, "IMPLEMENTED_ENTRY_TYPES", everywhere))

    def test_treated_as_a_whole_ledger_entry(self):
        """Its leafCount read as a number of leaves: a row of the leaf table, and a
        leaf set that is then asked for, reported missing, or bound."""
        rows = {(4, PACK_COMMITMENTS): (3, 2)}
        with mock.patch.dict(chain.LEAF_AND_COMMITMENT, rows), \
                mock.patch.object(chain, "UNPUBLISHED_ROOT_TYPES", set()):
            self.assertEqual(chain.leaf_format_for(4, PACK_COMMITMENTS), 3)
            parsed = {"entriesFormatVersion": 1, "count": 1, "entries": _elements("PL01")}
            self.assertEqual(fetch.leafless_seqs(parsed), set())
            with open(os.path.join(_dir("PL11a"), "leaf-set-1.json"), "rb") as handle:
                document = leafset.parse_leaf_set(handle.read())
            entry = parse_entry(_pl01(merkleRoot=leafset.recompute_root(document)))
            result = leafset.verify_leaf_set(document, entry)
            self.assertNotIn("commits no leaves", " ".join(f.message for f in result.findings))


if __name__ == "__main__":
    unittest.main()
