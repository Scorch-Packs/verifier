# -*- coding: utf-8 -*-
"""SPEC 1.29 — §13.34's cases, and how deeply one document may nest.

1. **Each case of §13.34**, made from an artifact of ``fixtures/`` by the change its row names.
2. **The levels** (§9.8) against a plain walk of what was parsed, and at the bound exactly.
3. **Every reader** asks before it parses, and answers with a limit and never an accusation.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import re
import sys
import tempfile
import tracemalloc
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from tests.test_spec_1_15_ots_confirmation import DEV_CHAIN  # noqa: E402
from tests.test_spec_1_16_entries_walk import honest_pages, page_bytes  # noqa: E402
from tests.test_spec_1_25_precedence_and_cost import _between  # noqa: E402
from tests.test_spec_1_28_what_a_document_holds import (  # noqa: E402
    G01, NO_VALUES, crowd, file, of_kind, run_cli, run_folder, run_origin, with_a_string,
)
from verifier import canonical_json, commitment_document, draw_ranking, fetch  # noqa: E402
from verifier.chain import entry_hash, parse_entry  # noqa: E402
from verifier.report import IMPLEMENTATION_LIMITS, CapabilityError  # noqa: E402

FIXTURES = os.path.join(ROOT, "fixtures")
D01 = os.path.join(FIXTURES, "spec-1.8", "d01-draw-open-bound")
S01 = os.path.join(FIXTURES, "spec-1.11", "s01-honest-sets-recomputed")
A01 = os.path.join(FIXTURES, "spec-1.24", "a01-ranking-recomputed")
BOUND = 256
DEEP = 200000


def nest(depth):
    return b"[" * depth + b"]" * depth


def nested(raw, depth=DEEP, before=b"}"):
    """The document with a member nothing reads, holding a nest, written before its last brace."""
    head, brace, tail = raw.rpartition(before)
    return head.rstrip() + b',"zzz":' + nest(depth) + brace + tail


def bundle(depth=DEEP):
    return nested(file(DEV_CHAIN, "anchors-1.json"), depth)


def an_origins_proof():
    leaf = json.loads(file(DEV_CHAIN, "proof-newest.json"))["leaf"]
    return run_origin(
        {"/api/transparency/proof": nested(file(DEV_CHAIN, "proof-newest.json"))},
        "--proof", "%s:%s:2" % (leaf["editionId"], leaf["serialNo"]))


def entries():
    return json.loads(file(DEV_CHAIN, "entries.json"))


def committed(altered=False):
    """D01, its entry made again over the document it commits: that one, holding a nest."""
    raw = nested(file(D01, "commitment-2.json"))
    run = json.loads(file(D01, "entries.json"))
    element = run["entries"][1]
    element["merkleRoot"] = hashlib.sha256(raw).hexdigest()
    element["entryHash"] = entry_hash(parse_entry(element))
    return run_folder(D01, {
        "entries.json": json.dumps(run).encode("utf-8"),
        "commitment-2.json": raw + b"\n" if altered else raw,
    })


CASES = {
    "DN01": lambda: run_origin(
        {"/api/transparency/leaf-sets/1": nested(file(DEV_CHAIN, "leaf-set-1.json"))}),
    "DN02": lambda: run_origin({"/api/transparency/anchors/1": bundle()}),
    "DN03": an_origins_proof,
    "DN04": lambda: run_origin({"/api/transparency/entries": nested(
        page_bytes({"entriesFormatVersion": 1, "count": 2, "entries": entries()}))}),
    "DN05": lambda: run_origin({"/api/transparency/entries": nested(
        page_bytes(honest_pages(entries(), 1000)[0]), before=b'}],"nextAfter"')}),
    "DN06": committed,
    "DN07": lambda: run_folder(
        S01, {"entry-set-4-1.json": nested(file(S01, "entry-set-4-1.json"))}),
    "DN08": lambda: run_folder(
        G01, {"supply-evidence-3.json": nested(file(G01, "supply-evidence-3.json"))}),
    "DN09": lambda: run_folder(
        A01, {"beacon-33477412.json": nested(file(A01, "beacon-33477412.json"), 20000)}),
    "DN10": lambda: run_folder(DEV_CHAIN, {"anchors-1.json": bundle()}),
    "DN11": lambda: run_folder(DEV_CHAIN, {"anchors-1.json": bundle(BOUND - 1)}),
    "DN12": lambda: run_folder(DEV_CHAIN, {"anchors-1.json": bundle(BOUND)}),
    "DN13": lambda: run_folder(
        DEV_CHAIN, {"anchors-1.json": with_a_string(file(DEV_CHAIN, "anchors-1.json"), NO_VALUES)}),
    "DN14": lambda: run_folder(DEV_CHAIN, {"anchors-1.json": file(
        DEV_CHAIN, "anchors-1.json").rstrip()[:-1] + b',"zzz":[' + b"[]," * 99999 + b"[]]}"}),
    "DN15": lambda: committed(altered=True),
}


def rows():
    found = re.findall(
        r"^\| \*\*(DN\d\d)\*\* \| (.+?) \| (.+?) \| (.+?) \| (.+?) \|$",
        _between("### 13.34 ", "**What these cases catch.**"), re.M)
    return {case: rest for case, *rest in found}


def limits(report):
    return [f for f in of_kind(report, "capability") if "nests deeper than the 256" in f["message"]]


class TestSection13_34(unittest.TestCase):
    def test_every_row_is_a_case_here_and_every_case_a_row(self):
        self.assertEqual(sorted(rows()), sorted(CASES))

    def test_each_document_gets_its_rows_verdict_and_only_a_failed_one_is_accused(self):
        for case, build in CASES.items():
            _what, expected, _before, verdict = rows()[case]
            with self.subTest(case=case):
                code, report = build()
                self.assertEqual(report["verdict"], verdict, report["findings"])
                self.assertEqual(
                    code, {"VERIFIED": 0, "FAILED": 1, "INCOMPLETE": 2, "NOTHING VERIFIED": 3}[verdict])
                self.assertEqual(bool(of_kind(report, "integrity")), verdict == "FAILED")
                self.assertEqual(of_kind(report, "usage"), [])
                said = limits(report)
                self.assertEqual(len(said), 1 if "capability" in expected else 0)
                for finding in said:
                    self.assertIn("(§9.8)", finding["message"])
                    self.assertIn("says nothing against the document", finding["message"])
                    self.assertTrue(finding["where"])

    def test_what_is_unread_is_counted_as_neither_passed_nor_failed(self):
        for case, item, said in (
            ("DN06", "C11", "0 bound, 0 did not hold, 1 left incomplete"),
            ("DN07", "C12", "0 did not hold, 1 left incomplete"),
            ("DN08", "C17", "1 incomplete"),
            ("DN09", "C18", "0 verified, 0 refused, 1 not checked (capability)"),
        ):
            with self.subTest(case=case):
                found = CASES[case]()[1]["conformance"][item]
                self.assertNotEqual(found["status"], "failed")
                self.assertIn(said, found["detail"])


def levels(parsed):
    """How many levels §9.8 counts in what was parsed: the same count, made the plain way."""
    if isinstance(parsed, (dict, list)):
        inside = parsed.values() if isinstance(parsed, dict) else parsed
        return 1 + max(map(levels, inside), default=0)
    return 0


class TestTheLevels(unittest.TestCase):
    def counts(self, raw, expected):
        deeper = canonical_json.nests_deeper
        self.assertFalse(deeper(raw, expected), raw[:200])
        if expected:
            self.assertTrue(deeper(raw, expected - 1), raw[:200])

    def test_by_hand(self):
        for text, expected in (
            ("0", 0), ('"[["', 0), ("[]", 1), ("{}", 1), ("[0,0]", 1), ("[[],[]]", 2),
            ("[[],{},[[]]]", 3), ('{"a":{"b":[1,2]},"c":null}', 3), ('{"[[":"{{"}', 1),
            ('["\\"[",[]]', 2), ('["\\\\",[]]', 2), ('["\\\\\\"[",[]]', 2), ('["]]",[["]"]]]', 3),
        ):
            with self.subTest(text=text):
                self.assertEqual(levels(json.loads(text)), expected)
                self.counts(text.encode("ascii"), expected)

    def test_on_documents_made_at_random(self):
        rng = random.Random(65)
        text = ',:[]{}"\\ \n0a\u00e9\U0001f525'

        def some(depth):
            kind = rng.randrange(8 if depth else 3)
            if kind < 3:
                return "".join(rng.choice(text) for _ in range(rng.randrange(6)))
            if kind < 6:
                return [some(depth - 1) for _ in range(rng.randrange(4))]
            return {str(n) + rng.choice(text): some(depth - 1) for n in range(rng.randrange(4))}

        for _ in range(2000):
            document = some(7)
            raw = json.dumps(document, ensure_ascii=rng.random() < 0.5,
                             indent=rng.choice([None, 1])).encode("utf-8")
            self.counts(raw, levels(document))

    def test_no_document_of_any_fixture_comes_near_the_bound(self):
        deepest = 0
        for directory, _names, names in os.walk(FIXTURES):
            for name in names:
                if name.endswith(".json") and name not in ("MANIFEST.json", "vectors.json"):
                    try:
                        parsed = json.loads(file(directory, name).decode("utf-8"))
                    except ValueError:
                        continue
                    self.counts(file(directory, name), levels(parsed))
                    deepest = max(deepest, levels(parsed))
        self.assertEqual(deepest, 8)  # a group's editions in the pull rates document (§9.9)

    def test_the_bound_exactly_and_what_is_no_json_past_it(self):
        for read in (canonical_json.read_json, canonical_json.read_json_noting_duplicates):
            for limit in (None, canonical_json.MAX_VALUES):
                with self.subTest(read=read.__name__, limit=limit):
                    read(nest(BOUND), limit=limit)
                    for raw in (nest(BOUND + 1), b"[" * (BOUND + 1), nest(BOUND + 1) + b"\xff",
                                b'{"a":' * (BOUND + 1)):
                        with self.assertRaises(canonical_json.JSONDepthError) as caught:
                            read(raw, limit=limit, where="here")
                        self.assertEqual(caught.exception.where, "here")
                    with self.assertRaises(ValueError):
                        read(b"[" * BOUND, limit=limit)

    def test_it_is_asked_before_a_value_is_made_and_keeps_nothing(self):
        raw = b'["[[",' * 200000
        with mock.patch.object(canonical_json.json, "loads", side_effect=AssertionError):
            tracemalloc.start()
            try:
                with self.assertRaises(canonical_json.JSONDepthError):
                    canonical_json.read_json(raw, limit=None)
                most = tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
        self.assertLess(most, 2 * len(raw) + 100000)

    def test_what_is_no_json_is_not_counted_to_its_end(self):
        """Many more brackets or strings than the largest bound on values allows are the
        parser's to refuse, and are not looked at one by one first (review R1)."""
        self.assertEqual(canonical_json._MOST_OF_THEM, 3 * 1500000)
        # As many as JSON can have for its 100 values: each a named object, the deep one last.
        dense = b'{' + b'"":{},' * 97 + b'"":{"":{}}}'
        self.assertEqual(levels(json.loads(dense)), 3)
        self.assertEqual(canonical_json.holds_more_values(dense, 99), True)
        self.assertEqual(canonical_json.holds_more_values(dense, 100), False)
        with mock.patch.object(canonical_json, "_MOST_OF_THEM", 3 * 100):
            self.counts(dense, 3)
            for start in (b"", b"["):
                for crowd_of in (b"[]", b"{}", b'""'):
                    raw = start + crowd_of * 1000 + nest(BOUND + 1)
                    self.assertFalse(canonical_json.nests_deeper(raw, BOUND))
                    with self.assertRaises(json.JSONDecodeError):
                        canonical_json.read_json(raw)

    def test_the_parsers_own_limit_is_the_same_answer(self):
        """Met only by a program that has used nearly all of it before it asks."""
        with mock.patch.object(canonical_json.json, "loads", side_effect=RecursionError):
            for read in (canonical_json.read_json, canonical_json.read_json_noting_duplicates):
                with self.assertRaises(canonical_json.JSONDepthError):
                    read(b"[]")

    def test_it_is_a_capability_and_no_statement_about_the_bytes(self):
        self.assertTrue(issubclass(canonical_json.JSONDepthError, CapabilityError))
        self.assertFalse(issubclass(canonical_json.JSONDepthError, ValueError))

    def test_the_document_and_the_report_state_the_bound(self):
        self.assertEqual(canonical_json.MAX_NESTING, BOUND)
        spec = " ".join(_between("### 9.8 ", "\n---\n").split())
        self.assertIn("262,144 of any other, and 256 levels of any", spec)
        self.assertIn("SHOULD leave room for 64 levels", spec)
        self.assertIn("256 levels deep", " ".join(IMPLEMENTATION_LIMITS))


class TestTheOtherReaders(unittest.TestCase):
    """The table gives most documents one route each. These are the others."""

    def limited(self, code_and_report):
        code, report = code_and_report
        self.assertNotEqual(code, 0)
        self.assertEqual(of_kind(report, "integrity") + of_kind(report, "usage"), [])
        self.assertEqual(len(limits(report)), 1, report["findings"])
        return limits(report)[0]

    def test_a_folders_documents(self):
        metadata = b'{"formatVersion":1,"name":"","rarity":"","editionCap":1}'
        for name, raw in (
            ("entries.json", nested(page_bytes(
                {"entriesFormatVersion": 1, "count": 2, "entries": entries()}))),
            ("leaf-set-1.json", nested(file(DEV_CHAIN, "leaf-set-1.json"))),
            ("proof-newest.json", nested(file(DEV_CHAIN, "proof-newest.json"))),
            ("metadata-1.json", nested(metadata)), ("a.json", nested(metadata)),
            ("notes.json", nest(DEEP)),
        ):
            with self.subTest(name=name):
                found = self.limited(run_folder(DEV_CHAIN, {name: raw}))
                self.assertIn(name, found["where"])

    def test_a_committed_roster(self):
        """§6.2q's document is read twice, the first time for a member named twice."""
        raw = nested(file(G01, "commitment-2.json"))
        run = json.loads(file(G01, "entries.json"))
        element = (run["entries"] if isinstance(run, dict) else run)[1]
        element["merkleRoot"] = hashlib.sha256(raw).hexdigest()
        documents = commitment_document
        result = documents.verify_commitment_document(parse_entry(element), raw, "roster")
        self.assertEqual(result.outcome, documents.INCOMPLETE)
        self.assertEqual([(f.kind.value, f.where) for f in result.findings],
                         [("capability", "roster")])

    def test_metadata_named_on_the_command_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "metadata.json")
            with open(path, "wb") as handle:
                handle.write(nest(DEEP))
            for argv in (("--metadata", path), ("--metadata-committed", path, "0" * 64)):
                with self.subTest(argv=argv[0]):
                    code, report = run_cli("--dir", DEV_CHAIN, *argv)
                    self.assertEqual((code, report["verdict"]), (2, "INCOMPLETE"))
                    self.assertIn("metadata.json", self.limited((code, report))["where"])

    def test_one_not_read_leaves_the_log_checked(self):
        """Past either bound of §9.8, by either flag, and beside a file that is read: the limit
        is that file's, and an altered entry is still found (review R1)."""
        altered = entries()
        altered[0]["entryHash"] = "0" * 64
        altered = {"entries.json": json.dumps(altered).encode("ascii")}

        def accused(report):
            return [f["message"] for f in of_kind(report, "integrity")]

        plain = accused(run_folder(DEV_CHAIN, altered)[1])
        self.assertTrue(plain)
        with tempfile.TemporaryDirectory() as tmp:
            unread, good = os.path.join(tmp, "unread.json"), os.path.join(tmp, "good.json")
            with open(good, "wb") as handle:
                handle.write(b'{"formatVersion":1,"name":"a","rarity":"b","editionCap":1}')
            for raw in (nest(BOUND + 1), crowd(270000)):
                with open(unread, "wb") as handle:
                    handle.write(raw)
                for argv in (("--metadata", unread), ("--metadata-committed", unread, "0" * 64)):
                    with self.subTest(size=len(raw), argv=argv[0]):
                        code, report = run_folder(DEV_CHAIN, altered, *argv, "--metadata", good)
                        self.assertEqual((code, report["verdict"]), (1, "FAILED"))
                        self.assertEqual(accused(report), plain)
                        self.assertEqual([os.path.basename(f["where"].strip('"')) for f in
                                          of_kind(report, "capability")], ["unread.json"])
                        self.assertEqual(report["conformance"]["C6"]["status"], "checked")

    def test_one_not_read_counts_as_the_same_file_in_the_folder_does(self):
        """§6.2v's question 1: no draw is ranked beside a capability finding of the run."""
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "a.json")
            with open(path, "wb") as handle:
                handle.write(nest(BOUND + 1))
            named = run_folder(A01, {}, "--metadata", path)[1]
        beside = run_folder(A01, {"a.json": nest(BOUND + 1)})[1]
        self.assertIn("0 ranking(s) recomputed", beside["conformance"]["C18"]["detail"])
        for item in ("C6", "C18"):
            self.assertEqual(named["conformance"][item], beside["conformance"][item])

    def test_one_not_read_is_named_when_the_run_stops(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "unread.json")
            with open(path, "wb") as handle:
                handle.write(nest(BOUND + 1))
            code, report = run_cli("--dir", os.path.join(tmp, "nowhere"), "--metadata", path)
            self.assertNotIn(code, (0, 1, 2))
            self.assertEqual(len(limits(report)), 1, report["findings"])
            self.assertGreater(len(report["findings"]), 1)

    def test_a_beacon_not_read_states_no_round(self):
        judged = draw_ranking.verify_beacon_document(
            nested(file(A01, "beacon-33477412.json"), 20000), "beacon")
        self.assertEqual((judged.outcome, judged.round, judged.randomness),
                         (draw_ranking.BEACON_UNSUPPORTED, None, None))

    def test_a_500_whose_body_is_not_read_is_no_statement_of_the_publishers(self):
        body = nested(b'{"error":"a sentence"}', 20000)
        self.assertLess(len(body), fetch.MAX_ERROR_BODY_BYTES)
        self.assertEqual(fetch.classify_status(500, "https://o.example", body).kind.value,
                         "availability")


if __name__ == "__main__":
    unittest.main()
