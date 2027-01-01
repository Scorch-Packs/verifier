# -*- coding: utf-8 -*-
"""SPEC 1.28 — §13.33's cases, and what one document or one proof may hold.

1. **Each case of §13.33**, made from an honest artifact by the change its row names.
2. **The count** (§9.8) against a plain walk of what was parsed, and at its bound exactly.
3. **Every document this verifier reads** is held to the bound of its kind, from a folder,
   over HTTPS and from the command line, and the room §9.8 says a leaf set needs is there.
4. **What is kept follows what was read**: measured in bytes allocated, never in time.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import random
import re
import shutil
import sys
import tempfile
import tracemalloc
import unittest
import urllib.parse
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from tests.test_spec_1_15_ots_confirmation import (  # noqa: E402
    DEV_CHAIN, ENTRY_1, _attestation, _bitcoin, _ots,
)
from tests.test_spec_1_16_entries_walk import honest_pages, page_bytes  # noqa: E402
from tests.test_spec_1_25_precedence_and_cost import _between  # noqa: E402
from verifier import (  # noqa: E402
    __main__ as cli, anchors, canonical_json, entries_pages, fetch, leafset,
)
from verifier.report import IMPLEMENTATION_LIMITS, CapabilityError, Kind  # noqa: E402

G01 = os.path.join(ROOT, "fixtures", "spec-1.23", "g01-honest-chain")
ORIGIN = "https://origin.example"
SMALL, LARGE = 1 << 18, 1500000
#: A string holding everything that begins a value outside one, and a quotation mark escaped.
NO_VALUES = ',[{"' * 500000

UNKNOWN = _attestation("1122334455667788", b"")
BITCOIN = _bitcoin(800000)
OP = b"\x08"  # sha256, which has no argument


def forked(*attestations):
    return b"".join(b"\xff" + one for one in attestations[:-1]) + attestations[-1]


def crowd(count):
    """``count`` empty arrays, and the array that holds them: ``count + 1`` values."""
    return b"[" + b",".join([b"[]"] * count) + b"]"


def crowded(raw, count, before=b"}"):
    """The document with a member nothing reads, holding a crowd, written before its last brace."""
    head, brace, tail = raw.rpartition(before)
    return head.rstrip() + b',"zzz":' + crowd(count) + brace + tail


def file(directory, name):
    with open(os.path.join(directory, name), "rb") as handle:
        return handle.read()


def report_of(code_and_text):
    code, text = code_and_text
    return code, json.loads(text)


def run_cli(*argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = cli.main(list(argv) + ["--json"])
    return report_of((code, out.getvalue()))


def run_folder(source, files, *argv):
    """The program's report on a copy of ``source`` with ``files`` written into it; a file
    whose bytes are None is left out."""
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "case")
        shutil.copytree(source, path)
        for name, raw in files.items():
            if raw is None:
                os.remove(os.path.join(path, name))
            else:
                with open(os.path.join(path, name), "wb") as handle:
                    handle.write(raw)
        return run_cli("--dir", path, *argv)


def run_origin(answers, *argv):
    """The program's report on an origin that serves the dev chain, with ``answers`` in
    place of what their paths would have answered."""
    entries = json.loads(file(DEV_CHAIN, "entries.json"))
    served = {"/api/transparency/entries": page_bytes(honest_pages(entries, 1000)[0])}
    for seq in (1, 2):
        served["/api/transparency/leaf-sets/%d" % seq] = file(DEV_CHAIN, "leaf-set-%d.json" % seq)
        served["/api/transparency/anchors/%d" % seq] = file(DEV_CHAIN, "anchors-%d.json" % seq)
    served.update(answers)

    def get(url, timeout=0, max_bytes=0):
        path = urllib.parse.urlparse(url).path
        if path == "/api/transparency/pull-rates":
            raise fetch.classify_status(404, url)  # none published (§9.9)
        raw = served[path]
        return raw, {"etag": '"%s"' % hashlib.sha256(raw).hexdigest()}

    with mock.patch.object(fetch, "http_get", get):
        return run_cli("--base-url", ORIGIN, *argv)


def altered(raw, member):
    """The document with the first hex digit of that member's value changed."""
    at = raw.index(b'"%s"' % member)
    at = raw.index(b'"', raw.index(b":", at)) + 1
    return raw[:at] + (b"0" if raw[at:at + 1] != b"0" else b"1") + raw[at + 1:]


def page_crowded(count):
    """The walk's one page, its last entry holding the crowd."""
    entries = json.loads(file(DEV_CHAIN, "entries.json"))
    page = page_bytes(honest_pages(entries, 1000)[0])
    return crowded(page, count, before=b'}],"nextAfter"')


def with_proofs(*proofs):
    """``anchors-1.json``, its opentimestamps row once for each proof; None keeps the row's."""
    bundle = json.loads(file(DEV_CHAIN, "anchors-1.json"))
    (honest,) = [a for a in bundle["anchors"] if a["kind"] == "opentimestamps"]
    bundle["anchors"] = [a for a in bundle["anchors"] if a is not honest] + [
        honest if proof is None else dict(honest, proof=base64.b64encode(proof).decode("ascii"))
        for proof in proofs
    ]
    return json.dumps(bundle).encode("ascii")


def leaf_set(count):
    return crowded(file(DEV_CHAIN, "leaf-set-1.json"), count)


def bundle(count, seq=1):
    return crowded(file(DEV_CHAIN, "anchors-%d.json" % seq), count)


def with_a_string(raw, text):
    return raw.rstrip()[:-1] + b',"zzz":' + json.dumps(text).encode("ascii") + b"}"


#: The entry's other copy, and what states the digest of the bytes the crowd changes.
ALONE = dict.fromkeys(("http-leaf-set-1.json", "leaf-set-1.etag", "leaf-set-1.headers",
                       "proof-entry1-first.json", "proof-entry1-last.json"))


def run_leaf_set(raw):
    return run_folder(DEV_CHAIN, dict(ALONE, **{"leaf-set-1.json": raw}))


JSON_CASES = {
    "JV01": lambda: run_leaf_set(leaf_set(1500000)),
    "JV02": lambda: run_leaf_set(altered(leaf_set(1500000), b"merkleRoot")),
    "JV03": lambda: run_leaf_set(leaf_set(1000000)),
    "JV04": lambda: run_origin({"/api/transparency/entries": page_crowded(270000)}),
    "JV05": lambda: run_folder(
        G01, {"supply-evidence-3.json": crowded(file(G01, "supply-evidence-3.json"), 270000)}),
    "JV06": lambda: run_folder(DEV_CHAIN, {"anchors-1.json": bundle(270000)}),
    "JV07": lambda: run_folder(
        DEV_CHAIN,
        {"proof-newest.json": crowded(file(DEV_CHAIN, "proof-newest.json"), 270000)}),
    "JV08": lambda: run_folder(
        DEV_CHAIN, {"anchors-1.json": with_a_string(file(DEV_CHAIN, "anchors-1.json"), NO_VALUES)}),
}
JSON_CASES["JV09"] = JSON_CASES["JV06"]

OTS_CASES = {
    "OA01": [_ots(forked(*[UNKNOWN] * 1024, BITCOIN))],
    "OA02": [_ots(forked(BITCOIN, *[UNKNOWN] * 1024))],
    "OA03": [_ots(forked(*[UNKNOWN] * 1023, BITCOIN))],
    "OA04": [_ots(forked(*[UNKNOWN] * 1025))],
    "OA05": [_ots(forked(*[UNKNOWN] * 1024, BITCOIN), "11" * 32)],
    "OA06": [_ots(OP * 128 + BITCOIN)],
    "OA07": [_ots(OP * 129 + BITCOIN)],
    "OA08": [_ots(forked(*[UNKNOWN] * 1024, BITCOIN)), None],
}


def rows(letters):
    found = re.findall(
        r"^\| \*\*(%s\d\d)\*\* \| (.+?) \| (.+?) \| (.+?) \| (.+?) \|$" % letters,
        _between("### 13.33 ", "**What these cases catch.**"), re.M)
    return {case: rest for case, *rest in found}


def of_kind(report, kind):
    return [f for f in report["findings"] if f["kind"] == kind]


class TestSection13_33(unittest.TestCase):
    def test_every_row_is_a_case_here_and_every_case_a_row(self):
        self.assertEqual(sorted(rows("JV")), sorted(JSON_CASES))
        self.assertEqual(sorted(rows("OA")), sorted(OTS_CASES))

    def test_each_document_gets_its_rows_verdict_and_is_never_accused(self):
        for case, build in JSON_CASES.items():
            _what, _expected, _before, verdict = rows("JV")[case]
            with self.subTest(case=case):
                code, report = build()
                self.assertEqual(report["verdict"], verdict.split(",")[0], report["findings"])
                self.assertEqual(code == 0, verdict == "VERIFIED")
                self.assertEqual(of_kind(report, "integrity") + of_kind(report, "usage"), [])
                limits = [f for f in of_kind(report, "capability") if "§9.8" in f["message"]]
                self.assertEqual(len(limits), 0 if verdict == "VERIFIED" else 1)
                for finding in limits:
                    self.assertIn("says nothing against the document", finding["message"])

    def test_what_JV02_alters_fails_without_the_crowd(self):
        code, report = run_leaf_set(altered(leaf_set(10), b"merkleRoot"))
        self.assertEqual((code, report["verdict"]), (1, "FAILED"))

    def test_the_bundle_after_JV06_is_checked(self):
        _code, report = JSON_CASES["JV09"]()
        read = [e for e in report["examined"] if e.startswith("anchor bundle for seq")]
        self.assertEqual(len(read), 1)
        self.assertIn("anchors-2.json", read[0])

    def test_each_proof_gets_its_rows_outcome(self):
        for case, proofs in OTS_CASES.items():
            _what, expected, _before, outcome = rows("OA")[case]
            with self.subTest(case=case):
                result = self.judged(with_proofs(*proofs))
                last = result.opentimestamps[-1]
                self.assertEqual(last.outcome.lower(), outcome)
                said = [f for f in result.findings if f.where.startswith("case[%d]" % last.index)]
                self.assertTrue(said)
                limits = [f for f in said if f.kind is Kind.CAPABILITY]
                self.assertEqual(len(limits), 1 if "and capability" in expected else 0)
                for finding in limits:
                    self.assertIn("(§10.4.2)", finding.message)
                self.assertEqual(any(f.kind is Kind.INTEGRITY for f in said), case == "OA05")

    @staticmethod
    def judged(raw):
        parsed = anchors.parse_bundle(json.loads(raw), "case")
        return anchors.verify_bundle(parsed, ENTRY_1, "case")


def values(parsed):
    """How many values §9.8 counts in what was parsed: the same count, made the plain way."""
    if isinstance(parsed, dict):
        return 1 + sum(values(value) for value in parsed.values())
    if isinstance(parsed, list):
        return 1 + sum(values(value) for value in parsed)
    return 1


class TestTheCount(unittest.TestCase):
    """§9.8: counted from the bytes, before a value is made, a member's name not one."""

    def counts(self, raw, expected):
        holds = canonical_json.holds_more_values
        if expected > 1:  # a document is one value at the least, and no bound is lower
            self.assertTrue(holds(raw, expected - 1), raw[:200])
        self.assertFalse(holds(raw, expected), raw[:200])

    def test_by_hand(self):
        for text, expected in (
            ("0", 1), ('""', 1), ("[]", 1), ("{}", 1), ("[ \t\r\n]", 1), ("{ \n }", 1),
            ("[0]", 2), ("[0,0]", 3), ("[[]]", 2), ("[[],{}]", 3), ('{"a":0}', 2),
            ('{"a":{"b":[1,2]},"c":null}', 6), ('{"a,b":"c,[{"}', 2),
            ('["\\"",","]', 3), ('["\\\\",","]', 3), ('["\\\\\\",",0]', 3),
            ('{"[":"]","{":"}"}', 3), ('[ [ ] , { } ]', 3), ('["]"]', 2),
        ):
            with self.subTest(text=text):
                self.assertEqual(values(json.loads(text)), expected)
                self.counts(text.encode("ascii"), expected)

    def test_on_documents_made_at_random(self):
        rng = random.Random(62)
        text = ',:[]{}"\\ \n0a\u00e9\U0001f525'

        def some(depth):
            kind = rng.randrange(7 if depth else 4)
            if kind == 0:
                return rng.choice([None, True, False, 0, -1.5e300])
            if kind < 4:
                return "".join(rng.choice(text) for _ in range(rng.randrange(6)))
            if kind < 6:
                return [some(depth - 1) for _ in range(rng.randrange(5))]
            return {str(n) + rng.choice(text): some(depth - 1)
                    for n in range(rng.randrange(5))}

        for _ in range(2000):
            document = some(5)
            raw = json.dumps(
                document, ensure_ascii=rng.random() < 0.5, indent=rng.choice([None, 0, 1]),
                separators=rng.choice([(",", ":"), (" , ", " : ")])).encode("utf-8")
            self.counts(raw, values(document))

    def test_on_every_fixture(self):
        checked = 0
        for directory, _names, names in os.walk(os.path.join(ROOT, "fixtures")):
            for name in names:
                if name.endswith(".json"):
                    raw = file(directory, name)
                    try:
                        # A member named twice is two values, though a parser keeps one.
                        parsed = json.loads(
                            raw.decode("utf-8"),
                            object_pairs_hook=lambda pairs: dict(enumerate(v for _k, v in pairs)))
                    except (ValueError, RecursionError):
                        continue
                    self.counts(raw, values(parsed))
                    checked += 1
        self.assertGreater(checked, 100)

    def test_a_document_of_the_bound_is_read_and_one_value_more_is_not(self):
        for limit in (SMALL, LARGE):
            with self.subTest(limit=limit):
                self.assertEqual(
                    len(canonical_json.read_json(crowd(limit - 1), limit=limit)), limit - 1)
                with self.assertRaises(canonical_json.TooManyJsonValues) as caught:
                    canonical_json.read_json(crowd(limit), limit=limit, where="here")
                self.assertEqual(caught.exception.where, "here")

    def test_it_is_asked_before_a_value_is_made(self):
        with mock.patch.object(canonical_json.json, "loads", side_effect=AssertionError):
            for read in (canonical_json.read_json, canonical_json.read_json_noting_duplicates):
                with self.assertRaises(canonical_json.TooManyJsonValues):
                    read(crowd(SMALL))

    def test_past_the_bound_it_is_a_limit_even_of_what_is_no_json(self):
        for raw in (crowd(SMALL)[:-1], crowd(SMALL) + b"\xff", crowd(SMALL) + b'"',
                    b"[" * (SMALL + 1)):
            with self.assertRaises(canonical_json.TooManyJsonValues):
                canonical_json.read_json(raw)
        for raw in (b"[0,", b'["', b"[\xff]", b"[" * 200):
            with self.assertRaises((ValueError, UnicodeDecodeError)):
                canonical_json.read_json(raw)

    def test_it_is_a_capability_and_no_statement_about_the_bytes(self):
        self.assertTrue(issubclass(canonical_json.TooManyJsonValues, CapabilityError))
        self.assertFalse(issubclass(canonical_json.TooManyJsonValues, ValueError))
        for error in (anchors.OtsError, anchors.OtsUnknownOp):
            self.assertFalse(issubclass(anchors.OtsBeyondBound, error))


class TestTheRoomThereIs(unittest.TestCase):
    """§9.8's figures: what a genuine document holds, against the bound of its kind."""

    def leaf_sets(self):
        for directory, _names, names in os.walk(os.path.join(ROOT, "fixtures")):
            for name in names:
                if re.match(r"(http-)?leaf-set-\d+\.json$", name):
                    yield directory, name

    def test_no_leaf_of_any_fixture_is_denser_than_9_8_says(self):
        least = {1: (7, 355), 2: (7, 355), 3: (7, 355), 4: (8, 434), 5: (6, 342)}
        seen = {}
        for directory, name in self.leaf_sets():
            try:
                document = json.loads(file(directory, name))
                version, leaves = document["leafFormatVersion"], document["leaves"]
            except (ValueError, KeyError, TypeError):
                continue
            if version not in least or not isinstance(leaves, list):
                continue
            for leaf in leaves:
                if not isinstance(leaf, dict) or len(leaf) != least[version][0] - 1:
                    continue  # one a vector altered
                size = len(json.dumps(leaf, separators=(",", ":"), ensure_ascii=False))
                seen[version] = min(seen.get(version, size), size)
        self.assertGreaterEqual(len(seen), 3)
        for version, size in seen.items():
            self.assertGreaterEqual(size, least[version][1], version)

    def test_the_largest_leaf_set_downloaded_has_room(self):
        densest = max(7 / 356, 8 / 435, 6 / 343)  # each with the comma after it
        self.assertLess(densest, 1 / 48)
        self.assertLess(fetch.DEFAULT_MAX_BYTES * densest, 1320000)
        self.assertGreaterEqual(LARGE, fetch.DEFAULT_MAX_BYTES / 48)

    def test_a_full_page_has_room(self):
        entry = json.loads(file(DEV_CHAIN, "entries.json"))[0]
        tier = dict.fromkeys(("tier", "cards", "distinctHolders", "topHolderCards", "companyCards"))
        entry.update(drawOpenSeq=0, supplyTag="", tierStats=[tier] * 6)  # format 6 (§9.1)
        self.assertEqual(values(entry), 51)
        page = honest_pages([entry] * 1000, 1000)[0]
        self.assertLess(values(page), 52000)
        self.assertGreater(SMALL, 5 * values(page))

    def test_the_document_and_the_report_state_the_bounds(self):
        self.assertEqual((canonical_json.MAX_VALUES, canonical_json.MAX_VALUES_OF_THE_LARGEST),
                         (SMALL, LARGE))
        self.assertEqual((anchors.OTS_MAX_ATTESTATIONS, anchors.OTS_MAX_DEPTH), (1024, 256))
        spec = " ".join(_between("### 9.8 ", "\n---\n").split())
        self.assertIn("reads 1,500,000 values of a leaf set", spec)
        self.assertIn("and 262,144 of any other", spec)
        proofs = " ".join(_between("#### 10.4.2 ", "### 10.5 ").split())
        self.assertIn("reads 1,024 attestations and follows 128 ops on one path", proofs)
        said = " ".join(IMPLEMENTATION_LIMITS)
        for number in ("1,500,000", "262,144", "1,024 attestations", "128 ops"):
            self.assertIn(number, said)


class TestEveryDocumentIsHeldToItsBound(unittest.TestCase):
    """The table gives a leaf set, a page, evidence, a bundle and a proof one route each.
    These are the others."""

    def limited(self, code_and_report, bound):
        code, report = code_and_report
        self.assertNotEqual(code, 0)
        self.assertEqual(of_kind(report, "integrity") + of_kind(report, "usage"), [])
        said = [f for f in of_kind(report, "capability") if "§9.8" in f["message"]]
        self.assertEqual(len(said), 1, report["findings"])
        self.assertIn("more than %d JSON values" % bound, said[0]["message"])
        return said[0]

    def test_over_https(self):
        """And no crowd is parsed on the way, which the report alone would not show."""
        loads = json.loads

        def small(text, **knobs):
            self.assertLess(len(text), 500000)
            return loads(text, **knobs)

        proof = crowded(file(DEV_CHAIN, "proof-newest.json"), 270000)
        leaf = json.loads(proof)["leaf"]
        cases = (
            ("leaf-sets/1", leaf_set(1500000), LARGE, ()),
            ("anchors/1", bundle(270000), SMALL, ()),
            ("proof", proof, SMALL, ("--proof", "%s:%s:2" % (leaf["editionId"], leaf["serialNo"]))),
        )
        for path, raw, bound, argv in cases:
            with self.subTest(path=path), mock.patch.object(json, "loads", small):
                seen = self.limited(run_origin({"/api/transparency/" + path: raw}, *argv), bound)
                self.assertIn(path.split("/")[0], seen["where"])

    def test_the_run_in_one_document_has_the_larger(self):
        entries = json.loads(file(DEV_CHAIN, "entries.json"))
        whole = page_bytes({"entriesFormatVersion": 1, "count": 2, "entries": entries})
        for count, verdict in ((270000, "VERIFIED"), (1500000, "NOTHING VERIFIED")):
            raw = crowded(whole, count)
            with self.subTest(count=count):
                code, report = run_origin({"/api/transparency/entries": raw})
                self.assertEqual(report["verdict"], verdict)
                code, report = run_folder(DEV_CHAIN, {"entries.json": raw})
                self.assertEqual(report["verdict"] == "VERIFIED", verdict == "VERIFIED")
        self.limited((code, report), LARGE)

    def test_a_page_after_the_first(self):
        entries = json.loads(file(DEV_CHAIN, "entries.json"))
        first, second = map(page_bytes, honest_pages(entries, 1))
        answers = [first, second.replace(b"}],", b',"zzz":' + crowd(270000) + b"}],")]
        walk = entries_pages.walk_entries(
            lambda _head, _after, number: (answers[number - 1], "page"), "the walk")
        self.assertEqual((walk.status, walk.requested), (entries_pages.INCOMPLETE, 2))
        self.assertIn("page 2 of the entries walk", walk.findings[-1].message)

    def test_a_folders_other_documents(self):
        metadata = b'{"formatVersion":1,"name":"","rarity":"","editionCap":1}'
        for name, raw in (("metadata-1.json", b'{"name":""}'), ("a.json", metadata),
                          ("b.json", b'{"holderIds":[]}')):
            with self.subTest(name=name):
                self.limited(run_folder(DEV_CHAIN, {name: crowded(raw, 270000)}), SMALL)

    def test_a_file_no_one_can_name_is_said_to_be_unread(self):
        finding = self.limited(run_folder(DEV_CHAIN, {"notes.json": crowd(1500000)}), LARGE)
        self.assertIn("notes.json", finding["where"])

    def test_metadata_named_on_the_command_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "metadata.json")
            with open(path, "wb") as handle:
                handle.write(crowd(270000))
            for argv in (("--metadata", path), ("--metadata-committed", path, "0" * 64)):
                with self.subTest(argv=argv[0]):
                    finding = self.limited(run_cli("--dir", DEV_CHAIN, *argv), SMALL)
                    self.assertIn("metadata.json", finding["where"])

    def test_a_library_caller_is_told_the_same(self):
        with self.assertRaises(canonical_json.TooManyJsonValues):
            leafset.parse_leaf_set(leaf_set(1500000))


class TestADocumentIsReadAgain(unittest.TestCase):
    """A bundle and a proof are read by the loader, and again where they are judged. How deep
    a nesting Python's parser follows depends on how deep the program already is, so until 1.29
    the second reading could fail where the first did not. The bound of §9.8 is far below the
    parser's, so now both answer alike; and if the second fails, the run still gives its
    verdict (§8.1)."""

    NAMES = ("anchors-1.json", "proof-newest.json")

    @staticmethod
    def nested(name, depth):
        raw = file(DEV_CHAIN, name).rstrip()
        return raw[:-1] + b',"zzz":' + b"[" * depth + b"]" * depth + b"}"

    def from_a_folder(self, depth):
        return run_folder(DEV_CHAIN, {name: self.nested(name, depth) for name in self.NAMES})

    def from_an_origin(self, depth):
        proof = self.nested("proof-newest.json", depth)
        leaf = json.loads(file(DEV_CHAIN, "proof-newest.json"))["leaf"]
        return run_origin(
            {"/api/transparency/anchors/1": self.nested("anchors-1.json", depth),
             "/api/transparency/proof": proof},
            "--proof", "%s:%s:2" % (leaf["editionId"], leaf["serialNo"]))

    def test_every_depth_about_the_bound_and_the_parsers_limit_gets_its_verdict(self):
        """Python's own limit is some 987 on 3.11, and 9,993 on 3.13. The object that holds
        the nest is one level more."""
        for run in (self.from_a_folder, self.from_an_origin):
            for depth in (254, 255, 256, 257, *range(975, 995, 2), 9990, 9995, 200000):
                with self.subTest(run=run.__name__, depth=depth):
                    code, report = run(depth)
                    self.assertEqual((code, report["verdict"]),
                                     (0, "VERIFIED") if depth < 256 else (2, "INCOMPLETE"))

    def unread(self, files):
        def fails(document):
            raise canonical_json.JSONDepthError("the document nests deeper", where=document.origin)

        with mock.patch.object(fetch.UnkeptDocument, "parsed", property(fails, lambda *_: None)):
            return run_folder(DEV_CHAIN, files)

    def test_one_that_cannot_be_read_again_is_said_to_be_unread_and_accused_of_nothing(self):
        code, report = self.unread({})
        self.assertEqual((code, report["verdict"]), (2, "INCOMPLETE"))
        said = [f["where"] for f in of_kind(report, "capability")
                if "nests deeper" in f["message"]]
        names = [n for n in os.listdir(DEV_CHAIN) if re.match(r"(anchors|proof)-.*json$", n)]
        self.assertEqual(sorted(map(os.path.basename, said)), sorted(names))
        self.assertEqual(of_kind(report, "integrity"), [])
        for name, what in (("C4", "inclusion-proof document"), ("C7", "anchor bundle")):
            self.assertEqual(report["conformance"][name]["detail"], "no %s was available" % what)
        self.assertNotIn("anchors examined", report["counters"])

    def test_it_hides_nothing_that_another_file_shows(self):
        files = dict(ALONE, **{
            "leaf-set-1.json": altered(file(DEV_CHAIN, "leaf-set-1.json"), b"merkleRoot")})
        code, report = self.unread(files)
        self.assertEqual((code, report["verdict"]), (1, "FAILED"))


class TestWhatIsKeptFollowsWhatWasRead(unittest.TestCase):
    def held(self, act):
        """What ``act`` gave, the most bytes it held at once, and those it still holds."""
        tracemalloc.start()
        try:
            given = act()
            still, most = tracemalloc.get_traced_memory()
            return given, most, still
        finally:
            tracemalloc.stop()

    def test_a_document_past_the_bound_is_turned_away_in_twice_its_bytes(self):
        for what in (b"[]", b"{}", b'{"":0}', b"0", b'"\\\\"'):
            raw = b"[" + b",".join([what] * SMALL) + b"]"

            def read():
                with self.assertRaises(canonical_json.TooManyJsonValues):
                    canonical_json.read_json(raw)

            with self.subTest(what=what):
                self.assertLess(self.held(read)[1], 2 * len(raw) + 100000)

    def test_attestations_past_the_bound_are_not_kept(self):
        tree = forked(*[UNKNOWN] * 100000)
        proof, most, _still = self.held(lambda: anchors.parse_ots(_ots(tree)))
        self.assertEqual(len(proof.attestations), 1024)
        self.assertTrue(proof.stopped)
        self.assertEqual(proof.notes, [])  # what was not walked is not "trailing"
        self.assertLess(most, 2 * len(tree))

    def test_what_was_parsed_of_a_document_is_not_kept(self):
        """One leaf set, one bundle, one proof and one piece of evidence for every entry may
        be in a run, so what a loader keeps of each is its bytes."""
        cases = {
            "leaf-set-1.json": leaf_set(200000),
            "anchors-1.json": bundle(200000),
            "proof-newest.json": crowded(file(DEV_CHAIN, "proof-newest.json"), 200000),
            "supply-evidence-1.json": b'{"supplyEvidenceFormatVersion":1,"zzz":%s}' % crowd(200000),
        }
        for name, raw in cases.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                with open(os.path.join(tmp, name), "wb") as handle:
                    handle.write(raw)
                artifacts, _most, still = self.held(lambda: fetch.load_from_directory(tmp))
                kept = (artifacts.leaf_sets + artifacts.bundles + artifacts.proofs
                        + artifacts.supply_evidence)
                self.assertEqual([document.raw for document in kept], [raw])
                if not artifacts.supply_evidence:  # which is read where it is judged
                    self.assertEqual(kept[0].parsed, json.loads(raw))
                self.assertLess(still, 2 * len(raw) + 100000)

    def test_a_string_is_encoded_without_a_list_of_its_characters(self):
        for text in ("a" * 1000000, "\U0001f525" * 250000):
            _out, most, _still = self.held(lambda: canonical_json.encode_string(text))
            self.assertLess(most, 5 * sys.getsizeof(text))


class TestAStringIsEncodedAsItWas(unittest.TestCase):
    """§1.7 and §1.8, character by character: what ``encode_string`` was before it was
    rewritten to make nothing of each character."""

    @staticmethod
    def plainly(text):
        named = {8: "\\b", 9: "\\t", 10: "\\n", 12: "\\f", 13: "\\r", 34: '\\"', 92: "\\\\"}
        out, at = "", 0
        while at < len(text):
            code = ord(text[at])
            following = ord(text[at + 1]) if at + 1 < len(text) else 0
            if 0xD800 <= code <= 0xDBFF and 0xDC00 <= following <= 0xDFFF:
                out += chr(0x10000 + ((code - 0xD800) << 10) + following - 0xDC00)
                at += 2
                continue
            if 0xD800 <= code <= 0xDFFF:
                raise ValueError("%04x at %d" % (code, at))
            out += named.get(code, "\\u%04x" % code if code < 32 else chr(code))
            at += 1
        return '"' + out + '"'

    def same(self, text):
        try:
            expected = self.plainly(text)
        except ValueError as exc:
            with self.assertRaises(canonical_json.SCJError) as caught:
                canonical_json.encode_string(text)
            code, at = str(exc).split(" at ")
            self.assertIn("U+%s" % code.upper(), str(caught.exception))
            self.assertIn(at, str(caught.exception))
        else:
            self.assertEqual(canonical_json.encode_string(text), expected)

    def test_every_character_of_the_first_plane(self):
        for code in range(0x10000):
            if code < 0x300 or 0xD7F0 <= code < 0xE010 or code % 97 == 0:
                self.same(chr(code))
                self.same("a" + chr(code) + "\n")

    def test_strings_made_at_random(self):
        rng = random.Random(62)
        letters = 'a"\\\n\x00\x1f\x7f\u2028\u00e9\ud83d\udd25\ud800\udfff\U0001f525'
        for _ in range(5000):
            self.same("".join(rng.choice(letters) for _ in range(rng.randrange(8))))


if __name__ == "__main__":
    unittest.main()
