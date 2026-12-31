# -*- coding: utf-8 -*-
"""SPEC 1.11 §6.2j and §9.7 — the published entry set, and its digest recomputed.

The first half points the verifier at every directory of ``fixtures/spec-1.11/``
and holds what it says to ``MANIFEST.json``'s ``expect`` block, as the 1.8 and
1.9 suites do: every expected value is read from the manifest when the test
runs, and nothing in ``verifier/`` knows a vector's name. A key the manifest
omits is NOT SPECIFIED by that vector. The manifest's values were produced by
the publisher's own code and re-derived from the prose; nothing here generates
an expected value by calling the code under test.

The second half covers from the prose what a directory cannot reach: the HTTPS
route, walked against an origin written from §9.7 — honest at any page size,
and every hostile behaviour §9.7 names (a cursor ignored, a limit changed, an
endless walk of empty pages, a page or a set beyond the bound, each failure
status) — each rule of a page, the order of the binding's questions, the
privacy boundary, and that the 1.9 vectors moved exactly as 1.11 says.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import math
import os
import re
import sys
import unittest
import urllib.parse
from typing import Any, Dict, List, Optional

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from verifier import commitment_document as commitments  # noqa: E402
from verifier import entry_set  # noqa: E402
from verifier import entry_set_pages as pages  # noqa: E402
from verifier import fetch  # noqa: E402
from verifier.__main__ import main, verify_artifacts  # noqa: E402
from verifier.chain import (  # noqa: E402
    DRAW_DIGITAL_CLOSE,
    DRAW_SNAPSHOT,
    SUPPORTED,
    entry_hash,
    parse_entries,
    parse_entry,
    verify_chain,
)
from verifier.fetch import load_from_directory, load_from_https  # noqa: E402
from verifier.report import (  # noqa: E402
    EXIT_CODES,
    AvailabilityError,
    CapabilityError,
    Kind,
    Status,
    Verdict,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS = os.path.join(ROOT, "fixtures", "spec-1.11")
SPEC = os.path.join(ROOT, "SPEC.md")
ORIGIN = "https://example.test"

with open(os.path.join(VECTORS, "MANIFEST.json"), "rb") as _handle:
    MANIFEST = json.loads(_handle.read().decode("utf-8"))

#: SPEC 1.14 seals a close's set (§6.2h, §9.7), and restates the one row here
#: whose close's set was not offered — S05 — in ``fixtures/spec-1.14``'s
#: ``supersedes``. No byte of this directory moved, and no verdict.
with open(os.path.join(ROOT, "fixtures", "spec-1.14", "MANIFEST.json"), "rb") as _handle:
    SUPERSEDES_1_14 = json.loads(_handle.read().decode("utf-8"))["supersedes"]
EXPECT_1_11 = {vector["id"]: vector["expect"] for vector in MANIFEST["vectors"]}
for _vector in MANIFEST["vectors"]:
    if _vector["id"] in SUPERSEDES_1_14["spec-1.11"]["vectors"]:
        _vector["expect"] = SUPERSEDES_1_14["spec-1.11"]["vectors"][_vector["id"]]

OUTCOMES = {
    "RECOMPUTED": pages.RECOMPUTED,
    "FAILED": pages.FAILED,
    "INCOMPLETE": pages.INCOMPLETE,
    "UNAVAILABLE": pages.UNAVAILABLE,
    "SEALED": pages.SEALED,
}
#: The rule that decided an entry set, as a pattern of the one finding that
#: carried it. A rule is named by what it says, so a walk that reached the right
#: outcome by the wrong rule fails here.
FAILED_AT = {
    "notAvailable": r"was not available to this run",
    "notObtained": r"was not obtained, so the set was not obtained",
    "version": r"declares entry-set page documentVersion",
    "structure": r"is not a public entry identifier|must be|is missing|does not define",
    "request": r"does not answer the request|states seq|states limit",
    "header": r"states a different .* from page 1 of the same set",
    "duplicate": r"is the same as identifier",
    "order": r"is before identifier",
    "beyondCount": r"more identifiers than the entryCount",
    "continuation": r"a page with a continuation is full|nextAfter is not its own last",
    "count": r"the last page ends the set after",
    "binding": r"names a draw_\w+, and the chain's entry|names the open at seq",
    "statement": r"the pages misstate the commitment",
    "digest": r"The published list is not the committed set",
    "stray": r"that type commits no entry set",
}


def _spec() -> str:
    with open(SPEC, "rb") as handle:
        return handle.read().decode("utf-8")


def section(heading: str, end: Optional[str] = None) -> str:
    text = _spec().split(heading, 1)[1]
    return text.split(end, 1)[0] if end else text


def section_13_16() -> str:
    return section("### 13.16 The published entry set (1.11)")


def section_9_7() -> str:
    return section("### 9.7 ", "## 10. External attestations")


class Run:
    def __init__(self, vector):
        self.vector = vector
        self.artifacts = load_from_directory(os.path.join(VECTORS, vector["dir"]))
        self.report = verify_artifacts(self.artifacts)
        self.entries, _r, _n = parse_entries(
            self.artifacts.entries.parsed, self.artifacts.entries.origin
        )
        self.chain = verify_chain(self.entries)

    @property
    def expect(self):
        return self.vector["expect"]


_RUNS: Dict[str, Run] = {}


def runs():
    for vector in MANIFEST["vectors"]:
        if vector["id"] not in _RUNS:
            _RUNS[vector["id"]] = Run(vector)
        yield _RUNS[vector["id"]]


def vector_run(vector_id: str) -> Run:
    for result in runs():
        if result.vector["id"] == vector_id:
            return result
    raise AssertionError(vector_id)


def outcomes_of(result: Run) -> Dict[int, Any]:
    """C12's result for every set the run owed or was offered, rebuilt the way
    ``verify_artifacts`` does — the commitment results first."""
    offered = {d.seq: d for d in result.artifacts.commitments}
    bound: Dict[int, Any] = {}
    for entry, kind in zip(result.entries, result.chain.classes):
        if kind == SUPPORTED and entry.entry_type in pages.ENTRY_SET_COMMITMENTS:
            document = offered.get(entry.seq)
            bound[entry.seq] = commitments.verify_commitment_document(
                entry, None if document is None else document.raw, "x"
            )
    walks = dict(result.artifacts.entry_sets)
    by_seq = {e.seq: e for e in result.entries}
    out: Dict[int, Any] = {}
    for entry, kind in zip(result.entries, result.chain.classes):
        if kind == SUPPORTED and entry.entry_type in pages.ENTRY_SET_COMMITMENTS:
            out[entry.seq] = pages.verify_entry_set(
                entry, walks.pop(entry.seq, None), bound[entry.seq], "x"
            )
    for seq, walk in walks.items():
        out[seq] = pages.verify_stray_entry_set(seq, by_seq.get(seq), walk.origin)
    return out


# ---------------------------------------------------------------------------
# The vectors are the ones §13.16 prints, and complete
# ---------------------------------------------------------------------------


class TestTheVectorsAreTheOnesSection13_16Prints(unittest.TestCase):
    def test_the_manifest_holds_every_row_of_section_13_16_in_order(self):
        rows = re.findall(r"^\| \*\*(S\d\d)\*\* \|", section_13_16(), re.M)
        self.assertEqual(len(rows), 20, "§13.16's table was not found whole")
        self.assertEqual([v["id"] for v in MANIFEST["vectors"]], rows)

    def test_every_row_s_verdict_is_the_manifest_s(self):
        for vector in MANIFEST["vectors"]:
            with self.subTest(vector=vector["id"]):
                (row,) = [l for l in section_13_16().splitlines()
                          if l.startswith("| **%s** |" % vector["id"])]
                self.assertTrue(row.endswith("| %s |" % vector["expect"]["referenceVerdict"]), row)

    def test_every_directory_holds_exactly_the_files_the_manifest_lists_with_their_bytes(self):
        for vector in MANIFEST["vectors"]:
            with self.subTest(vector=vector["id"]):
                directory = os.path.join(VECTORS, vector["dir"])
                self.assertEqual(sorted(os.listdir(directory)), sorted(vector["files"]))
                for name, digest in vector["files"].items():
                    with open(os.path.join(directory, name), "rb") as handle:
                        self.assertEqual(hashlib.sha256(handle.read()).hexdigest(), digest)

    def test_the_base_run_is_1_9_s_E01_byte_for_byte(self):
        e01 = os.path.join(ROOT, "fixtures", "spec-1.9", "e01-open-close-snapshot-bound")
        with open(os.path.join(e01, "entries.json"), "rb") as handle:
            base = json.loads(handle.read())["entries"]
        with open(os.path.join(e01, "commitment-2.json"), "rb") as handle:
            open_document = handle.read()
        for result in runs():
            with self.subTest(vector=result.vector["id"]):
                self.assertEqual(result.artifacts.entries.parsed["entries"][:2], base[:2])
                (document,) = [d for d in result.artifacts.commitments if d.seq == 2]
                self.assertEqual(document.raw, open_document)

    def test_the_public_identifiers_are_the_construction_s(self):
        """§6.2j's construction, from the prose with hashlib and uuid — and the
        package's own function, which no verdict depends on, agrees."""
        import uuid

        for vector in MANIFEST["publicEntryIds"]["vectors"]:
            with self.subTest(entry=vector["entryId"]):
                by_hand = hashlib.sha256(
                    b"scorch:public-entry-id:v1" + b"\x00" + uuid.UUID(vector["entryId"]).bytes
                ).hexdigest()
                self.assertEqual(by_hand, vector["publicEntryId"])
                self.assertEqual(pages.public_entry_id(vector["entryId"]), vector["publicEntryId"])
                self.assertEqual(pages.public_entry_id(vector["entryId"].upper()), vector["publicEntryId"])
                self.assertIn("`%s`" % vector["publicEntryId"], _spec())

    def test_section_6_2j_prints_the_publisher_s_golden_vector(self):
        text = section("### 6.2j ", "### 6.3 ")
        self.assertIn(
            "| `0192f0a0-1234-7abc-8def-0123456789ab` | "
            "`23191f9ed11bf05ac972aad7fa6794602eaed264570b26129e5f34243fb4c9aa` |",
            text,
        )

    def test_a_non_canonical_entry_id_has_no_public_identifier(self):
        good = "0192f0a0-1234-7abc-8def-0123456789ab"
        for bad in ("", good.replace("-", ""), "{%s}" % good, " " + good, good[:-1], good + "0", 7):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    pages.public_entry_id(bad)

    def test_every_entry_set_vector_digest_and_length(self):
        for vector in MANIFEST["entrySetVectors"]:
            with self.subTest(vector=vector["id"]):
                preimage = entry_set.entry_set_preimage(
                    vector["type"], vector["drawOpenSeq"], vector["identifiers"]
                )
                self.assertEqual(len(preimage), vector["length"])
                self.assertEqual(len(preimage), 41 + 68 * len(vector["identifiers"]))
                self.assertEqual(
                    entry_set.entry_set_hash(vector["type"], vector["drawOpenSeq"], vector["identifiers"]),
                    vector["entrySetHash"],
                )
                (row,) = [l for l in section_13_16().splitlines() if l.startswith("| %s |" % vector["id"])]
                self.assertIn("| %d |" % vector["length"], row)
                self.assertIn(vector["entrySetHash"], row)

    def test_the_documents_and_the_page_section_13_16_prints(self):
        text = section_13_16()
        for name in ("honestClose", "honestSnapshot"):
            listed = MANIFEST["documents"][name]
            self.assertIn(listed["text"], text)
            self.assertIn(listed["sha256"], text)
            self.assertIn("%d bytes" % listed["length"], text)
            self.assertEqual(hashlib.sha256(listed["text"].encode()).hexdigest(), listed["sha256"])
        with open(os.path.join(VECTORS, "s01-honest-sets-recomputed", "entry-set-4-1.json"), "rb") as handle:
            self.assertIn(handle.read().decode("utf-8"), text)
        for entry in vector_run("S01").expect["entries"][2:]:
            self.assertIn(entry["recomputedEntryHash"], text)


# ---------------------------------------------------------------------------
# Every entry, every commitment, every entry set, every report
# ---------------------------------------------------------------------------


class TestEveryVectorIsWhatTheManifestSays(unittest.TestCase):
    def test_every_entry_is_supported_and_reproduces_the_publisher_s_hash(self):
        for result in runs():
            for index, want in enumerate(result.expect["entries"]):
                with self.subTest(vector=result.vector["id"], seq=want["seq"]):
                    entry = result.entries[index]
                    self.assertEqual(entry.seq, want["seq"])
                    self.assertEqual(result.chain.classes[index], SUPPORTED)
                    self.assertEqual(entry_hash(entry), want["recomputedEntryHash"])
                    self.assertEqual(entry.entry_hash, want["publisherHash"])
                    if "slot" in want:
                        self.assertEqual(entry.merkle_root, want["slot"])
            self.assertEqual(result.chain.problems, [])

    def test_every_commitment_binds(self):
        for result in runs():
            for want in result.expect["commitments"]:
                with self.subTest(vector=result.vector["id"], seq=want["seq"]):
                    entry = result.entries[want["seq"] - 1]
                    (document,) = [d for d in result.artifacts.commitments if d.seq == want["seq"]]
                    bound = commitments.verify_commitment_document(entry, document.raw, "x")
                    self.assertEqual(bound.outcome, commitments.BOUND)
                    if "documentSha256" in want:
                        self.assertEqual(bound.digest_hex, want["documentSha256"])

    def test_every_entry_set_outcome_and_the_rule_that_decided_it(self):
        seen = set()
        for result in runs():
            got = outcomes_of(result)
            self.assertEqual(sorted(got), sorted(e["seq"] for e in result.expect["entrySets"]))
            for want in result.expect["entrySets"]:
                with self.subTest(vector=result.vector["id"], seq=want["seq"]):
                    outcome = got[want["seq"]]
                    self.assertEqual(outcome.outcome, OUTCOMES[want["outcome"]])
                    seen.add(want["outcome"])
                    if want["outcome"] == "RECOMPUTED":
                        self.assertEqual(outcome.recomputed, want["recomputed"])
                        self.assertEqual(outcome.identifiers, want["identifiers"])
                        walk = result.artifacts.entry_sets[want["seq"]]
                        self.assertEqual(walk.pages, want["pages"])
                        continue
                    if "recomputed" in want:
                        self.assertEqual(outcome.recomputed, want["recomputed"])
                    decisive = [f for f in outcome.findings if f.kind is not Kind.NOTE]
                    if want["outcome"] == "SEALED":  # 1.14: no finding, nothing recomputed
                        self.assertEqual(decisive, [])
                        self.assertIsNone(outcome.recomputed)
                        continue
                    if want["outcome"] == "FAILED":
                        # One defect, one problem.
                        (finding,) = decisive
                        self.assertIs(finding.kind, Kind.INTEGRITY)
                    elif want["outcome"] == "INCOMPLETE":
                        self.assertEqual([f.kind for f in decisive], [Kind.CAPABILITY])
                    else:
                        self.assertTrue(decisive)
                        self.assertTrue(all(f.kind is Kind.AVAILABILITY for f in decisive))
                    message = " ".join(f.message for f in decisive)
                    self.assertRegex(message, FAILED_AT[want["failedAt"]])
                    if "page" in want:
                        self.assertIn("page %d of entry %d's entry set" % (want["page"], want["seq"]),
                                      " ".join(f.message + f.where for f in decisive))
                    if "member" in want:
                        self.assertIn(want["member"], message)
        self.assertEqual(seen, set(OUTCOMES))

    def test_the_report_classes_and_the_verdict(self):
        for result in runs():
            with self.subTest(vector=result.vector["id"]):
                report = result.report
                self.assertEqual(bool(report.of_kind(Kind.INTEGRITY)), result.expect["integrity"])
                self.assertEqual(bool(report.of_kind(Kind.CAPABILITY)), result.expect["capability"])
                self.assertEqual(bool(report.of_kind(Kind.AVAILABILITY)), result.expect["availability"])
                self.assertEqual(report.verdict(), Verdict(result.expect["referenceVerdict"]))
                if result.expect["integrity"]:
                    # Exactly one integrity finding in the whole report.
                    self.assertEqual(len(report.of_kind(Kind.INTEGRITY)), 1)

    def test_C11_is_checked_and_C12_follows_the_outcomes(self):
        for result in runs():
            with self.subTest(vector=result.vector["id"]):
                self.assertIs(result.report.conformance["C11"].status, Status.CHECKED)
                outcomes = [e["outcome"] for e in result.expect["entrySets"]]
                self.assertIs(
                    result.report.conformance["C12"].status,
                    Status.FAILED if "FAILED" in outcomes
                    else Status.CHECKED if "RECOMPUTED" in outcomes else Status.NOT_EXERCISED,
                )

    def test_the_command_line_gives_every_vector_its_exit_code(self):
        for vector in MANIFEST["vectors"]:
            directory = os.path.join(VECTORS, vector["dir"])
            for extra in ([], ["--json"]):
                with self.subTest(vector=vector["id"], json=bool(extra)):
                    with contextlib.redirect_stdout(io.StringIO()):
                        code = main(["--dir", directory] + extra)
                    self.assertEqual(code, EXIT_CODES[Verdict(vector["expect"]["referenceVerdict"])])


# ---------------------------------------------------------------------------
# The 1.9 vectors, restated
# ---------------------------------------------------------------------------


class TestTheSupersededExpectations(unittest.TestCase):
    V19 = os.path.join(ROOT, "fixtures", "spec-1.9")

    def setUp(self):
        with open(os.path.join(self.V19, "MANIFEST.json"), "rb") as handle:
            self.m19 = json.loads(handle.read().decode("utf-8"))

    def test_every_1_9_vector_is_restated_and_only_what_1_11_moved(self):
        restated = MANIFEST["supersedes"]["vectors"]
        self.assertEqual(sorted(restated), sorted(v["id"] for v in self.m19["vectors"]))
        for vector in self.m19["vectors"]:
            with self.subTest(vector=vector["id"]):
                before, after = vector["expect"], restated[vector["id"]]
                moved = {k for k in set(before) | set(after) if before.get(k) != after.get(k)}
                self.assertLessEqual(moved, {"availability", "referenceVerdict", "entrySets", "why"})
                self.assertTrue(after["availability"])
                want = "INCOMPLETE" if before["referenceVerdict"] == "VERIFIED" else before["referenceVerdict"]
                self.assertEqual(after["referenceVerdict"], want)

    def test_exactly_E01_E08a_and_E11b_moved_verdict_as_section_13_14_says(self):
        moved = sorted(
            v["id"] for v in self.m19["vectors"]
            if MANIFEST["supersedes"]["vectors"][v["id"]]["referenceVerdict"] != v["expect"]["referenceVerdict"]
        )
        self.assertEqual(moved, ["E01", "E08a", "E11b"])
        table = section("### 13.14 ", "### 13.15 ")
        for vector_id in moved:
            self.assertRegex(table, r"\| \*\*%s\*\* \|.*\| 1\.9: VERIFIED; 1\.11: INCOMPLETE \|" % vector_id)

    def test_no_1_9_directory_holds_an_entry_set_and_each_reports_both_unavailable(self):
        """1.11's restatement — both sets not obtained — as SPEC 1.14 restates it
        again: the close's set is SEALED (§6.2h), a note and no finding, and the
        snapshot's is still not obtained. Every UNAVAILABLE row 1.14 keeps was
        1.11's; every row it moved was a close's."""
        latest = SUPERSEDES_1_14["spec-1.9"]["vectors"]
        for vector in self.m19["vectors"]:
            with self.subTest(vector=vector["id"]):
                directory = os.path.join(self.V19, vector["dir"])
                self.assertFalse([n for n in os.listdir(directory) if n.startswith("entry-set-")])
                report = verify_artifacts(load_from_directory(directory))
                sets_1_11 = MANIFEST["supersedes"]["vectors"][vector["id"]]["entrySets"]
                sets = latest[vector["id"]]["entrySets"]
                self.assertEqual([s["seq"] for s in sets], [s["seq"] for s in sets_1_11])
                self.assertTrue(all(s["outcome"] == "UNAVAILABLE" for s in sets_1_11))
                self.assertEqual(sorted(s["outcome"] for s in sets), ["SEALED", "UNAVAILABLE"])
                for want in sets:
                    unavailable = any(
                        "entry %d is a" % want["seq"] in f.message and "entry set (§9.7) was not available" in f.message
                        for f in report.of_kind(Kind.AVAILABILITY)
                    )
                    sealed = any(
                        "entry %d is a draw_digital_close, and its members are SEALED" % want["seq"] in f.message
                        for f in report.of_kind(Kind.NOTE)
                    )
                    self.assertEqual((unavailable, sealed), (want["outcome"] == "UNAVAILABLE", want["outcome"] == "SEALED"))
                self.assertIsNot(report.conformance["C12"].status, Status.CHECKED)


# ---------------------------------------------------------------------------
# The HTTPS route, against an origin written from §9.7
# ---------------------------------------------------------------------------


def page_body(commitment, seq, entry_count, set_hash, ids, after, limit, **over) -> bytes:
    """One §9.7 page, from the prose: the identifiers strictly after ``after``,
    at most ``limit``, and ``nextAfter`` the last of them when more follow."""
    window = [i for i in ids if after is None or i > after]
    entries = window[:limit]
    more = len(window) > limit
    body = {
        "documentVersion": 1, "commitment": commitment, "seq": seq, "drawOpenSeq": 2,
        "entryCount": entry_count, "entrySetHash": set_hash, "after": after, "limit": limit,
        "entries": entries, "nextAfter": entries[-1] if more else None,
    }
    body.update(over)
    return json.dumps(body, separators=(",", ":")).encode("utf-8")


class Origin:
    """S01's run served over HTTPS: §9.1, §9.6 and §9.7, the last walked from the
    prose. ``behave`` replaces the honest §9.7 answer for one set."""

    def __init__(self, test, vector="S01"):
        self.directory = os.path.join(VECTORS, MANIFEST["vectors"][[v["id"] for v in MANIFEST["vectors"]].index(vector)]["dir"])
        with open(os.path.join(self.directory, "entries.json"), "rb") as handle:
            self.entries = handle.read()
        self.documents = {}
        for seq in (2, 3, 4):
            with open(os.path.join(self.directory, "commitment-%d.json" % seq), "rb") as handle:
                self.documents[seq] = handle.read()
        ident = MANIFEST["identifiers"]
        self.sets = {
            3: (DRAW_DIGITAL_CLOSE, ident["close"], json.loads(self.documents[3])["entrySetHash"]),
            4: (DRAW_SNAPSHOT, ident["snapshot"], json.loads(self.documents[4])["entrySetHash"]),
        }
        self.requested: List[str] = []
        self.max_bytes: List[int] = []
        self.behave: Dict[int, Any] = {}
        original = fetch.http_get
        fetch.http_get = self.get
        test.addCleanup(setattr, fetch, "http_get", original)

    def honest(self, seq, after, limit, **over):
        commitment, ids, set_hash = self.sets[seq]
        return page_body(commitment, seq, len(ids), set_hash, ids, after, limit, **over)

    def get(self, url, timeout=30.0, max_bytes=0):
        parsed = urllib.parse.urlparse(url)
        path = parsed.path
        self.requested.append(url.split(ORIGIN, 1)[1])
        if path == "/api/transparency/entries":
            return self.entries, {}
        match = re.match(r"^/api/transparency/commitments/(\d+)$", path)
        if match:
            return self.documents[int(match.group(1))], {}
        match = re.match(r"^/api/transparency/entry-sets/(\d+)$", path)
        if match:
            self.max_bytes.append(max_bytes)
            seq = int(match.group(1))
            query = urllib.parse.parse_qs(parsed.query)
            after = query.get("after", [None])[0]
            limit = int(query.get("limit", ["500"])[0])
            answer = self.behave[seq](after, limit) if seq in self.behave else None
            if isinstance(answer, Exception):
                raise answer
            if answer is not None:
                if len(answer) > max_bytes:
                    raise AvailabilityError("beyond %d bytes" % max_bytes, where=url)
                return answer, {}
            if seq not in self.sets:
                raise fetch.classify_status(404, url, b'{"error":"No entry set is published."}')
            return self.honest(seq, after, limit), {}
        raise fetch.classify_status(404, url)


def walk_report(test, limit=None, behave=None, **kwargs):
    origin = Origin(test)
    origin.behave.update(behave or {})
    if limit is not None:
        kwargs["entry_set_page_limit"] = limit
    report = verify_artifacts(load_from_https(ORIGIN, **kwargs))
    return origin, report


def set_findings(report, kind):
    """The findings of ``kind`` about an entry set. The mock origin serves no
    leaf set or anchor bundle, so a run over it is never VERIFIED; what these
    tests ask is what C12 found."""
    return [f for f in report.of_kind(kind) if "entry set" in f.message or "entry-sets" in f.where]


def set_requests(origin, seq):
    return [r for r in origin.requested if r.startswith("/api/transparency/entry-sets/%d?" % seq)]


class TestTheHttpsRoute(unittest.TestCase):
    def test_the_default_request_asks_for_the_publisher_s_maximum_page(self):
        origin, report = walk_report(self)
        self.assertEqual(pages.REQUEST_LIMIT, 1000)
        # SPEC 1.14 (§9.7): a close's set is sealed, so it is never requested.
        self.assertEqual(set_requests(origin, 3), [])
        self.assertEqual(set_requests(origin, 4), ["/api/transparency/entry-sets/4?limit=1000"])
        self.assertEqual(origin.max_bytes, [pages.MAX_ENTRY_SET_PAGE_BYTES])
        self.assertIs(report.conformance["C12"].status, Status.CHECKED)
        self.assertEqual(report.of_kind(Kind.INTEGRITY) + report.of_kind(Kind.CAPABILITY), [])
        self.assertEqual(set_findings(report, Kind.AVAILABILITY), [])

    def test_every_page_size_reads_the_same_set_in_max_1_ceil_n_over_L_requests(self):
        snapshot = MANIFEST["identifiers"]["snapshot"]
        for limit in (1, 2, 3, 4, 5, 1000):
            with self.subTest(limit=limit):
                origin, report = walk_report(self, limit=limit)
                self.assertIs(report.conformance["C12"].status, Status.CHECKED)
                # 1.14: the snapshot's set alone; the close's is sealed and not asked for.
                self.assertIn("1 entry set(s) obtained whole", report.conformance["C12"].detail)
                self.assertIn("1 close set(s) sealed", report.conformance["C12"].detail)
                self.assertEqual(report.of_kind(Kind.INTEGRITY), [])
                requests = set_requests(origin, 4)
                self.assertEqual(len(requests), max(1, math.ceil(len(snapshot) / limit)))
                # The cursor is the previous page's last identifier, and the limit is the one asked.
                expected = ["/api/transparency/entry-sets/4?limit=%d" % limit] + [
                    "/api/transparency/entry-sets/4?after=%s&limit=%d" % (snapshot[i - 1], limit)
                    for i in range(limit, len(snapshot), limit)
                ]
                self.assertEqual(requests, expected)

    def test_a_publication_that_is_shut_is_availability_never_an_empty_set(self):
        shut = fetch.classify_status(
            404, ORIGIN, b'{"error":"This transparency document is not published on this deployment."}'
        )
        origin, report = walk_report(self, behave={3: lambda a, l: shut, 4: lambda a, l: shut})
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [])
        self.assertIs(report.verdict(), Verdict.INCOMPLETE)
        self.assertIs(report.conformance["C12"].status, Status.NOT_EXERCISED)
        # 1.14: only the snapshot's set is owed and asked for; the close's is sealed.
        self.assertEqual(len(set_findings(report, Kind.AVAILABILITY)), 1)
        self.assertEqual(set_requests(origin, 3), [])
        self.assertTrue(any("not obtained, so the set was not obtained" in f.message
                            for f in report.of_kind(Kind.AVAILABILITY)))
        self.assertEqual(len(set_requests(origin, 4)), 1)

    def test_a_page_not_obtained_mid_walk_is_availability_and_nothing_is_recomputed(self):
        for status in (404, 503, 500):
            with self.subTest(status=status):
                fail = fetch.classify_status(status, ORIGIN, b"")
                # The first page is the honest one; the second fails.
                origin, report = walk_report(
                    self, limit=2, behave={4: lambda a, l, f=fail: f if a is not None else None}
                )
                self.assertEqual(len(set_requests(origin, 4)), 2)
                self.assertTrue(any("page 2 of the entry set of entry 4" in f.message
                                    for f in report.of_kind(Kind.AVAILABILITY)))
                self.assertIs(report.verdict(), Verdict.INCOMPLETE)
                self.assertEqual(report.of_kind(Kind.INTEGRITY), [])
                self.assertFalse(any("RECOMPUTED" in f.message and "entry 4" in f.message
                                     for f in report.findings))

    def test_a_400_to_a_conforming_request_is_not_obtained_never_a_usage_error(self):
        refused = fetch.classify_status(400, ORIGIN, b'{"error":"after must be an entry identifier."}')
        _origin, report = walk_report(self, limit=2, behave={4: lambda a, l: refused if a else None})
        self.assertEqual(report.of_kind(Kind.USAGE), [])
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [])
        self.assertTrue(any("400 from" in f.message for f in report.of_kind(Kind.AVAILABILITY)))
        self.assertIs(report.verdict(), Verdict.INCOMPLETE)

    def test_a_500_with_the_documented_body_is_the_publisher_s_integrity_state(self):
        fault = fetch.classify_status(500, ORIGIN, b'{"error":"We will not stand behind a list."}')
        _origin, report = walk_report(self, behave={4: lambda a, l: fault})
        self.assertIs(report.verdict(), Verdict.FAILED)
        self.assertIs(report.conformance["C12"].status, Status.FAILED)

    def test_a_501_is_capability(self):
        _origin, report = walk_report(self, behave={4: lambda a, l: fetch.classify_status(501, ORIGIN)})
        self.assertIs(report.verdict(), Verdict.INCOMPLETE)
        self.assertTrue(report.of_kind(Kind.CAPABILITY))
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [])

    def test_a_server_that_ignores_the_cursor_is_refused_at_its_second_page(self):
        def loop(_after, limit):
            return self.origin.honest(4, None, limit)

        self.origin = Origin(self)
        self.origin.behave[4] = loop
        report = verify_artifacts(load_from_https(ORIGIN, entry_set_page_limit=2))
        self.assertIs(report.verdict(), Verdict.FAILED)
        self.assertEqual(len(set_requests(self.origin, 4)), 2)
        (finding,) = report.of_kind(Kind.INTEGRITY)
        self.assertRegex(finding.message, FAILED_AT["request"])

    def test_a_page_stating_another_limit_is_refused(self):
        def other_limit(after, limit):
            return self.origin.honest(4, after, limit + 1)

        self.origin = Origin(self)
        self.origin.behave[4] = other_limit
        report = verify_artifacts(load_from_https(ORIGIN, entry_set_page_limit=2))
        (finding,) = report.of_kind(Kind.INTEGRITY)
        self.assertIn("states limit 3, and limit 2 was asked for", finding.message)

    def test_more_identifiers_than_the_limit_are_refused(self):
        def overfull(after, limit):
            _c, ids, set_hash = self.origin.sets[4]
            return page_body(DRAW_SNAPSHOT, 4, len(ids), set_hash, ids, None, limit,
                             entries=ids, nextAfter=None)

        self.origin = Origin(self)
        self.origin.behave[4] = overfull
        report = verify_artifacts(load_from_https(ORIGIN, entry_set_page_limit=2))
        (finding,) = report.of_kind(Kind.INTEGRITY)
        self.assertIn("more than its limit of 2", finding.message)

    def test_a_page_stating_another_seq_is_refused(self):
        self.origin = Origin(self)
        self.origin.behave[4] = lambda after, limit: json.dumps(
            dict(json.loads(self.origin.honest(4, after, limit)), seq=3)).encode("utf-8")
        report = verify_artifacts(load_from_https(ORIGIN))
        (finding,) = report.of_kind(Kind.INTEGRITY)
        self.assertIn("it states seq 3, and it was asked for the entry set of entry 4", finding.message)

    def test_a_full_page_whose_next_after_is_not_its_last_identifier_is_refused(self):
        def skips(after, limit):
            _c, ids, _h = self.origin.sets[4]
            # A full first page naming its successor's position past the second
            # identifier: following it would silently skip part of the set.
            return self.origin.honest(4, after, limit, nextAfter=ids[2]) if after is None else None

        self.origin = Origin(self)
        self.origin.behave[4] = skips
        report = verify_artifacts(load_from_https(ORIGIN, entry_set_page_limit=2))
        self.assertEqual(len(set_requests(self.origin, 4)), 1)
        (finding,) = report.of_kind(Kind.INTEGRITY)
        self.assertIn("its nextAfter is not its own last identifier", finding.message)

    def test_an_endless_walk_of_empty_pages_stops_at_the_first(self):
        def endless(after, limit):
            cursor = "%064x" % ((int(after, 16) if after else 0) + 1)
            _c, ids, set_hash = self.origin.sets[4]
            return page_body(DRAW_SNAPSHOT, 4, len(ids), set_hash, ids, after, limit,
                             entries=[], nextAfter=cursor)

        self.origin = Origin(self)
        self.origin.behave[4] = endless
        report = verify_artifacts(load_from_https(ORIGIN))
        self.assertEqual(len(set_requests(self.origin, 4)), 1)
        (finding,) = report.of_kind(Kind.INTEGRITY)
        self.assertRegex(finding.message, FAILED_AT["continuation"])

    def test_no_page_is_asked_for_past_the_stated_count(self):
        """A full page whose identifiers reach the stated count and that names a
        next page is refused there; the next page is never requested."""
        def claims_more(after, limit):
            _c, ids, set_hash = self.origin.sets[4]
            return page_body(DRAW_SNAPSHOT, 4, 2, set_hash, ids, after, limit,
                             entries=ids[:2], nextAfter=ids[1])

        self.origin = Origin(self)
        self.origin.behave[4] = claims_more
        report = verify_artifacts(load_from_https(ORIGIN, entry_set_page_limit=2))
        self.assertEqual(len(set_requests(self.origin, 4)), 1)
        (finding,) = report.of_kind(Kind.INTEGRITY)
        self.assertIn("more identifiers than the stated count would follow", finding.message)

    def test_a_stated_count_beyond_the_bound_is_not_walked(self):
        origin, report = walk_report(self, limit=1, max_entry_set_members=3)
        self.assertEqual(len(set_requests(origin, 4)), 1)
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [])
        # 1.14: the close's three are sealed and never walked, so nothing is recomputed.
        self.assertIs(report.conformance["C12"].status, Status.NOT_EXERCISED)
        self.assertEqual(set_requests(origin, 3), [])
        self.assertTrue(any("more than the 3 this verifier walks" in f.message
                            for f in report.of_kind(Kind.AVAILABILITY)))
        self.assertIs(report.verdict(), Verdict.INCOMPLETE)

    def test_a_page_beyond_the_byte_bound_is_not_obtained(self):
        big = lambda a, l: b" " * (pages.MAX_ENTRY_SET_PAGE_BYTES + 1)  # noqa: E731
        _origin, report = walk_report(self, behave={4: big})
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [])
        self.assertTrue(any("page 1 of the entry set of entry 4" in f.message
                            for f in report.of_kind(Kind.AVAILABILITY)))
        self.assertIs(report.verdict(), Verdict.INCOMPLETE)

    def test_only_snapshots_are_asked_never_a_close_and_seq_restricts_them(self):
        """1.11 asked for a close's set and a snapshot's; since 1.14 a close's is
        sealed (§6.2h, §9.7) and is never requested."""
        origin, _report = walk_report(self)
        asked = sorted({r.split("?")[0] for r in origin.requested if "entry-sets" in r})
        self.assertEqual(asked, ["/api/transparency/entry-sets/4"])
        origin, report = walk_report(self, seqs=[3])
        self.assertEqual([r for r in origin.requested if "entry-sets" in r], [])
        origin, report = walk_report(self, seqs=[4])
        asked = sorted({r.split("?")[0] for r in origin.requested if "entry-sets" in r})
        self.assertEqual(asked, ["/api/transparency/entry-sets/4"])


# ---------------------------------------------------------------------------
# One page, by §9.7's rules
# ---------------------------------------------------------------------------


def honest_page(**over) -> Dict[str, Any]:
    with open(os.path.join(VECTORS, "s01-honest-sets-recomputed", "entry-set-4-1.json"), "rb") as handle:
        page = json.loads(handle.read())
    page.update(over)
    return page


def raw(page) -> bytes:
    return json.dumps(page).encode("utf-8")


class TestOnePage(unittest.TestCase):
    def test_the_honest_page_reads_and_need_not_be_SCJ(self):
        page = pages.parse_page(raw(honest_page()), "p")
        self.assertEqual(page.limit, 2)
        self.assertEqual(len(page.entries), 2)
        spaced = json.dumps(honest_page(), indent=3, sort_keys=True).encode("utf-8")
        self.assertEqual(pages.parse_page(spaced, "p"), page)

    def test_the_version_is_asked_first_and_an_unknown_one_is_capability(self):
        for version in (2, 3, 2**53 - 1):
            with self.subTest(version=version):
                # Even with every other member gone: nothing past the version is read.
                with self.assertRaises(CapabilityError):
                    pages.parse_page(raw({"documentVersion": version}), "p")
        for bad in (None, "1", 1.0, True, 0, -1, 2**53):
            with self.subTest(bad=bad):
                with self.assertRaises(pages.EntrySetPageError):
                    pages.parse_page(raw(honest_page(documentVersion=bad)), "p")
        missing = honest_page()
        del missing["documentVersion"]
        with self.assertRaises(pages.EntrySetPageError):
            pages.parse_page(raw(missing), "p")

    def test_exactly_the_ten_members(self):
        self.assertEqual(len(pages.PAGE_MEMBERS), 10)
        for member in pages.PAGE_MEMBERS[1:]:
            with self.subTest(missing=member):
                page = honest_page()
                del page[member]
                with self.assertRaisesRegex(pages.EntrySetPageError, "missing"):
                    pages.parse_page(raw(page), "p")
        with self.assertRaisesRegex(pages.EntrySetPageError, "does not define"):
            pages.parse_page(raw(honest_page(entrySource="mail")), "p")

    def test_every_member_s_shape(self):
        ident = honest_page()["entries"][0]
        bad = {
            "commitment": ["draw_open", "daily_root", "", None, 3],
            "seq": [0, -1, "4", 4.0, True, None, 2**53],
            "drawOpenSeq": [0, "2", None, 2.0],
            "entryCount": [-1, "4", None, 4.0, 2**53],
            "entrySetHash": ["sha256:" + "A" * 64, "0" * 64, "sha256:" + "0" * 63, None],
            "after": [ident.upper(), ident[:-1], ident + "0", 7, ""],
            "limit": [0, 1001, "2", 2.0, True, None],
            "entries": [None, ident, {"0": ident}],
            "nextAfter": [ident.upper(), "", 0],
        }
        for member, values in bad.items():
            for value in values:
                with self.subTest(member=member, value=value):
                    with self.assertRaises(pages.EntrySetPageError):
                        pages.parse_page(raw(honest_page(**{member: value})), "p")
        for value in (1, 1000):
            pages.parse_page(raw(honest_page(limit=value)), "p")

    def test_every_identifier_s_form_and_nothing_is_case_folded(self):
        ident = honest_page()["entries"][0]
        for value in (ident.upper(), ident[:63], ident + "a", " " + ident[1:], ident[:63] + "g", 7, None,
                      "x" * 10000):
            with self.subTest(value=str(value)[:20]):
                with self.assertRaises(pages.EntrySetPageError) as caught:
                    pages.parse_page(raw(honest_page(entries=[value])), "p")
                # A malformed identifier is never quoted.
                if isinstance(value, str) and value:
                    self.assertNotIn(value, caught.exception.message)

    def test_a_page_that_is_not_a_json_object(self):
        for body in (b"", b"[]", b"null", b"\xff", b'{"documentVersion":1', b"[" * 200):
            with self.subTest(body=body[:10]):
                with self.assertRaises(pages.EntrySetPageError):
                    pages.parse_page(body, "p")


# ---------------------------------------------------------------------------
# The binding: its order of questions
# ---------------------------------------------------------------------------


class TestTheBinding(unittest.TestCase):
    def setUp(self):
        self.run = vector_run("S01")
        self.close = self.run.entries[2]
        self.walk = self.run.artifacts.entry_sets[3]
        (document,) = [d for d in self.run.artifacts.commitments if d.seq == 3]
        self.bound = commitments.verify_commitment_document(self.close, document.raw, "x")

    def test_the_honest_set_is_recomputed_and_says_what_it_does_not_show(self):
        result = pages.verify_entry_set(self.close, self.walk, self.bound, "x")
        self.assertEqual(result.outcome, pages.RECOMPUTED)
        note = result.findings[-1].message
        self.assertIn("RECOMPUTED", note)
        self.assertIn("Nothing here shows the set's membership was right", note)

    def test_no_walk_is_availability_for_a_snapshot_and_sealed_for_a_close(self):
        """1.11 read no walk for either as availability. Since 1.14 a close's set
        is sealed (§6.2h): no walk for a close is SEALED, a note and no finding;
        for a snapshot it is still availability."""
        snapshot = self.run.entries[3]
        (document,) = [d for d in self.run.artifacts.commitments if d.seq == 4]
        bound = commitments.verify_commitment_document(snapshot, document.raw, "x")
        result = pages.verify_entry_set(snapshot, None, bound, "x")
        self.assertEqual(result.outcome, pages.UNAVAILABLE)
        self.assertEqual([f.kind for f in result.findings], [Kind.AVAILABILITY])
        result = pages.verify_entry_set(self.close, None, self.bound, "x")
        self.assertEqual(result.outcome, pages.SEALED)
        self.assertEqual([f.kind for f in result.findings], [Kind.NOTE])
        self.assertIsNone(result.recomputed)

    def test_no_bound_document_is_availability_and_the_page_s_digest_is_not_used(self):
        for commitment in (None, commitments.verify_commitment_document(self.close, None, "x")):
            with self.subTest(commitment=commitment):
                result = pages.verify_entry_set(self.close, self.walk, commitment, "x")
                self.assertEqual(result.outcome, pages.UNAVAILABLE)
                self.assertIsNone(result.recomputed)
                self.assertIn("NOT recomputed against anything the chain commits", result.findings[-1].message)

    def test_a_document_that_did_not_bind_or_cannot_be_read_leaves_the_set_uncompared(self):
        for raw_document, why in ((b"{}", "did not bind"),):
            failed = commitments.verify_commitment_document(self.close, raw_document, "x")
            self.assertEqual(failed.outcome, commitments.FAILED)
            result = pages.verify_entry_set(self.close, self.walk, failed, "x")
            self.assertEqual(result.outcome, pages.INCOMPLETE)
            self.assertEqual([f.kind for f in result.findings if f.kind is not Kind.NOTE], [])
            self.assertIn(why, result.findings[-1].message)

    def test_the_page_naming_another_open_is_integrity(self):
        import dataclasses

        header = dataclasses.replace(self.walk.header, draw_open_seq=7)
        walk = dataclasses.replace(self.walk, header=header)
        result = pages.verify_entry_set(self.close, walk, self.bound, "x")
        self.assertEqual(result.outcome, pages.FAILED)
        self.assertRegex(result.findings[-1].message, FAILED_AT["binding"])

    def test_a_stray_set_by_what_the_chain_holds_at_its_seq(self):
        self.assertEqual(pages.verify_stray_entry_set(9, None, "x").outcome, pages.UNAVAILABLE)
        daily_root = self.run.entries[0]
        result = pages.verify_stray_entry_set(1, daily_root, "x")
        self.assertEqual(result.outcome, pages.FAILED)
        self.assertEqual([f.kind for f in result.findings], [Kind.INTEGRITY])
        document = dict(self.run.artifacts.entries.parsed["entries"][2], formatVersion=5)
        unsupported = parse_entry(document)
        result = pages.verify_stray_entry_set(3, unsupported, "x")
        self.assertEqual(result.outcome, pages.INCOMPLETE)
        self.assertEqual([f.kind for f in result.findings], [Kind.CAPABILITY])


# ---------------------------------------------------------------------------
# The directory, and privacy
# ---------------------------------------------------------------------------


class TestTheDirectoryAndPrivacy(unittest.TestCase):
    def test_a_page_not_named_for_its_set_is_listed_and_never_read_as_an_entries_document(self):
        import shutil
        import tempfile

        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory)
        source = os.path.join(VECTORS, "s02-empty-close-one-member-snapshot")
        for name in os.listdir(source):
            shutil.copy(os.path.join(source, name), directory)
        # The snapshot's page: since 1.14 the close's set is sealed, so misnaming
        # its page would leave nothing owed unobtained.
        os.rename(os.path.join(directory, "entry-set-4-1.json"), os.path.join(directory, "a.json"))
        artifacts = load_from_directory(directory)
        self.assertTrue(artifacts.entries.origin.endswith("entries.json"))
        self.assertTrue(any("shaped like a page of an entry set" in f.message for f in artifacts.findings))
        report = verify_artifacts(artifacts)
        self.assertIs(report.verdict(), Verdict.INCOMPLETE)

    def test_a_saved_page_beyond_the_byte_bound_is_not_obtained(self):
        import shutil
        import tempfile

        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory)
        source = os.path.join(VECTORS, "s01-honest-sets-recomputed")
        for name in os.listdir(source):
            shutil.copy(os.path.join(source, name), directory)
        page = os.path.join(directory, "entry-set-4-2.json")
        with open(page, "rb") as handle:
            body = handle.read()
        with open(page, "wb") as handle:
            handle.write(body + b" " * (pages.MAX_ENTRY_SET_PAGE_BYTES + 1 - len(body)))
        report = verify_artifacts(load_from_directory(directory))
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [])
        self.assertTrue(any("beyond the %d this verifier reads of one page" % pages.MAX_ENTRY_SET_PAGE_BYTES
                            in f.message for f in report.of_kind(Kind.AVAILABILITY)))
        self.assertIs(report.verdict(), Verdict.INCOMPLETE)

    def test_a_second_copy_of_a_page_is_not_used(self):
        import shutil
        import tempfile

        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory)
        source = os.path.join(VECTORS, "s01-honest-sets-recomputed")
        os.mkdir(os.path.join(directory, "copy"))
        for name in os.listdir(source):
            shutil.copy(os.path.join(source, name), directory)
        shutil.copy(os.path.join(source, "entry-set-4-1.json"), os.path.join(directory, "copy"))
        artifacts = load_from_directory(directory)
        self.assertTrue(any(f.kind is Kind.USAGE and "second page 1" in f.message for f in artifacts.findings))

    def test_the_report_prints_no_identifier_and_asks_for_nothing_but_identifiers(self):
        result = vector_run("S01")
        text = result.report.render() + result.report.to_json_text()
        for identifier in MANIFEST["identifiers"]["snapshot"]:
            self.assertNotIn(identifier, text)
        for entry_id in MANIFEST["identifiers"]["digital"] + MANIFEST["identifiers"]["mailIn"]:
            self.assertNotIn(entry_id, text)
        self.assertEqual(
            set(pages.PAGE_MEMBERS),
            {"documentVersion", "commitment", "seq", "drawOpenSeq", "entryCount", "entrySetHash",
             "after", "limit", "entries", "nextAfter"},
        )


# ---------------------------------------------------------------------------
# The prose the code is held to
# ---------------------------------------------------------------------------


class TestTheProse(unittest.TestCase):
    def test_section_9_7_states_the_bounds_this_build_uses(self):
        text = section_9_7()
        self.assertIn("**1 to 1000**", text)
        self.assertIn("**500** when absent", text)
        self.assertIn("**1 MiB**", text)
        self.assertEqual(pages.MAX_PAGE_LIMIT, 1000)
        self.assertGreaterEqual(pages.MAX_ENTRY_SET_PAGE_BYTES, 1 << 20)

    def test_section_9_7_names_every_rule_the_walk_enforces(self):
        text = section_9_7()
        for rule in ("The page answers the request", "At most `limit` identifiers",
                     "One set, one commitment", "Strictly ascending, across every page",
                     "Never more than the stated count", "A page that continues is full",
                     "The walk ends at the stated count"):
            self.assertIn(rule, text)

    def test_C12_is_in_the_conformance_table_and_the_package(self):
        from verifier.report import CONFORMANCE_ITEMS

        self.assertIn("C12", CONFORMANCE_ITEMS)
        self.assertRegex(_spec(), r"\| \*\*C12\*\* \|")

    def test_limit_14_no_longer_says_no_artifact_publishes_a_set(self):
        from verifier.report import LIMITS

        fourteen = " ".join(next(t for t in LIMITS if t.startswith("14.")).split())
        self.assertNotIn("no artifact publishes an entry set", fourteen)
        self.assertIn("A match shows nothing about membership", fourteen)
        self.assertIn("A match shows nothing about membership", " ".join(_spec().split()))


if __name__ == "__main__":
    unittest.main()
