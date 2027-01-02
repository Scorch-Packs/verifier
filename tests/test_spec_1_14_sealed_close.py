# -*- coding: utf-8 -*-
"""SPEC 1.14 §6.2h, §6.2l and §9.7 — the sealed digital close.

The first half points the verifier at every directory of ``fixtures/spec-1.14/``
and holds what it says to ``MANIFEST.json``'s ``expect`` block, as the 1.8-1.13
suites do: every expected value is read from the manifest when the test runs, and
nothing in ``verifier/`` knows a vector's name. A key the manifest omits is NOT
SPECIFIED by that vector. The manifest's values were built from the prose with
hashlib alone; nothing here generates an expected value by calling the code under
test.

The second half covers from the prose what a directory cannot reach: the sealed
identifier's construction, the HTTPS route — a close's set is never requested,
whatever the origin would answer — the binding's order of questions for a close,
the restatement of every earlier vector that moved, and the prose the code is
held to.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import sys
import unittest
import urllib.parse
import uuid
from typing import Any, Dict, List

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from verifier import commitment_document as commitments  # noqa: E402
from verifier import entry_set  # noqa: E402
from verifier import entry_set_pages as pages  # noqa: E402
from verifier import fetch  # noqa: E402
from verifier.__main__ import main, verify_artifacts  # noqa: E402
from verifier.chain import SUPPORTED, entry_hash, parse_entries, parse_entry, verify_chain  # noqa: E402
from verifier.fetch import load_from_directory, load_from_https  # noqa: E402
from verifier.report import CONFORMANCE_ITEMS, EXIT_CODES, LIMITS, SPEC_VERSION, Kind, Status, Verdict  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS = os.path.join(ROOT, "fixtures", "spec-1.14")
SPEC = os.path.join(ROOT, "SPEC.md")
ORIGIN = "https://example.test"

with open(os.path.join(VECTORS, "MANIFEST.json"), "rb") as _handle:
    MANIFEST = json.loads(_handle.read().decode("utf-8"))
with open(os.path.join(ROOT, "fixtures", "spec-1.11", "MANIFEST.json"), "rb") as _handle:
    M11 = json.loads(_handle.read().decode("utf-8"))
with open(os.path.join(ROOT, "fixtures", "spec-1.9", "MANIFEST.json"), "rb") as _handle:
    M19 = json.loads(_handle.read().decode("utf-8"))

SET_OUTCOMES = {
    "RECOMPUTED": pages.RECOMPUTED,
    "FAILED": pages.FAILED,
    "INCOMPLETE": pages.INCOMPLETE,
    "UNAVAILABLE": pages.UNAVAILABLE,
    "SEALED": pages.SEALED,
}
DOCUMENT_OUTCOMES = {
    "BOUND": commitments.BOUND,
    "FAILED": commitments.FAILED,
    "INCOMPLETE": commitments.INCOMPLETE,
    "UNAVAILABLE": commitments.UNAVAILABLE,
}
#: As the 1.9 suite's (commitments) and the 1.11 suite's (entry sets): the rule
#: that decided an outcome, by what its one finding says.
DOCUMENT_FAILED_AT = {
    "digest": "These are not the committed bytes",
    "structure": "must be|is outside|is missing the required member|does not define",
    "meaning": "not the digest of the empty set",
    "notAvailable": "was not available to this run",
}
SET_FAILED_AT = {
    "notAvailable": r"was not available to this run",
    "digest": r"The published list is not the committed set",
}
SEALED_NOTE = "is a draw_digital_close, and its members are SEALED"
OBLIGATION_NOTE = "PUBLISHER OBLIGATION: the members of entry"


def _spec() -> str:
    with open(SPEC, "rb") as handle:
        return handle.read().decode("utf-8")


def section(heading: str, end: str = None) -> str:
    text = _spec().split(heading, 1)[1]
    return text.split(end, 1)[0] if end else text


def section_13_19() -> str:
    return section("### 13.19 The sealed close (1.14)")


class Run:
    def __init__(self, vector):
        self.vector = vector
        self.directory = os.path.join(VECTORS, vector["dir"])
        self.artifacts = load_from_directory(self.directory)
        self.report = verify_artifacts(self.artifacts)
        self.entries, _r, _n = parse_entries(self.artifacts.entries.parsed, self.artifacts.entries.origin)
        self.chain = verify_chain(self.entries)
        offered = {d.seq: d for d in self.artifacts.commitments}
        self.bindings: Dict[int, Any] = {}
        for entry, kind in zip(self.entries, self.chain.classes):
            if kind == SUPPORTED and entry.seq >= 2:
                document = offered.get(entry.seq)
                self.bindings[entry.seq] = commitments.verify_commitment_document(
                    entry, None if document is None else document.raw, "x"
                )
        walks = dict(self.artifacts.entry_sets)
        self.sets: Dict[int, Any] = {}
        for entry, kind in zip(self.entries, self.chain.classes):
            if kind == SUPPORTED and entry.entry_type in pages.ENTRY_SET_COMMITMENTS:
                self.sets[entry.seq] = pages.verify_entry_set(
                    entry, walks.pop(entry.seq, None), self.bindings[entry.seq], "x"
                )
        assert not walks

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


# ---------------------------------------------------------------------------
# The vectors are the ones §13.19 prints, and complete
# ---------------------------------------------------------------------------


class TestTheVectorsAreTheOnesSection13_19Prints(unittest.TestCase):
    def test_the_manifest_holds_every_row_of_section_13_19_in_order(self):
        rows = re.findall(r"^\| \*\*(P\d\d)\*\* \|", section_13_19(), re.M)
        self.assertEqual(len(rows), 10, "§13.19's table was not found whole")
        self.assertEqual([v["id"] for v in MANIFEST["vectors"]], rows)

    def test_every_row_s_verdict_is_the_manifest_s(self):
        for vector in MANIFEST["vectors"]:
            with self.subTest(vector=vector["id"]):
                (row,) = [l for l in section_13_19().splitlines() if l.startswith("| **%s** |" % vector["id"])]
                self.assertTrue(row.endswith("| %s |" % vector["expect"]["referenceVerdict"]), row)

    def test_every_directory_holds_exactly_the_files_the_manifest_lists_with_their_bytes(self):
        for vector in MANIFEST["vectors"]:
            with self.subTest(vector=vector["id"]):
                directory = os.path.join(VECTORS, vector["dir"])
                self.assertEqual(sorted(os.listdir(directory)), sorted(vector["files"]))
                for name, digest in vector["files"].items():
                    with open(os.path.join(directory, name), "rb") as handle:
                        self.assertEqual(hashlib.sha256(handle.read()).hexdigest(), digest)

    def test_the_base_run_is_1_11_s_S01_with_only_the_close_re_digested(self):
        s01 = os.path.join(ROOT, "fixtures", "spec-1.11", "s01-honest-sets-recomputed")

        def read(directory, name):
            with open(os.path.join(directory, name), "rb") as handle:
                return handle.read()

        base = json.loads(read(s01, "entries.json"))["entries"]
        p01 = os.path.join(VECTORS, "p01-sealed-close-honest-snapshot")
        here = json.loads(read(p01, "entries.json"))["entries"]
        self.assertEqual(here[:2], base[:2])
        for name in ("commitment-2.json", "commitment-4.json", "entry-set-4-1.json", "entry-set-4-2.json"):
            self.assertEqual(read(p01, name), read(s01, name), name)
        self.assertNotEqual(read(p01, "commitment-3.json"), read(s01, "commitment-3.json"))
        # Only the slot and the hashes that follow from it moved.
        for index, moved in ((2, {"merkleRoot", "entryHash"}), (3, {"prevEntryHash", "entryHash"})):
            self.assertEqual({k for k in base[index] if base[index][k] != here[index][k]}, moved)
        # P02 is S02 without the close's page.
        s02 = os.path.join(ROOT, "fixtures", "spec-1.11", "s02-empty-close-one-member-snapshot")
        p02 = os.path.join(VECTORS, "p02-sealed-empty-close")
        self.assertEqual(sorted(os.listdir(p02)), sorted(n for n in os.listdir(s02) if n != "entry-set-3-1.json"))
        for name in os.listdir(p02):
            self.assertEqual(read(p02, name), read(s02, name), name)

    def test_the_sealed_identifiers_are_the_construction_s(self):
        """§6.2l's construction, from the prose with hashlib and uuid — and the
        package's own function, which no verdict depends on, agrees."""
        for vector in MANIFEST["identifiers"]["sealed"]:
            with self.subTest(entry=vector["entryId"]):
                by_hand = hashlib.sha256(
                    b"scorch:close-entry-id:v1" + b"\x00" + uuid.UUID(vector["entryId"]).bytes
                ).hexdigest()
                self.assertEqual(by_hand, vector["closeEntryId"])
                self.assertEqual(pages.close_entry_id(vector["entryId"]), vector["closeEntryId"])
                self.assertEqual(pages.close_entry_id(vector["entryId"].upper()), vector["closeEntryId"])
                self.assertNotEqual(pages.public_entry_id(vector["entryId"]), vector["closeEntryId"])
                self.assertIn("`%s`" % vector["closeEntryId"], _spec())
        ids = MANIFEST["identifiers"]
        self.assertEqual(
            ids["close"], sorted(pages.close_entry_id(u) for u in ids["entryIds"]["digital"])
        )
        self.assertFalse(set(ids["close"]) & set(ids["snapshot"]))

    def test_section_6_2l_prints_the_publisher_s_golden_vector(self):
        text = section("### 6.2l ", "### 6.3 ")
        golden = MANIFEST["publisherWitness"]["closeEntryIdGolden"]
        self.assertIn("| `%s` | `%s` |" % (golden["entryId"], golden["closeEntryId"]), text)
        self.assertEqual(pages.close_entry_id(golden["entryId"]), golden["closeEntryId"])
        # §6.2j's same entry id names another string.
        self.assertIn("`%s`" % pages.public_entry_id(golden["entryId"]), section("### 6.2j ", "### 6.2k "))

    def test_a_non_canonical_entry_id_has_no_sealed_identifier(self):
        good = "0192f0a0-1234-7abc-8def-0123456789ab"
        for bad in ("", good.replace("-", ""), "{%s}" % good, " " + good, good[:-1], good + "0", 7):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    pages.close_entry_id(bad)

    def test_every_entry_set_vector_digest_and_length(self):
        for vector in MANIFEST["entrySetVectors"]:
            with self.subTest(vector=vector["id"]):
                preimage = entry_set.entry_set_preimage(vector["type"], vector["drawOpenSeq"], vector["identifiers"])
                self.assertEqual(len(preimage), vector["length"])
                self.assertEqual(
                    entry_set.entry_set_hash(vector["type"], vector["drawOpenSeq"], vector["identifiers"]),
                    vector["entrySetHash"],
                )
                (row,) = [l for l in section_13_19().splitlines() if l.startswith("| %s |" % vector["id"])]
                self.assertIn("| %d |" % vector["length"], row)
                self.assertIn(vector["entrySetHash"], row)

    def test_the_document_and_the_entry_hashes_section_13_19_prints(self):
        text = section_13_19()
        listed = MANIFEST["documents"]["honestClose"]
        self.assertIn(listed["text"], text)
        self.assertIn(listed["sha256"], text)
        self.assertIn("%d bytes" % listed["length"], text)
        self.assertEqual(hashlib.sha256(listed["text"].encode()).hexdigest(), listed["sha256"])
        for name in ("close", "snapshot"):
            self.assertIn(MANIFEST["entryHashes"][name], text)


# ---------------------------------------------------------------------------
# Every entry, every commitment, every entry set, every report
# ---------------------------------------------------------------------------


class TestEveryVectorIsWhatTheManifestSays(unittest.TestCase):
    def test_every_entry_is_supported_and_reproduces_its_published_hash(self):
        for result in runs():
            for index, want in enumerate(result.expect["entries"]):
                with self.subTest(vector=result.vector["id"], seq=want["seq"]):
                    entry = result.entries[index]
                    self.assertEqual(entry.seq, want["seq"])
                    self.assertEqual(entry.entry_type, want["entryType"])
                    self.assertEqual(result.chain.classes[index], SUPPORTED)
                    self.assertEqual(entry_hash(entry), want["publishedEntryHash"])
                    self.assertEqual(entry.entry_hash, want["publishedEntryHash"])
                    if "slot" in want:
                        self.assertEqual(entry.merkle_root, want["slot"])
            self.assertEqual(result.chain.problems, [])

    def test_every_commitment_outcome_and_the_step_that_decided_it(self):
        for result in runs():
            for want in result.expect["commitments"]:
                with self.subTest(vector=result.vector["id"], seq=want["seq"]):
                    got = result.bindings[want["seq"]]
                    self.assertEqual(got.outcome, DOCUMENT_OUTCOMES[want["outcome"]])
                    if "documentSha256" in want and want["outcome"] == "BOUND":
                        self.assertEqual(got.digest_hex, want["documentSha256"])
                    if "failedAt" in want:
                        decisive = [f for f in got.findings if f.kind is not Kind.NOTE]
                        (finding,) = decisive
                        self.assertIs(
                            finding.kind,
                            Kind.AVAILABILITY if want["outcome"] == "UNAVAILABLE" else Kind.INTEGRITY,
                        )
                        self.assertRegex(finding.message, DOCUMENT_FAILED_AT[want["failedAt"]])
                    if "member" in want:
                        self.assertIn(want["member"], " ".join(f.message for f in got.findings))

    def test_every_entry_set_outcome_and_the_rule_that_decided_it(self):
        seen = set()
        for result in runs():
            self.assertEqual(sorted(result.sets), sorted(e["seq"] for e in result.expect["entrySets"]))
            for want in result.expect["entrySets"]:
                with self.subTest(vector=result.vector["id"], seq=want["seq"]):
                    got = result.sets[want["seq"]]
                    self.assertEqual(got.outcome, SET_OUTCOMES[want["outcome"]])
                    seen.add(want["outcome"])
                    decisive = [f for f in got.findings if f.kind is not Kind.NOTE]
                    notes = " ".join(f.message for f in got.findings if f.kind is Kind.NOTE)
                    self.assertEqual(OBLIGATION_NOTE in notes, bool(want.get("obligation")))
                    if want["outcome"] == "SEALED":
                        self.assertEqual(decisive, [])
                        self.assertIsNone(got.recomputed)
                        self.assertIn(SEALED_NOTE, notes)
                        self.assertIn("NOT recomputed", notes)
                        continue
                    self.assertNotIn(SEALED_NOTE, notes)
                    if want["outcome"] == "RECOMPUTED":
                        self.assertEqual(decisive, [])
                        self.assertEqual(got.recomputed, want["recomputed"])
                        self.assertEqual(got.identifiers, want["identifiers"])
                        self.assertEqual(result.artifacts.entry_sets[want["seq"]].pages, want["pages"])
                        continue
                    (finding,) = decisive
                    self.assertIs(finding.kind, Kind.INTEGRITY if want["outcome"] == "FAILED" else Kind.AVAILABILITY)
                    self.assertRegex(finding.message, SET_FAILED_AT[want["failedAt"]])
        self.assertEqual(seen, {"SEALED", "RECOMPUTED", "FAILED", "UNAVAILABLE"})

    def test_the_report_classes_and_the_verdict(self):
        for result in runs():
            with self.subTest(vector=result.vector["id"]):
                report = result.report
                self.assertEqual(bool(report.of_kind(Kind.INTEGRITY)), result.expect["integrity"])
                self.assertEqual(bool(report.of_kind(Kind.CAPABILITY)), result.expect["capability"])
                self.assertEqual(bool(report.of_kind(Kind.AVAILABILITY)), result.expect["availability"])
                self.assertEqual(report.verdict(), Verdict(result.expect["referenceVerdict"]))
                if result.expect["integrity"]:
                    # One defect, one problem.
                    self.assertEqual(len(report.of_kind(Kind.INTEGRITY)), 1)

    def test_C12_counts_sealed_apart_and_is_never_checked_on_a_sealed_close(self):
        for result in runs():
            with self.subTest(vector=result.vector["id"]):
                outcomes = [e["outcome"] for e in result.expect["entrySets"]]
                record = result.report.conformance["C12"]
                self.assertIs(
                    record.status,
                    Status.FAILED if "FAILED" in outcomes
                    else Status.CHECKED if "RECOMPUTED" in outcomes else Status.NOT_EXERCISED,
                )
                self.assertIn("%d close set(s) sealed" % outcomes.count("SEALED"), record.detail)
                self.assertIn("%d recomputed" % outcomes.count("RECOMPUTED"), record.detail)
                # A close is owed nothing: only the snapshot is counted as owed.
                self.assertIn("1 entry set(s) owed by supported snapshots", record.detail)

    def test_the_command_line_gives_every_vector_its_exit_code(self):
        for vector in MANIFEST["vectors"]:
            directory = os.path.join(VECTORS, vector["dir"])
            for extra in ([], ["--json"]):
                with self.subTest(vector=vector["id"], json=bool(extra)):
                    with contextlib.redirect_stdout(io.StringIO()):
                        code = main(["--dir", directory] + extra)
                    self.assertEqual(code, EXIT_CODES[Verdict(vector["expect"]["referenceVerdict"])])

    def test_exactly_the_honest_sealed_closes_moved_from_the_1_13_baseline(self):
        """What 1.14 changed: 1.13 read P01 and P02 — honest — as
        INCOMPLETE, and 1.14 verifies them; nothing else's verdict moved."""
        baseline = MANIFEST["baseline"]["vectors"]
        self.assertEqual(sorted(baseline), [v["id"] for v in MANIFEST["vectors"]])
        moved = sorted(
            v["id"] for v in MANIFEST["vectors"] if baseline[v["id"]] != v["expect"]["referenceVerdict"]
        )
        self.assertEqual(moved, ["P01", "P02"])
        for vector_id in moved:
            self.assertEqual(baseline[vector_id], "INCOMPLETE")
            self.assertEqual(vector_run(vector_id).report.verdict(), Verdict.VERIFIED)


# ---------------------------------------------------------------------------
# The earlier vectors, restated
# ---------------------------------------------------------------------------


def _close_seqs(directory: str) -> set:
    with open(os.path.join(directory, "entries.json"), "rb") as handle:
        document = json.loads(handle.read())
    return {e["seq"] for e in document["entries"] if e.get("entryType") == "draw_digital_close"}


class TestTheSupersededExpectations(unittest.TestCase):
    def _moved(self, before, after):
        return {k for k in set(before) | set(after) if before.get(k) != after.get(k)}

    def test_every_1_9_vector_is_restated_and_only_its_close_s_set_moved(self):
        restated = MANIFEST["supersedes"]["spec-1.9"]["vectors"]
        self.assertEqual(sorted(restated), sorted(v["id"] for v in M19["vectors"]))
        for vector in M19["vectors"]:
            with self.subTest(vector=vector["id"]):
                before = M11["supersedes"]["vectors"][vector["id"]]
                after = restated[vector["id"]]
                self.assertLessEqual(self._moved(before, after), {"entrySets", "why"})
                closes = _close_seqs(os.path.join(ROOT, "fixtures", "spec-1.9", vector["dir"]))
                for old, new in zip(before["entrySets"], after["entrySets"]):
                    self.assertEqual(old["seq"], new["seq"])
                    if old["seq"] in closes:
                        self.assertEqual((old["outcome"], new), ("UNAVAILABLE", {"seq": old["seq"], "outcome": "SEALED"}))
                    else:
                        self.assertEqual(old, new)
                # The snapshot's set is still not obtained: availability and the verdict stand.
                self.assertTrue(after["availability"])

    def test_every_restated_1_9_vector_runs_as_restated(self):
        restated = MANIFEST["supersedes"]["spec-1.9"]["vectors"]
        for vector in M19["vectors"]:
            with self.subTest(vector=vector["id"]):
                want = restated[vector["id"]]
                report = verify_artifacts(load_from_directory(os.path.join(ROOT, "fixtures", "spec-1.9", vector["dir"])))
                self.assertEqual(report.verdict(), Verdict(want["referenceVerdict"]))
                self.assertEqual(bool(report.of_kind(Kind.AVAILABILITY)), want["availability"])
                for s in want["entrySets"]:
                    sealed = any("entry %d %s" % (s["seq"], SEALED_NOTE) in f.message for f in report.of_kind(Kind.NOTE))
                    self.assertEqual(sealed, s["outcome"] == "SEALED")

    def test_only_S05_of_1_11_is_restated_because_every_other_row_offers_its_close_s_set(self):
        restated = MANIFEST["supersedes"]["spec-1.11"]["vectors"]
        self.assertEqual(sorted(restated), ["S05"])
        for vector in M11["vectors"]:
            directory = os.path.join(ROOT, "fixtures", "spec-1.11", vector["dir"])
            offered = "entry-set-3-1.json" in os.listdir(directory)
            self.assertEqual(offered, vector["id"] != "S05", vector["id"])
        before, after = M11["vectors"][4]["expect"], restated["S05"]
        self.assertEqual(M11["vectors"][4]["id"], "S05")
        self.assertLessEqual(self._moved(before, after), {"entrySets", "why"})
        self.assertEqual(after["entrySets"][0], {"seq": 3, "outcome": "SEALED"})
        self.assertEqual(after["entrySets"][1], before["entrySets"][1])
        self.assertEqual(after["referenceVerdict"], "INCOMPLETE")

    def test_a_1_11_close_set_that_recomputes_carries_the_obligation_note_and_moves_no_verdict(self):
        for vector in M11["vectors"]:
            with self.subTest(vector=vector["id"]):
                report = verify_artifacts(load_from_directory(os.path.join(ROOT, "fixtures", "spec-1.11", vector["dir"])))
                close = [s for s in vector["expect"]["entrySets"] if s["seq"] == 3]
                recomputed = bool(close) and close[0]["outcome"] == "RECOMPUTED"
                noted = any(OBLIGATION_NOTE in f.message for f in report.of_kind(Kind.NOTE))
                self.assertEqual(noted, recomputed)
                self.assertEqual(report.verdict(), Verdict(vector["expect"]["referenceVerdict"]))


# ---------------------------------------------------------------------------
# The binding of a close, from the prose
# ---------------------------------------------------------------------------


class TestTheCloseBinding(unittest.TestCase):
    def setUp(self):
        self.run = vector_run("P01")
        self.close, self.snapshot = self.run.entries[2], self.run.entries[3]

    def test_a_sealed_close_whose_document_did_not_bind_defers_to_C11(self):
        for raw, outcome in ((None, commitments.UNAVAILABLE), (b"{}", commitments.FAILED)):
            with self.subTest(outcome=outcome):
                bound = commitments.verify_commitment_document(self.close, raw, "x")
                self.assertEqual(bound.outcome, outcome)
                result = pages.verify_entry_set(self.close, None, bound, "x")
                self.assertEqual(result.outcome, pages.SEALED)
                self.assertEqual([f.kind for f in result.findings], [Kind.NOTE])
                self.assertIn("C11's finding is the one that counts", result.findings[0].message)

    def test_sealing_is_the_close_s_alone(self):
        """The positive control: the same absence for a snapshot is availability."""
        self.assertEqual(pages.PUBLISHED_ENTRY_SETS, ("draw_snapshot",))
        self.assertEqual(pages.SEALED_ENTRY_SETS, ("draw_digital_close",))
        result = pages.verify_entry_set(self.snapshot, None, self.run.bindings[4], "x")
        self.assertEqual(result.outcome, pages.UNAVAILABLE)
        self.assertEqual([f.kind for f in result.findings], [Kind.AVAILABILITY])

    def test_an_unsupported_close_is_owed_nothing_and_is_not_counted_sealed(self):
        """A close at an entry format this build does not implement is capability
        at the chain, and C12 gives it no outcome at all — never SEALED, which is
        a statement about a close this verifier can read."""
        import shutil
        import tempfile

        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory)
        source = os.path.join(VECTORS, "p01-sealed-close-honest-snapshot")
        for name in os.listdir(source):
            shutil.copy(os.path.join(source, name), directory)
        path = os.path.join(directory, "entries.json")
        with open(path, "rb") as handle:
            document = json.loads(handle.read())
        document["entries"][2]["formatVersion"] = 5
        with open(path, "wb") as handle:
            handle.write(json.dumps(document).encode("utf-8"))
        report = verify_artifacts(load_from_directory(directory))
        self.assertFalse(any(SEALED_NOTE in f.message for f in report.of_kind(Kind.NOTE)))
        self.assertIn("0 close set(s) sealed", report.conformance["C12"].detail)
        self.assertTrue(report.of_kind(Kind.CAPABILITY))
        self.assertIs(report.verdict(), Verdict.INCOMPLETE)

    def test_the_C11_note_for_a_bound_sealed_close_does_not_promise_a_recomputation(self):
        note = " ".join(f.message for f in self.run.bindings[3].findings if f.kind is Kind.NOTE)
        self.assertIn("NOT recomputed, and cannot be", note)
        self.assertNotIn("C12 recomputes it", note)
        snapshot_note = " ".join(f.message for f in self.run.bindings[4].findings if f.kind is Kind.NOTE)
        self.assertIn("C12 recomputes it", snapshot_note)


# ---------------------------------------------------------------------------
# The HTTPS route: a close's set is never requested
# ---------------------------------------------------------------------------


class Origin:
    """P01 served over HTTPS. ``close_answer`` is what this origin would answer
    for the close's set — the publisher's 404, or a leaked 200 — which a 1.14
    verifier must never ask for."""

    def __init__(self, test, close_answer):
        directory = os.path.join(VECTORS, "p01-sealed-close-honest-snapshot")

        def read(name):
            with open(os.path.join(directory, name), "rb") as handle:
                return handle.read()

        self.entries = read("entries.json")
        self.documents = {seq: read("commitment-%d.json" % seq) for seq in (2, 3, 4)}
        self.snapshot = MANIFEST["identifiers"]["snapshot"]
        self.snapshot_hash = json.loads(self.documents[4])["entrySetHash"]
        self.close_answer = close_answer
        self.requested: List[str] = []
        original = fetch.http_get
        fetch.http_get = self.get
        test.addCleanup(setattr, fetch, "http_get", original)

    def get(self, url, timeout=30.0, max_bytes=0):
        parsed = urllib.parse.urlparse(url)
        self.requested.append(url.split(ORIGIN, 1)[1])
        if parsed.path == "/api/transparency/entries":
            return self.entries, {}
        match = re.match(r"^/api/transparency/commitments/(\d+)$", parsed.path)
        if match:
            return self.documents[int(match.group(1))], {}
        if parsed.path == "/api/transparency/entry-sets/3":
            answer = self.close_answer()
            if isinstance(answer, Exception):
                raise answer
            return answer, {}
        if parsed.path == "/api/transparency/entry-sets/4":
            query = urllib.parse.parse_qs(parsed.query)
            after = query.get("after", [None])[0]
            limit = int(query["limit"][0])
            window = [i for i in self.snapshot if after is None or i > after][:limit]
            more = len([i for i in self.snapshot if after is None or i > after]) > limit
            body = {"documentVersion": 1, "commitment": "draw_snapshot", "seq": 4, "drawOpenSeq": 2,
                    "entryCount": len(self.snapshot), "entrySetHash": self.snapshot_hash, "after": after,
                    "limit": limit, "entries": window, "nextAfter": window[-1] if more else None}
            return json.dumps(body, separators=(",", ":")).encode("utf-8"), {}
        raise fetch.classify_status(404, url)


class TestTheHttpsRoute(unittest.TestCase):
    PUBLISHER_404 = (
        b'{"error":"Entry 3 is a digital close: it commits its entries by count and digest, '
        b'and its members are not published."}'
    )

    def _run(self, close_answer):
        origin = Origin(self, close_answer)
        report = verify_artifacts(load_from_https(ORIGIN))
        return origin, report

    def test_a_close_s_set_is_never_requested_whatever_the_origin_would_answer(self):
        with open(os.path.join(VECTORS, "p09-close-set-offered-sealed-identifiers", "entry-set-3-1.json"), "rb") as handle:
            leaked = handle.read()
        answers = {
            "the publisher's 404": lambda: fetch.classify_status(404, ORIGIN, self.PUBLISHER_404),
            "a 503": lambda: fetch.classify_status(503, ORIGIN, b""),
            "a leaked page": lambda: leaked,
        }
        for label, answer in answers.items():
            with self.subTest(origin=label):
                origin, report = self._run(answer)
                self.assertEqual([r for r in origin.requested if r.startswith("/api/transparency/entry-sets/3")], [])
                self.assertEqual(
                    sorted({r.split("?")[0] for r in origin.requested if "entry-sets" in r}),
                    ["/api/transparency/entry-sets/4"],
                )
                self.assertEqual(report.of_kind(Kind.INTEGRITY), [])
                self.assertFalse([f for f in report.of_kind(Kind.AVAILABILITY) if "entry 3" in f.message
                                  or "entry-sets/3" in f.where])
                self.assertTrue(any(SEALED_NOTE in f.message for f in report.of_kind(Kind.NOTE)))
                self.assertIs(report.conformance["C11"].status, Status.CHECKED)
                self.assertIs(report.conformance["C12"].status, Status.CHECKED)
                self.assertIn("1 close set(s) sealed", report.conformance["C12"].detail)

    def test_the_selector_asks_for_a_snapshot_s_set_alone(self):
        parsed = json.loads(Origin(self, lambda: b"").entries)
        self.assertEqual(fetch.entry_set_seqs(parsed), [4])
        self.assertEqual(fetch.commitment_seqs(parsed), [2, 3, 4])


# ---------------------------------------------------------------------------
# The prose the code is held to
# ---------------------------------------------------------------------------


class TestTheProse(unittest.TestCase):
    def test_the_version_is_1_14_or_later(self):
        # 1.15 (OpenTimestamps confirmation) moved it past 1.14,
        # 1.16 (the paged entries walk) past 1.15, 1.17 (issuance episodes) past
        # 1.16, and 1.18 (the nonce-bearing issuance) past 1.17; 1.14's box stays,
        # as every earlier one does.
        # And 1.19 (the privacy-cohorted listing) past 1.18.
        # And 1.20 (the draw reschedule) past 1.19.
        # And 1.21 (the Unicode form of hashed text) past 1.20.
        # And 1.22 (card metadata formatVersion 2) past 1.21.
        # And 1.23 (the capped supply, entry format 6) past 1.22.
        # And 1.24 (a draw's ranking and entrant inclusion) past 1.23.
        # And 1.25 (an unimplemented leaf format, an RSA exponent's limit) past 1.24.
        # And 1.26 (a leaf set's envelope, the work of a run) past 1.25.
        # And 1.27 (what one RFC 3161 anchor may hold) past 1.26.
        # And 1.28 (what one document and one proof may hold) past 1.27.
        # And 1.29 (how deeply one document may nest) past 1.28.
        # And 1.30 (what a public entry identifier is made from) past 1.29.
        # And 1.31 (the form a publisher issues every hashed string in) past 1.30.
        # And 1.32 (pack_commitments, byte 10) past 1.31.
        # And 1.33 (a short report) past 1.32, 1.34 (the pull rates) past that,
        # 1.36 (short answers) past that, and 1.37 (a close that states no count) past that.
        self.assertEqual(SPEC_VERSION, "1.37")
        self.assertIn("**Version:** 1.37.", _spec()[:200])
        self.assertRegex(_spec(), r"(?m)^\| 1\.14 \| ")

    def test_section_9_7_serves_a_snapshot_alone_and_reads_a_close_as_sealed(self):
        text = section("### 9.7 ", "## 10. External attestations")
        self.assertIn("**Which `seq`s answer `200`:** exactly a `draw_snapshot`", text)
        self.assertIn("a verifier **does not request** one", text)
        self.assertIn("| A supported close's set not held — not offered, and not requested (1.14) | **sealed**", text)
        self.assertIn("**publisher obligation**", text)

    def test_section_6_2j_no_longer_states_the_correlation_as_in_the_format(self):
        text = " ".join(section("### 6.2j ", "### 6.2k ").split())
        self.assertNotIn("**One such correlation is in the format itself:**", text)
        self.assertIn("**Until 1.14 one such correlation was in the format itself:**", text)
        self.assertIn("**Since 1.14 it is not**", text)

    def test_section_6_2l_states_the_construction_the_package_uses(self):
        text = section("### 6.2l ", "### 6.3 ")
        self.assertIn('utf8("scorch:close-entry-id:v1")', text)
        self.assertEqual(pages.CLOSE_ENTRY_ID_DOMAIN, b"scorch:close-entry-id:v1")
        self.assertIn("**a verifier never computes one**", text)

    def test_C12_and_limit_14_say_sealed(self):
        row = [l for l in section("## 12. Conformance", "## 13. ").splitlines() if l.startswith("| **C12** |")]
        self.assertEqual(len(row), 1)
        self.assertIn("sealed", row[0])
        self.assertIn("sealed", CONFORMANCE_ITEMS["C12"])
        fourteen = " ".join(next(t for t in LIMITS if t.startswith("14.")).split())
        self.assertIn("A CLOSE'S SET IS SEALED", fourteen)
        self.assertIn("**Since 1.14 a close's set is sealed**", " ".join(section("## 11. ", "## 12. ").split()))

    def test_the_readme_lists_the_vectors_and_the_version(self):
        with open(os.path.join(ROOT, "IMPLEMENTATION.md"), "rb") as handle:
            readme = handle.read().decode("utf-8")
        self.assertIn("| `fixtures/spec-1.14/` |", readme)
        self.assertIn("tests/test_spec_1_14_sealed_close.py", readme)


if __name__ == "__main__":
    unittest.main()
