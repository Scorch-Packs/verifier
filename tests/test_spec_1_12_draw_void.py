# -*- coding: utf-8 -*-
"""SPEC 1.12 §6.2k and C13 — ``draw_void``, byte 6, and its references.

The first half points the verifier at every directory of ``fixtures/spec-1.12/``
and holds what it says to ``MANIFEST.json``'s ``expect`` block, as the 1.8-1.11
suites do: every expected value is read from the manifest when the test runs,
and nothing in ``verifier/`` knows a vector's name. A key the manifest omits is
NOT SPECIFIED by that vector. The manifest's values were built from the prose
alone, and its expectations written from the prose; the publisher's code was run
over them only afterwards, and what it said (``publisherWitness``) is not
asserted here.

The second half covers from the prose what a directory cannot reach one rule at
a time: every member of the entry and of the document, the slug, the two
states, step 6's bounds, the publisher's-clock boundary and how its pass is
worded, each of C13's not-run paths, the lifecycle pass's not-run cases, the
HTTPS route — including the 404 the publisher answers for a void's document
today (§9.6) — and that a type after ``draw_void`` is still capability.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import os
import re
import shutil
import struct
import sys
import tempfile
import unittest
from typing import Any, Dict, List, Optional

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from verifier import commitment_document as commitments  # noqa: E402
from verifier import entry_set_pages as pages  # noqa: E402
from verifier import fetch  # noqa: E402
from verifier import void_references as voids  # noqa: E402
from verifier.__main__ import main, verify_artifacts  # noqa: E402
from verifier.chain import (  # noqa: E402
    DRAW_VOID,
    ENTRY_TYPE_CODES,
    MALFORMED,
    SUPPORTED,
    UNSUPPORTED_TYPE,
    Category,
    entry_hash,
    parse_entries,
    parse_entry,
    verify_chain,
)
from verifier.fetch import load_from_directory, load_from_https  # noqa: E402
from verifier.report import EXIT_CODES, LIMITS, Kind, Status, Verdict  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS = os.path.join(ROOT, "fixtures", "spec-1.12")
S01 = os.path.join(ROOT, "fixtures", "spec-1.11", "s01-honest-sets-recomputed")
W01 = os.path.join(VECTORS, "w01-honest-void")
SPEC = os.path.join(ROOT, "SPEC.md")

with open(os.path.join(VECTORS, "MANIFEST.json"), "rb") as _handle:
    MANIFEST = json.loads(_handle.read().decode("utf-8"))

CLASSES = {"SUPPORTED": SUPPORTED, "MALFORMED": MALFORMED, "UNSUPPORTED_TYPE": UNSUPPORTED_TYPE}
C11 = {"BOUND": commitments.BOUND, "FAILED": commitments.FAILED,
       "INCOMPLETE": commitments.INCOMPLETE, "UNAVAILABLE": commitments.UNAVAILABLE}
C12 = {"RECOMPUTED": pages.RECOMPUTED, "FAILED": pages.FAILED,
       "INCOMPLETE": pages.INCOMPLETE, "UNAVAILABLE": pages.UNAVAILABLE}
C13 = {"HELD": voids.HELD, "FAILED": voids.FAILED,
       "INCOMPLETE": voids.INCOMPLETE, "UNAVAILABLE": voids.UNAVAILABLE}

#: The step that decided a commitment, as a pattern of the one finding that
#: carried it. A step is named by what it says, so a binding that reached the
#: right outcome by the wrong step fails here.
COMMITMENT_FAILED_AT = {
    "notObtained": r"was not available to this run",
    "digest": r"These are not the committed bytes",
    "envelope": r"\.(commitment|documentVersion) must be",
    "version": r"declares draw_void documentVersion 2",
    "structure": r"is not a slug|must be exactly",
    "meaning": r"step 6",
    "refusedEntry": r"refused as malformed; nothing was compared",
    "unsupportedEntry": r"does not implement\. What that entry's 32-byte slot means",
}
SET_FAILED_AT = {
    "stray": r"that type commits no entry set",
    "refusedEntry": r"refused as malformed; nothing was compared",
    "noDocument": r"the entry's committed document was not \(C11\)",
}
VOID_FAILED_AT = {
    "documentUnavailable": r"its commitment document was not obtained \(C11\)",
    "documentNotBound": r"whose committed document did not bind \(C11\)",
    "documentVersion": r"in a documentVersion this build does not read",
    "clock": r"by the publisher's own clock, and the round it voids",
    "notASnapshot": r"a voiding is of a committed snapshot, and nothing else",
    "anotherOpen": r"is the snapshot of the open at seq",
    "openRefused": r"§6\.4's fourth pass refused the void's drawOpenSeq",
    "snapshotUnreadable": r"was refused as malformed, so whether it is this promotion's",
    "round": r"a void names the round its snapshot committed",
    "snapshotDocumentUnavailable": r"has no commitment document this run obtained",
}
CHAIN_CATEGORIES = {"hash": Category.HASH, "link": Category.LINK,
                    "malformed": Category.MALFORMED, "draw-lifecycle": Category.DRAW_LIFECYCLE}


def _spec() -> str:
    with open(SPEC, "rb") as handle:
        return handle.read().decode("utf-8")


def section(heading: str, end: Optional[str] = None) -> str:
    text = _spec().split(heading, 1)[1]
    return text.split(end, 1)[0] if end else text


def section_13_17() -> str:
    return section("### 13.17 The voiding (1.12)")


def section_6_2k() -> str:
    # Ends at §6.2l: since 1.20, §6.2o's reschedule document has a member table
    # of its own before §6.3, and it is not the void's.
    return section("### 6.2k ", "### 6.2l ")


class Run:
    def __init__(self, vector):
        self.vector = vector
        self.artifacts = load_from_directory(os.path.join(VECTORS, vector["dir"]))
        self.report = verify_artifacts(self.artifacts)
        self.entries, _r, _n = parse_entries(
            self.artifacts.entries.parsed, self.artifacts.entries.origin
        )
        self.chain = verify_chain(self.entries)
        self.documents = {d.seq: d for d in self.artifacts.commitments}

    @property
    def expect(self):
        return self.vector["expect"]

    def bound(self) -> Dict[int, Any]:
        """C11's result for every supported entry that owes a document, rebuilt
        the way ``verify_artifacts`` does."""
        out = {}
        for entry, kind in zip(self.entries, self.chain.classes):
            if kind == SUPPORTED and entry.entry_type in commitments.COMMITMENT_DOCUMENT_TYPES:
                document = self.documents.get(entry.seq)
                out[entry.seq] = commitments.verify_commitment_document(
                    entry, None if document is None else document.raw, "x"
                )
        return out


_RUNS: Dict[str, Run] = {}


def runs():
    for vector in MANIFEST["vectors"]:
        if vector["id"] not in _RUNS:
            _RUNS[vector["id"]] = Run(vector)
        yield _RUNS[vector["id"]]


def vector(vector_id: str) -> Dict[str, Any]:
    (found,) = [v for v in MANIFEST["vectors"] if v["id"] == vector_id]
    return found


# ---------------------------------------------------------------------------
# The vectors are the ones §13.17 prints, and their bytes are the prose's
# ---------------------------------------------------------------------------


class TestTheVectorsAreTheOnesSection13_17Prints(unittest.TestCase):
    def test_the_manifest_holds_every_row_of_section_13_17_in_order(self):
        rows = re.findall(r"^\| \*\*(W\d\d[a-z]?)\*\* \|", section_13_17(), re.M)
        self.assertEqual(len(rows), 34, "§13.17's table was not found whole")
        self.assertEqual([v["id"] for v in MANIFEST["vectors"]], rows)

    def test_every_row_s_verdict_is_the_manifest_s(self):
        for v in MANIFEST["vectors"]:
            with self.subTest(vector=v["id"]):
                (row,) = [line for line in section_13_17().splitlines()
                          if line.startswith("| **%s** |" % v["id"])]
                self.assertTrue(row.endswith("| %s |" % v["expect"]["referenceVerdict"]), row)

    def test_every_directory_holds_exactly_the_files_the_manifest_lists_with_their_bytes(self):
        for v in MANIFEST["vectors"]:
            with self.subTest(vector=v["id"]):
                directory = os.path.join(VECTORS, v["dir"])
                self.assertEqual(sorted(os.listdir(directory)), sorted(v["files"]))
                for name, digest in v["files"].items():
                    with open(os.path.join(directory, name), "rb") as handle:
                        self.assertEqual(hashlib.sha256(handle.read()).hexdigest(), digest)

    def test_the_base_run_is_1_11_s_S01_byte_for_byte(self):
        """Every vector whose first four entries are S01's carries S01's own
        documents and pages for them, unchanged."""
        with open(os.path.join(S01, "entries.json"), "rb") as handle:
            base = json.loads(handle.read())["entries"]
        same = 0
        for result in runs():
            with self.subTest(vector=result.vector["id"]):
                head = result.artifacts.entries.parsed["entries"][:3]
                self.assertEqual(head, base[:3])
                if result.artifacts.entries.parsed["entries"][3] != base[3]:
                    continue
                same += 1
                for name in os.listdir(S01):
                    if name == "entries.json" or name not in result.vector["files"]:
                        continue
                    with open(os.path.join(S01, name), "rb") as handle:
                        self.assertEqual(result.vector["files"][name],
                                         hashlib.sha256(handle.read()).hexdigest(), name)
        self.assertGreaterEqual(same, 25)

    def test_the_void_preimage_rebuilt_by_hand_from_its_segments(self):
        """§6.3 with nothing but struct and hashlib — and the segments ARE the
        fields: each is rebuilt from the published entry, not copied."""
        (h,) = MANIFEST["hashVectors"]
        f = h["fields"]
        rebuilt = (
            b"scorch:entry:v1"
            + bytes.fromhex(f["prevEntryHash"])
            + bytes.fromhex(f["merkleRoot"])
            + struct.pack(">QQQ", f["seq"], f["publishedAt"], f["leafCount"])
            + struct.pack(">I", f["formatVersion"])
            + struct.pack(">B", 6)
            + struct.pack(">Q", f["correctsSeq"])
            + struct.pack(">I", 0)
            + struct.pack(">I", 32) + bytes.fromhex(f["salt"])
            + struct.pack(">I", 0)
            + struct.pack(">Q", f["drawOpenSeq"])
        )
        self.assertEqual(rebuilt.hex(), "".join(value for _label, value in h["segments"]))
        self.assertEqual(len(rebuilt), h["length"])
        self.assertEqual(len(rebuilt), 168)
        self.assertEqual(hashlib.sha256(rebuilt).hexdigest(), h["sha256"])
        self.assertEqual(entry_hash(parse_entry(f)), h["sha256"])
        text = section_13_17()
        for _label, value in h["segments"]:
            self.assertIn(value, text)
        self.assertIn("entryHash -> %s" % h["sha256"], text)

    def test_the_documents_section_13_17_prints(self):
        text = section_13_17()
        for name in ("honestVoid", "boundaryVoid"):
            listed = MANIFEST["documents"][name]
            raw = listed["text"].encode("utf-8")
            self.assertIn(listed["text"], text)
            self.assertIn(listed["sha256"], text)
            self.assertIn("%d bytes" % listed["length"], text)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), listed["sha256"])
            # §6.2k: the SCJ serialization, sorted keys and nothing else.
            parsed = json.loads(raw)
            self.assertEqual(
                json.dumps(parsed, separators=(",", ":"), sort_keys=True).encode(), raw
            )

    def test_the_round_instants_are_quicknet_s_schedule(self):
        r = MANIFEST["round"]
        for key in ("committed", "next", "secondPromotion"):
            at = r[key + "ScheduledAtMs"]
            self.assertEqual(at, 1000 * (1692803367 + 3 * (r[key] - 1)))
            self.assertEqual(voids.round_scheduled_ms(r[key]), at)
        self.assertEqual(r["committedScheduledAtMs"], 1793235600000)
        self.assertIn("1793235600000 ms", section_13_17())


# ---------------------------------------------------------------------------
# Every entry, every chain problem, every commitment, set and void, every report
# ---------------------------------------------------------------------------


class TestEveryVectorIsWhatTheManifestSays(unittest.TestCase):
    def test_every_entry_s_class_and_hash(self):
        for result in runs():
            self.assertEqual(len(result.entries), len(result.expect["entries"]))
            for index, want in enumerate(result.expect["entries"]):
                with self.subTest(vector=result.vector["id"], seq=want["seq"]):
                    entry = result.entries[index]
                    self.assertEqual(entry.seq, want["seq"])
                    self.assertEqual(result.chain.classes[index], CLASSES[want["cls"]])
                    self.assertEqual(entry.entry_hash, want["publishedEntryHash"])
                    if want["hash"] == "NOT_COMPUTED":
                        continue
                    recomputed = entry_hash(entry)
                    self.assertEqual(recomputed, want["recomputedEntryHash"])
                    self.assertEqual(recomputed == entry.entry_hash, want["hash"] == "REPRODUCES")

    def test_every_chain_problem_and_only_those(self):
        for result in runs():
            with self.subTest(vector=result.vector["id"]):
                got = [(p.seq, p.category) for p in integrity_problems(result.chain)]
                want = [(p["seq"], CHAIN_CATEGORIES[p["category"]])
                        for p in result.expect["chainProblems"]]
                self.assertEqual(got, want)

    def test_every_commitment_outcome_and_the_step_that_decided_it(self):
        seen = set()
        for result in runs():
            bound = result.bound()
            for want in result.expect["commitments"]:
                with self.subTest(vector=result.vector["id"], seq=want["seq"]):
                    if want["seq"] in bound:
                        got = bound[want["seq"]]
                    else:
                        document = result.documents[want["seq"]]
                        by_seq = {e.seq: e for e in result.entries}
                        got = commitments.verify_stray_commitment_document(
                            want["seq"], by_seq.get(want["seq"]), document.origin
                        )
                    self.assertEqual(got.outcome, C11[want["outcome"]])
                    seen.add(want["outcome"])
                    if want["outcome"] == "BOUND":
                        for member, attribute in (("drandRound", "drand_round"),
                                                  ("reason", "reason"),
                                                  ("snapshotSeq", "snapshot_seq"),
                                                  ("voidedFrom", "voided_from")):
                            if member in want:
                                self.assertEqual(getattr(got.document, attribute), want[member])
                        continue
                    message = " ".join(f.message for f in got.findings)
                    self.assertRegex(message, COMMITMENT_FAILED_AT[want["failedAt"]])
                    if "member" in want:
                        self.assertIn(want["member"], message)
        self.assertEqual(seen, set(C11))

    def test_every_entry_set_outcome(self):
        for result in runs():
            by_seq = {e.seq: e for e in result.entries}
            bound = result.bound()
            walks = dict(result.artifacts.entry_sets)
            got = {}
            for entry, kind in zip(result.entries, result.chain.classes):
                if kind == SUPPORTED and entry.entry_type in pages.ENTRY_SET_COMMITMENTS:
                    got[entry.seq] = pages.verify_entry_set(
                        entry, walks.pop(entry.seq, None), bound.get(entry.seq), "x"
                    )
            for seq, walk in walks.items():
                got[seq] = pages.verify_stray_entry_set(seq, by_seq.get(seq), walk.origin)
            with self.subTest(vector=result.vector["id"]):
                self.assertEqual(sorted(got), sorted(s["seq"] for s in result.expect["entrySets"]))
            for want in result.expect["entrySets"]:
                with self.subTest(vector=result.vector["id"], seq=want["seq"]):
                    outcome = got[want["seq"]]
                    self.assertEqual(outcome.outcome, C12[want["outcome"]])
                    if "failedAt" in want:
                        message = " ".join(f.message for f in outcome.findings)
                        self.assertRegex(message, SET_FAILED_AT[want["failedAt"]])

    def test_every_void_s_C13_outcome_and_the_step_that_decided_it(self):
        seen = set()
        for result in runs():
            bound = result.bound()
            got = {}
            for entry, kind in zip(result.entries, result.chain.classes):
                if kind == SUPPORTED and entry.entry_type == DRAW_VOID:
                    got[entry.seq] = voids.verify_void_references(
                        entry, bound.get(entry.seq), result.entries, result.chain.classes,
                        bound, "x"
                    )
            with self.subTest(vector=result.vector["id"]):
                self.assertEqual(sorted(got), sorted(v["seq"] for v in result.expect["voids"]))
            for want in result.expect["voids"]:
                with self.subTest(vector=result.vector["id"], seq=want["seq"]):
                    outcome = got[want["seq"]]
                    self.assertEqual(outcome.outcome, C13[want["outcome"]])
                    seen.add(want["outcome"])
                    decisive = [f for f in outcome.findings if f.kind is not Kind.NOTE]
                    if want["outcome"] == "HELD":
                        self.assertEqual(decisive, [])
                        self.assertEqual(outcome.held, ["clock", "snapshot", "round"])
                        continue
                    if want["outcome"] == "FAILED":
                        # One defect, one problem.
                        (finding,) = decisive
                        self.assertIs(finding.kind, Kind.INTEGRITY)
                    message = " ".join(f.message for f in outcome.findings)
                    self.assertRegex(message, VOID_FAILED_AT[want["failedAt"]])
        self.assertEqual(seen, set(C13))

    def test_the_report_classes_and_the_verdict(self):
        for result in runs():
            with self.subTest(vector=result.vector["id"]):
                report = result.report
                self.assertEqual(bool(report.of_kind(Kind.INTEGRITY)), result.expect["integrity"])
                self.assertEqual(bool(report.of_kind(Kind.CAPABILITY)), result.expect["capability"])
                self.assertEqual(bool(report.of_kind(Kind.AVAILABILITY)),
                                 result.expect["availability"])
                self.assertEqual(report.verdict(), Verdict(result.expect["referenceVerdict"]))
                if result.expect["integrity"]:
                    # Exactly one integrity finding in the whole report: one defect,
                    # one problem, wherever in C1, C2, C11, C12 or C13 it is found.
                    self.assertEqual(len(report.of_kind(Kind.INTEGRITY)), 1)

    def test_C13_follows_the_outcomes(self):
        for result in runs():
            with self.subTest(vector=result.vector["id"]):
                outcomes = [v["outcome"] for v in result.expect["voids"]]
                self.assertIs(
                    result.report.conformance["C13"].status,
                    Status.FAILED if "FAILED" in outcomes
                    else Status.CHECKED if "HELD" in outcomes else Status.NOT_EXERCISED,
                )

    def test_the_command_line_gives_every_vector_its_exit_code(self):
        for v in MANIFEST["vectors"]:
            directory = os.path.join(VECTORS, v["dir"])
            for extra in ([], ["--json"]):
                with self.subTest(vector=v["id"], json=bool(extra)):
                    with contextlib.redirect_stdout(io.StringIO()):
                        code = main(["--dir", directory] + extra)
                    self.assertEqual(code, EXIT_CODES[Verdict(v["expect"]["referenceVerdict"])])


class TestW01AndW04AreNoLongerTheSameAnswer(unittest.TestCase):
    """Under SPEC 1.11 an honest void and one whose entryHash
    was replaced gave byte-identical findings. Not any more."""

    def test_the_honest_void_verifies_and_the_tampered_one_fails(self):
        honest = vector("W01")
        tampered = vector("W04")
        self.assertEqual(honest["expect"]["referenceVerdict"], "VERIFIED")
        self.assertEqual(tampered["expect"]["referenceVerdict"], "FAILED")
        reports = [verify_artifacts(load_from_directory(os.path.join(VECTORS, v["dir"])))
                   for v in (honest, tampered)]
        self.assertEqual(reports[0].counters["entry hashes reproduced"], 5)
        self.assertEqual(reports[1].counters["entry hashes reproduced"], 4)
        self.assertNotIn("entries this build does not support", reports[0].counters)
        (finding,) = reports[1].of_kind(Kind.INTEGRITY)
        self.assertIn("seq 5", finding.message)
        self.assertIn("v4 preimage", finding.message)


# ---------------------------------------------------------------------------
# From the prose, one rule at a time
# ---------------------------------------------------------------------------


def w01_files() -> Dict[str, bytes]:
    out = {}
    for name in os.listdir(W01):
        with open(os.path.join(W01, name), "rb") as handle:
            out[name] = handle.read()
    return out


def w01_entries() -> List[Dict[str, Any]]:
    return json.loads(w01_files()["entries.json"])["entries"]


def chain_of(elements: List[Dict[str, Any]]):
    """§6.4 over a run, every element kept in place — refused ones too — the way
    the entries document is read (§9.1)."""
    entries, _r, _n = parse_entries(
        {"entriesFormatVersion": 1, "count": len(elements), "entries": elements}, "x"
    )
    return verify_chain(entries)


def integrity_problems(verdict):
    """§6.4's integrity and availability problems: a capability finding is in
    ``problems`` too, and is never a defect of the record."""
    return [p for p in verdict.problems if p.category not in (Category.CAPABILITY, Category.LIMIT)]


def scj(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode()


HONEST_DOCUMENT = {"commitment": "draw_void", "documentVersion": 1, "drandRound": 33477412,
                   "reason": "prize_unavailable", "snapshotSeq": 4,
                   "voidedFrom": "snapshot_committed"}


def void_entry(raw: bytes, **change) -> Any:
    """W01's void with its slot set to ``raw``'s digest — and any member changed.
    Its stored hash is irrelevant to C11, which compares the slot."""
    fields = copy.deepcopy(w01_entries()[4])
    fields["merkleRoot"] = hashlib.sha256(raw).hexdigest()
    fields.update(change)
    return parse_entry(fields)


def bind(document, entry_change=None):
    raw = document if isinstance(document, bytes) else scj(document)
    return commitments.verify_commitment_document(void_entry(raw, **(entry_change or {})), raw, "x")


def run_files(files: Dict[str, bytes]):
    directory = tempfile.mkdtemp()
    try:
        for name, raw in files.items():
            with open(os.path.join(directory, name), "wb") as handle:
                handle.write(raw)
        return verify_artifacts(load_from_directory(directory))
    finally:
        shutil.rmtree(directory)


def with_void(change=None, document=None, offer=True, files=None):
    """W01, its void changed and rehashed (a self-consistent entry), its document
    replaced by ``document`` and its slot bound to it."""
    files = dict(w01_files() if files is None else files)
    entries = json.loads(files["entries.json"])["entries"]
    void = entries[-1]
    raw = files["commitment-5.json"] if document is None else (
        document if isinstance(document, bytes) else scj(document))
    void["merkleRoot"] = hashlib.sha256(raw).hexdigest()
    void.update(change or {})
    void["entryHash"] = entry_hash(parse_entry(void))
    files["entries.json"] = json.dumps(
        {"entriesFormatVersion": 1, "count": len(entries), "entries": entries},
        separators=(",", ":")).encode()
    if offer:
        files["commitment-5.json"] = raw
    else:
        files.pop("commitment-5.json", None)
    return files


class TestTheEntryRules(unittest.TestCase):
    """§6.2k's table: every member, refused as malformed — never unsupported."""

    def classify(self, **change):
        fields = copy.deepcopy(w01_entries()[4])
        for key, value in change.items():
            if value is None and key != "tierStats":
                fields.pop(key, None)
            else:
                fields[key] = value
        verdict = chain_of(w01_entries()[:4] + [fields])
        return verdict.classes[4], [p.message for p in verdict.problems if p.seq == 5]

    def test_the_honest_void_is_supported(self):
        self.assertEqual(self.classify(), (SUPPORTED, []))

    def test_each_rule(self):
        for change in (
            {"leafCount": 1}, {"leafCount": 0.5},
            {"tierStats": None}, {"tierStats": [{"tier": "common", "cards": 1}]},
            {"correctsSeq": 1}, {"correctionReason": "x"},
            {"salt": "ab" * 15},
            {"drawOpenSeq": None}, {"drawOpenSeq": 0}, {"drawOpenSeq": 5}, {"drawOpenSeq": 6},
            {"drawOpenSeq": "2"}, {"drawOpenSeq": True},
            {"formatVersion": 3},
        ):
            with self.subTest(change=change):
                cls, problems = self.classify(**change)
                self.assertEqual(cls, MALFORMED)
                self.assertEqual(len(problems), 1)

    def test_the_byte_is_6_and_the_hash_needs_it(self):
        """A void hashed as any other byte does not reproduce: the type is inside
        the hash, and §6.3 hashes it as 6."""
        self.assertEqual(ENTRY_TYPE_CODES[DRAW_VOID], 6)
        # Byte 7 (draw_reschedule) was added by 1.20, and bytes 8 and 9
        # (supply_roster, card_supersession) by 1.23,
        # and byte 10 (pack_commitments) by 1.32; byte 6 did not move.
        self.assertEqual(sorted(ENTRY_TYPE_CODES.values()), list(range(11)))
        entry = parse_entry(w01_entries()[4])
        self.assertEqual(entry_hash(entry), entry.entry_hash)
        (h,) = MANIFEST["hashVectors"]
        segments = [bytes.fromhex(value) for _label, value in h["segments"]]
        self.assertEqual(segments[7], b"\x06")
        for other in (0, 1, 2, 3, 4, 5, 7):
            with self.subTest(byte=other):
                segments[7] = bytes([other])
                self.assertNotEqual(hashlib.sha256(b"".join(segments)).hexdigest(), h["sha256"])


class TestTheDocumentRules(unittest.TestCase):
    """§6.2k's document, through §6.2f's order of questions."""

    def test_the_honest_document_binds(self):
        result = bind(HONEST_DOCUMENT)
        self.assertEqual(result.outcome, commitments.BOUND)
        self.assertEqual(result.document.reason, "prize_unavailable")

    def test_exactly_six_members(self):
        for member in HONEST_DOCUMENT:
            if member in ("commitment", "documentVersion"):
                continue
            with self.subTest(missing=member):
                document = dict(HONEST_DOCUMENT)
                del document[member]
                result = bind(document)
                self.assertEqual(result.outcome, commitments.FAILED)
                self.assertIn(member, result.findings[0].message)
        for extra in ("entryCount", "promotionId", "note"):
            with self.subTest(extra=extra):
                result = bind(dict(HONEST_DOCUMENT, **{extra: 1}))
                self.assertEqual(result.outcome, commitments.FAILED)
                self.assertIn("does not define", result.findings[0].message)

    def test_the_two_integers(self):
        for member in ("drandRound", "snapshotSeq"):
            for bad in (0, -1, 2 ** 53, "4", True, None, 4.5, [4]):
                with self.subTest(member=member, value=bad):
                    self.assertEqual(bind(dict(HONEST_DOCUMENT, **{member: bad})).outcome,
                                     commitments.FAILED)
        # The top of the range binds (the round's own; snapshotSeq is held by step 6).
        self.assertEqual(bind(dict(HONEST_DOCUMENT, drandRound=2 ** 53 - 1)).outcome,
                         commitments.BOUND)

    def test_a_float_spelling_of_an_integer_is_refused(self):
        raw = scj(HONEST_DOCUMENT).replace(b"33477412", b"33477412.0")
        self.assertEqual(bind(raw).outcome, commitments.FAILED)
        raw = scj(HONEST_DOCUMENT).replace(b'"snapshotSeq":4', b'"snapshotSeq":4e0')
        self.assertEqual(bind(raw).outcome, commitments.FAILED)

    def test_the_reason_is_a_slug(self):
        for good in ("a", "a1", "a_b", "a1_b2_c3", "prize_unavailable", "x" * 40,
                     "snapshot_attestation_unavailable_in_time"):
            with self.subTest(good=good):
                self.assertEqual(bind(dict(HONEST_DOCUMENT, reason=good)).outcome,
                                 commitments.BOUND)
        for bad in ("", "A", "Prize", "1a", "_a", "a_", "a__b", "a-b", "a b", "a.b", "é",
                    "a\n", "\na", "x" * 41, "ａ", "a\u0000", 7, None, ["a"]):
            with self.subTest(bad=bad):
                result = bind(dict(HONEST_DOCUMENT, reason=bad))
                self.assertEqual(result.outcome, commitments.FAILED)
                if isinstance(bad, str) and len(bad) > 3:
                    # Never echoed: a refused value is unbounded.
                    self.assertNotIn(bad, result.findings[0].message)

    def test_voided_from_is_one_of_two_states(self):
        for good in ("snapshot_committed", "awaiting_round"):
            self.assertEqual(bind(dict(HONEST_DOCUMENT, voidedFrom=good)).outcome,
                             commitments.BOUND)
        for bad in ("void", "drawn", "open", "Snapshot_committed", "awaiting_round ", "", None, 1):
            with self.subTest(bad=bad):
                self.assertEqual(bind(dict(HONEST_DOCUMENT, voidedFrom=bad)).outcome,
                                 commitments.FAILED)

    def test_the_bytes_are_scj(self):
        insertion = json.dumps(dict(reversed(list(HONEST_DOCUMENT.items()))),
                               separators=(",", ":")).encode()
        spaced = json.dumps(HONEST_DOCUMENT, sort_keys=True).encode()
        for raw in (insertion, spaced, scj(HONEST_DOCUMENT) + b"\n"):
            with self.subTest(raw=raw[:30]):
                result = bind(raw)
                self.assertEqual(result.outcome, commitments.FAILED)
                self.assertIn("SCJ", result.findings[0].message)

    def test_the_envelope_names_the_entry_s_type(self):
        for other in ("draw_snapshot", "draw_open", "draw_digital_close", "draw_result", 6, None):
            with self.subTest(commitment=other):
                result = bind(dict(HONEST_DOCUMENT, commitment=other))
                self.assertEqual(result.outcome, commitments.FAILED)
                self.assertIn(".commitment must be", result.findings[0].message)

    def test_a_later_document_version_is_capability(self):
        result = bind(dict(HONEST_DOCUMENT, documentVersion=2, anything="goes"))
        self.assertEqual(result.outcome, commitments.INCOMPLETE)
        self.assertEqual([f.kind for f in result.findings], [Kind.CAPABILITY])
        for bad in (0, -1, "1", 2 ** 53):
            with self.subTest(version=bad):
                self.assertEqual(bind(dict(HONEST_DOCUMENT, documentVersion=bad)).outcome,
                                 commitments.FAILED)

    def test_step_6_the_snapshot_lies_between_the_open_and_the_void(self):
        """W01's void is at seq 5 of the open at seq 2: snapshotSeq 3 and 4 bind,
        and 1, 2, 5 and 6 do not — at step 6, after every other rule."""
        for snapshot_seq, outcome in ((1, commitments.FAILED), (2, commitments.FAILED),
                                      (3, commitments.BOUND), (4, commitments.BOUND),
                                      (5, commitments.FAILED), (6, commitments.FAILED)):
            with self.subTest(snapshotSeq=snapshot_seq):
                result = bind(dict(HONEST_DOCUMENT, snapshotSeq=snapshot_seq))
                self.assertEqual(result.outcome, outcome)
                if outcome == commitments.FAILED:
                    self.assertIn("step 6", result.findings[0].message)

    def test_the_digest_first_nothing_read_after_a_mismatch(self):
        entry = void_entry(scj(HONEST_DOCUMENT))
        result = commitments.verify_commitment_document(entry, b"not even json", "x")
        self.assertEqual(result.outcome, commitments.FAILED)
        self.assertIn("These are not the committed bytes", result.findings[0].message)
        self.assertNotIn("malformed", result.findings[0].message)

    def test_the_section_s_tables_are_the_reader_s(self):
        text = section_6_2k()
        rows = re.findall(r"^\| `(\w+)` \| (?:string|integer)", text, re.M)
        self.assertEqual(tuple(rows), commitments.DRAW_VOID_MEMBERS)
        self.assertIn("`^[a-z][a-z0-9]*(_[a-z0-9]+)*$`", text)
        self.assertIn("1 to 40 characters", text)
        for state in commitments.VOIDED_FROM:
            self.assertIn('`"%s"`' % state, text)


class TestC13FromTheProse(unittest.TestCase):
    """§6.2k's three checks, each path the vectors do not each take alone."""

    def test_the_clock_boundary(self):
        at = voids.round_scheduled_ms(33477412)
        for published_at, status in ((at - 1, Status.CHECKED), (at, Status.FAILED),
                                     (at + 1, Status.FAILED)):
            with self.subTest(publishedAt=published_at):
                report = run_files(with_void({"publishedAt": published_at}))
                self.assertIs(report.conformance["C13"].status, status)

    def test_a_pass_on_the_clock_is_never_worded_as_when_the_voiding_happened(self):
        report = run_files(w01_files())
        held = [f.message for f in report.findings if "BY THE PUBLISHER'S OWN CLOCK" in f.message]
        self.assertEqual(len(held), 1)
        self.assertIn("nothing here shows the voiding happened before the round", held[0])
        detail = report.conformance["C13"].detail
        self.assertIn("never that the voiding preceded the round", detail)
        for finding in report.findings:
            self.assertNotRegex(finding.message, r"(?i)\bvoid(ing)? (was|is) (made |published )?before (its|the) round\b")
        self.assertTrue(any("DOES NOT SHOW THAT THE VOIDING PRECEDED THE ROUND" in limit
                            for limit in LIMITS))

    def test_the_round_is_compared_with_the_snapshot_s_bound_document(self):
        report = run_files(with_void(document=dict(HONEST_DOCUMENT, drandRound=33477411)))
        self.assertIs(report.conformance["C13"].status, Status.FAILED)
        (finding,) = report.of_kind(Kind.INTEGRITY)
        self.assertIn("committed round 33477412", finding.message)

    def test_a_snapshot_outside_the_run_is_availability(self):
        """A run that starts after the snapshot: a fragment, the open absent, and
        the snapshot named not in it."""
        files = w01_files()
        entries = json.loads(files["entries.json"])["entries"][4:]
        files["entries.json"] = json.dumps({"entriesFormatVersion": 1, "count": 1,
                                            "entries": entries}, separators=(",", ":")).encode()
        for name in [n for n in files if n.startswith(("entry-set-", "commitment-")) and n != "commitment-5.json"]:
            del files[name]
        report = run_files(files)
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [])
        self.assertTrue(any("is not in this run" in f.message for f in report.of_kind(Kind.AVAILABILITY)))
        self.assertIs(report.conformance["C13"].status, Status.NOT_EXERCISED)

    def test_a_snapshot_of_a_format_this_build_cannot_read_is_capability(self):
        files = w01_files()
        entries = json.loads(files["entries.json"])["entries"]
        entries[3]["formatVersion"] = 5
        files["entries.json"] = json.dumps({"entriesFormatVersion": 1, "count": 5,
                                            "entries": entries}, separators=(",", ":")).encode()
        report = run_files(files)
        self.assertTrue(any("does not implement" in f.message and "seq 4" in f.message
                            and "draw_void at seq 5" in f.message
                            for f in report.of_kind(Kind.CAPABILITY)))
        self.assertIs(report.conformance["C13"].status, Status.NOT_EXERCISED)

    def test_a_snapshot_document_in_a_later_version_is_capability_for_the_round(self):
        snapshot_document = dict(json.loads(w01_files()["commitment-4.json"]), documentVersion=2)
        files = w01_files()
        raw = scj(snapshot_document)
        files["commitment-4.json"] = raw
        entries = json.loads(files["entries.json"])["entries"]
        entries[3]["merkleRoot"] = hashlib.sha256(raw).hexdigest()
        entries[3]["entryHash"] = entry_hash(parse_entry(entries[3]))
        entries[4]["prevEntryHash"] = entries[3]["entryHash"]
        entries[4]["entryHash"] = entry_hash(parse_entry(entries[4]))
        files["entries.json"] = json.dumps({"entriesFormatVersion": 1, "count": 5,
                                            "entries": entries}, separators=(",", ":")).encode()
        report = run_files(files)
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [])
        self.assertTrue(any("its round was not compared" in f.message
                            for f in report.of_kind(Kind.CAPABILITY)))

    def test_nothing_is_asked_of_a_document_c11_did_not_bind(self):
        report = run_files(with_void(document=dict(HONEST_DOCUMENT, snapshotSeq=3, reason="A")))
        self.assertEqual(len(report.of_kind(Kind.INTEGRITY)), 1)
        self.assertNotIn("seq 3 is a", report.of_kind(Kind.INTEGRITY)[0].message)


class TestTheLifecyclePass(unittest.TestCase):
    """§6.4's fourth pass for a void: the chain alone."""

    def test_a_void_whose_open_is_not_in_the_run_is_availability(self):
        files = w01_files()
        entries = json.loads(files["entries.json"])["entries"][2:]
        verdict = verify_chain([parse_entry(e) for e in entries])
        categories = [(p.seq, p.category) for p in verdict.problems]
        self.assertIn((5, Category.DRAW_OPEN_ABSENT), categories)
        self.assertNotIn(Category.DRAW_LIFECYCLE, [c for _s, c in categories])

    def test_a_void_with_an_unreadable_element_before_it_is_not_run(self):
        """The snapshot at seq 4 at a format this build cannot read: whether the
        void follows a snapshot is not determined, and nothing is reported."""
        entries = w01_entries()
        entries[3]["formatVersion"] = 5
        verdict = chain_of(entries)
        self.assertEqual(integrity_problems(verdict), [])
        self.assertTrue(any("whether the void at seq 5 follows a snapshot" in n.message
                            for n in verdict.not_run))

    def test_a_void_after_a_gap_is_not_run(self):
        entries = w01_entries()
        del entries[3]
        verdict = chain_of(entries)
        # The gap is pass 2's to report, never also a lifecycle problem.
        self.assertNotIn(Category.DRAW_LIFECYCLE, [p.category for p in verdict.problems])
        self.assertTrue(any("not contiguous" in n.message for n in verdict.not_run))

    def test_the_void_rule_runs_beside_the_close_rule(self):
        """A snapshot before its close AND a void before its snapshot: two
        defects, two problems, each at its own entry."""
        e = w01_entries()
        close, snapshot, void = e[2], e[3], e[4]
        run = [e[0], e[1], dict(void, seq=3), dict(snapshot, seq=4), dict(close, seq=5)]
        verdict = verify_chain([parse_entry(x) for x in run])
        lifecycle = [(p.seq, p.message.split(".")[0]) for p in verdict.problems
                     if p.category is Category.DRAW_LIFECYCLE]
        self.assertEqual([seq for seq, _m in lifecycle], [4, 3])


class TestTheHttpsRoute(unittest.TestCase):
    """§9.6 serves a void's document; the publisher's route does not yet,
    and a 404 for it is availability, never integrity. No leaf set
    and no entry set is asked for a void."""

    def setUp(self):
        self.files = w01_files()
        self.requested: List[str] = []
        self.serve_void = True
        original = fetch.http_get
        fetch.http_get = self.fake_get
        self.addCleanup(setattr, fetch, "http_get", original)

    def fake_get(self, url, timeout=30.0, max_bytes=0):
        path = url.split("https://example.test", 1)[1]
        self.requested.append(path)
        if path == "/api/transparency/entries":
            return self.files["entries.json"], {}
        found = re.match(r"^/api/transparency/commitments/(\d+)$", path)
        if found and (found.group(1) != "5" or self.serve_void):
            raw = self.files["commitment-%s.json" % found.group(1)]
            return raw, {"etag": '"%s"' % hashlib.sha256(raw).hexdigest()}
        raise fetch.classify_status(404, url)

    def test_the_void_s_document_is_fetched_and_bound(self):
        report = verify_artifacts(load_from_https("https://example.test"))
        self.assertEqual([p for p in self.requested if "commitments" in p],
                         ["/api/transparency/commitments/%d" % s for s in (2, 3, 4, 5)])
        self.assertEqual([p for p in self.requested if "leaf-sets" in p],
                         ["/api/transparency/leaf-sets/1"])
        # 1.14: a close's set is sealed (§6.2h, §9.7), so only the snapshot's is asked.
        self.assertEqual(sorted({p.split("?")[0] for p in self.requested if "entry-sets" in p}),
                         ["/api/transparency/entry-sets/4"])
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [])
        self.assertIs(report.conformance["C11"].status, Status.CHECKED)
        self.assertIs(report.conformance["C13"].status, Status.CHECKED)

    def test_today_s_404_for_a_void_s_document_is_availability(self):
        self.serve_void = False
        report = verify_artifacts(load_from_https("https://example.test"))
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [])
        self.assertEqual(report.of_kind(Kind.CAPABILITY), [])
        self.assertTrue(any("entry 5 is a draw_void" in f.message
                            for f in report.of_kind(Kind.AVAILABILITY)))
        self.assertIs(report.conformance["C13"].status, Status.NOT_EXERCISED)
        self.assertIs(report.verdict(), Verdict.INCOMPLETE)

    def test_the_selectors_read_the_void_as_a_document_type_with_no_set(self):
        parsed = json.loads(self.files["entries.json"])
        self.assertEqual(fetch.commitment_seqs(parsed), [2, 3, 4, 5])
        self.assertEqual(fetch.entry_set_seqs(parsed), [4])  # 1.14: the close's is sealed
        self.assertEqual(fetch.leafless_seqs(parsed), {2, 3, 4, 5})


class TestAfterByte6TheOpenFormatIsStillOpen(unittest.TestCase):
    """§6.2c: a name no revision has registered is still an unsupported type at
    format 4 — capability, never integrity — and is hashed under no byte."""

    def test_names_after_draw_void(self):
        for name in ("draw_result", "draw_void_v2", "void", "draw_voids"):
            with self.subTest(name=name):
                fields = dict(w01_entries()[4], entryType=name)
                verdict = chain_of(w01_entries()[:4] + [fields])
                self.assertEqual(verdict.classes[4], UNSUPPORTED_TYPE)
                self.assertEqual(integrity_problems(verdict), [])
                self.assertEqual([p.category for p in verdict.problems], [Category.CAPABILITY])
                self.assertEqual(verdict.hashes_reproduced, 4)

    def test_draw_void_at_a_closed_format_is_malformed(self):
        for version in (1, 2, 3):
            with self.subTest(version=version):
                fields = dict(w01_entries()[4], formatVersion=version)
                fields.pop("drawOpenSeq")
                if version == 1:
                    fields.pop("tierStats")
                verdict = chain_of(w01_entries()[:4] + [fields])
                self.assertEqual(verdict.classes[4], MALFORMED)
                self.assertEqual([p.category for p in verdict.problems], [Category.MALFORMED])


class TestTheSpecSaysWhatTheBuildDoes(unittest.TestCase):
    def test_section_6_2c_and_6_3_record_byte_6(self):
        text = _spec()
        self.assertIn("| `draw_void` | 6 | 4 |", text)
        self.assertIn("`draw_void → 6`", text)
        self.assertIn("//   6 draw_void", text)

    def test_section_12_lists_c13(self):
        self.assertIn("| **C13** |", section("## 12. Conformance", "## 13. Test vectors"))

    def test_the_header_names_the_version_and_the_type(self):
        # 1.13, 1.14, 1.15, 1.16, 1.17, 1.18, 1.19, 1.20 and 1.21 moved the version; the type
        # 1.12 added is still named in it.
        head = _spec()[:600]
        self.assertIn("**Version:** 1.32.", head)
        self.assertIn("`draw_void`", head)


if __name__ == "__main__":
    unittest.main()
