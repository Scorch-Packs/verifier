# -*- coding: utf-8 -*-
"""SPEC 1.20 §6.2o and C15 — ``draw_reschedule``, byte 7, and its references.

The first half points the verifier at every directory of ``fixtures/spec-1.20/``
and holds what it says to ``MANIFEST.json``'s ``expect`` block, as the 1.12 suite
does: every expected value is read from the manifest when the test runs, and
nothing in ``verifier/`` knows a vector's name. A key the manifest omits is NOT
SPECIFIED by that vector. The manifest's values were built from the prose alone,
and its expectations written from the prose; the publisher's code was run over
them only afterwards, and what it said (``publisherWitness``) is not asserted
here — nor is ``baseline``, SPEC 1.19's verifier's answer, beyond that it never
read a reschedule as a pass.

The second half is targeted negative mutations, one rule at a
time, from the prose: every member of Q01's preimage changed stops its hash
reproducing; a broken reference is refused; an unsupported type is never hashed
as a supported one, under byte 7 or any; and the historical format-4 vectors
still say what they said.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import shutil
import struct
import sys
import tempfile
import unittest
from typing import Any, Dict, Optional

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from verifier import commitment_document as commitments  # noqa: E402
from verifier import entry_set_pages as pages  # noqa: E402
from verifier import reschedule_references as reschedules  # noqa: E402
from verifier import void_references as voids  # noqa: E402
from verifier.__main__ import _bound_round, verify_artifacts  # noqa: E402
from verifier.chain import (  # noqa: E402
    DRAW_RESCHEDULE,
    ENTRY_TYPE_CODES,
    ENTRY_TYPES_BY_FORMAT,
    MALFORMED,
    SUPPORTED,
    UNSUPPORTED_FORMAT,
    UNSUPPORTED_TYPE,
    Category,
    classify_entry,
    entry_hash,
    parse_entries,
    parse_entry,
    registered_entry_types,
    verify_chain,
)
from verifier.fetch import load_from_directory  # noqa: E402
from verifier.report import CONFORMANCE_ITEMS, Kind, Verdict  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS = os.path.join(ROOT, "fixtures", "spec-1.20")
SPEC = os.path.join(ROOT, "SPEC.md")

with open(os.path.join(VECTORS, "MANIFEST.json"), "rb") as _handle:
    MANIFEST = json.loads(_handle.read().decode("utf-8"))

CLASSES = {"SUPPORTED": SUPPORTED, "MALFORMED": MALFORMED, "UNSUPPORTED_TYPE": UNSUPPORTED_TYPE,
           "UNSUPPORTED_FORMAT": UNSUPPORTED_FORMAT}
C11 = {"BOUND": commitments.BOUND, "FAILED": commitments.FAILED,
       "INCOMPLETE": commitments.INCOMPLETE, "UNAVAILABLE": commitments.UNAVAILABLE}
C12 = {"RECOMPUTED": pages.RECOMPUTED, "FAILED": pages.FAILED,
       "INCOMPLETE": pages.INCOMPLETE, "UNAVAILABLE": pages.UNAVAILABLE}
C13 = {"HELD": voids.HELD, "FAILED": voids.FAILED,
       "INCOMPLETE": voids.INCOMPLETE, "UNAVAILABLE": voids.UNAVAILABLE}
C15 = {"HELD": reschedules.HELD, "FAILED": reschedules.FAILED,
       "INCOMPLETE": reschedules.INCOMPLETE, "UNAVAILABLE": reschedules.UNAVAILABLE}

#: The step that decided a commitment, as a pattern of the one finding that
#: carried it — so a binding that reached the right outcome by the wrong step fails.
COMMITMENT_FAILED_AT = {
    "notObtained": r"was not available to this run",
    "digest": r"These are not the committed bytes",
    "envelope": r"\.(commitment|documentVersion) must be",
    "version": r"declares draw_reschedule documentVersion 2",
    "structure": r"must be an integer|is outside 1 <= n|must be exactly|SCJ|member",
    "meaning": r"step 6",
    "refusedEntry": r"refused as malformed; nothing was compared",
    "unsupportedEntry": r"does not implement\. What that entry's 32-byte slot means",
}
SET_FAILED_AT = {
    "stray": r"that type commits no entry set",
    "noDocument": r"the entry's committed document was not \(C11\)",
}
RESCHEDULE_FAILED_AT = {
    "documentUnavailable": r"its commitment document was not obtained \(C11\)",
    "documentNotBound": r"whose committed document did not bind \(C11\)",
    "documentVersion": r"in a documentVersion this build does not read",
    "clock": r"by the publisher's own clock, and the round it names",
    "notASnapshot": r"a reschedule names the snapshot whose round it replaces, and nothing else",
    "anotherOpen": r"a reschedule names its own promotion's snapshot",
    "openRefused": r"§6\.4's fourth pass refused the reschedule's drawOpenSeq",
    "snapshotDocumentUnavailable": r"has no commitment document this run obtained",
    "emptySnapshot": r"froze no entry",
    "supersededRound": r"supersedes the round in force and no other",
    "predecessorUnreadable": r"its predecessor cannot be known",
}
CHAIN_CATEGORIES = {"hash": Category.HASH, "link": Category.LINK,
                    "malformed": Category.MALFORMED, "draw-lifecycle": Category.DRAW_LIFECYCLE}


def _spec() -> str:
    with open(SPEC, "rb") as handle:
        return handle.read().decode("utf-8")


def section(heading: str, end: Optional[str] = None) -> str:
    text = _spec().split(heading, 1)[1]
    return text.split(end, 1)[0] if end else text


def section_13_25() -> str:
    return section("### 13.25 The reschedule (1.20)")


def section_6_2o() -> str:
    # To "### 6.3 " until SPEC 1.23 put sections 6.2p to 6.2u between them.
    return section("### 6.2o ", "### 6.2p ")


def integrity_problems(verdict):
    return [p for p in verdict.problems if p.category not in (Category.CAPABILITY, Category.LIMIT)]


class Run:
    def __init__(self, vector):
        self.vector = vector
        self.artifacts = load_from_directory(os.path.join(VECTORS, vector["dir"]))
        self.report = verify_artifacts(self.artifacts)
        self.entries, _r, _n = parse_entries(self.artifacts.entries.parsed, self.artifacts.entries.origin)
        self.chain = verify_chain(self.entries)
        self.documents = {d.seq: d for d in self.artifacts.commitments}

    @property
    def expect(self):
        return self.vector["expect"]

    def bound(self) -> Dict[int, Any]:
        out = {}
        for entry, kind in zip(self.entries, self.chain.classes):
            if kind == SUPPORTED and entry.entry_type in commitments.COMMITMENT_DOCUMENT_TYPES:
                document = self.documents.get(entry.seq)
                out[entry.seq] = commitments.verify_commitment_document(
                    entry, None if document is None else document.raw, "x")
        return out

    def reschedules(self):
        bound = self.bound()
        out = {}
        for entry, kind in zip(self.entries, self.chain.classes):
            if kind == SUPPORTED and entry.entry_type == DRAW_RESCHEDULE:
                out[entry.seq] = reschedules.verify_reschedule_references(
                    entry, bound.get(entry.seq), self.entries, self.chain.classes, bound, "x")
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


def q01_entries():
    with open(os.path.join(VECTORS, vector("Q01")["dir"], "entries.json"), "rb") as handle:
        return json.loads(handle.read())["entries"]


# ---------------------------------------------------------------------------
# The vectors are the ones §13.25 prints, and their bytes are the prose's
# ---------------------------------------------------------------------------


class TestTheVectorsAreTheOnesSection13_25Prints(unittest.TestCase):
    def test_the_manifest_holds_every_row_of_section_13_25_in_order(self):
        rows = re.findall(r"^\| \*\*(Q\d\d[a-z]?)\*\* \|", section_13_25(), re.M)
        self.assertEqual(len(rows), 44, "§13.25's table was not found whole")
        self.assertEqual([v["id"] for v in MANIFEST["vectors"]], rows)

    def test_every_row_s_verdict_is_the_manifest_s(self):
        for v in MANIFEST["vectors"]:
            with self.subTest(vector=v["id"]):
                (row,) = [line for line in section_13_25().splitlines()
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

    def test_the_reschedule_preimage_rebuilt_by_hand_from_its_segments(self):
        """§6.3 with nothing but struct and hashlib, every segment rebuilt from the
        published fields, with byte 7 — an independent reconstruction, not a
        copied hash."""
        (h,) = MANIFEST["hashVectors"]
        f = h["fields"]
        rebuilt = (
            b"scorch:entry:v1"
            + bytes.fromhex(f["prevEntryHash"])
            + bytes.fromhex(f["merkleRoot"])
            + struct.pack(">QQQ", f["seq"], f["publishedAt"], f["leafCount"])
            + struct.pack(">I", f["formatVersion"])
            + struct.pack(">B", 7)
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
        # The document's digest is the slot, rebuilt from its three integers.
        document = json.dumps({"commitment": "draw_reschedule", "documentVersion": 1,
                               "drandRound": MANIFEST["round"]["first"], "snapshotSeq": 4,
                               "supersededRound": MANIFEST["round"]["snapshot"]},
                              separators=(",", ":"), sort_keys=True).encode()
        self.assertEqual(hashlib.sha256(document).hexdigest(), f["merkleRoot"])
        text = section_13_25()
        for _label, value in h["segments"]:
            self.assertIn(value, text)
        self.assertIn("entryHash -> %s" % h["sha256"], text)

    def test_the_documents_section_13_25_prints(self):
        text = section_13_25()
        for name in ("firstReschedule", "secondReschedule"):
            listed = MANIFEST["documents"][name]
            raw = listed["text"].encode("utf-8")
            self.assertIn(listed["text"], text)
            self.assertIn(listed["sha256"], text)
            self.assertIn("%d bytes" % listed["length"], text)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), listed["sha256"])
            self.assertEqual(json.dumps(json.loads(raw), separators=(",", ":"), sort_keys=True).encode(), raw)

    def test_the_rounds_are_quicknet_s_schedule_and_chain(self):
        r = MANIFEST["round"]
        for key in ("snapshot", "first", "second", "third"):
            self.assertEqual(r[key + "ScheduledAtMs"], 1000 * (1692803367 + 3 * (r[key] - 1)))
            self.assertIn("%d" % r[key], section_13_25())
        self.assertLess(r["snapshot"], r["first"])
        self.assertLess(r["first"], r["second"])
        self.assertLess(r["second"], r["third"])


# ---------------------------------------------------------------------------
# Every entry, chain problem, commitment, set, void and reschedule; every report
# ---------------------------------------------------------------------------


#: SPEC 1.23 defines entry format 6 and registers every earlier type there
#: (§6.2c), so Q17c's reschedule relabelled formatVersion 6 is an unsupported TYPE
#: — registered at an open format and implemented there by nothing — where
#: §13.25 and this manifest, written when format 6 was undefined, say an
#: unsupported FORMAT. Capability either way, and the verdict, INCOMPLETE, does
#: not move. §13.25's row still reads "a format this document does not define";
#: that sentence is stale at 1.23 and is returned to the document's authors,
#: not edited here.
SINCE_1_23 = {("Q17c", 5): UNSUPPORTED_TYPE}


class TestEveryVectorIsWhatTheManifestSays(unittest.TestCase):
    def test_every_entry_s_class_and_hash(self):
        for result in runs():
            self.assertEqual(len(result.entries), len(result.expect["entries"]))
            for index, want in enumerate(result.expect["entries"]):
                with self.subTest(vector=result.vector["id"], seq=want["seq"]):
                    entry = result.entries[index]
                    self.assertEqual(entry.seq, want["seq"])
                    self.assertEqual(
                        result.chain.classes[index],
                        SINCE_1_23.get((result.vector["id"], want["seq"]), CLASSES[want["cls"]]),
                    )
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
                want = [(p["seq"], CHAIN_CATEGORIES[p["category"]]) for p in result.expect["chainProblems"]]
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
                            want["seq"], by_seq.get(want["seq"]), document.origin)
                    self.assertEqual(got.outcome, C11[want["outcome"]])
                    seen.add(want["outcome"])
                    if want["outcome"] == "BOUND":
                        for member, attribute in (("drandRound", "drand_round"),
                                                  ("snapshotSeq", "snapshot_seq"),
                                                  ("supersededRound", "superseded_round")):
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
            with self.subTest(vector=result.vector["id"]):
                findings = result.report.findings
                for want in result.expect["entrySets"]:
                    if want["outcome"] == "RECOMPUTED":
                        self.assertTrue(any(
                            "entry set for seq %d" % want["seq"] in line and "recomputed sha256:" in line
                            for line in result.report.lines), want)
                    else:
                        self.assertTrue(any(re.search(SET_FAILED_AT[want["failedAt"]], f.message)
                                            for f in findings), want)

    def test_every_reschedule_s_C15_outcome_and_the_step_that_decided_it(self):
        seen = set()
        for result in runs():
            got = result.reschedules()
            with self.subTest(vector=result.vector["id"]):
                self.assertEqual(sorted(got), [w["seq"] for w in result.expect["reschedules"]])
            for want in result.expect["reschedules"]:
                with self.subTest(vector=result.vector["id"], seq=want["seq"]):
                    outcome = got[want["seq"]]
                    self.assertEqual(outcome.outcome, C15[want["outcome"]])
                    seen.add(want["outcome"])
                    if want["outcome"] == "HELD":
                        self.assertEqual(outcome.held, ["clock", "snapshot", "nonEmpty", "superseded"])
                        self.assertEqual(outcome.round_in_force, want["drandRound"])
                        continue
                    message = " ".join(f.message for f in outcome.findings)
                    self.assertRegex(message, RESCHEDULE_FAILED_AT[want["failedAt"]])
        self.assertEqual(seen, set(C15))

    def test_every_void_s_C13_outcome(self):
        for result in runs():
            for want in result.expect["voids"]:
                with self.subTest(vector=result.vector["id"], seq=want["seq"]):
                    bound = result.bound()
                    (void,) = [e for e in result.entries if e.seq == want["seq"]]
                    got = voids.verify_void_references(
                        void, bound.get(void.seq), result.entries, result.chain.classes, bound, "x")
                    self.assertEqual(got.outcome, C13[want["outcome"]])

    def test_every_report_s_verdict_classes_and_one_defect_one_finding(self):
        for result in runs():
            with self.subTest(vector=result.vector["id"]):
                report = result.report
                self.assertEqual(report.verdict(), Verdict(result.expect["referenceVerdict"]))
                self.assertEqual(bool(report.of_kind(Kind.INTEGRITY)), result.expect["integrity"])
                self.assertEqual(bool(report.of_kind(Kind.CAPABILITY)), result.expect["capability"])
                self.assertEqual(bool(report.of_kind(Kind.AVAILABILITY)), result.expect["availability"])
                if result.expect["integrity"]:
                    self.assertEqual(len(report.of_kind(Kind.INTEGRITY)), 1,
                                     [f.message[:120] for f in report.of_kind(Kind.INTEGRITY)])

    def test_C15_is_marked_by_its_outcomes(self):
        for result in runs():
            with self.subTest(vector=result.vector["id"]):
                status = result.report.conformance["C15"].status.value
                outcomes = {w["outcome"] for w in result.expect["reschedules"]}
                if "FAILED" in outcomes:
                    self.assertEqual(status, "failed")
                elif "HELD" in outcomes:
                    self.assertEqual(status, "checked")
                else:
                    self.assertEqual(status, "not exercised")

    def test_the_round_in_force_is_reported_only_when_the_run_establishes_it(self):
        """§6.2o (VER38-R1 B1): a VERIFIED run whose every reschedule held, and no other.
        Q04, Q21, Q22 and Q26 each hold C15 at every reschedule, and still say nothing."""
        for vid, want in (("Q01", MANIFEST["round"]["first"]), ("Q02", MANIFEST["round"]["second"]),
                          ("Q29", MANIFEST["round"]["third"])):
            report = (_RUNS.get(vid) or Run(vector(vid))).report
            self.assertEqual(report.verdict(), Verdict.VERIFIED)
            text = "\n".join(report.lines)
            self.assertIn("its round in force is drand Quicknet round %d" % want, text)
            self.assertEqual(text.count("its round in force is drand Quicknet round"), 1)
        for vid, verdict in (("Q04", Verdict.FAILED), ("Q07", Verdict.FAILED),
                             ("Q21", Verdict.FAILED), ("Q22", Verdict.FAILED),
                             ("Q25", Verdict.INCOMPLETE), ("Q26", Verdict.FAILED)):
            with self.subTest(vector=vid):
                report = (_RUNS.get(vid) or Run(vector(vid))).report
                self.assertEqual(report.verdict(), verdict)
                text = "\n".join(report.lines)
                self.assertNotIn("its round in force is drand", text)
                self.assertIn("the run's verdict is %s, so the run does not establish which "
                              "round is in force: its round in force is NOT reported" % verdict.value,
                              text)

    def test_1_19_never_read_a_reschedule_as_a_pass(self):
        """``baseline`` — SPEC 1.19's verifier, unchanged: byte 7 was unregistered at
        the open format 4, so it is never VERIFIED where a reschedule stands."""
        baseline = MANIFEST["baseline"]["verdicts"]
        self.assertEqual(sorted(baseline), sorted(v["id"] for v in MANIFEST["vectors"]))
        for vid, said in baseline.items():
            with self.subTest(vector=vid):
                self.assertNotEqual(said["verdict"], "VERIFIED")
        self.assertEqual(baseline["Q01"], {"verdict": "INCOMPLETE", "unsupportedEntries": 1})


# ---------------------------------------------------------------------------
# Targeted negative mutations, from the prose
# ---------------------------------------------------------------------------


class TestAChangedEntryByteInvalidatesTheDigest(unittest.TestCase):
    MUTATIONS = {
        "merkleRoot": lambda e: e.update(merkleRoot=("0" if e["merkleRoot"][0] != "0" else "1") + e["merkleRoot"][1:]),
        "seq": lambda e: e.update(seq=e["seq"] + 1),
        "publishedAt": lambda e: e.update(publishedAt=e["publishedAt"] + 1),
        "salt": lambda e: e.update(salt=e["salt"][:-2] + ("00" if e["salt"][-2:] != "00" else "01")),
        "prevEntryHash": lambda e: e.update(prevEntryHash="00" * 32),
        "drawOpenSeq": lambda e: e.update(drawOpenSeq=3),
        # Relabelled as the type with the neighbouring byte: still supported, and
        # §6.3 hashes byte 6 — another hash.
        "entryType": lambda e: e.update(entryType="draw_void"),
    }

    def test_every_member_of_the_preimage_is_in_the_hash(self):
        honest = q01_entries()[4]
        self.assertEqual(entry_hash(parse_entry(honest)), honest["entryHash"])
        for member, mutate in self.MUTATIONS.items():
            with self.subTest(member=member):
                changed = copy.deepcopy(honest)
                mutate(changed)
                entry = parse_entry(changed)
                self.assertTrue(classify_entry(entry).supported)
                self.assertNotEqual(entry_hash(entry), honest["entryHash"])

    def test_one_changed_document_byte_is_a_digest_failure_and_nothing_is_read(self):
        entry = parse_entry(q01_entries()[4])
        raw = MANIFEST["documents"]["firstReschedule"]["text"].encode()
        for index in range(len(raw)):
            changed = bytearray(raw)
            changed[index] ^= 0x01
            result = commitments.verify_commitment_document(entry, bytes(changed), "x")
            self.assertEqual(result.outcome, commitments.FAILED)
            self.assertIn("These are not the committed bytes", result.findings[0].message)


class TestABrokenRescheduleReferenceIsRejected(unittest.TestCase):
    def test_the_vectors_that_break_one_reference_fail_C15(self):
        for vid, step in (("Q06", "supersededRound"), ("Q07", "supersededRound"), ("Q08", "supersededRound"),
                          ("Q09", "notASnapshot"), ("Q10", "anotherOpen"), ("Q11", "clock"),
                          ("Q23", "emptySnapshot")):
            with self.subTest(vector=vid):
                self.assertIn({"outcome": "FAILED", "failedAt": step},
                              [{k: w[k] for k in ("outcome", "failedAt") if k in w}
                               for w in vector(vid)["expect"]["reschedules"]])
                self.assertEqual(vector(vid)["expect"]["referenceVerdict"], "FAILED")

    def test_the_lifecycle_pass_needs_no_document(self):
        for vid in ("Q19", "Q20", "Q21", "Q22"):
            with self.subTest(vector=vid):
                chain = verify_chain(Run(vector(vid)).entries)
                self.assertEqual([p.category for p in integrity_problems(chain)], [Category.DRAW_LIFECYCLE])

    def test_any_number_of_reschedules_is_never_a_problem(self):
        chain = verify_chain(Run(vector("Q29")).entries)
        self.assertTrue(chain.ok)
        self.assertNotIn("a second draw_reschedule", " ".join(p.render() for p in chain.problems))

    def test_step_6_refuses_a_round_that_does_not_move_forward(self):
        entry = parse_entry(q01_entries()[4])
        for new, old in ((33477412, 33477412), (33477411, 33477412)):
            raw = json.dumps({"commitment": "draw_reschedule", "documentVersion": 1, "drandRound": new,
                              "snapshotSeq": 4, "supersededRound": old},
                             separators=(",", ":"), sort_keys=True).encode()
            forged = copy.deepcopy(q01_entries()[4])
            forged["merkleRoot"] = hashlib.sha256(raw).hexdigest()
            result = commitments.verify_commitment_document(parse_entry(forged), raw, "x")
            self.assertEqual(result.outcome, commitments.FAILED)
            self.assertIn("strictly LATER round", result.findings[0].message)
        self.assertTrue(entry)


class TestAnUnsupportedTypeIsNeverHashedAsASupportedOne(unittest.TestCase):
    def test_byte_7_is_draw_reschedule_and_no_other_byte_moved(self):
        self.assertEqual(ENTRY_TYPE_CODES[DRAW_RESCHEDULE], 7)
        self.assertEqual(ENTRY_TYPE_CODES, {"daily_root": 0, "correction": 1, "draw_open": 2,
                                            "draw_digital_close": 3, "draw_snapshot": 4,
                                            "card_issuance": 5, "draw_void": 6, "draw_reschedule": 7,
                                            # SPEC 1.23 appended two and 1.32 one; no byte moved.
                                            "supply_roster": 8, "card_supersession": 9,
                                            "pack_commitments": 10})
        self.assertIn(DRAW_RESCHEDULE, ENTRY_TYPES_BY_FORMAT[4])
        self.assertNotIn(DRAW_RESCHEDULE, ENTRY_TYPES_BY_FORMAT[5])
        self.assertIn(DRAW_RESCHEDULE, registered_entry_types(5))
        for version in (1, 2, 3):
            self.assertNotIn(DRAW_RESCHEDULE, registered_entry_types(version))

    def test_an_unregistered_name_and_the_type_at_format_5_are_capability_and_unhashed(self):
        for change, cls in (({"entryType": "draw_reroll"}, UNSUPPORTED_TYPE),
                            ({"entryType": "draw_rescheduled"}, UNSUPPORTED_TYPE),
                            ({"formatVersion": 5}, UNSUPPORTED_TYPE),
                            # An unsupported FORMAT until SPEC 1.23 defined 6,
                            # which registers draw_reschedule and does not
                            # implement it there (§6.2c): an unsupported TYPE.
                            ({"formatVersion": 6}, UNSUPPORTED_TYPE),
                            ({"formatVersion": 7}, UNSUPPORTED_FORMAT),
                            ({"formatVersion": 3}, MALFORMED)):
            with self.subTest(change=change):
                element = dict(q01_entries()[4], **change)
                entries, _r, _n = parse_entries(
                    {"entriesFormatVersion": 1, "count": 5, "entries": q01_entries()[:4] + [element]}, "x")
                verdict = verify_chain(entries)
                self.assertEqual(verdict.classes[4], cls)
                self.assertEqual(verdict.hashes_reproduced, 4)
                with self.assertRaises(Exception):
                    entry_hash(entries[4])

    def test_the_spec_names_byte_7_and_keeps_the_next_byte_unregistered(self):
        spec = _spec()
        self.assertIn("| `draw_reschedule` | 7 | 4 |", spec)
        self.assertIn("6 draw_void, 7 draw_reschedule", spec)
        self.assertIn("byte 8 or any\nother (§6.3)", spec)


def derived(vector_id: str, edit, drop=()) -> Run:
    """A shipped vector with its entries changed by ``edit`` and the files ``drop``
    names withheld: counterexamples a review found, built from §13.25's
    own vectors rather than beside them."""
    with tempfile.TemporaryDirectory() as scratch:
        target = os.path.join(scratch, vector_id.lower() + "-derived")
        shutil.copytree(os.path.join(VECTORS, vector(vector_id)["dir"]), target)
        for name in drop:
            os.remove(os.path.join(target, name))
        path = os.path.join(target, "entries.json")
        with open(path, "rb") as handle:
            document = json.loads(handle.read())
        document["entries"] = edit(copy.deepcopy(document["entries"]))
        document["count"] = len(document["entries"])
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(document, handle)
        return Run({"id": vector_id + "-derived", "dir": target})


def rehashed(element):
    """An element whose stored entryHash is its own §6.3 hash, recomputed here."""
    (entry,), _r, _n = parse_entries({"entriesFormatVersion": 1, "count": 1, "entries": [element]}, "x")
    element["entryHash"] = entry_hash(entry)
    return element


def daily_root_after(entries, seq):
    """Q01's daily root again, at ``seq``, after the last element: self-consistent,
    linked, later, and with a salt of its own."""
    last = entries[-1]
    return rehashed(dict(copy.deepcopy(entries[0]), seq=seq, prevEntryHash=last["entryHash"],
                         publishedAt=last["publishedAt"] + 1000, salt="cd" * 16))


class TestTheRoundInForceIsReportedOnlyWhenTheRunEstablishesIt(unittest.TestCase):
    """§6.2o (VER38-R1 B1): the run's verdict, never the readable part of it, decides
    whether a round in force is reported. In every case below C15 held at every
    reschedule the run could check, which is what the report used to rest on."""

    def assertNotReported(self, run, verdict):
        report = run.report
        self.assertEqual(report.verdict(), verdict)
        self.assertEqual({o.outcome for o in run.reschedules().values()} - {reschedules.HELD}, set())
        text = "\n".join(report.lines)
        self.assertNotIn("its round in force is drand", text)
        self.assertIn("the run's verdict is %s" % verdict.value, text)
        self.assertIn("its round in force is NOT reported", text)

    def test_the_positive_control_a_derived_run_can_still_be_verified(self):
        run = derived("Q01", lambda es: es + [daily_root_after(es, 6)])
        self.assertEqual(run.report.verdict(), Verdict.VERIFIED)
        self.assertIn("its round in force is drand Quicknet round %d, named by the "
                      "draw_reschedule at seq 5" % MANIFEST["round"]["first"],
                      "\n".join(run.report.lines))

    def test_Q25_s_first_six_entries_an_unreadable_element_after_the_last_reschedule(self):
        self.assertNotReported(derived("Q25", lambda es: es[:6], drop=("commitment-7.json",)),
                               Verdict.INCOMPLETE)

    def test_a_reschedule_of_the_open_at_format_5_after_the_last_one_read(self):
        def edit(es):
            return es + [dict(copy.deepcopy(es[4]), seq=6, formatVersion=5,
                              prevEntryHash=es[4]["entryHash"], entryHash="ab" * 32)]
        self.assertNotReported(derived("Q01", edit), Verdict.INCOMPLETE)

    def test_a_malformed_reschedule_of_the_open_after_the_last_one_read(self):
        def edit(es):
            return es + [dict(copy.deepcopy(es[4]), seq=6, leafCount=1,
                              prevEntryHash=es[4]["entryHash"])]
        self.assertNotReported(derived("Q01", edit), Verdict.FAILED)

    def test_a_sequence_gap_after_the_last_reschedule(self):
        run = derived("Q01", lambda es: es + [daily_root_after(es, 7)])
        (gap,) = integrity_problems(run.chain)
        self.assertIn("sequence gap: 7 follows 5", gap.render())
        self.assertNotReported(run, Verdict.FAILED)

    def test_between_two_reschedules_a_malformed_element_or_a_gap_leaves_the_predecessor_unknown(self):
        """VER38-R1 N1's two surviving mutations of step 4: Q29 with its seq 6 refused,
        or withheld. Seq 7's predecessor cannot be known, so it is incomplete, never
        compared with seq 5's round, and nothing is reported."""
        for name, edit, drop in (
            ("malformed", lambda es: es[:5] + [dict(es[5], leafCount=1)] + es[6:], ()),
            ("gap", lambda es: es[:5] + es[6:], ("commitment-6.json",)),
        ):
            with self.subTest(between=name):
                run = derived("Q29", edit, drop)
                got = run.reschedules()
                self.assertEqual(sorted(got), [5, 7])
                self.assertEqual(got[5].outcome, reschedules.HELD)
                self.assertEqual(got[7].outcome, reschedules.INCOMPLETE)
                self.assertRegex(" ".join(f.message for f in got[7].findings),
                                 RESCHEDULE_FAILED_AT["predecessorUnreadable"])
                self.assertEqual(run.report.verdict(), Verdict.FAILED)
                self.assertIn("its round in force is NOT reported", "\n".join(run.report.lines))


class TestHistoricalFormat4EntriesRemainValid(unittest.TestCase):
    def test_the_earlier_draw_vectors_say_what_they_said(self):
        for directory, verdict in (
            (os.path.join(ROOT, "fixtures", "spec-1.11", "s01-honest-sets-recomputed"), Verdict.VERIFIED),
            (os.path.join(ROOT, "fixtures", "spec-1.12", "w01-honest-void"), Verdict.VERIFIED),
            (os.path.join(ROOT, "fixtures", "spec-1.12", "w25-unregistered-future-type"), Verdict.INCOMPLETE),
            (os.path.join(ROOT, "fixtures", "spec-1.12", "w13-a-second-void"), Verdict.FAILED),
        ):
            with self.subTest(directory=os.path.basename(directory)):
                report = verify_artifacts(load_from_directory(directory))
                self.assertEqual(report.verdict(), verdict)
                self.assertEqual(report.conformance["C15"].status.value, "not exercised")
                self.assertNotIn("round in force", "\n".join(report.lines))

    def test_every_earlier_manifest_carries_no_byte_7(self):
        fixtures = os.path.join(ROOT, "fixtures")
        for name in sorted(os.listdir(fixtures)):
            # spec-1.24 is not earlier: its rankings are computed on the round a
            # reschedule names (SPEC 1.24 section 6.2v), so its runs carry byte 7.
            if name in ("spec-1.20", "spec-1.24"):
                continue
            for folder, _dirs, files in os.walk(os.path.join(fixtures, name)):
                for file_name in files:
                    with open(os.path.join(folder, file_name), "rb") as handle:
                        self.assertNotIn(b"draw_reschedule", handle.read(), os.path.join(folder, file_name))


class TestTheProse(unittest.TestCase):
    def test_the_document_table_is_the_reader_s(self):
        rows = re.findall(r"^\| `(\w+)` \| (?:string|integer)", section_6_2o(), re.M)
        self.assertEqual(tuple(rows), commitments.DRAW_RESCHEDULE_MEMBERS)

    def test_C15_is_a_conformance_item_and_section_12_names_fifteen(self):
        self.assertIn("C15", CONFORMANCE_ITEMS)
        twelve = section("## 12. Conformance", "## 13. ")
        self.assertIn("| **C15** |", twelve)
        self.assertIn("seventeen MUSTs", twelve)   # fifteen until SPEC 1.23 added C16 and C17

    def test_the_spec_says_what_it_cannot_show(self):
        text = " ".join(section_6_2o().split())
        self.assertIn("That the round superseded truly had no qualifying attestation by its deadline** — "
                      "**not established, by anything here.", text)
        self.assertIn("That the decision to supersede it was made without knowing its outcome** — "
                      "**not established.", text)
        self.assertIn("there is no cap, cancellation or terminal state", text)

    def test_a_reschedule_s_anchor_is_measured_against_the_round_it_names(self):
        bound = Run(vector("Q01")).bound()
        self.assertEqual(_bound_round(bound[5]), MANIFEST["round"]["first"])
        self.assertIn("for a reschedule, *r* below is its `drandRound`", _spec())

    def test_the_table_of_versions_has_every_one_newest_first(self):
        rows = re.findall(r"^\| (1\.\d+) \| ", _spec().split("## 0. ", 1)[0], re.M)
        # There is no version 1.35.
        self.assertEqual(rows, ["1.37", "1.36"] + ["1.%d" % n for n in range(34, 0, -1)])


class TestSupportIsNotAvailability(unittest.TestCase):
    """The publisher's §9.6 route serves a reschedule's document since 2026-12-06, and no
    reschedule has been written on the live site. No sentence may say byte 7 is unserved as a
    standing fact, and none may say a document is available
    that the run did not obtain. Wording only: every verdict below is what it was."""

    #: Sentences that were corrected. Restoring any one of them fails a test here.
    STALE_SPEC = (
        "and its route does not serve it — §9.6",
        "> **Measured** (§12): the publisher's commitment route serves no `draw_reschedule` "
        "document",
        "Q02 without either reschedule's document — what the publisher's route serves today",
        "the publisher's §9.6 route does not serve a reschedule's document",
    )
    STALE_REPORT = ("the route serves four types", "answers 404 for byte 7")

    def ceiling(self) -> str:
        from verifier.report import NOT_SERVICEABLE_AGAINST_THE_LIVE_PUBLISHER as ceiling
        return ceiling

    def test_the_verdicts_did_not_move(self):
        """A full run VERIFIED with its round; withheld documents INCOMPLETE as
        availability; an altered entry or document FAILED as integrity."""
        q01 = (_RUNS.get("Q01") or Run(vector("Q01"))).report
        self.assertEqual(q01.verdict(), Verdict.VERIFIED)
        self.assertIn("its round in force is drand Quicknet round %d" % MANIFEST["round"]["first"],
                      "\n".join(q01.lines))
        q03 = (_RUNS.get("Q03") or Run(vector("Q03"))).report
        self.assertEqual(q03.verdict(), Verdict.INCOMPLETE)
        self.assertEqual(q03.of_kind(Kind.INTEGRITY), [])
        missing = [f.message for f in q03.of_kind(Kind.AVAILABILITY)]
        self.assertEqual(sum("was not available to this run" in m for m in missing), 2)
        self.assertEqual(q03.conformance["C15"].status.value, "not exercised")
        self.assertNotIn("its round in force is drand", "\n".join(q03.lines))
        for vid in ("Q04", "Q05"):
            with self.subTest(vector=vid):
                report = (_RUNS.get(vid) or Run(vector(vid))).report
                self.assertEqual(report.verdict(), Verdict.FAILED)
                self.assertTrue(report.of_kind(Kind.INTEGRITY))

    def test_no_report_says_byte_7_is_unserved_as_a_standing_fact(self):
        for run in runs():
            with self.subTest(vector=run.vector["id"]):
                text = run.report.render() + run.report.to_json_text()
                for stale in self.STALE_REPORT:
                    self.assertNotIn(stale, text)

    def test_the_ceiling_is_dated_and_claims_no_availability(self):
        text = " ".join(self.ceiling().split())
        self.assertIn("what the live site served when it was last measured, on 2027-01-02", text)
        self.assertIn("the log held no draw entry", text)
        self.assertIn("A route being open is support, not availability: this program reports a "
                      "document available only where this run obtained it", text)
        self.assertIn("Nothing here is a statement that a draw is publicly verifiable today", text)
        # What it said until the live site was measured, every part of it now untrue.
        for stale in ("shut on Production", "is not served", "no RFC 3161 authority",
                      "at entry format 3", "not decided"):
            with self.subTest(stale=stale):
                self.assertNotIn(stale, text)
        for claim in ("publicly available", "is live", "open on Production", "is published on"):
            with self.subTest(claim=claim):
                self.assertNotIn(claim, text)

    def test_the_spec_says_support_is_not_availability(self):
        spec = _spec()
        for stale in self.STALE_SPEC:
            with self.subTest(stale=stale):
                self.assertNotIn(stale, spec)
        nine_six = " ".join(re.sub(r"^> ?", "", section("### 9.6 ", "### 9.7 "), flags=re.M).split())
        self.assertIn("**That is support, not availability.**", nine_six)
        self.assertIn("a verifier MUST NOT infer from the publisher's code, or from a change having "
                      "merged, that a reschedule's document is available", nine_six)
        self.assertIn("**Version:** 1.37.", spec[:400])

    def test_C15_s_serviceable_cell_keeps_no_and_does_not_blame_the_route(self):
        """The §12 table's C15 cell answers "no" because no reschedule has been written, and
        does not say the route cannot serve byte 7."""
        rows = [line for line in section("## 12. Conformance", "## 13. ").splitlines()
                if line.startswith("| **C15** |")]
        self.assertEqual(len(rows), 1)
        cell = " ".join(rows[0].rstrip().rstrip("|").rsplit("|", 1)[1].split())
        self.assertTrue(cell.startswith("**no — no `draw_reschedule` has been written on the live site**"), cell)
        for dated in ("§9.6", "not available"):
            with self.subTest(dated=dated):
                self.assertIn(dated, cell)
        self.assertNotRegex(cell, r"(does not|cannot|never) serve")

    def test_the_fixture_readme_does_not_say_the_route_answers_404(self):
        with open(os.path.join(VECTORS, "README.md"), encoding="utf-8") as handle:
            text = " ".join(handle.read().split())
        self.assertNotIn("none is published, and its §9.6 route answers `404`", text)
        self.assertIn("none was obtained for these vectors", text)


if __name__ == "__main__":
    unittest.main()
