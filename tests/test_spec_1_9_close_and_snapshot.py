# -*- coding: utf-8 -*-
"""SPEC 1.9 §6.2g-§6.2i and §6.4's fourth pass — the close, the snapshot and
the entry-set digest.

The first half points the verifier at every directory of ``fixtures/spec-1.9/``
and holds what it says to ``MANIFEST.json``'s ``expect`` block, as
``tests/test_spec_1_8_draw_commitments.py`` does for 1.8: every expected value is
read from the manifest when the test runs, and nothing in ``verifier/`` knows a
vector's name. A key the manifest omits is NOT SPECIFIED by that vector.

**SPEC 1.11 changed what a verifier says about every one of these directories,
and not their bytes.** A supported close and snapshot now owe their published
entry set (§9.7, C12), and no directory here holds one, so each run also reports
two sets not obtained, and the three that verified read INCOMPLETE. Those
expectations are read from ``fixtures/spec-1.11/MANIFEST.json``'s ``supersedes``
block and replace the 1.9 ones here, as ``tests/test_spec_1_8_draw_commitments.py``
reads 1.9's; ``tests/test_spec_1_11_entry_sets.py`` pins what moved. **SPEC 1.14
moved them once more:** a close's set is sealed (§6.2h), so each close's set reads
SEALED rather than not obtained, and no verdict moves; that restatement is
``fixtures/spec-1.14/MANIFEST.json``'s, applied over 1.11's, and
``tests/test_spec_1_14_sealed_close.py`` pins it.

The second half covers from the prose what a directory cannot reach compactly:
each entry rule, the digest's refusals, each step of the document's order of
questions, the snapshot's round and every spelling of one it refuses, each rule
of the lifecycle pass and the runs where it must not run, a leaf set or a proof
bound to a close or a snapshot, and the HTTPS route.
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
from typing import Any, Dict, List

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from verifier import commitment_document as commitments  # noqa: E402
from verifier import entry_set  # noqa: E402
from verifier import fetch  # noqa: E402
from verifier import proof as proofs  # noqa: E402
from verifier.__main__ import (  # noqa: E402
    _AVAILABILITY_CATEGORIES,
    _INTEGRITY_CATEGORIES,
    main,
    verify_artifacts,
)
from verifier.canonical_json import scj_bytes  # noqa: E402
from verifier.chain import (  # noqa: E402
    DRAW_DIGITAL_CLOSE,
    DRAW_SNAPSHOT,
    ENTRY_TYPES_BY_FORMAT,
    MALFORMED,
    SUPPORTED,
    UNSUPPORTED_FORMAT,
    UNSUPPORTED_TYPE,
    Category,
    EntryError,
    classify_entry,
    commits_document,
    entry_hash,
    entry_preimage,
    leaf_format_for,
    member_readable,
    parse_entries,
    parse_entry,
    verify_chain,
)
from verifier.fetch import ArtifactSet, LoadedDocument, load_from_directory, load_from_https  # noqa: E402
from verifier.leafset import FAILED as LEAF_SET_FAILED, parse_leaf_set, verify_leaf_set  # noqa: E402
from verifier.report import EXIT_CODES, Kind, Status, Verdict  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS = os.path.join(ROOT, "fixtures", "spec-1.9")
SPEC = os.path.join(ROOT, "SPEC.md")

with open(os.path.join(VECTORS, "MANIFEST.json"), "rb") as _handle:
    MANIFEST = json.loads(_handle.read().decode("utf-8"))

EXPECT_1_9 = {vector["id"]: vector["expect"] for vector in MANIFEST["vectors"]}
with open(os.path.join(ROOT, "fixtures", "spec-1.11", "MANIFEST.json"), "rb") as _handle:
    SUPERSEDES = json.loads(_handle.read().decode("utf-8"))["supersedes"]
with open(os.path.join(ROOT, "fixtures", "spec-1.14", "MANIFEST.json"), "rb") as _handle:
    SUPERSEDES_1_14 = json.loads(_handle.read().decode("utf-8"))["supersedes"]["spec-1.9"]
for _vector in MANIFEST["vectors"]:
    if _vector["id"] in SUPERSEDES_1_14["vectors"]:
        _vector["expect"] = SUPERSEDES_1_14["vectors"][_vector["id"]]
    elif _vector["id"] in SUPERSEDES["vectors"]:
        _vector["expect"] = SUPERSEDES["vectors"][_vector["id"]]

ENTRY_CLASSES = {
    "SUPPORTED": SUPPORTED,
    "MALFORMED": MALFORMED,
    "UNSUPPORTED_FORMAT": UNSUPPORTED_FORMAT,
    "UNSUPPORTED_TYPE": UNSUPPORTED_TYPE,
}
OUTCOMES = {
    "BOUND": commitments.BOUND,
    "FAILED": commitments.FAILED,
    "INCOMPLETE": commitments.INCOMPLETE,
    "UNAVAILABLE": commitments.UNAVAILABLE,
}
#: The step of §6.2f's order of questions that decided a binding, as a pattern
#: of the one finding it produced. A step is named by what it says, so a reader
#: that reached the right outcome at the wrong step fails here. Step 5 says one
#: of four things: a member of the wrong type or spelling, out of range, missing,
#: or one the version does not define; a vector's ``member`` names which member.
FAILED_AT = {
    "digest": "These are not the committed bytes",
    "envelope": r"\.commitment must be the string",
    "version": "this build implements",
    "structure": "must be|is outside|is missing the required member|does not define",
    "scj": "not the SCJ serialization",
    "meaning": "not the digest of the empty set",
}
CHAIN_CATEGORIES = {"DRAW_LIFECYCLE": Category.DRAW_LIFECYCLE}


def _spec() -> str:
    with open(SPEC, "rb") as handle:
        return handle.read().decode("utf-8")


def section_13_14() -> str:
    return _spec().split("### 13.14 The close, the snapshot and the entry-set digest (1.9)", 1)[1]


def bind_all(artifacts, entries, classes) -> Dict[int, Any]:
    """The per-seq outcomes ``verify_artifacts`` folds into C11."""
    offered = {document.seq: document for document in artifacts.commitments}
    by_seq = {e.seq: e for e in entries if member_readable(e, "seq")}
    results: Dict[int, Any] = {}
    for entry, kind in zip(entries, classes):
        if kind == SUPPORTED and commits_document(entry.format_version, entry.entry_type):
            document = offered.pop(entry.seq, None)
            results[entry.seq] = commitments.verify_commitment_document(
                entry,
                None if document is None else document.raw,
                "x" if document is None else document.origin,
            )
    for seq, document in offered.items():
        results[seq] = commitments.verify_stray_commitment_document(
            seq, by_seq.get(seq), document.origin
        )
    return results


class Run:
    def __init__(self, vector):
        self.vector = vector
        self.artifacts = load_from_directory(os.path.join(VECTORS, vector["dir"]))
        self.report = verify_artifacts(self.artifacts)
        self.entries, _r, _n = parse_entries(
            self.artifacts.entries.parsed, self.artifacts.entries.origin
        )
        self.chain = verify_chain(self.entries)
        self.bindings = bind_all(self.artifacts, self.entries, self.chain.classes)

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


# -- building runs from the prose ------------------------------------------------


def e01_documents() -> List[Dict[str, Any]]:
    return [dict(e) for e in vector_run("E01").artifacts.entries.parsed["entries"]]


def rehash(documents: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Recompute every SUPPORTED-shaped element's entryHash and its successor's
    link, so a run edited in one place reproduces everywhere else."""
    prev = None
    for document in documents:
        if document["seq"] > 1:
            document["prevEntryHash"] = prev
        try:
            entry = parse_entry(dict(document))
            if classify_entry(entry).kind == SUPPORTED:
                document["entryHash"] = entry_hash(entry)
        except EntryError:
            pass
        prev = document["entryHash"]
    return documents


def follower(seq, kind, draw_open_seq, raw=b"{}", **over) -> Dict[str, Any]:
    document = {
        "seq": seq, "entryHash": "00" * 32, "prevEntryHash": "00" * 32,
        "merkleRoot": hashlib.sha256(raw).hexdigest(), "leafCount": 0,
        "salt": bytes([seq]) * 32 if seq < 256 else "ab" * 32,
        "publishedAt": 1792627200456 + seq, "formatVersion": 4, "entryType": kind,
        "correctsSeq": 0, "correctionReason": "", "tierStats": [], "drawOpenSeq": draw_open_seq,
    }
    if isinstance(document["salt"], bytes):
        document["salt"] = document["salt"].hex()
    document.update(over)
    return document


def chain_of(*followers_) -> List[Dict[str, Any]]:
    """E01's first two entries — a daily_root and D01's draw_open — then the
    followers given, every hash recomputed."""
    return rehash(e01_documents()[:2] + [dict(f) for f in followers_])


def report_for(documents, commitment_docs=None):
    payload = {"entriesFormatVersion": 1, "count": len(documents), "entries": documents}
    return verify_artifacts(
        ArtifactSet(
            description="test",
            entries=LoadedDocument(origin="entries.json", raw=json.dumps(payload).encode(), parsed=payload),
            commitments=[
                LoadedDocument(origin="commitment-%d.json" % seq, raw=raw, seq=seq)
                for seq, raw in sorted((commitment_docs or {}).items())
            ],
        )
    )


def chain_verdict(documents):
    entries, _r, _n = parse_entries(documents)
    return verify_chain(entries)


def raw_json(document) -> bytes:
    """The SCJ spelling for ASCII documents — and, unlike ``scj_bytes``, it will
    write an integer SCJ refuses, which a range test needs."""
    return json.dumps(document, separators=(",", ":"), sort_keys=True).encode("utf-8")


def close_doc(**over) -> Dict[str, Any]:
    document = json.loads(vector_run("E01").artifacts.commitments[1].raw)
    document.update(over)
    return document


def snapshot_doc(**over) -> Dict[str, Any]:
    """E01's honest snapshot document — the close's four members and its round."""
    document = json.loads(vector_run("E01").artifacts.commitments[2].raw)
    document.update(over)
    return document


def honest_doc(kind, **over) -> Dict[str, Any]:
    return (close_doc if kind == DRAW_DIGITAL_CLOSE else snapshot_doc)(**over)


def entry_for(raw: bytes, kind=DRAW_DIGITAL_CLOSE, draw_open_seq=2, seq=3):
    """A coherent, reproducing close or snapshot whose slot commits ``raw``."""
    document = follower(seq, kind, draw_open_seq, raw)
    entry = parse_entry(dict(document))
    document["entryHash"] = entry_hash(entry)
    return parse_entry(document)


def bind(raw: bytes, kind=DRAW_DIGITAL_CLOSE, draw_open_seq=2):
    return commitments.verify_commitment_document(entry_for(raw, kind, draw_open_seq), raw, "doc")


def integrity(result) -> List[str]:
    return [f.message for f in result.findings if f.kind is Kind.INTEGRITY]


# ---------------------------------------------------------------------------
# The vectors are the ones §13.14 prints, and complete
# ---------------------------------------------------------------------------


class TestTheVectorsAreTheOnesSection13_14Prints(unittest.TestCase):
    def test_the_manifest_holds_every_row_of_section_13_14_in_order(self):
        rows = re.findall(r"^\| \*\*(E\d\d[a-z]?)\*\* \|", section_13_14(), re.M)
        self.assertGreaterEqual(len(rows), 12, "§13.14's table was not found")
        self.assertEqual([v["id"] for v in MANIFEST["vectors"]], rows)

    def test_every_directory_holds_exactly_the_files_the_manifest_lists_with_their_bytes(self):
        for vector in MANIFEST["vectors"]:
            with self.subTest(vector=vector["id"]):
                directory = os.path.join(VECTORS, vector["dir"])
                self.assertEqual(sorted(os.listdir(directory)), sorted(vector["files"]))
                for name, digest in vector["files"].items():
                    with open(os.path.join(directory, name), "rb") as handle:
                        self.assertEqual(hashlib.sha256(handle.read()).hexdigest(), digest)

    def test_every_commitment_file_was_loaded(self):
        for result in runs():
            with self.subTest(vector=result.vector["id"]):
                loaded = sorted(os.path.basename(d.origin) for d in result.artifacts.commitments)
                listed = sorted(c["file"] for c in result.expect["commitments"] if "file" in c)
                self.assertEqual(loaded, listed)

    def test_the_base_run_is_1_8_s_D01_byte_for_byte(self):
        d01 = os.path.join(ROOT, "fixtures", "spec-1.8", "d01-draw-open-bound")
        with open(os.path.join(d01, "entries.json"), "rb") as handle:
            base = json.loads(handle.read())["entries"]
        with open(os.path.join(d01, "commitment-2.json"), "rb") as handle:
            open_document = handle.read()
        for result in runs():
            with self.subTest(vector=result.vector["id"]):
                self.assertEqual(result.artifacts.entries.parsed["entries"][:2], base)
                if 2 in {d.seq for d in result.artifacts.commitments}:
                    (document,) = [d for d in result.artifacts.commitments if d.seq == 2]
                    self.assertEqual(document.raw, open_document)

    def test_the_documents_and_the_preimage_section_13_14_prints(self):
        section = section_13_14()
        for name in ("closeHonest", "snapshotHonest"):
            listed = MANIFEST["documents"][name]
            self.assertIn(listed["text"], section)
            self.assertIn(listed["sha256"], section)
            self.assertEqual(len(listed["text"].encode("utf-8")), listed["length"])
        self.assertIn("%d bytes, one line" % MANIFEST["documents"]["closeHonest"]["length"], section)
        self.assertIn(
            "%d bytes, which names drand Quicknet round %d"
            % (MANIFEST["documents"]["snapshotHonest"]["length"], MANIFEST["rounds"]["committed"]),
            section,
        )
        (vector,) = MANIFEST["hashVectors"]
        self.assertIn("entryHash -> " + vector["sha256"], section)
        for _label, segment in vector["segments"]:
            self.assertIn(segment, section)
        (snapshot,) = [e for e in vector_run("E01").expect["entries"] if e["seq"] == 4]
        self.assertIn("`seq` 4, hashes to\n`%s`" % snapshot["recomputedEntryHash"], section)

    def test_every_entry_set_vector_is_in_the_table(self):
        section = section_13_14()
        for vector in MANIFEST["entrySetVectors"]:
            with self.subTest(vector=vector["id"]):
                (row,) = [l for l in section.splitlines() if l.startswith("| %s |" % vector["id"])]
                self.assertIn("| %d |" % vector["length"], row)
                self.assertIn(vector["entrySetHash"], row)


# ---------------------------------------------------------------------------
# Every entry, every commitment, every report
# ---------------------------------------------------------------------------


class TestEveryVectorIsWhatTheManifestSays(unittest.TestCase):
    def test_every_element_receives_its_class_and_reproduces_the_publishers_hash(self):
        for result in runs():
            for index, want in enumerate(result.expect["entries"]):
                with self.subTest(vector=result.vector["id"], seq=want["seq"]):
                    entry = result.entries[index]
                    self.assertEqual(entry.seq, want["seq"])
                    self.assertEqual(entry.entry_type, want["entryType"])
                    self.assertEqual(result.chain.classes[index], ENTRY_CLASSES[want["cls"]])
                    self.assertEqual(entry_hash(entry), want["recomputedEntryHash"])
                    self.assertEqual(entry.entry_hash, want["publisherHash"])
                    if "drawOpenSeq" in want:
                        self.assertEqual(entry.draw_open_seq, want["drawOpenSeq"])

    def test_the_chain_problems_by_seq_and_category(self):
        for result in runs():
            with self.subTest(vector=result.vector["id"]):
                found = [
                    (p.seq, p.category) for p in result.chain.problems
                    if p.category in _INTEGRITY_CATEGORIES
                ]
                want = [(p["seq"], CHAIN_CATEGORIES[p["category"]]) for p in result.expect["chainProblems"]]
                self.assertEqual(found, want)
                self.assertEqual(len(found), result.expect["chainIntegrityProblems"])
                self.assertEqual(result.chain.not_run, [])

    def test_every_commitment_outcome_and_the_step_that_decided_it(self):
        seen = set()
        for result in runs():
            self.assertEqual(sorted(result.bindings), sorted(c["seq"] for c in result.expect["commitments"]))
            for want in result.expect["commitments"]:
                with self.subTest(vector=result.vector["id"], seq=want["seq"]):
                    binding = result.bindings[want["seq"]]
                    self.assertEqual(binding.outcome, OUTCOMES[want["outcome"]])
                    entry = result.entries[want["seq"] - 1]
                    self.assertEqual(entry.merkle_root, want["slot"])
                    if "documentSha256" in want:
                        self.assertEqual(binding.digest_hex, want["documentSha256"])
                    if "failedAt" in want:
                        (finding,) = [f for f in binding.findings if f.kind is not Kind.NOTE]
                        self.assertRegex(finding.message, FAILED_AT[want["failedAt"]])
                        if "member" in want:
                            self.assertIn(want["member"], finding.message)
                    if want["outcome"] == "BOUND" and entry.entry_type == DRAW_SNAPSHOT:
                        # §6.2i: every bound snapshot states its round, and it is the one read.
                        self.assertEqual(binding.document.drand_round, want["drandRound"])
                    seen.add(want["outcome"])
        self.assertEqual(seen, set(OUTCOMES))

    def test_the_report_classes_and_the_verdict(self):
        for result in runs():
            with self.subTest(vector=result.vector["id"]):
                report = result.report
                self.assertEqual(bool(report.of_kind(Kind.INTEGRITY)), result.expect["integrity"])
                self.assertEqual(bool(report.of_kind(Kind.CAPABILITY)), result.expect["capability"])
                self.assertEqual(bool(report.of_kind(Kind.AVAILABILITY)), result.expect["availability"])
                self.assertEqual(report.verdict(), Verdict(result.expect["referenceVerdict"]))

    def test_C11_is_checked_failed_or_not_exercised_by_the_outcomes(self):
        for result in runs():
            with self.subTest(vector=result.vector["id"]):
                outcomes = [c["outcome"] for c in result.expect["commitments"]]
                status = result.report.conformance["C11"].status
                self.assertIs(
                    status,
                    Status.FAILED if "FAILED" in outcomes
                    else Status.CHECKED if "BOUND" in outcomes else Status.NOT_EXERCISED,
                )

    def test_the_command_line_gives_every_vector_its_exit_code(self):
        for vector in MANIFEST["vectors"]:
            directory = os.path.join(VECTORS, vector["dir"])
            for extra in ([], ["--json"]):
                with self.subTest(vector=vector["id"], json=bool(extra)):
                    with contextlib.redirect_stdout(io.StringIO()):
                        code = main(["--dir", directory] + extra)
                    self.assertEqual(code, EXIT_CODES[Verdict(vector["expect"]["referenceVerdict"])])

    def test_the_close_preimage_segment_for_segment(self):
        (vector,) = MANIFEST["hashVectors"]
        entry = parse_entry(dict(vector["fields"]))
        preimage = entry_preimage(entry)
        self.assertEqual(preimage.hex(), "".join(seg for _l, seg in vector["segments"]))
        self.assertEqual(len(preimage), vector["length"])
        self.assertEqual(entry_hash(entry), vector["sha256"])
        self.assertEqual(preimage[15 + 32 + 32 + 8 * 3 + 4], 3, "draw_digital_close hashes as byte 3")
        self.assertEqual(preimage[-8:], (2).to_bytes(8, "big"), "drawOpenSeq is the open's seq")


# ---------------------------------------------------------------------------
# §6.2g — the entry-set digest
# ---------------------------------------------------------------------------


class TestTheEntrySetDigest(unittest.TestCase):
    def test_every_vector_segment_for_segment(self):
        for vector in MANIFEST["entrySetVectors"]:
            with self.subTest(vector=vector["id"]):
                preimage = entry_set.entry_set_preimage(
                    vector["entryType"], vector["drawOpenSeq"], vector["ids"]
                )
                self.assertEqual(preimage.hex(), "".join(seg for _l, seg in vector["segments"]))
                self.assertEqual(len(preimage), vector["length"])
                self.assertEqual(
                    entry_set.entry_set_hash(vector["entryType"], vector["drawOpenSeq"], vector["ids"]),
                    vector["entrySetHash"],
                )

    def test_the_tag_is_24_bytes_and_the_empty_set_41(self):
        self.assertEqual(entry_set.ENTRY_SET_DOMAIN_TAG, b"scorch:draw-entry-set:v1")
        self.assertEqual(len(entry_set.entry_set_preimage(DRAW_SNAPSHOT, 9, [])), 41)

    def test_the_E01_documents_carry_the_E01_set_digests(self):
        by_id = {v["id"]: v["entrySetHash"] for v in MANIFEST["entrySetVectors"]}
        ids = MANIFEST["identifiers"]
        self.assertEqual(entry_set.entry_set_hash(DRAW_DIGITAL_CLOSE, 2, ids["close"]), by_id["ES-E01-close"])
        self.assertEqual(entry_set.entry_set_hash(DRAW_SNAPSHOT, 2, ids["snapshot"]), by_id["ES-E01-snapshot"])
        self.assertIn(by_id["ES-E01-close"], MANIFEST["documents"]["closeHonest"]["text"])
        self.assertIn(by_id["ES-E01-snapshot"], MANIFEST["documents"]["snapshotHonest"]["text"])
        self.assertEqual(sorted(ids["close"] + [ids["mailIn"]]), ids["snapshot"])

    def test_the_order_is_UTF_8_bytes_not_SCJ_s_UTF_16_order(self):
        (vector,) = [v for v in MANIFEST["entrySetVectors"] if v["id"] == "ES-utf8-order"]
        ids = vector["ids"]
        # UTF-16 code-unit order, which SCJ's key sort and JavaScript's < use,
        # reverses the pair — and a list in that order has no digest.
        utf16 = sorted(ids, key=lambda s: s.encode("utf-16-be"))
        self.assertEqual(utf16, list(reversed(ids)))
        with self.assertRaises(entry_set.EntrySetError):
            entry_set.entry_set_hash(DRAW_SNAPSHOT, 2, utf16)

    def test_an_unsorted_list_is_refused_never_sorted(self):
        with self.assertRaisesRegex(entry_set.EntrySetError, "before"):
            entry_set.entry_set_hash(DRAW_SNAPSHOT, 2, ["b", "a"])
        with self.assertRaisesRegex(entry_set.EntrySetError, "before"):
            entry_set.entry_set_hash(DRAW_SNAPSHOT, 2, ["ab", "a"])

    def test_a_repeated_identifier_is_refused_never_merged(self):
        with self.assertRaisesRegex(entry_set.EntrySetError, "the same as"):
            entry_set.entry_set_hash(DRAW_SNAPSHOT, 2, ["a", "a"])

    def test_an_empty_non_string_or_unpaired_surrogate_identifier_is_refused(self):
        for bad in ("", None, 7, "\ud800"):
            with self.subTest(bad=bad):
                with self.assertRaises(entry_set.EntrySetError):
                    entry_set.entry_set_hash(DRAW_SNAPSHOT, 2, [bad])

    def test_every_input_moves_the_digest(self):
        base = entry_set.entry_set_hash(DRAW_SNAPSHOT, 2, ["a"])
        self.assertNotEqual(base, entry_set.entry_set_hash(DRAW_DIGITAL_CLOSE, 2, ["a"]))
        self.assertNotEqual(base, entry_set.entry_set_hash(DRAW_SNAPSHOT, 3, ["a"]))
        self.assertNotEqual(base, entry_set.entry_set_hash(DRAW_SNAPSHOT, 2, ["b"]))
        self.assertNotEqual(base, entry_set.entry_set_hash(DRAW_SNAPSHOT, 2, ["a", "b"]))
        # The length prefix: ["ab"] and ["a", "b"] concatenate to the same text.
        self.assertNotEqual(
            entry_set.entry_set_hash(DRAW_SNAPSHOT, 2, ["ab"]),
            entry_set.entry_set_hash(DRAW_SNAPSHOT, 2, ["a", "b"]),
        )

    def test_a_type_that_commits_no_entry_set_has_no_digest(self):
        for kind in ("draw_open", "card_issuance", "daily_root"):
            with self.subTest(kind=kind):
                with self.assertRaises(entry_set.EntrySetError):
                    entry_set.entry_set_hash(kind, 2, [])


# ---------------------------------------------------------------------------
# §6.2h and §6.2i — the entries
# ---------------------------------------------------------------------------


class TestTheCloseAndTheSnapshotEntries(unittest.TestCase):
    def classify(self, kind, **over):
        try:
            entry = parse_entry(follower(3, kind, 2, **over))
        except EntryError:
            return MALFORMED
        return classify_entry(entry).kind

    def test_both_are_implemented_at_format_4_and_commit_a_document_and_no_leaves(self):
        for kind in (DRAW_DIGITAL_CLOSE, DRAW_SNAPSHOT):
            with self.subTest(kind=kind):
                self.assertIn(kind, ENTRY_TYPES_BY_FORMAT[4])
                self.assertTrue(commits_document(4, kind))
                self.assertIsNone(leaf_format_for(4, kind))
                self.assertEqual(self.classify(kind), SUPPORTED)

    def test_each_rule_of_the_type_is_malformed_when_broken(self):
        broken = {
            "leafCount 1": {"leafCount": 1},
            "tierStats populated": {"tierStats": [{"tier": "common", "cards": 1, "distinctHolders": 1,
                                                   "topHolderCards": 1, "companyCards": 0}]},
            "tierStats null": {"tierStats": None},
            "correctsSeq 1": {"correctsSeq": 1},
            "a correctionReason": {"correctionReason": "x"},
            "a 15-byte salt": {"salt": "ab" * 15},
            "drawOpenSeq 0": {"drawOpenSeq": 0},
            "drawOpenSeq its own seq": {"drawOpenSeq": 3},
            "drawOpenSeq later": {"drawOpenSeq": 4},
            "drawOpenSeq null": {"drawOpenSeq": None},
            "drawOpenSeq a string": {"drawOpenSeq": "2"},
            "drawOpenSeq a bool": {"drawOpenSeq": True},
        }
        for kind in (DRAW_DIGITAL_CLOSE, DRAW_SNAPSHOT):
            for name, over in broken.items():
                with self.subTest(kind=kind, rule=name):
                    self.assertEqual(self.classify(kind, **over), MALFORMED)

    def test_drawOpenSeq_is_required_not_derived(self):
        for kind in (DRAW_DIGITAL_CLOSE, DRAW_SNAPSHOT):
            with self.subTest(kind=kind):
                document = follower(3, kind, 2)
                del document["drawOpenSeq"]
                verdict = classify_entry(parse_entry(document))
                self.assertEqual(verdict.kind, MALFORMED)
                self.assertIn("MUST publish drawOpenSeq", verdict.why)

    def test_at_a_closed_format_either_is_malformed(self):
        for kind in (DRAW_DIGITAL_CLOSE, DRAW_SNAPSHOT):
            with self.subTest(kind=kind):
                self.assertEqual(self.classify(kind, formatVersion=3), MALFORMED)

    def test_the_type_byte_is_hashed_and_the_open_s_seq_ends_the_preimage(self):
        for kind, byte in ((DRAW_DIGITAL_CLOSE, 3), (DRAW_SNAPSHOT, 4)):
            with self.subTest(kind=kind):
                preimage = entry_preimage(parse_entry(follower(3, kind, 2)))
                self.assertEqual(len(preimage), 168)
                self.assertEqual(preimage[15 + 32 + 32 + 8 * 3 + 4], byte)
                self.assertEqual(preimage[-8:], (2).to_bytes(8, "big"))


# ---------------------------------------------------------------------------
# §6.2f's order of questions, for a close's and a snapshot's document
# ---------------------------------------------------------------------------


class TestTheDocumentsOrderOfQuestions(unittest.TestCase):
    def test_the_honest_documents_bind(self):
        for kind, index in ((DRAW_DIGITAL_CLOSE, 1), (DRAW_SNAPSHOT, 2)):
            with self.subTest(kind=kind):
                raw = vector_run("E01").artifacts.commitments[index].raw
                result = bind(raw, kind)
                self.assertEqual(result.outcome, commitments.BOUND)
                self.assertEqual(result.document.commitment, kind)
                self.assertIn("NOT recomputed", result.findings[-1].message)

    def test_the_digest_is_asked_first_and_once(self):
        raw = scj_bytes(close_doc())
        entry = entry_for(raw)
        for other in (b"not json at all", scj_bytes(close_doc(entryCount="3")), raw + b" "):
            with self.subTest(other=other[:20]):
                result = commitments.verify_commitment_document(entry, other, "doc")
                self.assertEqual(result.outcome, commitments.FAILED)
                (message,) = integrity(result)
                self.assertIn("These are not the committed bytes", message)
                self.assertNotIn("malformed", message)

    def test_committed_bytes_that_are_not_a_json_object_are_malformed(self):
        for raw in (b"\xff\xfe", b"[1,2]", b"null"):
            with self.subTest(raw=raw):
                result = bind(raw)
                self.assertEqual(result.outcome, commitments.FAILED)
                self.assertIn("malformed", integrity(result)[0])

    def test_the_envelope_names_the_ENTRY_s_type(self):
        opened = vector_run("E01").artifacts.commitments[0].raw
        snapshot = vector_run("E01").artifacts.commitments[2].raw
        for raw, kind in ((opened, DRAW_DIGITAL_CLOSE), (snapshot, DRAW_DIGITAL_CLOSE),
                          (scj_bytes(close_doc()), DRAW_SNAPSHOT)):
            with self.subTest(kind=kind, offered=json.loads(raw)["commitment"]):
                result = bind(raw, kind)
                self.assertEqual(result.outcome, commitments.FAILED)
                self.assertIn("must be the string %r" % kind, integrity(result)[0])
        for over in ({"commitment": None}, {"commitment": 7}):
            with self.subTest(over=over):
                self.assertEqual(bind(raw_json(close_doc(**over))).outcome, commitments.FAILED)
        missing = close_doc()
        del missing["commitment"]
        self.assertIn("it is missing", integrity(bind(raw_json(missing)))[0])

    def test_the_version_gate(self):
        # 2 was unimplemented until SPEC 1.37 defined it for a close, with other members:
        # version 1's under it are malformed (tests/test_spec_1_37_sealed_count.py).
        for version, outcome in ((2, commitments.FAILED), (3, commitments.INCOMPLETE),
                                 (99, commitments.INCOMPLETE),
                                 (0, commitments.FAILED), (-1, commitments.FAILED),
                                 ("1", commitments.FAILED), (2 ** 53, commitments.FAILED)):
            with self.subTest(version=version):
                result = bind(raw_json(close_doc(documentVersion=version)))
                self.assertEqual(result.outcome, outcome)
                if outcome == commitments.INCOMPLETE:
                    self.assertEqual(integrity(result), [])
                    self.assertIn("draw_digital_close documentVersion %d" % version,
                                  result.findings[-1].message)

    def test_every_member_and_type_rule(self):
        cases = {
            "entryCount a string": close_doc(entryCount="3"),
            "entryCount a float": None,
            "entryCount negative": close_doc(entryCount=-1),
            "entryCount above 2^53-1": close_doc(entryCount=2 ** 53),
            "entryCount a bool": close_doc(entryCount=True),
            "entrySetHash bare hex": close_doc(entrySetHash="ab" * 32),
            "entrySetHash short": close_doc(entrySetHash="sha256:" + "ab" * 31),
            "entrySetHash uppercase": close_doc(entrySetHash="sha256:" + "AB" * 32),
            "entrySetHash null": close_doc(entrySetHash=None),
            "an unknown member": close_doc(entries=[]),
        }
        for name, document in cases.items():
            with self.subTest(case=name):
                raw = (b'{"commitment":"draw_digital_close","documentVersion":1,"entryCount":3.5,'
                       b'"entrySetHash":"sha256:' + b"ab" * 32 + b'"}') if document is None else raw_json(document)
                result = bind(raw)
                self.assertEqual(result.outcome, commitments.FAILED, name)
                self.assertIn("malformed", integrity(result)[0])
        for member in ("entryCount", "entrySetHash", "documentVersion"):
            with self.subTest(missing=member):
                document = close_doc()
                del document[member]
                self.assertEqual(bind(raw_json(document)).outcome, commitments.FAILED)

    def test_the_bytes_must_be_the_SCJ_serialization_of_what_they_say(self):
        canonical = scj_bytes(close_doc())
        for raw in (canonical + b"\n", canonical.replace(b",", b", ", 1),
                    b'{"documentVersion":1,' + canonical[1:].replace(b',"documentVersion":1', b"")):
            with self.subTest(raw=raw[:30]):
                self.assertEqual(json.loads(raw), json.loads(canonical))
                result = bind(raw)
                self.assertEqual(result.outcome, commitments.FAILED)
                self.assertIn("not the SCJ serialization", integrity(result)[0])

    def test_step_6_an_empty_set_states_the_empty_set_s_digest(self):
        for kind in (DRAW_DIGITAL_CLOSE, DRAW_SNAPSHOT):
            empty = entry_set.empty_entry_set_hash(kind, 2)
            with self.subTest(kind=kind, case="the right digest"):
                result = bind(raw_json(honest_doc(kind, entryCount=0, entrySetHash=empty)), kind)
                self.assertEqual(result.outcome, commitments.BOUND)
                self.assertIn("recomputed, and it holds", result.findings[-1].message)
            wrong = {
                "another type's empty digest": entry_set.empty_entry_set_hash(
                    DRAW_SNAPSHOT if kind == DRAW_DIGITAL_CLOSE else DRAW_DIGITAL_CLOSE, 2),
                "another open's empty digest": entry_set.empty_entry_set_hash(kind, 1),
                "a non-empty set's digest": entry_set.entry_set_hash(kind, 2, ["a"]),
            }
            for name, digest in wrong.items():
                with self.subTest(kind=kind, case=name):
                    result = bind(raw_json(honest_doc(kind, entryCount=0, entrySetHash=digest)), kind)
                    self.assertEqual(result.outcome, commitments.FAILED)
                    self.assertIn("not the digest of the empty set", integrity(result)[0])

    def test_a_non_empty_count_is_never_checked_against_a_list_nobody_published(self):
        """The control on step 6: it never reaches a list. A count of 1 beside a
        NON-empty digest — not the one set it names, and nothing published could
        say so — binds, its digest not recomputed.

        Until 1.14 this test pinned a count of 1 beside the EMPTY set's
        digest as bound, calling it "a claim nothing published can refute". The
        document refutes it: the count is hashed (§6.2g's ``u64(n)``), so the
        empty digest is n = 0's alone, and step 6 now refuses it both ways —
        ``test_step_6_a_non_zero_count_never_states_the_empty_set_s_digest``."""
        other = entry_set.entry_set_hash(DRAW_DIGITAL_CLOSE, 2, ["a", "b"])
        result = bind(raw_json(close_doc(entryCount=1, entrySetHash=other)))
        self.assertEqual(result.outcome, commitments.BOUND)
        self.assertIn("NOT recomputed", result.findings[-1].message)

    def test_step_6_a_non_zero_count_never_states_the_empty_set_s_digest(self):
        """At the reader both types share: the converse of the rule
        above, for a close and a snapshot alike, at a count of 1 and at the top
        of the range. Its positive control is the test above."""
        for kind in (DRAW_DIGITAL_CLOSE, DRAW_SNAPSHOT):
            empty = entry_set.empty_entry_set_hash(kind, 2)
            for count in (1, 3, 2**53 - 1):
                with self.subTest(kind=kind, count=count):
                    result = bind(raw_json(honest_doc(kind, entryCount=count, entrySetHash=empty)), kind)
                    self.assertEqual(result.outcome, commitments.FAILED)
                    self.assertEqual(len(integrity(result)), 1)
                    self.assertIn("is the digest of the EMPTY set", integrity(result)[0])
                    self.assertIn("§6.2f step 6", integrity(result)[0])

    def test_nothing_obtained_is_availability_and_names_the_type(self):
        for kind in (DRAW_DIGITAL_CLOSE, DRAW_SNAPSHOT):
            with self.subTest(kind=kind):
                result = commitments.verify_commitment_document(entry_for(b"x", kind), None, "doc")
                self.assertEqual(result.outcome, commitments.UNAVAILABLE)
                (finding,) = result.findings
                self.assertIs(finding.kind, Kind.AVAILABILITY)
                self.assertIn("is a %s, and its commitment document" % kind, finding.message)

    def test_a_document_beyond_the_read_bound_is_not_obtained(self):
        raw = b" " * (commitments.MAX_COMMITMENT_DOCUMENT_BYTES + 1)
        result = commitments.verify_commitment_document(entry_for(raw), raw, "doc")
        self.assertEqual(result.outcome, commitments.UNAVAILABLE)
        self.assertEqual(integrity(result), [])


# ---------------------------------------------------------------------------
# §6.2i — the round a snapshot commits
# ---------------------------------------------------------------------------


ROUND = MANIFEST["rounds"]["committed"]


def snapshot_bytes_with_round(spelling: bytes) -> bytes:
    """E01's snapshot document with its round spelled ``spelling``, every other
    byte unchanged — for spellings no JSON writer here would produce."""
    honest = vector_run("E01").artifacts.commitments[2].raw
    member = b'"drandRound":%d,' % ROUND
    assert honest.count(member) == 1
    return honest.replace(member, b'"drandRound":' + spelling + b",")


class TestTheSnapshotsRound(unittest.TestCase):
    """The round is required on a snapshot, spelled one way, inside the digest,
    and the snapshot's alone. Its form is all a verifier checks (§6.2i)."""

    def test_the_honest_snapshot_binds_and_states_its_round_and_its_limits(self):
        raw = scj_bytes(snapshot_doc())
        self.assertEqual(raw, vector_run("E01").artifacts.commitments[2].raw)
        result = bind(raw, DRAW_SNAPSHOT)
        self.assertEqual(result.outcome, commitments.BOUND)
        self.assertEqual(result.document.drand_round, ROUND)
        note = result.findings[-1].message
        self.assertIn("and drand Quicknet round %d as the round its draw is to use" % ROUND, note)
        self.assertIn("did not yet exist when the snapshot was committed", note)
        self.assertIn("or that any draw used that round", note)

    def test_the_round_sorts_between_documentVersion_and_entryCount_and_is_never_appended(self):
        raw = scj_bytes(snapshot_doc())
        self.assertLess(raw.index(b'"documentVersion"'), raw.index(b'"drandRound"'))
        self.assertLess(raw.index(b'"drandRound"'), raw.index(b'"entryCount"'))
        body = snapshot_doc()
        del body["drandRound"]
        appended = scj_bytes(body)[:-1] + b',"drandRound":%d}' % ROUND
        self.assertEqual(json.loads(appended), snapshot_doc())
        result = bind(appended, DRAW_SNAPSHOT)
        self.assertEqual(result.outcome, commitments.FAILED)
        self.assertIn("not the SCJ serialization", integrity(result)[0])

    def test_a_snapshot_without_its_round_is_malformed(self):
        body = snapshot_doc()
        del body["drandRound"]
        result = bind(scj_bytes(body), DRAW_SNAPSHOT)
        self.assertEqual(result.outcome, commitments.FAILED)
        self.assertIn("missing the required member 'drandRound'", integrity(result)[0])

    def test_every_other_spelling_of_a_round_is_malformed_and_never_coerced(self):
        cases = {
            "a string": raw_json(snapshot_doc(drandRound=str(ROUND))),
            "true": raw_json(snapshot_doc(drandRound=True)),
            "false": raw_json(snapshot_doc(drandRound=False)),
            "null": raw_json(snapshot_doc(drandRound=None)),
            "an array": raw_json(snapshot_doc(drandRound=[ROUND])),
            "0": raw_json(snapshot_doc(drandRound=0)),
            "-1": raw_json(snapshot_doc(drandRound=-1)),
            "-0": snapshot_bytes_with_round(b"-0"),
            "2^53": raw_json(snapshot_doc(drandRound=2 ** 53)),
            "2^64": raw_json(snapshot_doc(drandRound=2 ** 64)),
            "integral, spelled as a float": snapshot_bytes_with_round(b"%d.0" % ROUND),
            "integral, spelled with an exponent": snapshot_bytes_with_round(b"3.3477412e7"),
            "not integral": snapshot_bytes_with_round(b"%d.5" % ROUND),
        }
        for name, raw in cases.items():
            with self.subTest(case=name):
                result = bind(raw, DRAW_SNAPSHOT)
                self.assertEqual(result.outcome, commitments.FAILED)
                (message,) = integrity(result)
                self.assertIn("malformed", message)
                self.assertIn("drandRound", message)
        # Beyond what this parser reads as an integer at all: refused, and quoted nowhere.
        result = bind(snapshot_bytes_with_round(b"9" * 10000), DRAW_SNAPSHOT)
        self.assertEqual(result.outcome, commitments.FAILED)
        (message,) = integrity(result)
        self.assertIn("malformed", message)
        self.assertNotIn("9" * 64, message)

    def test_both_ends_of_the_range_bind(self):
        """The positive controls on the range: the first round and the largest
        integer an SCJ document carries."""
        for round_number in (1, 2 ** 53 - 1):
            with self.subTest(round=round_number):
                result = bind(scj_bytes(snapshot_doc(drandRound=round_number)), DRAW_SNAPSHOT)
                self.assertEqual(result.outcome, commitments.BOUND)
                self.assertEqual(result.document.drand_round, round_number)

    def test_the_round_is_inside_the_digest_and_another_round_is_another_commitment(self):
        honest = scj_bytes(snapshot_doc())
        other = scj_bytes(snapshot_doc(drandRound=ROUND + 1))
        committed = entry_for(honest, DRAW_SNAPSHOT)
        result = commitments.verify_commitment_document(committed, other, "doc")
        self.assertEqual(result.outcome, commitments.FAILED)
        (message,) = integrity(result)
        self.assertIn("These are not the committed bytes", message)
        rebuilt = entry_for(other, DRAW_SNAPSHOT)
        result = commitments.verify_commitment_document(rebuilt, other, "doc")
        self.assertEqual(result.outcome, commitments.BOUND)
        self.assertEqual(result.document.drand_round, ROUND + 1)
        self.assertNotEqual(rebuilt.merkle_root, committed.merkle_root)
        self.assertNotEqual(rebuilt.entry_hash, committed.entry_hash)

    def test_a_close_commits_no_round(self):
        result = bind(scj_bytes(close_doc(drandRound=ROUND)))
        self.assertEqual(result.outcome, commitments.FAILED)
        self.assertIn("does not define: 'drandRound'", integrity(result)[0])
        honest = bind(scj_bytes(close_doc()))
        self.assertEqual(honest.outcome, commitments.BOUND)
        self.assertIsNone(honest.document.drand_round)
        self.assertNotIn("drand", honest.findings[-1].message)

    def test_limit_14_says_the_round_is_committed_and_not_shown_honoured(self):
        from verifier.report import LIMITS

        fourteen = " ".join(next(t for t in LIMITS if t.startswith("14.")).split())
        self.assertIn("and a snapshot, to that drand round", fourteen)
        self.assertIn("A snapshot's round is committed, not shown honoured", fourteen)
        self.assertIn("or that any draw used that round", fourteen)
        section_11 = _spec().split("## 11. What verification proves", 1)[1].split("## 12.", 1)[0]
        self.assertIn("A snapshot's round is committed, not shown honoured:**", " ".join(section_11.split()))

    def test_the_chain_section_6_2i_names_is_the_one_quicknet_pins(self):
        from quicknet import beacon

        section = _spec().split("### 6.2i", 1)[1].split("### 6.3", 1)[0]
        self.assertIn("`%s`" % beacon.QUICKNET_CHAIN_HASH, section)
        self.assertIn("round *n* scheduled at Unix time %d + %d × (*n* − 1)"
                      % (beacon.QUICKNET.genesis_time, beacon.QUICKNET.period), section)
        self.assertIn("| `drandRound` | integer, `1 ≤ n ≤ 2^53−1` |", section)
        rounds = MANIFEST["rounds"]
        for key in ("committed", "next"):
            with self.subTest(round=key):
                self.assertEqual(beacon.parse_round(rounds[key]), rounds[key])
                self.assertEqual(rounds[key + "ScheduledAt"], beacon.round_time(beacon.QUICKNET, rounds[key]))


# ---------------------------------------------------------------------------
# §6.4's fourth pass
# ---------------------------------------------------------------------------


C, S = DRAW_DIGITAL_CLOSE, DRAW_SNAPSHOT


class TestTheLifecyclePass(unittest.TestCase):
    def lifecycle(self, verdict):
        return [(p.seq, p.category) for p in verdict.problems
                if p.category in (Category.DRAW_LIFECYCLE, Category.DRAW_OPEN_ABSENT)]

    def test_an_honest_open_close_and_snapshot_hold(self):
        verdict = chain_verdict(chain_of(follower(3, C, 2), follower(4, S, 2)))
        self.assertEqual(verdict.problems, [])
        self.assertEqual(verdict.not_run, [])

    def test_an_open_with_a_close_only_or_nothing_is_not_a_finding(self):
        for followers_ in ((), (follower(3, C, 2),)):
            with self.subTest(n=len(followers_)):
                verdict = chain_verdict(chain_of(*followers_))
                self.assertEqual(verdict.problems, [])

    def test_two_promotions_interleaved_each_hold(self):
        second_open = dict(e01_documents()[1], seq=3, salt="cd" * 32)
        documents = chain_of(second_open, follower(4, C, 2), follower(5, C, 3),
                             follower(6, S, 3), follower(7, S, 2))
        verdict = chain_verdict(documents)
        self.assertEqual(verdict.problems, [])

    def test_an_open_that_is_not_a_draw_open_is_one_integrity_problem(self):
        verdict = chain_verdict(chain_of(follower(3, C, 1)))
        self.assertEqual(self.lifecycle(verdict), [(3, Category.DRAW_LIFECYCLE)])
        self.assertIn("which is a daily_root, not a draw_open", verdict.problems[0].message)

    def test_a_close_naming_another_close_is_a_problem(self):
        verdict = chain_verdict(chain_of(follower(3, C, 2), follower(4, S, 3)))
        self.assertEqual(self.lifecycle(verdict), [(4, Category.DRAW_LIFECYCLE)])

    def test_an_open_outside_the_run_is_availability_not_integrity(self):
        documents = chain_of(follower(3, C, 2), follower(4, S, 2))[2:]
        verdict = chain_verdict(documents)
        self.assertEqual(self.lifecycle(verdict),
                         [(3, Category.DRAW_OPEN_ABSENT), (4, Category.DRAW_OPEN_ABSENT)])
        self.assertIn(Category.DRAW_OPEN_ABSENT, _AVAILABILITY_CATEGORIES)
        self.assertNotIn(Category.DRAW_OPEN_ABSENT, _INTEGRITY_CATEGORIES)
        report = report_for(documents)
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [], [f.render() for f in report.findings])
        self.assertIs(report.verdict(), Verdict.INCOMPLETE)
        self.assertIn("not evidence that the entry is wrong",
                      " ".join(f.message for f in report.of_kind(Kind.AVAILABILITY)))

    def test_an_open_that_cannot_be_read_is_not_run(self):
        for name, over in (("malformed", {"leafCount": 5}), ("unsupported", {"formatVersion": 5})):
            with self.subTest(open=name):
                documents = chain_of(follower(3, C, 2))
                documents[1].update(over)
                verdict = chain_verdict(documents)
                self.assertEqual(self.lifecycle(verdict), [])
                (item,) = [n for n in verdict.not_run if n.comparison == "draw"]
                self.assertEqual(item.seq, 3)
                self.assertIn("was not determined", item.message)

    def test_a_second_close_and_a_second_snapshot_are_one_problem_each(self):
        verdict = chain_verdict(chain_of(follower(3, C, 2), follower(4, C, 2),
                                         follower(5, S, 2), follower(6, S, 2)))
        self.assertEqual(self.lifecycle(verdict),
                         [(4, Category.DRAW_LIFECYCLE), (6, Category.DRAW_LIFECYCLE)])
        self.assertIn("a second draw_digital_close", verdict.problems[0].message)
        self.assertIn("a second draw_snapshot", verdict.problems[1].message)

    def test_a_snapshot_before_its_close_is_one_problem_at_the_snapshot(self):
        verdict = chain_verdict(chain_of(follower(3, S, 2), follower(4, C, 2)))
        self.assertEqual(self.lifecycle(verdict), [(3, Category.DRAW_LIFECYCLE)])
        self.assertIn("comes before its close", verdict.problems[0].message)

    def test_a_snapshot_with_no_close_in_a_gapless_readable_run_is_a_problem(self):
        verdict = chain_verdict(chain_of(follower(3, S, 2)))
        self.assertEqual(self.lifecycle(verdict), [(3, Category.DRAW_LIFECYCLE)])
        self.assertIn("has no close", verdict.problems[0].message)

    def test_a_snapshot_with_no_close_beside_an_unreadable_element_is_not_run(self):
        documents = chain_of(dict(e01_documents()[0], seq=3, formatVersion=5), follower(4, S, 2))
        verdict = chain_verdict(documents)
        self.assertEqual(self.lifecycle(verdict), [])
        (item,) = [n for n in verdict.not_run if n.comparison == "draw"]
        self.assertIn("could not be read", item.message)

    def test_a_snapshot_with_no_close_across_a_gap_is_the_gap_s_one_problem(self):
        documents = chain_of(follower(4, S, 2))
        verdict = chain_verdict(documents)
        self.assertEqual([p.category for p in verdict.problems], [Category.LINK])
        (item,) = [n for n in verdict.not_run if n.comparison == "draw"]
        self.assertIn("not contiguous", item.message)

    def test_an_unsupported_or_refused_follower_is_not_read(self):
        documents = chain_of(follower(3, C, 1), follower(4, S, 1))
        documents[2]["leafCount"] = 9      # refused: its drawOpenSeq is not read
        documents[3]["formatVersion"] = 5  # unsupported: nor is this one's
        verdict = chain_verdict(rehash(documents))
        self.assertEqual(self.lifecycle(verdict), [])
        self.assertEqual([n for n in verdict.not_run if n.comparison == "draw"], [])


# ---------------------------------------------------------------------------
# Every other reader of a close or a snapshot
# ---------------------------------------------------------------------------


class TestTheOtherReaders(unittest.TestCase):
    def entries(self):
        result = vector_run("E01")
        return result.entries

    def test_a_leaf_set_offered_for_either_fails_and_compares_nothing(self):
        for entry in self.entries()[2:]:
            with self.subTest(kind=entry.entry_type):
                document = {
                    "entryHash": entry.entry_hash, "leafCount": 0, "leafFormatVersion": 3,
                    "leafSetFormatVersion": 1, "leaves": [],
                    "merkleRoot": hashlib.sha256(b"").hexdigest(),
                    "publishedAt": entry.published_at, "salt": entry.salt_hex, "seq": entry.seq,
                }
                result = verify_leaf_set(parse_leaf_set(scj_bytes(document)), entry)
                self.assertEqual(result.outcome, LEAF_SET_FAILED)
                (finding,) = [f for f in result.findings if f.kind is Kind.INTEGRITY]
                self.assertIn("commits no leaves", finding.message)

    def test_a_found_proof_naming_either_is_malformed(self):
        for entry_document in vector_run("E01").artifacts.entries.parsed["entries"][2:]:
            with self.subTest(kind=entry_document["entryType"]):
                proof = {
                    "found": True, "proofFormatVersion": 1, "leafFormatVersion": 3,
                    "entry": dict(entry_document),
                    "leaf": {"editionId": "399ce242-4d3e-817c-8461-327f3f706db6", "serialNo": 7,
                             "issuedAt": 1792022400121, "artworkContentHash": "sha256:" + "ab" * 32,
                             "metadataContentHash": "sha256:" + "cd" * 32,
                             "holderCommitment": "ef" * 32},
                    "leafHash": entry_document["merkleRoot"], "leafIndex": 0, "treeSize": 0,
                    "auditPath": [], "leafSetSha256": "00" * 32,
                }
                result = proofs.classify_proof(proof, None, None)
                self.assertEqual(result.proof_class, proofs.MALFORMED)
                self.assertIn("commits no leaves", " ".join(f.message for f in result.findings))

    def test_C8_compares_their_salts_and_C5_derives_nothing(self):
        report = vector_run("E01").report
        self.assertIn("compared 4 salt(s)", report.conformance["C8"].detail)
        self.assertEqual(report.of_kind(Kind.CAPABILITY), [])

    def test_the_per_entry_line_names_what_each_commits_and_no_statistic(self):
        lines = vector_run("E01").report.lines
        (close,) = [l for l in lines if l.startswith("entry 3 is")]
        (snapshot,) = [l for l in lines if l.startswith("entry 4 is")]
        self.assertIn("draw_digital_close of the open at seq 2", close)
        self.assertIn("no mail-in entry", close)
        self.assertIn("draw_snapshot of the open at seq 2", snapshot)
        self.assertIn("frozen entry set", snapshot)
        for line in (close, snapshot):
            self.assertIn("not a supply count or an entry count", line)
            self.assertNotIn("holderCommitment is per", line)


# ---------------------------------------------------------------------------
# §9.6 and §9.2 over HTTPS: every draw entry's document, and no leaf set
# ---------------------------------------------------------------------------


class TestTheHttpsRouteOverSpec1_8sD07(unittest.TestCase):
    """D07's close and snapshot were not fetched by a 1.8 verifier. A 1.9 one
    asks §9.6 for both and §9.2 for neither (the B1 rule, extended)."""

    def setUp(self):
        source = os.path.join(ROOT, "fixtures", "spec-1.8", "d07-close-and-snapshot-unsupported")
        with open(os.path.join(source, "entries.json"), "rb") as handle:
            self.entries_body = handle.read()
        self.requested: List[str] = []
        original = fetch.http_get
        fetch.http_get = self.fake_get
        self.addCleanup(setattr, fetch, "http_get", original)

    def fake_get(self, url, timeout=30.0, max_bytes=0):
        path = url.split("https://example.test", 1)[1]
        self.requested.append(path)
        if path == "/api/transparency/entries":
            return self.entries_body, {}
        raise fetch.classify_status(404, url)

    def test_documents_for_all_three_and_a_leaf_set_for_the_daily_root_only(self):
        report = verify_artifacts(load_from_https("https://example.test"))
        self.assertEqual([p for p in self.requested if "commitments" in p],
                         ["/api/transparency/commitments/%d" % s for s in (2, 3, 4)])
        self.assertEqual([p for p in self.requested if "leaf-sets" in p],
                         ["/api/transparency/leaf-sets/1"])
        self.assertEqual(fetch.leafless_seqs(json.loads(self.entries_body)), {2, 3, 4})
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [])
        self.assertEqual(report.of_kind(Kind.CAPABILITY), [])
        self.assertIs(report.verdict(), Verdict.INCOMPLETE)


if __name__ == "__main__":
    unittest.main()
