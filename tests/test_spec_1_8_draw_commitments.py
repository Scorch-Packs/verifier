# -*- coding: utf-8 -*-
"""SPEC 1.8 §6.2f and §9.6 — ``draw_open`` and its commitment document.

Two halves. The first points the verifier at every directory of
``fixtures/spec-1.8/`` and holds what it says to ``MANIFEST.json``'s ``expect``
block, the way ``tests/test_spec_1_7_conformance.py`` does for 1.7: every
expected value is read from the manifest when the test runs, and nothing in
``verifier/`` knows a vector's name. A key the manifest omits is NOT SPECIFIED
by that vector — the manifest says so in ``omissionRule``.

**SPEC 1.9 changed what a verifier says about one of these directories, and not
its bytes.** D07's close and snapshot were capability findings to a 1.8
verifier; 1.9 implements both types, so they are supported and reproduce, the
document offered for the close is a failed binding and the snapshot's missing
one is availability. That expectation is read from
``fixtures/spec-1.9/MANIFEST.json``'s ``supersedes`` block and replaces the 1.8
one here; ``fixtures/spec-1.8/`` is unchanged, byte for byte, and
:class:`TestTheOneSupersededExpectation` pins that only D07 moved.

The second covers from the prose what a directory of documents cannot reach:
the HTTPS route and its failures, the read bound, the order of questions inside
one document, a document offered where none is owed, a leaf set or a proof bound
to a ``draw_open``, and the readers beside C11 (C5, C8, the per-entry lines)
that a new type with no leaves could have tripped.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from typing import Any, Dict, List

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from verifier import commitment_document as commitments  # noqa: E402
from verifier import fetch  # noqa: E402
from verifier import proof as proofs  # noqa: E402
from verifier.__main__ import main, verify_artifacts  # noqa: E402
from verifier.canonical_json import scj_bytes  # noqa: E402
from verifier.chain import (  # noqa: E402
    CARD_ISSUANCE,
    DRAW_OPEN,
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
from verifier.fetch import load_from_directory, load_from_https  # noqa: E402
from verifier.leafset import FAILED as LEAF_SET_FAILED, parse_leaf_set, verify_leaf_set  # noqa: E402
from verifier.report import EXIT_CODES, Kind, Status, Verdict  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS = os.path.join(ROOT, "fixtures", "spec-1.8")
SPEC = os.path.join(ROOT, "SPEC.md")

with open(os.path.join(VECTORS, "MANIFEST.json"), "rb") as _handle:
    MANIFEST = json.loads(_handle.read().decode("utf-8"))

EXPECT_1_8 = {vector["id"]: vector["expect"] for vector in MANIFEST["vectors"]}
with open(os.path.join(ROOT, "fixtures", "spec-1.9", "MANIFEST.json"), "rb") as _handle:
    SUPERSEDES = json.loads(_handle.read().decode("utf-8"))["supersedes"]
for _vector in MANIFEST["vectors"]:
    if _vector["id"] in SUPERSEDES["vectors"]:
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
INTEGRITY_CATEGORIES = (Category.LINK, Category.ORDER, Category.MALFORMED, Category.HASH)


def _spec() -> str:
    with open(SPEC, "rb") as handle:
        return handle.read().decode("utf-8")


def bind_all(artifacts, entries, classes) -> Dict[int, Any]:
    """The per-seq outcomes ``verify_artifacts`` folds into C11: an owed
    document for every supported entry whose type commits one, and the stray
    rule for every document offered anywhere else."""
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
                etag=None if document is None else document.etag,
            )
    for seq, document in offered.items():
        results[seq] = commitments.verify_stray_commitment_document(
            seq, by_seq.get(seq), document.origin
        )
    return results


class Run:
    def __init__(self, vector):
        self.vector = vector
        directory = os.path.join(VECTORS, vector["dir"])
        self.artifacts = load_from_directory(directory)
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


def draw_open_vector(vector_id: str) -> Run:
    for result in runs():
        if result.vector["id"] == vector_id:
            return result
    raise AssertionError(vector_id)


def honest():
    """D01's entry and its document's bytes."""
    result = draw_open_vector("D01")
    entry = result.entries[1]
    raw = result.artifacts.commitments[0].raw
    return entry, raw


def honest_object() -> Dict[str, Any]:
    _entry, raw = honest()
    return json.loads(raw.decode("utf-8"))


def entry_committing(raw: bytes, **over):
    """D01's entry with its slot set to SHA256(raw) and its hash recomputed, so
    the entry itself is coherent and reproduces."""
    base = dict(draw_open_vector("D01").artifacts.entries.parsed["entries"][1])
    base.update(merkleRoot=hashlib.sha256(raw).hexdigest(), **over)
    entry = parse_entry(base)
    base["entryHash"] = entry_hash(entry)
    return parse_entry(base)


def raw_json(document) -> bytes:
    """The SCJ spelling for documents with ASCII keys — and, unlike
    ``scj_bytes``, it will write an integer SCJ refuses, which is what a test
    of the reader's range check needs."""
    return json.dumps(document, separators=(",", ":"), ensure_ascii=False,
                      sort_keys=True).encode("utf-8")


def bind(raw: bytes, entry=None, **kwargs):
    entry = entry if entry is not None else entry_committing(raw)
    return commitments.verify_commitment_document(entry, raw, "doc", **kwargs)


def kinds(result) -> List[Kind]:
    return [f.kind for f in result.findings if f.kind is not Kind.NOTE]


# ---------------------------------------------------------------------------
# The vectors are the ones the specification prints, and complete
# ---------------------------------------------------------------------------


class TestTheVectorsAreTheOnesSection13_13Prints(unittest.TestCase):
    def test_the_manifest_holds_every_row_of_section_13_13_in_order(self):
        section = _spec().split("### 13.13 Draw commitments (1.8)", 1)[1]
        rows = re.findall(r"^\| \*\*(D\d\d[a-z]?)\*\* \|", section, re.M)
        self.assertGreaterEqual(len(rows), 10, "§13.13's table was not found")
        self.assertEqual([v["id"] for v in MANIFEST["vectors"]], rows)

    def test_every_directory_holds_exactly_the_files_the_manifest_lists_with_their_bytes(self):
        for vector in MANIFEST["vectors"]:
            with self.subTest(vector=vector["id"]):
                directory = os.path.join(VECTORS, vector["dir"])
                self.assertEqual(sorted(os.listdir(directory)), sorted(vector["files"]))
                for name, digest in vector["files"].items():
                    with open(os.path.join(directory, name), "rb") as handle:
                        self.assertEqual(hashlib.sha256(handle.read()).hexdigest(), digest)

    def test_every_commitment_file_was_loaded_and_is_one_the_manifest_classes(self):
        for result in runs():
            with self.subTest(vector=result.vector["id"]):
                loaded = sorted(os.path.basename(d.origin) for d in result.artifacts.commitments)
                listed = sorted(c["file"] for c in result.expect["commitments"] if "file" in c)
                self.assertEqual(loaded, listed)

    def test_the_document_and_the_preimage_section_13_13_prints(self):
        section = _spec().split("### 13.13 Draw commitments (1.8)", 1)[1]
        _entry, raw = honest()
        documents = MANIFEST["documents"]
        self.assertIn(raw.decode("utf-8"), section)
        self.assertEqual(documents["honest"]["text"].encode("utf-8"), raw)
        self.assertEqual(len(raw), documents["honest"]["length"])
        self.assertIn("%d bytes" % len(raw), section)
        self.assertIn("-> " + hashlib.sha256(raw).hexdigest(), section)
        (vector,) = MANIFEST["hashVectors"]
        self.assertIn("entryHash -> " + vector["sha256"], section)
        for _label, segment in vector["segments"]:
            self.assertIn(segment, section)


# ---------------------------------------------------------------------------
# Every entry, every commitment, every report
# ---------------------------------------------------------------------------


class TestEveryVectorIsWhatTheManifestSays(unittest.TestCase):
    def test_every_element_receives_its_class_and_supported_ones_reproduce(self):
        for result in runs():
            for index, want in enumerate(result.expect["entries"]):
                with self.subTest(vector=result.vector["id"], seq=want["seq"]):
                    entry = result.entries[index]
                    self.assertEqual(entry.seq, want["seq"])
                    self.assertEqual(result.chain.classes[index], ENTRY_CLASSES[want["cls"]])
                    if want["cls"] == "SUPPORTED":
                        self.assertEqual(entry_hash(entry), want["recomputedEntryHash"])
                        self.assertEqual(entry.entry_hash, want["publishedEntryHash"])
                    if "publisherHash" in want:
                        self.assertEqual(entry.entry_hash, want["publisherHash"])

    def test_the_chain_problem_count(self):
        for result in runs():
            with self.subTest(vector=result.vector["id"]):
                integrity = [p for p in result.chain.problems if p.category in INTEGRITY_CATEGORIES]
                self.assertEqual(len(integrity), result.expect["chainIntegrityProblems"])

    def test_every_commitment_outcome(self):
        seen = set()
        for result in runs():
            for want in result.expect["commitments"]:
                with self.subTest(vector=result.vector["id"], seq=want["seq"]):
                    binding = result.bindings[want["seq"]]
                    self.assertEqual(binding.outcome, OUTCOMES[want["outcome"]])
                    if "documentSha256" in want:
                        self.assertEqual(binding.digest_hex, want["documentSha256"])
                    seen.add(want["outcome"])
                self.assertEqual(sorted(result.bindings), sorted(c["seq"] for c in result.expect["commitments"]))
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
                if "FAILED" in outcomes:
                    self.assertIs(status, Status.FAILED)
                elif "BOUND" in outcomes:
                    self.assertIs(status, Status.CHECKED)
                else:
                    self.assertIs(status, Status.NOT_EXERCISED)

    def test_the_command_line_gives_every_vector_its_exit_code(self):
        for vector in MANIFEST["vectors"]:
            directory = os.path.join(VECTORS, vector["dir"])
            for extra in ([], ["--json"]):
                with self.subTest(vector=vector["id"], json=bool(extra)):
                    out = io.StringIO()
                    with contextlib.redirect_stdout(out):
                        code = main(["--dir", directory] + extra)
                    self.assertEqual(code, EXIT_CODES[Verdict(vector["expect"]["referenceVerdict"])])

    def test_the_draw_open_preimage_segment_for_segment(self):
        (vector,) = MANIFEST["hashVectors"]
        entry = parse_entry(dict(vector["fields"]))
        preimage = entry_preimage(entry)
        self.assertEqual(preimage.hex(), "".join(seg for _l, seg in vector["segments"]))
        self.assertEqual(len(preimage), vector["length"])
        self.assertEqual(entry_hash(entry), vector["sha256"])
        self.assertEqual(preimage[15 + 32 + 32 + 8 * 3 + 4], 2, "draw_open hashes as byte 2")


# ---------------------------------------------------------------------------
# §6.2f — the entry
# ---------------------------------------------------------------------------


class TestTheDrawOpenEntry(unittest.TestCase):
    def setUp(self):
        self.base = dict(draw_open_vector("D01").artifacts.entries.parsed["entries"][1])

    def classify(self, **over):
        document = dict(self.base, **over)
        try:
            entry = parse_entry(document)
        except EntryError:
            return MALFORMED
        return classify_entry(entry).kind

    def test_it_is_implemented_at_format_4_and_commits_a_document_and_no_leaves(self):
        self.assertIn(DRAW_OPEN, ENTRY_TYPES_BY_FORMAT[4])
        self.assertTrue(commits_document(4, DRAW_OPEN))
        self.assertIsNone(leaf_format_for(4, DRAW_OPEN))
        self.assertFalse(commits_document(4, CARD_ISSUANCE))
        self.assertEqual(self.classify(), SUPPORTED)

    def test_each_rule_of_the_type_is_malformed_when_broken(self):
        for over in (
            {"leafCount": 1},
            {"tierStats": None},
            {"tierStats": [{"tier": "common", "cards": 1, "distinctHolders": 0,
                            "topHolderCards": 0, "companyCards": 0}]},
            {"drawOpenSeq": 1},
            {"drawOpenSeq": None},
            {"correctsSeq": 1},
            {"correctionReason": "x"},
            {"salt": "ab" * 15},
        ):
            with self.subTest(over=over):
                self.assertEqual(self.classify(**over), MALFORMED)

    def test_drawOpenSeq_is_required_not_derived(self):
        document = {k: v for k, v in self.base.items() if k != "drawOpenSeq"}
        verdict = classify_entry(parse_entry(document))
        self.assertEqual(verdict.kind, MALFORMED)
        # The sentence, not just the member: the value check below it would also
        # refuse an absent member, and say the wrong thing about why (a mutant
        # removing this guard survived a test that asked only for the name).
        self.assertIn("MUST publish drawOpenSeq", verdict.why)
        self.assertIn("rather than deriving it", verdict.why)

    def test_a_draw_open_at_a_closed_format_is_malformed(self):
        self.assertEqual(self.classify(formatVersion=3), MALFORMED)

    def test_close_and_snapshot_were_capability_and_are_implemented_since_1_9(self):
        """1.8 kept both types capability findings; SPEC 1.9 §6.2h and §6.2i
        implement them, and the rest of their tests are in
        ``tests/test_spec_1_9_close_and_snapshot.py``."""
        for entry_type in ("draw_digital_close", "draw_snapshot"):
            with self.subTest(entry_type=entry_type):
                self.assertEqual(self.classify(entryType=entry_type, drawOpenSeq=1), SUPPORTED)
                self.assertTrue(commits_document(4, entry_type))
                self.assertIsNone(leaf_format_for(4, entry_type))


# ---------------------------------------------------------------------------
# §6.2f — the document, in the order of questions
# ---------------------------------------------------------------------------


class TestTheDocumentsOrderOfQuestions(unittest.TestCase):
    def test_the_honest_document_binds(self):
        entry, raw = honest()
        result = commitments.verify_commitment_document(entry, raw, "doc")
        self.assertEqual(result.outcome, commitments.BOUND)
        self.assertEqual(kinds(result), [])
        self.assertEqual(result.document.prize_arv_cents, "12999")

    def test_bytes_that_do_not_hash_to_the_slot_are_one_finding_and_never_read(self):
        entry, _raw = honest()
        result = commitments.verify_commitment_document(entry, b"\xff not json", "doc")
        self.assertEqual(result.outcome, commitments.FAILED)
        self.assertEqual(kinds(result), [Kind.INTEGRITY])
        self.assertNotIn("malformed", result.findings[-1].message)

    def test_committed_bytes_that_are_not_a_json_object_are_malformed(self):
        for raw in (b"\xff not json", b"[1,2]", b'"draw_open"', b"null"):
            with self.subTest(raw=raw):
                result = bind(raw)
                self.assertEqual(result.outcome, commitments.FAILED)
                self.assertIn("malformed", result.findings[-1].message)

    def test_the_frozen_envelope_then_the_version_gate(self):
        base = honest_object()
        for over, outcome in (
            ({"commitment": "draw_close"}, commitments.FAILED),
            ({"commitment": 1}, commitments.FAILED),
            ({"documentVersion": 0}, commitments.FAILED),
            ({"documentVersion": "1"}, commitments.FAILED),
            ({"documentVersion": True}, commitments.FAILED),
            ({"documentVersion": 1 << 53}, commitments.FAILED),
            ({"documentVersion": 2}, commitments.INCOMPLETE),
            ({"documentVersion": 7, "anything": "goes"}, commitments.INCOMPLETE),
        ):
            with self.subTest(over=over):
                result = bind(raw_json(dict(base, **over)))
                self.assertEqual(result.outcome, outcome)
        missing = {k: v for k, v in base.items() if k != "commitment"}
        self.assertEqual(bind(scj_bytes(missing)).outcome, commitments.FAILED)

    def test_an_unknown_document_version_is_capability_and_never_integrity(self):
        result = bind(scj_bytes(dict(honest_object(), documentVersion=2)))
        self.assertEqual(kinds(result), [Kind.CAPABILITY])

    def test_every_member_and_type_rule(self):
        base = honest_object()
        terms = base["terms"]
        cases = [
            {k: v for k, v in base.items() if k != "rulesContentHash"},
            {k: v for k, v in base.items() if k != "terms"},
            dict(base, extra=1),
            dict(base, rulesContentHash="sha256:" + "AB" * 32),
            dict(base, rulesContentHash="ab" * 32),
            dict(base, terms=[]),
            dict(base, terms={k: v for k, v in terms.items() if k != "prizeDescription"}),
            dict(base, terms=dict(terms, extra=None)),
            dict(base, terms=dict(terms, prizeArvCents=12999)),
            dict(base, terms=dict(terms, prizeArvCents="012999")),
            dict(base, terms=dict(terms, prizeArvCents="+12999")),
            dict(base, terms=dict(terms, prizeArvCents="-0")),
            dict(base, terms=dict(terms, prizeArvCents="1 2")),
            dict(base, terms=dict(terms, entriesCloseAtMs=-1)),
            dict(base, terms=dict(terms, entriesCloseAtMs=1 << 53)),
            dict(base, terms=dict(terms, entriesCloseAtMs=None)),
            dict(base, terms=dict(terms, entriesCloseAtMs=True)),
            dict(base, terms=dict(terms, mailReceiptDeadlineAtMs="soon")),
            dict(base, terms=dict(terms, prizeDescription=None)),
        ]
        for document in cases:
            with self.subTest(document=document):
                result = bind(raw_json(document))
                self.assertEqual(result.outcome, commitments.FAILED)
                self.assertEqual(kinds(result), [Kind.INTEGRITY])

    def test_the_values_the_type_permits(self):
        base = honest_object()
        terms = base["terms"]
        for over in (
            {"mailReceiptDeadlineAtMs": None},
            {"prizeArvCents": "0"},
            {"prizeArvCents": "-5"},
            {"prizeDescription": ""},
            {"entriesCloseAtMs": 0},
        ):
            with self.subTest(over=over):
                result = bind(scj_bytes(dict(base, terms=dict(terms, **over))))
                self.assertEqual(result.outcome, commitments.BOUND, result.findings)

    def test_the_bytes_must_be_the_SCJ_serialization_of_what_they_say(self):
        base = honest_object()
        honest_bytes = scj_bytes(base)
        text = honest_bytes.decode("utf-8")
        for spelling in (
            json.dumps(base).encode("utf-8"),                       # whitespace, escaped é
            json.dumps(base, separators=(",", ":")).encode("utf-8"),  # ensure_ascii
            honest_bytes + b"\n",
            b"\xef\xbb\xbf" + honest_bytes,
            ('{"commitment":"draw_open",' + text[1:]).encode("utf-8"),  # a repeated member
        ):
            with self.subTest(spelling=spelling[:40]):
                result = bind(spelling)
                self.assertEqual(result.outcome, commitments.FAILED)
                self.assertEqual(kinds(result), [Kind.INTEGRITY])

    def test_an_ETag_that_disagrees_is_a_note_and_the_binding_still_holds(self):
        entry, raw = honest()
        result = commitments.verify_commitment_document(entry, raw, "doc", etag="00" * 32)
        self.assertEqual(result.outcome, commitments.BOUND)
        self.assertEqual(kinds(result), [])
        self.assertTrue(any("TRANSPORT METADATA" in f.message for f in result.findings))

    def test_nothing_obtained_is_availability_once(self):
        entry, _raw = honest()
        result = commitments.verify_commitment_document(entry, None, "doc")
        self.assertEqual((result.outcome, kinds(result)), (commitments.UNAVAILABLE, [Kind.AVAILABILITY]))
        reported = commitments.verify_commitment_document(entry, None, "doc", unobtained="404")
        self.assertEqual((reported.outcome, reported.findings), (commitments.UNAVAILABLE, []))

    def test_a_document_beyond_the_read_bound_is_not_obtained(self):
        entry, _raw = honest()
        big = b" " * (commitments.MAX_COMMITMENT_DOCUMENT_BYTES + 1)
        result = commitments.verify_commitment_document(entry, big, "doc")
        self.assertEqual((result.outcome, kinds(result)), (commitments.UNAVAILABLE, [Kind.AVAILABILITY]))
        at_bound = b" " * commitments.MAX_COMMITMENT_DOCUMENT_BYTES
        self.assertEqual(commitments.verify_commitment_document(entry, at_bound, "doc").outcome,
                         commitments.FAILED)
        self.assertGreaterEqual(commitments.MAX_COMMITMENT_DOCUMENT_BYTES, 1 << 20)

    def test_diagnostics_never_echo_the_document_and_stay_bounded(self):
        """Shown cut, in the new reader: a hostile member name or prize
        text must not make a finding grow with it."""
        base = honest_object()
        huge = "x" * 400_000    # twice over, still inside the 1 MiB read bound
        for document in (dict(base, **{huge: 1}),
                         dict(base, terms=dict(base["terms"], prizeDescription=huge, **{huge: 1}))):
            with self.subTest(size=len(scj_bytes(document))):
                result = bind(scj_bytes(document))
                self.assertEqual(result.outcome, commitments.FAILED)
                for finding in result.findings:
                    self.assertLess(len(finding.message), 2000)
        entry, raw = honest()
        result = commitments.verify_commitment_document(entry, raw, "doc")
        for finding in result.findings:
            self.assertNotIn("One sealed display box", finding.message)


class TestADocumentOfferedWhereNoneIsOwed(unittest.TestCase):
    def test_for_an_entry_whose_type_commits_none_it_is_integrity(self):
        v04 = os.path.join(ROOT, "fixtures", "spec-1.7", "v04-format4-card-issuance")
        artifacts = load_from_directory(v04)
        entries, _r, _n = parse_entries(artifacts.entries.parsed)
        card = next(e for e in entries if e.entry_type == CARD_ISSUANCE)
        result = commitments.verify_stray_commitment_document(card.seq, card, "doc")
        self.assertEqual((result.outcome, kinds(result)), (commitments.FAILED, [Kind.INTEGRITY]))

    def test_with_no_entry_at_that_seq_it_is_availability(self):
        result = commitments.verify_stray_commitment_document(9, None, "doc")
        self.assertEqual((result.outcome, kinds(result)), (commitments.UNAVAILABLE, [Kind.AVAILABILITY]))

    def test_for_a_refused_entry_nothing_is_compared_and_nothing_is_added(self):
        result = draw_open_vector("D04a").bindings[2]
        self.assertEqual((result.outcome, kinds(result)), (commitments.INCOMPLETE, []))


# ---------------------------------------------------------------------------
# §9.6 — obtaining the document
# ---------------------------------------------------------------------------


class TestTheDirectoryConvention(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="scorch-commitment-")
        self.addCleanup(shutil.rmtree, self.directory, ignore_errors=True)
        source = os.path.join(VECTORS, "d01-draw-open-bound")
        shutil.copy(os.path.join(source, "entries.json"), self.directory)

    def write(self, name: str, data: bytes) -> None:
        with open(os.path.join(self.directory, name), "wb") as handle:
            handle.write(data)

    def test_bytes_that_do_not_parse_are_still_the_artifact_and_fail_the_digest(self):
        self.write("commitment-2.json", b"\x00\xff garbage")
        report = verify_artifacts(load_from_directory(self.directory))
        self.assertTrue(report.of_kind(Kind.INTEGRITY))
        self.assertIs(report.conformance["C11"].status, Status.FAILED)

    def test_a_file_beyond_the_bound_is_not_obtained_and_reported_once(self):
        self.write("commitment-2.json", b" " * (commitments.MAX_COMMITMENT_DOCUMENT_BYTES + 1))
        report = verify_artifacts(load_from_directory(self.directory))
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [])
        self.assertEqual(len(report.of_kind(Kind.AVAILABILITY)), 1)
        self.assertIs(report.verdict(), Verdict.INCOMPLETE)

    def test_a_name_with_a_leading_zero_is_not_the_convention(self):
        _entry, raw = honest()
        self.write("commitment-02.json", raw)
        artifacts = load_from_directory(self.directory)
        self.assertEqual(artifacts.commitments, [])

    def test_a_second_document_for_one_seq_is_a_usage_finding(self):
        _entry, raw = honest()
        self.write("commitment-2.json", raw)
        os.makedirs(os.path.join(self.directory, "copy"))
        self.write(os.path.join("copy", "commitment-2.json"), raw)
        artifacts = load_from_directory(self.directory)
        self.assertEqual(len(artifacts.commitments), 1)
        self.assertTrue(any(f.kind is Kind.USAGE for f in artifacts.findings))


class TestTheHttpsRoute(unittest.TestCase):
    """§9.6 over HTTPS, against SPEC 1.9's E01 — an open, a close and a snapshot
    — because since 1.9 every draw entry owes a document. Until 1.9 this ran
    over D07, whose close and snapshot were capability findings and were not
    fetched; ``test_spec_1_9_close_and_snapshot`` keeps the D07 case."""

    def setUp(self):
        source = os.path.join(ROOT, "fixtures", "spec-1.9", "e01-open-close-snapshot-bound")
        with open(os.path.join(source, "entries.json"), "rb") as handle:
            self.entries_body = handle.read()
        self.documents = {}
        for seq in (2, 3, 4):
            with open(os.path.join(source, "commitment-%d.json" % seq), "rb") as handle:
                self.documents[seq] = handle.read()
        self.document = self.documents[2]
        self.requested: List[str] = []
        self.status_for_commitment = None
        original = fetch.http_get
        fetch.http_get = self.fake_get
        self.addCleanup(setattr, fetch, "http_get", original)

    def fake_get(self, url, timeout=30.0, max_bytes=0):
        self.requested.append((url, max_bytes))
        if url.endswith("/api/transparency/entries"):
            return self.entries_body, {}
        if "/api/transparency/commitments/" in url:
            if self.status_for_commitment is not None:
                raise fetch.classify_status(self.status_for_commitment, url)
            document = self.documents[int(url.rsplit("/", 1)[1])]
            return document, {"etag": '"%s"' % hashlib.sha256(document).hexdigest()}
        raise fetch.classify_status(404, url)

    def commitment_requests(self):
        return [(u.split("/api/transparency/")[-1], m) for u, m in self.requested if "commitments" in u]

    def test_every_draw_entry_is_fetched_at_its_path_under_the_bound(self):
        artifacts = load_from_https("https://example.test")
        bound = commitments.MAX_COMMITMENT_DOCUMENT_BYTES
        self.assertEqual(
            self.commitment_requests(),
            [("commitments/2", bound), ("commitments/3", bound), ("commitments/4", bound)],
        )
        self.assertEqual(
            [(d.seq, d.etag) for d in artifacts.commitments],
            [(seq, hashlib.sha256(self.documents[seq]).hexdigest()) for seq in (2, 3, 4)],
        )
        report = verify_artifacts(artifacts)
        self.assertIs(report.conformance["C11"].status, Status.CHECKED)
        self.assertIn("3 bound", report.conformance["C11"].detail)
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [])

    def test_a_404_is_availability_reported_once_and_never_integrity(self):
        for status in (404, 503, 500):
            with self.subTest(status=status):
                self.requested = []
                self.status_for_commitment = status
                report = verify_artifacts(load_from_https("https://example.test"))
                self.assertEqual(report.of_kind(Kind.INTEGRITY), [])
                for seq in (2, 3, 4):
                    about = [
                        f for f in report.of_kind(Kind.AVAILABILITY)
                        if "commitments/%d" % seq in f.where
                    ]
                    self.assertEqual(len(about), 1, [f.render() for f in report.findings])
                self.assertIs(report.verdict(), Verdict.INCOMPLETE)

    def test_an_explicit_seq_list_bounds_the_fetch(self):
        load_from_https("https://example.test", seqs=[1])
        self.assertEqual(self.commitment_requests(), [])

    def test_no_leaf_set_is_requested_for_any_draw_entry(self):
        """The B1 rule, which SPEC 1.9 extends to the close and the snapshot:
        neither commits leaves, so neither has a §9.2 leaf set to ask for."""
        report = verify_artifacts(load_from_https("https://example.test"))
        leaf_sets = [u.split("/api/transparency/")[-1] for u, _m in self.requested if "leaf-sets" in u]
        self.assertEqual(leaf_sets, ["leaf-sets/1"])
        self.assertIs(report.verdict(), Verdict.INCOMPLETE)
        self.assertEqual(report.of_kind(Kind.CAPABILITY), [])


class TestAConformingOriginCarryingADrawOpen(unittest.TestCase):
    """The positive control for the HTTPS path: an origin serving exactly
    what SPEC 1.8 says exists — D01's entries, the zero-leaf leaf set of its
    ``daily_root`` (V04's, the same entry), an empty §9.4 bundle per entry and
    the §9.6 document — and answering 404 to anything else. It FAILS the test on
    a request for the ``draw_open``'s leaf set, which §6.2f and §7.3 say cannot
    exist, so the verdict below is reached only by not asking for it."""

    def setUp(self):
        self.d01 = load_from_directory(os.path.join(VECTORS, "d01-draw-open-bound"))
        v04 = os.path.join(ROOT, "fixtures", "spec-1.7", "v04-format4-card-issuance")
        with open(os.path.join(v04, "leaf-set-1.json"), "rb") as handle:
            self.leaf_set_1 = handle.read()
        self.document = self.d01.commitments[0].raw
        self.by_seq = {e["seq"]: e for e in self.d01.entries.parsed["entries"]}
        self.requested: List[str] = []
        original = fetch.http_get
        fetch.http_get = self.fake_get
        self.addCleanup(setattr, fetch, "http_get", original)

    def fake_get(self, url, timeout=30.0, max_bytes=0):
        path = url.split("https://example.test", 1)[1]
        self.requested.append(path)
        if path == "/api/transparency/entries":
            return self.d01.entries.raw, {}
        if path == "/api/transparency/leaf-sets/1":
            return self.leaf_set_1, {"etag": '"%s"' % hashlib.sha256(self.leaf_set_1).hexdigest()}
        if path == "/api/transparency/leaf-sets/2" and self.by_seq[2]["entryType"] == DRAW_OPEN:
            self.fail("a leaf set was requested for seq 2, a draw_open, which commits no leaves")
        if path in ("/api/transparency/anchors/1", "/api/transparency/anchors/2"):
            entry = self.by_seq[int(path.rsplit("/", 1)[1])]
            bundle = {"bundleFormatVersion": 1, "anchors": [],
                      "entry": {"seq": entry["seq"], "entryHash": entry["entryHash"]}}
            return scj_bytes(bundle), {}
        if path == "/api/transparency/commitments/2" and self.document is not None:
            return self.document, {"etag": '"%s"' % hashlib.sha256(self.document).hexdigest()}
        raise fetch.classify_status(404, url)

    def test_it_verifies(self):
        report = verify_artifacts(load_from_https("https://example.test"))
        self.assertEqual(
            self.requested,
            ["/api/transparency/pull-rates",
             "/api/transparency/entries",
             "/api/transparency/leaf-sets/1", "/api/transparency/anchors/1",
             "/api/transparency/anchors/2",
             "/api/transparency/commitments/2"],
        )
        self.assertEqual([f.render() for f in report.findings if f.kind is not Kind.NOTE], [])
        for check in ("C1", "C3", "C11"):
            self.assertIs(report.conformance[check].status, Status.CHECKED, check)
        self.assertIs(report.verdict(), Verdict.VERIFIED)

    def test_the_document_answering_404_is_the_one_availability_finding(self):
        self.document = None
        report = verify_artifacts(load_from_https("https://example.test"))
        self.assertEqual([f.where for f in report.of_kind(Kind.AVAILABILITY)],
                         ["https://example.test/api/transparency/commitments/2"])
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [])
        self.assertIs(report.verdict(), Verdict.INCOMPLETE)

    def test_a_changed_byte_in_the_document_is_integrity(self):
        self.document = self.document.replace(b"documentVersion", b"documentVersioN")
        report = verify_artifacts(load_from_https("https://example.test"))
        self.assertEqual(len(report.of_kind(Kind.INTEGRITY)), 1)
        self.assertIs(report.conformance["C11"].status, Status.FAILED)
        self.assertIs(report.verdict(), Verdict.FAILED)

    def test_a_card_issuance_still_has_its_leaf_set_requested(self):
        v04 = load_from_directory(
            os.path.join(ROOT, "fixtures", "spec-1.7", "v04-format4-card-issuance"))
        self.d01.entries = v04.entries
        self.by_seq = {e["seq"]: e for e in v04.entries.parsed["entries"]}
        load_from_https("https://example.test")
        self.assertEqual([p for p in self.requested if "leaf-sets" in p],
                         ["/api/transparency/leaf-sets/1", "/api/transparency/leaf-sets/2"])

    def test_a_seq_some_other_element_claims_is_still_asked_for(self):
        entries = self.d01.entries.parsed["entries"]
        claimed = dict(entries[0], seq=2)
        self.assertEqual(fetch.leafless_seqs({"entries": entries}), {2})
        self.assertEqual(fetch.leafless_seqs({"entries": entries + [claimed]}), set())
        self.assertEqual(fetch.leafless_seqs(entries), {2})


# ---------------------------------------------------------------------------
# Every other reader meets a type with no leaves without falling over
# ---------------------------------------------------------------------------


class TestTheOtherReadersOfADrawOpen(unittest.TestCase):
    def test_a_leaf_set_offered_for_a_draw_open_fails_and_compares_nothing(self):
        entry, _raw = honest()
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

    def test_a_found_proof_naming_a_draw_open_is_malformed(self):
        entry_document = dict(draw_open_vector("D01").artifacts.entries.parsed["entries"][1])
        proof = {
            "found": True, "proofFormatVersion": 1, "leafFormatVersion": 3,
            "entry": entry_document,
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

    def test_C5_derives_nothing_for_a_draw_open_and_says_no_capability(self):
        directory = os.path.join(VECTORS, "d01-draw-open-bound")
        report = verify_artifacts(load_from_directory(directory),
                                  holder_ids=["0198f0c1-2a3b-7c4d-8e5f-6a7b8c9d0e1f"])
        self.assertEqual(report.of_kind(Kind.CAPABILITY), [])
        self.assertIs(report.verdict(), Verdict.VERIFIED)

    def test_C8_compares_a_draw_opens_salt(self):
        report = draw_open_vector("D01").report
        self.assertIn("compared 2 salt(s)", report.conformance["C8"].detail)

    def test_the_per_entry_line_claims_no_commitment_regime_and_no_statistics(self):
        report = draw_open_vector("D01").report
        (line,) = [l for l in report.lines if l.startswith("entry 2 is")]
        self.assertIn("draw_open", line)
        self.assertNotIn("holderCommitment is per", line)
        self.assertFalse(any("entry 2 publishes per-tier statistics" in f.message
                             for f in report.findings))


class TestFormat4CardIssuanceIsUnchanged(unittest.TestCase):
    def test_V04_verifies_as_before_and_owes_no_document(self):
        v04 = os.path.join(ROOT, "fixtures", "spec-1.7", "v04-format4-card-issuance")
        report = verify_artifacts(load_from_directory(v04))
        self.assertIs(report.verdict(), Verdict.VERIFIED)
        self.assertIs(report.conformance["C11"].status, Status.NOT_EXERCISED)
        self.assertIn("no supported entry", report.conformance["C11"].detail)
        self.assertEqual(report.of_kind(Kind.AVAILABILITY), [])
        self.assertEqual(leaf_format_for(4, CARD_ISSUANCE), 3)


class TestTheOneSupersededExpectation(unittest.TestCase):
    """SPEC 1.9 restates what a verifier says about exactly one 1.8 directory,
    and no other. A supersession list that grew silently would let any 1.8
    expectation be rewritten by adding a key."""

    def test_only_D07_is_superseded(self):
        self.assertEqual(sorted(SUPERSEDES["vectors"]), ["D07"])
        self.assertEqual(sorted(SUPERSEDES), ["note", "vectors"])

    def test_D07_was_capability_and_is_integrity_and_availability(self):
        before, after = EXPECT_1_8["D07"], SUPERSEDES["vectors"]["D07"]
        for seq in (3, 4):
            self.assertEqual(before["entries"][seq - 1]["cls"], "UNSUPPORTED_TYPE")
            self.assertEqual(after["entries"][seq - 1]["cls"], "SUPPORTED")
            # The hash 1.8 recorded from the publisher's encoder, and did not
            # compute, is the hash 1.9 computes.
            self.assertEqual(
                after["entries"][seq - 1]["recomputedEntryHash"],
                before["entries"][seq - 1]["publisherHash"],
            )
        self.assertEqual((before["capability"], after["capability"]), (True, False))
        self.assertEqual((before["integrity"], after["integrity"]), (False, True))
        self.assertEqual((before["referenceVerdict"], after["referenceVerdict"]), ("INCOMPLETE", "FAILED"))
        self.assertEqual(before["chainIntegrityProblems"], after["chainIntegrityProblems"])
        # The open's own binding did not move.
        self.assertEqual(before["commitments"][0]["outcome"], after["commitments"][0]["outcome"])

    def test_the_specification_says_so_in_D07_s_row(self):
        (row,) = [line for line in _spec().splitlines() if line.startswith("| **D07** |")]
        self.assertIn("**1.8:**", row)
        self.assertIn("**1.9:**", row)

    def test_the_1_8_directories_are_the_bytes_1_8_lists(self):
        """Superseding an expectation never touched a fixture."""
        for vector in MANIFEST["vectors"]:
            for name, digest in vector["files"].items():
                with self.subTest(vector=vector["id"], file=name):
                    with open(os.path.join(VECTORS, vector["dir"], name), "rb") as handle:
                        self.assertEqual(hashlib.sha256(handle.read()).hexdigest(), digest)


if __name__ == "__main__":
    unittest.main()
