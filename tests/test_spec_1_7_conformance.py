# -*- coding: utf-8 -*-
"""SPEC 1.7 §13.9–§13.12 — this verifier over the normative vectors.

The behavioural half that ``tests/test_spec_vectors_1_7.py`` deliberately leaves
out. That module checks the vectors' bytes and imports nothing from
``verifier/``; this one points the verifier at every directory of
``fixtures/spec-1.7/`` and holds what it says to ``MANIFEST.json``'s ``expect``
block, which is written in SPEC 1.7's terms: §0.5's entry classes, §6.4's
problem count and ``notRun``, §7.3's binding outcomes, §8.2's proof classes.

**Written after the prose-only implementation was committed**, as §13.9 asks: implement from the
prose, then run these. Every expected
value is read from the manifest when the test runs. Nothing here or in
``verifier/`` copies one, and nothing in ``verifier/`` knows a vector's name.

Two readings of the manifest this module has to make, both stated:

* **A key the manifest omits for a vector is "not specified by that vector",
  never "zero".** The publisher-conformance notes are the case that forced it:
  they are listed only on the vectors that are about them, while three other
  vectors serve the same ``drawOpenSeq``-less ``card_issuance`` and say nothing.
  The first run of this comparison read the absence as "no notes" and failed
  those three on the harness's reading, not on the verifier's behaviour.
* **``referenceVerdict`` is informative** — SPEC defines findings, not verdict
  words — and is checked because this package's verdict rule IS the reference
  rule the manifest describes (``report.Report.verdict``).

Where the manifest names a §8 step by number, the mapping to this package's step
names is written down once, in :data:`STEPS`.

**SPEC 1.8 changed what a verifier says about one of these directories, and not
its bytes.** V09b's honest ``draw_open`` was a capability finding to a 1.7
verifier; 1.8 implements the type, so the entry is supported and reproduces,
and the directory's missing commitment document is availability. That vector's
1.8 expectation — and the 1.7 hash vector ``H-v4-draw-open``'s — is read from
``fixtures/spec-1.8/MANIFEST.json``'s ``supersedes`` block and replaces the 1.7
one here; ``fixtures/spec-1.7/`` is unchanged, byte for byte, and
:class:`TestTheOneSupersededExpectation` pins that only those two moved.

**SPEC 1.10 changed what a verifier says about one more, and not its bytes.**
V03's second tier line is named ``chase``, a name the publisher retired before
any entry it published committed one, and 1.10's ladder does not hold it: the
entry is still supported and still reproduces, and §6.2a's ordering comparison
cannot place that line, which is a capability limit. Its 1.10 expectation is
read from ``fixtures/spec-1.10/MANIFEST.json``'s ``supersedes`` block, after
1.8's, and :class:`TestTheRarityLadderSupersession` pins that only V03 moved.

**SPEC 1.18 changed what a verifier says about five more, and not their bytes,
verdicts or problem counts.** V08, V11c, V11d, V12d and V12e carry one element
at ``formatVersion`` 5 — 1.7's example of a format no revision defined — with
``entryType`` ``example_future_type``. 1.18 defines format 5 (the nonce-bearing
``card_issuance``, §6.2m) and keeps it open, so that element is now an
unsupported TYPE where it was an unsupported FORMAT: capability either way, its
envelope compared and its hash not recomputed. Their 1.18 expectations are read
from ``fixtures/spec-1.18/MANIFEST.json``'s ``supersedes`` block, after 1.10's,
and :class:`TestTheFormatFiveSupersession` pins that only those five moved, and
only in that.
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
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from verifier.__main__ import _INTEGRITY_CATEGORIES, main, verify_artifacts  # noqa: E402
from verifier.chain import (  # noqa: E402
    CARD_ISSUANCE,
    MALFORMED,
    SUPPORTED,
    UNSUPPORTED_FORMAT,
    UNSUPPORTED_TYPE,
    Category,
    classify_entry,
    entry_hash,
    entry_preimage,
    leaf_format_for,
    member_readable,
    parse_entries,
    parse_entry,
    verify_chain,
)
from verifier.commitment import holder_commitment_preimage  # noqa: E402
from verifier.fetch import load_from_directory  # noqa: E402
from verifier.leaf import encode_leaf  # noqa: E402
from verifier.leafset import (  # noqa: E402
    BOUND,
    FAILED as LEAF_SET_FAILED,
    INCOMPLETE,
    parse_leaf_set,
    recompute_root,
    verify_leaf_set,
)
from verifier import proof as proofs  # noqa: E402
from verifier.report import EXIT_CODES, CapabilityError, Kind, Status, Verdict  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS = os.path.join(ROOT, "fixtures", "spec-1.7")
SPEC = os.path.join(ROOT, "SPEC.md")

with open(os.path.join(VECTORS, "MANIFEST.json"), "rb") as _handle:
    MANIFEST = json.loads(_handle.read().decode("utf-8"))
#: The 1.7 expectations exactly as 1.7's manifest gives them, before 1.8's
#: supersession is applied below.
EXPECT_1_7 = {vector["id"]: vector["expect"] for vector in MANIFEST["vectors"]}

with open(os.path.join(ROOT, "fixtures", "spec-1.8", "MANIFEST.json"), "rb") as _handle:
    SUPERSEDES = json.loads(_handle.read().decode("utf-8"))["supersedes"]
with open(os.path.join(ROOT, "fixtures", "spec-1.10", "MANIFEST.json"), "rb") as _handle:
    SUPERSEDES_1_10 = json.loads(_handle.read().decode("utf-8"))["supersedes"]
with open(os.path.join(ROOT, "fixtures", "spec-1.18", "MANIFEST.json"), "rb") as _handle:
    SUPERSEDES_1_18 = json.loads(_handle.read().decode("utf-8"))["supersedes"]
for _vector in MANIFEST["vectors"]:
    if _vector["id"] in SUPERSEDES["vectors"]:
        _vector["expect"] = SUPERSEDES["vectors"][_vector["id"]]
    if _vector["id"] in SUPERSEDES_1_10["vectors"]:
        _vector["expect"] = SUPERSEDES_1_10["vectors"][_vector["id"]]
    if _vector["id"] in SUPERSEDES_1_18["vectors"]:
        _vector["expect"] = SUPERSEDES_1_18["vectors"][_vector["id"]]

#: §0.5's classes, as the manifest spells them and as this package does.
ENTRY_CLASSES = {
    "SUPPORTED": SUPPORTED,
    "MALFORMED": MALFORMED,
    "UNSUPPORTED_FORMAT": UNSUPPORTED_FORMAT,
    "UNSUPPORTED_TYPE": UNSUPPORTED_TYPE,
}
#: §7.3's outcomes. The manifest's MISMATCH is this package's FAILED: a binding
#: that ran and did not hold, which is integrity.
BINDINGS = {"BOUND": BOUND, "MISMATCH": LEAF_SET_FAILED, "INCOMPLETE": INCOMPLETE}
#: §8.2's classes.
PROOF_CLASSES = {
    "VERIFIED": proofs.VERIFIED,
    "UNBOUND": proofs.UNBOUND,
    "UNSUPPORTED": proofs.UNSUPPORTED,
    "MALFORMED": proofs.MALFORMED,
    "FAILED": proofs.FAILED,
}
#: §8's steps 2-6 by number, as ``proof.verify_proof`` names them. Step 1 — the
#: leaf format against §0.3's table — is a gate in ``proof.parse_proof``, so a
#: document that reaches the steps at all has held it.
STEPS = {2: "leafHash", 3: "treeSize", 4: "inclusion", 5: "entryHash", 6: "chainBinding"}
#: The step a proof whose entry this build does not support still runs (§8 step
#: 6's five-member envelope comparison), and which is no step of §8's 1-5.
ENVELOPE_STEP = "chainEnvelope"
#: §6.4's relationship problems — passes 2 and 3 — as against the one problem a
#: malformed element or a hash that does not reproduce contributes in pass 1.
RELATIONSHIP_CATEGORIES = (
    Category.LINK,
    Category.ORDER,
    Category.FRAGMENT,
    Category.CORRECTION,
    Category.EMPTY,
)


@dataclass
class Run:
    """Everything the verifier said about one vector directory."""

    vector: Dict[str, Any]
    report: Any
    entries: List[Any]
    chain: Any
    entries_by_seq: Dict[int, Any]
    leaf_sets: Dict[str, Any] = field(default_factory=dict)
    proofs: Dict[str, Any] = field(default_factory=dict)
    loaded_leaf_sets: List[str] = field(default_factory=list)
    loaded_proofs: List[str] = field(default_factory=list)

    @property
    def expect(self) -> Dict[str, Any]:
        return self.vector["expect"]


_RUNS: Dict[str, Run] = {}


def run(vector: Dict[str, Any]) -> Run:
    """Point the verifier at one directory, once, and keep what it said: the
    report a reader gets, and the per-artifact results it was built from."""
    cached = _RUNS.get(vector["id"])
    if cached is not None:
        return cached
    directory = os.path.join(VECTORS, vector["dir"])
    artifacts = load_from_directory(directory)
    report = verify_artifacts(artifacts)

    entries, _refusals, _notes = parse_entries(artifacts.entries.parsed, artifacts.entries.origin)
    chain = verify_chain(entries)
    entries_by_seq: Dict[int, Any] = {}
    for entry in entries:
        if member_readable(entry, "seq"):
            entries_by_seq.setdefault(entry.seq, entry)
    result = Run(vector, report, entries, chain, entries_by_seq)

    digests: Dict[int, str] = {}
    for document in artifacts.leaf_sets:
        name = os.path.basename(document.origin)
        result.loaded_leaf_sets.append(name)
        parsed = parse_leaf_set(document.raw, document.origin)
        digests[parsed.seq] = parsed.digest_hex
        result.leaf_sets[name] = (
            parsed,
            verify_leaf_set(parsed, entries_by_seq.get(parsed.seq), document.origin),
        )
    for document in artifacts.proofs:
        name = os.path.basename(document.origin)
        result.loaded_proofs.append(name)
        result.proofs[name] = proofs.classify_proof(
            document.parsed,
            entries_by_seq or None,
            chain.ok,
            digests,
            document.origin,
            entries_document_present=True,
        )
    _RUNS[vector["id"]] = result
    return result


def runs():
    for vector in MANIFEST["vectors"]:
        yield run(vector)


def comparison_label(kind: str, entries: List[Any], index: int) -> str:
    """A §6.4 comparison, in the manifest's spelling: ``seq 1->2`` and
    ``order 1->2`` run from the predecessor; ``link 2->1`` from the entry whose
    ``prevEntryHash`` is read."""

    def label(i: int) -> str:
        entry = entries[i]
        return str(entry.seq) if member_readable(entry, "seq") else "#%d" % (i + 1)

    here, there = label(index), label(index - 1)
    if kind == "sequence":
        return "seq %s->%s" % (there, here)
    if kind == "link":
        return "link %s->%s" % (here, there)
    if kind == "order":
        return "order %s->%s" % (there, here)
    return "%s %s" % (kind, here)


def joined_segments(vector: Dict[str, Any]) -> bytes:
    return b"".join(bytes.fromhex(segment[1]) for segment in vector["segments"])


def hash_vector(vector_id: str) -> Dict[str, Any]:
    for vector in MANIFEST["hashVectors"]:
        if vector["id"] == vector_id:
            return vector
    raise AssertionError("the manifest has no hash vector %s" % vector_id)


def card_run() -> Run:
    """The vector that carries a holder commitment, and so a whole card."""
    for vector in MANIFEST["vectors"]:
        if "holderCommitment" in vector["expect"]:
            return run(vector)
    raise AssertionError("no vector carries a holderCommitment")


def card_of(result: Run):
    """The run's supported card_issuance, its leaf set, and its one leaf."""
    entry = next(
        e
        for e, kind in zip(result.entries, result.chain.classes)
        if kind == SUPPORTED and e.entry_type == CARD_ISSUANCE
    )
    parsed = next(p for p, _r in result.leaf_sets.values() if p.seq == entry.seq)
    (leaf,) = parsed.leaves
    return entry, parsed, leaf


# ---------------------------------------------------------------------------
# The positive control: these loops cannot pass over a missing or partial set
# ---------------------------------------------------------------------------


class TestTheVectorsAreTheOnesTheSpecificationPrints(unittest.TestCase):
    def test_the_manifest_holds_every_row_of_section_13_12_in_order(self):
        """Without this, every test below would pass over an empty manifest."""
        with open(SPEC, "rb") as handle:
            text = handle.read().decode("utf-8")
        section = text.split("### 13.12 Classification vectors", 1)[1]
        rows = re.findall(r"^\| \*\*(V\d\d[a-z]?)\*\* \|", section, re.M)
        self.assertTrue(rows, "§13.12's table was not found")
        self.assertEqual([v["id"] for v in MANIFEST["vectors"]], rows)

    def test_every_directory_holds_exactly_the_files_the_manifest_lists(self):
        """So no artifact in a directory goes unclassified by the tests below."""
        for vector in MANIFEST["vectors"]:
            with self.subTest(vector=vector["id"]):
                directory = os.path.join(VECTORS, vector["dir"])
                self.assertEqual(sorted(os.listdir(directory)), sorted(vector["files"]))

    def test_every_leaf_set_and_proof_the_verifier_loaded_is_one_the_manifest_classes(self):
        for result in runs():
            with self.subTest(vector=result.vector["id"]):
                self.assertEqual(
                    sorted(result.loaded_leaf_sets),
                    sorted(item["file"] for item in result.expect.get("leafSets", [])),
                )
                self.assertEqual(
                    sorted(result.loaded_proofs),
                    sorted(item["file"] for item in result.expect.get("proofs", [])),
                )


# ---------------------------------------------------------------------------
# §0.5 — every element's class, and step 5's finding
# ---------------------------------------------------------------------------


class TestEveryEntryIsClassedAsTheManifestSays(unittest.TestCase):
    def test_every_element_keeps_its_place_and_receives_its_class(self):
        for result in runs():
            with self.subTest(vector=result.vector["id"]):
                wanted = result.expect["entries"]
                self.assertEqual(len(result.entries), len(wanted), "an element left the run")
                for index, want in enumerate(wanted):
                    entry = result.entries[index]
                    self.assertTrue(member_readable(entry, "seq"))
                    self.assertEqual(entry.seq, want["seq"])
                    self.assertEqual(
                        result.chain.classes[index],
                        ENTRY_CLASSES[want["cls"]],
                        "seq %d" % want["seq"],
                    )

    def test_a_supported_entry_reproduces_or_does_not_under_its_own_layout(self):
        outcomes = set()
        for result in runs():
            for index, want in enumerate(result.expect["entries"]):
                if want["cls"] != "SUPPORTED":
                    continue
                with self.subTest(vector=result.vector["id"], seq=want["seq"]):
                    entry = result.entries[index]
                    recomputed = entry_hash(entry)
                    self.assertEqual(recomputed, want["recomputedEntryHash"])
                    self.assertEqual(entry.entry_hash, want["publishedEntryHash"])
                    self.assertEqual(
                        "REPRODUCES" if recomputed == entry.entry_hash else "DOES_NOT_REPRODUCE",
                        want["hash"],
                    )
                    self.assertEqual("v%d" % entry.format_version, want["layout"])
                    outcomes.add(want["hash"])
        self.assertEqual(outcomes, {"REPRODUCES", "DOES_NOT_REPRODUCE"})

    def test_no_hash_is_computed_for_an_entry_that_is_not_supported(self):
        """§6.4's table: an unsupported or refused element's own hash is never
        recomputed. An honest ``draw_open`` whose hash would reproduce under the
        publisher's encoder is the sharpest case: counting it reproduced is the
        error."""
        for result in runs():
            with self.subTest(vector=result.vector["id"]):
                wanted = result.expect["entries"]
                self.assertEqual(
                    result.chain.hashes_reproduced,
                    sum(1 for want in wanted if want.get("hash") == "REPRODUCES"),
                )
                self.assertEqual(
                    result.chain.hashes_mismatched,
                    sum(1 for want in wanted if want.get("hash") == "DOES_NOT_REPRODUCE"),
                )

    def test_an_entry_that_is_not_supported_keeps_nothing_it_would_have_to_interpret(self):
        """§0.4: on such an entry the verifier MUST NOT interpret any member
        beyond the envelope; the format and the envelope are what it keeps."""
        checked = 0
        for result in runs():
            for index, want in enumerate(result.expect["entries"]):
                if want["cls"] not in ("UNSUPPORTED_FORMAT", "UNSUPPORTED_TYPE"):
                    continue
                with self.subTest(vector=result.vector["id"], seq=want["seq"]):
                    entry = result.entries[index]
                    self.assertEqual(entry.format_version, want["formatVersion"])
                    for member in ("merkle_root", "leaf_count", "salt_hex", "corrects_seq", "correction_reason"):
                        self.assertIsNone(getattr(entry, member), member)
                    if want["cls"] == "UNSUPPORTED_TYPE":
                        self.assertEqual(entry.entry_type, want["entryType"])
                    else:
                        self.assertIsNone(entry.entry_type, "§0.5 step 2: entryType is not read")
                    checked += 1
        self.assertGreater(checked, 0)


# ---------------------------------------------------------------------------
# §6.4 — one defect, one problem; a comparison that cannot run is listed
# ---------------------------------------------------------------------------


class TestTheChainCountsOneProblemPerDefect(unittest.TestCase):
    def test_the_problem_count_is_the_manifests(self):
        """The number the manifest calls normative: it is what proves a refused
        or unsupported element did not cascade into its neighbours."""
        for result in runs():
            with self.subTest(vector=result.vector["id"]):
                integrity = [p for p in result.chain.problems if p.category in _INTEGRITY_CATEGORIES]
                self.assertEqual(len(integrity), result.expect["chainIntegrityProblems"])
                self.assertEqual(
                    [p.render() for p in result.chain.problems if p.category in RELATIONSHIP_CATEGORIES],
                    result.expect["chainProblems"],
                )

    def test_a_comparison_that_could_not_run_is_listed_and_nothing_else_is(self):
        checked = 0
        for result in runs():
            if "skippedComparisons" not in result.expect:
                continue
            with self.subTest(vector=result.vector["id"]):
                self.assertEqual(
                    sorted(comparison_label(n.comparison, result.entries, n.index) for n in result.chain.not_run),
                    sorted(item["comparison"] for item in result.expect["skippedComparisons"]),
                )
                checked += 1
        self.assertGreater(checked, 0)

    def test_every_comparison_the_manifest_says_ran_did_run(self):
        checked = 0
        for result in runs():
            if "comparisonsRun" not in result.expect:
                continue
            with self.subTest(vector=result.vector["id"]):
                skipped = {
                    comparison_label(n.comparison, result.entries, n.index) for n in result.chain.not_run
                }
                ran = [
                    comparison_label(kind, result.entries, index)
                    for index in range(1, len(result.entries))
                    for kind in ("sequence", "link", "order")
                    if comparison_label(kind, result.entries, index) not in skipped
                ]
                self.assertEqual(sorted(ran), sorted(result.expect["comparisonsRun"]))
                checked += 1
        self.assertGreater(checked, 0)

    def test_a_hash_that_does_not_reproduce_names_the_layout_applied(self):
        checked = 0
        for result in runs():
            if "findingText" not in result.expect:
                continue
            with self.subTest(vector=result.vector["id"]):
                # "must name the layout applied: the v4 preimage"
                layout = result.expect["findingText"].split(": ", 1)[1]
                messages = [p.message for p in result.chain.problems if p.category is Category.HASH]
                self.assertTrue(messages)
                for message in messages:
                    self.assertIn(layout, message)
                checked += 1
        self.assertGreater(checked, 0)


# ---------------------------------------------------------------------------
# §7.3 — the leaf sets
# ---------------------------------------------------------------------------


class TestEveryLeafSetBindsAsTheManifestSays(unittest.TestCase):
    def test_the_document_is_checked_against_itself_first(self):
        for result in runs():
            for want in result.expect.get("leafSets", []):
                with self.subTest(vector=result.vector["id"], leaf_set=want["file"]):
                    parsed, _outcome = result.leaf_sets[want["file"]]
                    self.assertEqual(parsed.seq, want["seq"])
                    self.assertEqual(parsed.digest_hex, want["documentSha256"])
                    self.assertEqual(parsed.merkle_root, want["declaredRoot"])
                    recomputed = recompute_root(parsed)
                    self.assertEqual(recomputed, want["recomputedRoot"])
                    self.assertEqual(
                        "ROOT_REPRODUCES" if recomputed == parsed.merkle_root else "ROOT_DOES_NOT_REPRODUCE",
                        want["internal"],
                    )

    def test_the_binding_outcome_and_exactly_the_members_that_disagree(self):
        outcomes = set()
        for result in runs():
            for want in result.expect.get("leafSets", []):
                with self.subTest(vector=result.vector["id"], leaf_set=want["file"]):
                    _parsed, outcome = result.leaf_sets[want["file"]]
                    self.assertEqual(outcome.outcome, BINDINGS[want["binding"]])
                    integrity = [f.message for f in outcome.findings if f.kind is Kind.INTEGRITY]
                    if want["binding"] == "MISMATCH":
                        self.assertEqual(len(integrity), len(want["fields"]), integrity)
                        for named in want["fields"]:
                            member = named.split(" ", 1)[0]
                            self.assertTrue(any(member in m for m in integrity), (member, integrity))
                    else:
                        self.assertEqual(integrity, [])
                    if want["binding"] == "INCOMPLETE":
                        # Capability, never a silent pass: the binding could not complete.
                        self.assertTrue(any(f.kind is Kind.CAPABILITY for f in outcome.findings))
                    outcomes.add(want["binding"])
        self.assertEqual(outcomes, set(BINDINGS))


# ---------------------------------------------------------------------------
# §8 and §8.2 — the proofs
# ---------------------------------------------------------------------------


class TestEveryProofIsClassedAsTheManifestSays(unittest.TestCase):
    def test_every_proof_receives_exactly_its_class(self):
        classes = set()
        for result in runs():
            for want in result.expect.get("proofs", []):
                with self.subTest(vector=result.vector["id"], proof=want["file"]):
                    self.assertEqual(result.proofs[want["file"]].proof_class, PROOF_CLASSES[want["cls"]])
                    classes.add(want["cls"])
        # Every class but UNBOUND has a vector; UNBOUND is covered from the prose
        # in tests/test_spec_1_7_prose.py.
        self.assertEqual(classes, set(PROOF_CLASSES) - {"UNBOUND"})

    def test_a_failed_proof_names_exactly_the_members_that_disagree(self):
        checked = 0
        for result in runs():
            for want in result.expect.get("proofs", []):
                if "fields" not in want:
                    continue
                with self.subTest(vector=result.vector["id"], proof=want["file"]):
                    integrity = [
                        f.message for f in result.proofs[want["file"]].findings if f.kind is Kind.INTEGRITY
                    ]
                    self.assertEqual(len(integrity), len(want["fields"]), integrity)
                    for member in want["fields"]:
                        self.assertTrue(any(member in m for m in integrity), (member, integrity))
                    checked += 1
        self.assertGreater(checked, 0)

    def test_a_verified_proof_ran_every_step_and_is_bound(self):
        checked = 0
        for result in runs():
            for want in result.expect.get("proofs", []):
                if want["cls"] != "VERIFIED":
                    continue
                with self.subTest(vector=result.vector["id"], proof=want["file"]):
                    outcome = result.proofs[want["file"]]
                    self.assertTrue(outcome.bound)
                    for number, name in STEPS.items():
                        self.assertIs(outcome.steps.get(name), True, "step %d" % number)
                    checked += 1
        self.assertGreater(checked, 0)

    def test_the_steps_that_held_and_the_one_that_failed(self):
        checked = 0
        for result in runs():
            for want in result.expect.get("proofs", []):
                if "stepsHeld" not in want:
                    continue
                with self.subTest(vector=result.vector["id"], proof=want["file"]):
                    steps = result.proofs[want["file"]].steps
                    for number in want["stepsHeld"]:
                        if number in STEPS:  # step 1 is the parse gate, held by reaching here
                            self.assertIs(steps.get(STEPS[number]), True, "step %d" % number)
                    self.assertIs(steps.get(STEPS[want["stepFailed"]]), False)
                    checked += 1
        self.assertGreater(checked, 0)

    def test_a_proof_for_an_unsupported_entry_runs_no_step_of_section_8(self):
        checked = 0
        for result in runs():
            for want in result.expect.get("proofs", []):
                if want.get("stepsRun") != []:
                    continue
                with self.subTest(vector=result.vector["id"], proof=want["file"]):
                    steps = result.proofs[want["file"]].steps
                    self.assertEqual(set(steps), {ENVELOPE_STEP})
                    self.assertTrue(steps[ENVELOPE_STEP], "the five envelope members compared equal")
                    checked += 1
        self.assertGreater(checked, 0)

    def test_an_unsupported_proofs_envelope_disagreement_is_integrity(self):
        """The universal envelope is compared whatever the format: a
        disagreement there is integrity although no step of §8 could run."""
        checked = 0
        for result in runs():
            for want in result.expect.get("proofs", []):
                # §0.3 gives no leaf format for an entry this build does not
                # support, and the manifest records that as a null.
                if want["cls"] != "FAILED" or "leafFormatOfEntry" not in want:
                    continue
                if want["leafFormatOfEntry"] is not None:
                    continue
                with self.subTest(vector=result.vector["id"], proof=want["file"]):
                    steps = result.proofs[want["file"]].steps
                    self.assertEqual(steps, {ENVELOPE_STEP: False})
                    checked += 1
        self.assertGreater(checked, 0)


# ---------------------------------------------------------------------------
# What the reader is told
# ---------------------------------------------------------------------------


class TestTheReport(unittest.TestCase):
    def test_integrity_and_capability_are_reported_where_the_manifest_says(self):
        for result in runs():
            with self.subTest(vector=result.vector["id"]):
                self.assertEqual(bool(result.report.of_kind(Kind.INTEGRITY)), result.expect["integrity"])
                self.assertEqual(bool(result.report.of_kind(Kind.CAPABILITY)), result.expect["capability"])
                # No 1.7 vector is an availability case, and a finding of that kind
                # would turn a VERIFIED into an INCOMPLETE for the wrong reason. The
                # one exception is 1.8's reading of V09b, whose draw_open owes a
                # commitment document the directory does not hold, and it says so.
                self.assertEqual(
                    bool(result.report.of_kind(Kind.AVAILABILITY)),
                    result.expect.get("availability", False),
                )

    def test_the_verdict_is_the_reference_rules(self):
        for result in runs():
            with self.subTest(vector=result.vector["id"]):
                self.assertEqual(result.report.verdict(), Verdict(result.expect["referenceVerdict"]))

    def test_the_command_line_gives_every_vector_its_verdicts_exit_code(self):
        """End to end, text and JSON: no vector crashes the program (§8.2)."""
        for vector in MANIFEST["vectors"]:
            directory = os.path.join(VECTORS, vector["dir"])
            expected = EXIT_CODES[Verdict(vector["expect"]["referenceVerdict"])]
            for extra in ([], ["--json"]):
                with self.subTest(vector=vector["id"], json=bool(extra)):
                    out = io.StringIO()
                    with contextlib.redirect_stdout(out):
                        code = main(["--dir", directory] + extra)
                    self.assertEqual(code, expected)
                    if extra:
                        self.assertEqual(json.loads(out.getvalue())["verdict"], vector["expect"]["referenceVerdict"])
                    else:
                        self.assertIn("VERDICT: %s" % vector["expect"]["referenceVerdict"], out.getvalue())

    def test_publisher_conformance_notes_where_the_manifest_lists_them(self):
        """§6.2e: an absent ``drawOpenSeq`` on a card_issuance is used as 0 and
        noted — neither integrity nor capability. Checked where listed; an
        unlisted vector does not specify them (see the module docstring)."""
        checked = 0
        for result in runs():
            if "publisherConformanceNotes" not in result.expect:
                continue
            with self.subTest(vector=result.vector["id"]):
                notes = [
                    f
                    for f in result.report.findings
                    if f.kind is Kind.NOTE and "PUBLISHER CONFORMANCE" in f.message
                ]
                wanted = result.expect["publisherConformanceNotes"]
                self.assertEqual(
                    sorted(os.path.basename(f.where) for f in notes),
                    sorted(item.split(" ", 1)[0] for item in wanted),
                )
                for note in notes:
                    self.assertIn("drawOpenSeq", note.message)
                checked += 1
        self.assertGreater(checked, 0)

    def test_the_holder_commitment_reproduces_and_C5_checks_it(self):
        result = card_run()
        want = result.expect["holderCommitment"]
        entry, _parsed, leaf = card_of(result)
        self.assertEqual(want["construction"], "v2")
        self.assertEqual(leaf.holder_commitment, want["value"])
        preimage = holder_commitment_preimage(
            entry.format_version,
            want["verificationId"],
            entry.salt,
            leaf.edition_id,
            leaf.serial_no,
            entry_type=entry.entry_type,
        )
        self.assertEqual(hashlib.sha256(preimage).hexdigest(), want["value"])

        directory = os.path.join(VECTORS, result.vector["dir"])
        disclosed = verify_artifacts(load_from_directory(directory), holder_ids=[want["verificationId"]])
        self.assertIs(disclosed.conformance["C5"].status, Status.CHECKED)
        self.assertEqual(disclosed.of_kind(Kind.INTEGRITY), [])
        self.assertIs(disclosed.verdict(), Verdict.VERIFIED)

    def test_C1_counts_an_unsupported_entry_as_not_compared_never_as_matched(self):
        checked = 0
        for result in runs():
            if "c1" not in result.expect:
                continue
            with self.subTest(vector=result.vector["id"]):
                matched, total, not_compared = map(
                    int,
                    re.match(
                        r"(\d+) of (\d+) entry hashes recomputed and matched; (\d+) not compared",
                        result.expect["c1"],
                    ).groups(),
                )
                self.assertEqual(result.chain.hashes_reproduced, matched)
                self.assertEqual(len(result.entries), total)
                self.assertEqual(
                    sum(1 for kind in result.chain.classes if kind in (UNSUPPORTED_FORMAT, UNSUPPORTED_TYPE)),
                    not_compared,
                )
                detail = result.report.conformance["C1"].detail
                self.assertTrue(detail.startswith("%d of %d entry hashes" % (matched, total)), detail)
                self.assertIn("not compared", detail)
                checked += 1
        self.assertGreater(checked, 0)

    def test_drawOpenSeq_present_as_0_and_absent_give_one_entry_hash(self):
        flagged = [v for v in MANIFEST["vectors"] if v["expect"].get("sameEntryHashAsV04")]
        self.assertTrue(flagged)
        reference = next(run(v) for v in MANIFEST["vectors"] if v["id"] == "V04")
        for vector in flagged:
            with self.subTest(vector=vector["id"]):
                this = run(vector)
                head = len(this.entries) - 1
                self.assertEqual(this.entries[head].draw_open_seq, 0)
                self.assertIsNone(reference.entries[head].draw_open_seq)
                self.assertEqual(entry_hash(this.entries[head]), entry_hash(reference.entries[head]))


# ---------------------------------------------------------------------------
# §13.9-§13.10 — the listed bytes, through this package's own encoders
# ---------------------------------------------------------------------------


class TestThisPackagesEncodersBuildTheListedBytes(unittest.TestCase):
    """``tests/test_spec_vectors_1_7.py`` shows the listed segments hash to the
    listed values. This shows this package builds those segments, byte for
    byte, from the listed fields — so a disagreement would be located, not just
    detected."""

    def test_every_entry_preimage_segment_for_segment(self):
        compared = 0
        for vector in MANIFEST["hashVectors"]:
            if "fields" not in vector:
                continue
            with self.subTest(vector=vector["id"]):
                entry = parse_entry(dict(vector["fields"], entryHash=vector["sha256"]), vector["id"])
                if classify_entry(entry).kind != SUPPORTED:
                    continue
                preimage = entry_preimage(entry)
                self.assertEqual(preimage.hex(), joined_segments(vector).hex())
                self.assertEqual(len(preimage), vector["length"])
                self.assertEqual(entry_hash(entry), vector["sha256"])
                compared += 1
        self.assertGreater(compared, 0)

    def test_a_registered_type_this_build_does_not_implement_is_not_hashed(self):
        """A layout is per format, so a format-4 ``draw_open`` COULD be hashed
        by anyone who hashes a ``card_issuance``; §6.2c said a 1.7 verifier
        MUST NOT, because the type's rules were not in the document.

        **1.8 put them there (§6.2f)**, so ``H-v4-draw-open`` is now hashed —
        its supersession says so, and the segment test above rebuilds it byte
        for byte, reaching the value 1.7 recorded from the publisher's encoder.
        The rule itself still holds for a type that is registered and not
        implemented, and is pinned on that hash vector's own fields relabelled
        to the two such types 1.8 leaves."""
        listed = 0
        for vector in MANIFEST["hashVectors"]:
            if "fields" not in vector:
                continue
            entry = parse_entry(dict(vector["fields"], entryHash=vector["sha256"]), vector["id"])
            superseded = SUPERSEDES["hashVectors"].get(vector["id"])
            if superseded is not None:
                with self.subTest(vector=vector["id"]):
                    self.assertEqual(ENTRY_CLASSES[superseded["cls"]], classify_entry(entry).kind)
                    self.assertEqual(entry_hash(entry), vector["sha256"])
                    listed += 1
                continue
            self.assertEqual(classify_entry(entry).kind, SUPPORTED, vector["id"])
        self.assertEqual(listed, len(SUPERSEDES["hashVectors"]))

        # The relabelling targets were draw_digital_close and draw_snapshot until
        # SPEC 1.9 implemented both (§6.2h, §6.2i); daily_root and correction are
        # registered at format 4 and implemented only at formats 1-3.
        draw_open = hash_vector("H-v4-draw-open")
        for reserved in ("daily_root", "correction"):
            with self.subTest(relabelled=reserved):
                fields = dict(draw_open["fields"], entryType=reserved, drawOpenSeq=1)
                entry = parse_entry(dict(fields, entryHash=draw_open["sha256"]), reserved)
                self.assertEqual(classify_entry(entry).kind, UNSUPPORTED_TYPE)
                with self.assertRaises(CapabilityError):
                    entry_preimage(entry)

    def test_the_card_leaf_at_leaf_format_3_and_its_commitment(self):
        result = card_run()
        entry, _parsed, leaf = card_of(result)
        listed = hash_vector("H-leaf")
        encoded = encode_leaf(leaf, leaf_format_for(entry.format_version, entry.entry_type))
        self.assertEqual(encoded.hex(), joined_segments(listed).hex())
        self.assertEqual(len(encoded), listed["length"])
        self.assertEqual(
            hashlib.sha256(bytes.fromhex(listed["prefix"]) + encoded).hexdigest(), listed["sha256"]
        )
        self.assertEqual(entry.merkle_root, listed["sha256"], "a one-leaf root is its leaf hash")

        listed = hash_vector("H-commitment")
        preimage = holder_commitment_preimage(
            entry.format_version,
            result.expect["holderCommitment"]["verificationId"],
            entry.salt,
            leaf.edition_id,
            leaf.serial_no,
            entry_type=entry.entry_type,
        )
        self.assertEqual(preimage.hex(), joined_segments(listed).hex())
        self.assertEqual(len(preimage), listed["length"])

    def test_each_of_the_three_likeliest_mistakes_is_a_different_value(self):
        """§13.10's wrong values, made from this package's own correct bytes by
        the one change each describes — so each control is shown to be what it
        says, and none of them is what this package computes."""
        controls = MANIFEST["negativeControls"]
        result = card_run()
        entry, _parsed, leaf = card_of(result)
        preimage = entry_preimage(entry)
        right = hashlib.sha256(preimage).hexdigest()

        # the v4 fields under format 3's layout: no u64(drawOpenSeq) tail
        self.assertEqual(hashlib.sha256(preimage[:-8]).hexdigest(), controls["omitDrawOpenSeqTail"]["value"])
        # card_issuance hashed as byte 0: the type byte follows the 15-byte tag,
        # two 32-byte digests, three u64s and the u32 formatVersion
        offset = 15 + 32 + 32 + 8 * 3 + 4
        self.assertEqual(preimage[offset], 5)
        zeroed = preimage[:offset] + b"\x00" + preimage[offset + 1 :]
        self.assertEqual(hashlib.sha256(zeroed).hexdigest(), controls["typeByteZero"]["value"])
        # the leaf encoded with u32(4), the entry format, instead of u32(3)
        encoded = encode_leaf(leaf, leaf_format_for(entry.format_version, entry.entry_type))
        self.assertEqual(encoded[:4], b"\x00\x00\x00\x03")
        wrong_leaf = b"\x00\x00\x00\x04" + encoded[4:]
        self.assertEqual(
            hashlib.sha256(b"\x00" + wrong_leaf).hexdigest(), controls["leafAtFormat4"]["value"]
        )

        for name, control in controls.items():
            with self.subTest(control=name):
                self.assertNotEqual(right, control["value"])
                self.assertNotEqual(entry.merkle_root, control["value"])


class TestTheOneSupersededExpectation(unittest.TestCase):
    """SPEC 1.8 restates what a verifier says about exactly one 1.7 directory,
    and no other. A supersession list that grew silently would let any 1.7
    expectation be rewritten by adding a key."""

    def test_only_V09b_and_its_hash_vector_are_superseded(self):
        self.assertEqual(sorted(SUPERSEDES["vectors"]), ["V09b"])
        self.assertEqual(sorted(SUPERSEDES["hashVectors"]), ["H-v4-draw-open"])

    def test_V09b_was_capability_and_is_availability_and_the_verdict_stands(self):
        before, after = EXPECT_1_7["V09b"], SUPERSEDES["vectors"]["V09b"]
        self.assertEqual(before["entries"][1]["cls"], "UNSUPPORTED_TYPE")
        self.assertEqual(after["entries"][1]["cls"], "SUPPORTED")
        # The hash 1.7 recorded from the publisher's encoder, and did not compute,
        # is the hash 1.8 computes.
        self.assertEqual(
            after["entries"][1]["recomputedEntryHash"], before["entries"][1]["publisherHash"]
        )
        self.assertEqual((before["capability"], after["capability"]), (True, False))
        self.assertIs(after["availability"], True)
        self.assertEqual(before["referenceVerdict"], after["referenceVerdict"])
        self.assertEqual(before["chainIntegrityProblems"], after["chainIntegrityProblems"])

    def test_the_specification_says_so_in_V09b_s_row(self):
        with open(SPEC, "rb") as handle:
            text = handle.read().decode("utf-8")
        (row,) = [line for line in text.splitlines() if line.startswith("| **V09b** |")]
        self.assertIn("**1.7:**", row)
        self.assertIn("**1.8:**", row)

    def test_the_1_7_directories_are_the_bytes_1_7_lists(self):
        """Superseding an expectation never touched a fixture."""
        for vector in MANIFEST["vectors"]:
            for name, digest in vector["files"].items():
                with self.subTest(vector=vector["id"], file=name):
                    with open(os.path.join(VECTORS, vector["dir"], name), "rb") as handle:
                        self.assertEqual(hashlib.sha256(handle.read()).hexdigest(), digest)


class TestTheRarityLadderSupersession(unittest.TestCase):
    """SPEC 1.10 restates what a verifier says about V03, and nothing else of
    1.7: no hash vector, and no other directory, though H-v3 and H-v3-pinned
    carry the same retired name — their class and their hashes do not move."""

    def test_only_V03_is_superseded(self):
        self.assertEqual(sorted(SUPERSEDES_1_10["vectors"]), ["V03"])
        self.assertNotIn("hashVectors", SUPERSEDES_1_10)
        self.assertFalse(set(SUPERSEDES_1_10["vectors"]) & set(SUPERSEDES["vectors"]))

    def test_V03_was_verified_and_is_a_capability_limit_on_one_line(self):
        before, after = EXPECT_1_7["V03"], SUPERSEDES_1_10["vectors"]["V03"]
        self.assertEqual(
            (before["referenceVerdict"], after["referenceVerdict"]), ("VERIFIED", "INCOMPLETE")
        )
        self.assertEqual((before["capability"], after["capability"]), (False, True))
        self.assertEqual((before["integrity"], after["integrity"]), (False, False))
        # The entry is read and hashed exactly as before.
        self.assertEqual(before["entries"], after["entries"])
        self.assertEqual(before["chainIntegrityProblems"], after["chainIntegrityProblems"])
        self.assertEqual(after["tierLimits"], ["chase"])

    def test_the_verifier_names_the_one_line_it_could_not_place(self):
        result = run(next(v for v in MANIFEST["vectors"] if v["id"] == "V03"))
        limits = [p for p in result.chain.problems if p.category is Category.LIMIT]
        self.assertEqual(len(limits), len(result.expect["tierLimits"]))
        for problem, tier in zip(limits, result.expect["tierLimits"]):
            self.assertIn("names the rarity tier %r" % tier, problem.message)
        self.assertEqual(result.chain.hashes_reproduced, 1)

    def test_the_specification_says_so_in_V03_s_row(self):
        with open(SPEC, "rb") as handle:
            text = handle.read().decode("utf-8")
        (row,) = [line for line in text.splitlines() if line.startswith("| **V03** |")]
        self.assertIn("**1.7:**", row)
        self.assertIn("**1.10:**", row)


class TestTheFormatFiveSupersession(unittest.TestCase):
    """SPEC 1.18 restates what a verifier says about the five 1.7 directories
    whose stand-in for "a format no revision defines" was 5, and nothing else of
    them: one element's class, from unsupported FORMAT to unsupported TYPE."""

    MOVED = ["V08", "V11c", "V11d", "V12d", "V12e"]

    def test_only_the_five_format_5_vectors_are_superseded(self):
        self.assertEqual(sorted(SUPERSEDES_1_18["vectors"]), self.MOVED)
        self.assertNotIn("hashVectors", SUPERSEDES_1_18)
        self.assertFalse(
            set(SUPERSEDES_1_18["vectors"])
            & (set(SUPERSEDES["vectors"]) | set(SUPERSEDES_1_10["vectors"]))
        )

    def test_each_moved_in_one_element_s_class_and_in_nothing_else(self):
        for vid in self.MOVED:
            with self.subTest(vector=vid):
                before, after = EXPECT_1_7[vid], SUPERSEDES_1_18["vectors"][vid]
                for key in set(before) | set(after):
                    if key != "entries":
                        self.assertEqual(before.get(key), after.get(key), key)
                self.assertEqual(len(before["entries"]), len(after["entries"]))
                changed = [
                    (b, a) for b, a in zip(before["entries"], after["entries"]) if b != a
                ]
                self.assertEqual(len(changed), 1)
                (old, new), = changed
                self.assertEqual(
                    (old["cls"], new["cls"]), ("UNSUPPORTED_FORMAT", "UNSUPPORTED_TYPE")
                )
                self.assertEqual((old["formatVersion"], new["formatVersion"]), (5, 5))
                self.assertEqual(new["entryType"], "example_future_type")
                self.assertIs(new["registered"], False)
                self.assertEqual(old["publishedEntryHash"], new["publishedEntryHash"])
                self.assertIsNone(new["recomputedEntryHash"])
                # Still capability, and the verdict and the count are what they were.
                self.assertEqual(after["referenceVerdict"], before["referenceVerdict"])
                self.assertEqual(after["chainIntegrityProblems"], before["chainIntegrityProblems"])

    def test_the_specification_says_so_in_each_row(self):
        with open(SPEC, "rb") as handle:
            text = handle.read().decode("utf-8")
        for vid in self.MOVED:
            with self.subTest(vector=vid):
                (row,) = [
                    line for line in text.splitlines() if line.startswith("| **%s** |" % vid)
                ]
                self.assertIn("**1.18:**", row)


if __name__ == "__main__":
    unittest.main()
