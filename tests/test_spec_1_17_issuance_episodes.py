# -*- coding: utf-8 -*-
"""SPEC 1.17 — issuance episodes of one serial, and §13.22's vectors.

One serial, ``(editionId, serialNo)``, may be issued more than once over its
lifetime: each ``card_issuance`` is one issuance episode of it, with an
``issuedAt`` of its own (§3.1, §6.2d). 1.17 changed what the existing bytes are
said to mean and nothing a verifier computes, and the read-only audit that
preceded it found this build already accepting the semantics. So this module
does not test new code. It **locks the contract** against the regression that
would break it — a future check across entries that reads a second episode, or
its different ``issuedAt``, as corruption — and against the opposite one, a
§3.5 weakened to let two episodes share one leaf set.

The first half points the verifier at every directory of ``fixtures/spec-1.17/``
and holds it to ``MANIFEST.json``. The second asks the eight things the work
that produced 1.17 required, each by name. The third rebuilds every value the
manifest and §13.22 print from the prose, with ``hashlib`` and ``struct`` alone,
and then asks this package's own encoders for the same bytes.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from verifier.__main__ import _INTEGRITY_CATEGORIES, main, verify_artifacts  # noqa: E402
from verifier.chain import (  # noqa: E402
    SUPPORTED,
    entry_hash,
    entry_preimage,
    member_readable,
    parse_entries,
    verify_chain,
)
from verifier.commitment import holder_commitment, salt_from_hex  # noqa: E402
from verifier.fetch import load_from_directory  # noqa: E402
from verifier.leaf import duplicate_problems, encode_leaf, parse_leaf  # noqa: E402
from verifier.leafset import BOUND, FAILED, parse_leaf_set, verify_leaf_set  # noqa: E402
from verifier.merkle import leaf_hash  # noqa: E402
from verifier import proof as proofs  # noqa: E402
from verifier.report import (  # noqa: E402
    EXIT_CODES,
    LIMITS,
    SPEC_VERSION,
    Kind,
    Report,
    Verdict,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS = os.path.join(ROOT, "fixtures", "spec-1.17")
V04 = os.path.join(ROOT, "fixtures", "spec-1.7", "v04-format4-card-issuance")
SPEC = os.path.join(ROOT, "SPEC.md")

with open(os.path.join(VECTORS, "MANIFEST.json"), "rb") as _handle:
    MANIFEST = json.loads(_handle.read().decode("ascii"))

EPISODE = {e["id"]: e for e in MANIFEST["episodes"]}
SERIAL = MANIFEST["serial"]
BY_ID = {v["id"]: v for v in MANIFEST["vectors"]}


def _spec() -> str:
    with open(SPEC, "rb") as handle:
        return handle.read().decode("utf-8")


def _between(start: str, end: str) -> str:
    text = _spec()
    return text[text.index(start):text.index(end, text.index(start) + len(start))]


def _section_13_22() -> str:
    return _spec().split("### 13.22 Issuance episodes (1.17)", 1)[1]


def _bytes(*parts: str) -> bytes:
    with open(os.path.join(*parts), "rb") as handle:
        return handle.read()


# ---------------------------------------------------------------------------
# One run per vector directory
# ---------------------------------------------------------------------------

_RUNS = {}


def run(vector_id: str):
    cached = _RUNS.get(vector_id)
    if cached is not None:
        return cached
    vector = BY_ID[vector_id]
    result = _run_directory(os.path.join(VECTORS, vector["dir"]))
    result["vector"] = vector
    _RUNS[vector_id] = result
    return result


def _run_directory(directory: str):
    artifacts = load_from_directory(directory)
    report = verify_artifacts(artifacts)
    entries, _refusals, _notes = parse_entries(artifacts.entries.parsed, artifacts.entries.origin)
    chain = verify_chain(entries)
    by_seq = {e.seq: e for e in entries if member_readable(e, "seq")}
    leaf_sets, digests = {}, {}
    for document in artifacts.leaf_sets:
        parsed = parse_leaf_set(document.raw, document.origin)
        digests[parsed.seq] = parsed.digest_hex
        leaf_sets[os.path.basename(document.origin)] = (
            parsed,
            verify_leaf_set(parsed, by_seq.get(parsed.seq), document.origin),
        )
    found = {}
    for document in artifacts.proofs:
        found[os.path.basename(document.origin)] = (
            document.parsed,
            proofs.classify_proof(
                document.parsed, by_seq or None, chain.ok, digests, document.origin,
                entries_document_present=True,
            ),
        )
    return dict(report=report, entries=entries, chain=chain, leaf_sets=leaf_sets, proofs=found)


def _integrity(result):
    return [f.render() for f in result["report"].of_kind(Kind.INTEGRITY)]


# ---------------------------------------------------------------------------
# The vectors are the ones the specification prints
# ---------------------------------------------------------------------------


class TestTheVectorsAreTheOnesTheSpecificationPrints(unittest.TestCase):
    """The positive control: every loop below cannot pass over a missing set."""

    def test_five_vectors_each_a_row_of_section_13_22_in_order(self):
        ids = [v["id"] for v in MANIFEST["vectors"]]
        self.assertEqual(ids, ["I01", "I02", "I03", "I04a", "I04b"])
        rows = re.findall(r"^\| \*\*(I\d\d[a-z]?)\*\* \|", _section_13_22(), re.M)
        self.assertEqual(rows, ids)

    def test_no_other_section_s_rows_share_the_letter(self):
        # §13.14 already names its rows E01-E12, which is why this family is I.
        everywhere = re.findall(r"^\| \*\*(I\d\d[a-z]?)\*\* \|", _spec(), re.M)
        self.assertEqual(everywhere, ["I01", "I02", "I03", "I04a", "I04b"])

    def test_every_directory_holds_exactly_the_files_the_manifest_lists(self):
        self.assertEqual(
            sorted(os.listdir(VECTORS)),
            sorted([v["dir"] for v in MANIFEST["vectors"]] + ["MANIFEST.json", "README.md"]),
        )
        for vector in MANIFEST["vectors"]:
            directory = os.path.join(VECTORS, vector["dir"])
            with self.subTest(vector=vector["id"]):
                self.assertEqual(sorted(os.listdir(directory)), sorted(vector["files"]))
                for name, digest in vector["files"].items():
                    self.assertEqual(
                        hashlib.sha256(_bytes(directory, name)).hexdigest(), digest
                    )

    def test_the_section_s_verdict_column_is_the_manifest_s(self):
        for vector in MANIFEST["vectors"]:
            (row,) = [
                line for line in _section_13_22().splitlines()
                if line.startswith("| **%s** |" % vector["id"])
            ]
            with self.subTest(vector=vector["id"]):
                self.assertEqual(row.rstrip(" |").rsplit("|", 1)[1].strip(),
                                 vector["expect"]["referenceVerdict"])

    def test_every_value_section_13_22_prints_is_the_manifest_s(self):
        section = _section_13_22()
        b = EPISODE["B"]
        printed = [
            str(b["issuedAt"]), b["issuedAtUtc"], b["verificationId"], b["holderCommitment"],
            b["leafHash"], b["entryHash"], str(b["publishedAt"]),
            BY_ID["I01"]["files"]["leaf-set-3.json"],
            MANIFEST["hashVectors"][1]["entryHash"], MANIFEST["hashVectors"][1]["merkleRoot"],
            BY_ID["I04a"]["expect"]["leafSets"][0]["recomputedRoot"],
        ]
        for leaf in MANIFEST["leaves"][1:]:
            printed += [leaf["holderCommitment"], leaf["leafHash"]]
        for value in printed:
            with self.subTest(value=value):
                self.assertIn(value, section)
        self.assertIn("preimage 202 bytes", section)
        self.assertEqual(MANIFEST["hashVectors"][1]["bytes"], 202)
        self.assertEqual(MANIFEST["hashVectors"][0]["bytes"], 168)

    def test_episode_A_is_section_13_10_s_card_unchanged(self):
        a = EPISODE["A"]
        section = _between("### 13.10 Entry format 4", "### 13.11 ")
        for value in (str(a["issuedAt"]), a["verificationId"], a["holderCommitment"],
                      a["leafHash"], a["entryHash"], SERIAL["editionId"]):
            with self.subTest(value=value):
                self.assertIn(value, section)


# ---------------------------------------------------------------------------
# Every vector reads as the manifest says
# ---------------------------------------------------------------------------


class TestEveryVectorReadsAsTheManifestSays(unittest.TestCase):
    def test_every_entry_is_supported_and_reproduces(self):
        for vector in MANIFEST["vectors"]:
            result = run(vector["id"])
            expect = vector["expect"]
            with self.subTest(vector=vector["id"]):
                self.assertEqual(len(result["entries"]), len(expect["entries"]))
                for entry, kind, wanted in zip(result["entries"], result["chain"].classes,
                                               expect["entries"]):
                    self.assertEqual(entry.seq, wanted["seq"])
                    self.assertEqual(kind, SUPPORTED)
                    self.assertEqual(entry.format_version, wanted["formatVersion"])
                    self.assertEqual(entry.entry_type, wanted["entryType"])
                    self.assertEqual(entry.entry_hash, wanted["entryHash"])
                    self.assertEqual(entry_hash(entry), wanted["entryHash"])

    def test_the_chain_has_no_integrity_problem_in_any_vector(self):
        for vector in MANIFEST["vectors"]:
            problems = run(vector["id"])["chain"].problems
            with self.subTest(vector=vector["id"]):
                self.assertEqual(
                    sum(1 for p in problems if p.category in _INTEGRITY_CATEGORIES),
                    vector["expect"]["chainIntegrityProblems"],
                    [p.render() for p in problems],
                )
                self.assertTrue(run(vector["id"])["chain"].ok)

    def test_every_leaf_set_has_its_listed_outcome(self):
        checked = 0
        outcomes = {"BOUND": BOUND, "FAILED": FAILED}
        for vector in MANIFEST["vectors"]:
            for wanted in vector["expect"].get("leafSets", []):
                with self.subTest(vector=vector["id"], file=wanted["file"]):
                    parsed, verdict = run(vector["id"])["leaf_sets"][wanted["file"]]
                    self.assertEqual(parsed.seq, wanted["seq"])
                    self.assertEqual(verdict.outcome, outcomes[wanted["binding"]],
                                     [f.render() for f in verdict.findings])
                    self.assertEqual(verdict.recomputed_root, wanted["recomputedRoot"])
                    if "issuedAt" in wanted:
                        (leaf,) = parsed.leaves
                        self.assertEqual(leaf.issued_at, wanted["issuedAt"])
                    if "boundToChain" in wanted:
                        # I03: every binding comparison holds, and §3.5 still fails it.
                        self.assertEqual(verdict.bound_to_chain, wanted["boundToChain"])
                    if "leafCount" in wanted:
                        self.assertEqual(len(parsed.leaves), wanted["leafCount"])
                    checked += 1
        self.assertEqual(checked, 6)

    def test_every_proof_has_its_listed_class(self):
        checked = 0
        classes = {"VERIFIED": proofs.VERIFIED, "FAILED": proofs.FAILED}
        for vector in MANIFEST["vectors"]:
            for wanted in vector["expect"].get("proofs", []):
                with self.subTest(vector=vector["id"], file=wanted["file"]):
                    document, verdict = run(vector["id"])["proofs"][wanted["file"]]
                    self.assertEqual(verdict.proof_class, classes[wanted["cls"]],
                                     [f.render() for f in verdict.findings])
                    self.assertEqual(document["entry"]["seq"], wanted["seq"])
                    if wanted["cls"] == "VERIFIED":
                        self.assertTrue(verdict.bound)
                        self.assertTrue(all(verdict.steps.values()))
                        self.assertEqual(document["leaf"]["issuedAt"], wanted["issuedAt"])
                    checked += 1
        self.assertEqual(checked, 4)

    def test_the_report_and_the_command_line(self):
        for vector in MANIFEST["vectors"]:
            expect = vector["expect"]
            report = run(vector["id"])["report"]
            with self.subTest(vector=vector["id"]):
                if "integrityFindings" in expect:
                    self.assertEqual(len(report.of_kind(Kind.INTEGRITY)),
                                     expect["integrityFindings"], _integrity(run(vector["id"])))
                else:
                    self.assertEqual(bool(report.of_kind(Kind.INTEGRITY)), expect["integrity"])
                self.assertEqual(bool(report.of_kind(Kind.CAPABILITY)), expect["capability"])
                self.assertFalse(report.of_kind(Kind.AVAILABILITY))
                self.assertEqual(report.verdict(), Verdict(expect["referenceVerdict"]))
            directory = os.path.join(VECTORS, vector["dir"])
            for extra in ([], ["--json"]):
                with self.subTest(vector=vector["id"], json=bool(extra)):
                    out = io.StringIO()
                    with contextlib.redirect_stdout(out):
                        code = main(["--dir", directory] + extra)
                    self.assertEqual(code, EXIT_CODES[Verdict(expect["referenceVerdict"])])
                    if extra:
                        self.assertEqual(json.loads(out.getvalue())["verdict"],
                                         expect["referenceVerdict"])
                    else:
                        self.assertIn("VERDICT: %s" % expect["referenceVerdict"], out.getvalue())


# ---------------------------------------------------------------------------
# The eight requirements, each by name
# ---------------------------------------------------------------------------


class TestIssuanceEpisodes(unittest.TestCase):
    def test_1_episode_A_at_instant_A_verifies(self):
        result = run("I01")
        parsed, verdict = result["leaf_sets"]["leaf-set-2.json"]
        self.assertEqual(verdict.outcome, BOUND)
        self.assertEqual(parsed.leaves[0].issued_at, EPISODE["A"]["issuedAt"])
        document, classified = result["proofs"]["proof-episode-a.json"]
        self.assertEqual(classified.proof_class, proofs.VERIFIED)
        self.assertEqual(document["leaf"]["issuedAt"], EPISODE["A"]["issuedAt"])
        self.assertEqual(document["entry"]["seq"], EPISODE["A"]["seq"])

    def test_2_a_later_episode_B_of_the_same_serial_at_instant_B_verifies(self):
        result = run("I01")
        a, _ = result["leaf_sets"]["leaf-set-2.json"]
        b, verdict = result["leaf_sets"]["leaf-set-3.json"]
        self.assertEqual(verdict.outcome, BOUND)
        self.assertEqual(b.leaves[0].identity, a.leaves[0].identity)
        self.assertEqual(b.leaves[0].identity, (SERIAL["editionId"], SERIAL["serialNo"]))
        self.assertEqual(b.leaves[0].issued_at, EPISODE["B"]["issuedAt"])
        self.assertGreater(b.seq, a.seq)
        document, classified = result["proofs"]["proof-episode-b.json"]
        self.assertEqual(classified.proof_class, proofs.VERIFIED)
        self.assertTrue(classified.bound)
        self.assertEqual(document["leaf"]["issuedAt"], EPISODE["B"]["issuedAt"])
        self.assertEqual(result["report"].verdict(), Verdict.VERIFIED)

    def test_3_no_finding_arises_solely_because_the_two_instants_differ(self):
        self.assertNotEqual(EPISODE["A"]["issuedAt"], EPISODE["B"]["issuedAt"])
        report = run("I01")["report"]
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [])
        self.assertEqual(report.of_kind(Kind.CAPABILITY), [])
        self.assertEqual(report.of_kind(Kind.AVAILABILITY), [])
        # Not as integrity, and not dressed as anything else either: no line of the
        # report — note, observation or finding — names the recurrence or the
        # instants at all.
        rendered = report.render()
        self.assertNotIn("duplicate", rendered.lower())
        self.assertNotIn(str(EPISODE["A"]["issuedAt"]), rendered)
        self.assertNotIn(str(EPISODE["B"]["issuedAt"]), rendered)
        self.assertEqual(
            [f.render() for f in report.of_kind(Kind.NOTE) if "#7" in f.message], []
        )

    def test_3_the_same_holds_with_the_two_episodes_alone_in_a_run(self):
        # Without the proofs: the chain and the two leaf sets only, so nothing but a
        # comparison across entries could object.
        directory = os.path.join(VECTORS, BY_ID["I01"]["dir"])
        artifacts = load_from_directory(directory)
        artifacts.proofs = []
        report = verify_artifacts(artifacts)
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [])
        self.assertEqual(report.verdict(), Verdict.VERIFIED)

    def test_4_the_earlier_episode_s_documents_are_unchanged_after_B_exists(self):
        directory = os.path.join(VECTORS, BY_ID["I02"]["dir"])
        for name, original in BY_ID["I02"]["sameBytesAs"].items():
            with self.subTest(file=name):
                self.assertEqual(_bytes(directory, name), _bytes(ROOT, original))
        # Entries 1 and 2 of the later chain are V04's, member for member.
        later = json.loads(_bytes(directory, "entries.json"))["entries"]
        earlier = json.loads(_bytes(V04, "entries.json"))["entries"]
        self.assertEqual(later[:2], earlier)
        self.assertEqual(len(later), 3)
        # And they are classified exactly as they were in V04's own directory.
        before = _run_directory(V04)
        after = run("I02")
        _, proof_before = before["proofs"]["proof-card.json"]
        _, proof_after = after["proofs"]["proof-episode-a.json"]
        self.assertEqual(proof_after.proof_class, proof_before.proof_class)
        self.assertEqual(proof_after.proof_class, proofs.VERIFIED)
        self.assertEqual(proof_after.steps, proof_before.steps)
        self.assertEqual(proof_after.bound, proof_before.bound)
        set_before = before["leaf_sets"]["leaf-set-2.json"]
        set_after = after["leaf_sets"]["leaf-set-2.json"]
        self.assertEqual(set_after[0].digest_hex, set_before[0].digest_hex)
        self.assertEqual(set_after[1].outcome, set_before[1].outcome)
        self.assertEqual(set_after[1].recomputed_root, set_before[1].recomputed_root)
        self.assertEqual(after["report"].verdict(), Verdict.VERIFIED)

    def test_5_two_episodes_in_one_leaf_set_are_still_a_duplicate(self):
        result = run("I03")
        parsed, verdict = result["leaf_sets"]["leaf-set-4.json"]
        # The arithmetic holds — the root reproduces and binds — and §3.5 still refuses.
        self.assertEqual(verdict.recomputed_root, MANIFEST["hashVectors"][1]["merkleRoot"])
        self.assertTrue(verdict.bound_to_chain)
        self.assertEqual([leaf.issued_at for leaf in parsed.leaves],
                         [EPISODE["A"]["issuedAt"], EPISODE["B"]["issuedAt"]])
        (finding,) = _integrity(result)
        self.assertIn(
            "duplicate leaf identity %s #%d at indices 0 and 1 (§3.5)"
            % (SERIAL["editionId"], SERIAL["serialNo"]),
            finding,
        )
        self.assertEqual(result["report"].verdict(), Verdict.FAILED)

    def test_5_the_rule_is_per_leaf_set_and_ignores_issuedAt(self):
        a, _ = run("I01")["leaf_sets"]["leaf-set-2.json"]
        b, _ = run("I01")["leaf_sets"]["leaf-set-3.json"]
        # The control: each episode's own set is clean ...
        self.assertEqual(duplicate_problems(a.leaves), [])
        self.assertEqual(duplicate_problems(b.leaves), [])
        # ... and the two holdings together are one duplicate, whatever the instants.
        (problem,) = duplicate_problems(a.leaves + b.leaves)
        self.assertIn("at indices 0 and 1 (§3.5)", problem)

    def test_6_an_altered_committed_issuedAt_still_fails_in_the_leaf_set(self):
        result = run("I04a")
        parsed, verdict = result["leaf_sets"]["leaf-set-2.json"]
        self.assertEqual(parsed.leaves[0].issued_at, EPISODE["B"]["issuedAt"])
        self.assertEqual(verdict.outcome, FAILED)
        self.assertNotEqual(verdict.recomputed_root, EPISODE["A"]["leafHash"])
        self.assertTrue(any(EPISODE["A"]["leafHash"] in f for f in _integrity(result)))
        self.assertEqual(result["report"].verdict(), Verdict.FAILED)

    def test_6_an_altered_committed_issuedAt_still_fails_in_the_proof(self):
        result = run("I04b")
        document, verdict = result["proofs"]["proof-episode-a.json"]
        self.assertEqual(document["leaf"]["issuedAt"], EPISODE["B"]["issuedAt"])
        self.assertEqual(document["leafHash"], EPISODE["A"]["leafHash"])
        self.assertEqual(verdict.proof_class, proofs.FAILED)
        wanted = BY_ID["I04b"]["expect"]["proofs"][0]["recomputedLeafHash"]
        self.assertTrue(any(wanted in f for f in _integrity(result)), _integrity(result))
        # The honest leaf set beside it still binds: the tamper is the proof's alone.
        _, leaf_set = result["leaf_sets"]["leaf-set-2.json"]
        self.assertEqual(leaf_set.outcome, BOUND)
        self.assertEqual(result["report"].verdict(), Verdict.FAILED)

    def test_7_the_report_text_carries_1_17_s_semantics(self):
        limit = {int(text.split(".", 1)[0]): text for text in LIMITS}
        self.assertIn("one entry per issuance episode", limit[3])
        self.assertNotIn("one entry per issued card", limit[3])
        self.assertIn("Nor is a count of card_issuance entries a count of serials", limit[4])
        self.assertIn("one per card per issuance episode", limit[6])
        self.assertIn("for as long as that episode's holdings last", limit[6])
        self.assertIn("a unit issued again carries the later episode's instant", limit[6])
        self.assertIn("Nor does it explain a return", limit[9])
        self.assertIn("is a later issuance episode — not a finding", limit[9])
        # Episodes of one serial are correlatable by their public identity; limit 9 says so,
        # and denies only a dedicated ending marker or episode-to-episode link.
        self.assertIn("The two episodes are correlatable by their repeated public (editionId, "
                      "serialNo)", limit[9])
        self.assertIn("no dedicated episode-ending marker or episode-to-episode link", limit[9])
        self.assertNotIn("one unit's history", limit[9])
        # Each is the SPEC's own sentence, so neither can drift from the other.
        section_11 = re.sub(r"\s+", " ", _between("## 11. What verification proves", "## 12. "))
        section_11 = section_11.replace("`", "").replace("**", "")
        for phrase in ("One entry per issuance episode", "Nor is a count of card_issuance "
                       "entries a count of serials", "one per card per issuance episode",
                       "for as long as that episode's holdings last", "Nor does it explain a "
                       "return", "is a later issuance episode (§3.1) — not a finding",
                       "The two episodes are correlatable by their repeated public (editionId, "
                       "serialNo)", "no dedicated episode-ending marker or episode-to-episode "
                       "link: nothing in it commits that the earlier episode ended, or how."):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, section_11)

    def test_7_the_not_found_note_no_longer_says_never(self):
        verdict = proofs.classify_proof(
            {"found": False, "proofFormatVersion": 1, "entrySeq": 1, "reason": "not held"},
            None, None, None, "proof", entries_document_present=False,
        )
        self.assertEqual(verdict.proof_class, proofs.ANSWERED)
        (note,) = [f.message for f in verdict.findings if "§8.1" in f.message]
        self.assertIn("was not in it in that issuance episode", note)
        self.assertIn("an earlier entry under an earlier episode", note)
        self.assertNotIn("never in it", note)
        self.assertNotIn("was never in it", _between("### 8.1 ", "### 8.2 ").split("*(")[0])

    def test_7_a_card_issuance_is_observed_as_one_episode(self):
        lines = " ".join(run("I01")["report"].lines)
        self.assertIn("entry 2 commits one card at one issuance episode", lines)
        self.assertIn("entry 3 commits one card at one issuance episode", lines)

    def test_8_the_reported_version_is_1_17_or_later(self):
        # 1.18 (the nonce-bearing issuance) moved it past
        # 1.17; 1.17's box stays, as every earlier one does.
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
        self.assertRegex(_spec(), r"(?m)^\| 1\.17 \| ")
        self.assertIn("SPEC 1.37", Report(source="x").render().splitlines()[1])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["--dir", os.path.join(VECTORS, BY_ID["I01"]["dir"]), "--json"])
        # The JSON report has no member that states the SPEC version. This line
        # asserted `"1.20" in` the whole payload until 1.21, and it held only
        # because one limit's prose reads "(1.20)" — so it pinned nothing about
        # the version, and 1.21, whose rule adds no limit, showed it. What the
        # JSON run does state is asserted instead; the version is the banner's.
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["verdict"], "VERIFIED")
        self.assertNotIn("specVersion", payload)


# ---------------------------------------------------------------------------
# The prose says what the vectors show
# ---------------------------------------------------------------------------


class TestTheProse(unittest.TestCase):

    def test_section_3_5_is_per_leaf_set_and_refuses_recurrence_across_entries_nothing(self):
        section = re.sub(r"\s+", " ", _between("### 3.5 Duplicates", "## 4. "))
        self.assertIn("A leaf set MUST NOT contain two leaves sharing `(editionId, serialNo)`",
                      section)
        self.assertIn("The rule is per leaf set, and it holds whatever the two leaves' `issuedAt`",
                      section)
        self.assertIn("in leaf sets of different entries is not a duplicate", section)
        self.assertIn("MUST NOT report it as one", section)

    def test_section_6_2d_counts_entries_by_episode(self):
        section = re.sub(r"\s+", " ", _between("### 6.2d `card_issuance`", "### 6.2e "))
        self.assertIn("**One entry per issuance episode.**", section)
        self.assertNotIn("**One entry per issued card.**", section)
        for phrase in ("One entry per episode, and at most one current holding",
                       "Each episode carries its own `issuedAt`",
                       "Earlier leaf sets retain their original instant",
                       "Different `issuedAt` values across separate episodes are expected",
                       "or another issuance episode of the same serial",
                       "mints no new serial", "such as a Recipe give-back"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, section)

    def test_episodes_are_correlatable_and_only_a_dedicated_link_is_absent(self):
        # (editionId, serialNo) is public and committed in every episode, so the SPEC must not
        # claim two episodes of one serial cannot be correlated. What it may say is narrower:
        # no dedicated episode-to-episode reference or ending marker, and no finding for
        # either the recurrence or that absence. The I-vectors carry the behaviour (test_2,
        # test_3, test_5); this pins the words.
        spec = re.sub(r"\s+", " ", re.sub(r"^>[ ]?", "", _spec(), flags=re.M))
        for overclaim in ("one unit's history",
                          "Nothing in the log commits which episodes are one serial's",
                          "no artifact links two episodes",
                          "not to link two episodes, which the log does not commit",
                          "carry no link to one another"):
            with self.subTest(overclaim=overclaim):
                self.assertNotIn(overclaim, spec)
        section = re.sub(r"\s+", " ", _between("### 6.2d `card_issuance`", "### 6.2e "))
        self.assertIn("**Separate issuance episodes of the same public `(editionId, serialNo)` "
                      "are correlatable by that repeated identity.**", section)
        self.assertIn("any observer can tell that two `card_issuance` entries name one serial",
                      section)
        self.assertIn("a dedicated episode-to-episode reference or a dedicated episode-ending "
                      "marker", section)
        self.assertIn("MUST NOT treat either the recurrence or the absence of such a link as an "
                      "integrity finding", section)

    def test_section_9_3_gives_one_proof_per_episode(self):
        section = re.sub(r"\s+", " ", _between("### 9.3 ", "### 9.4 "))
        self.assertIn("A `card_issuance` proof is the proof of one issuance episode", section)

    def test_section_12_says_what_was_only_read_from_source(self):
        section = re.sub(r"\s+", " ", _between("## 12. Conformance", "## 13. Test vectors"))
        self.assertIn("None is a measurement of the live site, and none is a rule for a verifier", section)

    def test_no_earlier_vector_moved(self):
        # The family's own control: every fixture directory of 1.7-1.14 still has
        # the files its manifest lists, by digest — 1.17 added a directory and
        # touched none.
        for version in ("1.7", "1.8", "1.9", "1.10", "1.11", "1.12", "1.13", "1.14"):
            base = os.path.join(ROOT, "fixtures", "spec-" + version)
            manifest = json.loads(_bytes(base, "MANIFEST.json").decode("utf-8"))
            for vector in manifest["vectors"]:
                files = vector.get("files")
                if not isinstance(files, dict):
                    continue
                for name, digest in files.items():
                    with self.subTest(version=version, vector=vector["id"], file=name):
                        self.assertEqual(
                            hashlib.sha256(_bytes(base, vector["dir"], name)).hexdigest(),
                            digest,
                        )


# ---------------------------------------------------------------------------
# Every value from the prose, then from this package's encoders
# ---------------------------------------------------------------------------


def _u32(n: int) -> bytes:
    return struct.pack(">I", n)


def _u64(n: int) -> bytes:
    return struct.pack(">Q", n)


def _lp(b: bytes) -> bytes:
    return _u32(len(b)) + b


def _commitment(verification_id: str, salt_hex: str) -> str:
    """§4's v2 construction, from the prose."""
    return hashlib.sha256(
        b"scorch:holder:v2" + _lp(verification_id.encode("ascii"))
        + _lp(SERIAL["editionId"].encode("ascii")) + _u64(SERIAL["serialNo"])
        + _lp(bytes.fromhex(salt_hex))
    ).hexdigest()


def _leaf_bytes(issued_at: int, commitment: str) -> bytes:
    """§3.2 at leaf format 3, from the prose."""
    return (
        _u32(3) + _lp(SERIAL["editionId"].encode("ascii")) + _u64(SERIAL["serialNo"])
        + _u64(issued_at)
        + _lp(bytes.fromhex(SERIAL["artworkContentHash"].split(":", 1)[1]))
        + _lp(bytes.fromhex(SERIAL["metadataContentHash"].split(":", 1)[1]))
        + _lp(bytes.fromhex(commitment))
    )


class TestEveryValueFromTheProse(unittest.TestCase):
    def test_both_episodes_commitments_and_leaf_hashes(self):
        for episode in MANIFEST["episodes"]:
            with self.subTest(episode=episode["id"]):
                commitment = _commitment(episode["verificationId"], episode["salt"])
                self.assertEqual(commitment, episode["holderCommitment"])
                leaf = _leaf_bytes(episode["issuedAt"], commitment)
                self.assertEqual(len(leaf), 168)
                self.assertEqual(hashlib.sha256(b"\x00" + leaf).hexdigest(), episode["leafHash"])
                # And this package's own encoders, from a parsed leaf.
                ours = holder_commitment(4, episode["verificationId"],
                                         salt_from_hex(episode["salt"]), SERIAL["editionId"],
                                         SERIAL["serialNo"], "card_issuance")
                self.assertEqual(ours, commitment)
                parsed, _ = parse_leaf(dict(SERIAL, issuedAt=episode["issuedAt"],
                                            holderCommitment=commitment))
                self.assertEqual(encode_leaf(parsed, 3), leaf)
                self.assertEqual(leaf_hash(encode_leaf(parsed, 3)).hex(), episode["leafHash"])

    def test_the_two_episodes_differ_only_where_an_episode_may(self):
        a, b = EPISODE["A"], EPISODE["B"]
        leaf_a = _leaf_bytes(a["issuedAt"], a["holderCommitment"])
        leaf_b = _leaf_bytes(b["issuedAt"], b["holderCommitment"])
        # Same format, edition and serial; then the instant; then the same content
        # hashes; then the commitment, under a different salt and holder.
        self.assertEqual(leaf_a[:52], leaf_b[:52])
        self.assertNotEqual(leaf_a[52:60], leaf_b[52:60])
        self.assertEqual(leaf_a[60:132], leaf_b[60:132])
        self.assertNotEqual(leaf_a[132:], leaf_b[132:])

    def test_I03_s_leaves_under_entry_4_s_salt(self):
        for leaf in MANIFEST["leaves"][1:]:
            with self.subTest(leaf=leaf["id"]):
                commitment = _commitment(leaf["verificationId"], leaf["salt"])
                self.assertEqual(commitment, leaf["holderCommitment"])
                self.assertEqual(
                    hashlib.sha256(b"\x00" + _leaf_bytes(leaf["issuedAt"], commitment)).hexdigest(),
                    leaf["leafHash"],
                )
        left, right = (bytes.fromhex(leaf["leafHash"]) for leaf in MANIFEST["leaves"][1:])
        self.assertEqual(hashlib.sha256(b"\x01" + left + right).hexdigest(),
                         MANIFEST["hashVectors"][1]["merkleRoot"])

    def test_episode_B_s_leaf_segment_for_segment(self):
        (leaf,) = [item for item in MANIFEST["leaves"] if item["id"] == "episode-B"]
        joined = b"".join(bytes.fromhex(segment[1]) for segment in leaf["segments"])
        b = EPISODE["B"]
        self.assertEqual(joined, _leaf_bytes(b["issuedAt"], b["holderCommitment"]))
        self.assertEqual(hashlib.sha256(b"\x00" + joined).hexdigest(), leaf["leafHash"])

    def test_every_preimage_segment_for_segment_and_by_this_package(self):
        entries = {e.seq: e for e in run("I03")["entries"]}
        for hashed, seq in zip(MANIFEST["hashVectors"], (3, 4)):
            joined = b"".join(bytes.fromhex(segment[1]) for segment in hashed["segments"])
            with self.subTest(vector=hashed["id"]):
                self.assertEqual(len(joined), hashed["bytes"])
                self.assertEqual(hashlib.sha256(joined).hexdigest(), hashed["entryHash"])
                self.assertEqual(entry_preimage(entries[seq]), joined)
                self.assertEqual(entry_hash(entries[seq]), hashed["entryHash"])

    def test_the_I04_tamper_is_one_member_and_nothing_else(self):
        honest = _bytes(VECTORS, BY_ID["I01"]["dir"], "leaf-set-2.json")
        altered = _bytes(VECTORS, BY_ID["I04a"]["dir"], "leaf-set-2.json")
        swap = (b'"issuedAt":%d' % EPISODE["A"]["issuedAt"],
                b'"issuedAt":%d' % EPISODE["B"]["issuedAt"])
        self.assertEqual(honest.replace(*swap), altered)
        honest = _bytes(VECTORS, BY_ID["I01"]["dir"], "proof-episode-a.json")
        altered = _bytes(VECTORS, BY_ID["I04b"]["dir"], "proof-episode-a.json")
        self.assertEqual(honest.replace(*swap), altered)
        b = EPISODE["B"]
        restated = _leaf_bytes(b["issuedAt"], EPISODE["A"]["holderCommitment"])
        self.assertEqual(hashlib.sha256(b"\x00" + restated).hexdigest(),
                         BY_ID["I04a"]["expect"]["leafSets"][0]["recomputedRoot"])


if __name__ == "__main__":
    unittest.main()
