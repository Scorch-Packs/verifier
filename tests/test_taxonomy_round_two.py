"""The taxonomy inversions and the false claims found by review round two.

Five of round two's ten findings were the same defect ONE LAYER UP from where
round one fixed it. Each test here names the finding it pins and asserts on the
thing that actually went wrong — the KIND of a finding, or the exact sentence —
rather than on an outcome that was never at risk.

Where a fix only changes a message, the message is pinned. Round one shipped a
fix with no test at all (the CORRECTION taxonomy) and a test asserting an
outcome that could not have failed; both are what this file is written against.
"""

from __future__ import annotations

import copy
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fixtures import (  # noqa: E402
    anchor_bundle,
    build_chain,
    entries_envelope,
    entry_json,
    leaves_for,
    make_entry,
    proof_document,
    salt_hex_for,
    unwrapped,
)
from verifier.anchors import (  # noqa: E402
    NOT_RECOMPUTED_MARKER,
    parse_bundle,
    target_hash_phrase,
    verify_bundle,
)
from verifier.chain import Category, Problem, parse_entry, verify_chain  # noqa: E402
from verifier.fetch import ArtifactSet, LoadedDocument  # noqa: E402
from verifier.report import Kind, Status, Verdict  # noqa: E402
from verifier.__main__ import (  # noqa: E402
    _AVAILABILITY_CATEGORIES,
    _INTEGRITY_CATEGORIES,
    _word_incomplete,
    verify_artifacts,
)

from fixtures import varbytes  # noqa: E402
import base64  # noqa: E402


def _entries_document(entries):
    payload = entries_envelope(entries)
    return LoadedDocument(
        origin="entries.json",
        raw=json.dumps(payload).encode("utf-8"),
        parsed=payload,
    )


def _text(report):
    return unwrapped(report.render())


def _findings(result, kind):
    return [f for f in result.findings if f.kind is kind]


def _bundle_text(result):
    return " ".join(f.message for f in result.findings)


# ---------------------------------------------------------------------------
# Finding 5 — round one's CORRECTION fix had NO TEST. Mutation SURVIVED.
# ---------------------------------------------------------------------------


class TestCorrectionIsAvailabilityNotIntegrity(unittest.TestCase):
    """"This entry corrects seq N, which is not in this log" is the same fact as
    FRAGMENT: the reader downloaded a window that does not reach back far
    enough. Round one moved ``Category.CORRECTION`` out of
    ``_INTEGRITY_CATEGORIES`` and wrote no test, so putting it back left all 266
    tests passing.
    """

    def _fragment_with_a_correction(self):
        entries, leaf_sets = build_chain(2)
        salt = salt_hex_for(3)
        third = make_entry(
            3,
            entries[1].entry_hash,
            leaves_for(3, salt),
            salt,
            entry_type="correction",
            corrects_seq=1,
            correction_reason="omitted a card",
        )
        # A suffix: entries 2 and 3, so the entry 3 corrects is not in the run.
        return [entries[1], third]

    def test_the_tables_disagree_about_it(self):
        self.assertIn(Category.CORRECTION, _AVAILABILITY_CATEGORIES)
        self.assertNotIn(Category.CORRECTION, _INTEGRITY_CATEGORIES)

    def test_the_report_files_it_under_AVAILABILITY(self):
        artifacts = ArtifactSet(
            description="test", entries=_entries_document(self._fragment_with_a_correction())
        )
        report = verify_artifacts(artifacts)
        about = [f for f in report.findings if "corrects entry 1" in f.message]
        self.assertEqual(len(about), 1, [f.render() for f in report.findings])
        self.assertIs(about[0].kind, Kind.AVAILABILITY)

    def test_it_does_not_make_the_verdict_FAILED(self):
        artifacts = ArtifactSet(
            description="test", entries=_entries_document(self._fragment_with_a_correction())
        )
        report = verify_artifacts(artifacts)
        self.assertEqual(
            report.of_kind(Kind.INTEGRITY), [], [f.render() for f in report.findings]
        )
        self.assertIsNot(report.verdict(), Verdict.FAILED)


# ---------------------------------------------------------------------------
# Finding 10 — a CORRECTION rendered with the FRAGMENT sentence, unpunctuated
# ---------------------------------------------------------------------------


class TestCorrectionWording(unittest.TestCase):
    def test_it_is_not_spliced_onto_the_fragment_sentence(self):
        problem = Problem(
            Category.CORRECTION, "corrects entry 1, which is not in this log", 3
        )
        worded = _word_incomplete(problem)
        self.assertNotIn(
            "this log This is reported as a fragment",
            worded,
            "the fragment clause was appended to a sentence that does not end",
        )
        self.assertIn("does not reach back far enough", worded)

    def test_every_availability_category_has_its_own_branch(self):
        """``_word_incomplete`` special-cased EMPTY and treated everything else
        as a fragment. Adding a third category to the table did not add a third
        branch, and nothing noticed."""
        wordings = {
            category: _word_incomplete(Problem(category, "a message here", 1))
            for category in _AVAILABILITY_CATEGORIES
        }
        self.assertEqual(len(set(wordings.values())), len(_AVAILABILITY_CATEGORIES))

    def test_the_fragment_wording_is_unchanged(self):
        problem = Problem(Category.FRAGMENT, "not a chain from genesis - x.", 2)
        self.assertIn("reported as a fragment rather than as corruption", _word_incomplete(problem))


# ---------------------------------------------------------------------------
# Finding 6 — two problems for one defect, and MALFORMED inside _C1_CATEGORIES
# ---------------------------------------------------------------------------


class TestOneDefectOneProblem(unittest.TestCase):
    def test_seq_one_with_a_predecessor_draws_exactly_one(self):
        entries, _ = build_chain(2)
        broken = parse_entry(dict(entry_json(entries[0]), prevEntryHash="cd" * 32))
        verdict = verify_chain([broken, entries[1]])
        about = [p for p in verdict.problems if p.seq == 1]
        self.assertEqual(len(about), 1, [p.render() for p in verdict.problems])

    def test_a_null_predecessor_at_seq_seven_draws_one_about_the_null(self):
        entries, _ = build_chain(3)
        broken = parse_entry(dict(entry_json(entries[1]), prevEntryHash=None))
        verdict = verify_chain([broken, entries[2]])
        about_null = [
            p for p in verdict.problems if p.seq == 2 and "prevEntryHash is null" in p.message
        ]
        self.assertEqual(len(about_null), 1, [p.render() for p in verdict.problems])

    def test_a_malformed_entry_is_not_described_as_a_failed_comparison(self):
        """MALFORMED sat in ``_C1_CATEGORIES``, so C1 reported an entry §6.2
        refuses to HASH as one that "did not reproduce from their own fields" —
        a sentence about a comparison that never happened."""
        entries, _ = build_chain(2)
        broken = parse_entry(dict(entry_json(entries[0]), prevEntryHash="cd" * 32))
        artifacts = ArtifactSet(
            description="test", entries=_entries_document([broken, entries[1]])
        )
        report = verify_artifacts(artifacts)
        detail = report.conformance["C1"].detail
        # "refused by §6.2" until SPEC 1.7, whose §0.5 refuses at three steps —
        # the envelope (§0.4), a closed format's registry (§6.2c) and §6.2.
        self.assertIn("refused as malformed (§0.5) before any hash was computed", detail)
        self.assertNotIn("1 of 2 entries did not reproduce", detail)


# ---------------------------------------------------------------------------
# Findings 3 and 4 — a claimed independent recomputation that did not happen
# ---------------------------------------------------------------------------


class TestNoAnchorNoteClaimsARecomputationThatDidNotHappen(unittest.TestCase):
    """§10.2: "attestedHash proves nothing against entry.entryHash beside it.
    Both are publisher-written."

    Round one fixed the RFC 3161 note and left the OpenTimestamps one saying
    "the .ots file commits to the recomputed entry hash" on the same
    un-recomputed path. The guard written alongside it was a literal negative
    assertion against the RFC 3161 wording, so the OpenTimestamps phrasing
    walked straight past it. This one counts the qualifier instead: it must
    appear once for EVERY anchor whose digest was reported, whatever words the
    surrounding sentence uses.
    """

    def setUp(self):
        entries, _ = build_chain(1)
        self.entry = entries[0]
        self.bundle = anchor_bundle(self.entry)  # one rfc3161 + one opentimestamps

    def test_the_qualifier_appears_once_per_anchor(self):
        result = verify_bundle(parse_bundle(self.bundle), None)
        text = _bundle_text(result)
        self.assertEqual(
            text.count(NOT_RECOMPUTED_MARKER),
            2,
            "every anchor's digest note must carry the qualifier: %s" % text,
        )

    def test_no_note_claims_a_recomputation(self):
        result = verify_bundle(parse_bundle(self.bundle), None)
        text = _bundle_text(result)
        for claim in (
            "the recomputed entry hash",
            "the entry hash this verifier recomputed",
            "commits to the recomputed",
        ):
            self.assertNotIn(claim, text, "a note claims a recomputation that did not happen")

    def test_with_a_recomputed_hash_both_notes_DO_claim_one(self):
        """The control, and it is a real control: it fails if the conditional is
        wired backwards or stubbed out."""
        result = verify_bundle(parse_bundle(self.bundle), self.entry.entry_hash)
        text = _bundle_text(result)
        self.assertEqual(text.count("the entry hash this verifier recomputed"), 2)
        self.assertNotIn(NOT_RECOMPUTED_MARKER, text)

    def test_both_notes_take_their_words_from_one_function(self):
        self.assertIn(NOT_RECOMPUTED_MARKER, target_hash_phrase(False))
        self.assertNotIn(NOT_RECOMPUTED_MARKER, target_hash_phrase(True))


class TestC7DoesNotClaimAnIndependentRecomputation(unittest.TestCase):
    """Finding 3: the C7 conformance line asserted "independently recomputed
    entry hashes" TWELVE LINES BELOW its own availability finding saying no
    recomputed hash was available. The identical sentence had been fixed inside
    the anchor note one round earlier and not carried here.
    """

    def _report(self, with_entries):
        entries, _ = build_chain(1)
        bundle = anchor_bundle(entries[0])
        artifacts = ArtifactSet(
            description="test",
            entries=_entries_document(entries) if with_entries else None,
            bundles=[
                LoadedDocument(origin="anchors-1.json", raw=b"{}", parsed=bundle)
            ],
        )
        return verify_artifacts(artifacts)

    def test_without_an_entries_document_C7_says_so(self):
        report = self._report(with_entries=False)
        detail = report.conformance["C7"].detail
        self.assertIsNot(report.conformance["C7"].status, Status.CHECKED)
        self.assertIn("NONE could be compared against an independently recomputed", detail)
        self.assertNotIn("checked 2 attested digest(s) against independently recomputed", detail)

    def test_with_empty_bundles_C7_blames_no_missing_entry_hash(self):
        """A live run holds every entry and a bundle for each, with no anchor in any: C7
        said "no entry hash was available for any of these seqs", of hashes C1 had just
        recomputed."""
        entries, _ = build_chain(1)
        bundle = dict(anchor_bundle(entries[0]), anchors=[])
        report = verify_artifacts(ArtifactSet(
            description="test",
            entries=_entries_document(entries),
            bundles=[LoadedDocument(origin="anchors-1.json", raw=b"{}", parsed=bundle)],
        ))
        self.assertIs(report.conformance["C7"].status, Status.NOT_EXERCISED)
        self.assertEqual(report.conformance["C7"].detail,
                         "no anchor bundle this program could read carried an attested digest")

    def test_with_an_entries_document_C7_says_that_instead(self):
        report = self._report(with_entries=True)
        self.assertIs(report.conformance["C7"].status, Status.CHECKED)
        self.assertIn("recomputed itself from §6.3", report.conformance["C7"].detail)

    def test_the_two_details_are_not_the_same_sentence(self):
        self.assertNotEqual(
            self._report(True).conformance["C7"].detail,
            self._report(False).conformance["C7"].detail,
        )


# ---------------------------------------------------------------------------
# Finding 8 — an unrecognised OpenTimestamps op refused and reported as INTEGRITY
# ---------------------------------------------------------------------------


class TestAnUnrecognisedOtsOpIsNotAnIntegrityFailure(unittest.TestCase):
    """§10.4: "An unrecognised op or tag SHOULD be reported and MUST NOT be
    refused — the format is extensible and a real client accepts ops this table
    does not list." The TAG path had this right and the OP path did not, and it
    flipped the top-line verdict on an honest file.
    """

    def _bundle_with_op(self, op_byte):
        entries, _ = build_chain(1)
        entry = entries[0]
        digest = bytes.fromhex(entry.entry_hash)
        magic = b"\x00OpenTimestamps\x00\x00Proof\x00" + bytes.fromhex("bf89e2e884e89294")
        attestation = b"\x00" + bytes.fromhex("83dfe30d2ef90c8e") + varbytes(
            varbytes(b"https://alice.btc.calendar.test")
        )
        # a real append, then an op this reader does not implement
        timestamp = b"\xf0" + varbytes(b"\x01\x02") + bytes([op_byte]) + attestation
        proof = magic + b"\x01" + b"\x08" + digest + timestamp
        bundle = copy.deepcopy(anchor_bundle(entry, include_rfc3161=False))
        bundle["anchors"][0]["proof"] = base64.b64encode(proof).decode("ascii")
        return entry, bundle

    def test_it_is_reported_as_CAPABILITY(self):
        entry, bundle = self._bundle_with_op(0x5A)
        result = verify_bundle(parse_bundle(bundle), entry.entry_hash)
        self.assertTrue(_findings(result, Kind.CAPABILITY), _bundle_text(result))
        self.assertIn("0x5a", _bundle_text(result))

    def test_it_is_NOT_reported_as_INTEGRITY(self):
        entry, bundle = self._bundle_with_op(0x5A)
        result = verify_bundle(parse_bundle(bundle), entry.entry_hash)
        self.assertEqual(
            _findings(result, Kind.INTEGRITY), [], _bundle_text(result)
        )

    def test_it_does_not_flip_the_verdict_to_FAILED(self):
        entry, bundle = self._bundle_with_op(0x5A)
        artifacts = ArtifactSet(
            description="test",
            entries=_entries_document([entry]),
            bundles=[LoadedDocument(origin="anchors.json", raw=b"{}", parsed=bundle)],
        )
        report = verify_artifacts(artifacts)
        self.assertEqual(
            report.of_kind(Kind.INTEGRITY), [], [f.render() for f in report.findings]
        )
        self.assertIsNot(report.verdict(), Verdict.FAILED)

    def test_a_known_op_still_walks_the_whole_tree(self):
        """The control. Without it, "no integrity finding" could be bought by
        never parsing anything."""
        entries, _ = build_chain(1)
        entry = entries[0]
        bundle = copy.deepcopy(anchor_bundle(entry, include_rfc3161=False))
        result = verify_bundle(parse_bundle(bundle), entry.entry_hash)
        self.assertEqual(_findings(result, Kind.CAPABILITY), [])
        self.assertIn("pending", _bundle_text(result))


class TestThePendingOnlyWording(unittest.TestCase):
    """Taste, fixed in passing: a bundle carrying only a PENDING attestation was
    told "a Bitcoin attestation here is read from the file", which describes an
    attestation the file does not have."""

    def test_a_pending_only_proof_is_not_told_about_a_bitcoin_attestation(self):
        entries, _ = build_chain(1)
        bundle = anchor_bundle(entries[0], include_rfc3161=False)
        result = verify_bundle(parse_bundle(bundle), entries[0].entry_hash)
        text = _bundle_text(result)
        self.assertIn("carries no blockchain attestation yet", text)
        self.assertNotIn("Bitcoin attestation here is read from the file", text)


# ---------------------------------------------------------------------------
# Finding 9 — C4 marked FAILED when the only thing missing is step 6
# ---------------------------------------------------------------------------


class TestAnUnboundProofIsNotAFailedProof(unittest.TestCase):
    def _report(self, with_entries):
        entries, leaf_sets = build_chain(2)
        entry = entries[1]
        proofs = [
            LoadedDocument(
                origin="proof-%d.json" % index,
                raw=b"{}",
                parsed=proof_document(entry, leaf_sets[entry.seq], index),
            )
            for index in range(3)
        ]
        artifacts = ArtifactSet(
            description="test",
            entries=_entries_document(entries) if with_entries else None,
            proofs=proofs,
        )
        return verify_artifacts(artifacts)

    def test_three_good_proofs_with_no_chain_are_NOT_EXERCISED(self):
        report = self._report(with_entries=False)
        record = report.conformance["C4"]
        self.assertIs(record.status, Status.NOT_EXERCISED)
        self.assertIn("Nothing here failed", record.detail)
        self.assertNotIn("did not verify", record.detail)

    def test_and_there_is_no_integrity_finding_to_go_with_it(self):
        report = self._report(with_entries=False)
        self.assertEqual(
            report.of_kind(Kind.INTEGRITY), [], [f.render() for f in report.findings]
        )
        self.assertIsNot(report.verdict(), Verdict.FAILED)

    def test_the_same_proofs_WITH_a_chain_are_CHECKED(self):
        report = self._report(with_entries=True)
        self.assertIs(report.conformance["C4"].status, Status.CHECKED)
        self.assertIn("3 proof(s) verified end to end", report.conformance["C4"].detail)

    def test_a_genuinely_broken_proof_is_still_FAILED(self):
        """The control that keeps the fix from being "never report a failure"."""
        entries, leaf_sets = build_chain(2)
        entry = entries[1]
        document = proof_document(entry, leaf_sets[entry.seq], 0)
        document["leafHash"] = "00" * 32
        artifacts = ArtifactSet(
            description="test",
            entries=_entries_document(entries),
            proofs=[LoadedDocument(origin="p.json", raw=b"{}", parsed=document)],
        )
        report = verify_artifacts(artifacts)
        self.assertIs(report.conformance["C4"].status, Status.FAILED)


class TestAnUnreadableEntriesDocumentIsNotAProofFailure(unittest.TestCase):
    """The same inversion one call site along: a PRESENT but unreadable entries
    document left an empty dict being passed as the chain, and step 6 then
    reported "the proof names entry N, which is not in the entries document" as
    an INTEGRITY finding."""

    def test_an_unreadable_envelope_leaves_the_proof_unbound_not_broken(self):
        entries, leaf_sets = build_chain(1)
        payload = dict(entries_envelope(entries), entriesFormatVersion=99)
        artifacts = ArtifactSet(
            description="test",
            entries=LoadedDocument(
                origin="entries.json",
                raw=json.dumps(payload).encode("utf-8"),
                parsed=payload,
            ),
            proofs=[
                LoadedDocument(
                    origin="p.json",
                    raw=b"{}",
                    parsed=proof_document(entries[0], leaf_sets[1], 0),
                )
            ],
        )
        report = verify_artifacts(artifacts)
        self.assertEqual(
            report.of_kind(Kind.INTEGRITY), [], [f.render() for f in report.findings]
        )
        self.assertTrue(report.of_kind(Kind.CAPABILITY))
        self.assertIsNot(report.verdict(), Verdict.FAILED)


if __name__ == "__main__":
    unittest.main()
