"""SPEC 1.2 — entry format 2, and the version gate the chain path did not have.

The headline finding of review round two: an honest ``formatVersion: 2`` entry
was reported **VERDICT: FAILED, integrity failure**. ``chain.py`` had no version
gate at all, so it applied the v1 preimage to a v2 entry, failed to reproduce the
hash, and reported ``Category.HASH`` — which sits in ``_INTEGRITY_CATEGORIES``.
A v2 leaf set and a v2 proof both raised ``CapabilityError`` correctly; only the
chain did not. The same rule reaching two of the three places the condition
holds.

Every test here is written so that removing the fix makes it red. The v2 vectors
are hand-assembled against ``hashlib`` rather than taken from the encoder, so a
test cannot agree with the code by construction.
"""

from __future__ import annotations

import hashlib
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fixtures import (  # noqa: E402
    EDITION_A,
    HOLDER_HOUSE,
    build_chain,
    entries_envelope,
    entry_json,
    leaves_for,
    make_entry,
    proof_document,
    salt_hex_for,
    tier_stats_for,
    tier_stats_json,
    unwrapped,
)
from verifier.chain import (  # noqa: E402
    ENTRY_FORMAT_VERSIONS,
    RARITY_ORDER,
    Category,
    MalformedEntry,
    TierStat,
    check_coherence,
    entry_hash,
    entry_preimage,
    parse_entries,
    parse_entry,
    preimage_label,
    verify_chain,
)
from verifier.commitment import (  # noqa: E402
    holder_commitment,
    holder_commitment_preimage_v2,
)
from verifier.report import CapabilityError, Kind, Status, Verdict  # noqa: E402
from verifier.__main__ import verify_artifacts  # noqa: E402
from verifier.fetch import ArtifactSet, LoadedDocument  # noqa: E402

import json  # noqa: E402


def _artifacts_from(entries):
    payload = entries_envelope(entries)
    raw = json.dumps(payload).encode("utf-8")
    return ArtifactSet(
        description="test",
        entries=LoadedDocument(origin="entries.json", raw=raw, parsed=payload),
    )


def _text(report):
    return unwrapped(report.render())


class TestTheEntryPreimageAtVersionTwo(unittest.TestCase):
    """§6.3's v2 tail, assembled by hand from the specification's prose."""

    def setUp(self):
        self.salt = bytes.fromhex(salt_hex_for(1))
        self.leaves = leaves_for(1, salt_hex_for(1), 2)
        self.entry = make_entry(1, None, self.leaves, salt_hex_for(1), format_version=2)

    def test_the_v2_tail_is_exactly_what_section_6_3_prints(self):
        stats = self.entry.tier_stats
        tail = len(stats).to_bytes(4, "big")
        for stat in stats:
            name = stat.tier.encode("utf-8")
            tail += (
                len(name).to_bytes(4, "big")
                + name
                + stat.cards.to_bytes(8, "big")
                + stat.distinct_holders.to_bytes(8, "big")
                + stat.top_holder_cards.to_bytes(8, "big")
            )

        head = (
            b"scorch:entry:v1"
            + b"\x00" * 32
            + bytes.fromhex(self.entry.merkle_root)
            + self.entry.seq.to_bytes(8, "big")
            + self.entry.published_at.to_bytes(8, "big")
            + self.entry.leaf_count.to_bytes(8, "big")
            + (2).to_bytes(4, "big")
            + bytes([0])
            + (0).to_bytes(8, "big")
            + (0).to_bytes(4, "big")
            + (len(self.salt)).to_bytes(4, "big")
            + self.salt
        )
        self.assertEqual(entry_preimage(self.entry), head + tail)
        self.assertEqual(
            entry_hash(self.entry), hashlib.sha256(head + tail).hexdigest()
        )

    def test_a_v1_entry_stops_before_the_tail(self):
        """"A v1 entry stops above" — so the two layouts differ in length."""
        v1, _ = build_chain(1, 1)
        v2, _ = build_chain(1, 2)
        self.assertLess(len(entry_preimage(v1[0])), len(entry_preimage(v2[0])))

    def test_the_domain_tag_stays_at_v1_in_a_v2_entry(self):
        """§6.3: deliberate, not an oversight. The tag is inside the bytes being
        hashed, so it can never tell a reader which layout to apply."""
        self.assertTrue(entry_preimage(self.entry).startswith(b"scorch:entry:v1"))
        self.assertNotIn(b"scorch:entry:v2", entry_preimage(self.entry))

    def test_the_tier_bytes_are_load_bearing(self):
        """Move one integer and the hash moves. Without this, the tail could be
        appended as zero bytes and every test above would still pass."""
        moved = TierStat("common", 2, 1, 1)
        other = make_entry(
            1,
            None,
            self.leaves,
            salt_hex_for(1),
            format_version=2,
            tier_stats=[moved] + list(self.entry.tier_stats[1:]),
        )
        self.assertNotEqual(other.entry_hash, self.entry.entry_hash)


class TestTheHolderCommitmentAtVersionTwo(unittest.TestCase):
    def setUp(self):
        self.salt = bytes(range(32))

    def test_hand_assembled_preimage(self):
        expected = (
            b"scorch:holder:v2"
            + (36).to_bytes(4, "big")
            + HOLDER_HOUSE.encode("ascii")
            + (36).to_bytes(4, "big")
            + EDITION_A.encode("ascii")
            + (7).to_bytes(8, "big")
            + (32).to_bytes(4, "big")
            + self.salt
        )
        self.assertEqual(
            holder_commitment_preimage_v2(HOLDER_HOUSE, EDITION_A, 7, self.salt), expected
        )
        self.assertEqual(
            holder_commitment(2, HOLDER_HOUSE, self.salt, EDITION_A, 7),
            hashlib.sha256(expected).hexdigest(),
        )

    def test_v1_and_v2_never_collide(self):
        """The tag is the one thing that differs independently of the fields."""
        self.assertNotEqual(
            holder_commitment(1, HOLDER_HOUSE, self.salt),
            holder_commitment(2, HOLDER_HOUSE, self.salt, EDITION_A, 7),
        )

    def test_it_is_PER_CARD(self):
        """§4: 'no two leaves share a value and there is nothing to group'."""
        one = holder_commitment(2, HOLDER_HOUSE, self.salt, EDITION_A, 7)
        two = holder_commitment(2, HOLDER_HOUSE, self.salt, EDITION_A, 8)
        self.assertNotEqual(one, two)

    def test_v1_is_per_holder_which_is_what_v2_changes(self):
        one = holder_commitment(1, HOLDER_HOUSE, self.salt)
        two = holder_commitment(1, HOLDER_HOUSE, self.salt)
        self.assertEqual(one, two)

    def test_v2_refuses_to_guess_the_leaf(self):
        with self.assertRaises(Exception):
            holder_commitment(2, HOLDER_HOUSE, self.salt)

    def test_an_unimplemented_construction_is_capability(self):
        with self.assertRaises(CapabilityError):
            holder_commitment(99, HOLDER_HOUSE, self.salt, EDITION_A, 7)


class TestAnHonestV2ChainVerifies(unittest.TestCase):
    """The measured defect, as a test: VERDICT FAILED, exit 1, on an honest log."""

    def test_a_v2_chain_reports_no_integrity_finding_at_all(self):
        entries, _ = build_chain(3, 2)
        verdict = verify_chain(entries)
        self.assertTrue(verdict.ok, [p.render() for p in verdict.problems])
        self.assertEqual(verdict.hashes_reproduced, 3)

    def test_a_v2_chain_is_not_reported_as_FAILED_by_the_report(self):
        entries, _ = build_chain(2, 2)
        report = verify_artifacts(_artifacts_from(entries))
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [])
        self.assertIsNot(report.verdict(), Verdict.FAILED)
        self.assertIs(report.conformance["C1"].status, Status.CHECKED)

    def test_a_mixed_version_chain_verifies(self):
        """A log that changes format carries both for ever, so both must work in
        one run — which is also why §11.6 is a per-entry MUST."""
        first, first_leaves = build_chain(1, 1)
        salt2 = salt_hex_for(2)
        leaves2 = leaves_for(2, salt2, 2)
        second = make_entry(2, first[0].entry_hash, leaves2, salt2, format_version=2)
        verdict = verify_chain([first[0], second])
        self.assertTrue(verdict.ok, [p.render() for p in verdict.problems])


class TestAnUnimplementedVersionIsCapabilityNotIntegrity(unittest.TestCase):
    """§0.3's central rule, on the path that did not have it."""

    def _entry_at(self, version):
        entries, _ = build_chain(1, 1)
        document = entry_json(entries[0])
        document["formatVersion"] = version
        document["tierStats"] = []
        return parse_entry(document)

    def test_the_preimage_refuses_with_a_capability_error(self):
        with self.assertRaises(CapabilityError):
            entry_preimage(self._entry_at(99))

    def test_verify_chain_files_it_under_CAPABILITY(self):
        verdict = verify_chain([self._entry_at(99)])
        categories = [p.category for p in verdict.problems]
        self.assertIn(Category.CAPABILITY, categories)
        self.assertNotIn(Category.HASH, categories)
        self.assertNotIn(Category.MALFORMED, categories)

    def test_the_report_never_calls_it_an_integrity_failure(self):
        entry = self._entry_at(99)
        report = verify_artifacts(_artifacts_from([entry]))
        self.assertEqual(
            report.of_kind(Kind.INTEGRITY), [], [f.render() for f in report.findings]
        )
        self.assertTrue(report.of_kind(Kind.CAPABILITY))
        self.assertIsNot(report.verdict(), Verdict.FAILED)
        # And the wording says which claim is being made.
        self.assertIn("does not implement entry format 99", _text(report))

    def test_C1_is_not_marked_FAILED_for_it(self):
        report = verify_artifacts(_artifacts_from([self._entry_at(99)]))
        self.assertIsNot(report.conformance["C1"].status, Status.FAILED)

    def test_the_versions_this_build_implements_are_stated_once(self):
        # (1, 2, 3) until SPEC 1.7 added entry format 4, and (1, 2, 3, 4) until
        # SPEC 1.18 added entry format 5, and (1, 2, 3, 4, 5) until SPEC 1.23 added
        # entry format 6.
        self.assertEqual(ENTRY_FORMAT_VERSIONS, (1, 2, 3, 4, 5, 6))


class TestAHashMismatchNamesTheLayoutItApplied(unittest.TestCase):
    """§0.3 1a: 'a verdict that does not say which encoder produced it cannot be
    distinguished from a verdict about the record.'"""

    def test_a_v1_mismatch_says_v1(self):
        entries, _ = build_chain(1, 1)
        broken = parse_entry(dict(entry_json(entries[0]), leafCount=99))
        verdict = verify_chain([broken])
        message = " ".join(p.message for p in verdict.of(Category.HASH))
        self.assertIn("the v1 preimage", message)

    def test_a_v2_mismatch_says_v2(self):
        entries, _ = build_chain(1, 2)
        document = entry_json(entries[0])
        document["tierStats"][0]["distinctHolders"] += 0
        document["publishedAt"] += 1
        broken = parse_entry(document)
        verdict = verify_chain([broken])
        message = " ".join(p.message for p in verdict.of(Category.HASH))
        self.assertIn("the v2 preimage", message)
        self.assertNotIn("the v1 preimage", message)

    def test_the_label_is_produced_in_one_place(self):
        self.assertEqual(preimage_label(2), "the v2 preimage")


class TestTierStatistics(unittest.TestCase):
    """SPEC §6.2a — the rules a verifier MUST enforce when rebuilding."""

    def _entry_with(self, stats, leaf_count=None):
        leaves = leaves_for(1, salt_hex_for(1), 2)
        entry = make_entry(
            1, None, leaves, salt_hex_for(1), format_version=2, tier_stats=stats
        )
        if leaf_count is not None:
            entry = type(entry)(**{**entry.__dict__, "leaf_count": leaf_count})
        return entry

    def test_a_v2_entry_without_tierStats_is_refused(self):
        entries, _ = build_chain(1, 2)
        document = entry_json(entries[0])
        del document["tierStats"]
        with self.assertRaises(MalformedEntry):
            entry_preimage(parse_entry(document))

    def test_a_v1_entry_WITH_tierStats_is_refused(self):
        entries, _ = build_chain(1, 1)
        document = dict(entry_json(entries[0]))
        document["tierStats"] = [
            {"tier": "common", "cards": 1, "distinctHolders": 1, "topHolderCards": 1}
        ]
        with self.assertRaises(MalformedEntry):
            entry_preimage(parse_entry(document))

    def test_alphabetical_order_is_explicitly_not_the_order(self):
        """The enum is common, uncommon, rare, epic, legend, ignition since
        SPEC 1.10. Sorted alphabetically that is common, epic, ignition, legend,
        rare, uncommon, which agrees on the first tier and no other — so the
        sorted order passes an entry holding only commons, and this test pins
        that the two differ at every later position, not merely somewhere."""
        self.assertEqual(
            RARITY_ORDER, ("common", "uncommon", "rare", "epic", "legend", "ignition")
        )
        alphabetical = sorted(RARITY_ORDER)
        self.assertEqual(RARITY_ORDER[0], alphabetical[0])
        for position in range(1, len(RARITY_ORDER)):
            self.assertNotEqual(RARITY_ORDER[position], alphabetical[position])

    def test_tiers_out_of_enum_order_are_refused(self):
        stats = [TierStat("rare", 2, 1, 2), TierStat("common", 2, 1, 2)]
        with self.assertRaises(MalformedEntry) as caught:
            entry_preimage(self._entry_with(stats))
        self.assertIn("rarity enum's own order", str(caught.exception))

    def test_a_repeated_tier_is_refused_AND_NAMED_AS_A_REPEAT(self):
        """The message is the behaviour here, and asserting only the exception
        type could not tell this guard from the one beside it.

        §6.2a states "no tier appears twice" and "tiers appear in the rarity
        enum's own order" as two rules, and a repeat breaks both — a repeated
        tier has ``rank <= last_rank``, so the ordering check fires on exactly
        the same input. Deleting the duplicate check therefore left
        ``assertRaises(MalformedEntry)`` green: **measured as a surviving
        mutation, M10.** A reader who is told "not in the rarity enum's own
        order" about a document whose real defect is a repeated tier has been
        told the wrong thing, so the test pins which of the five §6.2a rules the
        verifier says was broken.
        """
        stats = [TierStat("common", 2, 1, 2), TierStat("common", 2, 1, 2)]
        with self.assertRaises(MalformedEntry) as caught:
            entry_preimage(self._entry_with(stats))
        self.assertIn("twice", str(caught.exception))
        self.assertNotIn("rarity enum's own order", str(caught.exception))

    def test_a_tier_published_as_zero_is_refused(self):
        """§6.2a: 'a tier with no live cards is OMITTED, never published as
        zero: an absent tier and an empty tier are different facts and only one
        of them is true.'"""
        stats = [TierStat("common", 0, 0, 0), TierStat("rare", 4, 1, 4)]
        with self.assertRaises(MalformedEntry) as caught:
            entry_preimage(self._entry_with(stats))
        self.assertIn("OMITTED", str(caught.exception))

    def test_topHolderCards_above_cards_is_refused(self):
        stats = [TierStat("common", 2, 1, 3), TierStat("rare", 2, 1, 2)]
        with self.assertRaises(MalformedEntry):
            entry_preimage(self._entry_with(stats))

    def test_topHolderCards_below_one_is_refused(self):
        stats = [TierStat("common", 2, 1, 0), TierStat("rare", 2, 1, 2)]
        with self.assertRaises(MalformedEntry):
            entry_preimage(self._entry_with(stats))

    def test_distinctHolders_above_cards_is_refused(self):
        stats = [TierStat("common", 2, 3, 2), TierStat("rare", 2, 1, 2)]
        with self.assertRaises(MalformedEntry):
            entry_preimage(self._entry_with(stats))

    def test_the_card_total_must_equal_leafCount(self):
        leaves = leaves_for(1, salt_hex_for(1), 2)
        stats = tier_stats_for(leaves)
        short = [TierStat(stats[0].tier, stats[0].cards - 1, 1, 1)] + list(stats[1:])
        with self.assertRaises(MalformedEntry) as caught:
            entry_preimage(self._entry_with(short))
        self.assertIn("leafCount", str(caught.exception))

    def test_an_unknown_tier_does_not_stop_the_hash_it_only_skips_the_order(self):
        """The preimage can still be rebuilt — the tier is length-prefixed text.
        What cannot be checked is its POSITION, because a name outside the enum
        has no rank in it. That is a limit of this build.

        This used to raise CapabilityError, which propagated out of
        `entry_preimage` and ABORTED the entry hash — in flat contradiction of
        the raised message's own sentence, "the entry hash can still be rebuilt".
        §12's C1 then explained the skip as "an entry format this build does not
        implement", which was false: format 2 is implemented. Found by running
        the spec's adversarial corpus, not by reading the code."""
        stats = [TierStat("mythic", 4, 1, 4)]
        entry = self._entry_with(stats)

        # 1. The preimage is produced, not refused.
        self.assertIsInstance(entry_preimage(entry), bytes)

        # 2. The ONE skipped sub-check is named, and named as a skip.
        limits = check_coherence(entry)
        self.assertEqual(len(limits), 1, limits)
        self.assertIn("mythic", limits[0])
        self.assertIn("ordering rule could not be checked", limits[0])

        # 3. The hash is COMPARED. This is the half the old test never reached:
        #    a run over this entry reproduces its hash and says so.
        verdict = verify_chain([parse_entry(entry_json(entry))])
        self.assertEqual(verdict.hashes_reproduced, 1, [p.render() for p in verdict.problems])
        categories = [p.category for p in verdict.problems]
        self.assertIn(Category.LIMIT, categories)
        self.assertNotIn(Category.CAPABILITY, categories)
        self.assertNotIn(Category.HASH, categories)
        self.assertNotIn(Category.MALFORMED, categories)

    def test_an_unknown_tier_still_orders_the_tiers_around_it(self):
        """`last_rank` survives the skip, so the rest of the array is still
        checked against the last KNOWN tier rather than against nothing."""
        stats = [
            TierStat("legend", 1, 1, 1),
            TierStat("mythic", 1, 1, 1),
            TierStat("common", 2, 1, 2),   # common precedes legend in the enum
        ]
        with self.assertRaises(MalformedEntry) as caught:
            entry_preimage(self._entry_with(stats, leaf_count=4))
        self.assertIn("'common' follows 'legend'", str(caught.exception))

    def test_a_tier_line_missing_a_member_is_refused(self):
        entries, _ = build_chain(1, 2)
        document = entry_json(entries[0])
        del document["tierStats"][0]["distinctHolders"]
        with self.assertRaises(Exception):
            parse_entry(document)

    def test_an_unknown_member_in_a_tier_line_is_refused(self):
        entries, _ = build_chain(1, 2)
        document = entry_json(entries[0])
        document["tierStats"][0]["sharePercent"] = 50
        with self.assertRaises(Exception):
            parse_entry(document)


class TestWhatTheReportSaysAboutVersionTwo(unittest.TestCase):
    """§11.6 is a PER-ENTRY must, and §6.2a/§11.13 require an explicit
    not-checkable statement."""

    def test_a_v2_entry_is_reported_as_per_CARD(self):
        entries, _ = build_chain(1, 2)
        text = _text(verify_artifacts(_artifacts_from(entries)))
        self.assertIn("entry 1 is format 2: holderCommitment is per CARD", text)
        self.assertNotIn("entry 1 is format 2: holderCommitment is per HOLDER", text)

    def test_a_v1_entry_is_reported_as_per_HOLDER_and_groupable(self):
        entries, _ = build_chain(1, 1)
        text = _text(verify_artifacts(_artifacts_from(entries)))
        self.assertIn("entry 1 is format 1: holderCommitment is per HOLDER", text)
        self.assertIn("a stranger CAN group them", text)

    def test_a_mixed_chain_reports_BOTH_per_entry(self):
        first, _ = build_chain(1, 1)
        salt2 = salt_hex_for(2)
        second = make_entry(
            2, first[0].entry_hash, leaves_for(2, salt2, 2), salt2, format_version=2
        )
        text = _text(verify_artifacts(_artifacts_from([first[0], second])))
        self.assertIn("entry 1 is format 1: holderCommitment is per HOLDER", text)
        self.assertIn("entry 2 is format 2: holderCommitment is per CARD", text)

    def test_the_tier_statistics_are_printed_as_NOT_CHECKABLE(self):
        entries, _ = build_chain(1, 2)
        text = _text(verify_artifacts(_artifacts_from(entries)))
        self.assertIn("NOT CHECKABLE BY ANYONE OUTSIDE", text)
        self.assertIn("rest on the publisher's word", text)
        # and the numbers themselves are shown, so the sentence has something to
        # attach to
        self.assertIn("common: 2 card(s)", text)


class TestTheDisclosureCheckAtVersionTwo(unittest.TestCase):
    """C5 / §11.5 at v2, where a disclosed id has NO single commitment.

    At v1 the check is "compute one value, look for leaves carrying it". At v2
    the commitment is keyed to (editionId, serialNo) too, so the same code
    finds nothing and reports "these accounts hold no chase serials" for purely
    arithmetic reasons — the same false reassurance §7.3 records for a
    mismatched salt, arriving from the version instead.
    """

    def test_a_v2_holder_is_FOUND(self):
        from verifier.commitment import check_disclosed_holders

        salt_hex = salt_hex_for(1)
        leaves = leaves_for(1, salt_hex, 2)
        result = check_disclosed_holders(
            [HOLDER_HOUSE], bytes.fromhex(salt_hex), leaves, salt_hex, 2
        )
        matched = result.matched[HOLDER_HOUSE]
        self.assertEqual(len(matched), 2, "the house holds both EDITION_A cards")
        self.assertEqual({leaf.edition_id for leaf in matched}, {EDITION_A})

    def test_the_v1_construction_finds_nothing_at_v2(self):
        """The discriminating case, stated as a test rather than a warning."""
        from verifier.commitment import check_disclosed_holders

        salt_hex = salt_hex_for(1)
        leaves = leaves_for(1, salt_hex, 2)
        wrong = check_disclosed_holders(
            [HOLDER_HOUSE], bytes.fromhex(salt_hex), leaves, salt_hex, 1
        )
        self.assertEqual(wrong.matched[HOLDER_HOUSE], [])

    def test_v1_still_works(self):
        from verifier.commitment import check_disclosed_holders

        salt_hex = salt_hex_for(1)
        leaves = leaves_for(1, salt_hex, 1)
        result = check_disclosed_holders(
            [HOLDER_HOUSE], bytes.fromhex(salt_hex), leaves, salt_hex, 1
        )
        self.assertEqual(len(result.matched[HOLDER_HOUSE]), 2)

    def test_the_report_does_not_quote_a_commitment_that_does_not_exist(self):
        entries, leaf_set = build_chain(1, 2)
        artifacts = _artifacts_from(entries)
        report = verify_artifacts(artifacts, holder_ids=[HOLDER_HOUSE])
        text = _text(report)
        self.assertIn("one candidate value per leaf rather than one value", text)
        self.assertIs(report.conformance["C5"].status, Status.CHECKED)


class TestAProofAtVersionTwo(unittest.TestCase):
    def setUp(self):
        from fixtures import proof_document

        self.entries, self.leaf_sets = build_chain(2, 2)
        self.entry = self.entries[1]
        self.document = proof_document(self.entry, self.leaf_sets[2], 0)

    def test_a_v2_proof_verifies_end_to_end(self):
        from verifier.proof import parse_proof, verify_proof

        result = verify_proof(
            parse_proof(self.document),
            {entry.seq: entry for entry in self.entries},
            True,
        )
        self.assertTrue(result.ok, [f.render() for f in result.findings])
        self.assertTrue(result.bound)

    def test_step_six_compares_tierStats_too(self):
        """§8 step 6 says "eleven fields"; at v2 there are twelve. A field that
        is inside the entry hash and outside the comparison is a field a proof
        could vary freely."""
        from verifier.proof import parse_proof, verify_proof

        chain = {entry.seq: entry for entry in self.entries}
        # The real entry declares distinctHolders 1 on every tier. Restating one
        # of them keeps the array coherent under §6.2a — so nothing but the
        # field-by-field comparison of step 6 can notice.
        real = self.entry.tier_stats
        self.assertEqual([stat.distinct_holders for stat in real], [1, 1])
        forged = dict(self.document)
        forged["entry"] = dict(self.document["entry"])
        forged["entry"]["tierStats"] = [
            {
                "tier": stat.tier,
                "cards": stat.cards,
                "distinctHolders": 2 if index == 0 else stat.distinct_holders,
                "topHolderCards": stat.top_holder_cards,
            }
            for index, stat in enumerate(real)
        ]
        result = verify_proof(parse_proof(forged), chain, True)
        messages = " ".join(f.message for f in result.findings)
        self.assertIn("tierStats differs", messages)

    def test_an_unimplemented_entry_format_in_a_proof_is_a_capability_failure(self):
        # SPEC 1.7 §8.2: the proof is UNSUPPORTED and step 6's envelope
        # comparison still runs, so it is a class rather than a raise.
        from verifier.proof import UNSUPPORTED, classify_proof

        broken = dict(self.document)
        broken["entry"] = dict(self.document["entry"], formatVersion=99)
        broken["leafFormatVersion"] = 99
        result = classify_proof(broken)
        self.assertEqual(result.proof_class, UNSUPPORTED)
        self.assertTrue([f for f in result.findings if f.kind is Kind.CAPABILITY])
        self.assertFalse([f for f in result.findings if f.kind is Kind.INTEGRITY])


class TestTheEntriesDocumentCarriesTierStats(unittest.TestCase):
    def test_a_v2_envelope_round_trips(self):
        entries, _ = build_chain(2, 2)
        parsed, refusals, _notes = parse_entries(entries_envelope(entries))
        self.assertEqual(refusals, [])
        self.assertEqual([e.tier_stats for e in parsed], [e.tier_stats for e in entries])


if __name__ == "__main__":
    unittest.main()


class TestTheReportDoesNotClaimChecksItDidNotRun(unittest.TestCase):
    """Every assertion here is about a SENTENCE the report printed, and every
    one of them was printed untruthfully until SPEC 1.3's corpus was run against
    this build. Reading the code had not found any of them.

    A note is not decoration. The whole product of this program is sentences a
    reader will act on, so a false one is the same defect as a wrong hash — it is
    simply cheaper to write and harder to see."""

    def _entry_at(self, version, stats=None):
        # Built valid at v2 — `make_entry` hashes, and hashing runs §6.2's
        # refusals — then RELABELLED in the document, which is exactly how a
        # reader meets one of these: as JSON, through `parse_entry`, which
        # checks shape and not coherence. Substituting incoherent statistics
        # here is the point: an entry whose format this build cannot read is
        # never subjected to §6.2a at all, and the report must say so rather
        # than list rules it never applied.
        leaves = leaves_for(1, salt_hex_for(1), 2)
        entry = make_entry(
            1, None, leaves, salt_hex_for(1), format_version=2,
            tier_stats=tier_stats_for(leaves),
        )
        document = entry_json(entry)
        document["formatVersion"] = version
        if stats is not None:
            document["tierStats"] = tier_stats_json(stats)
        return parse_entry(document)

    def test_an_unimplemented_format_is_not_told_which_linkability_regime_applies(self):
        text = _text(verify_artifacts(_artifacts_from([self._entry_at(4)])))
        self.assertIn("does not implement", text)
        self.assertNotIn("holderCommitment is per CARD", text)
        self.assertNotIn("holderCommitment is per HOLDER", text)

    def test_an_implemented_v2_entry_still_gets_the_per_CARD_sentence(self):
        # The control. A guard that suppresses the sentence unconditionally
        # would pass the test above and be useless, which is how the last four
        # of these were written.
        text = _text(verify_artifacts(_artifacts_from([self._entry_at(2)])))
        self.assertIn("holderCommitment is per CARD", text)

    def test_the_coherence_note_says_NOTHING_was_checked_when_nothing_was(self):
        # cards 1 / distinctHolders 99 / topHolderCards 50, and a tier twice:
        # four of §6.2a's five rules violated at once. The version gate stops
        # ahead of all of them, so the honest note is that none of them ran.
        stats = [
            TierStat("chase", 1, 99, 50),
            TierStat("common", 1, 1, 1),
            TierStat("common", 1, 1, 1),
        ]
        text = _text(verify_artifacts(_artifacts_from([self._entry_at(4, stats)])))
        self.assertIn("NONE of §6.2a's coherence rules were applied", text)
        self.assertIn("NOTHING about them was checked", text)
        self.assertNotIn("This program checked their internal coherence only", text)

    def test_the_coherence_note_says_what_it_checked_when_it_did_check(self):
        text = _text(verify_artifacts(_artifacts_from([self._entry_at(2)])))
        self.assertIn("This program checked their internal coherence only", text)
        self.assertNotIn("NONE of §6.2a's coherence rules were applied", text)

    def test_limit_13_does_not_claim_the_coherence_check_unconditionally(self):
        from verifier.report import LIMITS

        thirteen = [limit for limit in LIMITS if limit.startswith("13.")]
        self.assertEqual(len(thirteen), 1, LIMITS)
        self.assertIn("WHERE THIS BUILD IMPLEMENTS THE ENTRY'S FORMAT", thirteen[0])


class TestStepSixNamesTheRightReasonItCouldNotRun(unittest.TestCase):
    """§8 step 6 binds a proof to the chain. There are two ways to have nothing
    to bind against and they blame different parties."""

    def _proof_result(self, entries_document_present):
        from verifier.proof import parse_proof, verify_proof

        entries, leaf_sets = build_chain(1, 2)
        document = parse_proof(
            proof_document(entries[0], leaf_sets[1], 0), "proof.json"
        )
        return verify_proof(
            document,
            None,
            None,
            None,
            "proof.json",
            entries_document_present=entries_document_present,
        )

    def test_absent_says_absent(self):
        text = " ".join(f.message for f in self._proof_result(False).findings)
        self.assertIn("the entries document was not available", text)

    def test_present_but_unreadable_does_not_say_the_publisher_withheld_it(self):
        text = " ".join(f.message for f in self._proof_result(True).findings)
        self.assertIn("served but this program could not read a single entry", text)
        self.assertNotIn("was not available", text)
