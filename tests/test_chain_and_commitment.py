"""SPEC §4 and §6 — the holder commitment, the entry preimage, and verifyChain.

Both preimages are assembled here by hand from the spec's field lists, and
``hashlib`` is applied to the hand-assembled bytes. The chain tests are
properties rather than digests: in particular §6.5's insistence that editing one
entry produces exactly ONE problem, never a cascade.
"""

import hashlib
import unittest

from fixtures import build_chain, entry_json, make_entry, salt_hex_for
from verifier.chain import (
    Category,
    Entry,
    EntryError,
    MalformedEntry,
    entry_hash,
    entry_preimage,
    parse_entries,
    parse_entry,
    verify_chain,
)
from verifier.commitment import (
    CommitmentError,
    find_salt_reuse,
    holder_commitment,
    holder_commitment_preimage,
    salt_from_hex,
)
from verifier.report import CapabilityError

HOLDER = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeffff"


def daily_entry(**overrides) -> Entry:
    fields = {
        "seq": 1,
        "entry_hash": "00" * 32,
        "prev_entry_hash": None,
        "merkle_root": "ab" * 32,
        "leaf_count": 3,
        "salt_hex": "11" * 16,
        "published_at": 1_760_000_000_000,
        "format_version": 1,
        "entry_type": "daily_root",
        "corrects_seq": 0,
        "correction_reason": "",
    }
    fields.update(overrides)
    return Entry(**fields)


class TestHolderCommitment(unittest.TestCase):
    def test_hand_assembled_preimage(self):
        salt = bytes.fromhex("22" * 32)
        expected = (
            b"scorch:holder:v1"                 # 16 bytes, no length prefix
            + bytes.fromhex("00000024")         # u32(36)
            + HOLDER.encode("ascii")
            + bytes.fromhex("00000020")         # u32(32)
            + salt
        )
        self.assertEqual(holder_commitment_preimage(1, HOLDER, salt), expected)
        self.assertEqual(len(b"scorch:holder:v1"), 16)
        self.assertEqual(
            holder_commitment(1, HOLDER, salt), hashlib.sha256(expected).hexdigest()
        )

    def test_the_domain_tag_is_load_bearing(self):
        salt = bytes.fromhex("22" * 32)
        without_tag = hashlib.sha256(
            bytes.fromhex("00000024") + HOLDER.encode("ascii") + bytes.fromhex("00000020") + salt
        ).hexdigest()
        self.assertNotEqual(holder_commitment(1, HOLDER, salt), without_tag)

    def test_a_short_salt_is_refused(self):
        with self.assertRaises(CommitmentError):
            holder_commitment(1, HOLDER, b"\x00" * 15)
        with self.assertRaises(CommitmentError):
            salt_from_hex("00" * 15)

    def test_a_non_canonical_holder_id_is_refused(self):
        with self.assertRaises(CommitmentError):
            holder_commitment(1, HOLDER.upper(), b"\x00" * 32)

    def test_salt_reuse_across_entries_is_reported(self):
        shared = salt_hex_for(1)
        entries = [
            daily_entry(seq=1, salt_hex=shared),
            daily_entry(seq=2, salt_hex=shared),
            daily_entry(seq=3, salt_hex=salt_hex_for(3)),
        ]
        reuses = find_salt_reuse(entries)
        self.assertEqual(len(reuses), 1)
        self.assertEqual(reuses[0].seqs, (1, 2))
        self.assertEqual(find_salt_reuse(entries[2:]), [])


class TestEntryPreimage(unittest.TestCase):
    def test_hand_assembled_genesis_preimage(self):
        entry = daily_entry()
        expected = (
            b"scorch:entry:v1"                       # 15 bytes, no length prefix
            + b"\x00" * 32                           # genesis prevEntryHash
            + b"\xab" * 32                           # merkleRoot
            + (1).to_bytes(8, "big")                 # u64(seq)
            + (1_760_000_000_000).to_bytes(8, "big")  # u64(publishedAt)
            + (3).to_bytes(8, "big")                 # u64(leafCount)
            + (1).to_bytes(4, "big")                 # u32(formatVersion)
            + b"\x00"                                # u8(entryType) daily_root
            + (0).to_bytes(8, "big")                 # u64(correctsSeq)
            + (0).to_bytes(4, "big")                 # u32(len(reason)) + no reason
            + (16).to_bytes(4, "big")                # u32(len(salt))
            + b"\x11" * 16
        )
        self.assertEqual(entry_preimage(entry), expected)
        self.assertEqual(len(b"scorch:entry:v1"), 15)
        self.assertEqual(entry_hash(entry), hashlib.sha256(expected).hexdigest())

    def test_correction_reason_is_prefixed_by_utf8_byte_length(self):
        entry = daily_entry(
            seq=4,
            prev_entry_hash="cd" * 32,
            entry_type="correction",
            corrects_seq=2,
            correction_reason="café",  # 4 characters, 5 UTF-8 bytes
        )
        preimage = entry_preimage(entry)
        self.assertIn((5).to_bytes(4, "big") + "café".encode("utf-8"), preimage)
        self.assertNotIn((4).to_bytes(4, "big") + "café".encode("utf-8"), preimage)

    def test_entry_type_is_one_byte(self):
        daily = entry_preimage(daily_entry())
        correction = entry_preimage(
            daily_entry(
                seq=2,
                prev_entry_hash="cd" * 32,
                entry_type="correction",
                corrects_seq=1,
                correction_reason="x",
            )
        )
        self.assertIn(b"\x00" + (0).to_bytes(8, "big"), daily)
        self.assertIn(b"\x01" + (1).to_bytes(8, "big"), correction)

    def test_genesis_is_zero_bytes_not_an_absent_field(self):
        # Every entry hashes over the same field widths.
        genesis = entry_preimage(daily_entry())
        self.assertEqual(len(genesis), 15 + 32 + 32 + 8 + 8 + 8 + 4 + 1 + 8 + 4 + 4 + 16)


class TestCoherence(unittest.TestCase):
    def test_a_correction_must_name_an_earlier_entry(self):
        for overrides in (
            {"corrects_seq": 0, "correction_reason": "x"},
            {"corrects_seq": 5, "correction_reason": "x"},
            {"corrects_seq": 5, "correction_reason": ""},
        ):
            entry = daily_entry(
                seq=5, prev_entry_hash="cd" * 32, entry_type="correction", **overrides
            )
            with self.assertRaises(MalformedEntry):
                entry_preimage(entry)

    def test_a_daily_root_may_not_carry_correction_fields(self):
        with self.assertRaises(MalformedEntry):
            entry_preimage(daily_entry(corrects_seq=1))
        with self.assertRaises(MalformedEntry):
            entry_preimage(daily_entry(correction_reason="because"))

    def test_structural_bounds(self):
        with self.assertRaises(MalformedEntry):
            entry_preimage(daily_entry(seq=0))
        with self.assertRaises(MalformedEntry):
            entry_preimage(daily_entry(leaf_count=-1))
        with self.assertRaises(MalformedEntry):
            entry_preimage(daily_entry(salt_hex="11" * 15))
        # formatVersion 0 is MALFORMED, and SPEC 1.3 settled it. This test used
        # to pin CapabilityError with a comment saying "either taxonomy is
        # defensible"; it is not. "This build does not implement entry format 0"
        # promises a future build might, and there is no format 0 to implement.
        # It also hid the entry from C1 — a document carrying `"formatVersion":
        # 0` scored NOT EXERCISED instead of being reported as broken.
        with self.assertRaises(MalformedEntry):
            entry_preimage(daily_entry(format_version=0))
        # And the boundary above it still answers capability, so the split is
        # measured at both sides rather than asserted on one. 3 -> 4 when entry format 3 was
        # implemented; 4 -> 5 when SPEC 1.7 defined format 4, at
        # which a daily_root is a registered type this build does not implement
        # — capability too, at the TYPE gate rather than the format gate.
        # SPEC 1.19 implements daily_root at format 5 (§6.2n), where it MUST
        # publish drawOpenSeq: without one it is malformed, no longer capability.
        # Format 4's daily_root is still a registered type this build does not
        # implement, and format 6 a format it does not define.
        with self.assertRaises(MalformedEntry):
            entry_preimage(daily_entry(format_version=5))
        with self.assertRaises(CapabilityError):
            entry_preimage(daily_entry(format_version=4))
        with self.assertRaises(CapabilityError):
            entry_preimage(daily_entry(format_version=6))


class TestParseEntry(unittest.TestCase):
    GOOD = {
        "seq": 1,
        "entryHash": "ff" * 32,
        "prevEntryHash": None,
        "merkleRoot": "ab" * 32,
        "leafCount": 3,
        "salt": "11" * 16,
        "publishedAt": 1_760_000_000_000,
        "formatVersion": 1,
        "entryType": "daily_root",
        "correctsSeq": 0,
        "correctionReason": "",
    }

    def test_every_field_is_required(self):
        for field in self.GOOD:
            broken = dict(self.GOOD)
            del broken[field]
            with self.assertRaises(EntryError) as caught:
                parse_entry(broken)
            self.assertIn(field, str(caught.exception))

    def test_a_null_correction_reason_is_refused(self):
        # §8 and §9.1: zero and empty rather than null, matching what §6.3 hashes.
        with self.assertRaises(EntryError):
            parse_entry(dict(self.GOOD, correctionReason=None))
        with self.assertRaises(EntryError):
            parse_entry(dict(self.GOOD, correctsSeq=None))

    def test_an_unknown_entry_type_at_a_closed_format_is_refused_and_KEPT(self):
        """SPEC 1.7 §6.2c reversed this test's answer and kept half its point.

        It was ``test_an_unknown_entry_type_is_kept_and_marked_unsupported_not_refused``
        and pinned CAPABILITY for ``weekly_root`` at format 1, on SPEC 1.6 §6.1's
        "any other value is a capability failure". Format 1 is CLOSED: it
        registers daily_root and correction and nothing else, so the format
        cannot carry this type and the parser refuses it as MALFORMED. What
        survives is the other half — the element is not dropped from the run:
        ``parse_entries`` keeps it in its place (§6.4). The capability case lives
        at the open format 4, in ``test_capability_vs_integrity``."""
        with self.assertRaises(EntryError) as caught:
            parse_entry(dict(self.GOOD, entryType="weekly_root"))
        self.assertIn("closed", str(caught.exception))
        entries, refusals, _notes = parse_entries([dict(self.GOOD, entryType="weekly_root")])
        self.assertEqual(len(entries), 1)
        self.assertEqual(len(refusals), 1)
        self.assertIsNotNone(entries[0].refusal)
        self.assertIsNone(entries[0].unsupported)

    def test_an_entry_type_that_is_not_a_name_is_still_refused(self):
        for bad in (None, "", 0, ["daily_root"], {"daily_root": 1}):
            with self.assertRaises(EntryError, msg=repr(bad)):
                parse_entry(dict(self.GOOD, entryType=bad))

    def test_uppercase_hex_is_refused(self):
        with self.assertRaises(EntryError):
            parse_entry(dict(self.GOOD, merkleRoot="AB" * 32))

    def test_entries_must_be_an_envelope_or_an_array(self):
        with self.assertRaises(EntryError):
            parse_entries({"seq": 1})          # an object that is not the envelope
        with self.assertRaises(EntryError):
            parse_entries("not a document")

    def test_one_unreadable_entry_does_not_hide_the_rest(self):
        # SPEC 1.7 §6.4: "no element leaves the run". The refused element used to
        # be dropped from `entries` (len 1); it is now kept in its place,
        # carrying the refusal and the envelope members it had readable.
        entries, refusals, _notes = parse_entries([self.GOOD, {"seq": 2}])
        self.assertEqual(len(entries), 2)
        self.assertEqual(len(refusals), 1)
        self.assertIsNone(entries[0].refusal)
        self.assertIsNotNone(entries[1].refusal)
        self.assertEqual(entries[1].seq, 2)
        self.assertIn("entryHash", entries[1].unreadable)

    # -- SPEC §9.1's envelope ---------------------------------------------
    #
    # The previous version demanded a bare list and raised EntryError — an
    # INTEGRITY error — for the shape §9.1 actually specifies. A fully
    # conforming publisher was told its log was forged because this verifier was
    # out of date, which is §0.3's worst outcome reached through the one
    # document the spec marks REQUIRED. Found by review; pinned here in both
    # directions so it cannot come back.

    def test_the_spec_envelope_is_accepted_and_is_not_an_error(self):
        entries, refusals, notes = parse_entries(
            {"entriesFormatVersion": 1, "count": 1, "entries": [self.GOOD]}
        )
        self.assertEqual(len(entries), 1)
        self.assertEqual(refusals, [])
        self.assertEqual(notes, [])           # a conforming document draws no note at all

    def test_a_bare_array_is_accepted_and_NOTED_as_a_publisher_gap(self):
        entries, refusals, notes = parse_entries([self.GOOD])
        self.assertEqual(len(entries), 1)
        self.assertEqual(refusals, [])
        self.assertEqual(len(notes), 1)
        self.assertIn("bare JSON array", notes[0])
        self.assertIn("not a fault in the record", notes[0])

    def test_an_envelope_version_this_build_cannot_read_is_CAPABILITY(self):
        # 3, not 2: since SPEC 1.16 version 2 is a page of §9.1's walk, which this
        # build reads — by walking it (tests/test_spec_1_16_entries_walk.py).
        with self.assertRaises(CapabilityError):
            parse_entries({"entriesFormatVersion": 3, "count": 1, "entries": [self.GOOD]})

    def test_a_count_that_disagrees_with_the_array_is_refused(self):
        """The only truncation signal §9.1 provides, so it is a finding."""
        with self.assertRaises(EntryError):
            parse_entries({"entriesFormatVersion": 1, "count": 9, "entries": [self.GOOD]})

    def test_a_missing_count_is_noted_rather_than_assumed_fine(self):
        _entries, _refusals, notes = parse_entries(
            {"entriesFormatVersion": 1, "entries": [self.GOOD]}
        )
        self.assertTrue(any("truncation signal" in note for note in notes))

    def test_a_run_out_of_ascending_order_is_refused_and_NOT_sorted(self):
        """§6.4 forbids sorting: it would turn a truncated or interleaved
        response into a clean report."""
        second = dict(self.GOOD, seq=2, prevEntryHash="ab" * 32)
        with self.assertRaises(EntryError) as caught:
            parse_entries([second, self.GOOD])
        self.assertIn("ascending seq order", str(caught.exception))


class TestVerifyChain(unittest.TestCase):
    def test_an_empty_run_is_not_ok(self):
        verdict = verify_chain([])
        self.assertFalse(verdict.ok)
        self.assertEqual(verdict.problems[0].category, Category.EMPTY)
        self.assertIn("nothing was verified", verdict.problems[0].message)

    def test_a_good_chain_verifies(self):
        entries, _ = build_chain(4)
        verdict = verify_chain(entries)
        self.assertTrue(verdict.ok, [p.render() for p in verdict.problems])
        self.assertEqual(verdict.hashes_reproduced, 4)

    def test_a_suffix_is_a_fragment_not_corruption(self):
        entries, _ = build_chain(4)
        verdict = verify_chain(entries[1:])
        self.assertFalse(verdict.ok)
        categories = [p.category for p in verdict.problems]
        self.assertIn(Category.FRAGMENT, categories)
        self.assertNotIn(Category.HASH, categories)
        self.assertNotIn(Category.LINK, categories)

    def test_seq_one_may_not_name_a_predecessor_and_says_so_ONCE(self):
        """§6.2's refusal, and §6.4's rule that one defect draws one problem.

        This produced TWO problems in near-identical words — a GENESIS one from
        verify_chain and a MALFORMED one from the §6.2 refusal that the same
        commit had just added. The refusal stays (a proof carries its own entry
        and no chain check runs there); the duplicate is gone.
        """
        entries, _ = build_chain(2)
        broken = [
            Entry(**{**entries[0].__dict__, "prev_entry_hash": "cd" * 32}),
            entries[1],
        ]
        verdict = verify_chain(broken)
        about_genesis = [
            p for p in verdict.problems
            if p.seq == 1 and "predecessor" in p.message
        ]
        self.assertEqual(
            len(about_genesis), 1, [p.render() for p in verdict.problems]
        )
        self.assertIs(about_genesis[0].category, Category.MALFORMED)

    def test_a_null_predecessor_at_a_later_seq_is_reported(self):
        entries, _ = build_chain(3)
        verdict = verify_chain(
            [Entry(**{**entries[1].__dict__, "prev_entry_hash": None}), entries[2]]
        )
        messages = [p.render() for p in verdict.problems]
        self.assertTrue(
            any("permits only at seq 1" in p.message for p in verdict.problems), messages
        )
        # And it is ALSO reported as the fragment it is. The old genesis branch
        # fired INSTEAD of the fragment one, so a run starting at seq 2 with a
        # null predecessor was never told it was a suffix.
        self.assertIn(
            Category.FRAGMENT, [p.category for p in verdict.problems], messages
        )

    def test_equal_published_at_between_neighbours_is_permitted(self):
        salt1, salt2 = salt_hex_for(1), salt_hex_for(2)
        first = make_entry(1, None, [], salt1, published_at=1_000)
        second = make_entry(2, first.entry_hash, [], salt2, published_at=1_000)
        verdict = verify_chain([first, second])
        self.assertTrue(verdict.ok, [p.render() for p in verdict.problems])

    def test_published_at_moving_backwards_is_a_problem(self):
        salt1, salt2 = salt_hex_for(1), salt_hex_for(2)
        first = make_entry(1, None, [], salt1, published_at=2_000)
        second = make_entry(2, first.entry_hash, [], salt2, published_at=1_999)
        verdict = verify_chain([first, second])
        self.assertIn(Category.ORDER, [p.category for p in verdict.problems])


class TestOneEditIsOneBreak(unittest.TestCase):
    """SPEC §6.5 — editing entry n of N produces ONE problem, not N-n."""

    def setUp(self):
        self.entries, _ = build_chain(4)

    def test_editing_a_field_breaks_only_that_entry(self):
        edited = list(self.entries)
        edited[1] = Entry(**{**self.entries[1].__dict__, "leaf_count": 999})
        verdict = verify_chain(edited)
        self.assertEqual(len(verdict.problems), 1, [p.render() for p in verdict.problems])
        self.assertEqual(verdict.problems[0].category, Category.HASH)
        self.assertEqual(verdict.problems[0].seq, 2)

    def test_editing_the_field_and_the_stored_hash_breaks_only_the_successor(self):
        edited = list(self.entries)
        rebuilt = Entry(**{**self.entries[1].__dict__, "leaf_count": 999})
        rebuilt = Entry(**{**rebuilt.__dict__, "entry_hash": entry_hash(rebuilt)})
        edited[1] = rebuilt
        verdict = verify_chain(edited)
        self.assertEqual(len(verdict.problems), 1, [p.render() for p in verdict.problems])
        self.assertEqual(verdict.problems[0].category, Category.LINK)
        self.assertEqual(verdict.problems[0].seq, 3)

    def test_the_heads_forward_facing_content_is_not_protected(self):
        # §6.5 - rewrite a head field and recompute its stored hash and nothing
        # downstream refers to it. This test documents the gap on purpose: if it
        # ever starts failing, the verifier has begun claiming something the
        # arithmetic does not support.
        edited = list(self.entries)
        rebuilt = Entry(**{**self.entries[-1].__dict__, "merkle_root": "de" * 32})
        rebuilt = Entry(**{**rebuilt.__dict__, "entry_hash": entry_hash(rebuilt)})
        edited[-1] = rebuilt
        verdict = verify_chain(edited)
        self.assertTrue(verdict.ok)

    def test_the_heads_backward_facing_half_is_still_protected(self):
        edited = list(self.entries)
        rebuilt = Entry(**{**self.entries[-1].__dict__, "prev_entry_hash": "de" * 32})
        rebuilt = Entry(**{**rebuilt.__dict__, "entry_hash": entry_hash(rebuilt)})
        edited[-1] = rebuilt
        verdict = verify_chain(edited)
        self.assertEqual([p.category for p in verdict.problems], [Category.LINK])

    def test_a_missing_entry_shows_as_a_gap(self):
        edited = [self.entries[0], self.entries[2], self.entries[3]]
        verdict = verify_chain(edited)
        categories = [p.category for p in verdict.problems]
        self.assertIn(Category.LINK, categories)
        self.assertTrue(any("sequence gap" in p.message for p in verdict.problems))


class TestCorrections(unittest.TestCase):
    def test_a_correction_pointing_outside_the_log_is_reported(self):
        # §6.2 already refuses to HASH a correction that names a later or equal
        # seq, so the only way §6.4's lookup can fail is a target absent from the
        # run - which is what a truncated or filtered log looks like.
        entries, _ = build_chain(2)
        correction = make_entry(
            3,
            entries[-1].entry_hash,
            [],
            salt_hex_for(3),
            entry_type="correction",
            corrects_seq=2,
            correction_reason="restated a leaf count",
        )
        verdict = verify_chain([entries[0], correction])
        self.assertIn(Category.CORRECTION, [p.category for p in verdict.problems])
        self.assertTrue(
            any("not in this log" in p.message for p in verdict.problems),
            [p.render() for p in verdict.problems],
        )

    def test_a_correction_may_not_name_a_later_entry_at_all(self):
        with self.assertRaises(MalformedEntry):
            make_entry(
                3,
                "cd" * 32,
                [],
                salt_hex_for(3),
                entry_type="correction",
                corrects_seq=99,
                correction_reason="restated a leaf count",
            )

    def test_a_well_formed_correction_verifies(self):
        entries, _ = build_chain(2)
        correction = make_entry(
            3,
            entries[-1].entry_hash,
            [],
            salt_hex_for(3),
            entry_type="correction",
            corrects_seq=2,
            correction_reason="entry 2 omitted a fused card",
        )
        verdict = verify_chain(entries + [correction])
        self.assertTrue(verdict.ok, [p.render() for p in verdict.problems])
        # The erroneous entry stays in the log permanently: history gains
        # records, it never loses them.
        self.assertEqual(len(entries + [correction]), 3)


class TestEntryJsonRoundTrip(unittest.TestCase):
    def test_published_json_parses_back_to_the_same_entry(self):
        entries, _ = build_chain(2)
        for entry in entries:
            self.assertEqual(parse_entry(entry_json(entry)), entry)


if __name__ == "__main__":
    unittest.main()


class TestBareOnlyHexFields(unittest.TestCase):
    """SPEC §2.1 — a `sha256:` prefix is valid on the two CONTENT hash fields
    and on nothing else.

    §6.4's link check is a plain string equality, so one prefixed
    `prevEntryHash` beside an unprefixed `entryHash` reports a link mismatch on
    a perfectly intact chain. The previous version accepted a prefix silently on
    all three. Found by review.
    """

    GOOD = {
        "seq": 1, "entryHash": "aa" * 32, "prevEntryHash": None,
        "merkleRoot": "bb" * 32, "leafCount": 1, "salt": "cc" * 32,
        "publishedAt": 1, "formatVersion": 1, "entryType": "daily_root",
        "correctsSeq": 0, "correctionReason": "",
    }

    def test_a_prefixed_entry_hash_is_refused_AND_SAYS_WHY(self):
        """The refusal was never at risk — a colon is not lowercase hex, so the
        generic validator rejects it either way. What the §2.1 guard adds is a
        message that names the rule, and a mutation run proved that is the ONLY
        thing it adds. Pinning the outcome alone was a vacuous test."""
        with self.assertRaises(EntryError) as caught:
            parse_entry(dict(self.GOOD, entryHash="sha256:" + "aa" * 32))
        self.assertIn("§2.1", str(caught.exception))
        self.assertIn("artworkContentHash", str(caught.exception))

    def test_a_prefixed_merkle_root_is_refused(self):
        with self.assertRaises(EntryError):
            parse_entry(dict(self.GOOD, merkleRoot="sha256:" + "bb" * 32))

    def test_a_prefixed_prev_entry_hash_is_refused(self):
        with self.assertRaises(EntryError):
            parse_entry(dict(self.GOOD, seq=2, prevEntryHash="sha256:" + "dd" * 32))

    def test_the_bare_forms_are_still_accepted(self):
        """The control — without it the three above pass against a parser that
        refuses everything."""
        entry = parse_entry(dict(self.GOOD, seq=2, prevEntryHash="dd" * 32))
        self.assertEqual(entry.prev_entry_hash, "dd" * 32)


class TestGenesisCoherenceIsBothWays(unittest.TestCase):
    """SPEC §6.2 — `prevEntryHash` is null IF AND ONLY IF `seq == 1`.

    Both halves refuse. Version 1.1 of this package enforced neither, so two
    shapes the specification says "do not hash at all" hashed perfectly well —
    and a proof document carrying such an entry drew no finding whatsoever,
    because step 6 cannot run against the live publisher. Two honest verifiers,
    opposite verdicts. A mutation run showed this guard had no test at all.
    """

    def test_seq_1_may_not_name_a_predecessor(self):
        with self.assertRaises(MalformedEntry):
            entry_preimage(daily_entry(seq=1, prev_entry_hash="ab" * 32))

    def test_a_later_seq_may_not_be_null(self):
        with self.assertRaises(MalformedEntry):
            entry_preimage(daily_entry(seq=7, prev_entry_hash=None))

    def test_the_two_coherent_shapes_still_hash(self):
        """The control."""
        entry_preimage(daily_entry(seq=1, prev_entry_hash=None))
        entry_preimage(daily_entry(seq=7, prev_entry_hash="ab" * 32))


class TestOneDefectIsOneProblem(unittest.TestCase):
    """SPEC §6.4 — the `correctsSeq < seq` test lives in §6.2 and is deliberately
    NOT repeated in verifyChain: repeating it reported two problems for one
    defect, which §6.5 builds a whole rule on. No test held this either."""

    def test_a_correction_naming_itself_yields_exactly_one_problem(self):
        entries = build_chain(2)[0]
        broken = Entry(
            seq=2, entry_hash="00" * 32, prev_entry_hash=entries[0].entry_hash,
            merkle_root="ab" * 32, leaf_count=1, salt_hex="22" * 32,
            published_at=entries[0].published_at + 1, format_version=1,
            entry_type="correction", corrects_seq=2, correction_reason="x",
        )
        verdict = verify_chain([entries[0], broken])
        about_two = [p for p in verdict.problems if p.seq == 2]
        self.assertEqual(
            len(about_two), 1,
            "one edit must produce one problem, got: %s" % [p.render() for p in about_two],
        )
