"""SPEC §0.3 and §6.1 — "I cannot read this" is never "this record is inconsistent",
and an entry this build cannot read still takes its place in the chain.

The classification half. A chain of format 3, then a perfectly honest entry
in a format this build does not implement, then format 3 again, was reported
**VERDICT: FAILED** with integrity findings and no capability finding:

* ``parse_entry`` refused the unknown ``entryType`` as a shape defect, which is an
  integrity refusal, BEFORE any caller asked whether the format was one it could
  read; and
* a refused element was dropped from the run, so its successor looked like a
  sequence gap and a broken link.

The order of questions is the taxonomy (``chain`` module docstring): read the
format; at an implemented format look the type up in THAT format's registry; only
at both are §6.2's rules applied. Every test below is written so that removing
the fix, or reversing that order, makes it red, and the positive controls keep it
from turning into "never report an integrity failure".

Vectors are small and fixed. The chains are zero-leaf days, whose entries are
valid at every format and carry no Merkle detail to distract from the point; the
unreadable entry carries a published hash this build cannot recompute (it has no
layout to recompute it under), which is the situation being tested.

**SPEC 1.7 moved three of this file's premises, and each test that rested on one
now says which.** Format 4 is DEFINED (for card_issuance), so the stand-in for "a
format this build does not implement" is format 5. Formats 1-3 are CLOSED, so an
entryType they do not register is malformed rather than unsupported; the
capability case for a type now lives at the OPEN format 4. And the envelope is
FIVE members (§0.4), so an element without a readable ``publishedAt`` is refused
rather than kept as unsupported.

**SPEC 1.18 moved the first premise once more**: it defines format 5 (for the
nonce-bearing card_issuance, §6.2m), so the stand-in is format 6 — the same move
1.7 made from 4 to 5, and for the same reason. Format 4 stays OPEN beside 5, so
nothing at format 4 below moved.

**SPEC 1.23 moved it once more**: it defines format 6 (for ``card_issuance``,
``supply_roster`` and ``card_supersession``, §6.2p-§6.2r), so the stand-in is
format 7. Formats 4 and 5 stay open beside 6, so nothing at either below moved.
"""

from __future__ import annotations

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fixtures import (  # noqa: E402
    build_chain,
    entries_envelope,
    entry_json,
    leaf_set_document,
    make_entry,
    proof_document,
    salt_hex_for,
    unwrapped,
)
from verifier.__main__ import verify_artifacts  # noqa: E402
from verifier.canonical_json import scj_bytes  # noqa: E402
from verifier.chain import (  # noqa: E402
    ENTRY_TYPES_BY_FORMAT,
    Category,
    EntryError,
    parse_entries,
    parse_entry,
    verify_chain,
)
from verifier.fetch import ArtifactSet, LoadedDocument  # noqa: E402
from verifier.proof import (  # noqa: E402
    MALFORMED as PROOF_MALFORMED,
    UNSUPPORTED as PROOF_UNSUPPORTED,
    ProofError,
    classify_proof,
    parse_proof,
    verify_proof,
)
from verifier.report import CapabilityError, Kind, Status, Verdict  # noqa: E402

#: The hash the publisher published for the entry this build cannot read. It
#: cannot be recomputed here, so it is an opaque 32-byte vector.
FUTURE_HASH = "cd" * 32

#: A format this build does not implement. It was 4 until SPEC 1.7 defined 4,
#: 5 until SPEC 1.18 defined 5 (§6.2m), and 6 until SPEC 1.23 defined 6 (§6.2p).
FUTURE_FORMAT = 7

#: The default predecessor of the documents below. It was ``None`` at their
#: default ``seq 2``, which SPEC 1.7's envelope refuses at every format, read or
#: not (§0.4: null if and only if seq is 1) — a default that would make every
#: parse-level test below about the genesis rule instead of its own point.
SOME_PREDECESSOR = "ab" * 32


def day(seq, prev, version=3, **over):
    """A supported zero-leaf entry. ``tierStats`` is ``[]`` at v2 and up (§6.2)."""
    return make_entry(seq, prev, [], salt_hex_for(seq), format_version=version, **over)


def future_doc(seq=2, prev=SOME_PREDECESSOR, entry_hash=FUTURE_HASH, **over):
    """What the platform publishes for an entry in a format this build does not
    implement: the eleven §6.1 members, a new format, a type, and a member this
    build has never heard of."""
    document = {
        "seq": seq,
        "entryHash": entry_hash,
        "prevEntryHash": prev,
        "merkleRoot": "ab" * 32,
        "leafCount": 0,
        "salt": salt_hex_for(seq),
        "publishedAt": 1_760_000_000_000 + seq * 86_400_000,
        "formatVersion": FUTURE_FORMAT,
        "entryType": "card_issuance",
        "correctsSeq": 0,
        "correctionReason": "",
        "tierStats": [],
        "drawOpenSeq": 0,
    }
    document.update(over)
    return document


#: Only the envelope (§0.4) — all this build is entitled to require of a format
#: it does not implement. FIVE members since SPEC 1.7: `publishedAt` joined the
#: frozen envelope, so it is no longer optional on an unreadable entry.
def envelope_only(seq=2, prev=SOME_PREDECESSOR, entry_hash=FUTURE_HASH, **over):
    document = {
        "seq": seq,
        "entryHash": entry_hash,
        "prevEntryHash": prev,
        "formatVersion": FUTURE_FORMAT,
        "publishedAt": 1_760_000_000_000 + seq * 86_400_000,
        "entryType": "card_issuance",
    }
    document.update(over)
    return document


def mixed(**future_over):
    """format 3 -> an entry this build cannot read -> format 3, honestly linked."""
    first = day(1, None)
    third = day(3, FUTURE_HASH)
    return first, future_doc(prev=first.entry_hash, **future_over), third


def run(documents):
    """The chain exactly as the CLI meets it: parse each element, then verify."""
    entries, refusals, _notes = parse_entries(list(documents))
    return entries, refusals, verify_chain(entries)


def report_for(documents, holder_ids=(), **kwargs):
    payload = {"entriesFormatVersion": 1, "count": len(documents), "entries": list(documents)}
    return verify_artifacts(
        ArtifactSet(
            description="test",
            entries=LoadedDocument(
                origin="entries.json", raw=json.dumps(payload).encode("utf-8"), parsed=payload
            ),
            **kwargs,
        ),
        holder_ids=holder_ids,
    )


def categories(verdict):
    return [problem.category for problem in verdict.problems]


def finding_text(report, kind):
    return " ".join(f.message for f in report.of_kind(kind))


# ---------------------------------------------------------------------------
# 1 and 2 — the two ways to be well-formed and unsupported
# ---------------------------------------------------------------------------


class TestAnUnknownFutureFormatIsCapability(unittest.TestCase):
    def test_the_measured_bug_format_3_then_format_4_then_format_3(self):
        # Measured with format 4 when 4 was a format this build did not define.
        # SPEC 1.7 defines it — the honest format-4 card_issuance of the original
        # measurement now VERIFIES (tests/test_spec_1_7_prose.py) — so the
        # shape is kept with the stand-in FUTURE_FORMAT.
        first, future, third = mixed()
        report = report_for([entry_json(first), future, entry_json(third)])
        self.assertEqual(
            report.of_kind(Kind.INTEGRITY), [], [f.render() for f in report.findings]
        )
        self.assertEqual(len(report.of_kind(Kind.CAPABILITY)), 1)
        self.assertIn(
            "does not implement entry format %d" % FUTURE_FORMAT,
            finding_text(report, Kind.CAPABILITY),
        )
        self.assertIs(report.verdict(), Verdict.INCOMPLETE)
        self.assertEqual(report.exit_code(), 2)

    def test_C1_and_C2_say_what_actually_ran(self):
        first, future, third = mixed()
        report = report_for([entry_json(first), future, entry_json(third)])
        c1, c2 = report.conformance["C1"], report.conformance["C2"]
        self.assertIs(c1.status, Status.CHECKED)
        self.assertIn("2 of 3 entry hashes", c1.detail)
        self.assertIn("not compared", c1.detail)
        # C2 is the chain's arithmetic, and it ran over all three.
        self.assertIs(c2.status, Status.CHECKED)
        self.assertIn("run of 3 entries", c2.detail)

    def test_a_future_format_is_judged_on_its_version_alone(self):
        """The format is read FIRST. Whatever else the object says — a type this
        build has never heard of, a type that is not even a string, no type at
        all — cannot turn a well-formed future version into a refusal."""
        for over in (
            {"entryType": "something_new"},
            {"entryType": 12345},
            {"entryType": None},
            {"entryType": ""},
            {"merkleRoot": "NOT HEX"},
            {"leafCount": "many"},
            {"tierStats": "none"},
        ):
            with self.subTest(over=over):
                entry = parse_entry(future_doc(**over))
                self.assertEqual(entry.unsupported, "format")
        document = future_doc()
        for member in ("entryType", "merkleRoot", "leafCount", "salt", "tierStats",
                       "correctsSeq", "correctionReason"):
            with self.subTest(missing=member):
                trimmed = dict(document)
                del trimmed[member]
                self.assertEqual(parse_entry(trimmed).unsupported, "format")
        # `publishedAt` was on that list until SPEC 1.7 froze it into the
        # envelope (§0.4): an element without it is not an entry of any format.
        trimmed = dict(document)
        del trimmed["publishedAt"]
        with self.assertRaises(EntryError):
            parse_entry(trimmed)

    def test_the_envelope_alone_is_enough(self):
        first = day(1, None)
        entries, refusals, verdict = run(
            [entry_json(first), envelope_only(prev=first.entry_hash), entry_json(day(3, FUTURE_HASH))]
        )
        self.assertEqual(refusals, [])
        self.assertEqual(len(entries), 3)
        self.assertEqual(categories(verdict), [Category.CAPABILITY])

    def test_every_version_above_the_implemented_set_is_capability(self):
        # 4 left this list when SPEC 1.7 defined it, 5 when SPEC 1.18 did, and 6
        # when SPEC 1.23 did. 2^53-1 is the largest readable formatVersion (§0.4);
        # one more is not a version at all.
        for version in (7, 99, 2**31, 2**53 - 1):
            with self.subTest(version=version):
                first, future, third = mixed(formatVersion=version)
                _entries, _refusals, verdict = run([entry_json(first), future, entry_json(third)])
                self.assertEqual(categories(verdict), [Category.CAPABILITY])

    def test_a_defective_envelope_is_still_an_integrity_refusal(self):
        """The positive control. Capability is not a way to be exempt: the
        position and hash material is required of every format, and a defect in
        it is refused."""
        for field, bad in (
            ("seq", None), ("seq", "2"), ("seq", True),
            ("entryHash", "CD" * 32), ("entryHash", "cd" * 31), ("entryHash", None),
            ("prevEntryHash", "CD" * 32), ("prevEntryHash", 7),
            # SPEC 1.7's fifth envelope member, and the 2^53-1 bounds of §0.4.
            ("publishedAt", None), ("publishedAt", "1"), ("publishedAt", -1),
            ("publishedAt", 2**53), ("seq", 2**53), ("formatVersion", 2**53),
        ):
            with self.subTest(field=field, bad=bad):
                document = future_doc()
                document[field] = bad
                with self.assertRaises(EntryError):
                    parse_entry(document)
        for field in ("seq", "entryHash", "prevEntryHash", "publishedAt"):
            with self.subTest(missing=field):
                document = future_doc()
                del document[field]
                with self.assertRaises(EntryError):
                    parse_entry(document)

    def test_a_version_that_is_not_an_integer_is_refused_not_unsupported(self):
        for bad in ("4", 4.5, True, None, [4]):
            with self.subTest(bad=bad):
                with self.assertRaises(EntryError):
                    parse_entry(future_doc(formatVersion=bad))
        document = future_doc()
        del document["formatVersion"]
        with self.assertRaises(EntryError):
            parse_entry(document)


class TestAnUnsupportedTypeAtAnImplementedFormatIsCapability(unittest.TestCase):
    """SPEC 1.7 §6.2c split this class's premise in two, and the halves give
    OPPOSITE answers. At the closed formats 1-3 a type the format does not
    register is MALFORMED — the format cannot carry it, and 1.6's "capability"
    let a relabelled entry turn a hash mismatch into a capability finding. At
    the open format 4 a type this build does not implement is CAPABILITY,
    registered there or not. The tests that pinned 1.6's answer at formats 1-3
    are inverted below, and the capability ones moved to format 4."""

    def relabelled(self, seq=2, prev="aa" * 32, version=3, entry_type="card_issuance", **over):
        """A structurally complete format-``version`` entry whose type is one
        this build does not implement at that format."""
        base = entry_json(day(seq, prev, min(version, 3)))
        base.update(formatVersion=version, entryType=entry_type, entryHash=FUTURE_HASH)
        base.update(over)
        return base

    def at_format_4(self, entry_type="daily_root", **over):
        # A registered type this build does not implement at the open format.
        # It was draw_open until SPEC 1.8 implemented draw_open (§6.2f), and
        # draw_digital_close until SPEC 1.9 implemented the close and the
        # snapshot (§6.2h, §6.2i); the rule these tests pin is the same one, and
        # daily_root is registered at format 4 (byte 0) and undefined there.
        return self.relabelled(version=4, entry_type=entry_type, **over)

    def test_it_parses_and_is_marked(self):
        entry = parse_entry(self.at_format_4())
        self.assertEqual(entry.unsupported, "type")
        self.assertEqual(entry.format_version, 4)

    def test_a_chain_carrying_one_is_capability_not_integrity(self):
        first = day(1, None)
        document = self.at_format_4(prev=first.entry_hash)
        report = report_for([entry_json(first), document, entry_json(day(3, FUTURE_HASH))])
        self.assertEqual(
            report.of_kind(Kind.INTEGRITY), [], [f.render() for f in report.findings]
        )
        text = finding_text(report, Kind.CAPABILITY)
        self.assertIn("entry type 'daily_root' at entry format 4", text)
        self.assertIs(report.verdict(), Verdict.INCOMPLETE)

    def test_the_type_gate_runs_before_section_6_2_is_applied(self):
        """§6.2's rules are for the types this build knows. The function that
        applies them treats anything that is not a correction as a daily_root, so
        an unlisted type that publishes ``correctsSeq 5`` used to be refused as
        MALFORMED for breaking a rule that was never its own."""
        first = day(1, None)
        document = self.at_format_4(
            prev=first.entry_hash, correctsSeq=5, correctionReason="a type of its own"
        )
        _entries, refusals, verdict = run(
            [entry_json(first), document, entry_json(day(3, FUTURE_HASH))]
        )
        self.assertEqual(refusals, [])
        self.assertEqual(categories(verdict), [Category.CAPABILITY])

    def test_the_registry_belongs_to_the_format(self):
        for version in (1, 2, 3):
            self.assertEqual(ENTRY_TYPES_BY_FORMAT[version], ("daily_root", "correction"))
        # SPEC 1.7: format 4 is implemented, for exactly one type. SPEC 1.8:
        # for exactly two, the second committing a document and no leaves.
        # SPEC 1.9: four — the close and the snapshot commit documents too.
        # SPEC 1.12: five — the void (byte 6) commits a document as well.
        # SPEC 1.20: six — the reschedule (byte 7) commits a document too.
        # SPEC 1.32: seven — pack_commitments (byte 10) commits a root and no leaves.
        self.assertEqual(
            ENTRY_TYPES_BY_FORMAT[4],
            ("card_issuance", "draw_digital_close", "draw_open", "draw_reschedule",
             "draw_snapshot", "draw_void", "pack_commitments"),
        )
        # SPEC 1.18: format 5 is implemented for one type, the nonce-bearing
        # card_issuance (§6.2m). SPEC 1.19: and for the two whole-ledger types,
        # whose leaves are the listing's (§6.2n).
        self.assertEqual(ENTRY_TYPES_BY_FORMAT[5], ("card_issuance", "daily_root", "correction"))
        # SPEC 1.23: format 6 for three — the issuance, whose leaf is format 5's,
        # the roster, which commits a document, and the supersession, which
        # commits neither — and format 7 not at all.
        self.assertEqual(
            ENTRY_TYPES_BY_FORMAT[6], ("card_issuance", "supply_roster", "card_supersession")
        )
        self.assertNotIn(7, ENTRY_TYPES_BY_FORMAT)

    def test_an_unlisted_type_is_MALFORMED_at_every_closed_format(self):
        """Inverted by SPEC 1.7. This test was
        ``test_an_unlisted_type_is_capability_at_every_implemented_format`` and
        pinned CAPABILITY at formats 1, 2 and 3."""
        for version in (1, 2, 3):
            with self.subTest(version=version):
                first = day(1, None, version)
                document = self.relabelled(prev=first.entry_hash, version=version)
                _entries, refusals, verdict = run([entry_json(first), document])
                self.assertEqual(categories(verdict), [Category.MALFORMED])
                self.assertIn("closed", refusals[0])

    def test_an_unimplemented_type_is_capability_at_the_open_format(self):
        # draw_open left this list at SPEC 1.8, which implements it (§6.2f), and
        # draw_digital_close and draw_snapshot at SPEC 1.9 (§6.2h, §6.2i).
        for entry_type in ("daily_root", "correction", "weekly_root"):
            with self.subTest(entry_type=entry_type):
                first = day(1, None)
                document = self.at_format_4(entry_type, prev=first.entry_hash)
                _entries, _refusals, verdict = run([entry_json(first), document])
                self.assertEqual(categories(verdict), [Category.CAPABILITY])

    def test_structural_incoherence_inside_an_implemented_format_and_type_is_still_integrity(self):
        """Rule 5, and the control for the whole class. Where the format AND the
        type are implemented the field set is known, so a missing or ill-shaped
        member is a defect.

        **Its 1.6 form is reversed at the open format.** It asserted that an
        unlisted type at an implemented format was refused for a bad member,
        because "capability covers the type's MEANING, not the format's SHAPE".
        §0.5 now asks the type BEFORE the structure, and §0.4 forbids validating
        any non-envelope member of an unsupported entry — so the second half
        below pins that the same defects leave an unsupported type unsupported.
        """
        for field, bad in (
            ("leafCount", None), ("leafCount", "3"), ("merkleRoot", "AB" * 32),
            ("salt", "zz"), ("correctsSeq", None), ("correctionReason", None),
            ("tierStats", "x"),
        ):
            with self.subTest(field=field, bad=bad):
                with self.assertRaises(EntryError):
                    parse_entry(self.relabelled(entry_type="daily_root", **{field: bad}))
                self.assertEqual(parse_entry(self.at_format_4(**{field: bad})).unsupported, "type")
        for field in ("leafCount", "merkleRoot", "salt", "correctsSeq"):
            with self.subTest(missing=field):
                document = self.relabelled(entry_type="daily_root")
                del document[field]
                with self.assertRaises(EntryError):
                    parse_entry(document)
        # publishedAt is envelope: refused at every format and type alike.
        with self.assertRaises(EntryError):
            parse_entry(self.at_format_4(publishedAt=None))

    def test_an_entry_type_that_is_not_a_name_is_integrity(self):
        for version in (3, 4):
            for bad in (None, "", 0, ["card_issuance"]):
                with self.subTest(version=version, bad=bad):
                    with self.assertRaises(EntryError):
                        parse_entry(self.relabelled(version=version, entryType=bad))


# ---------------------------------------------------------------------------
# 3 — nothing is dropped
# ---------------------------------------------------------------------------


class TestAnUnsupportedEntryStaysInTheChain(unittest.TestCase):
    def test_it_is_not_dropped_by_the_parser(self):
        first, future, third = mixed()
        entries, refusals, _notes = parse_entries([entry_json(first), future, entry_json(third)])
        self.assertEqual([e.seq for e in entries], [1, 2, 3])
        self.assertEqual(refusals, [])

    def test_it_creates_no_false_gap_and_no_false_link_break(self):
        first, future, third = mixed()
        _entries, _refusals, verdict = run([entry_json(first), future, entry_json(third)])
        self.assertEqual(categories(verdict), [Category.CAPABILITY])
        self.assertEqual(verdict.of(Category.LINK, Category.ORDER, Category.MALFORMED, Category.HASH), [])
        self.assertEqual(verdict.checked, 3)
        # The two supported neighbours' own hashes still reproduce. The third's
        # preimage contains prevEntryHash, so this is the downstream half too.
        self.assertEqual(verdict.hashes_reproduced, 2)
        self.assertFalse(verdict.ok)  # ok means "I checked this and it holds"

    def test_it_stays_in_the_chain_at_the_start_and_at_the_end(self):
        future_first = future_doc(seq=1, prev=None)
        second = day(2, FUTURE_HASH)
        _e, _r, verdict = run([future_first, entry_json(second)])
        self.assertEqual(categories(verdict), [Category.CAPABILITY])

        first = day(1, None)
        future_last = future_doc(seq=2, prev=first.entry_hash)
        _e, _r, verdict = run([entry_json(first), future_last])
        self.assertEqual(categories(verdict), [Category.CAPABILITY])

    def test_two_unsupported_entries_in_a_row(self):
        first = day(1, None)
        a = future_doc(seq=2, prev=first.entry_hash, entry_hash="ef" * 32)
        b = envelope_only(seq=3, prev="ef" * 32, entry_hash=FUTURE_HASH)
        fourth = day(4, FUTURE_HASH)
        _e, _r, verdict = run([entry_json(first), a, b, entry_json(fourth)])
        self.assertEqual(categories(verdict), [Category.CAPABILITY, Category.CAPABILITY])
        self.assertEqual(verdict.hashes_reproduced, 2)

    # -- positive controls: retention must not become exemption ---------------

    def test_a_real_link_break_AT_the_successor_of_an_unsupported_entry_is_still_found(self):
        first, future, _third = mixed()
        wrong_successor = day(3, "ee" * 32)  # points at nothing the log published
        _e, _r, verdict = run([entry_json(first), future, entry_json(wrong_successor)])
        links = verdict.of(Category.LINK)
        self.assertEqual(len(links), 1, [p.render() for p in verdict.problems])
        self.assertEqual(links[0].seq, 3)
        self.assertIn("link mismatch", links[0].message)

    def test_a_real_link_break_AT_the_unsupported_entry_is_still_found(self):
        first = day(1, None)
        future = future_doc(prev="ee" * 32)  # does not point at seq 1's published hash
        _e, _r, verdict = run([entry_json(first), future, entry_json(day(3, FUTURE_HASH))])
        links = verdict.of(Category.LINK)
        self.assertEqual([p.seq for p in links], [2])

    def test_a_real_sequence_gap_around_an_unsupported_entry_is_still_found(self):
        first = day(1, None)
        future = future_doc(seq=3, prev=first.entry_hash)
        _e, _r, verdict = run([entry_json(first), future])
        gaps = [p for p in verdict.of(Category.LINK) if "sequence gap" in p.message]
        self.assertEqual([p.seq for p in gaps], [3])

    def test_a_real_sequence_gap_AFTER_an_unsupported_entry_is_still_found(self):
        first, future, _third = mixed()
        skipped = day(4, FUTURE_HASH)  # seq 3 is missing from the run
        _e, _r, verdict = run([entry_json(first), future, entry_json(skipped)])
        gaps = [p for p in verdict.of(Category.LINK) if "sequence gap" in p.message]
        self.assertEqual([(p.seq, p.message) for p in gaps], [(4, "sequence gap: 4 follows 2")])

    def test_publishedAt_going_backwards_at_an_unsupported_entry_is_still_found(self):
        first, _future, _third = mixed()
        future = future_doc(prev=first.entry_hash, publishedAt=first.published_at - 1)
        _e, _r, verdict = run([entry_json(first), future])
        self.assertEqual([p.seq for p in verdict.of(Category.ORDER)], [2])

    def test_a_run_that_starts_at_an_unsupported_entry_is_a_fragment(self):
        _e, _r, verdict = run([future_doc(seq=5, prev="aa" * 32)])
        self.assertEqual([p.category for p in verdict.problems if p.category is Category.FRAGMENT],
                         [Category.FRAGMENT])

    def test_an_unreadable_publishedAt_skips_the_comparison_and_says_so(self):
        """SPEC 1.7 changed the CLASS and kept the rule. ``publishedAt`` is
        envelope now (§0.4), so an element without it is MALFORMED — one problem
        — rather than unsupported; and the comparisons that needed it are listed
        as not run, never scored either way (§6.4), at both of its neighbours."""
        first = day(1, None)
        document = envelope_only(prev=first.entry_hash)
        del document["publishedAt"]
        third = day(3, FUTURE_HASH)
        entries, _r, verdict = run([entry_json(first), document, entry_json(third)])
        self.assertEqual(len(entries), 3)  # it keeps its place
        self.assertEqual(verdict.of(Category.ORDER), [])
        (problem,) = verdict.problems
        self.assertIs(problem.category, Category.MALFORMED)
        self.assertIn("publishedAt", problem.message)
        orders = [n for n in verdict.not_run if n.comparison == "order"]
        self.assertEqual([n.index for n in orders], [1, 2])
        report = report_for([entry_json(first), document, entry_json(third)])
        c2 = report.conformance["C2"].detail
        self.assertIn("ordering comparison", c2)
        self.assertIn("did not run", c2)

    def test_correctsSeq_on_an_unsupported_entry_is_not_interpreted(self):
        """``correctsSeq`` means what §6.2 says only where this build knows the
        entry. A future entry naming a ``correctsSeq`` absent from the run is not
        a 'corrects an entry not in this log' finding."""
        first = day(1, None)
        future = future_doc(prev=first.entry_hash, entryType="correction", correctsSeq=999)
        _e, _r, verdict = run([entry_json(first), future])
        self.assertEqual(verdict.of(Category.CORRECTION), [])


# ---------------------------------------------------------------------------
# 4, 5, 7 — integrity is still integrity
# ---------------------------------------------------------------------------


class TestIntegrityIsStillIntegrity(unittest.TestCase):
    def test_a_malformed_supported_entry_is_integrity_beside_an_unsupported_one(self):
        first, future, _third = mixed()
        bad = entry_json(day(3, FUTURE_HASH))
        bad["correctsSeq"] = 9  # a daily_root naming a correction target: §6.2 refuses it
        report = report_for([entry_json(first), future, bad])
        self.assertIs(report.verdict(), Verdict.FAILED)
        self.assertIn("a daily_root must carry correctsSeq 0", finding_text(report, Kind.INTEGRITY))
        self.assertTrue(report.of_kind(Kind.CAPABILITY))  # and the other is still capability

    def test_a_parse_level_defect_in_a_supported_entry_is_integrity(self):
        first, future, third = mixed()
        bad = entry_json(third)
        bad["merkleRoot"] = bad["merkleRoot"].upper()
        report = report_for([entry_json(first), future, bad])
        self.assertIs(report.verdict(), Verdict.FAILED)
        self.assertTrue(report.of_kind(Kind.INTEGRITY))

    def test_a_hash_mismatch_under_a_supported_layout_is_integrity(self):
        first, future, third = mixed()
        tampered = entry_json(third)
        tampered["merkleRoot"] = "00" * 32  # content edited, stored hash untouched (§6.5)
        report = report_for([entry_json(first), future, tampered])
        self.assertIs(report.verdict(), Verdict.FAILED)
        text = finding_text(report, Kind.INTEGRITY)
        self.assertIn("does not reproduce under the v3 preimage", text)
        self.assertIn("seq 3", text)
        # Exactly one: §6.5. The unsupported neighbour does not add a cascade.
        self.assertEqual(len(report.of_kind(Kind.INTEGRITY)), 1, text)

    def test_a_hash_mismatch_on_the_supported_entry_BEFORE_it_is_integrity_too(self):
        first, future, third = mixed()
        tampered = entry_json(first)
        tampered["salt"] = "99" * 32
        report = report_for([tampered, future, entry_json(third)])
        self.assertIs(report.verdict(), Verdict.FAILED)
        self.assertIn("seq 1", finding_text(report, Kind.INTEGRITY))

    def test_formats_1_to_3_known_good_chains_still_verify(self):
        for version in (1, 2):
            with self.subTest(version=version):
                entries, _leaf_sets = build_chain(3, version)
                verdict = verify_chain(entries)
                self.assertTrue(verdict.ok, [p.render() for p in verdict.problems])
                self.assertEqual(verdict.hashes_reproduced, 3)
        first = day(1, None)
        second = day(2, first.entry_hash)
        correction = day(
            3, second.entry_hash, entry_type="correction", corrects_seq=2,
            correction_reason="re-issued",
        )
        verdict = verify_chain([first, second, correction])
        self.assertTrue(verdict.ok, [p.render() for p in verdict.problems])
        self.assertEqual(verdict.hashes_reproduced, 3)

    def test_formats_1_to_3_known_tamper_still_fails_as_integrity(self):
        for version in (1, 2, 3):
            with self.subTest(version=version):
                if version == 3:
                    first = day(1, None)
                    entries = [first, day(2, first.entry_hash)]
                else:
                    entries, _ = build_chain(2, version)
                document = entry_json(entries[1])
                document["salt"] = "77" * 32  # content edited, stored hash untouched
                report = report_for([entry_json(entries[0]), document])
                self.assertIs(report.verdict(), Verdict.FAILED)
                self.assertIn(
                    "does not reproduce under the v%d preimage" % version,
                    finding_text(report, Kind.INTEGRITY),
                )
                self.assertEqual(report.of_kind(Kind.CAPABILITY), [])

    def test_a_format_below_one_is_malformed_never_capability(self):
        # SPEC 1.7 makes it an ENVELOPE defect (§0.4: 1 <= formatVersion), so the
        # parser refuses it outright and the run keeps the element in its place.
        for version in (0, -1):
            with self.subTest(version=version):
                document = dict(entry_json(day(1, None)), formatVersion=version)
                with self.assertRaises(EntryError):
                    parse_entry(document)
                entries, refusals, verdict = run([document])
                self.assertEqual(len(entries), 1)
                self.assertIsNone(entries[0].unsupported)
                self.assertEqual(categories(verdict), [Category.MALFORMED])


# ---------------------------------------------------------------------------
# 8 — the proof path asks its questions in the same order
# ---------------------------------------------------------------------------


class TestTheProofPathChecksFormatBeforeType(unittest.TestCase):
    def setUp(self):
        entries, leaf_sets = build_chain(1, 2)
        self.entry = entries[0]
        self.leaves = leaf_sets[1]
        self.base = proof_document(self.entry, self.leaves, 0)

    def proof_with(self, entry_document):
        return dict(self.base, entry=entry_document)

    def embedded(self, **over):
        document = entry_json(self.entry)
        document.update(over)
        return document

    # SPEC 1.7 §8.2: an unsupported embedded entry is no longer refused at the
    # door. Steps 1-5 do not run, but step 6's envelope comparison does, so
    # `parse_proof` returns the document and the CLASS says unsupported. These
    # tests pinned `parse_proof` raising CapabilityError until then.

    def capability_text(self, result):
        return " ".join(f.message for f in result.findings if f.kind is Kind.CAPABILITY)

    def test_a_future_format_with_an_unknown_type_is_capability_naming_the_FORMAT(self):
        result = classify_proof(
            self.proof_with(self.embedded(formatVersion=FUTURE_FORMAT, entryType="card_issuance"))
        )
        self.assertEqual(result.proof_class, PROOF_UNSUPPORTED)
        message = self.capability_text(result)
        self.assertIn("entry format %d, which this build does not implement" % FUTURE_FORMAT, message)
        self.assertNotIn("entry type", message)  # the format was asked first

    def test_a_future_format_is_capability_whatever_its_type_member_is(self):
        for over in ({"entryType": 7}, {"entryType": None}, {"entryType": ""}):
            with self.subTest(over=over):
                result = classify_proof(
                    self.proof_with(self.embedded(formatVersion=FUTURE_FORMAT, **over))
                )
                self.assertEqual(result.proof_class, PROOF_UNSUPPORTED)
        document = self.embedded(formatVersion=FUTURE_FORMAT)
        del document["entryType"]
        self.assertEqual(classify_proof(self.proof_with(document)).proof_class, PROOF_UNSUPPORTED)

    def test_an_unknown_type_at_an_implemented_format_is_capability_naming_the_TYPE(self):
        """At the OPEN format. At the closed format 2 the same relabelling is
        malformed since SPEC 1.7 (§6.2c), and that half is pinned too."""
        result = classify_proof(
            self.proof_with(self.embedded(formatVersion=4, entryType="correction"))
        )
        self.assertEqual(result.proof_class, PROOF_UNSUPPORTED)
        self.assertIn("entry type 'correction' at entry format 4", self.capability_text(result))
        closed = classify_proof(self.proof_with(self.embedded(entryType="card_issuance")))
        self.assertEqual(closed.proof_class, PROOF_MALFORMED)
        with self.assertRaises(ProofError):
            parse_proof(self.proof_with(self.embedded(entryType="card_issuance")))

    def test_a_structural_defect_at_an_implemented_format_is_still_a_ProofError(self):
        document = self.embedded()
        del document["leafCount"]
        with self.assertRaises(ProofError):
            parse_proof(self.proof_with(document))

    def test_an_implemented_proof_still_parses_and_verifies(self):
        parsed = parse_proof(self.base)
        result = verify_proof(parsed, {self.entry.seq: self.entry}, True)
        self.assertTrue(result.ok and result.bound, [f.render() for f in result.findings])

    def test_end_to_end_a_future_format_proof_is_capability_not_integrity(self):
        document = self.proof_with(
            self.embedded(formatVersion=FUTURE_FORMAT, entryType="card_issuance")
        )
        report = verify_artifacts(
            ArtifactSet(
                description="test",
                proofs=[LoadedDocument(origin="p.json", raw=b"{}", parsed=document)],
            )
        )
        self.assertEqual(
            report.of_kind(Kind.INTEGRITY), [], [f.render() for f in report.findings]
        )
        self.assertTrue(report.of_kind(Kind.CAPABILITY))
        self.assertIsNot(report.verdict(), Verdict.FAILED)
        self.assertIsNot(report.conformance["C4"].status, Status.FAILED)

    def test_a_hand_assembled_unsupported_document_runs_no_step_and_crashes_on_none(self):
        document = parse_proof(self.base)
        document.entry = parse_entry(
            self.embedded(formatVersion=FUTURE_FORMAT, entryType="card_issuance")
        )
        result = verify_proof(document, None, None)
        self.assertFalse(result.readable)
        self.assertEqual(result.steps, {})
        self.assertEqual([f.kind for f in result.findings if f.kind is not Kind.NOTE],
                         [Kind.CAPABILITY])
        self.assertEqual(result.proof_class, PROOF_UNSUPPORTED)

    def test_step_6_against_an_unsupported_CHAIN_entry_compares_position_only(self):
        parsed = parse_proof(self.base)
        chain_entry = parse_entry(
            future_doc(seq=self.entry.seq, prev=None, entry_hash=self.entry.entry_hash)
        )
        result = verify_proof(parsed, {self.entry.seq: chain_entry}, False)
        self.assertFalse(result.bound)
        self.assertFalse(result.readable)
        text = " ".join(f.message for f in result.findings if f.kind is Kind.INTEGRITY)
        # formatVersion 2 against 5 is a real disagreement in position material...
        self.assertIn("formatVersion differs", text)
        # ...and nothing is said about fields whose meaning this build cannot know.
        # (publishedAt left this list at SPEC 1.7: it is envelope, and compared.)
        for name in ("merkleRoot", "leafCount", "salt", "tierStats"):
            self.assertNotIn(name, text)
        self.assertTrue([f for f in result.findings if f.kind is Kind.CAPABILITY])

    def test_step_6_against_an_unsupported_CHAIN_entry_compares_all_five_envelope_members(self):
        """SPEC 1.7 §8 step 6: "the five envelope members (§0.4) are equal". This
        build compared three — entryHash, prevEntryHash, formatVersion — until
        then, so a disagreeing publishedAt drew no finding."""
        parsed = parse_proof(self.base)
        chain_entry = parse_entry(
            future_doc(
                seq=self.entry.seq,
                prev=None,
                entry_hash=self.entry.entry_hash,
                formatVersion=FUTURE_FORMAT,
                publishedAt=self.entry.published_at + 1,
            )
        )
        result = verify_proof(parsed, {self.entry.seq: chain_entry}, True)
        text = " ".join(f.message for f in result.findings if f.kind is Kind.INTEGRITY)
        self.assertIn("publishedAt differs", text)
        self.assertEqual(result.proof_class, "failed")


class TestOtherReadersOfAnUnsupportedChainEntry(unittest.TestCase):
    """Nothing that reads ``Entry.merkle_root`` and friends may treat the absence
    of a value on an entry this build cannot read as a value."""

    def test_a_leaf_set_bound_to_an_unsupported_entry_is_capability_not_a_mismatch(self):
        entries, leaf_sets = build_chain(1, 2)
        entry, leaves = entries[0], leaf_sets[1]
        leaf_set = leaf_set_document(entry, leaves)
        future = envelope_only(seq=1, prev=None, entry_hash=entry.entry_hash)
        report = report_for(
            [future],
            leaf_sets=[
                LoadedDocument(origin="ls.json", raw=scj_bytes(leaf_set), parsed=leaf_set)
            ],
        )
        self.assertEqual(
            report.of_kind(Kind.INTEGRITY), [], [f.render() for f in report.findings]
        )
        self.assertIn("could not be bound", finding_text(report, Kind.CAPABILITY))
        self.assertIsNot(report.conformance["C3"].status, Status.CHECKED)

    def test_holder_commitments_skip_an_unsupported_entry_with_a_capability_finding(self):
        entries, _ = build_chain(1, 2)
        first = entries[0]
        future = envelope_only(seq=2, prev=first.entry_hash)  # no salt at all
        report = report_for([entry_json(first), future], holder_ids=["aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeffff"])
        self.assertEqual(
            report.of_kind(Kind.INTEGRITY), [], [f.render() for f in report.findings]
        )
        self.assertIn("holder", finding_text(report, Kind.CAPABILITY))

    def test_entries_with_no_readable_salt_are_not_a_salt_reuse(self):
        """Two unsupported entries that publish no ``salt`` both have 'no salt'.
        That is not a reused salt, and ``None`` has no hex to print."""
        first = day(1, None)
        a = envelope_only(seq=2, prev=first.entry_hash, entry_hash="ef" * 32)
        b = envelope_only(seq=3, prev="ef" * 32)
        report = report_for([entry_json(first), a, b])
        self.assertNotIn("PUBLISHER OBLIGATION", unwrapped(report.render()))
        self.assertEqual(
            report.of_kind(Kind.INTEGRITY), [], [f.render() for f in report.findings]
        )
        # SPEC 1.7 §12: C8 "MUST say how many salts it compared, not how many
        # entries the run held", and counts the excluded ones by class. This read
        # "compared the salts of 3 entries" until then.
        detail = report.conformance["C8"].detail
        self.assertIn("compared 1 salt(s), one per supported entry; 0 salt(s) are reused", detail)
        self.assertIn("0 refused as malformed and 2 this build does not support", detail)

    def test_the_observation_names_a_type_when_the_type_is_the_limit(self):
        # At the open format 4: at format 3 the relabelling is malformed since
        # SPEC 1.7, and a refused entry is given no regime at all.
        first = day(1, None)
        document = entry_json(day(2, first.entry_hash))
        document.update(formatVersion=4, entryType="correction", entryHash=FUTURE_HASH)
        report = report_for([entry_json(first), document])
        (line,) = [l for l in report.lines if l.startswith("entry 2 is")]
        self.assertIn(
            "entry type 'correction' at entry format 4, which this build does not implement",
            line,
        )
        # It must not assert a linkability regime for a type it cannot read (§11.6).
        self.assertNotIn("holderCommitment is per", line.split("cannot")[0])


if __name__ == "__main__":
    unittest.main()
