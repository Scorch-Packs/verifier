# -*- coding: utf-8 -*-
"""SPEC 1.7 — entry format 4, the envelope, the order of questions, the run, the
bindings and the classes, tested from the PROSE.

**Written before this repository's SPEC 1.7 normative vectors were opened.**
Every expected value below is either hand-assembled with ``hashlib`` and
``struct`` from §3.2's, §4's, §5.1's and §6.3's listings, or follows from a
sentence of §0.3-§0.5, §6.2c-§6.2e, §6.4, §7.3, §8, §8.2 or §12 that the test
names. None is taken from the encoder it checks: the package's encoders are used
only to BUILD the format-3 entries around a card_issuance — inputs, which is the
discipline ``tests/fixtures.py`` states — and every format-4 byte here is
assembled by hand.

The card, its salts and its ids are this file's own; they appear nowhere else.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import os
import struct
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
)
from verifier.__main__ import main, verify_artifacts  # noqa: E402
from verifier.canonical_json import scj_bytes  # noqa: E402
from verifier.chain import (  # noqa: E402
    CARD_ISSUANCE,
    CLOSED_ENTRY_FORMATS,
    ENTRY_FORMAT_VERSIONS,
    ENTRY_TYPE_CODES,
    MALFORMED,
    OPEN_ENTRY_FORMATS,
    SUPPORTED,
    UNSUPPORTED_FORMAT,
    UNSUPPORTED_TYPE,
    Category,
    EntryError,
    TierStat,
    classify_entry,
    entry_hash,
    entry_preimage,
    leaf_format_for,
    parse_entries,
    parse_entry,
    registered_entry_types,
    verify_chain,
)
from verifier.commitment import holder_commitment  # noqa: E402
from verifier.fetch import ArtifactSet, LoadedDocument  # noqa: E402
from verifier.leaf import Leaf  # noqa: E402
from verifier.leafset import (  # noqa: E402
    BOUND,
    FAILED as LEAF_SET_FAILED,
    INCOMPLETE,
    LeafSetError,
    parse_leaf_set,
    verify_leaf_set,
)
from verifier import proof as proofs  # noqa: E402
from verifier.report import LIMITS, Kind, Report, Status, Verdict  # noqa: E402

# ---------------------------------------------------------------------------
# The byte primitives of §0, written out again here and NOT imported
# ---------------------------------------------------------------------------


def u8(n):
    return struct.pack(">B", n)


def u32(n):
    return struct.pack(">I", n)


def u64(n):
    return struct.pack(">Q", n)


def lp(b):
    return u32(len(b)) + b


def sha(b):
    return hashlib.sha256(b).digest()


ENTRY_TAG = b"scorch:entry:v1"
HOLDER_TAG_V2 = b"scorch:holder:v2"

# -- the card this file issues -------------------------------------------------

EDITION = "5e1f0c3a-7b2d-4c8e-9a6f-0d4b3c2a1908"
SERIAL = 41
ISSUED_AT = 1_791_000_000_000
ARTWORK = bytes.fromhex("a1" * 32)
METADATA = bytes.fromhex("b2" * 32)
VERIFICATION_ID = "c3d4e5f6-0718-4293-a4b5-c6d7e8f90a1b"

#: The issuance entry's own salt (§4: "for a card_issuance that is the salt of
#: the one-card entry itself").
SALT_2 = bytes(range(32))
#: The salt of the daily root that later carries the same card.
SALT_3 = bytes(range(100, 132))


def holder_v2(salt):
    """§4's v2 construction, by hand: per CARD, keyed with this entry's salt."""
    return sha(
        HOLDER_TAG_V2
        + lp(VERIFICATION_ID.encode("ascii"))
        + lp(EDITION.encode("ascii"))
        + u64(SERIAL)
        + lp(salt)
    )


def leaf_bytes(leaf_format, salt):
    """§3.2's encodeLeaf, by hand. The leaf format is the FIRST four bytes."""
    return (
        u32(leaf_format)
        + lp(EDITION.encode("ascii"))
        + u64(SERIAL)
        + u64(ISSUED_AT)
        + lp(ARTWORK)
        + lp(METADATA)
        + lp(holder_v2(salt))
    )


def leaf_hash_at(leaf_format, salt):
    """§5.1's leafHash, by hand: SHA256(0x00 || b)."""
    return sha(b"\x00" + leaf_bytes(leaf_format, salt))


def card_leaf_json(salt):
    """The leaf as §7.1 publishes it: content hashes prefixed, commitment bare."""
    return {
        "artworkContentHash": "sha256:" + ARTWORK.hex(),
        "editionId": EDITION,
        "holderCommitment": holder_v2(salt).hex(),
        "issuedAt": ISSUED_AT,
        "metadataContentHash": "sha256:" + METADATA.hex(),
        "serialNo": SERIAL,
    }


def issuance_preimage(seq, prev_hex, salt, published_at, root=None, draw_open_seq=0):
    """§6.3's format-4 preimage for a card_issuance, every byte by hand.

    The v1 head with u8(5) — §6.2c's byte for card_issuance — then format 3's
    tier tail with no tier, u32(0), then format 4's u64(drawOpenSeq)."""
    prev = b"\x00" * 32 if prev_hex is None else bytes.fromhex(prev_hex)
    root = leaf_hash_at(3, salt) if root is None else root
    return (
        ENTRY_TAG
        + prev
        + root
        + u64(seq)
        + u64(published_at)
        + u64(1)                 # leafCount: exactly 1 (§6.2d)
        + u32(4)                 # formatVersion
        + u8(5)                  # entryType: card_issuance (§6.2c)
        + u64(0)                 # correctsSeq
        + u32(0)                 # len(correctionReason), and no bytes
        + lp(salt)               # 32 RAW bytes (§0.1)
        + u32(0)                 # tierCount: tierStats is [] (§6.2d)
        + u64(draw_open_seq)     # §6.2e
    )


def issuance_doc(seq, prev_hex, salt=SALT_2, published_at=1_760_100_000_000,
                 with_draw_open_seq=True, **over):
    """A format-4 card_issuance as §9.1 publishes it, its hash by hand."""
    document = {
        "seq": seq,
        "entryHash": sha(issuance_preimage(seq, prev_hex, salt, published_at)).hex(),
        "prevEntryHash": prev_hex,
        "merkleRoot": leaf_hash_at(3, salt).hex(),
        "leafCount": 1,
        "salt": salt.hex(),
        "publishedAt": published_at,
        "formatVersion": 4,
        "entryType": "card_issuance",
        "correctsSeq": 0,
        "correctionReason": "",
        "tierStats": [],
    }
    if with_draw_open_seq:
        document["drawOpenSeq"] = 0
    document.update(over)
    return document


def issuance_leaf_set(document, salt=SALT_2, **over):
    """§6.2d's leaf set at the issuance's seq: leafSetFormatVersion 1,
    leafFormatVersion 3, leafCount 1, one leaf, its root the entry's merkleRoot."""
    leaf_set = {
        "entryHash": document["entryHash"],
        "leafCount": 1,
        "leafFormatVersion": 3,
        "leafSetFormatVersion": 1,
        "leaves": [card_leaf_json(salt)],
        "merkleRoot": document["merkleRoot"],
        "publishedAt": document["publishedAt"],
        "salt": document["salt"],
        "seq": document["seq"],
    }
    leaf_set.update(over)
    return leaf_set


def issuance_proof(document, salt=SALT_2, leaf_set=None, **over):
    """§6.2d's proof: leafFormatVersion 3, treeSize 1, leafIndex 0, an empty
    auditPath, and a leafHash equal to entry.merkleRoot."""
    proof = {
        "found": True,
        "proofFormatVersion": 1,
        "leafFormatVersion": 3,
        "entry": dict(document),
        "leaf": card_leaf_json(salt),
        "leafHash": document["merkleRoot"],
        "leafIndex": 0,
        "treeSize": 1,
        "auditPath": [],
    }
    if leaf_set is not None:
        proof["leafSetSha256"] = hashlib.sha256(scj_bytes(leaf_set)).hexdigest()
    proof.update(over)
    return proof


def day(seq, prev, version=3, **over):
    """A supported zero-leaf daily root — an INPUT, built by the encoder."""
    return make_entry(seq, prev, [], salt_hex_for(seq), format_version=version, **over)


def card_in_a_daily_root(seq, prev):
    """The same card later, in a format-3 daily root: same editionId, serialNo,
    issuedAt and content hashes, and a DIFFERENT holderCommitment (§6.2d)."""
    leaf = Leaf(
        edition_id=EDITION,
        serial_no=SERIAL,
        issued_at=ISSUED_AT,
        artwork_content_hash=ARTWORK.hex(),
        metadata_content_hash=METADATA.hex(),
        holder_commitment=holder_v2(SALT_3).hex(),
    )
    entry = make_entry(
        seq, prev, [leaf], SALT_3.hex(), format_version=3,
        tier_stats=[TierStat("rare", 1, 0, 0, company_cards=0)],
    )
    return entry, [leaf]


def the_run():
    """seq 1 format-3 daily root, seq 2 format-4 card_issuance, seq 3 format-3
    daily root holding the card: §6.2d's "interleaved with every other entry
    type in the order the publisher wrote them"."""
    first = day(1, None)
    second = issuance_doc(2, first.entry_hash, published_at=first.published_at + 5)
    third, third_leaves = card_in_a_daily_root(3, second["entryHash"])
    return first, second, third, third_leaves


def run(documents):
    entries, refusals, _notes = parse_entries(
        {"entriesFormatVersion": 1, "count": len(documents), "entries": list(documents)}
    )
    return entries, refusals, verify_chain(entries)


def categories(verdict):
    return [problem.category for problem in verdict.problems]


def report_for(documents, **kwargs):
    payload = {"entriesFormatVersion": 1, "count": len(documents), "entries": list(documents)}
    return verify_artifacts(
        ArtifactSet(
            description="test",
            entries=LoadedDocument(
                origin="entries.json", raw=json.dumps(payload).encode("utf-8"), parsed=payload
            ),
            **kwargs,
        )
    )


def leaf_set_loaded(document, origin="ls.json"):
    raw = scj_bytes(document)
    return LoadedDocument(origin=origin, raw=raw, parsed=document)


def text_of(report_or_result, kind=None):
    findings = report_or_result.findings
    return " ".join(f.message for f in findings if kind is None or f.kind is kind)


# ---------------------------------------------------------------------------
# 1. Valid historical formats remain valid
# ---------------------------------------------------------------------------


class TestHistoricalFormatsRemainValid(unittest.TestCase):
    def test_honest_chains_at_formats_1_2_and_3_verify(self):
        # Format 3 is built from zero-leaf days and the coarse daily root of this
        # file: the shared builder's tier lines are exact counts below k=3, which
        # §6.2b refuses, so it cannot build a format-3 entry with leaves.
        first = day(1, None)
        second = day(2, first.entry_hash)
        third, _leaves = card_in_a_daily_root(3, second.entry_hash)
        runs = {1: build_chain(3, 1)[0], 2: build_chain(3, 2)[0], 3: [first, second, third]}
        for version, entries in runs.items():
            with self.subTest(version=version):
                verdict = verify_chain(entries)
                self.assertTrue(verdict.ok, [p.render() for p in verdict.problems])
                self.assertEqual(verdict.hashes_reproduced, 3)
                self.assertEqual(verdict.classes, [SUPPORTED] * 3)
                self.assertEqual(verdict.not_run, [])

    def test_a_historical_entry_does_not_change_its_hash(self):
        """§6.3 hand-assembled for a format-3 zero-leaf day: 1.7 appends nothing
        below format 4 ("Formats 1, 2 and 3 stop above")."""
        entry = day(1, None)
        preimage = (
            ENTRY_TAG + b"\x00" * 32 + bytes.fromhex(entry.merkle_root)
            + u64(1) + u64(entry.published_at) + u64(0) + u32(3) + u8(0) + u64(0)
            + u32(0) + lp(bytes.fromhex(entry.salt_hex)) + u32(0)
        )
        self.assertEqual(entry_preimage(entry), preimage)
        self.assertEqual(entry.entry_hash, hashlib.sha256(preimage).hexdigest())

    def test_a_drawOpenSeq_on_a_historical_entry_is_not_read(self):
        """§6.1: "An entry member that the entry's format does not define is not
        read. It does not enter the preimage, is not compared and is not grounds
        for refusal; drawOpenSeq on a v1-v3 entry is such a member.\""""
        entry = day(1, None)
        for value in (7, None, "x"):
            with self.subTest(value=value):
                document = dict(entry_json(entry), drawOpenSeq=value)
                _entries, refusals, verdict = run([document])
                self.assertEqual(refusals, [])
                self.assertTrue(verdict.ok, [p.render() for p in verdict.problems])
                self.assertEqual(verdict.hashes_reproduced, 1)


# ---------------------------------------------------------------------------
# 2. An unknown type at a closed historical format is malformed / integrity
# ---------------------------------------------------------------------------


class TestClosedFormatsAreClosed(unittest.TestCase):
    def test_the_registries(self):
        """§6.2c: formats 1-3 register {daily_root, correction}; formats 4 and 5 the
        first eight since SPEC 1.20 (seven since 1.12, six until then) and, since SPEC
        1.32, pack_commitments."""
        self.assertEqual(CLOSED_ENTRY_FORMATS, (1, 2, 3))
        # SPEC 1.18 defines format 5 and keeps format 4 OPEN beside it (§6.2c):
        # this read `OPEN_ENTRY_FORMAT == 4`, and 1.7's sentence that a format 5
        # would close format 4 is what 1.18 amends, with its reason.
        # SPEC 1.23 defines format 6, open too, and keeps 4 and 5 open beside it.
        self.assertEqual(OPEN_ENTRY_FORMATS, (4, 5, 6))
        for version in (1, 2, 3):
            self.assertEqual(registered_entry_types(version), ("daily_root", "correction"))
        for version in (4, 5):
            self.assertEqual(
                set(registered_entry_types(version)),
                {"daily_root", "correction", "draw_open", "draw_digital_close",
                 "draw_snapshot", "card_issuance", "draw_void", "draw_reschedule",
                 "pack_commitments"},
            )
        # SPEC 1.23: format 6 registers every type (§6.2c), eleven since 1.32; 4 and 5 do not register
        # the two types whose first format is 6.
        self.assertEqual(
            set(registered_entry_types(6)),
            {"daily_root", "correction", "draw_open", "draw_digital_close",
             "draw_snapshot", "card_issuance", "draw_void", "draw_reschedule",
             "supply_roster", "card_supersession", "pack_commitments"},
        )
        self.assertEqual(registered_entry_types(7), ())

    def test_the_byte_map_is_permanent(self):
        """§6.2c / §6.3: daily_root 0, correction 1, draw types 2-4, card_issuance 5,
        (SPEC 1.12) draw_void 6, (SPEC 1.20) draw_reschedule 7, (SPEC 1.23)
        supply_roster 8 and card_supersession 9, and (SPEC 1.32) pack_commitments
        10. Every earlier byte is unchanged: the
        map only grows."""
        self.assertEqual(
            ENTRY_TYPE_CODES,
            {"daily_root": 0, "correction": 1, "draw_open": 2, "draw_digital_close": 3,
             "draw_snapshot": 4, "card_issuance": 5, "draw_void": 6, "draw_reschedule": 7,
             "supply_roster": 8, "card_supersession": 9, "pack_commitments": 10},
        )

    def test_card_issuance_at_format_3_is_malformed_not_unsupported(self):
        """§6.2c: "So card_issuance at format 3 is malformed"."""
        first = day(1, None)
        relabelled = entry_json(day(2, first.entry_hash))
        relabelled.update(entryType="card_issuance")
        entries, refusals, verdict = run([entry_json(first), relabelled])
        self.assertEqual(verdict.classes, [SUPPORTED, MALFORMED])
        self.assertEqual(categories(verdict), [Category.MALFORMED])
        self.assertIn("closed", refusals[0])
        self.assertIsNone(entries[1].unsupported)

    def test_every_name_but_the_two_is_malformed_at_every_closed_format(self):
        for version in (1, 2, 3):
            for name in ("card_issuance", "draw_open", "draw_snapshot", "weekly_root", "x"):
                with self.subTest(version=version, name=name):
                    document = entry_json(day(1, None, version))
                    document["entryType"] = name
                    _entries, _refusals, verdict = run([document])
                    self.assertEqual(verdict.classes, [MALFORMED])

    def test_the_report_calls_it_integrity_and_the_verdict_FAILED(self):
        first = day(1, None)
        relabelled = entry_json(day(2, first.entry_hash))
        relabelled.update(entryType="card_issuance")
        report = report_for([entry_json(first), relabelled])
        self.assertIs(report.verdict(), Verdict.FAILED)
        self.assertEqual(report.of_kind(Kind.CAPABILITY), [])
        self.assertIn("closed", text_of(report, Kind.INTEGRITY))


# ---------------------------------------------------------------------------
# 3. An unsupported future format is capability
# ---------------------------------------------------------------------------

#: A format this document does not define. It was 5 until SPEC 1.18 defined
#: format 5 (§6.2m) — the same move SPEC 1.7 made when it defined 4 — and 6
#: until SPEC 1.23 defined format 6 (§6.2p), so every test below that means "an
#: entry format this build does not implement" uses this name rather than a
#: number a later revision can define.
FUTURE_FORMAT = 7


class TestAFutureFormatIsCapability(unittest.TestCase):
    def future(self, seq, prev, **over):
        document = {
            "seq": seq, "entryHash": "cd" * 32, "prevEntryHash": prev,
            "formatVersion": FUTURE_FORMAT, "publishedAt": 1_760_000_000_000 + seq * 86_400_000,
        }
        document.update(over)
        return document

    def test_a_future_format_entry_in_a_run_is_one_capability_finding(self):
        first = day(1, None)
        third = day(3, "cd" * 32)
        _e, refusals, verdict = run([entry_json(first), self.future(2, first.entry_hash),
                                     entry_json(third)])
        self.assertEqual(refusals, [])
        self.assertEqual(verdict.classes, [SUPPORTED, UNSUPPORTED_FORMAT, SUPPORTED])
        self.assertEqual(categories(verdict), [Category.CAPABILITY])
        self.assertIn("does not implement entry format %d" % FUTURE_FORMAT, verdict.problems[0].message)
        self.assertEqual(verdict.hashes_reproduced, 2)

    def test_its_type_is_not_read(self):
        """§0.5 step 2: "in particular entryType is not read"."""
        for over in ({"entryType": "card_issuance"}, {"entryType": 5}, {"entryType": ""},
                     {"entryType": None}, {}):
            with self.subTest(over=over):
                entry = parse_entry(self.future(1, None, **over))
                self.assertEqual(classify_entry(entry).kind, UNSUPPORTED_FORMAT)

    def test_the_report_is_INCOMPLETE_never_FAILED_and_never_VERIFIED(self):
        first = day(1, None)
        report = report_for([entry_json(first), self.future(2, first.entry_hash)])
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [], text_of(report))
        self.assertIs(report.verdict(), Verdict.INCOMPLETE)


# ---------------------------------------------------------------------------
# 4. A valid format-4 card_issuance
# ---------------------------------------------------------------------------


class TestAFormat4CardIssuance(unittest.TestCase):
    def test_the_preimage_is_168_bytes_with_a_32_byte_salt(self):
        """§6.3: "with a 32-byte salt the whole preimage is 168 bytes"."""
        self.assertEqual(len(issuance_preimage(2, "ab" * 32, SALT_2, 1)), 168)
        entry = parse_entry(issuance_doc(2, "ab" * 32))
        self.assertEqual(len(entry_preimage(entry)), 168)

    def test_the_hand_assembled_preimage_and_hash_reproduce(self):
        document = issuance_doc(2, "ab" * 32)
        entry = parse_entry(document)
        self.assertEqual(
            entry_preimage(entry), issuance_preimage(2, "ab" * 32, SALT_2, 1_760_100_000_000)
        )
        self.assertEqual(entry_hash(entry), document["entryHash"])

    def test_every_load_bearing_byte_moves_the_hash(self):
        """Each slot of §6.3's format-4 listing changes the digest — so none of
        them can be dropped or reordered by an implementation that still passes
        the test above by accident."""
        base = issuance_preimage(2, "ab" * 32, SALT_2, 1_760_100_000_000)
        self.assertNotEqual(
            base, issuance_preimage(2, "ab" * 32, SALT_2, 1_760_100_000_000, draw_open_seq=1)
        )
        # u8(entryType) is byte 15 + 32 + 32 + 8 + 8 + 8 + 4 = 107.
        self.assertEqual(base[107:108], b"\x05")
        self.assertEqual(base[103:107], u32(4))
        self.assertEqual(base[-12:], u32(0) + u64(0))

    def test_it_is_supported_and_a_chain_carrying_it_verifies(self):
        first, second, third, _leaves = the_run()
        _e, refusals, verdict = run([entry_json(first), second, entry_json(third)])
        self.assertEqual(refusals, [])
        self.assertEqual(verdict.classes, [SUPPORTED, SUPPORTED, SUPPORTED])
        self.assertTrue(verdict.ok, [p.render() for p in verdict.problems])
        self.assertEqual(verdict.hashes_reproduced, 3)

    def test_the_whole_artifact_set_verifies_end_to_end(self):
        first, second, third, third_leaves = the_run()
        ls1 = leaf_set_document(first, [])
        ls2 = issuance_leaf_set(second)
        ls3 = leaf_set_document(third, third_leaves)
        artifacts = ArtifactSet(
            description="test",
            entries=LoadedDocument(
                origin="entries.json",
                raw=b"{}",
                parsed=entries_envelope([first]) | {
                    "count": 3,
                    "entries": [entry_json(first), second, entry_json(third)],
                },
            ),
            leaf_sets=[leaf_set_loaded(ls1, "1.json"), leaf_set_loaded(ls2, "2.json"),
                       leaf_set_loaded(ls3, "3.json")],
            proofs=[
                LoadedDocument(origin="issuance.json", raw=b"{}",
                               parsed=issuance_proof(second, leaf_set=ls2)),
                LoadedDocument(origin="daily.json", raw=b"{}",
                               parsed=proof_document(third, third_leaves, 0)),
            ],
        )
        report = verify_artifacts(artifacts, holder_ids=[VERIFICATION_ID])
        self.assertIs(report.verdict(), Verdict.VERIFIED, text_of(report))
        for code in ("C1", "C2", "C3", "C4", "C5", "C8"):
            self.assertIs(report.conformance[code].status, Status.CHECKED,
                          "%s: %s" % (code, report.conformance[code].detail))
        self.assertIn("2 proof(s) verified end to end", report.conformance["C4"].detail)

    def test_section_6_2d_rules_are_each_refused_as_malformed(self):
        """§6.2d: a verifier MUST refuse as malformed an entry where any of
        these does not hold — leafCount exactly 1, tierStats present and exactly
        [], correctsSeq 0, correctionReason "", salt at least 16 raw bytes,
        drawOpenSeq absent or 0 — and merkleRoot 32 bytes of bare hex."""
        for over in (
            {"leafCount": 0}, {"leafCount": 2}, {"tierStats": None},
            {"tierStats": [{"tier": "rare", "cards": 1, "distinctHolders": 0,
                            "topHolderCards": 0, "companyCards": 0}]},
            {"correctsSeq": 1}, {"correctionReason": "reissued"}, {"salt": "11" * 15},
            {"merkleRoot": "AB" * 32}, {"merkleRoot": "ab" * 31},
        ):
            with self.subTest(over=over):
                _e, _r, verdict = run([dict(issuance_doc(1, None), **over)])
                self.assertEqual(verdict.classes, [MALFORMED])
                self.assertEqual(categories(verdict), [Category.MALFORMED])

    def test_every_member_but_drawOpenSeq_is_required(self):
        """§6.2d: "every member of §6.1 other than drawOpenSeq is present"."""
        for member in ("seq", "entryHash", "prevEntryHash", "merkleRoot", "leafCount", "salt",
                       "publishedAt", "formatVersion", "entryType", "correctsSeq",
                       "correctionReason", "tierStats"):
            with self.subTest(missing=member):
                document = issuance_doc(1, None)
                del document[member]
                _e, _r, verdict = run([document])
                self.assertEqual(verdict.classes, [MALFORMED])

    def test_a_stored_hash_that_does_not_reproduce_names_the_v4_layout(self):
        document = issuance_doc(1, None, publishedAt=1_760_100_000_001)
        _e, _r, verdict = run([document])
        (problem,) = verdict.problems
        self.assertIs(problem.category, Category.HASH)
        self.assertIn("the v4 preimage", problem.message)

    def test_the_commitment_is_v2_under_the_entrys_own_salt(self):
        """§4: per CARD, keyed with THIS entry's salt; selected by §0.3's table."""
        self.assertEqual(
            holder_commitment(4, VERIFICATION_ID, SALT_2, EDITION, SERIAL,
                              entry_type="card_issuance"),
            holder_v2(SALT_2).hex(),
        )
        self.assertNotEqual(holder_v2(SALT_2), holder_v2(SALT_3))


# ---------------------------------------------------------------------------
# 5. Format 4 uses leaf format 3
# ---------------------------------------------------------------------------


class TestFormat4UsesLeafFormat3(unittest.TestCase):
    def test_the_table(self):
        """§0.3's table, row by row, and nothing for a type without a row."""
        for version in (1, 2, 3):
            for name in ("daily_root", "correction"):
                self.assertEqual(leaf_format_for(version, name), version)
        self.assertEqual(leaf_format_for(4, "card_issuance"), 3)
        for name in ("daily_root", "correction", "draw_open", "draw_digital_close",
                     "draw_snapshot"):
            self.assertIsNone(leaf_format_for(4, name))
        # SPEC 1.18: format 5 gives card_issuance leaf format 4 — the nonce-bearing
        # leaf (§6.2m) — and its other registered types no row; format 6, nothing
        # until SPEC 1.23 gave its card_issuance format 5's leaf, leaf format 4.
        # SPEC 1.19: daily_root and correction at format 5 commit the listing's
        # leaf, leaf format 5 (§6.2n); the draw types still have no row there.
        self.assertEqual(leaf_format_for(5, "card_issuance"), 4)
        for name in ("daily_root", "correction"):
            self.assertEqual(leaf_format_for(5, name), 5)
        for name in ("draw_open", "draw_digital_close", "draw_snapshot", "draw_void"):
            self.assertIsNone(leaf_format_for(5, name))
        self.assertEqual(leaf_format_for(6, "card_issuance"), 4)
        for name in ("supply_roster", "card_supersession", "daily_root", "draw_open"):
            self.assertIsNone(leaf_format_for(6, name))
        self.assertIsNone(leaf_format_for(FUTURE_FORMAT, "card_issuance"))
        self.assertIsNone(leaf_format_for(3, "card_issuance"))

    def test_the_entrys_merkleRoot_is_the_leaf_hash_at_leaf_format_3(self):
        """§6.2d: merkleRoot is leafHash(encodeLeaf(leaf, 3)) — which is also
        §5.1's merkleRoot of a one-leaf tree."""
        document = issuance_doc(2, "ab" * 32)
        self.assertEqual(document["merkleRoot"], leaf_hash_at(3, SALT_2).hex())
        self.assertNotEqual(document["merkleRoot"], leaf_hash_at(4, SALT_2).hex())
        self.assertEqual(leaf_bytes(3, SALT_2)[:4], b"\x00\x00\x00\x03")

    def test_the_leaf_set_declares_3_and_binds(self):
        first, second, _third, _leaves = the_run()
        document = parse_leaf_set(scj_bytes(issuance_leaf_set(second)))
        result = verify_leaf_set(document, parse_entry(second))
        self.assertEqual(result.outcome, BOUND, text_of(result))
        self.assertTrue(result.bound_to_chain)
        self.assertEqual(result.recomputed_root, second["merkleRoot"])

    def test_the_proof_declares_3_and_verifies(self):
        first, second, _third, _leaves = the_run()
        chain = {1: first, 2: parse_entry(second)}
        result = proofs.classify_proof(issuance_proof(second), chain, True)
        self.assertEqual(result.proof_class, proofs.VERIFIED, text_of(result))
        self.assertTrue(result.steps["leafHash"])
        self.assertTrue(result.steps["inclusion"])
        self.assertTrue(result.steps["entryHash"])
        self.assertTrue(result.steps["chainBinding"])


# ---------------------------------------------------------------------------
# 6. A wrong mapped leaf format fails, for the known supported mapping
# ---------------------------------------------------------------------------


class TestAWrongLeafFormatIsRefused(unittest.TestCase):
    def setUp(self):
        self.first, self.second, _third, _leaves = the_run()
        self.chain = {1: self.first, 2: parse_entry(self.second)}

    def test_a_proof_declaring_4_is_malformed(self):
        """§3.2's box: an implementation holding 1.6's rule "accepts a dishonest
        one declaring leafFormatVersion: 4". §8.2 question 5: malformed."""
        result = proofs.classify_proof(
            issuance_proof(self.second, leafFormatVersion=4), self.chain, True
        )
        self.assertEqual(result.proof_class, proofs.MALFORMED)
        self.assertTrue(result.findings and result.findings[0].kind is Kind.INTEGRITY)

    def test_a_proof_declaring_any_other_leaf_format_is_malformed(self):
        for wrong in (1, 2, 99, "3", None):
            with self.subTest(wrong=wrong):
                result = proofs.classify_proof(
                    issuance_proof(self.second, leafFormatVersion=wrong), self.chain, True
                )
                self.assertEqual(result.proof_class, proofs.MALFORMED)

    def test_a_leaf_set_declaring_another_implemented_leaf_format_fails_its_binding(self):
        """Self-consistent at leaf format 2 — its own root recomputes — and bound
        to an entry whose leaves the table says are leaf format 3."""
        forged = issuance_leaf_set(
            self.second, leafFormatVersion=2, merkleRoot=leaf_hash_at(2, SALT_2).hex()
        )
        result = verify_leaf_set(parse_leaf_set(scj_bytes(forged)), parse_entry(self.second))
        self.assertTrue(result.internally_consistent)
        self.assertEqual(result.outcome, LEAF_SET_FAILED)
        self.assertIn("leafFormatVersion 2 is not §0.3's leaf format", text_of(result, Kind.INTEGRITY))

    def test_a_zero_leaf_set_declaring_the_wrong_leaf_format_is_caught_by_the_binding_alone(self):
        """§7.3: a zero-leaf document's root is SHA256("") at every leaf format,
        so the leafFormatVersion binding is the only one that catches it."""
        entry = day(1, None)  # format 3: the table's leaf format is 3
        wrong = dict(leaf_set_document(entry, []), leafFormatVersion=2)
        result = verify_leaf_set(parse_leaf_set(scj_bytes(wrong)), entry)
        self.assertTrue(result.internally_consistent)
        mismatches = [f.message for f in result.findings if f.kind is Kind.INTEGRITY]
        self.assertEqual(len(mismatches), 1, mismatches)
        self.assertIn("leafFormatVersion", mismatches[0])

    def test_the_binding_is_to_the_TABLE_and_never_to_formatVersion(self):
        """§7.3: "at format 4 those honestly differ"."""
        ls = parse_leaf_set(scj_bytes(issuance_leaf_set(self.second)))
        self.assertEqual(ls.leaf_format_version, 3)
        result = verify_leaf_set(ls, parse_entry(self.second))
        self.assertEqual(result.outcome, BOUND)
        declaring_6 = issuance_leaf_set(self.second, leafFormatVersion=6)
        # A leaf format this build does not implement: §7.2's capability gate,
        # asked before any binding (the case 1.25 settled). The
        # example was 4 until SPEC 1.18 defined leaf format 4 (§3.2, §6.2m), and
        # 5 until SPEC 1.19 defined leaf format 5 (§3.2, §6.2n).
        with self.assertRaises(proofs.CapabilityError):
            parse_leaf_set(scj_bytes(declaring_6))
        # And 5 is a format this build reads now: the listing's leaf, which MUST
        # NOT carry issuedAt — so these leaves, which do, are malformed (§7.2).
        declaring_5 = issuance_leaf_set(self.second, leafFormatVersion=5)
        with self.assertRaises(LeafSetError):
            parse_leaf_set(scj_bytes(declaring_5))
        # And 4 is not a format this build cannot read any more: its leaves end
        # with the issuance's nonce, so this document's six-member leaves are
        # malformed at the format it declares — integrity, refused at §7.2.
        declaring_4 = issuance_leaf_set(self.second, leafFormatVersion=4)
        with self.assertRaises(LeafSetError):
            parse_leaf_set(scj_bytes(declaring_4))


# ---------------------------------------------------------------------------
# 7. drawOpenSeq
# ---------------------------------------------------------------------------


class TestDrawOpenSeq(unittest.TestCase):
    def test_absent_is_read_as_0_and_noted_as_a_publisher_gap(self):
        """§6.2e: absent -> "use 0 ... and report the omission as a publisher
        conformance note, which is neither an integrity nor a capability
        finding"."""
        document = issuance_doc(1, None, with_draw_open_seq=False)
        _e, refusals, verdict = run([document])
        self.assertEqual(refusals, [])
        self.assertTrue(verdict.ok, [p.render() for p in verdict.problems])
        report = report_for([document])
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [])
        self.assertEqual(report.of_kind(Kind.CAPABILITY), [])
        notes = text_of(report, Kind.NOTE)
        self.assertIn("PUBLISHER CONFORMANCE", notes)
        self.assertIn("without drawOpenSeq", notes)

    def test_the_integer_0_is_used_and_draws_no_note(self):
        document = issuance_doc(1, None)
        report = report_for([document])
        self.assertIs(report.verdict(), Verdict.VERIFIED, text_of(report))
        self.assertNotIn("without drawOpenSeq", text_of(report, Kind.NOTE))

    def test_null_a_non_integer_or_any_other_integer_is_malformed(self):
        """§6.2e's third row."""
        for value in (None, 1, 2, -1, 2**53, "0", 0.0, 0.5, True, False, [], {}):
            with self.subTest(value=value):
                _e, _r, verdict = run([issuance_doc(1, None, drawOpenSeq=value)])
                self.assertEqual(verdict.classes, [MALFORMED])
                self.assertEqual(categories(verdict), [Category.MALFORMED])

    def test_a_non_zero_value_is_refused_even_where_the_stored_hash_commits_it(self):
        """The rule is the TYPE's, not a hash question: a document whose
        entryHash really is over u64(1) is still malformed, not a pass."""
        honest_over_1 = sha(issuance_preimage(1, None, SALT_2, 1_760_100_000_000,
                                              draw_open_seq=1)).hex()
        document = issuance_doc(1, None, drawOpenSeq=1, entryHash=honest_over_1)
        _e, _r, verdict = run([document])
        self.assertEqual(verdict.classes, [MALFORMED])

    def test_a_proof_without_it_still_binds_to_a_chain_entry_with_0(self):
        """§8 step 6: drawOpenSeq "is compared by the value §6.2e gives it, so
        that absent and 0 agree" — the publisher's proof omits it today."""
        first, second, _third, _leaves = the_run()
        omitted = {k: v for k, v in second.items() if k != "drawOpenSeq"}
        result = proofs.classify_proof(
            issuance_proof(second, entry=omitted), {1: first, 2: parse_entry(second)}, True
        )
        self.assertEqual(result.proof_class, proofs.VERIFIED, text_of(result))
        self.assertIn("PUBLISHER CONFORMANCE", text_of(result, Kind.NOTE))

    def test_a_chain_entry_without_it_binds_to_a_proof_with_0(self):
        first, second, _third, _leaves = the_run()
        omitted = {k: v for k, v in second.items() if k != "drawOpenSeq"}
        result = proofs.classify_proof(
            issuance_proof(second), {1: first, 2: parse_entry(omitted)}, True
        )
        self.assertEqual(result.proof_class, proofs.VERIFIED, text_of(result))


# ---------------------------------------------------------------------------
# 8. An unsupported entry is retained in chain order
# ---------------------------------------------------------------------------


class TestAnUnsupportedEntryKeepsItsPlace(unittest.TestCase):
    def reserved_draw(self, seq, prev, **over):
        """A daily_root at format 4: registered there, implemented only at formats
        1-3. (A draw_open until SPEC 1.8 implemented that type, §6.2f, and a
        draw_digital_close until SPEC 1.9 implemented the close, §6.2h.)"""
        document = {
            "seq": seq, "entryHash": "d0" * 32, "prevEntryHash": prev,
            "merkleRoot": "e1" * 32, "leafCount": 0, "salt": "f2" * 32,
            "publishedAt": 1_760_100_000_000, "formatVersion": 4,
            "entryType": "daily_root",
            "correctsSeq": 0, "correctionReason": "", "tierStats": [], "drawOpenSeq": 1,
        }
        document.update(over)
        return document

    def test_it_is_capability_and_its_neighbours_link_through_it(self):
        first = day(1, None)
        after = day(3, "d0" * 32)
        entries, _r, verdict = run([entry_json(first), self.reserved_draw(2, first.entry_hash),
                                    entry_json(after)])
        self.assertEqual([e.seq for e in entries], [1, 2, 3])
        self.assertEqual(verdict.classes, [SUPPORTED, UNSUPPORTED_TYPE, SUPPORTED])
        self.assertEqual(categories(verdict), [Category.CAPABILITY])
        self.assertEqual(verdict.not_run, [])

    def test_its_non_envelope_members_are_not_interpreted(self):
        """§0.4: not validated, not compared, not used."""
        first = day(1, None)
        nonsense = self.reserved_draw(2, first.entry_hash, merkleRoot="NOT HEX", leafCount=-5,
                                  salt=None, tierStats="none", correctsSeq=1,
                                  correctionReason=None, drawOpenSeq="?")
        entries, refusals, verdict = run([entry_json(first), nonsense])
        self.assertEqual(refusals, [])
        self.assertEqual(verdict.classes, [SUPPORTED, UNSUPPORTED_TYPE])
        entry = entries[1]
        for attribute in ("merkle_root", "leaf_count", "salt_hex", "corrects_seq",
                          "correction_reason", "draw_open_seq"):
            self.assertIsNone(getattr(entry, attribute), attribute)

    def test_a_real_gap_and_a_real_broken_link_around_it_are_still_found(self):
        first = day(1, None)
        _e, _r, verdict = run([entry_json(first), self.reserved_draw(2, "99" * 32),
                               entry_json(day(4, "d0" * 32))])
        messages = [p.message for p in verdict.of(Category.LINK)]
        self.assertTrue(any("link mismatch" in m for m in messages), messages)
        self.assertTrue(any("sequence gap: 4 follows 2" in m for m in messages), messages)

    def test_a_correction_target_may_be_an_unsupported_entry(self):
        """§6.4 pass 3: the target is sought among EVERY element with a readable
        seq, "malformed and unsupported ones included, because they are in the
        log"."""
        first = day(1, None)
        correction = make_entry(3, "d0" * 32, [], salt_hex_for(3), format_version=3,
                                entry_type="correction", corrects_seq=2,
                                correction_reason="the draw opened twice")
        _e, _r, verdict = run([entry_json(first), self.reserved_draw(2, first.entry_hash),
                               entry_json(correction)])
        self.assertEqual(verdict.of(Category.CORRECTION), [])


# ---------------------------------------------------------------------------
# 9. A malformed entry is retained without cascading false findings
# ---------------------------------------------------------------------------


class TestAMalformedEntryKeepsItsPlace(unittest.TestCase):
    def three(self):
        first = day(1, None)
        second = day(2, first.entry_hash)
        third = day(3, second.entry_hash)
        return entry_json(first), entry_json(second), entry_json(third)

    def test_a_structurally_malformed_entry_is_ONE_problem(self):
        """§6.4: a format-3 entry at seq 2 whose merkleRoot is uppercase hex is
        refused — and kept — so seq 3 is compared with seq 2, not with seq 1."""
        first, second, third = self.three()
        second["merkleRoot"] = second["merkleRoot"].upper()
        entries, refusals, verdict = run([first, second, third])
        self.assertEqual(len(entries), 3)
        self.assertEqual(len(refusals), 1)
        self.assertEqual(verdict.classes, [SUPPORTED, MALFORMED, SUPPORTED])
        self.assertEqual(categories(verdict), [Category.MALFORMED])
        self.assertEqual(verdict.problems[0].seq, 2)
        self.assertEqual(verdict.not_run, [])

    def test_an_unreadable_entryHash_is_ONE_problem_and_ONE_comparison_not_run(self):
        """§6.4: a comparison that cannot run "is listed in notRun and contributes
        nothing — neither a pass nor a failure"."""
        first, second, third = self.three()
        second["entryHash"] = second["entryHash"].upper()
        _e, _r, verdict = run([first, second, third])
        self.assertEqual(categories(verdict), [Category.MALFORMED])
        self.assertEqual([(n.comparison, n.index) for n in verdict.not_run], [("link", 2)])
        self.assertIn("entryHash is not readable", verdict.not_run[0].message)

    def test_an_element_that_is_not_an_object_is_one_problem_and_runs_nothing(self):
        first, _second, third = self.three()
        _e, _r, verdict = run([first, "not an entry", third])
        self.assertEqual(verdict.classes, [SUPPORTED, MALFORMED, SUPPORTED])
        self.assertEqual(categories(verdict), [Category.MALFORMED])
        self.assertEqual(
            sorted((n.comparison, n.index) for n in verdict.not_run),
            [("link", 1), ("link", 2), ("order", 1), ("order", 2),
             ("sequence", 1), ("sequence", 2)],
        )
        self.assertIn("element 2 of the run", verdict.problems[0].render())

    def test_an_unreadable_seq_stops_only_the_sequence_comparisons(self):
        first, second, third = self.three()
        second["seq"] = "2"
        _e, _r, verdict = run([first, second, third])
        self.assertEqual(categories(verdict), [Category.MALFORMED])
        self.assertEqual(
            sorted((n.comparison, n.index) for n in verdict.not_run),
            [("sequence", 1), ("sequence", 2)],
        )

    def test_a_genesis_claim_at_seq_2_keeps_both_members_readable(self):
        """§0.4: "breaking it makes the element malformed and leaves both members
        readable" — so its null prevEntryHash is compared as published, and does
        not equal seq 1's stored hash. Two findings for a backward-facing edit,
        which §6.5 says is correct."""
        first, second, third = self.three()
        second["prevEntryHash"] = None
        _e, _r, verdict = run([first, second, third])
        self.assertEqual(categories(verdict), [Category.MALFORMED, Category.LINK])
        self.assertTrue(all(p.seq == 2 for p in verdict.problems))
        self.assertEqual(verdict.not_run, [])

    def test_the_report_counts_it_once_and_C1_says_how(self):
        first, second, third = self.three()
        second["merkleRoot"] = second["merkleRoot"].upper()
        report = report_for([first, second, third])
        self.assertEqual(len(report.of_kind(Kind.INTEGRITY)), 1, text_of(report, Kind.INTEGRITY))
        c1 = report.conformance["C1"]
        self.assertIs(c1.status, Status.FAILED)
        self.assertIn("2 of 3 entry hashes recomputed", c1.detail)
        self.assertIn("1 of 3 were refused as malformed", c1.detail)
        self.assertIs(report.conformance["C2"].status, Status.CHECKED)


# ---------------------------------------------------------------------------
# 10. A genuine independent downstream defect is still reported
# ---------------------------------------------------------------------------


class TestRealDefectsBesideARefusedEntryAreStillFound(unittest.TestCase):
    def setUp(self):
        self.first = day(1, None)
        self.second = entry_json(day(2, self.first.entry_hash))
        self.second["merkleRoot"] = self.second["merkleRoot"].upper()

    def test_a_broken_link_at_the_successor(self):
        _e, _r, verdict = run([entry_json(self.first), self.second, entry_json(day(3, "ee" * 32))])
        self.assertEqual(categories(verdict), [Category.MALFORMED, Category.LINK])
        self.assertEqual(verdict.problems[1].seq, 3)

    def test_a_gap_after_it(self):
        _e, _r, verdict = run([entry_json(self.first), self.second,
                               entry_json(day(4, self.second["entryHash"]))])
        gaps = [p.message for p in verdict.of(Category.LINK)]
        self.assertEqual(gaps, ["sequence gap: 4 follows 2"])

    def test_publishedAt_moving_backwards_after_it(self):
        third = day(3, self.second["entryHash"], published_at=self.first.published_at)
        _e, _r, verdict = run([entry_json(self.first), self.second, entry_json(third)])
        self.assertEqual([p.seq for p in verdict.of(Category.ORDER)], [3])

    def test_a_refused_entrys_own_broken_link(self):
        second = dict(self.second, prevEntryHash="ee" * 32)
        _e, _r, verdict = run([entry_json(self.first), second,
                               entry_json(day(3, second["entryHash"]))])
        self.assertEqual(categories(verdict), [Category.MALFORMED, Category.LINK])
        self.assertTrue(all(p.seq == 2 for p in verdict.problems))

    def test_two_independent_refusals_are_two_problems(self):
        third = entry_json(day(3, self.second["entryHash"]))
        third["salt"] = "zz"
        _e, _r, verdict = run([entry_json(self.first), self.second, third])
        self.assertEqual(categories(verdict), [Category.MALFORMED, Category.MALFORMED])


# ---------------------------------------------------------------------------
# 11. Unsupported and malformed entries bind on the envelope only
# ---------------------------------------------------------------------------


class TestEnvelopeOnlyBinding(unittest.TestCase):
    """§7.3 and §8 step 6 against an entry this build does not support."""

    def setUp(self):
        self.first = day(1, None)
        self.unsupported = parse_entry({
            "seq": 2, "entryHash": "d0" * 32, "prevEntryHash": self.first.entry_hash,
            "formatVersion": 4, "entryType": "correction", "publishedAt": 1_760_100_000_000,
        })
        # A leaf set that is internally consistent and whose non-envelope members
        # share nothing with the chain entry.
        self.leaf_set = issuance_leaf_set(
            issuance_doc(2, self.first.entry_hash),
            entryHash="d0" * 32, publishedAt=1_760_100_000_000,
        )

    def test_a_leaf_set_is_INCOMPLETE_on_a_matching_envelope(self):
        result = verify_leaf_set(parse_leaf_set(scj_bytes(self.leaf_set)), self.unsupported)
        self.assertEqual(result.outcome, INCOMPLETE)
        self.assertEqual([f for f in result.findings if f.kind is Kind.INTEGRITY], [])
        self.assertIn("INCOMPLETE", text_of(result, Kind.CAPABILITY))
        for name in ("merkleRoot", "salt", "leafCount", "leafFormatVersion"):
            self.assertNotIn(name + " ", text_of(result, Kind.INTEGRITY))

    def test_a_leaf_set_fails_on_either_envelope_member_it_carries(self):
        for member, value in (("entryHash", "d1" * 32), ("publishedAt", 1_760_100_000_001)):
            with self.subTest(member=member):
                forged = dict(self.leaf_set, **{member: value})
                result = verify_leaf_set(parse_leaf_set(scj_bytes(forged)), self.unsupported)
                self.assertEqual(result.outcome, LEAF_SET_FAILED)
                self.assertIn(member, text_of(result, Kind.INTEGRITY))

    def test_a_leaf_set_against_a_malformed_entry_is_incomplete_without_a_second_finding(self):
        bad = issuance_doc(2, self.first.entry_hash, leafCount=2)
        entries, _r, _v = run([entry_json(self.first), bad])
        refused = entries[1]
        self.assertEqual(classify_entry(refused).kind, MALFORMED)
        honest = issuance_leaf_set(bad)
        result = verify_leaf_set(parse_leaf_set(scj_bytes(honest)), refused)
        self.assertEqual(result.outcome, INCOMPLETE)
        self.assertEqual([f.kind for f in result.findings if f.kind is not Kind.NOTE], [])

    def test_a_proof_with_an_unsupported_entry_compares_all_five_envelope_members(self):
        chain_entry = day(2, self.first.entry_hash)
        future = dict(entry_json(chain_entry), formatVersion=FUTURE_FORMAT)
        base = {"found": True, "proofFormatVersion": 1, "entry": future}
        chain = {1: self.first, 2: chain_entry}
        # A future formatVersion against the chain's 3 is itself an envelope difference.
        result = proofs.classify_proof(base, chain, True)
        self.assertEqual(result.proof_class, proofs.FAILED)
        self.assertIn("formatVersion differs", text_of(result, Kind.INTEGRITY))
        # Against a chain entry ALSO at that format and an equal envelope: unsupported.
        same = parse_entry(future)
        result = proofs.classify_proof(base, {2: same}, True)
        self.assertEqual(result.proof_class, proofs.UNSUPPORTED, text_of(result))
        for member, value in (("entryHash", "d1" * 32), ("prevEntryHash", "d2" * 32),
                              ("publishedAt", future["publishedAt"] + 1)):
            with self.subTest(member=member):
                other = parse_entry(dict(future, **{member: value}))
                result = proofs.classify_proof(base, {2: other}, True)
                self.assertEqual(result.proof_class, proofs.FAILED)
                self.assertIn(member + " differs", text_of(result, Kind.INTEGRITY))

    def test_the_seq_member_is_compared_too(self):
        """Matched by seq, so equal by construction through the entries
        document — but compared, because §8 step 6 names all five."""
        future = dict(entry_json(day(2, self.first.entry_hash)), formatVersion=FUTURE_FORMAT)
        elsewhere = parse_entry(dict(future, seq=3))
        result = proofs.classify_proof(
            {"found": True, "proofFormatVersion": 1, "entry": future}, {2: elsewhere}, True
        )
        self.assertIn("seq differs", text_of(result, Kind.INTEGRITY))

    def test_a_supported_proof_against_an_unsupported_chain_entry(self):
        first, second, _third, _leaves = the_run()
        # The chain says seq 2 is a format-4 correction whose envelope matches
        # the proof's. (A draw_open until SPEC 1.8 implemented that type, and a
        # draw_snapshot until SPEC 1.9 implemented that one.)
        chain_entry = parse_entry({k: second[k] for k in (
            "seq", "entryHash", "prevEntryHash", "publishedAt")}
            | {"formatVersion": 4, "entryType": "correction"})
        result = proofs.classify_proof(issuance_proof(second), {1: first, 2: chain_entry}, True)
        self.assertEqual(result.proof_class, proofs.UNBOUND)
        self.assertTrue([f for f in result.findings if f.kind is Kind.CAPABILITY])
        self.assertEqual([f for f in result.findings if f.kind is Kind.INTEGRITY], [])


# ---------------------------------------------------------------------------
# 12. Proof classes and their precedence
# ---------------------------------------------------------------------------


class TestProofClasses(unittest.TestCase):
    def setUp(self):
        self.first, self.second, self.third, self.third_leaves = the_run()
        self.chain = {1: self.first, 2: parse_entry(self.second), 3: self.third}
        self.good = issuance_proof(self.second)

    def classify(self, payload, chain="default", ok=True, **kwargs):
        return proofs.classify_proof(
            payload, self.chain if chain == "default" else chain, ok, **kwargs
        )

    def test_there_are_exactly_six(self):
        self.assertEqual(
            set(proofs.PROOF_CLASSES),
            {"malformed", "failed", "unsupported", "unbound", "verified", "answered"},
        )

    def test_verified(self):
        self.assertEqual(self.classify(self.good).proof_class, proofs.VERIFIED)

    def test_answered(self):
        for payload in ({"found": False, "entrySeq": 2, "reason": "revoked",
                         "proofFormatVersion": 1},
                        {"found": False, "entry": 2, "reason": "fused"}):
            with self.subTest(payload=payload):
                self.assertEqual(self.classify(payload).proof_class, proofs.ANSWERED)

    def test_an_answer_in_a_proof_format_this_build_cannot_read_is_unsupported(self):
        """§8.2 question 2: a proofFormatVersion, when present, is gated as in 3."""
        self.assertEqual(
            self.classify({"found": False, "proofFormatVersion": 2}).proof_class,
            proofs.UNSUPPORTED,
        )
        self.assertEqual(
            self.classify({"found": False, "proofFormatVersion": "1"}).proof_class,
            proofs.MALFORMED,
        )

    def test_malformed(self):
        cases = {
            "not an object": [],
            "no found": {"proofFormatVersion": 1},
            "found not a boolean": dict(self.good, found="yes"),
            "no proofFormatVersion": {k: v for k, v in self.good.items()
                                      if k != "proofFormatVersion"},
            "a proofFormatVersion that is not an integer": dict(self.good, proofFormatVersion="1"),
            "no entry": {k: v for k, v in self.good.items() if k != "entry"},
            "an entry with an unreadable envelope": dict(
                self.good, entry=dict(self.second, entryHash="AB" * 32)),
            "an entry at formatVersion 0": dict(self.good, entry=dict(self.second, formatVersion=0)),
            "a structurally malformed entry": dict(self.good, entry=dict(self.second, leafCount=2)),
            "a closed format's unregistered type": dict(
                self.good, entry=entry_json(self.first) | {"entryType": "card_issuance"}),
            "no leafFormatVersion": {k: v for k, v in self.good.items()
                                     if k != "leafFormatVersion"},
            "no leaf": {k: v for k, v in self.good.items() if k != "leaf"},
            "a prefixed leafHash": dict(self.good, leafHash="sha256:" + self.good["leafHash"]),
            "an auditPath that is not an array": dict(self.good, auditPath="none"),
            "a leaf missing a member": dict(self.good, leaf={"editionId": EDITION}),
        }
        for name, payload in cases.items():
            with self.subTest(case=name):
                result = self.classify(payload)
                self.assertEqual(result.proof_class, proofs.MALFORMED)
                self.assertTrue([f for f in result.findings if f.kind is Kind.INTEGRITY])

    def test_unsupported(self):
        cases = {
            "a proof format this build cannot read, and nothing in it read": {
                "found": True, "proofFormatVersion": 2, "entry": "anything at all"},
            "an entry format this build does not define": dict(
                self.good, entry=dict(self.second, formatVersion=FUTURE_FORMAT)),
            "a type format 4 registers and this build does not implement": dict(
                self.good, entry=dict(self.second, entryType="daily_root")),
        }
        for name, payload in cases.items():
            with self.subTest(case=name):
                result = self.classify(payload, chain=None, ok=None)
                self.assertEqual(result.proof_class, proofs.UNSUPPORTED)
                self.assertEqual([f for f in result.findings if f.kind is Kind.INTEGRITY], [])

    def test_failed(self):
        cases = {
            "the leaf hash": dict(self.good, leaf=dict(card_leaf_json(SALT_2), serialNo=42)),
            "the inclusion": dict(self.good, leafHash="00" * 32),
            "treeSize": dict(self.good, treeSize=2),
            "the entry hash": dict(self.good, entry=dict(self.second, publishedAt=1)),
            "step 6": dict(self.good, entry=dict(
                self.second,
                salt="ee" * 32,
                merkleRoot=leaf_hash_at(3, bytes.fromhex("ee" * 32)).hex(),
            )),
        }
        for name, payload in cases.items():
            with self.subTest(case=name):
                self.assertEqual(self.classify(payload).proof_class, proofs.FAILED)

    def test_failed_on_the_leaf_set_digest(self):
        ls2 = issuance_leaf_set(self.second)
        payload = issuance_proof(self.second, leaf_set=ls2)
        digests = {2: "00" * 32}
        result = self.classify(payload, leaf_set_digests=digests)
        self.assertEqual(result.proof_class, proofs.FAILED)

    def test_unbound(self):
        # no entries document
        self.assertEqual(self.classify(self.good, chain=None, ok=None).proof_class, proofs.UNBOUND)
        # an entries document that does not reach this seq: availability, not
        # integrity (§8.2: "the entries document ... yielded no entry")
        result = self.classify(self.good, chain={1: self.first})
        self.assertEqual(result.proof_class, proofs.UNBOUND)
        self.assertTrue([f for f in result.findings if f.kind is Kind.AVAILABILITY])
        self.assertEqual([f for f in result.findings if f.kind is Kind.INTEGRITY], [])
        # a chain that did not verify from seq 1
        self.assertEqual(self.classify(self.good, ok=False).proof_class, proofs.UNBOUND)

    def test_integrity_first(self):
        """§8.2: "A document with any integrity finding is malformed or failed" —
        a broken leaf hash with nothing to bind against is failed, not unbound;
        an envelope disagreement with every other step unrunnable is failed,
        not unsupported."""
        broken = dict(self.good, leafHash="00" * 32)
        self.assertEqual(self.classify(broken, chain=None, ok=None).proof_class, proofs.FAILED)
        future = dict(self.good, entry=dict(self.second, formatVersion=FUTURE_FORMAT))
        self.assertEqual(self.classify(future).proof_class, proofs.FAILED)

    def test_hostile_documents_end_in_a_class_and_never_in_an_exception(self):
        """§8.2: "a crafted document MUST NOT be able to cause one"."""
        hostile = [
            None, 0, "", [], {}, {"found": None}, {"found": True},
            {"found": True, "proofFormatVersion": True},
            {"found": True, "proofFormatVersion": 1, "entry": None},
            {"found": True, "proofFormatVersion": 1, "entry": []},
            {"found": True, "proofFormatVersion": 1, "entry": {"seq": [1]}},
            dict(self.good, entry=dict(self.second, entryType=["card_issuance"])),
            dict(self.good, entry=dict(self.second, tierStats=[[]])),
            dict(self.good, entry=dict(self.second, drawOpenSeq={"x": 1})),
            dict(self.good, leafIndex="0"), dict(self.good, treeSize=None),
            dict(self.good, auditPath=[None]), dict(self.good, auditPath=[1, 2]),
            dict(self.good, leafSetSha256=5), dict(self.good, leaf=[]),
            {"found": False, "entrySeq": "2"}, {"found": False, "reason": 5},
        ]
        for payload in hostile:
            with self.subTest(payload=repr(payload)[:60]):
                result = self.classify(payload)
                self.assertIn(result.proof_class, proofs.PROOF_CLASSES)


# ---------------------------------------------------------------------------
# 13. Reporting and counts (§12, §11)
# ---------------------------------------------------------------------------


class TestReportingAndCounts(unittest.TestCase):
    def mixed_run(self):
        """One of each C1 column: reproduced, not reproduced, malformed,
        unsupported."""
        first = day(1, None)
        mismatched = dict(entry_json(day(2, first.entry_hash)), publishedAt=first.published_at + 1)
        malformed = entry_json(day(3, mismatched["entryHash"]))
        malformed["merkleRoot"] = malformed["merkleRoot"].upper()
        unsupported = {"seq": 4, "entryHash": "d4" * 32, "prevEntryHash": malformed["entryHash"],
                       "formatVersion": FUTURE_FORMAT, "publishedAt": malformed["publishedAt"]}
        return [entry_json(first), mismatched, malformed, unsupported]

    def test_C1_partitions_every_element(self):
        report = report_for(self.mixed_run())
        c1 = report.conformance["C1"]
        self.assertIs(c1.status, Status.FAILED)
        for phrase in ("1 of 4 entry hashes recomputed from the published fields and matched",
                       "1 of 4 entries did not reproduce",
                       "1 of 4 were refused as malformed",
                       "1 are in an entry format or entry type this build does not implement"):
            self.assertIn(phrase, c1.detail)

    def test_C2_names_every_comparison_that_did_not_run(self):
        first = day(1, None)
        second = entry_json(day(2, first.entry_hash))
        second["entryHash"] = "not a hash"
        report = report_for([entry_json(first), second, entry_json(day(3, "ab" * 32))])
        c2 = report.conformance["C2"].detail
        self.assertIn("1 comparison(s) did not run", c2)
        self.assertIn("entryHash is not readable", c2)
        self.assertNotIn("every link matches", c2)

    def test_C3_gives_every_leaf_set_one_outcome(self):
        first, second, third, third_leaves = the_run()
        report = report_for(
            [entry_json(first), second, entry_json(third)],
            leaf_sets=[
                leaf_set_loaded(leaf_set_document(first, []), "1.json"),
                leaf_set_loaded(issuance_leaf_set(second), "2.json"),
                leaf_set_loaded(dict(issuance_leaf_set(second), seq=9), "9.json"),
                leaf_set_loaded(dict(issuance_leaf_set(second), leafSetFormatVersion=2), "x.json"),
            ],
        )
        c3 = report.conformance["C3"].detail
        self.assertIn("of 4 leaf set(s): 2 bound, 0 did not hold", c3)
        self.assertIn("1 in a version this build does not implement, 1 with nothing to bind", c3)

    def test_C4_counts_by_class_and_keeps_the_answers_apart(self):
        first, second, third, third_leaves = the_run()
        report = report_for(
            [entry_json(first), second, entry_json(third)],
            proofs=[
                LoadedDocument(origin="a.json", raw=b"{}", parsed=issuance_proof(second)),
                LoadedDocument(origin="b.json", raw=b"{}",
                               parsed={"found": False, "proofFormatVersion": 1, "entrySeq": 3,
                                       "reason": "not held"}),
                LoadedDocument(origin="c.json", raw=b"{}",
                               parsed=dict(issuance_proof(second), proofFormatVersion=2)),
            ],
        )
        c4 = report.conformance["C4"]
        self.assertIs(c4.status, Status.CHECKED)
        self.assertIn("1 verified, 0 unbound, 1 unsupported, 0 failed, 0 malformed", c4.detail)
        self.assertIn("1 answered 'not in this entry'", c4.detail)

    def test_C8_compares_supported_salts_only_and_says_how_many(self):
        report = report_for(self.mixed_run())
        c8 = report.conformance["C8"].detail
        self.assertIn("compared 2 salt(s), one per supported entry", c8)
        self.assertIn("1 refused as malformed and 1 this build does not support", c8)

    def test_C8_excludes_a_coherence_refused_entry_that_still_carries_its_salt(self):
        """§0.5 step 4 refuses an incoherent entry AFTER the
        parser has read every member, salt included — unlike a parse refusal,
        whose retained element carries no salt at all — so this is the one
        refused element a C8 that counted every parsed salt would let in. Its
        salt repeats seq 1's; seqs 3 and 4 genuinely share another."""
        first = day(1, None)
        refused = dict(entry_json(day(2, first.entry_hash)), correctsSeq=1, salt=first.salt_hex)
        third = make_entry(3, refused["entryHash"], [], SALT_3.hex(), format_version=3)
        fourth = make_entry(4, third.entry_hash, [], SALT_3.hex(), format_version=3)
        documents = [entry_json(first), refused, entry_json(third), entry_json(fourth)]
        # The precondition that makes this test discriminate: the salt was
        # parsed, and the refusal is coherence's (a daily_root's correctsSeq).
        entries, _refusals, verdict = run(documents)
        self.assertEqual(entries[1].salt_hex, first.salt_hex)
        self.assertEqual(list(verdict.classes), [SUPPORTED, MALFORMED, SUPPORTED, SUPPORTED])
        self.assertIn("must carry correctsSeq 0", classify_entry(entries[1]).why)

        report = report_for(documents)
        reuses = text_of(report, Kind.NOTE).split("PUBLISHER OBLIGATION: ")[1:]
        self.assertEqual(len(reuses), 1, reuses)
        self.assertIn("is reused by entries 3, 4.", reuses[0])
        c8 = report.conformance["C8"].detail
        self.assertIn("compared 3 salt(s), one per supported entry; 1 salt(s) are reused", c8)
        self.assertIn("1 refused as malformed and 0 this build does not support", c8)

    def test_C8_reports_a_salt_shared_by_an_issuance_and_a_daily_root(self):
        """§12: "the publisher's salts are unique across the whole log, not per
        type" — a publisher obligation, never integrity."""
        first = make_entry(1, None, [], SALT_2.hex(), format_version=3)
        issuance = issuance_doc(2, first.entry_hash, published_at=first.published_at + 1)
        report = report_for([entry_json(first), issuance])
        self.assertIn("PUBLISHER OBLIGATION", text_of(report, Kind.NOTE))
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [])

    def test_a_card_issuance_is_never_presented_as_a_statistic_or_a_supply(self):
        """§6.2d and §11.13."""
        first, second, third, _leaves = the_run()
        report = report_for([entry_json(first), second, entry_json(third)])
        notes = text_of(report, Kind.NOTE)
        self.assertNotIn("entry 2 publishes per-tier statistics", notes)
        self.assertIn("entry 3 publishes per-tier statistics", notes)
        lines = " ".join(report.lines)
        # "at its issuance" until 1.17, which counts a serial's issuances by episode.
        self.assertIn("entry 2 commits one card at one issuance episode", lines)
        self.assertIn("not a supply count", lines)
        self.assertIn("entry 2 is a format-4 card_issuance: holderCommitment is per CARD", lines)

    def test_the_limits_carry_the_1_7_corrections(self):
        def limit(n):
            return " ".join(next(t for t in LIMITS if t.startswith("%d." % n)).split())
        self.assertIn("card_issuance entries do not change this", limit(3))
        six = limit(6)
        self.assertIn("issuedAt", six)
        self.assertIn("format-4 card_issuance", six)
        self.assertIn("group cards by the transaction that issued them", six)
        self.assertIn("THIS LIMIT IS ABOUT THE WHOLE-LEDGER ENTRIES", limit(13))

    def test_the_banner_names_every_format(self):
        # "all four formats" until SPEC 1.18 defined a fifth, and five until SPEC
        # 1.23 defined a sixth.
        banner = Report(source="x").render().splitlines()[1]
        self.assertIn("SPEC 1.33", banner)
        self.assertIn("entry formats 1, 2, 3, 4, 5 and 6", banner)
        self.assertEqual(ENTRY_FORMAT_VERSIONS, (1, 2, 3, 4, 5, 6))


# ---------------------------------------------------------------------------
# 14. The tracked dev chain still verifies
# ---------------------------------------------------------------------------


class TestTheTrackedDevChainStillVerifies(unittest.TestCase):
    def test_it_verifies_with_no_capability_or_integrity_finding(self):
        directory = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fixtures", "dev-chain"
        )
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = main(["--dir", directory, "--json"])
        payload = json.loads(buffer.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(payload["verdict"], "VERIFIED")
        kinds = {finding["kind"] for finding in payload["findings"]}
        self.assertNotIn("integrity", kinds)
        self.assertNotIn("capability", kinds)


if __name__ == "__main__":
    unittest.main()
